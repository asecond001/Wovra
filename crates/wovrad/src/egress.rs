//! Decides for every single attempt how its agent may reach the network, and opens that way.
//!
//! - A sensitive project never uses a subscription. Its agents talk to a host-side broker that
//!   holds the API key; without a key they do not start.
//! - Other projects use the subscription while the user is present, through a tunnel that ends
//!   with their presence, or the broker if the project asks for approval per task.
//! - A repository that is no project of this workspace is treated as sensitive.
//! - The broker opens only for a task the user has approved, once per approval and for exactly
//!   the model, budget and policy that were approved.
//!
//! [`EgressManager::prepare`] answers beforehand whether a project can use an engine at all, by
//! looking at the very credentials an attempt would use. A sign-in that is about to expire is
//! renewed there by the provider's own program.
//!
//! Nothing here falls back: what cannot be opened as decided is an error, and the agent is not
//! started.

use crate::{
    presence::{ProjectClosed, SessionPresenceLeaseManager, TunnelScope},
    provider_auth::ProviderAuthManager,
    v2_store::{ProjectRecord, V2Store},
};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock, atomic::AtomicBool},
    time::Duration,
};
use wovra_m1::{
    AdapterSettings, AgentEngineKind, EgressLaunchConfig, EgressLaunchRequest, EgressProvider, ErrorCode,
    M1Error, VerifiedSubscriptionGrant, now_wall_ms,
};
use wovra_proxy::{
    AttemptRegistration, BudgetSubAllowance, CredentialVault, PricingSchedule, ProviderAuth, ProxyError,
    SecretString, StrictBrokerConfig, StrictBrokerHandle, StrictBrokerProxy, StrippedAccessToken,
    SubscriptionConnectProxy, SubscriptionProxyConfig, UpstreamTarget,
};

/// What a single request may reserve at the broker, in its price units (see `PricingSchedule`:
/// one input token is one unit, one output token four).
const REQUEST_UNITS: u64 = 500_000;
/// How long before its end a sign-in is renewed, and the least an attempt starts with.
const RENEW_BEFORE_MS: u64 = 5 * 60 * 1000;

/// How long tunnels of a project may take to end before it is not made sensitive after all.
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// What a million units cost at most, in US dollars. The broker counts tokens, not money; this
/// turns the limit the user approved into units.
fn usd_per_million_units(model: &str) -> f64 {
    if model.contains("opus") { 18.75 } else { 5.0 }
}

fn budget_units(model: &str, budget_usd: f64) -> u64 {
    (budget_usd / usd_per_million_units(model) * 1_000_000.0) as u64
}

type ApiKeyLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Where the logins of this computer's user are. Read at the moment an attempt starts and
/// reduced to a short-lived access token; nothing long-lived goes to an agent.
#[derive(Clone)]
pub struct HostCredentials {
    pub codex_auth: Option<PathBuf>,
    pub claude_credentials: Option<PathBuf>,
    pub antigravity_tokens: Vec<PathBuf>,
    /// Looks up an API key of the host by its variable name.
    pub api_key: ApiKeyLookup,
}

impl HostCredentials {
    pub fn of_user() -> Self {
        let dir = |var: &str, below: &str| {
            std::env::var_os(var)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| wovra_m1::util::user_home_dir().map(|h| h.join(below)))
        };
        Self {
            codex_auth: dir("CODEX_HOME", ".codex").map(|d| d.join("auth.json")),
            claude_credentials: dir("CLAUDE_CONFIG_DIR", ".claude").map(|d| d.join(".credentials.json")),
            antigravity_tokens: [
                dir("ANTIGRAVITY_CONFIG_DIR", ".gemini/antigravity-cli"),
                dir("GEMINI_CONFIG_DIR", ".gemini"),
            ]
            .into_iter()
            .flatten()
            .map(|d| d.join("oauth_creds.json"))
            .collect(),
            api_key: Arc::new(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty())),
        }
    }

    /// Logins below `dir`, and API keys as files in `dir/api-keys`.
    pub fn in_dir(dir: &std::path::Path) -> Self {
        Self {
            codex_auth: Some(dir.join("codex/auth.json")),
            claude_credentials: Some(dir.join("claude/.credentials.json")),
            antigravity_tokens: vec![dir.join("antigravity/oauth_creds.json")],
            api_key: {
                let dir = dir.join("api-keys");
                Arc::new(move |name| {
                    let key = fs::read_to_string(dir.join(name)).ok()?.trim().to_owned();
                    (!key.is_empty()).then_some(key)
                })
            },
        }
    }

    /// The access token an attempt would get if it started `ahead_ms` from now.
    fn subscription_token(
        &self,
        engine: AgentEngineKind,
        ahead_ms: u64,
    ) -> Result<StrippedAccessToken, M1Error> {
        let now = now_wall_ms().saturating_add(ahead_ms);
        let unusable = |why: String| {
            M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE: {} sign-in: {why}", engine.as_str()),
            )
        };
        // The path is not named: it says where credentials are.
        let read = |path: Option<&PathBuf>| {
            path.and_then(|p| fs::read_to_string(p).ok()).ok_or_else(|| {
                unusable("no access token file on this computer (a system keychain is not read)".into())
            })
        };
        let refused = |e: ProxyError| unusable(e.to_string());
        match engine {
            AgentEngineKind::Codex => {
                let raw = read(self.codex_auth.as_ref())?;
                Ok(StrippedAccessToken::from_codex_auth_json(&raw, now).map_err(refused)?.0)
            }
            AgentEngineKind::ClaudeCode => {
                let raw = read(self.claude_credentials.as_ref())?;
                StrippedAccessToken::from_claude_credentials_json(&raw, now).map_err(refused)
            }
            AgentEngineKind::Antigravity => {
                let raw = read(self.antigravity_tokens.iter().find(|p| p.is_file()))?;
                let v: Value =
                    serde_json::from_str(&raw).map_err(|_| unusable("the token file is no JSON".into()))?;
                let token = v.get("access_token").and_then(Value::as_str).unwrap_or_default();
                let expires = v.get("expiry_date").and_then(Value::as_f64).unwrap_or_default() as u64;
                StrippedAccessToken::from_antigravity_token(token, expires, now).map_err(refused)
            }
            other => Err(unusable(format!("{} has no subscription", other.as_str()))),
        }
    }
}

impl HostCredentials {
    /// Whether there is a subscription sign-in in a file here, however old it is.
    fn subscription_login_exists(&self, engine: AgentEngineKind) -> bool {
        let (path, pointer) = match engine {
            AgentEngineKind::Codex => (self.codex_auth.as_ref(), "/tokens/access_token"),
            AgentEngineKind::ClaudeCode => (self.claude_credentials.as_ref(), "/claudeAiOauth/accessToken"),
            AgentEngineKind::Antigravity => {
                (self.antigravity_tokens.iter().find(|p| p.is_file()), "/access_token")
            }
            _ => return false,
        };
        path.and_then(|p| fs::read(p).ok())
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .is_some_and(|v| v.pointer(pointer).and_then(Value::as_str).is_some_and(|t| !t.is_empty()))
    }
}

type Adjust<T> = Arc<dyn Fn(T) -> T + Send + Sync>;

/// Opens the network of attempts. Its tunnels and brokers run on threads of their own.
pub struct EgressManager {
    store: Arc<V2Store>,
    presence: Arc<SessionPresenceLeaseManager>,
    credentials: HostCredentials,
    providers: Option<Arc<ProviderAuthManager>>,
    runtime: Option<tokio::runtime::Runtime>,
    /// One broker per provider, shared by all attempts, each with its own channel token.
    brokers: Mutex<HashMap<&'static str, StrictBrokerHandle>>,
    /// Agents that this test build runs offline.
    offline: Vec<AgentEngineKind>,
    /// Where tests put a stand-in for the outside world.
    proxy_config: Adjust<SubscriptionProxyConfig>,
    upstream: Adjust<UpstreamTarget>,
    /// Runs between opening a tunnel and registering it.
    #[cfg(test)]
    before_register: Arc<dyn Fn() + Send + Sync>,
}

impl EgressManager {
    pub fn new(
        store: Arc<V2Store>,
        presence: Arc<SessionPresenceLeaseManager>,
        credentials: HostCredentials,
    ) -> Result<Self, M1Error> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("wovra-egress")
            .enable_all()
            .build()?;
        Ok(Self {
            store,
            presence,
            credentials,
            providers: None,
            runtime: Some(runtime),
            brokers: Mutex::default(),
            offline: vec![],
            proxy_config: Arc::new(|c| c),
            upstream: Arc::new(|u| u),
            #[cfg(test)]
            before_register: Arc::new(|| {}),
        })
    }

    /// Whom to ask to renew a sign-in.
    pub fn renewed_by(mut self, providers: Arc<ProviderAuthManager>) -> Self {
        self.providers = Some(providers);
        self
    }

    /// Makes this the source of egress for every attempt started with `settings`.
    pub fn install(mut self, settings: &mut AdapterSettings) -> Arc<Self> {
        // Only a build with test fixtures can have these set; such agents have no network.
        for (kind, fixed) in [
            (AgentEngineKind::Codex, &settings.codex_egress),
            (AgentEngineKind::ClaudeCode, &settings.claude_egress),
            (AgentEngineKind::Antigravity, &settings.antigravity_egress),
        ] {
            if fixed.is_some() {
                self.offline.push(kind);
            }
        }
        let this = Arc::new(self);
        let for_attempt = Arc::clone(&this);
        let provider: EgressProvider = Arc::new(move |r| for_attempt.open(r));
        settings.egress_provider = Some(provider);
        this
    }

    /// The way out for one claimed attempt. `None` leaves an offline test agent as it is.
    pub fn open(&self, r: &EgressLaunchRequest) -> Result<Option<EgressLaunchConfig>, M1Error> {
        // Whose attempt this is was noted when it was created. The directory cannot tell: another
        // project with another security level may use it as well.
        let project = match &r.owner {
            Some(owner) => {
                let project = self.store.project_for(&owner.project_id, &r.repo_path)?;
                if project.policy_version != owner.policy_version {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_POLICY_CHANGED: the security level of this project was changed since; start the task again",
                    ));
                }
                Some(project)
            }
            None => None,
        };
        // ACP agents get their egress from their own configuration.
        if r.engine == AgentEngineKind::AcpStdio || self.offline.contains(&r.engine) {
            return Ok(None);
        }
        let Some(project) = project else {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_PROJECT_UNKNOWN: it is not known for which project this task is; start it again",
            ));
        };
        if project.is_strict() { self.strict(r, &project) } else { self.subscription(r, &project) }.map(Some)
    }

    /// Whether a sensitive project can use `engine` at all.
    pub fn check_route(&self, engine: AgentEngineKind) -> Result<(), M1Error> {
        if self.offline.contains(&engine) { Ok(()) } else { strict_route(engine).map(drop) }
    }

    /// Cuts what `project_id` has open with a subscription, and lets nothing new through until
    /// the answer is dropped. See [`SessionPresenceLeaseManager::close_project`].
    pub fn close_project(&self, project_id: &str) -> Result<ProjectClosed<'_>, M1Error> {
        self.presence.close_project(project_id, CLOSE_WITHIN)
    }

    /// Whether agents of `engine` can reach their provider the way `project` prescribes, now
    /// and with `model`. Renews a sign-in that would not last. Refuses with the reason.
    pub fn prepare(
        &self,
        project: &ProjectRecord,
        engine: AgentEngineKind,
        model: &str,
    ) -> Result<(), M1Error> {
        if self.offline.contains(&engine) {
            return Ok(());
        }
        if project.is_strict() {
            let (_, variable, _) = strict_route(engine)?;
            if (self.credentials.api_key)(variable).is_none() {
                return Err(missing_key(variable));
            }
            return PricingSchedule::default_frozen().model_pricing(model).map(drop).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("ERR_STRICT_MODEL_UNPRICED: {e}"))
            });
        }
        self.lasting_token(engine).map(drop)
    }

    /// The access token of `engine`, renewed first if it ends within [`RENEW_BEFORE_MS`]. One that
    /// still ends that soon is refused: it would run out in the middle of the work.
    fn lasting_token(&self, engine: AgentEngineKind) -> Result<StrippedAccessToken, M1Error> {
        let found = self.credentials.subscription_token(engine, RENEW_BEFORE_MS);
        let Err(unusable) = found else { return found };
        // Nothing to renew where there is no sign-in of this kind, e.g. only an API key.
        if !self.credentials.subscription_login_exists(engine) {
            return Err(unusable);
        }
        let renewed = self.providers.as_ref().map(|p| p.renew(engine.as_str()));
        self.credentials.subscription_token(engine, RENEW_BEFORE_MS).map_err(|e| {
            let why = match renewed {
                Some(Err(why)) => format!("; renewing it failed: {}", why.message()),
                _ => String::new(),
            };
            if self.credentials.subscription_token(engine, 0).is_ok() {
                let minutes = RENEW_BEFORE_MS / 60_000;
                return M1Error::new(
                    e.code(),
                    format!(
                        "ERR_LOGIN_EXPIRES_SOON: the {} sign-in ends in less than {minutes} minutes and was \
                         not renewed; sign in again{why}",
                        engine.as_str()
                    ),
                );
            }
            M1Error::new(e.code(), format!("{}{why}", e.message()))
        })
    }

    fn runtime(&self) -> Result<&tokio::runtime::Runtime, M1Error> {
        self.runtime.as_ref().ok_or_else(|| M1Error::new(ErrorCode::Internal, "egress is shut down"))
    }

    fn subscription(
        &self,
        r: &EgressLaunchRequest,
        project: &ProjectRecord,
    ) -> Result<EgressLaunchConfig, M1Error> {
        let gate = self.presence.mint_smooth_gate(
            &project.project_id,
            &r.attempt.task_id,
            "local-user",
            project.sensitivity,
        )?;
        let token = self.lasting_token(r.engine)?;
        let denied = |e: ProxyError| M1Error::new(ErrorCode::PolicyDenied, e.to_string());
        let clock = self.presence.clock();
        let mut config = SubscriptionProxyConfig::new(gate.clone()).map_err(denied)?;
        config.clock = Arc::clone(&clock);
        let config = (self.proxy_config)(config);
        let handle =
            self.runtime()?.block_on(SubscriptionConnectProxy::start_loopback(config)).map_err(denied)?;
        #[cfg(test)]
        (self.before_register)();
        // From here on the tunnel ends with the user's presence and with the project's policy.
        // Both may have changed since they were looked at above; this looks again.
        self.presence.register_proxy(
            TunnelScope {
                attempt_id: &r.attempt.attempt_id,
                project_id: &project.project_id,
                policy_version: project.policy_version,
            },
            handle.clone(),
            || self.store.policy_version(&project.project_id),
        )?;
        // Private memory of a buddy is never part of what a subscription agent gets.
        let private_memory = Arc::new(AtomicBool::new(false));
        let grant = VerifiedSubscriptionGrant::mint(
            Arc::new(RwLock::new(gate)),
            clock,
            &r.attempt,
            &token,
            now_wall_ms(),
            private_memory,
        );
        match grant {
            Ok(grant) => Ok(EgressLaunchConfig::scoped_subscription_with_handle(handle, token, grant)),
            Err(e) => {
                handle.shutdown();
                Err(e)
            }
        }
    }

    fn strict(
        &self,
        r: &EgressLaunchRequest,
        project: &ProjectRecord,
    ) -> Result<EgressLaunchConfig, M1Error> {
        let denied = |why: String| M1Error::new(ErrorCode::PolicyDenied, why);
        let Some(model) = r.model.clone() else {
            return Err(denied("ERR_STRICT_MODEL_REQUIRED: choose a model for this project first".into()));
        };
        let (provider, variable, host) = strict_route(r.engine)?;
        // First the credential, so that an approval is not spent on a channel that cannot open.
        let broker = self.broker(provider, variable, host)?;
        let refused = |e: ProxyError| denied(format!("ERR_STRICT_BROKER: {e}"));
        let approval = self.store.use_approval(
            &project.project_id,
            &r.graph_id,
            r.engine.as_str(),
            &model,
            &r.attempt.attempt_id,
            r.owner.as_ref().and_then(|o| o.team_id.as_deref()),
        )?;
        let units = budget_units(&model, approval.budget_usd);
        let version = PricingSchedule::default_frozen().pricing_version;
        let channel = broker
            .register_attempt(AttemptRegistration {
                attempt_id: r.attempt.attempt_id.clone(),
                workspace_id: project.project_id.clone(),
                provider_id: provider.to_owned(),
                fence: r.attempt.fence,
                policy_generation: broker.current_policy_generation(),
                allowed_models: BTreeSet::from([model]),
                sub_allowance: BudgetSubAllowance::new(units, REQUEST_UNITS.min(units), version)
                    .map_err(refused)?,
            })
            .map_err(refused)?;
        Ok(EgressLaunchConfig::brokered_strict_with_handle(broker, channel))
    }

    fn broker(
        &self,
        provider: &'static str,
        variable: &str,
        host: &str,
    ) -> Result<StrictBrokerHandle, M1Error> {
        let mut brokers = self.brokers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(b) = brokers.get(provider) {
            return Ok(b.clone());
        }
        let key = (self.credentials.api_key)(variable).ok_or_else(|| missing_key(variable))?;
        let key = SecretString::new(key);
        let mut vault = CredentialVault::new();
        vault.insert(
            provider,
            if provider == "anthropic" {
                ProviderAuth::AnthropicApiKey(key)
            } else {
                ProviderAuth::Bearer(key)
            },
        );
        let upstream = (self.upstream)(UpstreamTarget::HttpsPinned {
            host: host.to_owned(),
            port: 443,
            tls_config: tls_config()?,
        });
        let handle = self
            .runtime()?
            .block_on(StrictBrokerProxy::start_loopback(StrictBrokerConfig::new(vault, upstream)))
            .map_err(|e| M1Error::new(ErrorCode::PolicyDenied, format!("ERR_STRICT_BROKER: {e}")))?;
        brokers.insert(provider, handle.clone());
        Ok(handle)
    }
}

/// Provider, variable of its API key and API host of an engine at the broker.
fn strict_route(engine: AgentEngineKind) -> Result<(&'static str, &'static str, &'static str), M1Error> {
    match engine {
        AgentEngineKind::Codex => Ok(("openai", "OPENAI_API_KEY", "api.openai.com")),
        AgentEngineKind::ClaudeCode => Ok(("anthropic", "ANTHROPIC_API_KEY", "api.anthropic.com")),
        other => Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "ERR_STRICT_UNSUPPORTED: {} has no brokered API route; use another engine for this project",
                other.as_str()
            ),
        )),
    }
}

fn missing_key(variable: &str) -> M1Error {
    M1Error::new(
        ErrorCode::PolicyDenied,
        format!(
            "ERR_STRICT_CREDENTIAL_MISSING: this project may not use a subscription and {variable} \
             is not set for wovrad"
        ),
    )
}

impl Drop for EgressManager {
    fn drop(&mut self) {
        for b in self.brokers.lock().unwrap_or_else(|e| e.into_inner()).values() {
            b.shutdown();
        }
        // The last reference may go away inside async code, where waiting is not allowed.
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

/// TLS towards the official API hosts, trusting what the operating system trusts.
pub(crate) fn tls_config() -> Result<Arc<rustls::ClientConfig>, M1Error> {
    let mut roots = rustls::RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(found.certs);
    if roots.is_empty() {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_STRICT_BROKER: this computer has no trusted root certificates",
        ));
    }
    let config = rustls::ClientConfig::builder_with_provider(wovra_net::pki::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{
        EventBus,
        presence::PresenceReport,
        v2_store::{ApprovalDecision, ApprovalRequest, NewProjectInput, UpdateProjectInput},
    };
    use std::{
        io::{Read, Write},
        net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
        path::Path,
        time::Duration,
    };
    use wovra_m1::util::canonical_path;
    use wovra_m1::{AttemptIdentity, EgressProfile, GraphOwner};
    use wovra_proxy::{BrokerEndpoint, DnsResolver, TunnelDialer, TunnelStream, WorkspaceSensitivity};

    type Fut<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    /// Every allowed name is "found" at a public address and connected to a local echo server.
    struct Outside(SocketAddr);
    impl DnsResolver for Outside {
        fn resolve<'a>(&'a self, _: &'a str, _: u16) -> Fut<'a, wovra_proxy::Result<Vec<IpAddr>>> {
            Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47))]) })
        }
    }
    impl TunnelDialer for Outside {
        fn dial<'a>(&'a self, _: SocketAddr) -> Fut<'a, std::io::Result<Box<dyn TunnelStream>>> {
            Box::pin(async {
                Ok(Box::new(tokio::net::TcpStream::connect(self.0).await?) as Box<dyn TunnelStream>)
            })
        }
    }

    fn echo_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let (mut r, mut w) = (s.try_clone().unwrap(), s);
                    let _ = std::io::copy(&mut r, &mut w);
                });
            }
        });
        at
    }

    struct World {
        _tmp: tempfile::TempDir,
        store: Arc<V2Store>,
        presence: Arc<SessionPresenceLeaseManager>,
        egress: EgressManager,
        repo: PathBuf,
    }

    fn world(keys: &'static [&'static str]) -> World {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let store = Arc::new(V2Store::open(&tmp.path().join("db"), Some(&repo)).unwrap());
        let presence = Arc::new(SessionPresenceLeaseManager::new(Arc::new(EventBus::new())));
        let auth = tmp.path().join("auth.json");
        let expires = now_wall_ms() + 3_600_000;
        fs::write(
            &auth,
            format!(
                r#"{{"tokens":{{"access_token":"at-1","refresh_token":"rt-1","expires_at_ms":{expires}}}}}"#
            ),
        )
        .unwrap();
        let credentials = HostCredentials {
            codex_auth: Some(auth),
            claude_credentials: None,
            antigravity_tokens: vec![],
            api_key: Arc::new(move |name| keys.contains(&name).then(|| "sk-live-0123456789".into())),
        };
        let mut egress = EgressManager::new(Arc::clone(&store), Arc::clone(&presence), credentials).unwrap();
        let echo = echo_server();
        egress.proxy_config = Arc::new(move |mut c| {
            (c.resolver, c.dialer) = (Arc::new(Outside(echo)), Arc::new(Outside(echo)));
            c
        });
        let repo = canonical_path(repo).unwrap();
        World { _tmp: tmp, store, presence, egress, repo }
    }

    fn request(repo: &Path, engine: AgentEngineKind, attempt: &str) -> EgressLaunchRequest {
        EgressLaunchRequest {
            attempt: AttemptIdentity { task_id: "worker-1".into(), attempt_id: attempt.into(), fence: 3 },
            engine,
            graph_id: "g".into(),
            owner: Some(GraphOwner { project_id: "proj-default".into(), policy_version: 1, team_id: None }),
            repo_path: repo.to_owned(),
            model: Some(
                if engine == AgentEngineKind::Codex { "gpt-5.4" } else { "claude-sonnet-4-5" }.into(),
            ),
        }
    }

    /// The same for a project as it is now.
    fn request_of(p: &ProjectRecord, engine: AgentEngineKind, attempt: &str) -> EgressLaunchRequest {
        EgressLaunchRequest {
            owner: Some(GraphOwner {
                project_id: p.project_id.clone(),
                policy_version: p.policy_version,
                team_id: None,
            }),
            ..request(Path::new(&p.repo_path), engine, attempt)
        }
    }

    fn present(w: &World) {
        let all = PresenceReport {
            online: Some(true),
            screen_locked: Some(false),
            window_focused: Some(true),
            renew: true,
        };
        assert!(w.presence.update(1, all).active);
    }

    /// Opens a tunnel through the attempt's proxy and proves that bytes go both ways.
    fn tunnel(e: &EgressLaunchConfig) -> Option<TcpStream> {
        let EgressLaunchConfig::ScopedEgressSubscription { connect_proxy_endpoint, .. } = e else {
            panic!("expected a subscription, got {e:?}");
        };
        let BrokerEndpoint::Loopback(at) = connect_proxy_endpoint else { panic!("loopback expected") };
        let mut s = TcpStream::connect(at).ok()?;
        // Fails on macOS if the other side is gone already.
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        s.write_all(b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n").ok()?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            s.read_exact(&mut b).ok()?;
            head.push(b[0]);
        }
        if !head.starts_with(b"HTTP/1.1 200") {
            return None;
        }
        s.write_all(b"ping").unwrap();
        let mut back = [0; 4];
        s.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"ping");
        Some(s)
    }

    fn is_cut(s: &mut TcpStream) -> bool {
        let mut b = [0; 1];
        // Asked once: a reset is reported only the first time.
        match s.read(&mut b) {
            Ok(n) => n == 0,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }

    fn denied(r: Result<Option<EgressLaunchConfig>, M1Error>, code: &str) {
        let e = r.expect_err(code);
        assert_eq!(e.code(), ErrorCode::PolicyDenied);
        assert!(e.message().contains(code), "{e}");
    }

    #[test]
    fn losing_the_users_presence_cuts_running_tunnels_and_refuses_new_attempts() {
        type End = fn(&SessionPresenceLeaseManager);
        let ends: [(&str, End); 3] = [
            ("lock", |p| {
                p.update(1, PresenceReport { screen_locked: Some(true), ..Default::default() });
            }),
            ("offline", |p| {
                p.update(1, PresenceReport { online: Some(false), ..Default::default() });
            }),
            ("desktop gone", |p| p.connection_closed(1)),
        ];
        for (name, end) in ends {
            let w = world(&[]);
            let r = request(&w.repo, AgentEngineKind::Codex, "a1");
            denied(w.egress.open(&r), "ERR_PRESENCE_REQUIRED");
            present(&w);
            let e = w.egress.open(&r).unwrap().unwrap();
            e.validate_for_launch_bound(Some(&r.attempt), Some("gpt-5.4"), false, now_wall_ms()).unwrap();
            assert!(!format!("{e:?}").contains("at-1"));
            let mut running = tunnel(&e).expect(name);
            assert_eq!(w.presence.registered(), 1);

            end(&w.presence);
            assert!(is_cut(&mut running), "{name}");
            assert!(tunnel(&e).is_none(), "{name}: no new tunnel");
            assert_eq!(w.presence.registered(), 0);
            denied(w.egress.open(&r), "ERR_PRESENCE_REQUIRED");
            // The user coming back allows new attempts, but does not revive the old tunnel.
            present(&w);
            assert!(tunnel(&e).is_none(), "{name}");
            assert!(
                tunnel(&w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a2")).unwrap().unwrap())
                    .is_some()
            );
        }
    }

    #[test]
    fn a_tunnel_ends_with_its_lease_and_with_its_attempt() {
        let w = world(&[]);
        present(&w);
        let e = w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a1")).unwrap().unwrap();
        let mut running = tunnel(&e).unwrap();
        e.invoke_cutoff().unwrap();
        assert!(is_cut(&mut running) && tunnel(&e).is_none());
        // Registered handles of ended attempts do not pile up.
        for i in 0..5 {
            let e =
                w.egress.open(&request(&w.repo, AgentEngineKind::Codex, &format!("b{i}"))).unwrap().unwrap();
            e.invoke_cutoff().unwrap();
        }
        assert!(w.presence.registered() <= 1);
    }

    #[test]
    fn a_sensitive_or_unknown_project_gets_the_broker_or_nothing() {
        let w = world(&[]);
        present(&w);
        let secret = w._tmp.path().join("secret");
        fs::create_dir(&secret).unwrap();
        let p = w
            .store
            .add_project(NewProjectInput {
                name: None,
                repo_path: secret.clone(),
                sensitivity: WorkspaceSensitivity::HighSensitivity,
                subscription_mode: None,
                default_harness: None,
                default_model: None,
                default_effort: None,
            })
            .unwrap();
        // The user is present and signed in, and still the subscription is out of the question.
        denied(w.egress.open(&request_of(&p, AgentEngineKind::Codex, "a1")), "ERR_STRICT_CREDENTIAL_MISSING");
        let nobodys = EgressLaunchRequest { owner: None, ..request(&w.repo, AgentEngineKind::Codex, "a1") };
        denied(w.egress.open(&nobodys), "ERR_PROJECT_UNKNOWN");
        denied(w.egress.open(&request_of(&p, AgentEngineKind::Antigravity, "a1")), "ERR_STRICT_UNSUPPORTED");
        assert_eq!(w.presence.registered(), 0);
    }

    #[test]
    fn a_directory_that_two_projects_share_opens_nothing_and_each_keeps_its_own_policy() {
        let w = world(&["OPENAI_API_KEY"]);
        present(&w);
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .current_dir(&w.repo)
                .status()
                .unwrap();
            assert!(ok.success());
        };
        let tree = canonical_path(w._tmp.path()).unwrap().join("tree");
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "one"]);
        git(&["worktree", "add", "-q", "-b", "side", tree.to_str().unwrap()]);
        let secret = w
            .store
            .add_project(NewProjectInput {
                name: None,
                repo_path: tree.clone(),
                sensitivity: WorkspaceSensitivity::HighSensitivity,
                subscription_mode: None,
                default_harness: None,
                default_model: None,
                default_effort: None,
            })
            .unwrap();
        // One repository, two worktrees, two projects: nobody gets what is the other one's.
        let (standard, strict) = (project(&w), secret.clone());
        let at = |p: &ProjectRecord, dir: &Path| EgressLaunchRequest {
            repo_path: dir.to_owned(),
            ..request_of(p, AgentEngineKind::Codex, "a1")
        };
        let e = w.egress.open(&at(&standard, &w.repo)).unwrap().unwrap();
        assert_eq!(e.profile(), EgressProfile::ScopedEgressSubscription);
        denied(w.egress.open(&at(&strict, &tree)), "ERR_STRICT_APPROVAL_REQUIRED");
        denied(w.egress.open(&at(&standard, &tree)), "ERR_PROJECT_MISMATCH");
        denied(w.egress.open(&at(&strict, &w.repo)), "ERR_PROJECT_MISMATCH");

        // Now a conversation of the standard project works in the directory of the sensitive one.
        let moved = crate::v2_store::UpdateSessionInput {
            worktree_path: crate::v2_store::PatchField::Value(tree.display().to_string()),
            ..Default::default()
        };
        w.store.update_session("main", moved).unwrap();
        for p in [&standard, &strict] {
            denied(w.egress.open(&at(p, &tree)), "ERR_PROJECT_AMBIGUOUS");
        }
        assert!(w.store.project_at(&tree).is_err());
        // Its own directory is still its own.
        assert!(w.egress.open(&at(&standard, &w.repo)).unwrap().is_some());
    }

    /// What earlier versions stored on Windows and what this one does may name the same directory.
    #[test]
    fn a_directory_stored_in_two_spellings_is_nobodys() {
        let (old, now) = (r"\\?\C:\foo", r"C:\foo");
        for order in [[old, now], [now, old]] {
            for strict in [old, now] {
                let w = world(&[]);
                for path in order {
                    let sensitivity = if path == strict { "high_sensitivity" } else { "standard" };
                    let sql = "INSERT INTO v2_projects
                                 (project_id, name, repo_path, sensitivity, created_at_ms, updated_at_ms)
                               VALUES (?1, ?1, ?1, ?2, 1, 1)";
                    w.store.db().execute(sql, [path, sensitivity]).unwrap();
                }
                for _ in 0..2 {
                    for (p, path) in [(old, old), (old, now), (now, old), (now, now)] {
                        let project = w.store.get_project(p).unwrap();
                        let r = EgressLaunchRequest {
                            repo_path: path.into(),
                            ..request_of(&project, AgentEngineKind::Codex, "a1")
                        };
                        denied(w.egress.open(&r), "ERR_PROJECT_AMBIGUOUS");
                        let e = w.store.project_at(Path::new(path)).unwrap_err();
                        assert!(e.message().contains("ERR_PROJECT_AMBIGUOUS"), "{e}");
                        assert!(w.store.check_one_project(Path::new(path)).is_err());
                    }
                    // Neither has become the other by a restart.
                    drop(V2Store::open(&w._tmp.path().join("db"), None).unwrap());
                }
                // Once the user has put one away, the other one is alone.
                w.store.remove_project(now).unwrap();
                assert_eq!(w.store.project_at(Path::new(now)).unwrap().unwrap().project_id, old);
            }
        }
    }

    /// Makes the project of `w` sensitive the way `v2.project.update` does.
    fn make_sensitive(w: &World) {
        let _closed = w.egress.close_project("proj-default").unwrap();
        set_sensitivity(w, WorkspaceSensitivity::HighSensitivity);
    }

    fn set_sensitivity(w: &World, to: WorkspaceSensitivity) {
        let change = UpdateProjectInput { sensitivity: Some(to), ..UpdateProjectInput::default() };
        w.store.update_project("proj-default", change).unwrap();
    }

    fn ask(w: &World, r: &EgressLaunchRequest) -> ApprovalDecision {
        let a = w
            .store
            .request_approval(&ApprovalRequest {
                project_id: "proj-default",
                graph_id: &r.graph_id,
                title: "t",
                body: "t",
                work_dir: "",
                allowed_paths: &[],
                harness: r.engine.as_str(),
                model: r.model.as_deref().unwrap(),
                effort: None,
                budget_usd: 2.0,
            })
            .unwrap();
        ApprovalDecision {
            approval_id: a.approval_id,
            approve: true,
            policy_version: a.policy_version,
            model: a.model,
            budget_usd: a.budget_usd,
        }
    }

    #[test]
    fn a_strict_channel_opens_once_per_approval_and_only_for_what_was_approved() {
        let mut w = world(&["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]);
        w.egress.upstream = Arc::new(|_| UpstreamTarget::HttpLocalTestOnly {
            addr: "127.0.0.1:9".parse().unwrap(),
            host_header: "api.openai.com".into(),
        });
        make_sensitive(&w);
        // Nobody needs to be present: no subscription is involved.
        for engine in [AgentEngineKind::Codex, AgentEngineKind::ClaudeCode] {
            let mut r = request_of(&project(&w), engine, &format!("s-{}", engine.as_str()));
            r.graph_id = format!("g-{}", engine.as_str());
            denied(w.egress.open(&r), "ERR_STRICT_APPROVAL_REQUIRED");
            let yes = ask(&w, &r);
            denied(w.egress.open(&r), "ERR_STRICT_APPROVAL_REQUIRED");
            w.store.decide_approval(&yes).unwrap();
            // Approved for one model, asked for another one.
            let other = EgressLaunchRequest { model: Some("gpt-4.1".into()), ..r.clone() };
            denied(w.egress.open(&other), "ERR_STRICT_APPROVAL_REQUIRED");
            let e = w.egress.open(&r).unwrap().unwrap();
            assert_eq!(e.profile(), EgressProfile::BrokeredStrict);
            let EgressLaunchConfig::BrokeredStrict { ephemeral_channel_token, .. } = &e else { panic!() };
            let units = ephemeral_channel_token.sub_allowance.total_units;
            assert_eq!(units, 400_000, "two dollars");
            e.validate_for_launch_bound(Some(&r.attempt), r.model.as_deref(), true, now_wall_ms()).unwrap();
            assert!(!format!("{e:?}").contains("sk-live"));
            assert!(
                e.validate_for_launch_bound(Some(&r.attempt), Some("other"), false, now_wall_ms()).is_err()
            );
            let mut again = r.clone();
            again.attempt.attempt_id.push_str("-again");
            denied(w.egress.open(&again), "ERR_STRICT_APPROVAL_REQUIRED");
        }
        assert_eq!(w.presence.registered(), 0);
    }

    #[test]
    fn an_approval_ends_with_the_policy_it_was_given_under() {
        let w = world(&["OPENAI_API_KEY"]);
        make_sensitive(&w);
        let r = request_of(&project(&w), AgentEngineKind::Codex, "a1");
        let yes = ask(&w, &r);
        w.store.decide_approval(&yes).unwrap();
        // Renaming or sorting projects is no change of policy.
        let rename = UpdateProjectInput { name: Some("n".into()), sort_order: Some(4), ..Default::default() };
        w.store.update_project("proj-default", rename).unwrap();
        assert_eq!(w.store.approval_of_graph("g").unwrap().unwrap().state, "approved");
        set_sensitivity(&w, WorkspaceSensitivity::Standard);
        set_sensitivity(&w, WorkspaceSensitivity::HighSensitivity);
        // Standard keeps the strict mode until it is changed; either way this is another policy.
        assert_eq!(w.store.approval_of_graph("g").unwrap().unwrap().state, "invalidated");
        denied(w.egress.open(&r), "ERR_POLICY_CHANGED");
        let r = request_of(&project(&w), AgentEngineKind::Codex, "a1");
        denied(w.egress.open(&r), "ERR_STRICT_APPROVAL_REQUIRED");
        assert!(w.store.decide_approval(&yes).unwrap_err().message().contains("ERR_APPROVAL_OUTDATED"));
    }

    #[test]
    fn becoming_sensitive_ends_running_subscription_tunnels_first() {
        let w = world(&[]);
        present(&w);
        let r = request(&w.repo, AgentEngineKind::Codex, "a1");
        let e = w.egress.open(&r).unwrap().unwrap();
        let (mut one, mut two) = (tunnel(&e).unwrap(), tunnel(&e).unwrap());
        // A connection that has not said yet where it wants to go counts as well.
        let EgressLaunchConfig::ScopedEgressSubscription { connect_proxy_endpoint, .. } = &e else {
            panic!()
        };
        let BrokerEndpoint::Loopback(at) = connect_proxy_endpoint else { panic!() };
        let mut silent = TcpStream::connect(at).unwrap();
        silent.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let closed = w.egress.close_project("proj-default").unwrap();
        // All of it is over before the project is called sensitive.
        assert!(is_cut(&mut one) && is_cut(&mut two) && is_cut(&mut silent) && tunnel(&e).is_none());
        // And nothing new starts while that is being stored.
        denied(w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a2")), "ERR_POLICY_CHANGED");
        set_sensitivity(&w, WorkspaceSensitivity::HighSensitivity);
        drop(closed);
        denied(w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a3")), "ERR_POLICY_CHANGED");
        denied(
            w.egress.open(&request_of(&project(&w), AgentEngineKind::Codex, "a3")),
            "ERR_STRICT_CREDENTIAL_MISSING",
        );
        // The user coming back does not revive anything either.
        present(&w);
        assert!(tunnel(&e).is_none());
        assert_eq!(w.presence.registered(), 0);
    }

    #[test]
    fn a_tunnel_that_was_being_opened_when_the_project_became_sensitive_is_refused() {
        let mut w = world(&[]);
        present(&w);
        let (store, presence) = (Arc::clone(&w.store), Arc::clone(&w.presence));
        // The attempt has read "standard", has its gate, token and listener. Now it changes.
        w.egress.before_register = Arc::new(move || {
            let _closed = presence.close_project("proj-default", Duration::from_secs(5)).unwrap();
            let change = UpdateProjectInput {
                sensitivity: Some(WorkspaceSensitivity::HighSensitivity),
                ..UpdateProjectInput::default()
            };
            store.update_project("proj-default", change).unwrap();
        });
        denied(w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a1")), "ERR_POLICY_CHANGED");
        assert_eq!(w.presence.registered(), 0);
        // Everything that was opened for it has ended, too.
        w.presence.close_project("proj-default", Duration::from_secs(5)).unwrap();
    }

    fn project(w: &World) -> ProjectRecord {
        w.store.get_project("proj-default").unwrap()
    }

    fn refused(r: Result<(), M1Error>, code: &str) {
        let e = r.expect_err(code);
        assert!(e.message().contains(code), "{code}: {e}");
    }

    #[test]
    fn whether_an_engine_can_be_used_is_known_before_it_is_chosen() {
        let w = world(&["OPENAI_API_KEY"]);
        let p = project(&w);
        w.egress.prepare(&p, AgentEngineKind::Codex, "gpt-5.4").unwrap();
        // Signed in according to its program, but the token is only in the system's keychain.
        refused(
            w.egress.prepare(&p, AgentEngineKind::ClaudeCode, "claude-sonnet-4-5"),
            "ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE",
        );
        // An API key alone is no subscription.
        let auth = w._tmp.path().join("auth.json");
        fs::write(&auth, r#"{"OPENAI_API_KEY":"sk-0123456789"}"#).unwrap();
        refused(
            w.egress.prepare(&p, AgentEngineKind::Codex, "gpt-5.4"),
            "ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE",
        );

        make_sensitive(&w);
        let p = project(&w);
        w.egress.prepare(&p, AgentEngineKind::Codex, "gpt-5.4").unwrap();
        refused(w.egress.prepare(&p, AgentEngineKind::Codex, "gpt-0"), "ERR_STRICT_MODEL_UNPRICED");
        refused(
            w.egress.prepare(&p, AgentEngineKind::ClaudeCode, "claude-sonnet-4-5"),
            "ERR_STRICT_CREDENTIAL_MISSING",
        );
        refused(
            w.egress.prepare(&p, AgentEngineKind::Antigravity, "gemini-4-neon-high"),
            "ERR_STRICT_UNSUPPORTED",
        );
    }

    /// A Codex that renews its sign-in when asked over its app server, if `how` says so.
    fn renewing(w: &mut World, how: &str) {
        use std::os::unix::fs::PermissionsExt;
        let dir = canonical_path(w._tmp.path()).unwrap();
        let bin = dir.join("codex");
        let script = format!(
            r#"#!/bin/sh
case "$1" in
  login) echo "Logged in using ChatGPT"; exit 0 ;;
  app-server)
    while read -r line; do
      case "$line" in
        *'"account/read"'*'"refreshToken":true'*) echo x >>'{0}/asked'; {how}; echo '{{"id":2,"result":{{}}}}' ;;
      esac
    done ;;
esac
"#,
            dir.display()
        );
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        w.egress.providers = Some(Arc::new(ProviderAuthManager::with_programs(
            Arc::new(EventBus::new()),
            vec![("codex", bin)],
            w.egress.credentials.clone(),
        )));
    }

    fn token_json(token: &str, expires_in_ms: u64) -> String {
        let at = now_wall_ms() + expires_in_ms;
        format!(r#"{{"tokens":{{"access_token":"{token}","refresh_token":"rt","expires_at_ms":{at}}}}}"#)
    }

    #[test]
    fn a_sign_in_that_is_about_to_end_is_renewed_once_by_its_own_program() {
        let mut w = world(&[]);
        let dir = canonical_path(w._tmp.path()).unwrap();
        fs::write(dir.join("next.json"), token_json("at-2", 3_600_000)).unwrap();
        fs::write(dir.join("auth.json"), token_json("at-1", 60_000)).unwrap();
        renewing(&mut w, &format!("cp '{0}/next.json' '{0}/auth.json'", dir.display()));
        let p = project(&w);
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| w.egress.prepare(&p, AgentEngineKind::Codex, "gpt-5.4").unwrap());
            }
        });
        let token = w.egress.lasting_token(AgentEngineKind::Codex).unwrap();
        assert_eq!(token.env_pair().1, "at-2");
        assert_eq!(fs::read_to_string(dir.join("asked")).unwrap().lines().count(), 1);
    }

    #[test]
    fn a_sign_in_that_cannot_be_renewed_is_refused_with_the_reason() {
        let mut w = world(&[]);
        let dir = canonical_path(w._tmp.path()).unwrap();
        renewing(&mut w, "true");
        // Ends in a minute, or just before the least it has to last: nothing starts with it.
        present(&w);
        for left in [60_000, RENEW_BEFORE_MS - 2_000] {
            fs::write(dir.join("auth.json"), token_json("at-1", left)).unwrap();
            let e = w.egress.prepare(&project(&w), AgentEngineKind::Codex, "gpt-5.4").unwrap_err();
            assert!(e.message().contains("ERR_LOGIN_EXPIRES_SOON") && !e.message().contains("at-1"), "{e}");
            denied(w.egress.open(&request(&w.repo, AgentEngineKind::Codex, "a1")), "ERR_LOGIN_EXPIRES_SOON");
        }
        fs::write(dir.join("auth.json"), token_json("at-1", RENEW_BEFORE_MS + 60_000)).unwrap();
        w.egress.prepare(&project(&w), AgentEngineKind::Codex, "gpt-5.4").unwrap();
        fs::write(dir.join("auth.json"), r#"{"tokens":{"access_token":"at-0","expires_at_ms":5}}"#).unwrap();
        let e = w.egress.prepare(&project(&w), AgentEngineKind::Codex, "gpt-5.4").unwrap_err();
        assert!(e.message().contains("ERR_LOGIN_EXPIRED") && !e.message().contains("at-0"), "{e}");
    }
}
