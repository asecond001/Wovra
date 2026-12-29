//! Orthogonal `Harness × Model × Effort` catalog discovery and strict alias resolution.
//!
//! Invariant: Alias resolution NEVER silently falls back to a different model or harness when
//! the target provider is uninstalled or unauthenticated — it returns explicit unavailability
//! metadata so Lead/UI can prompt the user cleanly.
//!
//! [`ModelCatalogService::check_target`] is the one place that decides whether an engine, model
//! and effort can be used. Switching, creating sessions, aliases and running turns all ask it.

use crate::{
    cli,
    egress::EgressManager,
    provider_auth::{ProviderAuthManager, ProviderStatus},
    v2_store::{ModelAliasRecord, ProjectRecord, V2Store},
};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use wovra_m1::{AgentEngineKind, ErrorCode, M1Error, now_wall_ms};

/// For this long an answer of a provider's program counts as current.
const LIVE_FOR: Duration = Duration::from_secs(10 * 60);
/// A list Codex left on disk longer ago than this says little about the account.
const LIST_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;

/// How sure it is that the signed-in account may use a model.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelVerification {
    /// The provider's program listed it for this account just now.
    Live,
    /// From a list the provider made for this account earlier.
    Cached,
    /// No list says anything about it. It is requested as it is, and may be refused.
    Unverified,
    /// Cannot be used now.
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelDescriptor {
    pub harness: String,
    pub model_id: String,
    pub display_name: String,
    pub supports_thinking: bool,
    pub effort_levels: Vec<String>,
    pub default_effort: Option<String>,
    pub context_window: Option<u64>,
    pub supports_vision: bool,
    pub supports_steer: bool,
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub verification: ModelVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HarnessDescriptor {
    pub id: String,
    pub display_name: String,
    pub installed: bool,
    pub authenticated: bool,
    pub supports_steer: bool,
    pub supports_streaming: bool,
    pub default_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeCatalog {
    pub harnesses: Vec<HarnessDescriptor>,
    pub models: Vec<ModelDescriptor>,
    pub aliases: Vec<ModelAliasRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliasResolution {
    pub query: String,
    pub matched_alias: Option<String>,
    pub harness: String,
    pub model_id: String,
    pub effort: Option<String>,
    /// It would be requested. Whether the provider accepts it is what `verification` says.
    pub available: bool,
    pub verification: ModelVerification,
    pub unavailable_reason: Option<String>,
    pub required_action: Option<String>,
}

/// What a session is to run with, checked against the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTarget {
    pub harness: String,
    pub model: String,
    pub effort: Option<String>,
}

/// Model IDs with their display names.
type ModelList = Vec<(String, String)>;

pub struct ModelCatalogService {
    /// The models `agy` listed, for the account they were listed for and when.
    cached_agy_models: Mutex<Option<(Option<String>, ModelList, Instant)>>,
}

impl Default for ModelCatalogService {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelCatalogService {
    pub fn new() -> Self {
        Self { cached_agy_models: Mutex::new(None) }
    }

    pub fn build_catalog(
        &self,
        store: &V2Store,
        providers: &ProviderAuthManager,
        force_refresh: bool,
    ) -> Result<RuntimeCatalog, M1Error> {
        let statuses =
            if force_refresh { providers.probe_all(false) } else { providers.cached_or_probe_all() };
        let status_of = |id: &str| statuses.iter().find(|s| s.provider == id);

        let agy_st = status_of("antigravity");
        let codex_st = status_of("codex");
        let claude_st = status_of("claude");

        let agy_live = self.discover_agy_models(agy_st, force_refresh);

        let mut harnesses = vec![
            HarnessDescriptor {
                id: "antigravity".into(),
                display_name: "Antigravity".into(),
                installed: agy_st.is_some_and(|s| s.installed),
                authenticated: agy_st.is_some_and(|s| s.authenticated),
                supports_steer: false,
                supports_streaming: true,
                default_model: Some("gemini-4-neon-high".into()),
            },
            HarnessDescriptor {
                id: "codex".into(),
                display_name: "Codex".into(),
                installed: codex_st.is_some_and(|s| s.installed),
                authenticated: codex_st.is_some_and(|s| s.authenticated),
                supports_steer: false,
                supports_streaming: true,
                default_model: Some("gpt-5.4".into()),
            },
            HarnessDescriptor {
                id: "claude".into(),
                display_name: "Claude Code".into(),
                installed: claude_st.is_some_and(|s| s.installed),
                authenticated: claude_st.is_some_and(|s| s.authenticated),
                supports_steer: false,
                supports_streaming: true,
                default_model: Some("claude-sonnet-4-5".into()),
            },
            HarnessDescriptor {
                id: "acp".into(),
                display_name: "ACP Generic".into(),
                installed: std::env::var_os("WOVRA_ACP_BIN").is_some_and(|v| !v.is_empty()),
                authenticated: false,
                supports_steer: true,
                supports_streaming: true,
                default_model: None,
            },
        ];

        let mut models = Vec::new();
        let (agy_avail, agy_reason) = availability(agy_st);
        let state = |available: bool, known: ModelVerification| {
            if available { known } else { ModelVerification::Unavailable }
        };
        if let Some((live, verification)) = agy_live
            && !live.is_empty()
        {
            for (model_id, display_name) in live {
                let eff = infer_effort_from_id(&model_id);
                models.push(ModelDescriptor {
                    harness: "antigravity".into(),
                    model_id,
                    display_name,
                    supports_thinking: true,
                    effort_levels: vec!["low".into(), "medium".into(), "high".into(), "xhigh".into()],
                    default_effort: eff.or_else(|| Some("high".into())),
                    context_window: Some(1_000_000),
                    supports_vision: true,
                    supports_steer: false,
                    available: agy_avail,
                    unavailable_reason: agy_reason.clone(),
                    verification: state(agy_avail, verification),
                });
            }
        } else {
            // These names are only examples until `agy` confirms them for this account.
            let reason = agy_reason.or_else(|| Some("model_list_unavailable".into()));
            for (id, name, def_eff) in [
                ("gemini-4-neon-high", "Gemini Neon (High)", "high"),
                ("gemini-4-neon-xhigh", "Gemini Neon (XHigh)", "xhigh"),
                ("gemini-helium-high", "Gemini Helium (High)", "high"),
                ("gemini-4-carbon-high", "Gemini Carbon (High)", "high"),
                ("gemini-4-hydrogen-high", "Gemini Hydrogen (High)", "high"),
                ("gemini-pro-orchestrator-neon", "Orchestrator (Neon)", "high"),
            ] {
                models.push(ModelDescriptor {
                    harness: "antigravity".into(),
                    model_id: id.into(),
                    display_name: name.into(),
                    supports_thinking: true,
                    effort_levels: vec!["low".into(), "medium".into(), "high".into(), "xhigh".into()],
                    default_effort: Some(def_eff.into()),
                    context_window: Some(1_000_000),
                    supports_vision: true,
                    supports_steer: false,
                    available: false,
                    unavailable_reason: reason.clone(),
                    verification: ModelVerification::Unavailable,
                });
            }
        }

        let (codex_avail, codex_reason) = availability(codex_st);
        // Codex keeps the list its service gave it, for whoever was signed in then. A list of
        // another account is not used, and one that may be of another account proves nothing.
        // Without one the names below are only known to exist.
        let known = codex_st
            .filter(|s| s.authenticated)
            .and_then(|s| Some((s, providers.codex_models_file()?)))
            .and_then(|(s, file)| Some((s, read_codex_models(&file)?)))
            .map(|(s, list)| (whose_list(store, providers, s, &list), list))
            .filter(|(whose, _)| *whose != ListOwner::Another);
        let fresh = known.as_ref().is_some_and(|(whose, l)| {
            *whose == ListOwner::Proven
                && l.fetched_at_ms.is_some_and(|at| now_wall_ms().saturating_sub(at) <= LIST_MAX_AGE_MS)
        });
        let codex_known = if fresh { ModelVerification::Cached } else { ModelVerification::Unverified };
        let listed = known.map(|(_, l)| l.models).unwrap_or_else(|| {
            [
                ("gpt-6.3-astra", "GPT-6.3-Astra", 400_000),
                ("gpt-5.4", "GPT-5.4", 400_000),
                ("gpt-5.3-codex", "GPT-5.3-Codex", 256_000),
                ("o4-mini", "o4-mini", 200_000),
            ]
            .map(|(id, name, context)| CodexModel {
                id: id.into(),
                name: name.into(),
                context_window: Some(context),
                efforts: ["low", "medium", "high", "xhigh"].map(str::to_owned).into(),
                default_effort: Some("high".into()),
            })
            .into()
        });
        // The usual default, or the first of the account if it does not have that one.
        if let Some(h) = harnesses.iter_mut().find(|h| h.id == "codex")
            && !listed.iter().any(|m| Some(&m.id) == h.default_model.as_ref())
        {
            h.default_model = listed.first().map(|m| m.id.clone());
        }
        for m in listed {
            models.push(ModelDescriptor {
                harness: "codex".into(),
                model_id: m.id,
                display_name: m.name,
                supports_thinking: true,
                effort_levels: m.efforts,
                default_effort: m.default_effort,
                context_window: m.context_window,
                supports_vision: true,
                supports_steer: false,
                available: codex_avail,
                unavailable_reason: codex_reason.clone(),
                verification: state(codex_avail, codex_known),
            });
        }

        let (claude_avail, claude_reason) = availability(claude_st);
        for (id, name, ctx) in [
            ("claude-opus-4-1", "Claude Opus 4.1", 200_000),
            ("claude-sonnet-4-5", "Claude Sonnet 4.5", 200_000),
            ("claude-haiku-4-5", "Claude Haiku 4.5", 200_000),
        ] {
            models.push(ModelDescriptor {
                harness: "claude".into(),
                model_id: id.into(),
                display_name: name.into(),
                supports_thinking: true,
                effort_levels: vec!["low".into(), "medium".into(), "high".into()],
                default_effort: Some("medium".into()),
                context_window: Some(ctx),
                supports_vision: true,
                supports_steer: false,
                available: claude_avail,
                unavailable_reason: claude_reason.clone(),
                // Claude Code cannot tell which models an account has.
                verification: state(claude_avail, ModelVerification::Unverified),
            });
        }

        let aliases = store.list_aliases()?;
        Ok(RuntimeCatalog { harnesses, models, aliases })
    }

    /// Resolves an alias (e.g. `"neon"`, `"astra"`, `"opus"`) or `harness/model` spec with
    /// strict no-silent-fallback availability verification.
    pub fn resolve_alias(
        &self,
        store: &V2Store,
        providers: &ProviderAuthManager,
        query: &str,
    ) -> Result<AliasResolution, M1Error> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "alias query is empty"));
        }

        let (matched_alias, harness, model_id, effort) = if let Some(rec) = store.get_alias(trimmed)? {
            (Some(rec.alias), rec.harness, rec.model_id, rec.effort)
        } else if let Some((h, m)) = trimmed.split_once('/') {
            // Explicit `harness/model_id` form (e.g. `codex/gpt-5.4`).
            let (h, m) = (h.trim().to_ascii_lowercase(), m.trim().to_owned());
            crate::v2_store::validate_harness(&h)?;
            if m.is_empty() {
                return Err(M1Error::new(ErrorCode::InvalidArgument, "model_id after '/' is empty"));
            }
            let effort = infer_effort_from_id(&m);
            (None, h, m, effort)
        } else {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!(
                    "unknown model alias {trimmed:?}; register it in aliases or use '<harness>/<model_id>'"
                ),
            ));
        };
        // An alias is worth no more than the model it stands for.
        let catalog = self.build_catalog(store, providers, false)?;
        let problem = check(&catalog, &harness, Some(&model_id), effort.as_deref(), true).err();
        let verification = catalog
            .models
            .iter()
            .find(|m| m.harness == harness && m.model_id == model_id)
            .filter(|_| problem.is_none())
            .map_or(ModelVerification::Unavailable, |m| m.verification);
        Ok(AliasResolution {
            query: trimmed.to_owned(),
            matched_alias,
            available: problem.is_none(),
            verification,
            required_action: problem.as_ref().and_then(|p| p.action(&harness)),
            unavailable_reason: problem.map(|p| p.to_string()),
            harness,
            model_id,
            effort,
        })
    }

    /// Whether `harness` can run `model` with `effort` now. Refuses with the reason; it never
    /// answers with something else than what was asked for.
    pub fn check_target(
        &self,
        store: &V2Store,
        providers: &ProviderAuthManager,
        harness: &str,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<RuntimeTarget, M1Error> {
        crate::v2_store::validate_harness(harness)?;
        let catalog = self.build_catalog(store, providers, false)?;
        check(&catalog, harness, model, effort, true).map_err(M1Error::from)
    }

    /// Like [`Self::check_target`], and also whether agents of `project` can reach the provider:
    /// with the subscription or with the brokered API key, whichever the project prescribes.
    #[allow(clippy::too_many_arguments)]
    pub fn check_for_project(
        &self,
        store: &V2Store,
        providers: &ProviderAuthManager,
        egress: Option<&EgressManager>,
        project: &ProjectRecord,
        harness: &str,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<(AgentEngineKind, RuntimeTarget), M1Error> {
        let engine = match harness {
            "codex" => AgentEngineKind::Codex,
            "claude" => AgentEngineKind::ClaudeCode,
            "antigravity" => AgentEngineKind::Antigravity,
            other => {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_HARNESS_UNAVAILABLE: {other} cannot be used for conversations"),
                ));
            }
        };
        let strict = project.is_strict();
        let catalog = self.build_catalog(store, providers, false)?;
        // The brokered API does not care who is signed in to the provider's program. So first
        // whether the engine has such a route at all, which no signing in would change.
        if strict && let Some(egress) = egress {
            egress.check_route(engine)?;
        }
        let target = check(&catalog, harness, model, effort, !strict).map_err(M1Error::from)?;
        if let Some(egress) = egress {
            egress.prepare(project, engine, &target.model)?;
        }
        Ok((engine, target))
    }

    fn discover_agy_models(
        &self,
        agy_st: Option<&ProviderStatus>,
        force_refresh: bool,
    ) -> Option<(ModelList, ModelVerification)> {
        let st = agy_st.filter(|s| s.installed && s.authenticated)?;
        let account = st.account_identity();
        let mut cached = self.cached_agy_models.lock().unwrap_or_else(|e| e.into_inner());
        if !force_refresh
            && let Some((of, models, at)) = &*cached
            && *of == account
        {
            let recent = at.elapsed() <= LIVE_FOR;
            let how = if recent { ModelVerification::Live } else { ModelVerification::Cached };
            return Some((models.clone(), how));
        }
        *cached = None;
        let models = run_agy_models(Path::new(st.binary_path.as_deref()?))?;
        *cached = Some((account, models.clone(), Instant::now()));
        Some((models, ModelVerification::Live))
    }
}

/// Whose model list Codex has left on this computer. It is proven to be of the account that is
/// signed in only if it was written while that account was: after it was first seen, and
/// before it was seen again, with nobody else in between. A list that was there already may be
/// anybody's.
fn whose_list(
    store: &V2Store,
    providers: &ProviderAuthManager,
    s: &ProviderStatus,
    list: &CodexModelList,
) -> ListOwner {
    let (Some(account), Some(identity), Some(written)) =
        (s.account_identity(), &list.identity, list.fetched_at_ms)
    else {
        return ListOwner::Unknown;
    };
    match store.model_list_account("codex", identity, written) {
        Ok(Some(of)) if of == account => ListOwner::Proven,
        Ok(Some(_)) => ListOwner::Another,
        Ok(None)
            if providers.signed_in_since("codex", &account).is_some_and(|since| written > since)
                && written <= s.checked_at_ms
                && store.set_model_list_account("codex", identity, written, &account).is_ok() =>
        {
            ListOwner::Proven
        }
        _ => ListOwner::Unknown,
    }
}

/// Why something from the catalog cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Problem {
    NotInstalled(String),
    NotSignedIn(String),
    /// The provider could not be asked.
    Unconfirmed(String, String),
    NoRoute(String),
    NoModel(String),
    Model(String),
    Effort(String, String),
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled(h) => write!(f, "ERR_PROVIDER_NOT_INSTALLED: {h} is not installed"),
            Self::NotSignedIn(h) => write!(f, "ERR_PROVIDER_NOT_AUTHENTICATED: {h} is not signed in"),
            Self::Unconfirmed(m, why) => {
                write!(f, "ERR_MODEL_UNAVAILABLE: {m} cannot be confirmed for this account ({why})")
            }
            Self::NoRoute(h) => write!(f, "ERR_HARNESS_UNAVAILABLE: {h} cannot be used for conversations"),
            Self::NoModel(h) => write!(f, "ERR_MODEL_REQUIRED: choose a model for {h}"),
            Self::Model(m) => write!(f, "ERR_MODEL_NOT_IN_CATALOG: {m} is not in the current catalog"),
            Self::Effort(m, e) => write!(f, "ERR_EFFORT_UNSUPPORTED: {m} does not support effort {e:?}"),
        }
    }
}

impl From<Problem> for M1Error {
    fn from(p: Problem) -> Self {
        let code = match p {
            Problem::Model(_) | Problem::Effort(..) => ErrorCode::InvalidArgument,
            _ => ErrorCode::PolicyDenied,
        };
        M1Error::new(code, p.to_string())
    }
}

impl Problem {
    /// What would help, for the button next to the message.
    fn action(&self, harness: &str) -> Option<String> {
        match self {
            Self::NotInstalled(_) => Some(format!("install_{harness}")),
            Self::NotSignedIn(_) => Some(format!("login_{harness}")),
            Self::Unconfirmed(..) | Self::Model(_) => Some("refresh_catalog".into()),
            _ => None,
        }
    }
}

/// `sign_in`: whether the engine would work with the provider's sign-in, not with an API key.
fn check(
    catalog: &RuntimeCatalog,
    harness: &str,
    model: Option<&str>,
    effort: Option<&str>,
    sign_in: bool,
) -> Result<RuntimeTarget, Problem> {
    let h = catalog
        .harnesses
        .iter()
        .find(|h| h.id == harness && h.id != "acp")
        .ok_or_else(|| Problem::NoRoute(harness.into()))?;
    if !h.installed {
        return Err(Problem::NotInstalled(harness.into()));
    }
    if sign_in && !h.authenticated {
        return Err(Problem::NotSignedIn(harness.into()));
    }
    let model = model.filter(|m| !m.trim().is_empty()).ok_or_else(|| Problem::NoModel(harness.into()))?;
    let m = catalog
        .models
        .iter()
        .find(|m| m.harness == harness && m.model_id == model)
        .ok_or_else(|| Problem::Model(model.into()))?;
    // Without a sign-in nothing is available, which does not matter here then.
    if !m.available && (sign_in || h.authenticated) {
        let why = m.unavailable_reason.clone().unwrap_or_else(|| "unknown".into());
        return Err(Problem::Unconfirmed(model.into(), why));
    }
    if let Some(e) = effort
        && !m.effort_levels.iter().any(|l| l == e)
    {
        return Err(Problem::Effort(model.into(), e.into()));
    }
    Ok(RuntimeTarget { harness: harness.into(), model: model.into(), effort: effort.map(str::to_owned) })
}

struct CodexModel {
    id: String,
    name: String,
    context_window: Option<u64>,
    efforts: Vec<String>,
    default_effort: Option<String>,
}

struct CodexModelList {
    /// Codex's own mark of whom the list is for.
    identity: Option<String>,
    fetched_at_ms: Option<u64>,
    models: Vec<CodexModel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListOwner {
    /// The account that is signed in.
    Proven,
    Another,
    Unknown,
}

/// Milliseconds since 1970 of a UTC time such as `2026-12-29T14:33:47.531Z`.
fn utc_ms(text: &str) -> Option<u64> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let numbers = |s: &str, by: char| s.split(by).map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
    let [y, m, d] = numbers(date, '-')?.try_into().ok()?;
    let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let [h, min, s] = numbers(time, ':')?.try_into().ok()?;
    let ms = format!("{:0<3}", fraction).get(..3)?.parse::<u64>().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Years begin in March here, so that the leap day is their last.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some((((days * 24 + h) * 60 + min) * 60 + s) * 1000 + ms)
}

/// Reads the model list Codex keeps next to its login. `None` if there is none it can offer.
fn read_codex_models(file: &Path) -> Option<CodexModelList> {
    const MAX: u64 = 8 * 1024 * 1024;
    let meta = std::fs::metadata(file).ok()?;
    if meta.len() > MAX {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let known = |e: &str| crate::v2_store::VALID_EFFORTS.contains(&e);
    let models: Vec<_> = v["models"]
        .as_array()?
        .iter()
        .filter(|m| m["visibility"] == "list")
        .filter_map(|m| {
            let id = m["slug"].as_str().filter(|s| !s.is_empty() && s.len() <= 128)?;
            let levels = m["supported_reasoning_levels"].as_array().map(Vec::as_slice).unwrap_or_default();
            Some(CodexModel {
                id: id.into(),
                name: m["display_name"].as_str().unwrap_or(id).into(),
                context_window: m["context_window"].as_u64(),
                efforts: levels
                    .iter()
                    .filter_map(|l| l["effort"].as_str())
                    .filter(|e| known(e))
                    .map(str::to_owned)
                    .collect(),
                default_effort: m["default_reasoning_level"].as_str().filter(|e| known(e)).map(str::to_owned),
            })
        })
        .collect();
    let list = CodexModelList {
        identity: v["identity"].as_str().filter(|i| !i.is_empty()).map(str::to_owned),
        fetched_at_ms: v["fetched_at"].as_str().and_then(utc_ms),
        models,
    };
    (!list.models.is_empty()).then_some(list)
}

fn availability(st: Option<&ProviderStatus>) -> (bool, Option<String>) {
    match st {
        None => (false, Some("provider_unknown".into())),
        Some(s) if !s.installed => (false, Some("provider_not_installed".into())),
        Some(s) if !s.authenticated => (false, Some("provider_not_authenticated".into())),
        Some(_) => (true, None),
    }
}

fn infer_effort_from_id(id: &str) -> Option<String> {
    let lower = id.to_ascii_lowercase();
    for level in ["xhigh", "high", "medium", "low"] {
        if lower.ends_with(&format!("-{level}")) {
            return Some(level.to_owned());
        }
    }
    None
}

fn run_agy_models(binary: &Path) -> Option<ModelList> {
    let out = cli::run(binary, &["models"], Duration::from_secs(10)).ok()?;
    let models = parse_agy_models_output(&out.stdout);
    (out.success() && !models.is_empty()).then_some(models)
}

/// Parses `agy models` stdout while stripping carriage-return spinner prefixes.
pub fn parse_agy_models_output(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        // Spinner lines end with `\r` before the real row; keep only the final segment.
        let clean = line.rsplit('\r').next().unwrap_or(line).trim();
        if clean.is_empty() || clean.starts_with("Fetching") || clean.starts_with("⠋") {
            continue;
        }
        let mut parts = clean.splitn(2, char::is_whitespace);
        let Some(id) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if !id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            continue;
        }
        let display = parts.next().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(id);
        out.push((id.to_owned(), display.to_owned()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_agy_models_with_spinner_carriage_returns() {
        let raw = "\r⠋ Fetching available models...\r⠙ Fetching available models...\rgemini-4-neon-high            Gemini Neon (High)\ngemini-helium-xhigh           Gemini Helium (XHigh)\n";
        let parsed = parse_agy_models_output(raw);
        assert_eq!(
            parsed,
            vec![
                ("gemini-4-neon-high".into(), "Gemini Neon (High)".into()),
                ("gemini-helium-xhigh".into(), "Gemini Helium (XHigh)".into()),
            ]
        );
    }

    #[test]
    fn the_codex_list_of_the_account_is_used_as_it_is() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("models_cache.json");
        assert!(read_codex_models(&file).is_none());
        std::fs::write(&file, "{").unwrap();
        assert!(read_codex_models(&file).is_none());
        let list = serde_json::json!({ "models": [
            { "slug": "gpt-a", "display_name": "GPT A", "visibility": "list", "context_window": 1000,
              "default_reasoning_level": "low",
              "supported_reasoning_levels": [{ "effort": "low" }, { "effort": "max" }, { "effort": "unheard-of" }] },
            { "slug": "internal", "visibility": "hide" },
        ]});
        std::fs::write(&file, list.to_string()).unwrap();
        let list = read_codex_models(&file).unwrap();
        assert!(list.identity.is_none() && list.fetched_at_ms.is_none());
        let models = list.models;
        assert_eq!(models.len(), 1);
        let m = &models[0];
        assert_eq!((m.id.as_str(), m.name.as_str(), m.context_window), ("gpt-a", "GPT A", Some(1000)));
        assert_eq!((m.efforts.join(","), m.default_effort.as_deref()), ("low,max".into(), Some("low")));
    }

    #[test]
    fn times_are_read_as_utc() {
        assert_eq!(utc_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(utc_ms("2024-02-29T12:30:05.123456Z"), Some(1_709_209_805_123));
        assert_eq!(utc_ms("2026-12-29T14:33:47.531431Z"), Some(1_798_554_827_531));
        for bad in ["", "2026-12-29", "2026-13-29T00:00:00Z", "2026-12-29T14:33Z", "x-y-zT1:2:3Z"] {
            assert_eq!(utc_ms(bad), None, "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_model_list_counts_only_for_its_account_and_for_a_day() {
        use crate::{EventBus, egress::HostCredentials};
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = dir.join("codex");
        std::fs::write(&bin, "#!/bin/sh\necho 'Logged in using ChatGPT'\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir_all(dir.join("logins/codex")).unwrap();
        let sign_in = |who: &str| {
            let claims = URL_SAFE_NO_PAD.encode(format!(r#"{{"email":"{who}"}}"#));
            let auth = serde_json::json!({ "tokens": { "id_token": format!("h.{claims}.s") } });
            std::fs::write(dir.join("logins/codex/auth.json"), auth.to_string()).unwrap();
        };
        let list = |identity: &str, at: &str| {
            let v = serde_json::json!({ "identity": identity, "fetched_at": at, "models": [
                { "slug": "gpt-listed", "display_name": "L", "visibility": "list",
                  "supported_reasoning_levels": [{ "effort": "low" }] }]});
            std::fs::write(dir.join("logins/codex/models_cache.json"), v.to_string()).unwrap();
        };
        let store = V2Store::open(&dir.join("db"), None).unwrap();
        let providers = ProviderAuthManager::with_programs(
            Arc::new(EventBus::new()),
            vec![("codex", bin.clone())],
            HostCredentials::in_dir(&dir.join("logins")),
        );
        let service = ModelCatalogService::new();
        let seen = || {
            let c = service.build_catalog(&store, &providers, true).unwrap();
            let m = c.models.into_iter().find(|m| m.harness == "codex").unwrap();
            (m.model_id, m.verification)
        };
        let listed = |v| ("gpt-listed".to_owned(), v);
        // Who is signed in is seen before and after the list is written, or not.
        let now = || {
            std::thread::sleep(Duration::from_millis(3));
            let at = now_wall_ms();
            std::thread::sleep(Duration::from_millis(3));
            let secs = at / 1000;
            let (flag, secs) =
                if cfg!(target_os = "macos") { ("-r", secs.to_string()) } else { ("-d", format!("@{secs}")) };
            let out = std::process::Command::new("date")
                .env("TZ", "UTC")
                .args([flag, &secs])
                .arg("+%Y-%m-%dT%H:%M:%S")
                .output()
                .unwrap();
            format!("{}.{:03}Z", String::from_utf8(out.stdout).unwrap().trim(), at % 1000)
        };
        // A file that was there before anybody looked may be of anybody.
        sign_in("a@example.com");
        list("list-a", &now());
        assert_eq!(seen(), listed(ModelVerification::Unverified));
        let of_a = now();
        list("list-a", &of_a);
        assert_eq!(seen(), listed(ModelVerification::Cached));
        // Somebody else signs in, and the file is still that of the account before.
        sign_in("b@example.com");
        let (model, how) = seen();
        assert!(model != "gpt-listed" && how == ModelVerification::Unverified, "{model}");
        // Not proven either: written before this account was seen for the first time.
        sign_in("c@example.com");
        list("list-c", &now());
        assert_eq!(seen(), listed(ModelVerification::Unverified));
        list("list-c", &now());
        assert_eq!(seen(), listed(ModelVerification::Cached));
        // The first one again, with the very list that was proven to be theirs.
        sign_in("a@example.com");
        list("list-a", &of_a);
        assert_eq!(seen(), listed(ModelVerification::Cached));
        // Without a name for the account or the list, or a time, nothing is proven.
        std::fs::write(dir.join("logins/codex/auth.json"), r#"{"tokens":{}}"#).unwrap();
        assert_eq!(seen(), listed(ModelVerification::Unverified));
        sign_in("a@example.com");
        seen();
        list("", &now());
        assert_eq!(seen(), listed(ModelVerification::Unverified));
        list("list-a", "");
        assert_eq!(seen(), listed(ModelVerification::Unverified));
        list("list-a", "2020-01-01T00:00:00Z");
        assert_eq!(seen(), listed(ModelVerification::Unverified));

        // Somebody else was signed in for a while, or nobody, or nobody knows who, and there was no
        // list to read then. One written in that time is not of the account that is back now.
        let file = dir.join("logins/codex/models_cache.json");
        let auth = dir.join("logins/codex/auth.json");
        let between: [&dyn Fn(); 3] =
            [&|| sign_in("b@example.com"), &|| std::fs::write(&auth, r#"{"tokens":{}}"#).unwrap(), &|| {
                std::fs::write(&bin, "#!/bin/sh\necho 'Not logged in'\nexit 1\n").unwrap()
            }];
        for (i, change) in between.into_iter().enumerate() {
            // Whether the catalog is read then or somebody only looks at the accounts.
            for only_looked_at in [false, true] {
                sign_in("a@example.com");
                std::fs::remove_file(&file).unwrap();
                seen();
                change();
                if only_looked_at {
                    drop(providers.probe_all(false))
                } else {
                    drop(seen())
                }
                let theirs = format!("list-{i}-{only_looked_at}");
                list(&theirs, &now());
                std::fs::write(&bin, "#!/bin/sh\necho 'Logged in using ChatGPT'\n").unwrap();
                sign_in("a@example.com");
                assert_eq!(seen(), listed(ModelVerification::Unverified), "{theirs}");
                // It stays so, and the next list written for this account is theirs again.
                assert_eq!(seen(), listed(ModelVerification::Unverified), "{theirs}");
                list("list-a", &now());
                assert_eq!(seen(), listed(ModelVerification::Cached));
            }
        }
        list("list-a", "2020-01-01T00:00:00Z");

        // An alias says how much is known about its model, not only that it can be asked for.
        store.set_alias("mine", "codex", "gpt-listed", None, None).unwrap();
        let r = service.resolve_alias(&store, &providers, "mine").unwrap();
        assert_eq!((r.available, r.verification), (true, ModelVerification::Unverified));
        assert_eq!(r.model_id, "gpt-listed");
    }

    fn catalog(authenticated: bool, live: bool) -> RuntimeCatalog {
        let harness = |id: &str| HarnessDescriptor {
            id: id.into(),
            display_name: id.into(),
            installed: id != "claude",
            authenticated,
            supports_steer: false,
            supports_streaming: true,
            default_model: None,
        };
        let model = |harness: &str, id: &str, efforts: &[&str], available: bool| ModelDescriptor {
            harness: harness.into(),
            model_id: id.into(),
            display_name: id.into(),
            supports_thinking: true,
            effort_levels: efforts.iter().map(|e| (*e).to_owned()).collect(),
            default_effort: None,
            context_window: None,
            supports_vision: false,
            supports_steer: false,
            available,
            unavailable_reason: (!available).then(|| "model_list_unavailable".into()),
            verification: if available { ModelVerification::Live } else { ModelVerification::Unavailable },
        };
        RuntimeCatalog {
            harnesses: ["antigravity", "codex", "claude", "acp"].map(harness).into(),
            models: vec![
                model("codex", "gpt-5.4", &["low", "high"], true),
                model("antigravity", "gemini-x", &["low"], live),
                model("claude", "opus", &["low"], true),
            ],
            aliases: vec![],
        }
    }

    #[test]
    fn a_target_is_usable_as_asked_or_refused_with_the_reason() {
        let c = catalog(true, false);
        let ok = check(&c, "codex", Some("gpt-5.4"), Some("high"), true).unwrap();
        assert_eq!((ok.model.as_str(), ok.effort.as_deref()), ("gpt-5.4", Some("high")));
        for (harness, model, effort, code) in [
            ("claude", Some("opus"), None, "ERR_PROVIDER_NOT_INSTALLED"),
            ("acp", None, None, "ERR_HARNESS_UNAVAILABLE"),
            ("codex", None, None, "ERR_MODEL_REQUIRED"),
            ("codex", Some("gpt-0"), None, "ERR_MODEL_NOT_IN_CATALOG"),
            ("codex", Some("gemini-x"), None, "ERR_MODEL_NOT_IN_CATALOG"),
            ("codex", Some("gpt-5.4"), Some("xhigh"), "ERR_EFFORT_UNSUPPORTED"),
            ("antigravity", Some("gemini-x"), None, "ERR_MODEL_UNAVAILABLE"),
        ] {
            let e = check(&c, harness, model, effort, true).unwrap_err().to_string();
            assert!(e.starts_with(code), "{harness}/{model:?}: {e}");
        }
        // An API key needs no sign-in.
        assert!(check(&catalog(false, true), "codex", Some("gpt-5.4"), None, false).is_ok());
        let e = check(&catalog(false, true), "codex", Some("gpt-5.4"), None, true).unwrap_err();
        assert!(e.to_string().starts_with("ERR_PROVIDER_NOT_AUTHENTICATED"));
        assert_eq!(e.action("codex").as_deref(), Some("login_codex"));
    }
}
