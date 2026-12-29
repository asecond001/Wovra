//! First steps, account, Home and relay (`v2.onboarding.*`, `v2.home.*`) through the local
//! connection of a real daemon, with a real relay and an account service that checks PKCE.

#![cfg(unix)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::oneshot,
};
use wovra_client::{OpenConfig, WovraClient};
use wovra_m1::{AdapterSettings, M1Error, now_wall_ms};
use wovra_net::{
    PairedIdentity, ParsedOffer, SyncClient, SyncClientOptions,
    http1::{read_body, read_request_head, write_json_response},
    pair_begin_v2, pair_finish_v2,
};
use wovra_relay::{RelayServer, RelayServerConfig, RelayState};
use wovrad::{
    AccountServiceConfig, AgentHost, CloudHomeConnector, CloudTrustBoundary, DaemonConfig, DaemonRoleMode,
    DaemonState, LocalListener, OnboardingHost, SecretStore, UnconfiguredCloudHome,
    local_v1::{
        LocalRequest, LocalResponse, M1CallRequest, local_request::Body as ReqBody,
        local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

// ------------------------------------------------------------------------------------- Daemon

#[derive(Debug, Default)]
struct MemorySecrets(Mutex<HashMap<String, String>>);

impl SecretStore for MemorySecrets {
    fn put(&self, key: &str, secret: &str) -> Result<(), M1Error> {
        self.0.lock().unwrap().insert(key.into(), secret.into());
        Ok(())
    }
    fn get(&self, key: &str) -> Result<Option<String>, M1Error> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn delete(&self, key: &str) -> Result<(), M1Error> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// Answers questions about its account and writes down everything else it is asked.
const AGENT: &str = r#"#!/bin/sh
case "$*" in
  *--version*) echo "9.9.9" ;;
  "login status") echo "Logged in using ChatGPT" ;;
  "login --status") echo "Signed in as me@example.com" ;;
  "auth status"*) echo '{"loggedIn":false}'; exit 1 ;;
  *login*) echo "$*" >>"$(dirname "$0")/logins-started" ;;
esac
"#;

struct World {
    tmp: tempfile::TempDir,
    secrets: Arc<MemorySecrets>,
    service: Option<AccountServiceConfig>,
    cloud: Arc<dyn CloudHomeConnector>,
}

struct Launch<'a> {
    name: &'a str,
    workspace: &'a str,
    state_dir: &'a str,
    mode: Option<DaemonRoleMode>,
    identity: Option<PathBuf>,
}

impl Default for Launch<'_> {
    fn default() -> Self {
        Self { name: "a", workspace: "w1", state_dir: "state", mode: None, identity: None }
    }
}

struct Running {
    state: Arc<DaemonState>,
    client: UnixStream,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
    next: u64,
}

impl World {
    fn new(service: Option<AccountServiceConfig>) -> Self {
        // Short, since the name of a socket has to fit in about 100 bytes.
        let tmp = tempfile::Builder::new().prefix("wovra-on").tempdir_in("/tmp").unwrap();
        for name in ["agy", "codex", "claude"] {
            let bin = tmp.path().join(name);
            fs::write(&bin, AGENT).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(tmp.path().join("logins")).unwrap();
        fs::create_dir_all(tmp.path().join("user/.codex/sessions/2026")).unwrap();
        Self { tmp, secrets: Arc::default(), service, cloud: Arc::new(UnconfiguredCloudHome) }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    async fn start(&self) -> Running {
        self.launch(Launch::default()).await
    }

    async fn launch(&self, l: Launch<'_>) -> Running {
        let sock = self.path(&format!("{}.sock", l.name));
        let _ = fs::remove_file(&sock);
        let project = self.path("project");
        fs::create_dir_all(project.join(".wovra")).unwrap();
        fs::write(project.join(".wovra/m3-policy.json"), r#"{"allowed_paths":["hello.txt"]}"#).unwrap();
        let mut cfg = DaemonConfig::new(self.path(&format!("{}.db", l.name)), l.workspace, &sock);
        cfg.workspace_dir = Some(project);
        cfg.state_dir = Some(self.path(l.state_dir));
        cfg.mode = l.mode;
        cfg.remote_home_identity = l.identity;
        cfg.agents = Some(AgentHost {
            settings: AdapterSettings::default(),
            binaries: vec![
                ("antigravity", self.path("agy")),
                ("codex", self.path("codex")),
                ("claude", self.path("claude")),
            ],
            logins: self.path("logins"),
        });
        cfg.onboarding = Some(OnboardingHost {
            account_service: self.service.clone(),
            secrets: Arc::clone(&self.secrets) as Arc<dyn SecretStore>,
            user_home: Some(self.path("user")),
            cloud: Arc::clone(&self.cloud),
        });
        let state = DaemonState::open(cfg).unwrap();
        state.resume_turns().unwrap();
        let listener = LocalListener::bind(&sock).unwrap();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), stopped));
        let client = UnixStream::connect(&sock).await.unwrap();
        Running { state, client, stop, server, next: 1 }
    }

    /// Whether `needle` is in any file below the directory of this world.
    fn on_disk(&self, needle: &str) -> Option<PathBuf> {
        fn find(dir: &Path, needle: &[u8]) -> Option<PathBuf> {
            fs::read_dir(dir).ok()?.flatten().find_map(|e| {
                let p = e.path();
                match e.file_type().ok()? {
                    t if t.is_dir() => find(&p, needle),
                    t if t.is_file() => contains(&fs::read(&p).ok()?, needle).then_some(p),
                    _ => None,
                }
            })
        }
        find(self.tmp.path(), needle.as_bytes())
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

impl Running {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next += 1;
        let request = LocalRequest {
            request_id: self.next,
            auth_token: String::new(),
            body: Some(ReqBody::M1Call(M1CallRequest {
                method: method.to_owned(),
                params_json: params.to_string(),
            })),
        };
        write_frame(&mut self.client, &request).await.unwrap();
        let answer: LocalResponse = read_frame(&mut self.client).await.unwrap().expect("an answer");
        match answer.body {
            Some(ResBody::M1Call(r)) => Ok(serde_json::from_str(&r.result_json).unwrap()),
            Some(ResBody::Error(e)) => Err(e.message),
            other => panic!("unexpected body: {other:?}"),
        }
    }

    async fn ok(&mut self, method: &str, params: Value) -> Value {
        self.call(method, params).await.unwrap_or_else(|e| panic!("{method}: {e}"))
    }

    /// Fails with exactly this error.
    async fn err(&mut self, method: &str, params: Value, code: &str) -> String {
        let e = self.call(method, params).await.expect_err(code);
        assert!(e.contains(code), "{method}: expected {code}, got {e}");
        e
    }

    async fn status(&mut self) -> Value {
        self.ok("v2.onboarding.status", json!({ "include_probes": false })).await
    }

    /// Waits until the Home status satisfies `f`.
    async fn home(&mut self, what: &str, f: impl Fn(&Value) -> bool) -> Value {
        let mut last = Value::Null;
        for _ in 0..200 {
            last = self.ok("v2.home.status", json!({})).await;
            if f(&last) {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what}: {last}");
    }

    /// Everything the daemon told its clients so far.
    fn events(&self) -> String {
        let past = self.state.events().subscribe_from(self.state.events().instance_id(), 0);
        past.first.iter().map(|e| format!("{} {}\n", e.kind, e.payload_json)).collect()
    }

    async fn stop(self) {
        let Self { state, client, stop, server, .. } = self;
        drop(client);
        state.shutdown_v2();
        state.stop_m2_home().await;
        let _ = stop.send(());
        let _ = server.await;
        if let Some(e) = state.engine().cloned() {
            tokio::task::spawn_blocking(move || e.shutdown()).await.unwrap();
        }
        for _ in 0..200 {
            if Arc::strong_count(&state) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// ---------------------------------------------------------------------------- Account service

#[derive(Default)]
struct Account {
    /// Code to `(state, challenge)`.
    codes: HashMap<String, (String, String)>,
    access: Vec<String>,
    refresh: Vec<String>,
    issued: u64,
    lives_secs: u64,
    devices: Vec<Value>,
    seen: Vec<String>,
    down: bool,
}

const MAIL_CODE: &str = "493817";

struct AccountService {
    url: String,
    inner: Arc<Mutex<Account>>,
}

impl AccountService {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let inner = Arc::new(Mutex::new(Account { lives_secs: 3600, ..Default::default() }));
        let shared = Arc::clone(&inner);
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    let head = read_request_head(&mut conn).await.unwrap();
                    let body = read_body(&mut conn, &head, 1 << 20).await.unwrap();
                    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let token = head.header("authorization").and_then(|a| a.strip_prefix("Bearer "));
                    let (status, answer) = shared.lock().unwrap().answer(&head.path, token, &body);
                    let _ = write_json_response(&mut conn, status, "x", &answer).await;
                    let _ = conn.shutdown().await;
                });
            }
        });
        Self { url, inner }
    }

    fn config(&self) -> AccountServiceConfig {
        AccountServiceConfig::Http { url: self.url.clone(), allow_insecure_loopback: true }
    }

    /// The user agrees on the page that was opened: the browser is sent back with a code.
    fn agree(&self, authorize_url: &str, code: &str) -> String {
        let param = |name: &str| {
            let at = authorize_url.find(&format!("{name}=")).expect(name) + name.len() + 1;
            authorize_url[at..].split('&').next().unwrap().to_owned()
        };
        assert_eq!(param("code_challenge_method"), "S256");
        assert_eq!(param("redirect_uri"), "wovra%3A%2F%2Fauth%2Fcallback");
        let state = param("state");
        self.with(|a| a.codes.insert(code.into(), (state.clone(), param("code_challenge"))));
        format!("wovra://auth/callback?code={code}&state={state}")
    }

    fn with<T>(&self, f: impl FnOnce(&mut Account) -> T) -> T {
        f(&mut self.inner.lock().unwrap())
    }
}

impl Account {
    fn answer(&mut self, path: &str, token: Option<&str>, body: &Value) -> (u16, Value) {
        self.seen.push(format!("{path} {body}"));
        let text = |k: &str| body[k].as_str().unwrap_or_default().to_owned();
        // A server that repeats what it was sent. None of it may reach the user.
        let refused = |status| (status, json!({ "error": body }));
        if self.down {
            return refused(503);
        }
        if path == "/v1/auth/email/start" {
            self.codes.insert(MAIL_CODE.into(), (text("state"), text("code_challenge")));
            return (200, json!({ "challenge_id": "ch-1", "expires_in_secs": 600 }));
        }
        if path == "/v1/auth/token" {
            if text("grant_type") == "refresh_token" {
                if !self.refresh.contains(&text("refresh_token")) {
                    return refused(401);
                }
                self.refresh.retain(|t| *t != text("refresh_token"));
            } else {
                let challenge =
                    URL_SAFE_NO_PAD.encode(wovra_protocol::sha256(text("code_verifier").as_bytes()));
                match self.codes.get(&text("code")) {
                    Some(c) if *c == (text("state"), challenge) => _ = self.codes.remove(&text("code")),
                    _ => return refused(400),
                }
            }
            self.issued += 1;
            let new = |kind: &str| format!("{kind}-token-secret-{:04}", self.issued);
            let (access, refresh) = (new("access"), new("refresh"));
            self.access = vec![access.clone()];
            self.refresh.push(refresh.clone());
            return (
                200,
                json!({
                    "access_token": access, "refresh_token": refresh, "expires_in_secs": self.lives_secs,
                    "account": { "account_id": "acc-1", "email": "me@example.com", "display_name": "Me" },
                }),
            );
        }
        if !token.is_some_and(|t| self.access.iter().any(|a| a == t)) {
            return refused(401);
        }
        match path {
            "/v1/devices" => (200, json!({ "v": 1, "devices": self.devices })),
            "/v1/devices/register" => {
                self.devices.retain(|d| d["device_id"] != body["device_id"]);
                self.devices.push(body.clone());
                (200, json!({}))
            }
            "/v1/devices/revoke" => {
                let found = self.devices.iter_mut().find(|d| d["device_id"] == body["device_id"]);
                (200, json!({ "found": found.map(|d| d["revoked"] = true.into()).is_some() }))
            }
            "/v1/auth/sign_out" => {
                self.access.clear();
                (200, json!({}))
            }
            _ => refused(404),
        }
    }
}

// ------------------------------------------------------------------------------------- Offline

#[tokio::test(flavor = "multi_thread")]
async fn working_offline_needs_no_account_and_no_network() {
    let w = World::new(None);
    let mut d = w.start().await;
    let s = d.ok("v2.onboarding.status", json!({})).await;
    assert_eq!((&s["completed"], &s["current_step"]), (&json!(false), &json!(1)));
    assert_eq!((&s["auth_mode"], &s["home_mode"]), (&json!("uninitialized"), &Value::Null));
    assert_eq!(s["account_service"]["configured"], false);
    assert_eq!(s["device"]["role"], "embedded_home");
    assert_eq!(s["import_sources"]["count"], 1);
    assert_eq!(s["import_sources"]["sources"][0]["source_app"], "codex");
    let codex = s["providers"].as_array().unwrap().iter().find(|p| p["provider"] == "codex").unwrap();
    assert_eq!((&codex["installed"], &codex["authenticated"]), (&json!(true), &json!(true)));
    assert!(!w.path("logins-started").exists(), "looking must not sign in anywhere");

    let local = json!({ "home_mode": "local_embedded_home" });
    d.err("v2.onboarding.set_home_mode", local, "ERR_ONBOARDING_STEP").await;
    d.err("v2.onboarding.complete", json!({}), "ERR_ONBOARDING_STEP").await;
    let email = json!({ "method": "email", "email": "me@example.com" });
    d.err("v2.onboarding.sign_in_start", email, "ERR_ACCOUNT_SERVICE_NOT_CONFIGURED").await;

    let s = d.ok("v2.onboarding.skip_local", json!({})).await;
    assert_eq!((&s["completed"], &s["mode"]), (&json!(true), &json!("local_only")));
    assert_eq!((&s["auth_mode"], &s["current_step"]), (&json!("offline_local"), &json!(3)));
    assert_eq!(s["home_mode"], "local_embedded_home");
    assert_eq!(s["home_activation"]["state"], "active");
    let home = d.ok("v2.home.status", json!({})).await;
    assert_eq!(
        (&home["connection_state"], &home["home"]["running"]),
        (&json!("relay_unconfigured"), &json!(false))
    );
    let devices = d.ok("v2.home.devices", json!({})).await;
    assert_eq!(devices["devices"].as_array().unwrap().len(), 1);
    assert_eq!(devices["account_error"], Value::Null);
    d.stop().await;

    let mut d = w.start().await;
    let s = d.status().await;
    assert_eq!((&s["completed"], &s["auth_mode"]), (&json!(true), &json!("offline_local")));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn skipping_may_also_go_on_with_the_next_step() {
    let w = World::new(None);
    let mut d = w.start().await;
    let s = d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    assert_eq!((&s["completed"], &s["current_step"]), (&json!(false), &json!(2)));
    let s = d.ok("v2.onboarding.set_home_mode", json!({ "home_mode": "local_embedded_home" })).await;
    assert_eq!((&s["completed"], &s["current_step"]), (&json!(false), &json!(3)));
    assert_eq!(d.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    let s = d.ok("v2.onboarding.reset", json!({})).await;
    assert_eq!((&s["completed"], &s["current_step"]), (&json!(false), &json!(1)));
    assert_eq!((&s["auth_mode"], &s["home_mode"]), (&json!("uninitialized"), &Value::Null));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_in_a_local_directory_can_be_added_later() {
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    let start =
        json!({ "method": "email", "email": "Me@Example.com", "service": { "kind": "local_directory" } });
    let a = d.ok("v2.onboarding.sign_in_start", start).await;
    assert_eq!(a["delivery"]["channel"], "local_file");
    let file = PathBuf::from(a["delivery"]["path"].as_str().unwrap());
    assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let text = fs::read_to_string(&file).unwrap();
    let code = text.trim().rsplit(' ').next().unwrap();
    assert!(!a.to_string().contains(code), "the answer must not contain the code");
    let done = json!({ "attempt_id": a["attempt_id"], "code": code });
    let s = d.ok("v2.onboarding.sign_in_complete", done).await;
    assert_eq!((&s["auth_mode"], &s["completed"]), (&json!("signed_in"), &json!(true)));
    assert_eq!(s["account"]["email"], "me@example.com");
    assert_eq!(s["device_registered"], true);
    let devices = d.ok("v2.home.devices", json!({})).await;
    let own = devices["this_device_id"].as_str().unwrap();
    assert_eq!(devices["known_from"][own], json!(["this_device", "account"]));
    d.err("v2.home.revoke_device", json!({ "device_id": own }), "ERR_CANNOT_REVOKE_SELF").await;
    d.err("v2.home.revoke_device", json!({ "device_id": "nobody" }), "ERR_DEVICE_NOT_FOUND").await;
    d.stop().await;
}

// ------------------------------------------------------------------------------------- Sign-in

#[tokio::test(flavor = "multi_thread")]
async fn signing_in_by_mail_checks_the_code_and_never_shows_a_token() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    let mut said = String::new();
    d.err("v2.onboarding.sign_in_start", json!({ "method": "email", "email": "x" }), "ERR_EMAIL_INVALID")
        .await;
    let start = json!({ "method": "email", "email": "me@example.com" });
    let first = d.ok("v2.onboarding.sign_in_start", start.clone()).await;
    let a = d.ok("v2.onboarding.sign_in_start", start).await;
    said += &a.to_string();
    let with = |id: &Value, code: &str| json!({ "attempt_id": id, "code": code });
    let old = with(&first["attempt_id"], MAIL_CODE);
    d.err("v2.onboarding.sign_in_complete", old, "ERR_AUTH_ATTEMPT_ENDED").await;
    let wrong = with(&a["attempt_id"], "000000");
    said += &d.err("v2.onboarding.sign_in_complete", wrong, "ERR_AUTH_REJECTED").await;
    let right = with(&a["attempt_id"], MAIL_CODE);
    let s = d.ok("v2.onboarding.sign_in_complete", right.clone()).await;
    said += &s.to_string();
    assert_eq!((&s["auth_mode"], &s["current_step"]), (&json!("signed_in"), &json!(2)));
    assert_eq!((&s["account"]["account_id"], &s["device_registered"]), (&json!("acc-1"), &json!(true)));
    d.err("v2.onboarding.sign_in_complete", right, "ERR_AUTH_ATTEMPT_ENDED").await;
    d.err("v2.onboarding.skip_local", json!({}), "ERR_ALREADY_SIGNED_IN").await;
    said += &d.ok("v2.home.devices", json!({})).await.to_string();
    said += &d.events();
    assert!(said.contains("onboarding.changed"));

    let sent = service.with(|s| s.seen.join("\n"));
    let verifier = sent.split("\"code_verifier\":\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let secrets = [MAIL_CODE, "access-token-secret", "refresh-token-secret", verifier.as_str()];
    for secret in secrets {
        assert!(!said.contains(secret), "{secret} was shown");
        assert_eq!(w.on_disk(secret), None, "{secret} was written down");
    }
    let kept: Vec<String> = w.secrets.0.lock().unwrap().values().cloned().collect();
    assert!(kept.len() == 1 && kept[0].contains("access-token-secret-0001"));

    d.ok("v2.onboarding.reset", json!({})).await;
    assert!(w.secrets.0.lock().unwrap().is_empty());
    for _ in 0..100 {
        if service.with(|s| s.access.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(service.with(|s| s.access.is_empty()), "the session was not ended at the service");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailed_code_cannot_be_guessed() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    let a =
        d.ok("v2.onboarding.sign_in_start", json!({ "method": "email", "email": "me@example.com" })).await;
    let with = |code: String| json!({ "attempt_id": a["attempt_id"], "code": code });
    for i in 0..5 {
        d.err("v2.onboarding.sign_in_complete", with(format!("{i:06}")), "ERR_AUTH_REJECTED").await;
    }
    d.err("v2.onboarding.sign_in_complete", with(MAIL_CODE.into()), "ERR_AUTH_ATTEMPT_ENDED").await;
    assert_eq!(d.status().await["auth_mode"], "uninitialized");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_of_the_browser_counts_once_and_only_for_its_own_sign_in() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    let complete = "v2.onboarding.sign_in_complete";
    let back = |url: &str| json!({ "callback_url": url });
    let start = json!({ "method": "oauth", "provider": "github" });
    d.err(complete, back("wovra://auth/callback?code=c&state=s"), "ERR_AUTH_ATTEMPT_ENDED").await;
    let other = json!({ "method": "oauth", "provider": "nobody" });
    d.err("v2.onboarding.sign_in_start", other, "ERR_AUTH_PROVIDER_INVALID").await;

    let a = d.ok("v2.onboarding.sign_in_start", start.clone()).await;
    let url = service.agree(a["authorize_url"].as_str().unwrap(), "code-1");
    let forged = "wovra://auth/callback?code=attacker-code&state=guess";
    let e = d.err(complete, back(forged), "ERR_AUTH_STATE_MISMATCH").await;
    assert!(!e.contains("attacker-code") && !e.contains("guess"));
    d.err(complete, back("https://evil.example/?code=code-1"), "ERR_AUTH_RESPONSE_INVALID").await;
    // Neither ended the sign-in the user is in the middle of.
    assert_eq!(d.ok(complete, back(&url)).await["auth_mode"], "signed_in");
    d.err(complete, back(&url), "ERR_AUTH_ATTEMPT_ENDED").await;
    d.ok("v2.onboarding.reset", json!({})).await;

    // A code that was stolen and is used with another verifier is refused, and only tried once.
    let a = d.ok("v2.onboarding.sign_in_start", start.clone()).await;
    let url = service.agree(a["authorize_url"].as_str().unwrap(), "code-2");
    service.with(|s| s.codes.get_mut("code-2").unwrap().1 = "another challenge".into());
    let e = d.err(complete, back(&url), "ERR_AUTH_REJECTED").await;
    assert!(!e.contains("code-2") && !e.contains("verifier"), "{e}");
    d.err(complete, back(&url), "ERR_AUTH_ATTEMPT_ENDED").await;

    // Cancelled on the page.
    let a = d.ok("v2.onboarding.sign_in_start", start.clone()).await;
    let url = service.agree(a["authorize_url"].as_str().unwrap(), "code-3");
    let state = url.rsplit('=').next().unwrap();
    let denied = format!("wovra://auth/callback?error=access_denied&state={state}");
    d.err(complete, back(&denied), "ERR_AUTH_DENIED").await;
    d.err(complete, back(&url), "ERR_AUTH_ATTEMPT_ENDED").await;

    // Given up in favour of working offline: a late answer signs nobody in.
    let a = d.ok("v2.onboarding.sign_in_start", start).await;
    let url = service.agree(a["authorize_url"].as_str().unwrap(), "code-4");
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.err(complete, back(&url), "ERR_AUTH_ATTEMPT_ENDED").await;
    assert_eq!(d.status().await["auth_mode"], "offline_local");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_renewed_and_its_end_is_reported() {
    let service = AccountService::start().await;
    service.with(|s| s.lives_secs = 1);
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    let a =
        d.ok("v2.onboarding.sign_in_start", json!({ "method": "email", "email": "me@example.com" })).await;
    let done = json!({ "attempt_id": a["attempt_id"], "code": MAIL_CODE });
    d.ok("v2.onboarding.sign_in_complete", done).await;
    assert!(service.with(|s| s.issued) >= 2, "it was about to end and is renewed before its first use");
    service.with(|s| s.lives_secs = 3600);
    assert_eq!(d.ok("v2.home.devices", json!({})).await["account_error"], Value::Null);

    service.with(|s| s.down = true);
    let devices = d.ok("v2.home.devices", json!({})).await;
    assert_eq!(devices["account_error"], "ERR_ACCOUNT_SERVICE_UNAVAILABLE");
    assert_eq!(devices["devices"].as_array().unwrap().len(), 1, "this device is known without the service");
    assert_eq!(d.status().await["account"]["session"], "active");

    service.with(|s| (s.down, s.access, s.refresh) = (false, vec![], vec![]));
    let devices = d.ok("v2.home.devices", json!({})).await;
    assert_eq!(devices["account_error"], "ERR_ACCOUNT_SESSION_EXPIRED");
    let s = d.status().await;
    assert_eq!((&s["auth_mode"], &s["account"]["session"]), (&json!("signed_in"), &json!("expired")));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_service_has_to_be_reached_over_tls() {
    let w = World::new(None);
    let mut d = w.start().await;
    for url in
        ["http://accounts.example", "http://127.0.0.1:9", "https://a@b.example", "https://169.254.169.254"]
    {
        let start = json!({
            "method": "email", "email": "me@example.com", "service": { "kind": "http", "url": url },
        });
        d.err("v2.onboarding.sign_in_start", start, "ERR_ENDPOINT_NOT_ALLOWED").await;
    }
    d.stop().await;
}

// ---------------------------------------------------------------------------------- Home modes

fn target(relay: Option<&str>) -> Value {
    json!({
        "device_id": "home-mac", "display_name": "Mac mini", "lan_addr": "192.168.7.2:7443",
        "relay_url": relay, "home_cert_fp": "ab".repeat(32),
    })
}

#[derive(Debug)]
struct TestCloud;

impl CloudHomeConnector for TestCloud {
    fn trust_boundary(&self) -> CloudTrustBoundary {
        CloudTrustBoundary {
            configured: true,
            operator: Some("Test".into()),
            ..CloudTrustBoundary::unconfigured()
        }
    }
    fn activate(&self) -> Result<(), M1Error> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_home_mode_is_active_only_if_it_really_is() {
    let w = World::new(None);
    let mut d = w.start().await;
    let set = "v2.onboarding.set_home_mode";
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;

    let cloud = json!({ "home_mode": "cloud_managed_home", "accept_trust_boundary": true });
    d.err(set, cloud.clone(), "ERR_CLOUD_HOME_NOT_CONFIGURED").await;
    let s = d.status().await;
    assert_eq!((&s["home_mode"], &s["current_step"]), (&Value::Null, &json!(2)), "nothing was changed");
    assert_eq!(s["home_modes"][2]["available"], false);
    assert_eq!(s["home_modes"][2]["trust_boundary"]["operator_can_read_content"], true);

    let remote = |t: Value| json!({ "home_mode": "remote_self_hosted_home", "remote": t });
    for (field, bad) in [
        ("home_cert_fp", json!("abc")),
        ("relay_url", json!("ws://relay.example")),
        ("relay_url", json!("wss://user@relay.example")),
        ("lan_addr", json!("http://192.168.7.2/")),
    ] {
        let mut t = target(None);
        t[field] = bad;
        d.err(set, remote(t), "ERR_").await;
    }
    assert_eq!(d.status().await["home_mode"], Value::Null);
    let s = d.ok(set, remote(target(Some("wss://relay.example")))).await;
    assert_eq!(s["home_mode"], "remote_self_hosted_home");
    assert_eq!(s["home_activation"]["state"], "needs_relaunch");
    assert_eq!(s["home_activation"]["requires"]["daemon_role_mode"], "paired-remote");
    d.err("v2.onboarding.complete", json!({}), "ERR_HOME_MODE_NEEDS_RELAUNCH").await;
    d.err("v2.home.pairing_payload", json!({}), "ERR_HOME_MODE_NOT_LOCAL").await;
    let home = d.ok("v2.home.status", json!({})).await;
    assert_eq!(home["remote"]["target"]["lan_addr"], "192.168.7.2:7443");
    assert_eq!(home["remote"]["security_code"], "ABAB-ABAB-ABAB-ABAB-ABAB");

    let s = d.ok(set, json!({ "home_mode": "local_embedded_home" })).await;
    assert_eq!(s["home_activation"]["state"], "active");
    d.ok("m2.home.start", json!({})).await;
    d.err(set, remote(target(None)), "ERR_ROLE_MODE_CONFLICT").await;
    d.err(set, cloud.clone(), "ERR_CLOUD_HOME_NOT_CONFIGURED").await;
    assert_eq!(d.status().await["home_mode"], "local_embedded_home");
    d.stop().await;

    // The other way round, a daemon of a Home elsewhere never becomes one.
    let l = Launch {
        name: "b",
        state_dir: "s2",
        mode: Some(DaemonRoleMode::PairedRemoteReplica),
        ..Default::default()
    };
    let mut d = w.launch(l).await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.err(set, json!({ "home_mode": "local_embedded_home" }), "ERR_ROLE_MODE_CONFLICT").await;
    let relay = json!({ "relay_url": "wss://relay.example" });
    d.err("v2.home.configure_relay", relay, "ERR_ROLE_MODE_CONFLICT").await;
    let s = d.ok(set, remote(target(None))).await;
    assert_eq!(s["home_activation"]["state"], "needs_pairing");
    d.err("v2.onboarding.complete", json!({}), "ERR_REMOTE_HOME_NOT_PAIRED").await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_cloud_connector_would_need_consent() {
    let mut w = World::new(None);
    w.cloud = Arc::new(TestCloud);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let ask = json!({ "home_mode": "cloud_managed_home" });
    d.err("v2.onboarding.set_home_mode", ask, "ERR_TRUST_BOUNDARY_NOT_ACCEPTED").await;
    let agree = json!({ "home_mode": "cloud_managed_home", "accept_trust_boundary": true });
    let s = d.ok("v2.onboarding.set_home_mode", agree).await;
    assert_eq!(s["home_activation"]["state"], "active");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bindings_of_one_state_directory_know_nothing_of_each_other() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut a = w.start().await;
    let mut b = w.launch(Launch { name: "b", workspace: "w2", ..Default::default() }).await;
    let s =
        a.ok("v2.onboarding.sign_in_start", json!({ "method": "email", "email": "me@example.com" })).await;
    let done = json!({ "attempt_id": s["attempt_id"], "code": MAIL_CODE });
    b.err("v2.onboarding.sign_in_complete", done.clone(), "ERR_AUTH_ATTEMPT_ENDED").await;
    a.ok("v2.onboarding.sign_in_complete", done).await;
    let relay = json!({ "relay_url": "wss://relay.example", "start_home": false });
    a.ok("v2.home.configure_relay", relay).await;
    let other = b.status().await;
    assert_eq!((&other["auth_mode"], &other["account"]), (&json!("uninitialized"), &Value::Null));
    assert_eq!(b.ok("v2.home.status", json!({})).await["relay"], Value::Null);
    assert_ne!(other["device"]["device_id"], a.status().await["device"]["device_id"]);
    b.ok("v2.onboarding.skip_local", json!({})).await;
    b.ok("v2.onboarding.reset", json!({})).await;
    assert_eq!(a.status().await["auth_mode"], "signed_in");
    assert_eq!(w.secrets.0.lock().unwrap().len(), 1, "the reset of one must not sign out the other");
    a.stop().await;
    b.stop().await;
}

// --------------------------------------------------------------------------------------- Relay

type Recorded = Arc<Mutex<Vec<Vec<u8>>>>;

/// Passes connections on to the relay and keeps a copy of all that is sent to it.
async fn recording_proxy(relay: SocketAddr) -> (SocketAddr, Recorded) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Recorded::default();
    let all = Arc::clone(&recorded);
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let Ok(up) = TcpStream::connect(relay).await else { continue };
            let at = {
                let mut all = all.lock().unwrap();
                all.push(vec![]);
                all.len() - 1
            };
            let ((mut from, mut back), (mut answers, mut to)) = (conn.into_split(), up.into_split());
            let all = Arc::clone(&all);
            tokio::spawn(async move {
                let mut buf = vec![0; 64 * 1024];
                while let Ok(n) = from.read(&mut buf).await {
                    if n == 0 || to.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    all.lock().unwrap()[at].extend_from_slice(&buf[..n]);
                }
                let _ = to.shutdown().await;
            });
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut answers, &mut back).await;
                let _ = back.shutdown().await;
            });
        }
    });
    (addr, recorded)
}

/// What the relay reads: the request, then the payloads of the masked WebSocket frames.
fn as_relay_sees(stream: &[u8]) -> Vec<u8> {
    let Some(end) = stream.windows(4).position(|w| w == b"\r\n\r\n") else { return stream.to_vec() };
    let (mut out, mut rest) = (stream[..end].to_vec(), &stream[end + 4..]);
    while rest.len() >= 2 {
        assert!(rest[1] & 0x80 != 0, "a client has to mask its frames");
        let (len, at) = match rest[1] & 0x7f {
            126 if rest.len() >= 4 => (u16::from_be_bytes([rest[2], rest[3]]) as usize, 4),
            127 if rest.len() >= 10 => (u64::from_be_bytes(rest[2..10].try_into().unwrap()) as usize, 10),
            126 | 127 => break,
            n => (n as usize, 2),
        };
        let Some(body) = rest.get(at + 4..at + 4 + len) else { break };
        out.extend(body.iter().enumerate().map(|(i, b)| b ^ rest[at + i % 4]));
        rest = &rest[at + 4 + len..];
    }
    out
}

/// An address that accepts connections and never answers.
async fn dead_end() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}

/// Pairs a device that can reach the Home only through the relay, the way a phone does.
async fn pair_through_relay(d: &mut Running, name: &str, id: &str, dead: &str) -> PairedIdentity {
    let offer = d.ok("v2.home.pairing_payload", json!({ "ttl_secs": 120 })).await;
    assert_eq!(offer["reach"], json!({ "lan": false, "relay": true, "loopback_only": false }));
    let parsed = ParsedOffer::parse(offer["payload"].as_str().unwrap(), now_wall_ms()).unwrap();
    let mut qr = parsed.qr;
    assert!(qr.endpoints.relay.is_some());
    qr.endpoints.pairing_addr = dead.to_owned();
    qr.endpoints.sync_addr = dead.to_owned();
    let session = pair_begin_v2(&serde_json::to_string(&qr).unwrap(), name, None).await.unwrap();
    let pending = d.ok("v2.home.status", json!({})).await["home"]["pending_pairings"].clone();
    assert_eq!(pending.as_array().unwrap().len(), 1);
    let approve = json!({
        "pairing_id": session.pairing_id, "short_code": session.short_code, "device_id": id,
        "roles": ["read", "submit"], "session_access": { "mode": "all" },
    });
    d.ok("m2.pairing.approve", approve).await;
    let mut identity =
        pair_finish_v2(&session, Duration::from_secs(10), None, |_| Ok(())).await.unwrap().identity;
    assert!(identity.relay.is_some(), "the device got no route ticket");
    identity.sync_addr = dead.to_owned();
    identity
}

async fn connect(
    w: &World,
    name: &str,
    id: &PairedIdentity,
) -> wovra_net::Result<(Arc<SyncClient>, Arc<WovraClient>)> {
    let db = w.path(&format!("{name}-{}.db", now_wall_ms()));
    let open = OpenConfig { workspace: "w1".into(), ..Default::default() };
    let client = Arc::new(WovraClient::open_with(db, open).unwrap());
    let options = SyncClientOptions::mobile(w.path(&format!("{name}-staging")));
    let sync =
        SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "main".into(), options).await?;
    Ok((sync, client))
}

fn key_bodies(pem: &str) -> Vec<String> {
    pem.lines().filter(|l| l.len() > 20 && !l.starts_with("-----")).map(str::to_owned).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_carries_devices_it_cannot_read_until_one_is_revoked() {
    let relay =
        RelayServer::bind("127.0.0.1:0".parse().unwrap(), RelayServerConfig::default()).await.unwrap();
    let (proxy, recorded) = recording_proxy(relay.local_addr()).await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;

    let configure = "v2.home.configure_relay";
    let url = format!("ws://{proxy}");
    d.err(configure, json!({ "relay_url": url }), "ERR_ENDPOINT_NOT_ALLOWED").await;
    d.err(
        configure,
        json!({ "relay_url": "ws://relay.example", "allow_insecure_loopback": true }),
        "ERR_ENDPOINT_NOT_ALLOWED",
    )
    .await;
    let st = d.ok(configure, json!({ "relay_url": url, "allow_insecure_loopback": true })).await;
    assert_eq!(st["connection_state"], "relay_connected", "{st}");
    let route = st["relay"]["home_route_id"].as_str().unwrap().to_owned();
    assert_eq!(relay.home_state(&route), RelayState::Active);
    assert!(st["relay"]["link"]["last_heartbeat_ms"].as_u64().is_some());

    let phone = pair_through_relay(&mut d, "My iPhone", "phone", &dead).await;
    let laptop = pair_through_relay(&mut d, "Laptop (Linux)", "laptop", &dead).await;
    let devices = d.ok("v2.home.devices", json!({})).await;
    let find = |v: &Value, id: &str| {
        v["devices"].as_array().unwrap().iter().find(|d| d["device_id"] == id).cloned().expect(id)
    };
    let p = find(&devices, "phone");
    assert_eq!(
        (&p["role"], &p["platform"], &p["display_name"]),
        (&json!("ios_companion"), &json!("ios"), &json!("My iPhone"))
    );
    let (pt, lt) = (p["relay_ticket_id"].clone(), find(&devices, "laptop")["relay_ticket_id"].clone());
    assert!(pt.is_string() && lt.is_string() && pt != lt, "every device has a ticket of its own");
    assert!(p["ed25519_pubkey"].is_string());

    let text = "the plaintext of this conversation";
    let rt = d.state.m2_home_runtime_for_test().await.unwrap();
    rt.submit_as_operator("task-1", "main", text).unwrap();
    let (phone_sync, phone_client) = connect(&w, "phone", &phone).await.unwrap();
    let (laptop_sync, _) = connect(&w, "laptop", &laptop).await.unwrap();
    assert!(phone_client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == text));
    assert!(relay.metrics().active_bridged_streams >= 2);

    // Only the relay is asked here, with nothing but the route ticket.
    let relay_takes = async |id: &PairedIdentity| {
        let ticket = wovra_relay::RedactedTicket::new(id.relay.as_ref().unwrap().ticket.as_str());
        wovra_relay::RelayClient::connect_tcp(
            relay.local_addr(),
            &route,
            &ticket,
            wovra_relay::TicketPurpose::DeviceStream,
            wovra_relay::TicketTransport::Header,
            Default::default(),
        )
        .await
        .is_ok()
    };
    assert!(relay_takes(&phone).await && relay_takes(&laptop).await);

    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!((&r["home_revoked"], &r["relay_route_revoked"]), (&json!(true), &json!(true)), "{r}");
    assert_eq!(r["relay_ticket_id"], pt);
    assert!(!relay_takes(&phone).await, "the relay still accepts the ticket");
    assert!(relay_takes(&laptop).await);
    // And the Home itself refuses it, also where no relay is in between.
    let lan = st["home"]["sync_addr"].as_str().unwrap().to_owned();
    let direct = PairedIdentity { relay: None, sync_addr: lan, ..phone.clone() };
    let refused = connect(&w, "phone", &direct).await.err().expect("refused");
    assert!(refused.to_string().contains("CertificateRevoked"), "{refused}");
    let mut gone = false;
    for _ in 0..100 {
        gone = !phone_sync.status().connected;
        if gone {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(gone, "the open connection survived");
    laptop_sync.sync_once().await.expect("the other device is not affected");
    // The Home keeps one connection per device.
    laptop_sync.shutdown().await;
    let (again, _) = connect(&w, "laptop", &laptop).await.expect("nor are its new connections");
    let devices = d.ok("v2.home.devices", json!({})).await;
    let p = find(&devices, "phone");
    assert_eq!((&p["revoked"], &p["relay_ticket_id"]), (&json!(true), &Value::Null));
    assert_eq!(find(&devices, "laptop")["relay_ticket_id"], lt);

    let seen: Vec<u8> = recorded.lock().unwrap().iter().flat_map(|s| as_relay_sees(s)).collect();
    let public = rt.relay_public_key().unwrap();
    assert!(contains(&seen, public.as_bytes()), "the recording has to be readable to prove anything");
    let mut secrets = vec![text.to_owned()];
    secrets.extend([&phone, &laptop].iter().flat_map(|i| key_bodies(&i.client_key_pem)));
    let mut raw = vec![];
    collect_keys(&w.path("state"), &mut secrets, &mut raw);
    assert!(secrets.len() >= 4 && !raw.is_empty(), "no keys of the Home were found to look for");
    for s in &secrets {
        assert!(!contains(&seen, s.as_bytes()), "the relay saw a secret");
    }
    for k in &raw {
        // The seed inside of the key file, however the rest of it is packed.
        assert!(!contains(&seen, &k[16..48]), "the relay saw a registration key");
        assert!(!contains(&seen, URL_SAFE_NO_PAD.encode(k).as_bytes()));
    }
    assert!(!d.events().contains(phone.relay.as_ref().unwrap().ticket.as_str()));
    for s in [phone_sync, again] {
        s.shutdown().await;
    }

    // The registration comes back with the daemon, under the same name.
    drop(rt);
    d.stop().await;
    let mut d = w.start().await;
    let st = d.home("registered again", |s| s["connection_state"] == "relay_connected").await;
    assert_eq!(st["relay"]["home_route_id"], route.as_str());
    assert!(connect(&w, "phone", &phone).await.is_err(), "still revoked");
    let (sync, _) = connect(&w, "laptop", &laptop).await.unwrap();
    sync.shutdown().await;
    d.stop().await;
}

/// Private keys the Home keeps: as lines of PEM files, and PKCS #8 files as they are.
fn collect_keys(dir: &Path, pem: &mut Vec<String>, raw: &mut Vec<Vec<u8>>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_keys(&p, pem, raw);
        } else if p.extension().is_some_and(|x| x == "pk8") {
            raw.push(fs::read(&p).unwrap());
        } else if let Ok(text) = fs::read_to_string(&p)
            && text.contains("PRIVATE KEY")
        {
            pem.extend(key_bodies(&text));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_is_away_is_reported_and_no_offer_pretends_otherwise() {
    let (listener, addr) = dead_end().await;
    drop(listener);
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    let relay = json!({ "relay_url": format!("ws://{addr}"), "allow_insecure_loopback": true });
    let st = d.ok("v2.home.configure_relay", relay).await;
    assert_eq!(
        (&st["connection_state"], &st["error"]),
        (&json!("relay_error"), &json!("ERR_RELAY_UNAVAILABLE"))
    );
    d.err("v2.home.pairing_payload", json!({}), "ERR_RELAY_UNAVAILABLE").await;
    let ca = json!({ "relay_url": "wss://relay.example", "relay_ca_pem": "-----BEGIN PRIVATE KEY-----" });
    d.err("v2.home.configure_relay", ca, "ERR_RELAY_CA_INVALID").await;
    let st = d.ok("v2.home.configure_relay", json!({ "relay_url": null })).await;
    assert_eq!((&st["connection_state"], &st["relay"]), (&json!("relay_unconfigured"), &Value::Null));
    assert_eq!(st["home"]["running"], true);
    let offer = d.ok("v2.home.pairing_payload", json!({})).await;
    assert_eq!(offer["reach"]["loopback_only"], true);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_computer_uses_the_home_over_lan_or_else_the_relay() {
    let relay =
        RelayServer::bind("127.0.0.1:0".parse().unwrap(), RelayServerConfig::default()).await.unwrap();
    let url = format!("ws://{}", relay.local_addr());
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut home = w.start().await;
    home.ok("v2.onboarding.skip_local", json!({})).await;
    let st = home
        .ok("v2.home.configure_relay", json!({ "relay_url": url, "allow_insecure_loopback": true }))
        .await;
    let (lan, fp) = (st["home"]["sync_addr"].clone(), st["home"]["home_cert_fp"].clone());
    let identity = pair_through_relay(&mut home, "Second Mac", "second-mac", &dead).await;
    let file = w.path("identity.json");
    fs::write(&file, serde_json::to_vec(&identity).unwrap()).unwrap();
    home.state
        .m2_home_runtime_for_test()
        .await
        .unwrap()
        .submit_as_operator("task-1", "main", "decided at home")
        .unwrap();

    let l = Launch {
        name: "b",
        state_dir: "s2",
        mode: Some(DaemonRoleMode::PairedRemoteReplica),
        identity: Some(file),
        ..Default::default()
    };
    let mut second = w.launch(l).await;
    second.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let at = |addr: &Value, fp: &Value| {
        json!({ "home_mode": "remote_self_hosted_home", "remote": {
            "device_id": "home-mac", "lan_addr": addr, "relay_url": url,
            "allow_insecure_loopback": true, "home_cert_fp": fp,
        }})
    };
    let set = "v2.onboarding.set_home_mode";
    second.err(set, at(&lan, &json!("cd".repeat(32))), "ERR_REMOTE_HOME_FINGERPRINT").await;
    let s = second.ok(set, at(&lan, &fp)).await;
    assert_eq!(s["home_activation"]["state"], "active");
    assert_eq!(second.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    let st = second.home("over the network", |s| s["remote"]["link"]["state"] == "connected").await;
    assert_eq!(
        (&st["connection_state"], &st["remote"]["link"]["route"]),
        (&json!("lan_ready"), &json!("lan"))
    );

    second.ok(set, at(&json!(dead), &fp)).await;
    second.home("over the relay", |s| s["connection_state"] == "relay_connected").await;
    let page = second.state.desktop_client_for_test().page("main", None, 20).unwrap();
    assert!(page.blocks.iter().any(|b| b.text == "decided at home"));

    home.ok("v2.home.revoke_device", json!({ "device_id": "second-mac" })).await;
    let st = second.home("revoked", |s| s["remote"]["link"]["state"] == "revoked").await;
    assert_eq!(
        (&st["connection_state"], &st["error"]),
        (&json!("relay_error"), &json!("ERR_DEVICE_REVOKED"))
    );
    // It is told the same if it was away and asks again.
    second.ok(set, at(&lan, &fp)).await;
    second.home("still revoked", |s| s["remote"]["link"]["state"] == "revoked").await;
    second.stop().await;
    home.stop().await;
}
