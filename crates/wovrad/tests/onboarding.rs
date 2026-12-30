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
struct MemorySecrets(Mutex<HashMap<String, String>>, Mutex<&'static str>);

impl MemorySecrets {
    /// `what` fails from now on: `put` (after it has written) or `delete`.
    /// `delete first` fails once, and `delete 1` fails after it worked once.
    fn fail(&self, what: &'static str) {
        *self.1.lock().unwrap() = what;
    }
    fn check(&self, what: &str) -> Result<(), M1Error> {
        match *self.1.lock().unwrap() == what {
            true => Err(M1Error::new(wovra_m1::ErrorCode::Storage, "ERR_SECURE_STORAGE_UNAVAILABLE: test")),
            false => Ok(()),
        }
    }
    fn all(&self) -> Vec<String> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

impl SecretStore for MemorySecrets {
    fn put(&self, key: &str, secret: &str) -> Result<(), M1Error> {
        let old = self.0.lock().unwrap().insert(key.into(), secret.into());
        assert!(old.is_none(), "a session was written over another one");
        self.check("put")
    }
    fn get(&self, key: &str) -> Result<Option<String>, M1Error> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn delete(&self, key: &str) -> Result<(), M1Error> {
        self.check("delete")?;
        let mut fault = self.1.lock().unwrap();
        match *fault {
            "delete 1" => *fault = "delete",
            "delete first" => {
                *fault = "";
                drop(fault);
                return Err(M1Error::new(wovra_m1::ErrorCode::Storage, "ERR_SECURE_STORAGE_DENIED: test"));
            }
            _ => {}
        }
        drop(fault);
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

    /// Makes the project a repository. Returns its first commit, which tasks start from.
    fn git(&self) -> String {
        let project = self.path("project");
        fs::create_dir_all(&project).unwrap();
        let git = |args: &[&str]| {
            let who = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
            let out = std::process::Command::new("git").current_dir(&project).args(who).args(args).output();
            let out = out.unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "first"]);
        git(&["rev-parse", "HEAD"])
    }

    async fn launch(&self, l: Launch<'_>) -> Running {
        let sock = self.path(&format!("{}.sock", l.name));
        let state = DaemonState::open(self.config(l)).unwrap();
        state.resume_turns().unwrap();
        let listener = LocalListener::bind(&sock).unwrap();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), stopped));
        let client = UnixStream::connect(&sock).await.unwrap();
        Running { state, client, stop, server, next: 1 }
    }

    fn config(&self, l: Launch<'_>) -> DaemonConfig {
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
        cfg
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

async fn ask(client: &mut UnixStream, id: u64, method: &str, params: Value) -> Result<Value, String> {
    let request = LocalRequest {
        request_id: id,
        auth_token: String::new(),
        body: Some(ReqBody::M1Call(M1CallRequest {
            method: method.to_owned(),
            params_json: params.to_string(),
        })),
    };
    write_frame(client, &request).await.unwrap();
    let answer: LocalResponse = read_frame(client).await.unwrap().expect("an answer");
    match answer.body {
        Some(ResBody::M1Call(r)) => Ok(serde_json::from_str(&r.result_json).unwrap()),
        Some(ResBody::Error(e)) => Err(e.message),
        other => panic!("unexpected body: {other:?}"),
    }
}

impl Running {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next += 1;
        ask(&mut self.client, self.next, method, params).await
    }

    /// Asks as another client, at the same time as this one goes on.
    fn meanwhile(
        &self,
        w: &World,
        method: &'static str,
        params: Value,
    ) -> tokio::task::JoinHandle<Result<Value, String>> {
        let sock = w.path("a.sock");
        tokio::spawn(async move {
            let mut client = UnixStream::connect(sock).await.unwrap();
            ask(&mut client, 1, method, params).await
        })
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
    /// Account of this service. Empty: `acc-1`.
    who: String,
    /// Renewals are accepted and not answered while this is set.
    hold: bool,
    /// The list of devices that is asked for as the `n`th is not answered while this is `n`.
    hold_list: usize,
    held: usize,
    /// When set, simulates a legacy HTTP server that omits `key_matched` in `/v1/devices/revoke_conditional`.
    omit_key_matched: bool,
    /// When set, simulates a real legacy HTTP server that ONLY implements ID-only `/v1/devices/revoke`
    /// (and returns 404 on `/v1/devices/revoke_conditional`).
    legacy_id_only_revoke: bool,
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
                    if head.path == "/v1/devices" {
                        let n = shared.lock().unwrap().asked("/v1/devices ");
                        while shared.lock().unwrap().hold_list == n {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                    if body["grant_type"] == "refresh_token" {
                        shared.lock().unwrap().held += 1;
                        while shared.lock().unwrap().hold {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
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
    fn asked(&self, what: &str) -> usize {
        self.seen.iter().filter(|s| s.starts_with(what)).count()
    }

    fn revoked(&self, id: &str) -> bool {
        self.devices.iter().any(|d| d["device_id"] == id && d["revoked"] == true)
    }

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
            let who = if self.who.is_empty() { "acc-1" } else { &self.who };
            let new = |kind: &str| format!("{kind}-token-secret-{:04}{}", self.issued, self.who);
            let (access, refresh) = (new("access"), new("refresh"));
            self.access = vec![access.clone()];
            self.refresh.push(refresh.clone());
            return (
                200,
                json!({
                    "access_token": access, "refresh_token": refresh, "expires_in_secs": self.lives_secs,
                    "account": { "account_id": who, "email": "me@example.com", "display_name": "Me" },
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
            "/v1/devices/revoke_conditional" => {
                if self.legacy_id_only_revoke {
                    return refused(404);
                }
                if self.omit_key_matched {
                    // Simulates an unsupported server that omits `key_matched`.
                    return (200, json!({ "found": true }));
                }
                if !body.as_object().is_some_and(|o| o.contains_key("expected_ed25519_pubkey")) {
                    return refused(400);
                }
                let expected_key = body["expected_ed25519_pubkey"].as_str();
                let found = self.devices.iter_mut().find(|d| {
                    d["device_id"] == body["device_id"] && d["ed25519_pubkey"].as_str() == expected_key
                });
                if let Some(d) = found {
                    d["revoked"] = true.into();
                    (200, json!({ "found": true, "key_matched": true }))
                } else {
                    let id_exists = self.devices.iter().any(|d| d["device_id"] == body["device_id"]);
                    (200, json!({ "found": false, "key_matched": !id_exists }))
                }
            }
            "/v1/devices/revoke" => {
                // Real legacy ID-only mutating endpoint: immediately revokes by device_id ignoring any key!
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
        "roles": ["read", "submit", "manage"], "session_access": { "mode": "all" },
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

    nothing_is_imported_on_a_replica(&w, &mut second).await;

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

// --------------------------------------------------------------------------- Session versions

/// Signs in by mail at `service`, or at the configured one.
async fn sign_in(d: &mut Running, service: Option<&AccountService>) -> Result<Value, String> {
    let mut start = json!({ "method": "email", "email": "me@example.com" });
    if let Some(s) = service {
        start["service"] = json!({ "kind": "http", "url": s.url, "allow_insecure_loopback": true });
    }
    let a = d.ok("v2.onboarding.sign_in_start", start).await;
    let done = json!({ "attempt_id": a["attempt_id"], "code": MAIL_CODE });
    d.call("v2.onboarding.sign_in_complete", done).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_renewal_neither_replaces_a_new_sign_in_nor_reaches_its_service() {
    let (one, two) = (AccountService::start().await, AccountService::start().await);
    one.with(|s| s.lives_secs = 1);
    two.with(|s| s.who = "acc-2".into());
    let w = World::new(Some(one.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();

    // Every use renews the first session. This one is on its way when somebody else signs in.
    let before = one.with(|s| {
        s.hold = true;
        s.held
    });
    let late = d.meanwhile(&w, "v2.home.devices", json!({}));
    while one.with(|s| s.held) == before {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let s = tokio::time::timeout(Duration::from_secs(5), sign_in(&mut d, Some(&two)))
        .await
        .expect("the new sign-in waits for the old service")
        .unwrap();
    assert_eq!((&s["account"]["account_id"], &s["device_registered"]), (&json!("acc-2"), &json!(true)));
    one.with(|s| s.hold = false);
    let late = late.await.unwrap().unwrap_err();
    assert!(late.contains("ERR_ACCOUNT_CHANGED"), "{late}");

    assert_eq!(d.status().await["account"]["account_id"], "acc-2");
    assert_eq!(d.ok("v2.home.devices", json!({})).await["account_error"], Value::Null);
    let kept = w.secrets.all();
    assert!(kept.len() == 1 && kept[0].contains("acc-2"), "only the current session is kept");
    assert!(
        !one.with(|s| s.seen.join("\n")).contains("secret-0001acc-2"),
        "the first service got its tokens"
    );
    assert!(two.with(|s| s.seen.iter().all(|r| !r.contains("refresh_token"))));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_is_interrupted_leaves_the_one_before() {
    let (one, two) = (AccountService::start().await, AccountService::start().await);
    two.with(|s| s.who = "acc-2".into());
    let w = World::new(Some(one.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();

    // The tokens were written, but it could not be made sure. Nor can they be removed again.
    w.secrets.fail("put");
    let e = sign_in(&mut d, Some(&two)).await.unwrap_err();
    assert!(e.contains("ERR_SECURE_STORAGE_UNAVAILABLE"), "{e}");
    w.secrets.fail("delete");
    assert_eq!(d.status().await["account"]["account_id"], "acc-1");
    assert_eq!(d.ok("v2.home.devices", json!({})).await["account_error"], Value::Null);

    // A new session counts even if the old one cannot be removed yet.
    let s = sign_in(&mut d, Some(&two)).await.unwrap();
    assert_eq!(s["account"]["account_id"], "acc-2");
    assert_eq!(w.secrets.all().len(), 2);
    assert_eq!(d.status().await["session_cleanup_pending"], true);
    d.stop().await;

    // What is left over is removed after a restart, and the current session is not.
    w.secrets.fail("");
    let mut d = w.start().await;
    d.status().await;
    for _ in 0..100 {
        if w.secrets.all().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let kept = w.secrets.all();
    assert!(kept.len() == 1 && kept[0].contains("acc-2"), "{} are left", kept.len());
    assert_eq!(d.ok("v2.home.devices", json!({})).await["account_error"], Value::Null);
    d.ok("v2.onboarding.reset", json!({})).await;
    assert!(w.secrets.all().is_empty());
    d.stop().await;
}

// ------------------------------------------------------------------- Settings and what is used

async fn start_relay() -> (RelayServer, String) {
    let relay =
        RelayServer::bind("127.0.0.1:0".parse().unwrap(), RelayServerConfig::default()).await.unwrap();
    let url = format!("ws://{}", relay.local_addr());
    (relay, url)
}

fn plain(url: &str) -> Value {
    json!({ "relay_url": url, "allow_insecure_loopback": true })
}

const LOCAL: &str = "local_embedded_home";
const SET: &str = "v2.onboarding.set_home_mode";
const CONFIGURE: &str = "v2.home.configure_relay";

#[tokio::test(flavor = "multi_thread")]
async fn working_offline_ends_what_was_open_and_it_stays_closed() {
    let (relay, url) = start_relay().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL, "lan_access": true })).await;
    let st = d.ok(CONFIGURE, plain(&url)).await;
    assert_eq!((&st["connection_state"], &st["relay"]["enabled"]), (&json!("relay_connected"), &json!(true)));
    let route = st["relay"]["home_route_id"].as_str().unwrap().to_owned();
    assert_eq!(relay.home_state(&route), RelayState::Active);

    d.ok("v2.onboarding.reset", json!({})).await;
    let s = d.ok("v2.onboarding.skip_local", json!({})).await;
    assert_eq!((&s["completed"], &s["mode"]), (&json!(true), &json!("local_only")));
    let closed = |st: &Value| {
        assert_eq!(
            (&st["connection_state"], &st["lan_access"]),
            (&json!("relay_unconfigured"), &json!(false))
        );
        assert_eq!((&st["relay"]["url"], &st["relay"]["enabled"]), (&json!(url), &json!(false)), "{st}");
        assert_eq!((&st["relay"]["link"], &st["home"]["lan_ready"]), (&Value::Null, &json!(false)), "{st}");
    };
    closed(&d.ok("v2.home.status", json!({})).await);
    for _ in 0..100 {
        if relay.home_state(&route) != RelayState::Active {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(relay.home_state(&route), RelayState::Active, "the relay is still connected");
    d.stop().await;

    let mut d = w.start().await;
    d.status().await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let st = d.ok("v2.home.status", json!({})).await;
    closed(&st);
    assert_eq!(st["home"]["running"], false);
    // Also not if the Home is started for another reason.
    d.ok("m2.home.start", json!({})).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    closed(&d.ok("v2.home.status", json!({})).await);
    assert_ne!(relay.home_state(&route), RelayState::Active);

    // Nothing was forgotten: the user can allow it again.
    let st = d.ok(CONFIGURE, json!({ "enabled": true })).await;
    assert_eq!((&st["connection_state"], &st["autostart"]), (&json!("relay_connected"), &json!(true)));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_alone_does_not_bring_the_relay_back_after_a_restart() {
    let (relay, url) = start_relay().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    let st = d.ok(CONFIGURE, plain(&url)).await;
    let route = st["relay"]["home_route_id"].as_str().unwrap().to_owned();
    d.ok("v2.onboarding.reset", json!({})).await;
    // Neither if only the Home starts again, nor if the whole daemon does.
    d.ok("m2.home.stop", json!({})).await;
    d.ok("m2.home.start", json!({})).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_ne!(relay.home_state(&route), RelayState::Active, "nobody has chosen anything yet");
    d.stop().await;
    let mut d = w.start().await;
    d.ok("m2.home.start", json!({})).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_ne!(relay.home_state(&route), RelayState::Active, "nobody has chosen anything yet");
    // Named again, it is used again, also without starting by itself and before a Home is chosen.
    d.ok(CONFIGURE, json!({ "enabled": true, "start_home": false })).await;
    d.home("the relay named", |s| s["connection_state"] == "relay_connected").await;
    // The Home that is chosen again has its relay again.
    d.ok("m2.home.stop", json!({})).await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(CONFIGURE, plain(&url)).await;
    assert_eq!(relay.home_state(&route), RelayState::Active);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_setting_changes_completely_or_not_at_all() {
    let (_relay, url) = start_relay().await;
    let w = World::new(None);
    let commit = w.git();
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.err(CONFIGURE, json!({}), "ERR_RELAY_SETTINGS_MISSING").await;
    d.ok("m2.home.start", json!({})).await;

    // The key for the relay is damaged, so the Home cannot start with one. It comes back without.
    let mut keys = vec![];
    find_files(&w.path("state"), "pk8", &mut keys);
    if keys.is_empty() {
        d.state.m2_home_runtime_for_test().await.unwrap().relay_public_key().unwrap();
        find_files(&w.path("state"), "pk8", &mut keys);
    }
    let good = fs::read(&keys[0]).unwrap();
    fs::write(&keys[0], "damaged").unwrap();
    let before = d.ok("v2.home.status", json!({})).await;
    d.call(CONFIGURE, plain(&url)).await.expect_err("the Home cannot start");
    let after = d.ok("v2.home.status", json!({})).await;
    assert_eq!((&after["relay"], &after["autostart"]), (&Value::Null, &json!(false)));
    assert_eq!(after["home"]["running"], true, "the Home did not come back");
    assert_eq!(after["home"]["home_cert_fp"], before["home"]["home_cert_fp"]);
    d.ok("m3.task.submit", m3_task("after-roll-back", &commit)).await;
    fs::write(&keys[0], good).unwrap();

    assert_eq!(d.ok(CONFIGURE, plain(&url)).await["connection_state"], "relay_connected");
    for bad in [
        json!({}),
        json!({ "relay_url": "ws://relay.example" }),
        json!({ "relay_ca_pem": "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----" }),
        json!({ "relay_url": 7 }),
        json!({ "url": url }),
    ] {
        d.call(CONFIGURE, bad).await.expect_err("refused");
        let st = d.ok("v2.home.status", json!({})).await;
        assert_eq!((&st["connection_state"], &st["relay"]["url"]), (&json!("relay_connected"), &json!(url)));
    }
    d.stop().await;
}

fn find_files(dir: &Path, extension: &str, found: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        match e.path() {
            p if p.is_dir() => find_files(&p, extension, found),
            p if p.extension().is_some_and(|x| x == extension) => found.push(p),
            _ => {}
        }
    }
}

fn m3_task(id: &str, commit: &str) -> Value {
    json!({
        "task_id": id, "session": "main", "prompt": "wait for a runner", "engine": "codex",
        "repo_baseline": commit, "verify_cmd": "true", "allowed_paths": ["hello.txt"],
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn no_task_gets_lost_while_the_home_starts_again() {
    let (_relay, url) = start_relay().await;
    let w = World::new(None);
    let commit = w.git();
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok("m2.home.start", json!({})).await;
    d.ok("m3.task.submit", m3_task("first", &commit)).await;
    let tasks: Vec<_> = (0..24)
        .map(|i| {
            let (sock, commit) = (w.path("a.sock"), commit.clone());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(i * 15)).await;
                let mut client = UnixStream::connect(sock).await.unwrap();
                let id = format!("t-{i}");
                ask(&mut client, 1, "m3.task.submit", m3_task(&id, &commit)).await.map(|_| id)
            })
        })
        .collect();
    for change in [plain(&url), json!({ "enabled": false }), json!({ "enabled": true })] {
        d.ok(CONFIGURE, change).await;
    }
    let mut accepted = vec!["first".to_owned()];
    for t in tasks {
        match t.await.unwrap() {
            Ok(id) => accepted.push(id),
            Err(e) => assert!(e.contains("ERR_DAEMON_DRAINING") || e.contains("not running"), "{e}"),
        }
    }
    let list = d.ok("m3.task.list", json!({})).await;
    let kept: Vec<&str> =
        list["tasks"].as_array().unwrap().iter().filter_map(|t| t["task_id"].as_str()).collect();
    for id in &accepted {
        assert!(kept.contains(&id.as_str()), "{id} was accepted and is gone");
    }
    d.ok("m3.task.submit", m3_task("last", &commit)).await;
    d.stop().await;
}

// ------------------------------------------------------------------------------ Remote Home

const REPLICA: Launch<'static> = Launch {
    name: "b",
    workspace: "w1",
    state_dir: "s2",
    mode: Some(DaemonRoleMode::PairedRemoteReplica),
    identity: None,
};

/// A copy of another Home neither reads the histories of its computer nor writes any workbench.
async fn nothing_is_imported_on_a_replica(w: &World, d: &mut Running) {
    let log = w.path("user/.claude/projects/-x/s1.jsonl");
    fs::create_dir_all(log.parent().unwrap()).unwrap();
    let row = json!({ "type": "user", "uuid": "u", "cwd": w.path("project"), "message": { "content": "IMPORTMARK" } });
    fs::write(&log, row.to_string()).unwrap();
    // Where nobody may look: whoever tries says so.
    let shut = w.path("user/shut");
    fs::create_dir_all(&shut).unwrap();
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
    for path in [w.path("user/.claude"), w.path("does-not-exist"), shut.clone()] {
        let one = json!({ "source": "claude_code", "path": path });
        let mut all = one.clone();
        all["all"] = json!(true);
        for (method, params) in [
            ("v2.import.scan", json!({ "sources": [one] })),
            ("v2.import.scan", json!({})),
            ("v2.import.preview", one.clone()),
            ("v2.import.execute", json!({ "selections": [all] })),
            ("v2.import.turns", json!({ "session_id": "main" })),
            // Refused before it is known what was asked for.
            ("v2.import.execute", json!({ "nonsense": 1 })),
        ] {
            let e = d.call(method, params).await.unwrap_err();
            assert!(e.contains("ERR_ROLE_MODE_FORBIDDEN"), "{method}: {e}");
        }
    }
    fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
    let sessions = d.ok("v2.session.list", json!({ "include_archived": true })).await;
    assert!(!sessions.to_string().contains("claude_code"), "{sessions}");
    assert_eq!(w.on_disk("IMPORTMARK"), Some(log.clone()));
    fs::remove_file(&log).unwrap();
    assert_eq!(w.on_disk("IMPORTMARK"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replica_without_its_home_imports_nothing_either() {
    let w = World::new(None);
    let mut d = w.launch(REPLICA).await;
    nothing_is_imported_on_a_replica(&w, &mut d).await;
    d.stop().await;
}

/// A relay with a certificate of its own authority in front of `relay`. Returns URL and CA.
async fn tls_relay(relay: SocketAddr) -> (String, String) {
    use tokio_rustls::rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer, version::TLS13};
    let own = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(own.key_pair.serialize_der());
    let config = ServerConfig::builder_with_provider(wovra_net::pki::crypto_provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![own.cert.der().clone()], key.into())
        .unwrap();
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("wss://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let accept = accept.clone();
            tokio::spawn(async move {
                if let (Ok(mut a), Ok(mut b)) = (accept.accept(conn).await, TcpStream::connect(relay).await) {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    (url, own.cert.pem())
}

#[tokio::test(flavor = "multi_thread")]
async fn everything_that_asks_the_remote_home_takes_the_route_in_the_settings() {
    let (relay, url) = start_relay().await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let commit = w.git();
    let mut home = w.start().await;
    home.ok("v2.onboarding.skip_local", json!({})).await;
    let st = home.ok(CONFIGURE, plain(&url)).await;
    let (lan, fp) = (st["home"]["sync_addr"].clone(), st["home"]["home_cert_fp"].clone());
    let identity = pair_through_relay(&mut home, "Second Mac", "second-mac", &dead).await;
    let file = w.path("identity.json");
    fs::write(&file, serde_json::to_vec(&identity).unwrap()).unwrap();
    home.ok("m3.task.submit", m3_task("at-home", &commit)).await;

    let mut b = w.launch(Launch { identity: Some(file.clone()), ..REPLICA }).await;
    // Launched with an identity, as before there were settings.
    b.call("m3.task.list", json!({})).await.expect("the relay it was paired through");
    // There is no Home yet, so there is nothing to finish with.
    let s = b.ok("v2.onboarding.skip_local", json!({})).await;
    assert_eq!((&s["completed"], &s["current_step"]), (&json!(false), &json!(2)));
    // That was said to be offline, so also nothing else goes there.
    b.err("m3.task.list", json!({}), "ERR_REMOTE_HOME_NOT_CHOSEN").await;
    let to = |lan: Value, relay: Value, ca: Value| {
        json!({ "home_mode": "remote_self_hosted_home", "remote": {
            "device_id": "home-mac", "lan_addr": lan, "relay_url": relay, "relay_ca_pem": ca,
            "allow_insecure_loopback": true, "home_cert_fp": fp,
        }})
    };
    let none = Value::Null;

    // Only the local address: the relay it was paired through is not used in its place.
    let s = b.ok(SET, to(json!(dead), none.clone(), none.clone())).await;
    assert_ne!(s["home_activation"]["state"], "active");
    let st = b.ok("v2.home.status", json!({})).await;
    assert_eq!(st["remote"]["routes"], json!({ "lan": dead, "relay": null }));
    b.err("v2.onboarding.complete", json!({}), "ERR_REMOTE_HOME_NOT_CONNECTED").await;
    b.ok(SET, to(lan.clone(), none.clone(), none.clone())).await;
    assert_eq!(b.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    assert_eq!(b.ok("m3.task.list", json!({})).await["tasks"][0]["task_id"], "at-home");

    // Only a relay with a certificate of its own: both the replica and the management use it.
    let (tls, ca) = tls_relay(relay.local_addr()).await;
    b.ok(SET, to(none.clone(), json!(tls), json!(ca))).await;
    let st = b.home("over the own relay", |s| s["connection_state"] == "relay_connected").await;
    assert_eq!(st["remote"]["routes"], json!({ "lan": null, "relay": tls }));
    assert_eq!(b.ok("m3.task.list", json!({})).await["tasks"][0]["task_id"], "at-home");
    let (_, other_ca) = tls_relay(relay.local_addr()).await;
    b.ok(SET, to(none.clone(), json!(tls), json!(other_ca))).await;
    b.call("m3.task.list", json!({})).await.expect_err("the relay has another certificate");

    // After a reset no Home is chosen, so none is asked. That does not stand in the way of an update.
    b.ok("v2.onboarding.reset", json!({})).await;
    b.err("m3.task.list", json!({}), "ERR_REMOTE_HOME_NOT_CHOSEN").await;
    assert_eq!(b.ok("daemon.update.preflight", json!({})).await["can_install"], true);

    // An identity from before there was a relay. The local address in it is not tried silently.
    b.stop().await;
    let old = PairedIdentity { relay: None, sync_addr: lan.as_str().unwrap().to_owned(), ..identity };
    fs::write(&file, serde_json::to_vec(&old).unwrap()).unwrap();
    let again = Launch { name: "c", state_dir: "s3", identity: Some(file.clone()), ..REPLICA };
    let mut b = w.launch(again).await;
    b.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let s = b.ok(SET, to(none.clone(), json!(url), none.clone())).await;
    assert_eq!(s["home_activation"]["error"], "ERR_REMOTE_HOME_PAIR_AGAIN");
    assert_eq!((&s["home_activation"]["state"], &s["completed"]), (&json!("needs_pairing"), &json!(false)));
    let st = b.ok("v2.home.status", json!({})).await;
    assert_eq!(
        (&st["remote"]["link"]["state"], &st["remote"]["routes"]),
        (&json!("pairing_required"), &none)
    );
    b.err("m3.task.list", json!({}), "ERR_REMOTE_HOME_PAIR_AGAIN").await;
    b.stop().await;
    home.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_steps_are_not_over_with_a_home_that_is_not_there() {
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    assert_eq!(d.status().await["completed"], true);
    let remote = json!({ "home_mode": "remote_self_hosted_home", "remote": target(None) });
    let s = d.ok(SET, remote).await;
    assert_eq!((&s["completed"], &s["home_activation"]["state"]), (&json!(false), &json!("needs_relaunch")));
    d.err("m2.home.start", json!({}), "ERR_HOME_MODE_NOT_LOCAL").await;
    d.err("v2.onboarding.complete", json!({}), "ERR_HOME_MODE_NEEDS_RELAUNCH").await;
    d.stop().await;
    let mut d = w.start().await;
    d.err("m2.home.start", json!({}), "ERR_HOME_MODE_NOT_LOCAL").await;
    d.ok("v2.onboarding.reset", json!({})).await;
    d.ok("m2.home.start", json!({})).await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    assert_eq!(d.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cloud_home_is_not_asked_where_another_home_decides() {
    let mut w = World::new(None);
    w.cloud = Arc::new(TestCloud);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok("m2.home.start", json!({})).await;
    d.ok("m2.home.stop", json!({})).await;
    let cloud = json!({ "home_mode": "cloud_managed_home", "accept_trust_boundary": true });
    d.err(SET, cloud, "ERR_ROLE_MODE_CONFLICT").await;
    assert_eq!(d.status().await["home_mode"], LOCAL);
    d.ok("m2.home.start", json!({})).await;
    d.stop().await;
}

/// Both are the account "local" and the workspace "w1", as every machine is at first.
#[tokio::test(flavor = "multi_thread")]
async fn two_machines_with_the_same_names_stay_home_and_replica() {
    for mode in [DaemonRoleMode::EmbeddedHome, DaemonRoleMode::StandaloneHomeService] {
        let w = World::new(None);
        let at_home = || Launch { mode: Some(mode), ..Default::default() };
        let mut a = w.launch(at_home()).await;
        a.ok("v2.onboarding.skip_local", json!({})).await;
        let named = a.ok("m2.home.status", json!({})).await["home_id"].clone();
        a.ok("m2.home.start", json!({})).await;
        let st = a.ok("v2.home.status", json!({})).await["home"].clone();
        assert_eq!(st["home_id"], named, "it was named before it was started");
        let identity = pair_directly(&mut a, "Second Mac", "second-mac").await;
        let file = w.path("identity.json");
        fs::write(&file, serde_json::to_vec(&identity).unwrap()).unwrap();

        let replica = |mode| Launch { mode, identity: Some(file.clone()), ..REPLICA };
        let mut b = w.launch(replica(REPLICA.mode)).await;
        assert_eq!(b.ok("m2.home.status", json!({})).await["home_id"], Value::Null, "it is no Home");
        b.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
        let target = json!({
            "device_id": "home-mac", "lan_addr": st["sync_addr"], "home_cert_fp": st["home_cert_fp"],
        });
        b.ok(SET, json!({ "home_mode": "remote_self_hosted_home", "remote": target })).await;
        // Then it starts again, with and without naming its mode, and goes on every time.
        for (i, again) in [None, Some(REPLICA.mode), Some(None)].into_iter().enumerate() {
            if let Some(mode) = again {
                b.stop().await;
                b = w.launch(replica(mode)).await;
            }
            b.home("connected", |s| s["remote"]["link"]["state"] == "connected").await;
            let text = format!("text {i}");
            let rt = a.state.m2_home_runtime_for_test().await.unwrap();
            rt.submit_as_operator(&format!("task-{i}"), "main", &text).unwrap();
            let client = b.state.desktop_client_for_test();
            let arrived = || client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == text);
            for _ in 0..200 {
                if arrived() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(arrived(), "{mode} {i}: it does not go on");
            let from = wovra_store::replica_origin(&w.path("b.db")).unwrap().unwrap().home_id;
            assert_eq!(json!(from), named);
        }
        b.stop().await;
        // The Home is the same one after a restart.
        a.stop().await;
        let mut a = w.launch(at_home()).await;
        a.ok("m2.home.start", json!({})).await;
        assert_eq!(a.ok("m2.home.status", json!({})).await["home_id"], named);
        a.stop().await;

        let refused = |l: Launch<'_>| {
            let e = DaemonState::open(w.config(l)).err().expect("it was opened").to_string();
            assert!(e.contains("ERR_ROLE_MODE_CONFLICT"), "{e}");
        };
        // The Home does not become a replica, also not if the record of its role is lost.
        refused(Launch { mode: REPLICA.mode, ..Default::default() });
        for e in fs::read_dir(w.path("state").join("roles")).unwrap().flatten() {
            if e.path().extension().is_some_and(|x| x == "json") {
                fs::remove_file(e.path()).unwrap();
            }
        }
        refused(Launch { mode: REPLICA.mode, ..Default::default() });
        // Nor does its data become that of a new Home.
        for suffix in ["", "-wal", "-shm"] {
            let _ = fs::copy(w.path(&format!("a.db{suffix}")), w.path(&format!("c.db{suffix}")));
        }
        refused(Launch { name: "c", state_dir: "s3", mode: Some(mode), identity: None, workspace: "w1" });
        refused(Launch { name: "c", state_dir: "s3", mode: Some(mode), identity: None, workspace: "w1" });
        // Named again, it is the Home it was.
        let mut a = w.launch(at_home()).await;
        assert_eq!(a.ok("m2.home.status", json!({})).await["home_id"], named);
        a.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn of_many_changes_only_the_last_connection_is_left() {
    let (_relay, url) = start_relay().await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut home = w.start().await;
    home.ok("v2.onboarding.skip_local", json!({})).await;
    let st = home.ok(CONFIGURE, plain(&url)).await;
    let (lan, fp) = (st["home"]["sync_addr"].clone(), st["home"]["home_cert_fp"].clone());
    let identity = pair_through_relay(&mut home, "Second Mac", "second-mac", &dead).await;
    let file = w.path("identity.json");
    fs::write(&file, serde_json::to_vec(&identity).unwrap()).unwrap();
    let mut b = w.launch(Launch { name: "a2", identity: Some(file), ..REPLICA }).await;
    b.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let to = |lan: &Value| {
        json!({ "home_mode": "remote_self_hosted_home", "remote": {
            "device_id": "home-mac", "lan_addr": lan, "home_cert_fp": fp,
        }})
    };
    let sock = w.path("a2.sock");
    let other = |method: &'static str, params: Value| {
        let sock = sock.clone();
        tokio::spawn(async move {
            let mut client = UnixStream::connect(sock).await.unwrap();
            ask(&mut client, 1, method, params).await
        })
    };
    // Some of these hang while connecting, some connect, some are taken back.
    let mut all = vec![];
    for i in 0..4 {
        all.push(other(SET, to(&json!(dead))));
        tokio::time::sleep(Duration::from_millis(30 * i)).await;
        all.push(other(SET, to(&lan)));
        tokio::time::sleep(Duration::from_millis(40)).await;
        all.push(other("v2.onboarding.reset", json!({})));
        all.push(other("v2.onboarding.skip_local", json!({ "continue_setup": true })));
    }
    for a in all {
        // Between a reset and the next step there is nothing to choose a Home for.
        if let Err(e) = a.await.unwrap() {
            assert!(e.contains("ERR_ONBOARDING_STEP"), "{e}");
        }
    }
    b.ok("v2.onboarding.reset", json!({})).await;
    b.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    assert_eq!(b.ok("v2.home.status", json!({})).await["remote"]["link"]["state"], "inactive");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.ok("v2.home.status", json!({})).await["remote"]["link"]["state"], "inactive", "a late one");

    b.ok(SET, to(&lan)).await;
    b.home("the last one", |s| s["remote"]["link"]["state"] == "connected").await;
    // It stays, and the replica really uses it.
    let rt = home.state.m2_home_runtime_for_test().await.unwrap();
    rt.submit_as_operator("task-1", "main", "after all changes").unwrap();
    let client = b.state.desktop_client_for_test();
    for _ in 0..100 {
        let page = client.page("main", None, 20).unwrap();
        if page.blocks.iter().any(|b| b.text == "after all changes") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == "after all changes"));

    // Revoked while the settings are being changed: it is not connected and not finished.
    assert_eq!(b.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    let change = other(SET, to(&lan));
    drop(rt);
    home.ok("v2.home.revoke_device", json!({ "device_id": "second-mac" })).await;
    let _ = change.await.unwrap();
    b.home("revoked", |s| s["remote"]["link"]["state"] == "revoked").await;
    let s = b.status().await;
    assert_eq!((&s["completed"], &s["home_activation"]["state"]), (&json!(false), &json!("revoked")));
    b.err("v2.onboarding.complete", json!({}), "ERR_DEVICE_REVOKED").await;
    b.stop().await;
    home.stop().await;
}

// --------------------------------------------------------------------------------- Revocation

/// Pairs a device in the local network.
async fn pair_directly(d: &mut Running, name: &str, id: &str) -> PairedIdentity {
    let offer = d.ok("v2.home.pairing_payload", json!({ "ttl_secs": 120 })).await;
    let parsed = ParsedOffer::parse(offer["payload"].as_str().unwrap(), now_wall_ms()).unwrap();
    let session = pair_begin_v2(&serde_json::to_string(&parsed.qr).unwrap(), name, None).await.unwrap();
    let approve = json!({
        "pairing_id": session.pairing_id, "short_code": session.short_code, "device_id": id,
        "roles": ["read", "submit"], "session_access": { "mode": "all" },
    });
    d.ok("m2.pairing.approve", approve).await;
    pair_finish_v2(&session, Duration::from_secs(10), None, |_| Ok(())).await.unwrap().identity
}

/// The entry of a device at its account, where it has another name.
fn listed_as(id: &str, identity: &PairedIdentity) -> Value {
    let key = wovra_net::pki::ed25519_pubkey_from_pem(&identity.client_key_pem).unwrap();
    json!({
        "device_id": id, "display_name": "Phone", "platform": "ios", "role": "ios_companion",
        "online": true, "last_seen_ms": 1, "lan_addrs": [], "relay_ticket_id": null,
        "ed25519_pubkey": URL_SAFE_NO_PAD.encode(key), "revoked": false,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_says_who_confirmed_it_and_is_finished_later() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let revoke = "v2.home.revoke_device";

    // Paired, and the Home is stopped at once: nothing but its own records knows the device.
    let phone = pair_directly(&mut d, "iPhone", "home-id-1").await;
    d.ok("m2.home.stop", json!({})).await;
    service.with(|s| s.devices.push(listed_as("phone-own-id", &phone)));
    // The account calls it something else. The key connects both.
    let r = d.ok(revoke, json!({ "device_id": "phone-own-id" })).await;
    assert_eq!(
        (&r["home"], &r["account"], &r["relay"]),
        (&json!("revoked"), &json!("revoked"), &json!("not_used"))
    );
    assert_eq!((&r["revoked"], &r["complete"]), (&json!(true), &json!(true)));
    assert_eq!(d.ok("v2.home.status", json!({})).await["home"]["running"], false, "the Home stays stopped");
    let st = d.ok("m2.home.start", json!({})).await;
    let addr = d.ok("v2.home.status", json!({})).await["home"]["sync_addr"].as_str().unwrap().to_owned();
    let refused =
        connect(&w, "phone", &PairedIdentity { sync_addr: addr, ..phone }).await.err().expect("refused");
    assert!(refused.to_string().contains("CertificateRevoked"), "{refused} {st}");

    // The account is away. The Home acts, and nobody claims that the account did.
    let tablet = pair_directly(&mut d, "iPad", "home-id-2").await;
    service.with(|s| s.devices.push(listed_as("tablet-own-id", &tablet)));
    d.ok("v2.home.devices", json!({})).await;
    service.with(|s| s.down = true);
    let r = d.ok(revoke, json!({ "device_id": "tablet-own-id" })).await;
    assert_eq!((&r["home_revoked"], &r["account_revoked"]), (&json!(true), &json!(false)));
    assert_eq!((&r["pending"], &r["complete"]), (&json!(["account"]), &json!(false)));
    assert_eq!(r["account_error"], "ERR_ACCOUNT_SERVICE_UNAVAILABLE");
    let e = d.err(revoke, json!({ "device_id": "never-seen" }), "ERR_ACCOUNT_SERVICE_UNAVAILABLE").await;
    assert!(e.contains("could not be asked"), "{e}");
    d.stop().await;
    service.with(|s| s.down = false);
    let mut d = w.start().await;
    d.status().await;
    let gone =
        |s: &Account| s.devices.iter().any(|x| x["device_id"] == "tablet-own-id" && x["revoked"] == true);
    for _ in 0..100 {
        if service.with(|s| gone(s)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(service.with(|s| gone(s)), "it was not tried again");

    // Only the account knows this one. That is no reason to say that it is locked out here.
    service.with(|s| s.devices.push(listed_as("elsewhere", &other_identity())));
    let r = d.ok(revoke, json!({ "device_id": "elsewhere" })).await;
    assert_eq!(
        (&r["home"], &r["account"], &r["revoked"]),
        (&json!("not_paired"), &json!("revoked"), &json!(false))
    );
    let said = d.events();
    let event = said.lines().rfind(|l| l.starts_with("home.devices_changed")).unwrap();
    assert!(event.contains("\"revoked\":false") && !event.contains("\"revoked\":true"), "{event}");
    d.stop().await;
}

fn other_identity() -> PairedIdentity {
    PairedIdentity {
        workspace: "w1".into(),
        device_id: "x".into(),
        home_cert_pem: String::new(),
        client_cert_pem: String::new(),
        client_key_pem: rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap().serialize_pem(),
        sync_addr: String::new(),
        home_cert_fp: String::new(),
        relay: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_is_away_hears_about_a_revocation_later() {
    let (relay, _) = start_relay().await;
    let (proxy, open) = switchable_proxy(relay.local_addr()).await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok(CONFIGURE, plain(&proxy)).await;
    pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
    d.ok("m2.home.stop", json!({})).await;
    open.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!(
        (&r["home"], &r["relay"], &r["pending"]),
        (&json!("revoked"), &json!("pending"), &json!(["relay"]))
    );
    assert_eq!(
        (&r["relay_route_revoked"], &r["relay_error"]),
        (&json!(false), &json!("ERR_RELAY_UNAVAILABLE"))
    );
    open.store(true, std::sync::atomic::Ordering::SeqCst);
    d.ok("m2.home.start", json!({})).await;
    d.home("the relay is back", |s| s["connection_state"] == "relay_connected").await;
    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!((&r["relay"], &r["complete"]), (&json!("revoked"), &json!(true)), "{r}");
    d.stop().await;
}

/// Passes connections on to `to` while it is switched on.
async fn switchable_proxy(to: SocketAddr) -> (String, Arc<std::sync::atomic::AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let on = Arc::clone(&open);
    tokio::spawn(async move {
        while let Ok((mut a, _)) = listener.accept().await {
            if on.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::spawn(async move {
                    if let Ok(mut b) = TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    }
                });
            }
        }
    });
    (url, open)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_list_of_devices_comes_in_pages_every_reader_accepts() {
    let service = AccountService::start().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();
    let entry = |i: usize, addrs: usize| {
        json!({
            "device_id": format!("d-{i:03}"), "display_name": "x", "platform": "ios", "role": "ios_companion",
            "online": false, "last_seen_ms": null, "relay_ticket_id": null, "ed25519_pubkey": null,
            "revoked": false, "lan_addrs": vec![format!("{}.example:1", "a".repeat(60)); addrs],
        })
    };
    // The account may have as many as fit into one answer. This computer comes on top.
    for (count, addrs) in [(256, 0), (256, 8)] {
        service.with(|s| s.devices = (0..count).map(|i| entry(i, addrs)).collect());
        let (mut ids, mut offset, mut pages) = (std::collections::BTreeSet::new(), json!(0), 0);
        while !offset.is_null() {
            let page = d.ok("v2.home.devices", json!({ "offset": offset })).await;
            assert_eq!((&page["account_error"], &page["total"]), (&Value::Null, &json!(count + 1)));
            let read = wovra_net::DeviceDirectory::parse(&page.to_string()).expect("a readable page");
            ids.extend(read.devices.into_iter().map(|x| x.device_id));
            offset = page["next_offset"].clone();
            pages += 1;
        }
        assert_eq!((ids.len(), pages > 1), (count + 1, true));
    }
    d.stop().await;
}

// ------------------------------------------------------------------------- What comes in between

/// While it is told to wait, choosing the cloud holds the settings of the Home. Whoever wants to
/// change them meanwhile gets there in the order of asking.
#[derive(Debug, Default)]
struct SlowCloud {
    entered: std::sync::atomic::AtomicBool,
    go: std::sync::atomic::AtomicBool,
}

impl CloudHomeConnector for SlowCloud {
    fn trust_boundary(&self) -> CloudTrustBoundary {
        TestCloud.trust_boundary()
    }
    fn activate(&self) -> Result<(), M1Error> {
        self.entered.store(true, std::sync::atomic::Ordering::SeqCst);
        // Not for ever, or a test that fails meanwhile would never end.
        for _ in 0..2000 {
            if self.go.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(M1Error::new(wovra_m1::ErrorCode::UpstreamUnavailable, "ERR_TEST_CLOUD: refused"))
    }
}

/// Runs `calls` in exactly this order, all of them asked for before the first one may begin.
async fn all_at_once(
    d: &Running,
    w: &World,
    cloud: &SlowCloud,
    calls: Vec<(&'static str, Value)>,
) -> Vec<Result<Value, String>> {
    use std::sync::atomic::Ordering::SeqCst;
    cloud.entered.store(false, SeqCst);
    cloud.go.store(false, SeqCst);
    let choice = json!({ "home_mode": "cloud_managed_home", "accept_trust_boundary": true });
    let first = d.meanwhile(w, SET, choice);
    while !cloud.entered.load(SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut waiting = vec![];
    for (method, params) in calls {
        waiting.push(d.meanwhile(w, method, params));
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(waiting.iter().all(|t| !t.is_finished()), "somebody did not wait");
    cloud.go.store(true, SeqCst);
    assert!(first.await.unwrap().unwrap_err().contains("ERR_TEST_CLOUD"));
    let mut out = vec![];
    for t in waiting {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn a_choice_made_before_a_reset_has_no_effect_after_it() {
    let cloud = Arc::new(SlowCloud::default());
    let mut w = World::new(None);
    w.cloud = Arc::clone(&cloud) as Arc<dyn CloudHomeConnector>;
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let remote = json!({ "home_mode": "remote_self_hosted_home", "remote": target(None) });
    let calls = vec![("v2.onboarding.reset", json!({})), (SET, remote)];
    let r = all_at_once(&d, &w, &cloud, calls).await;
    assert!(r[0].is_ok() && r[1].as_ref().unwrap_err().contains("ERR_ONBOARDING_STEP"), "{r:?}");
    let s = d.status().await;
    assert_eq!((&s["home_mode"], &s["auth_mode"]), (&Value::Null, &json!("uninitialized")));
    assert_eq!(d.ok("v2.home.status", json!({})).await["remote"], Value::Null, "the choice was saved");
    // The Home may be started here: nobody left it to another one.
    d.ok("m2.home.start", json!({})).await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn starting_and_stopping_the_home_waits_for_its_settings() {
    let (_relay, url) = start_relay().await;
    let cloud = Arc::new(SlowCloud::default());
    let mut w = World::new(None);
    w.cloud = Arc::clone(&cloud) as Arc<dyn CloudHomeConnector>;
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    // Started just before the relay is configured: it does not go on without the relay. Stopped
    // and started again, it uses what is in the settings by then.
    let on = json!({ "relay_url": url, "allow_insecure_loopback": true, "start_home": false });
    let calls = vec![
        ("m2.home.start", json!({})),
        (CONFIGURE, on),
        ("m2.home.stop", json!({})),
        (CONFIGURE, json!({ "enabled": false })),
        ("m2.home.start", json!({})),
    ];
    let r = all_at_once(&d, &w, &cloud, calls).await;
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    let st = d.ok("v2.home.status", json!({})).await;
    assert_eq!((&st["home"]["running"], &st["relay"]["link"]), (&json!(true), &Value::Null), "{st}");
    assert_eq!((&st["relay"]["url"], &st["relay"]["enabled"]), (&json!(url), &json!(false)));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_home_always_runs_as_its_settings_say_and_never_stops_under_a_task() {
    let (_relay, url) = start_relay().await;
    let w = World::new(None);
    let commit = w.git();
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok(CONFIGURE, plain(&url)).await;
    for round in 0..8u64 {
        let mut all = vec![];
        for i in 0..12u64 {
            let (method, params) = match i % 4 {
                0 => ("m2.home.start", json!({})),
                1 => (CONFIGURE, json!({ "enabled": (i + round) % 8 < 4, "start_home": i > 5 })),
                2 => ("m2.home.stop", json!({})),
                _ => (CONFIGURE, json!({ "enabled": (i + round) % 8 >= 4 })),
            };
            all.push(d.meanwhile(&w, method, params));
            tokio::time::sleep(Duration::from_millis((i * 7 + round * 3) % 11)).await;
        }
        for a in all {
            a.await.unwrap().unwrap();
        }
        d.ok("m2.home.start", json!({})).await;
        let st = d.ok("v2.home.status", json!({})).await;
        let uses = !st["relay"]["link"].is_null();
        assert_eq!(st["relay"]["enabled"], uses, "round {round}: started with old settings: {st}");
    }

    // With a task on it, no order of these stops the Home to configure it.
    d.ok("m2.home.stop", json!({})).await;
    d.ok(CONFIGURE, json!({ "enabled": false })).await;
    let start = d.meanwhile(&w, "m2.home.start", json!({}));
    let first = d.meanwhile(&w, CONFIGURE, json!({ "enabled": true }));
    start.await.unwrap().unwrap();
    first.await.unwrap().unwrap();
    d.ok("m3.task.submit", m3_task("queued", &commit)).await;
    // It waits for a runner. A Home that starts again keeps it.
    d.ok(CONFIGURE, json!({ "enabled": false })).await;
    let list = d.ok("m3.task.list", json!({})).await;
    assert_eq!(list["tasks"][0]["task_id"], "queued");
    // While an update holds the gate, neither the Home nor its settings change.
    let p = d.ok("daemon.update.preflight", json!({ "pause_new_tasks": true })).await;
    assert_eq!(p["paused_new_tasks"], true, "{p}");
    let before = d.ok("v2.home.status", json!({})).await;
    d.err(CONFIGURE, json!({ "enabled": true }), "ERR_DAEMON_DRAINING").await;
    let after = d.ok("v2.home.status", json!({})).await;
    assert_eq!((&before["relay"], &before["home"]), (&after["relay"], &after["home"]));
    d.stop().await;
}

// ------------------------------------------------------------------------------- Signing out

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_counts_at_once_and_the_tokens_follow_until_they_are_gone() {
    for fault in ["delete", "delete first", "delete 1"] {
        let service = AccountService::start().await;
        let w = World::new(Some(service.config()));
        let mut d = w.start().await;
        sign_in(&mut d, None).await.unwrap();
        d.ok(SET, json!({ "home_mode": LOCAL })).await;
        d.ok("v2.onboarding.complete", json!({})).await;
        // Two sessions are in the storage: the one before could not be removed.
        w.secrets.fail("delete");
        sign_in(&mut d, None).await.unwrap();
        assert_eq!(w.secrets.all().len(), 2);

        w.secrets.fail(fault);
        d.err("v2.onboarding.reset", json!({}), "ERR_SECURE_STORAGE").await;
        // Whichever of them is gone: nobody is signed in with a session that cannot be read.
        let left = if fault == "delete" { 2 } else { 1 };
        assert_eq!(w.secrets.all().len(), left, "{fault}");
        let s = d.status().await;
        assert_eq!((&s["auth_mode"], &s["account"]), (&json!("uninitialized"), &Value::Null), "{fault}");
        assert_eq!((&s["completed"], &s["session_cleanup_pending"]), (&json!(false), &json!(true)));
        let asked = service.with(|s| s.asked("/v1/devices "));
        assert_eq!(d.ok("v2.home.devices", json!({})).await["account_error"], Value::Null);
        assert_eq!(service.with(|s| s.asked("/v1/devices ")), asked, "the account was still used");
        // The daemon ends here, and the next one finishes it without being asked.
        d.stop().await;
        w.secrets.fail("");
        let mut d = w.start().await;
        assert_eq!(d.status().await["auth_mode"], "uninitialized");
        for _ in 0..100 {
            if w.secrets.all().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(w.secrets.all().is_empty(), "{fault}: tokens are left");
        assert_eq!(d.status().await["session_cleanup_pending"], false);
        // Asked for again, it is simply done.
        d.ok("v2.onboarding.reset", json!({})).await;
        d.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_stays_with_the_account_it_was_asked_for() {
    let (one, two) = (AccountService::start().await, AccountService::start().await);
    two.with(|s| s.who = "acc-2".into());
    let phone = listed_as("phone", &other_identity());
    for s in [&one, &two] {
        s.with(|s| s.devices.push(phone.clone()));
    }
    // Every request renews the session first, one after the other.
    one.with(|s| s.lives_secs = 1);
    let w = World::new(Some(one.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();
    let last = one.with(|s| {
        s.hold_list = s.asked("/v1/devices ") + 2;
        s.hold_list
    });
    let late = d.meanwhile(&w, "v2.home.revoke_device", json!({ "device_id": "phone" }));
    while one.with(|s| s.asked("/v1/devices ")) < last {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Its last list is on the way. Somebody else renews the session meanwhile, so that with the
    // list in hand it has to wait for its turn before it can revoke anything.
    let before = one.with(|s| {
        s.hold = true;
        s.held
    });
    let other = d.meanwhile(&w, "v2.home.devices", json!({}));
    while one.with(|s| s.held) == before {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    one.with(|s| s.hold_list = 0);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Exactly now another account takes over, which has a device of the same name.
    sign_in(&mut d, Some(&two)).await.unwrap();
    assert!(!late.is_finished());
    one.with(|s| (s.hold, s.lives_secs) = (false, 3600));
    assert!(other.await.unwrap().unwrap_err().contains("ERR_ACCOUNT_CHANGED"));
    let r = late.await.unwrap().unwrap();
    assert_eq!((&r["account"], &r["revoked"]), (&json!("pending"), &json!(false)));
    assert_eq!(r["account_error"], "ERR_ACCOUNT_CHANGED");
    assert_eq!(two.with(|s| s.asked("/v1/devices/revoke")), 0, "the other account was asked");
    assert!(!one.with(|s| s.revoked("phone")) && !two.with(|s| s.revoked("phone")));

    // For the second account it is a matter of its own and does not replace the first one.
    d.ok("v2.home.devices", json!({})).await;
    two.with(|s| s.down = true);
    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!(r["pending"], json!(["account"]));
    two.with(|s| s.down = false);
    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!((&r["account"], &r["complete"]), (&json!("revoked"), &json!(true)));
    assert!(two.with(|s| s.revoked("phone")) && !one.with(|s| s.revoked("phone")));

    // Back at the first account, what was asked for there is finished.
    sign_in(&mut d, Some(&one)).await.unwrap();
    d.stop().await;
    let mut d = w.start().await;
    d.status().await;
    for _ in 0..100 {
        if one.with(|s| s.revoked("phone")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(one.with(|s| s.revoked("phone")), "it was forgotten");
    d.stop().await;
}

// ------------------------------------------------------------------- Offline with a Home elsewhere

#[tokio::test(flavor = "multi_thread")]
async fn working_offline_also_leaves_a_home_elsewhere() {
    let (_relay, url) = start_relay().await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut home = w.start().await;
    home.ok("v2.onboarding.skip_local", json!({})).await;
    let st = home.ok(CONFIGURE, plain(&url)).await;
    let (lan, fp) = (st["home"]["sync_addr"].clone(), st["home"]["home_cert_fp"].clone());
    let identity = pair_through_relay(&mut home, "Second Mac", "second-mac", &dead).await;
    let file = w.path("identity.json");
    fs::write(&file, serde_json::to_vec(&identity).unwrap()).unwrap();
    let online = |st: &Value| {
        let all = st["devices"].as_array().unwrap();
        all.iter().any(|d| d["device_id"] == "second-mac" && d["connected"] == true)
    };

    let mut b = w.launch(Launch { identity: Some(file.clone()), ..REPLICA }).await;
    b.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    let to = json!({ "home_mode": "remote_self_hosted_home", "remote": {
        "device_id": "home-mac", "lan_addr": lan, "home_cert_fp": fp,
    }});
    b.ok(SET, to).await;
    assert_eq!(b.ok("v2.onboarding.complete", json!({})).await["completed"], true);
    b.home("connected", |s| s["remote"]["link"]["state"] == "connected").await;
    b.ok("m3.task.list", json!({})).await;
    assert!(online(&home.ok("m2.home.status", json!({})).await));

    let s = b.ok("v2.onboarding.skip_local", json!({})).await;
    assert_eq!((&s["mode"], &s["completed"]), (&json!("local_only"), &json!(false)));
    assert_eq!((&s["home_mode"], &s["home_activation"]["state"]), (&Value::Null, &json!("not_chosen")));
    for _ in 0..100 {
        if !online(&home.ok("m2.home.status", json!({})).await) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!online(&home.ok("m2.home.status", json!({})).await), "it is still connected");
    b.stop().await;

    // The replica of this daemon belongs to the other Home by now, and two Homes with the same
    // default names cannot be told apart when it is opened again. Only the settings matter here.
    fs::remove_file(w.path("b.db")).unwrap();
    for f in ["b.db-wal", "b.db-shm"] {
        let _ = fs::remove_file(w.path(f));
    }
    let mut b = w.launch(Launch { identity: Some(file), ..REPLICA }).await;
    assert_eq!(b.status().await["completed"], false);
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let st = b.ok("v2.home.status", json!({})).await;
        assert_eq!(
            (&st["remote"]["link"]["state"], &st["remote"]["routes"]),
            (&json!("inactive"), &Value::Null)
        );
        assert!(!online(&home.ok("m2.home.status", json!({})).await), "it connected by itself");
    }
    b.err("m3.task.list", json!({}), "ERR_REMOTE_HOME_NOT_CHOSEN").await;
    b.err("v2.onboarding.complete", json!({}), "ERR_ONBOARDING_STEP").await;
    // The target was not forgotten. The user can choose it again.
    b.ok(SET, json!({ "home_mode": "remote_self_hosted_home" })).await;
    b.home("again", |s| s["remote"]["link"]["state"] == "connected").await;
    b.stop().await;
    home.stop().await;
}

// ------------------------------------------------------------------------- Relays that were left

#[tokio::test(flavor = "multi_thread")]
async fn only_the_relay_that_let_a_device_through_can_confirm_that_it_stopped() {
    use std::sync::atomic::Ordering::SeqCst;
    let service = AccountService::start().await;
    let ((relay_a, _), (_relay_b, b)) = (start_relay().await, start_relay().await);
    let (a, open) = switchable_proxy(relay_a.local_addr()).await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(Some(service.config()));
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok(CONFIGURE, plain(&a)).await;
    pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
    d.ok("m2.home.stop", json!({})).await;
    open.store(false, SeqCst);
    let revoke = "v2.home.revoke_device";
    let phone = json!({ "device_id": "phone" });
    let first = d.ok(revoke, phone.clone()).await;
    assert_eq!((&first["home"], &first["relay"]), (&json!("revoked"), &json!("pending")));
    let still_open = |r: &Value, why: &str| {
        assert_eq!((&r["home"], &r["relay"]), (&json!("revoked"), &json!("pending")), "{r}");
        assert_eq!((&r["pending"], &r["complete"]), (&json!(["relay"]), &json!(false)));
        assert_eq!((&r["relay_error"], &r["relay_route_revoked"]), (&json!(why), &json!(false)));
        let relays = json!([{ "relay_url": a, "confirmed_generation": null }]);
        assert_eq!((&r["relays"], &r["relay_ticket_id"]), (&relays, &first["relay_ticket_id"]));
        assert_eq!(r["policy_generation"], first["policy_generation"], "another revocation");
    };
    still_open(&first, "ERR_RELAY_UNAVAILABLE");

    // Another relay is used now, and it is told as well. That is not the one that matters.
    let st = d.ok(CONFIGURE, plain(&b)).await;
    assert_eq!(st["connection_state"], "relay_connected");
    still_open(&d.ok(revoke, phone.clone()).await, "ERR_RELAY_NOT_IN_USE");
    // Switched off, and then removed from the settings.
    d.ok(CONFIGURE, json!({ "enabled": false })).await;
    still_open(&d.ok(revoke, phone.clone()).await, "ERR_RELAY_NOT_IN_USE");
    d.ok(CONFIGURE, json!({ "relay_url": null })).await;
    still_open(&d.ok(revoke, phone.clone()).await, "ERR_RELAY_NOT_IN_USE");
    // Nor does a restart or another account change that, or connect to it.
    d.stop().await;
    open.store(true, SeqCst);
    let mut d = w.start().await;
    d.ok("v2.onboarding.reset", json!({})).await;
    sign_in(&mut d, None).await.unwrap();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let r = d.ok(revoke, phone.clone()).await;
    assert_eq!((&r["relay"], &r["account"]), (&json!("pending"), &json!("not_listed")));
    let st = d.ok("v2.home.status", json!({})).await;
    assert_eq!((&st["relay"], &st["home"]["running"]), (&Value::Null, &json!(false)));

    // Only when the user goes back to it, it hears of it and confirms it.
    let st = d.ok(CONFIGURE, plain(&a)).await;
    assert_eq!(st["connection_state"], "relay_connected");
    let r = d.ok(revoke, phone).await;
    assert_eq!((&r["relay"], &r["complete"]), (&json!("revoked"), &json!(true)), "{r}");
    let confirmed = r["relays"][0]["confirmed_generation"].as_u64().unwrap();
    assert!(confirmed >= first["policy_generation"].as_u64().unwrap());
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_relay_that_knew_a_device_has_to_confirm() {
    let ((_relay_a, a), (_relay_b, b)) = (start_relay().await, start_relay().await);
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok(CONFIGURE, plain(&a)).await;
    pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
    // Moved to another relay, the device is allowed there too.
    assert_eq!(d.ok(CONFIGURE, plain(&b)).await["connection_state"], "relay_connected");
    let r = d.ok("v2.home.revoke_device", json!({ "device_id": "phone" })).await;
    assert_eq!((&r["relay"], &r["relay_error"]), (&json!("pending"), &json!("ERR_RELAY_NOT_IN_USE")));
    for relay in r["relays"].as_array().unwrap() {
        assert_eq!(relay["confirmed_generation"].is_u64(), relay["relay_url"] == json!(b), "{r}");
    }
    assert_eq!(r["relays"].as_array().unwrap().len(), 2);
    d.stop().await;
}

/// Everything that is asked for belongs to whoever was signed in then, also if it had to wait.
async fn a_revocation_that_waits_for_its_turn_is_void_after(again: bool) {
    let (one, two) = (AccountService::start().await, AccountService::start().await);
    two.with(|s| s.who = "acc-2".into());
    for s in [&one, &two] {
        s.with(|s| s.devices.extend(["phone", "tablet"].map(|id| listed_as(id, &other_identity()))));
    }
    let next = if again { &one } else { &two };
    let w = World::new(Some(one.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();
    // The first one has its turn and waits for the list of the account.
    let first_list = one.with(|s| {
        s.hold_list = s.asked("/v1/devices ") + 1;
        s.hold_list
    });
    let revoke = "v2.home.revoke_device";
    let first = d.meanwhile(&w, revoke, json!({ "device_id": "phone" }));
    while one.with(|s| s.asked("/v1/devices ")) < first_list {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let second = d.meanwhile(&w, revoke, json!({ "device_id": "tablet" }));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!second.is_finished(), "it did not wait");
    sign_in(&mut d, Some(next)).await.unwrap();
    one.with(|s| s.hold_list = 0);
    for late in [first, second] {
        let e = late.await.unwrap().unwrap_err();
        assert!(e.contains("ERR_ACCOUNT_CHANGED"), "{e}");
    }
    // Nor is it left for later.
    d.stop().await;
    let mut d = w.start().await;
    d.status().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for s in [&one, &two] {
        assert_eq!(s.with(|s| s.asked("/v1/devices/revoke")), 0, "somebody else's sign-in was used");
    }
    // Whoever is there now can ask for it.
    let r = d.ok(revoke, json!({ "device_id": "tablet" })).await;
    assert_eq!(r["account"], "revoked");
    assert!(next.with(|s| s.revoked("tablet") && !s.revoked("phone")));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_revocation_does_not_use_another_account() {
    a_revocation_that_waits_for_its_turn_is_void_after(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_waiting_revocation_does_not_use_a_later_sign_in_of_the_same_account() {
    a_revocation_that_waits_for_its_turn_is_void_after(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_shown_the_devices_of_the_account_before() {
    let (one, two) = (AccountService::start().await, AccountService::start().await);
    let mut hidden = listed_as("only-of-one", &other_identity());
    hidden["lan_addrs"] = json!(["192.168.77.7:4242"]);
    one.with(|s| s.devices.push(hidden));
    two.with(|s| s.who = "acc-2".into());
    let w = World::new(Some(one.config()));
    let mut d = w.start().await;
    sign_in(&mut d, None).await.unwrap();
    let devices = "v2.home.devices";
    let shows = |answer: &str| answer.contains("only-of-one") || answer.contains("192.168.77.7");
    assert!(shows(&d.ok(devices, json!({})).await.to_string()));

    // One list is on its way when the other account takes over.
    let list = one.with(|s| {
        s.hold_list = s.asked("/v1/devices ") + 1;
        s.hold_list
    });
    let late = d.meanwhile(&w, devices, json!({}));
    while one.with(|s| s.asked("/v1/devices ")) < list {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sign_in(&mut d, Some(&two)).await.unwrap();
    one.with(|s| s.hold_list = 0);
    let late = late.await.unwrap().expect_err("it was answered for the account before");
    assert!(late.contains("ERR_ACCOUNT_CHANGED") && !shows(&late), "{late}");
    assert!(!shows(&d.ok(devices, json!({})).await.to_string()));
    // Neither when its own service cannot be asked.
    two.with(|s| s.down = true);
    let r = d.ok(devices, json!({})).await;
    assert!(r["account_error"].is_string() && !shows(&r.to_string()), "{r}");

    // Nothing of it is left for a later sign-in at the first account either.
    let file = home_file(&w, "v2_account_devices");
    let db = rusqlite::Connection::open(file).unwrap();
    let kept: Vec<String> = db
        .prepare("SELECT body FROM v2_account_devices")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!shows(&kept.join("\n")));
    // The sign-in that is there still has its own when its service is away.
    two.with(|s| {
        s.down = false;
        s.devices.push(listed_as("of-two", &other_identity()));
    });
    d.ok(devices, json!({})).await;
    two.with(|s| s.down = true);
    let r = d.ok(devices, json!({})).await;
    assert!(r["account_error"].is_string() && r.to_string().contains("of-two"), "{r}");
    d.stop().await;
}

/// The database below the state directory that has this table.
fn home_file(w: &World, table: &str) -> PathBuf {
    let mut all = vec![];
    for extension in ["db", "sqlite", "sqlite3"] {
        find_files(w.tmp.path(), extension, &mut all);
    }
    let sql = "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)";
    all.retain(|f| {
        let db = rusqlite::Connection::open(f).unwrap();
        db.query_row(sql, [table], |r| r.get(0)).unwrap_or(false)
    });
    assert_eq!(all.len(), 1, "{table}: {all:?}");
    all.remove(0)
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_another_device_does_not_change_a_revocation() {
    let (_relay, url) = start_relay().await;
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    d.ok(CONFIGURE, plain(&url)).await;
    pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
    pair_through_relay(&mut d, "iPad", "tablet", &dead).await;
    let revoke = "v2.home.revoke_device";
    let (phone, tablet) = (json!({ "device_id": "phone" }), json!({ "device_id": "tablet" }));
    let first = d.ok(revoke, phone.clone()).await;
    let second = d.ok(revoke, tablet.clone()).await;
    let generation = |r: &Value| r["policy_generation"].as_u64().unwrap();
    assert!(generation(&second) > generation(&first), "{first} {second}");
    for r in [&first, &second] {
        assert_eq!((&r["relay"], &r["complete"]), (&json!("revoked"), &json!(true)), "{r}");
        assert!(r["relays"][0]["confirmed_generation"].as_u64().unwrap() >= generation(r));
    }
    // Asked for again, each is what it was, whatever happened since.
    assert_eq!(d.ok(revoke, phone.clone()).await, first);
    assert_eq!(d.ok(revoke, tablet.clone()).await, second);
    d.stop().await;
    let mut d = w.start().await;
    d.home("the relay is back", |s| s["connection_state"] == "relay_connected").await;
    assert_eq!(d.ok(revoke, phone).await, first);
    assert_eq!(d.ok(revoke, tablet).await, second);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_from_before_relays_were_recorded_is_never_taken_as_unused() {
    let ((_relay_a, a), (_relay_b, b)) = (start_relay().await, start_relay().await);
    let (_dead, dead) = dead_end().await;
    for (next, relays) in [(None, 1), (Some(plain(&b)), 2)] {
        let w = World::new(None);
        let mut d = w.start().await;
        d.ok("v2.onboarding.skip_local", json!({})).await;
        d.ok(CONFIGURE, plain(&a)).await;
        pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
        d.ok(CONFIGURE, json!({ "enabled": false })).await;
        d.stop().await;
        // As the version before left it.
        let db = rusqlite::Connection::open(home_file(&w, "home_ticket_relay")).unwrap();
        db.execute_batch(
            "DROP TABLE home_ticket_relay; DROP TABLE home_device_detail; DROP TABLE home_device_revocation;",
        )
        .unwrap();
        drop(db);

        let mut d = w.start().await;
        if let Some(next) = next {
            d.ok(CONFIGURE, next).await;
        }
        let revoke = "v2.home.revoke_device";
        let mut last = Value::Null;
        for _ in 0..2 {
            let r = d.ok(revoke, json!({ "device_id": "phone" })).await;
            assert_eq!((&r["home"], &r["relay"]), (&json!("revoked"), &json!("pending")), "{r}");
            assert_eq!((&r["pending"], &r["complete"]), (&json!(["relay"]), &json!(false)));
            assert_eq!(r["relay_error"], "ERR_RELAY_UNKNOWN");
            let known = r["relays"].as_array().unwrap();
            assert_eq!(known.len(), relays, "{r}");
            assert_eq!(known[0], json!({ "relay_url": null, "confirmed_generation": null }));
            // The one that is known has done its part.
            assert!(known[1..].iter().all(|t| t["confirmed_generation"].is_u64()), "{r}");
            assert!(last.is_null() || last == r);
            last = r;
        }
        d.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_left_of_a_revocation_after_a_reset_does_not_use_the_relay_from_before() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let (relay, _) = start_relay().await;
    let to = relay.local_addr();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    tokio::spawn(async move {
        while let Ok((mut a, _)) = listener.accept().await {
            count.fetch_add(1, SeqCst);
            tokio::spawn(async move {
                if let Ok(mut b) = TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                }
            });
        }
    });
    let (_dead, dead) = dead_end().await;
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({})).await;
    let st = d.ok(CONFIGURE, plain(&url)).await;
    let route = st["relay"]["home_route_id"].as_str().unwrap().to_owned();
    pair_through_relay(&mut d, "iPhone", "phone", &dead).await;
    d.ok("m2.home.stop", json!({})).await;
    // While an update is prepared, the stopped Home cannot be started for this. The timer of that
    // pause has to end before this process can open the same state again.
    d.state.set_drain_lease_ttl_for_test(Duration::from_secs(2));
    d.ok("daemon.update.preflight", json!({ "pause_new_tasks": true })).await;
    let revoke = "v2.home.revoke_device";
    let phone = json!({ "device_id": "phone" });
    let r = d.ok(revoke, phone.clone()).await;
    assert_eq!((&r["home"], &r["relay"]), (&json!("pending"), &json!("pending")), "{r}");
    d.ok("v2.onboarding.reset", json!({})).await;
    d.stop().await;
    let before = calls.load(SeqCst);
    assert!(before > 0);

    // The relay can still be reached, and the daemon goes on with what is left.
    let mut d = w.start().await;
    d.status().await;
    let home = home_file(&w, "home_ticket_relay");
    let records = || wovra_store::home_device_records(home.parent().unwrap()).unwrap().unwrap();
    let revoked = || records().iter().any(|d| d.device_id == "phone" && d.revoked);
    for _ in 0..200 {
        if revoked() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(revoked(), "the Home was not told");
    let r = d.ok(revoke, phone.clone()).await;
    assert_eq!((&r["home"], &r["relay"]), (&json!("revoked"), &json!("pending")), "{r}");
    assert_eq!(r["relay_error"], "ERR_RELAY_NOT_IN_USE");
    // What was started for that alone has not changed how the Home starts.
    d.ok("m2.home.start", json!({})).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(calls.load(SeqCst), before, "the relay was contacted");
    assert_ne!(relay.home_state(&route), RelayState::Active);
    // It runs, and says that it does so without the relay in the settings.
    let says = |st: &Value, running: bool, connection: &str, error: Value| {
        assert_eq!(st["home"]["running"], running, "{st}");
        assert_eq!((&st["connection_state"], &st["error"]), (&json!(connection), &error), "{st}");
    };
    let status = "v2.home.status";
    let st = d.ok(status, json!({})).await;
    says(&st, true, "relay_unconfigured", json!("ERR_RELAY_NOT_IN_USE"));
    d.ok("m2.home.stop", json!({})).await;
    says(&d.ok(status, json!({})).await, false, "relay_error", json!("ERR_HOME_NOT_RUNNING"));
    // Whoever is in the same network reaches it.
    d.ok("m2.home.start", json!({ "bind_host": "0.0.0.0" })).await;
    let st = d.ok(status, json!({})).await;
    if st["home"]["lan_ready"] == true {
        says(&st, true, "lan_ready", Value::Null);
    }
    d.ok("m2.home.stop", json!({})).await;
    d.ok("m2.home.start", json!({})).await;
    assert_eq!(calls.load(SeqCst), before);

    // Nor does a setting that does not name the relay, for the Home that runs, for the next one,
    // or for one that it starts.
    for (setting, stopped) in [(json!({ "start_home": false }), false), (json!({ "start_home": true }), true)]
    {
        if stopped {
            d.ok("m2.home.stop", json!({})).await;
        }
        d.ok(CONFIGURE, setting.clone()).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(calls.load(SeqCst), before, "{setting} contacted the relay");
        let st = d.ok(status, json!({})).await;
        says(&st, true, "relay_unconfigured", json!("ERR_RELAY_NOT_IN_USE"));
        d.ok("m2.home.stop", json!({})).await;
        d.ok("m2.home.start", json!({})).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(calls.load(SeqCst), before, "{setting} changed the next start");
        let r = d.ok(revoke, phone.clone()).await;
        assert_eq!((&r["home"], &r["relay"]), (&json!("revoked"), &json!("pending")), "{r}");
        assert_eq!(calls.load(SeqCst), before);
    }

    // Chosen again, it hears of it.
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    assert_eq!(d.ok(CONFIGURE, plain(&url)).await["connection_state"], "relay_connected");
    let r = d.ok(revoke, phone).await;
    assert_eq!((&r["relay"], &r["complete"]), (&json!("revoked"), &json!(true)), "{r}");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_from_remote_to_local_with_atomic_relay_patch_never_dials_old_relay_and_rolls_back_ca() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_url = format!("ws://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            count.fetch_add(1, SeqCst);
            drop(sock);
        }
    });
    let new_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_url = format!("ws://{}", new_listener.local_addr().unwrap());

    let own_ca = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap().cert.pem();
    let w = World::new(None);
    let mut d = w.start().await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    d.ok("m2.home.start", json!({})).await;
    let st = d
        .ok(
            CONFIGURE,
            json!({
                "relay_url": old_url,
                "relay_ca_pem": own_ca,
                "allow_insecure_loopback": true,
                "enabled": true,
                "start_home": true,
            }),
        )
        .await;
    assert_eq!(st["relay"]["own_ca"], true);

    // 1. Trigger a REAL failure AFTER `self.save(new)` inside `reconfigure()` so `roll_back()` executes!
    let mut keys = vec![];
    find_files(&w.path("state"), "pk8", &mut keys);
    if keys.is_empty() {
        d.state.m2_home_runtime_for_test().await.unwrap().relay_public_key().unwrap();
        find_files(&w.path("state"), "pk8", &mut keys);
    }
    let good_pk8 = fs::read(&keys[0]).unwrap();
    d.ok("m2.home.stop", json!({})).await;
    fs::write(&keys[0], "damaged").unwrap();

    let rollback_err = d
        .call(
            SET,
            json!({
                "home_mode": LOCAL,
                "lan_access": true,
                "relay": {
                    "relay_url": new_url,
                    "allow_insecure_loopback": true,
                    "enabled": true,
                    "start_home": true,
                }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        !rollback_err.contains("ERR_ENDPOINT_NOT_ALLOWED"),
        "expected start_home failure: {rollback_err}"
    );
    // Verify `roll_back()` restored BOTH status AND exact persisted `own_ca` PEM bytes in SQLite!
    let after_rb = d.ok("v2.home.status", json!({})).await;
    assert_eq!(after_rb["relay"]["url"], old_url);
    assert_eq!(after_rb["relay"]["own_ca"], true);
    assert_eq!(after_rb["relay"]["enabled"], true);
    assert_eq!(after_rb["autostart"], true);
    assert_eq!(after_rb["lan_access"], false);
    let persisted_ca: String = {
        let mut s = None;
        for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
            let db = f.path().join("workbench_v2.db");
            if db.exists() {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let raw: String =
                    conn.query_row("SELECT body FROM v2_onboarding WHERE id = 1", [], |r| r.get(0)).unwrap();
                let parsed: Value = serde_json::from_str(&raw).unwrap();
                s = parsed["relay"]["ca_pem"].as_str().map(ToOwned::to_owned);
            }
        }
        s.expect("persisted relay.ca_pem found in v2_onboarding")
    };
    assert_eq!(persisted_ca.trim(), own_ca.trim(), "roll_back must preserve exact CA PEM bytes");
    fs::write(&keys[0], good_pk8).unwrap();
    d.stop().await;

    // 2. True `remote_self_hosted_home` + `relay_enabled=true` + `home_autostart=true` -> `local_embedded_home`
    //    with atomic `relay: { relay_url: null }` MUST dial the old relay 0 times!
    let w2 = World::new(None);
    let mut d2 = w2.start().await;
    d2.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d2.ok(SET, json!({ "home_mode": LOCAL })).await;
    d2.ok(
        CONFIGURE,
        json!({
            "relay_url": old_url,
            "relay_ca_pem": own_ca,
            "allow_insecure_loopback": true,
            "enabled": true,
            "start_home": false,
        }),
    )
    .await;
    d2.ok(
        SET,
        json!({
            "home_mode": "remote_self_hosted_home",
            "remote": {
                "device_id": "home-elsewhere",
                "lan_addr": "127.0.0.1:7001",
                "home_cert_fp": "a".repeat(64),
            }
        }),
    )
    .await;
    d2.stop().await;
    // Flip `home_autostart = true` in persisted state so a naive 2-RPC switch-back WOULD dial `old_url`!
    for f in std::fs::read_dir(w2.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let raw: String =
                conn.query_row("SELECT body FROM v2_onboarding WHERE id = 1", [], |r| r.get(0)).unwrap();
            let mut parsed: Value = serde_json::from_str(&raw).unwrap();
            parsed["home_autostart"] = json!(true);
            conn.execute("UPDATE v2_onboarding SET body = ?1 WHERE id = 1", [parsed.to_string()]).unwrap();
        }
    }
    hits.store(0, SeqCst);
    let mut d2 = w2.start().await;
    let pre = d2.ok("v2.home.status", json!({})).await;
    assert_eq!(
        (&pre["home_mode"], &pre["autostart"], &pre["relay"]["enabled"]),
        (&json!("remote_self_hosted_home"), &json!(true), &json!(true))
    );
    d2.ok(
        SET,
        json!({
            "home_mode": LOCAL,
            "lan_access": false,
            "relay": { "relay_url": null }
        }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits.load(SeqCst), 0, "remote+autostart=true -> local/remove must never dial old relay");
    let after_ok = d2.ok("v2.home.status", json!({})).await;
    assert_eq!(after_ok["home_mode"], LOCAL);
    assert_eq!(after_ok["relay"], Value::Null);
    d2.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_device_enforces_expected_login_epoch_and_device_key_across_account_switch_and_relogin() {
    let (svc_a, svc_b) = (AccountService::start().await, AccountService::start().await);
    let key_1 = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let key_2 = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let key_wrong = URL_SAFE_NO_PAD.encode([9u8; 32]);
    svc_a.with(|s| {
        s.who = "acc-a".into();
        s.devices.push(json!({
            "device_id": "shared-phone",
            "display_name": "Phone A",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_1,
            "revoked": false,
        }));
    });
    svc_b.with(|s| {
        s.who = "acc-b".into();
        s.devices.push(json!({
            "device_id": "shared-phone",
            "display_name": "Phone B",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_2,
            "revoked": false,
        }));
    });

    let w = World::new(Some(svc_a.config()));
    let mut d = w.start().await;
    let s1 = sign_in(&mut d, None).await.unwrap();
    let epoch_a1 = s1["login_epoch"].as_str().expect("login_epoch present").to_owned();
    assert_eq!(s1["account"]["login_epoch"], epoch_a1);
    let dir_a1 = d.ok("v2.home.devices", json!({})).await;
    assert_eq!(dir_a1["login_epoch"], epoch_a1);

    // 0. Independent branch: SAME valid login_epoch + WRONG expected_device_key MUST be rejected!
    let err_wrong_key_same_epoch = d
        .call(
            "v2.home.revoke_device",
            json!({
                "device_id": "shared-phone",
                "expected_login_epoch": epoch_a1,
                "expected_device_key": key_wrong,
            }),
        )
        .await
        .unwrap_err();
    assert!(err_wrong_key_same_epoch.contains("ERR_ACCOUNT_CHANGED"), "{err_wrong_key_same_epoch}");
    assert!(!svc_a.with(|s| s.devices[0]["revoked"].as_bool().unwrap()));

    // 1. Account switch A -> B between reading directory and confirming revocation
    let s_b = sign_in(&mut d, Some(&svc_b)).await.unwrap();
    let epoch_b = s_b["login_epoch"].as_str().expect("login_epoch B").to_owned();
    assert_ne!(epoch_a1, epoch_b);

    let err_switch = d
        .call(
            "v2.home.revoke_device",
            json!({
                "device_id": "shared-phone",
                "expected_login_epoch": epoch_a1,
                "expected_device_key": key_1,
            }),
        )
        .await
        .unwrap_err();
    assert!(err_switch.contains("ERR_ACCOUNT_CHANGED"), "{err_switch}");
    assert!(!svc_b.with(|s| s.devices[0]["revoked"].as_bool().unwrap()));

    // 2. Same-account re-login produces a new login_epoch; stale epoch from first login is rejected!
    let s_a2 = sign_in(&mut d, Some(&svc_a)).await.unwrap();
    let epoch_a2 = s_a2["login_epoch"].as_str().expect("login_epoch A2").to_owned();
    assert_ne!(epoch_a1, epoch_a2);

    let err_relogin = d
        .call(
            "v2.home.revoke_device",
            json!({
                "device_id": "shared-phone",
                "expected_login_epoch": epoch_a1,
            }),
        )
        .await
        .unwrap_err();
    assert!(err_relogin.contains("ERR_ACCOUNT_CHANGED"), "{err_relogin}");
    assert!(!svc_a.with(|s| s.devices[0]["revoked"].as_bool().unwrap()));

    // 3. Matching current login_epoch + matching device key succeeds cleanly and reports login_epoch!
    let ok_res = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "shared-phone",
                "expected_login_epoch": epoch_a2,
                "expected_device_key": key_1,
            }),
        )
        .await;
    assert_eq!(ok_res["login_epoch"], epoch_a2);
    assert_eq!(ok_res["account"], "revoked");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_device_blocks_midflight_login_drift_key_conflict_and_between_read_key_swap() {
    let (svc_a, svc_b) = (AccountService::start().await, AccountService::start().await);
    svc_a.with(|s| s.who = "acc-conflict".into());
    svc_b.with(|s| s.who = "acc-other".into());
    let key_k2 = URL_SAFE_NO_PAD.encode([22u8; 32]);
    let key_swap1 = URL_SAFE_NO_PAD.encode([31u8; 32]);
    let key_swap2 = URL_SAFE_NO_PAD.encode([32u8; 32]);

    let w = World::new(Some(svc_a.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    d.ok("m2.home.start", json!({})).await;

    // Pair a real device `"phone"` at Home (Home records its real Ed25519 key K1)
    let (_dead, dead) = dead_end().await;
    let (_relay, rurl) = start_relay().await;
    d.ok(CONFIGURE, plain(&rurl)).await;
    pair_through_relay(&mut d, "Home Phone K1", "phone", &dead).await;

    // Add a DIFFERENT device with the SAME id `"phone"` and key K2 in Account directory!
    svc_a.with(|s| {
        s.devices.push(json!({
            "device_id": "phone",
            "display_name": "Account Phone K2",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_k2,
            "revoked": false,
        }));
        s.devices.push(json!({
            "device_id": "swap-phone",
            "display_name": "Swap Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_swap1,
            "revoked": false,
        }));
    });

    // A. Dual-directory key conflict: MUST NOT merge into one row; must flag `key_conflict`
    //    AND return per-row `device_sources` (both on same page and across `offset` pagination)!
    let dir = d.ok("v2.home.devices", json!({})).await;
    let devices_arr = dir["devices"].as_array().unwrap();
    let device_sources = dir["device_sources"].as_array().unwrap();
    assert_eq!(devices_arr.len(), device_sources.len(), "device_sources must align 1:1 with devices");
    let phone_rows: Vec<(&Value, &Value)> =
        devices_arr.iter().zip(device_sources.iter()).filter(|(x, _)| x["device_id"] == "phone").collect();
    assert_eq!(phone_rows.len(), 2, "conflicting keys on same device_id must NOT be merged: {dir}");
    let (home_row, home_src) =
        phone_rows.iter().find(|(p, _)| p["ed25519_pubkey"].as_str() != Some(key_k2.as_str())).unwrap();
    let (acct_row, acct_src) =
        phone_rows.iter().find(|(p, _)| p["ed25519_pubkey"].as_str() == Some(key_k2.as_str())).unwrap();
    assert_eq!(*home_src, &json!(["home", "key_conflict"]));
    assert_eq!(*acct_src, &json!(["account", "key_conflict"]));
    let key_k1 = home_row["ed25519_pubkey"].as_str().expect("Home phone K1 pubkey present").to_owned();
    assert_eq!(acct_row["ed25519_pubkey"].as_str(), Some(key_k2.as_str()));
    // Cross-page pagination check: offset to the second conflicting row keeps isolated `device_sources`!
    let acct_idx = devices_arr
        .iter()
        .position(|x| x["device_id"] == "phone" && x["ed25519_pubkey"].as_str() == Some(key_k2.as_str()))
        .unwrap();
    let paged = d.ok("v2.home.devices", json!({ "offset": acct_idx })).await;
    assert_eq!(paged["devices"][0]["ed25519_pubkey"], key_k2);
    assert_eq!(paged["device_sources"][0], json!(["account", "key_conflict"]));

    // Ambiguous revoke without expected_device_key MUST fail with ERR_DEVICE_KEY_CONFLICT!
    let conflict_err = d.call("v2.home.revoke_device", json!({ "device_id": "phone" })).await.unwrap_err();
    assert!(conflict_err.contains("ERR_DEVICE_KEY_CONFLICT"), "{conflict_err}");

    // Helper to count open revocations and verify Home phone stays unrevoked.
    let count_open_revocations = |world: &World| -> i64 {
        let mut total = 0;
        for f in std::fs::read_dir(world.path("state").join("workbench")).into_iter().flatten().flatten() {
            let db = f.path().join("workbench_v2.db");
            if db.exists() {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let n: i64 =
                    conn.query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get(0)).unwrap();
                total += n;
            }
        }
        total
    };
    let assert_home_phone_active = |world: &World| {
        let home_dir = home_file(world, "home_ticket_relay");
        let home_devs = wovra_store::home_device_records(home_dir.parent().unwrap()).unwrap().unwrap();
        assert!(
            home_devs.iter().any(|dev| dev.device_id == "phone" && !dev.revoked),
            "Home phone must NOT be revoked when CAS rejects"
        );
    };
    // Deterministic stage-gate helper right AFTER `routes_of` and IMMEDIATELY BEFORE `save_initial_revocation`!
    let make_cas_gate = || {
        let entered = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let e2 = Arc::clone(&entered);
        let r2 = Arc::clone(&release);
        let hook: wovra_m1::StageHook = Arc::new(move |stage: &str| {
            if stage == "before_initial_revocation" {
                let (m, cv) = &*e2;
                *m.lock().unwrap() = true;
                cv.notify_all();
                let (rm, rcv) = &*r2;
                let mut g = rm.lock().unwrap();
                while !*g {
                    g = rcv.wait(g).unwrap();
                }
            }
        });
        (entered, release, hook)
    };
    let wait_entered = |entered: &Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>| {
        let (m, cv) = &**entered;
        let mut g = m.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    };
    let release_gate = |release: &Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>| {
        let (m, cv) = &**release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    };

    // B1. Deterministic CAS right BEFORE `save_initial_revocation` (after `routes_of`): Account switch A -> B!
    let (entered, release, hook) = make_cas_gate();
    d.state.set_onboarding_revoke_stage_hook_for_test(Some(hook));
    let in_flight = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "phone",
            "expected_login_epoch": epoch,
            "expected_device_key": key_k1,
        }),
    );
    wait_entered(&entered);
    sign_in(&mut d, Some(&svc_b)).await.unwrap();
    release_gate(&release);
    d.state.set_onboarding_revoke_stage_hook_for_test(None);
    let drift_err = in_flight.await.unwrap().unwrap_err();
    assert!(drift_err.contains("ERR_ACCOUNT_CHANGED"), "A->B CAS: {drift_err}");
    assert_home_phone_active(&w);
    assert_eq!(count_open_revocations(&w), 0, "A->B CAS must leave 0 pending rows");

    // B2. Deterministic CAS right BEFORE `save_initial_revocation`: Same-account re-login A1 -> A2!
    let s_a1 = sign_in(&mut d, Some(&svc_a)).await.unwrap();
    let epoch_a1 = s_a1["login_epoch"].as_str().unwrap().to_owned();
    let (entered, release, hook) = make_cas_gate();
    d.state.set_onboarding_revoke_stage_hook_for_test(Some(hook));
    let in_flight_relogin = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "phone",
            "expected_login_epoch": epoch_a1,
            "expected_device_key": key_k1,
        }),
    );
    wait_entered(&entered);
    sign_in(&mut d, Some(&svc_a)).await.unwrap();
    release_gate(&release);
    d.state.set_onboarding_revoke_stage_hook_for_test(None);
    let relogin_err = in_flight_relogin.await.unwrap().unwrap_err();
    assert!(relogin_err.contains("ERR_ACCOUNT_CHANGED"), "same-account relogin CAS: {relogin_err}");
    assert_home_phone_active(&w);
    assert_eq!(count_open_revocations(&w), 0, "relogin CAS must leave 0 pending rows");

    // B3. Deterministic CAS right BEFORE `save_initial_revocation`: Offline (`account: None`) across `reset()`!
    d.ok("v2.onboarding.reset", json!({})).await;
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let (entered, release, hook) = make_cas_gate();
    d.state.set_onboarding_revoke_stage_hook_for_test(Some(hook));
    let in_flight_offline_reset = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "phone",
            "expected_login_epoch": null,
            "expected_device_key": key_k1,
        }),
    );
    wait_entered(&entered);
    // Reset increments `setup` while `account` remains `None` before and after!
    d.ok("v2.onboarding.reset", json!({})).await;
    release_gate(&release);
    d.state.set_onboarding_revoke_stage_hook_for_test(None);
    let offline_reset_err = in_flight_offline_reset.await.unwrap().unwrap_err();
    assert!(offline_reset_err.contains("ERR_ACCOUNT_CHANGED"), "offline reset CAS: {offline_reset_err}");
    assert_home_phone_active(&w);
    assert_eq!(count_open_revocations(&w), 0, "offline reset CAS must leave 0 pending rows");

    // B4. Offline -> sign-in -> reset (account returns to None, setup incremented) at CAS gate!
    d.ok("v2.onboarding.skip_local", json!({ "continue_setup": true })).await;
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let (entered, release, hook) = make_cas_gate();
    d.state.set_onboarding_revoke_stage_hook_for_test(Some(hook));
    let in_flight_roundtrip = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "phone",
            "expected_login_epoch": null,
            "expected_device_key": key_k1,
        }),
    );
    wait_entered(&entered);
    sign_in(&mut d, Some(&svc_a)).await.unwrap();
    d.ok("v2.onboarding.reset", json!({})).await;
    release_gate(&release);
    d.state.set_onboarding_revoke_stage_hook_for_test(None);
    let roundtrip_err = in_flight_roundtrip.await.unwrap().unwrap_err();
    assert!(roundtrip_err.contains("ERR_ACCOUNT_CHANGED"), "offline->signin->reset CAS: {roundtrip_err}");
    assert_home_phone_active(&w);
    assert_eq!(count_open_revocations(&w), 0);

    // Sign back into svc_a and restore local mode for key-scoped, keyless, GET#2->POST, and retry tests!
    let s_back = sign_in(&mut d, Some(&svc_a)).await.unwrap();
    let epoch_back = s_back["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;

    // C. Key-scoped revoke of Home K1 revokes ONLY Home K1, returns `ed25519_pubkey == key_k1`,
    //    and leaves Account K2 untouched!
    let res_k1 = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone",
                "expected_login_epoch": epoch_back,
                "expected_device_key": key_k1,
            }),
        )
        .await;
    assert_eq!(res_k1["home"], "revoked");
    assert_eq!(res_k1["account"], "not_listed");
    assert_eq!(res_k1["ed25519_pubkey"], key_k1);
    assert!(
        !svc_a.with(|s| {
            s.devices.iter().find(|x| x["device_id"] == "phone").unwrap()["revoked"].as_bool().unwrap()
        }),
        "Account K2 must NOT be revoked when revoking Home K1"
    );

    // D. P1 #2: Same-epoch explicit keyless confirmation (`expected_device_key: null`) MUST reject
    //    when `null -> K2` happens before revoke, and MUST succeed when device stays keyless!
    svc_a.with(|s| {
        s.devices.push(json!({
            "device_id": "keyless-upgraded",
            "display_name": "Keyless Upgraded",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": Value::Null,
            "revoked": false,
        }));
        s.devices.push(json!({
            "device_id": "still-keyless",
            "display_name": "Still Keyless",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": Value::Null,
            "revoked": false,
        }));
    });
    // Account upgrades `keyless-upgraded` from `null` to `key_swap2` on the SAME epoch!
    svc_a.with(|s| {
        let dev = s.devices.iter_mut().find(|x| x["device_id"] == "keyless-upgraded").unwrap();
        dev["ed25519_pubkey"] = json!(key_swap2);
    });
    let null_to_key_err = d
        .call(
            "v2.home.revoke_device",
            json!({
                "device_id": "keyless-upgraded",
                "expected_login_epoch": epoch_back,
                "expected_device_key": null,
            }),
        )
        .await
        .unwrap_err();
    assert!(null_to_key_err.contains("ERR_ACCOUNT_CHANGED"), "null->K2 must fail: {null_to_key_err}");
    assert!(
        !svc_a.with(|s| {
            s.devices.iter().find(|x| x["device_id"] == "keyless-upgraded").unwrap()["revoked"]
                .as_bool()
                .unwrap()
        }),
        "keyless-upgraded/K2 must stay unrevoked"
    );
    // Explicit `expected_device_key: null` revokes a row that genuinely remains keyless:
    let keyless_ok = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "still-keyless",
                "expected_login_epoch": epoch_back,
                "expected_device_key": null,
            }),
        )
        .await;
    assert_eq!(keyless_ok["account"], "revoked");
    assert_eq!(keyless_ok["ed25519_pubkey"], Value::Null);

    // E. P1 #1 (Foreground): Hold the SECOND `/v1/devices` GET (`asked + 2`, AFTER server has
    //    already built the K1 response!), swap `swap-phone` from K1 -> K2 while held, then release!
    //    Client receives K1 from GET #2 and sends conditional POST `{expected_ed25519_pubkey: K1}`:
    //    K2 MUST stay active (`revoked: false`)!
    let hold_second_get = svc_a.with(|s| {
        let next = s.asked("/v1/devices ") + 2;
        s.hold_list = next;
        next
    });
    let swap_req = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "swap-phone",
            "expected_login_epoch": epoch_back,
            "expected_device_key": key_swap1,
        }),
    );
    while svc_a.with(|s| s.asked("/v1/devices ")) < hold_second_get {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    svc_a.with(|s| {
        let dev = s.devices.iter_mut().find(|x| x["device_id"] == "swap-phone").unwrap();
        dev["ed25519_pubkey"] = json!(key_swap2);
        s.hold_list = 0;
    });
    let swap_res = swap_req.await.unwrap();
    assert!(
        swap_res.is_err() || swap_res.as_ref().unwrap()["account"] == "not_listed",
        "unexpected GET#2->POST swap result: {swap_res:?}"
    );
    assert!(
        !svc_a.with(|s| {
            s.devices.iter().find(|x| x["device_id"] == "swap-phone").unwrap()["revoked"].as_bool().unwrap()
        }),
        "swap-phone with new key K2 must NOT be revoked when swapped between GET#2 and POST"
    );
    assert_eq!(count_open_revocations(&w), 0);

    // F. P1 #1 (Real legacy ID-only HTTP server + GET#2 swap): server ONLY implements mutating
    //    `/v1/devices/revoke` (404 on `/v1/devices/revoke_conditional`). Swap K1 -> K2 on GET#2:
    //    client MUST NEVER call `/v1/devices/revoke` and K2 MUST remain unrevoked!
    let key_legacy1 = URL_SAFE_NO_PAD.encode([44u8; 32]);
    let key_legacy2 = URL_SAFE_NO_PAD.encode([45u8; 32]);
    svc_a.with(|s| {
        s.devices.push(json!({
            "device_id": "legacy-srv-phone",
            "display_name": "Legacy Server Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_legacy1,
            "revoked": false,
        }));
        s.legacy_id_only_revoke = true;
    });
    let hold_legacy_get2 = svc_a.with(|s| {
        let next = s.asked("/v1/devices ") + 2;
        s.hold_list = next;
        next
    });
    let legacy_req = d.meanwhile(
        &w,
        "v2.home.revoke_device",
        json!({
            "device_id": "legacy-srv-phone",
            "expected_login_epoch": epoch_back,
            "expected_device_key": key_legacy1,
        }),
    );
    while svc_a.with(|s| s.asked("/v1/devices ")) < hold_legacy_get2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    svc_a.with(|s| {
        let dev = s.devices.iter_mut().find(|x| x["device_id"] == "legacy-srv-phone").unwrap();
        dev["ed25519_pubkey"] = json!(key_legacy2);
        s.hold_list = 0;
    });
    let legacy_res = legacy_req.await.unwrap().unwrap();
    assert_eq!(legacy_res["account"], "pending", "legacy 404 must not confirm revoke: {legacy_res}");
    assert!(legacy_res["account_error"].is_string());
    assert_eq!(
        svc_a.with(|s| s.asked("/v1/devices/revoke ")),
        0,
        "must NEVER fall back to legacy ID-only /v1/devices/revoke"
    );
    assert!(
        !svc_a.with(|s| {
            s.devices.iter().find(|x| x["device_id"] == "legacy-srv-phone").unwrap()["revoked"]
                .as_bool()
                .unwrap()
        }),
        "legacy ID-only server must NOT have revoked K2"
    );

    // Also verify response validation when conditional endpoint omits `key_matched`:
    svc_a.with(|s| {
        s.legacy_id_only_revoke = false;
        s.omit_key_matched = true;
        let dev = s.devices.iter_mut().find(|x| x["device_id"] == "legacy-srv-phone").unwrap();
        dev["ed25519_pubkey"] = json!(key_legacy1);
    });
    let omit_res = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "legacy-srv-phone",
                "expected_login_epoch": epoch_back,
                "expected_device_key": key_legacy1,
            }),
        )
        .await;
    assert_eq!(omit_res["account"], "pending", "omitted key_matched must not confirm revoke: {omit_res}");
    assert_eq!(svc_a.with(|s| s.asked("/v1/devices/revoke ")), 0);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn background_retry_conditional_revoke_protects_swapped_key_after_get() {
    // Completely isolated World with ZERO leftover pending rows so the retry GET & conditional POST
    // are guaranteed to belong exclusively to `retry-phone/K1`!
    let svc = AccountService::start().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;

    let key_retry1 = URL_SAFE_NO_PAD.encode([51u8; 32]);
    let key_retry2 = URL_SAFE_NO_PAD.encode([52u8; 32]);
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "retry-phone",
            "display_name": "Retry Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_retry1,
            "revoked": false,
        }));
    });
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let queued = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "retry-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": key_retry1,
            }),
        )
        .await;
    assert_eq!(queued["account"], "pending");
    d.stop().await;

    let count_open = |world: &World| -> i64 {
        let mut total = 0;
        for f in std::fs::read_dir(world.path("state").join("workbench")).into_iter().flatten().flatten() {
            let db = f.path().join("workbench_v2.db");
            if db.exists() {
                let conn = rusqlite::Connection::open(&db).unwrap();
                total += conn
                    .query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get::<_, i64>(0))
                    .unwrap();
            }
        }
        total
    };
    assert_eq!(count_open(&w), 1, "exactly 1 pending row before restart");

    let posts_before = svc.with(|s| s.asked("/v1/devices/revoke_conditional "));
    svc.with(|s| {
        s.down = false;
        s.hold_list = s.asked("/v1/devices ") + 1;
    });
    let target_get = svc.with(|s| s.hold_list);
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..200 {
        if svc.with(|s| s.asked("/v1/devices ")) >= target_get {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        svc.with(|s| s.asked("/v1/devices ")) >= target_get,
        "retry GET for retry-phone must have been intercepted"
    );
    // Swap retry-phone from K1 -> K2 AFTER server already serialized K1 into the held GET response!
    svc.with(|s| {
        let dev = s.devices.iter_mut().find(|x| x["device_id"] == "retry-phone").unwrap();
        dev["ed25519_pubkey"] = json!(key_retry2);
        s.hold_list = 0;
    });
    for _ in 0..100 {
        if count_open(&w) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(count_open(&w), 0, "background retry must settle cleanly");
    assert_eq!(
        svc.with(|s| s.asked("/v1/devices/revoke_conditional ")),
        posts_before + 1,
        "retry must actually issue 1 conditional POST for retry-phone/K1 after receiving K1 from GET"
    );
    assert!(
        svc.with(|s| s.seen.iter().any(|entry| {
            entry.starts_with("/v1/devices/revoke_conditional ")
                && entry.contains("\"device_id\":\"retry-phone\"")
                && entry.contains(&key_retry1)
        })),
        "conditional POST must carry retry-phone + K1"
    );
    assert_eq!(svc.with(|s| s.asked("/v1/devices/revoke ")), 0);
    assert!(
        !svc.with(|s| {
            s.devices.iter().find(|x| x["device_id"] == "retry-phone").unwrap()["revoked"].as_bool().unwrap()
        }),
        "retry-phone swapped to K2 after retry GET must remain unrevoked"
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_keyless_and_keyed_directory_separates_rows_and_revokes_each_side_independently() {
    let svc = AccountService::start().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    d.ok("m2.home.start", json!({})).await;

    let (_dead, dead) = dead_end().await;
    let (_relay, rurl) = start_relay().await;
    d.ok(CONFIGURE, plain(&rurl)).await;
    pair_through_relay(&mut d, "Home Keyed Phone", "phone-k1", &dead).await;
    pair_through_relay(&mut d, "Home Keyless Phone", "phone-null", &dead).await;

    // Make `phone-null` a valid legacy keyless Home record by deleting its `home_device_detail` row!
    let home_db = home_file(&w, "home_device_detail");
    {
        let conn = rusqlite::Connection::open(&home_db).unwrap();
        conn.execute("DELETE FROM home_device_detail WHERE device_id = 'phone-null'", []).unwrap();
    }
    let key_acct_k2 = URL_SAFE_NO_PAD.encode([72u8; 32]);
    svc.with(|s| {
        // Direction 1: Home `phone-null` (keyless) + Account `phone-null` (key K2)
        s.devices.push(json!({
            "device_id": "phone-null",
            "display_name": "Account Phone K2",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_acct_k2,
            "revoked": false,
        }));
        // Direction 2: Home `phone-k1` (key K1) + Account `phone-k1` (keyless)
        s.devices.push(json!({
            "device_id": "phone-k1",
            "display_name": "Account Keyless Alias",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": Value::Null,
            "revoked": false,
        }));
    });

    let dir = d.ok("v2.home.devices", json!({})).await;
    let devs = dir["devices"].as_array().unwrap();
    let srcs = dir["device_sources"].as_array().unwrap();
    assert_eq!(devs.len(), srcs.len());

    // Direction 1 assertions: Home phone-null (null) vs Account phone-null (K2)
    let d1: Vec<(&Value, &Value)> =
        devs.iter().zip(srcs.iter()).filter(|(x, _)| x["device_id"] == "phone-null").collect();
    assert_eq!(d1.len(), 2, "Home/null + Account/K2 must NOT merge: {dir}");
    let (d1_home, d1_home_src) = d1.iter().find(|(x, _)| x["ed25519_pubkey"].is_null()).unwrap();
    let (d1_acct, d1_acct_src) =
        d1.iter().find(|(x, _)| x["ed25519_pubkey"].as_str() == Some(key_acct_k2.as_str())).unwrap();
    assert_eq!(*d1_home_src, &json!(["home", "key_conflict"]));
    assert_eq!(*d1_acct_src, &json!(["account", "key_conflict"]));
    assert_ne!(d1_home["display_name"], "Account Phone K2", "account name must not overwrite Home row");
    assert_eq!(d1_acct["display_name"], "Account Phone K2");

    // Direction 2 assertions: Home phone-k1 (K1) vs Account phone-k1 (null)
    let d2: Vec<(&Value, &Value)> =
        devs.iter().zip(srcs.iter()).filter(|(x, _)| x["device_id"] == "phone-k1").collect();
    assert_eq!(d2.len(), 2, "Home/K1 + Account/null must NOT merge: {dir}");
    let (d2_home, d2_home_src) = d2.iter().find(|(x, _)| x["ed25519_pubkey"].is_string()).unwrap();
    let (d2_acct, d2_acct_src) = d2.iter().find(|(x, _)| x["ed25519_pubkey"].is_null()).unwrap();
    assert_eq!(*d2_home_src, &json!(["home", "key_conflict"]));
    assert_eq!(*d2_acct_src, &json!(["account", "key_conflict"]));
    assert_ne!(d2_home["display_name"], "Account Keyless Alias");
    assert_eq!(d2_acct["display_name"], "Account Keyless Alias");
    let home_k1 = d2_home["ed25519_pubkey"].as_str().unwrap().to_owned();

    // Cross-page offset check for both mixed conflict sets:
    for (id, key_val, expected_src) in [
        ("phone-null", json!(key_acct_k2), json!(["account", "key_conflict"])),
        ("phone-k1", Value::Null, json!(["account", "key_conflict"])),
    ] {
        let pos = devs.iter().position(|x| x["device_id"] == id && x["ed25519_pubkey"] == key_val).unwrap();
        let page = d.ok("v2.home.devices", json!({ "offset": pos })).await;
        assert_eq!(page["devices"][0]["device_id"], id);
        assert_eq!(page["devices"][0]["ed25519_pubkey"], key_val);
        assert_eq!(page["device_sources"][0], expected_src);
    }

    // Joint ID-only revoke without expected_device_key MUST be refused in BOTH directions!
    assert!(
        d.call("v2.home.revoke_device", json!({ "device_id": "phone-null" }))
            .await
            .unwrap_err()
            .contains("ERR_DEVICE_KEY_CONFLICT")
    );
    assert!(
        d.call("v2.home.revoke_device", json!({ "device_id": "phone-k1" }))
            .await
            .unwrap_err()
            .contains("ERR_DEVICE_KEY_CONFLICT")
    );

    // Direction 1 independent revokes: Home `phone-null` (null) leaves Account `K2` untouched!
    let r_d1_home = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-null",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
            }),
        )
        .await;
    assert_eq!(r_d1_home["home"], "revoked");
    assert_eq!(r_d1_home["account"], "not_listed");
    assert_eq!(r_d1_home["ed25519_pubkey"], Value::Null);
    assert!(!svc.with(|s| s.revoked("phone-null")), "Account K2 must stay active");

    // Direction 2 independent revokes: Account `phone-k1` (null) leaves Home `K1` untouched!
    let r_d2_acct = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-k1",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
            }),
        )
        .await;
    assert_eq!(r_d2_acct["home"], "not_paired");
    assert_eq!(r_d2_acct["account"], "revoked");
    assert!(svc.with(|s| s.revoked("phone-k1")));
    let home_devs = wovra_store::home_device_records(home_db.parent().unwrap()).unwrap().unwrap();
    assert!(
        home_devs.iter().any(|dev| dev.device_id == "phone-k1" && !dev.revoked),
        "Home phone-k1/K1 must stay active when revoking Account phone-k1/null"
    );

    // Now revoke Home `phone-k1` explicitly by K1:
    let r_d2_home = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-k1",
                "expected_login_epoch": epoch,
                "expected_device_key": home_k1,
                "target_source": "home",
            }),
        )
        .await;
    assert_eq!(r_d2_home["home"], "revoked");
    assert_eq!(r_d2_home["account"], "not_listed");
    assert_eq!(r_d2_home["target_source"], "home");

    // Round 6 P1 #1A: Dual-keyless (`Home phone-dual/null` + `Account phone-dual/null`) when Account
    // swaps from K2 -> null right before revoke: MUST NOT merge, MUST NOT expand Home-only revoke
    // to Account, and MUST refuse `target_source: "both"` or omitted source!
    pair_through_relay(&mut d, "Home Dual Keyless", "phone-dual", &dead).await;
    {
        let conn = rusqlite::Connection::open(&home_db).unwrap();
        conn.execute("DELETE FROM home_device_detail WHERE device_id = 'phone-dual'", []).unwrap();
    }
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "phone-dual",
            "display_name": "Account Dual Keyless",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": Value::Null,
            "revoked": false,
        }));
    });
    let dir_dual = d.ok("v2.home.devices", json!({})).await;
    let dual_rows: Vec<(&Value, &Value)> = dir_dual["devices"]
        .as_array()
        .unwrap()
        .iter()
        .zip(dir_dual["device_sources"].as_array().unwrap().iter())
        .filter(|(x, _)| x["device_id"] == "phone-dual")
        .collect();
    assert_eq!(dual_rows.len(), 2, "dual-null must NOT merge on null==null: {dir_dual}");
    assert_eq!(*dual_rows[0].1, json!(["home", "key_conflict"]));
    assert_ne!(dual_rows[0].0["display_name"], "Account Dual Keyless");
    assert_eq!(*dual_rows[1].1, json!(["account", "key_conflict"]));
    assert_eq!(dual_rows[1].0["display_name"], "Account Dual Keyless");

    assert!(
        d.call(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-dual",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "both",
            }),
        )
        .await
        .unwrap_err()
        .contains("ERR_DEVICE_KEY_CONFLICT")
    );
    assert!(
        d.call(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-dual",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
            }),
        )
        .await
        .unwrap_err()
        .contains("ERR_DEVICE_KEY_CONFLICT")
    );
    let r_dual_home = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-dual",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "home",
            }),
        )
        .await;
    assert_eq!(r_dual_home["home"], "revoked");
    assert_eq!(r_dual_home["account"], "not_listed");
    assert_eq!(r_dual_home["target_source"], "home");
    assert!(!svc.with(|s| s.revoked("phone-dual")), "Home-only keyless revoke must NOT touch Account");

    // Round 6/7 P1 #1B: Account is offline while revoking Home keyless `phone-off`:
    //   1. Omitted `expected_device_key` + `target_source: "both"` MUST fail with `ERR_DEVICE_KEY_CONFLICT`!
    //   2. Explicit `expected_device_key: null` + `target_source: "both"` MUST fail with `ERR_DEVICE_KEY_CONFLICT`!
    //   3. Omitted `expected_device_key` + `target_source: "account"` (unlocated while offline) MUST fail!
    //   4. Omitted `expected_device_key` + omitted `target_source` pins strictly to Home-only (0 account pending)!
    //   5. Explicit `expected_device_key: null` + `target_source: "home"` revokes Home-only (0 account pending)!
    pair_through_relay(&mut d, "Home Offline Keyless", "phone-off", &dead).await;
    pair_through_relay(&mut d, "Home Offline Omit", "phone-omit", &dead).await;
    {
        let conn = rusqlite::Connection::open(&home_db).unwrap();
        conn.execute("DELETE FROM home_device_detail WHERE device_id IN ('phone-off', 'phone-omit')", [])
            .unwrap();
    }
    svc.with(|s| s.down = true);
    assert!(
        d.call(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-off",
                "expected_login_epoch": epoch,
                "target_source": "both",
            }),
        )
        .await
        .unwrap_err()
        .contains("ERR_DEVICE_KEY_CONFLICT"),
        "omitted expected_device_key + target_source: both on keyless Home must be refused"
    );
    assert!(
        d.call(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-off",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "both",
            }),
        )
        .await
        .unwrap_err()
        .contains("ERR_DEVICE_KEY_CONFLICT"),
        "explicit null + target_source: both on keyless Home must be refused"
    );
    assert!(
        d.call(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-off",
                "expected_login_epoch": epoch,
                "target_source": "account",
            }),
        )
        .await
        .is_err(),
        "unlocated account-only keyless revoke while offline must be refused"
    );
    let r_omit_home = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-omit",
                "expected_login_epoch": epoch,
            }),
        )
        .await;
    assert_eq!(r_omit_home["home"], "revoked");
    assert_eq!(r_omit_home["account"], "not_listed");
    assert_eq!(r_omit_home["target_source"], "home");
    assert_eq!(r_omit_home["complete"], true);

    let r_off_home = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-off",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "home",
            }),
        )
        .await;
    assert_eq!(r_off_home["home"], "revoked");
    assert_eq!(r_off_home["account"], "not_listed");
    assert_eq!(r_off_home["complete"], true);
    d.stop().await;

    svc.with(|s| {
        s.down = false;
        for id in ["phone-off", "phone-omit"] {
            s.devices.push(json!({
                "device_id": id,
                "display_name": "Account Offline Keyless",
                "platform": "ios",
                "role": "ios_companion",
                "online": true,
                "ed25519_pubkey": Value::Null,
                "revoked": false,
            }));
        }
    });
    let mut d = w.start().await;
    let _ = d.status().await;
    d.ok("v2.home.devices", json!({})).await;
    assert!(
        !svc.with(|s| s.revoked("phone-off")),
        "Account keyless phone-off appearing after outage must NEVER be revoked by earlier Home-only revoke"
    );
    assert!(
        !svc.with(|s| s.revoked("phone-omit")),
        "Account keyless phone-omit appearing after outage must NEVER be revoked by omitted-key Home-only revoke"
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn home_background_retry_verifies_key_and_home_id_leaving_k2_and_ticket_valid() {
    // Round 6 P1 #3 + P2 #4:
    // Verify BOTH (A) same Home ID + wrong key K1 vs K2 AND (B) SAME device ID + SAME key K2
    // when persisted `home.db` workspace.home_id (`home-persisted-B`) differs from derived config
    // Home ID (`config_home_id_A`), using a real positive control revocation to observe retry completion!
    let svc = AccountService::start().await;
    let (_dead, dead) = dead_end().await;
    let (relay, rurl) = start_relay().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let _st = d.ok(CONFIGURE, plain(&rurl)).await;
    let relay_takes = async |id: &PairedIdentity| {
        let r = id.relay.as_ref().unwrap();
        let ticket = wovra_relay::RedactedTicket::new(r.ticket.as_str());
        wovra_relay::RelayClient::connect_tcp(
            relay.local_addr(),
            &r.route.home_route_id,
            &ticket,
            wovra_relay::TicketPurpose::DeviceStream,
            wovra_relay::TicketTransport::Header,
            Default::default(),
        )
        .await
        .is_ok()
    };
    let phone_k2 = pair_through_relay(&mut d, "Real Home Phone K2", "phone", &dead).await;
    assert!(relay_takes(&phone_k2).await, "phone K2 relay ticket works before restart");
    let home_status = d.ok("v2.home.status", json!({})).await;
    let config_home_id_a = home_status["home"]["home_id"].as_str().unwrap().to_owned();
    let home_db_path = home_file(&w, "home_ticket_relay");

    // Seed positive control 1 in Account so we observe `retry_revocations()` actually completing!
    let ctrl_key_1 = URL_SAFE_NO_PAD.encode([91u8; 32]);
    let ctrl_key_2 = URL_SAFE_NO_PAD.encode([92u8; 32]);
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "ctrl-retry-1",
            "display_name": "Control 1",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": ctrl_key_1,
            "revoked": false,
        }));
        s.devices.push(json!({
            "device_id": "ctrl-retry-2",
            "display_name": "Control 2",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": ctrl_key_2,
            "revoked": false,
        }));
    });
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let ctrl1_q = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "ctrl-retry-1",
                "expected_login_epoch": epoch,
                "expected_device_key": ctrl_key_1,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(ctrl1_q["account"], "pending");
    d.stop().await;

    // A. Same Home ID + WRONG key K1 (`home: pending`) alongside positive control 1!
    let key_k1 = URL_SAFE_NO_PAD.encode([81u8; 32]);
    let mut db_path = None;
    for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let pending_k1 = json!({
                "device_id": "phone",
                "home_id": config_home_id_a,
                "home": "pending",
                "relay": "not_used",
                "account": "not_signed_in",
                "id_at_home": "phone",
                "id_at_account": "phone",
                "account_key": "",
                "login_epoch": null,
                "key": key_k1,
                "routes": { "ticket_id": null, "revoked_generation": null, "relays": [] }
            });
            conn.execute(
                "INSERT INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                rusqlite::params!["old-pending-k1-row", pending_k1.to_string()],
            )
            .unwrap();
            db_path = Some(db);
        }
    }
    let db_path = db_path.expect("workbench_v2.db found");

    svc.with(|s| s.down = false);
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if svc.with(|s| s.revoked("ctrl-retry-1")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(svc.with(|s| s.revoked("ctrl-retry-1")), "positive control 1 must prove retry_revocations ran");
    for _ in 0..100 {
        if d.ok("v2.home.status", json!({})).await["connection_state"] == "relay_connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let home_devs = wovra_store::home_device_records(home_db_path.parent().unwrap()).unwrap().unwrap();
    assert!(
        home_devs.iter().any(|dev| dev.device_id == "phone" && !dev.revoked),
        "Home phone/K2 must NOT be revoked by stale pending K1 revocation"
    );
    assert!(relay_takes(&phone_k2).await, "phone/K2 relay ticket must remain valid");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "conflicting K1 pending row must remain preserved");
    }

    // B. Exact Round 6 P1 #3 repro: Persisted `home.db` workspace.home_id is `home-persisted-B`,
    //    daemon's config-derived home_id is STILL `config_home_id_a`, pending row targets
    //    `config_home_id_a` with the EXACT SAME `device_id` ("phone-b") AND EXACT SAME KEY (`real_k2_b`)!
    d.stop().await;

    // Rewrite `home.db` persisted `workspace.home_id` to `"home-persisted-B"` (differs from config ID A!)
    {
        let hconn = rusqlite::Connection::open(&home_db_path).unwrap();
        let raw_ws: String =
            hconn.query_row("SELECT body FROM workspace WHERE id = 1", [], |r| r.get(0)).unwrap();
        let mut ws: Value = serde_json::from_str(&raw_ws).unwrap();
        ws["home_id"] = json!("home-persisted-B");
        hconn.execute("UPDATE workspace SET body = ?1 WHERE id = 1", [ws.to_string()]).unwrap();
        // Record restore lineage from `config_home_id_a` so `role.rs` recognizes Home B as a
        // legitimate restored successor while `home_persisted_id` is `"home-persisted-B"`.
        hconn
            .execute(
                "INSERT OR REPLACE INTO home_restore_origin
                 (id, old_home_id, old_home_epoch, old_home_sealed, restore_instance_id)
                 VALUES (1, ?1, 1, 1, 'restore-test-b')",
                [&config_home_id_a],
            )
            .unwrap();
    }
    assert_eq!(
        wovra_store::home_persisted_id(home_db_path.parent().unwrap()).unwrap().as_deref(),
        Some("home-persisted-B")
    );

    // Restart Home B and pair `phone-b` legitimately under Home B so its relay ticket belongs to Home B!
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if d.ok("v2.home.status", json!({})).await["connection_state"] == "relay_connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let st_b = d.ok("v2.home.status", json!({})).await;
    assert_eq!(st_b["connection_state"], "relay_connected", "Home B must connect to relay: {st_b}");
    assert_eq!(st_b["home"]["home_id"], "home-persisted-B", "Home B must report persisted ID B: {st_b}");
    let phone_b = pair_through_relay(&mut d, "Real Home B Phone", "phone-b", &dead).await;
    assert!(relay_takes(&phone_b).await, "Home B phone-b relay ticket works before retry");
    let real_k2_b = wovra_store::home_device_records(home_db_path.parent().unwrap())
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|dev| dev.device_id == "phone-b")
        .unwrap()
        .ed25519_pubkey
        .expect("paired phone-b has pubkey");

    // Queue positive control 2 while svc is down, then inject a pending row targeting CONFIG ID A +
    // SAME device "phone-b" + SAME key `real_k2_b`!
    svc.with(|s| s.down = true);
    let ctrl2_q = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "ctrl-retry-2",
                "expected_login_epoch": epoch,
                "expected_device_key": ctrl_key_2,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(ctrl2_q["account"], "pending");
    d.stop().await;

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM v2_open_revocations WHERE body LIKE '%\"device_id\":\"phone\"%'", [])
            .unwrap();
        let pending_same_key_wrong_home = json!({
            "device_id": "phone-b",
            "home_id": config_home_id_a,
            "home": "pending",
            "relay": "not_used",
            "account": "not_signed_in",
            "id_at_home": "phone-b",
            "id_at_account": "phone-b",
            "account_key": "",
            "login_epoch": null,
            "key": real_k2_b,
            "routes": { "ticket_id": null, "revoked_generation": null, "relays": [] }
        });
        conn.execute(
            "INSERT INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
            rusqlite::params!["pending-config-id-a-same-k2", pending_same_key_wrong_home.to_string()],
        )
        .unwrap();
    }

    svc.with(|s| s.down = false);
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if svc.with(|s| s.revoked("ctrl-retry-2")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(svc.with(|s| s.revoked("ctrl-retry-2")), "positive control 2 must prove retry_revocations ran");
    for _ in 0..100 {
        if d.ok("v2.home.status", json!({})).await["connection_state"] == "relay_connected" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // Actual persisted Home ID is still B, AND `phone-b` (same ID + same key!) MUST remain unrevoked with valid relay ticket!
    assert_eq!(
        wovra_store::home_persisted_id(home_db_path.parent().unwrap()).unwrap().as_deref(),
        Some("home-persisted-B")
    );
    let home_devs = wovra_store::home_device_records(home_db_path.parent().unwrap()).unwrap().unwrap();
    assert!(
        home_devs.iter().any(|dev| dev.device_id == "phone-b" && !dev.revoked),
        "Home B phone-b must NOT be revoked by pending row targeting config Home ID A"
    );
    assert!(relay_takes(&phone_b).await, "Home B phone-b relay ticket must remain valid");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "mismatched Home ID A pending row must remain preserved");
    }
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_three_tuple_open_revocations_migrate_and_settle_without_duplicates() {
    let svc = AccountService::start().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    let key_old = URL_SAFE_NO_PAD.encode([61u8; 32]);
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "legacy-pending-phone",
            "display_name": "Legacy Pending Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": key_old,
            "revoked": false,
        }));
    });
    // Populate cache, then take svc down so a pending revocation row is persisted in SQLite.
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let r = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "legacy-pending-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": key_old,
            }),
        )
        .await;
    assert_eq!(r["account"], "pending");
    d.stop().await;

    // Rewrite the row's primary key in SQLite to the OLD 3-tuple digest (simulating pre-migration DB
    // upgraded from `f7addb6`)!
    let mut db_path = None;
    let mut canonical_id = String::new();
    let mut legacy_id = String::new();
    let mut base_body = Value::Null;
    for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let (id, body): (String, String) = conn
                .query_row("SELECT id, body FROM v2_open_revocations LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            canonical_id = id.clone();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            let legacy_what = serde_json::to_string(&(
                parsed["account_key"].as_str().unwrap(),
                parsed["home_id"].as_str().unwrap(),
                parsed["id_at_home"].as_str().unwrap(),
            ))
            .unwrap();
            legacy_id = wovra_m1::util::sha256_hex(legacy_what.as_bytes());
            assert_ne!(legacy_id, canonical_id, "legacy 3-tuple id must differ from canonical 4-tuple id");
            base_body = parsed;
            conn.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [&id]).unwrap();
            conn.execute(
                "INSERT INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                rusqlite::params![legacy_id, body],
            )
            .unwrap();
            db_path = Some(db);
        }
    }
    let db_path = db_path.expect("workbench_v2.db found");

    // 1. Restart while service is STILL down (single legacy 3-tuple row): migration MUST rekey to 1
    //    canonical row (NEVER 2 rows)!
    let mut d = w.start().await;
    let _ = d.status().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let ids: Vec<String> = {
            let mut q = conn.prepare("SELECT id FROM v2_open_revocations").unwrap();
            q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(ids, vec![canonical_id.clone()], "migration must produce exactly 1 canonical row");
    }
    d.stop().await;

    // 2. P1 #3: Coexisting legacy 3-tuple row with DIFFERENT state (`home: revoked, account: not_listed,
    //    relay: pending`) AND canonical 4-tuple row (`home: revoked, account: pending, relay: revoked`
    //    on same ticket+gen): migration MUST NOT let `account: not_listed` swallow `account: pending`!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mut canonical_row = base_body.clone();
        canonical_row["home"] = json!("revoked");
        canonical_row["account"] = json!("pending");
        canonical_row["relay"] = json!("revoked");
        canonical_row["routes"] = json!({
            "ticket_id": "t-same",
            "revoked_generation": 5,
            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": 5 }]
        });
        let mut legacy_row = base_body.clone();
        legacy_row["home"] = json!("revoked");
        legacy_row["account"] = json!("not_listed");
        legacy_row["relay"] = json!("pending");
        legacy_row["routes"] = json!({
            "ticket_id": "t-same",
            "revoked_generation": 5,
            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": null }]
        });
        conn.execute(
            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
            rusqlite::params![canonical_id, canonical_row.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
            rusqlite::params![legacy_id, legacy_row.to_string()],
        )
        .unwrap();
    }
    // Restart while svc is STILL down: merged row MUST stay in DB with `account == "pending"`!
    let mut d = w.start().await;
    let _ = d.status().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let rows: Vec<(String, String)> = {
            let mut q = conn.prepare("SELECT id, body FROM v2_open_revocations").unwrap();
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(rows.len(), 1, "merged rows must collapse to 1 canonical row (not 0 or 2)");
        assert_eq!(rows[0].0, canonical_id);
        let parsed: Value = serde_json::from_str(&rows[0].1).unwrap();
        assert_eq!(
            parsed["account"], "pending",
            "legacy NotListed must NOT swallow canonical Pending account revocation"
        );
    }
    d.stop().await;

    // 3. Bring svc back up -> restart settles the preserved Pending account revocation to 0 rows!
    svc.with(|s| s.down = false);
    let revokes_before = svc.with(|s| s.asked("/v1/devices/revoke_conditional "));
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get(0)).unwrap();
        if count == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0, "migrated legacy revocation must settle to 0 open rows");
    }
    assert!(svc.with(|s| s.revoked("legacy-pending-phone")));
    let revokes_after_settle = svc.with(|s| s.asked("/v1/devices/revoke_conditional "));
    assert_eq!(revokes_after_settle, revokes_before + 1, "must send exactly 1 conditional revoke request");
    d.stop().await;

    // 4. Restart again and verify ZERO duplicate revoke requests!
    let mut d = w.start().await;
    let _ = d.status().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        svc.with(|s| s.asked("/v1/devices/revoke_conditional ")),
        revokes_after_settle,
        "restart after settlement must issue 0 duplicate revoke requests"
    );

    // 5. Round 6 P1 #2: End-to-end migration -> first retry -> second restart when legacy 3-tuple
    //    carries unconfirmed `t-old/3` and canonical 4-tuple carries confirmed `t-new/7` (both with
    //    `home=revoked, account=revoked`) while Home has NO record for the device (empty routes)!
    //    Use a positive control revocation to prove `retry_revocations()` actually completed!
    let ctrl_key = URL_SAFE_NO_PAD.encode([62u8; 32]);
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "ctrl-ticket-phone",
            "display_name": "Control Ticket Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": ctrl_key,
            "revoked": false,
        }));
    });
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let ctrl_q = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "ctrl-ticket-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": ctrl_key,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(ctrl_q["account"], "pending");
    d.stop().await;

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mut canonical_new = base_body.clone();
        canonical_new["home"] = json!("revoked");
        canonical_new["account"] = json!("revoked");
        canonical_new["relay"] = json!("revoked");
        canonical_new["routes"] = json!({
            "ticket_id": "t-new",
            "revoked_generation": 7,
            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": 7 }]
        });
        let mut legacy_old = base_body.clone();
        legacy_old["home"] = json!("revoked");
        legacy_old["account"] = json!("revoked");
        legacy_old["relay"] = json!("pending");
        legacy_old["routes"] = json!({
            "ticket_id": "t-old",
            "revoked_generation": 3,
            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": null }]
        });
        conn.execute(
            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
            rusqlite::params![canonical_id, canonical_new.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
            rusqlite::params![legacy_id, legacy_old.to_string()],
        )
        .unwrap();
    }
    svc.with(|s| s.down = false);
    // Restart #1: migration merges `t-old/3` + `t-new/7`, THEN `retry_revocations()` runs!
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if svc.with(|s| s.revoked("ctrl-ticket-phone")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(svc.with(|s| s.revoked("ctrl-ticket-phone")), "positive control proves first retry ran");
    let assert_t_old_preserved = |stage: &str| {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let body: String = conn
            .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [&canonical_id], |r| r.get(0))
            .unwrap_or_else(|e| panic!("{stage}: unconfirmed t-old/3 row was erroneously deleted: {e}"));
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["relay"], "pending", "{stage}: relay must remain pending: {parsed}");
        let items = parsed["pending_relays"].as_array().expect("pending_relays present");
        assert!(
            items.iter().any(|item| {
                item["ticket_id"] == "t-old"
                    && item["revoked_generation"] == 3
                    && item["confirmed_generation"].is_null()
            }),
            "{stage}: t-old/3 obligation must survive retry: {parsed}"
        );
    };
    assert_t_old_preserved("after migration + first retry");
    d.stop().await;

    // Restart #2: verify `t-old/3` survives a second daemon restart & retry pass too!
    let mut d = w.start().await;
    let _ = d.status().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_t_old_preserved("after second restart");

    // 6. Round 7 P1 #3 (Path 1): Foreground re-submit (`account-only`) on the same keyed device
    //    MUST NOT overwrite or delete the preserved `t-old/3` pending relay obligation!
    let re_acct = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "legacy-pending-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": key_old,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(re_acct["relay"], "pending", "account-only resubmit must preserve pending t-old/3: {re_acct}");
    assert_eq!(re_acct["complete"], false, "account-only resubmit must not falsely report complete");
    assert_t_old_preserved("after foreground account-only resubmit");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_unproven_keyless_pending_row_never_auto_revokes_after_upgrade() {
    // Round 7 P1 #2: A pre-`target_source` 4-tuple row (`key: null`, NO `target_source` field,
    // `home: revoked, account: pending`) upgraded from an older build MUST NOT auto-revoke a
    // keyless device appearing on Account after restart!
    let svc = AccountService::start().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;

    let ctrl_key = URL_SAFE_NO_PAD.encode([95u8; 32]);
    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "ctrl-upgrade-check",
            "display_name": "Control Upgrade Check",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": ctrl_key,
            "revoked": false,
        }));
    });
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let ctrl_q = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "ctrl-upgrade-check",
                "expected_login_epoch": epoch,
                "expected_device_key": ctrl_key,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(ctrl_q["account"], "pending");
    d.stop().await;

    // Extract exact `account_key` and `home_id`, then inject BOTH legacy unproven keyless formats:
    //   1. Pre-`target_source` 4-tuple row (`key: null`, NO `target_source` field, `home=revoked, account=pending`)
    //   2. Parent `e52ceb2` 5-tuple row (`key: null`, `target_source: "both"`, `home=revoked, account=pending`,
    //      plus an unconfirmed old relay obligation `t-legacy-both/2`)!
    let mut db_path = None;
    let mut legacy_unproven_id = String::new();
    let mut legacy_both_id = String::new();
    for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let body: String =
                conn.query_row("SELECT body FROM v2_open_revocations LIMIT 1", [], |r| r.get(0)).unwrap();
            let parsed: Value = serde_json::from_str(&body).unwrap();
            let account_key = parsed["account_key"].as_str().unwrap().to_owned();
            let home_id = parsed["home_id"].as_str().unwrap().to_owned();
            let legacy_what = serde_json::to_string(&(
                &account_key,
                &home_id,
                "legacy-null-phone",
                &Option::<String>::None,
            ))
            .unwrap();
            legacy_unproven_id = wovra_m1::util::sha256_hex(legacy_what.as_bytes());
            let legacy_body = json!({
                "device_id": "legacy-null-phone",
                "home_id": home_id,
                "home": "revoked",
                "relay": "not_used",
                "account": "pending",
                "id_at_home": "legacy-null-phone",
                "id_at_account": "legacy-null-phone",
                "account_key": account_key,
                "login_epoch": epoch,
                "key": Value::Null,
                "routes": { "ticket_id": null, "revoked_generation": null, "relays": [] }
            });
            conn.execute(
                "INSERT INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                rusqlite::params![legacy_unproven_id, legacy_body.to_string()],
            )
            .unwrap();

            let legacy_both_what = serde_json::to_string(&(
                &account_key,
                &home_id,
                "legacy-both-phone",
                &Option::<String>::None,
                &Some("both"),
            ))
            .unwrap();
            legacy_both_id = wovra_m1::util::sha256_hex(legacy_both_what.as_bytes());
            let legacy_both_body = json!({
                "device_id": "legacy-both-phone",
                "home_id": home_id,
                "home": "revoked",
                "relay": "pending",
                "account": "pending",
                "id_at_home": "legacy-both-phone",
                "id_at_account": "legacy-both-phone",
                "account_key": account_key,
                "login_epoch": epoch,
                "key": Value::Null,
                "target_source": "both",
                "routes": {
                    "ticket_id": "t-legacy-both",
                    "revoked_generation": 2,
                    "relays": [{ "relay_url": "wss://legacy-both.example", "confirmed_generation": null }]
                },
                "pending_relays": [{
                    "relay_url": "wss://legacy-both.example",
                    "ticket_id": "t-legacy-both",
                    "revoked_generation": 2,
                    "confirmed_generation": null
                }]
            });
            conn.execute(
                "INSERT INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                rusqlite::params![legacy_both_id, legacy_both_body.to_string()],
            )
            .unwrap();
            db_path = Some(db);
        }
    }
    let db_path = db_path.expect("workbench_v2.db found");

    // Account comes back online with BOTH keyless devices:
    svc.with(|s| {
        s.down = false;
        for (id, name) in [
            ("legacy-null-phone", "New Account Keyless Phone"),
            ("legacy-both-phone", "New Account Both Keyless Phone"),
        ] {
            s.devices.push(json!({
                "device_id": id,
                "display_name": name,
                "platform": "ios",
                "role": "ios_companion",
                "online": true,
                "ed25519_pubkey": Value::Null,
                "revoked": false,
            }));
        }
    });
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if svc.with(|s| s.revoked("ctrl-upgrade-check")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(svc.with(|s| s.revoked("ctrl-upgrade-check")), "positive control proves retry ran");
    for id in ["legacy-null-phone", "legacy-both-phone"] {
        assert!(
            !svc.with(|s| s.revoked(id)),
            "unproven legacy keyless row ({id}) MUST NOT auto-revoke Account keyless device"
        );
        assert!(
            !svc.with(|s| s
                .seen
                .iter()
                .any(|entry| entry.starts_with("/v1/devices/revoke") && entry.contains(id))),
            "must issue 0 revoke requests for unproven legacy keyless row ({id})"
        );
    }
    // Both quarantined rows are visibly surfaced in `v2.home.devices.reconfirmation_pending`!
    let dir = d.ok("v2.home.devices", json!({})).await;
    let reconf = dir["reconfirmation_pending"].as_array().expect("reconfirmation_pending array");
    assert!(
        reconf.iter().any(|x| x["device_id"] == "legacy-null-phone" && x["reconfirmation_required"] == true),
        "4-tuple unproven row must be visible in reconfirmation_pending: {dir}"
    );
    assert!(
        reconf.iter().any(|x| x["device_id"] == "legacy-both-phone" && x["reconfirmation_required"] == true),
        "5-tuple both unproven row must be visible in reconfirmation_pending: {dir}"
    );
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        for qid in [&legacy_unproven_id, &legacy_both_id] {
            let body: String = conn
                .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [qid], |r| r.get(0))
                .expect("unproven legacy keyless row must stay preserved awaiting explicit re-confirmation");
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["home"], "revoked");
            assert_eq!(parsed["account"], "pending");
        }
    }

    // Round 8 P2 #1: Explicitly re-confirming `legacy-null-phone` on `account` atomically settles
    // its original 4-tuple row (`1 -> 0` for that device) without touching `legacy-both-phone`!
    let reconf_null = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "legacy-null-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(reconf_null["account"], "revoked");
    assert_eq!(reconf_null["complete"], true);
    assert!(svc.with(|s| s.revoked("legacy-null-phone")));
    assert!(!svc.with(|s| s.revoked("legacy-both-phone")), "unconfirmed legacy-both-phone stays untouched");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let remaining_null: i64 = conn
            .query_row("SELECT COUNT(*) FROM v2_open_revocations WHERE id = ?1", [&legacy_unproven_id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining_null, 0, "explicitly re-confirmed 4-tuple row must settle and delete");
    }

    // Explicitly re-confirming `legacy-both-phone` on `account` settles `account=revoked` while
    // PRESERVING its unconfirmed `t-legacy-both/2` relay obligation AND exposing it separately in
    // BOTH the single-side receipt (`legacy_pending`) AND subsequent `v2.home.devices`!
    let reconf_both = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "legacy-both-phone",
                "expected_login_epoch": epoch,
                "expected_device_key": null,
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(reconf_both["home"], "not_paired", "single-side receipt must not merge Home identity");
    assert_eq!(reconf_both["account"], "revoked");
    assert_eq!(reconf_both["relay"], "not_used");
    assert_eq!(reconf_both["complete"], true);
    let receipt_legacy = reconf_both["legacy_pending"].as_array().expect("legacy_pending present");
    assert_eq!(receipt_legacy.len(), 1, "remaining historical relay obligation must be surfaced on receipt");
    assert_eq!(receipt_legacy[0]["device_id"], "legacy-both-phone");
    assert_eq!(receipt_legacy[0]["home"], "revoked");
    assert_eq!(receipt_legacy[0]["account"], "revoked");
    assert_eq!(receipt_legacy[0]["relay"], "pending");
    assert_eq!(receipt_legacy[0]["reconfirmation_required"], false);
    assert_eq!(receipt_legacy[0]["pending"], json!(["relay"]));
    assert!(
        receipt_legacy[0]["pending_relays"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["ticket_id"] == "t-legacy-both" && o["revoked_generation"] == 2),
        "t-legacy-both/2 must be visible on receipt legacy_pending: {reconf_both}"
    );
    assert!(svc.with(|s| s.revoked("legacy-both-phone")));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let body: String = conn
            .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [&legacy_both_id], |r| r.get(0))
            .expect("legacy-both-phone row must remain for its unconfirmed t-legacy-both/2 relay");
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["account"], "revoked", "re-confirmed account side settled on quarantined row");
        assert_eq!(parsed["relay"], "pending", "unconfirmed relay obligation must stay preserved");
    }
    // Subsequent `v2.home.devices` MUST still surface `legacy-both-phone` with its remaining
    // historical relay pending state (`reconfirmation_required=false, relay="pending"`) while
    // `legacy-null-phone` (fully settled) is gone!
    let dir_after = d.ok("v2.home.devices", json!({})).await;
    let remaining_list = dir_after["reconfirmation_pending"].as_array().unwrap();
    assert_eq!(dir_after["reconfirmation_total"], 1, "only legacy-both-phone remains open: {dir_after}");
    assert_eq!(remaining_list.len(), 1);
    assert_eq!(remaining_list[0]["device_id"], "legacy-both-phone");
    assert_eq!(remaining_list[0]["reconfirmation_required"], false);
    assert_eq!(remaining_list[0]["account"], "revoked");
    assert_eq!(remaining_list[0]["relay"], "pending");
    assert_eq!(remaining_list[0]["pending"], json!(["relay"]));
    assert!(
        remaining_list[0]["pending_relays"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["ticket_id"] == "t-legacy-both" && o["revoked_generation"] == 2),
        "directory must keep surfacing unsettled historical relay ticket: {dir_after}"
    );
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_migration_preserves_unconfirmed_old_ticket_and_account_in_both_insertion_orders() {
    // Round 9 P1: When a legacy 3-tuple row (carrying unconfirmed `t-old/3` + optional pending
    // `account`) coexists with a canonical 4-tuple row (carrying confirmed `t-new/7` PLUS a
    // duplicate pre-revoke `(null, null)` placeholder on `t-new`), startup migration MUST yield
    // the exact same merged row in BOTH insertion orders (`canonical` first vs `legacy` first)
    // and preserve `t-old/3` (and `account=pending` when present) across two restarts!
    for legacy_first in [false, true] {
        for legacy_account_pending in [false, true] {
            let svc = AccountService::start().await;
            let w = World::new(Some(svc.config()));
            let mut d = w.start().await;
            let signed = sign_in(&mut d, None).await.unwrap();
            let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
            d.ok(SET, json!({ "home_mode": LOCAL })).await;

            // Create a positive-control pending row to extract exact `account_key` and `home_id`.
            let key_ctrl = URL_SAFE_NO_PAD.encode([101u8; 32]);
            let key_target = URL_SAFE_NO_PAD.encode([102u8; 32]);
            svc.with(|s| {
                s.devices.push(json!({
                    "device_id": "ctrl-order-phone",
                    "display_name": "Ctrl Order Phone",
                    "platform": "ios",
                    "role": "ios_companion",
                    "online": true,
                    "ed25519_pubkey": key_ctrl,
                    "revoked": false,
                }));
            });
            d.ok("v2.home.devices", json!({})).await;
            svc.with(|s| s.down = true);
            let ctrl_q = d
                .ok(
                    "v2.home.revoke_device",
                    json!({
                        "device_id": "ctrl-order-phone",
                        "expected_login_epoch": epoch,
                        "expected_device_key": key_ctrl,
                        "target_source": "account",
                    }),
                )
                .await;
            assert_eq!(ctrl_q["account"], "pending");
            d.stop().await;

            let mut db_path = None;
            let mut canonical_id = String::new();
            let mut legacy_id = String::new();
            for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
                let db = f.path().join("workbench_v2.db");
                if db.exists() {
                    let conn = rusqlite::Connection::open(&db).unwrap();
                    let raw: String = conn
                        .query_row("SELECT body FROM v2_open_revocations LIMIT 1", [], |r| r.get(0))
                        .unwrap();
                    let sample: Value = serde_json::from_str(&raw).unwrap();
                    let account_key = sample["account_key"].as_str().unwrap().to_owned();
                    let home_id = sample["home_id"].as_str().unwrap().to_owned();

                    canonical_id = wovra_m1::util::sha256_hex(
                        serde_json::to_string(&(
                            &account_key,
                            &home_id,
                            "order-phone",
                            &Some(key_target.as_str()),
                        ))
                        .unwrap()
                        .as_bytes(),
                    );
                    legacy_id = wovra_m1::util::sha256_hex(
                        serde_json::to_string(&(&account_key, &home_id, "order-phone")).unwrap().as_bytes(),
                    );
                    // Canonical row has `t-new/7` confirmed PLUS a duplicate `(null, null)`
                    // placeholder on `t-new` (so compacting this snapshot alone makes `pending()`
                    // empty!).
                    let canonical_body = json!({
                        "device_id": "order-phone",
                        "home_id": home_id,
                        "home": "revoked",
                        "relay": "pending",
                        "account": if legacy_account_pending { "not_listed" } else { "revoked" },
                        "id_at_home": "order-phone",
                        "id_at_account": "order-phone",
                        "account_key": account_key,
                        "login_epoch": epoch,
                        "key": key_target,
                        "routes": {
                            "ticket_id": "t-new",
                            "revoked_generation": 7,
                            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": 7 }]
                        },
                        "pending_relays": [
                            {
                                "relay_url": "wss://relay.example",
                                "ticket_id": "t-new",
                                "revoked_generation": 7,
                                "confirmed_generation": 7
                            },
                            {
                                "relay_url": "wss://relay.example",
                                "ticket_id": "t-new",
                                "revoked_generation": Value::Null,
                                "confirmed_generation": Value::Null
                            }
                        ]
                    });
                    // Legacy 3-tuple row has unconfirmed `t-old/3` (and optionally `account: pending`).
                    let legacy_body = json!({
                        "device_id": "order-phone",
                        "home_id": home_id,
                        "home": "revoked",
                        "relay": "pending",
                        "account": if legacy_account_pending { "pending" } else { "revoked" },
                        "id_at_home": "order-phone",
                        "id_at_account": "order-phone",
                        "account_key": account_key,
                        "login_epoch": epoch,
                        "key": key_target,
                        "routes": {
                            "ticket_id": "t-old",
                            "revoked_generation": 3,
                            "relays": [{ "relay_url": "wss://relay.example", "confirmed_generation": Value::Null }]
                        },
                        "pending_relays": []
                    });
                    let pair = if legacy_first {
                        [(&legacy_id, &legacy_body), (&canonical_id, &canonical_body)]
                    } else {
                        [(&canonical_id, &canonical_body), (&legacy_id, &legacy_body)]
                    };
                    for (id, body) in pair {
                        conn.execute(
                            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                            rusqlite::params![id, body.to_string()],
                        )
                        .unwrap();
                    }
                    db_path = Some(db);
                }
            }
            let db_path = db_path.expect("workbench_v2.db found");
            if legacy_account_pending {
                svc.with(|s| {
                    s.devices.push(json!({
                        "device_id": "order-phone",
                        "display_name": "Order Phone",
                        "platform": "ios",
                        "role": "ios_companion",
                        "online": true,
                        "ed25519_pubkey": key_target,
                        "revoked": false,
                    }));
                });
            }
            // Bring Account back online so positive control (`ctrl-order-phone`) settles and,
            // when `legacy_account_pending`, `order-phone` is ALSO revoked on Account while `t-old/3`
            // remains pending!
            svc.with(|s| s.down = false);

            let assert_preserved = |stage: &str| {
                let conn = rusqlite::Connection::open(&db_path).unwrap();
                let legacy_exists: i64 = conn
                    .query_row("SELECT COUNT(*) FROM v2_open_revocations WHERE id = ?1", [&legacy_id], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(
                    legacy_exists, 0,
                    "{stage} (legacy_first={legacy_first}, acct_pending={legacy_account_pending}): 3-tuple row must be deleted"
                );
                let body: String = conn
                    .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [&canonical_id], |r| {
                        r.get(0)
                    })
                    .unwrap_or_else(|e| {
                        panic!(
                            "{stage} (legacy_first={legacy_first}, acct_pending={legacy_account_pending}): canonical row was deleted: {e}"
                        )
                    });
                let parsed: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(parsed["relay"], "pending", "{stage}: {parsed}");
                let items = parsed["pending_relays"].as_array().unwrap();
                assert!(
                    items.iter().any(|o| {
                        o["ticket_id"] == "t-old"
                            && o["revoked_generation"] == 3
                            && o["confirmed_generation"].is_null()
                    }),
                    "{stage}: t-old/3 unconfirmed obligation lost: {parsed}"
                );
                let t_new_count = items.iter().filter(|o| o["ticket_id"] == "t-new").count();
                assert_eq!(
                    t_new_count, 1,
                    "{stage}: duplicate (null,null) placeholder on t-new must be compacted to 1 entry: {parsed}"
                );
            };

            // Restart #1
            let mut d = w.start().await;
            let _ = d.status().await;
            for _ in 0..100 {
                if svc.with(|s| s.revoked("ctrl-order-phone")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(svc.with(|s| s.revoked("ctrl-order-phone")));
            if legacy_account_pending {
                for _ in 0..100 {
                    if svc.with(|s| s.revoked("order-phone")) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                assert!(
                    svc.with(|s| s.revoked("order-phone")),
                    "legacy_first={legacy_first}: legacy account=pending must survive migration and execute"
                );
            }
            assert_preserved("restart #1");
            d.stop().await;

            // Restart #2
            let mut d = w.start().await;
            let _ = d.status().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_preserved("restart #2");
            d.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_legacy_reconfirmation_backlog_paginates_within_directory_byte_limit() {
    // Round 9 P2 #2: Even with 1,800 valid legacy 4-tuple keyless rows in `v2_open_revocations`
    // for the same `(account_key, home_id)`, `v2.home.devices` at `offset = 0, 1, 100` MUST
    // succeed within `DeviceDirectory::parse`'s 256 KiB byte limit, AND iterating
    // `reconfirmation_offset` via `reconfirmation_next_offset` MUST make strict forward progress
    // across all 1,800 rows with zero duplicates and zero skips!
    let svc = AccountService::start().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;

    // Seed 120 account devices so `offset=0, 1, 100` are all real non-empty device offsets, plus
    // 1 pending control row to grab exact `account_key` and `home_id`.
    let key_for = |i: usize| {
        let mut bytes = [0u8; 32];
        bytes[0] = (i & 0xff) as u8;
        bytes[1] = ((i >> 8) & 0xff) as u8;
        bytes[2] = 0x7a;
        URL_SAFE_NO_PAD.encode(bytes)
    };
    svc.with(|s| {
        for i in 0..120 {
            s.devices.push(json!({
                "device_id": format!("acct-dev-{i:03}"),
                "display_name": format!("Account Device {i:03}"),
                "platform": "ios",
                "role": "ios_companion",
                "online": true,
                "ed25519_pubkey": key_for(i),
                "revoked": false,
            }));
        }
    });
    d.ok("v2.home.devices", json!({})).await;
    svc.with(|s| s.down = true);
    let ctrl = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "acct-dev-000",
                "expected_login_epoch": epoch,
                "expected_device_key": key_for(0),
                "target_source": "account",
            }),
        )
        .await;
    assert_eq!(ctrl["account"], "pending");
    d.stop().await;

    let backlog_count = 1_800usize;
    for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let mut conn = rusqlite::Connection::open(&db).unwrap();
            let raw: String =
                conn.query_row("SELECT body FROM v2_open_revocations LIMIT 1", [], |r| r.get(0)).unwrap();
            let sample: Value = serde_json::from_str(&raw).unwrap();
            let account_key = sample["account_key"].as_str().unwrap().to_owned();
            let home_id = sample["home_id"].as_str().unwrap().to_owned();
            let tx = conn.transaction().unwrap();
            {
                let mut stmt = tx
                    .prepare("INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)")
                    .unwrap();
                for i in 0..backlog_count {
                    let dev_id = format!("legacy-backlog-{i:04}");
                    let row_id = wovra_m1::util::sha256_hex(
                        serde_json::to_string(&(&account_key, &home_id, &dev_id, &Option::<String>::None))
                            .unwrap()
                            .as_bytes(),
                    );
                    let body = json!({
                        "device_id": dev_id,
                        "home_id": home_id,
                        "home": "revoked",
                        "relay": "not_used",
                        "account": "pending",
                        "id_at_home": dev_id,
                        "id_at_account": dev_id,
                        "account_key": account_key,
                        "login_epoch": epoch,
                        "key": Value::Null,
                        "routes": { "ticket_id": Value::Null, "revoked_generation": Value::Null, "relays": [] }
                    });
                    stmt.execute(rusqlite::params![row_id, body.to_string()]).unwrap();
                }
            }
            tx.commit().unwrap();
        }
    }

    svc.with(|s| s.down = false);
    let mut d = w.start().await;
    // 1. Device pages at offset = 0, 1, 100 MUST all succeed within wire byte limit!
    for off in [0usize, 1, 100] {
        let page = d.ok("v2.home.devices", json!({ "offset": off })).await;
        assert!(
            wovra_net::DeviceDirectory::parse(&page.to_string()).is_ok(),
            "offset={off} page must satisfy DeviceDirectory::parse byte limit"
        );
        assert_eq!(page["reconfirmation_total"], backlog_count);
        assert!(
            !page["reconfirmation_pending"].as_array().unwrap().is_empty(),
            "offset={off} must return a bounded non-empty legacy slice"
        );
        assert!(
            page["reconfirmation_next_offset"].as_u64().is_some(),
            "offset={off} must return forward reconfirmation_next_offset"
        );
    }

    // 2. Paginate the entire 1,800-row historical backlog via `reconfirmation_offset`!
    let mut seen = std::collections::BTreeSet::new();
    let mut cursor = 0usize;
    let mut pages = 0usize;
    loop {
        pages += 1;
        assert!(pages <= 200, "pagination must converge cleanly");
        let page = d.ok("v2.home.devices", json!({ "offset": 0, "reconfirmation_offset": cursor })).await;
        assert!(wovra_net::DeviceDirectory::parse(&page.to_string()).is_ok());
        assert_eq!(page["reconfirmation_total"], backlog_count);
        let items = page["reconfirmation_pending"].as_array().unwrap();
        assert!(!items.is_empty(), "every page before end must make forward progress");
        for item in items {
            let id = item["device_id"].as_str().unwrap().to_owned();
            assert!(seen.insert(id), "duplicate legacy item returned across pages");
        }
        match page["reconfirmation_next_offset"].as_u64() {
            Some(next) => {
                let next = next as usize;
                assert!(next > cursor, "cursor must strictly advance: {next} <= {cursor}");
                cursor = next;
            }
            None => break,
        }
    }
    assert_eq!(seen.len(), backlog_count, "all 1,800 legacy rows must be visited exactly once");
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn foreground_single_side_resubmit_preserves_other_side_pending_until_restart_settles() {
    // Round 7 P1 #3 (Path 2): Real paired device with SAME key K on Home and Account.
    //   1. Account is offline -> `both` returns `home=revoked, account=pending` (1 pending row).
    //   2. Foreground re-submits `home-only` -> MUST NOT drop `account=pending` or report complete!
    //   3. Bring Account back online and restart -> background retry settles Account to revoked & 0 rows!
    let svc = AccountService::start().await;
    let (_dead, dead) = dead_end().await;
    let (_relay, rurl) = start_relay().await;
    let w = World::new(Some(svc.config()));
    let mut d = w.start().await;
    let signed = sign_in(&mut d, None).await.unwrap();
    let epoch = signed["login_epoch"].as_str().unwrap().to_owned();
    d.ok(SET, json!({ "home_mode": LOCAL })).await;
    d.ok(CONFIGURE, plain(&rurl)).await;
    pair_through_relay(&mut d, "Shared Phone", "phone-both", &dead).await;

    let home_db = home_file(&w, "home_device_detail");
    let shared_key = wovra_store::home_device_records(home_db.parent().unwrap())
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|dev| dev.device_id == "phone-both")
        .unwrap()
        .ed25519_pubkey
        .expect("paired phone-both has pubkey");

    svc.with(|s| {
        s.devices.push(json!({
            "device_id": "phone-both",
            "display_name": "Shared Phone",
            "platform": "ios",
            "role": "ios_companion",
            "online": true,
            "ed25519_pubkey": shared_key,
            "revoked": false,
        }));
    });
    d.ok("v2.home.devices", json!({})).await;

    // 1. Account goes offline; submit `both`:
    svc.with(|s| s.down = true);
    let r_both = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-both",
                "expected_login_epoch": epoch,
                "expected_device_key": shared_key,
                "target_source": "both",
            }),
        )
        .await;
    assert_eq!(r_both["home"], "revoked");
    assert_eq!(r_both["account"], "pending");
    assert_eq!(r_both["complete"], false);

    // 2. Round 8 P2 #2: Simulate a pre-revoke placeholder `(revoked_generation: null, confirmed: null)`
    //    persisted on the same concrete `ticket_id` while Home has ALREADY revoked at generation `g`!
    //    Re-submitting foreground `home-only` MUST promote the placeholder in-place to `(g, g)`
    //    (1 entry, NOT duplicate `(g, g)` + `(null, null)`!) while STILL preserving `account=pending`!
    for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
        let db = f.path().join("workbench_v2.db");
        if db.exists() {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let (id, raw): (String, String) = conn
                .query_row("SELECT id, body FROM v2_open_revocations LIMIT 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            let mut parsed: Value = serde_json::from_str(&raw).unwrap();
            let ticket_id = parsed["routes"]["ticket_id"].clone();
            assert!(ticket_id.is_string(), "paired device has concrete relay ticket_id: {parsed}");
            parsed["relay"] = json!("pending");
            parsed["routes"]["revoked_generation"] = Value::Null;
            parsed["routes"]["relays"] = json!([{ "relay_url": rurl, "confirmed_generation": Value::Null }]);
            parsed["pending_relays"] = json!([{
                "relay_url": rurl,
                "ticket_id": ticket_id,
                "revoked_generation": Value::Null,
                "confirmed_generation": Value::Null
            }]);
            conn.execute(
                "UPDATE v2_open_revocations SET body = ?1 WHERE id = ?2",
                rusqlite::params![parsed.to_string(), id],
            )
            .unwrap();
        }
    }

    // Foreground re-submits `home-only` while Account is still pending:
    let r_home_only = d
        .ok(
            "v2.home.revoke_device",
            json!({
                "device_id": "phone-both",
                "expected_login_epoch": epoch,
                "expected_device_key": shared_key,
                "target_source": "home",
            }),
        )
        .await;
    assert_eq!(r_home_only["home"], "revoked");
    assert_eq!(
        r_home_only["relay"], "revoked",
        "placeholder (null,null) must be promoted in-place to confirmed (g,g) on same ticket: {r_home_only}"
    );
    assert_eq!(
        r_home_only["pending_relays"].as_array().unwrap().len(),
        1,
        "must NOT leave duplicate (g,g) + (null,null) on same ticket: {r_home_only}"
    );
    assert_eq!(
        r_home_only["account"], "pending",
        "home-only resubmit must preserve pending account obligation: {r_home_only}"
    );
    assert_eq!(r_home_only["complete"], false);
    d.stop().await;

    let count_open = || -> i64 {
        let mut total = 0;
        for f in std::fs::read_dir(w.path("state").join("workbench")).into_iter().flatten().flatten() {
            let db = f.path().join("workbench_v2.db");
            if db.exists() {
                let conn = rusqlite::Connection::open(&db).unwrap();
                total += conn
                    .query_row("SELECT COUNT(*) FROM v2_open_revocations", [], |r| r.get::<_, i64>(0))
                    .unwrap();
            }
        }
        total
    };
    assert_eq!(count_open(), 1, "pending account row must survive home-only resubmit");

    // 3. Bring Account back online and restart -> background retry revokes Account and clears DB to 0!
    let posts_before = svc.with(|s| s.asked("/v1/devices/revoke_conditional "));
    svc.with(|s| s.down = false);
    let mut d = w.start().await;
    let _ = d.status().await;
    for _ in 0..100 {
        if count_open() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(count_open(), 0, "account obligation must settle cleanly to 0 rows after restart");
    assert!(svc.with(|s| s.revoked("phone-both")), "Account phone-both must be revoked after restart");
    assert_eq!(
        svc.with(|s| s.asked("/v1/devices/revoke_conditional ")),
        posts_before + 1,
        "must send exactly 1 conditional revoke POST for phone-both"
    );
    d.stop().await;
}
