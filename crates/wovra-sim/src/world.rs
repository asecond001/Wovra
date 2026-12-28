//! Randomised whole-system simulation: duplicated, dropped and reordered
//! messages, crashes on either side of a commit, compaction, access changes,
//! late remote writes. An oracle outside the system records what was promised.

use crate::{Counts, WS, check, controller, rng::Rng, runner, workspace};
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;
use wovra_core::{
    Now,
    home::*,
    replica::{self, Intent, IntentState, REV_FROM_DEPENDENCY, ReplicaTx, SaveError},
    runner::{EffectAsk, Finish, Probe, RunnerInput, RunnerOut},
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Digest32, Feed, decode, encode, envelope, freeze_command, sha256,
    v1::{
        self, ApprovalState, EffectState, ProcessEvidence, TaskState, command::Kind, envelope::Body, event,
    },
};
use wovra_store::{Durability, Fault, HomeDb, ReplicaDb, RunnerDb, StoreError};

type R<T = ()> = Result<T, String>;

const SESSIONS: [&str; 3] = ["s1", "s2", "s3"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Home,
    Client(usize),
    Runner(usize),
}

struct Packet {
    to: Node,
    /// Device on the client/runner end of the connection.
    device: String,
    /// Packets of an earlier client connection are void.
    conn: u64,
    bytes: Vec<u8>,
}

struct Client {
    id: String,
    db: Option<ReplicaDb>,
    conn: u64,
    /// Online-only command awaiting an answer; memory only, by design.
    pending: Option<v1::CommandFrame>,
    /// Oracle: intents this device durably promised to deliver.
    promised: BTreeMap<String, (String, Digest32)>,
    /// Oracle: acceptances the user was shown.
    told: BTreeMap<String, v1::Accepted>,
    /// Oracle: tombstones seen since the last baseline or revocation.
    buried: BTreeSet<(String, String)>,
}

struct Proc {
    task: String,
    steps_left: u32,
    waiting_effect: bool,
    effect_done: bool,
    inputs: u64,
    blocks: u32,
}

struct Machine {
    id: String,
    db: Option<RunnerDb>,
    procs: BTreeMap<String, Proc>,
    /// This machine's monotonic clock started here.
    boot: u64,
}

#[derive(Default)]
struct Remote {
    in_flight: BTreeSet<String>,
    done: BTreeMap<String, u32>,
    fenced: BTreeSet<String>,
}

enum HostJob {
    Verify { task: String, rev: u64 },
    Call(String, u64),
    Probe(String, u64),
}

pub struct World {
    rng: Rng,
    seed: u64,
    dir: TempDir,
    clock: u64,
    home_boot: u64,
    home: Option<HomeDb>,
    clients: Vec<Client>,
    machines: Vec<Machine>,
    net: Vec<Packet>,
    jobs: Vec<HostJob>,
    remote: Remote,
    healed: bool,
    next_id: u64,
    msg_id: u64,
    launched: BTreeSet<String>,
    succeeded: BTreeMap<String, String>,
    approvals_given: BTreeSet<String>,
    pub counts: Counts,
}

impl World {
    pub fn new(seed: u64) -> R<Self> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let mut w = Self {
            rng: Rng::new(seed),
            seed,
            dir,
            clock: 1_000_000,
            home_boot: 1_000_000,
            home: None,
            clients: vec![],
            machines: vec![],
            net: vec![],
            jobs: vec![],
            remote: Remote::default(),
            healed: false,
            next_id: 0,
            msg_id: 0,
            launched: BTreeSet::new(),
            succeeded: BTreeMap::new(),
            approvals_given: BTreeSet::new(),
            counts: Counts::new(),
        };
        w.open_home()?;
        w.home_input(Input::Init {
            workspace: Box::new(workspace(100_000)),
            devices: vec![
                controller("phone"),
                controller("desk"),
                Device {
                    access: Access::Only(BTreeSet::from(["s1".into(), "s2".into()])),
                    ..controller("pad")
                },
                runner("mac"),
                runner("linux"),
            ],
        })?;
        for id in ["phone", "desk", "pad"] {
            w.clients.push(Client {
                id: id.into(),
                db: None,
                conn: 1,
                pending: None,
                promised: BTreeMap::new(),
                told: BTreeMap::new(),
                buried: BTreeSet::new(),
            });
        }
        for i in 0..w.clients.len() {
            w.open_client(i)?;
        }
        for id in ["mac", "linux"] {
            w.machines.push(Machine { id: id.into(), db: None, procs: BTreeMap::new(), boot: w.clock });
        }
        for i in 0..w.machines.len() {
            w.open_machine(i)?;
            let (home_id, epoch) = {
                let ws = w.home_ref().state().ws();
                (ws.home_id.clone(), ws.epoch)
            };
            w.runner_input(i, RunnerInput::TrustHome { home_id, epoch })?;
        }
        Ok(w)
    }

    fn count(&mut self, what: &'static str) {
        *self.counts.entry(what).or_default() += 1;
    }
    fn fresh(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}{}", self.next_id)
    }
    fn home_now(&self) -> Now {
        Now { mono_ms: self.clock - self.home_boot, wall_ms: 1_790_000_000_000 + self.clock }
    }
    fn home_ref(&self) -> &HomeDb {
        self.home.as_ref().expect("home is open")
    }

    // ------------------------------------------------------------- lifecycle

    fn open_home(&mut self) -> R {
        let db = HomeDb::open(self.dir.path().join("home"), Durability::Off).map_err(|e| e.to_string())?;
        self.home = Some(db);
        Ok(())
    }

    fn restart_home(&mut self) -> R {
        // Reloading from disk must reproduce what was committed in memory.
        let mut before = self.home.take().map(|h| h.state().clone());
        if let Some(b) = &mut before {
            b.liveness.clear();
        }
        self.jobs.clear();
        self.open_home()?;
        self.home_boot = self.clock - self.rng.below(1000);
        self.count("home restarts");
        self.home_input(Input::Restarted)
    }

    fn open_client(&mut self, i: usize) -> R {
        let path = self.dir.path().join(format!("{}.db", self.clients[i].id));
        self.clients[i].db = Some(ReplicaDb::open(path, Durability::Off).map_err(|e| e.to_string())?);
        Ok(())
    }

    fn restart_client(&mut self, i: usize) -> R {
        let c = &mut self.clients[i];
        c.db = None;
        c.pending = None;
        self.count("client restarts");
        self.open_client(i)
    }

    fn open_machine(&mut self, i: usize) -> R {
        let id = self.machines[i].id.clone();
        let path = self.dir.path().join(format!("{id}.db"));
        self.machines[i].db = Some(RunnerDb::open(path, &id, Durability::Off).map_err(|e| e.to_string())?);
        Ok(())
    }

    /// The runner service died. Its workers usually die too; sometimes one is
    /// orphaned and the runner cannot tell.
    fn restart_machine(&mut self, i: usize) -> R {
        self.machines[i].db = None;
        self.open_machine(i)?;
        let blind = self.rng.chance(20) && !self.healed;
        let boot = self.clock - self.rng.below(5000);
        let m = &mut self.machines[i];
        m.boot = boot;
        let probes =
            m.db.as_ref()
                .map(|d| d.state().runs.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
                .into_iter()
                .map(|a| (a, if blind { Probe::Unknown } else { Probe::Gone }))
                .collect();
        m.procs.clear();
        self.count("runner restarts");
        self.runner_input(i, RunnerInput::Restarted { probes })
    }

    // --------------------------------------------------------------- network

    fn send(&mut self, to: Node, device: &str, body: Body) -> R {
        self.msg_id += 1;
        let env = envelope(WS, format!("m{}", self.msg_id), body);
        let bytes = encode(&env).map_err(|e| format!("cannot encode {env:?}: {e}"))?;
        let conn = self.clients.iter().find(|c| c.id == device).map_or(0, |c| c.conn);
        if !self.healed && self.net.len() > 1500 {
            // Bound the backlog the way a real link would: lose something.
            let i = self.rng.index(self.net.len());
            self.net.swap_remove(i);
        }
        self.net.push(Packet { to, device: device.to_owned(), conn, bytes });
        Ok(())
    }

    fn deliver(&mut self, index: usize) -> R {
        let p = if !self.healed && self.rng.chance(10) {
            self.count("duplicated packets");
            let p = &self.net[index];
            Packet { to: p.to, device: p.device.clone(), conn: p.conn, bytes: p.bytes.clone() }
        } else {
            self.net.remove(index)
        };
        if !self.healed && self.rng.chance(12) {
            self.count("dropped packets");
            return Ok(());
        }
        if self.clients.iter().any(|c| c.id == p.device && c.conn != p.conn) {
            return Ok(());
        }
        self.count("delivered packets");
        let env = decode(&p.bytes, DEFAULT_MAX_FRAME).map_err(|e| e.to_string())?;
        let body = env.body.ok_or("empty body")?;
        match p.to {
            Node::Home => {
                let who = Identity { workspace: WS.into(), device: p.device.clone() };
                if matches!(body, Body::Subscribe(_) | Body::SnapshotRequest(_) | Body::HistoryRequest(_)) {
                    let replies = self.home_ref().serve(&who, &body).map_err(|e| e.to_string())?;
                    return self.reply_all(&p.device, replies);
                }
                self.home_input(Input::Message { from: who, body })
            }
            Node::Client(i) => self.client_receive(i, body),
            Node::Runner(i) => self.runner_input(i, RunnerInput::Message(body)),
        }
    }

    fn node_of(&self, device: &str) -> Node {
        if let Some(i) = self.clients.iter().position(|c| c.id == device) {
            Node::Client(i)
        } else {
            let i = self.machines.iter().position(|m| m.id == device).unwrap_or(0);
            Node::Runner(i)
        }
    }

    fn reply_all(&mut self, device: &str, bodies: Vec<Body>) -> R {
        let to = self.node_of(device);
        bodies.into_iter().try_for_each(|b| self.send(to, device, b))
    }

    // ------------------------------------------------------------------ home

    fn home_input(&mut self, input: Input) -> R {
        let now = self.home_now();
        let fault = (!self.healed && self.rng.below(1200) == 0)
            .then(|| if self.rng.chance(50) { Fault::BeforeCommit } else { Fault::AfterCommit });
        let bootstrapping = matches!(input, Input::Init { .. } | Input::Restarted);
        let home = self.home.as_mut().ok_or("home is down")?;
        if let Some(f) = fault.filter(|_| !bootstrapping) {
            home.inject(f);
        }
        let before = home.state().clone_control();
        match home.handle(&input, now) {
            Ok(d) => {
                self.check_decision(&before, &d)?;
                for a in d.actions {
                    self.jobs.push(match a {
                        Action::Verify { task, rev, .. } => HostJob::Verify { task, rev },
                        Action::CallRemote { action_id, send_gen } => HostJob::Call(action_id, send_gen),
                        Action::ProbeRemote { action_id, send_gen } => HostJob::Probe(action_id, send_gen),
                        Action::Disconnect { .. } => continue,
                    });
                }
                for (to, body) in d.send {
                    let node = self.node_of(&to);
                    self.send(node, &to, body)?;
                }
                self.fan_out(&d.changes)
            }
            Err(StoreError::Crashed(_)) => {
                self.count("home crashes at commit");
                self.restart_home()
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Live push to connected clients that may see the feed.
    fn fan_out(&mut self, changes: &[Change]) -> R {
        for c in changes {
            let Change::Event(e) = c else { continue };
            let feed: Feed = e.feed.parse().map_err(|()| "bad feed")?;
            for i in 0..self.clients.len() {
                let id = self.clients[i].id.clone();
                let who = Identity { workspace: WS.into(), device: id.clone() };
                if self.home_ref().state().authorize_read(&who, &feed).is_ok() {
                    self.send(Node::Client(i), &id, Body::Event(e.clone()))?;
                }
            }
        }
        Ok(())
    }

    fn check_decision(&mut self, before: &ControlView, d: &Decision) -> R {
        let after = self.home_ref().state();
        let reserved: u64 = after.live_tasks.iter().map(|t| after.tasks[t].reserved).sum();
        check!(after.ws().budget_reserved == reserved, "reservation drifted");
        let mut wins = vec![];
        for c in &d.changes {
            let Change::Task(t) = c else { continue };
            let leased = matches!(
                t.state,
                TaskState::Leased
                    | TaskState::Claimed
                    | TaskState::Running
                    | TaskState::CancelRequested
                    | TaskState::PauseRequested
            );
            check!(leased == t.active_attempt.is_some(), "{} in {:?} has wrong lease", t.id, t.state);
            check!(is_terminal(t.state) || after.live_tasks.contains(&t.id), "live index");
            if let Some((rev, fence, state)) = before.get(&t.id) {
                check!(t.rev >= *rev && t.fence >= *fence, "{} went backwards", t.id);
                check!(!is_terminal(*state) || *state == t.state, "{} left a final state", t.id);
            }
            if t.state == TaskState::Succeeded {
                wins.push((t.id.clone(), t.manifest.clone()));
            }
            if t.state == TaskState::Cancelled {
                let alive = self.machines.iter().any(|m| m.procs.values().any(|p| p.task == t.id));
                check!(!alive, "{} shown as cancelled while a process runs", t.id);
                check!(
                    !after.effects.values().any(|e| e.task == t.id && effect_unresolved(e.state)),
                    "{} cancelled with an unresolved action",
                    t.id
                );
            }
        }
        for (task, manifest) in wins {
            let known = self.succeeded.entry(task.clone()).or_insert_with(|| manifest.clone());
            check!(*known == manifest, "{task} has two official results");
        }
        Ok(())
    }

    fn run_job(&mut self, index: usize) -> R {
        let job = self.jobs.swap_remove(index);
        match job {
            HostJob::Verify { task, rev } => {
                let passed = self.rng.chance(85);
                self.home_input(Input::Verified { task, rev, passed })
            }
            HostJob::Call(id, send_gen) => {
                self.count("remote calls");
                check!(self.approvals_given.contains(&id), "{id} sent without an approval");
                self.remote.in_flight.insert(id.clone());
                if !self.healed && self.rng.chance(15) {
                    // Home dies after the remote acted but before the answer.
                    self.remote_execute(&id)?;
                    self.count("home died awaiting a remote answer");
                    return self.restart_home();
                }
                let outcome = if self.healed || self.rng.chance(60) {
                    self.remote_execute(&id)?;
                    RemoteOutcome::Done { receipt: format!("r-{id}") }
                } else {
                    // Timed out: it may still land later, or never.
                    if self.rng.chance(40) {
                        self.remote_execute(&id)?;
                    } else if self.rng.chance(50) {
                        self.remote.in_flight.remove(&id);
                    }
                    RemoteOutcome::NoResponse
                };
                self.home_input(Input::Remote { action_id: id, send_gen, outcome })
            }
            HostJob::Probe(id, send_gen) => {
                self.count("remote probes");
                let outcome = if self.remote.done.contains_key(&id) {
                    ProbeOutcome::Found { receipt: format!("r-{id}") }
                } else if self.remote.in_flight.contains(&id) {
                    if self.healed || self.rng.chance(50) {
                        // The remote can revoke the request key: now it is proof.
                        self.remote.in_flight.remove(&id);
                        ProbeOutcome::ProvenAbsent
                    } else {
                        ProbeOutcome::Indeterminate
                    }
                } else {
                    ProbeOutcome::ProvenAbsent
                };
                if outcome == ProbeOutcome::Indeterminate {
                    self.jobs.push(HostJob::Probe(id.clone(), send_gen)); // look again later
                }
                self.home_input(Input::Probe { action_id: id, send_gen, outcome })
            }
        }
    }

    fn remote_execute(&mut self, id: &str) -> R {
        if self.remote.in_flight.remove(id) && !self.remote.fenced.contains(id) {
            let n = self.remote.done.entry(id.to_owned()).or_default();
            *n += 1;
            check!(*n == 1, "{id} was performed twice");
            self.count("remote writes");
        }
        Ok(())
    }

    // --------------------------------------------------------------- clients

    /// One write transaction on a client, sometimes crashing around the commit.
    /// `Ok(None)` means it crashed; the bool says whether the write survived.
    fn client_write<T>(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut wovra_store::SqlTx<'_>) -> Result<T, SaveError<StoreError>>,
    ) -> R<(Option<T>, bool)> {
        let fault = (!self.healed && self.rng.below(900) == 0)
            .then(|| if self.rng.chance(50) { Fault::BeforeCommit } else { Fault::AfterCommit });
        let db = self.clients[i].db.as_mut().ok_or("client is down")?;
        if let Some(f) = fault {
            db.inject(f);
        }
        struct E(SaveError<StoreError>);
        impl From<StoreError> for E {
            fn from(e: StoreError) -> Self {
                E(SaveError::Store(e))
            }
        }
        match db.write(|t| f(t).map_err(E)) {
            Ok(v) => Ok((Some(v), true)),
            Err(E(SaveError::Store(StoreError::Crashed(f)))) => {
                self.count("client crashes at commit");
                self.restart_client(i)?;
                Ok((None, f == Fault::AfterCommit))
            }
            Err(E(SaveError::Store(e))) => Err(e.to_string()),
            Err(E(e)) => {
                let _ = e; // refused locally; the transaction rolled back
                Ok((None, false))
            }
        }
    }

    fn client_receive(&mut self, i: usize, body: Body) -> R {
        if let (
            Some(p),
            Body::Accepted(v1::Accepted { command_id, .. })
            | Body::Error(v1::Error { ref_id: command_id, .. }),
        ) = (&self.clients[i].pending, &body)
            && p.command_id == *command_id
        {
            self.clients[i].pending = None;
            return Ok(());
        }
        let b = body.clone();
        let (next, durable) = self.client_write(i, move |t| Ok(replica::receive(t, &b)?))?;
        if durable {
            self.observe(i, &body)?;
        }
        if let Some(replica::Next::DeviceRevoked) = next {
            return Err("device unexpectedly revoked".into());
        }
        Ok(())
    }

    /// Updates the oracle and checks what is visible after a message.
    fn observe(&mut self, i: usize, body: &Body) -> R {
        let c = &mut self.clients[i];
        let db = c.db.as_ref().ok_or("client is down")?;
        let visible = |s: &str| -> R<BTreeSet<String>> {
            let page = db.page(s, None, 200).map_err(|e| e.to_string())?;
            Ok(page.blocks.into_iter().filter(|b| !b.deleted).map(|b| b.block_id).collect())
        };
        match body {
            Body::Accepted(a) => {
                if let Some(old) = c.told.insert(a.command_id.clone(), a.clone()) {
                    check!(
                        (old.task, old.rev, old.block_id) == (a.task.clone(), a.rev, a.block_id.clone()),
                        "receipt for {} changed",
                        a.command_id
                    );
                }
            }
            Body::Error(e) if e.code == v1::ErrorCode::Revoked as i32 => {
                if let Ok(Feed::Session(s)) = e.ref_id.parse::<Feed>() {
                    // No longer ours to send, so no longer promised.
                    c.promised.retain(|_, (session, _)| *session != s);
                    c.buried.retain(|(session, _)| *session != s);
                    let left = db.residue(&s).map_err(|e| e.to_string())?;
                    check!(left == 0, "{left} rows of {s} survived revocation");
                    check!(visible(&s)?.is_empty(), "revoked session is visible");
                }
            }
            Body::Event(e) => {
                if let Some(event::Kind::BlockDeleted(m)) = &e.kind {
                    let s = e.feed.trim_start_matches("session:").to_owned();
                    let pos = db.read(|t| t.pos(&e.feed)).map_err(|e| e.to_string())?;
                    if pos.is_some_and(|p| p.ready && p.generation == e.generation && p.seq >= e.seq) {
                        c.buried.insert((s, m.block_id.clone()));
                    }
                }
            }
            Body::HistoryPage(v1::HistoryPage { feed, .. })
            | Body::Snapshot(v1::Snapshot { feed, .. })
            | Body::CompactedBatch(v1::CompactedBatch { feed, .. }) => {
                let s = feed.trim_start_matches("session:");
                if c.buried.iter().any(|(x, _)| x == s) {
                    let seen = visible(s)?;
                    let back = c.buried.iter().find(|(x, b)| x == s && seen.contains(b));
                    check!(back.is_none(), "deleted block came back: {back:?}");
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn client_sync(&mut self, i: usize) -> R {
        let mut feeds: Vec<Feed> = SESSIONS.iter().map(|s| Feed::session(*s)).collect();
        if self.clients[i].id != "pad" {
            feeds.extend([Feed::Directory, Feed::Approvals]);
        }
        let start = self.rng.index(feeds.len());
        feeds.rotate_left(start);
        let (tail, page) =
            (self.rng.range(1, 6) as u32, self.rng.range(1, if self.healed { 40 } else { 8 }) as u32);
        // Now and then the cache is evicted and rebuilt while traffic is in flight.
        let evict =
            (!self.healed && self.rng.chance(6)).then(|| feeds[self.rng.index(feeds.len())].to_string());
        if let Some(Ok(Feed::Session(s))) = evict.as_ref().map(|f| f.parse()) {
            self.clients[i].buried.retain(|(x, _)| *x != s);
            self.count("windows rebuilt");
        }
        let (reqs, _) = self.client_write(i, move |t| {
            if let Some(f) = evict
                && t.pos(&f)?.is_some_and(|p| !p.locked)
            {
                replica::begin_subscription(t, &f)?;
            }
            let mut out = replica::sync_requests(t, &feeds, tail, page)?;
            out.extend(replica::outgoing(t, 8)?);
            Ok(out)
        })?;
        let id = self.clients[i].id.clone();
        for b in reqs.into_iter().flatten() {
            self.send(Node::Home, &id, b)?;
        }
        if let Some(p) = self.clients[i].pending.clone() {
            self.send(Node::Home, &id, Body::Command(p))?;
        }
        Ok(())
    }

    fn save(&mut self, i: usize, session: &str, kind: Kind) -> R {
        let id = self.fresh("c");
        let (cid, s) = (id.clone(), session.to_owned());
        let draft = matches!(kind, Kind::Submit(_) | Kind::FollowUp(_));
        let digest = {
            // What the oracle expects to be stored byte for byte.
            let f = freeze_command(&*id, kind.clone()).map_err(|e| e.to_string())?;
            sha256(&f.payload)
        };
        let (stored, durable) = self.client_write(i, move |t| {
            if draft {
                t.set_draft(&s, Some("half-written"))?;
            }
            let intent = replica::save_intent(t, &cid, &s, kind)?;
            if draft && t.draft(&s)?.is_some() {
                return Err(SaveError::Locked);
            }
            Ok(intent)
        })?;
        if durable {
            self.count("intents saved");
            let db = self.clients[i].db.as_ref().ok_or("client is down")?;
            let found = db.read(|t| t.intent(&id)).map_err(|e| e.to_string())?;
            check!(found.is_some(), "saved intent {id} is missing");
            self.clients[i].promised.insert(id, (session.to_owned(), digest));
        }
        let _ = stored;
        Ok(())
    }

    fn user_action(&mut self, i: usize) -> R {
        let db = self.clients[i].db.as_ref().ok_or("client is down")?;
        let session = SESSIONS[self.rng.index(3)];
        let feed = Feed::session(session);
        let tasks: Vec<v1::TaskChanged> = db
            .items(&feed)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|e| match e.kind {
                Some(event::Kind::TaskChanged(t)) => Some(t),
                _ => None,
            })
            .collect();
        let unfinished: Vec<_> = tasks
            .iter()
            .filter(|t| !is_terminal(TaskState::try_from(t.state).unwrap_or_default()))
            .cloned()
            .collect();
        let pick = (!unfinished.is_empty()).then(|| unfinished[self.rng.index(unfinished.len())].clone());
        match self.rng.below(100) {
            0..30 => {
                if unfinished.len() > 12 {
                    return Ok(());
                }
                let task = self.fresh("t");
                let size = self.rng.range(4, 200) as usize;
                let text = self.rng.text(size);
                let kind = Kind::Submit(v1::Submit {
                    task,
                    session: session.into(),
                    text,
                    input: String::new(),
                    base: "b1".into(),
                    needs: vec![],
                    pinned_runner: if self.rng.chance(20) { "mac".into() } else { String::new() },
                    budget_units: self.rng.range(1, 20),
                    retry_safe: self.rng.chance(50),
                });
                self.count("tasks submitted");
                self.save(i, session, kind)
            }
            30..45 => {
                // Chain onto a command that may not have been sent yet.
                let open: Vec<Intent> =
                    db.read(|t| t.intents(&IntentState::OPEN)).map_err(|e| e.to_string())?;
                let chained = open.into_iter().rfind(|x| !x.task.is_empty() && x.bubble.is_some());
                let text = self.rng.text(20);
                match (chained, pick) {
                    (Some(p), _) if self.rng.chance(50) => {
                        let s = p.session.clone();
                        self.count("offline follow-ups");
                        self.save(
                            i,
                            &s,
                            Kind::FollowUp(v1::FollowUp {
                                task: p.task,
                                expected_rev: REV_FROM_DEPENDENCY,
                                text,
                            }),
                        )
                    }
                    (_, Some(t)) => self.save(
                        i,
                        session,
                        Kind::FollowUp(v1::FollowUp { task: t.task, expected_rev: t.rev, text }),
                    ),
                    _ => Ok(()),
                }
            }
            45..55 => match pick {
                Some(t) => self.save(
                    i,
                    session,
                    Kind::Cancel(v1::Cancel {
                        task: t.task,
                        expected_rev: t.rev,
                        submit_command: String::new(),
                    }),
                ),
                None => Ok(()),
            },
            55..62 => {
                let open = db
                    .read(|t| t.intents(&[IntentState::Saved, IntentState::Sent, IntentState::Accepted]))
                    .map_err(|e| e.to_string())?;
                let submits: Vec<_> = open
                    .into_iter()
                    .filter(|x| matches!(wovra_protocol::thaw_command(&x.payload), Ok(Kind::Submit(_))))
                    .collect();
                if submits.is_empty() {
                    return Ok(());
                }
                let s = submits[submits.len() - 1 - self.rng.index(submits.len().min(3))].clone();
                let cancel = self.fresh("c");
                let (cid, sid) = (cancel.clone(), s.command_id.clone());
                let (_, durable) =
                    self.client_write(i, move |t| replica::cancel_submission(t, &sid, &cid))?;
                if durable {
                    let db = self.clients[i].db.as_ref().ok_or("client is down")?;
                    if let Some(x) = db.read(|t| t.intent(&cancel)).map_err(|e| e.to_string())? {
                        self.clients[i].promised.insert(cancel, (x.session, sha256(&x.payload)));
                    }
                    self.count("submissions withdrawn");
                }
                Ok(())
            }
            62..70 => match pick {
                Some(t) => {
                    let state = TaskState::try_from(t.state).unwrap_or_default();
                    let kind = if matches!(state, TaskState::Paused | TaskState::WaitingApproval) {
                        Kind::Resume(v1::Resume { task: t.task, expected_rev: t.rev })
                    } else {
                        Kind::Pause(v1::Pause { task: t.task, expected_rev: t.rev })
                    };
                    self.save(i, session, kind)
                }
                None => Ok(()),
            },
            70..76 => {
                let page = db.page(session, None, 60).map_err(|e| e.to_string())?;
                let alive: Vec<_> = page.blocks.into_iter().filter(|b| !b.deleted).collect();
                if alive.is_empty() {
                    return Ok(());
                }
                let b = alive[self.rng.index(alive.len())].clone();
                self.count("deletions requested");
                self.save(
                    i,
                    session,
                    Kind::DeleteBlock(v1::DeleteBlock {
                        session: session.into(),
                        block_id: b.block_id,
                        expected_rev: b.rev,
                    }),
                )
            }
            _ => {
                let i = self.rng.index(2);
                self.operator_action(i)
            }
        }
    }

    /// Online-only commands: approvals and reconciliation.
    fn operator_action(&mut self, i: usize) -> R {
        if self.clients[i].pending.is_some() || self.clients[i].id == "pad" {
            return Ok(());
        }
        let db = self.clients[i].db.as_ref().ok_or("client is down")?;
        let approvals: Vec<v1::ApprovalChanged> = db
            .items(&Feed::Approvals)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|e| match e.kind {
                Some(event::Kind::ApprovalChanged(a)) if a.state == ApprovalState::Pending as i32 => Some(a),
                _ => None,
            })
            .collect();
        let stuck: Vec<v1::TaskChanged> = db
            .items(&Feed::Directory)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter_map(|e| match e.kind {
                Some(event::Kind::TaskChanged(t)) if t.state == TaskState::Reconciling as i32 => Some(t),
                _ => None,
            })
            .collect();
        let kind = if !approvals.is_empty() && self.rng.chance(70) {
            let a = &approvals[self.rng.index(approvals.len())];
            let approve = self.healed || self.rng.chance(80);
            if approve {
                self.approvals_given.insert(a.action_id.clone());
            }
            Kind::Decide(v1::Decide {
                approval: a.approval.clone(),
                action_id: a.action_id.clone(),
                params_digest: a.params_digest.clone(),
                policy_generation: a.policy_generation,
                verdict: if approve { v1::Verdict::Approve } else { v1::Verdict::Deny } as i32,
            })
        } else if !stuck.is_empty() && (self.healed || self.rng.chance(30)) {
            let t = &stuck[self.rng.index(stuck.len())];
            // Resolve any uncertain input before retrying/confirming stopped.
            let uncertain = self
                .home_ref()
                .state()
                .input_ledger(&t.task)
                .into_iter()
                .find(|e| e.state == InputDeliveryState::Uncertain);
            if let Some(u) = uncertain {
                let cmd_id = self.fresh("ri");
                let dev_id = self.clients[i].id.clone();
                return self.home_input(Input::ResolveUncertainInput {
                    from: Identity { workspace: WS.into(), device: dev_id },
                    command_id: cmd_id,
                    resolution: ResolveUncertainInput {
                        task: t.task.clone(),
                        logical_input_id: u.logical_input_id,
                        expected_delivery_no: u.delivery_no,
                        choice: InputResolution::MarkConfirmedApplied,
                    },
                });
            }
            // A person only confirms "stopped" after looking.
            let alive = self.machines.iter().any(|m| m.procs.values().any(|p| p.task == t.task));
            let resolution = if alive { v1::Resolution::Retry } else { v1::Resolution::ConfirmStopped };
            let resolution = if !alive && self.rng.chance(40) { v1::Resolution::Retry } else { resolution };
            Kind::ResolveTask(v1::ResolveTask {
                task: t.task.clone(),
                expected_rev: t.rev,
                resolution: resolution as i32,
            })
        } else {
            return Ok(());
        };
        let id = self.fresh("d");
        self.clients[i].pending = Some(freeze_command(id, kind).map_err(|e| e.to_string())?);
        self.count("online decisions");
        Ok(())
    }

    fn change_access(&mut self) -> R {
        let now_all = {
            let Access::Only(s) = &self.home_ref().state().devices["pad"].access else { return Ok(()) };
            s.len() == 3
        };
        let sessions = if now_all { vec!["s1".to_owned()] } else { SESSIONS.map(str::to_owned).to_vec() };
        let id = self.fresh("m");
        let kind = Kind::SetSessionAccess(v1::SetSessionAccess {
            device: "pad".into(),
            all_sessions: false,
            sessions: sessions.clone(),
        });
        let frame = freeze_command(id, kind).map_err(|e| e.to_string())?;
        self.count("access changes");
        self.home_input(Input::Message {
            from: Identity { workspace: WS.into(), device: "desk".into() },
            body: Body::Command(frame),
        })?;
        if !now_all
            && matches!(&self.home_ref().state().devices["pad"].access, Access::Only(s) if s.len() == 3)
        {
            // Granted again: the device reconnects and starts those feeds afresh.
            let i = self.clients.iter().position(|c| c.id == "pad").ok_or("no pad")?;
            self.clients[i].conn += 1;
            let (_, ok) = self.client_write(i, |t| {
                for s in SESSIONS {
                    replica::unlock_feed(t, &Feed::session(s).to_string())?;
                }
                Ok(())
            })?;
            if !ok {
                self.client_write(i, |t| {
                    for s in SESSIONS {
                        replica::unlock_feed(t, &Feed::session(s).to_string())?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    // --------------------------------------------------------------- runners

    fn runner_input(&mut self, i: usize, input: RunnerInput) -> R {
        let fault = (!self.healed && self.rng.below(900) == 0)
            .then(|| if self.rng.chance(50) { Fault::BeforeCommit } else { Fault::AfterCommit });
        let boot = matches!(input, RunnerInput::Restarted { .. } | RunnerInput::TrustHome { .. });
        let m = &mut self.machines[i];
        let now = self.clock - m.boot;
        let db = m.db.as_mut().ok_or("runner is down")?;
        if let Some(f) = fault.filter(|_| !boot) {
            db.inject(f);
        }
        match db.step(input, now) {
            Ok(out) => self.runner_out(i, out),
            Err(StoreError::Crashed(_)) => {
                self.count("runner crashes at commit");
                self.restart_machine(i)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn runner_out(&mut self, i: usize, out: RunnerOut) -> R {
        let id = self.machines[i].id.clone();
        for b in out.send {
            self.send(Node::Home, &id, b)?;
        }
        self.check_stop_lines(i)?;
        for (attempt, _no, _text) in out.inputs {
            if let Some(p) = self.machines[i].procs.get_mut(&attempt) {
                p.inputs += 1;
                p.steps_left += 1;
            }
        }
        for (attempt, _state, _receipt) in out.effects {
            if let Some(p) = self.machines[i].procs.get_mut(&attempt) {
                p.waiting_effect = false;
                p.effect_done = true;
            }
        }
        for attempt in out.kill {
            if self.machines[i].procs.remove(&attempt).is_some() {
                self.count("workers stopped");
            }
            self.runner_input(i, RunnerInput::Exited { attempt, finish: None })?;
        }
        for attempt in out.launch {
            check!(self.launched.insert(attempt.clone()), "{attempt} was launched twice");
            let a = self.home_ref().state().attempts[&attempt].clone();
            check!(a.phase != Phase::Leased, "{attempt} launched before Home recorded the claim");
            check!(a.evidence != ProcessEvidence::NeverStarted, "{attempt} launched after being ruled out");
            let steps_left = self.rng.range(1, 6) as u32;
            let task = a.task.clone();
            self.count("workers launched");
            self.machines[i].procs.insert(
                attempt.clone(),
                Proc { task, steps_left, waiting_effect: false, effect_done: false, inputs: 0, blocks: 0 },
            );
            self.runner_input(i, RunnerInput::Launched { attempt })?;
        }
        Ok(())
    }

    /// A runner must never believe it may run longer than Home does.
    fn check_stop_lines(&self, i: usize) -> R {
        let m = &self.machines[i];
        let state = self.home_ref().state();
        for (id, r) in m.db.iter().flat_map(|d| &d.state().runs) {
            let (Some(line), Some(a)) = (r.stop_line(), state.attempts.get(id)) else { continue };
            if a.phase != Phase::Closed && a.epoch == state.ws().epoch {
                let line = line + m.boot;
                let home = a.expires_at + self.home_boot;
                check!(line <= home, "{id}: stop line {line} is after Home's {home}");
            }
        }
        Ok(())
    }

    fn work(&mut self, i: usize) -> R {
        let ids: Vec<String> = self.machines[i].procs.keys().cloned().collect();
        if ids.is_empty() {
            return Ok(());
        }
        let attempt = ids[self.rng.index(ids.len())].clone();
        let Some(p) = self.machines[i].procs.get_mut(&attempt) else { return Ok(()) };
        if p.waiting_effect {
            return Ok(());
        }
        if p.inputs > 0 {
            p.inputs = 0;
            let runner_id = self.machines[i].id.clone();
            // P0 #8: Settle delivered inputs explicitly via AssignInput + SettleInput (never legacy InputRead).
            let delivered: Vec<InputRef> = self
                .home_ref()
                .state()
                .attempts
                .get(&attempt)
                .map(|a| {
                    let lease = v1::LeaseRef {
                        task: a.task.clone(),
                        attempt: a.id.clone(),
                        epoch: a.epoch,
                        fence: a.fence,
                    };
                    a.inputs
                        .iter()
                        .filter(|(_, r)| r.state == InputDeliveryState::Delivered)
                        .map(|(&no, r)| InputRef {
                            lease: lease.clone(),
                            turn_id: format!("turn-{attempt}"),
                            steer_id: format!("st-{no}"),
                            input_no: no,
                            logical_input_id: r.logical_input_id.clone(),
                            delivery_no: r.delivery_no,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let from = Identity { workspace: WS.into(), device: runner_id };
            for iref in delivered {
                self.home_input(Input::AssignInput { from: from.clone(), input: iref.clone() })?;
                self.home_input(Input::SettleInput {
                    from: from.clone(),
                    input: iref,
                    outcome: InputDeliveryState::Applied,
                })?;
            }
            let through = self.machines[i]
                .db
                .as_ref()
                .and_then(|d| d.state().runs.get(&attempt))
                .map_or(0, |r| r.next_input - 1);
            return self.runner_input(i, RunnerInput::InputConsumed { attempt, through });
        }
        if p.steps_left > 0 {
            p.steps_left -= 1;
            p.blocks += 1;
            let block_id = format!("{attempt}/b{}", p.blocks);
            let size = match self.rng.below(100) {
                0..3 => 20_000,
                3..25 => self.rng.range(4_000, 12_000) as usize,
                _ => self.rng.range(1, 600) as usize,
            };
            let text = self.rng.text(size);
            return self.runner_input(i, RunnerInput::Output { attempt, block_id, text });
        }
        let task = p.task.clone();
        let needs_effect = sha256(task.as_bytes())[0].is_multiple_of(2);
        if needs_effect && !p.effect_done {
            p.waiting_effect = true;
            let ask = EffectAsk {
                action_id: format!("{task}/webhook"),
                kind: "webhook-post".into(),
                target: "https://api.example.com/hook".into(),
                expected_old: "abc".into(),
                params_digest: sha256(task.as_bytes()),
                checkpoint: "before-hook".into(),
            };
            return self.runner_input(i, RunnerInput::AskEffect { attempt, ask });
        }
        self.machines[i].procs.remove(&attempt);
        let finish = if !self.healed && self.rng.chance(10) {
            None // crashed
        } else if !self.healed && self.rng.chance(15) {
            Some(Finish::WaitInput { checkpoint: "ask".into() })
        } else {
            Some(Finish::Complete { manifest: format!("obj/{attempt}"), cost_units: 1 })
        };
        self.runner_input(i, RunnerInput::Exited { attempt, finish })
    }

    fn runner_tick(&mut self, i: usize) -> R {
        let id = self.machines[i].id.clone();
        let hb = v1::Heartbeat { capabilities: vec![id.clone()], slots: 2 };
        self.send(Node::Home, &id, Body::Heartbeat(hb))?;
        self.runner_input(i, RunnerInput::Tick)
    }

    // ----------------------------------------------------------------- drive

    pub fn step(&mut self) -> R {
        let r = self.step_inner();
        r.map_err(|e| format!("seed {}: {e}", self.seed))
    }

    fn step_inner(&mut self) -> R {
        self.count("steps");
        self.clock += self.rng.below(120);
        match self.rng.below(10_000) {
            0..4300 => {
                if self.net.is_empty() {
                    return Ok(());
                }
                // Mostly old-ish traffic in loose order, plus the odd packet from
                // anywhere: some overtake everything, some arrive very late.
                for _ in 0..1 + self.net.len() / 12 {
                    let n = self.net.len();
                    if n == 0 {
                        break;
                    }
                    let i = if self.rng.chance(85) { self.rng.index(n.min(30)) } else { self.rng.index(n) };
                    self.deliver(i)?;
                }
                Ok(())
            }
            4300..6300 => {
                let i = self.rng.index(self.machines.len());
                self.work(i)
            }
            6300..7500 => {
                let i = self.rng.index(self.clients.len());
                self.client_sync(i)
            }
            7500..8400 => {
                let i = self.rng.index(self.clients.len());
                self.user_action(i)
            }
            8400..9000 => {
                let i = self.rng.index(self.machines.len());
                self.runner_tick(i)
            }
            9000..9200 => self.home_input(Input::Tick),
            9200..9350 => {
                let i = self.rng.index(2);
                self.operator_action(i)
            }
            9350..9750 => {
                if self.jobs.is_empty() {
                    return Ok(());
                }
                let i = self.rng.index(self.jobs.len());
                self.run_job(i)
            }
            9750..9800 => {
                // A delayed remote request finally lands.
                let late = self.remote.in_flight.iter().next().cloned();
                late.map_or(Ok(()), |id| self.remote_execute(&id))
            }
            9800..9880 => {
                let feeds: Vec<_> =
                    self.home_ref().state().feeds.iter().map(|(k, v)| (k.clone(), v.seq)).collect();
                if feeds.is_empty() {
                    return Ok(());
                }
                let (name, seq) = feeds[self.rng.index(feeds.len())].clone();
                let through = seq.saturating_sub(self.rng.below(30));
                self.count("compactions");
                let feed = name.parse().map_err(|()| "bad feed")?;
                self.home_input(Input::Compact { feed, through })
            }
            9880..9886 => self.change_access(),
            9886..9894 => {
                self.clock += self.rng.range(10_000, 70_000);
                self.count("long pauses");
                Ok(())
            }
            9894..9902 => self.restart_home(),
            9902..9926 => {
                let i = self.rng.index(self.clients.len());
                self.restart_client(i)
            }
            9926..9938 => {
                let i = self.rng.index(self.machines.len());
                self.restart_machine(i)
            }
            _ => Ok(()),
        }
    }

    /// Stops all faults and lets the system run until nothing is owed.
    pub fn settle(&mut self) -> R {
        self.settle_inner().map_err(|e| format!("seed {}: {e}", self.seed))
    }

    fn settle_inner(&mut self) -> R {
        self.healed = true;
        for (all, early) in [
            ("remote calls", "remote calls under faults"),
            ("workers launched", "workers launched under faults"),
        ] {
            let n = self.counts.get(all).copied().unwrap_or(0);
            *self.counts.entry(early).or_default() += n;
        }
        *self.counts.entry("tasks succeeded under faults").or_default() += self.succeeded.len() as u64;
        for round in 0..600 {
            self.clock += 1500;
            // Requests abandoned in the network either land now or never do.
            for i in 0..self.machines.len() {
                self.runner_tick(i)?;
                for _ in 0..8 {
                    self.work(i)?;
                }
            }
            self.home_input(Input::Tick)?;
            while !self.jobs.is_empty() {
                self.run_job(0)?;
            }
            for i in 0..self.clients.len() {
                self.client_sync(i)?;
            }
            self.operator_action(1)?;
            while !self.net.is_empty() {
                self.deliver(0)?;
            }
            if round > 3 && self.quiet()? {
                return self.final_checks();
            }
        }
        let live: Vec<_> = {
            let s = self.home_ref().state();
            s.live_tasks.iter().map(|t| (t.clone(), s.tasks[t].state, s.tasks[t].reason.clone())).collect()
        };
        Err(format!("did not settle; live tasks {live:?}"))
    }

    fn quiet(&self) -> R<bool> {
        let s = self.home_ref().state();
        // These wait for a person, legitimately.
        let resting = |t: &Task| {
            matches!(t.state, TaskState::Paused | TaskState::WaitingInput)
                || (t.state == TaskState::WaitingApproval
                    && !s.approvals.values().any(|a| a.task == t.id && a.state == ApprovalState::Pending))
        };
        if !s.live_tasks.iter().all(|t| resting(&s.tasks[t])) || !self.jobs.is_empty() {
            return Ok(false);
        }
        for c in &self.clients {
            let db = c.db.as_ref().ok_or("client is down")?;
            let ok = db
                .read(|t| {
                    if !t.intents(&IntentState::OPEN)?.is_empty() {
                        return Ok(false);
                    }
                    for (name, f) in &s.feeds {
                        let feed: Feed = name.parse().map_err(|()| StoreError::Corrupt(name.clone()))?;
                        let who = Identity { workspace: WS.into(), device: c.id.clone() };
                        if s.authorize_read(&who, &feed).is_err() {
                            if t.pos(name)?.is_some_and(|p| !p.locked) {
                                return Ok(false);
                            }
                            continue;
                        }
                        let Some(p) = t.pos(name)? else { return Ok(false) };
                        if !p.ready || p.locked || (p.generation, p.seq) != (f.generation, f.seq) {
                            return Ok(false);
                        }
                        if let Some(session) = feed.session_id() {
                            let cov = t.coverage(session)?;
                            if !cov.complete() || cov.max_ord != f.last_ord {
                                return Ok(false);
                            }
                        }
                    }
                    Ok(true)
                })
                .map_err(|e| e.to_string())?;
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn final_checks(&mut self) -> R {
        // Reloading Home from disk yields exactly the state it had in memory.
        let mut live = self.home_ref().state().clone();
        live.liveness.clear();
        self.home = None;
        self.open_home()?;
        let loaded = self.home_ref().state();
        check!(*loaded == live, "reloaded Home state differs from memory");

        let home = self.home_ref();
        let s = home.state();
        let mut intents = 0;
        for c in &self.clients {
            let db = c.db.as_ref().ok_or("client is down")?;
            let who = Identity { workspace: WS.into(), device: c.id.clone() };
            let ours = db.window_digest().map_err(|e| e.to_string())?;
            let theirs = wovra_store::window_digest(home.connection(), &who).map_err(|e| e.to_string())?;
            check!(ours == theirs, "{} window differs: {ours:?} vs {theirs:?}", c.id);

            for (id, (_, digest)) in &c.promised {
                let i = db
                    .read(|t| t.intent(id))
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("{} lost saved intent {id}", c.id))?;
                intents += 1;
                match i.state {
                    IntentState::Accepted | IntentState::Rejected => {}
                    IntentState::Withdrawn => {
                        check!(
                            !s.receipts.contains_key(&(c.id.clone(), id.clone())),
                            "{id} withdrawn but delivered"
                        );
                        continue;
                    }
                    other => return Err(format!("intent {id} ended in {other:?}")),
                }
                let rebound = sha256(&i.payload) != *digest;
                let Some(r) = s.receipts.get(&(c.id.clone(), id.clone())) else {
                    check!(i.state == IntentState::Rejected, "Home forgot accepted {id}");
                    continue;
                };
                check!(r.digest == sha256(&i.payload), "{id}: receipt is for other bytes");
                check!(!rebound || i.depends_on.is_some(), "{id}: payload changed without a dependency");
            }
            for (id, a) in &c.told {
                let r = s
                    .receipts
                    .get(&(c.id.clone(), id.clone()))
                    .ok_or_else(|| format!("acknowledged {id} was lost"))?;
                let Outcome::Accepted { task, rev, block_id, .. } = &r.outcome else {
                    return Err(format!("acknowledged {id} is now rejected"));
                };
                check!((task, *rev, block_id) == (&a.task, a.rev, &a.block_id), "receipt {id} changed");
                if !block_id.is_empty() {
                    check!(s.blocks.contains_key(block_id), "bubble of {id} is missing");
                }
            }
            for session in SESSIONS {
                let left = db.read(|t| replica::pending_bubbles(t, session)).map_err(|e| e.to_string())?;
                check!(
                    left.iter().all(|i| i.state == IntentState::Rejected),
                    "accepted bubble still pending on {}",
                    c.id
                );
            }
        }
        for e in s.effects.values() {
            let done = self.remote.done.get(&e.action_id).copied().unwrap_or(0);
            check!(
                (e.state == EffectState::Done) == (done == 1),
                "{} is {:?}, performed {done}x",
                e.action_id,
                e.state
            );
        }
        let mut by_submit = BTreeSet::new();
        for t in s.tasks.values() {
            check!(by_submit.insert((&t.creator, &t.submit_command)), "two tasks from one submit");
        }
        let (tasks, blocks) = (s.tasks.len() as u64, s.blocks.len() as u64);
        *self.counts.entry("tasks at end").or_default() += tasks;
        *self.counts.entry("blocks at end").or_default() += blocks;
        *self.counts.entry("intents verified").or_default() += intents;
        *self.counts.entry("tasks succeeded").or_default() += self.succeeded.len() as u64;
        Ok(())
    }
}

/// Just enough of the previous state to check monotonicity.
type ControlView = BTreeMap<String, (u64, u64, TaskState)>;
trait CloneControl {
    fn clone_control(&self) -> ControlView;
}
impl CloneControl for HomeState {
    fn clone_control(&self) -> ControlView {
        self.tasks.iter().map(|(k, t)| (k.clone(), (t.rev, t.fence, t.state))).collect()
    }
}

/// Runs `steps` random steps split into independent episodes, on all cores.
pub fn run(seed: u64, steps: u64, episode: u64) -> Result<Counts, String> {
    use std::sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    };
    let episodes = steps.div_ceil(episode);
    let next = AtomicU64::new(0);
    let total = Mutex::new((Counts::new(), None::<String>));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads.min(episodes as usize) {
            scope.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    if n >= episodes || total.lock().is_ok_and(|t| t.1.is_some()) {
                        return;
                    }
                    let len = episode.min(steps - n * episode);
                    let r = episode_run(seed.wrapping_add(n), len);
                    if let Ok(mut t) = total.lock() {
                        match r {
                            Ok(c) => c.into_iter().for_each(|(k, v)| *t.0.entry(k).or_default() += v),
                            Err(e) => t.1 = t.1.take().or(Some(e)),
                        }
                    }
                }
            });
        }
    });
    let (counts, err) = total.into_inner().map_err(|e| e.to_string())?;
    err.map_or(Ok(counts), Err)
}

pub fn episode_run(seed: u64, steps: u64) -> Result<Counts, String> {
    let mut w = World::new(seed)?;
    for n in 0..steps {
        w.step().map_err(|e| format!("{e} (at step {n})"))?;
    }
    w.settle()?;
    *w.counts.entry("episodes").or_default() += 1;
    Ok(w.counts)
}
