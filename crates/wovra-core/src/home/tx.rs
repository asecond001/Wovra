use super::*;
use std::collections::BTreeMap;
use wovra_protocol::v1::{TaskState, event::Kind};

/// Copy-on-write view over the prior state. Handlers read their own writes; the
/// prior state is never touched, so dropping a `Tx` is a rollback.
pub(super) struct Tx<'a> {
    pub base: &'a HomeState,
    pub now: Now,
    workspace: Option<Workspace>,
    tasks: BTreeMap<String, Task>,
    attempts: BTreeMap<String, Attempt>,
    effects: BTreeMap<String, Effect>,
    approvals: BTreeMap<String, Approval>,
    feeds: BTreeMap<String, FeedState>,
    blocks: BTreeMap<String, BlockMeta>,
    /// Heartbeat being processed; not in `base` yet.
    pub fresh: Option<(String, Liveness)>,
    log: Vec<Change>,
    send: Vec<(String, Body)>,
    actions: Vec<Action>,
}

/// Evidence that a process is not running.
pub(super) fn stopped(e: v1::ProcessEvidence) -> bool {
    matches!(e, v1::ProcessEvidence::NeverStarted | v1::ProcessEvidence::Stopped)
}

macro_rules! overlay {
    ($get:ident, $put:ident, $field:ident, $ty:ty) => {
        pub fn $get(&self, id: &str) -> Option<$ty> {
            self.$field.get(id).or_else(|| self.base.$field.get(id)).cloned()
        }
        pub fn $put(&mut self, v: $ty) {
            self.$field.insert(v.key(), v);
        }
    };
}

trait Keyed {
    fn key(&self) -> String;
}
macro_rules! keyed { ($($t:ty: $f:ident),*) => {$(impl Keyed for $t { fn key(&self) -> String { self.$f.clone() } })*}; }
keyed!(Attempt: id, Effect: action_id, Approval: id, BlockMeta: id);

impl<'a> Tx<'a> {
    pub fn new(base: &'a HomeState, now: Now) -> Self {
        Self {
            base,
            now,
            workspace: None,
            tasks: BTreeMap::new(),
            attempts: BTreeMap::new(),
            effects: BTreeMap::new(),
            approvals: BTreeMap::new(),
            feeds: BTreeMap::new(),
            blocks: BTreeMap::new(),
            fresh: None,
            log: vec![],
            send: vec![],
            actions: vec![],
        }
    }

    overlay!(attempt, put_attempt, attempts, Attempt);
    overlay!(effect, put_effect, effects, Effect);
    overlay!(approval, put_approval, approvals, Approval);
    overlay!(block, put_block, blocks, BlockMeta);

    pub fn task(&self, id: &str) -> Option<Task> {
        self.tasks.get(id).or_else(|| self.base.tasks.get(id)).cloned()
    }

    pub fn ws(&self) -> &Workspace {
        self.workspace.as_ref().unwrap_or_else(|| self.base.ws())
    }
    pub fn put_workspace(&mut self, w: Workspace) {
        self.workspace = Some(w);
    }
    pub fn edit_ws(&mut self, f: impl FnOnce(&mut Workspace)) {
        let mut w = self.ws().clone();
        f(&mut w);
        self.workspace = Some(w);
    }
    pub fn active_mode(&self) -> bool {
        self.ws().mode == v1::HomeMode::Active
    }

    pub fn log(&mut self, c: Change) {
        self.log.push(c);
    }
    pub fn reply(&mut self, to: &str, body: Body) {
        self.send.push((to.to_owned(), body));
    }
    pub fn act(&mut self, a: Action) {
        if !self.actions.contains(&a) {
            self.actions.push(a);
        }
    }

    pub fn liveness(&self, device: &str) -> Option<&Liveness> {
        match &self.fresh {
            Some((d, l)) if d == device => Some(l),
            _ => self.base.liveness.get(device),
        }
    }

    pub fn existing_feed(&self, name: &str) -> Option<FeedState> {
        self.feeds.get(name).or_else(|| self.base.feeds.get(name)).cloned()
    }
    pub fn feed(&self, name: &str) -> FeedState {
        self.existing_feed(name).unwrap_or(FeedState { generation: 1, ..Default::default() })
    }
    pub fn put_feed(&mut self, name: &str, f: FeedState) {
        self.feeds.insert(name.to_owned(), f);
    }

    pub fn emit(&mut self, feed: &Feed, cause: &str, kind: Kind) -> u64 {
        let name = feed.to_string();
        let mut f = self.feed(&name);
        f.seq += 1;
        let seq = f.seq;
        self.log(Change::Event(v1::Event {
            feed: name.clone(),
            generation: f.generation,
            seq,
            cause: cause.to_owned(),
            kind: Some(kind),
        }));
        self.put_feed(&name, f);
        seq
    }

    /// Invalidates every subscription to the feed after a visibility change.
    pub fn new_generation(&mut self, name: &str) {
        let mut f = self.feed(name);
        f.generation += 1;
        f.generation_start = f.seq;
        f.trimmed = f.seq;
        let through = f.seq;
        self.put_feed(name, f);
        self.log(Change::TrimEvents { feed: name.to_owned(), through });
    }

    pub fn live_tasks(&self) -> Vec<Task> {
        self.base
            .live_tasks
            .iter()
            .chain(self.tasks.keys().filter(|k| !self.base.live_tasks.contains(*k)))
            .filter_map(|id| self.task(id))
            .filter(|t| !is_terminal(t.state))
            .collect()
    }

    pub fn effects_of(&self, task: &str) -> Vec<Effect> {
        let mut ids = self.base.task_effects.get(task).cloned().unwrap_or_default();
        ids.extend(self.effects.values().filter(|e| e.task == task).map(|e| e.action_id.clone()));
        ids.iter().filter_map(|id| self.effect(id)).collect()
    }
    pub fn has_unresolved_effects(&self, task: &str) -> bool {
        self.effects_of(task).iter().any(|e| effect_unresolved(e.state))
    }

    /// Moves a task to `state`, bumps its control revision, settles the budget on
    /// terminal states and tells both the session and the directory.
    pub fn transition(&mut self, t: &mut Task, state: TaskState, reason: &str, cause: &str) {
        let progress = matches!(state, TaskState::Leased | TaskState::Claimed | TaskState::Running)
            || (state == TaskState::Queued && t.state == TaskState::Leased);
        t.rev += 1;
        if !progress {
            t.barrier = t.rev;
        }
        t.state = state;
        t.reason = reason.to_owned();
        if is_terminal(state) {
            debug_assert!(t.active_attempt.is_none());
            let units = std::mem::take(&mut t.reserved);
            self.edit_ws(|w| w.budget_reserved -= units);
        }
        self.announce(t, cause);
    }

    pub fn announce(&mut self, t: &Task, cause: &str) {
        let runner = t
            .active_attempt
            .as_ref()
            .and_then(|a| self.attempt(a))
            .map(|a| a.runner)
            .or_else(|| t.pinned_runner.clone())
            .unwrap_or_default();
        let kind = Kind::TaskChanged(v1::TaskChanged {
            task: t.id.clone(),
            rev: t.rev,
            state: t.state as i32,
            session: t.session.clone(),
            reason: t.reason.clone(),
            runner,
        });
        self.emit(&Feed::session(&t.session), cause, kind.clone());
        self.emit(&Feed::Directory, cause, kind);
        self.tasks.insert(t.id.clone(), t.clone());
    }

    /// Saves a task whose visible state did not change.
    pub fn put_task(&mut self, t: &Task) {
        self.tasks.insert(t.id.clone(), t.clone());
    }

    /// Ends the active attempt. The task is updated in place but not announced.
    pub fn close_attempt(&mut self, t: &mut Task, reason: CloseReason) -> Option<Attempt> {
        let mut a = self.attempt(&t.active_attempt.take()?)?;
        // Execution needs an ack for Claimed, so an unclaimed lease never ran.
        if a.phase == Phase::Leased {
            a.evidence = v1::ProcessEvidence::NeverStarted;
        } else if matches!(reason, CloseReason::Completed | CloseReason::Waited) {
            a.evidence = v1::ProcessEvidence::Stopped;
        }
        if !stopped(a.evidence) {
            t.unproven.insert(a.id.clone());
        }
        a.phase = Phase::Closed;
        a.closed = Some(reason);
        self.log(Change::DropChunks { attempt: a.id.clone() });
        self.put_attempt(a.clone());
        self.seal_abandoned(&a.id);
        Some(a)
    }

    /// No one can continue these blocks, so freeze what was confirmed.
    fn seal_abandoned(&mut self, attempt: &str) {
        for (id, text) in &self.base.open_text {
            let Some(mut b) = self.block(id) else { continue };
            if b.sealed || b.attempt.as_deref() != Some(attempt) {
                continue;
            }
            b.rev += 1;
            b.sealed = true;
            self.emit(
                &Feed::session(&b.session),
                attempt,
                Kind::BlockSealed(v1::BlockSealed {
                    block_id: b.id.clone(),
                    ord: b.ord,
                    rev: b.rev,
                    total_len: b.len,
                    sha256: wovra_protocol::sha256(text.as_bytes()).to_vec(),
                }),
            );
            self.put_block(b);
        }
    }

    /// Creates a sealed user block (the formal version of a local bubble).
    pub fn user_block(&mut self, session: &str, id: String, text: &str, cause: &str) {
        let feed = Feed::session(session);
        let ord = self.next_ord(&feed);
        self.put_block(BlockMeta {
            id: id.clone(),
            session: session.to_owned(),
            ord,
            rev: 2,
            author: v1::Author::User,
            attempt: None,
            len: text.len() as u64,
            sealed: true,
            deleted: false,
        });
        self.log(Change::BlockText { block: id.clone(), base: 0, text: text.to_owned() });
        self.emit(
            &feed,
            cause,
            Kind::BlockAppended(v1::BlockAppended {
                block_id: id.clone(),
                ord,
                rev: 1,
                base_offset: 0,
                text: text.to_owned(),
                author: v1::Author::User as i32,
            }),
        );
        self.emit(
            &feed,
            cause,
            Kind::BlockSealed(v1::BlockSealed {
                block_id: id,
                ord,
                rev: 2,
                total_len: text.len() as u64,
                sha256: wovra_protocol::sha256(text.as_bytes()).to_vec(),
            }),
        );
    }

    pub fn next_ord(&mut self, feed: &Feed) -> u64 {
        let name = feed.to_string();
        let mut f = self.feed(&name);
        f.last_ord += 1;
        let ord = f.last_ord;
        self.put_feed(&name, f);
        ord
    }

    /// Entity rows first: text updates and events refer to them.
    pub fn finish(self) -> Decision {
        let mut changes: Vec<Change> = self.workspace.into_iter().map(Change::Workspace).collect();
        changes.extend(self.tasks.into_values().map(Change::Task));
        changes.extend(self.attempts.into_values().map(Change::Attempt));
        changes.extend(self.effects.into_values().map(Change::Effect));
        changes.extend(self.approvals.into_values().map(Change::Approval));
        changes.extend(self.feeds.into_iter().map(|(k, v)| Change::Feed(k, v)));
        changes.extend(self.blocks.into_values().map(Change::Block));
        changes.extend(self.log);
        Decision { changes, send: self.send, actions: self.actions }
    }
}
