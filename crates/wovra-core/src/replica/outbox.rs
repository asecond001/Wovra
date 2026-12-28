//! Drafts and intents. Saving an intent, clearing the draft and showing the
//! pending bubble are one transaction; the bubble disappears only once the block
//! named in the receipt is present.

use super::ReplicaTx;
use crate::incarnation;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wovra_protocol::{
    ProtocolError, command_feature, freeze_command, thaw_command,
    v1::{self, command::Kind, query_result},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentState {
    /// Saved on this device, never sent.
    Saved,
    /// Sent at least once; the outcome is not known here.
    Sent,
    Accepted,
    Rejected,
    /// Taken back before any delivery attempt.
    Withdrawn,
    /// Accepted by, or sent to, a Home that was since restored from a backup
    /// without it. Shown to the user; never re-sent automatically.
    NeedsReview,
}

impl IntentState {
    pub const ALL: [IntentState; 6] = [
        IntentState::Saved,
        IntentState::Sent,
        IntentState::Accepted,
        IntentState::Rejected,
        IntentState::Withdrawn,
        IntentState::NeedsReview,
    ];
    pub const OPEN: [IntentState; 2] = [IntentState::Saved, IntentState::Sent];
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Intent {
    pub command_id: String,
    /// Local save order.
    pub order: u64,
    pub session: String,
    pub task: String,
    pub state: IntentState,
    /// Exact bytes to send. Final once `state` leaves `Saved`.
    pub payload: Vec<u8>,
    /// Must be accepted first; also supplies the revision when it was unknown.
    pub depends_on: Option<String>,
    /// Text shown as a pending bubble.
    pub bubble: Option<String>,
    pub task_rev: u64,
    pub block_id: String,
    pub error: Option<(i32, String)>,
    /// Epoch of the Home that this was last sent to or accepted by.
    pub home_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveError<E> {
    Store(E),
    Invalid(ProtocolError),
    /// Approvals and permission changes are never queued.
    OnlineOnly,
    IdReused,
    /// The session is no longer authorised on this device.
    Locked,
    /// Another command took this one's place before it was queued, see [`supersede`].
    Superseded,
}

impl<E> From<E> for SaveError<E> {
    fn from(e: E) -> Self {
        SaveError::Store(e)
    }
}

/// Orders commands on one graph like those on one task. "@" cannot occur in a task id.
fn graph_group(graph_id: &str) -> String {
    format!("@graph:{graph_id}")
}

/// What a command that may wait for a connection acts on, and its bubble. `None` for the
/// others: a decision counts only for what the user sees at that moment, so it must reach
/// Home now or not at all.
fn target(kind: &Kind) -> Option<(String, Option<String>)> {
    match kind {
        Kind::Submit(m) => Some((m.task.clone(), Some(m.text.clone()))),
        Kind::FollowUp(m) => Some((m.task.clone(), Some(m.text.clone()))),
        Kind::Pause(m) => Some((m.task.clone(), None)),
        Kind::Resume(m) => Some((m.task.clone(), None)),
        Kind::Cancel(m) => Some((m.task.clone(), None)),
        Kind::DeleteBlock(_) => Some((String::new(), None)),
        Kind::CreateGraph(m) => Some((graph_group(&m.graph_id), None)),
        Kind::CancelGraph(m) => Some((graph_group(&m.graph_id), None)),
        // Memory private to a Buddy has no wire scope, so it cannot get here. Anything else
        // that is not a known scope is refused when the command is frozen.
        Kind::ProposeMemory(_) | Kind::DeleteMemory(_) => Some((String::new(), None)),
        // Listed one by one, so that a new command has to be decided on here.
        Kind::Decide(_)
        | Kind::ResolveTask(_)
        | Kind::ResolveEffect(_)
        | Kind::RevokeDevice(_)
        | Kind::SetSessionAccess(_)
        | Kind::ConfirmIsolation(_)
        | Kind::DecideGraphPlan(_)
        | Kind::TriggerReplan(_)
        | Kind::DecideMemoryProposal(_)
        | Kind::DecideV2(_)
        | Kind::ResolveGraphConflict(_)
        | Kind::ResolveEffectV2(_) => None,
    }
}

/// Marks "use the revision from the command this depends on".
pub const REV_FROM_DEPENDENCY: u64 = u64::MAX;

/// Durably records what the user asked for. Returns the stored intent.
pub fn save_intent<T: ReplicaTx>(
    tx: &mut T,
    command_id: &str,
    session: &str,
    kind: Kind,
) -> Result<Intent, SaveError<T::Error>> {
    save_intent_from_draft(tx, command_id, session, kind, None)
}

/// Like [`save_intent`], but only clears the draft version the text was taken from. A draft
/// saved since then, for example by another window, stays. `None` clears any draft.
pub fn save_intent_from_draft<T: ReplicaTx>(
    tx: &mut T,
    command_id: &str,
    session: &str,
    kind: Kind,
    draft_version: Option<u64>,
) -> Result<Intent, SaveError<T::Error>> {
    let (task, text) = target(&kind).ok_or(SaveError::OnlineOnly)?;
    let feed = wovra_protocol::Feed::session(session).to_string();
    if tx.pos(&feed)?.is_some_and(|p| p.locked) {
        return Err(SaveError::Locked);
    }
    let frame = freeze_command(command_id, kind).map_err(SaveError::Invalid)?;
    if let Some(old) = tx.intent(command_id)? {
        return if old.payload == frame.payload { Ok(old) } else { Err(SaveError::IdReused) };
    }
    if tx.superseded(command_id)? {
        return Err(SaveError::Superseded);
    }
    // Commands on one task go out in the order the user gave them.
    let depends_on = if task.is_empty() {
        None
    } else {
        // An accepted one can still supply the revision.
        let group = tx.intents_of_task(&task)?;
        let last = |want: &[IntentState]| group.iter().rfind(|i| want.contains(&i.state));
        last(&IntentState::OPEN).or_else(|| last(&[IntentState::Accepted])).map(|i| i.command_id.clone())
    };
    let intent = Intent {
        command_id: command_id.to_owned(),
        order: 0,
        session: session.to_owned(),
        task,
        state: IntentState::Saved,
        payload: frame.payload,
        depends_on,
        bubble: text.filter(|t| !t.is_empty()),
        task_rev: 0,
        block_id: String::new(),
        error: None,
        home_epoch: 0,
    };
    tx.put_intent(&intent)?;
    if intent.bubble.is_some() {
        save_draft(tx, session, None, draft_version)?;
    }
    Ok(tx.intent(command_id)?.unwrap_or(intent))
}

/// Stores or clears the draft unless it is no longer at the `expected` version. Returns
/// whether it did.
pub fn save_draft<T: ReplicaTx>(
    tx: &mut T,
    session: &str,
    text: Option<&str>,
    expected: Option<u64>,
) -> Result<bool, T::Error> {
    if let Some(version) = expected
        && version != tx.draft_version(session)?
    {
        return Ok(false);
    }
    tx.set_draft(session, text)?;
    Ok(true)
}

/// Gives up a command whose request may still be on its way, so that it and its replacement
/// cannot both go out. If it was queued already, it is returned and stays as it is; otherwise
/// it can never be queued afterwards.
pub fn supersede<T: ReplicaTx>(
    tx: &mut T,
    command_id: &str,
    session: &str,
) -> Result<Option<Intent>, T::Error> {
    let queued = tx.intent(command_id)?;
    if queued.is_none() {
        tx.set_superseded(command_id, session)?;
    }
    Ok(queued)
}

fn fail<T: ReplicaTx>(tx: &mut T, mut i: Intent, code: v1::ErrorCode, msg: &str) -> Result<(), T::Error> {
    i.state = IntentState::Rejected;
    i.error = Some((code as i32, msg.to_owned()));
    tx.put_intent(&i)
}

/// Whether the command is of a kind the connected peer does not offer.
fn needs_more_than(i: &Intent, offered: &BTreeSet<String>) -> bool {
    let feature = thaw_command(&i.payload).ok().and_then(|k| command_feature(&k));
    feature.is_some_and(|f| !offered.contains(f))
}

/// Open intents the current connection can bring to an end. The others wait for a peer that
/// offers what they need, on their own account or on that of a command they depend on.
pub fn deliverable<T: ReplicaTx>(tx: &T) -> Result<usize, T::Error> {
    let offered = tx.features()?;
    let mut held = BTreeSet::new();
    let mut count = 0;
    for i in tx.intents(&IntentState::OPEN)? {
        if needs_more_than(&i, &offered) || i.depends_on.as_ref().is_some_and(|d| held.contains(d)) {
            held.insert(i.command_id);
        } else {
            count += 1;
        }
    }
    Ok(count)
}

/// Frames that may be sent now, oldest first. Each is marked `Sent` in this
/// transaction, *before* the bytes leave, so "never sent" can be trusted later.
pub fn take_sendable<T: ReplicaTx>(tx: &mut T, max: usize) -> Result<Vec<v1::CommandFrame>, T::Error> {
    let epoch = tx.home()?.map_or(0, |h| h.1);
    let offered = tx.features()?;
    let mut out = vec![];
    for mut i in tx.intents(&IntentState::OPEN)? {
        if out.len() == max {
            break;
        }
        // Not a refusal: it waits, unchanged, for a Home that can carry it out. Commands that
        // depend on it wait too.
        if needs_more_than(&i, &offered) {
            continue;
        }
        if i.state == IntentState::Saved {
            if let Some(dep) = &i.depends_on {
                let dep = tx.intent(dep)?;
                match dep.as_ref().map(|d| d.state) {
                    Some(IntentState::Accepted) => {
                        let rev = dep.map_or(0, |d| d.task_rev);
                        if !bind_revision(&mut i, rev) {
                            fail(tx, i, v1::ErrorCode::InvalidMessage, "saved command is unreadable")?;
                            continue;
                        }
                    }
                    Some(IntentState::Saved | IntentState::Sent) => continue,
                    _ => {
                        fail(tx, i, v1::ErrorCode::VersionConflict, "an earlier command did not go through")?;
                        continue;
                    }
                }
            }
            i.state = IntentState::Sent;
            i.home_epoch = epoch;
            tx.put_intent(&i)?;
        }
        out.push(v1::CommandFrame { command_id: i.command_id, payload: i.payload });
    }
    Ok(out)
}

/// Fills in the revision learnt from the dependency, once, before first sending.
fn bind_revision(i: &mut Intent, rev: u64) -> bool {
    let Ok(mut kind) = thaw_command(&i.payload) else { return false };
    let slot = match &mut kind {
        Kind::FollowUp(m) => &mut m.expected_rev,
        Kind::Pause(m) => &mut m.expected_rev,
        Kind::Resume(m) => &mut m.expected_rev,
        Kind::Cancel(m) => &mut m.expected_rev,
        Kind::CancelGraph(m) => &mut m.expected_rev,
        _ => return true,
    };
    if *slot != REV_FROM_DEPENDENCY {
        return true;
    }
    if rev == 0 {
        return false;
    }
    *slot = rev;
    match freeze_command(&i.command_id, kind) {
        Ok(f) => {
            i.payload = f.payload;
            true
        }
        Err(_) => false,
    }
}

pub fn on_accepted<T: ReplicaTx>(tx: &mut T, a: &v1::Accepted) -> Result<(), T::Error> {
    let Some(mut i) = tx.intent(&a.command_id)? else { return Ok(()) };
    if i.state == IntentState::Withdrawn {
        return Ok(());
    }
    i.state = IntentState::Accepted;
    i.task_rev = a.rev;
    i.block_id = a.block_id.clone();
    i.error = None;
    i.home_epoch = tx.home()?.map_or(0, |h| h.1);
    tx.put_intent(&i)
}

/// A refusal of the command itself. Transient refusals keep it queued.
pub fn on_error<T: ReplicaTx>(tx: &mut T, e: &v1::Error) -> Result<(), T::Error> {
    let Some(i) = tx.intent(&e.ref_id)? else { return Ok(()) };
    let code = v1::ErrorCode::try_from(e.code).unwrap_or_default();
    if code == v1::ErrorCode::HomeReadOnly || i.state == IntentState::Accepted {
        return Ok(());
    }
    fail(tx, i, code, &e.message)
}

pub fn on_query_result<T: ReplicaTx>(tx: &mut T, q: &v1::QueryResult) -> Result<(), T::Error> {
    match &q.outcome {
        Some(query_result::Outcome::Accepted(a)) => on_accepted(tx, a),
        Some(query_result::Outcome::Rejected(e)) => {
            on_error(tx, &v1::Error { ref_id: q.command_id.clone(), ..e.clone() })
        }
        Some(query_result::Outcome::Unknown(_)) => {
            let Some(mut i) = tx.intent(&q.command_id)? else { return Ok(()) };
            let now = tx.home()?.map_or(0, |h| h.1);
            if matches!(i.state, IntentState::Sent | IntentState::Accepted)
                && incarnation(i.home_epoch) < incarnation(now)
            {
                i.state = IntentState::NeedsReview;
                tx.put_intent(&i)?;
            }
            Ok(())
        }
        None => Ok(()),
    }
}

/// Records the Home we are connected to. Returns command ids that must be
/// queried before anything else is sent, because they went to a Home that has
/// since been replaced by a restored backup.
pub fn on_welcome<T: ReplicaTx>(tx: &mut T, h: &v1::HomeIdentity) -> Result<Vec<String>, T::Error> {
    if let Some((_, seen)) = tx.home()?
        && h.epoch < seen
    {
        return Ok(vec![]); // an old Home; the caller must not talk to it
    }
    tx.set_home(&h.home_id, h.epoch)?;
    stale_intents(tx)
}

pub fn stale_intents<T: ReplicaTx>(tx: &T) -> Result<Vec<String>, T::Error> {
    let now = tx.home()?.map_or(0, |h| h.1);
    Ok(tx
        .intents(&[IntentState::Sent, IntentState::Accepted])?
        .into_iter()
        .filter(|i| incarnation(i.home_epoch) < incarnation(now))
        .map(|i| i.command_id)
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalCancel {
    /// Never left this device: gone, together with commands that build on it.
    Withdrawn,
    /// May have been delivered: a cancellation was queued instead.
    Queued,
    NotFound,
}

/// Cancels a task from its Submit, whether or not Home has seen it.
pub fn cancel_submission<T: ReplicaTx>(
    tx: &mut T,
    submit_command: &str,
    cancel_id: &str,
) -> Result<LocalCancel, SaveError<T::Error>> {
    let Some(submit) = tx.intent(submit_command)? else { return Ok(LocalCancel::NotFound) };
    let group = tx.intents_of_task(&submit.task)?;
    if submit.state == IntentState::Saved {
        for mut i in group.into_iter().filter(|i| i.state == IntentState::Saved) {
            i.state = IntentState::Withdrawn;
            tx.put_intent(&i)?;
        }
        return Ok(LocalCancel::Withdrawn);
    }
    for mut i in group.into_iter().filter(|i| i.state == IntentState::Saved) {
        i.state = IntentState::Withdrawn;
        tx.put_intent(&i)?;
    }
    let kind = Kind::Cancel(v1::Cancel {
        task: submit.task.clone(),
        expected_rev: 0,
        submit_command: submit_command.to_owned(),
    });
    let mut cancel = save_intent(tx, cancel_id, &submit.session, kind)?;
    // Deliberately not ordered after the Submit: overtaking it is the point.
    cancel.depends_on = None;
    tx.put_intent(&cancel)?;
    Ok(LocalCancel::Queued)
}

/// Cancels any confirmed formal task by `(task_id, expected_rev)`, even when the task was
/// submitted by another device and this replica holds no local `Submit` intent for it.
pub fn cancel_task<T: ReplicaTx>(
    tx: &mut T,
    session: &str,
    task_id: &str,
    expected_rev: u64,
    cancel_id: &str,
) -> Result<LocalCancel, SaveError<T::Error>> {
    // Withdraw any unsent local follow-ups/commands still sitting in `Saved` for this task.
    for mut i in tx.intents_of_task(task_id)?.into_iter().filter(|i| i.state == IntentState::Saved) {
        i.state = IntentState::Withdrawn;
        tx.put_intent(&i)?;
    }
    let kind =
        Kind::Cancel(v1::Cancel { task: task_id.to_owned(), expected_rev, submit_command: String::new() });
    let mut cancel = save_intent(tx, cancel_id, session, kind)?;
    cancel.depends_on = None;
    tx.put_intent(&cancel)?;
    Ok(LocalCancel::Queued)
}

/// Local bubbles still needing display: not yet replaced by their formal block.
pub fn pending_bubbles<T: ReplicaTx>(tx: &T, session: &str) -> Result<Vec<Intent>, T::Error> {
    let mut out = vec![];
    for i in tx.intents(&IntentState::ALL)? {
        if i.session != session || i.bubble.is_none() || i.state == IntentState::Withdrawn {
            continue;
        }
        if i.state == IntentState::Accepted && tx.has_block(session, &i.block_id)? {
            continue;
        }
        out.push(i);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica::MemReplica;
    use wovra_protocol::v1::*;

    fn scope() -> Option<MemoryScopeRef> {
        Some(MemoryScopeRef {
            scope: MemoryScopeProto::Project as i32,
            project_id: "p1".into(),
            task: String::new(),
        })
    }

    fn create_graph(id: &str) -> Kind {
        Kind::CreateGraph(CreateGraph {
            graph_id: id.into(),
            session: "s1".into(),
            plan: Some(GraphPlan {
                title: "t".into(),
                budget_units: 1,
                nodes: vec![GraphNodeSpec {
                    node_id: "n1".into(),
                    title: "n".into(),
                    task_kind: TaskKind::CodeEdit as i32,
                    result_kind: ResultKind::GitArtifact as i32,
                    budget_units: 1,
                    write_policy: Some(WritePolicy {
                        policy: Some(write_policy::Policy::WriteSubset(WriteSubset {
                            allowed_paths: vec!["src/a.rs".into()],
                            allowed_read_paths: vec![],
                        })),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        })
    }

    fn cancel_graph(id: &str, expected_rev: u64) -> Kind {
        Kind::CancelGraph(CancelGraph { graph_id: id.into(), expected_rev, create_command: String::new() })
    }

    fn propose(scope: Option<MemoryScopeRef>) -> Kind {
        Kind::ProposeMemory(ProposeMemory {
            proposal_id: "mp1".into(),
            scope,
            title: "t".into(),
            content: "c".into(),
            source: MemorySourceProto::UserDirect as i32,
            ..Default::default()
        })
    }

    fn offers_all() -> BTreeSet<String> {
        wovra_protocol::KNOWN_FEATURES.iter().map(|f| (*f).to_owned()).collect()
    }

    #[test]
    fn every_command_is_either_queueable_or_online_only() {
        let d = vec![7; 32];
        let queueable = [
            Kind::Submit(Submit {
                task: "t1".into(),
                session: "s1".into(),
                text: "x".into(),
                budget_units: 1,
                ..Default::default()
            }),
            Kind::FollowUp(FollowUp { task: "t1".into(), expected_rev: 1, text: "x".into() }),
            Kind::Pause(Pause { task: "t1".into(), expected_rev: 1 }),
            Kind::Resume(Resume { task: "t1".into(), expected_rev: 1 }),
            Kind::Cancel(Cancel { task: "t1".into(), expected_rev: 1, submit_command: String::new() }),
            Kind::DeleteBlock(DeleteBlock { session: "s1".into(), block_id: "b1".into(), expected_rev: 1 }),
            create_graph("g1"),
            cancel_graph("g1", 1),
            propose(scope()),
            Kind::DeleteMemory(DeleteMemory { memory_id: "m1".into(), scope: scope(), expected_version: 1 }),
        ];
        let online_only = [
            Kind::Decide(Decide {
                approval: "a1".into(),
                action_id: "x1".into(),
                params_digest: d.clone(),
                policy_generation: 1,
                verdict: 1,
            }),
            Kind::ResolveTask(ResolveTask { task: "t1".into(), expected_rev: 1, resolution: 1 }),
            Kind::ResolveEffect(ResolveEffect { action_id: "x1".into(), ..Default::default() }),
            Kind::RevokeDevice(RevokeDevice { device: "d1".into() }),
            Kind::SetSessionAccess(SetSessionAccess { device: "d1".into(), ..Default::default() }),
            Kind::ConfirmIsolation(ConfirmIsolation { evidence: "off".into() }),
            Kind::DecideGraphPlan(DecideGraphPlan {
                graph_id: "g1".into(),
                graph_version: 1,
                plan_digest: d.clone(),
                policy_generation: 1,
                expires_at_ms: 1,
                verdict: 1,
            }),
            Kind::TriggerReplan(TriggerReplan {
                graph_id: "g1".into(),
                graph_version: 1,
                expected_rev: 1,
                reason: "r".into(),
            }),
            Kind::DecideMemoryProposal(DecideMemoryProposal {
                proposal_id: "mp1".into(),
                expected_version: 1,
                content_digest: d.clone(),
                verdict: 1,
            }),
            Kind::DecideV2(DecideV2 {
                approval: "a1".into(),
                action_id: "x1".into(),
                kind: 1,
                params_digest: d,
                policy_generation: 1,
                expires_at_ms: 1,
                verification_trust: 1,
                verdict: 1,
            }),
            Kind::ResolveGraphConflict(ResolveGraphConflict {
                graph_id: "g1".into(),
                graph_version: 1,
                expected_rev: 1,
                resolution: 1,
            }),
            Kind::ResolveEffectV2(ResolveEffectV2 {
                action_id: "x1".into(),
                send_gen: 1,
                ..Default::default()
            }),
        ];
        assert_eq!(queueable.len() + online_only.len(), 22, "one sample for each kind of command");
        for (i, kind) in queueable.into_iter().enumerate() {
            let mut r = MemReplica::default();
            let saved = save_intent(&mut r, &format!("c{i}"), "s1", kind.clone());
            assert_eq!(saved.map(|i| i.state), Ok(IntentState::Saved), "{kind:?}");
            r.set_features(&offers_all()).unwrap();
            assert_eq!(take_sendable(&mut r, 9).unwrap().len(), 1, "{kind:?}");
        }
        for (i, kind) in online_only.into_iter().enumerate() {
            let mut r = MemReplica::default();
            // Valid as such: only the queue refuses it.
            freeze_command("c", kind.clone()).unwrap();
            assert_eq!(save_intent(&mut r, &format!("c{i}"), "s1", kind.clone()), Err(SaveError::OnlineOnly));
            assert!(r.intents(&IntentState::ALL).unwrap().is_empty(), "{kind:?} was kept");
        }
    }

    #[test]
    fn memory_without_a_shareable_scope_is_never_queued() {
        for scope in [
            None,
            Some(MemoryScopeRef::default()),
            // The next free number, which an extension for private memory might have taken.
            Some(MemoryScopeRef { scope: 4, ..Default::default() }),
        ] {
            let mut r = MemReplica::default();
            assert!(matches!(save_intent(&mut r, "c1", "s1", propose(scope)), Err(SaveError::Invalid(_))));
            assert!(r.intents(&IntentState::ALL).unwrap().is_empty());
        }
    }

    #[test]
    fn a_graph_cancelled_offline_waits_for_its_creation_and_learns_the_revision() {
        let mut r = MemReplica::default();
        r.set_features(&offers_all()).unwrap();
        save_intent(&mut r, "c1", "s1", create_graph("g1")).unwrap();
        let cancel = save_intent(&mut r, "c2", "s1", cancel_graph("g1", REV_FROM_DEPENDENCY)).unwrap();
        assert_eq!(cancel.depends_on.as_deref(), Some("c1"));
        let other = save_intent(&mut r, "c3", "s1", cancel_graph("g2", 5)).unwrap();
        assert_eq!(other.depends_on, None, "another graph");
        let sent: Vec<_> = take_sendable(&mut r, 9).unwrap().into_iter().map(|f| f.command_id).collect();
        assert_eq!(sent, ["c1", "c3"]);
        on_accepted(&mut r, &Accepted { command_id: "c1".into(), rev: 3, ..Default::default() }).unwrap();
        let frames = take_sendable(&mut r, 9).unwrap();
        let cancel = frames.iter().find(|f| f.command_id == "c2").unwrap();
        assert_eq!(thaw_command(&cancel.payload), Ok(cancel_graph("g1", 3)));
    }
}
