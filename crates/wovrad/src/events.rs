//! The daemon's event stream to its local clients.
//!
//! Numbering, storing and broadcasting an event happen under one lock, so every subscriber
//! sees events in the order of their numbers. A subscriber names the daemon instance and the
//! last number it saw. It then gets everything it missed or, if that is no longer known, an
//! explicit [`GAP`] event telling it to load the current state again. Nothing is skipped
//! silently.

use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard},
};
use tokio::sync::broadcast;
use wovra_m1::now_wall_ms;

use crate::local_v1::LocalEvent;

/// First event of every subscription: names the instance and the current number.
pub const READY: &str = "stream.ready";
/// Events were lost, or the daemon is another one than before. The client has to reload.
pub const GAP: &str = "stream.gap";
/// Multi-agent team lifecycle update.
pub const TEAM_UPDATED: &str = "team.updated";
/// Individual team worker state update.
pub const TEAM_WORKER_UPDATED: &str = "team.worker.updated";
/// Real-time worker message, progress, or user steer record.
pub const TEAM_WORKER_MESSAGE: &str = "team.worker.message";

const CHANNEL: usize = 512;
/// What a client that comes back can still be told about.
const MAX_KEPT: usize = 2048;
const MAX_KEPT_BYTES: usize = 4 * 1024 * 1024;

struct Log {
    /// Number of the latest event; 0 before the first one.
    last_seq: u64,
    kept: VecDeque<LocalEvent>,
    kept_bytes: usize,
}

pub struct EventBus {
    instance_id: String,
    log: Mutex<Log>,
    tx: broadcast::Sender<LocalEvent>,
}

/// What a new or returning subscriber gets first, and the receiver for everything after it.
pub struct Subscription {
    pub first: Vec<LocalEvent>,
    pub rx: broadcast::Receiver<LocalEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    /// A bus with a random instance name.
    pub fn new() -> Self {
        let id = wovra_net::pki::random_bytes(8).unwrap_or_else(|_| now_wall_ms().to_be_bytes().to_vec());
        Self::with_instance(format!("bus-{}", wovra_protocol::hex(&id)))
    }

    pub fn with_instance(instance_id: String) -> Self {
        let (tx, _) = broadcast::channel(CHANNEL);
        let log = Mutex::new(Log { last_seq: 0, kept: VecDeque::new(), kept_bytes: 0 });
        Self { instance_id, log, tx }
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn log(&self) -> MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn event(&self, seq: u64, kind: &str, payload: &Value) -> LocalEvent {
        LocalEvent {
            seq,
            kind: kind.to_owned(),
            payload_json: payload.to_string(),
            at_ms: now_wall_ms(),
            instance_id: self.instance_id.clone(),
        }
    }

    pub fn emit(&self, kind: &str, payload: Value) -> LocalEvent {
        let mut log = self.log();
        log.last_seq += 1;
        let ev = self.event(log.last_seq, kind, &payload);
        log.kept_bytes += ev.payload_json.len();
        log.kept.push_back(ev.clone());
        while log.kept.len() > MAX_KEPT || log.kept_bytes > MAX_KEPT_BYTES {
            let Some(old) = log.kept.pop_front() else { break };
            log.kept_bytes -= old.payload_json.len();
        }
        // Still under the lock: the order of sending is the order of the numbers.
        let _ = self.tx.send(ev.clone());
        ev
    }

    /// Only for events from now on, without the framing of [`EventBus::subscribe_from`].
    pub fn subscribe(&self) -> broadcast::Receiver<LocalEvent> {
        self.tx.subscribe()
    }

    /// Continues after `last_seq` of `instance`. Both empty means a client that knows nothing.
    pub fn subscribe_from(&self, instance: &str, last_seq: u64) -> Subscription {
        let log = self.log();
        // Taken under the lock, so no event falls between what is replayed and what follows.
        let rx = self.tx.subscribe();
        let now = log.last_seq;
        let mut first = vec![self.event(now, READY, &json!({ "instance_id": self.instance_id }))];
        if instance.is_empty() && last_seq == 0 {
            return Subscription { first, rx };
        }
        if (!instance.is_empty() && instance != self.instance_id) || last_seq > now {
            let why = json!({ "reason": "instance_changed", "previous_instance_id": instance });
            first.push(self.event(now, GAP, &why));
            return Subscription { first, rx };
        }
        first.extend(self.missed(&log, last_seq));
        Subscription { first, rx }
    }

    /// Everything after `last_seq`, headed by a gap if a part of it is gone.
    fn missed(&self, log: &Log, last_seq: u64) -> Vec<LocalEvent> {
        let oldest = log.kept.front().map_or(log.last_seq + 1, |e| e.seq);
        let mut out = Vec::new();
        if oldest > last_seq + 1 {
            let why = json!({ "reason": "lagged", "from_seq": last_seq + 1, "to_seq": oldest - 1 });
            out.push(self.event(oldest - 1, GAP, &why));
        }
        out.extend(log.kept.iter().filter(|e| e.seq > last_seq).cloned());
        out
    }

    /// Catches up a subscriber whose receiver was overrun.
    pub fn resume(&self, last_seq: u64) -> Subscription {
        let log = self.log();
        let rx = self.tx.subscribe();
        Subscription { first: self.missed(&log, last_seq), rx }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn kinds(s: &Subscription) -> Vec<(&str, u64)> {
        s.first.iter().map(|e| (e.kind.as_str(), e.seq)).collect()
    }

    #[test]
    fn concurrent_events_arrive_in_the_order_of_their_numbers() {
        let bus = Arc::new(EventBus::new());
        let mut rx = bus.subscribe();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..50).for_each(|i| _ = bus.emit("x", json!({ "i": i }))));
            }
        });
        let seen: Vec<u64> = std::iter::from_fn(|| rx.try_recv().ok()).map(|e| e.seq).collect();
        assert_eq!(seen, (1..=400).collect::<Vec<_>>());
    }

    #[test]
    fn a_returning_client_gets_what_it_missed_and_a_new_one_only_the_present() {
        let bus = EventBus::with_instance("a".into());
        for _ in 0..3 {
            bus.emit("x", json!({}));
        }
        assert_eq!(kinds(&bus.subscribe_from("", 0)), [(READY, 3)]);
        assert_eq!(kinds(&bus.subscribe_from("a", 1)), [(READY, 3), ("x", 2), ("x", 3)]);
        assert_eq!(kinds(&bus.subscribe_from("a", 3)), [(READY, 3)]);
        assert!(bus.subscribe_from("a", 1).first.iter().all(|e| e.instance_id == "a"));
    }

    #[test]
    fn another_instance_or_forgotten_events_are_reported_as_a_gap() {
        let bus = EventBus::with_instance("b".into());
        bus.emit("x", json!({}));
        assert_eq!(kinds(&bus.subscribe_from("a", 1)), [(READY, 1), (GAP, 1)]);
        assert_eq!(kinds(&bus.subscribe_from("b", 9)), [(READY, 1), (GAP, 1)]);
        for _ in 0..MAX_KEPT + 10 {
            bus.emit("x", json!({}));
        }
        let s = bus.subscribe_from("b", 1);
        // 2..=11 are gone, everything later is still there and follows without a hole.
        assert_eq!(kinds(&s)[..3], [(READY, 2059), (GAP, 11), ("x", 12)]);
        assert_eq!(s.first.last().unwrap().seq, 2059);
        let gap: Value = serde_json::from_str(&s.first[1].payload_json).unwrap();
        assert_eq!((&gap["from_seq"], &gap["to_seq"]), (&json!(2), &json!(11)));
    }

    #[test]
    fn an_overrun_receiver_catches_up_without_a_hole() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        for _ in 0..CHANNEL + 100 {
            bus.emit("x", json!({}));
        }
        assert!(matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Lagged(_))));
        let s = bus.resume(0);
        assert_eq!(s.first.iter().map(|e| e.seq).collect::<Vec<_>>(), (1..=612).collect::<Vec<_>>());
    }
}
