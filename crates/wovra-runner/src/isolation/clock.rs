//! Freezing after sleep or a clock anomaly (ADR-002 §3.1).
//!
//! On macOS and Linux `Instant` stands still while the machine sleeps, so after waking up every
//! stop line looks as far away as before, although Home has long since given the lease to
//! somebody else. The wall clock does advance; comparing the two shows it. Where `Instant`
//! includes sleep (Windows), the gap between two observations shows it instead.

use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::watch;

/// Shared switch that holds back dispatch, running processes and streams.
///
/// Clones are handles to the same switch. It is live state and not something that was probed, so
/// it takes no part in comparing or serializing the [`super::PlatformIsolation`] that carries it.
#[derive(Clone)]
pub struct FreezeGate(Arc<watch::Sender<bool>>);

impl Default for FreezeGate {
    fn default() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }
}

impl fmt::Debug for FreezeGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FreezeGate").field(&self.is_frozen()).finish()
    }
}

impl PartialEq for FreezeGate {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for FreezeGate {}

impl FreezeGate {
    pub fn is_frozen(&self) -> bool {
        *self.0.borrow()
    }

    pub fn freeze(&self) {
        self.0.send_replace(true);
    }

    pub fn release(&self) {
        self.0.send_replace(false);
    }

    /// For whoever relays a stream: relay only while this reads `false`.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }

    pub async fn wait_released(&self) {
        // Cannot fail: `self` keeps the sender alive.
        let _ = self.subscribe().wait_for(|frozen| !frozen).await;
    }

    /// Resolves as soon as this gate becomes frozen (`true`).
    pub async fn wait_frozen(&self) {
        // Cannot fail: `self` keeps the sender alive.
        let _ = self.subscribe().wait_for(|frozen| *frozen).await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSample {
    pub mono: Instant,
    pub wall: SystemTime,
}

impl ClockSample {
    pub fn now() -> Self {
        Self { mono: Instant::now(), wall: SystemTime::now() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockAnomaly {
    /// The wall clock ran ahead of the monotonic one: sleep, or the clock was set forward.
    WallAhead(Duration),
    /// The wall clock was set back.
    WallBehind(Duration),
    /// Nobody looked for this long: sleep on platforms where `Instant` includes it.
    ObservationGap(Duration),
}

/// Compares the clocks between observations. An anomaly closes the [`FreezeGate`], which stays
/// closed until [`Self::confirm_reverified`]; time passing normally again does not open it.
#[derive(Debug)]
pub struct ClockJumpMonitor {
    last: ClockSample,
    max_drift: Duration,
    max_gap: Duration,
    generation: u64,
    gate: FreezeGate,
}

impl ClockJumpMonitor {
    pub const MAX_DRIFT: Duration = Duration::from_secs(2);
    pub const MAX_GAP: Duration = Duration::from_secs(15);

    pub fn new(gate: FreezeGate) -> Self {
        Self::with_limits(gate, ClockSample::now(), Self::MAX_DRIFT, Self::MAX_GAP)
    }

    pub fn with_limits(gate: FreezeGate, start: ClockSample, max_drift: Duration, max_gap: Duration) -> Self {
        Self { last: start, max_drift, max_gap, generation: 0, gate }
    }

    /// Looks at the clocks now. Has to be called much more often than `MAX_GAP`.
    pub fn observe(&mut self) -> Option<ClockAnomaly> {
        self.observe_sample(ClockSample::now())
    }

    pub fn observe_sample(&mut self, now: ClockSample) -> Option<ClockAnomaly> {
        let before = std::mem::replace(&mut self.last, now);
        let mono = now.mono.saturating_duration_since(before.mono);
        let drift = match now.wall.duration_since(before.wall) {
            Ok(wall) if wall >= mono => ClockAnomaly::WallAhead(wall - mono),
            Ok(wall) => ClockAnomaly::WallBehind(mono - wall),
            Err(back) => ClockAnomaly::WallBehind(mono + back.duration()),
        };
        let anomaly = match drift {
            ClockAnomaly::WallAhead(d) | ClockAnomaly::WallBehind(d) if d > self.max_drift => drift,
            _ if mono > self.max_gap => ClockAnomaly::ObservationGap(mono),
            _ => return None,
        };
        self.generation += 1;
        self.gate.freeze();
        Some(anomaly)
    }

    /// Counts anomalies. Whoever re-verifies remembers the value it started from.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn is_frozen(&self) -> bool {
        self.gate.is_frozen()
    }

    /// Opens the gate after epoch and leases were confirmed by Home, unless there was another
    /// anomaly since `generation`: then what was confirmed is from before it. Observe first.
    pub fn confirm_reverified(&mut self, generation: u64) -> bool {
        if generation != self.generation {
            return false;
        }
        self.gate.release();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn monitor() -> (ClockJumpMonitor, ClockSample) {
        let start = ClockSample::now();
        let m = ClockJumpMonitor::with_limits(FreezeGate::default(), start, 2 * S, 15 * S);
        (m, start)
    }
    fn at(s: ClockSample, mono: Duration, wall: Duration) -> ClockSample {
        ClockSample { mono: s.mono + mono, wall: s.wall + wall }
    }

    #[test]
    fn normal_time_and_small_corrections_do_not_freeze() {
        let (mut m, s) = monitor();
        assert_eq!(m.observe_sample(at(s, S, S)), None);
        assert_eq!(m.observe_sample(at(s, 2 * S, 3 * S)), None);
        assert_eq!(m.observe_sample(at(s, 3 * S, 3 * S)), None);
        assert!(!m.is_frozen());
    }

    #[test]
    fn sleep_wall_changes_and_gaps_freeze() {
        for (mono, wall, want) in [
            (S, 3600 * S, ClockAnomaly::WallAhead(3599 * S)),
            (10 * S, S, ClockAnomaly::WallBehind(9 * S)),
            (60 * S, 60 * S, ClockAnomaly::ObservationGap(60 * S)),
        ] {
            let (mut m, s) = monitor();
            assert_eq!(m.observe_sample(at(s, mono, wall)), Some(want));
            assert!(m.is_frozen() && m.generation() == 1);
            assert_eq!(m.observe_sample(at(s, mono + S, wall + S)), None);
            assert!(m.is_frozen(), "running clocks do not prove that a lease is still valid");
        }
        let (mut m, s) = monitor();
        let back = ClockSample { mono: s.mono + S, wall: s.wall - 60 * S };
        assert_eq!(m.observe_sample(back), Some(ClockAnomaly::WallBehind(61 * S)));
    }

    #[test]
    fn a_confirmation_from_before_another_jump_does_not_open_the_gate() {
        let gate = FreezeGate::default();
        let mut m = ClockJumpMonitor::new(gate.clone());
        let ahead = |by: Duration| ClockSample { mono: Instant::now(), wall: SystemTime::now() + by };
        m.observe_sample(ahead(100 * S));
        let seen = m.generation();
        m.observe_sample(ahead(200 * S));
        assert!(!m.confirm_reverified(seen) && gate.is_frozen());
        assert!(m.confirm_reverified(m.generation()) && !gate.is_frozen());
    }
}
