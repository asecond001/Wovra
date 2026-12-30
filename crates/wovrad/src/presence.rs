//! Whether the user is at this computer, as the desktop reports it, and what depends on it.
//!
//! Attended use of a subscription is allowed only while a short lease is valid. The daemon
//! starts without one: until the desktop has said that the user is online, that the screen is
//! unlocked and that the window has the focus, nobody counts as present. Losing any of the
//! first two, or the connection that reported them, ends every subscription tunnel at once.
//!
//! Tunnels are also kept by the project they were opened for and the policy it had then. Before
//! a project becomes sensitive it is closed here: nothing new is registered for it, and what is
//! open is cut and seen to end.

use crate::EventBus;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use wovra_m1::{ErrorCode, M1Error, now_wall_ms};
use wovra_proxy::{
    MonotonicClock, PresenceLease, SubscriptionAuthGate, SubscriptionProxyHandle, SystemMonotonicClock,
    WorkspaceSensitivity,
};

pub const LEASE_TTL_MS: u64 = 120_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceSnapshot {
    pub lease_id: String,
    pub online: bool,
    pub screen_locked: bool,
    pub window_focused: bool,
    pub expires_in_ms: u64,
    pub active: bool,
    /// 0: no desktop has reported anything yet.
    pub last_heartbeat_wall_ms: u64,
}

/// A tunnel with what it was opened for.
struct Tunnel {
    handle: SubscriptionProxyHandle,
    project_id: String,
}

/// What a tunnel is registered for.
#[derive(Debug, Clone, Copy)]
pub struct TunnelScope<'a> {
    pub attempt_id: &'a str,
    pub project_id: &'a str,
    /// The policy of the project when the decision for a subscription was made.
    pub policy_version: u64,
}

struct Inner {
    lease_id: String,
    online: bool,
    screen_locked: bool,
    window_focused: bool,
    expires_at_mono_ms: u64,
    last_heartbeat_wall_ms: u64,
    /// The local connection that reported last.
    reporter: Option<u64>,
    /// Running tunnels by attempt.
    proxies: HashMap<String, Tunnel>,
    /// Projects that get no tunnel at the moment, with how many callers asked for that.
    closed_projects: HashMap<String, usize>,
    /// Cut tunnels that have not been seen to end yet.
    ending: Vec<Tunnel>,
}

impl Inner {
    fn lease(&self) -> PresenceLease {
        PresenceLease {
            lease_id: self.lease_id.clone(),
            expires_at_mono_ms: self.expires_at_mono_ms,
            screen_locked: self.screen_locked,
            online: self.online,
        }
    }

    fn snapshot(&self, now: u64) -> PresenceSnapshot {
        PresenceSnapshot {
            lease_id: self.lease_id.clone(),
            online: self.online,
            screen_locked: self.screen_locked,
            window_focused: self.window_focused,
            expires_in_ms: self.expires_at_mono_ms.saturating_sub(now),
            active: self.lease().check_active(now).is_ok(),
            last_heartbeat_wall_ms: self.last_heartbeat_wall_ms,
        }
    }

    /// Tells the tunnels the current state. An invalid lease ends them for good: a tunnel the
    /// user was not there for does not come back with them.
    fn apply_to_proxies(&mut self, now: u64) {
        let lease = self.lease();
        if lease.check_active(now).is_ok() {
            for t in self.proxies.values() {
                t.handle.set_presence_lease(Some(lease.clone()));
            }
            return;
        }
        for (_, t) in self.proxies.drain() {
            t.handle.set_presence_lease(Some(lease.clone()));
            t.handle.revoke();
            t.handle.shutdown();
            self.ending.push(t);
        }
        self.ending.retain(|t| !t.handle.is_drained());
    }

    fn cut(&mut self, which: impl Fn(&Tunnel) -> bool) {
        let ids: HashSet<String> =
            self.proxies.iter().filter(|(_, t)| which(t)).map(|(id, _)| id.clone()).collect();
        for id in ids {
            if let Some(t) = self.proxies.remove(&id) {
                t.handle.revoke();
                t.handle.shutdown();
                self.ending.push(t);
            }
        }
    }
}

/// One report of the desktop. What is left out stays as it was.
#[derive(Debug, Clone, Copy, Default)]
pub struct PresenceReport {
    pub online: Option<bool>,
    pub screen_locked: Option<bool>,
    pub window_focused: Option<bool>,
    /// Extends the lease, if the user is really there.
    pub renew: bool,
}

/// Keeps a project without subscription tunnels until it is dropped.
pub struct ProjectClosed<'a> {
    of: &'a SessionPresenceLeaseManager,
    project_id: String,
}

impl Drop for ProjectClosed<'_> {
    fn drop(&mut self) {
        let mut g = self.of.inner();
        if let Some(n) = g.closed_projects.get_mut(&self.project_id) {
            *n -= 1;
            if *n == 0 {
                g.closed_projects.remove(&self.project_id);
            }
        }
    }
}

pub struct SessionPresenceLeaseManager {
    clock: Arc<dyn MonotonicClock>,
    events: Arc<EventBus>,
    inner: Mutex<Inner>,
}

impl SessionPresenceLeaseManager {
    pub fn new(events: Arc<EventBus>) -> Self {
        Self::with_clock(events, Arc::new(SystemMonotonicClock::new()))
    }

    pub fn with_clock(events: Arc<EventBus>, clock: Arc<dyn MonotonicClock>) -> Self {
        let id = wovra_net::pki::random_bytes(8).unwrap_or_else(|_| now_wall_ms().to_be_bytes().to_vec());
        Self {
            events,
            inner: Mutex::new(Inner {
                lease_id: format!("presence-{}", wovra_protocol::hex(&id)),
                online: false,
                screen_locked: true,
                window_focused: false,
                expires_at_mono_ms: clock.now_mono_ms(),
                last_heartbeat_wall_ms: 0,
                reporter: None,
                proxies: HashMap::new(),
                closed_projects: HashMap::new(),
                ending: vec![],
            }),
            clock,
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The clock leases are measured with. Gates and tunnels have to use the same one.
    pub fn clock(&self) -> Arc<dyn MonotonicClock> {
        Arc::clone(&self.clock)
    }

    /// Takes over a report from local connection `from`.
    pub fn update(&self, from: u64, report: PresenceReport) -> PresenceSnapshot {
        let now = self.clock.now_mono_ms();
        let snap = {
            let mut g = self.inner();
            g.online = report.online.unwrap_or(g.online);
            g.screen_locked = report.screen_locked.unwrap_or(g.screen_locked);
            g.window_focused = report.window_focused.unwrap_or(g.window_focused);
            g.last_heartbeat_wall_ms = now_wall_ms();
            g.reporter = Some(from);
            if !g.online || g.screen_locked {
                g.expires_at_mono_ms = now;
            } else if report.renew && g.window_focused {
                g.expires_at_mono_ms = now.saturating_add(LEASE_TTL_MS);
            }
            g.apply_to_proxies(now);
            g.snapshot(now)
        };
        self.announce(&snap);
        snap
    }

    /// The reporting desktop is gone, so nobody vouches for the user any more.
    pub fn connection_closed(&self, conn: u64) {
        let now = self.clock.now_mono_ms();
        let snap = {
            let mut g = self.inner();
            if g.reporter != Some(conn) {
                return;
            }
            (g.reporter, g.online, g.window_focused, g.expires_at_mono_ms) = (None, false, false, now);
            g.apply_to_proxies(now);
            g.snapshot(now)
        };
        self.announce(&snap);
    }

    fn announce(&self, snap: &PresenceSnapshot) {
        self.events.emit("presence.changed", serde_json::to_value(snap).unwrap_or_default());
    }

    pub fn status(&self) -> PresenceSnapshot {
        let now = self.clock.now_mono_ms();
        self.inner().snapshot(now)
    }

    /// The gate for one attempt, while the user is present. Never for sensitive projects.
    pub fn mint_smooth_gate(
        &self,
        workspace_id: &str,
        task_id: &str,
        operator_id: &str,
        sensitivity: WorkspaceSensitivity,
    ) -> Result<SubscriptionAuthGate, M1Error> {
        let lease = self.inner().lease();
        SubscriptionAuthGate::for_smooth_attended_task(
            workspace_id,
            task_id,
            operator_id,
            lease,
            now_wall_ms(),
            self.clock.now_mono_ms(),
            sensitivity,
        )
        .map_err(|e| M1Error::new(ErrorCode::PolicyDenied, format!("ERR_PRESENCE_REQUIRED: {e}")))
    }

    /// Ties a tunnel to the user's presence and to the policy of its project. If either is no
    /// longer what it was when the tunnel was decided on, the tunnel ends here.
    ///
    /// `current_policy` is asked under the same lock that [`Self::close_project`] takes, so a
    /// tunnel is either refused here or cut there.
    pub fn register_proxy(
        &self,
        scope: TunnelScope<'_>,
        handle: SubscriptionProxyHandle,
        current_policy: impl FnOnce() -> Result<Option<u64>, M1Error>,
    ) -> Result<(), M1Error> {
        let now = self.clock.now_mono_ms();
        let mut g = self.inner();
        // Those of ended attempts do not pile up.
        g.cut(|t| t.handle.is_closed());
        g.ending.retain(|t| !t.handle.is_drained());
        let policy =
            if g.closed_projects.contains_key(scope.project_id) { Ok(None) } else { current_policy() };
        let tunnel = Tunnel { handle, project_id: scope.project_id.to_owned() };
        if !matches!(policy, Ok(Some(v)) if v == scope.policy_version) {
            tunnel.handle.revoke();
            tunnel.handle.shutdown();
            g.ending.push(tunnel);
            policy?;
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_POLICY_CHANGED: the security level of this project was changed meanwhile",
            ));
        }
        if let Some(old) = g.proxies.insert(scope.attempt_id.to_owned(), tunnel) {
            old.handle.revoke();
            old.handle.shutdown();
            g.ending.push(old);
        }
        g.apply_to_proxies(now);
        if g.proxies.contains_key(scope.attempt_id) {
            return Ok(());
        }
        Err(M1Error::new(ErrorCode::PolicyDenied, "ERR_PRESENCE_REQUIRED: the user is no longer present"))
    }

    /// Refuses new tunnels for a project, cuts the open ones and waits until nothing goes
    /// through them any more. New ones stay refused until the answer is dropped.
    ///
    /// If something does not end in time, that is an error and the project is not closed; the
    /// tunnels are cut all the same.
    pub fn close_project(&self, project_id: &str, within: Duration) -> Result<ProjectClosed<'_>, M1Error> {
        let deadline = Instant::now() + within;
        let closed = {
            let mut g = self.inner();
            *g.closed_projects.entry(project_id.to_owned()).or_default() += 1;
            g.cut(|t| t.project_id == project_id);
            ProjectClosed { of: self, project_id: project_id.to_owned() }
        };
        loop {
            let open = {
                let mut g = self.inner();
                g.ending.retain(|t| !t.handle.is_drained());
                g.ending.iter().any(|t| t.project_id == project_id)
            };
            if !open {
                return Ok(closed);
            }
            if Instant::now() >= deadline {
                return Err(M1Error::new(
                    ErrorCode::StopTimeout,
                    "ERR_TUNNEL_STILL_OPEN: a subscription connection of this project did not end; nothing was changed",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(all(test, unix))]
    pub fn registered(&self) -> usize {
        self.inner().proxies.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestClock(AtomicU64);
    impl MonotonicClock for TestClock {
        fn now_mono_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn report(online: bool, locked: bool, focused: bool, renew: bool) -> PresenceReport {
        PresenceReport {
            online: Some(online),
            screen_locked: Some(locked),
            window_focused: Some(focused),
            renew,
        }
    }

    fn mint(m: &SessionPresenceLeaseManager, s: WorkspaceSensitivity) -> Result<(), M1Error> {
        m.mint_smooth_gate("ws", "t1", "user", s).map(drop)
    }

    #[test]
    fn nobody_is_present_until_the_desktop_says_so_completely() {
        let m = SessionPresenceLeaseManager::new(Arc::new(EventBus::new()));
        assert!(!m.status().active && m.status().last_heartbeat_wall_ms == 0);
        assert!(mint(&m, WorkspaceSensitivity::Standard).is_err());
        // One fact alone is not presence, whatever the desktop asks for.
        for partial in [
            PresenceReport { renew: true, ..PresenceReport::default() },
            PresenceReport { online: Some(true), renew: true, ..PresenceReport::default() },
            PresenceReport { screen_locked: Some(false), renew: true, ..PresenceReport::default() },
        ] {
            assert!(!m.update(1, partial).active, "{partial:?}");
        }
        assert!(m.update(1, report(true, false, true, true)).active);
        mint(&m, WorkspaceSensitivity::Standard).unwrap();
        let e = mint(&m, WorkspaceSensitivity::HighSensitivity).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PolicyDenied);
    }

    #[test]
    fn only_a_focused_unlocked_online_desktop_extends_the_lease() {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let m = SessionPresenceLeaseManager::with_clock(Arc::new(EventBus::new()), clock.clone());
        assert_eq!(m.update(1, report(true, false, true, true)).expires_in_ms, LEASE_TTL_MS);
        clock.0.fetch_add(50_000, Ordering::SeqCst);
        // Without the focus the lease runs on, but is not extended.
        assert_eq!(m.update(1, report(true, false, false, true)).expires_in_ms, LEASE_TTL_MS - 50_000);
        clock.0.fetch_add(LEASE_TTL_MS, Ordering::SeqCst);
        assert!(!m.status().active);
        assert!(!m.update(1, report(true, false, false, true)).active);
        assert!(m.update(1, report(true, false, true, true)).active);
        // A locked screen ends it; being online again does not unlock it.
        let locked = m.update(1, PresenceReport { screen_locked: Some(true), ..PresenceReport::default() });
        assert!(!locked.active && locked.expires_in_ms == 0);
        let resumed =
            m.update(1, PresenceReport { online: Some(true), renew: true, ..PresenceReport::default() });
        assert!(!resumed.active && resumed.screen_locked);
        // Unlocking alone does not bring the old lease back either.
        assert!(!m.update(1, report(true, false, true, false)).active);
    }

    #[test]
    fn presence_ends_with_the_connection_that_reported_it() {
        let m = SessionPresenceLeaseManager::new(Arc::new(EventBus::new()));
        m.update(7, report(true, false, true, true));
        m.connection_closed(8);
        assert!(m.status().active);
        m.connection_closed(7);
        let s = m.status();
        assert!(!s.active && !s.online);
    }
}
