//! One place that decides whether the Home may take on work, shared by everything that has to
//! stop it: an update of Wovra, and settings that make the Home start again.
//!
//! The order is always the same: refuse new work, wait for what is just being accepted, then
//! look at what is running. Looking first would miss a task that arrives right after.

use crate::{m2_rpc::M2HomeManager, m3_rpc::M3Manager};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{Mutex, OwnedMutexGuard};
use wovra_m1::{ErrorCode, M1Error};

pub(crate) struct TaskGate {
    m2: Arc<M2HomeManager>,
    m3: Arc<M3Manager>,
    /// Shared with the Home, which reads it before it hands out anything.
    closed: Arc<AtomicBool>,
    /// Held by whoever closes, opens or relies on the gate.
    pub lock: Arc<Mutex<()>>,
}

impl TaskGate {
    pub fn new(m2: Arc<M2HomeManager>, m3: Arc<M3Manager>, closed: Arc<AtomicBool>) -> Self {
        Self { m2, m3, closed, lock: Arc::default() }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn set_closed(&self, closed: bool) {
        self.closed.store(closed, Ordering::SeqCst);
        self.m3.set_draining_for_update(closed);
    }

    /// Waits until whatever was being accepted while the gate closed is on record.
    pub async fn settle(&self) {
        self.m3.sync_draining_critical_section();
        if let Some(rt) = self.m2.running_runtime().await {
            let _ = tokio::task::spawn_blocking(move || rt.sync_draining_critical_section()).await;
        }
    }

    /// Hands out what was waiting while the gate was closed.
    pub async fn resume_dispatch(&self) {
        if let Some(rt) = self.m2.running_runtime().await {
            let _ = tokio::task::spawn_blocking(move || {
                rt.sync_draining_critical_section();
                let _ = rt.tick();
            })
            .await;
        }
    }

    /// Closes the gate so that the Home can be stopped, or leaves it open if the Home is busy.
    pub async fn close_if_idle(self: &Arc<Self>) -> Result<ClosedGate, M1Error> {
        let lock = Arc::clone(&self.lock).lock_owned().await;
        if self.is_closed() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is paused for pending update installation",
            ));
        }
        self.set_closed(true);
        let closed = ClosedGate { gate: Arc::clone(self), _lock: lock, open: false };
        self.settle().await;
        let error = match self.m3.active_transitional_tasks().await {
            Ok(tasks) if tasks.is_empty() => return Ok(closed),
            Ok(tasks) => M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_ACTIVE_TASKS_RUNNING: the Home has to start again, but {} active task(s) are running on it",
                    tasks.len()
                ),
            ),
            Err(e) => e,
        };
        closed.open().await;
        Err(error)
    }
}

/// While this exists, the Home takes on no work.
#[must_use]
pub(crate) struct ClosedGate {
    gate: Arc<TaskGate>,
    _lock: OwnedMutexGuard<()>,
    open: bool,
}

impl ClosedGate {
    pub async fn open(mut self) {
        self.open = true;
        self.gate.set_closed(false);
        self.gate.resume_dispatch().await;
    }
}

impl Drop for ClosedGate {
    fn drop(&mut self) {
        if self.open {
            return;
        }
        // Whoever closed it gave up half-way.
        self.gate.set_closed(false);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let gate = Arc::clone(&self.gate);
            rt.spawn(async move { gate.resume_dispatch().await });
        }
    }
}
