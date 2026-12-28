//! Coalescing, rate limits and best-effort delivery.
//!
//! Callers use [`PushHandle::request_wake`], which only enqueues: it never blocks, waits for APNs
//! or returns an error. [`spawn_worker`] drains the queue in the background.

use crate::{
    ApnsRequest, ApnsTopic, ApnsTransport, AppEnvironment, AuthenticatedDevice, OpaqueWakePayload,
    ProviderTokenSigner, PushRegistration, PushStore, RegisterOutcome, Result, StoredRegistration,
};
use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    pin::pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::Instant,
};

/// Token bucket: up to `burst` at once, then one per `refill_interval_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    pub burst: u32,
    pub refill_interval_ms: u64,
}

#[derive(Debug, Clone)]
pub struct PushConfig {
    /// Wakes for the same device and workspace inside this window become one trailing wake.
    pub coalesce_window_ms: u64,
    pub per_device: RateLimit,
    pub global: RateLimit,
    /// Upper bound for each in-memory tracking map.
    pub max_tracked: usize,
    pub queue_capacity: usize,
    pub max_in_flight: usize,
    pub send_timeout: Duration,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            coalesce_window_ms: 5_000,
            per_device: RateLimit { burst: 10, refill_interval_ms: 30_000 },
            global: RateLimit { burst: 200, refill_interval_ms: 50 },
            max_tracked: 4_096,
            queue_capacity: 1_024,
            max_in_flight: 16,
            send_timeout: Duration::from_secs(10),
        }
    }
}

/// Monotonic time drives windows and limits; wall time only stamps tokens and payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PushNow {
    pub mono_ms: u64,
    pub wall_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailure {
    Store,
    Signing,
    Transport,
    Timeout,
    Rejected { status: u16 },
}

/// What happened to a wake. Informational: no outcome is an error for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeOutcome {
    Delivered,
    /// Opted out, revoked or never registered.
    NotRegistered,
    /// Folded into the wake sent when the current window closes.
    Coalesced,
    DeviceRateLimited,
    GlobalRateLimited,
    /// The bounded tracking maps are full of live entries.
    Saturated,
    Failed(DeliveryFailure),
}

type WakeKey = (String, String);

#[derive(Debug, Clone, Copy)]
struct Bucket {
    credit_ms: u64,
    updated_ms: u64,
}

impl RateLimit {
    fn interval(self) -> u64 {
        self.refill_interval_ms.max(1)
    }

    fn capacity(self) -> u64 {
        self.interval().saturating_mul(u64::from(self.burst))
    }

    fn full(self, now: u64) -> Bucket {
        Bucket { credit_ms: self.capacity(), updated_ms: now }
    }

    fn refilled(self, bucket: Bucket, now: u64) -> Bucket {
        let earned = now.saturating_sub(bucket.updated_ms);
        Bucket {
            credit_ms: bucket.credit_ms.saturating_add(earned).min(self.capacity()),
            updated_ms: now.max(bucket.updated_ms),
        }
    }

    fn take(self, bucket: Bucket) -> Option<Bucket> {
        let credit_ms = bucket.credit_ms.checked_sub(self.interval())?;
        Some(Bucket { credit_ms, ..bucket })
    }
}

#[derive(Debug)]
struct Window {
    closes_ms: u64,
    trailing: bool,
}

/// Admission state. Pure and driven by the time passed in.
#[derive(Debug)]
struct Gate {
    windows: HashMap<WakeKey, Window>,
    devices: HashMap<String, Bucket>,
    global: Option<Bucket>,
}

impl Gate {
    /// `None` admits the wake and charges both buckets.
    fn admit(&mut self, cfg: &PushConfig, key: &WakeKey, now: u64) -> Option<WakeOutcome> {
        if let Some(w) = self.windows.get_mut(key)
            && now < w.closes_ms
        {
            w.trailing = true;
            return Some(WakeOutcome::Coalesced);
        }
        if self.windows.len() >= cfg.max_tracked && !self.windows.contains_key(key) {
            self.windows.retain(|_, w| w.trailing || now < w.closes_ms);
            if self.windows.len() >= cfg.max_tracked {
                return Some(WakeOutcome::Saturated);
            }
        }
        if self.devices.len() >= cfg.max_tracked && !self.devices.contains_key(&key.0) {
            // A full bucket is the same as no bucket.
            let limit = cfg.per_device;
            self.devices.retain(|_, b| limit.refilled(*b, now).credit_ms < limit.capacity());
            if self.devices.len() >= cfg.max_tracked {
                return Some(WakeOutcome::Saturated);
            }
        }
        // Charge both or neither, so a globally refused wake costs the device nothing.
        let device = self.devices.get(&key.0).copied().unwrap_or_else(|| cfg.per_device.full(now));
        let Some(device) = cfg.per_device.take(cfg.per_device.refilled(device, now)) else {
            return Some(WakeOutcome::DeviceRateLimited);
        };
        let global = self.global.unwrap_or_else(|| cfg.global.full(now));
        let Some(global) = cfg.global.take(cfg.global.refilled(global, now)) else {
            return Some(WakeOutcome::GlobalRateLimited);
        };
        self.devices.insert(key.0.clone(), device);
        self.global = Some(global);
        let closes_ms = now.saturating_add(cfg.coalesce_window_ms);
        self.windows.insert(key.clone(), Window { closes_ms, trailing: false });
        None
    }

    fn next_trailing_ms(&self) -> Option<u64> {
        self.windows.values().filter(|w| w.trailing).map(|w| w.closes_ms).min()
    }

    fn take_trailing(&mut self, now: u64, limit: usize) -> Vec<WakeKey> {
        let due: Vec<WakeKey> = self
            .windows
            .iter()
            .filter(|(_, w)| w.trailing && now >= w.closes_ms)
            .map(|(k, _)| k.clone())
            .take(limit)
            .collect();
        for key in &due {
            self.windows.remove(key);
        }
        due
    }
}

/// Registration and wake delivery on top of a transport.
#[derive(Debug)]
pub struct PushService<T> {
    store: Mutex<PushStore>,
    signer: ProviderTokenSigner,
    topic: ApnsTopic,
    transport: T,
    config: PushConfig,
    gate: Mutex<Gate>,
    last_seq: Mutex<u64>,
    #[cfg(test)]
    admission_barrier: Option<Arc<tokio::sync::Barrier>>,
}

fn lock<V>(mutex: &Mutex<V>) -> MutexGuard<'_, V> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T: ApnsTransport> PushService<T> {
    pub fn new(
        store: PushStore,
        signer: ProviderTokenSigner,
        topic: ApnsTopic,
        transport: T,
        config: PushConfig,
    ) -> Self {
        let gate = Gate { windows: HashMap::new(), devices: HashMap::new(), global: None };
        Self {
            store: Mutex::new(store),
            signer,
            topic,
            transport,
            config,
            gate: Mutex::new(gate),
            last_seq: Mutex::new(0),
            #[cfg(test)]
            admission_barrier: None,
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn register(&self, caller: &AuthenticatedDevice, reg: &PushRegistration) -> Result<RegisterOutcome> {
        lock(&self.store).register(caller, reg)
    }

    /// See [`PushStore::revoke`].
    pub fn revoke(
        &self,
        caller: &AuthenticatedDevice,
        device_id: &str,
        app_env: AppEnvironment,
        workspace_id: &str,
        revoked_at_ms: u64,
    ) -> Result<bool> {
        lock(&self.store).revoke(caller, device_id, app_env, workspace_id, revoked_at_ms)
    }

    /// Home control path. See [`PushStore::revoke_device`].
    pub fn revoke_device(&self, device_id: &str, revoked_at_ms: u64) -> Result<usize> {
        lock(&self.store).revoke_device(device_id, revoked_at_ms)
    }

    /// Home control path. See [`PushStore::reinstate_device`].
    pub fn reinstate_device(&self, device_id: &str) -> Result<bool> {
        lock(&self.store).reinstate_device(device_id)
    }

    /// Number of `(windows, device buckets)` currently tracked.
    pub fn tracked(&self) -> (usize, usize) {
        let gate = lock(&self.gate);
        (gate.windows.len(), gate.devices.len())
    }

    /// Delivers one wake now, subject to coalescing and limits.
    pub async fn deliver_wake(&self, device_id: &str, workspace_id: &str, now: PushNow) -> WakeOutcome {
        // Look up first: opted-out devices must not use up limits or tracking space.
        let registrations = match lock(&self.store).active(device_id, workspace_id) {
            Ok(r) if r.is_empty() => return WakeOutcome::NotRegistered,
            Ok(r) => r,
            Err(_) => return WakeOutcome::Failed(DeliveryFailure::Store),
        };
        let key = (device_id.to_owned(), workspace_id.to_owned());
        if let Some(refused) = lock(&self.gate).admit(&self.config, &key, now.mono_ms) {
            return refused;
        }
        let payload = OpaqueWakePayload::new(workspace_id, self.next_seq(now.wall_ms), now.wall_ms);
        let mut outcome = WakeOutcome::NotRegistered;
        for env in registrations.into_iter().map(|r| r.app_env) {
            // An earlier send may have taken seconds: read this binding again.
            let current = match lock(&self.store).active(device_id, workspace_id) {
                Ok(active) => active.into_iter().find(|r| r.app_env == env),
                Err(_) => return WakeOutcome::Failed(DeliveryFailure::Store),
            };
            let Some(reg) = current else { continue };
            match self.send(&key, reg, &payload, now).await {
                Ok(false) => {}
                Ok(true) => outcome = WakeOutcome::Delivered,
                Err(failure) if outcome != WakeOutcome::Delivered => outcome = WakeOutcome::Failed(failure),
                Err(_) => {}
            }
        }
        outcome
    }

    /// Increases across restarts as long as the wall clock does.
    fn next_seq(&self, wall_ms: u64) -> u64 {
        let mut last = lock(&self.last_seq);
        *last = last.saturating_add(1).max(wall_ms);
        *last
    }

    /// `Ok(false)` means the binding changed before the request was handed over; nothing was sent.
    async fn send(
        &self,
        (device_id, workspace_id): &WakeKey,
        reg: StoredRegistration,
        payload: &OpaqueWakePayload,
        now: PushNow,
    ) -> std::result::Result<bool, DeliveryFailure> {
        let now_s = now.wall_ms / 1000;
        let request = self
            .signer
            .token(now_s)
            .and_then(|jwt| {
                ApnsRequest::background_wake(reg.app_env, reg.device_token.clone(), jwt, &self.topic, payload)
            })
            .map_err(|_| DeliveryFailure::Signing)?;
        #[cfg(test)]
        if let Some(barrier) = &self.admission_barrier {
            barrier.wait().await; // The test may now change the binding.
            barrier.wait().await;
        }
        // Lazy on purpose: a transport may enqueue inside `send()` itself, so even that call has
        // to wait for the check below.
        let mut sending = pin!(async { self.transport.send(request).await });
        let mut admitted = false;
        // Check the binding and hand over the request under one store lock: once an opt-out,
        // rotation or revocation has returned, no send for the old binding can start.
        let send = poll_fn(|cx| {
            let _store = if admitted {
                None
            } else {
                let store = lock(&self.store);
                match store.is_current(device_id, workspace_id, &reg) {
                    Ok(true) => admitted = true,
                    Ok(false) => return Poll::Ready(Ok(None)),
                    Err(_) => return Poll::Ready(Err(DeliveryFailure::Store)),
                }
                Some(store)
            };
            sending.as_mut().poll(cx).map(|r| r.map(Some).map_err(|_| DeliveryFailure::Transport))
        });
        let response = tokio::time::timeout(self.config.send_timeout, send)
            .await
            .map_err(|_| DeliveryFailure::Timeout)??;
        let Some(response) = response else { return Ok(false) };
        if response.status == 200 {
            return Ok(true);
        }
        if response.token_is_dead() {
            // If this fails, the next wake gets the same answer and tries again.
            let _ = lock(&self.store).expire_token(device_id, workspace_id, &reg);
        } else if response.provider_token_expired() {
            self.signer.invalidate(now_s);
        }
        Err(DeliveryFailure::Rejected { status: response.status })
    }
}

/// Whether a wake was handed to the background worker. Safe to ignore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    Queued,
    /// Queue full or worker stopped. The phone catches up on its next sync.
    Dropped,
}

/// Cheap, cloneable, non-blocking entry point for callers such as Home.
#[derive(Debug, Clone)]
pub struct PushHandle {
    queue: mpsc::Sender<WakeKey>,
}

impl PushHandle {
    pub fn request_wake(&self, device_id: &str, workspace_id: &str) -> SubmitOutcome {
        match self.queue.try_send((device_id.to_owned(), workspace_id.to_owned())) {
            Ok(()) => SubmitOutcome::Queued,
            Err(_) => SubmitOutcome::Dropped,
        }
    }
}

/// Starts background delivery. The worker stops once every [`PushHandle`] is dropped and the
/// queued wakes have been attempted; trailing coalesced wakes are then abandoned.
pub fn spawn_worker<T: ApnsTransport>(service: Arc<PushService<T>>) -> (PushHandle, JoinHandle<()>) {
    let (queue, rx) = mpsc::channel(service.config.queue_capacity.max(1));
    (PushHandle { queue }, tokio::spawn(run_worker(service, rx)))
}

async fn run_worker<T: ApnsTransport>(service: Arc<PushService<T>>, mut rx: mpsc::Receiver<WakeKey>) {
    let started = Instant::now();
    let max_in_flight = service.config.max_in_flight.max(1);
    let mut in_flight = JoinSet::new();
    let deliver = |in_flight: &mut JoinSet<()>, (device, workspace): WakeKey| {
        let service = Arc::clone(&service);
        in_flight.spawn(async move {
            let now = PushNow { mono_ms: elapsed_ms(started), wall_ms: wall_ms() };
            service.deliver_wake(&device, &workspace, now).await;
        });
    };
    loop {
        let has_room = in_flight.len() < max_in_flight;
        let trailing = lock(&service.gate).next_trailing_ms();
        let trailing_in = Duration::from_millis(trailing.unwrap_or(0).saturating_sub(elapsed_ms(started)));
        tokio::select! {
            wake = rx.recv(), if has_room => match wake {
                Some(key) => deliver(&mut in_flight, key),
                None => break,
            },
            Some(_) = in_flight.join_next() => {}
            () = tokio::time::sleep(trailing_in), if has_room && trailing.is_some() => {
                let room = max_in_flight - in_flight.len();
                let due = lock(&service.gate).take_trailing(elapsed_ms(started), room);
                for key in due {
                    deliver(&mut in_flight, key);
                }
            }
        }
    }
    while in_flight.join_next().await.is_some() {}
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApnsCredentials, ApnsResponse, RedactedToken, TransportError};
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
    };
    use tokio::sync::Barrier;
    use zeroize::Zeroizing;

    /// Enqueues inside `send()` itself, before its future is ever polled.
    #[derive(Default)]
    struct SyncEnqueueTransport(Mutex<Vec<&'static str>>);

    impl ApnsTransport for SyncEnqueueTransport {
        fn send(
            &self,
            request: ApnsRequest,
        ) -> impl Future<Output = std::result::Result<ApnsResponse, TransportError>> + Send {
            lock(&self.0).push(request.host());
            std::future::ready(Ok(ApnsResponse::ok()))
        }
    }

    /// Delivers one Production wake and opts out, or not, right before admission.
    async fn deliver(opt_out: bool) -> (WakeOutcome, Vec<&'static str>) {
        let dir = tempfile::tempdir().unwrap();
        let key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let key = Zeroizing::new(key.as_ref().to_vec());
        let mut svc = PushService::new(
            PushStore::open(dir.path().join("push.db")).unwrap(),
            ProviderTokenSigner::new(
                ApnsCredentials::from_pkcs8_der("TEAM123456", "KEY1234567", key).unwrap(),
            ),
            ApnsTopic::new("dev.wovra.app").unwrap(),
            SyncEnqueueTransport::default(),
            PushConfig::default(),
        );
        let barrier = Arc::new(Barrier::new(2));
        svc.admission_barrier = Some(Arc::clone(&barrier));

        let device = AuthenticatedDevice::from_authenticated_peer("a").unwrap();
        let on = PushRegistration {
            authenticated_device_id: "a".into(),
            app_env: AppEnvironment::Production,
            workspace_id: "w".into(),
            device_token: Some(RedactedToken::new("ab".repeat(32)).unwrap()),
            aps_entitlement_present: true,
            push_enabled: true,
            registered_at_ms: 1_000,
        };
        svc.register(&device, &on).unwrap();

        let (outcome, ()) =
            tokio::join!(svc.deliver_wake("a", "w", PushNow { mono_ms: 0, wall_ms: 1_000 }), async {
                barrier.wait().await;
                if opt_out {
                    let off = PushRegistration {
                        push_enabled: false,
                        device_token: None,
                        registered_at_ms: 2_000,
                        ..on
                    };
                    assert_eq!(svc.register(&device, &off).unwrap(), RegisterOutcome::OptedOut);
                }
                barrier.wait().await;
            });
        let enqueued = std::mem::take(&mut *lock(&svc.transport.0));
        (outcome, enqueued)
    }

    #[tokio::test]
    async fn transport_is_never_invoked_once_opt_out_completes_before_admission() {
        assert_eq!(deliver(true).await, (WakeOutcome::NotRegistered, vec![]));
        assert_eq!(deliver(false).await, (WakeOutcome::Delivered, vec!["api.push.apple.com"]));
    }
}
