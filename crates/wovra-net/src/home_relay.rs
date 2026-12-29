use super::*;
use crate::RelayRoute;
use tokio::sync::oneshot;
use wovra_relay::{
    HomeRegistrationKey, IncomingRelayStream, IssuedTicketRecord, RelayHomeClient, TicketPurpose,
};

/// A quiet registration is closed by the relay after 60 s.
const HEARTBEAT: Duration = Duration::from_secs(15);
/// A relay that answered none of three heartbeats is gone, whatever TCP says.
const SILENCE: Duration = Duration::from_secs(45);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayLinkState {
    Connecting,
    /// Registered, and the relay knows the current route tickets.
    Connected,
    Error,
}

/// How the outbound registration of a Home at its relay stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLinkStatus {
    pub state: RelayLinkState,
    pub error: Option<String>,
    pub connected_since_ms: Option<u64>,
    /// When the relay was last heard from.
    pub last_heartbeat_ms: Option<u64>,
    pub failed_attempts: u32,
}

impl RelayLinkStatus {
    fn connecting() -> Self {
        Self {
            state: RelayLinkState::Connecting,
            error: None,
            connected_since_ms: None,
            last_heartbeat_ms: None,
            failed_attempts: 0,
        }
    }

    fn connected(&mut self, silent_for: Duration) {
        let heard = now_wall_ms().saturating_sub(silent_for.as_millis() as u64);
        self.state = RelayLinkState::Connected;
        self.error = None;
        self.failed_attempts = 0;
        self.connected_since_ms.get_or_insert(heard);
        self.last_heartbeat_ms = Some(heard);
    }

    fn failed(&mut self, error: &NetError) {
        self.state = RelayLinkState::Error;
        // Part of it may have been written by the relay.
        let text: String = error.to_string().chars().filter(|c| !c.is_control()).take(200).collect();
        self.error = Some(text);
        self.connected_since_ms = None;
        self.failed_attempts = self.failed_attempts.saturating_add(1);
    }

    fn retry_delay(&self) -> Duration {
        (Duration::from_millis(250) * 2u32.pow(self.failed_attempts.min(8))).min(MAX_RETRY_DELAY)
    }
}

type SharedLink = Arc<Mutex<RelayLinkStatus>>;

fn update<T>(link: &SharedLink, f: impl FnOnce(&mut RelayLinkStatus) -> T) -> T {
    f(&mut link.lock().unwrap_or_else(|e| e.into_inner()))
}

/// What a device said about itself when it was paired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDeviceDetails {
    pub device_id: String,
    pub device_name: String,
    pub ed25519_pubkey: String,
}

impl HomeRuntime {
    /// Route and state of the configured relay. `None` without one.
    pub fn relay_link(&self) -> Option<(RelayRoute, RelayLinkStatus)> {
        let relay = self.configured_relay.as_ref()?;
        Some((relay.route.clone(), update(&relay.link, |l| l.clone())))
    }

    /// Hands the current tickets and revocations to the relay and waits until it applies them.
    pub async fn sync_relay(&self) -> Result<()> {
        match &self.configured_relay {
            Some(relay) => relay.sync().await,
            None => Err(NetError::NotFound("this Home has no relay".into())),
        }
    }

    /// Public half of the key this Home registers with at a relay. The route id is its digest.
    pub fn relay_public_key(&self) -> Result<String> {
        let home_id = {
            let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
            db.state().ws().home_id.clone()
        };
        Ok(registration_key(&self.home_dir.join("pki"), &home_id)?.public_key_b64())
    }

    /// `(device, ticket id)` of every device with a route ticket.
    pub fn relay_device_tickets(&self) -> Result<Vec<(String, String)>> {
        let db = self.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        Ok(db.relay_device_tickets()?)
    }

    /// Devices whose approved pairing is still remembered. Kept a few minutes, not forever.
    pub fn paired_device_details(&self) -> Vec<PairedDeviceDetails> {
        let pairings = self.pairings.lock().unwrap_or_else(|e| e.into_inner());
        pairings
            .values()
            .filter_map(|p| match &p.outcome {
                PairingOutcome::Approved { device_id, .. } => Some(PairedDeviceDetails {
                    device_id: device_id.clone(),
                    device_name: p.device_name.clone(),
                    ed25519_pubkey: URL_SAFE_NO_PAD.encode(&p.client_pubkey_raw),
                }),
                _ => None,
            })
            .collect()
    }
}

pub(super) struct ConfiguredHomeRelay {
    pub(super) route: RelayRoute,
    link: SharedLink,
    sync: mpsc::Sender<oneshot::Sender<Result<()>>>,
}

pub(super) struct RelayController {
    key: HomeRegistrationKey,
    relay_ca_pem: Option<String>,
    link: SharedLink,
    sync: mpsc::Receiver<oneshot::Sender<Result<()>>>,
}

impl ConfiguredHomeRelay {
    pub(super) fn new(
        db: &mut HomeDb,
        home_dir: &Path,
        url: &str,
        relay_ca_pem: Option<String>,
    ) -> Result<(Self, RelayController)> {
        db.initialize_relay_state()?;
        let key = registration_key(&home_dir.join("pki"), &db.state().ws().home_id)?;
        let route =
            RelayRoute { relay_url: url.to_owned(), home_route_id: hex(&sha256(&key.public_key_bytes())) };
        route.validate()?;
        let (sync, sync_rx) = mpsc::channel(32);
        let link = Arc::new(Mutex::new(RelayLinkStatus::connecting()));
        Ok((
            Self { route, link: Arc::clone(&link), sync },
            RelayController { key, relay_ca_pem, link, sync: sync_rx },
        ))
    }

    pub(super) async fn sync(&self) -> Result<()> {
        let (reply, result) = oneshot::channel();
        self.sync
            .try_send(reply)
            .map_err(|_| NetError::Network("relay synchronization unavailable".into()))?;
        tokio::time::timeout(Duration::from_secs(10), result)
            .await
            .map_err(|_| NetError::Network("relay synchronization timed out".into()))?
            .map_err(|_| NetError::Network("relay disconnected".into()))?
    }
}

fn registration_key(pki: &Path, home_id: &str) -> Result<HomeRegistrationKey> {
    let key_path = pki.join(format!("relay-{}.pk8", hex(&sha256(home_id.as_bytes()))));
    let bytes = match fs::read(&key_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let generated = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .map_err(|_| NetError::Storage("cannot generate relay registration key".into()))?;
            let temporary = pki.join(format!(".relay-{}-tmp", hex(&random_bytes(16)?)));
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&temporary)?;
            let publish = (|| {
                file.write_all(generated.as_ref())?;
                file.sync_all()?;
                drop(file);
                match fs::hard_link(&temporary, &key_path) {
                    Ok(()) => {
                        #[cfg(unix)]
                        fs::File::open(pki)?.sync_all()?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                Ok(())
            })();
            let _ = fs::remove_file(temporary);
            publish?;
            fs::read(&key_path)?
        }
        Err(error) => return Err(error.into()),
    };
    HomeRegistrationKey::from_pkcs8(bytes).map_err(|error| NetError::Invalid(error.to_string()))
}

type TicketSnapshot = (Vec<String>, Vec<IssuedTicketRecord>);

async fn sync_if_changed(
    runtime: &HomeRuntime,
    relay: &mut RelayHomeClient,
    previous: &mut Option<TicketSnapshot>,
) -> Result<()> {
    let (sequence, snapshot) = {
        let mut db = runtime.db.lock().map_err(|_| NetError::Storage("home db poisoned".into()))?;
        if db.state().ws().mode != HomeMode::Active {
            return Err(NetError::PermissionDenied("only an active Home can register its relay".into()));
        }
        db.check_relay_writer()?;
        let (revoked, bodies) = db.relay_ticket_snapshot()?;
        let mut active = Vec::new();
        for body in bodies {
            let record: IssuedTicketRecord = serde_json::from_str(&body)?;
            if record.expires_at_ms.is_none_or(|expiry| runtime.wall_ms() < expiry) {
                active.push(record);
            }
        }
        let snapshot = (revoked, active);
        if previous.as_ref() == Some(&snapshot) {
            return Ok(());
        }
        (db.next_relay_sync_seq()?, snapshot)
    };
    let (revoked, active) = &snapshot;
    if !relay
        .sync_revocations(sequence, revoked.clone(), active.clone())
        .await
        .map_err(|error| NetError::Network(format!("relay synchronization failed: {error}")))?
    {
        return Err(NetError::Network("relay has not activated the Home route".into()));
    }
    *previous = Some(snapshot);
    Ok(())
}

pub(super) struct RelayIncoming {
    pairing: TlsAcceptor,
    business: TlsAcceptor,
    runtime: Arc<HomeRuntime>,
    tasks: Arc<tokio::sync::Mutex<JoinSet<()>>>,
}

impl RelayIncoming {
    fn from_server(server: &HomeServer) -> Result<Self> {
        let pairing = TlsAcceptor::from(server.runtime.pki.pairing_server_config()?);
        let active = Arc::clone(&server.runtime);
        let business = TlsAcceptor::from(
            server
                .runtime
                .pki
                .business_server_config(Arc::new(move |device| active.is_device_active(device)))?,
        );
        Ok(Self {
            pairing,
            business,
            runtime: Arc::clone(&server.runtime),
            tasks: Arc::clone(&server.conn_tasks),
        })
    }

    async fn accept(&self, incoming: IncomingRelayStream, mut stop: watch::Receiver<bool>) {
        let stream = Transport::Relay { stream: Box::new(incoming.stream), _owner: None };
        let runtime = Arc::clone(&self.runtime);
        let acceptor = match incoming.purpose {
            TicketPurpose::Pairing => self.pairing.clone(),
            TicketPurpose::DeviceStream => self.business.clone(),
        };
        let mut set = self.tasks.lock().await;
        while set.try_join_next().is_some() {}
        set.spawn(async move {
            match incoming.purpose {
                TicketPurpose::Pairing => {
                    // An outer relay cannot attest to the client's IP address.
                    let peer = SocketAddr::from(([0, 0, 0, 0], 0));
                    tokio::select! {
                        _ = stop.changed() => {}
                        _ = serve_pairing_conn(stream, peer, acceptor, runtime) => {}
                    }
                }
                TicketPurpose::DeviceStream => {
                    let _ = serve_business_conn(stream, acceptor, runtime, stop).await;
                }
            }
        });
    }
}

impl HomeServer {
    /// Adds a registered, revocation-synchronized blind relay to this Home.
    pub fn attach_relay(&mut self, mut relay: RelayHomeClient) -> Result<()> {
        if self.relay_task.is_some() {
            return Err(NetError::Invalid("Home already has a relay connection".into()));
        }
        let incoming = RelayIncoming::from_server(self)?;
        let mut stop = self.shutdown_tx.subscribe();
        self.relay_task = Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    stream = relay.accept_stream() => match stream {
                        Some(stream) => incoming.accept(stream, stop.clone()).await,
                        None => break,
                    },
                }
            }
            relay.close();
        }));
        Ok(())
    }

    pub(super) fn start_configured_relay(&mut self, mut controller: RelayController) -> Result<()> {
        let incoming = RelayIncoming::from_server(self)?;
        let route = self
            .runtime
            .configured_relay
            .as_ref()
            .ok_or_else(|| NetError::Invalid("relay route is missing".into()))?
            .route
            .clone();
        let mut stop = self.shutdown_tx.subscribe();
        self.relay_task = Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tick.tick() => {}
                }
                let may_register = incoming.runtime.db.lock().ok().is_some_and(|mut db| {
                    db.state().ws().mode == HomeMode::Active && db.check_relay_writer().is_ok()
                });
                if !may_register {
                    continue;
                }
                let registered = tokio::select! {
                    _ = stop.changed() => return,
                    result = route.register(&controller.key, controller.relay_ca_pem.as_deref()) => result,
                };
                let mut relay = match registered {
                    Ok(relay) => relay,
                    Err(error) => {
                        let delay = update(&controller.link, |l| {
                            l.failed(&error);
                            l.retry_delay()
                        });
                        tokio::select! {
                            _ = stop.changed() => return,
                            _ = tokio::time::sleep(delay) => continue,
                        }
                    }
                };
                let mut snapshot = None;
                let mut heartbeat = tokio::time::interval(HEARTBEAT);
                let lost = |why: &str| NetError::Network(format!("relay connection lost: {why}"));
                let ended = loop {
                    let synchronized = tokio::select! {
                        _ = stop.changed() => return,
                        result = sync_if_changed(&incoming.runtime, &mut relay, &mut snapshot) => result,
                    };
                    if let Err(error) = synchronized {
                        break error;
                    }
                    let silent_for = relay.silent_for();
                    if silent_for >= SILENCE {
                        break lost("no answer to heartbeats");
                    }
                    update(&controller.link, |l| l.connected(silent_for));
                    tokio::select! {
                        _ = stop.changed() => return,
                        _ = tick.tick() => {}
                        _ = heartbeat.tick() => if relay.heartbeat().is_err() {
                            break lost("closed");
                        },
                        stream = relay.accept_stream() => match stream {
                            Some(stream) => incoming.accept(stream, stop.clone()).await,
                            None => break lost("closed by the relay"),
                        },
                        Some(reply) = controller.sync.recv() => {
                            let result = sync_if_changed(&incoming.runtime, &mut relay, &mut snapshot).await;
                            let failed = result.as_ref().err().map(ToString::to_string);
                            let _ = reply.send(result);
                            if let Some(why) = failed {
                                break lost(&why);
                            }
                        }
                    }
                };
                relay.close();
                let delay = update(&controller.link, |l| {
                    l.failed(&ended);
                    l.retry_delay()
                });
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }));
        Ok(())
    }
}
