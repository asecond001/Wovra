use super::*;
use crate::RelayRoute;
use tokio::sync::oneshot;
use wovra_relay::{
    HomeRegistrationKey, IncomingRelayStream, IssuedTicketRecord, RelayHomeClient, TicketPurpose,
};

pub(super) struct ConfiguredHomeRelay {
    pub(super) route: RelayRoute,
    sync: mpsc::Sender<oneshot::Sender<Result<()>>>,
}

pub(super) struct RelayController {
    key: HomeRegistrationKey,
    relay_ca_pem: Option<String>,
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
        Ok((Self { route, sync }, RelayController { key, relay_ca_pem, sync: sync_rx }))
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
                let Ok(mut relay) = registered else { continue };
                let mut snapshot = None;
                loop {
                    let synchronized = tokio::select! {
                        _ = stop.changed() => return,
                        result = sync_if_changed(&incoming.runtime, &mut relay, &mut snapshot) => result,
                    };
                    if synchronized.is_err() {
                        break;
                    }
                    tokio::select! {
                        _ = stop.changed() => return,
                        _ = tick.tick() => {}
                        stream = relay.accept_stream() => match stream {
                            Some(stream) => incoming.accept(stream, stop.clone()).await,
                            None => break,
                        },
                        Some(reply) = controller.sync.recv() => {
                            let result = sync_if_changed(&incoming.runtime, &mut relay, &mut snapshot).await;
                            let failed = result.is_err();
                            let _ = reply.send(result);
                            if failed {
                                break;
                            }
                        }
                    }
                }
                relay.close();
            }
        }));
        Ok(())
    }
}
