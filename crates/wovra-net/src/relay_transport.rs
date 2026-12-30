//! Direct LAN and blind relay connections carry the same inner TLS byte stream.

use crate::{NetError, Origin, Result, pki::server_name_for_addr};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use wovra_relay::{
    HomeRegistrationKey, MuxConfig, RedactedTicket, RelayByteStream, RelayClient, RelayHomeClient,
    TicketPurpose, TicketTransport,
};

pub enum Transport {
    Tcp(TcpStream),
    Relay {
        stream: Box<RelayByteStream>,
        // Dropping the last RelayClient closes its multiplexed connection.
        _owner: Option<Arc<RelayClient>>,
    },
}

const RELAY_ROOTS: &str = include_str!("../../../ios/WovraApp/Resources/WovraRelayCA.pem");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRoute {
    pub relay_url: String,
    pub home_route_id: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCredential {
    pub route: RelayRoute,
    pub ticket: String,
    /// Certificate authority of a relay the user runs. A setting of this device, not part of
    /// what a Home hands out.
    #[serde(skip)]
    pub ca_pem: Option<String>,
    /// The user named no address in the local network, so none is tried.
    #[serde(skip)]
    pub relay_only: bool,
}

impl RelayCredential {
    pub fn new(route: RelayRoute, ticket: String) -> Self {
        Self { route, ticket, ca_pem: None, relay_only: false }
    }
}

/// Reads the certificates of a relay's own authority. Anything else in there is refused, above
/// all a private key.
pub fn relay_ca_roots(pem: &str) -> Result<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    for item in rustls_pemfile::read_all(&mut pem.as_bytes()) {
        let Ok(rustls_pemfile::Item::X509Certificate(cert)) = item else {
            return Err(NetError::TlsUntrusted("the relay CA may only contain certificates".into()));
        };
        x509_parser::parse_x509_certificate(&cert)
            .ok()
            .filter(|(rest, _)| rest.is_empty())
            .ok_or_else(|| NetError::TlsUntrusted("the relay CA is not an X.509 certificate".into()))?;
        store.add(cert).map_err(|_| NetError::TlsUntrusted("invalid outer relay root".into()))?;
    }
    if store.is_empty() {
        return Err(NetError::TlsUntrusted("the relay CA contains no certificate".into()));
    }
    Ok(store)
}

impl fmt::Debug for RelayCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayCredential").field("route", &self.route).finish_non_exhaustive()
    }
}

impl RelayRoute {
    pub fn validate(&self) -> Result<()> {
        if self.home_route_id.is_empty()
            || self.home_route_id.len() > 128
            || !self.home_route_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Err(NetError::Invalid("invalid Home route id".into()));
        }
        self.origin().map(|_| ())
    }

    /// Whether somebody agreed to a relay without TLS is asked where the address is entered. Here
    /// it is only certain that such a connection stays on this computer.
    fn origin(&self) -> Result<Origin> {
        Origin::parse(&self.relay_url, ["wss", "ws"], true).map_err(NetError::Invalid)
    }

    async fn connect_outer(&self, server_role: &str, relay_ca_pem: Option<&str>) -> Result<(String, Outer)> {
        self.validate()?;
        let Origin { secure, host, port, .. } = &self.origin()?;
        let endpoint =
            format!("{}/v1/relay/{server_role}/{}", self.relay_url.trim_end_matches('/'), self.home_route_id);
        let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host.as_str(), *port)))
            .await
            .map_err(|_| NetError::Network("outer relay connect timed out".into()))??;
        if !*secure {
            return Ok((endpoint, Outer::Loopback(tcp)));
        }
        let installed_roots;
        let roots = if let Some(pem) = relay_ca_pem {
            pem
        } else if let Some(path) = std::env::var_os("WOVRA_RELAY_CA_FILE") {
            installed_roots = std::fs::read_to_string(path)?;
            &installed_roots
        } else {
            RELAY_ROOTS
        };
        let store = relay_ca_roots(roots)?;
        let config = rustls::ClientConfig::builder_with_provider(crate::pki::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| NetError::TlsUntrusted("cannot configure outer TLS 1.3".into()))?
            .with_root_certificates(store)
            .with_no_client_auth();
        let name = server_name_for_addr(&self.origin()?.authority())?;
        let tls = tokio::time::timeout(
            Duration::from_secs(5),
            TlsConnector::from(Arc::new(config)).connect(name, tcp),
        )
        .await
        .map_err(|_| NetError::Network("outer relay TLS handshake timed out".into()))?
        .map_err(|_| NetError::TlsUntrusted("outer relay TLS verification failed".into()))?;
        Ok((endpoint, Outer::Tls(Box::new(tls))))
    }

    pub(crate) async fn register(
        &self,
        key: &HomeRegistrationKey,
        relay_ca_pem: Option<&str>,
    ) -> Result<RelayHomeClient> {
        let (url, stream) = self.connect_outer("home", relay_ca_pem).await?;
        let result = match stream {
            Outer::Loopback(stream) => {
                RelayHomeClient::connect_stream(
                    stream,
                    &url,
                    &self.home_route_id,
                    1,
                    key,
                    MuxConfig::default(),
                )
                .await
            }
            Outer::Tls(stream) => {
                RelayHomeClient::connect_stream(
                    stream,
                    &url,
                    &self.home_route_id,
                    1,
                    key,
                    MuxConfig::default(),
                )
                .await
            }
        };
        result.map_err(|error| NetError::Network(format!("relay registration failed: {error}")))
    }
}

enum Outer {
    Loopback(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

struct ConfiguredRelay {
    credential: RelayCredential,
    relay_ca_pem: Option<String>,
    purpose: TicketPurpose,
    client: tokio::sync::Mutex<Option<Arc<RelayClient>>>,
}

impl ConfiguredRelay {
    async fn open(&self) -> Result<Transport> {
        let mut state = self.client.lock().await;
        if let Some(client) = state.as_ref()
            && let Ok(stream) = client.open_stream(self.purpose).await
        {
            return Ok(Transport::Relay { stream: Box::new(stream), _owner: Some(Arc::clone(client)) });
        }
        *state = None;
        let route = &self.credential.route;
        let (url, stream) = route.connect_outer("client", self.relay_ca_pem.as_deref()).await?;
        let ticket = RedactedTicket::new(self.credential.ticket.as_str());
        let result = match stream {
            Outer::Loopback(stream) => {
                RelayClient::connect_stream(
                    stream,
                    &url,
                    &route.home_route_id,
                    &ticket,
                    self.purpose,
                    TicketTransport::Header,
                    MuxConfig::default(),
                )
                .await
            }
            Outer::Tls(stream) => {
                RelayClient::connect_stream(
                    stream,
                    &url,
                    &route.home_route_id,
                    &ticket,
                    self.purpose,
                    TicketTransport::Header,
                    MuxConfig::default(),
                )
                .await
            }
        };
        let client =
            Arc::new(result.map_err(|error| NetError::Network(format!("relay connection failed: {error}")))?);
        let stream = client
            .open_stream(self.purpose)
            .await
            .map_err(|error| NetError::Network(format!("relay open failed: {error}")))?;
        *state = Some(Arc::clone(&client));
        Ok(Transport::Relay { stream: Box::new(stream), _owner: Some(client) })
    }
}

enum RelayBackend {
    Connected(Arc<RelayClient>),
    Configured(Box<ConfiguredRelay>),
}

impl Transport {
    pub(crate) fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok(),
            Self::Relay { .. } => None,
        }
    }

    fn read(&mut self) -> Pin<&mut (dyn AsyncRead + Unpin)> {
        match self {
            Self::Tcp(stream) => Pin::new(stream),
            Self::Relay { stream, .. } => Pin::new(stream.as_mut()),
        }
    }

    fn write(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        match self {
            Self::Tcp(stream) => Pin::new(stream),
            Self::Relay { stream, .. } => Pin::new(stream.as_mut()),
        }
    }
}

impl AsyncRead for Transport {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.get_mut().read().poll_read(cx, buf)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.get_mut().write().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write().poll_shutdown(cx)
    }
}

/// Selects LAN first, then a relay connected with the corresponding outer route ticket.
pub struct RouteSelector {
    relay: RelayBackend,
    relay_only: bool,
    lan_timeout: Duration,
    lan_hysteresis: Duration,
    next_lan_attempt: Mutex<Option<Instant>>,
    /// Whether the latest connection went through the relay.
    last_was_relay: Mutex<Option<bool>>,
}

impl fmt::Debug for RouteSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteSelector")
            .field("lan_timeout", &self.lan_timeout)
            .field("lan_hysteresis", &self.lan_hysteresis)
            .finish_non_exhaustive()
    }
}

impl RouteSelector {
    pub fn new(relay: RelayClient, lan_timeout: Duration, lan_hysteresis: Duration) -> Self {
        Self {
            relay: RelayBackend::Connected(Arc::new(relay)),
            relay_only: false,
            lan_timeout,
            lan_hysteresis,
            next_lan_attempt: Mutex::new(None),
            last_was_relay: Mutex::new(None),
        }
    }

    pub fn configured(
        credential: RelayCredential,
        purpose: TicketPurpose,
        relay_ca_pem: Option<String>,
    ) -> Result<Self> {
        credential.route.validate()?;
        if credential.ticket.is_empty() {
            return Err(NetError::Invalid("relay ticket is missing".into()));
        }
        Ok(Self {
            relay_only: credential.relay_only,
            relay: RelayBackend::Configured(Box::new(ConfiguredRelay {
                relay_ca_pem: relay_ca_pem.or_else(|| credential.ca_pem.clone()),
                credential,
                purpose,
                client: tokio::sync::Mutex::new(None),
            })),
            lan_timeout: Duration::from_millis(700),
            lan_hysteresis: Duration::from_secs(15),
            next_lan_attempt: Mutex::new(None),
            last_was_relay: Mutex::new(None),
        })
    }

    fn used(&self, relay: bool) {
        *self.last_was_relay.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(relay);
    }

    /// Whether the latest connection went through the relay. `None` before the first one.
    pub fn last_was_relay(&self) -> Option<bool> {
        *self.last_was_relay.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    pub(crate) fn matches_pairing_credential(&self, route: &str, ticket: &str) -> bool {
        match &self.relay {
            RelayBackend::Connected(relay) => {
                relay.matches_credential(route, &RedactedTicket::new(ticket), TicketPurpose::Pairing)
            }
            RelayBackend::Configured(relay) => {
                relay.purpose == TicketPurpose::Pairing
                    && relay.credential.route.home_route_id == route
                    && relay.credential.ticket == ticket
            }
        }
    }

    /// Runs only connection setup on each candidate. Application messages are sent once, on
    /// the authenticated stream returned by the successful route.
    pub(crate) async fn connect<T, F, Fut>(
        &self,
        lan_addr: &str,
        purpose: TicketPurpose,
        establish: F,
    ) -> Result<T>
    where
        F: Fn(Transport) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let probe_lan = !self.relay_only
            && self
                .next_lan_attempt
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .is_none_or(|next| Instant::now() >= next);
        let lan = || async { establish(Transport::Tcp(TcpStream::connect(lan_addr).await?)).await };
        if probe_lan {
            match tokio::time::timeout(self.lan_timeout, lan()).await {
                Ok(Ok(stream)) => {
                    self.used(false);
                    *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                    return Ok(stream);
                }
                Ok(Err(error @ NetError::DeviceRevoked(_))) => return Err(error),
                _ => {}
            }
            *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) =
                Instant::now().checked_add(self.lan_hysteresis);
        }

        let relay = async {
            let stream = match &self.relay {
                RelayBackend::Connected(relay) => Transport::Relay {
                    stream: Box::new(
                        relay
                            .open_stream(purpose)
                            .await
                            .map_err(|error| NetError::Network(format!("relay open failed: {error}")))?,
                    ),
                    _owner: Some(Arc::clone(relay)),
                },
                RelayBackend::Configured(relay) if relay.purpose == purpose => relay.open().await?,
                RelayBackend::Configured(_) => {
                    return Err(NetError::PermissionDenied("relay ticket purpose differs".into()));
                }
            };
            establish(stream).await
        };
        let relay_result = relay.await;
        if relay_result.is_ok() {
            self.used(true);
        }
        if relay_result.is_err() && !probe_lan && !self.relay_only {
            // With the relay unavailable, a now-healthy LAN can recover immediately.
            match tokio::time::timeout(self.lan_timeout, lan()).await {
                Ok(Ok(stream)) => {
                    self.used(false);
                    *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                    return Ok(stream);
                }
                Ok(Err(error @ NetError::DeviceRevoked(_))) => return Err(error),
                _ => {}
            }
        }
        relay_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_ca_consists_of_real_certificates() {
        let ca = || rcgen::generate_simple_self_signed(vec!["relay.example".into()]).unwrap();
        let (one, two) = (ca(), ca().cert.pem());
        let pem = one.cert.pem();
        assert_eq!(relay_ca_roots(&pem).unwrap().len(), 1);
        assert_eq!(relay_ca_roots(&format!("{pem}\n{two}")).unwrap().len(), 2);
        let fake = "-----BEGIN CERTIFICATE-----\nAAECAw==\n-----END CERTIFICATE-----\n";
        let key = one.key_pair.serialize_pem();
        for bad in
            ["", "x", fake, &key, &format!("{pem}{key}"), &format!("{pem}{fake}"), &pem[..pem.len() - 40]]
        {
            assert!(relay_ca_roots(bad).is_err(), "{bad}");
        }
    }
}
