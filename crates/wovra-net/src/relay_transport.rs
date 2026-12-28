//! Direct LAN and blind relay connections carry the same inner TLS byte stream.

use crate::{NetError, Result};
use std::{
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use wovra_relay::{RedactedTicket, RelayByteStream, RelayClient, TicketPurpose};

pub(crate) enum Transport {
    Tcp(TcpStream),
    Relay(Box<RelayByteStream>),
}

impl Transport {
    pub(crate) fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok(),
            Self::Relay(_) => None,
        }
    }

    fn read(&mut self) -> Pin<&mut (dyn AsyncRead + Unpin)> {
        match self {
            Self::Tcp(stream) => Pin::new(stream),
            Self::Relay(stream) => Pin::new(stream.as_mut()),
        }
    }

    fn write(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        match self {
            Self::Tcp(stream) => Pin::new(stream),
            Self::Relay(stream) => Pin::new(stream.as_mut()),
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
    relay: RelayClient,
    lan_timeout: Duration,
    lan_hysteresis: Duration,
    next_lan_attempt: Mutex<Option<Instant>>,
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
        Self { relay, lan_timeout, lan_hysteresis, next_lan_attempt: Mutex::new(None) }
    }

    pub(crate) fn matches_pairing_credential(&self, route: &str, ticket: &str) -> bool {
        self.relay.matches_credential(route, &RedactedTicket::new(ticket), TicketPurpose::Pairing)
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
        let probe_lan = self
            .next_lan_attempt
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_none_or(|next| Instant::now() >= next);
        let lan = || async { establish(Transport::Tcp(TcpStream::connect(lan_addr).await?)).await };
        if probe_lan {
            if let Ok(Ok(stream)) = tokio::time::timeout(self.lan_timeout, lan()).await {
                *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                return Ok(stream);
            }
            *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) =
                Instant::now().checked_add(self.lan_hysteresis);
        }

        let relay = async {
            let stream = self
                .relay
                .open_stream(purpose)
                .await
                .map_err(|error| NetError::Network(format!("relay open failed: {error}")))?;
            establish(Transport::Relay(Box::new(stream))).await
        };
        let relay_result = relay.await;
        if relay_result.is_err() && !probe_lan {
            // With the relay unavailable, a now-healthy LAN can recover immediately.
            if let Ok(Ok(stream)) = tokio::time::timeout(self.lan_timeout, lan()).await {
                *self.next_lan_attempt.lock().unwrap_or_else(|poison| poison.into_inner()) = None;
                return Ok(stream);
            }
        }
        relay_result
    }
}
