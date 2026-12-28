//! Home and Client connectors for the zero-trust blind relay (`wovra-relay`).
//!
//! Both connectors work over TCP (`connect_tcp`) or any pre-wrapped TLS/WSS transport
//! (`connect_stream`) implementing `AsyncRead + AsyncWrite + Unpin + Send + 'static`.
//!
//! Route tickets are NEVER placed in URL query strings: clients select between
//! `TicketTransport::Header` (`X-Wovra-Route-Ticket`) and `TicketTransport::FirstControlFrame`.

use crate::{
    auth::{
        HEADER_ROUTE_TICKET, HEADER_TICKET_PURPOSE, HomeRegistrationKey, IssuedTicketRecord,
        RedactedTicket, RouteRotationResult, TicketPurpose, now_wall_ms,
    },
    error::{RelayError, Result},
    frame::{ControlMessage, Frame, OpenMeta, ResetCode},
    mux::{MuxConfig, MuxSession, RelayByteStream},
};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
    task::JoinHandle,
};
use tokio_tungstenite::{
    client_async,
    tungstenite::client::IntoClientRequest,
};

/// How the client delivers its route ticket to the blind relay (NEVER in URL query strings!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketTransport {
    /// Pass ticket via `X-Wovra-Route-Ticket` HTTP upgrade header.
    Header,
    /// Pass ticket via the first WebSocket `ControlMessage::ClientAuth` control frame.
    FirstControlFrame,
}

/// Incoming bidirectional ciphertext stream accepted by Home from a client via the relay.
pub struct IncomingRelayStream {
    pub stream: RelayByteStream,
    pub ticket_id: Option<String>,
    pub purpose: TicketPurpose,
    pub route_gen: Option<u64>,
}

/// Home-side relay client: performs Ed25519 registration, pushes authoritative `RevocationSync`,
/// issues/revokes per-device tickets, rotates `route_gen`, and accepts incoming ciphertext streams.
pub struct RelayHomeClient {
    home_route_id: String,
    route_gen: u64,
    mux: MuxSession,
    ctrl_rx: mpsc::Receiver<ControlMessage>,
    incoming_rx: mpsc::Receiver<IncomingRelayStream>,
    accept_task: JoinHandle<()>,
}

impl RelayHomeClient {
    /// Connect Home over TCP to `ws://<addr>/v1/relay/home/<home_route_id>` and complete Ed25519
    /// challenge-response registration.
    ///
    /// Note: After `connect_tcp`, the relay is in `RelayState::AwaitingRevocationSync` until Home
    /// calls [`RelayHomeClient::sync_revocations`].
    pub async fn connect_tcp(
        addr: SocketAddr,
        home_route_id: impl Into<String>,
        route_gen: u64,
        key: &HomeRegistrationKey,
        cfg: MuxConfig,
    ) -> Result<Self> {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let home_route_id = home_route_id.into();
        let url = format!("ws://{addr}/v1/relay/home/{home_route_id}");
        Self::connect_stream(tcp, &url, home_route_id, route_gen, key, cfg).await
    }

    /// Connect Home over an arbitrary stream (e.g. `tokio_rustls::client::TlsStream<TcpStream>`
    /// for WSS) and complete Ed25519 challenge-response registration.
    pub async fn connect_stream<S>(
        stream: S,
        url: &str,
        home_route_id: impl Into<String>,
        route_gen: u64,
        key: &HomeRegistrationKey,
        cfg: MuxConfig,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let home_route_id = home_route_id.into();
        let request = url
            .into_client_request()
            .map_err(|e| RelayError::Protocol(format!("invalid relay URL: {e}")))?;

        let (ws, _) = tokio::time::timeout(cfg.handshake_timeout, client_async(request, stream))
            .await
            .map_err(|_| RelayError::Timeout("home websocket upgrade"))??;

        let (mux, mut incoming_opens, mut ctrl_rx) = MuxSession::spawn(ws, cfg.clone(), 1, None)?;

        // Wait for RegisterHomeChallenge from relay.
        let challenge_nonce = match tokio::time::timeout(cfg.handshake_timeout, ctrl_rx.recv())
            .await
            .map_err(|_| RelayError::Timeout("home registration challenge"))?
        {
            Some(ControlMessage::RegisterHomeChallenge {
                challenge_nonce, ..
            }) => challenge_nonce,
            Some(ControlMessage::ControlError { reason, .. }) => {
                return Err(RelayError::AuthFailed(reason));
            }
            Some(other) => {
                return Err(RelayError::Protocol(format!(
                    "unexpected message before challenge: {other:?}"
                )));
            }
            None => return Err(RelayError::Closed),
        };

        let proof = key.sign_registration(
            home_route_id.clone(),
            route_gen,
            now_wall_ms(),
            challenge_nonce,
        );
        mux.send_control(ControlMessage::RegisterHome { proof })?;

        // Wait for RegisterHomeAck.
        match tokio::time::timeout(cfg.handshake_timeout, ctrl_rx.recv())
            .await
            .map_err(|_| RelayError::Timeout("home registration ack"))?
        {
            Some(ControlMessage::RegisterHomeAck { .. }) => {}
            Some(ControlMessage::ControlError { reason, .. }) => {
                return Err(RelayError::AuthFailed(reason));
            }
            Some(other) => {
                return Err(RelayError::Protocol(format!(
                    "unexpected message awaiting RegisterHomeAck: {other:?}"
                )));
            }
            None => return Err(RelayError::Closed),
        }

        let (incoming_tx, incoming_rx) = mpsc::channel(cfg.control_queue_capacity.max(32));
        let accept_task = tokio::spawn(async move {
            while let Some(req) = incoming_opens.recv().await {
                let meta = req.meta.clone();
                if let Ok(stream) = req.accept()
                    && incoming_tx
                        .send(IncomingRelayStream {
                            stream,
                            ticket_id: meta.ticket_id,
                            purpose: meta.purpose,
                            route_gen: meta.route_gen,
                        })
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });

        Ok(Self {
            home_route_id,
            route_gen,
            mux,
            ctrl_rx,
            incoming_rx,
            accept_task,
        })
    }

    /// Push the authoritative `RevocationSync` snapshot to unlock `RelayState::Active`.
    pub async fn sync_revocations(
        &mut self,
        sync_seq: u64,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
    ) -> Result<bool> {
        self.mux.send_control(ControlMessage::RevocationSync {
            home_route_id: self.home_route_id.clone(),
            route_gen: self.route_gen,
            sync_seq,
            revoked_ticket_ids,
            active_tickets,
        })?;
        match self.ctrl_rx.recv().await {
            Some(ControlMessage::RevocationSyncAck { active, .. }) => Ok(active),
            Some(ControlMessage::ControlError { reason, .. }) => Err(RelayError::Protocol(reason)),
            Some(other) => Err(RelayError::Protocol(format!(
                "unexpected reply to RevocationSync: {other:?}"
            ))),
            None => Err(RelayError::Closed),
        }
    }

    /// Register a newly issued ticket hash (`device_route_ticket` or `pairing_route_ticket`).
    pub async fn issue_ticket(&mut self, ticket: IssuedTicketRecord) -> Result<()> {
        self.mux
            .send_control(ControlMessage::IssueTicket { ticket })?;
        match self.ctrl_rx.recv().await {
            Some(ControlMessage::IssueTicketAck { .. }) => Ok(()),
            Some(ControlMessage::ControlError { reason, .. }) => {
                Err(RelayError::TicketScopeViolation(reason))
            }
            Some(other) => Err(RelayError::Protocol(format!(
                "unexpected reply to IssueTicket: {other:?}"
            ))),
            None => Err(RelayError::Closed),
        }
    }

    /// Single-device ticket revocation. Terminates ONLY active streams owned by `ticket_id`.
    /// Returns the number of terminated streams.
    pub async fn revoke_ticket(
        &mut self,
        ticket_id: impl Into<String>,
        reason: Option<String>,
    ) -> Result<u32> {
        self.mux.send_control(ControlMessage::RevokeTicket {
            ticket_id: ticket_id.into(),
            reason,
        })?;
        match self.ctrl_rx.recv().await {
            Some(ControlMessage::RevokeTicketAck {
                terminated_streams, ..
            }) => Ok(terminated_streams),
            Some(ControlMessage::ControlError { reason, .. }) => Err(RelayError::Protocol(reason)),
            Some(other) => Err(RelayError::Protocol(format!(
                "unexpected reply to RevokeTicket: {other:?}"
            ))),
            None => Err(RelayError::Closed),
        }
    }

    /// Planned `route_gen` rotation with bounded overlap window and durable ack.
    pub async fn rotate_route_gen(
        &mut self,
        new_route_gen: u64,
        overlap_window_ms: u64,
    ) -> Result<RouteRotationResult> {
        self.mux.send_control(ControlMessage::RotateRouteGen {
            new_route_gen,
            overlap_window_ms,
        })?;
        match self.ctrl_rx.recv().await {
            Some(ControlMessage::RotateRouteGenAck {
                active_route_gen,
                previous_route_gen,
                overlap_until_ms,
                durable_ack_id,
            }) => {
                self.route_gen = active_route_gen;
                Ok(RouteRotationResult {
                    active_route_gen,
                    previous_route_gen,
                    overlap_until_ms,
                    durable_ack_id,
                })
            }
            Some(ControlMessage::ControlError { reason, .. }) => Err(RelayError::Protocol(reason)),
            Some(other) => Err(RelayError::Protocol(format!(
                "unexpected reply to RotateRouteGen: {other:?}"
            ))),
            None => Err(RelayError::Closed),
        }
    }

    /// Accept the next incoming ciphertext stream forwarded by the blind relay.
    pub async fn accept_stream(&mut self) -> Option<IncomingRelayStream> {
        self.incoming_rx.recv().await
    }

    /// Split off the incoming stream receiver so one task can accept streams while another
    /// task issues/revokes tickets or rotates `route_gen` concurrently.
    pub fn incoming_receiver_mut(&mut self) -> &mut mpsc::Receiver<IncomingRelayStream> {
        &mut self.incoming_rx
    }

    pub fn active_stream_count(&self) -> usize {
        self.mux.active_stream_count()
    }

    pub fn close(&self) {
        self.mux.close();
    }
}

impl Drop for RelayHomeClient {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Device or pairing client connector to the zero-trust blind relay.
pub struct RelayClient {
    ticket_id: String,
    route_gen: u64,
    purpose: TicketPurpose,
    mux: MuxSession,
    _ctrl_rx: mpsc::Receiver<ControlMessage>,
    reject_opens_task: JoinHandle<()>,
}

impl RelayClient {
    /// Connect to `ws://<addr>/v1/relay/client/<home_route_id>` authenticating via
    /// `X-Wovra-Route-Ticket` header or first `ClientAuth` control frame (NEVER URL query).
    pub async fn connect_tcp(
        addr: SocketAddr,
        home_route_id: impl Into<String>,
        ticket: &RedactedTicket,
        purpose: TicketPurpose,
        transport: TicketTransport,
        cfg: MuxConfig,
    ) -> Result<Self> {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let home_route_id = home_route_id.into();
        let url = format!("ws://{addr}/v1/relay/client/{home_route_id}");
        Self::connect_stream(tcp, &url, home_route_id, ticket, purpose, transport, cfg).await
    }

    /// Connect over an arbitrary stream (e.g. `tokio_rustls::client::TlsStream<TcpStream>` for WSS).
    pub async fn connect_stream<S>(
        stream: S,
        url: &str,
        home_route_id: impl Into<String>,
        ticket: &RedactedTicket,
        purpose: TicketPurpose,
        transport: TicketTransport,
        cfg: MuxConfig,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let home_route_id = home_route_id.into();
        let mut request = url
            .into_client_request()
            .map_err(|e| RelayError::Protocol(format!("invalid relay URL: {e}")))?;

        if transport == TicketTransport::Header {
            let val = http::HeaderValue::from_str(ticket.expose_secret())
                .map_err(|_| RelayError::Protocol("invalid ticket header characters".into()))?;
            request.headers_mut().insert(HEADER_ROUTE_TICKET, val);
            request.headers_mut().insert(
                HEADER_TICKET_PURPOSE,
                http::HeaderValue::from_static(purpose.as_header_value()),
            );
        }

        let (ws, _) = tokio::time::timeout(cfg.handshake_timeout, client_async(request, stream))
            .await
            .map_err(|_| RelayError::Timeout("client websocket upgrade"))??;

        let (mux, mut incoming_opens, mut ctrl_rx) = MuxSession::spawn(ws, cfg.clone(), 1, None)?;

        let reject_opens_task = tokio::spawn(async move {
            while let Some(req) = incoming_opens.recv().await {
                req.reject(
                    ResetCode::ProtocolError,
                    "relay cannot initiate inbound streams to client",
                );
            }
        });

        if transport == TicketTransport::FirstControlFrame {
            mux.send_control(ControlMessage::ClientAuth {
                home_route_id,
                ticket: ticket.expose_secret().to_string(),
                purpose,
            })?;
        }

        // Wait for ClientAuthAck or ClientAuthReject.
        let auth_reply = tokio::time::timeout(cfg.handshake_timeout, ctrl_rx.recv())
            .await
            .map_err(|_| RelayError::Timeout("client auth reply"))?;

        let (ticket_id, route_gen, acked_purpose) = match auth_reply {
            Some(ControlMessage::ClientAuthAck {
                ticket_id,
                route_gen,
                purpose,
            }) => (ticket_id, route_gen, purpose),
            Some(ControlMessage::ClientAuthReject { code, reason }) => {
                reject_opens_task.abort();
                return Err(match code {
                    ResetCode::RelayRecovering => RelayError::RelayRecovering,
                    ResetCode::TicketRevoked => RelayError::TicketRevoked {
                        ticket_id: ticket.redacted_tag(),
                    },
                    ResetCode::TicketScopeViolation => RelayError::TicketScopeViolation(reason),
                    ResetCode::RateLimited => RelayError::RateLimited {
                        scope: "pairing_route_ticket",
                    },
                    _ => RelayError::AuthFailed(reason),
                });
            }
            Some(other) => {
                reject_opens_task.abort();
                return Err(RelayError::Protocol(format!(
                    "unexpected message during client auth: {other:?}"
                )));
            }
            None => {
                reject_opens_task.abort();
                return Err(RelayError::Closed);
            }
        };

        Ok(Self {
            ticket_id,
            route_gen,
            purpose: acked_purpose,
            mux,
            _ctrl_rx: ctrl_rx,
            reject_opens_task,
        })
    }

    pub fn ticket_id(&self) -> &str {
        &self.ticket_id
    }

    pub fn route_gen(&self) -> u64 {
        self.route_gen
    }

    pub fn purpose(&self) -> TicketPurpose {
        self.purpose
    }

    /// Open a new bidirectional ciphertext stream (`RelayByteStream`) with monotonic `stream_gen`.
    pub async fn open_stream(&self, purpose: TicketPurpose) -> Result<RelayByteStream> {
        self.mux
            .open_stream(OpenMeta {
                purpose,
                ticket_id: None,
                route_gen: Some(self.route_gen),
            })
            .await
    }

    /// Open a stream with explicit `(stream_id, stream_gen)` for chaos tests verifying stale or
    /// out-of-order `stream_gen` rejection.
    pub async fn open_stream_with_id_gen(
        &self,
        stream_id: u32,
        stream_gen: u64,
        purpose: TicketPurpose,
    ) -> Result<RelayByteStream> {
        self.mux
            .open_stream_with_id_gen(
                stream_id,
                stream_gen,
                OpenMeta {
                    purpose,
                    ticket_id: None,
                    route_gen: Some(self.route_gen),
                },
            )
            .await
    }

    /// Inject a raw wire frame onto the client's connection (for chaos testing stale frames).
    pub fn send_raw_frame(&self, frame: Frame) -> Result<()> {
        self.mux.send_raw_frame(frame)
    }

    pub fn active_stream_count(&self) -> usize {
        self.mux.active_stream_count()
    }

    pub fn close(&self) {
        self.mux.close();
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        self.reject_opens_task.abort();
    }
}
