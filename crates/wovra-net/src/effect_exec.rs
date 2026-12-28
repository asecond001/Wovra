//! Executes a committed ExternalRemote send on Home.

use crate::{NetError, Result, http1::send_http_request, pki::server_name_for_addr};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::http;
use wovra_core::home::{CanonicalEffectRequest, EffectKind, RemoteOutcome};
use wovra_protocol::{hex, sha256};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The HTTP parameters frozen in an approved `CanonicalEffectRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpEffectPayload {
    pub method: HttpEffectMethod,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpEffectMethod {
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpEffectMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// Holds trust roots configured by Home. An HTTPS target uses the configured verifier.
#[derive(Debug, Default)]
pub struct ExternalEffectExecutor {
    tls: Option<Arc<ClientConfig>>,
}

impl ExternalEffectExecutor {
    pub fn with_tls_config(tls: Arc<ClientConfig>) -> Self {
        Self { tls: Some(tls) }
    }

    pub(crate) fn prepare(&self, request: &CanonicalEffectRequest) -> Result<PreparedRequest> {
        if request.kind != EffectKind::ExternalRemote {
            return Err(NetError::Invalid("expected an ExternalRemote request".into()));
        }
        let target: http::Uri =
            request.target.parse().map_err(|_| NetError::Invalid("invalid HTTP effect target".into()))?;
        let authority = target
            .authority()
            .filter(|authority| !authority.as_str().contains('@'))
            .ok_or_else(|| NetError::Invalid("HTTP effect target needs an authority".into()))?;
        let secure = match target.scheme_str() {
            Some("https") if self.tls.is_some() => true,
            Some("http") => false,
            _ => return Err(NetError::Invalid("HTTP effect target needs a supported scheme".into())),
        };
        let domain = authority.host().trim_start_matches('[').trim_end_matches(']');
        let port = authority.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let payload: HttpEffectPayload = serde_json::from_slice(&request.canonical_payload)?;
        let expected_old = if request.expected_old.is_empty() {
            None
        } else {
            http::HeaderValue::from_str(&request.expected_old)
                .map_err(|_| NetError::Invalid("invalid HTTP effect precondition".into()))?;
            Some(request.expected_old.clone())
        };
        Ok(PreparedRequest {
            host: authority.to_string(),
            domain: domain.to_owned(),
            port,
            secure,
            path: target.path_and_query().map_or("/", http::uri::PathAndQuery::as_str).to_owned(),
            payload,
            expected_old,
        })
    }

    pub(crate) async fn send(&self, request: PreparedRequest, intent: &str, send_gen: u64) -> RemoteOutcome {
        match self.send_http(request, intent, send_gen).await {
            Ok(response) if (200..300).contains(&response.status) => RemoteOutcome::Done {
                receipt: format!("http:{}:{}", response.status, hex(&sha256(&response.body))),
            },
            // Even a 404 can leave the outcome uncertain. Without positive evidence, freeze
            // the intent and leave its budget held for reconciliation.
            Ok(_) | Err(_) => RemoteOutcome::NoResponse,
        }
    }

    async fn send_http(
        &self,
        request: PreparedRequest,
        intent: &str,
        send_gen: u64,
    ) -> Result<crate::http1::HttpResponse> {
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((request.domain.as_str(), request.port)),
        )
        .await
        .map_err(|_| NetError::Network("external HTTP connect timed out".into()))??;
        let generation = send_gen.to_string();
        let mut headers = vec![
            ("Content-Type", "application/octet-stream"),
            ("Idempotency-Key", intent),
            ("X-Wovra-Send-Generation", generation.as_str()),
        ];
        if let Some(precondition) = &request.expected_old {
            headers.push(("If-Match", precondition));
        }
        let method = request.payload.method.as_str();
        let body = &request.payload.body;
        if request.secure {
            let cfg = self
                .tls
                .clone()
                .ok_or_else(|| NetError::TlsUntrusted("effect TLS roots unavailable".into()))?;
            let name = server_name_for_addr(&request.host)?;
            let mut tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(cfg).connect(name, tcp))
                .await
                .map_err(|_| NetError::Network("external HTTPS handshake timed out".into()))??;
            send_http_request(
                &mut tls,
                method,
                &request.path,
                &request.host,
                &headers,
                body,
                MAX_RESPONSE_BYTES,
            )
            .await
        } else {
            let mut tcp = tcp;
            send_http_request(
                &mut tcp,
                method,
                &request.path,
                &request.host,
                &headers,
                body,
                MAX_RESPONSE_BYTES,
            )
            .await
        }
    }
}

pub(crate) struct PreparedRequest {
    host: String,
    domain: String,
    port: u16,
    secure: bool,
    path: String,
    payload: HttpEffectPayload,
    expected_old: Option<String>,
}
