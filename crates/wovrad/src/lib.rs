//! `wovrad`: local background daemon holding a Wovra Replica and serving
//! desktop clients over an owner-only Unix domain socket using varint
//! length-prefixed `local.proto` frames and peer-UID verification.

#[allow(clippy::all)]
pub mod local_v1 {
    include!(concat!(env!("OUT_DIR"), "/wovra.local.v1.rs"));
}

mod m1_rpc;

use local_v1::{
    Block, BlockAuthor, BlockChange, BlockChangeKind, BubbleResponse, BubbleState, BubblesResponse,
    CancelOutcome, CancelResponse, DraftResponse, ErrorResponse, FrameResponse, FramesResponse,
    LocalErrorCode, LocalRequest, LocalResponse, M1CallResponse, NextKind, NextResponse,
    OkResponse, OrdRange, PageResponse, PendingBubble, PingResponse, ScrubResponse, StatsResponse,
    local_request::Body as ReqBody, local_response::Body as ResBody,
};
use prost::Message;
use std::{
    fs,
    io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::RwLock,
};
use wovra_client::{
    BlockAuthor as CAuthor, BlockChangeKind as CChangeKind, BubbleState as CBubbleState,
    CancelOutcome as CCancelOutcome, ClientError, ClientNext, FollowUpRequest, OpenConfig,
    PendingBubble as CPendingBubble, SendRequest, WovraClient,
};
use wovra_m1::M1Engine;

/// Upper bound for one local IPC frame (4 MiB; covers a 200-block page safely).
pub const MAX_LOCAL_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("decode: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("frame length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("malformed varint length prefix")]
    MalformedLength,
    #[error("peer uid {peer} does not match daemon uid {expected}")]
    UnauthorizedPeer { peer: u32, expected: u32 },
    #[error("unexpected EOF")]
    Eof,
}

/// Encodes one protobuf message with a varint length prefix.
pub fn encode_frame<M: Message>(msg: &M) -> Result<Vec<u8>, IpcError> {
    let payload = msg.encode_to_vec();
    if payload.len() > MAX_LOCAL_FRAME {
        return Err(IpcError::FrameTooLarge { len: payload.len(), max: MAX_LOCAL_FRAME });
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    prost::encoding::encode_varint(payload.len() as u64, &mut out);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Reads one varint length-prefixed protobuf message, rejecting oversized frames
/// before allocating their payload buffer.
pub async fn read_frame<R: AsyncRead + Unpin, M: Message + Default>(
    reader: &mut R,
) -> Result<Option<M>, IpcError> {
    let mut len: u64 = 0;
    let mut shift = 0u32;
    for i in 0..5 {
        let mut b = [0u8; 1];
        match reader.read(&mut b).await? {
            0 if i == 0 => return Ok(None),
            0 => return Err(IpcError::Eof),
            _ => {}
        }
        len |= u64::from(b[0] & 0x7f) << shift;
        if b[0] & 0x80 == 0 {
            let len = len as usize;
            if len > MAX_LOCAL_FRAME {
                return Err(IpcError::FrameTooLarge { len, max: MAX_LOCAL_FRAME });
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            return Ok(Some(M::decode(&buf[..])?));
        }
        shift += 7;
    }
    Err(IpcError::MalformedLength)
}

pub async fn write_frame<W: AsyncWrite + Unpin, M: Message>(
    writer: &mut W,
    msg: &M,
) -> Result<(), IpcError> {
    let frame = encode_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Shared daemon state holding the open Replica and M1 workbench engine.
pub struct DaemonState {
    client: RwLock<Arc<WovraClient>>,
    m1: Arc<M1Engine>,
    workspace_dir: PathBuf,
    socket_path: PathBuf,
    expected_uid: u32,
}

impl DaemonState {
    pub fn open(
        db_path: impl AsRef<Path>,
        workspace: impl Into<String>,
        socket_path: impl AsRef<Path>,
    ) -> Result<Arc<Self>, ClientError> {
        let workspace = workspace.into();
        let cfg = OpenConfig { workspace: workspace.clone(), ..OpenConfig::default() };
        let client = WovraClient::open_with(db_path.as_ref(), cfg)?;
        let m1_dir = db_path
            .as_ref()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("m1");
        let m1 = M1Engine::open(&m1_dir, format!("local-{}", std::process::id()))
            .map_err(|e| ClientError::Storage(format!("m1 init failed: {e}")))?;
        let workspace_dir = std::env::var("WOVRA_WORKSPACE_DIR")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| {
                std::env::current_dir().unwrap_or_else(|_| m1_dir.clone())
            });
        Ok(Arc::new(Self {
            client: RwLock::new(Arc::new(client)),
            m1: Arc::new(m1),
            workspace_dir,
            socket_path: socket_path.as_ref().to_path_buf(),
            expected_uid: rustix::process::geteuid().as_raw(),
        }))
    }

    pub fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    async fn current_client(&self) -> Arc<WovraClient> {
        Arc::clone(&*self.client.read().await)
    }

    pub async fn dispatch(&self, req: LocalRequest) -> LocalResponse {
        let request_id = req.request_id;
        let body = match req.body {
            Some(b) => match self.handle_body(b).await {
                Ok(res) => res,
                Err(err) => map_error(err),
            },
            None => ResBody::Error(ErrorResponse {
                code: LocalErrorCode::Invalid as i32,
                message: "request body is empty".into(),
                found_version: 0,
                supported_version: 0,
            }),
        };
        LocalResponse { request_id, body: Some(body) }
    }

    async fn handle_body(&self, body: ReqBody) -> Result<ResBody, ClientError> {
        match body {
            ReqBody::Ping(_) => {
                let c = self.current_client().await;
                Ok(ResBody::Ping(PingResponse {
                    pid: std::process::id(),
                    workspace: c.workspace().to_owned(),
                    db_path: c.path().display().to_string(),
                    socket_path: self.socket_path.display().to_string(),
                }))
            }
            ReqBody::Open(r) => {
                let ws = if r.workspace.is_empty() { "w1".to_owned() } else { r.workspace };
                let path = PathBuf::from(r.path);
                let new_client = tokio::task::spawn_blocking(move || {
                    WovraClient::open_with(path, OpenConfig { workspace: ws, ..OpenConfig::default() })
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                *self.client.write().await = Arc::new(new_client);
                Ok(ResBody::Ok(OkResponse {}))
            }
            ReqBody::Page(r) => {
                let c = self.current_client().await;
                let before = r.has_before.then_some(r.before_ord);
                let limit = if r.limit == 0 { 60 } else { r.limit as usize };
                let page = tokio::task::spawn_blocking(move || c.page(&r.session, before, limit))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Page(PageResponse {
                    blocks: page
                        .blocks
                        .into_iter()
                        .map(|b| Block {
                            session: b.session,
                            block_id: b.block_id,
                            ord: b.ord,
                            rev: b.rev,
                            text: b.text,
                            sealed: b.sealed,
                            deleted: b.deleted,
                            author: match b.author {
                                CAuthor::Unspecified => BlockAuthor::Unspecified as i32,
                                CAuthor::User => BlockAuthor::User as i32,
                                CAuthor::Agent => BlockAuthor::Agent as i32,
                            },
                        })
                        .collect(),
                    gaps: page
                        .gaps
                        .into_iter()
                        .map(|g| OrdRange { start: g.start, end: g.end })
                        .collect(),
                    locked: page.locked,
                    has_more: page.has_more,
                }))
            }
            ReqBody::Bubbles(r) => {
                let c = self.current_client().await;
                let list = tokio::task::spawn_blocking(move || c.bubbles(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Bubbles(BubblesResponse {
                    bubbles: list.into_iter().map(to_proto_bubble).collect(),
                }))
            }
            ReqBody::Draft(r) => {
                let c = self.current_client().await;
                let draft = tokio::task::spawn_blocking(move || c.draft(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Draft(match draft {
                    Some(text) => DraftResponse { has_draft: true, text },
                    None => DraftResponse { has_draft: false, text: String::new() },
                }))
            }
            ReqBody::SaveDraft(r) => {
                let c = self.current_client().await;
                tokio::task::spawn_blocking(move || {
                    c.save_draft(&r.session, r.has_text.then_some(r.text.as_str()))
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Ok(OkResponse {}))
            }
            ReqBody::Send(r) => {
                let c = self.current_client().await;
                let bubble = tokio::task::spawn_blocking(move || {
                    c.send(SendRequest {
                        command_id: r.command_id,
                        session: r.session,
                        task: r.task,
                        text: r.text,
                        budget_units: r.budget_units,
                        pinned_runner: r.pinned_runner,
                        retry_safe: r.retry_safe,
                    })
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Bubble(BubbleResponse { bubble: Some(to_proto_bubble(bubble)) }))
            }
            ReqBody::FollowUp(r) => {
                let c = self.current_client().await;
                let bubble = tokio::task::spawn_blocking(move || {
                    c.follow_up(FollowUpRequest {
                        command_id: r.command_id,
                        session: r.session,
                        task: r.task,
                        expected_rev: r.has_expected_rev.then_some(r.expected_rev),
                        text: r.text,
                    })
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Bubble(BubbleResponse { bubble: Some(to_proto_bubble(bubble)) }))
            }
            ReqBody::Cancel(r) => {
                let c = self.current_client().await;
                let outcome = tokio::task::spawn_blocking(move || {
                    c.cancel(&r.submit_command_id, &r.cancel_command_id)
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Cancel(CancelResponse {
                    outcome: match outcome {
                        CCancelOutcome::Withdrawn => CancelOutcome::Withdrawn as i32,
                        CCancelOutcome::Queued => CancelOutcome::Queued as i32,
                        CCancelOutcome::NotFound => CancelOutcome::NotFound as i32,
                    },
                }))
            }
            ReqBody::Connected(_) => {
                let c = self.current_client().await;
                let frame = tokio::task::spawn_blocking(move || c.connected())
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Frame(FrameResponse { frame }))
            }
            ReqBody::Receive(r) => {
                let c = self.current_client().await;
                let next = tokio::task::spawn_blocking(move || {
                    if r.has_viewport_first_ord {
                        c.receive_at_viewport(&r.frame, Some(r.viewport_first_ord))
                    } else {
                        c.receive(&r.frame)
                    }
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Next(to_proto_next(next)))
            }
            ReqBody::Outgoing(r) => {
                let c = self.current_client().await;
                let frames = tokio::task::spawn_blocking(move || {
                    let active = (!r.active_session.is_empty()).then_some(r.active_session.as_str());
                    let tail = if r.tail == 0 { 40 } else { r.tail };
                    let page_size = if r.page_size == 0 { 200 } else { r.page_size };
                    let max_commands = if r.max_commands == 0 { 64 } else { r.max_commands as usize };
                    c.outgoing(active, &r.feeds, tail, page_size, max_commands)
                })
                .await
                .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Frames(FramesResponse { frames }))
            }
            ReqBody::SetViewport(r) => {
                let c = self.current_client().await;
                c.set_viewport(&r.session, r.has_first_visible_ord.then_some(r.first_visible_ord));
                Ok(ResBody::Ok(OkResponse {}))
            }
            ReqBody::Scrub(_) => {
                let c = self.current_client().await;
                let clean = tokio::task::spawn_blocking(move || c.scrub())
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Scrub(ScrubResponse { clean }))
            }
            ReqBody::Stats(r) => {
                let c = self.current_client().await;
                let s = tokio::task::spawn_blocking(move || c.stats(&r.session))
                    .await
                    .map_err(|e| ClientError::Storage(e.to_string()))??;
                Ok(ResBody::Stats(StatsResponse {
                    present_blocks: s.present_blocks,
                    max_ord: s.max_ord,
                    gap_count: s.gap_count,
                    pending_bubbles: s.pending_bubbles,
                    has_draft: s.has_draft,
                    locked: s.locked,
                    ready: s.ready,
                    generation: s.generation,
                    seq: s.seq,
                    db_bytes: s.db_bytes,
                    wal_bytes: s.wal_bytes,
                    shm_bytes: s.shm_bytes,
                }))
            }
            ReqBody::M1Call(r) => {
                let res_json = m1_rpc::handle_m1_call(
                    Arc::clone(&self.m1),
                    self.workspace_dir.clone(),
                    r.method,
                    r.params_json,
                )
                .await
                .map_err(ClientError::Invalid)?;
                Ok(ResBody::M1Call(M1CallResponse { result_json: res_json }))
            }
        }
    }
}

/// Binds an owner-only Unix domain socket (`0o700` parent directory, `0o600` socket file).
pub fn bind_owner_only(socket_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Verifies peer UID via OS socket credentials (`LOCAL_PEERCRED` / `SO_PEERCRED`).
pub fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<(), IpcError> {
    let cred = stream.peer_cred()?;
    let peer_uid = cred.uid();
    if peer_uid != expected_uid {
        return Err(IpcError::UnauthorizedPeer { peer: peer_uid, expected: expected_uid });
    }
    Ok(())
}

/// Serves one authenticated local IPC connection until the client disconnects.
pub async fn serve_connection(mut stream: UnixStream, state: Arc<DaemonState>) -> Result<(), IpcError> {
    verify_peer_uid(&stream, state.expected_uid())?;
    while let Some(req) = read_frame::<_, LocalRequest>(&mut stream).await? {
        let resp = state.dispatch(req).await;
        write_frame(&mut stream, &resp).await?;
    }
    Ok(())
}

/// Accepts connections indefinitely until `shutdown` resolves.
pub async fn serve_listener(
    listener: UnixListener,
    state: Arc<DaemonState>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            res = listener.accept() => {
                let (stream, _) = res?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(err) = serve_connection(stream, st).await {
                        eprintln!("wovrad client error: {err}");
                    }
                });
            }
        }
    }
    Ok(())
}

fn to_proto_bubble(b: CPendingBubble) -> PendingBubble {
    PendingBubble {
        command_id: b.command_id,
        order: b.order,
        session: b.session,
        task: b.task,
        text: b.text,
        state: match b.state {
            CBubbleState::Saved => BubbleState::Saved as i32,
            CBubbleState::Sent => BubbleState::Sent as i32,
            CBubbleState::Accepted => BubbleState::Accepted as i32,
            CBubbleState::Rejected => BubbleState::Rejected as i32,
            CBubbleState::Withdrawn => BubbleState::Withdrawn as i32,
            CBubbleState::NeedsReview => BubbleState::NeedsReview as i32,
        },
        depends_on: b.depends_on.unwrap_or_default(),
        task_rev: b.task_rev,
        block_id: b.block_id,
        has_error: b.error_code.is_some(),
        error_code: b.error_code.unwrap_or(0),
        error_message: b.error_message.unwrap_or_default(),
    }
}

fn to_proto_next(next: ClientNext) -> NextResponse {
    match next {
        ClientNext::Idle => NextResponse { kind: NextKind::Idle as i32, ..Default::default() },
        ClientNext::Changed {
            feed,
            session,
            full_reload,
            items_changed,
            changes,
            any_before_viewport,
        } => NextResponse {
            kind: NextKind::Changed as i32,
            feed,
            session: session.unwrap_or_default(),
            full_reload,
            items_changed,
            changes: changes
                .into_iter()
                .map(|c| BlockChange {
                    block_id: c.block_id,
                    ord: c.ord,
                    rev: c.rev,
                    kind: match c.kind {
                        CChangeKind::Inserted => BlockChangeKind::Inserted as i32,
                        CChangeKind::Updated => BlockChangeKind::Updated as i32,
                        CChangeKind::Deleted => BlockChangeKind::Deleted as i32,
                        CChangeKind::Evicted => BlockChangeKind::Evicted as i32,
                    },
                    insert_index: c.insert_index,
                    before_viewport: c.before_viewport,
                })
                .collect(),
            any_before_viewport,
            command_id: String::new(),
        },
        ClientNext::Behind { feed } => {
            NextResponse { kind: NextKind::Behind as i32, feed, ..Default::default() }
        }
        ClientNext::Intent { command_id } => {
            NextResponse { kind: NextKind::Intent as i32, command_id, ..Default::default() }
        }
        ClientNext::Locked { feed } => {
            NextResponse { kind: NextKind::Locked as i32, feed, ..Default::default() }
        }
        ClientNext::DeviceRevoked => {
            NextResponse { kind: NextKind::DeviceRevoked as i32, ..Default::default() }
        }
        ClientNext::OutdatedHome => {
            NextResponse { kind: NextKind::OutdatedHome as i32, ..Default::default() }
        }
    }
}

fn map_error(err: ClientError) -> ResBody {
    let (code, found, supported) = match &err {
        ClientError::Corrupt(_) => (LocalErrorCode::Corrupt, 0, 0),
        ClientError::NewerVersion { found, supported } => {
            (LocalErrorCode::NewerVersion, *found, *supported)
        }
        ClientError::Locked => (LocalErrorCode::Locked, 0, 0),
        ClientError::OnlineOnly => (LocalErrorCode::OnlineOnly, 0, 0),
        ClientError::IdReused => (LocalErrorCode::IdReused, 0, 0),
        ClientError::Invalid(_) => (LocalErrorCode::Invalid, 0, 0),
        ClientError::Storage(_) => (LocalErrorCode::Storage, 0, 0),
        ClientError::Closed => (LocalErrorCode::Closed, 0, 0),
    };
    ResBody::Error(ErrorResponse {
        code: code as i32,
        message: err.to_string(),
        found_version: found,
        supported_version: supported,
    })
}
