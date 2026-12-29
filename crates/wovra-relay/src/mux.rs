//! Bidirectional multiplexed ciphertext tunnel with ciphertext-byte credit flow control
//! and unified `AsyncRead + AsyncWrite` adapter (`RelayByteStream`) (ADR-002 §3.2).
//!
//! Key guarantees:
//! - Separate reader, writer, and watchdog tasks operating over any `AsyncRead + AsyncWrite`
//!   WebSocket transport.
//! - Atomic `(stream_id, stream_gen)` allocation + `OPEN` enqueue under a single lock so
//!   concurrent `open_stream()` calls always emit strictly monotonic `stream_gen` order.
//! - Pre-enqueue frame encoding & validation so oversized control frames immediately return
//!   `RelayError::FrameTooLarge` to the caller instead of failing asynchronously in the writer.
//! - Dedicated high-priority control lane (`OPEN`, `ACK`, `WINDOW`, `FIN`, `RST`, `CONTROL`,
//!   `Ping`/`Pong`) strictly drained before any `DATA` frame.
//! - Fair round-robin scheduling across all streams with available `DATA` and non-zero `send_window`.
//! - Fair FIFO waiter wakeups on both connection-level and relay-wide shared memory pools.
//! - Strict ciphertext-byte credit accounting (`WINDOW` returned ONLY on `poll_read` bytes).
//! - Wire-completion watermarks (`enqueued_bytes_seq` vs `flushed_bytes_seq`, `fin_sent_to_sink`)
//!   so `poll_flush` and `poll_shutdown` complete ONLY after `ws_sink.send(...)` succeeds and
//!   propagate sink send errors directly to callers.
//! - Distinct timeouts: handshake, idle, stall-disconnect (strictly < 45s lease), and stop-line abort.

use crate::{
    error::{RelayError, Result},
    frame::{ControlMessage, Frame, OpenMeta, ResetCode},
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

/// Default per-stream receive/send window (256 KiB).
pub const DEFAULT_INITIAL_STREAM_WINDOW: u32 = 256 * 1024;

/// Default maximum ciphertext slice per `DATA` frame (64 KiB).
pub const DEFAULT_MAX_FRAME_SLICE: usize = 64 * 1024;

/// Default maximum simultaneous active streams per mux connection.
pub const DEFAULT_MAX_STREAMS: usize = 128;

/// Default maximum total buffered ciphertext memory per mux connection (16 MiB).
pub const DEFAULT_MAX_TOTAL_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Default handshake / open ACK timeout.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default connection idle timeout.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default slow-peer stall-disconnect timeout (strictly < 45s lease window).
pub const DEFAULT_STALL_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard upper bound on stall-disconnect timeout per ADR-002 §3.2 (must be strictly < 45s lease).
pub const MAX_STALL_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(44);

const MAX_ORPHAN_RSTS: usize = 256;
const MAX_LAST_GEN_HISTORY: usize = 4096;

/// Configuration for a multiplexed ciphertext tunnel.
#[derive(Debug, Clone)]
pub struct MuxConfig {
    pub initial_stream_window: u32,
    pub max_frame_slice: usize,
    pub max_streams: usize,
    pub max_total_memory_bytes: usize,
    pub control_queue_capacity: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub stall_disconnect_timeout: Duration,
    pub stop_line_timeout: Option<Duration>,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            initial_stream_window: DEFAULT_INITIAL_STREAM_WINDOW,
            max_frame_slice: DEFAULT_MAX_FRAME_SLICE,
            max_streams: DEFAULT_MAX_STREAMS,
            max_total_memory_bytes: DEFAULT_MAX_TOTAL_MEMORY_BYTES,
            control_queue_capacity: 256,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            stall_disconnect_timeout: DEFAULT_STALL_DISCONNECT_TIMEOUT,
            stop_line_timeout: None,
        }
    }
}

impl MuxConfig {
    pub fn validate(&self) -> Result<()> {
        if self.initial_stream_window == 0 {
            return Err(RelayError::Protocol("initial_stream_window must be > 0".into()));
        }
        if self.max_frame_slice == 0 {
            return Err(RelayError::Protocol("max_frame_slice must be > 0".into()));
        }
        if self.max_streams == 0 {
            return Err(RelayError::Protocol("max_streams must be > 0".into()));
        }
        if self.max_total_memory_bytes < self.initial_stream_window as usize {
            return Err(RelayError::Protocol(
                "max_total_memory_bytes must be >= initial_stream_window".into(),
            ));
        }
        if self.stall_disconnect_timeout.is_zero()
            || self.stall_disconnect_timeout > MAX_STALL_DISCONNECT_TIMEOUT
        {
            return Err(RelayError::Protocol(
                "stall_disconnect_timeout must be > 0 and strictly < 45s lease".into(),
            ));
        }
        Ok(())
    }
}

/// Relay-wide shared memory quota tracker with fair FIFO waiter wakeups.
#[derive(Debug)]
pub struct SharedMemoryTracker {
    used_bytes: AtomicUsize,
    max_bytes: usize,
    waiters: Mutex<VecDeque<Waker>>,
}

impl SharedMemoryTracker {
    pub fn new(max_bytes: usize) -> Self {
        Self { used_bytes: AtomicUsize::new(0), max_bytes, waiters: Mutex::new(VecDeque::new()) }
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Acquire)
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Try to reserve `n` bytes; returns `false` if doing so would exceed `max_bytes`.
    pub fn try_reserve(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(n) else {
                return false;
            };
            if next > self.max_bytes {
                return false;
            }
            match self.used_bytes.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Reserve up to `wanted` bytes, returning the actual reserved byte count (possibly 0).
    pub fn reserve_up_to(&self, wanted: usize) -> usize {
        if wanted == 0 {
            return 0;
        }
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let avail = self.max_bytes.saturating_sub(current);
            let take = wanted.min(avail);
            if take == 0 {
                return 0;
            }
            match self.used_bytes.compare_exchange_weak(
                current,
                current + take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(observed) => current = observed,
            }
        }
    }

    /// Reserve up to `wanted` bytes; if 0 bytes are currently available, register `waker` in
    /// the fair FIFO queue and re-check capacity to guarantee zero lost wakeups.
    pub fn reserve_up_to_or_register(&self, wanted: usize, waker: &Waker) -> usize {
        let fast = self.reserve_up_to(wanted);
        if fast > 0 || wanted == 0 {
            return fast;
        }
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        let retry = self.reserve_up_to(wanted);
        if retry > 0 {
            return retry;
        }
        waiters.push_back(waker.clone());
        0
    }

    /// Release `n` bytes and fairly wake queued FIFO waiters.
    pub fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.used_bytes.fetch_sub(n, Ordering::AcqRel);
        let to_wake: Vec<Waker> = {
            let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
            waiters.drain(..).collect()
        };
        for w in to_wake {
            w.wake();
        }
    }
}

/// Pending incoming `OPEN` frame waiting for the session owner (e.g. Relay server or Home)
/// to either accept or reject with a structured `ResetCode`.
pub struct IncomingOpenRequest {
    pub stream_id: u32,
    pub stream_gen: u64,
    pub peer_initial_window: u32,
    pub meta: OpenMeta,
    shared: Arc<MuxShared>,
    resolved: bool,
}

impl IncomingOpenRequest {
    /// Returns `true` if a matching `RST(stream_id, stream_gen)` already arrived before `accept()`.
    pub fn is_cancelled(&self) -> bool {
        let state = self.shared.lock_state();
        match state.pending_inbound_opens.get(&self.stream_id) {
            Some(p) => p.cancelled || p.stream_gen != self.stream_gen,
            None => true,
        }
    }

    /// Accept the incoming stream, send `ACK(initial_stream_window)`, and return a `RelayByteStream`.
    ///
    /// Atomically verifies `pending_inbound_opens` under the mux lock: if the peer already sent
    /// a pre-accept `RST(stream_id, stream_gen)`, returns `Err(RelayError::StreamReset { .. })`
    /// WITHOUT allocating a live stream slot and WITHOUT sending `ACK`.
    pub fn accept(mut self) -> Result<RelayByteStream> {
        self.resolved = true;
        let stream_id = self.stream_id;
        let stream_gen = self.stream_gen;
        let initial_recv = self.shared.cfg.initial_stream_window;
        let ack_bytes = Frame::Ack { stream_id, stream_gen, initial_window: initial_recv }
            .encode(self.shared.cfg.max_frame_slice)?;

        let mut state = self.shared.lock_state();
        let pending = state.pending_inbound_opens.remove(&stream_id);
        let cancelled_pre_accept = match pending {
            Some(p) => p.cancelled || p.stream_gen != stream_gen,
            None => true,
        };
        if cancelled_pre_accept {
            return Err(RelayError::StreamReset {
                stream_id,
                code: ResetCode::Truncated,
                reason: "stream reset by peer before accept".into(),
            });
        }
        if state.closed {
            return Err(RelayError::Closed);
        }
        if state.active_streams >= self.shared.cfg.max_streams {
            state.queue_orphan_rst(
                stream_id,
                stream_gen,
                ResetCode::StreamLimitExceeded,
                ResetCode::StreamLimitExceeded.canonical_reason().into(),
                self.shared.cfg.max_frame_slice,
            );
            drop(state);
            self.shared.writer_notify.notify_one();
            return Err(RelayError::StreamLimitExceeded);
        }
        if state.streams.contains_key(&stream_id) {
            state.queue_orphan_rst(
                stream_id,
                stream_gen,
                ResetCode::StaleStreamGen,
                ResetCode::StaleStreamGen.canonical_reason().into(),
                self.shared.cfg.max_frame_slice,
            );
            drop(state);
            self.shared.writer_notify.notify_one();
            return Err(RelayError::StaleStreamGen { stream_id, expected_gt: stream_gen, got: stream_gen });
        }

        let entry = StreamEntry::new(stream_gen, self.peer_initial_window, initial_recv);
        state.streams.insert(stream_id, entry);
        state.active_streams += 1;
        state.ctrl_frames.push_back(ack_bytes);
        drop(state);
        self.shared.writer_notify.notify_one();

        Ok(RelayByteStream { stream_id, stream_gen, shared: Arc::clone(&self.shared) })
    }

    /// Hard-reject the incoming `OPEN` frame by replying with `RST(code, reason)`.
    pub fn reject(mut self, code: ResetCode, reason: impl Into<String>) {
        self.resolved = true;
        let mut state = self.shared.lock_state();
        let still_pending = state
            .pending_inbound_opens
            .remove(&self.stream_id)
            .is_some_and(|p| !p.cancelled && p.stream_gen == self.stream_gen);
        if still_pending {
            state.queue_orphan_rst(
                self.stream_id,
                self.stream_gen,
                code,
                reason.into(),
                self.shared.cfg.max_frame_slice,
            );
            drop(state);
            self.shared.writer_notify.notify_one();
        }
    }
}

impl Drop for IncomingOpenRequest {
    fn drop(&mut self) {
        if !self.resolved {
            let mut state = self.shared.lock_state();
            let still_pending = state
                .pending_inbound_opens
                .remove(&self.stream_id)
                .is_some_and(|p| !p.cancelled && p.stream_gen == self.stream_gen);
            if still_pending {
                state.queue_orphan_rst(
                    self.stream_id,
                    self.stream_gen,
                    ResetCode::PeerDisconnected,
                    "incoming stream dropped before accept".into(),
                    self.shared.cfg.max_frame_slice,
                );
                drop(state);
                self.shared.writer_notify.notify_one();
            }
        }
    }
}

/// RAII guard holding in-flight `DATA` memory permit until `ws_sink.send(...)` completes
/// (or errors / writer task is cancelled).
struct InFlightDataPermit {
    shared: Arc<MuxShared>,
    stream_id: u32,
    bytes: usize,
    released: bool,
}

impl InFlightDataPermit {
    fn release_on_send_complete(mut self, advance_flushed_seq: bool) -> Vec<Waker> {
        self.released = true;
        release_in_flight_data(&self.shared, self.stream_id, self.bytes, advance_flushed_seq)
    }
}

impl Drop for InFlightDataPermit {
    fn drop(&mut self) {
        if !self.released {
            let waiters = release_in_flight_data(&self.shared, self.stream_id, self.bytes, false);
            wake_all(waiters);
        }
    }
}

fn release_in_flight_data(
    shared: &MuxShared,
    stream_id: u32,
    bytes: usize,
    advance_flushed_seq: bool,
) -> Vec<Waker> {
    let mut state = shared.lock_state();
    state.in_flight_data_bytes = state.in_flight_data_bytes.saturating_sub(bytes);
    state.total_buffered_bytes = state.total_buffered_bytes.saturating_sub(bytes);
    if let Some(s) = state.streams.get_mut(&stream_id) {
        s.in_flight_send_bytes = s.in_flight_send_bytes.saturating_sub(bytes);
        if advance_flushed_seq {
            s.flushed_bytes_seq = s.flushed_bytes_seq.saturating_add(bytes as u64);
        }
        if let Some(w) = s.write_waker.take() {
            w.wake();
        }
    }
    if let Some(g) = shared.global_mem.as_deref() {
        g.release(bytes);
    }
    state.take_mem_waiters()
}

/// RAII cancellation drop-guard covering a pending outbound `OPEN` from registration until
/// a live `RelayByteStream` is constructed and handed off to the caller.
struct PendingOpenGuard {
    shared: Arc<MuxShared>,
    stream_id: u32,
    armed: bool,
}

impl Drop for PendingOpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (did_reset, waiters) = {
            let mut state = self.shared.lock_state();
            if let Some(s) = state.streams.get_mut(&self.stream_id) {
                s.handle_dropped = true;
            }
            state.reset_stream_local(
                self.stream_id,
                ResetCode::Truncated,
                "open_stream future cancelled before completion".into(),
                true,
                self.shared.global_mem.as_deref(),
            )
        };
        wake_all(waiters);
        if did_reset {
            self.shared.writer_notify.notify_one();
        }
    }
}

enum OutboundCompletion {
    Control,
    Data { permit: InFlightDataPermit },
    Fin { stream_id: u32 },
    Rst { stream_id: u32 },
    Window,
}

struct StreamEntry {
    stream_gen: u64,
    /// Remaining ciphertext bytes we are allowed to send to peer.
    send_window: u32,
    /// Remaining ciphertext bytes peer is allowed to send to us.
    recv_window_remaining: u32,
    /// Read ciphertext bytes consumed by `poll_read` but not yet flushed into `pending_window_credit`.
    unacked_read_bytes: u32,
    /// Credit delta queued for immediate emission on the high-priority control lane.
    pending_window_credit: u32,
    /// Inbound ciphertext buffered for `poll_read`.
    recv_buf: BytesMut,
    /// Outbound ciphertext buffered for the fair round-robin writer.
    send_buf: BytesMut,
    /// Outbound bytes currently popped for `ws_sink.send(...)` and still holding memory quota.
    in_flight_send_bytes: usize,
    /// Monotonic total bytes accepted by `poll_write`.
    enqueued_bytes_seq: u64,
    /// Monotonic total bytes confirmed written to `ws_sink.send(...)`.
    flushed_bytes_seq: u64,
    /// True once peer has sent `FIN`.
    recv_fin: bool,
    /// True once local side called `poll_shutdown`.
    fin_requested: bool,
    /// True once writer popped `FIN` and is transmitting it to `ws_sink`.
    fin_in_flight: bool,
    /// True ONLY AFTER `ws_sink.send(...)` confirms transmission of `FIN`.
    fin_sent_to_sink: bool,
    /// Terminal reset state if aborted/reset.
    reset: Option<(ResetCode, String)>,
    /// Queued `RST` to transmit on the high-priority control lane.
    pending_rst: Option<(ResetCode, String)>,
    /// Pending ACK waiter for locally initiated `OPEN`.
    open_ack_tx: Option<oneshot::Sender<Result<u32>>>,
    /// Whether this stream is currently in `data_ready_queue`.
    in_data_queue: bool,
    /// Whether this stream is currently in `ctrl_ready_streams`.
    in_ctrl_queue: bool,
    /// Timestamp when outbound writes first stalled on `send_window == 0`.
    stalled_since: Option<Instant>,
    /// Counted in `active_streams`.
    counted_active: bool,
    /// Local `RelayByteStream` handle has been dropped.
    handle_dropped: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl StreamEntry {
    fn new(stream_gen: u64, send_window: u32, recv_window: u32) -> Self {
        Self {
            stream_gen,
            send_window,
            recv_window_remaining: recv_window,
            unacked_read_bytes: 0,
            pending_window_credit: 0,
            recv_buf: BytesMut::new(),
            send_buf: BytesMut::new(),
            in_flight_send_bytes: 0,
            enqueued_bytes_seq: 0,
            flushed_bytes_seq: 0,
            recv_fin: false,
            fin_requested: false,
            fin_in_flight: false,
            fin_sent_to_sink: false,
            reset: None,
            pending_rst: None,
            open_ack_tx: None,
            in_data_queue: false,
            in_ctrl_queue: false,
            stalled_since: None,
            counted_active: true,
            handle_dropped: false,
            read_waker: None,
            write_waker: None,
        }
    }

    fn is_cleanly_done(&self) -> bool {
        self.fin_sent_to_sink && self.recv_fin && self.recv_buf.is_empty() && self.send_buf.is_empty()
    }

    fn wake_both(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
}

struct PendingInboundOpen {
    stream_gen: u64,
    cancelled: bool,
}

struct MuxState {
    streams: HashMap<u32, StreamEntry>,
    /// Inbound `OPEN` frames received and queued for `accept()`, tracked so pre-accept `RST`
    /// cancels them cleanly without leaking slots or emitting stale `ACK`s.
    pending_inbound_opens: HashMap<u32, PendingInboundOpen>,
    active_streams: usize,
    /// Monotonic outbound stream ID allocator (held under lock for atomic `OPEN` ordering).
    next_stream_id: u32,
    /// Monotonic outbound `stream_gen` allocator (held under lock for atomic `OPEN` ordering).
    next_stream_gen: u64,
    /// High-water mark of accepted/observed inbound `OPEN` `stream_gen` values.
    highest_inbound_open_gen: u64,
    /// Last observed `stream_gen` per `stream_id` (prevents stale reuse).
    last_gen_by_stream: HashMap<u32, u64>,
    /// Pre-validated, pre-encoded connection-level high-priority control frames.
    ctrl_frames: VecDeque<Bytes>,
    /// Pre-encoded high-priority `RST` frames for unknown/rejected streams.
    orphan_rsts: VecDeque<Bytes>,
    /// Streams with pending per-stream control work (`RST`, `WINDOW`, or `FIN` ready to send).
    ctrl_ready_streams: VecDeque<u32>,
    /// Fair round-robin queue of streams with `send_buf` bytes and `send_window > 0`.
    data_ready_queue: VecDeque<u32>,
    /// Fair FIFO waiter queue for streams blocked on connection-level memory quota.
    mem_waiters: VecDeque<Waker>,
    /// Number of control frames currently popped and awaiting `ws_sink.send(...)` completion.
    in_flight_ctrl_count: usize,
    /// Outbound `DATA` bytes currently in flight in `ws_sink.send(...)` (still counted in `total_buffered_bytes`).
    in_flight_data_bytes: usize,
    /// Total buffered + in-flight ciphertext bytes across all streams on this connection.
    total_buffered_bytes: usize,
    /// Timestamp of last received or sent activity.
    last_activity: Instant,
    /// When the peer was last heard from, unlike `last_activity`, which also counts sending.
    last_received: Instant,
    /// Connection start timestamp (for optional stop-line abort).
    started_at: Instant,
    /// Set to true when the underlying WebSocket closes or aborts.
    closed: bool,
    /// Captured `ws_sink.send(...)` error surfaced to `poll_flush` / `poll_shutdown` callers.
    sink_error: Option<String>,
    close_reason: Option<String>,
}

impl MuxState {
    fn heard_from_peer(&mut self) {
        let now = Instant::now();
        self.last_activity = now;
        self.last_received = now;
    }

    fn queue_orphan_rst(
        &mut self,
        stream_id: u32,
        stream_gen: u64,
        code: ResetCode,
        reason: String,
        max_slice: usize,
    ) {
        if let Ok(encoded) = (Frame::Rst { stream_id, stream_gen, code, reason }).encode(max_slice) {
            if self.orphan_rsts.len() >= MAX_ORPHAN_RSTS {
                self.orphan_rsts.pop_front();
            }
            self.orphan_rsts.push_back(encoded);
        }
    }

    fn take_mem_waiters(&mut self) -> Vec<Waker> {
        self.mem_waiters.drain(..).collect()
    }

    fn enqueue_ctrl_stream(&mut self, stream_id: u32) {
        if let Some(s) = self.streams.get_mut(&stream_id)
            && !s.in_ctrl_queue
        {
            s.in_ctrl_queue = true;
            self.ctrl_ready_streams.push_back(stream_id);
        }
    }

    fn enqueue_data_stream(&mut self, stream_id: u32) {
        if let Some(s) = self.streams.get_mut(&stream_id)
            && !s.in_data_queue
            && !s.send_buf.is_empty()
            && s.send_window > 0
            && s.reset.is_none()
            && s.open_ack_tx.is_none()
        {
            s.in_data_queue = true;
            self.data_ready_queue.push_back(stream_id);
        }
    }

    fn release_stream_buffers(
        &mut self,
        stream_id: u32,
        global_mem: Option<&SharedMemoryTracker>,
    ) -> Vec<Waker> {
        if let Some(s) = self.streams.get_mut(&stream_id) {
            let freed = s.recv_buf.len() + s.send_buf.len();
            s.recv_buf.clear();
            s.send_buf.clear();
            if freed > 0 {
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(freed);
                if let Some(g) = global_mem {
                    g.release(freed);
                }
                return self.take_mem_waiters();
            }
        }
        Vec::new()
    }

    fn mark_stream_inactive(&mut self, stream_id: u32) {
        if let Some(s) = self.streams.get_mut(&stream_id)
            && s.counted_active
        {
            s.counted_active = false;
            self.active_streams = self.active_streams.saturating_sub(1);
        }
    }

    fn maybe_reap_stream(&mut self, stream_id: u32) {
        let should_remove = self.streams.get(&stream_id).is_some_and(|s| {
            s.handle_dropped
                && s.pending_rst.is_none()
                && s.pending_window_credit == 0
                && !s.fin_in_flight
                && (!s.fin_requested || s.fin_sent_to_sink || s.reset.is_some())
                && (s.reset.is_some() || s.is_cleanly_done() || self.closed)
        });
        if should_remove {
            self.streams.remove(&stream_id);
        }
    }

    fn reset_stream_local(
        &mut self,
        stream_id: u32,
        code: ResetCode,
        reason: String,
        send_rst_to_peer: bool,
        global_mem: Option<&SharedMemoryTracker>,
    ) -> (bool, Vec<Waker>) {
        let existed = if let Some(s) = self.streams.get_mut(&stream_id) {
            if s.reset.is_some() {
                return (false, Vec::new());
            }
            s.reset = Some((code, reason.clone()));
            s.stalled_since = None;
            s.pending_window_credit = 0;
            if send_rst_to_peer {
                s.pending_rst = Some((code, reason.clone()));
            }
            if let Some(tx) = s.open_ack_tx.take() {
                let _ = tx.send(Err(RelayError::StreamReset { stream_id, code, reason }));
            }
            s.wake_both();
            true
        } else {
            false
        };
        let mut waiters = Vec::new();
        if existed {
            waiters = self.release_stream_buffers(stream_id, global_mem);
            self.mark_stream_inactive(stream_id);
            if send_rst_to_peer {
                self.enqueue_ctrl_stream(stream_id);
            } else {
                self.maybe_reap_stream(stream_id);
            }
        }
        (existed, waiters)
    }

    fn close_all(&mut self, reason: String, global_mem: Option<&SharedMemoryTracker>) -> Vec<Waker> {
        if self.closed {
            return Vec::new();
        }
        self.closed = true;
        self.close_reason = Some(reason);
        self.pending_inbound_opens.clear();
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        let mut waiters = self.take_mem_waiters();
        for id in ids {
            if let Some(s) = self.streams.get_mut(&id) {
                if let Some(tx) = s.open_ack_tx.take() {
                    let _ = tx.send(Err(RelayError::Closed));
                }
                s.stalled_since = None;
                s.fin_in_flight = false;
                s.wake_both();
            }
            waiters.extend(self.release_stream_buffers(id, global_mem));
            self.mark_stream_inactive(id);
            self.maybe_reap_stream(id);
        }
        waiters
    }

    fn record_stream_gen(&mut self, stream_id: u32, stream_gen: u64) {
        if !self.last_gen_by_stream.contains_key(&stream_id)
            && self.last_gen_by_stream.len() >= MAX_LAST_GEN_HISTORY
            && let Some(&k) = self.last_gen_by_stream.keys().next()
        {
            self.last_gen_by_stream.remove(&k);
        }
        self.last_gen_by_stream.insert(stream_id, stream_gen);
    }
}

fn wake_all(waiters: Vec<Waker>) {
    for w in waiters {
        w.wake();
    }
}

struct MuxShared {
    cfg: MuxConfig,
    global_mem: Option<Arc<SharedMemoryTracker>>,
    state: Mutex<MuxState>,
    writer_notify: Notify,
    flush_notify: Notify,
}

impl MuxShared {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, MuxState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn window_update_threshold(&self) -> u32 {
        (self.cfg.initial_stream_window / 4).max(1)
    }
}

/// Handle to a running bidirectional multiplexed WebSocket session.
pub struct MuxSession {
    shared: Arc<MuxShared>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
    watchdog_task: JoinHandle<()>,
}

impl MuxSession {
    /// Spawn a `MuxSession` over an established WebSocket stream.
    ///
    /// Returns `(session, incoming_open_rx, incoming_control_rx)`:
    /// - `incoming_open_rx` receives peer `OPEN` requests to accept or reject.
    /// - `incoming_control_rx` receives peer `ControlMessage`s (excluding Ping/Pong).
    pub fn spawn<S>(
        ws: WebSocketStream<S>,
        cfg: MuxConfig,
        stream_id_parity: u32,
        global_mem: Option<Arc<SharedMemoryTracker>>,
    ) -> Result<(Self, mpsc::Receiver<IncomingOpenRequest>, mpsc::Receiver<ControlMessage>)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        cfg.validate()?;
        let now = Instant::now();
        let start_id = if stream_id_parity % 2 == 0 { 2 } else { 1 };
        let shared = Arc::new(MuxShared {
            cfg: cfg.clone(),
            global_mem,
            state: Mutex::new(MuxState {
                streams: HashMap::new(),
                pending_inbound_opens: HashMap::new(),
                active_streams: 0,
                next_stream_id: start_id,
                next_stream_gen: 1,
                highest_inbound_open_gen: 0,
                last_gen_by_stream: HashMap::new(),
                ctrl_frames: VecDeque::new(),
                orphan_rsts: VecDeque::new(),
                ctrl_ready_streams: VecDeque::new(),
                data_ready_queue: VecDeque::new(),
                mem_waiters: VecDeque::new(),
                in_flight_ctrl_count: 0,
                in_flight_data_bytes: 0,
                total_buffered_bytes: 0,
                last_activity: now,
                last_received: now,
                started_at: now,
                closed: false,
                sink_error: None,
                close_reason: None,
            }),
            writer_notify: Notify::new(),
            flush_notify: Notify::new(),
        });

        let (ws_sink, ws_stream) = ws.split();
        let (open_tx, open_rx) = mpsc::channel(cfg.control_queue_capacity.max(16));
        let (ctrl_tx, ctrl_rx) = mpsc::channel(cfg.control_queue_capacity.max(16));

        let writer_task = tokio::spawn(run_writer_loop(Arc::clone(&shared), ws_sink));
        let reader_task = tokio::spawn(run_reader_loop(Arc::clone(&shared), ws_stream, open_tx, ctrl_tx));
        let watchdog_task = tokio::spawn(run_watchdog_loop(Arc::clone(&shared)));

        Ok((Self { shared, reader_task, writer_task, watchdog_task }, open_rx, ctrl_rx))
    }

    /// Open a new bidirectional ciphertext stream using the next monotonic `(stream_id, stream_gen)`.
    ///
    /// Allocates `(stream_id, stream_gen)`, validates/encodes `OPEN`, inserts the stream entry,
    /// and enqueues `OPEN` atomically inside a single lock so concurrent callers always enqueue
    /// `OPEN` frames in strictly monotonic `stream_gen` order.
    pub async fn open_stream(&self, meta: OpenMeta) -> Result<RelayByteStream> {
        self.open_stream_internal(None, meta).await
    }

    /// Dequeue and accept the next valid inbound stream, automatically skipping any queued
    /// `OPEN` frames that were already cancelled by a pre-accept `RST(stream_id, stream_gen)`.
    pub async fn accept_next_stream(
        open_rx: &mut mpsc::Receiver<IncomingOpenRequest>,
    ) -> Option<RelayByteStream> {
        while let Some(req) = open_rx.recv().await {
            if let Ok(stream) = req.accept() {
                return Some(stream);
            }
        }
        None
    }

    /// Open a stream with explicit `(stream_id, stream_gen)` — primarily for chaos/security tests
    /// verifying rejection of stale or out-of-order `stream_gen` values.
    pub async fn open_stream_with_id_gen(
        &self,
        stream_id: u32,
        stream_gen: u64,
        meta: OpenMeta,
    ) -> Result<RelayByteStream> {
        self.open_stream_internal(Some((stream_id, stream_gen)), meta).await
    }

    async fn open_stream_internal(
        &self,
        explicit_id_gen: Option<(u32, u64)>,
        meta: OpenMeta,
    ) -> Result<RelayByteStream> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let initial_window = self.shared.cfg.initial_stream_window;
        let max_slice = self.shared.cfg.max_frame_slice;

        let (stream_id, stream_gen) = {
            let mut state = self.shared.lock_state();
            if state.closed {
                return Err(RelayError::Closed);
            }
            if state.active_streams >= self.shared.cfg.max_streams {
                return Err(RelayError::StreamLimitExceeded);
            }
            let (sid, sgen) = match explicit_id_gen {
                Some(pair) => {
                    if state.streams.contains_key(&pair.0) {
                        return Err(RelayError::Protocol(format!("stream_id {} already active", pair.0)));
                    }
                    pair
                }
                None => {
                    let mut sid = state.next_stream_id;
                    while state.streams.contains_key(&sid) {
                        sid = sid.wrapping_add(2);
                    }
                    let sgen = state.next_stream_gen;
                    (sid, sgen)
                }
            };

            // Pre-validate & encode OPEN BEFORE mutating state or enqueueing!
            let encoded_open =
                (Frame::Open { stream_id: sid, stream_gen: sgen, initial_window, meta }).encode(max_slice)?;

            if explicit_id_gen.is_none() {
                state.next_stream_id = sid.wrapping_add(2);
                state.next_stream_gen = sgen.saturating_add(1);
            }

            let mut entry = StreamEntry::new(sgen, 0, initial_window);
            entry.open_ack_tx = Some(ack_tx);
            state.streams.insert(sid, entry);
            state.active_streams += 1;
            state.ctrl_frames.push_back(encoded_open);
            (sid, sgen)
        };
        // Arm RAII cancellation drop-guard immediately after registration so dropping this future
        // mid-handshake (even racing with peer ACK) always cleans up the slot and emits RST!
        let mut open_guard = PendingOpenGuard { shared: Arc::clone(&self.shared), stream_id, armed: true };
        self.shared.writer_notify.notify_one();

        let ack_res = tokio::time::timeout(self.shared.cfg.handshake_timeout, ack_rx).await;
        match ack_res {
            Ok(Ok(Ok(_peer_window))) => {
                let stream = RelayByteStream { stream_id, stream_gen, shared: Arc::clone(&self.shared) };
                open_guard.armed = false;
                Ok(stream)
            }
            Ok(Ok(Err(err))) => {
                open_guard.armed = false;
                let mut state = self.shared.lock_state();
                if let Some(s) = state.streams.get_mut(&stream_id) {
                    s.handle_dropped = true;
                }
                state.maybe_reap_stream(stream_id);
                Err(err)
            }
            Ok(Err(_)) => {
                open_guard.armed = false;
                let waiters = {
                    let mut state = self.shared.lock_state();
                    if let Some(s) = state.streams.get_mut(&stream_id) {
                        s.handle_dropped = true;
                    }
                    state
                        .reset_stream_local(
                            stream_id,
                            ResetCode::PeerDisconnected,
                            "open cancelled".into(),
                            false,
                            self.shared.global_mem.as_deref(),
                        )
                        .1
                };
                wake_all(waiters);
                Err(RelayError::Closed)
            }
            Err(_) => {
                open_guard.armed = false;
                let waiters = {
                    let mut state = self.shared.lock_state();
                    if let Some(s) = state.streams.get_mut(&stream_id) {
                        s.handle_dropped = true;
                    }
                    state
                        .reset_stream_local(
                            stream_id,
                            ResetCode::StallTimeout,
                            "OPEN ACK handshake timeout".into(),
                            true,
                            self.shared.global_mem.as_deref(),
                        )
                        .1
                };
                wake_all(waiters);
                self.shared.writer_notify.notify_one();
                Err(RelayError::Timeout("stream OPEN handshake"))
            }
        }
    }

    /// Validate, encode, and enqueue a high-priority control message.
    ///
    /// Returns `Err(RelayError::FrameTooLarge { .. })` immediately to the caller if the
    /// serialized control message exceeds `MAX_CONTROL_FRAME_BYTES`, without poisoning the writer.
    pub fn send_control(&self, msg: ControlMessage) -> Result<()> {
        let encoded = Frame::Control(msg).encode(self.shared.cfg.max_frame_slice)?;
        let mut state = self.shared.lock_state();
        if state.closed {
            return Err(RelayError::Closed);
        }
        state.ctrl_frames.push_back(encoded);
        drop(state);
        self.shared.writer_notify.notify_one();
        Ok(())
    }

    /// Validate, encode, and inject a raw wire frame onto the control lane (useful for chaos tests).
    pub fn send_raw_frame(&self, frame: Frame) -> Result<()> {
        let encoded = frame.encode(self.shared.cfg.max_frame_slice)?;
        let mut state = self.shared.lock_state();
        if state.closed {
            return Err(RelayError::Closed);
        }
        state.ctrl_frames.push_back(encoded);
        drop(state);
        self.shared.writer_notify.notify_one();
        Ok(())
    }

    /// Reset a specific stream by ID with a structured `ResetCode`.
    pub fn reset_stream(&self, stream_id: u32, code: ResetCode, reason: impl Into<String>) -> bool {
        let (did_reset, waiters) = {
            let mut state = self.shared.lock_state();
            state.reset_stream_local(stream_id, code, reason.into(), true, self.shared.global_mem.as_deref())
        };
        wake_all(waiters);
        if did_reset {
            self.shared.writer_notify.notify_one();
        }
        did_reset
    }

    /// Reset ALL active streams on this mux (e.g. upon DO hibernation wake or stop-line abort).
    pub fn reset_all_streams(&self, code: ResetCode, reason: impl Into<String>) -> usize {
        let reason_str = reason.into();
        let (count, waiters) = {
            let mut state = self.shared.lock_state();
            let ids: Vec<u32> = state.streams.keys().copied().collect();
            let mut count = 0;
            let mut all_waiters = Vec::new();
            for id in ids {
                let (did, w) = state.reset_stream_local(
                    id,
                    code,
                    reason_str.clone(),
                    true,
                    self.shared.global_mem.as_deref(),
                );
                if did {
                    count += 1;
                }
                all_waiters.extend(w);
            }
            (count, all_waiters)
        };
        wake_all(waiters);
        if count > 0 {
            self.shared.writer_notify.notify_one();
        }
        count
    }

    pub fn active_stream_count(&self) -> usize {
        self.shared.lock_state().active_streams
    }

    pub fn buffered_memory_bytes(&self) -> usize {
        self.shared.lock_state().total_buffered_bytes
    }

    pub fn is_closed(&self) -> bool {
        self.shared.lock_state().closed
    }

    /// How long ago the peer sent anything, including the answer to a `Ping`.
    pub fn silent_for(&self) -> Duration {
        self.shared.lock_state().last_received.elapsed()
    }

    /// Gracefully shut down the mux session and its background tasks.
    pub fn close(&self) {
        let waiters = {
            let mut state = self.shared.lock_state();
            state.close_all("mux closed by local handle".into(), self.shared.global_mem.as_deref())
        };
        wake_all(waiters);
        self.shared.writer_notify.notify_one();
    }

    /// Wait until all queued AND in-flight control frames have completed `ws_sink.send(...)`.
    pub async fn flush_control(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, async {
            loop {
                let notified = self.shared.flush_notify.notified();
                {
                    let state = self.shared.lock_state();
                    if state.closed
                        || (state.ctrl_frames.is_empty()
                            && state.orphan_rsts.is_empty()
                            && state.ctrl_ready_streams.is_empty()
                            && state.in_flight_ctrl_count == 0)
                    {
                        break;
                    }
                }
                notified.await;
            }
        })
        .await;
    }
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.close();
        self.reader_task.abort();
        self.writer_task.abort();
        self.watchdog_task.abort();
    }
}

/// Unified `tokio::io::AsyncRead + tokio::io::AsyncWrite` adapter for a single multiplexed
/// blind-relay ciphertext stream.
///
/// Never assumes WebSocket frame boundaries align with inner TLS records or application messages.
pub struct RelayByteStream {
    stream_id: u32,
    stream_gen: u64,
    shared: Arc<MuxShared>,
}

impl RelayByteStream {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn stream_gen(&self) -> u64 {
        self.stream_gen
    }

    /// Explicitly abort/truncate this stream with `RST(code, reason)` instead of a clean `FIN`.
    pub fn reset(&self, code: ResetCode, reason: impl Into<String>) {
        let waiters = {
            let mut state = self.shared.lock_state();
            state
                .reset_stream_local(
                    self.stream_id,
                    code,
                    reason.into(),
                    true,
                    self.shared.global_mem.as_deref(),
                )
                .1
        };
        wake_all(waiters);
        self.shared.writer_notify.notify_one();
    }

    /// Create a cloneable reset handle so another task (e.g. a bidirectional bridge or revocation
    /// controller) can abort this stream with a specific `ResetCode` without owning `&mut self`.
    pub fn reset_handle(&self) -> StreamResetHandle {
        StreamResetHandle {
            stream_id: self.stream_id,
            stream_gen: self.stream_gen,
            shared: Arc::clone(&self.shared),
        }
    }
}

/// Lightweight handle allowing out-of-band `RST` abort of a `RelayByteStream`.
#[derive(Clone)]
pub struct StreamResetHandle {
    stream_id: u32,
    stream_gen: u64,
    shared: Arc<MuxShared>,
}

impl StreamResetHandle {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn stream_gen(&self) -> u64 {
        self.stream_gen
    }

    pub fn reset(&self, code: ResetCode, reason: impl Into<String>) -> bool {
        let (did, waiters) = {
            let mut state = self.shared.lock_state();
            state.reset_stream_local(
                self.stream_id,
                code,
                reason.into(),
                true,
                self.shared.global_mem.as_deref(),
            )
        };
        wake_all(waiters);
        if did {
            self.shared.writer_notify.notify_one();
        }
        did
    }
}

impl Drop for RelayByteStream {
    fn drop(&mut self) {
        let (needs_notify, waiters) = {
            let mut state = self.shared.lock_state();
            let needs_rst = state.streams.get(&self.stream_id).is_some_and(|s| {
                s.reset.is_none() && !s.fin_sent_to_sink && !s.fin_requested && !state.closed
            });
            if let Some(s) = state.streams.get_mut(&self.stream_id) {
                s.handle_dropped = true;
            }
            if needs_rst {
                let (_, w) = state.reset_stream_local(
                    self.stream_id,
                    ResetCode::Truncated,
                    "stream dropped without clean FIN".into(),
                    true,
                    self.shared.global_mem.as_deref(),
                );
                (true, w)
            } else {
                state.maybe_reap_stream(self.stream_id);
                (false, Vec::new())
            }
        };
        wake_all(waiters);
        if needs_notify {
            self.shared.writer_notify.notify_one();
        }
    }
}

impl AsyncRead for RelayByteStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let threshold = self.shared.window_update_threshold();
        let mut notify_writer = false;
        let mut mem_waiters = Vec::new();

        let result = {
            let mut state = self.shared.lock_state();
            let mux_closed = state.closed;
            let Some(stream) = state.streams.get_mut(&self.stream_id) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay stream missing",
                )));
            };

            if !stream.recv_buf.is_empty() {
                let to_copy = buf.remaining().min(stream.recv_buf.len());
                buf.put_slice(&stream.recv_buf[..to_copy]);
                stream.recv_buf.advance(to_copy);
                if let Some(g) = self.shared.global_mem.as_deref() {
                    g.release(to_copy);
                }

                // Ciphertext-byte credit return: ONLY for bytes actually read by the consumer.
                let mut enqueue_ctrl = false;
                let mut mark_inactive = false;
                if !stream.recv_fin && stream.reset.is_none() {
                    stream.unacked_read_bytes = stream.unacked_read_bytes.saturating_add(to_copy as u32);
                    if stream.unacked_read_bytes >= threshold
                        || (stream.recv_window_remaining <= threshold && stream.unacked_read_bytes > 0)
                    {
                        let delta = stream.unacked_read_bytes;
                        stream.unacked_read_bytes = 0;
                        stream.recv_window_remaining = stream.recv_window_remaining.saturating_add(delta);
                        stream.pending_window_credit = stream.pending_window_credit.saturating_add(delta);
                        enqueue_ctrl = true;
                        notify_writer = true;
                    }
                } else if stream.is_cleanly_done() {
                    mark_inactive = true;
                }
                state.total_buffered_bytes = state.total_buffered_bytes.saturating_sub(to_copy);
                mem_waiters = state.take_mem_waiters();
                if enqueue_ctrl {
                    state.enqueue_ctrl_stream(self.stream_id);
                } else if mark_inactive {
                    state.mark_stream_inactive(self.stream_id);
                }
                Poll::Ready(Ok(()))
            } else if let Some((code, ref reason)) = stream.reset {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset ({code:?}): {reason}"),
                )))
            } else if stream.recv_fin {
                if stream.is_cleanly_done() {
                    state.mark_stream_inactive(self.stream_id);
                }
                // Explicit clean EOF after peer FIN + full ciphertext drain.
                Poll::Ready(Ok(()))
            } else if mux_closed {
                // Abrupt connection drop without FIN => explicit UnexpectedEof (never silent EOF).
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "relay connection closed without FIN",
                )))
            } else {
                stream.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };

        wake_all(mem_waiters);
        if notify_writer {
            self.shared.writer_notify.notify_one();
        }
        result
    }
}

impl AsyncWrite for RelayByteStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_stream_buf = self.shared.cfg.initial_stream_window as usize;
        let max_conn_mem = self.shared.cfg.max_total_memory_bytes;
        let mut notify_writer = false;

        let res = {
            let mut state = self.shared.lock_state();
            if let Some(ref sink_err) = state.sink_error {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("relay sink send failed: {sink_err}"),
                )));
            }
            if state.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "relay connection closed",
                )));
            }
            let conn_avail = max_conn_mem.saturating_sub(state.total_buffered_bytes);
            let Some(stream) = state.streams.get_mut(&self.stream_id) else {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "relay stream missing")));
            };
            if let Some((code, ref reason)) = stream.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset ({code:?}): {reason}"),
                )));
            }
            if stream.fin_requested {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "cannot write after stream FIN shutdown",
                )));
            }

            let stream_avail =
                max_stream_buf.saturating_sub(stream.send_buf.len() + stream.in_flight_send_bytes);
            let wanted = buf.len().min(stream_avail).min(conn_avail);
            let accepted = if wanted == 0 {
                0
            } else if let Some(g) = self.shared.global_mem.as_deref() {
                // Fair FIFO registration on global pool with post-register re-check.
                g.reserve_up_to_or_register(wanted, cx.waker())
            } else {
                wanted
            };

            if accepted > 0 {
                stream.send_buf.extend_from_slice(&buf[..accepted]);
                stream.enqueued_bytes_seq = stream.enqueued_bytes_seq.saturating_add(accepted as u64);
                let has_window = stream.send_window > 0;
                if !has_window {
                    stream.stalled_since.get_or_insert_with(Instant::now);
                }
                state.total_buffered_bytes += accepted;
                if has_window {
                    state.enqueue_data_stream(self.stream_id);
                    notify_writer = true;
                }
                Poll::Ready(Ok(accepted))
            } else {
                if stream.send_window == 0 {
                    stream.stalled_since.get_or_insert_with(Instant::now);
                }
                stream.write_waker = Some(cx.waker().clone());
                // If blocked by connection-level memory pool, register on fair FIFO mem_waiters!
                if stream_avail > 0 && conn_avail == 0 {
                    state.mem_waiters.push_back(cx.waker().clone());
                }
                Poll::Pending
            }
        };

        if notify_writer {
            self.shared.writer_notify.notify_one();
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock_state();
        if let Some(ref sink_err) = state.sink_error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("relay sink send failed: {sink_err}"),
            )));
        }
        let closed = state.closed;
        let Some(stream) = state.streams.get_mut(&self.stream_id) else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "relay stream missing")));
        };
        if let Some((code, ref reason)) = stream.reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("stream reset ({code:?}): {reason}"),
            )));
        }
        // Only complete once ALL enqueued bytes have actually succeeded in `ws_sink.send(...)`!
        if stream.send_buf.is_empty() && stream.flushed_bytes_seq >= stream.enqueued_bytes_seq {
            return Poll::Ready(Ok(()));
        }
        if closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "relay connection closed while flushing",
            )));
        }
        if !stream.send_buf.is_empty() && stream.send_window == 0 {
            stream.stalled_since.get_or_insert_with(Instant::now);
        }
        stream.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut notify_writer = false;
        let res = {
            let mut state = self.shared.lock_state();
            if let Some(ref sink_err) = state.sink_error {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("relay sink send failed: {sink_err}"),
                )));
            }
            let closed = state.closed;
            let Some(stream) = state.streams.get_mut(&self.stream_id) else {
                return Poll::Ready(Ok(()));
            };
            if let Some((code, ref reason)) = stream.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("stream reset ({code:?}): {reason}"),
                )));
            }
            // Only complete once `FIN` has actually succeeded in `ws_sink.send(...)`!
            if stream.fin_sent_to_sink {
                return Poll::Ready(Ok(()));
            }
            if closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "relay connection closed before FIN",
                )));
            }
            stream.fin_requested = true;
            stream.write_waker = Some(cx.waker().clone());
            let empty = stream.send_buf.is_empty();
            let fin_in_flight = stream.fin_in_flight;
            let has_window = stream.send_window > 0;
            if !empty && !has_window {
                stream.stalled_since.get_or_insert_with(Instant::now);
            }
            if empty && !fin_in_flight {
                state.enqueue_ctrl_stream(self.stream_id);
                notify_writer = true;
            } else if !empty && has_window {
                state.enqueue_data_stream(self.stream_id);
                notify_writer = true;
            }
            Poll::Pending
        };

        if notify_writer {
            self.shared.writer_notify.notify_one();
        }
        res
    }
}

/// Pop the next encoded frame to transmit, strictly prioritizing control frames over `DATA`
/// and scheduling `DATA` frames in fair round-robin order across ready streams.
///
/// For `DATA` frames, memory permits (`total_buffered_bytes`, `in_flight_send_bytes`, and
/// `global_mem`) remain held in `InFlightDataPermit` until `ws_sink.send(...)` completes!
fn pop_next_outbound_frame(shared: &Arc<MuxShared>) -> Option<(Bytes, OutboundCompletion)> {
    let max_slice = shared.cfg.max_frame_slice;
    let mut state = shared.lock_state();

    // Priority 1: Pre-encoded connection-level control frames (`OPEN`, `ACK`, `CONTROL`, `Ping`/`Pong`).
    if let Some(bytes) = state.ctrl_frames.pop_front() {
        state.in_flight_ctrl_count += 1;
        state.last_activity = Instant::now();
        return Some((bytes, OutboundCompletion::Control));
    }

    // Priority 2: Pre-encoded orphan `RST` frames for rejected/unknown streams.
    if let Some(bytes) = state.orphan_rsts.pop_front() {
        state.in_flight_ctrl_count += 1;
        state.last_activity = Instant::now();
        return Some((bytes, OutboundCompletion::Control));
    }

    // Priority 3: Per-stream control frames (`RST`, `WINDOW`, `FIN`) — NEVER starved by `DATA`.
    while let Some(stream_id) = state.ctrl_ready_streams.pop_front() {
        let Some(stream) = state.streams.get_mut(&stream_id) else {
            continue;
        };
        stream.in_ctrl_queue = false;

        if let Some((code, reason)) = stream.pending_rst.take() {
            let stream_gen = stream.stream_gen;
            if let Ok(encoded) = (Frame::Rst { stream_id, stream_gen, code, reason }).encode(max_slice) {
                state.in_flight_ctrl_count += 1;
                state.last_activity = Instant::now();
                return Some((encoded, OutboundCompletion::Rst { stream_id }));
            }
            state.maybe_reap_stream(stream_id);
            continue;
        }

        if stream.pending_window_credit > 0 && stream.reset.is_none() {
            let credit_delta = stream.pending_window_credit;
            stream.pending_window_credit = 0;
            let stream_gen = stream.stream_gen;
            let still_needs_fin = stream.fin_requested
                && !stream.fin_in_flight
                && !stream.fin_sent_to_sink
                && stream.send_buf.is_empty();
            if still_needs_fin {
                stream.in_ctrl_queue = true;
                state.ctrl_ready_streams.push_back(stream_id);
            }
            if let Ok(encoded) = (Frame::Window { stream_id, stream_gen, credit_delta }).encode(max_slice) {
                state.in_flight_ctrl_count += 1;
                state.last_activity = Instant::now();
                return Some((encoded, OutboundCompletion::Window));
            }
            continue;
        }

        if stream.fin_requested
            && !stream.fin_in_flight
            && !stream.fin_sent_to_sink
            && stream.send_buf.is_empty()
            && stream.reset.is_none()
        {
            stream.fin_in_flight = true;
            stream.stalled_since = None;
            let stream_gen = stream.stream_gen;
            if let Ok(encoded) = (Frame::Fin { stream_id, stream_gen }).encode(max_slice) {
                state.in_flight_ctrl_count += 1;
                state.last_activity = Instant::now();
                return Some((encoded, OutboundCompletion::Fin { stream_id }));
            }
            stream.fin_in_flight = false;
            continue;
        }
    }

    if state.closed {
        return None;
    }

    // Priority 4: Fair round-robin `DATA` scheduling across all ready streams.
    while let Some(stream_id) = state.data_ready_queue.pop_front() {
        let Some(stream) = state.streams.get_mut(&stream_id) else {
            continue;
        };
        stream.in_data_queue = false;

        if stream.reset.is_some() || stream.send_buf.is_empty() || stream.send_window == 0 {
            if !stream.send_buf.is_empty() && stream.send_window == 0 && stream.reset.is_none() {
                stream.stalled_since.get_or_insert_with(Instant::now);
            }
            continue;
        }

        let slice_len = stream.send_buf.len().min(max_slice).min(stream.send_window as usize);
        if slice_len == 0 {
            continue;
        }

        let payload = stream.send_buf.split_to(slice_len).freeze();
        stream.send_window -= slice_len as u32;
        stream.in_flight_send_bytes += slice_len;
        let stream_gen = stream.stream_gen;
        let remaining_buf = stream.send_buf.len();
        let remaining_win = stream.send_window;
        let fin_ready =
            remaining_buf == 0 && stream.fin_requested && !stream.fin_in_flight && !stream.fin_sent_to_sink;

        let requeue_data = if remaining_buf > 0 && remaining_win > 0 {
            stream.in_data_queue = true;
            true
        } else if remaining_buf > 0 && remaining_win == 0 {
            stream.stalled_since.get_or_insert_with(Instant::now);
            false
        } else {
            stream.stalled_since = None;
            false
        };

        if requeue_data {
            state.data_ready_queue.push_back(stream_id);
        }

        // Retain connection & global memory quota in `InFlightDataPermit` until `ws_sink.send` finishes!
        state.in_flight_data_bytes += slice_len;

        if fin_ready {
            state.enqueue_ctrl_stream(stream_id);
        }

        let permit =
            InFlightDataPermit { shared: Arc::clone(shared), stream_id, bytes: slice_len, released: false };
        if let Ok(encoded) = (Frame::Data { stream_id, stream_gen, payload }).encode(max_slice) {
            state.last_activity = Instant::now();
            return Some((encoded, OutboundCompletion::Data { permit }));
        }
        // Encode failure: drop lock before permit drop releases the bytes.
        drop(state);
        drop(permit);
        return None;
    }

    None
}

async fn run_writer_loop<S>(
    shared: Arc<MuxShared>,
    mut ws_sink: futures_util::stream::SplitSink<WebSocketStream<S>, Message>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        if let Some((encoded, completion)) = pop_next_outbound_frame(&shared) {
            match ws_sink.send(Message::Binary(encoded)).await {
                Ok(()) => {
                    match completion {
                        OutboundCompletion::Control | OutboundCompletion::Window => {
                            let mut state = shared.lock_state();
                            state.in_flight_ctrl_count = state.in_flight_ctrl_count.saturating_sub(1);
                        }
                        OutboundCompletion::Rst { stream_id } => {
                            let mut state = shared.lock_state();
                            state.in_flight_ctrl_count = state.in_flight_ctrl_count.saturating_sub(1);
                            state.maybe_reap_stream(stream_id);
                        }
                        OutboundCompletion::Fin { stream_id } => {
                            let mut state = shared.lock_state();
                            state.in_flight_ctrl_count = state.in_flight_ctrl_count.saturating_sub(1);
                            let mut cleanly_done = false;
                            if let Some(s) = state.streams.get_mut(&stream_id) {
                                s.fin_in_flight = false;
                                s.fin_sent_to_sink = true;
                                if let Some(w) = s.write_waker.take() {
                                    w.wake();
                                }
                                cleanly_done = s.is_cleanly_done();
                            }
                            if cleanly_done {
                                state.mark_stream_inactive(stream_id);
                                state.maybe_reap_stream(stream_id);
                            }
                        }
                        OutboundCompletion::Data { permit } => {
                            // Release in-flight memory permit & advance flush watermark ONLY AFTER
                            // `ws_sink.send(...)` succeeded!
                            let waiters = permit.release_on_send_complete(true);
                            wake_all(waiters);
                        }
                    }
                    shared.flush_notify.notify_waiters();
                    continue;
                }
                Err(err) => {
                    let mut waiters = match completion {
                        OutboundCompletion::Data { permit } => permit.release_on_send_complete(false),
                        _ => {
                            let mut state = shared.lock_state();
                            state.in_flight_ctrl_count = state.in_flight_ctrl_count.saturating_sub(1);
                            Vec::new()
                        }
                    };
                    waiters.extend({
                        let mut state = shared.lock_state();
                        state.sink_error = Some(err.to_string());
                        state.close_all(
                            format!("websocket sink write failed: {err}"),
                            shared.global_mem.as_deref(),
                        )
                    });
                    wake_all(waiters);
                    shared.flush_notify.notify_waiters();
                    break;
                }
            }
        }

        let is_closed = shared.lock_state().closed;
        if is_closed {
            let _ = ws_sink.send(Message::Close(None)).await;
            break;
        }

        shared.writer_notify.notified().await;
    }
}

async fn run_reader_loop<S>(
    shared: Arc<MuxShared>,
    mut ws_stream: futures_util::stream::SplitStream<WebSocketStream<S>>,
    open_tx: mpsc::Sender<IncomingOpenRequest>,
    ctrl_tx: mpsc::Sender<ControlMessage>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let max_slice = shared.cfg.max_frame_slice;
    while let Some(item) = ws_stream.next().await {
        let msg = match item {
            Ok(m) => m,
            Err(_) => break,
        };
        let raw = match msg {
            Message::Binary(b) => b,
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {
                shared.lock_state().heard_from_peer();
                continue;
            }
            Message::Text(_) | Message::Frame(_) => break,
        };

        let frame = match Frame::decode(raw, max_slice) {
            Ok(f) => f,
            Err(_) => break,
        };

        shared.lock_state().heard_from_peer();

        match frame {
            Frame::Open { stream_id, stream_gen, initial_window, meta } => {
                let reject_code = {
                    let mut state = shared.lock_state();
                    let prev_for_id = state.last_gen_by_stream.get(&stream_id).copied().unwrap_or(0);
                    if stream_gen == 0
                        || stream_gen <= state.highest_inbound_open_gen
                        || stream_gen <= prev_for_id
                        || state.streams.contains_key(&stream_id)
                        || state.pending_inbound_opens.contains_key(&stream_id)
                    {
                        Some((ResetCode::StaleStreamGen, "STALE_STREAM_GEN"))
                    } else if initial_window == 0 {
                        Some((ResetCode::FlowControlError, "ZERO_INITIAL_WINDOW"))
                    } else {
                        state.highest_inbound_open_gen = stream_gen;
                        state.record_stream_gen(stream_id, stream_gen);
                        // Record pending inbound OPEN BEFORE queuing for accept_stream() so
                        // a pre-accept RST cancels it cleanly!
                        state
                            .pending_inbound_opens
                            .insert(stream_id, PendingInboundOpen { stream_gen, cancelled: false });
                        None
                    }
                };

                if let Some((code, reason)) = reject_code {
                    let mut state = shared.lock_state();
                    state.queue_orphan_rst(stream_id, stream_gen, code, reason.into(), max_slice);
                    drop(state);
                    shared.writer_notify.notify_one();
                    continue;
                }

                let req = IncomingOpenRequest {
                    stream_id,
                    stream_gen,
                    peer_initial_window: initial_window,
                    meta,
                    shared: Arc::clone(&shared),
                    resolved: false,
                };
                if open_tx.try_send(req).is_err() {
                    let mut state = shared.lock_state();
                    state.pending_inbound_opens.remove(&stream_id);
                    state.queue_orphan_rst(
                        stream_id,
                        stream_gen,
                        ResetCode::StreamLimitExceeded,
                        ResetCode::StreamLimitExceeded.canonical_reason().into(),
                        max_slice,
                    );
                    drop(state);
                    shared.writer_notify.notify_one();
                }
            }
            Frame::Ack { stream_id, stream_gen, initial_window } => {
                let (notify, waiters) = {
                    let mut notify = false;
                    let mut waiters = Vec::new();
                    let mut state = shared.lock_state();
                    let mismatch = state.streams.get(&stream_id).is_some_and(|s| s.stream_gen != stream_gen);
                    if mismatch {
                        state.queue_orphan_rst(
                            stream_id,
                            stream_gen,
                            ResetCode::StaleStreamGen,
                            "STALE_STREAM_GEN".into(),
                            max_slice,
                        );
                        notify = true;
                    } else if let Some(stream) = state.streams.get_mut(&stream_id)
                        && let Some(tx) = stream.open_ack_tx.take()
                    {
                        if initial_window == 0 {
                            let _ = tx.send(Err(RelayError::FlowControlViolation(
                                "ACK initial_window == 0".into(),
                            )));
                            waiters = state
                                .reset_stream_local(
                                    stream_id,
                                    ResetCode::FlowControlError,
                                    "ZERO_ACK_WINDOW".into(),
                                    true,
                                    shared.global_mem.as_deref(),
                                )
                                .1;
                            notify = true;
                        } else {
                            stream.send_window = initial_window;
                            if tx.send(Ok(initial_window)).is_err() {
                                // `open_stream` future was dropped right as ACK arrived!
                                // Cleanly remove the slot and send RST to the peer so neither side leaks.
                                stream.handle_dropped = true;
                                waiters = state
                                    .reset_stream_local(
                                        stream_id,
                                        ResetCode::Truncated,
                                        "open_stream cancelled before ACK delivery".into(),
                                        true,
                                        shared.global_mem.as_deref(),
                                    )
                                    .1;
                                notify = true;
                            } else if !stream.send_buf.is_empty() {
                                state.enqueue_data_stream(stream_id);
                                notify = true;
                            }
                        }
                    }
                    (notify, waiters)
                };
                wake_all(waiters);
                if notify {
                    shared.writer_notify.notify_one();
                }
            }
            Frame::Data { stream_id, stream_gen, payload } => {
                let (notify, waiters) = {
                    let mut state = shared.lock_state();
                    let Some(current_gen) = state.streams.get(&stream_id).map(|s| s.stream_gen) else {
                        state.queue_orphan_rst(
                            stream_id,
                            stream_gen,
                            ResetCode::StaleStreamGen,
                            "STALE_STREAM_GEN".into(),
                            max_slice,
                        );
                        drop(state);
                        shared.writer_notify.notify_one();
                        continue;
                    };
                    if current_gen != stream_gen {
                        state.queue_orphan_rst(
                            stream_id,
                            stream_gen,
                            ResetCode::StaleStreamGen,
                            "STALE_STREAM_GEN".into(),
                            max_slice,
                        );
                        drop(state);
                        shared.writer_notify.notify_one();
                        continue;
                    }

                    let len = payload.len();
                    let violation = {
                        let s = &state.streams[&stream_id];
                        if s.reset.is_some() {
                            Some(None)
                        } else if s.recv_fin {
                            Some(Some((ResetCode::ProtocolError, "DATA_AFTER_FIN")))
                        } else if len as u32 > s.recv_window_remaining {
                            Some(Some((ResetCode::FlowControlError, "RECV_WINDOW_EXCEEDED")))
                        } else if state.total_buffered_bytes.saturating_add(len)
                            > shared.cfg.max_total_memory_bytes
                        {
                            Some(Some((ResetCode::MemoryLimitExceeded, "CONN_MEMORY_LIMIT")))
                        } else {
                            None
                        }
                    };

                    if let Some(maybe_rst) = violation {
                        if let Some((code, reason)) = maybe_rst {
                            let (_, w) = state.reset_stream_local(
                                stream_id,
                                code,
                                reason.into(),
                                true,
                                shared.global_mem.as_deref(),
                            );
                            (true, w)
                        } else {
                            (false, Vec::new())
                        }
                    } else if let Some(g) = shared.global_mem.as_deref()
                        && !g.try_reserve(len)
                    {
                        let (_, w) = state.reset_stream_local(
                            stream_id,
                            ResetCode::MemoryLimitExceeded,
                            "GLOBAL_MEMORY_LIMIT".into(),
                            true,
                            shared.global_mem.as_deref(),
                        );
                        (true, w)
                    } else {
                        if let Some(s) = state.streams.get_mut(&stream_id) {
                            s.recv_window_remaining -= len as u32;
                            s.recv_buf.extend_from_slice(&payload);
                            if let Some(w) = s.read_waker.take() {
                                w.wake();
                            }
                        }
                        state.total_buffered_bytes += len;
                        (false, Vec::new())
                    }
                };
                wake_all(waiters);
                if notify {
                    shared.writer_notify.notify_one();
                }
            }
            Frame::Window { stream_id, stream_gen, credit_delta } => {
                let (notify, waiters) = {
                    let mut notify = false;
                    let mut waiters = Vec::new();
                    let mut state = shared.lock_state();
                    let Some(current_gen) = state.streams.get(&stream_id).map(|s| s.stream_gen) else {
                        continue;
                    };
                    if current_gen != stream_gen {
                        state.queue_orphan_rst(
                            stream_id,
                            stream_gen,
                            ResetCode::StaleStreamGen,
                            "STALE_STREAM_GEN".into(),
                            max_slice,
                        );
                        notify = true;
                    } else if let Some(s) = state.streams.get_mut(&stream_id)
                        && s.reset.is_none()
                    {
                        match s.send_window.checked_add(credit_delta) {
                            Some(new_win) => {
                                s.send_window = new_win;
                                s.stalled_since = None;
                                if let Some(w) = s.write_waker.take() {
                                    w.wake();
                                }
                                if !s.send_buf.is_empty() {
                                    state.enqueue_data_stream(stream_id);
                                    notify = true;
                                }
                            }
                            None => {
                                waiters = state
                                    .reset_stream_local(
                                        stream_id,
                                        ResetCode::FlowControlError,
                                        "SEND_WINDOW_OVERFLOW".into(),
                                        true,
                                        shared.global_mem.as_deref(),
                                    )
                                    .1;
                                notify = true;
                            }
                        }
                    }
                    (notify, waiters)
                };
                wake_all(waiters);
                if notify {
                    shared.writer_notify.notify_one();
                }
            }
            Frame::Fin { stream_id, stream_gen } => {
                let mut notify = false;
                let mut state = shared.lock_state();
                let Some(current_gen) = state.streams.get(&stream_id).map(|s| s.stream_gen) else {
                    continue;
                };
                if current_gen != stream_gen {
                    state.queue_orphan_rst(
                        stream_id,
                        stream_gen,
                        ResetCode::StaleStreamGen,
                        "STALE_STREAM_GEN".into(),
                        max_slice,
                    );
                    notify = true;
                } else if let Some(s) = state.streams.get_mut(&stream_id) {
                    s.recv_fin = true;
                    if let Some(w) = s.read_waker.take() {
                        w.wake();
                    }
                    if s.is_cleanly_done() {
                        state.mark_stream_inactive(stream_id);
                        state.maybe_reap_stream(stream_id);
                    }
                }
                drop(state);
                if notify {
                    shared.writer_notify.notify_one();
                }
            }
            Frame::Rst { stream_id, stream_gen, code, reason } => {
                let waiters = {
                    let mut state = shared.lock_state();
                    if let Some(pending) = state.pending_inbound_opens.get_mut(&stream_id)
                        && pending.stream_gen == stream_gen
                    {
                        // Pre-accept RST arrived while OPEN was still queued — mark cancelled
                        // immediately so accept() skips it without allocating a slot or sending ACK!
                        pending.cancelled = true;
                        Vec::new()
                    } else if let Some(s) = state.streams.get(&stream_id)
                        && s.stream_gen == stream_gen
                    {
                        state
                            .reset_stream_local(stream_id, code, reason, false, shared.global_mem.as_deref())
                            .1
                    } else {
                        Vec::new()
                    }
                };
                wake_all(waiters);
            }
            Frame::Control(ctrl) => match ctrl {
                ControlMessage::Ping { nonce } => {
                    if let Ok(encoded) = Frame::Control(ControlMessage::Pong { nonce }).encode(max_slice) {
                        let mut state = shared.lock_state();
                        state.ctrl_frames.push_back(encoded);
                        drop(state);
                        shared.writer_notify.notify_one();
                    }
                }
                ControlMessage::Pong { .. } => {}
                other => {
                    if ctrl_tx.send(other).await.is_err() {
                        break;
                    }
                }
            },
        }
    }

    let waiters = {
        let mut state = shared.lock_state();
        state.close_all("websocket stream ended".into(), shared.global_mem.as_deref())
    };
    wake_all(waiters);
    shared.writer_notify.notify_one();
}

async fn run_watchdog_loop(shared: Arc<MuxShared>) {
    let tick_ms = (shared.cfg.stall_disconnect_timeout.as_millis() as u64 / 4).clamp(20, 250);
    let mut interval = tokio::time::interval(Duration::from_millis(tick_ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        interval.tick().await;
        let now = Instant::now();
        let mut notify = false;
        let mut waiters = Vec::new();
        let mut should_break = false;

        {
            let mut state = shared.lock_state();
            if state.closed {
                break;
            }

            // 1. Stop-line abort timeout.
            if let Some(stop_line) = shared.cfg.stop_line_timeout
                && now.saturating_duration_since(state.started_at) >= stop_line
            {
                let ids: Vec<u32> = state.streams.keys().copied().collect();
                for id in ids {
                    let (_, w) = state.reset_stream_local(
                        id,
                        ResetCode::StopLineAbort,
                        ResetCode::StopLineAbort.canonical_reason().into(),
                        true,
                        shared.global_mem.as_deref(),
                    );
                    waiters.extend(w);
                }
                waiters
                    .extend(state.close_all("stop-line abort reached".into(), shared.global_mem.as_deref()));
                notify = true;
                should_break = true;
            } else {
                // 2. Per-stream slow-peer stall-disconnect timeout (strictly < 45s lease).
                let stalled_ids: Vec<u32> = state
                    .streams
                    .iter()
                    .filter_map(|(&id, s)| {
                        let since = s.stalled_since?;
                        if s.reset.is_none()
                            && now.saturating_duration_since(since) >= shared.cfg.stall_disconnect_timeout
                        {
                            Some(id)
                        } else {
                            None
                        }
                    })
                    .collect();
                for id in stalled_ids {
                    let (_, w) = state.reset_stream_local(
                        id,
                        ResetCode::StallTimeout,
                        ResetCode::StallTimeout.canonical_reason().into(),
                        true,
                        shared.global_mem.as_deref(),
                    );
                    waiters.extend(w);
                    notify = true;
                }

                // 3. Connection idle timeout.
                if now.saturating_duration_since(state.last_activity) >= shared.cfg.idle_timeout {
                    let ids: Vec<u32> = state.streams.keys().copied().collect();
                    for id in ids {
                        let (_, w) = state.reset_stream_local(
                            id,
                            ResetCode::IdleTimeout,
                            ResetCode::IdleTimeout.canonical_reason().into(),
                            true,
                            shared.global_mem.as_deref(),
                        );
                        waiters.extend(w);
                    }
                    waiters.extend(state.close_all("idle timeout".into(), shared.global_mem.as_deref()));
                    notify = true;
                    should_break = true;
                }
            }
        }

        wake_all(waiters);
        if notify {
            shared.writer_notify.notify_one();
        }
        if should_break {
            break;
        }
    }
}
