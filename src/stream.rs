#[cfg(feature = "quic-transport")]
use crate::transport::application::QuicApplicationStream;
#[cfg(feature = "webrtc")]
use crate::webrtc;
use crate::{config, tcp, websocket, ResultType};
use bytes::{Bytes, BytesMut};
use sodiumoxide::crypto::secretbox::Key;
use std::{
    collections::{HashMap, VecDeque},
    io::{Error, ErrorKind},
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
};

const SLOW_ASYNC_WRITE_THRESHOLD: Duration = Duration::from_millis(250);
const ASYNC_WRITE_ONE_SECOND_CHECKPOINT: Duration = Duration::from_secs(1);
const ASYNC_WRITE_FOUR_SECOND_CHECKPOINT: Duration = Duration::from_secs(4);
const SLOW_ASYNC_WRITE_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsyncStreamProgressSnapshot {
    pub context: String,
    pub queued_messages: usize,
    pub active_write_kind: Option<&'static str>,
    pub active_write_bytes: usize,
    pub active_write_elapsed_ms: Option<u128>,
    pub last_read_elapsed_ms: u128,
    pub last_write_elapsed_ms: u128,
    pub completed_messages: u64,
    pub completed_bytes: u64,
    pub latest_replacements: u64,
    pub rejected_messages: u64,
}

struct IoProgressState {
    last_read_at: Instant,
    last_write_at: Instant,
    active_write: Option<(&'static str, usize, Instant)>,
    completed_messages: u64,
    completed_bytes: u64,
    // The speed at which the writer gets rid of data, measured over the time it spends
    // writing: bytes and time of the sample being collected, and the last result.
    drain_sample_bytes: u64,
    drain_sample_busy: Duration,
    drain_bytes_per_second: u64,
}

impl IoProgressState {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_read_at: now,
            last_write_at: now,
            active_write: None,
            completed_messages: 0,
            completed_bytes: 0,
            drain_sample_bytes: 0,
            drain_sample_busy: Duration::ZERO,
            drain_bytes_per_second: 0,
        }
    }

    /// Counts a finished write towards the drain speed.
    fn note_drained(&mut self, bytes: usize, busy: Duration) {
        self.drain_sample_bytes = self.drain_sample_bytes.saturating_add(bytes as u64);
        self.drain_sample_busy = self.drain_sample_busy.saturating_add(busy);
        if self.drain_sample_busy >= DRAIN_SPEED_SAMPLE {
            let micros = self.drain_sample_busy.as_micros().max(1);
            self.drain_bytes_per_second = (u128::from(self.drain_sample_bytes) * 1_000_000 / micros)
                .min(u128::from(u64::MAX)) as u64;
            self.drain_sample_bytes = 0;
            self.drain_sample_busy = Duration::ZERO;
        }
    }
}

struct OutboundMessage {
    bytes: Bytes,
    kind: &'static str,
    encrypt: bool,
    completion: Option<oneshot::Sender<Result<(), String>>>,
    /// Not a message: the writer switches its half to raw bytes here, after everything
    /// queued before (`DuplexStream::set_raw`).
    switch_to_raw: bool,
}

enum OutboundEntry {
    Reliable(OutboundMessage),
    Latest((u64, u64)),
    Video((i32, u64), OutboundMessage),
}

/// How many entries bulk file data may leave waiting in a duplex outbox.
///
/// File blocks are produced by a timer, far faster than a slow link drains them. Without a
/// bound they fill the whole outbox: the next block is refused with `WouldBlock`, and input,
/// control messages and video wait behind megabytes of file data. Sixteen 128 KiB blocks keep
/// the writer busy between timer ticks and leave the rest of the queue to everything else.
const BULK_OUTBOX_MAX_ENTRIES: usize = 16;
/// How long the data waiting in a duplex outbox may take to leave before bulk producers
/// stop adding to it. Input and video queue behind file blocks, so this is what a transfer
/// adds to their delay on a slow link. On a fast link `BULK_OUTBOX_MAX_ENTRIES` is the bound.
const BULK_OUTBOX_TARGET_DELAY: Duration = Duration::from_millis(100);
/// Time spent writing that one measurement of the drain speed covers.
const DRAIN_SPEED_SAMPLE: Duration = Duration::from_millis(50);
const MAX_PENDING_VIDEO_TRACKS: usize = 16;
const MAX_VIDEO_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_VIDEO_BYTES: usize = 64 * 1024 * 1024;

struct OutboundState {
    entries: VecDeque<OutboundEntry>,
    latest: HashMap<(u64, u64), OutboundMessage>,
    latest_generation: u64,
    capacity: usize,
    closed: bool,
    latest_replacements: u64,
    rejected_messages: u64,
}

#[derive(Clone)]
struct OutboundQueue {
    state: Arc<Mutex<OutboundState>>,
    notify: Arc<Notify>,
}

impl OutboundQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(OutboundState {
                entries: VecDeque::new(),
                latest: HashMap::new(),
                latest_generation: 0,
                capacity: capacity.max(1),
                closed: false,
                latest_replacements: 0,
                rejected_messages: 0,
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    fn enqueue(&self, message: OutboundMessage) -> ResultType<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::BrokenPipe, "async stream writer is closed").into());
        }
        if state.entries.len() >= state.capacity {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::WouldBlock, "async stream outbox is full").into());
        }
        state.entries.push_back(OutboundEntry::Reliable(message));
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    fn enqueue_barrier(&self, message: OutboundMessage) -> ResultType<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::BrokenPipe, "async stream writer is closed").into());
        }
        if state.entries.len() >= state.capacity {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::WouldBlock, "async stream outbox is full").into());
        }
        state.latest_generation = state.latest_generation.wrapping_add(1);
        state.entries.push_back(OutboundEntry::Reliable(message));
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    fn enqueue_latest(&self, key: u64, message: OutboundMessage) -> ResultType<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::BrokenPipe, "async stream writer is closed").into());
        }
        let generation_key = (key, state.latest_generation);
        if let Some(previous) = state.latest.get_mut(&generation_key) {
            *previous = message;
            state.latest_replacements = state.latest_replacements.saturating_add(1);
            return Ok(());
        }
        if state.entries.len() >= state.capacity {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::WouldBlock, "async stream outbox is full").into());
        }
        state.latest.insert(generation_key, message);
        state
            .entries
            .push_back(OutboundEntry::Latest(generation_key));
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    // Encoded video is not a replaceable snapshot: losing a delta invalidates
    // its successors. Reject admission explicitly so the owner can recover
    // that track. One pending frame per key also prevents a busy display from
    // occupying all writer slots. The active write is outside this budget.
    fn enqueue_video(&self, display: i32, key: u64, message: OutboundMessage) -> ResultType<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::BrokenPipe, "async stream writer is closed").into());
        }
        if state.entries.iter().any(|entry| {
            matches!(entry,
            OutboundEntry::Video((d, stream), _) if *d == display && *stream > key)
        }) {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(ErrorKind::WouldBlock, "obsolete encoded video stream").into());
        }
        state.entries.retain(|entry| {
            !matches!(entry,
            OutboundEntry::Video((d, stream), _) if *d == display && *stream < key)
        });
        let mut bytes = message.bytes.len();
        let mut tracks = 0;
        let mut occupied = false;
        for entry in &state.entries {
            if let OutboundEntry::Video(pending_key, pending) = entry {
                occupied |= *pending_key == (display, key);
                tracks += 1;
                bytes = bytes.saturating_add(pending.bytes.len());
            }
        }
        if occupied
            || tracks >= MAX_PENDING_VIDEO_TRACKS
            || message.bytes.len() > MAX_VIDEO_FRAME_BYTES
            || bytes > MAX_PENDING_VIDEO_BYTES
            || state.entries.len() >= state.capacity.saturating_sub(1)
        {
            state.rejected_messages = state.rejected_messages.saturating_add(1);
            return Err(Error::new(
                ErrorKind::WouldBlock,
                "encoded video outbox budget exceeded",
            )
            .into());
        }
        state
            .entries
            .push_back(OutboundEntry::Video((display, key), message));
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    async fn dequeue(&self) -> Option<OutboundMessage> {
        loop {
            let notified = self.notify.notified();
            {
                let mut state = self.state.lock().unwrap();
                while let Some(entry) = state.entries.pop_front() {
                    match entry {
                        OutboundEntry::Reliable(message) | OutboundEntry::Video(_, message) => {
                            return Some(message)
                        }
                        OutboundEntry::Latest(key) => {
                            if let Some(message) = state.latest.remove(&key) {
                                return Some(message);
                            }
                        }
                    }
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        drop(state);
        self.notify.notify_waiters();
    }

    fn len(&self) -> usize {
        self.state.lock().unwrap().entries.len()
    }

    /// Whether a bulk producer may queue more now, given the speed at which the writer
    /// drains the queue (zero: not measured yet).
    ///
    /// The queue may hold what leaves in `BULK_OUTBOX_TARGET_DELAY`, and never more than
    /// `BULK_OUTBOX_MAX_ENTRIES` entries or half of its capacity. An empty queue always takes
    /// one message, otherwise a link slower than one block per target delay would never get
    /// any. A closed queue answers yes so that the producer's next send reports the real
    /// error instead of waiting forever.
    fn has_bulk_room(&self, drain_bytes_per_second: u64) -> bool {
        let state = self.state.lock().unwrap();
        if state.closed {
            return true;
        }
        if state.entries.len() >= BULK_OUTBOX_MAX_ENTRIES.min((state.capacity / 2).max(1)) {
            return false;
        }
        let queued: u64 = state
            .entries
            .iter()
            .map(|entry| match entry {
                OutboundEntry::Reliable(message) | OutboundEntry::Video(_, message) => {
                    message.bytes.len() as u64
                }
                OutboundEntry::Latest(key) => state
                    .latest
                    .get(key)
                    .map(|message| message.bytes.len() as u64)
                    .unwrap_or(0),
            })
            .sum();
        let budget = (u128::from(drain_bytes_per_second) * BULK_OUTBOX_TARGET_DELAY.as_millis()
            / 1_000)
            .min(u128::from(u64::MAX)) as u64;
        queued == 0 || queued < budget
    }

    fn counters(&self) -> (u64, u64) {
        let state = self.state.lock().unwrap();
        (state.latest_replacements, state.rejected_messages)
    }

    fn fail_pending(&self, error: &str) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        let mut pending: Vec<_> = state
            .entries
            .drain(..)
            .filter_map(|entry| match entry {
                OutboundEntry::Reliable(message) | OutboundEntry::Video(_, message) => {
                    Some(message)
                }
                OutboundEntry::Latest(_) => None,
            })
            .collect();
        pending.extend(state.latest.drain().map(|(_, message)| message));
        for message in pending {
            if let Some(completion) = message.completion {
                let _ = completion.send(Err(error.to_owned()));
            }
        }
        drop(state);
        self.notify.notify_waiters();
    }
}

enum StreamReader {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsReadHalf),
    Tcp(tcp::FramedReadHalf),
}

impl StreamReader {
    async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(stream) => stream.next().await,
            Self::WebSocket(stream) => stream.next().await,
            Self::Tcp(stream) => stream.next().await,
        }
    }

    fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(stream) => stream.set_raw(),
            Self::WebSocket(stream) => stream.set_raw(),
            Self::Tcp(stream) => stream.set_raw(),
        }
    }
}

enum StreamWriter {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsWriteHalf),
    Tcp(tcp::FramedWriteHalf),
}

impl StreamWriter {
    async fn send(&mut self, bytes: Bytes, encrypt: bool) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(stream) => {
                if encrypt {
                    stream.send_raw(bytes.to_vec()).await
                } else {
                    stream.send_bytes(bytes).await
                }
            }
            Self::WebSocket(stream) => {
                if encrypt {
                    stream.send_raw(bytes.to_vec()).await
                } else {
                    stream.send_bytes(bytes).await
                }
            }
            Self::Tcp(stream) => {
                if encrypt {
                    stream.send_raw(bytes.to_vec()).await
                } else {
                    stream.send_bytes(bytes).await
                }
            }
        }
    }

    fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(stream) => stream.set_raw(),
            Self::WebSocket(stream) => stream.set_raw(),
            Self::Tcp(stream) => stream.set_raw(),
        }
    }

    fn tcp_diagnostics(&self) -> Option<tcp::TcpSocketDiagnostics> {
        match self {
            Self::Tcp(stream) => stream.tcp_diagnostics(),
            _ => None,
        }
    }
}

pub struct DuplexStream {
    reader: StreamReader,
    outbox: OutboundQueue,
    writer_task: JoinHandle<()>,
    writer_errors: mpsc::UnboundedReceiver<String>,
    writer_error_channel_closed: bool,
    terminal_writer_error: Option<String>,
    local_addr: SocketAddr,
    secure_transport: bool,
    secured: bool,
    context: String,
    progress: Arc<Mutex<IoProgressState>>,
    send_timeout_ms: Arc<AtomicU64>,
    /// After `set_raw`: the stream carries a tunnel.
    raw: bool,
    /// The counters of the TCP or WebSocket connection under the reader and writer tasks.
    traffic: Option<crate::traffic::TrafficCounters>,
}

impl DuplexStream {
    async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        if let Some(error) = self.terminal_writer_error.as_ref() {
            return Some(Err(Error::new(ErrorKind::BrokenPipe, error.clone())));
        }
        let result = if self.writer_error_channel_closed {
            self.reader.next().await
        } else {
            tokio::select! {
                result = self.reader.next() => result,
                error = self.writer_errors.recv() => {
                    match error {
                        Some(error) => {
                            self.terminal_writer_error = Some(error.clone());
                            Some(Err(Error::new(ErrorKind::BrokenPipe, error)))
                        }
                        None => {
                            self.writer_error_channel_closed = true;
                            self.reader.next().await
                        }
                    }
                }
            }
        };
        if matches!(result, Some(Ok(_))) {
            self.progress.lock().unwrap().last_read_at = Instant::now();
        }
        result
    }

    fn enqueue(&self, bytes: Bytes, kind: &'static str, encrypt: bool) -> ResultType<()> {
        self.outbox.enqueue(OutboundMessage {
            bytes,
            kind,
            encrypt,
            completion: None,
            switch_to_raw: false,
        })
    }

    /// Raw bytes from here on, as `FramedStream::set_raw` does. The read half switches now: it
    /// is read by the caller. The write half switches in the writer task, after the messages
    /// queued before; they still leave framed and encrypted. Queued as a barrier, so that no
    /// "latest" message queued before can be replaced by one queued after.
    fn set_raw(&mut self) -> ResultType<()> {
        self.outbox.enqueue_barrier(OutboundMessage {
            bytes: Bytes::new(),
            kind: "SwitchToRaw",
            encrypt: false,
            completion: None,
            switch_to_raw: true,
        })?;
        self.reader.set_raw();
        self.raw = true;
        Ok(())
    }

    /// A tunnel's bytes (`Stream::send_bytes` after `set_raw`): queued, and waited for until
    /// written, so that a tunnel that produces faster than the link drains waits instead of
    /// finding the outbox full, which ended it.
    async fn send_tunnel_bytes(&self, bytes: Bytes) -> ResultType<()> {
        let (completion, completed) = oneshot::channel();
        self.outbox.enqueue(OutboundMessage {
            bytes,
            kind: "Bytes",
            encrypt: false,
            completion: Some(completion),
            switch_to_raw: false,
        })?;
        match completed.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(Error::new(ErrorKind::BrokenPipe, error).into()),
            Err(_) => Err(Error::new(
                ErrorKind::BrokenPipe,
                "async stream writer stopped before completing the send",
            )
            .into()),
        }
    }

    fn enqueue_barrier(&self, bytes: Bytes, kind: &'static str) -> ResultType<()> {
        self.outbox.enqueue_barrier(OutboundMessage {
            bytes,
            kind,
            encrypt: true,
            completion: None,
            switch_to_raw: false,
        })
    }

    fn enqueue_latest(&self, key: u64, bytes: Bytes, kind: &'static str) -> ResultType<()> {
        self.outbox.enqueue_latest(
            key,
            OutboundMessage {
                bytes,
                kind,
                encrypt: true,
                completion: None,
                switch_to_raw: false,
            },
        )
    }

    async fn enqueue_and_wait(&self, bytes: Bytes, kind: &'static str) -> ResultType<()> {
        let (completion, completed) = oneshot::channel();
        self.outbox.enqueue(OutboundMessage {
            bytes,
            kind,
            encrypt: true,
            completion: Some(completion),
            switch_to_raw: false,
        })?;
        match completed.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(Error::new(ErrorKind::BrokenPipe, error).into()),
            Err(_) => Err(Error::new(
                ErrorKind::BrokenPipe,
                "async stream writer stopped before completing the send",
            )
            .into()),
        }
    }

    fn progress_snapshot(&self) -> AsyncStreamProgressSnapshot {
        let now = Instant::now();
        let progress = self.progress.lock().unwrap();
        let (active_write_kind, active_write_bytes, active_write_elapsed_ms) = progress
            .active_write
            .map(|(kind, bytes, started)| {
                (
                    Some(kind),
                    bytes,
                    Some(now.saturating_duration_since(started).as_millis()),
                )
            })
            .unwrap_or((None, 0, None));
        let (latest_replacements, rejected_messages) = self.outbox.counters();
        AsyncStreamProgressSnapshot {
            context: self.context.clone(),
            queued_messages: self.outbox.len(),
            active_write_kind,
            active_write_bytes,
            active_write_elapsed_ms,
            last_read_elapsed_ms: now
                .saturating_duration_since(progress.last_read_at)
                .as_millis(),
            last_write_elapsed_ms: now
                .saturating_duration_since(progress.last_write_at)
                .as_millis(),
            completed_messages: progress.completed_messages,
            completed_bytes: progress.completed_bytes,
            latest_replacements,
            rejected_messages,
        }
    }
}

impl DuplexStream {
    fn file_send_ready(&self) -> bool {
        let drain_bytes_per_second = self.progress.lock().unwrap().drain_bytes_per_second;
        self.outbox.has_bulk_room(drain_bytes_per_second)
    }
}

impl Drop for DuplexStream {
    fn drop(&mut self) {
        self.outbox.close();
        self.writer_task.abort();
    }
}

async fn run_stream_writer(
    mut writer: StreamWriter,
    outbox: OutboundQueue,
    errors: mpsc::UnboundedSender<String>,
    context: String,
    progress: Arc<Mutex<IoProgressState>>,
    send_timeout_ms: Arc<AtomicU64>,
) {
    while let Some(message) = outbox.dequeue().await {
        let OutboundMessage {
            bytes: payload,
            kind,
            encrypt,
            completion,
            switch_to_raw,
        } = message;
        if switch_to_raw {
            writer.set_raw();
            if let Some(completion) = completion {
                let _ = completion.send(Ok(()));
            }
            continue;
        }
        let started = Instant::now();
        let bytes = payload.len();
        progress.lock().unwrap().active_write = Some((kind, bytes, started));
        let timeout_ms = send_timeout_ms.load(Ordering::Relaxed);
        let tcp_diagnostics = writer.tcp_diagnostics();
        let send = async {
            if timeout_ms == 0 {
                writer.send(payload, encrypt).await
            } else {
                match tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    writer.send(payload, encrypt),
                )
                .await
                {
                    Ok(result) => result,
                    // A timed-out write may have emitted only part of a frame.
                    // Treat it as terminal and drop the writer below; never
                    // attempt another write on the same byte stream.
                    Err(_) => Err(Error::new(
                        ErrorKind::TimedOut,
                        format!("async stream send exceeded {timeout_ms}ms"),
                    )
                    .into()),
                }
            }
        };
        tokio::pin!(send);
        let checkpoints = [
            SLOW_ASYNC_WRITE_THRESHOLD,
            ASYNC_WRITE_ONE_SECOND_CHECKPOINT,
            ASYNC_WRITE_FOUR_SECOND_CHECKPOINT,
        ];
        let mut checkpoint = 0usize;
        let mut next_log_at = checkpoints[checkpoint];
        loop {
            let sleep_for = next_log_at.saturating_sub(started.elapsed());
            tokio::select! {
                result = &mut send => {
                    match result {
                        Ok(()) => {
                            let mut state = progress.lock().unwrap();
                            state.active_write = None;
                            state.last_write_at = Instant::now();
                            state.completed_messages = state.completed_messages.saturating_add(1);
                            state.completed_bytes = state.completed_bytes.saturating_add(bytes as u64);
                            state.note_drained(bytes, started.elapsed());
                            drop(state);
                            if started.elapsed() >= SLOW_ASYNC_WRITE_THRESHOLD {
                                log::warn!(
                                    "async stream send recovered: context={}, kind={}, bytes={}, elapsed_ms={}, queued={}",
                                    context,
                                    kind,
                                    bytes,
                                    started.elapsed().as_millis(),
                                    outbox.len()
                                );
                            }
                            if let Some(completion) = completion {
                                let _ = completion.send(Ok(()));
                            }
                        }
                        Err(error) => {
                            progress.lock().unwrap().active_write = None;
                            let detail = format!(
                                "async stream send failed: context={context}, kind={}, bytes={}, elapsed_ms={}, timeout_ms={}, error={error}",
                                kind,
                                bytes,
                                started.elapsed().as_millis(),
                                timeout_ms
                            );
                            log::warn!("{detail}");
                            if let Some(completion) = completion {
                                let _ = completion.send(Err(detail.clone()));
                            }
                            let _ = errors.send(detail);
                            outbox.fail_pending("async stream writer stopped after a send failure");
                            return;
                        }
                    }
                    break;
                }
                _ = tokio::time::sleep(sleep_for) => {
                    let snapshot = {
                        let state = progress.lock().unwrap();
                        (
                            Instant::now().saturating_duration_since(state.last_read_at).as_millis(),
                            Instant::now().saturating_duration_since(state.last_write_at).as_millis(),
                            state.completed_messages,
                            state.completed_bytes,
                        )
                    };
                    let tcp_info = tcp_diagnostics
                        .as_ref()
                        .and_then(|diagnostics| diagnostics.snapshot().ok())
                        .map(|info| info.to_string())
                        .unwrap_or_else(|| "unavailable".to_owned());
                    let (latest_replacements, rejected_messages) = outbox.counters();
                    log::warn!(
                        "async stream send stalled: context={}, kind={}, bytes={}, elapsed_ms={}, timeout_ms={}, queued={}, last_read_ms={}, last_write_ms={}, completed_messages={}, completed_bytes={}, latest_replacements={}, rejected_messages={}, tcp_info=[{}]",
                        context,
                        kind,
                        bytes,
                        started.elapsed().as_millis(),
                        timeout_ms,
                        outbox.len(),
                        snapshot.0,
                        snapshot.1,
                        snapshot.2,
                        snapshot.3,
                        latest_replacements,
                        rejected_messages,
                        tcp_info
                    );
                    if checkpoint + 1 < checkpoints.len() {
                        checkpoint += 1;
                        next_log_at = checkpoints[checkpoint];
                    } else {
                        next_log_at = next_log_at.saturating_add(SLOW_ASYNC_WRITE_LOG_INTERVAL);
                    }
                }
            }
        }
    }
}

// support Websocket and tcp.
pub enum Stream {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsFramedStream),
    Tcp(tcp::FramedStream),
    Duplex(DuplexStream),
    #[cfg(feature = "quic-transport")]
    Quic(QuicApplicationStream),
}

impl Stream {
    #[inline]
    pub fn is_quic(&self) -> bool {
        #[cfg(feature = "quic-transport")]
        if matches!(self, Self::Quic(_)) {
            return true;
        }
        false
    }

    #[cfg(feature = "quic-transport")]
    pub fn quic_stats(&self) -> Option<crate::transport::quic::QuicConnectionStats> {
        match self {
            Self::Quic(stream) => Some(stream.stats()),
            _ => None,
        }
    }

    #[cfg(feature = "quic-transport")]
    pub fn set_quic_video_datagram_queue_policy(
        &self,
        target: Duration,
        minimum_bytes: usize,
    ) -> bool {
        match self {
            Self::Quic(stream) => {
                stream.set_video_datagram_queue_policy(target, minimum_bytes);
                true
            }
            _ => false,
        }
    }

    #[cfg(feature = "quic-transport")]
    pub fn begin_quic_teardown(&self, reason: &[u8]) -> bool {
        match self {
            Self::Quic(stream) => {
                stream.begin_teardown(reason);
                true
            }
            _ => false,
        }
    }

    #[cfg(feature = "quic-transport")]
    pub async fn wait_quic_closed(&self, timeout: Duration) -> bool {
        match self {
            Self::Quic(stream) => tokio::time::timeout(timeout, stream.wait_closed())
                .await
                .is_ok(),
            _ => false,
        }
    }

    #[cfg(feature = "quic-transport")]
    pub fn quic_peer_binding(&self) -> Option<&crate::transport::quic::QuicPeerBinding> {
        match self {
            Self::Quic(stream) => Some(stream.peer_binding()),
            _ => None,
        }
    }

    #[inline]
    pub fn has_secure_transport(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(_) => true,
            Stream::WebSocket(s) => s.has_tls_transport(),
            Stream::Tcp(_) => false,
            Stream::Duplex(s) => s.secure_transport,
            #[cfg(feature = "quic-transport")]
            Stream::Quic(_) => true,
        }
    }

    #[inline]
    pub fn set_send_timeout(&mut self, ms: u64) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_send_timeout(ms),
            Stream::WebSocket(s) => s.set_send_timeout(ms),
            Stream::Tcp(s) => s.set_send_timeout(ms),
            Stream::Duplex(s) => s.send_timeout_ms.store(ms, Ordering::Relaxed),
            #[cfg(feature = "quic-transport")]
            Stream::Quic(_) => {}
        }
    }

    #[inline]
    pub fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_raw(),
            Stream::WebSocket(s) => s.set_raw(),
            Stream::Tcp(s) => s.set_raw(),
            Stream::Duplex(s) => {
                if let Err(error) = s.set_raw() {
                    log::warn!("set_raw could not be queued after stream split: {error}");
                }
            }
            #[cfg(feature = "quic-transport")]
            Stream::Quic(stream) => stream.set_raw(),
        }
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_bytes(bytes).await,
            Stream::WebSocket(s) => s.send_bytes(bytes).await,
            Stream::Tcp(s) => s.send_bytes(bytes).await,
            Stream::Duplex(s) if s.raw => s.send_tunnel_bytes(bytes).await,
            Stream::Duplex(s) => s.enqueue(bytes, "Bytes", false),
            #[cfg(feature = "quic-transport")]
            Stream::Quic(s) => s.send_bytes(bytes).await,
        }
    }

    #[inline]
    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_raw(bytes).await,
            Stream::WebSocket(s) => s.send_raw(bytes).await,
            Stream::Tcp(s) => s.send_raw(bytes).await,
            Stream::Duplex(s) => s.enqueue(Bytes::from(bytes), "Raw", true),
            #[cfg(feature = "quic-transport")]
            Stream::Quic(s) => s.enqueue(Bytes::from(bytes)),
        }
    }

    #[inline]
    pub fn set_key(&mut self, key: Key) {
        self.set_key_with_mode(key, tcp::NonceMode::Legacy);
    }

    /// Sets the session key; `mode` applies to the secretbox channel of TCP,
    /// KCP and WebSocket streams (WebRTC and QUIC use their own encryption).
    #[inline]
    pub fn set_key_with_mode(&mut self, key: Key, mode: tcp::NonceMode) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_key(key),
            Stream::WebSocket(s) => s.set_key_with_mode(key, mode),
            Stream::Tcp(s) => s.set_key_with_mode(key, mode),
            Stream::Duplex(_) => log::warn!("set_key ignored after stream split"),
            #[cfg(feature = "quic-transport")]
            Stream::Quic(_) => log::debug!("application secretbox key is redundant over QUIC TLS"),
        }
    }

    #[inline]
    pub fn is_secured(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured(),
            Stream::WebSocket(s) => s.is_secured(),
            Stream::Tcp(s) => s.is_secured(),
            Stream::Duplex(s) => s.secured,
            #[cfg(feature = "quic-transport")]
            Stream::Quic(_) => true,
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        timeout: u64,
    ) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.next_timeout(timeout).await,
            Stream::WebSocket(s) => s.next_timeout(timeout).await,
            Stream::Tcp(s) => s.next_timeout(timeout).await,
            Stream::Duplex(s) => {
                match tokio::time::timeout(Duration::from_millis(timeout), s.next()).await {
                    Ok(result) => result,
                    Err(_) => None,
                }
            }
            #[cfg(feature = "quic-transport")]
            Stream::Quic(s) => {
                match tokio::time::timeout(Duration::from_millis(timeout), s.next()).await {
                    Ok(result) => result,
                    Err(_) => None,
                }
            }
        }
    }

    /// establish connect from websocket
    #[inline]
    pub async fn connect_websocket(
        url: impl AsRef<str>,
        local_addr: Option<SocketAddr>,
        proxy_conf: Option<&config::Socks5Server>,
        timeout_ms: u64,
    ) -> ResultType<Self> {
        let ws_stream =
            websocket::WsFramedStream::new(url, local_addr, proxy_conf, timeout_ms).await?;
        log::debug!("WebSocket connection established");
        Ok(Self::WebSocket(ws_stream))
    }

    /// send message
    #[inline]
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.send(msg).await,
            Self::WebSocket(ws) => ws.send(msg).await,
            Self::Tcp(tcp) => tcp.send(msg).await,
            Self::Duplex(stream) => {
                stream.enqueue(Bytes::from(msg.write_to_bytes()?), "Message", true)
            }
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.enqueue(Bytes::from(msg.write_to_bytes()?)),
        }
    }

    pub async fn send_tagged(
        &mut self,
        kind: &'static str,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::Duplex(stream) => stream.enqueue(Bytes::from(msg.write_to_bytes()?), kind, true),
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.enqueue(Bytes::from(msg.write_to_bytes()?)),
            _ => self.send(msg).await,
        }
    }

    pub async fn send_ordering_tagged(
        &mut self,
        kind: &'static str,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::Duplex(stream) => {
                stream.enqueue_barrier(Bytes::from(msg.write_to_bytes()?), kind)
            }
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.enqueue(Bytes::from(msg.write_to_bytes()?)),
            _ => self.send(msg).await,
        }
    }

    pub async fn send_tagged_and_wait(
        &mut self,
        kind: &'static str,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::Duplex(stream) => {
                stream
                    .enqueue_and_wait(Bytes::from(msg.write_to_bytes()?), kind)
                    .await
            }
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => {
                stream
                    .enqueue_control_and_wait(Bytes::from(msg.write_to_bytes()?))
                    .await
            }
            _ => self.send(msg).await,
        }
    }

    /// Bounded video admission. Unlike `send_latest`, TCP never silently
    /// replaces encoded reference frames. QUIC owns its scoped loss recovery.
    pub async fn send_video(
        &mut self,
        display: i32,
        key: u64,
        kind: &'static str,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::Duplex(stream) => stream.outbox.enqueue_video(
                display,
                key,
                OutboundMessage {
                    bytes: Bytes::from(msg.write_to_bytes()?),
                    kind,
                    encrypt: true,
                    completion: None,
                    switch_to_raw: false,
                },
            ),
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.enqueue_latest(key, Bytes::from(msg.write_to_bytes()?)),
            _ => self.send(msg).await,
        }
    }

    pub async fn send_latest(
        &mut self,
        key: u64,
        kind: &'static str,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::Duplex(stream) => {
                stream.enqueue_latest(key, Bytes::from(msg.write_to_bytes()?), kind)
            }
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.enqueue_latest(key, Bytes::from(msg.write_to_bytes()?)),
            _ => self.send(msg).await,
        }
    }

    /// receive message
    #[inline]
    pub async fn next(&mut self) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.next().await,
            Self::WebSocket(ws) => ws.next().await,
            Self::Tcp(tcp) => tcp.next().await,
            Self::Duplex(stream) => stream.next().await,
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.next().await,
        }
    }

    /// The bytes this connection has sent and received since it started (`crate::traffic`).
    /// `None` where it is not counted: WebRTC, and a duplex stream made over another duplex
    /// or QUIC stream.
    pub fn traffic(&self) -> Option<crate::traffic::TrafficTotals> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(_) => None,
            Self::WebSocket(ws) => Some(ws.traffic_counters().totals()),
            Self::Tcp(tcp) => Some(tcp.traffic_counters().totals()),
            Self::Duplex(stream) => stream.traffic.as_ref().map(|counters| counters.totals()),
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => Some(stream.traffic()),
        }
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.local_addr(),
            Self::WebSocket(ws) => ws.local_addr(),
            Self::Tcp(tcp) => tcp.local_addr(),
            Self::Duplex(stream) => stream.local_addr,
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.local_addr(),
        }
    }

    pub fn into_duplex(self, outbox_capacity: usize) -> Self {
        self.into_duplex_with_context(outbox_capacity, "stream")
    }

    pub fn into_duplex_with_context(
        self,
        outbox_capacity: usize,
        context: impl Into<String>,
    ) -> Self {
        let local_addr = self.local_addr();
        let secure_transport = self.has_secure_transport();
        let secured = self.is_secured();
        let traffic = match &self {
            Self::Tcp(stream) => Some(stream.traffic_counters()),
            Self::WebSocket(stream) => Some(stream.traffic_counters()),
            _ => None,
        };
        let (reader, writer) = match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(stream) => (
                StreamReader::WebRTC(stream.clone()),
                StreamWriter::WebRTC(stream),
            ),
            Self::WebSocket(stream) => {
                let (reader, writer) = stream.into_split();
                (
                    StreamReader::WebSocket(reader),
                    StreamWriter::WebSocket(writer),
                )
            }
            Self::Tcp(stream) => {
                let (reader, writer) = stream.into_split();
                (StreamReader::Tcp(reader), StreamWriter::Tcp(writer))
            }
            Self::Duplex(stream) => return Self::Duplex(stream),
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => return Self::Quic(stream),
        };
        let outbox = OutboundQueue::new(outbox_capacity);
        let writer_outbox = outbox.clone();
        let (error_tx, error_rx) = mpsc::unbounded_channel();
        let context = context.into();
        let progress = Arc::new(Mutex::new(IoProgressState::new()));
        let send_timeout_ms = Arc::new(AtomicU64::new(0));
        let writer_task = tokio::spawn(run_stream_writer(
            writer,
            writer_outbox,
            error_tx,
            context.clone(),
            progress.clone(),
            send_timeout_ms.clone(),
        ));
        Self::Duplex(DuplexStream {
            reader,
            outbox,
            writer_task,
            writer_errors: error_rx,
            writer_error_channel_closed: false,
            terminal_writer_error: None,
            local_addr,
            secure_transport,
            secured,
            context,
            progress,
            send_timeout_ms,
            raw: false,
            traffic,
        })
    }

    /// Whether file-transfer data can be handed to `send` now.
    ///
    /// `send` does not wait on a duplex or QUIC stream: it queues the message or fails with
    /// `WouldBlock`. Code that reads file blocks on a timer must check this first and read
    /// nothing when it is false, otherwise a block that was read cannot be delivered.
    pub fn file_send_ready(&self) -> bool {
        match self {
            Self::Duplex(stream) => stream.file_send_ready(),
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => stream.file_send_ready(),
            _ => true,
        }
    }

    /// The largest serialized file message (a file action or a file response) this stream
    /// carries, when that is less than any other message. `None` means no such limit.
    ///
    /// Over QUIC a larger file message is refused by `send`. Whoever builds a reply that can
    /// grow with the user's data, such as a directory listing, checks this first and answers
    /// with an error the peer can show.
    pub fn file_message_limit(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "quic-transport")]
            Self::Quic(stream) => Some(stream.file_message_limit()),
            _ => None,
        }
    }

    pub fn async_writer_progress(&self) -> Option<AsyncStreamProgressSnapshot> {
        match self {
            Self::Duplex(stream) => Some(stream.progress_snapshot()),
            _ => None,
        }
    }

    #[cfg(feature = "quic-transport")]
    pub fn from_quic(stream: QuicApplicationStream) -> Self {
        Self::Quic(stream)
    }

    #[inline]
    pub fn from(stream: TcpStream, stream_addr: SocketAddr) -> Self {
        Self::Tcp(tcp::FramedStream::from_tcp(stream, stream_addr))
    }

    #[inline]
    #[cfg(feature = "webrtc")]
    pub fn get_webrtc_stream(&self) -> Option<webrtc::WebRTCStream> {
        match self {
            Self::WebRTC(s) => Some(s.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[tokio::test]
    async fn only_a_quic_stream_limits_file_messages() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let stream = Stream::from(tcp, local);
        assert_eq!(stream.file_message_limit(), None);
        assert_eq!(stream.into_duplex(8).file_message_limit(), None);
    }

    fn block_message() -> OutboundMessage {
        OutboundMessage {
            bytes: Bytes::from(vec![0u8; 128 * 1024]),
            kind: "FileBlock",
            encrypt: true,
            completion: None,
            switch_to_raw: false,
        }
    }

    #[test]
    fn bulk_data_gets_a_bounded_share_of_the_outbox() {
        // A link so fast that only the number of entries bounds the queue.
        const FAST: u64 = 1 << 40;
        let queue = OutboundQueue::new(256);
        for _ in 0..BULK_OUTBOX_MAX_ENTRIES {
            assert!(queue.has_bulk_room(FAST));
            queue.enqueue(block_message()).unwrap();
        }
        assert!(
            !queue.has_bulk_room(FAST),
            "bulk producers stop at the watermark"
        );
        // Everything else still has the rest of the queue.
        queue.enqueue(message(b"input", "Input")).unwrap();
        assert_eq!(queue.len(), BULK_OUTBOX_MAX_ENTRIES + 1);

        // A small queue is never handed over to bulk data entirely.
        let small = OutboundQueue::new(8);
        for _ in 0..4 {
            assert!(small.has_bulk_room(FAST));
            small.enqueue(block_message()).unwrap();
        }
        assert!(!small.has_bulk_room(FAST));

        // A closed queue reports room so that the producer's send surfaces the error.
        small.close();
        assert!(small.has_bulk_room(FAST));
        assert!(small.enqueue(block_message()).is_err());
    }

    #[test]
    fn bulk_data_waits_no_longer_than_the_target_delay_on_a_slow_link() {
        const BLOCK: u64 = 128 * 1024;
        // Not measured yet: one message at a time.
        let queue = OutboundQueue::new(256);
        assert!(queue.has_bulk_room(0));
        queue.enqueue(block_message()).unwrap();
        assert!(!queue.has_bulk_room(0));

        // 10 Mbit/s drains less than one block in the target delay: still one at a time,
        // so that nothing waits behind more than one block.
        let ten_mbit = 10_000_000 / 8;
        assert!(!queue.has_bulk_room(ten_mbit));

        // A link that drains five blocks in the target delay holds five.
        let five_blocks = 5 * BLOCK * 1_000 / BULK_OUTBOX_TARGET_DELAY.as_millis() as u64;
        let queue = OutboundQueue::new(256);
        let mut queued = 0;
        while queue.has_bulk_room(five_blocks) {
            queue.enqueue(block_message()).unwrap();
            queued += 1;
            assert!(queued <= BULK_OUTBOX_MAX_ENTRIES);
        }
        assert_eq!(queued, 5);
        // Other data in the queue counts: video waiting there leaves no room for a block.
        let queue = OutboundQueue::new(256);
        queue.enqueue_video(0, 1, block_message()).unwrap();
        assert!(!queue.has_bulk_room(ten_mbit));
    }

    #[test]
    fn drain_speed_is_measured_over_the_time_spent_writing() {
        let mut progress = IoProgressState::new();
        assert_eq!(progress.drain_bytes_per_second, 0);
        // 20 ms of writing is not a sample yet.
        progress.note_drained(100_000, Duration::from_millis(20));
        assert_eq!(progress.drain_bytes_per_second, 0);
        // 50 ms for 250,000 bytes: five megabytes per second.
        progress.note_drained(150_000, Duration::from_millis(30));
        assert_eq!(progress.drain_bytes_per_second, 5_000_000);
        // The next sample replaces it.
        progress.note_drained(50_000, Duration::from_millis(100));
        assert_eq!(progress.drain_bytes_per_second, 500_000);
    }

    fn message(value: &'static [u8], kind: &'static str) -> OutboundMessage {
        OutboundMessage {
            bytes: Bytes::from_static(value),
            kind,
            encrypt: true,
            completion: None,
            switch_to_raw: false,
        }
    }

    #[tokio::test]
    async fn encoded_video_never_replaces_a_reference_or_crosses_a_barrier() {
        let queue = OutboundQueue::new(8);
        queue
            .enqueue_video(0, 1, message(b"key-a", "video"))
            .unwrap();
        assert!(queue
            .enqueue_video(0, 1, message(b"delta-a", "video"))
            .is_err());
        queue
            .enqueue_barrier(message(b"switch", "ordering"))
            .unwrap();
        queue
            .enqueue_video(1, 2, message(b"key-b", "video"))
            .unwrap();
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"key-a"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"switch"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"key-b"[..]);
        assert_eq!(queue.counters(), (0, 1));
    }

    #[tokio::test]
    async fn encoded_video_sixteen_pending_tracks_overflow_then_readd() {
        let queue = OutboundQueue::new(64);
        for display in 0..16 {
            queue
                .enqueue_video(display, display as u64, message(b"key", "video"))
                .unwrap();
        }
        assert!(queue
            .enqueue_video(16, 16, message(b"overflow", "video"))
            .is_err());
        queue
            .enqueue_barrier(message(b"control", "ordering"))
            .unwrap();
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"key"[..]);
        queue
            .enqueue_video(16, 16, message(b"readd", "video"))
            .unwrap();
        for _ in 1..16 {
            assert_eq!(queue.dequeue().await.unwrap().bytes, &b"key"[..]);
        }
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"control"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"readd"[..]);
        assert_eq!(queue.len(), 0);
    }

    #[tokio::test]
    async fn encoded_video_retirement_frees_only_the_obsolete_display() {
        let queue = OutboundQueue::new(8);
        queue.enqueue_video(0, 1, message(b"old", "video")).unwrap();
        queue
            .enqueue_video(1, 2, message(b"other", "video"))
            .unwrap();
        queue
            .enqueue_barrier(message(b"switch", "ordering"))
            .unwrap();
        queue.enqueue_video(0, 3, message(b"new", "video")).unwrap();
        assert!(queue
            .enqueue_video(0, 1, message(b"late", "video"))
            .is_err());
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"other"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"switch"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"new"[..]);
    }

    #[test]
    fn encoded_video_byte_budget_and_reserved_control_slot_are_bounded() {
        let queue = OutboundQueue::new(8);
        let mut large = message(b"", "video");
        large.bytes = Bytes::from(vec![1; MAX_VIDEO_FRAME_BYTES + 1]);
        assert!(queue.enqueue_video(0, 0, large).is_err());
        for display in 0..4 {
            let mut large = message(b"", "video");
            large.bytes = Bytes::from(vec![1; MAX_VIDEO_FRAME_BYTES]);
            queue.enqueue_video(display, display as u64, large).unwrap();
        }
        assert!(queue
            .enqueue_video(4, 4, message(b"one-byte-too-many", "video"))
            .is_err());
        queue
            .enqueue_barrier(message(b"switch", "ordering"))
            .unwrap();
        let queue = OutboundQueue::new(2);
        queue.enqueue_video(0, 0, message(b"key", "video")).unwrap();
        assert!(queue.enqueue_video(1, 1, message(b"key", "video")).is_err());
        queue
            .enqueue_barrier(message(b"switch", "ordering"))
            .unwrap();
        assert!(queue
            .enqueue_barrier(message(b"overflow", "ordering"))
            .is_err());
        queue.fail_pending("closed");
        assert_eq!(queue.len(), 0);
        assert!(queue
            .enqueue_video(0, 0, message(b"closed", "video"))
            .is_err());
    }

    #[tokio::test]
    async fn latest_messages_replace_in_place_without_reordering_reliable_messages() {
        let queue = OutboundQueue::new(4);
        queue.enqueue(message(b"control-1", "control")).unwrap();
        queue
            .enqueue_latest(7, message(b"feedback-old", "feedback"))
            .unwrap();
        queue
            .enqueue_latest(7, message(b"feedback-new", "feedback"))
            .unwrap();
        queue.enqueue(message(b"control-2", "control")).unwrap();

        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"control-1"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"feedback-new"[..]);
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"control-2"[..]);
    }

    #[tokio::test]
    async fn latest_messages_with_new_stream_key_do_not_cross_ordering_barrier() {
        let queue = OutboundQueue::new(4);
        queue
            .enqueue_latest(7, message(b"old-stream-frame", "video"))
            .unwrap();
        queue
            .enqueue_barrier(message(b"switch-display", "ordering"))
            .unwrap();
        queue
            .enqueue_latest(8, message(b"new-stream-frame", "video"))
            .unwrap();

        assert_eq!(
            queue.dequeue().await.unwrap().bytes,
            &b"old-stream-frame"[..]
        );
        assert_eq!(queue.dequeue().await.unwrap().bytes, &b"switch-display"[..]);
        assert_eq!(
            queue.dequeue().await.unwrap().bytes,
            &b"new-stream-frame"[..]
        );
    }

    #[test]
    fn outbox_capacity_is_bounded() {
        let queue = OutboundQueue::new(2);
        queue.enqueue(message(b"one", "control")).unwrap();
        queue.enqueue(message(b"two", "control")).unwrap();
        assert!(queue.enqueue(message(b"three", "control")).is_err());
        assert!(queue
            .enqueue_latest(1, message(b"feedback", "feedback"))
            .is_err());
    }

    #[tokio::test]
    async fn writer_failure_notifies_pending_confirmed_send() {
        let queue = OutboundQueue::new(2);
        let (completion, completed) = oneshot::channel();
        queue
            .enqueue(OutboundMessage {
                bytes: Bytes::from_static(b"close"),
                kind: "close",
                encrypt: true,
                completion: Some(completion),
                switch_to_raw: false,
            })
            .unwrap();

        queue.fail_pending("write failed");

        assert_eq!(completed.await.unwrap(), Err("write failed".to_owned()));
        assert!(queue.dequeue().await.is_none());
    }

    /// Traffic statistics: a TCP connection counts what it puts on the socket (frame headers
    /// and encryption included), and keeps counting after it becomes a duplex stream.
    #[tokio::test]
    async fn tcp_traffic_is_counted_at_the_socket_and_survives_the_duplex() {
        let (left, right) = tokio::io::duplex(64 * 1024);
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut local = Stream::Tcp(tcp::FramedStream::from(left, addr));
        let mut remote = tcp::FramedStream::from(right, addr);
        assert_eq!(
            local.traffic().unwrap(),
            crate::traffic::TrafficTotals::default()
        );

        local
            .send_bytes(Bytes::from_static(b"hello"))
            .await
            .unwrap();
        assert_eq!(&remote.next().await.unwrap().unwrap()[..], b"hello");
        // One header byte for a 5-byte frame.
        let first = local.traffic().unwrap();
        assert_eq!(first.tx_bytes, 6);
        assert_eq!(first.tx_packets, None);
        assert_eq!(remote.traffic_counters().totals().rx_bytes, 6);

        remote
            .send_bytes(Bytes::from(vec![1u8; 300]))
            .await
            .unwrap();
        let mut local = local.into_duplex(4);
        assert_eq!(local.next().await.unwrap().unwrap().len(), 300);
        local
            .send_bytes(Bytes::from(vec![2u8; 1000]))
            .await
            .unwrap();
        assert_eq!(remote.next().await.unwrap().unwrap().len(), 1000);
        let total = local.traffic().unwrap();
        // 300 bytes with a 2-byte header in, 1000 bytes with a 2-byte header out.
        assert_eq!(total.rx_bytes, 302);
        assert_eq!(total.tx_bytes, 6 + 1002);
    }

    #[tokio::test]
    async fn duplex_preserves_plain_send_bytes_and_encrypted_send_raw_semantics() {
        let (left, right) = tokio::io::duplex(4096);
        let addr = "127.0.0.1:0".parse().unwrap();
        let key = Key([11; sodiumoxide::crypto::secretbox::KEYBYTES]);
        let mut local = tcp::FramedStream::from(left, addr);
        local.set_key(key.clone());
        let mut stream = Stream::Tcp(local).into_duplex(4);
        let mut remote = tcp::FramedStream::from(right, addr);

        stream
            .send_bytes(Bytes::from_static(b"plain"))
            .await
            .unwrap();
        assert_eq!(&remote.next().await.unwrap().unwrap()[..], b"plain");

        remote.set_key(key);
        stream.send_raw(b"encrypted".to_vec()).await.unwrap();
        assert_eq!(&remote.next().await.unwrap().unwrap()[..], b"encrypted");
    }

    /// Port forwarding and `--rdp` carry raw bytes after login: the viewer calls `set_raw`, and
    /// so does the host. The host's stream has been split into a duplex since 2026-07-30, and
    /// `set_raw` on a duplex only logged a warning: the host kept framing and encrypting while
    /// the viewer sent and expected raw bytes, so every forwarded TCP or relay connection broke.
    #[tokio::test]
    async fn duplex_switches_to_raw_bytes_after_what_was_queued_before() {
        let (left, right) = tokio::io::duplex(4096);
        let addr = "127.0.0.1:0".parse().unwrap();
        let key = Key([31; sodiumoxide::crypto::secretbox::KEYBYTES]);
        let mut host = Stream::Tcp(tcp::FramedStream::from(left, addr));
        host.set_key(key.clone());
        let mut host = host.into_duplex(8);
        let mut viewer = tcp::FramedStream::from(right, addr);
        viewer.set_key(key);
        let wait = Duration::from_secs(2);

        // The answer to the login is queued before the switch: it still goes framed and
        // encrypted, everything after it goes raw.
        host.send_raw(b"login response".to_vec()).await.unwrap();
        host.set_raw();
        host.send_bytes(Bytes::from_static(b"to the viewer"))
            .await
            .unwrap();

        let login = tokio::time::timeout(wait, viewer.next()).await.unwrap();
        assert_eq!(&login.unwrap().unwrap()[..], b"login response");
        viewer.set_raw();
        let forwarded = tokio::time::timeout(wait, viewer.next()).await.unwrap();
        assert_eq!(&forwarded.unwrap().unwrap()[..], b"to the viewer");

        viewer
            .send_bytes(Bytes::from_static(b"to the host"))
            .await
            .unwrap();
        let forwarded = tokio::time::timeout(wait, host.next())
            .await
            .expect("the host must read the viewer's raw bytes");
        assert_eq!(&forwarded.unwrap().unwrap()[..], b"to the host");
    }

    /// A forwarded connection produces as fast as its local socket reads. The host's duplex
    /// outbox refused the chunk that found it full, and the host ended the tunnel.
    #[tokio::test]
    async fn duplex_tunnel_waits_for_room_instead_of_failing() {
        let (left, right) = tokio::io::duplex(1024);
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut host = Stream::Tcp(tcp::FramedStream::from(left, addr)).into_duplex(4);
        let mut viewer = tcp::FramedStream::from(right, addr);
        host.set_raw();
        viewer.set_raw();
        let reader = tokio::spawn(async move {
            // Starts late, so that the host finds its outbox full.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut received = 0usize;
            while received < 64 * 1024 {
                received += viewer.next().await.unwrap().unwrap().len();
            }
            received
        });
        for _ in 0..64 {
            host.send_bytes(Bytes::from(vec![7u8; 1024])).await.unwrap();
        }
        let received = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, 64 * 1024);
    }

    #[tokio::test]
    async fn duplex_keeps_the_directional_nonce_mode() {
        use tcp::{NonceMode, SessionRole};
        let (left, right) = tokio::io::duplex(4096);
        let addr = "127.0.0.1:0".parse().unwrap();
        let key = Key([23; sodiumoxide::crypto::secretbox::KEYBYTES]);
        let mut host = Stream::Tcp(tcp::FramedStream::from(left, addr));
        host.set_key_with_mode(key.clone(), NonceMode::Directional(SessionRole::Host));
        let mut host = host.into_duplex(4);
        let mut viewer = tcp::FramedStream::from(right, addr);
        viewer.set_key_with_mode(key, NonceMode::Directional(SessionRole::Viewer));

        host.send_raw(b"to viewer".to_vec()).await.unwrap();
        assert_eq!(&viewer.next().await.unwrap().unwrap()[..], b"to viewer");
        viewer.send_raw(b"to host".to_vec()).await.unwrap();
        assert_eq!(&host.next().await.unwrap().unwrap()[..], b"to host");
    }

    struct ReadableBlockedWrite {
        inbound: Bytes,
    }

    impl AsyncRead for ReadableBlockedWrite {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.inbound.is_empty() {
                return Poll::Pending;
            }
            let count = self.inbound.len().min(buf.remaining());
            buf.put_slice(&self.inbound[..count]);
            self.inbound.advance(count);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ReadableBlockedWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn blocked_writer_stream(inbound: Option<&'static [u8]>) -> Stream {
        let mut encoded = BytesMut::new();
        if let Some(payload) = inbound {
            crate::bytes_codec::BytesCodec::encode_frame(
                false,
                Bytes::from_static(payload),
                &mut encoded,
            )
            .unwrap();
        }
        Stream::Tcp(tcp::FramedStream::from(
            ReadableBlockedWrite {
                inbound: encoded.freeze(),
            },
            "127.0.0.1:0".parse().unwrap(),
        ))
        .into_duplex_with_context(4, "duplex-test")
    }

    #[tokio::test]
    async fn duplex_reader_progresses_while_writer_is_blocked() {
        let mut stream = blocked_writer_stream(Some(b"inbound-control"));
        stream
            .send_bytes(Bytes::from_static(b"blocked-video"))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_millis(100), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(&received[..], b"inbound-control");
        let progress = stream.async_writer_progress().unwrap();
        assert_eq!(progress.context, "duplex-test");
        assert!(
            progress.active_write_kind == Some("Bytes") || progress.queued_messages == 1,
            "the blocked write must remain active or queued"
        );
    }

    #[tokio::test]
    async fn duplex_video_pressure_keeps_reference_and_inbound_control() {
        let mut stream = blocked_writer_stream(Some(b"inbound-control"));
        stream
            .send_bytes(Bytes::from_static(b"active-write"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_millis(100), async {
            while stream
                .async_writer_progress()
                .unwrap()
                .active_write_kind
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let frame = crate::message_proto::Message::new();
        stream.send_video(0, 1, "VideoFrame", &frame).await.unwrap();
        assert!(stream.send_video(0, 1, "VideoFrame", &frame).await.is_err());
        stream.send_video(1, 2, "VideoFrame", &frame).await.unwrap();
        stream.send_video(2, 3, "VideoFrame", &frame).await.unwrap();
        assert!(stream.send_video(3, 4, "VideoFrame", &frame).await.is_err());
        stream
            .send_ordering_tagged("SwitchDisplay", &frame)
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_millis(100), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&received[..], b"inbound-control");
        let progress = stream.async_writer_progress().unwrap();
        assert_eq!(progress.queued_messages, 4);
        assert_eq!(progress.latest_replacements, 0);
        assert_eq!(progress.rejected_messages, 2);
    }

    #[tokio::test]
    async fn duplex_dynamic_send_timeout_reports_writer_failure_to_reader() {
        let mut stream = blocked_writer_stream(None);
        stream.set_send_timeout(25);
        stream
            .send_bytes(Bytes::from_static(b"blocked-video"))
            .await
            .unwrap();

        let error = tokio::time::timeout(Duration::from_millis(250), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert!(error.to_string().contains("exceeded 25ms"));
        let repeated = stream.next().await.unwrap().unwrap_err();
        assert_eq!(repeated.kind(), ErrorKind::BrokenPipe);
        assert_eq!(repeated.to_string(), error.to_string());
    }
}
