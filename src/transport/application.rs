use super::{
    audio_datagram::{AudioCodec, AudioJitterConfig, AudioPlayoutItem},
    configuration::NetworkTransportConfig,
    datagram::{
        DatagramReceiveEvent, QuicDatagramReceiver, QuicDatagramSendCoordinator,
        QuicDatagramSender, VideoDatagramSendOutcome, DEFAULT_INTERACTIVE_DATAGRAM_RESERVE_BYTES,
    },
    file_rate::{
        cap_was_binding, next_file_rate_kbps, FileRateLimiter, FileRatePlan, FileRateShared,
        FileRateSignals, MinRttWindow, FILE_RATE_TICK, FILE_RATE_VIDEO_IDLE,
    },
    input::MouseMovementMode,
    protocol::MessageType,
    quic::{
        negotiated_application_protocol, AuthenticatedControlChannel, QuicApplicationProtocol,
        QuicConnectionStats, QuicPeerBinding, QuicTransportError, ReliableKeyframeMark,
    },
    reliable::{
        ReliableChannel, ReliableChannelKind, ReliableChannelReceiver, ReliableChannelSender,
    },
    session::{
        decode_session_acceptance, decode_session_offer, encode_session_acceptance,
        encode_session_offer, negotiate_session, validate_session_acceptance, LatencyMode,
        SessionAgreement, SessionOffer, CAP_CLIPBOARD_RECEIVE, CAP_CLIPBOARD_SEND,
        CAP_FILE_TRANSFER, CAP_INPUT_RECEIVE, CAP_INPUT_SEND, CAP_RELIABLE_KEYFRAMES,
        CAP_RELIABLE_KEYFRAME_BARRIER, COLOR_I420, COLOR_I444, COLOR_NV12, COLOR_P010,
    },
    video_datagram::{VideoCodec, VideoFrameMetadata, VideoReassemblyConfig, FLAG_KEYFRAME},
};
use crate::message_proto::{
    message, misc, video_frame, AudioFormat, Message, Misc, VideoFrame, VideoReferenceRefresh,
};
use bytes::{Bytes, BytesMut};
use protobuf::Message as ProtobufMessage;
use quinn::{Connection, Endpoint};
use std::{
    collections::BTreeMap,
    convert::{TryFrom, TryInto},
    io::{Error, ErrorKind},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
};

const APPLICATION_INBOUND_CAPACITY: usize = 256;

/// What the reading tasks hand to `QuicApplicationStream::next`: bytes or an error, and
/// whether the bytes came as raw tunnel bytes (`MessageType::ApplicationRaw`).
struct Inbound {
    raw: bool,
    item: Result<BytesMut, Error>,
}

impl Inbound {
    fn message(bytes: BytesMut) -> Self {
        Self {
            raw: false,
            item: Ok(bytes),
        }
    }

    fn raw(bytes: BytesMut) -> Self {
        Self {
            raw: true,
            item: Ok(bytes),
        }
    }

    fn error(error: Error) -> Self {
        Self {
            raw: false,
            item: Err(error),
        }
    }
}
const CONTROL_OUTBOUND_CAPACITY: usize = 128;
const INPUT_OUTBOUND_CAPACITY: usize = 128;
const CLIPBOARD_OUTBOUND_CAPACITY: usize = 16;
const FILE_OUTBOUND_CAPACITY: usize = 32;
/// Slots of the file channel queue that file blocks never take, so that file-manager
/// requests and replies (listings, confirmations, cancel) still get through while a
/// transfer is waiting for the channel to drain.
const FILE_OUTBOUND_BULK_RESERVE: usize = 8;
const DIAGNOSTICS_OUTBOUND_CAPACITY: usize = 64;
const AUDIO_OUTBOUND_CAPACITY: usize = 64;
const CHANNEL_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const V2_MAX_APPLICATION_DATAGRAM_SIZE: usize = 1300;
const VIDEO_RECOVERY_POLL_INTERVAL: Duration = Duration::from_millis(25);
const VIDEO_KEYFRAME_REQUEST_MIN_INTERVAL: Duration = Duration::from_secs(1);
const VIDEO_KEYFRAME_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
const VIDEO_KEYFRAME_RETRY_MAX_ATTEMPTS: u8 = 3;
const VIDEO_KEYFRAME_RECOVERY_CYCLE_COOLDOWN: Duration = Duration::from_secs(10);
const VIDEO_EPOCH_HOLDBACK_TIMEOUT: Duration = Duration::from_secs(2);
const VIDEO_EPOCH_REORDER_MIN: Duration = Duration::from_millis(40);
const VIDEO_EPOCH_REORDER_MAX: Duration = Duration::from_millis(120);
const VIDEO_EPOCH_REORDER_JITTER: Duration = Duration::from_millis(10);
const VIDEO_EPOCH_HOLDBACK_MAX_FRAMES: usize = 120;
const VIDEO_EPOCH_HOLDBACK_MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_VIDEO_EPOCH_STREAM_STATES: usize = 8;
const MAX_VIDEO_STREAM_STATES: usize = 16;
const MAX_PENDING_VIDEO_TRACKS: usize = MAX_VIDEO_STREAM_STATES;

fn video_epoch_reorder_window(rtt: Duration) -> Duration {
    rtt.saturating_mul(2)
        .saturating_add(VIDEO_EPOCH_REORDER_JITTER)
        .clamp(VIDEO_EPOCH_REORDER_MIN, VIDEO_EPOCH_REORDER_MAX)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationQuicRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicationClass {
    Control,
    Input,
    Clipboard,
    File,
    Diagnostics,
    Video(VideoFrameMetadata),
    Audio,
    Mouse {
        mode: MouseMovementMode,
        x: i32,
        y: i32,
        button_state_mask: u16,
    },
}

struct ReliableOutbound {
    message_type: MessageType,
    payload: Bytes,
    completion: Option<oneshot::Sender<Result<(), String>>>,
}

struct ReliableVideoReceiveContext {
    control: mpsc::Sender<ReliableOutbound>,
    scoped_reference_refresh: bool,
    keyframe_barrier: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct VideoStreamKey {
    display: i32,
    stream_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum VideoOutboundTrackKey {
    Latest(u64),
    Source(VideoStreamKey),
    Unscoped,
}

struct VideoOutbound {
    track_key: VideoOutboundTrackKey,
    metadata: VideoFrameMetadata,
    source_info: Option<VideoSourceInfo>,
    payload: Bytes,
    ordering_epoch: u64,
}

enum LocalVideoRefresh {
    Legacy,
    Reference(VideoReferenceRefresh),
}

#[derive(Clone, Copy, Debug)]
struct ReliableKeyframeState {
    display: i32,
    stream_id: u64,
    barrier_epoch: u64,
    sent_at: Instant,
}

#[derive(Default)]
struct QuicApplicationMetrics {
    video_reassembly_drops: AtomicU64,
    video_reassembly_expired: AtomicU64,
    video_reassembly_evicted: AtomicU64,
    video_reassembly_obsolete: AtomicU64,
    video_reassembly_pre_keyframe: AtomicU64,
    video_reassembly_expired_keyframes: AtomicU64,
    video_reassembly_missing_fragments: AtomicU64,
    video_reassembly_last_us: AtomicU64,
    video_reassembly_max_us: AtomicU64,
    video_reassembly_max_gap_us: AtomicU64,
    video_reassembly_last_frame_bytes: AtomicU64,
    video_reassembly_last_frame_fragments: AtomicU64,
    video_keyframe_requests: AtomicU64,
    reliable_keyframes_sent: AtomicU64,
    reliable_keyframe_last_bytes: AtomicU64,
    reliable_keyframe_last_state: Mutex<Option<ReliableKeyframeState>>,
    reliable_keyframes_received: AtomicU64,
    video_source_frame_gaps: AtomicU64,
    video_recovery_suppressed_frames: AtomicU64,
    video_sender_replacements: AtomicU64,
    video_sender_reference_resets: AtomicU64,
    video_datagram_frames_rejected_teardown: AtomicU64,
    video_frames_discarded_teardown: AtomicU64,
    video_keyframe_barrier_held: AtomicU64,
    video_keyframe_barrier_released: AtomicU64,
    video_keyframe_barrier_timeouts: AtomicU64,
    video_keyframe_barrier_overflows: AtomicU64,
    video_keyframe_barrier_gap_events: AtomicU64,
    video_keyframe_barrier_gap_skipped_frames: AtomicU64,
    video_delivery_lock: Mutex<()>,
    video_receive_recovery: Mutex<VideoReceiveRecovery>,
    video_epoch_holdback: Mutex<VideoEpochHoldback>,
    // When video was last sent or received, on the clock of `process_clock_us`. Zero: never.
    video_activity_us: AtomicU64,
}

/// Microseconds on a clock that starts when it is first read. Never zero.
fn process_clock_us() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    (START
        .get_or_init(Instant::now)
        .elapsed()
        .as_micros()
        .min(u128::from(u64::MAX - 1)) as u64)
        + 1
}

impl QuicApplicationMetrics {
    /// A video frame is being sent, or video data arrived.
    fn note_video_activity(&self) {
        self.video_activity_us
            .store(process_clock_us(), Ordering::Relaxed);
    }

    /// Whether video was sent or received within `idle`.
    fn video_active_within(&self, idle: Duration) -> bool {
        let last = self.video_activity_us.load(Ordering::Relaxed);
        last != 0
            && process_clock_us().saturating_sub(last)
                <= idle.as_micros().min(u128::from(u64::MAX)) as u64
    }
}

struct VideoSendRecovery {
    state: Mutex<VideoSendRecoveryState>,
    refresh: mpsc::Sender<LocalVideoRefresh>,
    scoped_reference_refresh: bool,
    metrics: Arc<QuicApplicationMetrics>,
}

#[derive(Default)]
struct VideoSendRecoveryState {
    tracks: BTreeMap<VideoOutboundTrackKey, VideoSendTrackRecoveryState>,
}

struct VideoSendTrackRecoveryState {
    awaiting_keyframe: bool,
    minimum_keyframe_id: u64,
    source: Option<VideoStreamKey>,
}

impl VideoSendRecovery {
    fn new(
        refresh: mpsc::Sender<LocalVideoRefresh>,
        scoped_reference_refresh: bool,
        metrics: Arc<QuicApplicationMetrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(VideoSendRecoveryState::default()),
            refresh,
            scoped_reference_refresh,
            metrics,
        })
    }

    fn enter(
        &self,
        track_key: VideoOutboundTrackKey,
        source_info: Option<VideoSourceInfo>,
        dropped_frame_id: u64,
        reason: &'static str,
    ) {
        let first_loss = {
            let mut state = self.state.lock().unwrap();
            let source = source_info.map(|info| info.key);
            if let Some(source) = source {
                if source.display < 0 || source.display as usize >= MAX_VIDEO_DISPLAYS {
                    return;
                }
                if state.tracks.values().any(|track| {
                    track.source.is_some_and(|old| {
                        old.display == source.display && old.stream_id > source.stream_id
                    })
                }) {
                    return;
                }
            }
            // Recovery is not a pending-payload slot. Evicting it at 16 tracks
            // would allow a forgotten delta chain to resume after slot overflow.
            // Keep one state per bounded display plus one unscoped legacy state;
            // retire only that display's obsolete incarnation/key.
            state.tracks.retain(|key, track| {
                *key == track_key
                    || match (track.source, source) {
                        (Some(old), Some(new)) => old.display != new.display,
                        (None, None) => false,
                        _ => true,
                    }
            });
            let track = state
                .tracks
                .entry(track_key)
                .or_insert(VideoSendTrackRecoveryState {
                    awaiting_keyframe: false,
                    minimum_keyframe_id: 0,
                    source,
                });
            track.minimum_keyframe_id = track.minimum_keyframe_id.max(dropped_frame_id);
            track.source = source;
            let first_loss = !track.awaiting_keyframe;
            track.awaiting_keyframe = true;
            first_loss
        };
        if first_loss {
            self.metrics
                .video_sender_reference_resets
                .fetch_add(1, Ordering::Relaxed);
            if self.scoped_reference_refresh {
                if let Some(refresh) = source_info
                    .and_then(|info| video_reference_refresh(info, 1, false))
                    .map(LocalVideoRefresh::Reference)
                {
                    let _ = self.refresh.try_send(refresh);
                } else {
                    log::debug!(
                        "QUIC video sender lost an encoded reference before source metadata was available; scoped refresh suppressed"
                    );
                }
            } else {
                let _ = self.refresh.try_send(LocalVideoRefresh::Legacy);
            }
            log::warn!(
                "QUIC video sender lost an encoded reference for {track_key:?} at frame {dropped_frame_id}: {reason}; requesting a fresh keyframe"
            );
        }
    }

    fn suppress_delta(&self, track_key: VideoOutboundTrackKey, frame_id: u64) -> bool {
        let suppressed = {
            let mut state = self.state.lock().unwrap();
            state.tracks.get_mut(&track_key).is_some_and(|track| {
                if !track.awaiting_keyframe {
                    return false;
                }
                track.minimum_keyframe_id = track.minimum_keyframe_id.max(frame_id);
                true
            })
        };
        if !suppressed {
            return false;
        }
        self.metrics
            .video_recovery_suppressed_frames
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    fn keyframe_sent(&self, track_key: VideoOutboundTrackKey, frame_id: u64) {
        let mut state = self.state.lock().unwrap();
        if state
            .tracks
            .get(&track_key)
            .is_some_and(|track| frame_id > track.minimum_keyframe_id)
        {
            state.tracks.remove(&track_key);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct VideoSourceInfo {
    key: VideoStreamKey,
    frame_id: u64,
    keyframe: bool,
    codec: VideoCodec,
}

impl VideoOutboundTrackKey {
    fn resolve(latest_key: Option<u64>, source_info: Option<VideoSourceInfo>) -> Self {
        if let Some(key) = latest_key {
            Self::Latest(key)
        } else if let Some(source) = source_info {
            Self::Source(source.key)
        } else {
            Self::Unscoped
        }
    }
}

struct HeldVideoFrame {
    info: VideoSourceInfo,
    payload: Bytes,
    received_at: Instant,
    counted_held: bool,
}

#[derive(Default)]
struct VideoEpochStreamState {
    current_epoch: u64,
    next_frame_id: u64,
    pending: BTreeMap<(u64, u64), HeldVideoFrame>,
    pending_bytes: usize,
    gap_started_at: Option<Instant>,
    last_activity: u64,
}

#[derive(Default)]
struct VideoEpochHoldback {
    streams: BTreeMap<VideoStreamKey, VideoEpochStreamState>,
    activity_generation: u64,
}

#[derive(Default)]
struct VideoHoldbackOutcome {
    ready: Vec<(VideoSourceInfo, Bytes)>,
    held_frames: usize,
    released_frames: usize,
    recovery_required: bool,
    strict_recovery_required: bool,
    gap_events: usize,
    gap_skipped_frames: u64,
    timed_out_frames: usize,
    overflowed_frames: usize,
}

impl VideoEpochHoldback {
    fn prepare_stream(&mut self, key: VideoStreamKey, outcome: &mut VideoHoldbackOutcome) {
        self.activity_generation = self.activity_generation.saturating_add(1);
        if !self.streams.contains_key(&key) && self.streams.len() >= MAX_VIDEO_EPOCH_STREAM_STATES {
            let oldest = self
                .streams
                .iter()
                .min_by_key(|(_, state)| state.last_activity)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                if let Some(state) = self.streams.remove(&oldest) {
                    if !state.pending.is_empty() {
                        outcome.overflowed_frames = outcome
                            .overflowed_frames
                            .saturating_add(state.pending.len());
                        outcome.recovery_required = true;
                        outcome.strict_recovery_required = true;
                    }
                }
            }
        }
        self.streams.entry(key).or_default().last_activity = self.activity_generation;
    }

    fn admit_delta(
        &mut self,
        info: VideoSourceInfo,
        reference_epoch: u64,
        payload: Bytes,
        now: Instant,
        reorder_window: Duration,
    ) -> VideoHoldbackOutcome {
        let mut outcome = self.expire(now, reorder_window);
        if reference_epoch == 0 {
            outcome.recovery_required = true;
            outcome.strict_recovery_required = true;
            return outcome;
        }
        let stream_key = info.key;
        self.prepare_stream(stream_key, &mut outcome);
        {
            let state = self.streams.entry(stream_key).or_default();
            if reference_epoch < state.current_epoch
                || (reference_epoch == state.current_epoch
                    && state.next_frame_id != 0
                    && info.frame_id < state.next_frame_id)
            {
                return outcome;
            }
            let frame_key = (reference_epoch, info.frame_id);
            if state.pending.contains_key(&frame_key) {
                return outcome;
            }
            let counted_held = reference_epoch != state.current_epoch
                || state.next_frame_id == 0
                || info.frame_id != state.next_frame_id;
            state.pending_bytes = state.pending_bytes.saturating_add(payload.len());
            state.pending.insert(
                frame_key,
                HeldVideoFrame {
                    info,
                    payload,
                    received_at: now,
                    counted_held,
                },
            );
            if counted_held {
                outcome.held_frames = outcome.held_frames.saturating_add(1);
            }
        }
        let (frames, bytes) = self.pending_totals();
        if frames > VIDEO_EPOCH_HOLDBACK_MAX_FRAMES || bytes > VIDEO_EPOCH_HOLDBACK_MAX_BYTES {
            outcome.overflowed_frames = outcome.overflowed_frames.saturating_add(frames);
            outcome.recovery_required = true;
            outcome.strict_recovery_required = true;
            self.clear_pending();
            return outcome;
        }
        if let Some(state) = self.streams.get_mut(&stream_key) {
            let (ready, released_frames, skipped_frames) =
                Self::drain_ready(state, now, reorder_window);
            outcome.released_frames = outcome.released_frames.saturating_add(released_frames);
            if skipped_frames > 0 {
                outcome.gap_events = outcome.gap_events.saturating_add(1);
                outcome.gap_skipped_frames =
                    outcome.gap_skipped_frames.saturating_add(skipped_frames);
                outcome.recovery_required = true;
            }
            outcome.ready.extend(ready);
        }
        outcome
    }

    fn accept_keyframe(
        &mut self,
        info: VideoSourceInfo,
        payload: Bytes,
        now: Instant,
        reorder_window: Duration,
    ) -> VideoHoldbackOutcome {
        self.streams.retain(|key, _| {
            key.display != info.key.display || key.stream_id == info.key.stream_id
        });
        // The keyframe replaces every older epoch of its stream: those frames are not waited
        // for any more, and a gap among them needs no keyframe of its own. Without this the gap
        // that made the viewer ask for this keyframe asked for another one as it arrived.
        if let Some(state) = self.streams.get_mut(&info.key) {
            let superseded = state
                .pending
                .keys()
                .copied()
                .filter(|(epoch, _)| *epoch < info.frame_id)
                .collect::<Vec<_>>();
            for key in superseded {
                if let Some(frame) = state.pending.remove(&key) {
                    state.pending_bytes = state.pending_bytes.saturating_sub(frame.payload.len());
                }
            }
            state.gap_started_at = None;
        }
        let mut outcome = self.expire(now, reorder_window);
        self.prepare_stream(info.key, &mut outcome);
        let state = self.streams.entry(info.key).or_default();
        state.current_epoch = info.frame_id;
        state.next_frame_id = info.frame_id.saturating_add(1);
        state.gap_started_at = None;
        let obsolete = state
            .pending
            .keys()
            .copied()
            .filter(|(epoch, frame_id)| *epoch < state.current_epoch || *frame_id <= info.frame_id)
            .collect::<Vec<_>>();
        for key in obsolete {
            if let Some(frame) = state.pending.remove(&key) {
                state.pending_bytes = state.pending_bytes.saturating_sub(frame.payload.len());
            }
        }
        outcome.ready.push((info, payload));
        let (ready, released_frames, skipped_frames) =
            Self::drain_ready(state, now, reorder_window);
        outcome.released_frames = outcome.released_frames.saturating_add(released_frames);
        if skipped_frames > 0 {
            outcome.gap_events = outcome.gap_events.saturating_add(1);
            outcome.gap_skipped_frames = outcome.gap_skipped_frames.saturating_add(skipped_frames);
            outcome.recovery_required = true;
        }
        outcome.ready.extend(ready);
        outcome
    }

    fn expire(&mut self, now: Instant, reorder_window: Duration) -> VideoHoldbackOutcome {
        let mut outcome = VideoHoldbackOutcome::default();
        for state in self.streams.values_mut() {
            let (ready, released_frames, skipped_frames) =
                Self::drain_ready(state, now, reorder_window);
            outcome.released_frames = outcome.released_frames.saturating_add(released_frames);
            outcome.ready.extend(ready);
            if skipped_frames > 0 {
                outcome.gap_events = outcome.gap_events.saturating_add(1);
                outcome.gap_skipped_frames =
                    outcome.gap_skipped_frames.saturating_add(skipped_frames);
                outcome.recovery_required = true;
            }
            let timed_out = state
                .pending
                .iter()
                .filter_map(|(key, frame)| {
                    (now.saturating_duration_since(frame.received_at)
                        >= VIDEO_EPOCH_HOLDBACK_TIMEOUT)
                        .then_some(*key)
                })
                .collect::<Vec<_>>();
            for key in timed_out {
                if let Some(frame) = state.pending.remove(&key) {
                    state.pending_bytes = state.pending_bytes.saturating_sub(frame.payload.len());
                    outcome.timed_out_frames = outcome.timed_out_frames.saturating_add(1);
                }
            }
            if outcome.timed_out_frames > 0 {
                outcome.recovery_required = true;
                outcome.strict_recovery_required = true;
            }
        }
        outcome
    }

    fn drain_ready(
        state: &mut VideoEpochStreamState,
        now: Instant,
        reorder_window: Duration,
    ) -> (Vec<(VideoSourceInfo, Bytes)>, usize, u64) {
        let mut ready = Vec::new();
        let mut released_frames = 0usize;
        let mut skipped_frames = 0u64;
        while state.current_epoch != 0 && state.next_frame_id != 0 {
            let key = (state.current_epoch, state.next_frame_id);
            let frame = if let Some(frame) = state.pending.remove(&key) {
                state.gap_started_at = None;
                frame
            } else {
                let next_available = state.pending.keys().find_map(|(epoch, frame_id)| {
                    (*epoch == state.current_epoch && *frame_id > state.next_frame_id)
                        .then_some(*frame_id)
                });
                let Some(next_available) = next_available else {
                    state.gap_started_at = None;
                    break;
                };
                let gap_started_at = state.gap_started_at.get_or_insert(now);
                if now.saturating_duration_since(*gap_started_at) < reorder_window {
                    break;
                }
                skipped_frames = skipped_frames
                    .saturating_add(next_available.saturating_sub(state.next_frame_id));
                state.next_frame_id = next_available;
                state.gap_started_at = None;
                continue;
            };
            state.pending_bytes = state.pending_bytes.saturating_sub(frame.payload.len());
            state.next_frame_id = state.next_frame_id.saturating_add(1);
            if frame.counted_held {
                released_frames = released_frames.saturating_add(1);
            }
            ready.push((frame.info, frame.payload));
        }
        (ready, released_frames, skipped_frames)
    }

    fn pending_totals(&self) -> (usize, usize) {
        self.streams
            .values()
            .fold((0usize, 0usize), |total, state| {
                (
                    total.0.saturating_add(state.pending.len()),
                    total.1.saturating_add(state.pending_bytes),
                )
            })
    }

    fn clear_pending(&mut self) {
        for state in self.streams.values_mut() {
            state.pending.clear();
            state.pending_bytes = 0;
            state.gap_started_at = None;
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct VideoReceiveState {
    last_frame_id: u64,
    /// The keyframe the stream is decoded from now; zero before the first one.
    keyframe_id: u64,
    awaiting_keyframe: bool,
    codec: Option<VideoCodec>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VideoPayloadDelivery {
    alive: bool,
    needs_keyframe: bool,
    strict_recovery: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VideoReceiveDecision {
    Accept,
    AcceptAfterGap,
    Suppress,
    SuppressAfterGap,
}

#[derive(Clone, Copy, Debug)]
struct PendingVideoRecovery {
    source: Option<VideoSourceInfo>,
    requested_at: Instant,
    retries: u8,
    strict_recovery: bool,
}

#[derive(Debug)]
enum VideoKeyframeRequest {
    Legacy,
    Scoped(VideoReferenceRefresh),
}

#[derive(Default)]
struct VideoReceiveRecovery {
    streams: BTreeMap<VideoStreamKey, VideoReceiveState>,
    last_observed: Option<VideoSourceInfo>,
    pending_requests: BTreeMap<Option<VideoStreamKey>, PendingVideoRecovery>,
    last_keyframe_request_at: BTreeMap<Option<VideoStreamKey>, Instant>,
}

impl VideoReceiveRecovery {
    fn prepare_stream(&mut self, key: VideoStreamKey) {
        if !self.streams.contains_key(&key) && self.streams.len() >= MAX_VIDEO_STREAM_STATES {
            if let Some((evicted, _)) = self.streams.pop_first() {
                self.pending_requests.remove(&Some(evicted));
                self.last_keyframe_request_at.remove(&Some(evicted));
            }
        }
    }

    fn note_source_context(&mut self, info: VideoSourceInfo) {
        if info.key.stream_id == 0 || info.frame_id == 0 {
            return;
        }
        self.prepare_stream(info.key);
        self.last_observed = Some(info);
        self.streams.entry(info.key).or_default().codec = Some(info.codec);
    }

    fn observe(
        &mut self,
        info: VideoSourceInfo,
        strict_gap_recovery: bool,
    ) -> VideoReceiveDecision {
        if info.key.stream_id == 0 || info.frame_id == 0 {
            return VideoReceiveDecision::Accept;
        }
        if info.keyframe {
            let replaced_stream = self
                .streams
                .keys()
                .any(|key| key.display == info.key.display && *key != info.key);
            self.streams.retain(|key, _| {
                key.display != info.key.display || key.stream_id == info.key.stream_id
            });
            self.pending_requests.retain(|_, pending| {
                !pending.source.is_some_and(|source| {
                    source.key.display == info.key.display && source.key != info.key
                })
            });
            self.last_keyframe_request_at.retain(|request_key, _| {
                request_key.map_or(true, |key| {
                    key.display != info.key.display || key.stream_id == info.key.stream_id
                })
            });
            if replaced_stream {
                self.last_keyframe_request_at.remove(&None);
            }
        }
        self.prepare_stream(info.key);
        self.last_observed = Some(info);
        if info.keyframe {
            self.pending_requests.retain(|_, pending| {
                !pending
                    .source
                    .is_some_and(|source| source.key == info.key && info.frame_id > source.frame_id)
            });
            let state = self.streams.entry(info.key).or_default();
            state.codec = Some(info.codec);
            state.last_frame_id = info.frame_id;
            state.keyframe_id = info.frame_id;
            state.awaiting_keyframe = false;
            return VideoReceiveDecision::Accept;
        }
        let state = self.streams.entry(info.key).or_default();
        state.codec = Some(info.codec);
        if state.awaiting_keyframe || state.last_frame_id == 0 {
            state.awaiting_keyframe = true;
            return VideoReceiveDecision::Suppress;
        }
        if info.frame_id <= state.last_frame_id {
            return VideoReceiveDecision::Suppress;
        }
        if info.frame_id != state.last_frame_id.saturating_add(1) {
            if strict_gap_recovery {
                state.awaiting_keyframe = true;
                return VideoReceiveDecision::SuppressAfterGap;
            }
            state.last_frame_id = info.frame_id;
            return VideoReceiveDecision::AcceptAfterGap;
        }
        state.last_frame_id = info.frame_id;
        VideoReceiveDecision::Accept
    }

    fn mark_reference_loss(&mut self) {
        for state in self.streams.values_mut() {
            state.awaiting_keyframe = true;
        }
    }

    /// A frame was lost in reassembly. The datagram header has no stream key, so it cannot be
    /// told whose it was.
    ///
    /// With one stream it is that stream's, and it waits for a keyframe at once. With several,
    /// marking them all made every display wait for a keyframe because one of them lost a
    /// frame. The stream that did lose it shows a gap in its own frame ids at its next frame,
    /// and `observe` stops it there: a delta is only ever accepted when it follows the last
    /// accepted frame of its own stream. A frame lost whole, with none of its datagrams
    /// arriving, has always been found that way.
    fn note_unattributed_loss(&mut self) {
        if self.streams.len() <= 1 {
            self.mark_reference_loss();
        }
    }

    /// Whether a frame lost in reassembly can be one the picture decoded now depends on.
    ///
    /// `reference_keyframe_id` is the id of the keyframe the lost delta followed, where the
    /// sender puts it on the wire. The report of a loss can come after the keyframe that
    /// repaired it: a frame lost before the keyframe the one stream is decoded from now took
    /// nothing from the picture, and stopping the stream for it would freeze a picture that
    /// has just recovered. A frame that follows a keyframe still on its way is found by the
    /// gap in the frame ids once that keyframe is here.
    fn unattributed_loss_is_current(&self, reference_keyframe_id: Option<u64>) -> bool {
        let Some(reference_keyframe_id) = reference_keyframe_id else {
            return true;
        };
        if self.streams.len() != 1 {
            return true;
        }
        self.streams.values().next().map_or(true, |state| {
            state.keyframe_id == 0 || state.keyframe_id == reference_keyframe_id
        })
    }

    fn mark_stream_reference_loss(&mut self, key: VideoStreamKey) {
        if let Some(state) = self.streams.get_mut(&key) {
            state.awaiting_keyframe = true;
        }
    }

    fn latest_source(&self) -> Option<VideoSourceInfo> {
        if let Some(info) = self.last_observed {
            return Some(info);
        }
        self.streams.iter().rev().find_map(|(key, state)| {
            (state.last_frame_id > 0).then_some(VideoSourceInfo {
                key: *key,
                frame_id: state.last_frame_id,
                keyframe: false,
                codec: state.codec.unwrap_or(VideoCodec::Raw),
            })
        })
    }

    fn stream_awaiting_keyframe(&self, key: VideoStreamKey) -> bool {
        self.streams
            .get(&key)
            .is_some_and(|state| state.awaiting_keyframe)
    }

    #[cfg(test)]
    fn next_keyframe_request(
        &mut self,
        now: Instant,
        scoped_reference_refresh: bool,
        dropped_frames: u64,
    ) -> Option<VideoKeyframeRequest> {
        self.next_keyframe_request_with_recovery(
            now,
            scoped_reference_refresh,
            dropped_frames,
            false,
        )
    }

    fn next_keyframe_request_with_recovery(
        &mut self,
        now: Instant,
        scoped_reference_refresh: bool,
        dropped_frames: u64,
        strict_recovery: bool,
    ) -> Option<VideoKeyframeRequest> {
        let source = self.latest_source();
        if scoped_reference_refresh && source.is_none() {
            return None;
        }

        let request_key = if scoped_reference_refresh {
            Some(source?.key)
        } else {
            None
        };
        let pending_request = self.pending_requests.get(&request_key).copied();
        let last_keyframe_request_at = self.last_keyframe_request_at.get(&request_key).copied();

        let is_new_stream = pending_request.is_some_and(|pending| {
            pending
                .source
                .zip(source)
                .is_some_and(|(pending, source)| pending.key != source.key)
        });
        // Reassembly can request an advisory refresh before the reorder window
        // confirms a reference gap. Let that request become strict immediately;
        // otherwise the minimum interval can leave the decoder suppressed.
        let strict_escalation = scoped_reference_refresh
            && strict_recovery
            && !pending_request.is_some_and(|pending| pending.strict_recovery);
        if !is_new_stream
            && !strict_escalation
            && last_keyframe_request_at.is_some_and(|last| {
                now.saturating_duration_since(last) < VIDEO_KEYFRAME_REQUEST_MIN_INTERVAL
            })
        {
            return None;
        }
        let due = match pending_request {
            None => true,
            Some(_) if is_new_stream => true,
            Some(pending) if pending.retries < VIDEO_KEYFRAME_RETRY_MAX_ATTEMPTS => {
                let multiplier = 1u32 << u32::from(pending.retries);
                now.saturating_duration_since(pending.requested_at)
                    >= VIDEO_KEYFRAME_RETRY_INITIAL_DELAY.saturating_mul(multiplier)
            }
            Some(pending) => {
                now.saturating_duration_since(pending.requested_at)
                    >= VIDEO_KEYFRAME_RECOVERY_CYCLE_COOLDOWN
            }
        };
        if !due && !strict_escalation {
            return None;
        }

        let retries = if strict_escalation {
            pending_request.map_or(0, |pending| pending.retries)
        } else {
            match pending_request {
                Some(pending)
                    if !is_new_stream && pending.retries < VIDEO_KEYFRAME_RETRY_MAX_ATTEMPTS =>
                {
                    pending.retries.saturating_add(1)
                }
                _ => 0,
            }
        };
        let strict_recovery = strict_recovery
            || (!is_new_stream && pending_request.is_some_and(|pending| pending.strict_recovery));
        if strict_escalation {
            if let Some(source) = source {
                log::debug!(
                    "QUIC video recovery escalated pending advisory to strict: display={}, stream={}, received={}, previous_retries={}",
                    source.key.display,
                    source.key.stream_id,
                    source.frame_id,
                    pending_request.map_or(0, |pending| pending.retries),
                );
            }
        }
        self.pending_requests.insert(
            request_key,
            PendingVideoRecovery {
                source,
                requested_at: now,
                retries,
                strict_recovery,
            },
        );
        self.last_keyframe_request_at.insert(request_key, now);
        match (scoped_reference_refresh, source) {
            (true, Some(source)) => {
                video_reference_refresh(source, dropped_frames, strict_recovery)
                    .map(VideoKeyframeRequest::Scoped)
            }
            (false, _) => Some(VideoKeyframeRequest::Legacy),
            (true, None) => None,
        }
    }
}

impl VideoOutbound {
    fn is_keyframe(&self) -> bool {
        self.metadata.flags & FLAG_KEYFRAME != 0
    }
}

fn should_replace_pending_video(pending: &VideoOutbound, incoming: &VideoOutbound) -> bool {
    if incoming.ordering_epoch != pending.ordering_epoch {
        return incoming.ordering_epoch > pending.ordering_epoch;
    }
    !pending.is_keyframe() || incoming.is_keyframe()
}

fn apply_video_reference_epoch(
    item: &mut VideoOutbound,
    reference_epochs: &mut BTreeMap<VideoStreamKey, u64>,
    keyframe_barrier: bool,
) -> Option<u64> {
    if !keyframe_barrier {
        return None;
    }
    let info = item.source_info?;
    if item.is_keyframe() {
        // Display ids are bounded by admission; retain one reference epoch per
        // display, not one allocation per codec restart over the session lifetime.
        reference_epochs.retain(|key, _| key.display != info.key.display || *key == info.key);
        reference_epochs.insert(info.key, info.frame_id);
        Some(info.frame_id)
    } else {
        item.metadata.presentation_timestamp_us =
            reference_epochs.get(&info.key).copied().unwrap_or(0);
        Some(item.metadata.presentation_timestamp_us)
    }
}

struct AudioOutbound {
    capture_timestamp_us: u64,
    channels: u8,
    sample_rate_hz: u32,
    payload: Bytes,
}

struct MouseOutbound {
    mode: MouseMovementMode,
    x: i32,
    y: i32,
    button_state_mask: u16,
    payload: Bytes,
}

struct LatestSlot<T> {
    value: Mutex<Option<T>>,
    notify: Notify,
    replacements: AtomicU64,
}

const MAX_PENDING_VIDEO_BYTES: usize = 64 * 1024 * 1024;
const MAX_VIDEO_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_VIDEO_DISPLAYS: usize = 64;

struct PendingVideo {
    value: VideoOutbound,
    finish: u128,
}

struct TrackLatestState {
    pending: BTreeMap<VideoOutboundTrackKey, PendingVideo>,
    last_taken: Option<VideoOutboundTrackKey>,
    virtual_time: u128,
    bytes: usize,
    newest_stream: [Option<u64>; MAX_VIDEO_DISPLAYS],
}

struct TrackLatestSlot {
    state: Mutex<TrackLatestState>,
    notify: Notify,
    max_tracks: usize,
}

struct VideoOrderingGate {
    requested_epoch: AtomicU64,
    acknowledged_epoch: AtomicU64,
    notify: Notify,
}

impl VideoOrderingGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            requested_epoch: AtomicU64::new(0),
            acknowledged_epoch: AtomicU64::new(0),
            notify: Notify::new(),
        })
    }

    fn next_epoch(&self) -> Result<u64, QuicTransportError> {
        self.requested_epoch
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| {
                QuicTransportError::ProtocolState("video ordering epoch exhausted".to_owned())
            })
    }

    fn current_epoch(&self) -> u64 {
        self.requested_epoch.load(Ordering::Acquire)
    }

    fn cancel_epoch(&self, epoch: u64) {
        self.acknowledge(epoch);
    }

    fn acknowledge(&self, epoch: u64) {
        self.acknowledged_epoch.fetch_max(epoch, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    fn is_open(&self, epoch: u64) -> bool {
        self.acknowledged_epoch.load(Ordering::Acquire) >= epoch
    }

    async fn wait(&self, epoch: u64) {
        while !self.is_open(epoch) {
            let notified = self.notify.notified();
            if self.is_open(epoch) {
                return;
            }
            notified.await;
        }
    }
}

impl<T> LatestSlot<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            value: Mutex::new(None),
            notify: Notify::new(),
            replacements: AtomicU64::new(0),
        })
    }

    fn replace(&self, value: T) {
        self.replace_when(value, |_, _| true);
    }

    fn replace_when(&self, value: T, should_replace: impl FnOnce(&T, &T) -> bool) -> bool {
        self.replace_when_with(value, should_replace, |_, _| {})
    }

    fn replace_when_with(
        &self,
        value: T,
        should_replace: impl FnOnce(&T, &T) -> bool,
        on_replace: impl FnOnce(&T, &T),
    ) -> bool {
        let mut slot = self.value.lock().unwrap();
        if let Some(pending) = slot.as_ref() {
            if !should_replace(pending, &value) {
                return false;
            }
            on_replace(pending, &value);
            self.replacements.fetch_add(1, Ordering::Relaxed);
        }
        *slot = Some(value);
        drop(slot);
        self.notify.notify_one();
        true
    }

    async fn take(&self) -> T {
        loop {
            let notified = self.notify.notified();
            if let Some(value) = self.value.lock().unwrap().take() {
                return value;
            }
            notified.await;
        }
    }
}

impl TrackLatestSlot {
    fn new(max_tracks: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TrackLatestState {
                pending: BTreeMap::new(),
                last_taken: None,
                virtual_time: 0,
                bytes: 0,
                newest_stream: [None; MAX_VIDEO_DISPLAYS],
            }),
            notify: Notify::new(),
            max_tracks: max_tracks.max(1),
        })
    }

    fn replace_when_with(
        &self,
        key: VideoOutboundTrackKey,
        value: VideoOutbound,
        should_replace: impl FnOnce(&VideoOutbound, &VideoOutbound) -> bool,
        on_replace: impl FnOnce(&VideoOutbound, &VideoOutbound),
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        if let Some(source) = value.source_info {
            let Ok(display) = usize::try_from(source.key.display) else {
                return false;
            };
            if display >= MAX_VIDEO_DISPLAYS {
                return false;
            }
            if state.newest_stream[display].is_some_and(|stream| stream > source.key.stream_id) {
                return false;
            }
            if state.newest_stream[display] != Some(source.key.stream_id) {
                // Incarnations are monotonic for a display. Retire only this
                // display's pending old stream, even when its latest key changed.
                let mut removed_bytes = 0;
                state.pending.retain(|_, pending| {
                    let obsolete = pending.value.source_info.is_some_and(|old| {
                        old.key.display == source.key.display
                            && old.key.stream_id != source.key.stream_id
                    });
                    if obsolete {
                        removed_bytes += pending.value.payload.len();
                    }
                    !obsolete
                });
                state.bytes -= removed_bytes;
                state.newest_stream[display] = Some(source.key.stream_id);
            }
        }
        let old_bytes = state.pending.get(&key).map_or(0, |p| p.value.payload.len());
        let bytes = value.payload.len();
        if bytes > MAX_VIDEO_FRAME_BYTES
            || state.bytes - old_bytes + bytes > MAX_PENDING_VIDEO_BYTES
        {
            return false;
        }
        if let Some(pending) = state.pending.get_mut(&key) {
            if !should_replace(&pending.value, &value) {
                return false;
            }
            on_replace(&pending.value, &value);
            // Keep the original waiting credit when replacing a snapshot.
            pending.finish = pending.finish - old_bytes as u128 + bytes as u128;
            pending.value = value;
        } else {
            if state.pending.len() >= self.max_tracks {
                return false;
            }
            let finish = state.virtual_time + bytes as u128;
            state.pending.insert(key, PendingVideo { value, finish });
        }
        state.bytes = state.bytes - old_bytes + bytes;
        drop(state);
        self.notify.notify_one();
        true
    }

    async fn take(&self) -> VideoOutbound {
        loop {
            let notified = self.notify.notified();
            let value = {
                let mut state = self.state.lock().unwrap();
                // Virtual-finish scheduling charges bytes, not frames. A large
                // waiting frame accumulates service credit while smaller tracks
                // run; replacements do not reset that credit. Rotate ties.
                let next_key = state
                    .pending
                    .iter()
                    .min_by_key(|(key, pending)| {
                        (
                            pending.finish,
                            state.last_taken.is_some_and(|last| **key <= last),
                            **key,
                        )
                    })
                    .map(|(key, _)| *key);
                next_key.and_then(|key| {
                    state.last_taken = Some(key);
                    let pending = state.pending.remove(&key)?;
                    state.bytes -= pending.value.payload.len();
                    state.virtual_time = state.virtual_time.max(pending.finish);
                    Some(pending.value)
                })
            };
            if let Some(value) = value {
                return value;
            }
            notified.await;
        }
    }

    async fn take_track(&self, key: VideoOutboundTrackKey) -> VideoOutbound {
        loop {
            let notified = self.notify.notified();
            let value = {
                let mut state = self.state.lock().unwrap();
                state.pending.remove(&key).map(|pending| {
                    state.bytes -= pending.value.payload.len();
                    pending.value
                })
            };
            if let Some(value) = value {
                return value;
            }
            notified.await;
        }
    }
}

pub struct QuicApplicationStream {
    connection: Connection,
    _authentication: AuthenticatedControlChannel,
    peer_binding: QuicPeerBinding,
    inbound: mpsc::Receiver<Inbound>,
    control: mpsc::Sender<ReliableOutbound>,
    input: mpsc::Sender<ReliableOutbound>,
    clipboard: mpsc::Sender<ReliableOutbound>,
    file: mpsc::Sender<ReliableOutbound>,
    diagnostics: mpsc::Sender<ReliableOutbound>,
    audio: mpsc::Sender<AudioOutbound>,
    latest_video: Arc<TrackLatestSlot>,
    video_send_recovery: Arc<VideoSendRecovery>,
    latest_mouse: Arc<LatestSlot<MouseOutbound>>,
    datagram_send: Arc<QuicDatagramSendCoordinator>,
    file_rate: Arc<FileRateShared>,
    audio_format: Arc<AtomicU64>,
    next_transport_frame_id: AtomicU64,
    video_ordering: Arc<VideoOrderingGate>,
    raw_mode: AtomicBool,
    closing: Arc<AtomicBool>,
    agreement: SessionAgreement,
    application_protocol: QuicApplicationProtocol,
    metrics: Arc<QuicApplicationMetrics>,
    local_addr: SocketAddr,
    _endpoint_lease: Option<Endpoint>,
    tasks: Vec<JoinHandle<()>>,
}

impl QuicApplicationStream {
    pub async fn establish(
        mut authentication: AuthenticatedControlChannel,
        role: ApplicationQuicRole,
        local_addr: SocketAddr,
    ) -> Result<Self, QuicTransportError> {
        let connection = authentication.connection();
        let session_id = authentication.session_id();
        let peer_binding = QuicPeerBinding::capture(&authentication)?;
        let application_protocol = negotiated_application_protocol(&connection)?;
        let agreement =
            negotiate_application_session(&mut authentication, role, application_protocol).await?;
        let channels = tokio::time::timeout(
            CHANNEL_SETUP_TIMEOUT,
            establish_application_channels(
                &connection,
                session_id,
                role,
                agreement.reliable_keyframes,
            ),
        )
        .await
        .map_err(|_| QuicTransportError::Timeout("application channel setup"))??;

        let (inbound_tx, inbound) = mpsc::channel(APPLICATION_INBOUND_CAPACITY);
        let mut tasks = Vec::with_capacity(16);
        let video_ordering = VideoOrderingGate::new();
        let metrics = Arc::new(QuicApplicationMetrics::default());
        let closing = Arc::new(AtomicBool::new(false));
        let (video_refresh_tx, video_refresh_rx) = mpsc::channel(MAX_VIDEO_DISPLAYS + 1);
        let video_send_recovery = VideoSendRecovery::new(
            video_refresh_tx,
            application_protocol.supports_scoped_video_reference_refresh(),
            metrics.clone(),
        );
        tasks.push(tokio::spawn(run_local_video_refresh(
            video_refresh_rx,
            inbound_tx.clone(),
        )));
        let (control, task_pair) = spawn_reliable_channel(
            channels.control,
            ReliableChannelKind::Control,
            CONTROL_OUTBOUND_CAPACITY,
            inbound_tx.clone(),
            connection.clone(),
            video_ordering.clone(),
            metrics.clone(),
            None,
        );
        tasks.extend(task_pair);
        let (input, task_pair) = spawn_reliable_channel(
            channels.input,
            ReliableChannelKind::Input,
            INPUT_OUTBOUND_CAPACITY,
            inbound_tx.clone(),
            connection.clone(),
            video_ordering.clone(),
            metrics.clone(),
            None,
        );
        tasks.extend(task_pair);
        let (clipboard, task_pair) = spawn_reliable_channel(
            channels.clipboard,
            ReliableChannelKind::Clipboard,
            CLIPBOARD_OUTBOUND_CAPACITY,
            inbound_tx.clone(),
            connection.clone(),
            video_ordering.clone(),
            metrics.clone(),
            None,
        );
        tasks.extend(task_pair);
        let file_rate_plan = FileRatePlan::new(
            NetworkTransportConfig::load()
                .map_err(|error| QuicTransportError::Configuration(error.to_string()))?
                .file_bandwidth_limit,
            agreement.max_file_bitrate_kbps,
        );
        let file_rate = Arc::new(FileRateShared::new(&file_rate_plan));
        let (file, task_pair) = spawn_reliable_channel(
            channels.file,
            ReliableChannelKind::FileTransfer,
            FILE_OUTBOUND_CAPACITY,
            inbound_tx.clone(),
            connection.clone(),
            video_ordering.clone(),
            metrics.clone(),
            Some(file_rate.clone()),
        );
        tasks.extend(task_pair);
        let (diagnostics, task_pair) = spawn_reliable_channel(
            channels.diagnostics,
            ReliableChannelKind::Diagnostics,
            DIAGNOSTICS_OUTBOUND_CAPACITY,
            inbound_tx.clone(),
            connection.clone(),
            video_ordering.clone(),
            metrics.clone(),
            None,
        );
        tasks.extend(task_pair);

        let reliable_video_sender = if let Some(channel) = channels.video {
            let (sender, receiver) = channel.into_split();
            tasks.push(tokio::spawn(run_reliable_reader(
                receiver,
                ReliableChannelKind::Video,
                inbound_tx.clone(),
                connection.clone(),
                None,
                video_ordering.clone(),
                metrics.clone(),
                Some(ReliableVideoReceiveContext {
                    control: control.clone(),
                    scoped_reference_refresh: application_protocol
                        .supports_scoped_video_reference_refresh(),
                    keyframe_barrier: agreement.reliable_keyframe_barrier,
                }),
            )));
            Some(sender)
        } else {
            None
        };

        let (audio, audio_rx) = mpsc::channel(AUDIO_OUTBOUND_CAPACITY);
        let latest_video = TrackLatestSlot::new(MAX_PENDING_VIDEO_TRACKS);
        let latest_mouse = LatestSlot::new();
        let datagram_send = QuicDatagramSendCoordinator::new(
            DEFAULT_INTERACTIVE_DATAGRAM_RESERVE_BYTES,
            connection.datagram_send_buffer_space(),
        );
        if file_rate_plan.automatic {
            tasks.push(tokio::spawn(run_file_rate_controller(
                file_rate.clone(),
                connection.clone(),
                datagram_send.clone(),
                metrics.clone(),
            )));
        }
        let negotiated_datagram_size = usize::from(agreement.max_datagram_payload);
        tasks.push(tokio::spawn(run_video_writer(
            QuicDatagramSender::new(connection.clone(), session_id)
                .with_max_datagram_size(negotiated_datagram_size)
                .with_coordinator(datagram_send.clone()),
            latest_video.clone(),
            video_ordering.clone(),
            inbound_tx.clone(),
            connection.clone(),
            reliable_video_sender,
            video_send_recovery.clone(),
            agreement.reliable_keyframe_barrier,
            closing.clone(),
        )));
        tasks.push(tokio::spawn(run_mouse_writer(
            QuicDatagramSender::new(connection.clone(), session_id)
                .with_max_datagram_size(negotiated_datagram_size)
                .with_coordinator(datagram_send.clone()),
            latest_mouse.clone(),
            inbound_tx.clone(),
            connection.clone(),
        )));
        tasks.push(tokio::spawn(run_audio_writer(
            QuicDatagramSender::new(connection.clone(), session_id)
                .with_max_datagram_size(negotiated_datagram_size)
                .with_coordinator(datagram_send.clone()),
            audio_rx,
            inbound_tx.clone(),
            connection.clone(),
        )));
        let video_reassembly_config = VideoReassemblyConfig {
            // Version 2 keyframes arrive on their reliable stream and therefore
            // never pass through the DATAGRAM reassembler's startup gate.
            require_initial_keyframe: !agreement.reliable_keyframes,
            ..VideoReassemblyConfig::default()
        };
        tasks.push(tokio::spawn(run_datagram_reader(
            QuicDatagramReceiver::new(
                connection.clone(),
                session_id,
                video_reassembly_config,
                AudioJitterConfig::default(),
            )?
            .with_max_datagram_size(negotiated_datagram_size),
            inbound_tx,
            control.clone(),
            connection.clone(),
            application_protocol.supports_scoped_video_reference_refresh(),
            agreement.reliable_keyframe_barrier,
            metrics.clone(),
        )));

        log::info!(
            "QUIC application channels ready: role={role:?}, protocol={application_protocol:?}, reliable_keyframes={}, keyframe_barrier={}, local={local_addr}, peer={}, mtu={}, datagram_payload_live={:?}, datagram_payload_negotiated={}, file_rate_ceiling_kbps={:?}, file_rate_automatic={}",
            agreement.reliable_keyframes,
            agreement.reliable_keyframe_barrier,
            connection.remote_address(),
            connection.stats().path.current_mtu,
            connection.max_datagram_size(),
            agreement.max_datagram_payload,
            file_rate_plan.ceiling_kbps,
            file_rate_plan.automatic,
        );
        Ok(Self {
            connection,
            _authentication: authentication,
            peer_binding,
            inbound,
            control,
            input,
            clipboard,
            file,
            diagnostics,
            audio,
            latest_video,
            video_send_recovery,
            latest_mouse,
            datagram_send,
            file_rate,
            audio_format: Arc::new(AtomicU64::new(0)),
            next_transport_frame_id: AtomicU64::new(1),
            video_ordering,
            raw_mode: AtomicBool::new(false),
            closing,
            agreement,
            application_protocol,
            metrics,
            local_addr,
            _endpoint_lease: None,
            tasks,
        })
    }

    pub fn enqueue(&self, payload: Bytes) -> crate::ResultType<()> {
        self.enqueue_with_latest_key(None, payload)
    }

    /// `enqueue` for `Stream::send_bytes`. In raw mode (a tunnel) it waits for room in the
    /// control queue instead of refusing the chunk: a tunnel's producer reads a local socket
    /// as fast as it can, and a refused chunk was a hole in the tunneled stream (the viewer
    /// ignored the error) or ended the tunnel (the host did not).
    pub async fn send_bytes(&self, payload: Bytes) -> crate::ResultType<()> {
        if !self.raw_mode.load(Ordering::Acquire) || self.closing.load(Ordering::Acquire) {
            return self.enqueue(payload);
        }
        if let Some(reason) = self.connection.close_reason() {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                format!("QUIC application connection closed: {reason}"),
            )
            .into());
        }
        self.control
            .send(ReliableOutbound {
                message_type: MessageType::ApplicationRaw,
                payload,
                completion: None,
            })
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::BrokenPipe,
                    "QUIC reliable application queue is closed",
                )
                .into()
            })
    }

    /// Whether the file channel can take another block of file data. `enqueue` never waits:
    /// when the channel queue is full it returns `WouldBlock`. A closing or closed stream
    /// answers yes so that the next `enqueue` reports the real error.
    pub fn file_send_ready(&self) -> bool {
        self.closing.load(Ordering::Acquire)
            || self.file.is_closed()
            || self.file.capacity() > FILE_OUTBOUND_BULK_RESERVE
    }

    /// The cap the file channel applies right now, in kilobits per second. `None`: no cap.
    pub fn file_rate_cap_kbps(&self) -> Option<u64> {
        self.file_rate.cap_kbps()
    }

    /// Replaces the agreed ceiling of the file channel. For tests that need a known rate.
    #[cfg(test)]
    pub(crate) fn set_file_rate_ceiling_kbps(&self, kbps: Option<u64>) {
        self.file_rate.set_ceiling_kbps(kbps);
    }

    /// The largest serialized file message (a file action or a file response) this stream
    /// carries. A sender checks this before it builds a large reply such as a directory
    /// listing, so that it can answer with an error instead.
    pub fn file_message_limit(&self) -> usize {
        if self.raw_mode.load(Ordering::Acquire) {
            MessageType::ApplicationRaw.max_payload_len()
        } else {
            MessageType::FileChunk.max_payload_len()
        }
    }

    pub fn enqueue_latest(&self, key: u64, payload: Bytes) -> crate::ResultType<()> {
        self.enqueue_with_latest_key(Some(key), payload)
    }

    fn enqueue_with_latest_key(
        &self,
        latest_key: Option<u64>,
        payload: Bytes,
    ) -> crate::ResultType<()> {
        if self.closing.load(Ordering::Acquire) {
            if !self.raw_mode.load(Ordering::Acquire)
                && Message::parse_from_bytes(&payload)
                    .ok()
                    .and_then(|message| classify_message(&message).ok())
                    .is_some_and(|class| matches!(class, ApplicationClass::Video(_)))
            {
                self.metrics
                    .video_frames_discarded_teardown
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        if let Some(reason) = self.connection.close_reason() {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                format!("QUIC application connection closed: {reason}"),
            )
            .into());
        }
        if self.raw_mode.load(Ordering::Acquire) {
            return self
                .control
                .try_send(ReliableOutbound {
                    message_type: MessageType::ApplicationRaw,
                    payload,
                    completion: None,
                })
                .map_err(map_try_send_error);
        }
        let message = Message::parse_from_bytes(&payload)
            .map_err(|error| Error::new(ErrorKind::InvalidData, error.to_string()))?;
        if let Some(format) = audio_format(&message) {
            self.audio_format
                .store(pack_audio_format(format), Ordering::Release);
        }
        if is_video_ordering_message(&message) {
            let epoch = self.video_ordering.next_epoch()?;
            let mut ordered_payload = Vec::with_capacity(8 + payload.len());
            ordered_payload.extend_from_slice(&epoch.to_be_bytes());
            ordered_payload.extend_from_slice(&payload);
            return match self.control.try_send(ReliableOutbound {
                message_type: MessageType::VideoOrdering,
                payload: Bytes::from(ordered_payload),
                completion: None,
            }) {
                Ok(()) => Ok(()),
                Err(error) => {
                    self.video_ordering.cancel_epoch(epoch);
                    Err(map_try_send_error(error))
                }
            };
        }
        match classify_message(&message)? {
            ApplicationClass::Video(mut metadata) => {
                self.metrics.note_video_activity();
                metadata.frame_id = self
                    .next_transport_frame_id
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                        value.checked_add(1)
                    })
                    .map_err(|_| {
                        QuicTransportError::ProtocolState(
                            "transport video frame identifier exhausted".to_owned(),
                        )
                    })?;
                let frame_id = metadata.frame_id;
                let keyframe = metadata.flags & FLAG_KEYFRAME != 0;
                let source_info = video_source_info(&payload).ok();
                let track_key = VideoOutboundTrackKey::resolve(latest_key, source_info);
                if !keyframe && self.video_send_recovery.suppress_delta(track_key, frame_id) {
                    return Ok(());
                }
                let queued = self.latest_video.replace_when_with(
                    track_key,
                    VideoOutbound {
                        track_key,
                        metadata,
                        source_info,
                        payload,
                        ordering_epoch: self.video_ordering.current_epoch(),
                    },
                    should_replace_pending_video,
                    |_, incoming| {
                        self.metrics
                            .video_sender_replacements
                            .fetch_add(1, Ordering::Relaxed);
                        if !incoming.is_keyframe() {
                            self.video_send_recovery.enter(
                                incoming.track_key,
                                incoming.source_info,
                                incoming.metadata.frame_id,
                                "a newer encoded delta replaced a pending frame",
                            );
                        }
                    },
                );
                if !queued {
                    self.metrics
                        .video_sender_replacements
                        .fetch_add(1, Ordering::Relaxed);
                    self.video_send_recovery.enter(
                        track_key,
                        source_info,
                        frame_id,
                        "an encoded frame could not enter the latest-frame slot",
                    );
                }
                Ok(())
            }
            ApplicationClass::Audio => self.enqueue_audio(payload),
            ApplicationClass::Mouse {
                mode,
                x,
                y,
                button_state_mask,
            } => {
                self.latest_mouse.replace(MouseOutbound {
                    mode,
                    x,
                    y,
                    button_state_mask,
                    payload,
                });
                Ok(())
            }
            class => {
                let (sender, message_type) = reliable_sender(self, class);
                if class == ApplicationClass::File && payload.len() > message_type.max_payload_len()
                {
                    // The writer cannot frame this message, and its failure closes the whole
                    // connection. Refuse it here, where the caller can still answer its peer.
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "file message of {} bytes is above the {} bytes a QUIC file channel carries",
                            payload.len(),
                            message_type.max_payload_len()
                        ),
                    )
                    .into());
                }
                sender
                    .try_send(ReliableOutbound {
                        message_type,
                        payload,
                        completion: None,
                    })
                    .map_err(map_try_send_error)
            }
        }
    }

    pub async fn enqueue_control_and_wait(&self, payload: Bytes) -> crate::ResultType<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::BrokenPipe, "QUIC application is closing").into());
        }
        if let Some(reason) = self.connection.close_reason() {
            return Err(Error::new(
                ErrorKind::BrokenPipe,
                format!("QUIC application connection closed: {reason}"),
            )
            .into());
        }
        if self.raw_mode.load(Ordering::Acquire) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "confirmed QUIC control writes are unavailable in raw mode",
            )
            .into());
        }
        let message = Message::parse_from_bytes(&payload)
            .map_err(|error| Error::new(ErrorKind::InvalidData, error.to_string()))?;
        if !matches!(classify_message(&message)?, ApplicationClass::Control) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "confirmed QUIC write requires an application control message",
            )
            .into());
        }
        let (completion, completed) = oneshot::channel();
        self.control
            .send(ReliableOutbound {
                message_type: MessageType::ApplicationControl,
                payload,
                completion: Some(completion),
            })
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::BrokenPipe,
                    "QUIC application control writer is closed",
                )
            })?;
        match completed.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(detail)) => Err(Error::new(ErrorKind::BrokenPipe, detail).into()),
            Err(_) => Err(Error::new(
                ErrorKind::BrokenPipe,
                "QUIC application control writer stopped before confirmation",
            )
            .into()),
        }
    }

    pub async fn wait_closed(&self) {
        let _ = self.connection.closed().await;
    }

    fn enqueue_audio(&self, payload: Bytes) -> crate::ResultType<()> {
        let packed = self.audio_format.load(Ordering::Acquire);
        let Some((sample_rate_hz, channels)) = unpack_audio_format(packed) else {
            return self
                .control
                .try_send(ReliableOutbound {
                    message_type: MessageType::ApplicationControl,
                    payload,
                    completion: None,
                })
                .map_err(map_try_send_error);
        };
        let max_datagram = self
            .connection
            .max_datagram_size()
            .unwrap_or(1200)
            .min(usize::from(self.agreement.max_datagram_payload));
        if payload.len().saturating_add(80) > max_datagram {
            log::warn!(
                "Dropping oversized QUIC audio packet: payload={}, datagram_limit={}",
                payload.len(),
                max_datagram
            );
            return Ok(());
        }
        match self.audio.try_send(AudioOutbound {
            capture_timestamp_us: 0,
            channels,
            sample_rate_hz,
            payload,
        }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(Error::new(ErrorKind::BrokenPipe, "QUIC audio writer is closed").into())
            }
        }
    }

    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        loop {
            let inbound = self.inbound.recv().await?;
            // After `set_raw` the stream carries a tunnel (port forwarding, `--rdp`). Session
            // messages that still arrive on the other channels - a `TestDelay` sent before
            // login, or its late answer - are not the tunnel's bytes and are not delivered.
            if self.raw_mode.load(Ordering::Acquire) && !inbound.raw && inbound.item.is_ok() {
                continue;
            }
            return Some(inbound.item);
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// The bytes of this connection: UDP payloads as the QUIC library counts them (QUIC
    /// headers, encryption, retransmissions and acknowledgements included) plus an estimate
    /// of the IP and UDP headers per datagram.
    pub fn traffic(&self) -> crate::traffic::TrafficTotals {
        let stats = self.connection.stats();
        let header = crate::traffic::ip_udp_header_bytes(self.remote_addr().is_ipv6());
        crate::traffic::TrafficTotals {
            tx_bytes: stats
                .udp_tx
                .bytes
                .saturating_add(stats.udp_tx.datagrams.saturating_mul(header)),
            rx_bytes: stats
                .udp_rx
                .bytes
                .saturating_add(stats.udp_rx.datagrams.saturating_mul(header)),
            tx_packets: Some(stats.udp_tx.datagrams),
            rx_packets: Some(stats.udp_rx.datagrams),
        }
    }

    pub fn stats(&self) -> QuicConnectionStats {
        let mut stats = QuicConnectionStats::capture(&self.connection);
        stats.application_protocol = self.application_protocol as u16;
        stats.negotiated_datagram_size = Some(usize::from(self.agreement.max_datagram_payload));
        stats.reliable_keyframes = self.agreement.reliable_keyframes;
        stats.reliable_keyframe_barrier = self.agreement.reliable_keyframe_barrier;
        stats.video_reassembly_drops = self.metrics.video_reassembly_drops.load(Ordering::Relaxed);
        stats.video_reassembly_expired = self
            .metrics
            .video_reassembly_expired
            .load(Ordering::Relaxed);
        stats.video_reassembly_evicted = self
            .metrics
            .video_reassembly_evicted
            .load(Ordering::Relaxed);
        stats.video_reassembly_obsolete = self
            .metrics
            .video_reassembly_obsolete
            .load(Ordering::Relaxed);
        stats.video_reassembly_pre_keyframe = self
            .metrics
            .video_reassembly_pre_keyframe
            .load(Ordering::Relaxed);
        stats.video_reassembly_expired_keyframes = self
            .metrics
            .video_reassembly_expired_keyframes
            .load(Ordering::Relaxed);
        stats.video_reassembly_missing_fragments = self
            .metrics
            .video_reassembly_missing_fragments
            .load(Ordering::Relaxed);
        stats.video_reassembly_last_us = self
            .metrics
            .video_reassembly_last_us
            .load(Ordering::Relaxed);
        stats.video_reassembly_max_us =
            self.metrics.video_reassembly_max_us.load(Ordering::Relaxed);
        stats.video_reassembly_max_gap_us = self
            .metrics
            .video_reassembly_max_gap_us
            .load(Ordering::Relaxed);
        stats.video_reassembly_last_frame_bytes = self
            .metrics
            .video_reassembly_last_frame_bytes
            .load(Ordering::Relaxed);
        stats.video_reassembly_last_frame_fragments = self
            .metrics
            .video_reassembly_last_frame_fragments
            .load(Ordering::Relaxed);
        stats.video_keyframe_requests =
            self.metrics.video_keyframe_requests.load(Ordering::Relaxed);
        stats.reliable_keyframes_sent =
            self.metrics.reliable_keyframes_sent.load(Ordering::Relaxed);
        stats.reliable_keyframe_last_bytes = self
            .metrics
            .reliable_keyframe_last_bytes
            .load(Ordering::Relaxed);
        stats.reliable_keyframe_last_mark = self
            .metrics
            .reliable_keyframe_last_state
            .lock()
            .unwrap()
            .map(|state| ReliableKeyframeMark {
                display: state.display,
                stream_id: state.stream_id,
                barrier_epoch: state.barrier_epoch,
                age_us: Instant::now()
                    .saturating_duration_since(state.sent_at)
                    .as_micros()
                    .min(u128::from(u64::MAX)) as u64,
            });
        stats.reliable_keyframes_received = self
            .metrics
            .reliable_keyframes_received
            .load(Ordering::Relaxed);
        stats.video_source_frame_gaps =
            self.metrics.video_source_frame_gaps.load(Ordering::Relaxed);
        stats.video_recovery_suppressed_frames = self
            .metrics
            .video_recovery_suppressed_frames
            .load(Ordering::Relaxed);
        stats.video_sender_replacements = self
            .metrics
            .video_sender_replacements
            .load(Ordering::Relaxed);
        stats.video_sender_reference_resets = self
            .metrics
            .video_sender_reference_resets
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_held = self
            .metrics
            .video_keyframe_barrier_held
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_released = self
            .metrics
            .video_keyframe_barrier_released
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_timeouts = self
            .metrics
            .video_keyframe_barrier_timeouts
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_overflows = self
            .metrics
            .video_keyframe_barrier_overflows
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_gap_events = self
            .metrics
            .video_keyframe_barrier_gap_events
            .load(Ordering::Relaxed);
        stats.video_keyframe_barrier_gap_skipped_frames = self
            .metrics
            .video_keyframe_barrier_gap_skipped_frames
            .load(Ordering::Relaxed);
        let rejected_teardown = self
            .metrics
            .video_datagram_frames_rejected_teardown
            .load(Ordering::Relaxed);
        let datagram_send = self.datagram_send.stats();
        let rejected_teardown = rejected_teardown.min(datagram_send.video_frames_rejected);
        stats.video_datagram_frames_sent = datagram_send.video_frames_sent;
        stats.video_datagram_frames_rejected = datagram_send.video_frames_rejected;
        stats.video_datagram_frames_rejected_teardown = rejected_teardown;
        stats.video_datagram_frames_rejected_active = datagram_send
            .video_frames_rejected
            .saturating_sub(rejected_teardown);
        stats.video_frames_discarded_teardown = self
            .metrics
            .video_frames_discarded_teardown
            .load(Ordering::Relaxed);
        stats.video_datagrams_sent = datagram_send.video_datagrams_sent;
        stats.video_datagram_frame_bytes = datagram_send.video_frame_bytes;
        stats.video_datagram_frame_bytes_peak = datagram_send.video_frame_bytes_peak;
        stats.video_datagram_frame_fragments = datagram_send.video_frame_fragments;
        stats.video_datagram_frame_fragments_peak = datagram_send.video_frame_fragments_peak;
        stats.video_datagram_frame_bytes_p95 = datagram_send.video_frame_datagram_bytes_p95;
        stats.video_datagram_frame_bytes_p99 = datagram_send.video_frame_datagram_bytes_p99;
        stats.video_datagram_required_bytes_p95 = datagram_send.video_frame_required_bytes_p95;
        stats.video_datagram_required_bytes_p99 = datagram_send.video_frame_required_bytes_p99;
        stats.datagram_send_buffer_space = datagram_send.send_buffer_space;
        stats.datagram_send_buffer_space_min = datagram_send.send_buffer_space_min;
        stats.datagram_send_buffer_queued = datagram_send.send_buffer_queued;
        stats.video_datagram_queue_budget = datagram_send.video_queue_budget;
        stats.video_datagram_queue_delay_us = datagram_send.video_queue_delay_us;
        stats.video_datagram_queue_target_us = datagram_send.video_queue_target_us;
        stats.audio_datagram_drops = datagram_send.audio_packets_dropped;
        stats.mouse_datagram_drops = datagram_send.mouse_updates_dropped;
        stats
    }

    pub fn peer_binding(&self) -> &QuicPeerBinding {
        &self.peer_binding
    }

    pub fn set_video_datagram_queue_policy(&self, target: Duration, minimum_bytes: usize) {
        self.datagram_send
            .set_video_queue_policy(target, minimum_bytes);
    }

    pub fn keep_endpoint_alive(&mut self, endpoint: Endpoint) {
        self._endpoint_lease = Some(endpoint);
    }

    pub fn set_raw(&self) {
        self.raw_mode.store(true, Ordering::Release);
    }

    pub fn begin_teardown(&self, reason: &[u8]) {
        if !self.closing.swap(true, Ordering::AcqRel) {
            log::debug!(
                "QUIC application teardown started: {}",
                String::from_utf8_lossy(reason)
            );
            self.connection.close(0u32.into(), reason);
        }
    }
}

impl Drop for QuicApplicationStream {
    fn drop(&mut self) {
        self.begin_teardown(b"application stream dropped");
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn negotiate_application_session(
    authentication: &mut AuthenticatedControlChannel,
    role: ApplicationQuicRole,
    application_protocol: QuicApplicationProtocol,
) -> Result<SessionAgreement, QuicTransportError> {
    let local_offer =
        application_session_offer(&authentication.connection(), application_protocol)?;
    let agreement = match role {
        ApplicationQuicRole::Client => {
            let encoded = encode_session_offer(&local_offer).map_err(session_negotiation_error)?;
            authentication
                .send_control(MessageType::SessionOffer, 0, &encoded)
                .await?;
            let response = authentication.receive_control().await?;
            if response.header.message_type != MessageType::SessionAccept {
                return Err(QuicTransportError::ProtocolState(format!(
                    "expected QUIC session acceptance, received {:?}",
                    response.header.message_type
                )));
            }
            let (server_offer, agreement) =
                decode_session_acceptance(&response.payload).map_err(session_negotiation_error)?;
            validate_session_acceptance(&local_offer, &server_offer, &agreement)
                .map_err(session_negotiation_error)?;
            agreement
        }
        ApplicationQuicRole::Server => {
            let request = authentication.receive_control().await?;
            if request.header.message_type != MessageType::SessionOffer {
                return Err(QuicTransportError::ProtocolState(format!(
                    "expected QUIC session offer, received {:?}",
                    request.header.message_type
                )));
            }
            let client_offer =
                decode_session_offer(&request.payload).map_err(session_negotiation_error)?;
            let agreement = negotiate_session(&client_offer, &local_offer)
                .map_err(session_negotiation_error)?;
            let encoded = encode_session_acceptance(&local_offer, &agreement)
                .map_err(session_negotiation_error)?;
            authentication
                .send_control(MessageType::SessionAccept, 0, &encoded)
                .await?;
            agreement
        }
    };
    log::info!(
        "QUIC session negotiated: protocol={}, video={:?}, audio={:?}, color={:?}, mtu_payload={}, reliable_keyframes={}, keyframe_barrier={}, max_fps={}, file_kbps={}",
        agreement.protocol_version,
        agreement.video_codec,
        agreement.audio_codec,
        agreement.color_format,
        agreement.max_datagram_payload,
        agreement.reliable_keyframes,
        agreement.reliable_keyframe_barrier,
        agreement.max_fps,
        agreement.max_file_bitrate_kbps
    );
    Ok(agreement)
}

fn application_session_offer(
    connection: &Connection,
    application_protocol: QuicApplicationProtocol,
) -> Result<SessionOffer, QuicTransportError> {
    let config = NetworkTransportConfig::load()
        .map_err(|error| QuicTransportError::Configuration(error.to_string()))?;
    let current_datagram_payload = connection
        .max_datagram_size()
        .ok_or_else(|| {
            QuicTransportError::Datagram("peer did not negotiate QUIC DATAGRAM".to_owned())
        })?
        .clamp(256, 65_000);
    let max_datagram_payload = if application_protocol.supports_reliable_keyframes() {
        current_datagram_payload
            .max(V2_MAX_APPLICATION_DATAGRAM_SIZE)
            .min(65_000)
    } else {
        current_datagram_payload
    } as u16;
    let file_kbps = config.file_bandwidth_limit.advertised_kbps();
    Ok(SessionOffer {
        minimum_protocol_version: application_protocol as u16,
        maximum_protocol_version: application_protocol as u16,
        capabilities: CAP_CLIPBOARD_SEND
            | CAP_CLIPBOARD_RECEIVE
            | CAP_FILE_TRANSFER
            | CAP_INPUT_SEND
            | CAP_INPUT_RECEIVE
            | if application_protocol.supports_reliable_keyframes() {
                CAP_RELIABLE_KEYFRAMES
            } else {
                0
            }
            | if application_protocol.supports_reliable_keyframe_barrier() {
                CAP_RELIABLE_KEYFRAME_BARRIER
            } else {
                0
            },
        latency_mode: LatencyMode::LowLatency,
        video_codecs: vec![
            VideoCodec::Av1,
            VideoCodec::H265,
            VideoCodec::H264,
            VideoCodec::Vp9,
            VideoCodec::Vp8,
            VideoCodec::Raw,
        ],
        audio_codecs: vec![AudioCodec::Opus],
        color_formats: COLOR_I420 | COLOR_I444 | COLOR_NV12 | COLOR_P010,
        max_width: 16_384,
        max_height: 16_384,
        max_fps: 240,
        max_datagram_payload,
        max_video_bitrate_kbps: 1_000_000,
        max_file_bitrate_kbps: file_kbps,
    })
}

fn session_negotiation_error(error: impl std::fmt::Display) -> QuicTransportError {
    QuicTransportError::ProtocolState(format!("QUIC session negotiation failed: {error}"))
}

struct ApplicationChannels {
    control: ReliableChannel,
    input: ReliableChannel,
    clipboard: ReliableChannel,
    file: ReliableChannel,
    diagnostics: ReliableChannel,
    video: Option<ReliableChannel>,
}

async fn establish_application_channels(
    connection: &Connection,
    session_id: [u8; 16],
    role: ApplicationQuicRole,
    reliable_keyframes: bool,
) -> Result<ApplicationChannels, QuicTransportError> {
    let mut control = None;
    let mut input = None;
    let mut clipboard = None;
    let mut file = None;
    let mut diagnostics = None;
    let mut video = None;
    for expected in application_channel_kinds(reliable_keyframes) {
        let channel = match role {
            ApplicationQuicRole::Client => {
                ReliableChannel::open(connection, expected, session_id).await?
            }
            ApplicationQuicRole::Server => ReliableChannel::accept(connection, session_id).await?,
        };
        let slot = match channel.kind() {
            ReliableChannelKind::Control => &mut control,
            ReliableChannelKind::Input => &mut input,
            ReliableChannelKind::Clipboard => &mut clipboard,
            ReliableChannelKind::FileTransfer => &mut file,
            ReliableChannelKind::Diagnostics => &mut diagnostics,
            ReliableChannelKind::Video => &mut video,
        };
        if slot.replace(channel).is_some() {
            return Err(QuicTransportError::ProtocolState(
                "duplicate QUIC application channel".to_owned(),
            ));
        }
    }
    Ok(ApplicationChannels {
        control: require_channel(control, "control")?,
        input: require_channel(input, "input")?,
        clipboard: require_channel(clipboard, "clipboard")?,
        file: require_channel(file, "file")?,
        diagnostics: require_channel(diagnostics, "diagnostics")?,
        video: if reliable_keyframes {
            Some(require_channel(video, "reliable video")?)
        } else {
            None
        },
    })
}

fn application_channel_kinds(reliable_keyframes: bool) -> Vec<ReliableChannelKind> {
    let mut channels = vec![
        ReliableChannelKind::Control,
        ReliableChannelKind::Input,
        ReliableChannelKind::Clipboard,
        ReliableChannelKind::FileTransfer,
        ReliableChannelKind::Diagnostics,
    ];
    if reliable_keyframes {
        channels.push(ReliableChannelKind::Video);
    }
    channels
}

fn require_channel(
    channel: Option<ReliableChannel>,
    name: &'static str,
) -> Result<ReliableChannel, QuicTransportError> {
    channel.ok_or_else(|| {
        QuicTransportError::ProtocolState(format!("missing QUIC {name} application channel"))
    })
}

fn spawn_reliable_channel(
    channel: ReliableChannel,
    kind: ReliableChannelKind,
    capacity: usize,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
    video_ordering: Arc<VideoOrderingGate>,
    metrics: Arc<QuicApplicationMetrics>,
    rate: Option<Arc<FileRateShared>>,
) -> (mpsc::Sender<ReliableOutbound>, [JoinHandle<()>; 2]) {
    let (sender, receiver) = channel.into_split();
    let (outbound, outbound_rx) = mpsc::channel(capacity);
    let writer_inbound = inbound.clone();
    let writer_connection = connection.clone();
    let writer = tokio::spawn(run_reliable_writer(
        sender,
        outbound_rx,
        writer_inbound,
        writer_connection,
        rate,
    ));
    let internal_control = (kind == ReliableChannelKind::Control).then(|| outbound.clone());
    let reader = tokio::spawn(run_reliable_reader(
        receiver,
        kind,
        inbound,
        connection,
        internal_control,
        video_ordering,
        metrics,
        None,
    ));
    (outbound, [writer, reader])
}

async fn run_reliable_writer(
    mut sender: ReliableChannelSender,
    mut outbound: mpsc::Receiver<ReliableOutbound>,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
    rate: Option<Arc<FileRateShared>>,
) {
    let started = Instant::now();
    let mut limiter = FileRateLimiter::default();
    while let Some(message) = outbound.recv().await {
        let ReliableOutbound {
            message_type,
            payload,
            completion,
        } = message;
        if let Some(rate) = rate.as_ref() {
            limiter.pace(payload.len(), rate.cap_kbps()).await;
        }
        let timestamp = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        match sender.send(message_type, 0, timestamp, &payload).await {
            Ok(_) => {
                if let Some(rate) = rate.as_ref() {
                    rate.add_sent(payload.len());
                }
                if let Some(completion) = completion {
                    let _ = completion.send(Ok(()));
                }
            }
            Err(error) => {
                let detail = error.to_string();
                if let Some(completion) = completion {
                    let _ = completion.send(Err(detail.clone()));
                }
                report_terminal_error(&inbound, &connection, detail).await;
                return;
            }
        }
    }
    let _ = sender.finish();
}

/// The automatic mode of the file channel: once per tick it looks at the path and at the
/// video, and sets what the file channel may send. See `file_rate`.
async fn run_file_rate_controller(
    rate: Arc<FileRateShared>,
    connection: Connection,
    datagram_send: Arc<QuicDatagramSendCoordinator>,
    metrics: Arc<QuicApplicationMetrics>,
) {
    let mut ticks = tokio::time::interval(FILE_RATE_TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rtt_window = MinRttWindow::default();
    let mut last_tick = Instant::now();
    let mut last_rejected = datagram_send.stats().video_frames_rejected;
    let mut last_congestion_events = connection.stats().path.congestion_events;
    let mut last_sent = rate.sent_bytes();
    loop {
        ticks.tick().await;
        if connection.close_reason().is_some() {
            return;
        }
        let now = Instant::now();
        let interval = now.saturating_duration_since(last_tick);
        last_tick = now;
        if interval.is_zero() {
            continue;
        }
        let path = connection.stats().path;
        let rejected = datagram_send.stats().video_frames_rejected;
        let sent = rate.sent_bytes();
        let signals = FileRateSignals {
            video_active: metrics.video_active_within(FILE_RATE_VIDEO_IDLE),
            smoothed_rtt: path.rtt,
            min_rtt: rtt_window.update(now, path.rtt),
            video_frames_rejected: rejected.saturating_sub(last_rejected),
            congestion_events: path
                .congestion_events
                .saturating_sub(last_congestion_events),
            cap_was_binding: cap_was_binding(
                sent.saturating_sub(last_sent),
                interval,
                rate.cap_kbps(),
            ),
        };
        last_rejected = rejected;
        last_congestion_events = path.congestion_events;
        last_sent = sent;
        let current = rate.controller_kbps();
        let next = next_file_rate_kbps(current, &signals);
        if next != current {
            log::debug!(
                "QUIC file rate: {:?} -> {:?} kbps (video_active={}, rtt_ms={}, min_rtt_ms={}, video_frames_rejected={}, congestion_events={})",
                current,
                next,
                signals.video_active,
                signals.smoothed_rtt.as_millis(),
                signals.min_rtt.as_millis(),
                signals.video_frames_rejected,
                signals.congestion_events,
            );
            rate.set_controller_kbps(next);
        }
    }
}

async fn run_reliable_reader(
    mut receiver: ReliableChannelReceiver,
    expected_kind: ReliableChannelKind,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
    internal_control: Option<mpsc::Sender<ReliableOutbound>>,
    video_ordering: Arc<VideoOrderingGate>,
    metrics: Arc<QuicApplicationMetrics>,
    video_context: Option<ReliableVideoReceiveContext>,
) {
    loop {
        let message = match receiver.receive().await {
            Ok(message) => message,
            Err(error) => {
                report_terminal_error(&inbound, &connection, error.to_string()).await;
                return;
            }
        };
        if let Err(error) = validate_reliable_application_message(
            expected_kind,
            message.header.message_type,
            &message.payload,
        ) {
            report_terminal_error(&inbound, &connection, error.to_string()).await;
            return;
        }
        if expected_kind == ReliableChannelKind::Control {
            match message.header.message_type {
                MessageType::ApplicationRaw => {
                    if inbound
                        .send(Inbound::raw(BytesMut::from(message.payload.as_slice())))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
                MessageType::VideoOrdering => {
                    let epoch = read_ordering_epoch(&message.payload).unwrap_or_default();
                    if inbound
                        .send(Inbound::message(BytesMut::from(&message.payload[8..])))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Some(control) = internal_control.as_ref() else {
                        report_terminal_error(
                            &inbound,
                            &connection,
                            "QUIC video ordering acknowledgement channel is unavailable".to_owned(),
                        )
                        .await;
                        return;
                    };
                    if control
                        .send(ReliableOutbound {
                            message_type: MessageType::VideoOrderingAck,
                            payload: Bytes::copy_from_slice(&epoch.to_be_bytes()),
                            completion: None,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                    continue;
                }
                MessageType::VideoOrderingAck => {
                    let epoch = read_ordering_epoch(&message.payload).unwrap_or_default();
                    if epoch == 0 || epoch > video_ordering.current_epoch() {
                        report_terminal_error(
                            &inbound,
                            &connection,
                            format!("invalid QUIC video ordering acknowledgement {epoch}"),
                        )
                        .await;
                        return;
                    }
                    video_ordering.acknowledge(epoch);
                    continue;
                }
                _ => {}
            }
        }
        let reliable_video = if expected_kind == ReliableChannelKind::Video {
            let info = match video_source_info(&message.payload) {
                Ok(info) if info.keyframe => info,
                Ok(_) => {
                    report_terminal_error(
                        &inbound,
                        &connection,
                        "reliable video channel received a delta frame".to_owned(),
                    )
                    .await;
                    return;
                }
                Err(error) => {
                    report_terminal_error(&inbound, &connection, error.to_string()).await;
                    return;
                }
            };
            Some(info)
        } else {
            None
        };
        if let (Some(info), Some(context)) = (reliable_video, video_context.as_ref()) {
            if context.keyframe_barrier {
                metrics.note_video_activity();
                metrics
                    .reliable_keyframes_received
                    .fetch_add(1, Ordering::Relaxed);
                let _delivery_guard = metrics.video_delivery_lock.lock().unwrap();
                let outcome = metrics
                    .video_epoch_holdback
                    .lock()
                    .unwrap()
                    .accept_keyframe(
                        info,
                        Bytes::copy_from_slice(&message.payload),
                        Instant::now(),
                        video_epoch_reorder_window(connection.stats().path.rtt),
                    );
                let path = connection.stats().path;
                log::debug!(
                    "QUIC video keyframe barrier opened: display={}, stream={}, epoch={}, released_frames={}, rtt_us={}, cwnd={}, lost_packets={}, lost_bytes={}, sent_packets={}",
                    info.key.display,
                    info.key.stream_id,
                    info.frame_id,
                    outcome.released_frames,
                    path.rtt.as_micros(),
                    path.cwnd,
                    path.lost_packets,
                    path.lost_bytes,
                    path.sent_packets,
                );
                record_video_holdback_metrics(&outcome, &metrics);
                let mut needs_keyframe = outcome.recovery_required;
                let mut strict_recovery_required = outcome.strict_recovery_required;
                if outcome.strict_recovery_required {
                    metrics
                        .video_receive_recovery
                        .lock()
                        .unwrap()
                        .mark_reference_loss();
                }
                for (ready_info, payload) in outcome.ready {
                    let delivery = deliver_video_payload(
                        ready_info,
                        payload,
                        &inbound,
                        &metrics,
                        &metrics.video_receive_recovery,
                        false,
                    );
                    if !delivery.alive {
                        return;
                    }
                    needs_keyframe |= delivery.needs_keyframe;
                    strict_recovery_required |= delivery.strict_recovery;
                }
                if needs_keyframe
                    && !request_video_keyframe(
                        &context.control,
                        context.scoped_reference_refresh,
                        &metrics,
                        &metrics.video_receive_recovery,
                        Instant::now(),
                        0,
                        strict_recovery_required,
                    )
                {
                    return;
                }
                continue;
            }
        }
        if inbound
            .send(Inbound::message(BytesMut::from(message.payload.as_slice())))
            .await
            .is_err()
        {
            return;
        }
        if let Some(info) = reliable_video {
            metrics.note_video_activity();
            metrics
                .reliable_keyframes_received
                .fetch_add(1, Ordering::Relaxed);
            let _ = metrics
                .video_receive_recovery
                .lock()
                .unwrap()
                .observe(info, false);
        }
    }
}

async fn run_local_video_refresh(
    mut refresh: mpsc::Receiver<LocalVideoRefresh>,
    inbound: mpsc::Sender<Inbound>,
) {
    while let Some(refresh) = refresh.recv().await {
        let message = match refresh {
            LocalVideoRefresh::Legacy => refresh_video_message(),
            LocalVideoRefresh::Reference(refresh) => video_reference_refresh_message(refresh),
        };
        if inbound
            .send(Inbound::message(BytesMut::from(message.as_slice())))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// The frame id that goes on the wire for a frame that is about to be sent in datagrams: the
/// next one in the order of sending.
///
/// The id a frame gets when it is queued (`metadata.frame_id`) follows the order of queueing
/// and stays what the sender's own recovery bookkeeping compares. The writer does not send in
/// that order: it serves the tracks by bytes, so with two displays a small frame queued later
/// goes out before a large one queued earlier. The receiver has one sequence for all streams
/// and drops a frame whose id is not above the last one it completed, so with the queueing id
/// on the wire it silently discarded the large frame.
fn wire_frame_id(_item: &VideoOutbound, next_wire_frame_id: &mut u64) -> u64 {
    let id = *next_wire_frame_id;
    *next_wire_frame_id = next_wire_frame_id.saturating_add(1);
    id
}

async fn run_video_writer(
    mut sender: QuicDatagramSender,
    video: Arc<TrackLatestSlot>,
    video_ordering: Arc<VideoOrderingGate>,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
    mut reliable_sender: Option<ReliableChannelSender>,
    recovery: Arc<VideoSendRecovery>,
    keyframe_barrier: bool,
    closing: Arc<AtomicBool>,
) {
    let started = Instant::now();
    let mut reference_epochs = BTreeMap::<VideoStreamKey, u64>::new();
    let mut next_wire_frame_id = 1u64;
    loop {
        let mut item = tokio::select! {
            item = video.take() => item,
            _ = connection.closed() => return,
        };
        if closing.load(Ordering::Acquire) || connection.close_reason().is_some() {
            video_ordering.cancel_epoch(item.ordering_epoch);
            return;
        }
        while !video_ordering.is_open(item.ordering_epoch) {
            tokio::select! {
                _ = connection.closed() => {
                    video_ordering.cancel_epoch(item.ordering_epoch);
                    return;
                },
                _ = video_ordering.wait(item.ordering_epoch) => {},
                newer = video.take_track(item.track_key) => {
                    if should_replace_pending_video(&item, &newer) {
                        recovery
                            .metrics
                            .video_sender_replacements
                            .fetch_add(1, Ordering::Relaxed);
                        if !newer.is_keyframe() {
                            recovery.enter(
                                newer.track_key,
                                newer.source_info,
                                newer.metadata.frame_id,
                                "a newer encoded delta replaced a frame waiting for display ordering",
                            );
                        }
                        item = newer;
                    } else {
                        recovery
                            .metrics
                            .video_sender_replacements
                            .fetch_add(1, Ordering::Relaxed);
                        recovery.enter(
                            newer.track_key,
                            newer.source_info,
                            newer.metadata.frame_id,
                            "an encoded frame was discarded while waiting for display ordering",
                        );
                    }
                },
            }
        }
        if !item.is_keyframe() && recovery.suppress_delta(item.track_key, item.metadata.frame_id) {
            continue;
        }
        let reference_epoch =
            apply_video_reference_epoch(&mut item, &mut reference_epochs, keyframe_barrier);
        if item.is_keyframe() {
            if let Some(reliable_sender) = reliable_sender.as_mut() {
                let timestamp = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
                if let Err(error) = reliable_sender
                    .send(MessageType::ReliableVideoFrame, 0, timestamp, &item.payload)
                    .await
                {
                    report_terminal_error(&inbound, &connection, error.to_string()).await;
                    return;
                }
                recovery
                    .metrics
                    .reliable_keyframes_sent
                    .fetch_add(1, Ordering::Relaxed);
                recovery
                    .metrics
                    .reliable_keyframe_last_bytes
                    .store(item.payload.len() as u64, Ordering::Relaxed);
                if let (Some(source), Some(barrier_epoch)) = (item.source_info, reference_epoch) {
                    *recovery
                        .metrics
                        .reliable_keyframe_last_state
                        .lock()
                        .unwrap() = Some(ReliableKeyframeState {
                        display: source.key.display,
                        stream_id: source.key.stream_id,
                        barrier_epoch,
                        sent_at: Instant::now(),
                    });
                }
                let path = connection.stats().path;
                log::debug!(
                    "QUIC reliable keyframe sent: frame_id={}, bytes={}, barrier_epoch={:?}, rtt_us={}, cwnd={}, lost_packets={}, lost_bytes={}, sent_packets={}",
                    item.metadata.frame_id,
                    item.payload.len(),
                    reference_epoch,
                    path.rtt.as_micros(),
                    path.cwnd,
                    path.lost_packets,
                    path.lost_bytes,
                    path.sent_packets,
                );
                recovery.keyframe_sent(item.track_key, item.metadata.frame_id);
                continue;
            }
        }
        let mut wire_metadata = item.metadata;
        wire_metadata.frame_id = wire_frame_id(&item, &mut next_wire_frame_id);
        match sender.send_video_frame(wire_metadata, &item.payload) {
            Ok(VideoDatagramSendOutcome::Sent { .. }) => {}
            Ok(VideoDatagramSendOutcome::RejectedNoSpace {
                failure,
                datagram_bytes,
                available_bytes,
                queued_bytes,
                video_queue_budget,
                interactive_reserve_bytes,
                queue_delay_us,
                datagram_bytes_p95,
                datagram_bytes_p99,
                required_bytes_p95,
                required_bytes_p99,
            }) => {
                if closing.load(Ordering::Acquire) || connection.close_reason().is_some() {
                    video_ordering.cancel_epoch(item.ordering_epoch);
                    recovery
                        .metrics
                        .video_datagram_frames_rejected_teardown
                        .fetch_add(1, Ordering::Relaxed);
                    log::debug!(
                        "QUIC video frame rejected during teardown: frame_id={}, bytes={}, reason={}",
                        item.metadata.frame_id,
                        item.payload.len(),
                        failure.as_str(),
                    );
                    return;
                }
                log::warn!(
                    "QUIC video frame rejected before DATAGRAM enqueue: frame_id={}, bytes={}, reason={}, datagram_bytes={}, available_bytes={}, queued_bytes={}, queue_budget_bytes={}, interactive_reserve_bytes={}, queue_delay_us={}, datagram_p95_p99={}/{}, required_p95_p99={}/{}",
                    item.metadata.frame_id,
                    item.payload.len(),
                    failure.as_str(),
                    datagram_bytes,
                    available_bytes,
                    queued_bytes,
                    video_queue_budget,
                    interactive_reserve_bytes,
                    queue_delay_us,
                    datagram_bytes_p95,
                    datagram_bytes_p99,
                    required_bytes_p95,
                    required_bytes_p99,
                );
                recovery.enter(
                    item.track_key,
                    item.source_info,
                    item.metadata.frame_id,
                    "the complete encoded frame did not fit the QUIC DATAGRAM send budget",
                );
                continue;
            }
            Err(error) => {
                report_terminal_error(&inbound, &connection, error.to_string()).await;
                return;
            }
        }
        if item.is_keyframe() {
            recovery.keyframe_sent(item.track_key, item.metadata.frame_id);
        }
    }
}

async fn run_mouse_writer(
    mut sender: QuicDatagramSender,
    mouse: Arc<LatestSlot<MouseOutbound>>,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
) {
    loop {
        let item = mouse.take().await;
        if let Err(error) = sender
            .send_application_mouse_movement(
                item.mode,
                item.x,
                item.y,
                0,
                item.button_state_mask,
                &item.payload,
            )
            .map(|_| ())
        {
            report_terminal_error(&inbound, &connection, error.to_string()).await;
            return;
        }
    }
}

async fn run_audio_writer(
    mut sender: QuicDatagramSender,
    mut audio: mpsc::Receiver<AudioOutbound>,
    inbound: mpsc::Sender<Inbound>,
    connection: Connection,
) {
    let started = Instant::now();
    while let Some(mut item) = audio.recv().await {
        item.capture_timestamp_us = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        if let Err(error) = sender
            .send_audio_packet(
                item.capture_timestamp_us,
                AudioCodec::Opus,
                item.channels,
                item.sample_rate_hz,
                &item.payload,
            )
            .map(|_| ())
        {
            report_terminal_error(&inbound, &connection, error.to_string()).await;
            return;
        }
    }
}

/// Hands every audio packet that is due to the session, with the format message before the
/// first one of a new format. `false` when the session is gone.
async fn deliver_ready_audio(
    receiver: &mut QuicDatagramReceiver,
    inbound: &mpsc::Sender<Inbound>,
    received_audio_format: &mut Option<(u32, u8)>,
) -> bool {
    while let Some(item) = receiver.pop_audio(Instant::now()) {
        match item {
            AudioPlayoutItem::Packet(packet) => {
                let format = (packet.metadata.sample_rate_hz, packet.metadata.channels);
                if *received_audio_format != Some(format) {
                    let format_message = audio_format_message(format.0, format.1);
                    if inbound
                        .send(Inbound::message(BytesMut::from(format_message.as_slice())))
                        .await
                        .is_err()
                    {
                        return false;
                    }
                    *received_audio_format = Some(format);
                }
                if validate_datagram_application_message(
                    ApplicationClassTag::Audio,
                    &packet.payload,
                )
                .is_ok()
                    && inbound
                        .send(Inbound::message(BytesMut::from(packet.payload.as_slice())))
                        .await
                        .is_err()
                {
                    return false;
                }
            }
            AudioPlayoutItem::PacketLoss { sequence_number } => {
                log::debug!("QUIC audio packet loss: sequence={sequence_number}");
            }
        }
    }
    true
}

async fn run_datagram_reader(
    mut receiver: QuicDatagramReceiver,
    inbound: mpsc::Sender<Inbound>,
    control: mpsc::Sender<ReliableOutbound>,
    connection: Connection,
    scoped_reference_refresh: bool,
    keyframe_barrier: bool,
    metrics: Arc<QuicApplicationMetrics>,
) {
    let mut received_audio_format = None;
    let mut video_expiry = tokio::time::interval(VIDEO_RECOVERY_POLL_INTERVAL);
    video_expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    video_expiry.tick().await;
    loop {
        let event = tokio::select! {
            result = receiver.receive() => {
                match result {
                    Ok(event) => Some(event),
                    Err(error) => {
                        report_terminal_error(&inbound, &connection, error.to_string()).await;
                        return;
                    }
                }
            }
            _ = video_expiry.tick() => {
                // The last packets of a burst wait for the playout delay; nothing arrives to
                // ask for them again.
                if !deliver_ready_audio(&mut receiver, &inbound, &mut received_audio_format).await
                {
                    return;
                }
                let outcome = receiver.expire_video(Instant::now());
                if (keyframe_barrier
                    || outcome.dropped_frames > 0
                    || outcome.request_keyframe)
                    && !handle_video_outcome(
                        outcome,
                        receiver.video_stats(),
                        &inbound,
                        &control,
                        scoped_reference_refresh,
                        keyframe_barrier,
                        &metrics,
                        &metrics.video_receive_recovery,
                        Instant::now(),
                        video_epoch_reorder_window(connection.stats().path.rtt),
                    )
                {
                    return;
                }
                None
            }
        };
        let Some(event) = event else {
            continue;
        };
        match event {
            DatagramReceiveEvent::Video(outcome) => {
                // A video datagram arrived; the periodic expiry above is not video.
                metrics.note_video_activity();
                if !handle_video_outcome(
                    outcome,
                    receiver.video_stats(),
                    &inbound,
                    &control,
                    scoped_reference_refresh,
                    keyframe_barrier,
                    &metrics,
                    &metrics.video_receive_recovery,
                    Instant::now(),
                    video_epoch_reorder_window(connection.stats().path.rtt),
                ) {
                    return;
                }
            }
            DatagramReceiveEvent::AudioAccepted => {
                if !deliver_ready_audio(&mut receiver, &inbound, &mut received_audio_format).await {
                    return;
                }
            }
            DatagramReceiveEvent::ApplicationMouse(Some((_movement, payload))) => {
                if validate_datagram_application_message(ApplicationClassTag::Mouse, &payload)
                    .is_ok()
                {
                    let _ = inbound.try_send(Inbound::message(BytesMut::from(payload.as_slice())));
                }
            }
            DatagramReceiveEvent::ApplicationMouse(None) | DatagramReceiveEvent::Mouse(_) => {}
        }
    }
}

fn record_video_holdback_metrics(outcome: &VideoHoldbackOutcome, metrics: &QuicApplicationMetrics) {
    metrics.video_keyframe_barrier_held.fetch_add(
        u64::try_from(outcome.held_frames).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics.video_keyframe_barrier_released.fetch_add(
        u64::try_from(outcome.released_frames).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics.video_keyframe_barrier_timeouts.fetch_add(
        u64::try_from(outcome.timed_out_frames).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics.video_keyframe_barrier_overflows.fetch_add(
        u64::try_from(outcome.overflowed_frames).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics.video_keyframe_barrier_gap_events.fetch_add(
        u64::try_from(outcome.gap_events).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    metrics
        .video_keyframe_barrier_gap_skipped_frames
        .fetch_add(outcome.gap_skipped_frames, Ordering::Relaxed);
    if outcome.gap_skipped_frames > 0 {
        log::warn!(
            "QUIC video reorder window elapsed: gap_events={}, skipped_source_frames={}; continuing deltas while requesting a keyframe",
            outcome.gap_events,
            outcome.gap_skipped_frames,
        );
    }
    if outcome.timed_out_frames > 0 {
        log::warn!(
            "QUIC video keyframe barrier timed out: dropped_held_frames={}",
            outcome.timed_out_frames
        );
    }
    if outcome.overflowed_frames > 0 {
        log::warn!(
            "QUIC video keyframe barrier overflowed: dropped_held_frames={}",
            outcome.overflowed_frames
        );
    }
}

fn deliver_video_payload(
    info: VideoSourceInfo,
    payload: Bytes,
    inbound: &mpsc::Sender<Inbound>,
    metrics: &QuicApplicationMetrics,
    recovery: &Mutex<VideoReceiveRecovery>,
    strict_gap_recovery: bool,
) -> VideoPayloadDelivery {
    let strict_gap_recovery = strict_gap_recovery || info.codec.is_reference_sensitive();
    let decision = {
        let mut recovery = recovery.lock().unwrap();
        recovery.observe(info, strict_gap_recovery)
    };
    match decision {
        VideoReceiveDecision::Accept | VideoReceiveDecision::AcceptAfterGap => {
            let accepted_after_gap = decision == VideoReceiveDecision::AcceptAfterGap;
            if accepted_after_gap {
                log::warn!(
                    "QUIC video source gap: display={}, stream={}, frame={}; continuing deltas while requesting a keyframe",
                    info.key.display,
                    info.key.stream_id,
                    info.frame_id,
                );
                metrics
                    .video_source_frame_gaps
                    .fetch_add(1, Ordering::Relaxed);
            }
            match inbound.try_send(Inbound::message(BytesMut::from(payload.as_ref()))) {
                Ok(()) => {
                    let needs_keyframe = accepted_after_gap
                        || (info.keyframe
                            && recovery.lock().unwrap().stream_awaiting_keyframe(info.key));
                    VideoPayloadDelivery {
                        alive: true,
                        needs_keyframe,
                        strict_recovery: false,
                    }
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    recovery
                        .lock()
                        .unwrap()
                        .mark_stream_reference_loss(info.key);
                    metrics
                        .video_recovery_suppressed_frames
                        .fetch_add(1, Ordering::Relaxed);
                    VideoPayloadDelivery {
                        alive: true,
                        needs_keyframe: true,
                        strict_recovery: true,
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => VideoPayloadDelivery {
                    alive: false,
                    needs_keyframe: false,
                    strict_recovery: false,
                },
            }
        }
        VideoReceiveDecision::Suppress => {
            metrics
                .video_recovery_suppressed_frames
                .fetch_add(1, Ordering::Relaxed);
            VideoPayloadDelivery {
                alive: true,
                needs_keyframe: true,
                strict_recovery: strict_gap_recovery,
            }
        }
        VideoReceiveDecision::SuppressAfterGap => {
            log::warn!(
                "QUIC video source gap: display={}, stream={}, frame={}; suppressing deltas until keyframe",
                info.key.display,
                info.key.stream_id,
                info.frame_id,
            );
            metrics
                .video_source_frame_gaps
                .fetch_add(1, Ordering::Relaxed);
            metrics
                .video_recovery_suppressed_frames
                .fetch_add(1, Ordering::Relaxed);
            VideoPayloadDelivery {
                alive: true,
                needs_keyframe: true,
                strict_recovery: true,
            }
        }
    }
}

fn request_video_keyframe(
    control: &mpsc::Sender<ReliableOutbound>,
    scoped_reference_refresh: bool,
    metrics: &QuicApplicationMetrics,
    recovery: &Mutex<VideoReceiveRecovery>,
    now: Instant,
    dropped_frames: u64,
    strict_recovery: bool,
) -> bool {
    let request = recovery
        .lock()
        .unwrap()
        .next_keyframe_request_with_recovery(
            now,
            scoped_reference_refresh,
            dropped_frames,
            strict_recovery,
        );
    let Some(request) = request else {
        return true;
    };
    let (payload, scoped, request_is_strict) = match request {
        VideoKeyframeRequest::Legacy => (refresh_video_message(), false, false),
        VideoKeyframeRequest::Scoped(refresh) => {
            let request_is_strict = refresh.strict_recovery;
            (
                video_reference_refresh_message(refresh),
                true,
                request_is_strict,
            )
        }
    };
    match control.try_send(ReliableOutbound {
        message_type: MessageType::ApplicationControl,
        payload: Bytes::from(payload),
        completion: None,
    }) {
        Ok(()) => {
            metrics
                .video_keyframe_requests
                .fetch_add(1, Ordering::Relaxed);
            log::debug!(
                "QUIC video recovery requested a fresh keyframe: scoped={}, strict={}",
                scoped,
                request_is_strict,
            );
            true
        }
        Err(mpsc::error::TrySendError::Full(_)) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

fn handle_video_outcome(
    outcome: super::video_datagram::VideoReassemblyOutcome,
    video_stats: &super::video_datagram::VideoReassemblyStats,
    inbound: &mpsc::Sender<Inbound>,
    control: &mpsc::Sender<ReliableOutbound>,
    scoped_reference_refresh: bool,
    keyframe_barrier: bool,
    metrics: &QuicApplicationMetrics,
    recovery: &Mutex<VideoReceiveRecovery>,
    now: Instant,
    reorder_window: Duration,
) -> bool {
    metrics.video_reassembly_drops.store(
        video_stats
            .expired_frames
            .saturating_add(video_stats.evicted_frames)
            .saturating_add(video_stats.obsolete_frames)
            .saturating_add(video_stats.pre_keyframe_frames),
        Ordering::Relaxed,
    );
    metrics
        .video_reassembly_expired
        .store(video_stats.expired_frames, Ordering::Relaxed);
    metrics
        .video_reassembly_evicted
        .store(video_stats.evicted_frames, Ordering::Relaxed);
    metrics
        .video_reassembly_obsolete
        .store(video_stats.obsolete_frames, Ordering::Relaxed);
    metrics
        .video_reassembly_pre_keyframe
        .store(video_stats.pre_keyframe_frames, Ordering::Relaxed);
    metrics
        .video_reassembly_expired_keyframes
        .store(video_stats.expired_keyframes, Ordering::Relaxed);
    metrics
        .video_reassembly_missing_fragments
        .store(video_stats.missing_fragments, Ordering::Relaxed);
    metrics
        .video_reassembly_last_us
        .store(video_stats.last_frame_assembly_us, Ordering::Relaxed);
    metrics
        .video_reassembly_max_us
        .store(video_stats.max_frame_assembly_us, Ordering::Relaxed);
    metrics
        .video_reassembly_max_gap_us
        .store(video_stats.max_fragment_gap_us, Ordering::Relaxed);
    metrics
        .video_reassembly_last_frame_bytes
        .store(video_stats.last_frame_bytes, Ordering::Relaxed);
    metrics
        .video_reassembly_last_frame_fragments
        .store(video_stats.last_frame_fragments, Ordering::Relaxed);
    let _delivery_guard = metrics.video_delivery_lock.lock().unwrap();
    // With the keyframe barrier a delta carries the id of the keyframe it follows where a
    // frame without the barrier, and a keyframe, carries its timestamp.
    let stale_reassembly_loss = keyframe_barrier
        && outcome.dropped_frames > 0
        && !outcome.dropped_keyframe
        && !recovery
            .lock()
            .unwrap()
            .unattributed_loss_is_current(outcome.dropped_newest_timestamp_us);
    let reassembly_loss = outcome.dropped_frames > 0 && !stale_reassembly_loss;
    let strict_reassembly_loss = reassembly_loss
        && recovery
            .lock()
            .unwrap()
            .latest_source()
            .is_some_and(|source| source.codec.is_reference_sensitive());
    // No keyframe is asked for a frame that was lost before the current one.
    let mut needs_keyframe =
        !stale_reassembly_loss && (outcome.request_keyframe || reassembly_loss);
    if reassembly_loss && (!keyframe_barrier || strict_reassembly_loss) {
        recovery.lock().unwrap().note_unattributed_loss();
    }
    let holdback_outcome = if keyframe_barrier {
        if let Some(frame) = outcome.frame {
            match video_source_info(&frame.payload) {
                Ok(info) => {
                    recovery.lock().unwrap().note_source_context(info);
                    metrics.video_epoch_holdback.lock().unwrap().admit_delta(
                        info,
                        frame.metadata.presentation_timestamp_us,
                        Bytes::from(frame.payload),
                        now,
                        reorder_window,
                    )
                }
                Err(error) => {
                    log::warn!("Invalid QUIC video application payload was discarded: {error}");
                    VideoHoldbackOutcome::default()
                }
            }
        } else {
            metrics
                .video_epoch_holdback
                .lock()
                .unwrap()
                .expire(now, reorder_window)
        }
    } else {
        let mut legacy = VideoHoldbackOutcome::default();
        if let Some(frame) = outcome.frame {
            match video_source_info(&frame.payload) {
                Ok(info) => legacy.ready.push((info, Bytes::from(frame.payload))),
                Err(error) => {
                    log::warn!("Invalid QUIC video application payload was discarded: {error}");
                }
            }
        }
        legacy
    };
    record_video_holdback_metrics(&holdback_outcome, metrics);
    let mut strict_recovery_required =
        strict_reassembly_loss || holdback_outcome.strict_recovery_required;
    if holdback_outcome.strict_recovery_required {
        recovery.lock().unwrap().mark_reference_loss();
    }
    if holdback_outcome.recovery_required {
        needs_keyframe = true;
    }
    for (info, payload) in holdback_outcome.ready {
        let delivery =
            deliver_video_payload(info, payload, inbound, metrics, recovery, !keyframe_barrier);
        if !delivery.alive {
            return false;
        }
        needs_keyframe |= delivery.needs_keyframe;
        strict_recovery_required |= delivery.strict_recovery;
    }
    !needs_keyframe
        || request_video_keyframe(
            control,
            scoped_reference_refresh,
            metrics,
            recovery,
            now,
            u64::from(outcome.dropped_frames),
            strict_recovery_required,
        )
}

async fn report_terminal_error(
    inbound: &mpsc::Sender<Inbound>,
    connection: &Connection,
    error: String,
) {
    log::warn!("QUIC application transport failed: {error}");
    connection.close(1u32.into(), b"application transport failed");
    let _ = inbound
        .send(Inbound::error(Error::new(ErrorKind::BrokenPipe, error)))
        .await;
}

fn reliable_sender(
    stream: &QuicApplicationStream,
    class: ApplicationClass,
) -> (&mpsc::Sender<ReliableOutbound>, MessageType) {
    match class {
        ApplicationClass::Input => (&stream.input, MessageType::ReliableInput),
        ApplicationClass::Clipboard => (&stream.clipboard, MessageType::Clipboard),
        ApplicationClass::File => (&stream.file, MessageType::FileChunk),
        ApplicationClass::Diagnostics => (&stream.diagnostics, MessageType::Diagnostics),
        _ => (&stream.control, MessageType::ApplicationControl),
    }
}

fn map_try_send_error(error: mpsc::error::TrySendError<ReliableOutbound>) -> anyhow::Error {
    let kind = match error {
        mpsc::error::TrySendError::Full(_) => ErrorKind::WouldBlock,
        mpsc::error::TrySendError::Closed(_) => ErrorKind::BrokenPipe,
    };
    Error::new(kind, "QUIC reliable application queue is unavailable").into()
}

fn validate_reliable_application_message(
    expected: ReliableChannelKind,
    message_type: MessageType,
    payload: &[u8],
) -> Result<(), QuicTransportError> {
    if expected == ReliableChannelKind::Control {
        match message_type {
            MessageType::ApplicationRaw => return Ok(()),
            MessageType::VideoOrdering => {
                let _ = read_ordering_epoch(payload)?;
                let message = Message::parse_from_bytes(&payload[8..])
                    .map_err(|error| QuicTransportError::ProtocolState(error.to_string()))?;
                if is_video_ordering_message(&message) {
                    return Ok(());
                }
                return Err(QuicTransportError::ProtocolState(
                    "QUIC video ordering message does not contain SwitchDisplay".to_owned(),
                ));
            }
            MessageType::VideoOrderingAck => {
                let _ = read_ordering_epoch(payload)?;
                return Ok(());
            }
            _ => {}
        }
    }
    let message = Message::parse_from_bytes(payload)
        .map_err(|error| QuicTransportError::ProtocolState(error.to_string()))?;
    let class = classify_message(&message)?;
    let valid = match expected {
        ReliableChannelKind::Control => message_type == MessageType::ApplicationControl,
        ReliableChannelKind::Input => {
            message_type == MessageType::ReliableInput && class == ApplicationClass::Input
        }
        ReliableChannelKind::Clipboard => {
            message_type == MessageType::Clipboard && class == ApplicationClass::Clipboard
        }
        ReliableChannelKind::FileTransfer => {
            message_type == MessageType::FileChunk && class == ApplicationClass::File
        }
        ReliableChannelKind::Diagnostics => {
            message_type == MessageType::Diagnostics && class == ApplicationClass::Diagnostics
        }
        ReliableChannelKind::Video => {
            message_type == MessageType::ReliableVideoFrame
                && matches!(class, ApplicationClass::Video(metadata) if metadata.flags & FLAG_KEYFRAME != 0)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(QuicTransportError::ProtocolState(format!(
            "protobuf message is invalid on {expected:?}"
        )))
    }
}

fn read_ordering_epoch(payload: &[u8]) -> Result<u64, QuicTransportError> {
    let encoded: [u8; 8] = payload
        .get(..8)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| {
            QuicTransportError::ProtocolState("QUIC video ordering epoch is truncated".to_owned())
        })?;
    let epoch = u64::from_be_bytes(encoded);
    if epoch == 0 {
        return Err(QuicTransportError::ProtocolState(
            "QUIC video ordering epoch must not be zero".to_owned(),
        ));
    }
    Ok(epoch)
}

#[derive(Clone, Copy)]
enum ApplicationClassTag {
    Audio,
    Mouse,
}

fn validate_datagram_application_message(
    expected: ApplicationClassTag,
    payload: &[u8],
) -> Result<(), QuicTransportError> {
    let message = Message::parse_from_bytes(payload)
        .map_err(|error| QuicTransportError::ProtocolState(error.to_string()))?;
    let class = classify_message(&message)?;
    let valid = matches!(
        (expected, class),
        (ApplicationClassTag::Audio, ApplicationClass::Audio)
            | (ApplicationClassTag::Mouse, ApplicationClass::Mouse { .. })
    );
    if valid {
        Ok(())
    } else {
        Err(QuicTransportError::ProtocolState(
            "protobuf message is invalid on QUIC DATAGRAM".to_owned(),
        ))
    }
}

fn classify_message(message: &Message) -> Result<ApplicationClass, QuicTransportError> {
    let class = match message.union.as_ref() {
        Some(message::Union::VideoFrame(frame)) => ApplicationClass::Video(video_metadata(frame)?),
        Some(message::Union::AudioFrame(_)) => ApplicationClass::Audio,
        Some(message::Union::MouseEvent(event)) => match event.mask & 0x7 {
            0 => ApplicationClass::Mouse {
                mode: MouseMovementMode::Absolute,
                x: event.x,
                y: event.y,
                button_state_mask: ((event.mask >> 3) as u16) & 0x1f,
            },
            5 => ApplicationClass::Mouse {
                mode: MouseMovementMode::Relative,
                x: event.x,
                y: event.y,
                button_state_mask: ((event.mask >> 3) as u16) & 0x1f,
            },
            _ => ApplicationClass::Input,
        },
        Some(message::Union::KeyEvent(_))
        | Some(message::Union::KeyboardInput(_))
        | Some(message::Union::PointerDeviceEvent(_)) => ApplicationClass::Input,
        Some(message::Union::Clipboard(_))
        | Some(message::Union::MultiClipboards(_))
        | Some(message::Union::Cliprdr(_)) => ApplicationClass::Clipboard,
        Some(message::Union::FileAction(_)) | Some(message::Union::FileResponse(_)) => {
            ApplicationClass::File
        }
        Some(message::Union::TestDelay(_)) => ApplicationClass::Diagnostics,
        Some(message::Union::Misc(value))
            if matches!(value.union, Some(misc::Union::VideoFeedback(_))) =>
        {
            ApplicationClass::Diagnostics
        }
        _ => ApplicationClass::Control,
    };
    Ok(class)
}

fn is_video_ordering_message(message: &Message) -> bool {
    // This barrier orders media in the SAME sending direction. CaptureDisplays
    // is an opposite-direction subscription request, applied by the host before
    // admitting its new capture set; it is not a video acknowledgement. Keep it
    // ordinary control for compatibility with peers accepting SwitchDisplay only.
    matches!(
        message.union.as_ref(),
        Some(message::Union::Misc(Misc {
            union: Some(misc::Union::SwitchDisplay(_)),
            ..
        }))
    )
}

fn video_metadata(frame: &VideoFrame) -> Result<VideoFrameMetadata, QuicTransportError> {
    let (codec, keyframe) = match frame.union.as_ref() {
        Some(video_frame::Union::Vp9s(frames)) => (VideoCodec::Vp9, has_keyframe(frames)),
        Some(video_frame::Union::H264s(frames)) => (VideoCodec::H264, has_keyframe(frames)),
        Some(video_frame::Union::H265s(frames)) => (VideoCodec::H265, has_keyframe(frames)),
        Some(video_frame::Union::Vp8s(frames)) => (VideoCodec::Vp8, has_keyframe(frames)),
        Some(video_frame::Union::Av1s(frames)) => (VideoCodec::Av1, has_keyframe(frames)),
        Some(video_frame::Union::Rgb(_)) | Some(video_frame::Union::Yuv(_)) => {
            (VideoCodec::Raw, true)
        }
        None => {
            return Err(QuicTransportError::ProtocolState(
                "video protobuf has no codec payload".to_owned(),
            ))
        }
    };
    Ok(VideoFrameMetadata {
        frame_id: frame.frame_id,
        codec,
        flags: if keyframe { FLAG_KEYFRAME } else { 0 },
        presentation_timestamp_us: frame.capture_time_ms.saturating_mul(1_000),
    })
}

fn video_source_info(payload: &[u8]) -> Result<VideoSourceInfo, QuicTransportError> {
    let message = Message::parse_from_bytes(payload)
        .map_err(|error| QuicTransportError::ProtocolState(error.to_string()))?;
    let Some(message::Union::VideoFrame(frame)) = message.union.as_ref() else {
        return Err(QuicTransportError::ProtocolState(
            "QUIC video payload does not contain a video frame".to_owned(),
        ));
    };
    let metadata = video_metadata(frame)?;
    Ok(VideoSourceInfo {
        key: VideoStreamKey {
            display: frame.display,
            stream_id: frame.stream_id,
        },
        frame_id: frame.frame_id,
        keyframe: metadata.flags & FLAG_KEYFRAME != 0,
        codec: metadata.codec,
    })
}

fn has_keyframe(frames: &crate::message_proto::EncodedVideoFrames) -> bool {
    frames.frames.iter().any(|frame| frame.key)
}

fn audio_format(message: &Message) -> Option<&AudioFormat> {
    let message::Union::Misc(value) = message.union.as_ref()? else {
        return None;
    };
    let misc::Union::AudioFormat(format) = value.union.as_ref()? else {
        return None;
    };
    Some(format)
}

fn pack_audio_format(format: &AudioFormat) -> u64 {
    if format.channels == 0 || format.channels > 8 || format.sample_rate < 8_000 {
        return 0;
    }
    (u64::from(format.channels) << 32) | u64::from(format.sample_rate)
}

fn unpack_audio_format(value: u64) -> Option<(u32, u8)> {
    if value == 0 {
        return None;
    }
    Some((value as u32, (value >> 32) as u8))
}

fn audio_format_message(sample_rate: u32, channels: u8) -> Vec<u8> {
    let mut misc = Misc::new();
    misc.set_audio_format(AudioFormat {
        sample_rate,
        channels: u32::from(channels),
        ..Default::default()
    });
    let mut message = Message::new();
    message.set_misc(misc);
    message.write_to_bytes().unwrap_or_default()
}

fn refresh_video_message() -> Vec<u8> {
    let mut misc = Misc::new();
    misc.set_refresh_video(true);
    let mut message = Message::new();
    message.set_misc(misc);
    message.write_to_bytes().unwrap_or_default()
}

fn video_reference_refresh(
    info: VideoSourceInfo,
    dropped_frames: u64,
    strict_recovery: bool,
) -> Option<VideoReferenceRefresh> {
    if info.key.display < 0 || info.key.stream_id == 0 || info.frame_id == 0 {
        return None;
    }
    Some(VideoReferenceRefresh {
        display: info.key.display,
        stream_id: info.key.stream_id,
        received_frame_id: info.frame_id,
        dropped_frames,
        strict_recovery,
        ..Default::default()
    })
}

fn video_reference_refresh_message(refresh: VideoReferenceRefresh) -> Vec<u8> {
    let mut misc = Misc::new();
    misc.set_video_reference_refresh(refresh);
    let mut message = Message::new();
    message.set_misc(misc);
    message.write_to_bytes().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        message_proto::{
            AudioFrame, Clipboard, EncodedVideoFrame, EncodedVideoFrames, KeyEvent, KeyboardInput,
            MouseEvent, SwitchDisplay,
        },
        sodiumoxide::crypto::sign,
        transport::quic::{
            DeviceIdentity, QuicClientEndpoint, QuicServerEndpoint, QuicTransportOptions,
            TlsCredentials, PEER_SERVER_NAME,
        },
    };
    use quinn::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
    use std::net::{IpAddr, Ipv4Addr};

    struct TestCertificate {
        certificate: CertificateDer<'static>,
        private_key: Vec<u8>,
    }

    #[test]
    fn keyboard_v2_uses_the_reliable_input_class() {
        let mut message = Message::new();
        message.set_keyboard_input(KeyboardInput::new());
        assert_eq!(classify_message(&message).unwrap(), ApplicationClass::Input);
    }

    impl TestCertificate {
        fn credentials(&self) -> TlsCredentials {
            TlsCredentials::new(
                vec![self.certificate.clone()],
                PrivatePkcs8KeyDer::from(self.private_key.clone()).into(),
            )
            .unwrap()
        }
    }

    fn certificate() -> TestCertificate {
        let mut params = CertificateParams::new(vec![PEER_SERVER_NAME.to_owned()]).unwrap();
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key_pair = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        TestCertificate {
            certificate: certificate.der().clone(),
            private_key: key_pair.serialize_der(),
        }
    }

    fn device_identity() -> DeviceIdentity {
        crate::sodiumoxide::init().unwrap();
        let (public_key, secret_key) = sign::gen_keypair();
        DeviceIdentity::from_bytes(&secret_key.0, &public_key.0).unwrap()
    }

    #[test]
    fn protobuf_messages_are_classified_without_native_struct_deserialization() {
        let mut message = Message::new();
        message.set_mouse_event(MouseEvent {
            mask: 5,
            x: -3,
            y: 4,
            ..Default::default()
        });
        assert!(matches!(
            classify_message(&message).unwrap(),
            ApplicationClass::Mouse {
                mode: MouseMovementMode::Relative,
                ..
            }
        ));

        message.set_clipboard(Clipboard::new());
        assert_eq!(
            classify_message(&message).unwrap(),
            ApplicationClass::Clipboard
        );

        message.set_audio_frame(AudioFrame {
            data: Bytes::from_static(b"opus"),
            ..Default::default()
        });
        assert_eq!(classify_message(&message).unwrap(), ApplicationClass::Audio);
    }

    #[test]
    fn video_metadata_preserves_codec_keyframe_and_timestamp() {
        let mut message = Message::new();
        let mut video = VideoFrame {
            frame_id: 42,
            capture_time_ms: 17,
            ..Default::default()
        };
        video.set_h264s(EncodedVideoFrames {
            frames: vec![EncodedVideoFrame {
                data: Bytes::from_static(b"frame"),
                key: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        message.set_video_frame(video);
        assert_eq!(
            classify_message(&message).unwrap(),
            ApplicationClass::Video(VideoFrameMetadata {
                frame_id: 42,
                codec: VideoCodec::H264,
                flags: FLAG_KEYFRAME,
                presentation_timestamp_us: 17_000,
            })
        );
    }

    fn outbound_video(frame_id: u64, keyframe: bool, ordering_epoch: u64) -> VideoOutbound {
        outbound_video_for_track(7, frame_id, keyframe, ordering_epoch)
    }

    fn outbound_video_for_track(
        track_key: u64,
        frame_id: u64,
        keyframe: bool,
        ordering_epoch: u64,
    ) -> VideoOutbound {
        VideoOutbound {
            track_key: VideoOutboundTrackKey::Latest(track_key),
            metadata: VideoFrameMetadata {
                frame_id,
                codec: VideoCodec::H264,
                flags: if keyframe { FLAG_KEYFRAME } else { 0 },
                presentation_timestamp_us: frame_id * 1_000,
            },
            source_info: Some(VideoSourceInfo {
                key: VideoStreamKey {
                    display: 0,
                    stream_id: 7,
                },
                frame_id,
                keyframe,
                codec: VideoCodec::H264,
            }),
            payload: Bytes::from(vec![frame_id as u8]),
            ordering_epoch,
        }
    }

    #[test]
    fn v4_deltas_are_tagged_with_the_latest_source_keyframe() {
        let mut epochs = BTreeMap::new();
        let mut keyframe = outbound_video(10, true, 0);
        let mut delta = outbound_video(11, false, 0);

        assert_eq!(
            apply_video_reference_epoch(&mut keyframe, &mut epochs, true),
            Some(10)
        );
        assert_eq!(
            apply_video_reference_epoch(&mut delta, &mut epochs, true),
            Some(10)
        );
        assert_eq!(delta.metadata.presentation_timestamp_us, 10);

        let mut legacy = outbound_video(12, false, 0);
        assert_eq!(
            apply_video_reference_epoch(&mut legacy, &mut epochs, false),
            None
        );
        assert_eq!(legacy.metadata.presentation_timestamp_us, 12_000);
    }

    #[tokio::test]
    async fn latest_video_slot_preserves_pending_keyframe_from_same_epoch_delta() {
        let slot = TrackLatestSlot::new(2);
        let track = VideoOutboundTrackKey::Latest(7);
        assert!(slot.replace_when_with(
            track,
            outbound_video(1, true, 4),
            should_replace_pending_video,
            |_, _| {},
        ));
        assert!(!slot.replace_when_with(
            track,
            outbound_video(2, false, 4),
            should_replace_pending_video,
            |_, _| {},
        ));

        let pending = slot.take().await;
        assert_eq!(pending.metadata.frame_id, 1);
        assert!(pending.is_keyframe());
    }

    #[tokio::test]
    async fn latest_video_slot_isolates_tracks_and_rotates_service() {
        let slot = TrackLatestSlot::new(2);
        let track_a = VideoOutboundTrackKey::Latest(7);
        let track_b = VideoOutboundTrackKey::Latest(8);
        assert!(slot.replace_when_with(
            track_a,
            outbound_video_for_track(7, 1, false, 4),
            should_replace_pending_video,
            |_, _| {},
        ));
        assert!(slot.replace_when_with(
            track_b,
            outbound_video_for_track(8, 1, true, 4),
            should_replace_pending_video,
            |_, _| {},
        ));
        assert!(slot.replace_when_with(
            track_a,
            outbound_video_for_track(7, 2, false, 4),
            should_replace_pending_video,
            |_, _| {},
        ));

        let first = slot.take().await;
        assert_eq!(first.track_key, track_a);
        assert_eq!(first.metadata.frame_id, 2);

        assert!(slot.replace_when_with(
            track_a,
            outbound_video_for_track(7, 3, false, 4),
            should_replace_pending_video,
            |_, _| {},
        ));
        let second = slot.take().await;
        assert_eq!(second.track_key, track_b);
        assert!(second.is_keyframe());
    }

    fn sized_video(display: i32, stream: u64, size: usize) -> VideoOutbound {
        let mut value = outbound_video_for_track(stream, 1, true, 0);
        value.source_info.as_mut().unwrap().key = VideoStreamKey {
            display,
            stream_id: stream,
        };
        value.payload = Bytes::from(vec![1; size]);
        value
    }

    fn admit_video(slot: &TrackLatestSlot, value: VideoOutbound) -> bool {
        slot.replace_when_with(
            value.track_key,
            value,
            should_replace_pending_video,
            |_, _| {},
        )
    }

    #[tokio::test]
    async fn latest_video_sixteen_pending_tracks_overflow_and_readd() {
        let slot = TrackLatestSlot::new(MAX_PENDING_VIDEO_TRACKS);
        for display in 0..16 {
            assert!(admit_video(
                &slot,
                sized_video(display, display as u64 + 1, 10)
            ));
        }
        assert!(!admit_video(&slot, sized_video(16, 17, 10)));
        assert_eq!(slot.state.lock().unwrap().pending.len(), 16);
        assert_eq!(slot.take().await.source_info.unwrap().key.display, 0);
        assert!(admit_video(&slot, sized_video(16, 17, 10)));
        let mut seen = [false; 17];
        for _ in 0..16 {
            seen[slot.take().await.source_info.unwrap().key.display as usize] = true;
        }
        assert!(seen[1..].iter().all(|seen| *seen));
        assert_eq!(slot.state.lock().unwrap().bytes, 0);
        assert!(admit_video(&slot, sized_video(0, 1, 10)));
    }

    #[tokio::test]
    async fn latest_video_retires_old_streams_even_after_the_slot_is_drained() {
        let slot = TrackLatestSlot::new(2);
        assert!(admit_video(&slot, sized_video(0, 1, 10)));
        assert!(admit_video(&slot, sized_video(1, 2, 10)));
        assert!(admit_video(&slot, sized_video(0, 3, 20)));
        assert!(!admit_video(&slot, sized_video(0, 1, 10)));
        assert_eq!(slot.state.lock().unwrap().bytes, 30);
        assert_eq!(slot.take().await.source_info.unwrap().key.display, 1);
        assert_eq!(slot.take().await.source_info.unwrap().key.stream_id, 3);
        assert!(!admit_video(&slot, sized_video(0, 1, 10)));
        assert_eq!(slot.state.lock().unwrap().bytes, 0);
    }

    #[tokio::test]
    async fn latest_video_byte_fair_service_preserves_large_frame_progress() {
        let slot = TrackLatestSlot::new(2);
        assert!(admit_video(&slot, sized_video(0, 1, 1000)));
        assert!(admit_video(&slot, sized_video(1, 2, 100)));
        let mut small = 0;
        for _ in 0..12 {
            let item = slot.take().await;
            if item.source_info.unwrap().key.display == 0 {
                break;
            }
            small += 1;
            assert!(admit_video(&slot, sized_video(1, 2, 100)));
            // A replacement must keep the large frame's accrued waiting credit.
            assert!(admit_video(&slot, sized_video(0, 1, 1000)));
        }
        assert!(
            (9..=10).contains(&small),
            "small frames before large: {}",
            small
        );
        assert!(!slot
            .state
            .lock()
            .unwrap()
            .pending
            .contains_key(&VideoOutboundTrackKey::Latest(1)));
    }

    #[tokio::test]
    async fn latest_video_all_keyframe_byte_exhaustion_and_same_track_take() {
        let slot = TrackLatestSlot::new(16);
        assert!(!admit_video(
            &slot,
            sized_video(0, 1, MAX_VIDEO_FRAME_BYTES + 1)
        ));
        for display in 0..4 {
            assert!(admit_video(
                &slot,
                sized_video(display, display as u64 + 1, MAX_VIDEO_FRAME_BYTES)
            ));
        }
        assert!(!admit_video(&slot, sized_video(4, 5, 1)));
        assert_eq!(slot.state.lock().unwrap().bytes, MAX_PENDING_VIDEO_BYTES);
        let item = slot.take_track(VideoOutboundTrackKey::Latest(2)).await;
        assert_eq!(item.source_info.unwrap().key.display, 1);
        assert_eq!(
            slot.state.lock().unwrap().bytes,
            MAX_PENDING_VIDEO_BYTES - MAX_VIDEO_FRAME_BYTES
        );
        assert!(admit_video(&slot, sized_video(4, 5, 1)));
    }

    #[test]
    fn reference_epoch_state_retires_repeated_codec_incarnations() {
        let mut epochs = BTreeMap::new();
        for stream in 1..=100 {
            let mut item = sized_video(0, stream, 1);
            apply_video_reference_epoch(&mut item, &mut epochs, true);
        }
        assert_eq!(epochs.len(), 1);
        assert_eq!(epochs.first_key_value().unwrap().0.stream_id, 100);
    }

    #[test]
    fn capture_subscription_is_control_not_a_same_direction_video_barrier() {
        let mut message = Message::new();
        let mut misc = Misc::new();
        misc.set_capture_displays(Default::default());
        message.set_misc(misc);
        assert!(!is_video_ordering_message(&message));
        assert_eq!(
            classify_message(&message).unwrap(),
            ApplicationClass::Control
        );
        let mut misc = Misc::new();
        misc.set_switch_display(Default::default());
        message.set_misc(misc);
        assert!(is_video_ordering_message(&message));
    }

    #[test]
    fn pending_video_selection_keeps_latency_and_ordering_semantics() {
        assert!(should_replace_pending_video(
            &outbound_video(2, false, 4),
            &outbound_video(3, false, 4)
        ));
        assert!(should_replace_pending_video(
            &outbound_video(1, true, 4),
            &outbound_video(4, true, 4)
        ));
        assert!(should_replace_pending_video(
            &outbound_video(1, true, 4),
            &outbound_video(5, false, 5)
        ));
        assert!(!should_replace_pending_video(
            &outbound_video(5, false, 5),
            &outbound_video(1, true, 4)
        ));
    }

    fn source_video_for_display(
        display: i32,
        stream_id: u64,
        frame_id: u64,
        keyframe: bool,
    ) -> VideoSourceInfo {
        source_video_for_display_codec(display, stream_id, frame_id, keyframe, VideoCodec::H264)
    }

    fn source_video_for_display_codec(
        display: i32,
        stream_id: u64,
        frame_id: u64,
        keyframe: bool,
        codec: VideoCodec,
    ) -> VideoSourceInfo {
        VideoSourceInfo {
            key: VideoStreamKey { display, stream_id },
            frame_id,
            keyframe,
            codec,
        }
    }

    fn source_video(stream_id: u64, frame_id: u64, keyframe: bool) -> VideoSourceInfo {
        source_video_for_display(0, stream_id, frame_id, keyframe)
    }

    fn source_video_with_codec(
        stream_id: u64,
        frame_id: u64,
        keyframe: bool,
        codec: VideoCodec,
    ) -> VideoSourceInfo {
        source_video_for_display_codec(0, stream_id, frame_id, keyframe, codec)
    }

    #[test]
    fn receiver_suppresses_deltas_after_a_source_gap_until_keyframe() {
        let mut recovery = VideoReceiveRecovery::default();
        assert_eq!(
            recovery.observe(source_video(7, 1, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(source_video(7, 3, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        assert_eq!(
            recovery.observe(source_video(7, 4, false), true),
            VideoReceiveDecision::Suppress
        );
        assert_eq!(
            recovery.observe(source_video(7, 5, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(source_video(7, 6, false), true),
            VideoReceiveDecision::Accept
        );
    }

    #[test]
    fn receiver_continues_after_a_source_gap_with_reliable_keyframe_repair() {
        let mut recovery = VideoReceiveRecovery::default();
        assert_eq!(
            recovery.observe(source_video_with_codec(7, 1, true, VideoCodec::Vp9), false),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(source_video_with_codec(7, 3, false, VideoCodec::Vp9), false),
            VideoReceiveDecision::AcceptAfterGap
        );
        assert_eq!(
            recovery.observe(source_video_with_codec(7, 4, false, VideoCodec::Vp9), false),
            VideoReceiveDecision::Accept
        );
        assert!(!recovery
            .stream_awaiting_keyframe(source_video_with_codec(7, 4, false, VideoCodec::Vp9).key));
    }

    #[test]
    fn barrier_suppresses_reference_sensitive_deltas_after_source_gap() {
        for codec in [VideoCodec::H264, VideoCodec::H265, VideoCodec::Av1] {
            let (inbound, mut inbound_rx) = mpsc::channel(4);
            let metrics = QuicApplicationMetrics::default();
            let recovery = Mutex::new(VideoReceiveRecovery::default());

            let keyframe = deliver_video_payload(
                source_video_with_codec(7, 1, true, codec),
                Bytes::from_static(b"keyframe"),
                &inbound,
                &metrics,
                &recovery,
                false,
            );
            assert!(keyframe.alive);
            assert!(!keyframe.needs_keyframe);
            assert!(inbound_rx.try_recv().is_ok());

            let gap = deliver_video_payload(
                source_video_with_codec(7, 3, false, codec),
                Bytes::from_static(b"broken-delta"),
                &inbound,
                &metrics,
                &recovery,
                false,
            );
            assert_eq!(
                gap,
                VideoPayloadDelivery {
                    alive: true,
                    needs_keyframe: true,
                    strict_recovery: true,
                }
            );
            assert!(inbound_rx.try_recv().is_err());

            let recovered = deliver_video_payload(
                source_video_with_codec(7, 4, true, codec),
                Bytes::from_static(b"recovery-keyframe"),
                &inbound,
                &metrics,
                &recovery,
                false,
            );
            assert!(recovered.alive);
            assert!(!recovered.strict_recovery);
            assert!(inbound_rx.try_recv().is_ok());
        }
    }

    #[test]
    fn barrier_keeps_vp9_gap_delivery_lenient() {
        let (inbound, mut inbound_rx) = mpsc::channel(4);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let keyframe = deliver_video_payload(
            source_video_with_codec(7, 1, true, VideoCodec::Vp9),
            Bytes::from_static(b"keyframe"),
            &inbound,
            &metrics,
            &recovery,
            false,
        );
        assert!(keyframe.alive);
        assert!(inbound_rx.try_recv().is_ok());

        let gap = deliver_video_payload(
            source_video_with_codec(7, 3, false, VideoCodec::Vp9),
            Bytes::from_static(b"delta"),
            &inbound,
            &metrics,
            &recovery,
            false,
        );
        assert!(gap.alive);
        assert!(gap.needs_keyframe);
        assert!(!gap.strict_recovery);
        assert!(inbound_rx.try_recv().is_ok());
    }

    #[test]
    fn reference_sensitive_gap_serializes_strict_scoped_refresh() {
        let (inbound, mut inbound_rx) = mpsc::channel(4);
        let (control, mut control_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        assert!(
            deliver_video_payload(
                source_video_with_codec(7, 1, true, VideoCodec::H264),
                Bytes::from_static(b"keyframe"),
                &inbound,
                &metrics,
                &recovery,
                false,
            )
            .alive
        );
        assert!(inbound_rx.try_recv().is_ok());
        let gap = deliver_video_payload(
            source_video_with_codec(7, 3, false, VideoCodec::H264),
            Bytes::from_static(b"broken-delta"),
            &inbound,
            &metrics,
            &recovery,
            false,
        );
        assert!(gap.strict_recovery);
        assert!(request_video_keyframe(
            &control,
            true,
            &metrics,
            &recovery,
            Instant::now(),
            1,
            gap.strict_recovery,
        ));

        let outbound = control_rx.try_recv().unwrap();
        let message = Message::parse_from_bytes(&outbound.payload).unwrap();
        let Some(message::Union::Misc(misc)) = message.union else {
            panic!("expected misc message");
        };
        let Some(misc::Union::VideoReferenceRefresh(refresh)) = misc.union else {
            panic!("expected scoped video reference refresh");
        };
        assert_eq!(refresh.stream_id, 7);
        assert_eq!(refresh.received_frame_id, 3);
        assert!(refresh.strict_recovery);
    }

    #[test]
    fn full_decode_queue_marks_reference_recovery_strict() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        inbound
            .try_send(Inbound::message(BytesMut::from(&b"occupied"[..])))
            .unwrap();

        let delivery = deliver_video_payload(
            source_video_with_codec(7, 1, true, VideoCodec::H264),
            Bytes::from_static(b"keyframe"),
            &inbound,
            &metrics,
            &recovery,
            false,
        );
        assert_eq!(
            delivery,
            VideoPayloadDelivery {
                alive: true,
                needs_keyframe: true,
                strict_recovery: true,
            }
        );
    }

    #[test]
    fn full_decode_queue_marks_only_the_affected_video_stream() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let track_a = source_video_for_display(0, 7, 1, true);
        let track_b = source_video_for_display(1, 8, 1, true);
        {
            let mut recovery = recovery.lock().unwrap();
            assert_eq!(
                recovery.observe(track_a, true),
                VideoReceiveDecision::Accept
            );
            assert_eq!(
                recovery.observe(track_b, true),
                VideoReceiveDecision::Accept
            );
        }
        inbound
            .try_send(Inbound::message(BytesMut::from(&b"occupied"[..])))
            .unwrap();

        let delivery = deliver_video_payload(
            source_video_for_display(1, 8, 2, true),
            Bytes::from_static(b"track-b-keyframe"),
            &inbound,
            &metrics,
            &recovery,
            false,
        );
        assert!(delivery.strict_recovery);
        let recovery = recovery.lock().unwrap();
        assert!(!recovery.stream_awaiting_keyframe(track_a.key));
        assert!(recovery.stream_awaiting_keyframe(track_b.key));
    }

    #[test]
    fn receiver_recovery_isolated_per_video_stream() {
        let mut recovery = VideoReceiveRecovery::default();
        assert_eq!(
            recovery.observe(source_video(1, 1, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(source_video_for_display(1, 2, 1, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(source_video(1, 3, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        assert_eq!(
            recovery.observe(source_video_for_display(1, 2, 2, false), true),
            VideoReceiveDecision::Accept
        );
    }

    #[test]
    fn receiver_scoped_request_cycles_are_isolated_per_video_stream() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        let track_a = source_video_for_display(0, 7, 1, true);
        let track_b = source_video_for_display(1, 8, 1, true);
        assert_eq!(
            recovery.observe(track_a, true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.observe(track_b, true),
            VideoReceiveDecision::Accept
        );

        assert_eq!(
            recovery.observe(source_video_for_display(0, 7, 3, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        let Some(VideoKeyframeRequest::Scoped(request_a)) =
            recovery.next_keyframe_request(now, true, 1)
        else {
            panic!("expected scoped request for track A");
        };
        assert_eq!((request_a.display, request_a.stream_id), (0, 7));

        assert_eq!(
            recovery.observe(source_video_for_display(1, 8, 3, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        let Some(VideoKeyframeRequest::Scoped(request_b)) =
            recovery.next_keyframe_request(now, true, 1)
        else {
            panic!("expected independent scoped request for track B");
        };
        assert_eq!((request_b.display, request_b.stream_id), (1, 8));
        assert_eq!(recovery.pending_requests.len(), 2);

        assert_eq!(
            recovery.observe(source_video_for_display(0, 7, 4, true), true),
            VideoReceiveDecision::Accept
        );
        assert!(!recovery.pending_requests.contains_key(&Some(track_a.key)));
        assert!(recovery.pending_requests.contains_key(&Some(track_b.key)));
        assert!(recovery.stream_awaiting_keyframe(track_b.key));
    }

    #[test]
    fn receiver_new_stream_keyframe_retires_previous_stream_on_same_display() {
        let mut recovery = VideoReceiveRecovery::default();
        assert_eq!(
            recovery.observe(source_video(7, 1, true), true),
            VideoReceiveDecision::Accept
        );
        recovery.mark_reference_loss();

        let replacement = source_video(8, 1, true);
        assert_eq!(
            recovery.observe(replacement, true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(recovery.streams.len(), 1);
        assert!(recovery.streams.contains_key(&replacement.key));
        assert!(!recovery.stream_awaiting_keyframe(replacement.key));
    }

    #[test]
    fn legacy_unstamped_video_frames_remain_compatible() {
        let mut recovery = VideoReceiveRecovery::default();
        assert_eq!(
            recovery.observe(source_video(0, 0, false), true),
            VideoReceiveDecision::Accept
        );
    }

    #[test]
    fn receiver_keyframe_recovery_uses_bounded_backoff() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);

        assert!(matches!(
            recovery.next_keyframe_request(now, true, 1),
            Some(VideoKeyframeRequest::Scoped(_))
        ));
        assert!(recovery
            .next_keyframe_request(now + Duration::from_millis(999), true, 0)
            .is_none());
        assert!(matches!(
            recovery.next_keyframe_request(now + Duration::from_secs(1), true, 0),
            Some(VideoKeyframeRequest::Scoped(_))
        ));
        assert!(recovery
            .next_keyframe_request(now + Duration::from_secs(2), true, 0)
            .is_none());
        assert!(matches!(
            recovery.next_keyframe_request(now + Duration::from_secs(3), true, 0),
            Some(VideoKeyframeRequest::Scoped(_))
        ));
        assert!(matches!(
            recovery.next_keyframe_request(now + Duration::from_secs(7), true, 0),
            Some(VideoKeyframeRequest::Scoped(_))
        ));
        assert!(recovery
            .next_keyframe_request(now + Duration::from_secs(16), true, 0)
            .is_none());
        assert!(matches!(
            recovery.next_keyframe_request(now + Duration::from_secs(17), true, 0),
            Some(VideoKeyframeRequest::Scoped(_))
        ));
    }

    #[test]
    fn strict_recovery_flag_survives_scoped_request_retries() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);

        let first = recovery.next_keyframe_request_with_recovery(now, true, 1, true);
        let Some(VideoKeyframeRequest::Scoped(first)) = first else {
            panic!("expected strict scoped recovery request");
        };
        assert!(first.strict_recovery);

        let retry = recovery.next_keyframe_request_with_recovery(
            now + VIDEO_KEYFRAME_REQUEST_MIN_INTERVAL,
            true,
            0,
            false,
        );
        let Some(VideoKeyframeRequest::Scoped(retry)) = retry else {
            panic!("expected strict scoped recovery retry");
        };
        assert!(retry.strict_recovery);
    }

    #[test]
    fn strict_recovery_escalates_pending_advisory_inside_minimum_interval() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);

        let advisory = recovery.next_keyframe_request_with_recovery(now, true, 1, false);
        let Some(VideoKeyframeRequest::Scoped(advisory)) = advisory else {
            panic!("expected advisory scoped recovery request");
        };
        assert!(!advisory.strict_recovery);

        let strict_at = now + VIDEO_EPOCH_REORDER_MIN;
        let strict = recovery.next_keyframe_request_with_recovery(strict_at, true, 0, true);
        let Some(VideoKeyframeRequest::Scoped(strict)) = strict else {
            panic!("expected immediate strict recovery escalation");
        };
        assert!(strict.strict_recovery);

        assert!(
            recovery
                .next_keyframe_request_with_recovery(
                    strict_at + VIDEO_EPOCH_REORDER_MIN,
                    true,
                    0,
                    true,
                )
                .is_none()
        );

        let retry = recovery.next_keyframe_request_with_recovery(
            strict_at + VIDEO_KEYFRAME_RETRY_INITIAL_DELAY,
            true,
            0,
            false,
        );
        let Some(VideoKeyframeRequest::Scoped(retry)) = retry else {
            panic!("expected strict recovery retry after normal backoff");
        };
        assert!(retry.strict_recovery);
    }

    #[test]
    fn strict_recovery_escalates_after_keyframe_clears_pending_request() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);
        assert!(recovery
            .next_keyframe_request_with_recovery(now, true, 1, false)
            .is_some());

        assert_eq!(
            recovery.observe(source_video(7, 5, true), true),
            VideoReceiveDecision::Accept
        );
        assert!(recovery.pending_requests.is_empty());
        assert_eq!(
            recovery.observe(source_video(7, 7, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );

        let strict = recovery.next_keyframe_request_with_recovery(
            now + VIDEO_EPOCH_REORDER_MIN,
            true,
            1,
            true,
        );
        let Some(VideoKeyframeRequest::Scoped(strict)) = strict else {
            panic!("expected strict recovery after the completed advisory cycle");
        };
        assert!(strict.strict_recovery);
    }

    #[test]
    fn receiver_retry_can_advance_received_frame_without_recovery_progress() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);
        assert_eq!(
            recovery.observe(source_video(7, 6, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        let first = match recovery.next_keyframe_request(now, true, 1) {
            Some(VideoKeyframeRequest::Scoped(request)) => request,
            _ => panic!("expected first scoped recovery request"),
        };
        assert_eq!(first.received_frame_id, 6);

        assert_eq!(
            recovery.observe(source_video(7, 7, false), true),
            VideoReceiveDecision::Suppress
        );
        let retry = match recovery.next_keyframe_request(now + Duration::from_secs(1), true, 1) {
            Some(VideoKeyframeRequest::Scoped(request)) => request,
            _ => panic!("expected scoped recovery retry"),
        };
        assert_eq!(retry.received_frame_id, 7);
    }

    #[test]
    fn receiver_keyframe_ends_the_pending_recovery_cycle() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.observe(source_video(7, 4, true), true);
        recovery.observe(source_video(7, 6, false), true);
        assert!(recovery.next_keyframe_request(now, true, 1).is_some());
        assert_eq!(
            recovery.observe(source_video(7, 7, true), true),
            VideoReceiveDecision::Accept
        );
        assert!(recovery.pending_requests.is_empty());
        assert_eq!(
            recovery.observe(source_video(7, 9, false), true),
            VideoReceiveDecision::SuppressAfterGap
        );
        assert!(recovery
            .next_keyframe_request(now + Duration::from_millis(999), true, 1)
            .is_none());
        assert!(recovery
            .next_keyframe_request(now + VIDEO_KEYFRAME_REQUEST_MIN_INTERVAL, true, 1)
            .is_some());
    }

    #[test]
    fn keyframe_barrier_new_stream_discards_old_same_display_holdback() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        let old = holdback.admit_delta(
            source_video(7, 13, false),
            10,
            Bytes::from_static(b"old-delta"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(old.held_frames, 1);

        let replacement = holdback.accept_keyframe(
            source_video(8, 1, true),
            Bytes::from_static(b"new-keyframe"),
            now + VIDEO_EPOCH_HOLDBACK_TIMEOUT,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert!(!replacement.recovery_required);
        assert_eq!(replacement.timed_out_frames, 0);
        assert_eq!(holdback.streams.len(), 1);
        assert!(holdback.streams.contains_key(&source_video(8, 1, true).key));
    }

    #[test]
    fn keyframe_barrier_holds_future_deltas_and_releases_them_in_order() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        let held_11 = holdback.admit_delta(
            source_video(7, 11, false),
            10,
            Bytes::from_static(b"delta-11"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        let held_13 = holdback.admit_delta(
            source_video(7, 13, false),
            10,
            Bytes::from_static(b"delta-13"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert!(held_11.ready.is_empty());
        assert!(held_13.ready.is_empty());

        let keyframe = holdback.accept_keyframe(
            source_video(7, 10, true),
            Bytes::from_static(b"keyframe-10"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(
            keyframe
                .ready
                .iter()
                .map(|(info, _)| info.frame_id)
                .collect::<Vec<_>>(),
            vec![10, 11]
        );

        let filled_gap = holdback.admit_delta(
            source_video(7, 12, false),
            10,
            Bytes::from_static(b"delta-12"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(
            filled_gap
                .ready
                .iter()
                .map(|(info, _)| info.frame_id)
                .collect::<Vec<_>>(),
            vec![12, 13]
        );
    }

    #[test]
    fn keyframe_barrier_skips_a_missing_delta_after_the_reorder_window() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        let keyframe = holdback.accept_keyframe(
            source_video(7, 10, true),
            Bytes::from_static(b"keyframe-10"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(keyframe.ready.len(), 1);

        let held = holdback.admit_delta(
            source_video(7, 12, false),
            10,
            Bytes::from_static(b"delta-12"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert!(held.ready.is_empty());
        assert_eq!(held.held_frames, 1);

        let released = holdback.expire(now + VIDEO_EPOCH_REORDER_MIN, VIDEO_EPOCH_REORDER_MIN);
        assert_eq!(released.gap_events, 1);
        assert_eq!(released.gap_skipped_frames, 1);
        assert!(released.recovery_required);
        assert!(!released.strict_recovery_required);
        assert_eq!(released.timed_out_frames, 0);
        assert_eq!(
            released
                .ready
                .iter()
                .map(|(info, _)| info.frame_id)
                .collect::<Vec<_>>(),
            vec![12]
        );
    }

    #[test]
    fn keyframe_barrier_hard_timeout_preserves_fresh_held_frames() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        holdback.accept_keyframe(
            source_video(7, 10, true),
            Bytes::from_static(b"keyframe-10"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        holdback.admit_delta(
            source_video(7, 21, false),
            20,
            Bytes::from_static(b"old-future-delta"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        holdback.admit_delta(
            source_video(7, 22, false),
            20,
            Bytes::from_static(b"fresh-future-delta"),
            now + VIDEO_EPOCH_HOLDBACK_TIMEOUT - Duration::from_millis(1),
            VIDEO_EPOCH_REORDER_MIN,
        );

        let expired = holdback.expire(now + VIDEO_EPOCH_HOLDBACK_TIMEOUT, VIDEO_EPOCH_REORDER_MIN);
        assert_eq!(expired.timed_out_frames, 1);
        assert!(expired.strict_recovery_required);
        assert_eq!(holdback.pending_totals().0, 1);
    }

    #[test]
    fn keyframe_barrier_times_out_without_unbounded_holdback() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        let held = holdback.admit_delta(
            source_video(7, 11, false),
            10,
            Bytes::from_static(b"delta-11"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(held.held_frames, 1);

        let expired = holdback.expire(now + VIDEO_EPOCH_HOLDBACK_TIMEOUT, VIDEO_EPOCH_REORDER_MIN);
        assert!(expired.recovery_required);
        assert_eq!(expired.timed_out_frames, 1);
        assert_eq!(holdback.pending_totals(), (0, 0));
    }

    #[test]
    fn keyframe_barrier_timeout_keeps_scoped_recovery_context() {
        let now = Instant::now();
        let mut recovery = VideoReceiveRecovery::default();
        recovery.note_source_context(source_video(7, 11, false));
        recovery.mark_reference_loss();

        match recovery.next_keyframe_request(now, true, 1) {
            Some(VideoKeyframeRequest::Scoped(refresh)) => {
                assert_eq!(refresh.display, 0);
                assert_eq!(refresh.stream_id, 7);
                assert_eq!(refresh.received_frame_id, 11);
                assert_eq!(refresh.dropped_frames, 1);
            }
            _ => panic!("expected scoped recovery for a held delta"),
        }
    }

    #[test]
    fn keyframe_barrier_rejects_unbounded_future_epochs() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        let mut overflow = VideoHoldbackOutcome::default();
        for frame_id in 1..=VIDEO_EPOCH_HOLDBACK_MAX_FRAMES + 1 {
            overflow = holdback.admit_delta(
                source_video(7, frame_id as u64, false),
                10,
                Bytes::from_static(b"delta"),
                now,
                VIDEO_EPOCH_REORDER_MIN,
            );
        }
        assert!(overflow.recovery_required);
        assert!(overflow.overflowed_frames > 0);
        assert_eq!(holdback.pending_totals(), (0, 0));
    }

    #[test]
    fn keyframe_barrier_bounds_stream_states_and_evicts_least_recently_used() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        for display in 0..MAX_VIDEO_EPOCH_STREAM_STATES {
            let info = VideoSourceInfo {
                key: VideoStreamKey {
                    display: display as i32,
                    stream_id: display as u64 + 1,
                },
                frame_id: 1,
                keyframe: true,
                codec: VideoCodec::H264,
            };
            holdback.accept_keyframe(
                info,
                Bytes::from_static(b"keyframe"),
                now,
                VIDEO_EPOCH_REORDER_MIN,
            );
        }

        let primary = VideoSourceInfo {
            key: VideoStreamKey {
                display: 0,
                stream_id: 1,
            },
            frame_id: 2,
            keyframe: true,
            codec: VideoCodec::H264,
        };
        holdback.accept_keyframe(
            primary,
            Bytes::from_static(b"keyframe"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        let newest = VideoSourceInfo {
            key: VideoStreamKey {
                display: MAX_VIDEO_EPOCH_STREAM_STATES as i32,
                stream_id: MAX_VIDEO_EPOCH_STREAM_STATES as u64 + 1,
            },
            frame_id: 1,
            keyframe: true,
            codec: VideoCodec::H264,
        };
        holdback.accept_keyframe(
            newest,
            Bytes::from_static(b"keyframe"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );

        assert_eq!(holdback.streams.len(), MAX_VIDEO_EPOCH_STREAM_STATES);
        assert!(holdback.streams.contains_key(&primary.key));
        assert!(!holdback.streams.contains_key(&VideoStreamKey {
            display: 1,
            stream_id: 2,
        }));
    }

    #[test]
    fn receiver_recovery_serializes_scoped_reference_refresh_for_v3() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (control, mut control_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        recovery
            .lock()
            .unwrap()
            .observe(source_video(7, 4, true), true);
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            false,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        let outbound = control_rx.try_recv().unwrap();
        let message = Message::parse_from_bytes(&outbound.payload).unwrap();
        let Some(message::Union::Misc(misc)) = message.union else {
            panic!("expected misc message");
        };
        let Some(misc::Union::VideoReferenceRefresh(refresh)) = misc.union else {
            panic!("expected scoped video reference refresh");
        };
        assert_eq!(refresh.display, 0);
        assert_eq!(refresh.stream_id, 7);
        assert_eq!(refresh.received_frame_id, 4);
        assert_eq!(refresh.dropped_frames, 1);
        assert!(refresh.strict_recovery);
    }

    #[test]
    fn reference_tolerant_reassembly_drop_remains_advisory() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (control, mut control_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        recovery
            .lock()
            .unwrap()
            .observe(source_video_with_codec(7, 4, true, VideoCodec::Vp9), true);
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            true,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        let outbound = control_rx.try_recv().unwrap();
        let message = Message::parse_from_bytes(&outbound.payload).unwrap();
        let Some(message::Union::Misc(misc)) = message.union else {
            panic!("expected misc message");
        };
        let Some(misc::Union::VideoReferenceRefresh(refresh)) = misc.union else {
            panic!("expected scoped video reference refresh");
        };
        assert!(!refresh.strict_recovery);
    }

    #[test]
    fn receiver_recovery_keeps_legacy_refresh_for_old_quic_protocols() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (control, mut control_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        recovery
            .lock()
            .unwrap()
            .observe(source_video(7, 4, true), true);
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            false,
            false,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        let outbound = control_rx.try_recv().unwrap();
        let message = Message::parse_from_bytes(&outbound.payload).unwrap();
        let Some(message::Union::Misc(misc)) = message.union else {
            panic!("expected misc message");
        };
        assert!(matches!(misc.union, Some(misc::Union::RefreshVideo(true))));
    }

    #[test]
    fn receiver_recovery_v3_never_falls_back_to_a_global_refresh_without_source_context() {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (control, mut control_rx) = mpsc::channel(1);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            false,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        assert!(control_rx.try_recv().is_err());
    }

    #[test]
    fn sender_waits_for_a_keyframe_newer_than_every_suppressed_delta() {
        let (refresh, mut refresh_rx) = mpsc::channel(1);
        let metrics = Arc::new(QuicApplicationMetrics::default());
        let recovery = VideoSendRecovery::new(refresh, true, metrics.clone());
        let track = VideoOutboundTrackKey::Latest(7);
        recovery.enter(track, Some(source_video(7, 2, false)), 2, "test loss");
        recovery.enter(
            track,
            Some(source_video(7, 3, false)),
            3,
            "same recovery window",
        );
        match refresh_rx.try_recv() {
            Ok(LocalVideoRefresh::Reference(refresh)) => {
                assert_eq!(refresh.display, 0);
                assert_eq!(refresh.stream_id, 7);
                assert_eq!(refresh.received_frame_id, 2);
            }
            _ => panic!("expected scoped reference refresh"),
        }
        assert!(refresh_rx.try_recv().is_err());

        assert!(recovery.suppress_delta(track, 4));
        recovery.keyframe_sent(track, 3);
        assert!(recovery.suppress_delta(track, 5));
        recovery.keyframe_sent(track, 6);
        assert!(!recovery.suppress_delta(track, 7));
        assert_eq!(
            metrics
                .video_sender_reference_resets
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            metrics
                .video_recovery_suppressed_frames
                .load(Ordering::Relaxed),
            2
        );
    }

    #[test]
    fn sender_reference_recovery_is_isolated_per_track() {
        let (refresh, mut refresh_rx) = mpsc::channel(2);
        let metrics = Arc::new(QuicApplicationMetrics::default());
        let recovery = VideoSendRecovery::new(refresh, true, metrics);
        let track_a = VideoOutboundTrackKey::Latest(7);
        let track_b = VideoOutboundTrackKey::Latest(8);

        recovery.enter(
            track_b,
            Some(source_video_for_display(1, 8, 2, false)),
            2,
            "test loss",
        );
        assert!(recovery.suppress_delta(track_b, 3));
        assert!(!recovery.suppress_delta(track_a, 3));

        recovery.keyframe_sent(track_a, 4);
        assert!(recovery.suppress_delta(track_b, 5));
        recovery.keyframe_sent(track_b, 6);
        assert!(!recovery.suppress_delta(track_b, 7));

        match refresh_rx.try_recv() {
            Ok(LocalVideoRefresh::Reference(refresh)) => {
                assert_eq!(refresh.display, 1);
                assert_eq!(refresh.stream_id, 8);
            }
            _ => panic!("expected a scoped refresh for track B"),
        }
        assert!(refresh_rx.try_recv().is_err());
    }

    #[test]
    fn sender_recovery_overflow_never_forgets_another_displays_reference_loss() {
        let (refresh, mut refresh_rx) = mpsc::channel(MAX_VIDEO_DISPLAYS + 1);
        let recovery =
            VideoSendRecovery::new(refresh, true, Arc::new(QuicApplicationMetrics::default()));
        for display in 0..MAX_VIDEO_DISPLAYS as i32 {
            let stream = display as u64 + 1;
            recovery.enter(
                VideoOutboundTrackKey::Latest(stream),
                Some(source_video_for_display(display, stream, 2, false)),
                2,
                "overflow test",
            );
        }
        for stream in 1..=MAX_VIDEO_DISPLAYS as u64 {
            assert!(recovery.suppress_delta(VideoOutboundTrackKey::Latest(stream), 3));
            assert!(refresh_rx.try_recv().is_ok());
        }
        assert!(refresh_rx.try_recv().is_err());
        for stream in 100..200 {
            recovery.enter(
                VideoOutboundTrackKey::Latest(stream),
                Some(source_video_for_display(0, stream, 2, false)),
                2,
                "replacement test",
            );
        }
        assert_eq!(
            recovery.state.lock().unwrap().tracks.len(),
            MAX_VIDEO_DISPLAYS
        );
        for stream in 2..=MAX_VIDEO_DISPLAYS as u64 {
            assert!(recovery.suppress_delta(VideoOutboundTrackKey::Latest(stream), 4));
        }
    }

    #[test]
    fn sender_reference_recovery_keeps_legacy_fallback_for_old_quic_protocols() {
        let (refresh, mut refresh_rx) = mpsc::channel(1);
        let metrics = Arc::new(QuicApplicationMetrics::default());
        let recovery = VideoSendRecovery::new(refresh, false, metrics);
        recovery.enter(
            VideoOutboundTrackKey::Latest(7),
            Some(source_video(7, 2, false)),
            2,
            "test loss",
        );
        assert!(matches!(
            refresh_rx.try_recv(),
            Ok(LocalVideoRefresh::Legacy)
        ));
    }

    #[test]
    fn sender_reference_recovery_v3_never_falls_back_to_a_global_refresh_without_source_context() {
        let (refresh, mut refresh_rx) = mpsc::channel(1);
        let metrics = Arc::new(QuicApplicationMetrics::default());
        let recovery = VideoSendRecovery::new(refresh, true, metrics);
        recovery.enter(VideoOutboundTrackKey::Latest(7), None, 2, "test loss");
        assert!(refresh_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn cancelling_video_ordering_epoch_releases_waiter() {
        let ordering = VideoOrderingGate::new();
        let epoch = ordering.next_epoch().unwrap();
        assert!(!ordering.is_open(epoch));

        let waiter = {
            let ordering = ordering.clone();
            tokio::spawn(async move { ordering.wait(epoch).await })
        };
        tokio::task::yield_now().await;
        ordering.cancel_epoch(epoch);

        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("cancelled ordering epoch must release its waiter")
            .expect("ordering waiter task must complete");
        assert!(ordering.is_open(epoch));
    }

    #[test]
    fn v1_keeps_five_channels_and_v2_adds_only_reliable_video() {
        assert_eq!(
            application_channel_kinds(false),
            vec![
                ReliableChannelKind::Control,
                ReliableChannelKind::Input,
                ReliableChannelKind::Clipboard,
                ReliableChannelKind::FileTransfer,
                ReliableChannelKind::Diagnostics,
            ]
        );
        let v2 = application_channel_kinds(true);
        assert_eq!(v2.len(), 6);
        assert_eq!(v2.last(), Some(&ReliableChannelKind::Video));
    }

    #[test]
    fn audio_format_pack_is_bounded() {
        let format = AudioFormat {
            sample_rate: 48_000,
            channels: 2,
            ..Default::default()
        };
        assert_eq!(
            unpack_audio_format(pack_audio_format(&format)),
            Some((48_000, 2))
        );
        assert_eq!(pack_audio_format(&AudioFormat::new()), 0);
    }

    /// A connected application stream pair over loopback, or `None` where UDP is not permitted.
    async fn application_stream_pair() -> Option<(QuicApplicationStream, QuicApplicationStream)> {
        let server_certificate = certificate();
        let client_certificate = certificate();
        let server_identity = device_identity();
        let client_identity = device_identity();
        let server_identity_key = server_identity.public_key_bytes();
        let client_identity_key = client_identity.public_key_bytes();
        let options = QuicTransportOptions {
            connect_timeout: Duration::from_secs(2),
            authentication_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicServerEndpoint::bind(
            bind,
            server_certificate.credentials(),
            client_certificate.certificate.clone(),
            &options,
        ) {
            Ok(server) => server,
            Err(QuicTransportError::UdpBind(error))
                if error.contains("Operation not permitted") =>
            {
                return None
            }
            Err(error) => panic!("server endpoint failed: {}", error),
        };
        let client = QuicClientEndpoint::bind(
            bind,
            client_certificate.credentials(),
            server_certificate.certificate.clone(),
            &options,
        )
        .unwrap();
        let server_address = server.local_addr().unwrap();
        let auth_timeout = options.authentication_timeout;
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.unwrap();
            let local_addr = connection
                .local_ip()
                .map(|ip| SocketAddr::new(ip, server_address.port()))
                .unwrap_or(bind);
            let authentication = AuthenticatedControlChannel::authenticate_server_discover_session(
                connection,
                &server_identity,
                client_identity_key,
                auth_timeout,
            )
            .await
            .unwrap();
            QuicApplicationStream::establish(
                authentication,
                ApplicationQuicRole::Server,
                local_addr,
            )
            .await
            .unwrap()
        });
        let connection = client.connect(server_address).await.unwrap();
        let local_addr = client.local_addr().unwrap();
        let authentication = AuthenticatedControlChannel::authenticate_client(
            connection,
            &client_identity,
            server_identity_key,
            [9; 16],
            auth_timeout,
        )
        .await
        .unwrap();
        let client_stream = QuicApplicationStream::establish(
            authentication,
            ApplicationQuicRole::Client,
            local_addr,
        )
        .await
        .unwrap();
        Some((client_stream, server_task.await.unwrap()))
    }

    /// Port forwarding over QUIC: after `set_raw` the stream carries a tunnel, but session
    /// messages still arrive on the other channels. A `TestDelay` sent before login (or its
    /// late answer) was delivered as if it were the tunnel's first bytes.
    /// The bytes of a connection for traffic statistics: what was sent, with the QUIC and the
    /// estimated IP/UDP overhead on top, and the same on both sides.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn traffic_counts_the_datagrams_with_their_headers() {
        let Some((client_stream, mut server_stream)) = application_stream_pair().await else {
            return;
        };
        let before = client_stream.traffic();
        let mut message = Message::new();
        message.set_clipboard(crate::message_proto::Clipboard {
            content: vec![7u8; 64 * 1024].into(),
            ..Default::default()
        });
        let payload = message.write_to_bytes().unwrap();
        client_stream.enqueue(Bytes::from(payload.clone())).unwrap();
        let mut received = 0;
        while received < payload.len() {
            let message = tokio::time::timeout(Duration::from_secs(5), server_stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            received += message.len();
        }
        // The last acknowledgements may still be on the way.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let sent = client_stream.traffic().since(&before);
        let got = server_stream.traffic();

        assert!(sent.tx_bytes > payload.len() as u64, "{sent:?}");
        let datagrams = sent.tx_packets.unwrap();
        assert!(datagrams > 0);
        // At least the IPv4 + UDP headers of every datagram are counted on top.
        assert!(
            sent.tx_bytes >= payload.len() as u64 + datagrams * 28,
            "{sent:?}"
        );
        // The server received what the client sent, give or take what is still in flight.
        assert!(
            got.rx_bytes + 64 * 1024 / 4 >= sent.tx_bytes,
            "{got:?} {sent:?}"
        );
        assert!(got.rx_packets.unwrap() > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_raw_stream_delivers_only_the_tunnel_bytes() {
        let Some((client_stream, mut server_stream)) = application_stream_pair().await else {
            return;
        };
        let mut test_delay = Message::new();
        test_delay.set_test_delay(crate::message_proto::TestDelay {
            time: 1,
            ..Default::default()
        });
        client_stream
            .enqueue(Bytes::from(test_delay.write_to_bytes().unwrap()))
            .unwrap();
        // The session message is already waiting when both sides switch to the tunnel.
        tokio::time::sleep(Duration::from_millis(300)).await;
        server_stream.set_raw();
        client_stream.set_raw();
        client_stream
            .enqueue(Bytes::from_static(b"tunnel"))
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&first[..], b"tunnel");
    }

    /// A tunnel reads its local socket as fast as it can. The control queue holds 128 entries,
    /// and `enqueue` refused the next chunk: a hole in the tunneled stream for the viewer, the
    /// end of the tunnel for the host.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_raw_stream_waits_for_room_instead_of_refusing_a_chunk() {
        const CHUNK: usize = 8 * 1024;
        const CHUNKS: usize = 2_000;
        let Some((client_stream, mut server_stream)) = application_stream_pair().await else {
            return;
        };
        client_stream.set_raw();
        server_stream.set_raw();
        let reader = tokio::spawn(async move {
            // Starts late, so that the sender finds the queue full.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut received = Vec::with_capacity(CHUNK * CHUNKS);
            while received.len() < CHUNK * CHUNKS {
                received.extend_from_slice(&server_stream.next().await.unwrap().unwrap());
            }
            received
        });
        let mut client = crate::Stream::from_quic(client_stream);
        for index in 0..CHUNKS {
            client
                .send_bytes(Bytes::from(vec![(index % 251) as u8; CHUNK]))
                .await
                .unwrap();
        }
        let received = tokio::time::timeout(Duration::from_secs(20), reader)
            .await
            .unwrap()
            .unwrap();
        for (index, chunk) in received.chunks(CHUNK).enumerate() {
            assert!(chunk.iter().all(|byte| *byte == (index % 251) as u8));
        }
    }

    /// The file channel queue holds 32 messages and is drained at the negotiated file rate, while
    /// a transfer reads a block every millisecond. Without the readiness check the 34th block of
    /// any file was refused and the session ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_larger_than_the_file_channel_queue_is_delivered_complete() {
        use crate::fs::{self, DataSource, JobType, TransferJob};
        use crate::message_proto::{file_response, message, FileEntry};

        const BLOCK: usize = 128 * 1024;
        let Some((client_stream, server_stream)) = application_stream_pair().await else {
            return;
        };
        let directory = std::env::temp_dir().join(format!(
            "rustdesk_quic_file_queue_{}_{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let source = directory.join("source.bin");
        let result = directory.join("result.bin");
        // 40 blocks: more than the queue, small enough to pass the default file rate quickly.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut data = Vec::with_capacity(40 * BLOCK + 8);
        while data.len() < 40 * BLOCK {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.extend_from_slice(&state.to_le_bytes());
        }
        data.truncate(40 * BLOCK);
        std::fs::write(&source, &data).unwrap();

        let size = data.len() as u64;
        let receiver = {
            let result = result.clone();
            tokio::spawn(async move {
                let mut stream = crate::Stream::from_quic(server_stream);
                let mut job = TransferJob::new_write(
                    3,
                    JobType::Generic,
                    "peer".to_owned(),
                    DataSource::FilePath(result),
                    0,
                    true,
                    false,
                    false,
                )
                .with_files(vec![FileEntry {
                    size,
                    ..Default::default()
                }])
                .unwrap();
                loop {
                    let bytes = stream.next().await.expect("open").expect("readable");
                    let parsed = Message::parse_from_bytes(&bytes).unwrap();
                    let Some(message::Union::FileResponse(response)) = parsed.union else {
                        continue;
                    };
                    match response.union {
                        Some(file_response::Union::Block(block)) => job.write(block).await.unwrap(),
                        Some(file_response::Union::Done(_)) => {
                            job.modify_time();
                            return;
                        }
                        other => panic!("unexpected file response: {:?}", other),
                    }
                }
            })
        };

        // The fixed cap of the builds before the automatic mode: with it the queue fills.
        client_stream.set_file_rate_ceiling_kbps(Some(20_000));
        let mut stream = crate::Stream::from_quic(client_stream);
        let mut jobs = vec![TransferJob::new_read(
            3,
            JobType::Generic,
            "peer".to_owned(),
            DataSource::FilePath(source),
            0,
            true,
            false,
            false,
        )
        .unwrap()];
        let mut waited = false;
        while !jobs.is_empty() {
            waited |= !stream.file_send_ready();
            fs::handle_read_jobs(&mut jobs, &mut stream)
                .await
                .expect("a full file channel must not end the transfer");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::timeout(Duration::from_secs(60), receiver)
            .await
            .expect("receiver finished")
            .unwrap();
        assert!(waited, "the test must exercise a full file channel");
        assert!(std::fs::read(&result).unwrap() == data, "content differs");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn protobuf_application_stream_uses_independent_reliable_and_datagram_channels() {
        let server_certificate = certificate();
        let client_certificate = certificate();
        let server_identity = device_identity();
        let client_identity = device_identity();
        let server_identity_key = server_identity.public_key_bytes();
        let client_identity_key = client_identity.public_key_bytes();
        let options = QuicTransportOptions {
            connect_timeout: Duration::from_secs(2),
            authentication_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicServerEndpoint::bind(
            bind,
            server_certificate.credentials(),
            client_certificate.certificate.clone(),
            &options,
        ) {
            Ok(server) => server,
            Err(QuicTransportError::UdpBind(error))
                if error.contains("Operation not permitted") =>
            {
                return
            }
            Err(error) => panic!("server endpoint failed: {}", error),
        };
        let client = QuicClientEndpoint::bind(
            bind,
            client_certificate.credentials(),
            server_certificate.certificate.clone(),
            &options,
        )
        .unwrap();
        let server_address = server.local_addr().unwrap();
        let session_id = [7; 16];
        let auth_timeout = options.authentication_timeout;
        let server_task = tokio::spawn(async move {
            let connection = server.accept().await.unwrap();
            let local_addr = connection
                .local_ip()
                .map(|ip| SocketAddr::new(ip, server_address.port()))
                .unwrap_or(bind);
            let authentication = AuthenticatedControlChannel::authenticate_server_discover_session(
                connection,
                &server_identity,
                client_identity_key,
                auth_timeout,
            )
            .await
            .unwrap();
            QuicApplicationStream::establish(
                authentication,
                ApplicationQuicRole::Server,
                local_addr,
            )
            .await
            .unwrap()
        });
        let connection = client.connect(server_address).await.unwrap();
        let local_addr = client.local_addr().unwrap();
        let authentication = AuthenticatedControlChannel::authenticate_client(
            connection,
            &client_identity,
            server_identity_key,
            session_id,
            auth_timeout,
        )
        .await
        .unwrap();
        let client_stream = QuicApplicationStream::establish(
            authentication,
            ApplicationQuicRole::Client,
            local_addr,
        )
        .await
        .unwrap();
        let mut server_stream = server_task.await.unwrap();

        let mut key = Message::new();
        key.set_key_event(KeyEvent::new());
        client_stream
            .enqueue(Bytes::from(key.write_to_bytes().unwrap()))
            .unwrap();

        let mut mouse = Message::new();
        mouse.set_mouse_event(MouseEvent {
            mask: 0,
            x: 123,
            y: 456,
            ..Default::default()
        });
        client_stream
            .enqueue(Bytes::from(mouse.write_to_bytes().unwrap()))
            .unwrap();

        let mut video = Message::new();
        let mut switch = Message::new();
        let mut switch_misc = Misc::new();
        switch_misc.set_switch_display(SwitchDisplay {
            display: 0,
            width: 1920,
            height: 1080,
            ..Default::default()
        });
        switch.set_misc(switch_misc);
        client_stream
            .enqueue(Bytes::from(switch.write_to_bytes().unwrap()))
            .unwrap();

        let mut frame = VideoFrame {
            display: 0,
            stream_id: 7,
            frame_id: 1,
            capture_time_ms: 3,
            ..Default::default()
        };
        frame.set_h264s(EncodedVideoFrames {
            frames: vec![EncodedVideoFrame {
                data: Bytes::from(vec![8; 4_000]),
                key: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        video.set_video_frame(frame);
        client_stream
            .enqueue(Bytes::from(video.write_to_bytes().unwrap()))
            .unwrap();

        let mut format = Message::new();
        let mut misc = Misc::new();
        misc.set_audio_format(AudioFormat {
            sample_rate: 48_000,
            channels: 2,
            ..Default::default()
        });
        format.set_misc(misc);
        client_stream
            .enqueue(Bytes::from(format.write_to_bytes().unwrap()))
            .unwrap();
        for value in 1..=3 {
            let mut audio = Message::new();
            audio.set_audio_frame(AudioFrame {
                data: Bytes::from(vec![value; 80]),
                ..Default::default()
            });
            client_stream
                .enqueue(Bytes::from(audio.write_to_bytes().unwrap()))
                .unwrap();
        }

        let mut saw_key = false;
        let mut saw_mouse = false;
        let mut saw_switch = false;
        let mut saw_video = false;
        let mut saw_audio = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(saw_key && saw_mouse && saw_switch && saw_video && saw_audio) {
                let bytes = server_stream.next().await.unwrap().unwrap();
                let message = Message::parse_from_bytes(&bytes).unwrap();
                match message.union {
                    Some(message::Union::KeyEvent(_)) => saw_key = true,
                    Some(message::Union::MouseEvent(event)) => {
                        saw_mouse = event.x == 123 && event.y == 456
                    }
                    Some(message::Union::Misc(value))
                        if matches!(value.union, Some(misc::Union::SwitchDisplay(_))) =>
                    {
                        saw_switch = true
                    }
                    Some(message::Union::VideoFrame(frame)) => {
                        assert!(saw_switch, "video DATAGRAM overtook SwitchDisplay");
                        saw_video = frame.frame_id == 1;
                    }
                    Some(message::Union::AudioFrame(_)) => saw_audio = true,
                    _ => {}
                }
            }
        })
        .await
        .unwrap();

        let client_stats = client_stream.stats();
        assert_eq!(client_stats.application_protocol, 4);
        assert!(client_stats.reliable_keyframes);
        assert!(client_stats.reliable_keyframe_barrier);
        assert!(client_stats.reliable_keyframes_sent >= 1);
        assert!(client_stats.reliable_keyframe_last_bytes >= 4_000);
        let mark = client_stats
            .reliable_keyframe_last_mark
            .expect("reliable keyframe send must publish its barrier mark");
        assert_eq!(mark.display, 0);
        assert_eq!(mark.stream_id, 7);
        assert_eq!(mark.barrier_epoch, 1);
        assert!(server_stream.stats().reliable_keyframes_received >= 1);

        let mut delta = Message::new();
        let mut delta_frame = VideoFrame {
            display: 0,
            stream_id: 7,
            frame_id: 2,
            capture_time_ms: 4,
            ..Default::default()
        };
        delta_frame.set_h264s(EncodedVideoFrames {
            frames: vec![EncodedVideoFrame {
                data: Bytes::from(vec![9; 2_000]),
                key: false,
                ..Default::default()
            }],
            ..Default::default()
        });
        delta.set_video_frame(delta_frame);
        client_stream
            .enqueue(Bytes::from(delta.write_to_bytes().unwrap()))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let bytes = server_stream.next().await.unwrap().unwrap();
                let message = Message::parse_from_bytes(&bytes).unwrap();
                if matches!(
                    message.union,
                    Some(message::Union::VideoFrame(frame)) if frame.frame_id == 2
                ) {
                    break;
                }
            }
        })
        .await
        .expect("DATAGRAM delta must follow a reliable startup keyframe");

        // No await during admission: hold all 16 tracks pending, then overflow
        // a seventeenth. Real reliable keyframes must still reach every admitted
        // display and the overflowed track must be able to rejoin after draining.
        let pressure_frame = |display: i32, frame_id: u64| {
            let mut frame = VideoFrame {
                display,
                stream_id: 100 + display as u64,
                frame_id,
                ..Default::default()
            };
            frame.set_h264s(EncodedVideoFrames {
                frames: vec![EncodedVideoFrame {
                    data: Bytes::from(vec![1; if display == 0 { 32_000 } else { 1000 }]),
                    key: true,
                    ..Default::default()
                }],
                ..Default::default()
            });
            let mut message = Message::new();
            message.set_video_frame(frame);
            Bytes::from(message.write_to_bytes().unwrap())
        };
        for display in 0..17 {
            client_stream.enqueue(pressure_frame(display, 1)).unwrap();
        }
        assert_eq!(
            client_stream
                .latest_video
                .state
                .lock()
                .unwrap()
                .pending
                .len(),
            16
        );
        let overflow_key = VideoOutboundTrackKey::Source(VideoStreamKey {
            display: 16,
            stream_id: 116,
        });
        assert!(client_stream
            .video_send_recovery
            .suppress_delta(overflow_key, 0));
        assert!(!client_stream.video_send_recovery.suppress_delta(
            VideoOutboundTrackKey::Source(VideoStreamKey {
                display: 0,
                stream_id: 100
            }),
            0
        ));
        let mut seen = [false; 16];
        tokio::time::timeout(Duration::from_secs(3), async {
            while !seen.iter().all(|seen| *seen) {
                let message =
                    Message::parse_from_bytes(&server_stream.next().await.unwrap().unwrap())
                        .unwrap();
                if let Some(message::Union::VideoFrame(frame)) = message.union {
                    if frame.stream_id >= 100 && (0..16).contains(&frame.display) {
                        seen[frame.display as usize] = true;
                    }
                }
            }
        })
        .await
        .expect("every admitted track must progress under QUIC pressure");
        client_stream.enqueue(pressure_frame(16, 2)).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let message =
                    Message::parse_from_bytes(&server_stream.next().await.unwrap().unwrap())
                        .unwrap();
                if matches!(message.union, Some(message::Union::VideoFrame(frame))
                    if frame.display == 16 && frame.stream_id == 116 && frame.frame_id == 2)
                {
                    break;
                }
            }
        })
        .await
        .expect("overflowed track must rejoin after pending slots drain");

        let mut close_misc = Misc::new();
        close_misc.set_close_reason(String::new());
        let mut close_message = Message::new();
        close_message.set_misc(close_misc);
        client_stream
            .enqueue_control_and_wait(Bytes::from(close_message.write_to_bytes().unwrap()))
            .await
            .expect("confirmed QUIC control write must reach the reliable writer");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let bytes = server_stream.next().await.unwrap().unwrap();
                let message = Message::parse_from_bytes(&bytes).unwrap();
                if matches!(
                    message.union,
                    Some(message::Union::Misc(Misc {
                        union: Some(misc::Union::CloseReason(_)),
                        ..
                    }))
                ) {
                    break;
                }
            }
        })
        .await
        .expect("peer must receive the confirmed QUIC close reason");

        client_stream.set_raw();
        client_stream
            .enqueue(Bytes::from_static(b"raw-port-forward-payload"))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let raw = server_stream.next().await.unwrap().unwrap();
                if &raw[..] == b"raw-port-forward-payload" {
                    break;
                }
            }
        })
        .await
        .unwrap();

        server_stream.begin_teardown(b"test teardown");
        server_stream.begin_teardown(b"duplicate test teardown");
        server_stream
            .enqueue(Bytes::from(delta.write_to_bytes().unwrap()))
            .expect("late video enqueue must not replace the real close reason");
        let teardown_stats = server_stream.stats();
        assert_eq!(teardown_stats.video_frames_discarded_teardown, 1);
        assert_eq!(
            teardown_stats.video_datagram_frames_rejected_active
                + teardown_stats.video_datagram_frames_rejected_teardown,
            teardown_stats.video_datagram_frames_rejected,
        );
        tokio::time::timeout(Duration::from_secs(1), client_stream.connection.closed())
            .await
            .expect("peer must observe QUIC teardown");
        assert!(client_stream
            .enqueue(Bytes::from(delta.write_to_bytes().unwrap()))
            .is_err());
    }

    /// A directory listing whose serialized message is exactly `size` bytes.
    fn listing_message_of_size(size: usize) -> Message {
        use crate::message_proto::{FileDirectory, FileEntry, FileResponse};
        let entries = (0..(size.saturating_sub(4096)) / 32)
            .map(|index| FileEntry {
                name: format!("entry-{:020}", index),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let build = |padding: usize| {
            let mut response = FileResponse::new();
            response.set_dir(FileDirectory {
                id: 1,
                path: "p".repeat(padding),
                entries: entries.clone(),
                ..Default::default()
            });
            let mut message = Message::new();
            message.set_file_response(response);
            message
        };
        let mut padding = 1;
        for _ in 0..16 {
            let current = build(padding).compute_size() as usize;
            if current == size {
                return build(padding);
            }
            padding = (padding + size).saturating_sub(current).max(1);
        }
        panic!("cannot build a listing of {} bytes", size);
    }

    fn listing_entries(bytes: &[u8]) -> usize {
        use crate::message_proto::{file_response, message};
        match Message::parse_from_bytes(bytes).unwrap().union {
            Some(message::Union::FileResponse(response)) => match response.union {
                Some(file_response::Union::Dir(directory)) => directory.entries.len(),
                other => panic!("unexpected file response: {:?}", other),
            },
            other => panic!("unexpected message: {:?}", other),
        }
    }

    /// A listing above what the file channel carries used to be queued; the writer then failed
    /// on it and closed the connection, which ended the session on a normal user action.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversize_file_message_is_refused_and_the_connection_stays_usable() {
        const LIMIT: usize = 1024 * 1024;
        let Some((client_stream, server_stream)) = application_stream_pair().await else {
            return;
        };
        let mut sender = crate::Stream::from_quic(server_stream);
        let mut receiver = crate::Stream::from_quic(client_stream);
        let too_large = listing_message_of_size(LIMIT + 1);
        let largest = listing_message_of_size(LIMIT);
        let expected_entries = listing_entries(&largest.write_to_bytes().unwrap());

        let refused = sender.send(&too_large).await;
        sender
            .send(&largest)
            .await
            .expect("a listing of exactly the limit is accepted");
        let received = tokio::time::timeout(Duration::from_secs(10), receiver.next())
            .await
            .expect("the connection must stay usable");
        let bytes = received
            .expect("the connection was closed")
            .expect("the connection failed");

        assert_eq!(listing_entries(&bytes), expected_entries);
        assert!(
            refused.is_err(),
            "the oversize listing must be refused where the caller can still react"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_message_limit_is_reported_for_the_file_channel() {
        let Some((client_stream, _server_stream)) = application_stream_pair().await else {
            return;
        };
        assert_eq!(client_stream.file_message_limit(), 1024 * 1024);
        let stream = crate::Stream::from_quic(client_stream);
        assert_eq!(stream.file_message_limit(), Some(1024 * 1024));
    }

    /// Sends `blocks` file blocks of 128 KiB through the file channel and returns how long
    /// they took to arrive. The sender waits for room as a transfer does.
    async fn time_file_blocks(
        sender: QuicApplicationStream,
        receiver: QuicApplicationStream,
        blocks: usize,
    ) -> Duration {
        use crate::message_proto::{FileResponse, FileTransferBlock};

        const BLOCK: usize = 128 * 1024;
        let mut response = FileResponse::new();
        response.set_block(FileTransferBlock {
            id: 1,
            data: vec![0x5a; BLOCK].into(),
            ..Default::default()
        });
        let mut block = Message::new();
        block.set_file_response(response);

        let receive = tokio::spawn(async move {
            let mut stream = crate::Stream::from_quic(receiver);
            for _ in 0..blocks {
                stream.next().await.expect("open").expect("readable");
            }
            Instant::now()
        });
        let mut stream = crate::Stream::from_quic(sender);
        let started = Instant::now();
        for _ in 0..blocks {
            while !stream.file_send_ready() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            stream.send(&block).await.expect("queued");
        }
        let finished = tokio::time::timeout(Duration::from_secs(120), receive)
            .await
            .expect("receiver finished")
            .unwrap();
        finished - started
    }

    /// The achieved rate of `blocks` blocks with a cap of `kbps` must be the cap: not above
    /// it, and not far below it (the first block is free, and the clock of a loaded test
    /// machine is not exact).
    async fn assert_file_blocks_keep_the_cap(blocks: usize, kbps: u64) {
        let Some((client_stream, server_stream)) = application_stream_pair().await else {
            return;
        };
        client_stream.set_file_rate_ceiling_kbps(Some(kbps));
        assert_eq!(client_stream.file_rate_cap_kbps(), Some(kbps));
        let elapsed = time_file_blocks(client_stream, server_stream, blocks).await;
        let achieved_kbps = blocks as f64 * 128.0 * 1024.0 * 8.0 / elapsed.as_secs_f64() / 1e3;
        println!(
            "cap {} kbps: {} MiB in {:?} = {:.0} kbps",
            kbps,
            blocks / 8,
            elapsed,
            achieved_kbps
        );
        assert!(
            achieved_kbps <= kbps as f64 * 1.05 && achieved_kbps >= kbps as f64 * 0.85,
            "{:.0} kbps with a cap of {} kbps",
            achieved_kbps,
            kbps
        );
    }

    /// A number in the option is a cap, and the channel runs at it. The cap is far below
    /// what this channel carries over loopback in a test build (about 500 Mbit/s when the
    /// machine does nothing else), so it is the limiter and not the machine that sets the
    /// rate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_channel_runs_at_the_cap_that_is_set() {
        assert_file_blocks_keep_the_cap(64, 20_000).await;
    }

    /// 256 MiB at 80 Mbit/s. It takes about half a minute and wants the machine to itself,
    /// so it is run on request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn file_channel_runs_at_the_cap_that_is_set_for_256_mib() {
        assert_file_blocks_keep_the_cap(2048, 80_000).await;
    }

    /// The automatic mode on a real connection: no cap without video, the cap of the earlier
    /// builds when video starts, no cap again when it has stopped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn automatic_file_rate_follows_the_video() {
        let Some((client_stream, _server_stream)) = application_stream_pair().await else {
            return;
        };
        async fn cap_becomes(
            stream: &QuicApplicationStream,
            expected: Option<u64>,
            within: Duration,
        ) -> bool {
            let deadline = Instant::now() + within;
            while Instant::now() < deadline {
                if stream.file_rate_cap_kbps() == expected {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }
        // Both ends are automatic: nothing was agreed as a ceiling.
        assert_eq!(client_stream.file_rate_cap_kbps(), None);
        tokio::time::sleep(FILE_RATE_TICK * 2).await;
        assert_eq!(client_stream.file_rate_cap_kbps(), None, "no video, no cap");

        client_stream.metrics.note_video_activity();
        assert!(
            cap_becomes(&client_stream, Some(20_000), FILE_RATE_TICK * 4).await,
            "video started: {:?}",
            client_stream.file_rate_cap_kbps()
        );
        // Nothing is sent on the file channel, so the cap is not reached and stays.
        client_stream.metrics.note_video_activity();
        tokio::time::sleep(FILE_RATE_TICK * 2).await;
        assert_eq!(client_stream.file_rate_cap_kbps(), Some(20_000));

        assert!(
            cap_becomes(
                &client_stream,
                None,
                FILE_RATE_VIDEO_IDLE + FILE_RATE_TICK * 4
            )
            .await,
            "video stopped: {:?}",
            client_stream.file_rate_cap_kbps()
        );
    }

    /// Measurement, not a check: what the file channel carries over loopback without a cap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore]
    async fn measure_uncapped_file_channel_over_loopback() {
        let Some((client_stream, server_stream)) = application_stream_pair().await else {
            return;
        };
        client_stream.set_file_rate_ceiling_kbps(None);
        let blocks = 2048;
        let elapsed = time_file_blocks(client_stream, server_stream, blocks).await;
        println!(
            "uncapped: {} MiB in {:?} = {:.0} Mbit/s",
            blocks / 8,
            elapsed,
            blocks as f64 * 128.0 * 1024.0 * 8.0 / elapsed.as_secs_f64() / 1e6
        );
    }

    /// Two displays: a large frame queued first and small frames of the other display queued
    /// after it. The writer serves the tracks by bytes, so the small, later frames go out
    /// first. The receiver drops a frame whose id is not above the last completed one, so the
    /// ids on the wire must rise in the order of sending.
    #[tokio::test]
    async fn wire_frame_ids_rise_in_the_order_of_sending() {
        let slot = TrackLatestSlot::new(2);
        let mut enqueue_id = 0u64;
        let mut queue = |display: i32, stream: u64, size: usize| {
            enqueue_id += 1;
            let mut value = sized_video(display, stream, size);
            value.metadata.frame_id = enqueue_id;
            assert!(admit_video(&slot, value));
        };
        queue(0, 1, 1000);
        queue(1, 2, 100);
        let mut next_wire_frame_id = 1u64;
        let mut on_the_wire = Vec::new();
        let mut large_sent = false;
        for _ in 0..12 {
            let item = slot.take().await;
            let display = item.source_info.unwrap().key.display;
            on_the_wire.push(wire_frame_id(&item, &mut next_wire_frame_id));
            if display == 0 {
                large_sent = true;
                break;
            }
            queue(1, 2, 100);
        }
        assert!(large_sent, "the large frame was never served");
        assert!(on_the_wire.len() >= 3, "{:?}", on_the_wire);
        assert!(
            on_the_wire.windows(2).all(|pair| pair[0] < pair[1]),
            "ids on the wire in the order of sending: {:?}",
            on_the_wire
        );
    }

    /// Two displays. A frame is lost in reassembly; the datagram header does not say whose it
    /// was. The display that lost nothing must go on without a keyframe; the one that did is
    /// stopped by the gap in its own frame ids.
    #[test]
    fn reassembly_loss_stops_only_the_stream_that_shows_a_gap() {
        let (inbound, _inbound_rx) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(4);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let frame = |display: i32, stream_id: u64, frame_id: u64, keyframe: bool| VideoSourceInfo {
            key: VideoStreamKey { display, stream_id },
            frame_id,
            keyframe,
            codec: VideoCodec::H264,
        };
        {
            let mut recovery = recovery.lock().unwrap();
            assert_eq!(
                recovery.observe(frame(0, 7, 4, true), true),
                VideoReceiveDecision::Accept
            );
            assert_eq!(
                recovery.observe(frame(1, 8, 1, true), true),
                VideoReceiveDecision::Accept
            );
        }
        // Frame 5 of display 0 never completes.
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            true,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        let mut recovery = recovery.lock().unwrap();
        assert_eq!(
            recovery.observe(frame(1, 8, 2, false), true),
            VideoReceiveDecision::Accept,
            "the display that lost nothing"
        );
        assert_eq!(
            recovery.observe(frame(0, 7, 6, false), true),
            VideoReceiveDecision::SuppressAfterGap,
            "the display that lost frame 5"
        );
        assert!(recovery.stream_awaiting_keyframe(frame(0, 7, 6, false).key));
        assert!(!recovery.stream_awaiting_keyframe(frame(1, 8, 2, false).key));
    }

    /// With one stream the lost frame can only be its own: it is stopped at once, as before.
    #[test]
    fn reassembly_loss_with_one_stream_stops_it_at_once() {
        let (inbound, _inbound_rx) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(4);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let key = VideoStreamKey {
            display: 0,
            stream_id: 7,
        };
        recovery.lock().unwrap().observe(
            VideoSourceInfo {
                key,
                frame_id: 4,
                keyframe: true,
                codec: VideoCodec::H264,
            },
            true,
        );
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: None,
            dropped_keyframe: false,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            true,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        assert!(recovery.lock().unwrap().stream_awaiting_keyframe(key));
    }

    /// One H.264 stream is decoded from keyframe `keyframe_id` and has accepted the delta
    /// after it. Then the reassembler reports a frame it dropped incomplete, a delta that
    /// followed keyframe `lost_after_keyframe`. Returns whether the stream now waits for a
    /// keyframe, whether one was asked for, and what the next delta of the stream gets.
    fn one_stream_after_a_report_of_a_dropped_frame(
        keyframe_id: u64,
        lost_after_keyframe: u64,
        lost_keyframe: bool,
    ) -> (bool, bool, VideoReceiveDecision) {
        let (inbound, _inbound_rx) = mpsc::channel(4);
        let (control, mut control_rx) = mpsc::channel(4);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let frame = |frame_id: u64, keyframe: bool| VideoSourceInfo {
            key: VideoStreamKey {
                display: 0,
                stream_id: 7,
            },
            frame_id,
            keyframe,
            codec: VideoCodec::H264,
        };
        {
            let mut recovery = recovery.lock().unwrap();
            assert_eq!(
                recovery.observe(frame(keyframe_id, true), true),
                VideoReceiveDecision::Accept
            );
            assert_eq!(
                recovery.observe(frame(keyframe_id + 1, false), true),
                VideoReceiveDecision::Accept
            );
        }
        let outcome = super::super::video_datagram::VideoReassemblyOutcome {
            request_keyframe: true,
            dropped_frames: 1,
            frame: None,
            dropped_newest_timestamp_us: Some(lost_after_keyframe),
            dropped_keyframe: lost_keyframe,
        };
        assert!(handle_video_outcome(
            outcome,
            &super::super::video_datagram::VideoReassemblyStats::default(),
            &inbound,
            &control,
            true,
            true,
            &metrics,
            &recovery,
            Instant::now(),
            VIDEO_EPOCH_REORDER_MIN,
        ));
        let mut recovery = recovery.lock().unwrap();
        let waits = recovery.stream_awaiting_keyframe(frame(keyframe_id, true).key);
        let asked = control_rx.try_recv().is_ok();
        let next = recovery.observe(frame(keyframe_id + 2, false), true);
        (waits, asked, next)
    }

    /// The report of a dropped frame can come after the keyframe that repaired the loss: the
    /// reassembler waits for the rest of a frame before it gives it up, and meanwhile the
    /// gap was seen, a keyframe was asked for and has arrived. The stream decoded from that
    /// keyframe lost nothing: it must go on, and no second keyframe is asked for.
    #[test]
    fn late_report_of_a_frame_lost_before_the_current_keyframe_does_not_stop_the_stream() {
        let (waits, asked, next) = one_stream_after_a_report_of_a_dropped_frame(20, 10, false);
        assert!(
            !waits,
            "the stream was stopped for a frame of an older keyframe"
        );
        assert!(
            !asked,
            "a keyframe was asked for although the picture is whole"
        );
        assert_eq!(next, VideoReceiveDecision::Accept);
    }

    /// A frame lost after the keyframe the stream is decoded from stops it at once, without
    /// waiting for the gap in the frame ids to show.
    #[test]
    fn report_of_a_frame_lost_after_the_current_keyframe_stops_the_stream_at_once() {
        let (waits, asked, next) = one_stream_after_a_report_of_a_dropped_frame(20, 20, false);
        assert!(waits);
        assert!(asked);
        assert_eq!(next, VideoReceiveDecision::Suppress);
    }

    /// A delta that follows a keyframe still on its way: the stream shown now lost nothing.
    /// When that keyframe is here, the gap in the frame ids after it is what stops the stream.
    #[test]
    fn report_of_a_frame_lost_after_a_keyframe_still_on_its_way_does_not_stop_the_stream() {
        let (waits, asked, next) = one_stream_after_a_report_of_a_dropped_frame(20, 30, false);
        assert!(!waits);
        assert!(!asked);
        assert_eq!(next, VideoReceiveDecision::Accept);
    }

    /// A keyframe that was sent in datagrams and lost is always a loss of the stream shown
    /// now, whatever its timestamp field holds: the deltas after it cannot be decoded.
    #[test]
    fn report_of_a_dropped_keyframe_stops_the_stream() {
        let (waits, asked, next) = one_stream_after_a_report_of_a_dropped_frame(20, 10, true);
        assert!(waits);
        assert!(asked);
        assert_eq!(next, VideoReceiveDecision::Suppress);
    }

    /// The session of 2026-11-21 (revision 280, one H.264 stream at thirty frames a second),
    /// through the real reassembler. A datagram of a delta is lost. The next frame arrives a
    /// frame time later; the gap is seen, a keyframe is asked for and arrives about 110 ms
    /// after the loss. The reassembler must have reported the lost frame by then, and must
    /// not report it after the keyframe: a report that came then stopped the stream that had
    /// just recovered, and the host, which had just sent a keyframe, did not send another
    /// for three seconds.
    #[test]
    fn lost_delta_is_reported_at_once_and_not_after_the_keyframe_that_repaired_it() {
        use super::super::video_datagram::{
            fragment_video_frame, VideoFrameMetadata, VideoReassembler, VideoReassemblyConfig,
            VideoReassemblyOutcome,
        };
        let (inbound, _inbound_rx) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(8);
        let metrics = QuicApplicationMetrics::default();
        let recovery = Mutex::new(VideoReceiveRecovery::default());
        let key = VideoStreamKey {
            display: 0,
            stream_id: 7,
        };
        let frame = |frame_id: u64, keyframe: bool| VideoSourceInfo {
            key,
            frame_id,
            keyframe,
            codec: VideoCodec::H264,
        };
        // A delta on the wire: `wire_id` in the order of sending, the id of the keyframe it
        // follows where a frame without the barrier has its timestamp.
        let delta = |wire_id: u64, keyframe_id: u64, size: usize| {
            fragment_video_frame(
                [7; 16],
                1,
                42,
                VideoFrameMetadata {
                    frame_id: wire_id,
                    codec: VideoCodec::H264,
                    flags: 0,
                    presentation_timestamp_us: keyframe_id,
                },
                &vec![1; size],
                700,
            )
            .unwrap()
        };
        let mut reassembler = VideoReassembler::new(VideoReassemblyConfig {
            require_initial_keyframe: false,
            ..VideoReassemblyConfig::default()
        })
        .unwrap();
        let report = |outcome: VideoReassemblyOutcome, at: Instant| {
            // Only what the reassembler says about lost frames; the frames themselves are
            // handed to `observe` below.
            assert!(handle_video_outcome(
                VideoReassemblyOutcome {
                    frame: None,
                    ..outcome
                },
                &super::super::video_datagram::VideoReassemblyStats::default(),
                &inbound,
                &control,
                true,
                true,
                &metrics,
                &recovery,
                at,
                VIDEO_EPOCH_REORDER_MIN,
            ));
        };
        let start = Instant::now();
        let ms = Duration::from_millis;
        assert_eq!(
            recovery.lock().unwrap().observe(frame(4, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.lock().unwrap().observe(frame(5, false), true),
            VideoReceiveDecision::Accept
        );

        // Frame 6 (wire id 10) loses its last datagram.
        let lost = delta(10, 4, 3000);
        for packet in &lost[..lost.len() - 1] {
            report(reassembler.push(packet, start).unwrap(), start);
        }
        // Frame 7 (wire id 11) arrives whole, a frame time later.
        let mut reported_with_the_next_frame = 0;
        for packet in delta(11, 4, 1000) {
            let outcome = reassembler.push(&packet, start + ms(33)).unwrap();
            reported_with_the_next_frame += outcome.dropped_frames;
            report(outcome, start + ms(33));
        }
        assert_eq!(
            reported_with_the_next_frame, 1,
            "the lost frame is known when the next one is complete"
        );
        assert!(recovery.lock().unwrap().stream_awaiting_keyframe(key));

        // The keyframe that was asked for arrives 110 ms after the loss, and a delta after it.
        assert_eq!(
            recovery.lock().unwrap().observe(frame(10, true), true),
            VideoReceiveDecision::Accept
        );
        assert_eq!(
            recovery.lock().unwrap().observe(frame(11, false), true),
            VideoReceiveDecision::Accept
        );
        // The reassembler is asked every 25 ms; nothing it says now may stop the stream.
        for tick in 0..12u64 {
            let at = start + ms(115 + tick * 25);
            report(reassembler.expire(at), at);
        }
        assert!(
            !recovery.lock().unwrap().stream_awaiting_keyframe(key),
            "a late report stopped the stream after its keyframe had arrived"
        );
        assert_eq!(
            recovery.lock().unwrap().observe(frame(12, false), true),
            VideoReceiveDecision::Accept
        );
    }

    /// A burst of sound that ends: the last packets wait in the jitter buffer for the playout
    /// delay, but the buffer was only asked when a packet arrived. With nothing arriving after
    /// the burst, those packets were never played. Two packets, then silence: both must reach
    /// the session within a few ticks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn last_audio_packets_of_a_burst_are_delivered_without_a_next_packet() {
        let Some((client_stream, mut server_stream)) = application_stream_pair().await else {
            return;
        };
        let mut format = Message::new();
        let mut misc = Misc::new();
        misc.set_audio_format(AudioFormat {
            sample_rate: 48_000,
            channels: 2,
            ..Default::default()
        });
        format.set_misc(misc);
        client_stream
            .enqueue(Bytes::from(format.write_to_bytes().unwrap()))
            .unwrap();
        for value in 1..=2u8 {
            let mut audio = Message::new();
            audio.set_audio_frame(AudioFrame {
                data: Bytes::from(vec![value; 80]),
                ..Default::default()
            });
            client_stream
                .enqueue(Bytes::from(audio.write_to_bytes().unwrap()))
                .unwrap();
        }
        let mut delivered = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(300), async {
            while delivered.len() < 2 {
                let bytes = server_stream.next().await.unwrap().unwrap();
                if let Ok(message) = Message::parse_from_bytes(&bytes) {
                    if let Some(message::Union::AudioFrame(frame)) = message.union {
                        delivered.push(frame.data[0]);
                    }
                }
            }
        })
        .await;
        assert_eq!(
            delivered,
            vec![1, 2],
            "audio packets still held after the burst"
        );
        drop(client_stream);
    }

    /// Epoch 10 of stream 7 waits for its missing delta 11 when the keyframe of a recovery
    /// (20) arrives, just as the reorder window of the gap is over. The keyframe replaces the
    /// whole older epoch: that gap needs no keyframe of its own. Asking for one here put a
    /// needless request behind every such recovery.
    #[test]
    fn keyframe_of_a_stream_supersedes_a_gap_in_its_older_epoch() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        holdback.accept_keyframe(
            source_video(7, 10, true),
            Bytes::from_static(b"keyframe-10"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        let held = holdback.admit_delta(
            source_video(7, 12, false),
            10,
            Bytes::from_static(b"delta-12"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert_eq!(held.held_frames, 1);

        let recovered = holdback.accept_keyframe(
            source_video(7, 20, true),
            Bytes::from_static(b"keyframe-20"),
            now + VIDEO_EPOCH_REORDER_MIN,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert!(
            !recovered.recovery_required,
            "a keyframe was asked for although one had just arrived"
        );
        assert_eq!(
            recovered
                .ready
                .iter()
                .map(|(info, _)| info.frame_id)
                .collect::<Vec<_>>(),
            vec![20]
        );
    }

    /// A gap in another display's stream still asks for its keyframe.
    #[test]
    fn keyframe_of_one_display_does_not_hide_a_gap_of_another() {
        let now = Instant::now();
        let mut holdback = VideoEpochHoldback::default();
        holdback.accept_keyframe(
            source_video_for_display(1, 8, 30, true),
            Bytes::from_static(b"keyframe-30"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        holdback.admit_delta(
            source_video_for_display(1, 8, 32, false),
            30,
            Bytes::from_static(b"delta-32"),
            now,
            VIDEO_EPOCH_REORDER_MIN,
        );
        let other = holdback.accept_keyframe(
            source_video(7, 20, true),
            Bytes::from_static(b"keyframe-20"),
            now + VIDEO_EPOCH_REORDER_MIN,
            VIDEO_EPOCH_REORDER_MIN,
        );
        assert!(other.recovery_required, "the gap of display 1 was hidden");
        assert_eq!(other.gap_events, 1);
    }
}
