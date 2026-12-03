pub mod compress;
pub mod platform;
pub mod protos;
pub use bytes;
use config::Config;
pub use futures;
pub use protobuf;
pub use protos::message as message_proto;
pub use protos::rendezvous as rendezvous_proto;
use serde_derive::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, BufRead},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    time::{self, SystemTime, UNIX_EPOCH},
};
pub use tokio;
pub use tokio_util;
pub mod proxy;
pub mod socket_client;
pub mod tcp;
pub mod traffic;
pub mod udp;
pub use env_logger;
pub use log;
pub mod bytes_codec;
pub use anyhow::{self, bail};
pub use futures_util;
pub mod config;
pub mod resource_policy;
pub use resource_policy::{
    ResourceMode, OPTION_HOST_RESOURCE_MODE, OPTION_REMOTE_RESOURCE_MODE,
    OPTION_VIEWER_RESOURCE_MODE,
};
pub mod fs;
pub mod mem;
pub use lazy_static;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use mac_address;
pub use rand;
pub use regex;
pub use sodiumoxide;
pub use tokio_socks;
pub use tokio_socks::IntoTargetAddr;
pub use tokio_socks::TargetAddr;
pub mod password_security;
pub use chrono;
pub use directories_next;
pub use libc;
pub mod keyboard;
pub use base64;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use dlopen;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use machine_uid;
pub use serde_derive;
pub use serde_json;
pub use sha2;
pub use sysinfo;
pub use thiserror;
pub use toml;
pub use uuid;
pub mod fingerprint;
pub use flexi_logger;
pub mod stream;
pub mod transport;
#[cfg(feature = "webrtc")]
pub mod webrtc;
pub mod websocket;
#[cfg(any(target_os = "android", target_os = "ios"))]
pub use rustls_platform_verifier;
pub use stream::Stream;
pub use whoami;
pub mod tls;
pub mod verifier;
pub use async_recursion;
pub use libloading;
#[cfg(target_os = "linux")]
pub use users;
#[cfg(target_os = "linux")]
pub use x11;

pub type SessionID = uuid::Uuid;

const RUSTADMIN_REVISION_RAW: &str = include_str!("../rustadmin_revision.txt");

#[inline]
pub fn rustadmin_revision() -> &'static str {
    RUSTADMIN_REVISION_RAW.trim()
}

#[inline]
pub fn format_full_version(version: &str) -> String {
    format!("{version} rev {}", rustadmin_revision())
}

fn read_revision_file<P: AsRef<Path>>(path: P) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn build_rustadmin_revision() -> String {
    read_revision_file("rustadmin_revision.txt").unwrap_or_else(|| rustadmin_revision().to_owned())
}

#[inline]
pub async fn sleep(sec: f32) {
    tokio::time::sleep(time::Duration::from_secs_f32(sec)).await;
}

#[macro_export]
macro_rules! allow_err {
    ($e:expr) => {
        if let Err(err) = $e {
            log::debug!(
                "{:?}, {}:{}:{}:{}",
                err,
                module_path!(),
                file!(),
                line!(),
                column!()
            );
        } else {
        }
    };

    ($e:expr, $($arg:tt)*) => {
        if let Err(err) = $e {
            log::debug!(
                "{:?}, {}, {}:{}:{}:{}",
                err,
                format_args!($($arg)*),
                module_path!(),
                file!(),
                line!(),
                column!()
            );
        } else {
        }
    };
}

#[inline]
pub fn timeout<T: std::future::Future>(ms: u64, future: T) -> tokio::time::Timeout<T> {
    tokio::time::timeout(std::time::Duration::from_millis(ms), future)
}

pub type ResultType<F, E = anyhow::Error> = anyhow::Result<F, E>;

/// Certain router and firewalls scan the packet and if they
/// find an IP address belonging to their pool that they use to do the NAT mapping/translation, so here we mangle the ip address

pub struct AddrMangle();

#[inline]
pub fn try_into_v4(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) if !addr.ip().is_loopback() => {
            if let Some(v4) = v6.ip().to_ipv4() {
                SocketAddr::new(IpAddr::V4(v4), addr.port())
            } else {
                addr
            }
        }
        _ => addr,
    }
}

impl AddrMangle {
    pub fn encode(addr: SocketAddr) -> Vec<u8> {
        // not work with [:1]:<port>
        let addr = try_into_v4(addr);
        match addr {
            SocketAddr::V4(addr_v4) => {
                let tm = (SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or(std::time::Duration::ZERO)
                    .as_micros() as u32) as u128;
                let ip = u32::from_le_bytes(addr_v4.ip().octets()) as u128;
                let port = addr.port() as u128;
                let v = ((ip + tm) << 49) | (tm << 17) | (port + (tm & 0xFFFF));
                let bytes = v.to_le_bytes();
                let mut n_padding = 0;
                for i in bytes.iter().rev() {
                    if i == &0u8 {
                        n_padding += 1;
                    } else {
                        break;
                    }
                }
                bytes[..(16 - n_padding)].to_vec()
            }
            SocketAddr::V6(addr_v6) => {
                let mut x = addr_v6.ip().octets().to_vec();
                let port: [u8; 2] = addr_v6.port().to_le_bytes();
                x.push(port[0]);
                x.push(port[1]);
                x
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> SocketAddr {
        use std::convert::TryInto;

        if bytes.len() > 16 {
            if bytes.len() != 18 {
                return Config::get_any_listen_addr(false);
            }
            let tmp: [u8; 2] = bytes[16..].try_into().unwrap_or_default();
            let port = u16::from_le_bytes(tmp);
            let tmp: [u8; 16] = bytes[..16].try_into().unwrap_or_default();
            let ip = std::net::Ipv6Addr::from(tmp);
            return SocketAddr::new(IpAddr::V6(ip), port);
        }
        let mut padded = [0u8; 16];
        padded[..bytes.len()].copy_from_slice(bytes);
        let number = u128::from_le_bytes(padded);
        let tm = (number >> 17) & (u32::max_value() as u128);
        let ip = (((number >> 49) - tm) as u32).to_le_bytes();
        let port = (number & 0xFFFFFF) - (tm & 0xFFFF);
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port as u16,
        ))
    }
}

pub fn get_version_from_url(url: &str) -> String {
    let n = url.chars().count();
    let a = url.chars().rev().position(|x| x == '-');
    if let Some(a) = a {
        let b = url.chars().rev().position(|x| x == '.');
        if let Some(b) = b {
            if a > b {
                if url
                    .chars()
                    .skip(n - b)
                    .collect::<String>()
                    .parse::<i32>()
                    .is_ok()
                {
                    return url.chars().skip(n - a).collect();
                } else {
                    return url.chars().skip(n - a).take(a - b - 1).collect();
                }
            } else {
                return url.chars().skip(n - a).collect();
            }
        }
    }
    "".to_owned()
}

pub fn gen_version() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=../hbb_common/rustadmin_revision.txt");
    println!("cargo:rerun-if-changed=rustadmin_revision.txt");
    use std::io::prelude::*;
    let mut file = File::create("./src/version.rs").unwrap();
    let revision = build_rustadmin_revision();
    for line in read_lines("Cargo.toml").unwrap().flatten() {
        let ab: Vec<&str> = line.split('=').map(|x| x.trim()).collect();
        if ab.len() == 2 && ab[0] == "version" {
            let version = ab[1].trim_matches('"');
            file.write_all(
                format!(
                    "#[allow(dead_code)]\npub const VERSION: &str = {};\n#[allow(dead_code)]\npub const RUSTADMIN_REVISION: &str = \"{revision}\";\n#[allow(dead_code)]\npub const FULL_VERSION: &str = \"{version} rev {revision}\";\n",
                    ab[1]
                )
                .as_bytes(),
            )
                .ok();
            break;
        }
    }
    // generate build date
    let build_date = format!("{}", chrono::Local::now().format("%Y-%m-%d %H:%M"));
    file.write_all(
        format!("#[allow(dead_code)]\npub const BUILD_DATE: &str = \"{build_date}\";\n").as_bytes(),
    )
    .ok();
    file.sync_all().ok();
}

fn read_lines<P>(filename: P) -> io::Result<io::Lines<io::BufReader<File>>>
where
    P: AsRef<Path>,
{
    let file = File::open(filename)?;
    Ok(io::BufReader::new(file).lines())
}

pub fn is_valid_custom_id(id: &str) -> bool {
    regex::Regex::new(r"^[a-zA-Z][\w-]{5,15}$")
        .unwrap()
        .is_match(id)
}

// Support 1.1.10-1, the number after - is a patch version.
pub fn get_version_number(v: &str) -> i64 {
    let mut versions = v.split('-');

    let mut n = 0;

    // The first part is the version number.
    // 1.1.10 -> 1001100, 1.2.3 -> 1001030, multiple the last number by 10
    // to leave space for patch version.
    if let Some(v) = versions.next() {
        let mut last = 0;
        for x in v.split('.') {
            last = x.parse::<i64>().unwrap_or(0);
            n = n * 1000 + last;
        }
        n -= last;
        n += last * 10;
    }

    if let Some(v) = versions.next() {
        n += v.parse::<i64>().unwrap_or(0);
    }

    // Ignore the rest

    n
}

pub fn get_modified_time(path: &std::path::Path) -> SystemTime {
    std::fs::metadata(path)
        .map(|m| m.modified().unwrap_or(UNIX_EPOCH))
        .unwrap_or(UNIX_EPOCH)
}

pub fn get_created_time(path: &std::path::Path) -> SystemTime {
    std::fs::metadata(path)
        .map(|m| m.created().unwrap_or(UNIX_EPOCH))
        .unwrap_or(UNIX_EPOCH)
}

pub fn get_exe_time() -> SystemTime {
    std::env::current_exe().map_or(UNIX_EPOCH, |path| {
        let m = get_modified_time(&path);
        let c = get_created_time(&path);
        if m > c {
            m
        } else {
            c
        }
    })
}

/// Known cases where machine_uid::get() may fail:
/// - Windows shutdown: "The media is write protected. (os error 19)"
/// - macOS (hard to reproduce, reproduced at login screen): "No matching IOPlatformUUID in `ioreg -rd1 -c IOPlatformExpertDevice` command"
pub fn get_uuid() -> Vec<u8> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static CACHED_MACHINE_UID: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        // Throttle only applies to the fallback machine_uid::get() log below, not the Once::call_once retry logs.
        static LOG_COUNT: AtomicUsize = AtomicUsize::new(0);

        // Only macOS needs retry logic here because:
        // - macOS: in testing, only one failure occurred when reading at 50ms intervals, so retry helps
        // - Windows: failures during shutdown are persistent, retrying is pointless
        #[cfg(target_os = "macos")]
        {
            static INIT: std::sync::Once = std::sync::Once::new();
            INIT.call_once(|| {
                // Keep in sync with upstream handling:
                // https://github.com/rustdesk/rustdesk/blob/85db6779828349b23ca3eba91cc7cd36c5337797/src/common.rs#L822
                let username = whoami::username().trim_end_matches('\0').to_owned();
                let max_retries = if username == "root" { 16 } else { 8 };
                for i in 0..max_retries {
                    match machine_uid::get() {
                        Ok(id) => {
                            let _ = CACHED_MACHINE_UID.set(id.into());
                            return;
                        }
                        Err(e) => {
                            log::error!("Failed to get machine uid in macOS retry #{i}: {e}");
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            });
        }

        if let Some(uid) = CACHED_MACHINE_UID.get() {
            return uid.clone();
        }

        match machine_uid::get() {
            Ok(id) => {
                let uid: Vec<u8> = id.into();
                let _ = CACHED_MACHINE_UID.set(uid.clone());
                return uid;
            }
            Err(e) => {
                if LOG_COUNT
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                        (count < 30).then_some(count + 1)
                    })
                    .is_ok()
                {
                    log::error!("Failed to get machine uid: {e}");
                }
            }
        }
    }
    Config::get_key_pair().1
}

#[inline]
pub fn get_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0) as _
}

#[inline]
pub fn is_ipv4_str(id: &str) -> bool {
    if let Ok(reg) = regex::Regex::new(
        r"^(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(:\d+)?$",
    ) {
        reg.is_match(id)
    } else {
        false
    }
}

#[inline]
pub fn is_ipv6_str(id: &str) -> bool {
    if let Ok(reg) = regex::Regex::new(
        r"^((([a-fA-F0-9]{1,4}:{1,2})+[a-fA-F0-9]{1,4})|(\[([a-fA-F0-9]{1,4}:{1,2})+[a-fA-F0-9]{1,4}\]:\d+))$",
    ) {
        reg.is_match(id)
    } else {
        false
    }
}

#[inline]
pub fn is_ip_str(id: &str) -> bool {
    is_ipv4_str(id) || is_ipv6_str(id)
}

#[inline]
pub fn is_domain_port_str(id: &str) -> bool {
    // modified regex for RFC1123 hostname. check https://stackoverflow.com/a/106223 for original version for hostname.
    // according to [TLD List](https://data.iana.org/TLD/tlds-alpha-by-domain.txt) version 2023011700,
    // there is no digits in TLD, and length is 2~63.
    if let Ok(reg) = regex::Regex::new(
        r"(?i)^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z-]{0,61}[a-z]:\d{1,5}$",
    ) {
        reg.is_match(id)
    } else {
        false
    }
}

pub fn init_log(_is_async: bool, _name: &str) -> Option<flexi_logger::LoggerHandle> {
    static INIT: std::sync::Once = std::sync::Once::new();
    #[allow(unused_mut)]
    let mut logger_holder: Option<flexi_logger::LoggerHandle> = None;
    INIT.call_once(|| {
        #[cfg(debug_assertions)]
        {
            use env_logger::*;
            init_from_env(Env::default().filter_or(
                DEFAULT_FILTER_ENV,
                "info,quinn=info,reqwest=warn,rustls=warn,webrtc-sctp=warn,webrtc=warn",
            ));
        }
        #[cfg(not(debug_assertions))]
        {
            // https://docs.rs/flexi_logger/latest/flexi_logger/error_info/index.html#write
            // though async logger more efficient, but it also causes more problems, disable it for now
            let mut path = config::Config::log_path();
            #[cfg(target_os = "android")]
            if !config::Config::get_home().exists() {
                return;
            }
            if !_name.is_empty() {
                path.push(_name);
            }
            use flexi_logger::*;
            if let Ok(x) = Logger::try_with_env_or_str(
                "debug,quinn=info,reqwest=warn,rustls=warn,webrtc-sctp=warn,webrtc=warn",
            ) {
                logger_holder = x
                    .log_to_file(FileSpec::default().directory(path))
                    .write_mode(if _is_async {
                        WriteMode::Async
                    } else {
                        WriteMode::Direct
                    })
                    .format(opt_format)
                    .rotate(
                        Criterion::Age(Age::Day),
                        Naming::Timestamps,
                        Cleanup::KeepLogFiles(31),
                    )
                    .start()
                    .ok();
            }
        }
    });
    logger_holder
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct VersionCheckRequest {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub device_id: Vec<u8>,
    #[serde(default)]
    pub typ: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct VersionCheckResponse {
    #[serde(default)]
    pub url: String,
}

pub const VER_TYPE_RUSTDESK_CLIENT: &str = "rustdesk-client";
pub const VER_TYPE_RUSTDESK_SERVER: &str = "rustdesk-server";

pub fn version_check_request(typ: String) -> (VersionCheckRequest, String) {
    use sysinfo::{System, SystemExt};
    let system = System::new();
    let os = system.distribution_id();
    let os_version = system.os_version().unwrap_or_default();
    let arch = std::env::consts::ARCH.to_string();
    #[allow(deprecated)]
    let device_id = fingerprint::get_fingerprint(None, None);
    (
        VersionCheckRequest {
            os,
            os_version,
            arch,
            device_id,
            typ,
        },
        config::Config::get_bootstrap_update_server(),
    )
}

pub fn time_based_rand() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let mut x = nanos as u64;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;

    (x % 32768) as u32
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        message_proto::{
            message, misc, option_message, Message, Misc, OptionMessage, SupportedDecoding,
            SupportedEncoding, TestDelay, VideoFeedback, VideoFrame,
        },
        protobuf::Message as _,
    };

    #[test]
    fn video_frame_metadata_and_feedback_round_trip() {
        let mut frame_message = Message::new();
        frame_message.set_video_frame(VideoFrame {
            display: 2,
            stream_id: 7,
            frame_id: 11,
            capture_time_ms: 23,
            ..Default::default()
        });
        let decoded = Message::parse_from_bytes(&frame_message.write_to_bytes().unwrap()).unwrap();
        let Some(message::Union::VideoFrame(frame)) = decoded.union else {
            panic!("missing video frame");
        };
        assert_eq!((frame.display, frame.stream_id, frame.frame_id), (2, 7, 11));
        assert_eq!(frame.capture_time_ms, 23);

        let mut misc_message = Misc::new();
        misc_message.set_video_feedback(VideoFeedback {
            stream_id: 7,
            display: 2,
            received_frame_id: 11,
            decoded_frame_id: 10,
            render_submitted_frame_id: 10,
            display_refresh_millihz: 120_000,
            presentation_late_frames: 2,
            presentation_dropped_frames: 1,
            presentation_jitter_p95_us: 1_500,
            ..Default::default()
        });
        let mut feedback_message = Message::new();
        feedback_message.set_misc(misc_message);
        let decoded =
            Message::parse_from_bytes(&feedback_message.write_to_bytes().unwrap()).unwrap();
        let Some(message::Union::Misc(misc)) = decoded.union else {
            panic!("missing misc message");
        };
        let Some(misc::Union::VideoFeedback(feedback)) = misc.union else {
            panic!("missing video feedback");
        };
        assert_eq!(feedback.stream_id, 7);
        assert_eq!(feedback.render_submitted_frame_id, 10);
        assert_eq!(feedback.display_refresh_millihz, 120_000);
        assert_eq!(feedback.presentation_late_frames, 2);
        assert_eq!(feedback.presentation_dropped_frames, 1);
        assert_eq!(feedback.presentation_jitter_p95_us, 1_500);

        let decoding = SupportedDecoding {
            video_feedback: true,
            ..Default::default()
        };
        let decoded =
            SupportedDecoding::parse_from_bytes(&decoding.write_to_bytes().unwrap()).unwrap();
        assert!(decoded.video_feedback);

        let delay = TestDelay {
            video_delivery_phase: "recovering".to_owned(),
            video_recovery_count: 3,
            video_stall_ms: 750,
            requested_video_profile: "movie".to_owned(),
            effective_video_profile: "movie-full".to_owned(),
            target_fps: 60,
            pacing_fps: 30,
            encoded_fps_x100: 2_997,
            host_pipeline_p95_us: 12_000,
            movie_fallback_reason: "none".to_owned(),
            movie_playout_delay_ms: 50,
            ..Default::default()
        };
        let decoded = TestDelay::parse_from_bytes(&delay.write_to_bytes().unwrap()).unwrap();
        assert_eq!(decoded.video_delivery_phase, "recovering");
        assert_eq!(decoded.video_recovery_count, 3);
        assert_eq!(decoded.video_stall_ms, 750);
        assert_eq!(decoded.requested_video_profile, "movie");
        assert_eq!(decoded.effective_video_profile, "movie-full");
        assert_eq!(decoded.target_fps, 60);
        assert_eq!(decoded.pacing_fps, 30);
        assert_eq!(decoded.encoded_fps_x100, 2_997);
        assert_eq!(decoded.host_pipeline_p95_us, 12_000);
        assert_eq!(decoded.movie_fallback_reason, "none");
        assert_eq!(decoded.movie_playout_delay_ms, 50);

        let options = OptionMessage {
            video_profile: option_message::VideoProfile::VideoProfileMovie.into(),
            ..Default::default()
        };
        let decoded = OptionMessage::parse_from_bytes(&options.write_to_bytes().unwrap()).unwrap();
        assert_eq!(
            decoded.video_profile.enum_value_or_default(),
            option_message::VideoProfile::VideoProfileMovie
        );

        let encoding = SupportedEncoding {
            movie_mode: true,
            ..Default::default()
        };
        let decoded =
            SupportedEncoding::parse_from_bytes(&encoding.write_to_bytes().unwrap()).unwrap();
        assert!(decoded.movie_mode);
    }

    #[test]
    fn text_profile_fields_round_trip_and_default_to_unset() {
        let options = OptionMessage {
            video_profile: option_message::VideoProfile::VideoProfileText.into(),
            text_grayscale: option_message::BoolOption::Yes.into(),
            text_bitrate_kbps: 800,
            ..Default::default()
        };
        let decoded = OptionMessage::parse_from_bytes(&options.write_to_bytes().unwrap()).unwrap();
        assert_eq!(
            decoded.video_profile.enum_value_or_default(),
            option_message::VideoProfile::VideoProfileText
        );
        assert_eq!(
            decoded.text_grayscale.enum_value_or_default(),
            option_message::BoolOption::Yes
        );
        assert_eq!(decoded.text_bitrate_kbps, 800);

        let empty = OptionMessage::parse_from_bytes(&[]).unwrap();
        assert_eq!(
            empty.text_grayscale.enum_value_or_default(),
            option_message::BoolOption::NotSet
        );
        assert_eq!(empty.text_bitrate_kbps, 0);

        let encoding = SupportedEncoding {
            text_mode: true,
            ..Default::default()
        };
        let decoded =
            SupportedEncoding::parse_from_bytes(&encoding.write_to_bytes().unwrap()).unwrap();
        assert!(decoded.text_mode);
        assert!(!SupportedEncoding::parse_from_bytes(&[]).unwrap().text_mode);
    }

    #[test]
    fn omitted_and_unknown_movie_profile_values_remain_detectable() {
        let decoded = OptionMessage::parse_from_bytes(&[]).unwrap();
        assert_eq!(
            decoded.video_profile.enum_value_or_default(),
            option_message::VideoProfile::VideoProfileNotSet
        );

        let decoded = OptionMessage::parse_from_bytes(&[0xa8, 0x01, 99]).unwrap();
        assert!(decoded.video_profile.enum_value().is_err());
        assert_eq!(
            decoded.video_profile.enum_value_or_default(),
            option_message::VideoProfile::VideoProfileNotSet
        );

        let standard = OptionMessage {
            video_profile: option_message::VideoProfile::VideoProfileStandard.into(),
            ..Default::default()
        };
        let standard =
            OptionMessage::parse_from_bytes(&standard.write_to_bytes().unwrap()).unwrap();
        assert_eq!(
            standard.video_profile.enum_value_or_default(),
            option_message::VideoProfile::VideoProfileStandard
        );

        let encoding = SupportedEncoding::parse_from_bytes(&[]).unwrap();
        assert!(!encoding.movie_mode);
        let feedback = VideoFeedback::parse_from_bytes(&[]).unwrap();
        assert_eq!(feedback.display_refresh_millihz, 0);
        assert_eq!(feedback.presentation_late_frames, 0);
        let delay = TestDelay::parse_from_bytes(&[]).unwrap();
        assert!(delay.requested_video_profile.is_empty());
        assert_eq!(delay.pacing_fps, 0);
    }

    #[test]
    fn test_read_revision_file() {
        let path = std::env::temp_dir().join(format!(
            "rustadmin_revision_test_{}_{}",
            std::process::id(),
            time_based_rand()
        ));

        std::fs::write(&path, " 123 \n").unwrap();
        assert_eq!(read_revision_file(&path), Some("123".to_owned()));

        std::fs::write(&path, " \n\t").unwrap();
        assert_eq!(read_revision_file(&path), None);

        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_revision_file(&path), None);
    }

    #[test]
    fn test_mangle() {
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 16, 32), 21116));
        assert_eq!(addr, AddrMangle::decode(&AddrMangle::encode(addr)));

        let addr = "[2001:db8::1]:8080".parse::<SocketAddr>().unwrap();
        assert_eq!(addr, AddrMangle::decode(&AddrMangle::encode(addr)));

        let addr = "[2001:db8:ff::1111]:80".parse::<SocketAddr>().unwrap();
        assert_eq!(addr, AddrMangle::decode(&AddrMangle::encode(addr)));
    }

    #[test]
    fn test_allow_err() {
        allow_err!(Err("test err") as Result<(), &str>);
        allow_err!(
            Err("test err with msg") as Result<(), &str>,
            "prompt {}",
            "failed"
        );
    }

    #[test]
    fn test_ipv6() {
        assert!(is_ipv6_str("1:2:3"));
        assert!(is_ipv6_str("[ab:2:3]:12"));
        assert!(is_ipv6_str("[ABEF:2a:3]:12"));
        assert!(!is_ipv6_str("[ABEG:2a:3]:12"));
        assert!(!is_ipv6_str("1[ab:2:3]:12"));
        assert!(!is_ipv6_str("1.1.1.1"));
        assert!(is_ip_str("1.1.1.1"));
        assert!(!is_ipv6_str("1:2:"));
        assert!(is_ipv6_str("1:2::0"));
        assert!(is_ipv6_str("[1:2::0]:1"));
        assert!(!is_ipv6_str("[1:2::0]:"));
        assert!(!is_ipv6_str("1:2::0]:1"));
    }

    #[test]
    fn test_ipv4() {
        assert!(is_ipv4_str("1.2.3.4"));
        assert!(is_ipv4_str("1.2.3.4:90"));
        assert!(is_ipv4_str("192.168.0.1"));
        assert!(is_ipv4_str("0.0.0.0"));
        assert!(is_ipv4_str("255.255.255.255"));
        assert!(!is_ipv4_str("256.0.0.0"));
        assert!(!is_ipv4_str("256.256.256.256"));
        assert!(!is_ipv4_str("1:2:"));
        assert!(!is_ipv4_str("192.168.0.256"));
        assert!(!is_ipv4_str("192.168.0.1/24"));
        assert!(!is_ipv4_str("192.168.0."));
        assert!(!is_ipv4_str("192.168..1"));
    }

    #[test]
    fn test_hostname_port() {
        assert!(!is_domain_port_str("a:12"));
        assert!(!is_domain_port_str("a.b.c:12"));
        assert!(is_domain_port_str("test.com:12"));
        assert!(is_domain_port_str("test-UPPER.com:12"));
        assert!(is_domain_port_str("some-other.domain.com:12"));
        assert!(!is_domain_port_str("under_score:12"));
        assert!(!is_domain_port_str("a@bc:12"));
        assert!(!is_domain_port_str("1.1.1.1:12"));
        assert!(!is_domain_port_str("1.2.3:12"));
        assert!(!is_domain_port_str("1.2.3.45:12"));
        assert!(!is_domain_port_str("a.b.c:123456"));
        assert!(!is_domain_port_str("---:12"));
        assert!(!is_domain_port_str(".:12"));
        // todo: should we also check for these edge cases?
        // out-of-range port
        assert!(is_domain_port_str("test.com:0"));
        assert!(is_domain_port_str("test.com:98989"));
    }

    #[test]
    fn test_mangle2() {
        let addr = "[::ffff:127.0.0.1]:8080".parse().unwrap();
        let addr_v4 = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(AddrMangle::decode(&AddrMangle::encode(addr)), addr_v4);
        assert_eq!(
            AddrMangle::decode(&AddrMangle::encode("[::127.0.0.1]:8080".parse().unwrap())),
            addr_v4
        );
        assert_eq!(AddrMangle::decode(&AddrMangle::encode(addr_v4)), addr_v4);
        let addr_v6 = "[ef::fe]:8080".parse().unwrap();
        assert_eq!(AddrMangle::decode(&AddrMangle::encode(addr_v6)), addr_v6);
        let addr_v6 = "[::1]:8080".parse().unwrap();
        assert_eq!(AddrMangle::decode(&AddrMangle::encode(addr_v6)), addr_v6);
    }

    #[test]
    fn test_get_version_number() {
        assert_eq!(get_version_number("1.1.10"), 1001100);
        assert_eq!(get_version_number("1.1.10-1"), 1001101);
        assert_eq!(get_version_number("1.1.11-1"), 1001111);
        assert_eq!(get_version_number("1.2.3"), 1002030);
    }

    /// The fingerprint cache is one `static mut HashMap`, and the update checks call
    /// `get_fingerprint` from threads of their own. Two inserts at once into a `HashMap` are a
    /// data race: here many threads ask for many different parameter sets at the same time,
    /// and every thread must get the same answer for the same set.
    #[test]
    fn fingerprints_asked_for_from_many_threads_at_once_are_right() {
        use crate::fingerprint::get_fingerprint;
        let names = [
            "eol",
            "endianness",
            "brand",
            "speed_max",
            "cores",
            "physical_cores",
            "mem_total",
            "platform",
            "arch",
            "id",
            "addr",
        ];
        let subset = |mask: u32| -> Vec<String> {
            names
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, name)| name.to_string())
                .collect()
        };
        // The first call fills the system information and creates the cache.
        let _ = get_fingerprint(Some(subset(1)), None);
        let masks: Vec<u32> = (2..(1u32 << names.len())).collect();
        let answers: Vec<Vec<(u32, Vec<u8>)>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8u32)
                .map(|worker| {
                    let masks = &masks;
                    scope.spawn(move || {
                        let mut seen = Vec::new();
                        for index in 0..masks.len() {
                            // Each worker walks the masks in its own order.
                            let mask = masks[(index * 7 + worker as usize * 131) % masks.len()];
                            seen.push((mask, get_fingerprint(Some(subset(mask)), None)));
                        }
                        seen
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect()
        });
        // Every worker got the same answer for the same parameters.
        let mut first = std::collections::HashMap::new();
        for (mask, fingerprint) in answers.into_iter().flatten() {
            let expected = first.entry(mask).or_insert_with(|| fingerprint.clone());
            assert_eq!(&fingerprint, expected, "mask {:#x}", mask);
        }
    }
}
