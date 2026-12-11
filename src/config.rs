use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::Result;
use bytes::Bytes;
use rand::Rng;
use serde as de;
use serde_derive::{Deserialize, Serialize};
use serde_json;
use sha2::{Digest, Sha256};
use sodiumoxide::base64;
use sodiumoxide::crypto::sign;

use crate::{
    compress::{compress, decompress_limited},
    log,
    password_security::{
        decrypt_str_or_original, decrypt_vec_or_original, encrypt_str_or_original,
        encrypt_vec_or_original, symmetric_crypt,
    },
};

pub const RENDEZVOUS_TIMEOUT: u64 = 12_000;
pub const CONNECT_TIMEOUT: u64 = 18_000;
pub const READ_TIMEOUT: u64 = 18_000;
// https://github.com/quic-go/quic-go/issues/525#issuecomment-294531351
// https://datatracker.ietf.org/doc/html/draft-hamilton-early-deployment-quic-00#section-6.10
// 15 seconds is recommended by quic, though oneSIP recommend 25 seconds,
// https://www.onsip.com/voip-resources/voip-fundamentals/what-is-nat-keepalive
pub const REG_INTERVAL: i64 = 15_000;
pub const COMPRESS_LEVEL: i32 = 3;
const CONFIG_DECOMPRESS_MAX_LEN: usize = 64 * 1024 * 1024;
const SERIAL: i32 = 3;
const PASSWORD_ENC_VERSION: &str = "00";
pub const ENCRYPT_MAX_LEN: usize = 128; // used for password, pin, etc, not for all

const PERMANENT_PASSWORD_HASH_PREFIX: &str = "01";
const PERMANENT_PASSWORD_H1_LEN: usize = 32;
const DEFAULT_SALT_LEN: usize = 32;

fn is_permanent_password_hashed_storage(v: &str) -> bool {
    decode_permanent_password_h1_from_storage(v).is_some()
}

pub fn compute_permanent_password_h1(
    password: &str,
    salt: &str,
) -> [u8; PERMANENT_PASSWORD_H1_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(salt.as_bytes());
    let out = hasher.finalize();
    let mut h1 = [0u8; PERMANENT_PASSWORD_H1_LEN];
    h1.copy_from_slice(&out[..PERMANENT_PASSWORD_H1_LEN]);
    h1
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    sodiumoxide::utils::memcmp(a, b)
}

fn encode_permanent_password_storage_from_h1(h1: &[u8; PERMANENT_PASSWORD_H1_LEN]) -> String {
    PERMANENT_PASSWORD_HASH_PREFIX.to_owned() + &base64::encode(h1, base64::Variant::Original)
}

pub fn decode_permanent_password_h1_from_storage(
    storage: &str,
) -> Option<[u8; PERMANENT_PASSWORD_H1_LEN]> {
    let encoded = storage.strip_prefix(PERMANENT_PASSWORD_HASH_PREFIX)?;

    let v = base64::decode(encoded.as_bytes(), base64::Variant::Original).ok()?;
    if v.len() != PERMANENT_PASSWORD_H1_LEN {
        return None;
    }
    let mut h1 = [0u8; PERMANENT_PASSWORD_H1_LEN];
    h1.copy_from_slice(&v[..PERMANENT_PASSWORD_H1_LEN]);
    Some(h1)
}

// If password is empty or not hashed storage, it's safe to update salt.
fn password_is_empty_or_not_hashed(permanent_password_storage: &str) -> bool {
    permanent_password_storage.is_empty()
        || !is_permanent_password_hashed_storage(permanent_password_storage)
}

#[cfg(target_os = "macos")]
lazy_static::lazy_static! {
    pub static ref ORG: RwLock<String> = RwLock::new("io.github.rustadministrator".to_owned());
}

type Size = (i32, i32, i32, i32);
type KeyPair = (Vec<u8>, Vec<u8>);

static CONFIG_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

lazy_static::lazy_static! {
    static ref CONFIG: RwLock<Config> = {
        let config = Config::load();
        CONFIG_INITIALIZED.store(true, std::sync::atomic::Ordering::Release);
        RwLock::new(config)
    };
    static ref CONFIG2: RwLock<Config2> = RwLock::new(Config2::load());
    static ref BOOTSTRAP_CONFIG: RwLock<BootstrapConfig> = RwLock::new(BootstrapConfig::load());
    static ref LOCAL_CONFIG: RwLock<LocalConfig> = RwLock::new(LocalConfig::load());
    static ref STATUS: RwLock<Status> = RwLock::new(Status::load());
    static ref TRUSTED_DEVICES: RwLock<(Vec<TrustedDevice>, bool)> = Default::default();
    static ref PAIRED_VIEWERS: RwLock<(Vec<PairedViewer>, bool)> = Default::default();
    static ref ONLINE: Mutex<HashMap<String, i64>> = Default::default();
    pub static ref PROD_RENDEZVOUS_SERVER: RwLock<String> = RwLock::new("".to_owned());
    pub static ref EXE_RENDEZVOUS_SERVER: RwLock<String> = Default::default();
    pub static ref APP_NAME: RwLock<String> = RwLock::new("RustAdmin".to_owned());
    static ref KEY_PAIR: Mutex<Option<KeyPair>> = Default::default();
    static ref USER_DEFAULT_CONFIG: RwLock<(UserDefaultConfig, Instant)> = RwLock::new((UserDefaultConfig::load(), Instant::now()));
    pub static ref NEW_STORED_PEER_CONFIG: Mutex<HashSet<String>> = Default::default();
    pub static ref DEFAULT_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref HARD_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref BUILTIN_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
}

#[cfg(test)]
lazy_static::lazy_static! {
    static ref CONFIG_TEST_MUTEX: Mutex<()> = Default::default();
}

#[cfg(test)]
pub(crate) struct TestConfigGuard {
    _guard: std::sync::MutexGuard<'static, ()>,
    config: Config,
    config2: Config2,
    key_pair: Option<KeyPair>,
    paired_viewers: (Vec<PairedViewer>, bool),
    bootstrap_config: BootstrapConfig,
    local_config: LocalConfig,
    user_default_config: UserDefaultConfig,
    exe_rendezvous_server: String,
    prod_rendezvous_server: String,
    online: HashMap<String, i64>,
    default_settings: HashMap<String, String>,
    overwrite_settings: HashMap<String, String>,
    default_local_settings: HashMap<String, String>,
    overwrite_local_settings: HashMap<String, String>,
    default_display_settings: HashMap<String, String>,
    overwrite_display_settings: HashMap<String, String>,
    hard_settings: HashMap<String, String>,
    builtin_settings: HashMap<String, String>,
}

#[cfg(test)]
impl Drop for TestConfigGuard {
    fn drop(&mut self) {
        *CONFIG.write().unwrap() = self.config.clone();
        *KEY_PAIR.lock().unwrap() = self.key_pair.clone();
        let config2_changed = CONFIG2.read().unwrap().clone() != self.config2;
        *CONFIG2.write().unwrap() = self.config2.clone();
        *PAIRED_VIEWERS.write().unwrap() = self.paired_viewers.clone();
        if config2_changed {
            CONFIG2.read().unwrap().store();
        }
        *BOOTSTRAP_CONFIG.write().unwrap() = self.bootstrap_config.clone();
        *LOCAL_CONFIG.write().unwrap() = self.local_config.clone();
        *USER_DEFAULT_CONFIG.write().unwrap() = (self.user_default_config.clone(), Instant::now());
        *EXE_RENDEZVOUS_SERVER.write().unwrap() = self.exe_rendezvous_server.clone();
        *PROD_RENDEZVOUS_SERVER.write().unwrap() = self.prod_rendezvous_server.clone();
        *ONLINE.lock().unwrap() = self.online.clone();
        *DEFAULT_SETTINGS.write().unwrap() = self.default_settings.clone();
        *OVERWRITE_SETTINGS.write().unwrap() = self.overwrite_settings.clone();
        *DEFAULT_LOCAL_SETTINGS.write().unwrap() = self.default_local_settings.clone();
        *OVERWRITE_LOCAL_SETTINGS.write().unwrap() = self.overwrite_local_settings.clone();
        *DEFAULT_DISPLAY_SETTINGS.write().unwrap() = self.default_display_settings.clone();
        *OVERWRITE_DISPLAY_SETTINGS.write().unwrap() = self.overwrite_display_settings.clone();
        *HARD_SETTINGS.write().unwrap() = self.hard_settings.clone();
        *BUILTIN_SETTINGS.write().unwrap() = self.builtin_settings.clone();
    }
}

#[cfg(test)]
pub(crate) fn lock_test_config() -> TestConfigGuard {
    let guard = CONFIG_TEST_MUTEX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    TestConfigGuard {
        _guard: guard,
        config: CONFIG.read().unwrap().clone(),
        config2: CONFIG2.read().unwrap().clone(),
        key_pair: KEY_PAIR.lock().unwrap().clone(),
        paired_viewers: PAIRED_VIEWERS.read().unwrap().clone(),
        bootstrap_config: BOOTSTRAP_CONFIG.read().unwrap().clone(),
        local_config: LOCAL_CONFIG.read().unwrap().clone(),
        user_default_config: USER_DEFAULT_CONFIG.read().unwrap().0.clone(),
        exe_rendezvous_server: EXE_RENDEZVOUS_SERVER.read().unwrap().clone(),
        prod_rendezvous_server: PROD_RENDEZVOUS_SERVER.read().unwrap().clone(),
        online: ONLINE.lock().unwrap().clone(),
        default_settings: DEFAULT_SETTINGS.read().unwrap().clone(),
        overwrite_settings: OVERWRITE_SETTINGS.read().unwrap().clone(),
        default_local_settings: DEFAULT_LOCAL_SETTINGS.read().unwrap().clone(),
        overwrite_local_settings: OVERWRITE_LOCAL_SETTINGS.read().unwrap().clone(),
        default_display_settings: DEFAULT_DISPLAY_SETTINGS.read().unwrap().clone(),
        overwrite_display_settings: OVERWRITE_DISPLAY_SETTINGS.read().unwrap().clone(),
        hard_settings: HARD_SETTINGS.read().unwrap().clone(),
        builtin_settings: BUILTIN_SETTINGS.read().unwrap().clone(),
    }
}

#[cfg(target_os = "android")]
lazy_static::lazy_static! {
    pub static ref ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
}

lazy_static::lazy_static! {
    pub static ref APP_DIR: RwLock<String> = Default::default();
}

#[cfg(any(target_os = "android", target_os = "ios"))]
lazy_static::lazy_static! {
    pub static ref APP_HOME_DIR: RwLock<String> = Default::default();
}

pub const LINK_DOCS_HOME: &str = "https://rustdesk.com/docs/en/";
pub const LINK_DOCS_X11_REQUIRED: &str = "https://rustdesk.com/docs/en/manual/linux/#x11-required";
pub const LINK_HEADLESS_LINUX_SUPPORT: &str =
    "https://github.com/rustdesk/rustdesk/wiki/Headless-Linux-Support";

lazy_static::lazy_static! {
    pub static ref HELPER_URL: HashMap<&'static str, &'static str> = HashMap::from([
        ("rustdesk docs home", LINK_DOCS_HOME),
        ("rustdesk docs x11-required", LINK_DOCS_X11_REQUIRED),
        ("rustdesk x11 headless", LINK_HEADLESS_LINUX_SUPPORT),
        ]);
}

const NUM_CHARS: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

const CHARS: &[char] = &[
    '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k',
    'm', 'n', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
];

pub const RENDEZVOUS_PORT: i32 = 21116;
pub const RELAY_PORT: i32 = 21117;
pub const WS_RENDEZVOUS_PORT: i32 = 21118;
pub const WS_RELAY_PORT: i32 = 21119;

macro_rules! serde_field_string {
    ($default_func:ident, $de_func:ident, $default_expr:expr) => {
        fn $default_func() -> String {
            $default_expr
        }

        fn $de_func<'de, D>(deserializer: D) -> Result<String, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            let s: String =
                de::Deserialize::deserialize(deserializer).unwrap_or(Self::$default_func());
            if s.is_empty() {
                return Ok(Self::$default_func());
            }
            Ok(s)
        }
    };
}

macro_rules! serde_field_bool {
    ($struct_name: ident, $field_name: literal, $func: ident, $default: literal) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct $struct_name {
            #[serde(default = $default, rename = $field_name, deserialize_with = "deserialize_bool")]
            pub v: bool,
        }
        impl Default for $struct_name {
            fn default() -> Self {
                Self { v: Self::$func() }
            }
        }
        impl $struct_name {
            pub fn $func() -> bool {
                UserDefaultConfig::read($field_name) == "Y"
            }
        }
        impl Deref for $struct_name {
            type Target = bool;

            fn deref(&self) -> &Self::Target {
                &self.v
            }
        }
        impl DerefMut for $struct_name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.v
            }
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetworkType {
    Direct,
    ProxySocks,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "deserialize_string"
    )]
    pub id: String, // use
    #[serde(default, deserialize_with = "deserialize_string")]
    enc_id: String, // store
    #[serde(default, deserialize_with = "deserialize_string")]
    password: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    salt: String,
    #[serde(default, deserialize_with = "deserialize_keypair")]
    key_pair: KeyPair, // sk, pk
    #[serde(default, deserialize_with = "deserialize_bool")]
    key_confirmed: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_bool")]
    keys_confirmed: HashMap<String, bool>,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize, Clone)]
pub struct Socks5Server {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub proxy: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub password: String,
}

// more variable configs
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config2 {
    #[serde(default, deserialize_with = "deserialize_string")]
    rendezvous_server: String,
    #[serde(default, deserialize_with = "deserialize_i32")]
    nat_type: i32,
    #[serde(default, deserialize_with = "deserialize_i32")]
    serial: i32,
    #[serde(default, deserialize_with = "deserialize_string")]
    unlock_pin: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    trusted_devices: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    paired_viewers: String,

    #[serde(default)]
    socks: Option<Socks5Server>,

    // the other scalar value must before this
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub options: HashMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct BootstrapConfig {
    #[serde(
        rename = "rendezvous-server",
        default,
        deserialize_with = "deserialize_string"
    )]
    rendezvous_server: String,
    #[serde(
        rename = "rendezvous-servers",
        default,
        deserialize_with = "deserialize_vec_string"
    )]
    rendezvous_servers: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string")]
    key: String,
    #[serde(
        rename = "api-server",
        default,
        deserialize_with = "deserialize_string"
    )]
    api_server: String,
    #[serde(
        rename = "update-server",
        default,
        deserialize_with = "deserialize_string"
    )]
    update_server: String,
    #[serde(
        rename = "trusted-peers",
        default,
        deserialize_with = "deserialize_hashmap_string_string"
    )]
    trusted_peers: HashMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Resolution {
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PeerConfig {
    #[serde(default, deserialize_with = "deserialize_vec_u8")]
    pub password: Vec<u8>,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_ft: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_pf: Size,
    #[serde(
        default = "PeerConfig::default_view_style",
        deserialize_with = "PeerConfig::deserialize_view_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub view_style: String,
    // Image scroll style, scrolledge, scrollbar or scroll auto
    #[serde(
        default = "PeerConfig::default_scroll_style",
        deserialize_with = "PeerConfig::deserialize_scroll_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub scroll_style: String,
    #[serde(
        default = "PeerConfig::default_edge_scroll_edge_thickness",
        deserialize_with = "PeerConfig::deserialize_edge_scroll_edge_thickness"
    )]
    pub edge_scroll_edge_thickness: i32,
    #[serde(
        default = "PeerConfig::default_image_quality",
        deserialize_with = "PeerConfig::deserialize_image_quality",
        skip_serializing_if = "String::is_empty"
    )]
    pub image_quality: String,
    #[serde(
        default = "PeerConfig::default_custom_image_quality",
        deserialize_with = "PeerConfig::deserialize_custom_image_quality",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_image_quality: Vec<i32>,
    #[serde(flatten)]
    pub show_remote_cursor: ShowRemoteCursor,
    #[serde(flatten)]
    pub lock_after_session_end: LockAfterSessionEnd,
    #[serde(flatten)]
    pub terminal_persistent: TerminalPersistent,
    #[serde(flatten)]
    pub privacy_mode: PrivacyMode,
    #[serde(flatten)]
    pub allow_swap_key: AllowSwapKey,
    #[serde(default, deserialize_with = "deserialize_vec_i32_string_i32")]
    pub port_forwards: Vec<(i32, String, i32)>,
    #[serde(default, deserialize_with = "deserialize_i32")]
    pub direct_failures: i32,
    #[serde(flatten)]
    pub disable_audio: DisableAudio,
    #[serde(flatten)]
    pub disable_clipboard: DisableClipboard,
    #[serde(flatten)]
    pub enable_file_copy_paste: EnableFileCopyPaste,
    #[serde(flatten)]
    pub show_quality_monitor: ShowQualityMonitor,
    #[serde(flatten)]
    pub follow_remote_cursor: FollowRemoteCursor,
    #[serde(flatten)]
    pub follow_remote_window: FollowRemoteWindow,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub keyboard_mode: String,
    #[serde(flatten)]
    pub view_only: ViewOnly,
    #[serde(flatten)]
    pub show_my_cursor: ShowMyCursor,
    #[serde(flatten)]
    pub sync_init_clipboard: SyncInitClipboard,
    // Mouse wheel or touchpad scroll mode
    #[serde(
        default = "PeerConfig::default_reverse_mouse_wheel",
        deserialize_with = "PeerConfig::deserialize_reverse_mouse_wheel",
        skip_serializing_if = "String::is_empty"
    )]
    pub reverse_mouse_wheel: String,
    #[serde(
        default = "PeerConfig::default_displays_as_individual_windows",
        deserialize_with = "PeerConfig::deserialize_displays_as_individual_windows",
        skip_serializing_if = "String::is_empty"
    )]
    pub displays_as_individual_windows: String,
    #[serde(
        default = "PeerConfig::default_use_all_my_displays_for_the_remote_session",
        deserialize_with = "PeerConfig::deserialize_use_all_my_displays_for_the_remote_session",
        skip_serializing_if = "String::is_empty"
    )]
    pub use_all_my_displays_for_the_remote_session: String,
    #[serde(
        rename = "trackpad-speed",
        default = "PeerConfig::default_trackpad_speed",
        deserialize_with = "PeerConfig::deserialize_trackpad_speed"
    )]
    pub trackpad_speed: i32,

    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_resolutions",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub custom_resolutions: HashMap<String, Resolution>,

    // The other scalar value must before this
    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_string_string",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub options: HashMap<String, String>, // not use delete to represent default values
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ui_flutter: HashMap<String, String>,
    #[serde(default)]
    pub info: PeerInfoSerde,
    #[serde(default)]
    pub transfer: TransferSerde,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            password: Default::default(),
            size: Default::default(),
            size_ft: Default::default(),
            size_pf: Default::default(),
            view_style: Self::default_view_style(),
            scroll_style: Self::default_scroll_style(),
            edge_scroll_edge_thickness: Self::default_edge_scroll_edge_thickness(),
            image_quality: Self::default_image_quality(),
            custom_image_quality: Self::default_custom_image_quality(),
            show_remote_cursor: Default::default(),
            lock_after_session_end: Default::default(),
            terminal_persistent: Default::default(),
            privacy_mode: Default::default(),
            allow_swap_key: Default::default(),
            port_forwards: Default::default(),
            direct_failures: Default::default(),
            disable_audio: Default::default(),
            disable_clipboard: Default::default(),
            enable_file_copy_paste: Default::default(),
            show_quality_monitor: Default::default(),
            follow_remote_cursor: Default::default(),
            follow_remote_window: Default::default(),
            keyboard_mode: Default::default(),
            view_only: Default::default(),
            show_my_cursor: Default::default(),
            reverse_mouse_wheel: Self::default_reverse_mouse_wheel(),
            displays_as_individual_windows: Self::default_displays_as_individual_windows(),
            use_all_my_displays_for_the_remote_session:
                Self::default_use_all_my_displays_for_the_remote_session(),
            trackpad_speed: Self::default_trackpad_speed(),
            custom_resolutions: Default::default(),
            options: Self::default_options(),
            ui_flutter: Default::default(),
            info: Default::default(),
            transfer: Default::default(),
            sync_init_clipboard: Default::default(),
        }
    }
}

#[derive(Debug, PartialEq, Default, Serialize, Deserialize, Clone)]
pub struct PeerInfoSerde {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct TransferSerde {
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub write_jobs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub read_jobs: Vec<String>,
}

#[inline]
pub fn get_online_state() -> i64 {
    *ONLINE.lock().unwrap().values().max().unwrap_or(&0)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn patch(path: PathBuf) -> PathBuf {
    if let Some(_tmp) = path.to_str() {
        #[cfg(windows)]
        return _tmp
            .replace(
                "system32\\config\\systemprofile",
                "ServiceProfiles\\LocalService",
            )
            .into();
        #[cfg(target_os = "macos")]
        return _tmp.replace("Application Support", "Preferences").into();
        #[cfg(target_os = "linux")]
        {
            if _tmp == "/root" {
                if let Ok(user) = crate::platform::linux::run_cmds_trim_newline("whoami") {
                    if user != "root" {
                        let cmd = format!("getent passwd '{}' | awk -F':' '{{print $6}}'", user);
                        if let Ok(output) = crate::platform::linux::run_cmds_trim_newline(&cmd) {
                            return output.into();
                        }
                        return format!("/home/{user}").into();
                    }
                }
            }
        }
    }
    path
}

impl Config2 {
    fn load() -> Config2 {
        let mut config = Config::load_::<Config2>("2");
        let mut store = false;
        if let Some(mut socks) = config.socks {
            let (password, _, store2) =
                decrypt_str_or_original(&socks.password, PASSWORD_ENC_VERSION);
            socks.password = password;
            config.socks = Some(socks);
            store |= store2;
        }
        let (unlock_pin, _, store2) =
            decrypt_str_or_original(&config.unlock_pin, PASSWORD_ENC_VERSION);
        config.unlock_pin = unlock_pin;
        store |= store2;
        if store {
            config.store();
        }
        config
    }

    pub fn file() -> PathBuf {
        Config::file_("2")
    }

    fn store(&self) {
        let mut config = self.clone();
        if let Some(mut socks) = config.socks {
            socks.password =
                encrypt_str_or_original(&socks.password, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
            config.socks = Some(socks);
        }
        config.unlock_pin =
            encrypt_str_or_original(&config.unlock_pin, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        Config::store_(&config, "2");
    }

    pub fn get() -> Config2 {
        return CONFIG2.read().unwrap().clone();
    }

    pub fn set(cfg: Config2) -> bool {
        let mut lock = CONFIG2.write().unwrap();
        if *lock == cfg {
            return false;
        }
        *lock = cfg;
        lock.store();
        true
    }

    pub fn normalize_imported_options(&mut self) {
        let mut rejected_keys = Vec::new();
        for (key, value) in self.options.iter_mut() {
            if !Config::is_encrypted_option(key) || value.is_empty() {
                continue;
            }
            let (plain, decrypted, should_store) =
                decrypt_str_or_original(value, PASSWORD_ENC_VERSION);
            if !decrypted && !should_store {
                continue;
            }
            *value = plain;
            if !Config::maybe_encrypt_option_value(key, value) {
                rejected_keys.push(key.clone());
            }
        }
        for key in rejected_keys {
            self.options.remove(&key);
        }
    }
}

impl BootstrapConfig {
    fn load() -> BootstrapConfig {
        Config::load_::<BootstrapConfig>("-bootstrap")
    }

    pub fn file() -> PathBuf {
        Config::file_("-bootstrap")
    }

    fn get_rendezvous_servers(&self) -> Vec<String> {
        if !self.rendezvous_servers.is_empty() {
            return self
                .rendezvous_servers
                .iter()
                .filter(|server| !server.is_empty())
                .cloned()
                .collect();
        }
        if self.rendezvous_server.is_empty() {
            Vec::new()
        } else {
            vec![self.rendezvous_server.clone()]
        }
    }
}

pub fn load_path<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
    file: PathBuf,
) -> T {
    let cfg_string = match fs::read_to_string(&file) {
        Ok(cfg_string) => cfg_string,
        Err(err) => {
            if err.kind() == std::io::ErrorKind::NotFound {
                return T::default();
            }
            log::error!("Failed to read config '{}': {}", file.display(), err);
            return T::default();
        }
    };
    toml05::from_str(&cfg_string).unwrap_or_else(|err| {
        log::error!("Failed to load config '{}': {}", file.display(), err);
        keep_unreadable_config(&file);
        T::default()
    })
}

/// A config file that does not parse is replaced by defaults, and the next
/// store overwrites it. Keep the original once, next to it, so that it can be
/// recovered or inspected.
fn keep_unreadable_config(file: &std::path::Path) {
    let mut copy = file.as_os_str().to_owned();
    copy.push(".corrupt");
    let copy = PathBuf::from(copy);
    if copy.exists() {
        return;
    }
    match fs::copy(file, &copy) {
        Ok(_) => log::warn!(
            "Kept the unreadable config '{}' as '{}'",
            file.display(),
            copy.display()
        ),
        Err(err) => log::warn!(
            "Failed to keep the unreadable config '{}': {err}",
            file.display()
        ),
    }
}

#[inline]
pub fn store_path<T: serde::Serialize>(path: PathBuf, cfg: T) -> crate::ResultType<()> {
    let cfg = toml05::to_string_pretty(&cfg)?;
    #[cfg(unix)]
    let mode = Some(0o600);
    #[cfg(not(unix))]
    let mode = None;
    store_path_atomic(path, cfg.as_bytes(), mode)
}

fn store_path_atomic(path: PathBuf, bytes: &[u8], mode: Option<u32>) -> crate::ResultType<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut index = 0u32;
    let mut path_tmp = path.clone();
    let mut file = loop {
        index = index.saturating_add(1);
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|x| x.as_nanos())
            .unwrap_or(index as u128);
        path_tmp.set_extension(format!(
            "{}_{:?}_{}",
            std::process::id(),
            std::thread::current().id(),
            timestamp
        ));
        match options.open(&path_tmp) {
            Ok(file) => break file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && index < 32 => {}
            Err(err) => return Err(err.into()),
        }
    };

    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&path_tmp);
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = atomic_replace(&path_tmp, &path) {
        let _ = fs::remove_file(&path_tmp);
        return Err(err.into());
    }
    sync_parent_directory(&path)?;
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(parent) => fs::File::open(parent)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use winapi::{
        shared::winerror::{ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION},
        um::winbase::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH},
    };

    let source = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    const MAX_ATTEMPTS: u32 = 7;
    let mut attempt = 0;
    loop {
        let moved = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let transient = matches!(
            err.raw_os_error(),
            Some(code)
                if code == ERROR_ACCESS_DENIED as i32
                    || code == ERROR_SHARING_VIOLATION as i32
                    || code == ERROR_LOCK_VIOLATION as i32
        );
        attempt += 1;
        if !transient || attempt == MAX_ATTEMPTS {
            return Err(err);
        }
        std::thread::sleep(Duration::from_millis(5u64 << (attempt - 1)));
    }
}

#[cfg(not(windows))]
fn ipc_name_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch == '/' || ch == '\\' || ch == '\0' {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "rustdesk".to_owned()
    } else {
        out
    }
}

#[cfg(not(windows))]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() as u32 }
}

#[inline]
pub fn is_service_ipc_postfix(postfix: &str) -> bool {
    matches!(postfix, "_service" | "_drm") || postfix.starts_with("_uinput_")
}

#[cfg(not(windows))]
fn prepare_ipc_dir(path: &Path, mode: u32) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                log::error!("Refusing to use symlink IPC directory '{}'", path.display());
                return;
            }
            if !meta.is_dir() {
                log::error!(
                    "Refusing to use non-directory IPC path '{}'",
                    path.display()
                );
                return;
            }
            if meta.uid() != current_euid() {
                log::error!(
                    "Refusing to use IPC directory '{}' owned by uid {}, expected {}",
                    path.display(),
                    meta.uid(),
                    current_euid()
                );
                return;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Err(err) = fs::create_dir(path) {
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    log::error!(
                        "Failed to create IPC directory '{}': {}",
                        path.display(),
                        err
                    );
                    return;
                }
            }
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        log::error!(
                            "Refusing to use unsafe IPC path after create '{}'",
                            path.display()
                        );
                        return;
                    }
                    if meta.uid() != current_euid() {
                        log::error!(
                            "Refusing to use IPC directory '{}' owned by uid {}, expected {}",
                            path.display(),
                            meta.uid(),
                            current_euid()
                        );
                        return;
                    }
                }
                Err(err) => {
                    log::error!(
                        "Failed to inspect IPC directory '{}': {}",
                        path.display(),
                        err
                    );
                    return;
                }
            }
        }
        Err(err) => {
            log::error!(
                "Failed to inspect IPC directory '{}': {}",
                path.display(),
                err
            );
            return;
        }
    }

    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        log::error!(
            "Failed to set IPC directory permissions for '{}': {}",
            path.display(),
            err
        );
    }
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn usable_ipc_parent_for_uid(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;

    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == uid,
        Err(_) => false,
    }
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn usable_ipc_parent(path: &Path) -> bool {
    usable_ipc_parent_for_uid(path, current_euid())
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn ipc_parent_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        if usable_ipc_parent(&path) {
            return path;
        }
        log::warn!(
            "Ignoring unusable XDG_RUNTIME_DIR for IPC: '{}'",
            path.display()
        );
    }
    std::env::temp_dir()
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn ipc_parent_dir_for_uid(uid: u32, postfix: &str) -> PathBuf {
    let app_name = ipc_name_component(&APP_NAME.read().unwrap());
    let is_service = is_service_ipc_postfix(postfix);
    let mut path = if is_service {
        std::env::temp_dir()
    } else if uid == current_euid() {
        ipc_parent_dir()
    } else {
        #[cfg(target_os = "linux")]
        {
            let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
            if usable_ipc_parent_for_uid(&runtime_dir, uid) {
                runtime_dir
            } else {
                std::env::temp_dir()
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::env::temp_dir()
        }
    };
    path.push(if is_service {
        format!("{app_name}-service")
    } else {
        format!("{app_name}-{uid}")
    });
    path
}

impl Config {
    fn load_<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
        suffix: &str,
    ) -> T {
        let file = Self::file_(suffix);
        let cfg = load_path(file);
        if suffix.is_empty() {
            log::trace!("{:?}", cfg);
        }
        cfg
    }

    fn store_<T: serde::Serialize>(config: &T, suffix: &str) {
        let file = Self::file_(suffix);
        if let Err(err) = store_path(file, config) {
            log::error!("Failed to store {suffix} config: {err}");
        }
    }

    fn load() -> Config {
        let mut config = Config::load_::<Config>("");
        // Android derives its encryption key from this identity. Publish it before
        // decrypting or storing anything so get_uuid() cannot re-enter CONFIG while
        // this lazy initializer is still running.
        let mut store = Self::ensure_key_pair(&mut config);
        store |= Self::migrate_permanent_password_to_hashed_storage(&mut config);
        let mut id_valid = false;
        let (id, encrypted, store2) = decrypt_str_or_original(&config.enc_id, PASSWORD_ENC_VERSION);
        if encrypted {
            config.id = id;
            id_valid = true;
            store |= store2;
        } else if
        // Comment out for forward compatible
        // crate::get_modified_time(&Self::file_(""))
        // .checked_sub(std::time::Duration::from_secs(30)) // allow modification during installation
        // .unwrap_or_else(crate::get_exe_time)
        // < crate::get_exe_time()
        // &&
        !config.id.is_empty()
            && config.enc_id.is_empty()
            && !decrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION).1
        {
            id_valid = true;
            store = true;
        }
        if !id_valid {
            log::warn!("ID is invalid, generating new one");
            for _ in 0..3 {
                if let Some(id) = Config::gen_id() {
                    config.id = id;
                    store = true;
                    break;
                } else {
                    log::error!("Failed to generate new id");
                }
            }
        }
        if store {
            config.store();
        }
        config
    }

    fn migrate_permanent_password_to_hashed_storage(config: &mut Config) -> bool {
        if config.password.is_empty() || is_permanent_password_hashed_storage(&config.password) {
            return false;
        }

        if config.password.starts_with(PASSWORD_ENC_VERSION) {
            let (plain, decrypted, looks_like_plaintext) =
                decrypt_str_or_original(&config.password, PASSWORD_ENC_VERSION);
            // `decrypt_str_or_original` returns (value, decrypted_ok, should_store).
            // If the value looks like an encrypted payload ("00" + base64 with MAC) but cannot be
            // decrypted on this machine, it is most likely copied from another device or corrupted.
            // In normal single-machine setups this should be extremely rare, so keep it as-is.
            if !decrypted && !looks_like_plaintext {
                return false;
            }
            if config.salt.is_empty() {
                config.salt = Config::get_auto_password(DEFAULT_SALT_LEN);
            }
            if is_permanent_password_hashed_storage(&plain) {
                config.password = plain;
                return true;
            }
            let h1 = compute_permanent_password_h1(&plain, &config.salt);
            config.password = encode_permanent_password_storage_from_h1(&h1);
            return true;
        }

        if config.salt.is_empty() {
            config.salt = Config::get_auto_password(DEFAULT_SALT_LEN);
        }
        let h1 = compute_permanent_password_h1(&config.password, &config.salt);
        config.password = encode_permanent_password_storage_from_h1(&h1);
        true
    }

    fn store(&self) {
        let mut config = self.clone();
        Self::migrate_permanent_password_to_hashed_storage(&mut config);
        config.enc_id = encrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        config.id = "".to_owned();
        Config::store_(&config, "");
    }

    pub fn file() -> PathBuf {
        Self::file_("")
    }

    pub fn bootstrap_file() -> PathBuf {
        BootstrapConfig::file()
    }

    fn file_(suffix: &str) -> PathBuf {
        let name = format!("{}{}", *APP_NAME.read().unwrap(), suffix);
        Config::with_extension(Self::path(name))
    }

    pub fn is_empty(&self) -> bool {
        (self.id.is_empty() && self.enc_id.is_empty()) || self.key_pair.0.is_empty()
    }

    /// Get the user's home directory for configuration purposes.
    ///
    /// # Security Note
    /// This function uses `dirs_next::home_dir()` which reads the `$HOME` environment
    /// variable on Unix systems. This is acceptable for user-space operations (config
    /// file storage, logging) where the user may intentionally redirect their home
    /// directory.
    ///
    /// **DO NOT use this function in privileged contexts** (e.g., code executed via
    /// `gtk_sudo` or system services running as root). For privileged operations on
    /// Linux, use `crate::platform::linux::get_home_dir_trusted()` which bypasses
    /// the `$HOME` environment variable and queries the system password database
    /// directly via `getpwuid`.
    ///
    /// Using `$HOME` in privileged contexts creates a confused-deputy vulnerability
    /// where an attacker can manipulate the environment variable to inject malicious
    /// paths into privileged operations.
    pub fn get_home() -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        return PathBuf::from(APP_HOME_DIR.read().unwrap().as_str());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if let Some(path) = dirs_next::home_dir() {
                patch(path)
            } else if let Ok(path) = std::env::current_dir() {
                path
            } else {
                std::env::temp_dir()
            }
        }
    }

    pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let mut path: PathBuf = APP_DIR.read().unwrap().clone().into();
            path.push(p);
            return path;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            #[cfg(not(target_os = "macos"))]
            let org = "".to_owned();
            #[cfg(target_os = "macos")]
            let org = ORG.read().unwrap().clone();
            // /var/root for root
            if let Some(project) =
                directories_next::ProjectDirs::from("", &org, &APP_NAME.read().unwrap())
            {
                let mut path = patch(project.config_dir().to_path_buf());
                path.push(p);
                return path;
            }
            "".into()
        }
    }

    /// Get the log directory path.
    ///
    /// # Security Note
    /// On macOS, this function uses `dirs_next::home_dir()` which reads the `$HOME`
    /// environment variable. On Linux/Android, it uses `Self::get_home()`.
    /// See [`Self::get_home()`] for security considerations regarding `$HOME` usage.
    #[allow(unreachable_code)]
    pub fn log_path() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = dirs_next::home_dir().as_mut() {
                path.push(format!("Library/Logs/{}", *APP_NAME.read().unwrap()));
                return path.clone();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut path = Self::get_home();
            path.push(format!(".local/share/logs/{}", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        #[cfg(target_os = "android")]
        {
            let mut path = Self::get_home();
            path.push(format!("{}/Logs", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        if let Some(path) = Self::path("").parent() {
            let mut path: PathBuf = path.into();
            path.push("log");
            return path;
        }
        "".into()
    }

    pub fn ipc_path(postfix: &str) -> String {
        #[cfg(windows)]
        {
            // \\ServerName\pipe\PipeName
            // where ServerName is either the name of a remote computer or a period, to specify the local computer.
            // https://docs.microsoft.com/en-us/windows/win32/ipc/pipe-names
            format!(
                "\\\\.\\pipe\\{}\\query{}",
                *APP_NAME.read().unwrap(),
                postfix
            )
        }
        #[cfg(not(windows))]
        {
            let mode = if is_service_ipc_postfix(postfix) {
                0o711
            } else {
                0o700
            };
            #[cfg(target_os = "android")]
            let mut path: PathBuf = {
                let app_name = ipc_name_component(&APP_NAME.read().unwrap());
                let mut path: PathBuf = APP_DIR.read().unwrap().clone().into();
                path.push(app_name);
                prepare_ipc_dir(&path, mode);
                path
            };
            #[cfg(not(target_os = "android"))]
            let mut path: PathBuf = {
                let base = ipc_parent_dir_for_uid(current_euid(), postfix);
                prepare_ipc_dir(&base, mode);
                base
            };
            path.push(format!("ipc{postfix}"));
            path.to_str().unwrap_or("").to_owned()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn ipc_path_for_uid(uid: u32, postfix: &str) -> String {
        let mut path = ipc_parent_dir_for_uid(uid, postfix);
        path.push(format!("ipc{postfix}"));
        path.to_str().unwrap_or("").to_owned()
    }

    pub fn icon_path() -> PathBuf {
        let mut path = Self::path("icons");
        if fs::create_dir_all(&path).is_err() {
            path = std::env::temp_dir();
        }
        path
    }

    #[inline]
    pub fn get_any_listen_addr(is_ipv4: bool) -> SocketAddr {
        if is_ipv4 {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }

    pub fn allow_id_relay_server() -> bool {
        Self::get_bool_option(keys::OPTION_ALLOW_ID_RELAY_SERVER)
    }

    pub fn get_rendezvous_server() -> String {
        let mut rendezvous_server = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if rendezvous_server.is_empty() && !Self::allow_id_relay_server() {
            return String::new();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_bootstrap_rendezvous_servers()
                .into_iter()
                .next()
                .unwrap_or_default();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_option("custom-rendezvous-server");
        }
        if !rendezvous_server.is_empty() && !rendezvous_server.contains(':') {
            rendezvous_server = format!("{rendezvous_server}:{RENDEZVOUS_PORT}");
        }
        rendezvous_server
    }

    pub fn get_rendezvous_servers() -> Vec<String> {
        let s = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if !s.is_empty() {
            return vec![s];
        }
        if !Self::allow_id_relay_server() {
            return Vec::new();
        }
        let ss = Self::get_bootstrap_rendezvous_servers();
        if !ss.is_empty() {
            return ss;
        }
        let s = Self::get_option("custom-rendezvous-server");
        if !s.is_empty() {
            return vec![s];
        }
        Vec::new()
    }

    pub fn get_bootstrap_rendezvous_servers() -> Vec<String> {
        BOOTSTRAP_CONFIG.read().unwrap().get_rendezvous_servers()
    }

    pub fn get_bootstrap_key() -> String {
        BOOTSTRAP_CONFIG.read().unwrap().key.clone()
    }

    pub fn get_bootstrap_api_server() -> String {
        BOOTSTRAP_CONFIG.read().unwrap().api_server.clone()
    }

    pub fn get_bootstrap_update_server() -> String {
        BOOTSTRAP_CONFIG.read().unwrap().update_server.clone()
    }

    pub fn get_bootstrap_trusted_peer_key(peer_id: &str) -> String {
        BOOTSTRAP_CONFIG
            .read()
            .unwrap()
            .trusted_peers
            .get(peer_id)
            .cloned()
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn set_bootstrap_config_for_test(config: BootstrapConfig) {
        *BOOTSTRAP_CONFIG.write().unwrap() = config;
    }

    pub fn reset_online() {
        *ONLINE.lock().unwrap() = Default::default();
    }

    pub fn update_latency(host: &str, latency: i64) {
        ONLINE.lock().unwrap().insert(host.to_owned(), latency);
        let mut host = "".to_owned();
        let mut delay = i64::MAX;
        for (tmp_host, tmp_delay) in ONLINE.lock().unwrap().iter() {
            if tmp_delay > &0 && tmp_delay < &delay {
                delay = *tmp_delay;
                host = tmp_host.to_string();
            }
        }
        if !host.is_empty() {
            let mut config = CONFIG2.write().unwrap();
            if host != config.rendezvous_server {
                log::debug!("Update rendezvous_server in config to {}", host);
                log::debug!("{:?}", *ONLINE.lock().unwrap());
                config.rendezvous_server = host;
                config.store();
            }
        }
    }

    pub fn set_id(id: &str) {
        let mut config = CONFIG.write().unwrap();
        if id == config.id {
            return;
        }
        config.id = id.into();
        config.store();
    }

    pub fn set_nat_type(nat_type: i32) {
        let mut config = CONFIG2.write().unwrap();
        if nat_type == config.nat_type {
            return;
        }
        config.nat_type = nat_type;
        config.store();
    }

    pub fn get_nat_type() -> i32 {
        CONFIG2.read().unwrap().nat_type
    }

    pub fn set_serial(serial: i32) {
        let mut config = CONFIG2.write().unwrap();
        if serial == config.serial {
            return;
        }
        config.serial = serial;
        config.store();
    }

    pub fn get_serial() -> i32 {
        std::cmp::max(CONFIG2.read().unwrap().serial, SERIAL)
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn gen_id() -> Option<String> {
        Self::get_auto_id()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn gen_id() -> Option<String> {
        let hostname_as_id = BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_ALLOW_HOSTNAME_AS_ID)
            .map(|v| option2bool(keys::OPTION_ALLOW_HOSTNAME_AS_ID, v))
            .unwrap_or(false);
        if hostname_as_id {
            match whoami::fallible::hostname() {
                Ok(h) => Some(h.replace(" ", "-")),
                Err(e) => {
                    log::warn!("Failed to get hostname, \"{}\", fallback to auto id", e);
                    Self::get_auto_id()
                }
            }
        } else {
            Self::get_auto_id()
        }
    }

    fn get_auto_id() -> Option<String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            return Some(
                rand::thread_rng()
                    .gen_range(1_000_000_000..2_000_000_000)
                    .to_string(),
            );
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let mut id = 0u32;
            if let Ok(Some(ma)) = mac_address::get_mac_address() {
                for x in &ma.bytes()[2..] {
                    id = (id << 8) | (*x as u32);
                }
                id &= 0x1FFFFFFF;
                log::info!("Generated id {}", id);
                Some(id.to_string())
            } else {
                None
            }
        }
    }

    pub fn get_auto_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, CHARS)
    }

    pub fn get_auto_numeric_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, NUM_CHARS)
    }

    fn get_auto_password_with_chars(length: usize, chars: &[char]) -> String {
        let mut rng = rand::thread_rng();
        (0..length)
            .map(|_| chars[rng.gen::<usize>() % chars.len()])
            .collect()
    }

    pub fn get_key_confirmed() -> bool {
        CONFIG.read().unwrap().key_confirmed
    }

    pub fn set_key_confirmed(v: bool) {
        let mut config = CONFIG.write().unwrap();
        if config.key_confirmed == v {
            return;
        }
        config.key_confirmed = v;
        if !v {
            config.keys_confirmed = Default::default();
        }
        config.store();
    }

    pub fn get_host_key_confirmed(host: &str) -> bool {
        matches!(CONFIG.read().unwrap().keys_confirmed.get(host), Some(true))
    }

    pub fn set_host_key_confirmed(host: &str, v: bool) {
        if Self::get_host_key_confirmed(host) == v {
            return;
        }
        let mut config = CONFIG.write().unwrap();
        config.keys_confirmed.insert(host.to_owned(), v);
        config.store();
    }

    pub fn get_key_pair() -> KeyPair {
        if let Some(p) = KEY_PAIR.lock().unwrap().as_ref() {
            return p.clone();
        }

        let mut config = Config::load_::<Config>("");
        let changed = Self::ensure_key_pair(&mut config);
        let key_pair = config.key_pair.clone();

        if changed && CONFIG_INITIALIZED.load(std::sync::atomic::Ordering::Acquire) {
            let mut config = CONFIG.write().unwrap();
            config.key_pair = key_pair.clone();
            config.store();
        } else if changed {
            // CONFIG may be in its lazy initializer on this thread. The cache is
            // already published, so storing this raw copy cannot recurse into it.
            config.store();
        }
        key_pair
    }

    fn ensure_key_pair(config: &mut Config) -> bool {
        let mut cache = KEY_PAIR.lock().unwrap();
        if let Some(key_pair) = cache.as_ref() {
            if config.key_pair != *key_pair {
                config.key_pair = key_pair.clone();
                return true;
            }
            return false;
        }

        let generated = config.key_pair.0.is_empty();
        if generated {
            log::info!("Generated new keypair for id: {}", config.id);
            let (pk, sk) = sign::gen_keypair();
            config.key_pair = (sk.0.to_vec(), pk.0.into());
        }
        *cache = Some(config.key_pair.clone());
        generated
    }

    pub fn get_cached_pk() -> Option<Vec<u8>> {
        KEY_PAIR.lock().unwrap().clone().map(|k| k.1)
    }

    /// Get existing key pair without generating a new one.
    /// Returns None if no key pair exists in cache or config file.
    pub fn get_existing_key_pair() -> Option<KeyPair> {
        let mut lock = KEY_PAIR.lock().unwrap();
        if let Some(p) = lock.as_ref() {
            return Some(p.clone());
        }

        // IMPORTANT: this path is called while holding KEY_PAIR lock.
        // Config::load_ must remain a raw conf load/deserialize path and must never
        // call decrypt_* / symmetric_crypt (directly or indirectly), otherwise this
        // can re-enter key loading and deadlock.
        let config = Config::load_::<Config>("");
        if !config.key_pair.0.is_empty() {
            *lock = Some(config.key_pair.clone());
            Some(config.key_pair)
        } else {
            None
        }
    }

    pub fn no_register_device() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_REGISTER_DEVICE)
            .map(|v| v == "N")
            .unwrap_or(false)
    }

    pub fn is_disable_change_permanent_password() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_change_id() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_ID)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_unlock_pin() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_UNLOCK_PIN)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn enable_perm_change_in_accept_window() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn get_id() -> String {
        let mut id = CONFIG.read().unwrap().id.clone();
        if id.is_empty() {
            if let Some(tmp) = Config::gen_id() {
                id = tmp;
                Config::set_id(&id);
            }
        }
        id
    }

    pub fn get_id_or(b: String) -> String {
        let a = CONFIG.read().unwrap().id.clone();
        if a.is_empty() {
            b
        } else {
            a
        }
    }

    pub fn get_options() -> HashMap<String, String> {
        let mut res = DEFAULT_SETTINGS.read().unwrap().clone();
        res.extend(CONFIG2.read().unwrap().options.clone());
        res.extend(OVERWRITE_SETTINGS.read().unwrap().clone());
        for (key, value) in res.iter_mut() {
            Self::maybe_decrypt_option_value(key, value);
        }
        res
    }

    #[inline]
    fn purify_options(v: &mut HashMap<String, String>) {
        v.retain(|k, v| is_option_can_save(&OVERWRITE_SETTINGS, k, &DEFAULT_SETTINGS, v));
    }

    pub fn set_options(mut v: HashMap<String, String>) {
        Self::purify_options(&mut v);
        let previous_options = CONFIG2.read().unwrap().options.clone();
        let mut rejected_keys = Vec::new();
        for (key, value) in v.iter_mut() {
            if Self::is_encrypted_option(key) && !value.is_empty() {
                let plain = Self::plaintext_option_value(key, value);
                if let Some(previous) = previous_options.get(key) {
                    if Self::plaintext_option_value(key, previous) == plain {
                        *value = previous.clone();
                        continue;
                    }
                }
                *value = plain;
            }
            if !Self::maybe_encrypt_option_value(key, value) {
                rejected_keys.push(key.clone());
            }
        }
        for key in rejected_keys {
            if let Some(old) = previous_options.get(&key) {
                v.insert(key, old.clone());
            } else {
                v.remove(&key);
            }
        }
        let direct_pairing_changed =
            Self::plaintext_option_from_map(&v, keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE)
                != Self::plaintext_option_from_map(
                    &previous_options,
                    keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE,
                );
        let mut config = CONFIG2.write().unwrap();
        if config.options == v {
            return;
        }
        config.options = v;
        if direct_pairing_changed {
            config.paired_viewers.clear();
            *PAIRED_VIEWERS.write().unwrap() = (Default::default(), true);
        }
        config.store();
    }

    pub fn get_option(k: &str) -> String {
        let mut value = get_or(
            &OVERWRITE_SETTINGS,
            &CONFIG2.read().unwrap().options,
            &DEFAULT_SETTINGS,
            k,
        )
        .unwrap_or_default();
        Self::maybe_decrypt_option_value(k, &mut value);
        value
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        let clear_paired_viewers = k == keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE;
        if !is_option_can_save(&OVERWRITE_SETTINGS, &k, &DEFAULT_SETTINGS, &v) {
            let mut config = CONFIG2.write().unwrap();
            if config.options.remove(&k).is_some() {
                if clear_paired_viewers {
                    config.paired_viewers.clear();
                    *PAIRED_VIEWERS.write().unwrap() = (Default::default(), true);
                }
                config.store();
            }
            return;
        }
        let plain = Self::plaintext_option_value(&k, &v);
        let mut config = CONFIG2.write().unwrap();
        let previous_plain = config
            .options
            .get(&k)
            .filter(|value| !value.is_empty())
            .map(|value| Self::plaintext_option_value(&k, value));
        let requested_plain = (!plain.is_empty()).then_some(plain.as_str());
        if previous_plain.as_deref() == requested_plain {
            return;
        }
        let mut stored = plain;
        if !Self::maybe_encrypt_option_value(&k, &mut stored) {
            return;
        }
        let v2 = if stored.is_empty() {
            None
        } else {
            Some(stored.as_str())
        };
        if v2 != config.options.get(&k).map(|value| value.as_str()) {
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, stored);
            }
            if clear_paired_viewers {
                config.paired_viewers.clear();
                *PAIRED_VIEWERS.write().unwrap() = (Default::default(), true);
            }
            config.store();
        }
    }

    fn is_encrypted_option(k: &str) -> bool {
        matches!(
            k,
            keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE | keys::OPTION_PEER_PAIRING_PASSPHRASE
        )
    }

    fn maybe_decrypt_option_value(k: &str, v: &mut String) {
        if !Self::is_encrypted_option(k) || v.is_empty() {
            return;
        }
        let (plain, _, _) = decrypt_str_or_original(v, PASSWORD_ENC_VERSION);
        *v = plain;
    }

    fn plaintext_option_value(k: &str, value: &str) -> String {
        let mut value = value.to_owned();
        Self::maybe_decrypt_option_value(k, &mut value);
        value
    }

    fn plaintext_option_from_map(options: &HashMap<String, String>, key: &str) -> Option<String> {
        options
            .get(key)
            .filter(|value| !value.is_empty())
            .map(|value| Self::plaintext_option_value(key, value))
    }

    fn maybe_encrypt_option_value(k: &str, v: &mut String) -> bool {
        if !Self::is_encrypted_option(k) || v.is_empty() {
            return true;
        }
        let plain_len = v.chars().count();
        if plain_len > ENCRYPT_MAX_LEN {
            log::error!(
                "Refusing to store encrypted option {} because it exceeds ENCRYPT_MAX_LEN ({} > {})",
                k,
                plain_len,
                ENCRYPT_MAX_LEN
            );
            return false;
        }
        let encrypted = encrypt_str_or_original(v, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        if encrypted.is_empty() {
            log::error!(
                "Failed to encrypt option {} before storing it; keeping the previous value",
                k
            );
            return false;
        }
        *v = encrypted;
        true
    }

    pub fn update_id() {
        // to-do: how about if one ip register a lot of ids?
        let id = Self::get_id();
        let mut rng = rand::thread_rng();
        let new_id = rng.gen_range(1_000_000_000..2_000_000_000).to_string();
        Config::set_id(&new_id);
        log::info!("id updated from {} to {}", id, new_id);
    }

    pub fn set_permanent_password(password: &str) {
        if Self::is_disable_change_permanent_password() {
            return;
        }
        if HARD_SETTINGS
            .read()
            .unwrap()
            .get("password")
            .map_or(false, |v| v == password)
        {
            if CONFIG.read().unwrap().password.is_empty() {
                return;
            }
        }

        let mut config = CONFIG.write().unwrap();

        let stored = if password.is_empty() {
            String::new()
        } else {
            Self::compute_permanent_password_storage_for_update(&mut config, password)
        };
        if stored == config.password {
            return;
        }
        config.password = stored;
        config.store();
        Self::clear_trusted_devices();
    }

    fn compute_permanent_password_storage_for_update(
        config: &mut Config,
        password: &str,
    ) -> String {
        // Keep salt stable for user-initiated permanent password updates.
        // Salt should only change when service->user sync updates storage and salt as a pair.
        if config.salt.is_empty() {
            config.salt = Config::get_auto_password(DEFAULT_SALT_LEN);
        }
        let h1 = compute_permanent_password_h1(password, &config.salt);
        encode_permanent_password_storage_from_h1(&h1)
    }

    /// Returns the locally persisted permanent password storage and salt (NOT the hard/preset one).
    ///
    /// This function is side-effect free:
    /// - It does NOT call `get_salt()` (which may auto-generate salt).
    /// - It returns a consistent snapshot under a single lock.
    pub fn get_local_permanent_password_storage_and_salt() -> (String, String) {
        let config = CONFIG.read().unwrap();
        (config.password.clone(), config.salt.clone())
    }

    /// Persist permanent password storage and salt from service->user config sync.
    pub fn set_permanent_password_storage_for_sync(
        storage: &str,
        salt: &str,
    ) -> crate::ResultType<bool> {
        let mut config = CONFIG.write().unwrap();
        if config.password == storage && config.salt == salt {
            return Ok(false);
        }

        config.password = storage.to_owned();
        config.salt = salt.to_owned();
        config.store();
        Self::clear_trusted_devices();
        Ok(true)
    }

    /// Returns true if `input` (candidate plaintext) matches the currently effective permanent password.
    pub fn matches_permanent_password_plain(input: &str) -> bool {
        if input.is_empty() {
            return false;
        }

        let config = CONFIG.read().unwrap();
        let storage = config.password.clone();
        let salt = config.salt.clone();
        drop(config);

        if storage.is_empty() {
            return HARD_SETTINGS
                .read()
                .unwrap()
                .get("password")
                .map_or(false, |v| v == input);
        }

        if let Some(stored_h1) = decode_permanent_password_h1_from_storage(&storage) {
            if salt.is_empty() {
                log::error!("Salt is empty but permanent password is hashed");
                return false;
            }
            let h1 = compute_permanent_password_h1(input, &salt);
            return constant_time_eq_32(&h1, &stored_h1);
        }

        log::warn!("Permanent password storage is not hashed; verifying as plaintext");
        storage == input
    }

    pub fn has_permanent_password() -> bool {
        if !CONFIG.read().unwrap().password.is_empty() {
            return true;
        }
        HARD_SETTINGS
            .read()
            .unwrap()
            .get("password")
            .map_or(false, |v| !v.is_empty())
    }

    pub fn has_local_permanent_password() -> bool {
        !CONFIG.read().unwrap().password.is_empty()
    }

    // This shouldn't happen under normal circumstances because the salt
    // should be automatically generated when migrating to hash storage.
    // Actually, it is better to avoid calling set_salt at all.
    pub fn set_salt(salt: &str) {
        let mut config = CONFIG.write().unwrap();
        if salt == config.salt {
            return;
        }
        if !password_is_empty_or_not_hashed(&config.password) {
            if config.salt.is_empty() {
                log::warn!("Salt is empty but permanent password is hashed and salt is empty");
            } else {
                log::error!("Refusing to set salt because permanent password is hashed");
                return;
            }
        }
        config.salt = salt.into();
        config.store();
    }

    pub fn get_salt() -> String {
        let config = CONFIG.read().unwrap();
        let mut salt = config.salt.clone();
        if salt.is_empty() {
            drop(config);
            salt = Config::get_auto_password(DEFAULT_SALT_LEN);
            Config::set_salt(&salt);
        }
        salt
    }

    pub fn set_socks(socks: Option<Socks5Server>) {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .contains_key(keys::OPTION_PROXY_URL)
        {
            return;
        }

        let mut config = CONFIG2.write().unwrap();
        if config.socks == socks {
            return;
        }
        if config.socks.is_none() {
            let equal_to_default = |key: &str, value: &str| {
                DEFAULT_SETTINGS
                    .read()
                    .unwrap()
                    .get(key)
                    .map_or(false, |x| *x == value)
            };
            let contains_url = DEFAULT_SETTINGS
                .read()
                .unwrap()
                .get(keys::OPTION_PROXY_URL)
                .is_some();
            let url = equal_to_default(
                keys::OPTION_PROXY_URL,
                &socks.clone().unwrap_or_default().proxy,
            );
            let username = equal_to_default(
                keys::OPTION_PROXY_USERNAME,
                &socks.clone().unwrap_or_default().username,
            );
            let password = equal_to_default(
                keys::OPTION_PROXY_PASSWORD,
                &socks.clone().unwrap_or_default().password,
            );
            if contains_url && url && username && password {
                return;
            }
        }
        config.socks = socks;
        config.store();
    }

    #[inline]
    fn get_socks_from_custom_client_advanced_settings(
        settings: &HashMap<String, String>,
    ) -> Option<Socks5Server> {
        let url = settings.get(keys::OPTION_PROXY_URL)?;
        Some(Socks5Server {
            proxy: url.to_owned(),
            username: settings
                .get(keys::OPTION_PROXY_USERNAME)
                .map(|x| x.to_string())
                .unwrap_or_default(),
            password: settings
                .get(keys::OPTION_PROXY_PASSWORD)
                .map(|x| x.to_string())
                .unwrap_or_default(),
        })
    }

    pub fn get_socks() -> Option<Socks5Server> {
        Self::get_socks_from_custom_client_advanced_settings(&OVERWRITE_SETTINGS.read().unwrap())
            .or(CONFIG2.read().unwrap().socks.clone())
            .or(Self::get_socks_from_custom_client_advanced_settings(
                &DEFAULT_SETTINGS.read().unwrap(),
            ))
    }

    #[inline]
    pub fn is_proxy() -> bool {
        Self::get_network_type() != NetworkType::Direct
    }

    pub fn get_network_type() -> NetworkType {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        if CONFIG2.read().unwrap().socks.is_some() {
            return NetworkType::ProxySocks;
        }
        if DEFAULT_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        NetworkType::Direct
    }

    pub fn get_unlock_pin() -> String {
        if Self::is_disable_unlock_pin() {
            return String::new();
        }
        CONFIG2.read().unwrap().unlock_pin.clone()
    }

    pub fn set_unlock_pin(pin: &str) {
        if Self::is_disable_unlock_pin() {
            return;
        }
        let mut config = CONFIG2.write().unwrap();
        if pin == config.unlock_pin {
            return;
        }
        config.unlock_pin = pin.to_string();
        config.store();
    }

    pub fn get_trusted_devices_json() -> String {
        serde_json::to_string(&Self::get_trusted_devices()).unwrap_or_default()
    }

    pub fn get_trusted_devices() -> Vec<TrustedDevice> {
        let (devices, synced) = TRUSTED_DEVICES.read().unwrap().clone();
        if synced {
            return devices;
        }
        let devices = CONFIG2.read().unwrap().trusted_devices.clone();
        let (devices, succ, store) = decrypt_str_or_original(&devices, PASSWORD_ENC_VERSION);
        if succ {
            let mut devices: Vec<TrustedDevice> =
                serde_json::from_str(&devices).unwrap_or_default();
            let len = devices.len();
            devices.retain(|d| !d.outdate());
            if store || devices.len() != len {
                Self::set_trusted_devices(devices.clone());
            }
            *TRUSTED_DEVICES.write().unwrap() = (devices.clone(), true);
            devices
        } else {
            Default::default()
        }
    }

    fn set_trusted_devices(mut trusted_devices: Vec<TrustedDevice>) {
        trusted_devices.retain(|d| !d.outdate());
        let devices = serde_json::to_string(&trusted_devices).unwrap_or_default();
        let max_len = 1024 * 1024;
        if devices.bytes().len() > max_len {
            log::error!("Trusted devices too large: {}", devices.bytes().len());
            return;
        }
        let devices = encrypt_str_or_original(&devices, PASSWORD_ENC_VERSION, max_len);
        let mut config = CONFIG2.write().unwrap();
        config.trusted_devices = devices;
        config.store();
        *TRUSTED_DEVICES.write().unwrap() = (trusted_devices, true);
    }

    pub fn add_trusted_device(device: TrustedDevice) {
        let mut devices = Self::get_trusted_devices();
        devices.retain(|d| d.hwid != device.hwid);
        devices.push(device);
        Self::set_trusted_devices(devices);
    }

    pub fn remove_trusted_devices(hwids: &Vec<Bytes>) {
        let mut devices = Self::get_trusted_devices();
        devices.retain(|d| !hwids.contains(&d.hwid));
        Self::set_trusted_devices(devices);
    }

    pub fn clear_trusted_devices() {
        Self::set_trusted_devices(Default::default());
    }

    pub fn get_paired_viewers_json() -> String {
        serde_json::to_string(&Self::get_paired_viewers()).unwrap_or_default()
    }

    pub fn get_paired_viewers() -> Vec<PairedViewer> {
        let (viewers, synced) = PAIRED_VIEWERS.read().unwrap().clone();
        if synced {
            return viewers;
        }
        let viewers = CONFIG2.read().unwrap().paired_viewers.clone();
        let (viewers, succ, store) = decrypt_str_or_original(&viewers, PASSWORD_ENC_VERSION);
        if succ {
            let mut viewers: Vec<PairedViewer> = serde_json::from_str(&viewers).unwrap_or_default();
            let len = viewers.len();
            viewers.retain(|d| !d.outdate());
            if store || viewers.len() != len {
                Self::set_paired_viewers(viewers.clone());
            }
            *PAIRED_VIEWERS.write().unwrap() = (viewers.clone(), true);
            viewers
        } else {
            Default::default()
        }
    }

    fn set_paired_viewers(mut paired_viewers: Vec<PairedViewer>) {
        paired_viewers.retain(|d| !d.outdate());
        let viewers = serde_json::to_string(&paired_viewers).unwrap_or_default();
        let max_len = 1024 * 1024;
        if viewers.bytes().len() > max_len {
            log::error!("Paired viewers too large: {}", viewers.bytes().len());
            return;
        }
        let viewers = encrypt_str_or_original(&viewers, PASSWORD_ENC_VERSION, max_len);
        let mut config = CONFIG2.write().unwrap();
        config.paired_viewers = viewers;
        config.store();
        *PAIRED_VIEWERS.write().unwrap() = (paired_viewers, true);
    }

    pub fn add_paired_viewer(viewer: PairedViewer) {
        if viewer.sign_pk.is_empty() || viewer.scope.is_empty() {
            return;
        }
        let mut viewers = Self::get_paired_viewers();
        viewers.retain(|d| d.scope != viewer.scope || d.sign_pk != viewer.sign_pk);
        viewers.push(viewer);
        Self::set_paired_viewers(viewers);
    }

    pub fn remove_paired_viewers(sign_pks: &Vec<Bytes>) {
        let mut viewers = Self::get_paired_viewers();
        viewers.retain(|d| !sign_pks.contains(&d.sign_pk));
        Self::set_paired_viewers(viewers);
    }

    pub fn has_paired_viewer(scope: &str, id: &str, sign_pk: &[u8]) -> bool {
        if scope.is_empty() || sign_pk.is_empty() {
            return false;
        }
        Self::get_paired_viewers().iter().any(|viewer| {
            !viewer.outdate()
                && viewer.scope == scope
                && viewer.id == id
                && viewer.sign_pk.as_ref() == sign_pk
        })
    }

    pub fn clear_paired_viewers() {
        Self::set_paired_viewers(Default::default());
    }

    pub fn get() -> Config {
        return CONFIG.read().unwrap().clone();
    }

    // TODO: `Config::set()` does not invalidate trusted devices when permanent password/salt changes.
    // This matches historical behavior, but may need revisiting in a separate PR.
    pub fn set(cfg: Config) -> bool {
        let new_key_pair = cfg.key_pair.clone();
        let mut lock = CONFIG.write().unwrap();
        if *lock == cfg {
            drop(lock);
            Self::invalidate_key_pair_cache_if_changed(&new_key_pair);
            return false;
        }
        *lock = cfg;
        lock.store();
        // Drop CONFIG lock before acquiring KEY_PAIR lock to avoid potential deadlock.
        drop(lock);
        Self::invalidate_key_pair_cache_if_changed(&new_key_pair);
        true
    }

    /// Invalidate KEY_PAIR cache if it differs from the new key_pair.
    /// Use None to invalidate the cache instead of Some(key_pair).
    /// If we use Some with an empty key_pair, get_key_pair() would always return
    /// the empty key_pair from cache without regenerating.
    /// By clearing the cache, get_key_pair() will reload and regenerate if needed.
    fn invalidate_key_pair_cache_if_changed(new_key_pair: &KeyPair) {
        let mut key_pair_cache = KEY_PAIR.lock().unwrap();
        if let Some(cached) = key_pair_cache.as_ref() {
            if cached != new_key_pair {
                *key_pair_cache = None;
                log::info!("key pair cache invalidated");
            }
        }
    }

    fn with_extension(path: PathBuf) -> PathBuf {
        let ext = path.extension();
        if let Some(ext) = ext {
            let ext = format!("{}.toml", ext.to_string_lossy());
            path.with_extension(ext)
        } else {
            path.with_extension("toml")
        }
    }
}

const PEERS: &str = "peers";
/// Prefix of a peer file named by the standard base64 of its id.
const PEER_FILE_BASE64: &str = "base64_";
/// Prefix of a peer file named by the URL-safe base64 of its id, for an id whose standard
/// base64 holds a `/`.
const PEER_FILE_BASE64_URL_SAFE: &str = "base64url_";

/// A character that a file name cannot hold on one of the platforms.
fn peer_id_char_needs_encoding(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '/' | '\\' | '|' | '?' | '*')
}

/// The name of the file of a peer, without the extension. An id that a file name cannot hold is
/// base64-encoded. The standard alphabet is kept wherever it gives a file name, so that every
/// file of an earlier version keeps its name; where it holds a `/` (the file would go into a
/// subdirectory, and the peer would not be listed) the URL-safe alphabet is used. `.` and `..`
/// name directories, and the empty id no file at all, so they are encoded too.
fn peer_file_stem(id: &str) -> String {
    let plain =
        !id.is_empty() && id != "." && id != ".." && !id.chars().any(peer_id_char_needs_encoding);
    if plain {
        return id.to_owned();
    }
    let standard = base64::encode(id, base64::Variant::Original);
    if !id.is_empty() && !standard.contains('/') {
        return format!("{PEER_FILE_BASE64}{standard}");
    }
    format!(
        "{PEER_FILE_BASE64_URL_SAFE}{}",
        base64::encode(id, base64::Variant::UrlSafeNoPadding)
    )
}

/// The id of a peer from the name of its file, without the extension.
fn peer_id_from_file_stem(stem: String) -> String {
    if let Some(encoded) = stem.strip_prefix(PEER_FILE_BASE64_URL_SAFE) {
        let decoded =
            base64::decode(encoded, base64::Variant::UrlSafeNoPadding).unwrap_or_default();
        return String::from_utf8_lossy(&decoded).into_owned();
    }
    if stem.starts_with(PEER_FILE_BASE64) && stem.len() != PEER_FILE_BASE64.len() {
        let decoded = base64::decode(&stem[PEER_FILE_BASE64.len()..], base64::Variant::Original)
            .unwrap_or_default();
        return String::from_utf8_lossy(&decoded).into_owned();
    }
    stem
}

impl PeerConfig {
    pub fn load(id: &str) -> PeerConfig {
        let _lock = CONFIG.read().unwrap();
        let path = Self::path(id);
        // A file under the name an earlier version gave it is read, stored under the current
        // name and then removed.
        let legacy = if path.exists() {
            None
        } else {
            Self::legacy_path(id).filter(|legacy| legacy.exists())
        };
        let mut config: PeerConfig = load_path(legacy.clone().unwrap_or(path));
        let mut store = legacy.is_some();
        let (password, _, store2) = decrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION);
        config.password = password;
        store = store || store2;
        for opt in ["rdp_password", "os-username", "os-password"] {
            if let Some(v) = config.options.get_mut(opt) {
                let (encrypted, _, store2) = decrypt_str_or_original(v, PASSWORD_ENC_VERSION);
                *v = encrypted;
                store = store || store2;
            }
        }
        if store {
            config.store_(id);
        }
        if let Some(legacy) = legacy {
            if Self::path(id).exists() {
                Self::remove_legacy_file(&legacy);
            }
        }
        config
    }

    pub fn store(&self, id: &str) {
        let _lock = CONFIG.read().unwrap();
        if let Err(err) = self.store_result_(id) {
            log::error!("Failed to store config: {}", err);
        }
    }

    pub fn store_result(&self, id: &str) -> crate::ResultType<()> {
        let _lock = CONFIG.read().unwrap();
        self.store_result_(id)
    }

    fn store_(&self, id: &str) {
        if let Err(err) = self.store_result_(id) {
            log::error!("Failed to store config: {}", err);
        }
    }

    fn store_result_(&self, id: &str) -> crate::ResultType<()> {
        let mut config = self.clone();
        config.password =
            encrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        for opt in ["rdp_password", "os-username", "os-password"] {
            if let Some(v) = config.options.get_mut(opt) {
                *v = encrypt_str_or_original(v, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN)
            }
        }
        store_path(Self::path(id), config)?;
        NEW_STORED_PEER_CONFIG.lock().unwrap().insert(id.to_owned());
        Ok(())
    }

    pub fn remove(id: &str) {
        if let Err(err) = Self::remove_result(id) {
            log::error!("Failed to remove peer config: {}", err);
        }
    }

    pub fn remove_result(id: &str) -> crate::ResultType<bool> {
        if let Some(legacy) = Self::legacy_path(id).filter(|legacy| legacy.exists()) {
            Self::remove_legacy_file(&legacy);
        }
        match fs::remove_file(Self::path(id)) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn path(id: &str) -> PathBuf {
        let path: PathBuf = [PEERS, peer_file_stem(id).as_str()].iter().collect();
        Config::with_extension(Config::path(path))
    }

    /// Where an earlier version put the file of this id, when that differs from `path`: an id
    /// whose name in the standard base64 alphabet held a `/` was stored in a subdirectory.
    fn legacy_path(id: &str) -> Option<PathBuf> {
        if !id.chars().any(peer_id_char_needs_encoding) {
            return None;
        }
        let legacy = base64::encode(id, base64::Variant::Original);
        if !legacy.contains('/') {
            return None;
        }
        let path: PathBuf = [PEERS, format!("{PEER_FILE_BASE64}{legacy}").as_str()]
            .iter()
            .collect();
        Some(Config::with_extension(Config::path(path)))
    }

    fn remove_legacy_file(legacy: &Path) {
        fs::remove_file(legacy).ok();
        // The subdirectory it was in, if that is empty now; never the peers directory.
        if let Some(directory) = legacy.parent() {
            if directory != Config::path(PEERS) {
                fs::remove_dir(directory).ok();
            }
        }
    }

    // The number of peers to load in the first round when showing the peers card list in the main window.
    // When there're too many peers, loading all of them at once will take a long time.
    // We can load them in two rouds, the first round loads the first 100 peers, and the second round loads the rest.
    // Then the UI will show the first 100 peers first, and the rest will be loaded and shown later.
    pub const BATCH_LOADING_COUNT: usize = 100;

    pub fn get_vec_id_modified_time_path(
        id_filters: &Option<Vec<String>>,
    ) -> Vec<(String, SystemTime, PathBuf)> {
        if let Ok(peers) = Config::path(PEERS).read_dir() {
            let mut vec_id_modified_time_path = peers
                .into_iter()
                .filter_map(|res| match res {
                    Ok(res) => {
                        let p = res.path();
                        if p.is_file()
                            && p.extension().map(|p| p.to_str().unwrap_or("")) == Some("toml")
                        {
                            Some(p)
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .map(|p| {
                    let id = p
                        .file_stem()
                        .map(|p| p.to_str().unwrap_or(""))
                        .unwrap_or("")
                        .to_owned();

                    (peer_id_from_file_stem(id), p)
                })
                .filter(|(id, _)| {
                    let Some(filters) = id_filters else {
                        return true;
                    };
                    filters.contains(id)
                })
                .map(|(id, p)| {
                    let t = crate::get_modified_time(&p);
                    (id, t, p)
                })
                .collect::<Vec<_>>();
            vec_id_modified_time_path.sort_unstable_by(|a, b| b.1.cmp(&a.1));
            vec_id_modified_time_path
        } else {
            vec![]
        }
    }

    #[inline]
    async fn preload_file_async(path: PathBuf) {
        let _ = tokio::fs::File::open(path).await;
    }

    #[tokio::main(flavor = "current_thread")]
    async fn preload_peers_async() {
        let now = std::time::Instant::now();
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&None);
        let total_count = vec_id_modified_time_path.len();
        let mut futs = vec![];
        for (_, _, path) in vec_id_modified_time_path.into_iter() {
            futs.push(Self::preload_file_async(path));
            if futs.len() >= Self::BATCH_LOADING_COUNT {
                let first_load_start = std::time::Instant::now();
                futures::future::join_all(futs).await;
                if first_load_start.elapsed().as_millis() < 10 {
                    // No need to preload the rest if the first load is fast.
                    return;
                }
                futs = vec![];
            }
        }
        if !futs.is_empty() {
            futures::future::join_all(futs).await;
        }
        log::info!(
            "Preload peers done in {:?}, batch_count: {}, total: {}",
            now.elapsed(),
            Self::BATCH_LOADING_COUNT,
            total_count
        );
    }

    // We have to preload all peers in a background thread.
    // Because we find that opening files the first time after the system (Windows) booting will be very slow, up to 200~400ms.
    // The reason is that the Windows has "Microsoft Defender Antivirus Service" running in the background, which will scan the file when it's opened the first time.
    // So we have to preload all peers in a background thread to avoid the delay when opening the file the first time.
    // We can temporarily stop "Microsoft Defender Antivirus Service" or add the fold to the white list, to verify this. But don't do this in the release version.
    pub fn preload_peers() {
        std::thread::spawn(|| {
            Self::preload_peers_async();
        });
    }

    pub fn peers(id_filters: Option<Vec<String>>) -> Vec<(String, SystemTime, PeerConfig)> {
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&id_filters);
        Self::batch_peers(
            &vec_id_modified_time_path,
            0,
            Some(vec_id_modified_time_path.len()),
        )
        .0
    }

    pub fn batch_peers(
        all: &Vec<(String, SystemTime, PathBuf)>,
        from: usize,
        to: Option<usize>,
    ) -> (Vec<(String, SystemTime, PeerConfig)>, usize) {
        if from >= all.len() {
            return (vec![], 0);
        }

        let to = match to {
            Some(to) => to.min(all.len()),
            None => (from + Self::BATCH_LOADING_COUNT).min(all.len()),
        };

        // to <= from is unexpected, but we can just return an empty vec in this case.
        if to <= from {
            return (vec![], from);
        }

        let peers: Vec<_> = all[from..to]
            .iter()
            .map(|(id, t, p)| {
                let c = PeerConfig::load(&id);
                if c.info.platform.is_empty() {
                    fs::remove_file(p).ok();
                }
                (id.clone(), t.clone(), c)
            })
            .filter(|p| !p.2.info.platform.is_empty())
            .collect();
        (peers, to)
    }

    pub fn exists(id: &str) -> bool {
        Self::path(id).exists() || Self::legacy_path(id).is_some_and(|legacy| legacy.exists())
    }

    serde_field_string!(
        default_view_style,
        deserialize_view_style,
        UserDefaultConfig::read(keys::OPTION_VIEW_STYLE)
    );
    serde_field_string!(
        default_scroll_style,
        deserialize_scroll_style,
        UserDefaultConfig::read(keys::OPTION_SCROLL_STYLE)
    );
    serde_field_string!(
        default_image_quality,
        deserialize_image_quality,
        UserDefaultConfig::read(keys::OPTION_IMAGE_QUALITY)
    );
    serde_field_string!(
        default_reverse_mouse_wheel,
        deserialize_reverse_mouse_wheel,
        UserDefaultConfig::read(keys::OPTION_REVERSE_MOUSE_WHEEL)
    );
    serde_field_string!(
        default_displays_as_individual_windows,
        deserialize_displays_as_individual_windows,
        UserDefaultConfig::read(keys::OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS)
    );
    serde_field_string!(
        default_use_all_my_displays_for_the_remote_session,
        deserialize_use_all_my_displays_for_the_remote_session,
        UserDefaultConfig::read(keys::OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION)
    );

    fn default_custom_image_quality() -> Vec<i32> {
        let f: f64 = UserDefaultConfig::read(keys::OPTION_CUSTOM_IMAGE_QUALITY)
            .parse()
            .unwrap_or(50.0);
        vec![f as _]
    }

    fn deserialize_custom_image_quality<'de, D>(deserializer: D) -> Result<Vec<i32>, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: Vec<i32> = de::Deserialize::deserialize(deserializer)?;
        if v.len() == 1 && v[0] >= 10 && v[0] <= 0xFFF {
            Ok(v)
        } else {
            Ok(Self::default_custom_image_quality())
        }
    }

    fn default_options() -> HashMap<String, String> {
        let mut mp: HashMap<String, String> = Default::default();
        let _ = [
            keys::OPTION_CODEC_PREFERENCE,
            keys::OPTION_CUSTOM_FPS,
            keys::OPTION_CUSTOM_FPS_MODE,
            keys::OPTION_VIDEO_PROFILE,
            keys::OPTION_TEXT_GRAYSCALE,
            keys::OPTION_TEXT_BITRATE_KBPS,
            keys::OPTION_TEXT_DISABLE_AUDIO,
            keys::OPTION_ZOOM_CURSOR,
            keys::OPTION_I444,
            keys::OPTION_SWAP_LEFT_RIGHT_MOUSE,
            keys::OPTION_COLLAPSE_TOOLBAR,
        ]
        .map(|key| {
            mp.insert(key.to_owned(), UserDefaultConfig::read(key));
        });
        mp
    }

    fn default_trackpad_speed() -> i32 {
        UserDefaultConfig::read(keys::OPTION_TRACKPAD_SPEED)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_trackpad_speed<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 10 && v <= 1000 {
            Ok(v)
        } else {
            Ok(Self::default_trackpad_speed())
        }
    }

    fn default_edge_scroll_edge_thickness() -> i32 {
        UserDefaultConfig::read(keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_edge_scroll_edge_thickness<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 20 && v <= 300 {
            Ok(v)
        } else {
            Ok(Self::default_edge_scroll_edge_thickness())
        }
    }
}

serde_field_bool!(
    ShowRemoteCursor,
    "show_remote_cursor",
    default_show_remote_cursor,
    "ShowRemoteCursor::default_show_remote_cursor"
);
serde_field_bool!(
    FollowRemoteCursor,
    "follow_remote_cursor",
    default_follow_remote_cursor,
    "FollowRemoteCursor::default_follow_remote_cursor"
);

serde_field_bool!(
    FollowRemoteWindow,
    "follow_remote_window",
    default_follow_remote_window,
    "FollowRemoteWindow::default_follow_remote_window"
);
serde_field_bool!(
    ShowQualityMonitor,
    "show_quality_monitor",
    default_show_quality_monitor,
    "ShowQualityMonitor::default_show_quality_monitor"
);
serde_field_bool!(
    DisableAudio,
    "disable_audio",
    default_disable_audio,
    "DisableAudio::default_disable_audio"
);
serde_field_bool!(
    EnableFileCopyPaste,
    "enable-file-copy-paste",
    default_enable_file_copy_paste,
    "EnableFileCopyPaste::default_enable_file_copy_paste"
);
serde_field_bool!(
    DisableClipboard,
    "disable_clipboard",
    default_disable_clipboard,
    "DisableClipboard::default_disable_clipboard"
);
serde_field_bool!(
    LockAfterSessionEnd,
    "lock_after_session_end",
    default_lock_after_session_end,
    "LockAfterSessionEnd::default_lock_after_session_end"
);
serde_field_bool!(
    TerminalPersistent,
    "terminal-persistent",
    default_terminal_persistent,
    "TerminalPersistent::default_terminal_persistent"
);
serde_field_bool!(
    PrivacyMode,
    "privacy_mode",
    default_privacy_mode,
    "PrivacyMode::default_privacy_mode"
);

serde_field_bool!(
    AllowSwapKey,
    "allow_swap_key",
    default_allow_swap_key,
    "AllowSwapKey::default_allow_swap_key"
);

serde_field_bool!(
    ViewOnly,
    "view_only",
    default_view_only,
    "ViewOnly::default_view_only"
);

serde_field_bool!(
    ShowMyCursor,
    "show_my_cursor",
    default_show_my_cursor,
    "ShowMyCursor::default_show_my_cursor"
);

serde_field_bool!(
    SyncInitClipboard,
    "sync-init-clipboard",
    default_sync_init_clipboard,
    "SyncInitClipboard::default_sync_init_clipboard"
);

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LocalConfig {
    #[serde(default, deserialize_with = "deserialize_string")]
    remote_id: String, // latest used one
    #[serde(default, deserialize_with = "deserialize_string")]
    kb_layout_type: String,
    #[serde(default, deserialize_with = "deserialize_size")]
    size: Size,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub fav: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    ui_flutter: HashMap<String, String>,
}

impl LocalConfig {
    fn load() -> LocalConfig {
        Config::load_::<LocalConfig>("_local")
    }

    fn store(&self) {
        Config::store_(self, "_local");
    }

    pub fn get_kb_layout_type() -> String {
        LOCAL_CONFIG.read().unwrap().kb_layout_type.clone()
    }

    pub fn set_kb_layout_type(kb_layout_type: String) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        config.kb_layout_type = kb_layout_type;
        config.store();
    }

    pub fn get_size() -> Size {
        LOCAL_CONFIG.read().unwrap().size
    }

    pub fn set_size(x: i32, y: i32, w: i32, h: i32) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        let size = (x, y, w, h);
        if size == config.size || size.2 < 300 || size.3 < 300 {
            return;
        }
        config.size = size;
        config.store();
    }

    pub fn set_remote_id(remote_id: &str) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        if remote_id == config.remote_id {
            return;
        }
        config.remote_id = remote_id.into();
        config.store();
    }

    pub fn get_remote_id() -> String {
        LOCAL_CONFIG.read().unwrap().remote_id.clone()
    }

    pub fn set_fav(fav: Vec<String>) {
        let mut lock = LOCAL_CONFIG.write().unwrap();
        if lock.fav == fav {
            return;
        }
        lock.fav = fav;
        lock.store();
    }

    pub fn get_fav() -> Vec<String> {
        LOCAL_CONFIG.read().unwrap().fav.clone()
    }

    pub fn get_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    // Usually get_option should be used.
    pub fn get_option_from_file(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &Self::load().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        if !is_option_can_save(&OVERWRITE_LOCAL_SETTINGS, &k, &DEFAULT_LOCAL_SETTINGS, &v) {
            let mut config = LOCAL_CONFIG.write().unwrap();
            if config.options.remove(&k).is_some() {
                config.store();
            }
            return;
        }
        let mut config = LOCAL_CONFIG.write().unwrap();
        // The custom client will explictly set "default" as the default language.
        let is_custom_client_default_lang = k == keys::OPTION_LANGUAGE && v == "default";
        if is_custom_client_default_lang {
            config.options.insert(k, "".to_owned());
            config.store();
            return;
        }
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.options.get(&k) {
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, v);
            }
            config.store();
        }
    }

    pub fn get_flutter_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().ui_flutter,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn set_flutter_option(k: String, v: String) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.ui_flutter.get(&k) {
            if v2.is_none() {
                config.ui_flutter.remove(&k);
            } else {
                config.ui_flutter.insert(k, v);
            }
            config.store();
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DiscoveryPeer {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub sign_pk: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
    #[serde(default, deserialize_with = "deserialize_bool")]
    pub online: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ip_mac: HashMap<String, String>,
}

impl DiscoveryPeer {
    pub fn is_same_peer(&self, other: &DiscoveryPeer) -> bool {
        self.id == other.id && self.username == other.username
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LanPeers {
    #[serde(default, deserialize_with = "deserialize_vec_discoverypeer")]
    pub peers: Vec<DiscoveryPeer>,
}

impl LanPeers {
    pub fn load() -> LanPeers {
        let _lock = CONFIG.read().unwrap();
        load_path(Config::file_("_lan_peers"))
    }

    pub fn store(peers: &[DiscoveryPeer]) {
        let f = LanPeers {
            peers: peers.to_owned(),
        };
        if let Err(err) = store_path(Config::file_("_lan_peers"), f) {
            log::error!("Failed to store lan peers: {}", err);
        }
    }

    pub fn modify_time() -> crate::ResultType<u64> {
        let p = Config::file_("_lan_peers");
        Ok(fs::metadata(p)?
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_millis() as _)
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct UserDefaultConfig {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
}

impl UserDefaultConfig {
    fn read(key: &str) -> String {
        let mut cfg = USER_DEFAULT_CONFIG.write().unwrap();
        // we do so, because default config may changed in another process, but we don't sync it
        // but no need to read every time, give a small interval to avoid too many redundant read waste
        if cfg.1.elapsed() > Duration::from_secs(1) {
            *cfg = (Self::load(), Instant::now());
        }
        cfg.0.get(key)
    }

    pub fn load() -> UserDefaultConfig {
        Config::load_::<UserDefaultConfig>("_default")
    }

    #[inline]
    fn store(&self) {
        Config::store_(self, "_default");
    }

    pub fn get(&self, key: &str) -> String {
        match key {
            #[cfg(any(target_os = "android", target_os = "ios"))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "adaptive", vec!["original"]),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "original", vec!["adaptive"]),
            keys::OPTION_SCROLL_STYLE => self.get_string(
                key,
                "scrollauto",
                vec!["scrolledge", "scrollbar", "scrolledgeaccel"],
            ),
            keys::OPTION_IMAGE_QUALITY => {
                self.get_string(key, "balanced", vec!["best", "low", "custom"])
            }
            keys::OPTION_CODEC_PREFERENCE => self.get_string(
                key,
                "auto",
                vec![
                    "vp8", "vp9", "av1", "av1-hw", "av1-sw", "h264", "h265", "h264-hw", "h264-sw",
                    "h265-hw", "h265-sw", "h264-hq", "h265-hq", "h264-hq-sw", "h265-hq-sw",
                ],
            ),
            keys::OPTION_CUSTOM_IMAGE_QUALITY => self.get_num_string(key, 50.0, 10.0, 0xFFF as f64),
            keys::OPTION_CUSTOM_FPS => self.get_num_string(key, 30.0, 5.0, 120.0),
            keys::OPTION_CUSTOM_FPS_MODE => self.get_string(key, "adaptive", vec!["fixed"]),
            keys::OPTION_VIDEO_PROFILE => self.get_string(key, "standard", vec!["movie", "text"]),
            keys::OPTION_TEXT_GRAYSCALE => self.get_string(key, "N", vec!["Y"]),
            keys::OPTION_TEXT_BITRATE_KBPS => self.get_num_string(key, 1000, 200, 4000),
            keys::OPTION_TEXT_DISABLE_AUDIO => self.get_string(key, "N", vec!["Y"]),
            keys::OPTION_ENABLE_FILE_COPY_PASTE => self.get_string(key, "Y", vec!["", "N"]),
            keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS => self.get_num_string(key, 100, 20, 300),
            keys::OPTION_TRACKPAD_SPEED => self.get_num_string(key, 100, 10, 1000),
            _ => self
                .get_after(key)
                .map(|v| v.to_string())
                .unwrap_or_default(),
        }
    }

    pub fn set(&mut self, key: String, value: String) {
        if !is_option_can_save(
            &OVERWRITE_DISPLAY_SETTINGS,
            &key,
            &DEFAULT_DISPLAY_SETTINGS,
            &value,
        ) {
            if self.options.remove(&key).is_some() {
                self.store();
            }
            return;
        }
        if value.is_empty() {
            self.options.remove(&key);
        } else {
            self.options.insert(key, value);
        }
        self.store();
    }

    #[inline]
    fn get_string(&self, key: &str, default: &str, others: Vec<&str>) -> String {
        match self.get_after(key) {
            Some(option) => {
                if others.contains(&option.as_str()) {
                    option.to_owned()
                } else {
                    default.to_owned()
                }
            }
            None => default.to_owned(),
        }
    }

    #[inline]
    fn get_num_string<T>(&self, key: &str, default: T, min: T, max: T) -> String
    where
        T: ToString + std::str::FromStr + std::cmp::PartialOrd + std::marker::Copy,
    {
        match self.get_after(key) {
            Some(option) => {
                let v: T = option.parse().unwrap_or(default);
                if v >= min && v <= max {
                    v.to_string()
                } else {
                    default.to_string()
                }
            }
            None => default.to_string(),
        }
    }

    fn get_after(&self, k: &str) -> Option<String> {
        get_or(
            &OVERWRITE_DISPLAY_SETTINGS,
            &self.options,
            &DEFAULT_DISPLAY_SETTINGS,
            k,
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hash: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub alias: String,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbEntry {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub guid: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_vec_abpeer")]
    pub peers: Vec<AbPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub tag_colors: String,
}

impl AbEntry {
    pub fn personal(&self) -> bool {
        self.name == "My address book" || self.name == "Legacy address book"
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Ab {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_abentry")]
    pub ab_entries: Vec<AbEntry>,
}

impl Ab {
    fn path() -> PathBuf {
        let filename = format!("{}_ab", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                log::error!("ab data too large, {} > {}", data.len(), max_len);
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Ab {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    match decompress_limited(&data, CONFIG_DECOMPRESS_MAX_LEN) {
                        Ok(data) => {
                            if let Ok(ab) =
                                serde_json::from_str::<Ab>(&String::from_utf8_lossy(&data))
                            {
                                return ab;
                            }
                        }
                        Err(err) => {
                            log::error!("failed to decompress address book data: {}", err);
                        }
                    }
                }
            }
        };
        Self::remove();
        Ab::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

// use default value when field type is wrong
macro_rules! deserialize_default {
    ($func_name:ident, $return_type:ty) => {
        fn $func_name<'de, D>(deserializer: D) -> Result<$return_type, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            Ok(de::Deserialize::deserialize(deserializer).unwrap_or_default())
        }
    };
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub login_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupUser {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DeviceGroup {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Group {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_groupuser")]
    pub users: Vec<GroupUser>,
    #[serde(default, deserialize_with = "deserialize_vec_grouppeer")]
    pub peers: Vec<GroupPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_devicegroup")]
    pub device_groups: Vec<DeviceGroup>,
}

impl Group {
    fn path() -> PathBuf {
        let filename = format!("{}_group", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Self {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    match decompress_limited(&data, CONFIG_DECOMPRESS_MAX_LEN) {
                        Ok(data) => {
                            if let Ok(group) =
                                serde_json::from_str::<Self>(&String::from_utf8_lossy(&data))
                            {
                                return group;
                            }
                        }
                        Err(err) => {
                            log::error!("failed to decompress group data: {}", err);
                        }
                    }
                }
            }
        };
        Self::remove();
        Self::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct TrustedDevice {
    pub hwid: Bytes,
    pub time: i64,
    pub id: String,
    pub name: String,
    pub platform: String,
}

impl TrustedDevice {
    pub fn outdate(&self) -> bool {
        const DAYS_90: i64 = 90 * 24 * 60 * 60 * 1000;
        self.time + DAYS_90 < crate::get_time()
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct PairedViewer {
    pub sign_pk: Bytes,
    pub time: i64,
    pub id: String,
    pub name: String,
    pub platform: String,
    pub scope: String,
}

impl PairedViewer {
    pub fn outdate(&self) -> bool {
        const DAYS_30: i64 = 30 * 24 * 60 * 60 * 1000;
        self.time + DAYS_30 < crate::get_time()
    }
}

deserialize_default!(deserialize_string, String);
deserialize_default!(deserialize_bool, bool);
deserialize_default!(deserialize_i32, i32);
deserialize_default!(deserialize_vec_u8, Vec<u8>);
deserialize_default!(deserialize_vec_string, Vec<String>);
deserialize_default!(deserialize_vec_i32_string_i32, Vec<(i32, String, i32)>);
deserialize_default!(deserialize_vec_discoverypeer, Vec<DiscoveryPeer>);
deserialize_default!(deserialize_vec_abpeer, Vec<AbPeer>);
deserialize_default!(deserialize_vec_abentry, Vec<AbEntry>);
deserialize_default!(deserialize_vec_groupuser, Vec<GroupUser>);
deserialize_default!(deserialize_vec_grouppeer, Vec<GroupPeer>);
deserialize_default!(deserialize_vec_devicegroup, Vec<DeviceGroup>);
deserialize_default!(deserialize_keypair, KeyPair);
deserialize_default!(deserialize_size, Size);
deserialize_default!(deserialize_hashmap_string_string, HashMap<String, String>);
deserialize_default!(deserialize_hashmap_string_bool,  HashMap<String, bool>);
deserialize_default!(deserialize_hashmap_resolutions, HashMap<String, Resolution>);

#[inline]
fn get_or(
    a: &RwLock<HashMap<String, String>>,
    b: &HashMap<String, String>,
    c: &RwLock<HashMap<String, String>>,
    k: &str,
) -> Option<String> {
    a.read()
        .unwrap()
        .get(k)
        .or(b.get(k))
        .or(c.read().unwrap().get(k))
        .cloned()
}

#[inline]
fn is_option_can_save(
    overwrite: &RwLock<HashMap<String, String>>,
    k: &str,
    defaults: &RwLock<HashMap<String, String>>,
    v: &str,
) -> bool {
    if overwrite.read().unwrap().contains_key(k)
        || defaults.read().unwrap().get(k).map_or(false, |x| x == v)
    {
        return false;
    }
    true
}

#[inline]
pub fn is_incoming_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("incoming"))
}

#[inline]
pub fn is_outgoing_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("outgoing"))
}

#[inline]
fn is_some_hard_opton(name: &str) -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get(name)
        .map_or(false, |x| x == ("Y"))
}

#[inline]
pub fn is_disable_tcp_listen() -> bool {
    is_some_hard_opton("disable-tcp-listen")
}

#[inline]
pub fn is_disable_settings() -> bool {
    is_some_hard_opton("disable-settings")
}

#[inline]
pub fn is_disable_ab() -> bool {
    is_some_hard_opton("disable-ab")
}

#[inline]
pub fn is_disable_account() -> bool {
    is_some_hard_opton("disable-account")
}

#[inline]
pub fn is_disable_installation() -> bool {
    is_some_hard_opton("disable-installation")
}

// This function must be kept the same as the one in flutter and sciter code.
// flutter: flutter/lib/common.dart -> option2bool()
// sciter: Does not have the function, but it should be kept the same.
pub fn option2bool(option: &str, value: &str) -> bool {
    if option.starts_with("enable-") {
        value != "N"
    } else if option.starts_with("allow-")
        || option == "stop-service"
        || option == keys::OPTION_DIRECT_SERVER
        || option == "force-always-relay"
    {
        value == "Y"
    } else {
        value != "N"
    }
}

pub fn use_ws() -> bool {
    let option = keys::OPTION_ALLOW_WEBSOCKET;
    option2bool(option, &Config::get_option(option))
}

pub fn allow_insecure_tls_fallback() -> bool {
    let option = keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK;
    option2bool(option, &Config::get_option(option))
}

/// Whether peer sessions may use directional secretbox nonces; the local
/// `disable-directional-secretbox` option turns them off without a rebuild.
pub fn directional_secretbox_enabled() -> bool {
    Config::get_option(keys::OPTION_DISABLE_DIRECTIONAL_SECRETBOX) != "Y"
}

/// Whether other low-permission sessions are paused while a permission request
/// is shown to the local user (`permission-prompt-global-input-block`, default on).
pub fn permission_prompt_global_input_block_enabled() -> bool {
    Config::get_option(keys::OPTION_PERMISSION_PROMPT_GLOBAL_INPUT_BLOCK) != "N"
}

/// Whether a peer may get back a permission the local user switched off without
/// being asked again (`permission-regrant-without-prompt`, default off).
pub fn permission_regrant_without_prompt_enabled() -> bool {
    Config::get_option(keys::OPTION_PERMISSION_REGRANT_WITHOUT_PROMPT) == "Y"
}

/// Whether the host adds the pairing acknowledgement MAC
/// (`disable-pairing-host-proof` turns it off without a rebuild).
pub fn pairing_host_proof_enabled() -> bool {
    Config::get_option(keys::OPTION_DISABLE_PAIRING_HOST_PROOF) != "Y"
}

/// How the viewer treats the host acknowledgement MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingHostAuth {
    Off,
    Warn,
    Enforce,
}

impl PairingHostAuth {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "warn" => Self::Warn,
            _ => Self::Enforce,
        }
    }
}

pub fn pairing_host_auth() -> PairingHostAuth {
    PairingHostAuth::parse(&Config::get_option(keys::OPTION_PAIRING_HOST_AUTH))
}

/// How a new check is rolled out: `off` (kill switch), `warn` (log and count,
/// let the traffic through) or `enforce` (refuse).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutMode {
    Off,
    Warn,
    Enforce,
}

impl RolloutMode {
    /// Unknown or empty values give `default`, so a typo cannot silently
    /// switch a check off.
    pub fn parse(value: &str, default: Self) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "warn" => Self::Warn,
            "enforce" => Self::Enforce,
            _ => default,
        }
    }
}

/// Default of `relay-secure-policy`: what to do with a relay session that
/// the server asked to be unencrypted while no pairing passphrase protects it.
pub const RELAY_SECURE_POLICY_DEFAULT: RolloutMode = RolloutMode::Enforce;
/// Default of `udp-source-check`: what to do with a rendezvous datagram that
/// does not come from the rendezvous server's address.
pub const UDP_SOURCE_CHECK_DEFAULT: RolloutMode = RolloutMode::Enforce;

pub fn relay_secure_policy_mode() -> RolloutMode {
    RolloutMode::parse(
        &Config::get_option(keys::OPTION_RELAY_SECURE_POLICY),
        RELAY_SECURE_POLICY_DEFAULT,
    )
}

pub fn udp_source_check_mode() -> RolloutMode {
    RolloutMode::parse(
        &Config::get_option(keys::OPTION_UDP_SOURCE_CHECK),
        UDP_SOURCE_CHECK_DEFAULT,
    )
}

/// Default of `file-clipboard-direction-check`: what to do with a file clipboard message
/// that crosses against the clipboard direction policy. The policy has only covered text so
/// far, so this starts by logging.
pub const FILE_CLIPBOARD_DIRECTION_CHECK_DEFAULT: RolloutMode = RolloutMode::Warn;

pub fn file_clipboard_direction_check_mode() -> RolloutMode {
    RolloutMode::parse(
        &Config::get_option(keys::OPTION_FILE_CLIPBOARD_DIRECTION_CHECK),
        FILE_CLIPBOARD_DIRECTION_CHECK_DEFAULT,
    )
}

pub mod keys {
    pub const OPTION_VIEW_ONLY: &str = "view_only";
    pub const OPTION_SHOW_MONITORS_TOOLBAR: &str = "show_monitors_toolbar";
    pub const OPTION_COLLAPSE_TOOLBAR: &str = "collapse_toolbar";
    pub const OPTION_SHOW_REMOTE_CURSOR: &str = "show_remote_cursor";
    pub const OPTION_FOLLOW_REMOTE_CURSOR: &str = "follow_remote_cursor";
    pub const OPTION_FOLLOW_REMOTE_WINDOW: &str = "follow_remote_window";
    pub const OPTION_ZOOM_CURSOR: &str = "zoom-cursor";
    pub const OPTION_SHOW_QUALITY_MONITOR: &str = "show_quality_monitor";
    pub const OPTION_DISABLE_AUDIO: &str = "disable_audio";
    pub const OPTION_ENABLE_REMOTE_PRINTER: &str = "enable-remote-printer";
    pub const OPTION_ENABLE_FILE_COPY_PASTE: &str = "enable-file-copy-paste";
    pub const OPTION_DISABLE_CLIPBOARD: &str = "disable_clipboard";
    pub const OPTION_LOCK_AFTER_SESSION_END: &str = "lock_after_session_end";
    pub const OPTION_PRIVACY_MODE: &str = "privacy_mode";
    pub const OPTION_TOUCH_MODE: &str = "touch-mode";
    pub const OPTION_I444: &str = "i444";
    pub const OPTION_REVERSE_MOUSE_WHEEL: &str = "reverse_mouse_wheel";
    pub const OPTION_SWAP_LEFT_RIGHT_MOUSE: &str = "swap-left-right-mouse";
    pub const OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS: &str = "displays_as_individual_windows";
    pub const OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION: &str =
        "use_all_my_displays_for_the_remote_session";
    pub const OPTION_VIEW_STYLE: &str = "view_style";
    pub const OPTION_SCROLL_STYLE: &str = "scroll_style";
    pub const OPTION_EDGE_SCROLL_EDGE_THICKNESS: &str = "edge-scroll-edge-thickness";
    pub const OPTION_IMAGE_QUALITY: &str = "image_quality";
    pub const OPTION_CUSTOM_IMAGE_QUALITY: &str = "custom_image_quality";
    pub const OPTION_CUSTOM_FPS: &str = "custom-fps";
    pub const OPTION_CUSTOM_FPS_MODE: &str = "custom-fps-mode";
    pub const OPTION_VIDEO_PROFILE: &str = "video-profile";
    /// Text profile: `Y` sends the picture in grayscale. Off by default.
    pub const OPTION_TEXT_GRAYSCALE: &str = "text-grayscale";
    /// Text profile: the bitrate target in kbit/s, 200-4000, 1000 by default.
    pub const OPTION_TEXT_BITRATE_KBPS: &str = "text-bitrate-kbps";
    /// Text profile: `Y` asks for no sound while the session is in the profile. Off by
    /// default: the sound follows the session's own setting.
    pub const OPTION_TEXT_DISABLE_AUDIO: &str = "text-disable-audio";
    /// `N` switches off the pacing of decoded frames on a desktop viewer in the Movie profile
    /// (frames are then shown as soon as they are decoded, as before). On by default.
    pub const OPTION_MOVIE_PLAYOUT_PACING: &str = "movie-playout-pacing";
    /// `N` stops counting the traffic of outgoing sessions per peer ID. On by default; what was
    /// counted stays until it is cleared.
    pub const OPTION_ENABLE_TRAFFIC_STATS: &str = "enable-traffic-stats";
    /// How many calendar months of traffic statistics are kept: 3, 6, 12 (default) or 24.
    pub const OPTION_TRAFFIC_STATS_MONTHS: &str = "traffic-stats-months";
    /// `Y`: a phone or tablet viewer opens its soft keyboard when the user selects a text field
    /// on the remote device. Off by default (any other value, the empty one included).
    pub const OPTION_SHOW_KEYBOARD_FOR_TEXT_FIELD: &str = "show-keyboard-for-text-field";
    pub const OPTION_CODEC_PREFERENCE: &str = "codec-preference";
    pub const OPTION_ENCODER_CODEC_PREFERENCE: &str = "encoder-codec-preference";
    pub const OPTION_CAPTURE_BACKEND: &str = "capture-backend";
    pub const OPTION_SYNC_INIT_CLIPBOARD: &str = "sync-init-clipboard";
    pub const OPTION_THEME: &str = "theme";
    pub const OPTION_LANGUAGE: &str = "lang";
    pub const OPTION_REMOTE_MENUBAR_DRAG_LEFT: &str = "remote-menubar-drag-left";
    pub const OPTION_REMOTE_MENUBAR_DRAG_RIGHT: &str = "remote-menubar-drag-right";
    pub const OPTION_HIDE_AB_TAGS_PANEL: &str = "hideAbTagsPanel";
    pub const OPTION_ENABLE_CONFIRM_CLOSING_TABS: &str = "enable-confirm-closing-tabs";
    pub const OPTION_ENABLE_OPEN_NEW_CONNECTIONS_IN_TABS: &str =
        "enable-open-new-connections-in-tabs";
    pub const OPTION_TEXTURE_RENDER: &str = "use-texture-render";
    pub const OPTION_ALLOW_D3D_RENDER: &str = "allow-d3d-render";
    pub const OPTION_ENABLE_CHECK_UPDATE: &str = "enable-check-update";
    pub const OPTION_ALLOW_AUTO_UPDATE: &str = "allow-auto-update";
    pub const OPTION_SYNC_AB_WITH_RECENT_SESSIONS: &str = "sync-ab-with-recent-sessions";
    pub const OPTION_SYNC_AB_TAGS: &str = "sync-ab-tags";
    pub const OPTION_FILTER_AB_BY_INTERSECTION: &str = "filter-ab-by-intersection";
    pub const OPTION_ACCESS_MODE: &str = "access-mode";
    pub const OPTION_ENABLE_KEYBOARD: &str = "enable-keyboard";
    pub const OPTION_ENABLE_CLIPBOARD: &str = "enable-clipboard";
    pub const OPTION_ENABLE_FILE_TRANSFER: &str = "enable-file-transfer";
    pub const OPTION_ENABLE_CAMERA: &str = "enable-camera";
    pub const OPTION_ENABLE_TERMINAL: &str = "enable-terminal";
    pub const OPTION_TERMINAL_PERSISTENT: &str = "terminal-persistent";
    pub const OPTION_ENABLE_AUDIO: &str = "enable-audio";
    pub const OPTION_ENABLE_TUNNEL: &str = "enable-tunnel";
    pub const OPTION_ENABLE_REMOTE_RESTART: &str = "enable-remote-restart";
    pub const OPTION_ENABLE_RECORD_SESSION: &str = "enable-record-session";
    pub const OPTION_ENABLE_BLOCK_INPUT: &str = "enable-block-input";
    pub const OPTION_ENABLE_PRIVACY_MODE: &str = "enable-privacy-mode";
    pub const OPTION_ALLOW_REMOTE_CONFIG_MODIFICATION: &str = "allow-remote-config-modification";
    pub const OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD: &str = "allow-numeric-one-time-password";
    pub const OPTION_ENABLE_LAN_DISCOVERY: &str = "enable-lan-discovery";
    pub const OPTION_DIRECT_SERVER: &str = "direct-server";
    pub const OPTION_DIRECT_ACCESS_PORT: &str = "direct-access-port";
    pub const OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE: &str = "direct-access-pairing-passphrase";
    pub const OPTION_PEER_PAIRING_PASSPHRASE: &str = "peer-pairing-passphrase";
    pub const OPTION_REMEMBER_PAIRED_VIEWERS: &str = "remember-paired-viewers";
    pub const OPTION_ALLOW_UNVERIFIED_PEER_TRUST: &str = "allow-unverified-peer-trust";
    pub const OPTION_LAN_DISCOVERY_MODE: &str = "lan-discovery-mode";
    pub const OPTION_WHITELIST: &str = "whitelist";
    pub const OPTION_ALLOW_AUTO_DISCONNECT: &str = "allow-auto-disconnect";
    pub const OPTION_AUTO_DISCONNECT_TIMEOUT: &str = "auto-disconnect-timeout";
    pub const OPTION_ALLOW_ONLY_CONN_WINDOW_OPEN: &str = "allow-only-conn-window-open";
    pub const OPTION_ALLOW_AUTO_RECORD_INCOMING: &str = "allow-auto-record-incoming";
    pub const OPTION_ALLOW_AUTO_RECORD_OUTGOING: &str = "allow-auto-record-outgoing";
    pub const OPTION_VIDEO_SAVE_DIRECTORY: &str = "video-save-directory";
    pub const OPTION_ALLOW_CLIPBOARD_DEBUG: &str = "allow-clipboard-debug";
    pub const OPTION_ENABLE_ABR: &str = "enable-abr";
    pub const OPTION_ALLOW_REMOVE_WALLPAPER: &str = "allow-remove-wallpaper";
    pub const OPTION_ALLOW_ALWAYS_SOFTWARE_RENDER: &str = "allow-always-software-render";
    pub const OPTION_ALLOW_LINUX_HEADLESS: &str = "allow-linux-headless";
    pub const OPTION_ENABLE_HWCODEC: &str = "enable-hwcodec";
    pub const OPTION_APPROVE_MODE: &str = "approve-mode";
    pub const OPTION_VERIFICATION_METHOD: &str = "verification-method";
    pub const OPTION_TEMPORARY_PASSWORD_LENGTH: &str = "temporary-password-length";
    pub const OPTION_ALLOW_ID_RELAY_SERVER: &str = "allow-id-relay-server";
    pub const OPTION_CUSTOM_RENDEZVOUS_SERVER: &str = "custom-rendezvous-server";
    pub const OPTION_API_SERVER: &str = "api-server";
    pub const OPTION_KEY: &str = "key";
    pub const OPTION_ALLOW_WEBSOCKET: &str = "allow-websocket";
    pub const OPTION_PRESET_ADDRESS_BOOK_NAME: &str = "preset-address-book-name";
    pub const OPTION_PRESET_ADDRESS_BOOK_TAG: &str = "preset-address-book-tag";
    pub const OPTION_PRESET_ADDRESS_BOOK_ALIAS: &str = "preset-address-book-alias";
    pub const OPTION_PRESET_ADDRESS_BOOK_PASSWORD: &str = "preset-address-book-password";
    pub const OPTION_PRESET_ADDRESS_BOOK_NOTE: &str = "preset-address-book-note";
    pub const OPTION_PRESET_DEVICE_USERNAME: &str = "preset-device-username";
    pub const OPTION_PRESET_DEVICE_NAME: &str = "preset-device-name";
    pub const OPTION_PRESET_NOTE: &str = "preset-note";
    pub const OPTION_ENABLE_DIRECTX_CAPTURE: &str = "enable-directx-capture";
    pub const OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE: &str =
        "enable-android-software-encoding-half-scale";
    pub const OPTION_ENABLE_TRUSTED_DEVICES: &str = "enable-trusted-devices";
    pub const OPTION_AV1_TEST: &str = "av1-test";
    pub const OPTION_TRACKPAD_SPEED: &str = "trackpad-speed";
    pub const OPTION_REGISTER_DEVICE: &str = "register-device";
    pub const OPTION_RELAY_SERVER: &str = "relay-server";
    pub const OPTION_ICE_SERVERS: &str = "ice-servers";
    /// Maximum number of files allowed during a single file transfer request.
    ///
    /// Key: `file-transfer-max-files`.
    /// Unit: number of files (not bytes).
    ///
    /// Behaviour:
    /// - If set to a positive integer N, at most N files are allowed.
    /// - If set to 0, a safe built-in default is used (see DEFAULT_MAX_VALIDATED_FILES).
    /// - If unset, negative, or non-integer, no explicit limit is enforced for backward compatibility.
    pub const OPTION_FILE_TRANSFER_MAX_FILES: &str = "file-transfer-max-files";
    pub const OPTION_DISABLE_UDP: &str = "disable-udp";
    pub const OPTION_TCP_WRITE_PACING: &str = "tcp-write-pacing";
    pub const OPTION_REMOTE_TRANSPORT: &str = "remote-transport";
    pub const OPTION_QUIC_LISTEN_ADDRESS: &str = "quic-listen-address";
    pub const OPTION_QUIC_LISTEN_PORT: &str = "quic-listen-port";
    pub const OPTION_QUIC_CONNECT_TIMEOUT_MS: &str = "quic-connect-timeout-ms";
    pub const OPTION_QUIC_KEEPALIVE_INTERVAL_MS: &str = "quic-keepalive-interval-ms";
    pub const OPTION_QUIC_ENABLE_IPV6: &str = "quic-enable-ipv6";
    pub const OPTION_QUIC_FILE_BANDWIDTH_MBPS: &str = "quic-file-bandwidth-mbps";
    /// Seconds a QUIC session may stay unauthorized, including time spent
    /// waiting for a password or for the user to accept it, before the host
    /// closes it; unset means 600, 0 disables the limit.
    pub const OPTION_QUIC_PRELOGIN_TIMEOUT_SECS: &str = "quic-prelogin-timeout-secs";
    pub const OPTION_ALLOW_INSECURE_TLS_FALLBACK: &str = "allow-insecure-tls-fallback";
    /// "Y" stops advertising and selecting directional secretbox nonces.
    pub const OPTION_DISABLE_DIRECTIONAL_SECRETBOX: &str = "disable-directional-secretbox";
    /// "N" lets low-permission sessions keep sending input while a permission
    /// request is on screen; any other value (default) pauses it.
    pub const OPTION_PERMISSION_PROMPT_GLOBAL_INPUT_BLOCK: &str =
        "permission-prompt-global-input-block";
    /// "Y" restores silent re-grant of a permission that the local user switched
    /// off during the session; default off.
    pub const OPTION_PERMISSION_REGRANT_WITHOUT_PROMPT: &str =
        "permission-regrant-without-prompt";
    /// Host: "Y" stops sending the pairing acknowledgement MAC.
    pub const OPTION_DISABLE_PAIRING_HOST_PROOF: &str = "disable-pairing-host-proof";
    /// Viewer: `off`, `warn` or `enforce` (default) for the host acknowledgement MAC.
    pub const OPTION_PAIRING_HOST_AUTH: &str = "pairing-host-auth";
    /// Seconds a TCP/relay session may stay unauthorized; same rules as
    /// `quic-prelogin-timeout-secs` (0 disables, default 600).
    pub const OPTION_TCP_PRELOGIN_TIMEOUT_SECS: &str = "tcp-prelogin-timeout-secs";
    /// Ceilings for sessions that have not logged in: `warn` (default, log
    /// only), `enforce` or `off`.
    pub const OPTION_PRELOGIN_LIMIT_MODE: &str = "prelogin-limit-mode";
    pub const OPTION_PRELOGIN_MAX_PER_SOURCE: &str = "prelogin-max-per-source";
    pub const OPTION_PRELOGIN_MAX_TOTAL: &str = "prelogin-max-total";
    /// "Y" lets a click-approved or one-time-password session make this device
    /// connect back to it ("switch sides") without a local approval. Off by default.
    pub const OPTION_ALLOW_UNAPPROVED_SWITCH_SIDES: &str = "allow-unapproved-switch-sides";
    /// "Y" checks the Windows account of a terminal login before the access
    /// password or the local approval (the old order). Off by default.
    pub const OPTION_ALLOW_TERMINAL_OS_LOGIN_BEFORE_AUTHORIZATION: &str =
        "allow-terminal-os-login-before-authorization";
    /// `local` accepts direct connections only from local-network and VPN
    /// sources; empty or `any` keeps accepting every source.
    pub const OPTION_DIRECT_ACCESS_SCOPE: &str = "direct-access-scope";
    /// Extra CIDR networks (separated by comma, semicolon or whitespace) that
    /// count as local for `direct-access-scope=local`.
    pub const OPTION_DIRECT_ACCESS_EXTRA_NETWORKS: &str = "direct-access-extra-networks";
    /// "Y" starts the QUIC direct listener only while `direct-server` is on.
    pub const OPTION_QUIC_FOLLOW_DIRECT_SERVER: &str = "quic-follow-direct-server";
    /// "Y" lets a relay session without encryption in when no pairing
    /// passphrase is set; default off.
    pub const OPTION_ALLOW_INSECURE_RELAY_SESSION: &str = "allow-insecure-relay-session";
    /// "Y" lets a rendezvous/relay server raise permissions above the local
    /// policy; default off.
    pub const OPTION_ALLOW_SERVER_PERMISSION_GRANTS: &str = "allow-server-permission-grants";
    /// `off`, `warn` or `enforce` (default) for relay sessions the server asks
    /// to be unencrypted while no pairing passphrase is set.
    pub const OPTION_RELAY_SECURE_POLICY: &str = "relay-secure-policy";
    /// `off`, `warn` or `enforce` (default) for rendezvous datagrams that do
    /// not come from the rendezvous server's address.
    pub const OPTION_UDP_SOURCE_CHECK: &str = "udp-source-check";
    /// `N` switches off the host's reaction to video datagrams that the transport keeps
    /// refusing in the Movie profile (it lowers the bitrate before frames are lost). On by
    /// default.
    pub const OPTION_VIDEO_ADMISSION_BACKOFF: &str = "video-admission-backoff";
    /// `N` makes the Windows capture helpers hand frames to the service through one buffer,
    /// as before (a frame can then be put together from two captures). Two buffers by default.
    pub const OPTION_CAPTURE_FRAME_SLOTS: &str = "capture-frame-slots";
    /// `N` keeps a Windows host built with `vram` from encoding out of a GPU texture; capture
    /// stays as it is and the hardware encoder is fed through RAM. On by default.
    pub const OPTION_ENABLE_TEXTURE_ENCODE: &str = "enable-texture-encode";
    /// `N` makes the host wait three refresh cooldowns, as before, before it sends another
    /// keyframe to a viewer that lost a frame again right behind a recovery keyframe. One
    /// cooldown by default.
    pub const OPTION_VIDEO_RECOVERY_AFTER_KEYFRAME: &str = "video-recovery-after-keyframe";
    /// `N` lets an HTTP request go directly to the server, as before, when a proxy is
    /// configured but cannot be used. By default such a request fails instead.
    pub const OPTION_HTTP_PROXY_FAIL_CLOSED: &str = "http-proxy-fail-closed";
    /// `N` makes the host build a new VP8, VP9 or AV1 encoder at every frame rate tier change
    /// of the Movie profile, as before (it starts with a keyframe). By default the encoder is
    /// kept: it takes the rate from the frame timestamps.
    pub const OPTION_MOVIE_TIER_KEEPS_SOFTWARE_ENCODER: &str = "movie-tier-keeps-software-encoder";
    /// `N` keeps the frame rate tiers of the Movie profile at 60 and below, as before. By
    /// default viewers whose screens run faster, and who ask for it, get tiers up to 120.
    pub const OPTION_MOVIE_TIERS_ABOVE_60: &str = "movie-tiers-above-60";
    /// `N` takes the Windows check for the sign-in screen (a snapshot of every process) on the
    /// capture thread whenever its answer is older than 200 ms, as before. By default a fresh
    /// answer is fetched on a thread of its own while the capture uses the one it has.
    pub const OPTION_LOGON_UI_CHECK_OFF_CAPTURE_THREAD: &str = "logon-ui-check-off-capture-thread";
    /// `N` makes the Standard capture loop sleep one period from the time it measures its own
    /// work from, as before. By default it sleeps to deadlines one period apart, so the work
    /// before that time and the sleep's overshoot do not add to every period.
    pub const OPTION_STANDARD_LOOP_DEADLINE: &str = "standard-loop-deadline";
    /// `N` leaves a custom image quality that the encoder cannot take while it runs (VAAPI) to
    /// the next time the encoder is made for another reason, as before. By default the encoder
    /// is made again once the viewer has left the setting alone for a second.
    pub const OPTION_CUSTOM_QUALITY_REMAKES_FIXED_ENCODER: &str =
        "custom-quality-remakes-fixed-encoder";
    /// `N` makes the Windows user capture helper of a host built with `vram` hand its frames to
    /// the service in RAM, as before, so that the encoder is fed through RAM. By default it
    /// hands them over in textures shared on the GPU, and the encoder takes them from there.
    pub const OPTION_CAPTURE_HELPER_GPU_TEXTURE: &str = "capture-helper-gpu-texture";
    /// `off`, `warn` (default) or `enforce` for file clipboard messages that cross against
    /// the clipboard direction policy.
    pub const OPTION_FILE_CLIPBOARD_DIRECTION_CHECK: &str = "file-clipboard-direction-check";
    pub const OPTION_SHOW_VIRTUAL_MOUSE: &str = "show-virtual-mouse";
    // joystick is the virtual mouse.
    // So `OPTION_SHOW_VIRTUAL_MOUSE` should also be set if `OPTION_SHOW_VIRTUAL_JOYSTICK` is set.
    pub const OPTION_SHOW_VIRTUAL_JOYSTICK: &str = "show-virtual-joystick";
    pub const OPTION_ENABLE_FLUTTER_HTTP_ON_RUST: &str = "enable-flutter-http-on-rust";
    pub const OPTION_ALLOW_ASK_FOR_NOTE: &str = "allow-ask-for-note";

    // built-in options
    pub const OPTION_DISPLAY_NAME: &str = "display-name";
    pub const OPTION_AVATAR: &str = "avatar";
    pub const OPTION_PRESET_DEVICE_GROUP_NAME: &str = "preset-device-group-name";
    pub const OPTION_PRESET_USERNAME: &str = "preset-user-name";
    pub const OPTION_PRESET_STRATEGY_NAME: &str = "preset-strategy-name";
    pub const OPTION_REMOVE_PRESET_PASSWORD_WARNING: &str = "remove-preset-password-warning";
    pub const OPTION_HIDE_SECURITY_SETTINGS: &str = "hide-security-settings";
    pub const OPTION_HIDE_NETWORK_SETTINGS: &str = "hide-network-settings";
    pub const OPTION_HIDE_SERVER_SETTINGS: &str = "hide-server-settings";
    pub const OPTION_HIDE_PROXY_SETTINGS: &str = "hide-proxy-settings";
    pub const OPTION_HIDE_REMOTE_PRINTER_SETTINGS: &str = "hide-remote-printer-settings";
    pub const OPTION_HIDE_WEBSOCKET_SETTINGS: &str = "hide-websocket-settings";
    pub const OPTION_HIDE_STOP_SERVICE: &str = "hide-stop-service";

    // Connection punch-through options
    pub const OPTION_ENABLE_UDP_PUNCH: &str = "enable-udp-punch";
    pub const OPTION_ENABLE_IPV6_PUNCH: &str = "enable-ipv6-punch";
    pub const OPTION_HIDE_USERNAME_ON_CARD: &str = "hide-username-on-card";
    pub const OPTION_HIDE_HELP_CARDS: &str = "hide-help-cards";
    pub const OPTION_DEFAULT_CONNECT_PASSWORD: &str = "default-connect-password";
    pub const OPTION_HIDE_TRAY: &str = "hide-tray";
    pub const OPTION_ONE_WAY_CLIPBOARD_REDIRECTION: &str = "one-way-clipboard-redirection";
    pub const OPTION_ALLOW_LOGON_SCREEN_PASSWORD: &str = "allow-logon-screen-password";
    pub const OPTION_ALLOW_DEEP_LINK_PASSWORD: &str = "allow-deep-link-password";
    pub const OPTION_ALLOW_DEEP_LINK_SERVER_SETTINGS: &str = "allow-deep-link-server-settings";
    pub const OPTION_ONE_WAY_FILE_TRANSFER: &str = "one-way-file-transfer";
    pub const OPTION_ALLOW_HTTPS_21114: &str = "allow-https-21114";
    pub const OPTION_USE_RAW_TCP_FOR_API: &str = "use-raw-tcp-for-api";
    pub const OPTION_ALLOW_HOSTNAME_AS_ID: &str = "allow-hostname-as-id";
    pub const OPTION_HIDE_POWERED_BY_ME: &str = "hide-powered-by-me";
    pub const OPTION_MAIN_WINDOW_ALWAYS_ON_TOP: &str = "main-window-always-on-top";
    pub const OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW: &str =
        "enable-perm-change-in-accept-window";
    pub const OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD: &str = "disable-change-permanent-password";
    pub const OPTION_DISABLE_CHANGE_ID: &str = "disable-change-id";
    pub const OPTION_DISABLE_UNLOCK_PIN: &str = "disable-unlock-pin";

    // flutter local options
    pub const OPTION_FLUTTER_REMOTE_MENUBAR_STATE: &str = "remoteMenubarState";
    pub const OPTION_FLUTTER_PEER_SORTING: &str = "peer-sorting";
    pub const OPTION_FLUTTER_PEER_TAB_INDEX: &str = "peer-tab-index";
    pub const OPTION_FLUTTER_PEER_TAB_ORDER: &str = "peer-tab-order";
    pub const OPTION_FLUTTER_PEER_TAB_VISIBLE: &str = "peer-tab-visible";
    pub const OPTION_FLUTTER_PEER_CARD_UI_TYLE: &str = "peer-card-ui-type";
    pub const OPTION_FLUTTER_CURRENT_AB_NAME: &str = "current-ab-name";
    pub const OPTION_ALLOW_REMOTE_CM_MODIFICATION: &str = "allow-remote-cm-modification";

    pub const OPTION_PRINTER_INCOMING_JOB_ACTION: &str = "printer-incomming-job-action";
    pub const OPTION_PRINTER_ALLOW_AUTO_PRINT: &str = "allow-printer-auto-print";
    pub const OPTION_PRINTER_SELECTED_NAME: &str = "printer-selected-name";

    // android floating window options
    pub const OPTION_DISABLE_FLOATING_WINDOW: &str = "disable-floating-window";
    pub const OPTION_FLOATING_WINDOW_SIZE: &str = "floating-window-size";
    pub const OPTION_FLOATING_WINDOW_UNTOUCHABLE: &str = "floating-window-untouchable";
    pub const OPTION_FLOATING_WINDOW_TRANSPARENCY: &str = "floating-window-transparency";
    pub const OPTION_FLOATING_WINDOW_SVG: &str = "floating-window-svg";

    // android keep screen on
    pub const OPTION_KEEP_SCREEN_ON: &str = "keep-screen-on";

    // Server-side: keep host system awake during incoming sessions (Security setting)
    pub const OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS: &str =
        "keep-awake-during-incoming-sessions";

    // Client-side: keep client system awake during outgoing sessions (General setting)
    pub const OPTION_KEEP_AWAKE_DURING_OUTGOING_SESSIONS: &str =
        "keep-awake-during-outgoing-sessions";

    pub const OPTION_DISABLE_GROUP_PANEL: &str = "disable-group-panel";
    pub const OPTION_DISABLE_DISCOVERY_PANEL: &str = "disable-discovery-panel";
    pub const OPTION_PRE_ELEVATE_SERVICE: &str = "pre-elevate-service";

    // proxy settings
    // The following options are not real keys, they are just used for custom client advanced settings.
    // The real keys are in Config2::socks.
    pub const OPTION_PROXY_URL: &str = "proxy-url";
    pub const OPTION_PROXY_USERNAME: &str = "proxy-username";
    pub const OPTION_PROXY_PASSWORD: &str = "proxy-password";

    // DEFAULT_DISPLAY_SETTINGS, OVERWRITE_DISPLAY_SETTINGS
    pub const KEYS_DISPLAY_SETTINGS: &[&str] = &[
        OPTION_VIEW_ONLY,
        OPTION_SHOW_MONITORS_TOOLBAR,
        OPTION_COLLAPSE_TOOLBAR,
        OPTION_SHOW_REMOTE_CURSOR,
        OPTION_FOLLOW_REMOTE_CURSOR,
        OPTION_FOLLOW_REMOTE_WINDOW,
        OPTION_ZOOM_CURSOR,
        OPTION_SHOW_QUALITY_MONITOR,
        OPTION_DISABLE_AUDIO,
        OPTION_ENABLE_FILE_COPY_PASTE,
        OPTION_DISABLE_CLIPBOARD,
        OPTION_LOCK_AFTER_SESSION_END,
        OPTION_PRIVACY_MODE,
        OPTION_TOUCH_MODE,
        OPTION_I444,
        OPTION_REVERSE_MOUSE_WHEEL,
        OPTION_SWAP_LEFT_RIGHT_MOUSE,
        OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS,
        OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION,
        OPTION_VIEW_STYLE,
        OPTION_TERMINAL_PERSISTENT,
        OPTION_SCROLL_STYLE,
        OPTION_EDGE_SCROLL_EDGE_THICKNESS,
        OPTION_IMAGE_QUALITY,
        OPTION_CUSTOM_IMAGE_QUALITY,
        OPTION_CUSTOM_FPS,
        OPTION_CUSTOM_FPS_MODE,
        OPTION_VIDEO_PROFILE,
        OPTION_TEXT_GRAYSCALE,
        OPTION_TEXT_BITRATE_KBPS,
        OPTION_TEXT_DISABLE_AUDIO,
        OPTION_CODEC_PREFERENCE,
        OPTION_SYNC_INIT_CLIPBOARD,
        OPTION_TRACKPAD_SPEED,
    ];
    // DEFAULT_LOCAL_SETTINGS, OVERWRITE_LOCAL_SETTINGS
    pub const KEYS_LOCAL_SETTINGS: &[&str] = &[
        OPTION_MOVIE_PLAYOUT_PACING,
        OPTION_ENABLE_TRAFFIC_STATS,
        OPTION_TRAFFIC_STATS_MONTHS,
        OPTION_SHOW_KEYBOARD_FOR_TEXT_FIELD,
        OPTION_THEME,
        OPTION_LANGUAGE,
        OPTION_ENABLE_CONFIRM_CLOSING_TABS,
        OPTION_ENABLE_OPEN_NEW_CONNECTIONS_IN_TABS,
        OPTION_TEXTURE_RENDER,
        OPTION_ALLOW_D3D_RENDER,
        OPTION_SYNC_AB_WITH_RECENT_SESSIONS,
        OPTION_SYNC_AB_TAGS,
        OPTION_FILTER_AB_BY_INTERSECTION,
        OPTION_REMOTE_MENUBAR_DRAG_LEFT,
        OPTION_REMOTE_MENUBAR_DRAG_RIGHT,
        OPTION_HIDE_AB_TAGS_PANEL,
        OPTION_FLUTTER_REMOTE_MENUBAR_STATE,
        OPTION_FLUTTER_PEER_SORTING,
        OPTION_FLUTTER_PEER_TAB_INDEX,
        OPTION_FLUTTER_PEER_TAB_ORDER,
        OPTION_FLUTTER_PEER_TAB_VISIBLE,
        OPTION_FLUTTER_PEER_CARD_UI_TYLE,
        OPTION_FLUTTER_CURRENT_AB_NAME,
        OPTION_DISABLE_FLOATING_WINDOW,
        OPTION_FLOATING_WINDOW_SIZE,
        OPTION_FLOATING_WINDOW_UNTOUCHABLE,
        OPTION_FLOATING_WINDOW_TRANSPARENCY,
        OPTION_FLOATING_WINDOW_SVG,
        OPTION_KEEP_SCREEN_ON,
        // Client-side: keep client system awake during outgoing sessions (General setting)
        OPTION_KEEP_AWAKE_DURING_OUTGOING_SESSIONS,
        OPTION_DISABLE_GROUP_PANEL,
        OPTION_DISABLE_DISCOVERY_PANEL,
        OPTION_PRE_ELEVATE_SERVICE,
        OPTION_ALLOW_REMOTE_CM_MODIFICATION,
        OPTION_ALLOW_AUTO_RECORD_OUTGOING,
        OPTION_VIDEO_SAVE_DIRECTORY,
        OPTION_ALLOW_CLIPBOARD_DEBUG,
        OPTION_ENABLE_UDP_PUNCH,
        OPTION_ENABLE_IPV6_PUNCH,
        OPTION_TOUCH_MODE,
        OPTION_SHOW_VIRTUAL_MOUSE,
        OPTION_SHOW_VIRTUAL_JOYSTICK,
        OPTION_ENABLE_FLUTTER_HTTP_ON_RUST,
        OPTION_ALLOW_ASK_FOR_NOTE,
    ];
    // DEFAULT_SETTINGS, OVERWRITE_SETTINGS
    pub const KEYS_SETTINGS: &[&str] = &[
        OPTION_ACCESS_MODE,
        OPTION_ENABLE_KEYBOARD,
        OPTION_ENABLE_CLIPBOARD,
        OPTION_ENABLE_FILE_TRANSFER,
        OPTION_ENABLE_CAMERA,
        OPTION_ENABLE_TERMINAL,
        OPTION_ENABLE_REMOTE_PRINTER,
        OPTION_ENABLE_AUDIO,
        OPTION_ENABLE_TUNNEL,
        OPTION_ENABLE_REMOTE_RESTART,
        OPTION_ENABLE_RECORD_SESSION,
        OPTION_ENABLE_BLOCK_INPUT,
        OPTION_ENABLE_PRIVACY_MODE,
        OPTION_ALLOW_REMOTE_CONFIG_MODIFICATION,
        OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD,
        OPTION_ENABLE_LAN_DISCOVERY,
        OPTION_DIRECT_SERVER,
        OPTION_DIRECT_ACCESS_PORT,
        OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE,
        OPTION_PEER_PAIRING_PASSPHRASE,
        OPTION_REMEMBER_PAIRED_VIEWERS,
        OPTION_ALLOW_UNVERIFIED_PEER_TRUST,
        OPTION_LAN_DISCOVERY_MODE,
        OPTION_WHITELIST,
        OPTION_ALLOW_AUTO_DISCONNECT,
        OPTION_AUTO_DISCONNECT_TIMEOUT,
        OPTION_ALLOW_ONLY_CONN_WINDOW_OPEN,
        OPTION_ALLOW_AUTO_RECORD_INCOMING,
        OPTION_ENABLE_ABR,
        OPTION_ALLOW_REMOVE_WALLPAPER,
        OPTION_ALLOW_ALWAYS_SOFTWARE_RENDER,
        OPTION_ALLOW_LINUX_HEADLESS,
        OPTION_ENABLE_HWCODEC,
        OPTION_ENCODER_CODEC_PREFERENCE,
        OPTION_APPROVE_MODE,
        OPTION_VERIFICATION_METHOD,
        OPTION_TEMPORARY_PASSWORD_LENGTH,
        OPTION_ALLOW_ID_RELAY_SERVER,
        OPTION_PROXY_URL,
        OPTION_PROXY_USERNAME,
        OPTION_PROXY_PASSWORD,
        OPTION_CUSTOM_RENDEZVOUS_SERVER,
        OPTION_API_SERVER,
        OPTION_KEY,
        OPTION_ALLOW_WEBSOCKET,
        OPTION_PRESET_ADDRESS_BOOK_NAME,
        OPTION_PRESET_ADDRESS_BOOK_TAG,
        OPTION_PRESET_ADDRESS_BOOK_ALIAS,
        OPTION_PRESET_ADDRESS_BOOK_PASSWORD,
        OPTION_PRESET_ADDRESS_BOOK_NOTE,
        OPTION_PRESET_DEVICE_USERNAME,
        OPTION_PRESET_DEVICE_NAME,
        OPTION_PRESET_NOTE,
        OPTION_ENABLE_DIRECTX_CAPTURE,
        OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE,
        OPTION_ENABLE_TRUSTED_DEVICES,
        OPTION_RELAY_SERVER,
        OPTION_ICE_SERVERS,
        OPTION_DISABLE_UDP,
        OPTION_TCP_WRITE_PACING,
        OPTION_REMOTE_TRANSPORT,
        OPTION_QUIC_LISTEN_ADDRESS,
        OPTION_QUIC_LISTEN_PORT,
        OPTION_QUIC_CONNECT_TIMEOUT_MS,
        OPTION_QUIC_KEEPALIVE_INTERVAL_MS,
        OPTION_QUIC_ENABLE_IPV6,
        OPTION_QUIC_FILE_BANDWIDTH_MBPS,
        OPTION_QUIC_PRELOGIN_TIMEOUT_SECS,
        OPTION_ALLOW_INSECURE_TLS_FALLBACK,
        OPTION_DISABLE_DIRECTIONAL_SECRETBOX,
        OPTION_PERMISSION_PROMPT_GLOBAL_INPUT_BLOCK,
        OPTION_PERMISSION_REGRANT_WITHOUT_PROMPT,
        OPTION_DISABLE_PAIRING_HOST_PROOF,
        OPTION_PAIRING_HOST_AUTH,
        OPTION_TCP_PRELOGIN_TIMEOUT_SECS,
        OPTION_PRELOGIN_LIMIT_MODE,
        OPTION_PRELOGIN_MAX_PER_SOURCE,
        OPTION_PRELOGIN_MAX_TOTAL,
        OPTION_ALLOW_TERMINAL_OS_LOGIN_BEFORE_AUTHORIZATION,
        OPTION_ALLOW_UNAPPROVED_SWITCH_SIDES,
        OPTION_DIRECT_ACCESS_SCOPE,
        OPTION_DIRECT_ACCESS_EXTRA_NETWORKS,
        OPTION_QUIC_FOLLOW_DIRECT_SERVER,
        OPTION_ALLOW_INSECURE_RELAY_SESSION,
        OPTION_ALLOW_SERVER_PERMISSION_GRANTS,
        OPTION_RELAY_SECURE_POLICY,
        OPTION_UDP_SOURCE_CHECK,
        OPTION_FILE_CLIPBOARD_DIRECTION_CHECK,
        OPTION_VIDEO_ADMISSION_BACKOFF,
        OPTION_CAPTURE_FRAME_SLOTS,
        OPTION_ENABLE_TEXTURE_ENCODE,
        OPTION_VIDEO_RECOVERY_AFTER_KEYFRAME,
        OPTION_HTTP_PROXY_FAIL_CLOSED,
        OPTION_MOVIE_TIER_KEEPS_SOFTWARE_ENCODER,
        OPTION_MOVIE_TIERS_ABOVE_60,
        OPTION_LOGON_UI_CHECK_OFF_CAPTURE_THREAD,
        OPTION_STANDARD_LOOP_DEADLINE,
        OPTION_CUSTOM_QUALITY_REMAKES_FIXED_ENCODER,
        OPTION_CAPTURE_HELPER_GPU_TEXTURE,
        OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS,
        OPTION_ALLOW_AUTO_UPDATE,
    ];

    // BUILDIN_SETTINGS
    pub const KEYS_BUILDIN_SETTINGS: &[&str] = &[
        OPTION_DISPLAY_NAME,
        OPTION_AVATAR,
        OPTION_PRESET_DEVICE_GROUP_NAME,
        OPTION_PRESET_USERNAME,
        OPTION_PRESET_STRATEGY_NAME,
        OPTION_REMOVE_PRESET_PASSWORD_WARNING,
        OPTION_HIDE_SECURITY_SETTINGS,
        OPTION_HIDE_NETWORK_SETTINGS,
        OPTION_HIDE_SERVER_SETTINGS,
        OPTION_HIDE_PROXY_SETTINGS,
        OPTION_HIDE_REMOTE_PRINTER_SETTINGS,
        OPTION_HIDE_WEBSOCKET_SETTINGS,
        OPTION_HIDE_STOP_SERVICE,
        OPTION_HIDE_USERNAME_ON_CARD,
        OPTION_HIDE_HELP_CARDS,
        OPTION_DEFAULT_CONNECT_PASSWORD,
        OPTION_HIDE_TRAY,
        OPTION_ONE_WAY_CLIPBOARD_REDIRECTION,
        OPTION_ALLOW_LOGON_SCREEN_PASSWORD,
        OPTION_ALLOW_DEEP_LINK_PASSWORD,
        OPTION_ALLOW_DEEP_LINK_SERVER_SETTINGS,
        OPTION_ONE_WAY_FILE_TRANSFER,
        OPTION_ALLOW_HTTPS_21114,
        OPTION_ALLOW_HOSTNAME_AS_ID,
        OPTION_REGISTER_DEVICE,
        OPTION_HIDE_POWERED_BY_ME,
        OPTION_MAIN_WINDOW_ALWAYS_ON_TOP,
        OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW,
        OPTION_FILE_TRANSFER_MAX_FILES,
        OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD,
        OPTION_DISABLE_CHANGE_ID,
        OPTION_DISABLE_UNLOCK_PIN,
        OPTION_USE_RAW_TCP_FOR_API,
    ];
}

pub fn common_load<
    T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug,
>(
    suffix: &str,
) -> T {
    Config::load_::<T>(suffix)
}

pub fn common_store<T: serde::Serialize>(config: &T, suffix: &str) {
    Config::store_(config, suffix);
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Status {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    values: HashMap<String, String>,
}

impl Status {
    fn load() -> Status {
        Config::load_::<Status>("_status")
    }

    fn store(&self) {
        Config::store_(self, "_status");
    }

    pub fn get(k: &str) -> String {
        STATUS
            .read()
            .unwrap()
            .values
            .get(k)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set(k: &str, v: String) {
        if Self::get(k) == v {
            return;
        }

        let mut st = STATUS.write().unwrap();
        st.values.insert(k.to_owned(), v);
        st.store();
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_unreadable_config_is_kept_once_before_defaults_replace_it() {
        let dir = std::env::temp_dir().join(format!(
            "rustadmin-hbb-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.toml");
        std::fs::write(&file, b"this is = = not toml [[").unwrap();

        let loaded: Config2 = load_path(file.clone());
        let _ = loaded;
        let kept = dir.join("settings.toml.corrupt");
        assert_eq!(std::fs::read(&kept).unwrap(), b"this is = = not toml [[");

        // A second failure does not overwrite the first copy.
        std::fs::write(&file, b"different [[ garbage").unwrap();
        let _: Config2 = load_path(file.clone());
        assert_eq!(std::fs::read(&kept).unwrap(), b"this is = = not toml [[");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pairing_host_auth_parses_known_values_and_defaults_to_warn() {
        assert_eq!(PairingHostAuth::parse(""), PairingHostAuth::Enforce);
        assert_eq!(PairingHostAuth::parse("warn"), PairingHostAuth::Warn);
        assert_eq!(PairingHostAuth::parse(" OFF "), PairingHostAuth::Off);
        assert_eq!(PairingHostAuth::parse("Enforce"), PairingHostAuth::Enforce);
        assert_eq!(PairingHostAuth::parse("strict"), PairingHostAuth::Enforce);
    }

    #[test]
    fn rollout_mode_parses_known_values_and_falls_back_to_the_default() {
        for default in [RolloutMode::Off, RolloutMode::Warn, RolloutMode::Enforce] {
            assert_eq!(RolloutMode::parse("", default), default);
            assert_eq!(RolloutMode::parse("typo", default), default);
            assert_eq!(RolloutMode::parse(" OFF ", default), RolloutMode::Off);
            assert_eq!(RolloutMode::parse("Warn", default), RolloutMode::Warn);
            assert_eq!(RolloutMode::parse("enforce", default), RolloutMode::Enforce);
        }
        assert_eq!(RELAY_SECURE_POLICY_DEFAULT, RolloutMode::Enforce);
        assert_eq!(UDP_SOURCE_CHECK_DEFAULT, RolloutMode::Enforce);
        assert_eq!(FILE_CLIPBOARD_DIRECTION_CHECK_DEFAULT, RolloutMode::Warn);
    }

    #[test]
    fn round_two_keys_are_settings() {
        for key in [
            keys::OPTION_PERMISSION_PROMPT_GLOBAL_INPUT_BLOCK,
            keys::OPTION_PERMISSION_REGRANT_WITHOUT_PROMPT,
            keys::OPTION_DISABLE_PAIRING_HOST_PROOF,
            keys::OPTION_PAIRING_HOST_AUTH,
            keys::OPTION_TCP_PRELOGIN_TIMEOUT_SECS,
            keys::OPTION_PRELOGIN_LIMIT_MODE,
            keys::OPTION_PRELOGIN_MAX_PER_SOURCE,
            keys::OPTION_PRELOGIN_MAX_TOTAL,
            keys::OPTION_ALLOW_TERMINAL_OS_LOGIN_BEFORE_AUTHORIZATION,
            keys::OPTION_ALLOW_UNAPPROVED_SWITCH_SIDES,
            keys::OPTION_DIRECT_ACCESS_SCOPE,
            keys::OPTION_DIRECT_ACCESS_EXTRA_NETWORKS,
            keys::OPTION_QUIC_FOLLOW_DIRECT_SERVER,
            keys::OPTION_ALLOW_INSECURE_RELAY_SESSION,
            keys::OPTION_ALLOW_SERVER_PERMISSION_GRANTS,
            keys::OPTION_RELAY_SECURE_POLICY,
            keys::OPTION_UDP_SOURCE_CHECK,
            keys::OPTION_FILE_CLIPBOARD_DIRECTION_CHECK,
            keys::OPTION_VIDEO_ADMISSION_BACKOFF,
            keys::OPTION_CAPTURE_FRAME_SLOTS,
            keys::OPTION_ENABLE_TEXTURE_ENCODE,
            keys::OPTION_VIDEO_RECOVERY_AFTER_KEYFRAME,
            keys::OPTION_HTTP_PROXY_FAIL_CLOSED,
            keys::OPTION_MOVIE_TIER_KEEPS_SOFTWARE_ENCODER,
            keys::OPTION_MOVIE_TIERS_ABOVE_60,
            keys::OPTION_LOGON_UI_CHECK_OFF_CAPTURE_THREAD,
            keys::OPTION_STANDARD_LOOP_DEADLINE,
            keys::OPTION_CUSTOM_QUALITY_REMAKES_FIXED_ENCODER,
            keys::OPTION_CAPTURE_HELPER_GPU_TEXTURE,
        ] {
            assert!(keys::KEYS_SETTINGS.contains(&key), "{key}");
        }
        // The "allow-" options are off unless set to Y.
        for key in [
            keys::OPTION_ALLOW_TERMINAL_OS_LOGIN_BEFORE_AUTHORIZATION,
            keys::OPTION_ALLOW_UNAPPROVED_SWITCH_SIDES,
            keys::OPTION_ALLOW_INSECURE_RELAY_SESSION,
            keys::OPTION_ALLOW_SERVER_PERMISSION_GRANTS,
        ] {
            assert!(!option2bool(key, ""), "{key}");
            assert!(option2bool(key, "Y"), "{key}");
        }
    }
    use super::*;

    fn atomic_store_test_path(name: &str) -> PathBuf {
        static NEXT_PATH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        std::env::temp_dir()
            .join(format!(
                "rustadmin-hbb-config-{}-{}-{}",
                std::process::id(),
                NEXT_PATH.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                name
            ))
            .join("nested")
            .join("config.toml")
    }

    #[test]
    fn test_store_path_atomically_creates_and_replaces_config() {
        let path = atomic_store_test_path("replace");
        let root = path.parent().and_then(Path::parent).unwrap().to_path_buf();
        let first = HashMap::from([("value".to_owned(), "first".to_owned())]);
        let second = HashMap::from([("value".to_owned(), "second".to_owned())]);

        store_path(path.clone(), &first).unwrap();
        store_path(path.clone(), &second).unwrap();

        assert_eq!(load_path::<HashMap<String, String>>(path.clone()), second);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn test_store_path_retries_windows_sharing_violation() {
        use std::os::windows::ffi::OsStrExt;
        use winapi::um::{
            fileapi::{CreateFileW, OPEN_EXISTING},
            handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
            winnt::{FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, GENERIC_READ},
        };

        let path = atomic_store_test_path("sharing");
        let root = path.parent().and_then(Path::parent).unwrap().to_path_buf();
        let first = HashMap::from([("value".to_owned(), "first".to_owned())]);
        let second = HashMap::from([("value".to_owned(), "second".to_owned())]);
        store_path(path.clone(), &first).unwrap();
        let path_wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        let write_path = path.clone();
        let writer = std::thread::spawn(move || store_path(write_path, &second));
        std::thread::sleep(Duration::from_millis(30));
        unsafe {
            CloseHandle(handle);
        }

        writer.join().unwrap().unwrap();
        assert_eq!(
            load_path::<HashMap<String, String>>(path.clone())
                .get("value")
                .map(String::as_str),
            Some("second")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn test_serialize() {
        let cfg: Config = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
        let cfg: PeerConfig = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
    }

    #[test]
    fn test_codec_preference_accepts_av1_hardware() {
        let mut cfg = UserDefaultConfig::default();
        cfg.options.insert(
            keys::OPTION_CODEC_PREFERENCE.to_owned(),
            "av1-hw".to_owned(),
        );

        assert_eq!(cfg.get(keys::OPTION_CODEC_PREFERENCE), "av1-hw");
    }

    #[test]
    fn test_codec_preference_accepts_decoder_backends_and_legacy_hq() {
        for codec in [
            "av1-sw",
            "h264-hw",
            "h264-sw",
            "h265-hw",
            "h265-sw",
            "h264-hq",
            "h265-hq",
            "h264-hq-sw",
            "h265-hq-sw",
        ] {
            let mut cfg = UserDefaultConfig::default();
            cfg.options
                .insert(keys::OPTION_CODEC_PREFERENCE.to_owned(), codec.to_owned());

            assert_eq!(cfg.get(keys::OPTION_CODEC_PREFERENCE), codec);
        }
    }

    #[test]
    fn traffic_statistics_are_local_and_on_by_default() {
        assert!(keys::KEYS_LOCAL_SETTINGS.contains(&keys::OPTION_ENABLE_TRAFFIC_STATS));
        assert!(keys::KEYS_LOCAL_SETTINGS.contains(&keys::OPTION_TRAFFIC_STATS_MONTHS));
        // Not synced with the shared settings.
        assert!(!keys::KEYS_SETTINGS.contains(&keys::OPTION_ENABLE_TRAFFIC_STATS));
        let enabled = |value: &str| option2bool(keys::OPTION_ENABLE_TRAFFIC_STATS, value);
        assert!(enabled(""));
        assert!(enabled("Y"));
        assert!(!enabled("N"));
    }

    #[test]
    fn the_keyboard_for_a_text_field_is_a_local_option() {
        assert!(keys::KEYS_LOCAL_SETTINGS.contains(&keys::OPTION_SHOW_KEYBOARD_FOR_TEXT_FIELD));
        // A device's own choice, not synced with the shared settings.
        assert!(!keys::KEYS_SETTINGS.contains(&keys::OPTION_SHOW_KEYBOARD_FOR_TEXT_FIELD));
        assert!(!keys::KEYS_DISPLAY_SETTINGS.contains(&keys::OPTION_SHOW_KEYBOARD_FOR_TEXT_FIELD));
    }

    #[test]
    fn test_text_profile_options_default_and_normalize() {
        let mut cfg = UserDefaultConfig::default();
        assert_eq!(cfg.get(keys::OPTION_TEXT_GRAYSCALE), "N");
        assert_eq!(cfg.get(keys::OPTION_TEXT_BITRATE_KBPS), "1000");
        assert_eq!(cfg.get(keys::OPTION_TEXT_DISABLE_AUDIO), "N");
        cfg.options
            .insert(keys::OPTION_TEXT_DISABLE_AUDIO.to_owned(), "Y".to_owned());
        assert_eq!(cfg.get(keys::OPTION_TEXT_DISABLE_AUDIO), "Y");
        cfg.options.insert(
            keys::OPTION_TEXT_DISABLE_AUDIO.to_owned(),
            "maybe".to_owned(),
        );
        assert_eq!(cfg.get(keys::OPTION_TEXT_DISABLE_AUDIO), "N");
        cfg.options
            .insert(keys::OPTION_TEXT_GRAYSCALE.to_owned(), "Y".to_owned());
        assert_eq!(cfg.get(keys::OPTION_TEXT_GRAYSCALE), "Y");
        cfg.options
            .insert(keys::OPTION_TEXT_GRAYSCALE.to_owned(), "maybe".to_owned());
        assert_eq!(cfg.get(keys::OPTION_TEXT_GRAYSCALE), "N");
        for (value, expected) in [("500", "500"), ("50", "1000"), ("9000", "1000")] {
            cfg.options
                .insert(keys::OPTION_TEXT_BITRATE_KBPS.to_owned(), value.to_owned());
            assert_eq!(cfg.get(keys::OPTION_TEXT_BITRATE_KBPS), expected, "{value}");
        }
    }

    #[test]
    fn test_video_profile_defaults_and_normalizes() {
        let mut cfg = UserDefaultConfig::default();
        assert_eq!(cfg.get(keys::OPTION_VIDEO_PROFILE), "standard");

        cfg.options
            .insert(keys::OPTION_VIDEO_PROFILE.to_owned(), "movie".to_owned());
        assert_eq!(cfg.get(keys::OPTION_VIDEO_PROFILE), "movie");

        cfg.options.insert(
            keys::OPTION_VIDEO_PROFILE.to_owned(),
            "unsupported".to_owned(),
        );
        assert_eq!(cfg.get(keys::OPTION_VIDEO_PROFILE), "standard");

        cfg.options
            .insert(keys::OPTION_VIDEO_PROFILE.to_owned(), "text".to_owned());
        assert_eq!(cfg.get(keys::OPTION_VIDEO_PROFILE), "text");
    }

    #[test]
    fn test_permanent_password_h1_storage_roundtrip() {
        let salt = "salt123";
        let password = "p@ssw0rd";
        let h1 = compute_permanent_password_h1(password, salt);
        let stored = encode_permanent_password_storage_from_h1(&h1);
        assert!(stored.starts_with(PERMANENT_PASSWORD_HASH_PREFIX));
        assert!(is_permanent_password_hashed_storage(&stored));
        let decoded = decode_permanent_password_h1_from_storage(&stored).unwrap();
        assert_eq!(&decoded[..], &h1[..]);
    }

    #[test]
    fn test_migrate_plaintext_permanent_password_to_hashed_storage() {
        let mut cfg = Config::default();
        cfg.password = "p@ssw0rd".to_owned();
        cfg.salt = "".to_owned();
        let changed = Config::migrate_permanent_password_to_hashed_storage(&mut cfg);
        assert!(changed);
        assert!(is_permanent_password_hashed_storage(&cfg.password));
        assert_eq!(cfg.salt.chars().count(), DEFAULT_SALT_LEN);

        let stored_h1 = decode_permanent_password_h1_from_storage(&cfg.password).unwrap();
        let expected_h1 = compute_permanent_password_h1("p@ssw0rd", &cfg.salt);
        assert_eq!(stored_h1, expected_h1);
    }

    #[test]
    fn test_migrate_plaintext_with_00_prefix_permanent_password_to_hashed_storage() {
        let mut cfg = Config::default();
        cfg.password = "00secret".to_owned();
        cfg.salt = "".to_owned();
        let changed = Config::migrate_permanent_password_to_hashed_storage(&mut cfg);
        assert!(changed);
        assert!(is_permanent_password_hashed_storage(&cfg.password));
        assert!(!cfg.salt.is_empty());

        let stored_h1 = decode_permanent_password_h1_from_storage(&cfg.password).unwrap();
        let expected_h1 = compute_permanent_password_h1("00secret", &cfg.salt);
        assert_eq!(stored_h1, expected_h1);
    }

    #[test]
    fn test_overwrite_settings() {
        let _config_guard = lock_test_config();

        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "f".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        let mut res: HashMap<String, String> = Default::default();
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 0);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("e".to_owned(), "d".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("c".to_owned(), "d".to_string());
        res.insert("d".to_owned(), "cc".to_string());
        Config::purify_options(&mut res);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "c".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        let res = Config::get_options();
        assert!(res["a"] == "b");
        assert!(res["c"] == "f");
        assert!(res["b"] == "c");
        assert!(res["d"] == "c");
        assert!(Config::get_option("a") == "b");
        assert!(Config::get_option("c") == "f");
        assert!(Config::get_option("b") == "c");
        assert!(Config::get_option("d") == "c");
        DEFAULT_SETTINGS.write().unwrap().clear();
        OVERWRITE_SETTINGS.write().unwrap().clear();
        CONFIG2.write().unwrap().options.clear();

        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(LocalConfig::get_option("a") == "b");
        assert!(LocalConfig::get_option("c") == "a");
        assert!(LocalConfig::get_option("b") == "c");
        assert!(LocalConfig::get_option("d") == "c");
        DEFAULT_LOCAL_SETTINGS.write().unwrap().clear();
        OVERWRITE_LOCAL_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();

        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        USER_DEFAULT_CONFIG
            .write()
            .unwrap()
            .0
            .options
            .insert("a".to_string(), "b".to_string());
        USER_DEFAULT_CONFIG
            .write()
            .unwrap()
            .0
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(UserDefaultConfig::read("a") == "b");
        assert!(UserDefaultConfig::read("c") == "a");
        assert!(UserDefaultConfig::read("b") == "c");
        assert!(UserDefaultConfig::read("d") == "c");
        DEFAULT_DISPLAY_SETTINGS.write().unwrap().clear();
        OVERWRITE_DISPLAY_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn test_service_ipc_path_is_shared_across_uids() {
        assert!(is_service_ipc_postfix("_service"));
        assert!(is_service_ipc_postfix("_drm"));
        assert!(is_service_ipc_postfix("_uinput_keyboard"));
        assert!(!is_service_ipc_postfix("_probe"));

        let user_1000 = Config::ipc_path_for_uid(1000, "_probe");
        let user_2000 = Config::ipc_path_for_uid(2000, "_probe");
        assert_ne!(user_1000, user_2000);

        let service_1000 = Config::ipc_path_for_uid(1000, "_service");
        let service_2000 = Config::ipc_path_for_uid(2000, "_service");
        assert_eq!(service_1000, service_2000);

        let uinput_1000 = Config::ipc_path_for_uid(1000, "_uinput_keyboard");
        let uinput_2000 = Config::ipc_path_for_uid(2000, "_uinput_keyboard");
        assert_eq!(uinput_1000, uinput_2000);
    }

    #[test]
    fn test_perm_change_in_accept_window_default_denied() {
        let _config_guard = lock_test_config();

        struct BuiltinSettingsGuard(std::collections::HashMap<String, String>);

        impl Drop for BuiltinSettingsGuard {
            fn drop(&mut self) {
                *BUILTIN_SETTINGS.write().unwrap() = self.0.clone();
            }
        }

        let _guard = BuiltinSettingsGuard(BUILTIN_SETTINGS.read().unwrap().clone());
        let key = keys::OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW.to_owned();

        {
            let mut settings = BUILTIN_SETTINGS.write().unwrap();
            settings.remove(&key);
        }
        assert!(!Config::enable_perm_change_in_accept_window());

        {
            let mut settings = BUILTIN_SETTINGS.write().unwrap();
            settings.insert(key.clone(), "N".to_owned());
        }
        assert!(!Config::enable_perm_change_in_accept_window());

        {
            let mut settings = BUILTIN_SETTINGS.write().unwrap();
            settings.insert(key, "Y".to_owned());
        }
        assert!(Config::enable_perm_change_in_accept_window());
    }

    #[test]
    fn test_config_deserialize() {
        let wrong_type_str = r#"
        id = true
        enc_id = []
        password = 1
        salt = "123456"
        key_pair = {}
        key_confirmed = "1"
        keys_confirmed = 1
        "#;
        let cfg = toml::from_str::<Config>(wrong_type_str);
        assert_eq!(
            cfg,
            Ok(Config {
                salt: "123456".to_string(),
                ..Default::default()
            })
        );

        let wrong_field_str = r#"
        hello = "world"
        key_confirmed = true
        "#;
        let cfg = toml::from_str::<Config>(wrong_field_str);
        assert_eq!(
            cfg,
            Ok(Config {
                key_confirmed: true,
                ..Default::default()
            })
        );
    }

    #[test]
    fn test_bootstrap_rendezvous_resolution() {
        let _config_guard = lock_test_config();

        let saved_bootstrap = BOOTSTRAP_CONFIG.read().unwrap().clone();
        let saved_exe = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        let saved_prod = PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
        let saved_config2 = CONFIG2.read().unwrap().clone();

        Config::set_bootstrap_config_for_test(BootstrapConfig::default());
        *EXE_RENDEZVOUS_SERVER.write().unwrap() = "".to_owned();
        *PROD_RENDEZVOUS_SERVER.write().unwrap() = "".to_owned();
        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.rendezvous_server.clear();
            config2.serial = 0;
            config2.options.clear();
        }

        assert_eq!(Config::get_rendezvous_server(), "");
        assert!(Config::get_rendezvous_servers().is_empty());
        assert!(!Config::allow_id_relay_server());

        let bootstrap = BootstrapConfig {
            rendezvous_servers: vec!["lan-only.example".to_owned(), "vpn-only.example".to_owned()],
            key: "bootstrap-key".to_owned(),
            api_server: "http://lan-only.example:21114".to_owned(),
            update_server: "http://updates.example/version/latest".to_owned(),
            trusted_peers: HashMap::from([(
                "peer-1".to_owned(),
                "peer-1-base64-signing-key".to_owned(),
            )]),
            ..Default::default()
        };
        Config::set_bootstrap_config_for_test(bootstrap);
        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.rendezvous_server = "cached.example".to_owned();
            config2.options.insert(
                "custom-rendezvous-server".to_owned(),
                "mutable.example".to_owned(),
            );
            config2.options.insert(
                "rendezvous-servers".to_owned(),
                "server-pushed.example,ignored.example".to_owned(),
            );
            config2.serial = SERIAL + 1;
        }

        assert_eq!(Config::get_rendezvous_server(), "");
        assert!(Config::get_rendezvous_servers().is_empty());

        Config::set_option(
            keys::OPTION_ALLOW_ID_RELAY_SERVER.to_owned(),
            "Y".to_owned(),
        );

        assert_eq!(
            Config::get_rendezvous_server(),
            format!("lan-only.example:{RENDEZVOUS_PORT}")
        );
        assert_eq!(
            Config::get_rendezvous_servers(),
            vec!["lan-only.example".to_owned(), "vpn-only.example".to_owned()]
        );
        assert_ne!(Config::get_rendezvous_server(), "cached.example:21116");
        assert_eq!(Config::get_bootstrap_key(), "bootstrap-key");
        assert_eq!(
            Config::get_bootstrap_api_server(),
            "http://lan-only.example:21114"
        );
        assert_eq!(
            Config::get_bootstrap_update_server(),
            "http://updates.example/version/latest"
        );
        assert_eq!(
            Config::get_bootstrap_trusted_peer_key("peer-1"),
            "peer-1-base64-signing-key"
        );
        assert_eq!(Config::get_bootstrap_trusted_peer_key("missing"), "");

        Config::set_bootstrap_config_for_test(saved_bootstrap);
        *EXE_RENDEZVOUS_SERVER.write().unwrap() = saved_exe;
        *PROD_RENDEZVOUS_SERVER.write().unwrap() = saved_prod;
        *CONFIG2.write().unwrap() = saved_config2;
    }

    #[test]
    fn test_config_test_guard_restores_server_options() {
        let saved_custom;
        let saved_relay;
        let saved_api;
        let saved_allow;
        {
            let _config_guard = lock_test_config();
            saved_custom = Config::get_option(keys::OPTION_CUSTOM_RENDEZVOUS_SERVER);
            saved_relay = Config::get_option(keys::OPTION_RELAY_SERVER);
            saved_api = Config::get_option(keys::OPTION_API_SERVER);
            saved_allow = Config::get_option(keys::OPTION_ALLOW_ID_RELAY_SERVER);

            Config::set_option(
                keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_owned(),
                "127.0.0.1:21116".to_owned(),
            );
            Config::set_option(
                keys::OPTION_RELAY_SERVER.to_owned(),
                "127.0.0.1:21117".to_owned(),
            );
            Config::set_option(
                keys::OPTION_API_SERVER.to_owned(),
                "http://127.0.0.1:21114".to_owned(),
            );
            Config::set_option(
                keys::OPTION_ALLOW_ID_RELAY_SERVER.to_owned(),
                "Y".to_owned(),
            );
        }
        {
            let _config_guard = lock_test_config();
            assert_eq!(
                Config::get_option(keys::OPTION_CUSTOM_RENDEZVOUS_SERVER),
                saved_custom
            );
            assert_eq!(Config::get_option(keys::OPTION_RELAY_SERVER), saved_relay);
            assert_eq!(Config::get_option(keys::OPTION_API_SERVER), saved_api);
            assert_eq!(
                Config::get_option(keys::OPTION_ALLOW_ID_RELAY_SERVER),
                saved_allow
            );
        }
    }

    #[test]
    fn test_encrypted_option_rejects_oversized_value_in_set_option() {
        let _config_guard = lock_test_config();

        let saved_config2 = CONFIG2.read().unwrap().clone();
        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let original = "secret-passphrase".to_owned();

        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.options.clear();
        }

        Config::set_option(key.clone(), original.clone());
        assert_eq!(Config::get_option(&key), original);

        Config::set_option(key.clone(), "x".repeat(ENCRYPT_MAX_LEN + 1));
        assert_eq!(Config::get_option(&key), original);

        *CONFIG2.write().unwrap() = saved_config2;
    }

    #[test]
    fn test_encrypted_option_rejects_oversized_value_in_set_options() {
        let _config_guard = lock_test_config();

        let saved_config2 = CONFIG2.read().unwrap().clone();
        let key = keys::OPTION_PEER_PAIRING_PASSPHRASE.to_owned();
        let original = "peer-secret-passphrase".to_owned();

        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.options.clear();
        }

        Config::set_option(key.clone(), original.clone());
        assert_eq!(Config::get_option(&key), original);

        let mut options = HashMap::new();
        options.insert(key.clone(), "x".repeat(ENCRYPT_MAX_LEN + 1));
        Config::set_options(options);
        assert_eq!(Config::get_option(&key), original);

        *CONFIG2.write().unwrap() = saved_config2;
    }

    #[test]
    fn test_reapplying_direct_pairing_passphrase_keeps_paired_viewers() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let passphrase = "same-direct-passphrase";
        let encrypted = encrypt_str_or_original(passphrase, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.options.clear();
            config2.options.insert(key.clone(), encrypted.clone());
            config2.paired_viewers = "paired-viewers-sentinel".to_owned();
        }

        Config::set_option(key.clone(), passphrase.to_owned());

        let config2 = CONFIG2.read().unwrap();
        assert_eq!(config2.options.get(&key), Some(&encrypted));
        assert_eq!(config2.paired_viewers, "paired-viewers-sentinel");
    }

    #[test]
    fn test_bulk_reapplying_direct_pairing_passphrase_keeps_paired_viewers() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let passphrase = "same-direct-passphrase";
        let encrypted = encrypt_str_or_original(passphrase, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.options.clear();
            config2.options.insert(key.clone(), encrypted.clone());
            config2.paired_viewers = "paired-viewers-sentinel".to_owned();
        }
        let mut options = HashMap::new();
        options.insert(key.clone(), passphrase.to_owned());

        Config::set_options(options);

        let config2 = CONFIG2.read().unwrap();
        assert_eq!(config2.options.get(&key), Some(&encrypted));
        assert_eq!(config2.paired_viewers, "paired-viewers-sentinel");
    }

    #[test]
    fn test_changing_direct_pairing_passphrase_clears_paired_viewers() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let encrypted =
            encrypt_str_or_original("old-passphrase", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        {
            let mut config2 = CONFIG2.write().unwrap();
            config2.options.clear();
            config2.options.insert(key.clone(), encrypted);
            config2.paired_viewers = "paired-viewers-sentinel".to_owned();
        }

        Config::set_option(key.clone(), "new-passphrase".to_owned());

        let config2 = CONFIG2.read().unwrap();
        assert!(config2.paired_viewers.is_empty());
        drop(config2);
        assert_eq!(Config::get_option(&key), "new-passphrase");
    }

    #[test]
    fn test_generated_key_pair_is_persisted_before_return() {
        let _config_guard = lock_test_config();

        {
            let mut config = CONFIG.write().unwrap();
            config.key_pair = Default::default();
            config.store();
        }
        *KEY_PAIR.lock().unwrap() = None;

        let key_pair = Config::get_key_pair();

        assert!(!key_pair.0.is_empty());
        assert!(!key_pair.1.is_empty());
        assert_eq!(CONFIG.read().unwrap().key_pair, key_pair);
        let stored: Config = load_path(Config::file());
        assert_eq!(stored.key_pair, key_pair);
    }

    #[test]
    fn test_key_pair_is_published_before_config_encryption() {
        let _config_guard = lock_test_config();
        *KEY_PAIR.lock().unwrap() = None;
        let mut config = Config::default();

        assert!(Config::ensure_key_pair(&mut config));
        assert!(!config.key_pair.0.is_empty());
        assert!(!config.key_pair.1.is_empty());
        assert_eq!(KEY_PAIR.lock().unwrap().as_ref(), Some(&config.key_pair));

        // Android's encryption path calls get_uuid(), which must now return from
        // KEY_PAIR without trying to initialize CONFIG recursively.
        assert_eq!(Config::get_key_pair(), config.key_pair);
    }

    #[test]
    fn test_set_config_invalidates_stale_key_pair_cache() {
        let _config_guard = lock_test_config();

        let config = Config::get();
        let stale = (vec![1; sign::SECRETKEYBYTES], vec![2; sign::PUBLICKEYBYTES]);
        assert_ne!(config.key_pair, stale);
        *KEY_PAIR.lock().unwrap() = Some(stale);

        assert!(!Config::set(config));
        assert!(KEY_PAIR.lock().unwrap().is_none());
    }

    #[test]
    fn test_normalize_imported_options_encrypts_plaintext_pairing_passphrase() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let mut config2 = Config2::default();
        config2
            .options
            .insert(key.clone(), "local-secret".to_owned());

        config2.normalize_imported_options();

        let stored = config2.options.get(&key).cloned().unwrap_or_default();
        assert_ne!(stored, "local-secret");
        let mut decrypted = stored;
        Config::maybe_decrypt_option_value(&key, &mut decrypted);
        assert_eq!(decrypted, "local-secret");
    }

    #[test]
    fn test_normalize_imported_options_reencrypts_decryptable_pairing_passphrase() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_PEER_PAIRING_PASSPHRASE.to_owned();
        let mut config2 = Config2::default();
        config2.options.insert(
            key.clone(),
            encrypt_str_or_original("peer-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN),
        );

        config2.normalize_imported_options();

        let mut decrypted = config2.options.get(&key).cloned().unwrap_or_default();
        Config::maybe_decrypt_option_value(&key, &mut decrypted);
        assert_eq!(decrypted, "peer-secret");
    }

    #[test]
    fn test_normalize_imported_options_keeps_undecryptable_ciphertext() {
        let _config_guard = lock_test_config();

        let key = keys::OPTION_DIRECT_ACCESS_PAIRING_PASSPHRASE.to_owned();
        let payload = vec![0u8; sodiumoxide::crypto::secretbox::MACBYTES];
        let encrypted_looking =
            PASSWORD_ENC_VERSION.to_owned() + &base64::encode(payload, base64::Variant::Original);
        let mut config2 = Config2::default();
        config2
            .options
            .insert(key.clone(), encrypted_looking.clone());

        config2.normalize_imported_options();

        assert_eq!(config2.options.get(&key), Some(&encrypted_looking));
    }

    #[test]
    fn test_user_default_edge_acceleration_options() {
        let mut cfg = UserDefaultConfig::default();

        cfg.options.insert(
            keys::OPTION_SCROLL_STYLE.to_owned(),
            "scrolledgeaccel".to_owned(),
        );
        assert_eq!(
            cfg.get(keys::OPTION_SCROLL_STYLE),
            "scrolledgeaccel".to_owned()
        );

        cfg.options.insert(
            keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS.to_owned(),
            "300".to_owned(),
        );
        assert_eq!(cfg.get(keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS), "300");

        cfg.options.insert(
            keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS.to_owned(),
            "301".to_owned(),
        );
        assert_eq!(cfg.get(keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS), "100");

        let max_edge_thickness =
            toml::from_str::<PeerConfig>("edge_scroll_edge_thickness = 300").unwrap();
        assert_eq!(max_edge_thickness.edge_scroll_edge_thickness, 300);

        let over_limit_edge_thickness =
            toml::from_str::<PeerConfig>("edge_scroll_edge_thickness = 301").unwrap();
        assert_eq!(
            over_limit_edge_thickness.edge_scroll_edge_thickness,
            PeerConfig::default_edge_scroll_edge_thickness()
        );
    }

    #[test]
    fn test_peer_config_deserialize() {
        let default_peer_config = toml::from_str::<PeerConfig>("").unwrap();
        // test custom_resolution
        {
            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            custom_resolutions = true
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            [custom_resolutions.0]
            w = "1920"
            h = 1080
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_field_str = r#"
            [custom_resolutions.0]
            w = 1920
            h = 1080
            hello = "world"
            [ui_flutter]
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.custom_resolutions =
                HashMap::from([("0".to_string(), Resolution { w: 1920, h: 1080 })]);
            let cfg = toml::from_str::<PeerConfig>(wrong_field_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_field_str");
        }
    }

    #[test]
    fn test_store_load() {
        let peerconfig_id = "123456789";
        let cfg: PeerConfig = Default::default();
        cfg.store(&peerconfig_id);
        assert_eq!(PeerConfig::load(&peerconfig_id), cfg);

        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                // ignore file type information by masking with 0o777 (see https://stackoverflow.com/a/50045872)
                fs::metadata(PeerConfig::path(&peerconfig_id))
                    .expect("reading metadata failed")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    /// A peer config with an informed platform, so that the listing keeps it.
    fn listed_peer_config() -> PeerConfig {
        let mut cfg = PeerConfig::default();
        cfg.info.platform = "Linux".to_string();
        cfg
    }

    /// The file of a peer is named after its id, base64-encoded when the id holds a character
    /// that a file name cannot. The standard alphabet has `/`: for an id such as `ab?cd` the
    /// file went into a subdirectory, and the peer vanished from the list. `.` and `..` named
    /// the directory itself.
    #[test]
    fn every_peer_id_gets_a_file_of_its_own_in_the_peers_directory() {
        let peers = Config::path(PEERS);
        for id in ["ab?cd", "x?y?z/w", ".", ".."] {
            let path = PeerConfig::path(id);
            assert_eq!(
                path.parent(),
                Some(peers.as_path()),
                "{:?} -> {:?}",
                id,
                path
            );
            assert!(
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".toml") && name != ".toml"),
                "{:?} -> {:?}",
                id,
                path
            );
        }
        let id = "r6?test-peer-list";
        PeerConfig::remove(id);
        listed_peer_config().store(id);
        let listed = PeerConfig::peers(Some(vec![id.to_string()]));
        PeerConfig::remove(id);
        assert_eq!(
            listed
                .iter()
                .map(|(listed, _, _)| listed.as_str())
                .collect::<Vec<_>>(),
            vec![id]
        );
    }

    /// Every file an earlier version could list keeps its name: plain ids, and ids whose
    /// standard base64 has no `/`. Both kinds of encoded names are read back as the id.
    #[test]
    fn peer_file_names_of_earlier_versions_are_kept_and_both_encodings_are_read() {
        assert_eq!(peer_file_stem("123456789"), "123456789");
        assert_eq!(
            peer_file_stem("192.168.1.2:21118"),
            "base64_MTkyLjE2OC4xLjI6MjExMTg="
        );
        assert_eq!(peer_file_stem("ab?cd"), "base64url_YWI_Y2Q");
        assert_eq!(peer_file_stem(".."), "base64_Li4=");
        assert_eq!(peer_file_stem(""), "base64url_");
        for id in [
            "123456789",
            "192.168.1.2:21118",
            "ab?cd",
            "x?y?z/w",
            ".",
            "..",
            "",
        ] {
            assert_eq!(peer_id_from_file_stem(peer_file_stem(id)), id, "{:?}", id);
        }
        assert_eq!(peer_id_from_file_stem("base64_".to_string()), "base64_");
    }

    /// A peer stored by an earlier version in a subdirectory: its settings are found again,
    /// moved under the current name, and the peer is listed.
    #[test]
    fn peer_file_in_the_subdirectory_of_an_earlier_version_is_moved() {
        let id = "r6?test-legacy-peer";
        PeerConfig::remove(id);
        let legacy = PeerConfig::legacy_path(id).expect("this id had a subdirectory");
        assert_ne!(legacy.parent(), Some(Config::path(PEERS).as_path()));
        let mut cfg = listed_peer_config();
        cfg.view_style = "adaptive".to_string();
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, toml::to_string(&cfg).unwrap()).unwrap();
        assert!(PeerConfig::exists(id));

        let loaded = PeerConfig::load(id);
        assert_eq!(loaded.view_style, "adaptive");
        assert!(
            PeerConfig::path(id).exists(),
            "not stored under the current name"
        );
        assert!(!legacy.exists(), "the old file is still there");
        assert!(
            !legacy.parent().unwrap().exists(),
            "the empty subdirectory is still there"
        );
        let listed = PeerConfig::peers(Some(vec![id.to_string()]));
        PeerConfig::remove(id);
        assert_eq!(listed.len(), 1);
        assert!(!PeerConfig::exists(id));
    }
}
