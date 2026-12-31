//! Apple ID authentication, 2FA verification, handle management, and
//! `--local-loopback` auth state machine for `enclave-crypto-bridge`.
//!
//! Security invariants:
//! - Passwords and 6-digit 2FA codes are wrapped in `Zeroizing<String>`, never
//!   logged, never persisted to SQLite or `config.json`, and zeroized as soon as
//!   the Apple GSA handshake finishes or fails.
//! - Credentials emitted by `imsg` (`client.json`, `push_identity.json`,
//!   `ids_auth.json`, `ids_cert.der`, `ids_key.der`, `ngm_identity.json`) remain
//!   strictly inside `<state_dir>` at mode `0600`.
//! - `clear_live_account_files` is ONLY invoked by explicit user `AuthSignOut`,
//!   and NEVER removes message history (`enclave-stage2.db*`, `attachments/`).

use crate::error::{BridgeError, BridgeResult};
use crate::live_courier::{
    baa_signer, has_live_credentials, is_handle_uri, is_placeholder_handle, load_config,
    normalize_handle, resolve_live_identity, save_config, write_atomic_0600, LiveIdentity,
};
use crate::protocol::BridgeEvent;
use base64::Engine as _;
use imsg::adi_provision::{provision_direct, DeviceHeaders};
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette, MacAnisetteProvider};
use imsg::apns::{obtain_push_identity, obtain_push_identity_aurora_sep, PushIdentity};
use imsg::aurora_baa::AuroraBaaClient;
use imsg::client::{AuthOutcome, Client};
use imsg::csr::{cert_validity_unix, IdsRegistrationRsaKeyPair};
use imsg::ids::{
    local_hardware_serial, register_all_handles, IdsAuthMaterial, MultiHandleRegistration,
    MADRID_SERVICE,
};
use imsg::messages::IdsMessageIdentity;
use imsg::nac::{NacProvider as _, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::IMessageError;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Credential and ratchet files removed on explicit `AuthSignOut`.
/// Never includes `enclave-stage2.db*` or `attachments/`.
const LIVE_CREDENTIAL_FILES: &[&str] = &[
    "client.json",
    "gsa.json",
    "direct-state.json",
    "push_identity.json",
    "push_cert.der",
    "push_key.der",
    "push_token.bin",
    "ids_auth.json",
    "ids_cert.der",
    "ids_key.der",
    "msg_ec.der",
    "msg_rsa.der",
    "ngm_identity.json",
    "messenger_state.json",
    "peer_targets_cache.json",
];

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Secret-free account auth & APNs status summary returned by `auth_*` RPCs
/// and `BridgeEvent::AuthStatusUpdated`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatusSnapshot {
    pub state: String,
    pub apple_id: String,
    pub confirmed_handles: Vec<String>,
    pub default_handle: String,
    pub apns_connected: bool,
    pub connection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AuthStatusSnapshot {
    pub fn into_event(&self) -> BridgeEvent {
        BridgeEvent::AuthStatusUpdated {
            state: self.state.clone(),
            apple_id: self.apple_id.clone(),
            confirmed_handles: self.confirmed_handles.clone(),
            default_handle: self.default_handle.clone(),
            apns_connected: self.apns_connected,
            connection: self.connection.clone(),
            error: self.error.clone(),
        }
    }
}

/// Pending trusted-device 2FA context retained strictly in memory until the
/// 6-digit code completes, fails into re-login, or the user cancels/signs out.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct PendingTwoFa {
    pub(crate) apple_id: String,
    pub(crate) password: Zeroizing<String>,
}

impl std::fmt::Debug for PendingTwoFa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingTwoFa")
            .field("apple_id", &self.apple_id)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Deterministic in-memory auth state for `TransportMode::LocalLoopback`.
#[derive(Debug, Clone)]
pub(crate) struct LoopbackAuthState {
    pub(crate) state: String,
    pub(crate) apple_id: String,
    pub(crate) confirmed_handles: Vec<String>,
    pub(crate) default_handle: String,
    pub(crate) pending_two_fa: bool,
    pub(crate) error: Option<String>,
}

impl LoopbackAuthState {
    pub(crate) fn new(self_handle: &str) -> Self {
        let norm = normalize_handle(self_handle);
        if is_placeholder_handle(&norm) || norm.is_empty() {
            Self {
                state: "signed_out".into(),
                apple_id: String::new(),
                confirmed_handles: Vec::new(),
                default_handle: String::new(),
                pending_two_fa: false,
                error: None,
            }
        } else {
            let apple_id = norm.strip_prefix("mailto:").unwrap_or("").to_owned();
            Self {
                state: "signed_in".into(),
                apple_id,
                confirmed_handles: vec![norm.clone()],
                default_handle: norm,
                pending_two_fa: false,
                error: None,
            }
        }
    }
}

/// Unlocked blocking live auth work produced under `session_mutex` and executed
/// outside the lock.
pub(crate) enum LiveAuthJob {
    SignIn {
        state_dir: PathBuf,
        apple_id: String,
        password: Zeroizing<String>,
    },
    Submit2fa {
        state_dir: PathBuf,
        apple_id: String,
        password: Option<Zeroizing<String>>,
        code: Zeroizing<String>,
    },
    SetDefaultHandle {
        state_dir: PathBuf,
        handle: String,
    },
}

/// Result of running a [`LiveAuthJob`] outside `session_mutex`.
pub(crate) enum LiveAuthOutcome {
    NeedsTwoFactor {
        apple_id: String,
        password: Zeroizing<String>,
    },
    SignedIn {
        #[allow(dead_code)]
        apple_id: String,
        identity: LiveIdentity,
        #[allow(dead_code)]
        confirmed_handles: Vec<String>,
    },
    HandleUpdated {
        identity: LiveIdentity,
        #[allow(dead_code)]
        confirmed_handles: Vec<String>,
    },
}

impl LiveAuthJob {
    pub(crate) fn run(self) -> BridgeResult<LiveAuthOutcome> {
        match self {
            Self::SignIn {
                state_dir,
                apple_id,
                password,
            } => live_sign_in(&state_dir, &apple_id, password),
            Self::Submit2fa {
                state_dir,
                apple_id,
                password,
                code,
            } => live_submit_2fa(&state_dir, &apple_id, password, code),
            Self::SetDefaultHandle { state_dir, handle } => {
                live_set_default_handle(&state_dir, &handle)
            }
        }
    }
}

/// Remove local Apple ID credentials and ratchets on explicit `AuthSignOut`
/// while preserving `enclave-stage2.db*`, `attachments/`, `store.json`, and `device.json`.
pub(crate) fn clear_live_account_files(state_dir: &Path) -> BridgeResult<()> {
    let cfg_path = state_dir.join("config.json");
    if cfg_path.exists() {
        let mut cfg = load_config(state_dir);
        cfg.apple_id_email = None;
        cfg.default_handle = None;
        cfg.confirmed_handles.clear();
        cfg.service_certs.clear();
        save_config(state_dir, &cfg)?;
    }
    for name in LIVE_CREDENTIAL_FILES {
        let p = state_dir.join(name);
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BridgeError::Io(format!("remove {name}: {}", e.kind())));
            }
        }
    }
    Ok(())
}

/// Read the current secret-free account status from disk when in `LiveRequired`.
pub(crate) fn read_live_status_from_disk(state_dir: &Path) -> (String, String, Vec<String>, String) {
    let cfg = load_config(state_dir);
    let apple_id = cfg
        .apple_id_email
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let mut handles: Vec<String> = Vec::new();
    for h in &cfg.confirmed_handles {
        let norm = normalize_handle(h);
        if is_handle_uri(&norm) && !is_placeholder_handle(&norm) && !handles.contains(&norm) {
            handles.push(norm);
        }
    }
    if has_live_credentials(state_dir) {
        let default_handle = resolve_live_identity(state_dir, None)
            .map(|id| id.self_handle)
            .unwrap_or_default();
        return ("signed_in".into(), apple_id, handles, default_handle);
    }
    let mut client = Client::new();
    if client.load_state(&state_dir.join("client.json")).unwrap_or(false) {
        if let Some(sess) = client.login_session() {
            if sess.needs_2fa {
                return ("needs_2fa".into(), apple_id, handles, String::new());
            }
        }
    }
    ("signed_out".into(), apple_id, handles, String::new())
}

fn load_device_json(state_dir: &Path) -> BridgeResult<serde_json::Value> {
    let raw = std::fs::read(state_dir.join("device.json"))
        .map_err(|e| BridgeError::Io(format!("read device.json: {}", e.kind())))?;
    serde_json::from_slice(&raw)
        .map_err(|e| BridgeError::Protocol(format!("parse device.json: {e}")))
}

fn ensure_device_identity(state_dir: &Path) -> BridgeResult<(DeviceHeaders, String)> {
    let p = state_dir.join("device.json");
    if p.exists() {
        let v = load_device_json(state_dir)?;
        let get = |k: &str| {
            v[k].as_str()
                .map(str::to_owned)
                .ok_or_else(|| BridgeError::Protocol(format!("device.json missing {k}")))
        };
        return Ok((
            DeviceHeaders {
                unique_device_id: get("unique_device_id")?,
                server_friendly_description: get("server_friendly_description")?,
                local_user_uuid: get("local_user_uuid")?,
            },
            get("adi_identifier")?,
        ));
    }
    let dh = DeviceHeaders::generate();
    let mut rand_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
    let adi_identifier = hex::encode(rand_bytes);
    let body = serde_json::to_vec_pretty(&serde_json::json!({
        "unique_device_id": dh.unique_device_id,
        "server_friendly_description": dh.server_friendly_description,
        "local_user_uuid": dh.local_user_uuid,
        "adi_identifier": adi_identifier,
    }))
    .map_err(|e| BridgeError::Protocol(format!("encode device.json: {e}")))?;
    write_atomic_0600(&p, &body)?;
    Ok((dh, adi_identifier))
}

fn build_anisette(state_dir: &Path, adi_identifier: &str) -> BridgeResult<Box<dyn AnisetteProvider>> {
    if let Ok(mac) = MacAnisetteProvider::from_env() {
        return Ok(Box::new(mac));
    }
    let dh = load_device_json(state_dir)?;
    let cfg = AnisetteConfig {
        adi_identifier: adi_identifier.to_owned(),
        ds_id: -2,
        routing_info: std::env::var("IMSG_RINFO")
            .unwrap_or_else(|_| dh["rinfo"].as_str().unwrap_or("").to_owned()),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").to_owned(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").to_owned(),
        serial_number: local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".to_owned(),
        locale: "en_US".to_owned(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .to_owned(),
    };
    let state_path = state_dir.join("direct-state.json");
    let provider = DirectAnisette::load_state(&state_path, cfg)?
        .ok_or_else(|| BridgeError::NotConnected("direct-state.json is not provisioned".into()))?;
    Ok(Box::new(provider))
}

/// Load `device.json`, Anisette (`direct-state.json` or `MacAnisetteProvider`), and
/// `client.json` to build an initialized Messages-in-iCloud [`imsg::CloudKitClient`].
/// Never mutates `device.json`; fails cleanly when credentials are absent.
pub(crate) fn open_cloudkit_messages_client(
    state_dir: &Path,
) -> BridgeResult<(imsg::CloudKitClient, Box<dyn AnisetteProvider>)> {
    let v = load_device_json(state_dir)?;
    let get = |k: &str| {
        v[k].as_str()
            .map(str::to_owned)
            .ok_or_else(|| BridgeError::Protocol(format!("device.json missing {k}")))
    };
    let unique_device_id = get("unique_device_id")?;
    let adi_identifier = get("adi_identifier")?;
    let mut ani = build_anisette(state_dir, &adi_identifier)?;

    let mut client = Client::new();
    let client_path = state_dir.join("client.json");
    if !client.load_state(&client_path)? {
        return Err(BridgeError::NotConnected("client.json is missing".into()));
    }
    let had_cached_session = client.cloudkit_session().is_some();
    let mme_token = if let Some(ck_sess) = client.cloudkit_session() {
        Zeroizing::new(ck_sess.mme_auth_token.clone())
    } else {
        let cfg = load_config(state_dir);
        let email = cfg
            .apple_id_email
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BridgeError::NotConnected("Apple ID email is missing".into()))?;
        let tok = Zeroizing::new(
            client
                .mme_login(&email, &unique_device_id, &mut *ani)?
                .mme_auth_token
                .clone(),
        );
        client.save_state(&client_path)?;
        tok
    };

    let mut ck = client.cloudkit_messages_client()?;
    let ani_data = ani.get_data()?;
    if let Err(first_err) = ck.ck_app_init(&mme_token, &ani_data) {
        if had_cached_session {
            let cfg = load_config(state_dir);
            if let Some(email) = cfg.apple_id_email.filter(|s| !s.trim().is_empty()) {
                if let Ok(refreshed) = client.mme_login(&email, &unique_device_id, &mut *ani) {
                    let refreshed_tok = Zeroizing::new(refreshed.mme_auth_token.clone());
                    let _ = client.save_state(&client_path);
                    ck = client.cloudkit_messages_client()?;
                    let ani_data2 = ani.get_data()?;
                    ck.ck_app_init(&refreshed_tok, &ani_data2)?;
                    return Ok((ck, ani));
                }
            }
        }
        return Err(BridgeError::from(first_err));
    }
    Ok((ck, ani))
}

fn provision_adi(state_dir: &Path) -> BridgeResult<()> {
    let state_path = state_dir.join("direct-state.json");
    if state_path.exists() && state_dir.join("device.json").exists() {
        return Ok(());
    }
    let (headers, adi_identifier) = ensure_device_identity(state_dir)?;
    let provisioned = provision_direct(-2, &headers)?;
    let dh = load_device_json(state_dir)?;
    let cfg = AnisetteConfig {
        adi_identifier,
        ds_id: -2,
        routing_info: dh["rinfo"].as_str().unwrap_or("").to_owned(),
        local_user_uuid: dh["local_user_uuid"].as_str().unwrap_or("").to_owned(),
        device_id: dh["unique_device_id"].as_str().unwrap_or("").to_owned(),
        serial_number: local_hardware_serial().unwrap_or_default(),
        timezone: "UTC".to_owned(),
        locale: "en_US".to_owned(),
        client_info: dh["server_friendly_description"]
            .as_str()
            .unwrap_or("")
            .to_owned(),
    };
    let provider = DirectAnisette::new(cfg, provisioned);
    provider.save_state(&state_path)?;
    Ok(())
}

fn is_gsa_env_mismatch(err: &IMessageError) -> bool {
    matches!(err, IMessageError::Auth(msg) if msg.contains("ec=-29004"))
}

fn login_with_reprovision_retry(
    state_dir: &Path,
    email: &str,
    password: &str,
) -> BridgeResult<(
    Client,
    AuthOutcome,
    DeviceHeaders,
    Box<dyn AnisetteProvider>,
)> {
    const MAX_ATTEMPTS: usize = 5;
    let using_external = MacAnisetteProvider::from_env().is_ok();
    for attempt in 1..=MAX_ATTEMPTS {
        if !using_external && !state_dir.join("direct-state.json").exists() {
            provision_adi(state_dir)?;
        }
        let (headers, adi_identifier) = ensure_device_identity(state_dir)?;
        let mut ani = build_anisette(state_dir, &adi_identifier)?;
        let mut client = Client::new();
        match client.login(email, password, &mut *ani) {
            Ok(outcome) => return Ok((client, outcome, headers, ani)),
            Err(e) if !using_external && is_gsa_env_mismatch(&e) && attempt < MAX_ATTEMPTS => {
                log::info!(
                    "GSA returned ec=-29004 (attempt {attempt}/{MAX_ATTEMPTS}); reprovisioning ADI"
                );
                let _ = std::fs::remove_file(state_dir.join("direct-state.json"));
                let _ = std::fs::remove_file(state_dir.join("device.json"));
                provision_adi(state_dir)?;
            }
            Err(e) => return Err(BridgeError::from(e)),
        }
    }
    Err(BridgeError::Protocol(
        "GSA login failed after maximum ADI reprovision attempts".into(),
    ))
}

fn ensure_ids_auth_cert(
    state_dir: &Path,
    client: &mut Client,
    email: &str,
    device_uuid: &str,
    ani: &mut dyn AnisetteProvider,
) -> BridgeResult<IdsAuthMaterial> {
    let auth_path = state_dir.join("ids_auth.json");
    if let Ok(Some(existing)) = IdsAuthMaterial::load_json(&auth_path) {
        if existing
            .validity_unix()
            .is_ok_and(|(_, na)| na > unix_now_s().saturating_add(86_400))
        {
            return Ok(existing);
        }
    }
    if client.cloudkit_session().is_none() {
        client.mme_login(email, device_uuid, ani)?;
        client.save_state(&state_dir.join("client.json"))?;
    }
    client.ensure_ids_bag()?;
    let reg_key = IdsRegistrationRsaKeyPair::generate()?;
    let auth_cert_der = client.authenticate_ds(&reg_key)?;
    let mat = IdsAuthMaterial {
        reg_key,
        auth_cert_der,
    };
    mat.save_json(&auth_path)?;
    Ok(mat)
}

fn ensure_push_identity(state_dir: &Path) -> BridgeResult<PushIdentity> {
    let out = state_dir.join("push_identity.json");
    if let Ok(Some(existing)) = PushIdentity::load_json(&out) {
        if !existing.token.is_empty()
            && cert_validity_unix(&existing.cert_der)
                .is_ok_and(|(_, na)| na > unix_now_s().saturating_add(86_400))
        {
            return Ok(existing);
        }
    }
    let use_aurora = AuroraBaaClient::default_socket().is_available()
        && std::env::var("IMSG_ALBERT_FAIRPLAY_KEY_B64")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true);
    let push = if use_aurora {
        obtain_push_identity_aurora_sep(None)?
    } else {
        obtain_push_identity()?
    };
    push.save_json(&out)?;
    Ok(push)
}

fn complete_registration(
    state_dir: &Path,
    client: &mut Client,
    email: &str,
    device_uuid: &str,
    ani: &mut dyn AnisetteProvider,
) -> BridgeResult<(LiveIdentity, Vec<String>)> {
    let dsid = client
        .login_session()
        .map(|l| l.dsid.clone())
        .ok_or_else(|| BridgeError::NotConnected("Apple ID login session missing DSID".into()))?;
    let auth = ensure_ids_auth_cert(state_dir, client, email, device_uuid, ani)?;
    let push = ensure_push_identity(state_dir)?;
    if push.token.is_empty() {
        return Err(BridgeError::Protocol(
            "push_identity.json has an empty APNs push token".into(),
        ));
    }

    let msg_ec_path = state_dir.join("msg_ec.der");
    let msg_rsa_path = state_dir.join("msg_rsa.der");
    let msg_id = if msg_ec_path.exists() && msg_rsa_path.exists() {
        let ec = std::fs::read(&msg_ec_path)?;
        let rsa = std::fs::read(&msg_rsa_path)?;
        IdsMessageIdentity::from_der(&ec, &rsa)?
    } else {
        let fresh = IdsMessageIdentity::generate()?;
        write_atomic_0600(&msg_ec_path, fresh.signing_pkcs8())?;
        write_atomic_0600(&msg_rsa_path, &fresh.encryption_pkcs1())?;
        fresh
    };

    let ngm_path = state_dir.join("ngm_identity.json");
    let ngm = match NgmIdentity::load_json(&ngm_path)? {
        Some(existing) => existing,
        None => {
            let fresh = NgmIdentity::generate()?;
            fresh.save_json(&ngm_path)?;
            fresh
        }
    };

    let cfg = load_config(state_dir);
    let signer = baa_signer(&cfg)?;
    if let Some(ref s) = signer {
        let _ = s.baa_cert_chain()?;
        let _ = s.sign_ecdsa_sha256(b"imsg-baa-preflight")?;
    }

    let mut nac = PureRustNacProvider::new();
    let vd_b64 = nac.generate_validation_data()?;
    let vd = base64::engine::general_purpose::STANDARD
        .decode(vd_b64.trim())
        .map_err(|_| BridgeError::Protocol("validation data is not base64".into()))?;

    let fallback = normalize_handle(email);
    let reg: MultiHandleRegistration = register_all_handles(
        client,
        &format!("D:{dsid}"),
        &auth,
        &push,
        &msg_id,
        &ngm,
        &vd,
        signer.as_deref(),
        std::slice::from_ref(&fallback),
        None,
        None,
    )?;

    write_atomic_0600(&state_dir.join("ids_cert.der"), &reg.cert_der)?;
    write_atomic_0600(&state_dir.join("ids_key.der"), auth.reg_key.pkcs1_der())?;

    let mut updated = load_config(state_dir);
    updated.apple_id_email = Some(email.to_owned());
    updated.default_handle = Some(reg.default_handle.clone());
    updated.confirmed_handles = reg.registered_uris.clone();
    if !reg.service_certs.is_empty() {
        updated.service_certs = reg.service_certs;
    } else if !updated.service_certs.contains_key(MADRID_SERVICE) {
        updated
            .service_certs
            .insert(MADRID_SERVICE.to_owned(), reg.cert_der.clone());
    }
    save_config(state_dir, &updated)?;

    let identity = resolve_live_identity(state_dir, Some(&reg.default_handle)).unwrap_or_else(|| {
        let aliases = reg
            .registered_uris
            .iter()
            .filter(|h| !h.eq_ignore_ascii_case(&reg.default_handle))
            .cloned()
            .collect();
        LiveIdentity {
            self_handle: reg.default_handle.clone(),
            self_aliases: aliases,
        }
    });
    Ok((identity, reg.registered_uris))
}

fn live_sign_in(
    state_dir: &Path,
    apple_id: &str,
    mut password: Zeroizing<String>,
) -> BridgeResult<LiveAuthOutcome> {
    let email = apple_id.trim().to_owned();
    let (mut client, outcome, headers, mut ani) =
        login_with_reprovision_retry(state_dir, &email, password.as_str())?;

    let mut cfg = load_config(state_dir);
    cfg.apple_id_email = Some(email.clone());
    save_config(state_dir, &cfg)?;

    if outcome == AuthOutcome::NeedsTwoFactor {
        client.trigger_2fa(&mut *ani)?;
        client.save_state(&state_dir.join("client.json"))?;
        return Ok(LiveAuthOutcome::NeedsTwoFactor {
            apple_id: email,
            password,
        });
    }

    client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
    client.save_state(&state_dir.join("client.json"))?;
    password.zeroize();

    let (identity, confirmed_handles) =
        complete_registration(state_dir, &mut client, &email, &headers.unique_device_id, &mut *ani)?;
    Ok(LiveAuthOutcome::SignedIn {
        apple_id: email,
        identity,
        confirmed_handles,
    })
}

fn live_submit_2fa(
    state_dir: &Path,
    apple_id: &str,
    mut password_opt: Option<Zeroizing<String>>,
    mut code: Zeroizing<String>,
) -> BridgeResult<LiveAuthOutcome> {
    let res: BridgeResult<(String, LiveIdentity, Vec<String>)> = (|| {
        let trimmed_code = code.trim().to_owned();
        if trimmed_code.len() != 6 || !trimmed_code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BridgeError::InvalidFieldValue(
                "2FA verification code must be 6 digits".into(),
            ));
        }
        let cfg = load_config(state_dir);
        let email = if !apple_id.trim().is_empty() {
            apple_id.trim().to_owned()
        } else {
            cfg.apple_id_email
                .clone()
                .ok_or_else(|| BridgeError::Protocol("Apple ID email is missing".into()))?
        };
        let (headers, adi_identifier) = ensure_device_identity(state_dir)?;
        let mut ani = build_anisette(state_dir, &adi_identifier)?;
        let mut client = Client::new();
        if !client.load_state(&state_dir.join("client.json"))? {
            return Err(BridgeError::NotConnected(
                "Apple ID login session is missing; sign in again".into(),
            ));
        }
        client.submit_2fa(&trimmed_code, &mut *ani)?;
        std::thread::sleep(Duration::from_secs(1));
        if let Some(ref pw) = password_opt {
            if !pw.is_empty() {
                let outcome = client.login(&email, pw.as_str(), &mut *ani)?;
                if outcome == AuthOutcome::NeedsTwoFactor {
                    return Err(BridgeError::Protocol(
                        "2FA verification did not complete".into(),
                    ));
                }
            }
        }
        client.mme_login(&email, &headers.unique_device_id, &mut *ani)?;
        client.save_state(&state_dir.join("client.json"))?;

        let (identity, confirmed_handles) = complete_registration(
            state_dir,
            &mut client,
            &email,
            &headers.unique_device_id,
            &mut *ani,
        )?;
        Ok((email, identity, confirmed_handles))
    })();

    code.zeroize();
    if res.is_ok() {
        if let Some(ref mut pw) = password_opt {
            pw.zeroize();
        }
    }
    let (email, identity, confirmed_handles) = res?;
    Ok(LiveAuthOutcome::SignedIn {
        apple_id: email,
        identity,
        confirmed_handles,
    })
}

fn live_set_default_handle(state_dir: &Path, handle: &str) -> BridgeResult<LiveAuthOutcome> {
    let norm = normalize_handle(handle);
    if !is_handle_uri(&norm) || is_placeholder_handle(&norm) {
        return Err(BridgeError::InvalidFieldValue(
            "handle must be a valid email address or phone number".into(),
        ));
    }
    if !has_live_credentials(state_dir) {
        return Err(BridgeError::NotConnected(
            "sign in to iMessage before choosing a default handle".into(),
        ));
    }
    let mut cfg = load_config(state_dir);
    let mut confirmed: Vec<String> = Vec::new();
    for h in &cfg.confirmed_handles {
        let nh = normalize_handle(h);
        if is_handle_uri(&nh) && !confirmed.contains(&nh) {
            confirmed.push(nh);
        }
    }
    if !confirmed.is_empty() && !confirmed.iter().any(|h| crate::live_courier::handles_match(h, &norm)) {
        return Err(BridgeError::InvalidFieldValue(
            "handle is not registered on this Apple ID".into(),
        ));
    }
    if !confirmed.iter().any(|h| crate::live_courier::handles_match(h, &norm)) {
        confirmed.push(norm.clone());
    }
    cfg.default_handle = Some(norm.clone());
    cfg.confirmed_handles = confirmed.clone();
    save_config(state_dir, &cfg)?;

    let identity = resolve_live_identity(state_dir, Some(&norm)).unwrap_or_else(|| LiveIdentity {
        self_handle: norm,
        self_aliases: Vec::new(),
    });
    Ok(LiveAuthOutcome::HandleUpdated {
        identity,
        confirmed_handles: confirmed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_courier::tests::TempDir;
    use crate::protocol::{
        decode_core_bridge_event, parse_bridge_request, BridgeOutbound, BridgeRequest,
        BridgeResponse,
    };
    use crate::session::{BridgeSession, TransportMode};
    use crate::worker::{BridgeWorker, WorkerMode};
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn auth_requests_redact_secrets_in_debug_and_roundtrip_events() {
        let sign_in = parse_bridge_request(
            r#"{"v":1,"id":10,"kind":"auth_sign_in","apple_id":"alice@icloud.com","password":"SuperSecretPassword!"}"#,
        )
        .expect("parse auth_sign_in");
        let dbg = format!("{sign_in:?}");
        assert!(!dbg.contains("SuperSecretPassword!"), "password leaked in Debug: {dbg}");
        assert!(dbg.contains("<redacted>"));

        let submit_2fa = parse_bridge_request(
            r#"{"v":1,"id":11,"kind":"auth_submit_2fa","code":"654321"}"#,
        )
        .expect("parse auth_submit_2fa");
        let dbg_2fa = format!("{submit_2fa:?}");
        assert!(!dbg_2fa.contains("654321"), "2FA code leaked in Debug: {dbg_2fa}");
        assert!(dbg_2fa.contains("<redacted>"));

        assert!(matches!(
            parse_bridge_request(r#"{"v":1,"id":12,"kind":"auth_status"}"#).unwrap(),
            BridgeRequest::AuthStatus { request_id: 12 }
        ));
        assert!(matches!(
            parse_bridge_request(
                r#"{"v":1,"id":13,"kind":"auth_set_default_handle","handle":"+15550109999"}"#
            )
            .unwrap(),
            BridgeRequest::AuthSetDefaultHandle { request_id: 13, .. }
        ));
        assert!(matches!(
            parse_bridge_request(r#"{"v":1,"id":14,"kind":"auth_sign_out"}"#).unwrap(),
            BridgeRequest::AuthSignOut { request_id: 14 }
        ));

        let ev = BridgeEvent::AuthStatusUpdated {
            state: "signed_in".into(),
            apple_id: "alice@icloud.com".into(),
            confirmed_handles: vec![
                "mailto:alice@icloud.com".into(),
                "tel:+15550109999".into(),
            ],
            default_handle: "tel:+15550109999".into(),
            apns_connected: true,
            connection: "connected".into(),
            error: None,
        };
        assert!(ev.is_core_ui_event());
        let wire = ev.encode_ndjson().expect("encode auth_status_updated");
        assert_eq!(decode_core_bridge_event(&wire).expect("decode"), ev);
    }

    #[test]
    fn loopback_auth_state_machine_full_lifecycle_via_worker() {
        let session = BridgeSession::new_local_loopback("mailto:enclave@local", None)
            .expect("loopback session");
        assert_eq!(session.auth_status().state, "signed_out");
        assert!(!session.auth_status().apns_connected);

        let mut worker = BridgeWorker::new(session, WorkerMode::CoreUi);
        let input = concat!(
            r#"{"v":1,"id":1,"kind":"auth_status"}"#, "\n",
            r#"{"v":1,"id":2,"kind":"auth_sign_in","apple_id":"alice@icloud.com","password":"wrong"}"#, "\n",
            r#"{"v":1,"id":3,"kind":"auth_sign_in","apple_id":"alice@icloud.com","password":"correct-pw"}"#, "\n",
            r#"{"v":1,"id":4,"kind":"auth_submit_2fa","code":"000000"}"#, "\n",
            r#"{"v":1,"id":5,"kind":"auth_submit_2fa","code":"123456"}"#, "\n",
            r#"{"v":1,"id":6,"kind":"auth_set_default_handle","handle":"+1 (555) 010-9999"}"#, "\n",
            r#"{"v":1,"id":7,"kind":"auth_sign_out"}"#, "\n",
            r#"{"v":1,"id":8,"kind":"auth_sign_in","apple_id":"alice+direct@icloud.com","password":"direct-pw"}"#, "\n",
        );
        let mut out = Vec::new();
        worker
            .run_stdio_loop(&mut Cursor::new(input.as_bytes()), &mut out)
            .expect("stdio loop");

        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains("correct-pw"), "password must never appear in IPC output");
        assert!(!text.contains("direct-pw"), "password must never appear in IPC output");
        assert!(!text.contains("123456"), "2FA code must never appear in IPC output");

        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();

        let resp = |id: u64| -> &serde_json::Value {
            lines
                .iter()
                .find(|v| v["id"].as_u64() == Some(id) && matches!(v["kind"].as_str(), Some("response" | "error")))
                .expect("missing response")
        };

        assert_eq!(resp(1)["result"]["state"], "signed_out");
        assert_eq!(resp(2)["ok"], false);
        assert_eq!(resp(3)["ok"], true);
        assert_eq!(resp(3)["result"]["state"], "needs_2fa");
        assert_eq!(resp(4)["ok"], false);
        assert_eq!(resp(5)["ok"], true);
        assert_eq!(resp(5)["result"]["state"], "signed_in");
        assert_eq!(resp(5)["result"]["default_handle"], "mailto:alice@icloud.com");
        assert_eq!(resp(5)["result"]["apns_connected"], true);
        assert_eq!(resp(6)["ok"], true);
        assert_eq!(resp(6)["result"]["default_handle"], "tel:+15550109999");
        assert_eq!(resp(7)["ok"], true);
        assert_eq!(resp(7)["result"]["state"], "signed_out");
        assert_eq!(resp(7)["result"]["apns_connected"], false);
        assert_eq!(resp(8)["ok"], true);
        assert_eq!(resp(8)["result"]["state"], "signed_in");
    }

    #[test]
    fn sign_out_removes_credentials_and_preserves_history_db() {
        let d = TempDir::new("signout");
        std::fs::write(d.0.join("enclave-stage2.db"), b"sqlite-data").unwrap();
        std::fs::create_dir_all(d.0.join("attachments")).unwrap();
        std::fs::write(d.0.join("attachments").join("a.png"), b"img").unwrap();
        std::fs::write(d.0.join("device.json"), br#"{"unique_device_id":"U"}"#).unwrap();
        std::fs::write(
            d.0.join("config.json"),
            br#"{"apple_id_email":"a@b.com","default_handle":"mailto:a@b.com","confirmed_handles":["mailto:a@b.com"],"baa_url":"http://x"}"#,
        )
        .unwrap();
        for f in LIVE_CREDENTIAL_FILES {
            std::fs::write(d.0.join(f), b"secret").unwrap();
        }

        let mut session = BridgeSession::new_with_mode(
            "mailto:a@b.com",
            Some(d.0.to_string_lossy().into_owned()),
            TransportMode::LiveRequired,
        )
        .unwrap();
        let (snap, _ready, lifecycle) = session.auth_sign_out().expect("sign out");
        assert_eq!(snap.state, "signed_out");
        assert!(!snap.apns_connected);
        assert!(matches!(
            lifecycle,
            BridgeEvent::SessionLifecycle { ref state, .. } if state == "signed_out"
        ));

        for f in LIVE_CREDENTIAL_FILES {
            assert!(!d.0.join(f).exists(), "{f} must be removed on sign-out");
        }
        assert!(d.0.join("enclave-stage2.db").is_file(), "history db preserved");
        assert!(d.0.join("attachments/a.png").is_file(), "attachments preserved");
        assert!(d.0.join("device.json").is_file(), "device.json preserved");

        let cfg = load_config(&d.0);
        assert!(cfg.apple_id_email.is_none());
        assert!(cfg.default_handle.is_none());
        assert!(cfg.confirmed_handles.is_empty());
        assert_eq!(cfg.baa_url.as_deref(), Some("http://x"));
        let mode = std::fs::metadata(d.0.join("config.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn live_required_without_state_dir_fails_closed() {
        let mut s = BridgeSession::new("mailto:enclave@local", None).unwrap();
        match s.prepare_auth_sign_in("a@b.com".into(), Zeroizing::new("pw".into())) {
            crate::session::AuthPrepareResult::Immediate(Err(_)) => {}
            _ => panic!("expected immediate error without state_dir"),
        }
        let _: BridgeOutbound = BridgeOutbound::Response(BridgeResponse::ok(1, serde_json::json!({})));
    }
}
