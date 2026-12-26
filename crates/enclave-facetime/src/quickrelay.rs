//! Async Apple QuickRelay GlobalLink transport over QUIC (TLS 1.3 External PSK),
//! HTTP/3 control plane (`/QR/AllocBind`, `/QR/Indications`, `/QR/Material`,
//! `/QR/SessionInfo`, `/QR/Stats`, `/QR/UnAllocBind`), and nested 4-byte-CID
//! `AVC` / `IDS` QPod datagram channels.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use http::{Method, Request, Uri};
use prost::Message;
use quinn::crypto::rustls::QuicClientConfig;
use rand::{RngCore, rngs::OsRng};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, PresharedKeySet};
use rustls::crypto::PresharedKey;
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{FaceTimeError, Result};
use crate::keys::QuickRelayKeys;
use crate::proto::qr::{
    IdsqrProtoAllocBindRequest, IdsqrProtoAllocBindResponse, IdsqrProtoH3Message,
    IdsqrProtoMaterial, IdsqrProtoPutMaterialRequest, IdsqrProtoPutMaterialResponse,
    IdsqrProtoQPodConnectionId, IdsqrProtoSessionInfoRequest, IdsqrProtoSessionInfoResponse,
    IdsqrProtoStatsRequest, IdsqrProtoStatsResponse, IdsqrProtoSubscribedStream,
    IdsqrProtoUnAllocBindRequest, IdsqrProtoUnAllocBindResponse, QPodType,
    idsqr_proto_h3_message::Inner,
};
use crate::qr_message::{IndicationStreamDecoder, QrMessage, QrMessageHeader};

/// FaceTime Group / U+1 service ID sent in `PUT /QR/AllocBind`.
pub const QR_FACETIME_SERVICE_ID: u32 = 4096;

/// HTTP/3 protocol version header value required by QuickRelay.
pub const QR_H3_VERSION_HEADER: &str = "1.1";

/// HTTP/3 User-Agent header value sent to QuickRelay.
pub const QR_H3_USER_AGENT: &str = "GFT/2.0";

/// Default `PUT /QR/Stats` keepalive interval (15 seconds).
pub const QR_STATS_INTERVAL: Duration = Duration::from_secs(15);

/// Upper bound on the QUIC handshake, so an unreachable relay fails promptly.
pub const QR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on one HTTP/3 control request/response exchange.
pub const QR_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on `PUT /QR/UnAllocBind`: hanging up must not wait on a dead relay.
pub const QR_UNBIND_TIMEOUT: Duration = Duration::from_secs(2);

/// How long to wait for the final QUIC `CONNECTION_CLOSE` to be flushed.
const QR_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Capacity of the event queue. Datagrams and warnings are dropped when the consumer falls this
/// far behind; control events apply backpressure instead.
const QR_EVENT_QUEUE_LEN: usize = 1024;

/// Maximum buffered HTTP/3 control-plane response body (4 MiB).
const MAX_H3_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Difference in seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

/// Configuration required to connect a [`QuickRelayLink`] after receiving an APNs `c = 200`
/// `QuickRelayAllocationsResponse`.
///
/// Participant IDs in `initial_materials` and `initial_subscriptions` are raw `qri` values;
/// [`QuickRelayLink::connect`] obfuscates them once the per-connection keys exist.
#[derive(Clone)]
pub struct QuickRelayConfig {
    /// Relay server address (`qrip` + `qrp`).
    pub relay_addr: SocketAddr,
    /// Optional TLS SNI host string (defaults to the IP literal of `relay_addr`).
    pub server_name: Option<String>,
    /// 20-byte QuickRelay session key (`qrsk`).
    pub qrsk: Vec<u8>,
    /// QuickRelay session token (`qrst`).
    pub qrst: Vec<u8>,
    /// QuickRelay relay ID (`qrsi`).
    pub qrsi: Vec<u8>,
    /// QuickRelay session UUID (`qids`).
    pub session_id: Vec<u8>,
    /// Local participant ID assigned by Apple (`qri`).
    pub participant_id: i64,
    /// Service ID (defaults to [`QR_FACETIME_SERVICE_ID`] = 4096).
    pub service_id: u32,
    /// Initial materials to piggyback on `PUT /QR/AllocBind` (e.g. PreKey / AVCBlob).
    pub initial_materials: Vec<IdsqrProtoMaterial>,
    /// Initial stream subscriptions.
    pub initial_subscriptions: Vec<IdsqrProtoSubscribedStream>,
    /// Whether to subscribe wildcard to all peer streams.
    pub all_wildcard_subscription: bool,
    /// Stats keepalive interval (defaults to 15s).
    pub stats_interval: Duration,
}

// Manual impl: `qrsk` and `qrst` are the relay credentials and must never reach a log.
impl std::fmt::Debug for QuickRelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickRelayConfig")
            .field("relay_addr", &self.relay_addr)
            .field("server_name", &self.server_name)
            .field("service_id", &self.service_id)
            .field("stats_interval", &self.stats_interval)
            .finish_non_exhaustive()
    }
}

impl QuickRelayConfig {
    /// Create a default configuration for a FaceTime QuickRelay allocation.
    pub fn new(
        relay_addr: SocketAddr,
        qrsk: Vec<u8>,
        qrst: Vec<u8>,
        qrsi: Vec<u8>,
        session_id: Vec<u8>,
        participant_id: i64,
    ) -> Self {
        Self {
            relay_addr,
            server_name: None,
            qrsk,
            qrst,
            qrsi,
            session_id,
            participant_id,
            service_id: QR_FACETIME_SERVICE_ID,
            initial_materials: Vec::new(),
            initial_subscriptions: Vec::new(),
            all_wildcard_subscription: true,
            stats_interval: QR_STATS_INTERVAL,
        }
    }

    pub fn effective_server_name(&self) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| self.relay_addr.ip().to_string())
    }
}

/// Asynchronous events produced by a running [`QuickRelayLink`].
#[derive(Debug, Clone)]
pub enum QuickRelayEvent {
    /// Server-push indication decoded from `GET /QR/Indications`.
    Indication(IdsqrProtoH3Message),
    /// Inbound decoded datagram received on the `AVC` media QPod.
    AvcDatagram(QrMessage),
    /// Inbound raw datagram received on the `IDS` link/ICE QPod.
    IdsDatagram(Vec<u8>),
    /// Periodic stats response from the 15s keepalive task.
    StatsResponse(IdsqrProtoStatsResponse),
    /// Non-fatal transport-level error.
    TransportError(String),
    /// The QUIC connection is gone; no further events will follow.
    Closed(String),
}

/// Wire form of a raw `qri`. `0` addresses "all participants" and is never obfuscated.
fn wire_participant_id(keys: &QuickRelayKeys, raw: u64) -> u64 {
    if raw == 0 {
        0
    } else {
        keys.map_participant_id(raw as i64)
    }
}

/// Obfuscate the raw participant IDs carried by outbound keying materials.
pub fn map_materials(
    keys: &QuickRelayKeys,
    mut materials: Vec<IdsqrProtoMaterial>,
) -> Vec<IdsqrProtoMaterial> {
    for mat in &mut materials {
        mat.sender_participant_id = wire_participant_id(keys, mat.sender_participant_id);
        mat.receiver_participant_id = wire_participant_id(keys, mat.receiver_participant_id);
    }
    materials
}

/// Obfuscate the raw participant IDs carried by outbound stream subscriptions.
pub fn map_subscriptions(
    keys: &QuickRelayKeys,
    mut streams: Vec<IdsqrProtoSubscribedStream>,
) -> Vec<IdsqrProtoSubscribedStream> {
    for stream in &mut streams {
        stream.peer_participant_id = wire_participant_id(keys, stream.peer_participant_id);
    }
    streams
}

/// Generate a 4-byte Apple QPod client Connection ID:
/// `(rand & 0x0fff_ffff) | ((pod_type as u32) << 28) | 0x0080_0000`.
pub fn generate_qpod_cid(pod_type: QPodType) -> [u8; 4] {
    let raw = OsRng.next_u32();
    generate_qpod_cid_from_rand(pod_type, raw)
}

/// Deterministic variant of [`generate_qpod_cid`] for testing bit layout invariants.
pub const fn generate_qpod_cid_from_rand(pod_type: QPodType, rand_u32: u32) -> [u8; 4] {
    let type_bits = match pod_type {
        QPodType::Avc => 0u32,
        QPodType::Ids => 1u32,
    };
    let cid = (rand_u32 & 0x0fff_ffff) | (type_bits << 28) | 0x0080_0000;
    cid.to_be_bytes()
}

/// Compute a 64-bit NTP timestamp (`seconds_since_1900 << 32 | fraction`).
pub fn current_ntp_timestamp() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = dur.as_secs().saturating_add(NTP_UNIX_EPOCH_DELTA);
    let frac = ((dur.subsec_nanos() as u64) << 32) / 1_000_000_000;
    (secs << 32) | frac
}

/// Strict PSK-only verifier: QuickRelay uses TLS 1.3 External PSK (`QR-QUIC-V0`), so the server
/// never authenticates via X.509 certificates. Rejecting any certificate handshake guarantees
/// the connection cannot silently downgrade away from PSK authentication.
#[derive(Debug)]
struct PskOnlyServerCertVerifier;

impl ServerCertVerifier for PskOnlyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(
            "QuickRelay requires TLS 1.3 External PSK; certificate auth rejected".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled for QuickRelay".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "QuickRelay requires TLS 1.3 External PSK; cert signatures rejected".into(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

/// Build a `quinn::ClientConfig` configured with TLS 1.3 External PSK (`QR-QUIC-V0`),
/// ALPN `h3`, and QUIC datagram buffers sized for QPod media pods.
pub fn build_quic_psk_config(
    keys: &QuickRelayKeys,
    server_name_str: &str,
) -> Result<quinn::ClientConfig> {
    let server_name = ServerName::try_from(server_name_str.to_string()).map_err(|e| {
        FaceTimeError::InvalidArgument(format!("invalid QuickRelay server name: {e}"))
    })?;

    let psk = PresharedKey::external(&keys.quic_psk_identity, &keys.quic_psk).ok_or_else(|| {
        FaceTimeError::Crypto("failed to build TLS 1.3 external PSK".into())
    })?;

    let mut psk_set = PresharedKeySet::default();
    psk_set.update(server_name, Arc::from([psk]));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| FaceTimeError::Crypto(format!("TLS 1.3 config failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PskOnlyServerCertVerifier))
        .with_no_client_auth();

    tls_config.preshared_keys = Arc::new(psk_set);
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|e| FaceTimeError::QuickRelay(format!("QUIC TLS config error: {e}")))?;

    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(256 * 1024));
    transport.datagram_send_buffer_size(256 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(10)));

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

/// Build a QuickRelay HTTP/3 request (`PUT /QR/<path>` or `GET /QR/Indications`) with Apple's
/// required `version: 1.1`, `user-agent: GFT/2.0`, and `txn_id` headers.
pub fn build_qr_h3_request(
    method: Method,
    relay_addr: SocketAddr,
    path: &str,
    txn_id: u32,
) -> Result<Request<()>> {
    let authority = match relay_addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    let uri: Uri = format!("https://{authority}{path}")
        .parse()
        .map_err(|e| FaceTimeError::InvalidArgument(format!("invalid QR URI: {e}")))?;

    Request::builder()
        .method(method)
        .uri(uri)
        .header("version", QR_H3_VERSION_HEADER)
        .header("user-agent", QR_H3_USER_AGENT)
        .header("txn_id", txn_id.to_string())
        .body(())
        .map_err(|e| FaceTimeError::QuickRelay(format!("failed to build H3 request: {e}")))
}

type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Owns the QUIC connection and its background tasks. Dropping it (including on an early error
/// inside [`QuickRelayLink::connect`]) closes the connection and stops every task, so no
/// keepalive-sustained zombie connection can outlive the link.
struct LinkGuard {
    connection: quinn::Connection,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl LinkGuard {
    fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        self.connection.close(0u32.into(), b"unallocbind");
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Drop for LinkGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// Active asynchronous Apple QuickRelay GlobalLink connection.
///
/// Every participant ID passed to its methods is a raw `qri`; the wire form is the keyed
/// obfuscation from [`QuickRelayKeys::map_participant_id`]. IDs in received events are left in
/// wire form, because the mapping is one-way.
pub struct QuickRelayLink {
    relay_addr: SocketAddr,
    keys: Arc<QuickRelayKeys>,
    /// Cached `(raw_qri as u64, obfuscated_wire_id)` for the local participant so outbound media
    /// packets skip per-packet HMAC-SHA256 recomputation.
    local_participant_raw: u64,
    local_participant_wire: u64,
    guard: LinkGuard,
    endpoint: quinn::Endpoint,
    avc_pod: quinn::Pod,
    ids_pod: quinn::Pod,
    h3_sender: Arc<Mutex<H3SendRequest>>,
    txn_counter: Arc<AtomicU32>,
    alloc_response: IdsqrProtoAllocBindResponse,
    events_rx: Option<mpsc::Receiver<QuickRelayEvent>>,
}

impl std::fmt::Debug for QuickRelayLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickRelayLink")
            .field("relay_addr", &self.relay_addr)
            .field("channel_id", &self.alloc_response.channel_id)
            .field("link_id", &self.alloc_response.link_id)
            .finish_non_exhaustive()
    }
}

impl QuickRelayLink {
    /// Connect to Apple QuickRelay over QUIC (TLS 1.3 External PSK), perform `PUT /QR/AllocBind`,
    /// spawn the 4-byte-CID `AVC` & `IDS` QPod datagram loops, open `GET /QR/Indications`, and
    /// start the 15-second `PUT /QR/Stats` keepalive loop.
    pub async fn connect(config: QuickRelayConfig) -> Result<Self> {
        let keys = Arc::new(QuickRelayKeys::derive_random_salt(
            &config.qrsk,
            &config.qrst,
            &config.qrsi,
            config.participant_id,
        )?);

        let server_name = config.effective_server_name();
        let quic_client_cfg = build_quic_psk_config(&keys, &server_name)?;

        let bind_addr = match config.relay_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        };

        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(quic_client_cfg);

        let connecting = endpoint
            .connect(config.relay_addr, &server_name)
            .map_err(|e| FaceTimeError::QuickRelay(format!("QUIC connect failed: {e}")))?;
        let connection = tokio::time::timeout(QR_HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| FaceTimeError::QuickRelay("QUIC handshake timed out".into()))?
            .map_err(|e| FaceTimeError::QuickRelay(format!("QUIC handshake failed: {e}")))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (events_tx, events_rx) = mpsc::channel(QR_EVENT_QUEUE_LEN);
        let mut guard = LinkGuard {
            connection: connection.clone(),
            shutdown_tx,
            tasks: Vec::new(),
        };

        {
            let connection = connection.clone();
            let tx = events_tx.clone();
            guard.tasks.push(tokio::spawn(async move {
                let reason = connection.closed().await;
                let _ = tx.send(QuickRelayEvent::Closed(reason.to_string())).await;
            }));
        }

        let (mut driver, send_request) = h3::client::new(h3_quinn::Connection::new(
            connection.clone(),
        ))
        .await
        .map_err(|e| FaceTimeError::QuickRelay(format!("H3 client init failed: {e}")))?;

        let h3_driver_events = events_tx.clone();
        guard.tasks.push(tokio::spawn(async move {
            let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            let _ = h3_driver_events.try_send(QuickRelayEvent::TransportError(format!(
                "H3 connection closed: {err}"
            )));
        }));

        let h3_sender = Arc::new(Mutex::new(send_request));
        let txn_counter = Arc::new(AtomicU32::new(1));

        let client_avc_cid = generate_qpod_cid(QPodType::Avc);
        let client_ids_cid = generate_qpod_cid(QPodType::Ids);

        let alloc_req = IdsqrProtoH3Message {
            inner: Some(Inner::AllocbindRequest(IdsqrProtoAllocBindRequest {
                service_id: config.service_id,
                client_os_version: "macOS 15.0".into(),
                client_hw_version: "Mac16,5".into(),
                capabilities: 0x0000_00ff,
                subscribed_streams: map_subscriptions(&keys, config.initial_subscriptions.clone()),
                all_wildcard_subscription: config.all_wildcard_subscription,
                max_concurrent_streams: 16,
                channel_binding_info: 0,
                max_embedded_stats_response_delay: 500,
                materials: map_materials(&keys, config.initial_materials.clone()),
                client_qpod_cids: vec![
                    IdsqrProtoQPodConnectionId {
                        pod_type: QPodType::Avc as i32,
                        connection_id: client_avc_cid.to_vec(),
                    },
                    IdsqrProtoQPodConnectionId {
                        pod_type: QPodType::Ids as i32,
                        connection_id: client_ids_cid.to_vec(),
                    },
                ],
                session_id: config.session_id.clone(),
                participant_id: keys.map_participant_id(config.participant_id),
            })),
        };

        let alloc_msg = send_h3_proto(
            &h3_sender,
            &txn_counter,
            config.relay_addr,
            "/QR/AllocBind",
            &alloc_req,
        )
        .await?;

        let alloc_response = match alloc_msg.inner {
            Some(Inner::AllocbindResponse(resp)) => resp,
            other => {
                return Err(FaceTimeError::QuickRelay(format!(
                    "unexpected AllocBind response: {other:?}"
                )));
            }
        };

        let server_avc_cid = extract_pod_cid(&alloc_response.server_qpod_cids, QPodType::Avc)
            .unwrap_or(client_avc_cid);
        let server_ids_cid = extract_pod_cid(&alloc_response.server_qpod_cids, QPodType::Ids)
            .unwrap_or(client_ids_cid);

        let avc_pod = connection
            .create_pod(b"AVC", client_avc_cid, server_avc_cid)
            .map_err(|e| FaceTimeError::QuickRelay(format!("AVC QPod creation failed: {e:?}")))?;
        let ids_pod = connection
            .create_pod(b"IDS", client_ids_cid, server_ids_cid)
            .map_err(|e| FaceTimeError::QuickRelay(format!("IDS QPod creation failed: {e:?}")))?;

        // 1. AVC QPod datagram receive loop
        {
            let pod = avc_pod.clone();
            let keys_clone = Arc::clone(&keys);
            let tx = events_tx.clone();
            let mut rx_stop = shutdown_rx.clone();
            guard.tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => break,
                        res = pod.read_datagram() => match res {
                            Ok(raw) => match QrMessage::decode(&raw) {
                                Ok(msg) => {
                                    let resolved = if msg.header.hbh_encrypted {
                                        match msg.decrypt_hbh(&keys_clone) {
                                            Ok(clear) => clear,
                                            Err(e) => {
                                                let _ = tx.try_send(QuickRelayEvent::TransportError(
                                                    format!("AVC HBH decrypt failed: {e}")
                                                ));
                                                continue;
                                            }
                                        }
                                    } else {
                                        msg
                                    };
                                    let _ = tx.try_send(QuickRelayEvent::AvcDatagram(resolved));
                                }
                                Err(e) => {
                                    let _ = tx.try_send(QuickRelayEvent::TransportError(
                                        format!("AVC QRMessage decode failed: {e}")
                                    ));
                                }
                            },
                            Err(e) => {
                                let _ = tx.try_send(QuickRelayEvent::TransportError(
                                    format!("AVC QPod closed: {e}")
                                ));
                                break;
                            }
                        }
                    }
                }
            }));
        }

        // 2. IDS QPod datagram receive loop
        {
            let pod = ids_pod.clone();
            let tx = events_tx.clone();
            let mut rx_stop = shutdown_rx.clone();
            guard.tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => break,
                        res = pod.read_datagram() => match res {
                            Ok(raw) => {
                                let _ = tx.try_send(QuickRelayEvent::IdsDatagram(raw.to_vec()));
                            }
                            Err(e) => {
                                let _ = tx.try_send(QuickRelayEvent::TransportError(
                                    format!("IDS QPod closed: {e}")
                                ));
                                break;
                            }
                        }
                    }
                }
            }));
        }

        // 3. GET /QR/Indications long-lived server-push stream
        {
            let h3_clone = Arc::clone(&h3_sender);
            let txn_clone = Arc::clone(&txn_counter);
            let addr = config.relay_addr;
            let tx = events_tx.clone();
            let mut rx_stop = shutdown_rx.clone();
            guard.tasks.push(tokio::spawn(async move {
                let txn = txn_clone.fetch_add(1, Ordering::Relaxed);
                let req = match build_qr_h3_request(Method::GET, addr, "/QR/Indications", txn) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx.try_send(QuickRelayEvent::TransportError(e.to_string()));
                        return;
                    }
                };
                let mut stream = {
                    let mut sender = h3_clone.lock().await;
                    match sender.send_request(req).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = tx.try_send(QuickRelayEvent::TransportError(format!(
                                "GET /QR/Indications failed: {e}"
                            )));
                            return;
                        }
                    }
                };
                if let Err(e) = stream.finish().await {
                    let _ = tx.try_send(QuickRelayEvent::TransportError(format!(
                        "GET /QR/Indications finish failed: {e}"
                    )));
                    return;
                }
                let failure = match stream.recv_response().await {
                    Ok(resp) if resp.status().is_success() => None,
                    Ok(resp) => Some(format!("HTTP {}", resp.status())),
                    Err(e) => Some(e.to_string()),
                };
                if let Some(e) = failure {
                    let _ = tx.try_send(QuickRelayEvent::TransportError(format!(
                        "GET /QR/Indications response failed: {e}"
                    )));
                    return;
                }
                let mut decoder = IndicationStreamDecoder::new();
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => break,
                        chunk = stream.recv_data() => match chunk {
                            Ok(Some(mut data)) => {
                                while data.has_remaining() {
                                    let slice = data.chunk();
                                    let res = decoder.push_chunk(slice);
                                    let n = slice.len();
                                    data.advance(n);
                                    match res {
                                        Ok(indications) => {
                                            for ind in indications {
                                                // Indications carry keying material: wait rather than drop,
                                                // while still exiting promptly on shutdown.
                                                tokio::select! {
                                                    _ = rx_stop.changed() => return,
                                                    _ = tx.send(QuickRelayEvent::Indication(ind)) => {}
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = tx.try_send(QuickRelayEvent::TransportError(
                                                format!("indication decode error: {e}")
                                            ));
                                        }
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = tx.try_send(QuickRelayEvent::TransportError(format!(
                                    "GET /QR/Indications stream error: {e}"
                                )));
                                break;
                            }
                        }
                    }
                }
            }));
        }

        // 4. 15-second PUT /QR/Stats keepalive loop
        {
            let h3_clone = Arc::clone(&h3_sender);
            let txn_clone = Arc::clone(&txn_counter);
            let addr = config.relay_addr;
            let interval_dur = config.stats_interval;
            let tx = events_tx.clone();
            let mut rx_stop = shutdown_rx;
            guard.tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval_dur.max(Duration::from_secs(1)));
                // Never burst keepalives after system sleep/wake or slow RTT.
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await; // skip immediate tick right after AllocBind
                loop {
                    tokio::select! {
                        _ = rx_stop.changed() => break,
                        _ = ticker.tick() => {
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or(Duration::ZERO)
                                .as_millis() as u32;
                            let msg = IdsqrProtoH3Message {
                                inner: Some(Inner::StatsRequest(IdsqrProtoStatsRequest {
                                    client_timestamp_ms: now_ms,
                                    client_latency_ms: 0,
                                    sent_packets: 0,
                                    received_packets: 0,
                                    ntp_timestamp: current_ntp_timestamp(),
                                })),
                            };
                            match send_h3_proto(&h3_clone, &txn_clone, addr, "/QR/Stats", &msg).await {
                                Ok(resp) => {
                                    if let Some(Inner::StatsResponse(stats)) = resp.inner {
                                        let _ = tx.try_send(QuickRelayEvent::StatsResponse(stats));
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.try_send(QuickRelayEvent::TransportError(format!(
                                        "PUT /QR/Stats keepalive failed: {e}"
                                    )));
                                }
                            }
                        }
                    }
                }
            }));
        }

        let local_participant_raw = config.participant_id as u64;
        let local_participant_wire = wire_participant_id(&keys, local_participant_raw);

        Ok(Self {
            relay_addr: config.relay_addr,
            keys,
            local_participant_raw,
            local_participant_wire,
            guard,
            endpoint,
            avc_pod,
            ids_pod,
            h3_sender,
            txn_counter,
            alloc_response,
            events_rx: Some(events_rx),
        })
    }

    /// Take the event receiver stream (consumed once by the owning session task).
    pub fn take_event_receiver(&mut self) -> Option<mpsc::Receiver<QuickRelayEvent>> {
        self.events_rx.take()
    }

    /// The `AllocBindResponse` returned during connection setup.
    pub fn alloc_response(&self) -> &IdsqrProtoAllocBindResponse {
        &self.alloc_response
    }

    /// Derived QuickRelay keys (`QR-QUIC-V0`, `QR-HBH-KDF`, `QuickRelay KDF`).
    pub fn keys(&self) -> &QuickRelayKeys {
        &self.keys
    }

    /// Shared handle to the derived keys (outlives the link; used to map participant IDs).
    pub(crate) fn shared_keys(&self) -> Arc<QuickRelayKeys> {
        Arc::clone(&self.keys)
    }

    /// Upload/distribute keying materials (`11=PREKEY`, `12=AVCBLOB`, `13=MKM`, `14=SKM`) via
    /// `PUT /QR/Material`.
    pub async fn put_material(
        &self,
        materials: Vec<IdsqrProtoMaterial>,
    ) -> Result<IdsqrProtoPutMaterialResponse> {
        let msg = IdsqrProtoH3Message {
            inner: Some(Inner::PutmaterialRequest(IdsqrProtoPutMaterialRequest {
                materials: map_materials(&self.keys, materials),
            })),
        };
        let resp = send_h3_proto(
            &self.h3_sender,
            &self.txn_counter,
            self.relay_addr,
            "/QR/Material",
            &msg,
        )
        .await?;
        match resp.inner {
            Some(Inner::PutmaterialResponse(r)) => Ok(r),
            other => Err(FaceTimeError::QuickRelay(format!(
                "unexpected PutMaterial response: {other:?}"
            ))),
        }
    }

    /// Update GFT SFU stream subscriptions via `PUT /QR/SessionInfo`.
    pub async fn update_session_info(
        &self,
        published_stream_ids: Vec<u32>,
        subscribed_streams: Vec<IdsqrProtoSubscribedStream>,
        all_wildcard_subscription: bool,
        generation_counter: u32,
    ) -> Result<IdsqrProtoSessionInfoResponse> {
        let req_id = self.txn_counter.fetch_add(1, Ordering::Relaxed);
        let msg = IdsqrProtoH3Message {
            inner: Some(Inner::SessioninfoRequest(IdsqrProtoSessionInfoRequest {
                published_stream_ids,
                subscribed_streams: map_subscriptions(&self.keys, subscribed_streams),
                all_wildcard_subscription,
                max_concurrent_streams: 16,
                link_id: self.alloc_response.link_id,
                request_id: req_id,
                command_flag: 0,
                generation_counter,
            })),
        };
        let resp = send_h3_proto(
            &self.h3_sender,
            &self.txn_counter,
            self.relay_addr,
            "/QR/SessionInfo",
            &msg,
        )
        .await?;
        match resp.inner {
            Some(Inner::SessioninfoResponse(r)) => Ok(r),
            other => Err(FaceTimeError::QuickRelay(format!(
                "unexpected SessionInfo response: {other:?}"
            ))),
        }
    }

    /// Send an on-demand `PUT /QR/Stats` probe with NTP timestamp.
    pub async fn send_stats(
        &self,
        sent_packets: u32,
        received_packets: u32,
    ) -> Result<IdsqrProtoStatsResponse> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis() as u32;
        let msg = IdsqrProtoH3Message {
            inner: Some(Inner::StatsRequest(IdsqrProtoStatsRequest {
                client_timestamp_ms: now_ms,
                client_latency_ms: 0,
                sent_packets,
                received_packets,
                ntp_timestamp: current_ntp_timestamp(),
            })),
        };
        let resp = send_h3_proto(
            &self.h3_sender,
            &self.txn_counter,
            self.relay_addr,
            "/QR/Stats",
            &msg,
        )
        .await?;
        match resp.inner {
            Some(Inner::StatsResponse(r)) => Ok(r),
            other => Err(FaceTimeError::QuickRelay(format!(
                "unexpected Stats response: {other:?}"
            ))),
        }
    }

    #[inline]
    fn map_wire_participant_id(&self, raw: u64) -> u64 {
        if raw == 0 {
            0
        } else if raw == self.local_participant_raw {
            self.local_participant_wire
        } else {
            self.keys.map_participant_id(raw as i64)
        }
    }

    /// Encode and send a header + payload directly over the `AVC` media QPod without cloning the
    /// payload into an intermediate `QrMessage`.
    pub(crate) fn send_avc_parts(
        &self,
        header: &QrMessageHeader,
        payload: &[u8],
        encrypt_hbh: bool,
    ) -> Result<()> {
        let mut wire_header = header.clone();
        wire_header.participant_id = wire_header
            .participant_id
            .map(|id| self.map_wire_participant_id(id));

        let wire = if encrypt_hbh {
            wire_header.hbh_encrypted = true;
            let (aad_buf, aad_len) = wire_header.encode_stack();
            let mut nonce = [0u8; 12];
            OsRng.fill_bytes(&mut nonce);
            let hbh_proto = self
                .keys
                .encrypt_hbh_outbound(nonce, payload, &aad_buf[..aad_len])?;
            let proto_len = hbh_proto.encoded_len();
            let mut out = Vec::with_capacity(aad_len + proto_len);
            out.extend_from_slice(&aad_buf[..aad_len]);
            hbh_proto.encode(&mut out)?;
            out
        } else {
            let (hdr_buf, hdr_len) = wire_header.encode_stack();
            let mut out = Vec::with_capacity(hdr_len + payload.len());
            out.extend_from_slice(&hdr_buf[..hdr_len]);
            out.extend_from_slice(payload);
            out
        };

        self.avc_pod
            .send_datagram(Bytes::from(wire))
            .map_err(|e| FaceTimeError::QuickRelay(format!("AVC QPod send failed: {e}")))
    }

    /// Send a `QrMessage` over the `AVC` media QPod (optionally encrypting Hop-by-Hop).
    pub fn send_avc_datagram(&self, msg: &QrMessage, encrypt_hbh: bool) -> Result<()> {
        self.send_avc_parts(&msg.header, &msg.payload, encrypt_hbh)
    }

    /// Send a raw link/ICE signaling datagram over the `IDS` QPod.
    pub fn send_ids_datagram(&self, payload: Bytes) -> Result<()> {
        self.ids_pod
            .send_datagram(payload)
            .map_err(|e| FaceTimeError::QuickRelay(format!("IDS QPod send failed: {e}")))
    }

    /// Cleanly unbind (`PUT /QR/UnAllocBind`, `reason = 1`), cancel background loops, and close
    /// QUIC. Bounded by [`QR_UNBIND_TIMEOUT`], so an unresponsive relay cannot stall a hangup.
    pub async fn disconnect(&self, reason: u32) -> Result<Option<IdsqrProtoUnAllocBindResponse>> {
        let msg = IdsqrProtoH3Message {
            inner: Some(Inner::UnallocbindRequest(IdsqrProtoUnAllocBindRequest {
                reason,
                client_context_blob: Vec::new(),
            })),
        };
        let unalloc_resp = match tokio::time::timeout(
            QR_UNBIND_TIMEOUT,
            send_h3_proto(
                &self.h3_sender,
                &self.txn_counter,
                self.relay_addr,
                "/QR/UnAllocBind",
                &msg,
            ),
        )
        .await
        {
            Ok(Ok(IdsqrProtoH3Message {
                inner: Some(Inner::UnallocbindResponse(r)),
            })) => Some(r),
            _ => None,
        };

        self.guard.close();
        // The endpoint driver only sends CONNECTION_CLOSE while the runtime is still polled.
        let _ = tokio::time::timeout(QR_CLOSE_FLUSH_TIMEOUT, self.endpoint.wait_idle()).await;
        Ok(unalloc_resp)
    }
}

fn extract_pod_cid(cids: &[IdsqrProtoQPodConnectionId], pod_type: QPodType) -> Option<[u8; 4]> {
    cids.iter()
        .find(|c| c.pod_type == pod_type as i32 && c.connection_id.len() == 4)
        .map(|c| {
            let mut arr = [0u8; 4];
            arr.copy_from_slice(&c.connection_id);
            arr
        })
}

/// Perform one `PUT /QR/*` exchange, bounded by [`QR_REQUEST_TIMEOUT`].
async fn send_h3_proto(
    h3_sender: &Arc<Mutex<H3SendRequest>>,
    txn_counter: &Arc<AtomicU32>,
    relay_addr: SocketAddr,
    path: &str,
    msg: &IdsqrProtoH3Message,
) -> Result<IdsqrProtoH3Message> {
    tokio::time::timeout(
        QR_REQUEST_TIMEOUT,
        exchange_h3_proto(h3_sender, txn_counter, relay_addr, path, msg),
    )
    .await
    .map_err(|_| FaceTimeError::QuickRelay(format!("H3 {path} timed out")))?
}

async fn exchange_h3_proto(
    h3_sender: &Arc<Mutex<H3SendRequest>>,
    txn_counter: &Arc<AtomicU32>,
    relay_addr: SocketAddr,
    path: &str,
    msg: &IdsqrProtoH3Message,
) -> Result<IdsqrProtoH3Message> {
    let txn_id = txn_counter.fetch_add(1, Ordering::Relaxed);
    let req = build_qr_h3_request(Method::PUT, relay_addr, path, txn_id)?;

    let mut body_bytes = Vec::with_capacity(msg.encoded_len());
    msg.encode(&mut body_bytes)?;

    let mut stream = {
        let mut sender = h3_sender.lock().await;
        sender
            .send_request(req)
            .await
            .map_err(|e| FaceTimeError::QuickRelay(format!("H3 {path} open failed: {e}")))?
    };

    stream
        .send_data(Bytes::from(body_bytes))
        .await
        .map_err(|e| FaceTimeError::QuickRelay(format!("H3 {path} write failed: {e}")))?;
    stream
        .finish()
        .await
        .map_err(|e| FaceTimeError::QuickRelay(format!("H3 {path} finish failed: {e}")))?;

    let resp = stream
        .recv_response()
        .await
        .map_err(|e| FaceTimeError::QuickRelay(format!("H3 {path} response failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(FaceTimeError::QuickRelay(format!(
            "H3 {path} returned HTTP {}",
            resp.status()
        )));
    }

    let mut resp_buf = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| FaceTimeError::QuickRelay(format!("H3 {path} body read failed: {e}")))?
    {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            if resp_buf.len().saturating_add(slice.len()) > MAX_H3_RESPONSE_BYTES {
                return Err(FaceTimeError::QuickRelay(format!(
                    "H3 {path} response exceeded {MAX_H3_RESPONSE_BYTES} bytes"
                )));
            }
            resp_buf.extend_from_slice(slice);
            let n = slice.len();
            chunk.advance(n);
        }
    }

    Ok(IdsqrProtoH3Message::decode(resp_buf.as_slice())?)
}
