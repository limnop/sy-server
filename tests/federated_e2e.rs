//! End-to-end federated relay test: 1 core server + 1 stateless auxiliary relay
//! sharing a `cluster_secret`. Verifies ticket issuance, RelayLogin verification,
//! targeted RelayRoute isolation, and 10 MiB out-of-order multi-path transfer
//! (with artificial 200ms skew on the auxiliary relay) matching SHA-256 100%.

use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sy_proto::{ClipMeta, Frame, Representation, StreamDecryptor, StreamEncryptor, CHUNK_SIZE, PROTOCOL_VERSION};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

type Ws = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

#[derive(Debug)]
struct NoVerify(rustls::crypto::WebPkiSupportedAlgorithms);
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.0.supported_schemes() }
}

#[allow(deprecated)]
async fn connect(addr: &str) -> Ws {
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let algs = prov.signature_verification_algorithms;
    let cfg = rustls::ClientConfig::builder_with_provider(prov)
        .with_safe_default_protocol_versions().unwrap()
        .dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(algs)))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("sy-server").unwrap().to_owned(), tcp).await.unwrap();
    let cfg = WebSocketConfig::default();
    let (ws, _) = tokio_tungstenite::client_async_with_config(format!("wss://{addr}/"), tls, Some(cfg)).await.unwrap();
    ws
}

async fn send(ws: &mut Ws, f: &Frame) { ws.send(Message::binary(f.encode().unwrap())).await.unwrap(); }
async fn recv(ws: &mut Ws) -> Frame {
    loop {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => return Frame::decode(&b).unwrap(),
            Message::Close(_) => panic!("closed"),
            _ => continue,
        }
    }
}
fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }
fn free_port() -> u16 { std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() }

async fn wait_listen(addr: &str) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() { return; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server on {addr} did not start");
}

#[tokio::test]
async fn federated_10mib_out_of_order_transfer() {
    let tag = hex::encode(sy_proto::random_bytes::<8>().unwrap());
    let core_dir = std::env::temp_dir().join(format!("sy-fed-core-{tag}"));
    let relay_dir = std::env::temp_dir().join(format!("sy-fed-relay-{tag}"));
    std::fs::create_dir_all(&core_dir).unwrap();
    std::fs::create_dir_all(&relay_dir).unwrap();

    let core_addr = format!("127.0.0.1:{}", free_port());
    let relay_addr = format!("127.0.0.1:{}", free_port());
    let bin = env!("CARGO_BIN_EXE_sy-server");
    let secret_hex = hex::encode(sy_proto::random_bytes::<32>().unwrap());

    assert!(std::process::Command::new(bin)
        .args(["init", "--dir", relay_dir.to_str().unwrap(), "--listen", &relay_addr, "--force"])
        .output().unwrap().status.success());
    let relay_fp = String::from_utf8(
        std::process::Command::new(bin)
            .args(["fingerprint", "--dir", relay_dir.to_str().unwrap()])
            .output().unwrap().stdout
    ).unwrap().trim().to_string();

    std::fs::write(
        relay_dir.join("config.toml"),
        format!("listen = \"{relay_addr}\"\nrole = \"relay\"\ncluster_secret = \"{secret_hex}\"\n"),
    ).unwrap();

    assert!(std::process::Command::new(bin)
        .args(["init", "--dir", core_dir.to_str().unwrap(), "--listen", &core_addr, "--force"])
        .output().unwrap().status.success());
    std::fs::write(
        core_dir.join("config.toml"),
        format!(
            "listen = \"{core_addr}\"\nrole = \"core\"\ncluster_secret = \"{secret_hex}\"\n\n[[relays]]\naddr = \"{relay_addr}\"\nfingerprint = \"{relay_fp}\"\n"
        ),
    ).unwrap();

    let mut core_child = std::process::Command::new(bin)
        .args(["run", "--dir", core_dir.to_str().unwrap()])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    let mut relay_child = std::process::Command::new(bin)
        .args(["run", "--dir", relay_dir.to_str().unwrap()])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();

    wait_listen(&core_addr).await;
    wait_listen(&relay_addr).await;

    let res = tokio::time::timeout(
        Duration::from_secs(45),
        run_federated_flow(&core_addr, &relay_addr, &relay_fp),
    ).await;

    let _ = core_child.kill();
    let _ = core_child.wait();
    let _ = relay_child.kill();
    let _ = relay_child.wait();
    let _ = std::fs::remove_dir_all(&core_dir);
    let _ = std::fs::remove_dir_all(&relay_dir);

    res.expect("federated flow timeout").unwrap();
}

async fn relay_login(relay_addr: &str, user: &str, dev: [u8; 16], ticket: Vec<u8>, exp: u64) -> Result<Ws, String> {
    let mut ws = connect(relay_addr).await;
    send(&mut ws, &Frame::Hello { version: PROTOCOL_VERSION, device_id: dev }).await;
    assert!(matches!(recv(&mut ws).await, Frame::Challenge { .. }));
    send(&mut ws, &Frame::RelayLogin { username: user.into(), device_id: dev, ticket, expires_unix: exp }).await;
    match recv(&mut ws).await {
        Frame::AuthOk => Ok(ws),
        Frame::AuthFail { reason } => Err(reason),
        f => panic!("unexpected relay login reply: {f:?}"),
    }
}

async fn run_federated_flow(core_addr: &str, relay_addr: &str, relay_fp: &str) -> anyhow::Result<()> {
    let user = "fedcircle";
    let dev_a = [0xA1u8; 16];
    let dev_b = [0xB2u8; 16];

    // 1. A registers on core, B joins on core.
    let mut a_core = connect(core_addr).await;
    send(&mut a_core, &Frame::Hello { version: PROTOCOL_VERSION, device_id: dev_a }).await;
    assert!(matches!(recv(&mut a_core).await, Frame::Challenge { .. }));
    send(&mut a_core, &Frame::Register { username: user.into(), device_name: "devA".into() }).await;
    let (totp_secret, enc_key) = match recv(&mut a_core).await {
        Frame::RegisterOk { totp_secret, enc_key, .. } => (totp_secret, enc_key),
        f => panic!("expected RegisterOk: {f:?}"),
    };

    let mut b_core = connect(core_addr).await;
    send(&mut b_core, &Frame::Hello { version: PROTOCOL_VERSION, device_id: dev_b }).await;
    assert!(matches!(recv(&mut b_core).await, Frame::Challenge { .. }));
    let code = sy_proto::totp::totp_code(&sy_proto::totp::base32_decode(&totp_secret).unwrap(), now_secs());
    send(&mut b_core, &Frame::Join { username: user.into(), totp_code: code, device_name: "devB".into() }).await;
    assert!(matches!(recv(&mut b_core).await, Frame::JoinOk { .. }));

    // 2. Both request cluster relays & tickets from core.
    send(&mut a_core, &Frame::ClusterRelaysReq).await;
    let (a_relays, a_ticket, a_exp) = match recv(&mut a_core).await {
        Frame::ClusterRelays { relays, ticket, expires_unix } => (relays, ticket, expires_unix),
        f => panic!("expected ClusterRelays for A: {f:?}"),
    };
    assert_eq!(a_relays.len(), 1);
    assert_eq!(a_relays[0].addr, relay_addr);
    assert_eq!(a_relays[0].fingerprint, relay_fp);

    send(&mut b_core, &Frame::ClusterRelaysReq).await;
    let (_b_relays, b_ticket, b_exp) = match recv(&mut b_core).await {
        Frame::ClusterRelays { relays, ticket, expires_unix } => (relays, ticket, expires_unix),
        f => panic!("expected ClusterRelays for B: {f:?}"),
    };

    // Tampered ticket must be rejected by auxiliary relay.
    let mut bad_ticket = a_ticket.clone();
    bad_ticket[0] ^= 0xFF;
    assert!(relay_login(relay_addr, user, dev_a, bad_ticket, a_exp).await.is_err());

    // 3. Valid RelayLogin for A and B on auxiliary relay.
    let mut a_relay = relay_login(relay_addr, user, dev_a, a_ticket, a_exp).await.unwrap();
    let b_relay = relay_login(relay_addr, user, dev_b, b_ticket, b_exp).await.unwrap();

    // 4. Prepare 10 MiB payload and compute expected SHA-256.
    let total_len: usize = 10 * 1024 * 1024 + 12345;
    let payload: Vec<u8> = (0..total_len).map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let item_id = [0xF1u8; 16];
    let (mut enc, prefix) = StreamEncryptor::new(&enc_key, &item_id).unwrap();

    // Spawn receiver B reading concurrently from b_core and b_relay.
    let b_task = tokio::spawn(async move {
        let (mut b_core_sink, mut b_core_stream) = b_core.split();
        let (_b_relay_sink, mut b_relay_stream) = b_relay.split();

        let mut dec: Option<StreamDecryptor> = None;
        let mut out = Vec::new();
        let mut received: Vec<bool> = Vec::new();
        let mut received_count: usize = 0;
        let mut total_chunks: usize = 0;
        let mut from_core = 0usize;
        let mut from_relay = 0usize;

        loop {
            let (is_relay_src, msg) = tokio::select! {
                m = b_core_stream.next() => (false, m.expect("core closed").unwrap()),
                m = b_relay_stream.next() => (true, m.expect("relay closed").unwrap()),
            };
            let Message::Binary(bytes) = msg else { continue };
            match Frame::decode(&bytes).unwrap() {
                Frame::DirectStart { id, prefix, .. } if id == item_id => {
                    dec = Some(StreamDecryptor::new(&enc_key, &id, prefix).unwrap());
                }
                Frame::ClipChunk { id, last: false, data } if id == item_id => {
                    let pt = dec.as_ref().unwrap().open_at(0, &data, false).unwrap();
                    let meta = ClipMeta::decode(&pt).unwrap();
                    let len = meta.reps[0].len as usize;
                    out = vec![0u8; len];
                    total_chunks = len.div_ceil(CHUNK_SIZE);
                    received = vec![false; total_chunks];
                    b_core_sink.send(Message::binary(
                        Frame::ClipDecision { id, receive: true }.encode().unwrap()
                    )).await.unwrap();
                }
                Frame::ClipChunkSeq { id, seq, last, data } if id == item_id => {
                    assert!(seq >= 1);
                    let idx = (seq - 1) as usize;
                    if !received[idx] {
                        let pt = dec.as_ref().unwrap().open_at(seq, &data, last).unwrap();
                        let off = idx * CHUNK_SIZE;
                        out[off..off + pt.len()].copy_from_slice(&pt);
                        received[idx] = true;
                        received_count += 1;
                        if is_relay_src { from_relay += 1; } else { from_core += 1; }
                    }
                    if received_count == total_chunks {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(from_core > 0 && from_relay > 0, "expected chunks from both paths: core={from_core}, relay={from_relay}");
        hex::encode(Sha256::digest(&out))
    });

    // 5. Sender A sends DirectStart + seq=0 metadata via core, and RelayRoute via auxiliary relay.
    send(&mut a_core, &Frame::DirectStart { id: item_id, from: dev_a, target: dev_b, prefix }).await;
    let meta = ClipMeta {
        created_unix_ms: 1,
        reps: vec![Representation {
            mime: "application/octet-stream".into(),
            len: payload.len() as u64,
            file_name: Some("10m.bin".into()),
        }],
        source: "devA".into(),
        digest: String::new(),
        primary_digest: String::new(),
    };
    let (seq0, meta_ct) = enc.seal_indexed(&meta.encode().unwrap(), false).unwrap();
    assert_eq!(seq0, 0);
    send(&mut a_core, &Frame::ClipChunk { id: item_id, last: false, data: meta_ct }).await;
    send(&mut a_relay, &Frame::RelayRoute { id: item_id, target: Some(dev_b) }).await;

    // Split chunks across core (even) and relay (odd, with 200ms initial delay to force out-of-order).
    let chunks: Vec<&[u8]> = payload.chunks(CHUNK_SIZE).collect();
    let total = chunks.len();
    let mut core_frames = Vec::new();
    let mut relay_frames = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == total;
        let (seq, ct) = enc.seal_indexed(chunk, last).unwrap();
        let f = Frame::ClipChunkSeq { id: item_id, seq, last, data: ct };
        if i % 2 == 0 {
            core_frames.push(f);
        } else {
            relay_frames.push(f);
        }
    }

    let send_core = tokio::spawn(async move {
        for f in core_frames {
            send(&mut a_core, &f).await;
        }
    });
    let send_relay = tokio::spawn(async move {
        // Artificial 200ms latency skew on auxiliary relay to test out-of-order reassembly.
        tokio::time::sleep(Duration::from_millis(200)).await;
        for f in relay_frames {
            send(&mut a_relay, &f).await;
        }
    });

    send_core.await.unwrap();
    send_relay.await.unwrap();
    let actual_sha = b_task.await.unwrap();
    assert_eq!(actual_sha, expected_sha, "10 MiB federated SHA-256 mismatch");
    Ok(())
}
