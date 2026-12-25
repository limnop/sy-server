//! End-to-end probe flow against a real spawned sy-server: two TLS clients
//! register/join, declare DeviceInfo, then one probes the other. Verifies the
//! server's ping/pong liveness orchestration, ProbeResult, and ProbeNotice.

use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sy_proto::{Frame, PROTOCOL_VERSION};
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
async fn recv_timeout(ws: &mut Ws, secs: u64) -> Frame {
    tokio::time::timeout(Duration::from_secs(secs), recv(ws)).await.expect("recv timeout")
}
fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }

#[tokio::test]
async fn probe_two_devices() {
    let dir = std::env::temp_dir().join(format!("sy-probe-e2e-{}", hex::encode(sy_proto::random_bytes::<8>().unwrap())));
    std::fs::create_dir_all(&dir).unwrap();
    // Pick a free port.
    let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let addr = format!("127.0.0.1:{port}");
    let bin = env!("CARGO_BIN_EXE_sy-server");
    let init = std::process::Command::new(bin).args(["init", "--dir", dir.to_str().unwrap(), "--listen", &addr, "--force"]).output().unwrap();
    assert!(init.status.success(), "init failed: {}", String::from_utf8_lossy(&init.stderr));
    let mut child = std::process::Command::new(bin).args(["run", "--dir", dir.to_str().unwrap()])
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
    // Wait for the listener.
    let mut up = false;
    for _ in 0..100 {
        if TcpStream::connect(&addr).await.is_ok() { up = true; break; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "server did not start");

    let result = tokio::time::timeout(Duration::from_secs(30), run_flow(&addr)).await;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    result.expect("flow timeout").unwrap();
}

async fn run_flow(addr: &str) -> anyhow::Result<()> {
    let user = "probecircle";
    let dev_a = [0xA1u8; 16];
    let dev_b = [0xB2u8; 16];

    // A registers.
    let mut a = connect(addr).await;
    send(&mut a, &Frame::Hello { version: PROTOCOL_VERSION, device_id: dev_a }).await;
    let nonce_a = match recv(&mut a).await { Frame::Challenge { nonce } => nonce, f => panic!("expected challenge: {f:?}") };
    let _ = nonce_a;
    send(&mut a, &Frame::Register { username: user.into(), device_name: "devA".into() }).await;
    let (totp_secret, enc_key) = match recv(&mut a).await {
        Frame::RegisterOk { totp_secret, enc_key, .. } => (totp_secret, enc_key),
        f => panic!("expected RegisterOk: {f:?}"),
    };

    // B joins with a TOTP code.
    let mut b = connect(addr).await;
    send(&mut b, &Frame::Hello { version: PROTOCOL_VERSION, device_id: dev_b }).await;
    let _nonce_b = match recv(&mut b).await { Frame::Challenge { nonce } => nonce, f => panic!("challenge: {f:?}") };
    let secret = sy_proto::totp::base32_decode(&totp_secret).unwrap();
    let code = sy_proto::totp::totp_code(&secret, now_secs());
    send(&mut b, &Frame::Join { username: user.into(), totp_code: code, device_name: "devB".into() }).await;
    let enc_key_b = match recv(&mut b).await { Frame::JoinOk { enc_key, .. } => enc_key, f => panic!("expected JoinOk: {f:?}") };
    assert_eq!(enc_key, enc_key_b, "circle enc_key must match");

    // Both declare metadata (marks them probe-capable).
    send(&mut a, &Frame::DeviceInfo { device_type: "computer".into(), os: "Arch Linux".into() }).await;
    send(&mut b, &Frame::DeviceInfo { device_type: "phone".into(), os: "Android 16".into() }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A fetches the roster; confirms both devices + metadata are registered.
    send(&mut a, &Frame::DeviceListReq).await;
    let roster = match recv_timeout(&mut a, 5).await { Frame::DeviceListResp { devices } => devices, f => panic!("expected roster: {f:?}") };
    assert_eq!(roster.len(), 2, "roster: {roster:?}");
    assert!(roster.iter().any(|d| d.device_id == dev_a && d.device_type == "computer" && d.os == "Arch Linux"));
    assert!(roster.iter().any(|d| d.device_id == dev_b && d.device_type == "phone" && d.os == "Android 16"));

    // B runs a read loop: answer server Ping with Pong, capture ProbeNotice.
    let (mut b_sink, mut b_stream) = b.split();
    let (notice_tx, mut notice_rx) = tokio::sync::mpsc::channel::<Frame>(4);
    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::channel::<Frame>(16);
    let b_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = b_stream.next().await {
            if let Message::Binary(bytes) = msg {
                match Frame::decode(&bytes).unwrap() {
                    Frame::Ping => { let _ = b_sink.send(Message::binary(Frame::Pong.encode().unwrap())).await; }
                    f @ Frame::ProbeNotice { .. } => { let _ = notice_tx.send(f).await; }
                    f @ Frame::DirectStart { .. } => { let _ = direct_tx.send(f).await; }
                    f @ Frame::ClipChunk { id, last, .. } => {
                        if !last {
                            let _ = b_sink.send(Message::binary(Frame::ClipDecision { id, receive: true }.encode().unwrap())).await;
                        }
                        let _ = direct_tx.send(f).await;
                    }
                    _ => {}
                }
            }
        }
    });

    // A probes everyone.
    send(&mut a, &Frame::ProbeReq { target: None }).await;
    let results = match recv_timeout(&mut a, 8).await { Frame::ProbeResult { results } => results, f => panic!("expected ProbeResult: {f:?}") };
    assert_eq!(results.len(), 1, "should probe only B: {results:?}");
    assert_eq!(results[0].device_id, dev_b);
    assert!(results[0].responded, "B should be live: {results:?}");

    // B should have received a ProbeNotice naming A.
    let notice = tokio::time::timeout(Duration::from_secs(3), notice_rx.recv()).await.expect("notice timeout").unwrap();
    match notice {
        Frame::ProbeNotice { requester, requester_name } => {
            assert_eq!(requester, dev_a);
            assert_eq!(requester_name, "devA");
        }
        f => panic!("expected ProbeNotice: {f:?}"),
    }

    // Single-target probe of a non-existent device returns an empty result.
    send(&mut a, &Frame::ProbeReq { target: Some([0xFF; 16]) }).await;
    let empty = match recv_timeout(&mut a, 8).await { Frame::ProbeResult { results } => results, f => panic!("expected ProbeResult: {f:?}") };
    assert!(empty.is_empty(), "unknown target should yield empty: {empty:?}");

    // Targeted transfer: A sends DirectStart + a chunk to B only; B receives both.
    let tid = [0xD1u8; 16];
    send(&mut a, &Frame::DirectStart { id: tid, from: dev_a, target: dev_b, prefix: [0; 19] }).await;
    send(&mut a, &Frame::ClipChunk { id: tid, last: true, data: vec![1, 2, 3] }).await;
    let d1 = tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.expect("direct start timeout").unwrap();
    assert!(matches!(d1, Frame::DirectStart { id, target, .. } if id == tid && target == dev_b));
    let d2 = tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.expect("direct chunk timeout").unwrap();
    assert!(matches!(d2, Frame::ClipChunk { id, last: true, .. } if id == tid));

    // Offline target -> DirectReject back to the sender.
    send(&mut a, &Frame::DirectStart { id: [0xD2; 16], from: dev_a, target: [0xFF; 16], prefix: [0; 19] }).await;
    let rej = match recv_timeout(&mut a, 5).await { Frame::DirectReject { id, .. } => id, f => panic!("expected DirectReject: {f:?}") };
    assert_eq!(rej, [0xD2; 16]);

    // Real encrypted targeted transfer: A streams a small file to B; B decrypts.
    let payload = b"hello direct upload \xff\x00 bytes".to_vec();
    let tid2 = [0xE1u8; 16];
    let (mut enc, prefix) = sy_proto::StreamEncryptor::new(&enc_key, &tid2).unwrap();
    send(&mut a, &Frame::DirectStart { id: tid2, from: dev_a, target: dev_b, prefix }).await;
    let meta = sy_proto::ClipMeta {
        created_unix_ms: 1, reps: vec![sy_proto::Representation {
            mime: "application/octet-stream".into(), len: payload.len() as u64, file_name: Some("t.bin".into()),
        }],
        source: "devA".into(), digest: String::new(), primary_digest: String::new(),
    };
    let meta_ct = enc.seal(&meta.encode().unwrap(), false).unwrap();
    send(&mut a, &Frame::ClipChunk { id: tid2, last: false, data: meta_ct }).await;
    let body_ct = enc.seal(&payload, true).unwrap();
    send(&mut a, &Frame::ClipChunk { id: tid2, last: true, data: body_ct }).await;
    // B collects DirectStart + 2 chunks from direct_rx and decrypts.
    let ds = tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.unwrap().unwrap();
    let prefix_b = match ds { Frame::DirectStart { id, prefix, .. } if id == tid2 => prefix, f => panic!("direct start: {f:?}") };
    let mut dec = sy_proto::StreamDecryptor::new(&enc_key, &tid2, prefix_b).unwrap();
    let c1 = match tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.unwrap().unwrap() {
        Frame::ClipChunk { data, last: false, .. } => data, f => panic!("meta chunk: {f:?}"),
    };
    let meta_pt = dec.open(&c1, false).unwrap();
    let meta_b = sy_proto::ClipMeta::decode(&meta_pt).unwrap();
    assert_eq!(meta_b.reps[0].file_name.as_deref(), Some("t.bin"));
    let c2 = match tokio::time::timeout(Duration::from_secs(3), direct_rx.recv()).await.unwrap().unwrap() {
        Frame::ClipChunk { data, last: true, .. } => data, f => panic!("body chunk: {f:?}"),
    };
    let body_pt = dec.open(&c2, true).unwrap();
    assert_eq!(body_pt, payload, "decrypted direct payload must match");

    b_task.abort();
    Ok(())
}
