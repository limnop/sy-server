//! sy-server: authenticated ciphertext relay. Stores nothing, forwards to
//! currently-online peers only ("丢弃不补").
//!
//!   sy-server init --dir DIR [--listen 0.0.0.0:7788] [--force]
//!   sy-server run  --dir DIR
//!   sy-server fingerprint --dir DIR

use anyhow::{Context, Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use sy_proto::crypto::{self, SALT_SIZE};
use sy_proto::{Frame, PROTOCOL_VERSION};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

/// Max wire message: one encrypted 64 KiB chunk + framing overhead.
const MAX_MSG: usize = sy_proto::CHUNK_SIZE + 1024;
/// Per-peer outbound queue (messages). Slow peers exceeding it are dropped.
const PEER_QUEUE: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Serialize, Deserialize)]
struct Config {
    listen: String,
    salt: String,
    auth_key: String,
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(opt(&args, "--dir").unwrap_or_else(|| "/var/lib/sy-server".into()));
    match args.get(1).map(String::as_str) {
        Some("init") => init(&dir, opt(&args, "--listen").unwrap_or_else(|| "0.0.0.0:7788".into()), args.iter().any(|a| a == "--force")),
        Some("run") => tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(run(&dir)),
        Some("fingerprint") => {
            println!("{}", fingerprint_of_file(&dir.join("cert.der"))?);
            Ok(())
        }
        _ => {
            eprintln!("usage: sy-server init|run|fingerprint --dir DIR [--listen ADDR] [--force]");
            std::process::exit(2)
        }
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    Ok(())
}

fn fingerprint_of_file(p: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(std::fs::read(p).with_context(|| format!("read {}", p.display()))?)))
}

fn init(dir: &Path, listen: String, force: bool) -> Result<()> {
    if dir.join("config.toml").exists() && !force {
        bail!("{} already initialized (use --force to overwrite; all devices must re-join)", dir.display());
    }
    std::fs::create_dir_all(dir)?;
    let pw = match std::env::var("SY_PASSWORD") {
        Ok(p) => p,
        Err(_) => {
            let p = rpassword::prompt_password("Sync password: ")?;
            if rpassword::prompt_password("Repeat: ")? != p {
                bail!("passwords do not match");
            }
            p
        }
    };
    if pw.len() < 8 {
        bail!("password must be at least 8 characters");
    }
    let salt: [u8; SALT_SIZE] = sy_proto::random_bytes()?;
    eprintln!("Deriving keys (Argon2id)...");
    let keys = sy_proto::Keys::derive(pw.as_bytes(), &salt)?;
    // Only auth_key is kept on the server; enc_key is discarded with `keys`.
    let cfg = Config { listen, salt: hex::encode(salt), auth_key: hex::encode(keys.auth_key) };
    write_private(&dir.join("config.toml"), toml::to_string(&cfg)?.as_bytes())?;

    let ck = rcgen::generate_simple_self_signed(vec!["sy-server".to_string()])?;
    write_private(&dir.join("cert.der"), ck.cert.der())?;
    write_private(&dir.join("key.der"), &ck.signing_key.serialize_der())?;
    println!("Initialized {}", dir.display());
    println!("Listen:      {}", cfg.listen);
    println!("Fingerprint: {}", fingerprint_of_file(&dir.join("cert.der"))?);
    Ok(())
}

struct Peer {
    device: [u8; 16],
    tx: mpsc::Sender<Message>,
}

#[derive(Default)]
struct Hub {
    peers: Mutex<HashMap<u64, Peer>>,
}

impl Hub {
    fn broadcast(&self, from_conn: u64, msg: Message) {
        let mut peers = self.peers.lock().unwrap();
        let mut slow = Vec::new();
        for (id, p) in peers.iter() {
            if *id == from_conn {
                continue;
            }
            if p.tx.try_send(msg.clone()).is_err() {
                slow.push(*id);
            }
        }
        for id in slow {
            if let Some(p) = peers.remove(&id) {
                warn!("dropping slow/closed peer {} ({})", id, hex::encode(&p.device[..4]));
            }
        }
    }
}

async fn run(dir: &Path) -> Result<()> {
    let cfg: Config = toml::from_str(&std::fs::read_to_string(dir.join("config.toml")).context("config.toml (run init first)")?)?;
    let salt: [u8; SALT_SIZE] = hex::decode(&cfg.salt)?.try_into().map_err(|_| anyhow!("bad salt"))?;
    let auth_key: [u8; 32] = hex::decode(&cfg.auth_key)?.try_into().map_err(|_| anyhow!("bad auth_key"))?;

    let cert = rustls_pki_types::CertificateDer::from(std::fs::read(dir.join("cert.der"))?);
    let key = rustls_pki_types::PrivateKeyDer::try_from(std::fs::read(dir.join("key.der"))?).map_err(|e| anyhow!("key: {e}"))?;
    #[allow(deprecated)]
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));

    let listener = TcpListener::bind(&cfg.listen).await?;
    info!("listening on {} fingerprint {}", cfg.listen, fingerprint_of_file(&dir.join("cert.der"))?);
    let hub = Arc::new(Hub::default());
    let next_id = AtomicU64::new(1);
    loop {
        let (tcp, addr) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let conn_id = next_id.fetch_add(1, Ordering::Relaxed);
        let (acceptor, hub) = (acceptor.clone(), hub.clone());
        tokio::spawn(async move {
            match handle(conn_id, tcp, acceptor, hub.clone(), salt, auth_key).await {
                Ok(()) => info!("conn {conn_id} {addr} closed"),
                Err(e) => info!("conn {conn_id} {addr} ended: {e:#}"),
            }
            hub.peers.lock().unwrap().remove(&conn_id);
        });
    }
}

async fn handle(conn_id: u64, tcp: TcpStream, acceptor: TlsAcceptor, hub: Arc<Hub>, salt: [u8; SALT_SIZE], auth_key: [u8; 32]) -> Result<()> {
    let ws_cfg = WebSocketConfig::default().max_message_size(Some(MAX_MSG)).max_frame_size(Some(MAX_MSG));
    let (ws, device) = timeout(HANDSHAKE_TIMEOUT, async {
        let tls = acceptor.accept(tcp).await?;
        let mut ws = tokio_tungstenite::accept_async_with_config(tls, Some(ws_cfg)).await?;
        let device = match next_frame(&mut ws).await? {
            Frame::Hello { version, device_id } if version == PROTOCOL_VERSION => device_id,
            Frame::Hello { version, .. } => bail!("unsupported protocol version {version}"),
            _ => bail!("expected Hello"),
        };
        let nonce: [u8; 32] = sy_proto::random_bytes()?;
        ws.send(Message::binary(Frame::Challenge { salt, nonce }.encode()?)).await?;
        let mac = match next_frame(&mut ws).await? {
            Frame::Auth { mac } => mac,
            _ => bail!("expected Auth"),
        };
        if !crypto::auth_verify(&auth_key, &nonce, &device, &mac) {
            let _ = ws.send(Message::binary(Frame::AuthFail.encode()?)).await;
            bail!("auth failed for device {}", hex::encode(device));
        }
        ws.send(Message::binary(Frame::AuthOk.encode()?)).await?;
        Ok((ws, device))
    })
    .await
    .map_err(|_| anyhow!("handshake timeout"))??;

    info!("conn {conn_id} authenticated device {}", hex::encode(device));
    let (tx, mut rx) = mpsc::channel::<Message>(PEER_QUEUE);
    hub.peers.lock().unwrap().insert(conn_id, Peer { device, tx: tx.clone() });
    drop(tx);
    let (mut sink, stream) = ws.split();
    let mut stream = stream;

    let writer = async move {
        while let Some(m) = rx.recv().await {
            sink.send(m).await?;
        }
        let _ = sink.close().await;
        Ok::<_, anyhow::Error>(())
    };
    let hub2 = hub.clone();
    let reader = async move {
        loop {
            let msg = timeout(IDLE_TIMEOUT, stream.next()).await.map_err(|_| anyhow!("idle timeout"))?;
            let data = match msg {
                None => return Ok(()),
                Some(m) => match m? {
                    Message::Binary(b) => b,
                    Message::Close(_) => return Ok(()),
                    _ => continue,
                },
            };
            match Frame::decode(&data)? {
                Frame::ClipStart { id, prefix, .. } => {
                    // Never trust client-provided origin.
                    let f = Frame::ClipStart { id, from: device, prefix };
                    hub2.broadcast(conn_id, Message::binary(f.encode()?));
                }
                Frame::ClipChunk { .. } | Frame::ClipAbort { .. } => hub2.broadcast(conn_id, Message::Binary(data)),
                Frame::Ping => {
                    let tx = hub2.peers.lock().unwrap().get(&conn_id).map(|p| p.tx.clone());
                    match tx {
                        Some(tx) => {
                            let _ = tx.try_send(Message::binary(Frame::Pong.encode()?));
                        }
                        None => bail!("evicted"),
                    }
                }
                _ => {}
            }
        }
    };
    tokio::select! {
        r = writer => r,
        r = reader => r,
    }
}

async fn next_frame<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>) -> Result<Frame>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop {
        match ws.next().await.ok_or_else(|| anyhow!("closed"))?? {
            Message::Binary(b) => return Ok(Frame::decode(&b)?),
            Message::Close(_) => bail!("closed"),
            _ => continue,
        }
    }
}
