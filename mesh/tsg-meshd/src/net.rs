//! Minimal QUIC transport + SWIM-style failure detector for `tsg-meshd`.
//!
//! This is the first verifiable data-plane slice: a QUIC endpoint with JSON
//! membership ping/pong, self-signed bootstrap cert, periodic seed probes and
//! Alive -> Suspect -> Dead transitions. Gossip/anti-entropy and real mTLS
//! provisioning are next; no libp2p.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tokio::time::{interval, timeout};

use crate::swim::{Member, Membership};

const ALPN: &[u8] = b"tsg-mesh/1";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ping {
    pub node_id: String,
    pub nonce: String,
    pub sent_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pong {
    pub node_id: String,
    pub nonce: String,
    pub recv_ms: u64,
    pub members: Vec<String>,
    #[serde(default)]
    pub views: Vec<Member>,
}

pub struct CertPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

pub struct ServeConfig {
    pub addr: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub peer_ca: Option<PathBuf>,
    pub node_id: String,
    pub seeds: Vec<SocketAddr>,
    pub interval_ms: u64,
    pub suspect_ms: u64,
    pub dead_ms: u64,
}

/// Generate a self-signed cert if the pair does not exist. This is bootstrap
/// material only; production mTLS should provision real certs out of band.
pub fn ensure_self_signed(dir: &Path) -> io::Result<CertPaths> {
    fs::create_dir_all(dir)?;
    let cert_path = dir.join("cert.der");
    let key_path = dir.join("key.der");
    if cert_path.exists() && key_path.exists() {
        return Ok(CertPaths {
            cert: cert_path,
            key: key_path,
        });
    }
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let cert_der: CertificateDer<'static> = generated.cert.into();
    let key_der = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
    fs::write(&cert_path, cert_der.as_ref())?;
    fs::write(&key_path, key_der.secret_pkcs8_der())?;
    Ok(CertPaths {
        cert: cert_path,
        key: key_path,
    })
}

fn server_config(cert_path: &Path, key_path: &Path) -> Result<quinn::ServerConfig, Box<dyn Error>> {
    let cert = CertificateDer::from(fs::read(cert_path)?);
    let key = PrivateKeyDer::try_from(fs::read(key_path)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    Ok(cfg)
}

fn client_config(ca_path: &Path) -> Result<quinn::ClientConfig, Box<dyn Error>> {
    let ca = CertificateDer::from(fs::read(ca_path)?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca)?;
    let mut crypto = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));
    Ok(cfg)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn handle_connection(
    conn: quinn::Connection,
    node_id: String,
    membership: Arc<RwLock<Membership>>,
) {
    let peer_addr = conn.remote_address().to_string();
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let req = match recv.read_to_end(64 * 1024).await {
            Ok(buf) => buf,
            Err(_) => continue,
        };
        let ping: Ping = match serde_json::from_slice(&req) {
            Ok(p) => p,
            Err(_) => {
                let _ = send.write_all(b"{\"error\":\"bad ping\"}").await;
                let _ = send.finish();
                continue;
            }
        };
        let now = now_ms();
        let views = {
            let mut state = membership.write().await;
            state.observe(&ping.node_id, &peer_addr, now);
            state.snapshot()
        };
        let names = views.iter().map(|m| m.node_id.clone()).collect::<Vec<_>>();
        let pong = Pong {
            node_id: node_id.clone(),
            nonce: ping.nonce,
            recv_ms: now,
            members: names,
            views,
        };
        let body = serde_json::to_vec(&pong).unwrap_or_default();
        let _ = send.write_all(&body).await;
        let _ = send.finish();
    }
}

async fn probe_once(endpoint: &quinn::Endpoint, addr: SocketAddr, node_id: &str) -> Option<Pong> {
    let connecting = endpoint.connect(addr, "localhost").ok()?;
    let conn = timeout(PROBE_TIMEOUT, connecting).await.ok()?.ok()?;
    let (mut send, mut recv) = timeout(PROBE_TIMEOUT, conn.open_bi()).await.ok()?.ok()?;
    let req = Ping {
        node_id: node_id.to_string(),
        nonce: format!("probe-{}", now_ms()),
        sent_ms: now_ms(),
    };
    let body = serde_json::to_vec(&req).ok()?;
    timeout(PROBE_TIMEOUT, send.write_all(&body))
        .await
        .ok()?
        .ok()?;
    send.finish().ok()?;
    let resp = timeout(PROBE_TIMEOUT, recv.read_to_end(64 * 1024))
        .await
        .ok()?
        .ok()?;
    let pong: Pong = serde_json::from_slice(&resp).ok()?;
    conn.close(0u32.into(), b"probe done");
    Some(pong)
}

async fn probe_loop(
    endpoint: quinn::Endpoint,
    node_id: String,
    seeds: Vec<SocketAddr>,
    membership: Arc<RwLock<Membership>>,
    interval_ms: u64,
) {
    let mut ticker = interval(Duration::from_millis(interval_ms.max(500)));
    loop {
        ticker.tick().await;
        let now = now_ms();
        membership.write().await.tick(now);

        let mut targets = BTreeSet::new();
        for seed in &seeds {
            targets.insert(*seed);
        }
        for (_, addr) in membership.read().await.probe_targets() {
            if let Ok(parsed) = addr.parse::<SocketAddr>() {
                targets.insert(parsed);
            }
        }
        for addr in targets {
            if let Some(pong) = probe_once(&endpoint, addr, &node_id).await {
                membership
                    .write()
                    .await
                    .observe(&pong.node_id, &addr.to_string(), now_ms());
            }
        }
    }
}

/// Start a QUIC listener, serve membership pings, and periodically probe
/// configured seeds + known peers until Ctrl-C.
pub async fn serve(cfg: ServeConfig) -> Result<(), Box<dyn Error>> {
    let server_cfg = server_config(&cfg.cert_path, &cfg.key_path)?;
    let endpoint = quinn::Endpoint::server(server_cfg, cfg.addr)?;
    eprintln!(
        "tsg-meshd listening on {} (node={}, seeds={})",
        endpoint.local_addr()?,
        cfg.node_id,
        cfg.seeds.len()
    );

    let membership = Arc::new(RwLock::new(Membership::new(cfg.suspect_ms, cfg.dead_ms)));
    let peer_ca = cfg.peer_ca.clone().unwrap_or_else(|| cfg.cert_path.clone());
    let client_cfg = client_config(&peer_ca)?;
    let mut probe_endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    probe_endpoint.set_default_client_config(client_cfg);

    let probe_state = membership.clone();
    let probe_node = cfg.node_id.clone();
    let seeds = cfg.seeds.clone();
    let interval_ms = cfg.interval_ms;
    tokio::spawn(async move {
        probe_loop(probe_endpoint, probe_node, seeds, probe_state, interval_ms).await;
    });

    while let Some(incoming) = endpoint.accept().await {
        let membership = membership.clone();
        let node_id = cfg.node_id.clone();
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                handle_connection(conn, node_id, membership).await;
            }
        });
    }
    Ok(())
}

/// Send one membership ping and print the pong as JSON.
pub async fn ping(
    addr: SocketAddr,
    ca_path: &Path,
    node_id: String,
    nonce: String,
) -> Result<(), Box<dyn Error>> {
    let cfg = client_config(ca_path)?;
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    endpoint.set_default_client_config(cfg);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let req = Ping {
        node_id,
        nonce,
        sent_ms: now_ms(),
    };
    send.write_all(&serde_json::to_vec(&req)?).await?;
    send.finish()?;
    let body = recv.read_to_end(64 * 1024).await?;
    let pong: Pong = serde_json::from_slice(&body)?;
    println!("{}", serde_json::to_string_pretty(&pong)?);
    conn.close(0u32.into(), b"done");
    Ok(())
}
