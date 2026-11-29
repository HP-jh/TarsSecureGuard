//! Minimal QUIC transport for `tsg-meshd`.
//!
//! This is deliberately not a full SWIM implementation yet. It provides the
//! first verifiable piece: a mutually addressable QUIC endpoint with a JSON
//! membership ping/pong, self-signed bootstrap cert, and an in-memory member
//! set. SWIM failure detection and seeds come next; no libp2p.

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

const ALPN: &[u8] = b"tsg-mesh/1";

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
}

pub struct CertPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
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

async fn handle_connection(conn: quinn::Connection, node_id: String, members: Arc<Mutex<HashSet<String>>>) {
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
        if !ping.node_id.is_empty() {
            members.lock().await.insert(ping.node_id.clone());
        }
        let list = members.lock().await.iter().cloned().collect::<Vec<_>>();
        let pong = Pong {
            node_id: node_id.clone(),
            nonce: ping.nonce,
            recv_ms: now_ms(),
            members: list,
        };
        let body = serde_json::to_vec(&pong).unwrap_or_default();
        let _ = send.write_all(&body).await;
        let _ = send.finish();
    }
}

/// Start a QUIC listener and serve membership pings until Ctrl-C.
pub async fn serve(
    addr: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
    node_id: String,
) -> Result<(), Box<dyn Error>> {
    let cfg = server_config(cert_path, key_path)?;
    let endpoint = quinn::Endpoint::server(cfg, addr)?;
    eprintln!("tsg-meshd listening on {} (node={node_id})", endpoint.local_addr()?);
    let members = Arc::new(Mutex::new(HashSet::new()));
    while let Some(incoming) = endpoint.accept().await {
        let members = members.clone();
        let node_id = node_id.clone();
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                handle_connection(conn, node_id, members).await;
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
