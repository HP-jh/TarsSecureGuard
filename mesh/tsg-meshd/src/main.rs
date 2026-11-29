use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::PathBuf;

use tsg_meshd::{net, schedule, ScheduleRequest};

fn usage() {
    eprintln!(
        "tsg-meshd {}\n\
         Usage:\n\
           tsg-meshd --input request.json        # DRF scheduler (JSON stdin by default)\n\
           tsg-meshd serve --listen 127.0.0.1:9443 --cert-dir ./mesh-cert --node node-a \\\n\
             [--seed 127.0.0.1:9444 ...] [--peer-ca cert.der] [--interval-ms 5000] \\\n\
             [--suspect-ms 15000] [--dead-ms 45000]\n\
           tsg-meshd ping --addr 127.0.0.1:9443 --ca ./mesh-cert/cert.der --node node-b\n\
           tsg-meshd --version\n\
         Scheduler request: {{\"nowMs\":0,\"jobs\":[...],\"offers\":[...]}}\n\
         Transport is QUIC membership ping/pong (ALPN tsg-mesh/1) with SWIM-style\n\
         Alive -> Suspect -> Dead failure detection.",
        env!("CARGO_PKG_VERSION")
    );
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        if arg == name {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
        }
    }
    out
}

fn read_request(args: &[String]) -> Result<String, Box<dyn Error>> {
    if let Some(path) = flag(args, "--input").or_else(|| flag(args, "-i")) {
        return Ok(fs::read_to_string(path)?);
    }
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_ms(args: &[String], name: &str, default: u64) -> Result<u64, Box<dyn Error>> {
    match flag(args, name) {
        Some(v) => Ok(v.parse::<u64>()?),
        None => Ok(default),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("tsg-meshd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("serve") {
        let listen: SocketAddr = flag(&args, "--listen")
            .unwrap_or_else(|| "127.0.0.1:9443".into())
            .parse()?;
        let dir = PathBuf::from(flag(&args, "--cert-dir").unwrap_or_else(|| "./mesh-cert".into()));
        let node = flag(&args, "--node").unwrap_or_else(|| "tsg-meshd".into());
        let certs = net::ensure_self_signed(&dir)?;
        let peer_ca = flag(&args, "--peer-ca").map(PathBuf::from);
        let mut seeds = Vec::new();
        for seed in flags(&args, "--seed") {
            seeds.push(seed.parse::<SocketAddr>()?);
        }
        net::serve(net::ServeConfig {
            addr: listen,
            cert_path: certs.cert,
            key_path: certs.key,
            peer_ca,
            node_id: node,
            seeds,
            interval_ms: parse_ms(&args, "--interval-ms", 5000)?,
            suspect_ms: parse_ms(&args, "--suspect-ms", 15000)?,
            dead_ms: parse_ms(&args, "--dead-ms", 45000)?,
        })
        .await?;
        return Ok(());
    }

    if args.first().map(String::as_str) == Some("ping") {
        let addr: SocketAddr = flag(&args, "--addr")
            .unwrap_or_else(|| "127.0.0.1:9443".into())
            .parse()?;
        let ca = PathBuf::from(flag(&args, "--ca").unwrap_or_else(|| "./mesh-cert/cert.der".into()));
        let node = flag(&args, "--node").unwrap_or_else(|| "tsg-meshd".into());
        let nonce = flag(&args, "--nonce").unwrap_or_else(|| now_ms().to_string());
        net::ping(addr, &ca, node, nonce).await?;
        return Ok(());
    }

    let raw = read_request(&args)?;
    let req: ScheduleRequest = serde_json::from_str(&raw)?;
    let result = schedule(&req.jobs, &req.offers, req.now_ms);
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
