// main.rs —— tsg-guardd：守卫面 sidecar（R1 原型）。
//
// 传输：Unix domain socket + 按行 JSON（每行一个请求/响应）。
// 为什么不是 HTTP：一次判定是几十微秒级的热路径，HTTP 头与解析占大头；
// 行协议把协议开销压到几百纳秒。生命周期仍由 sidecarhub 管理（进程模型不变），
// 这里是"被代理调用的内核"，不是另一个控制平面。
//
// 协议：
//   {"op":"ping"}                         -> {"ok":true,"pong":true}
//   {"op":"waf","text":"...","strict":true} -> {"ok":true,"hit":"SQL 注入"} / {"hit":""}
//   {"op":"pii","text":"..."}              -> {"ok":true,"masked":"..."}
//   {"op":"stats"}                        -> {"ok":true,"calls":N,...}

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

mod rules;

#[derive(Deserialize)]
struct Req {
    op: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    strict: bool,
}

#[derive(Serialize)]
struct Resp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    hit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pong: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calls: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn main() {
    let sock = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("TSG_GUARD_SOCK").ok())
        .unwrap_or_else(|| "/tmp/tsg-guardd.sock".to_string());
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind UDS");
    let _ = std::fs::set_permissions(&sock, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    eprintln!("tsg-guardd listening on {sock}");
    let calls = Arc::new(AtomicU64::new(0));
    for conn in listener.incoming() {
        match conn {
            Ok(s) => {
                let c = calls.clone();
                thread::spawn(move || serve(s, c));
            }
            Err(_) => continue,
        }
    }
}

fn serve(stream: UnixStream, calls: Arc<AtomicU64>) {
    let reader = match stream.try_clone() {
        Ok(r) => BufReader::new(r),
        Err(_) => return,
    };
    let mut w = stream;
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle(&line, &calls);
        let out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".into());
        if w.write_all(out.as_bytes()).is_err() || w.write_all(b"\n").is_err() {
            break;
        }
    }
}

fn handle(line: &str, calls: &AtomicU64) -> Resp {
    let req: Req = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return Resp { ok: false, hit: None, masked: None, pong: None, calls: None, error: Some(format!("bad json: {e}")) }
        }
    };
    calls.fetch_add(1, Ordering::Relaxed);
    match req.op.as_str() {
        "ping" => Resp { ok: true, hit: None, masked: None, pong: Some(true), calls: None, error: None },
        "waf" => {
            let hit = rules::waf_scan(&req.text, req.strict);
            Resp { ok: true, hit: hit.map(|s| s.to_string()).or(Some(String::new())), masked: None, pong: None, calls: None, error: None }
        }
        "pii" => Resp { ok: true, hit: None, masked: Some(rules::pii_mask(&req.text)), pong: None, calls: None, error: None },
        "stats" => Resp { ok: true, hit: None, masked: None, pong: None, calls: Some(calls.load(Ordering::Relaxed)), error: None },
        other => Resp { ok: false, hit: None, masked: None, pong: None, calls: None, error: Some(format!("unknown op: {other}")) },
    }
}
