//! Local HTTP service so the browser app can ask for a fork simulation before signing.
//!   HELIUS_API_KEY=... cargo run --bin ptxsim_serve [port=8787]
//! POST /simulate?cluster=devnet  body = fork input JSON (see src/fork.rs). Listens on 127.0.0.1 ONLY.
//! The Helius key stays in this process; decrypt seeds sent by the page never leave localhost.
use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let port = std::env::args().nth(1).unwrap_or("8787".into());
    let key = std::env::var("HELIUS_API_KEY").expect("HELIUS_API_KEY");
    let l = TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind");
    eprintln!("ptxsim_serve on http://127.0.0.1:{port}  (POST /simulate?cluster=devnet)");
    for s in l.incoming().flatten() {
        let mut s = s;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let (head, body_start) = loop {
            let n = s.read(&mut tmp).unwrap_or(0);
            if n == 0 { break (String::new(), 0); }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break (String::from_utf8_lossy(&buf[..p]).to_string(), p + 4); }
            if buf.len() > 1 << 20 { break (String::new(), 0); }
        };
        if head.is_empty() { continue; }
        let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
        while buf.len() - body_start < len && buf.len() < 1 << 22 {
            let n = s.read(&mut tmp).unwrap_or(0);
            if n == 0 { break; }
            buf.extend_from_slice(&tmp[..n]);
        }
        let first = head.lines().next().unwrap_or("");
        let (status, body) = if first.starts_with("OPTIONS") { ("204 No Content", String::new()) }
        else if first.starts_with("GET /health") { ("200 OK", serde_json::json!({"ok": true, "service": "ptxsim_serve"}).to_string()) }
        else if first.starts_with("POST /simulate") {
            let cluster = if first.contains("cluster=mainnet") { "mainnet" } else { "devnet" };
            match serde_json::from_slice::<serde_json::Value>(&buf[body_start..]) {
                Ok(v) => match private_tx_sim::fork::run(&v, cluster, &key) {
                    Ok(r) => ("200 OK", r.to_string()),
                    Err(e) => ("400 Bad Request", serde_json::json!({"error": e}).to_string()),
                },
                Err(e) => ("400 Bad Request", serde_json::json!({"error": e.to_string()}).to_string()),
            }
        } else { ("404 Not Found", "{}".into()) };
        // CORS: local dev origins only (localhost / 127.0.0.1, any port: vite moves to 5174 when 5173 is busy)
        let origin = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("origin:").map(|v| v.trim().to_string())).unwrap_or_default();
        let allow = if origin.starts_with("http://localhost:") || origin.starts_with("http://127.0.0.1:") { origin } else { "http://localhost:5173".to_string() };
        let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: {allow}\r\nVary: Origin\r\nAccess-Control-Allow-Headers: content-type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = s.write_all(resp.as_bytes());
    }
}
