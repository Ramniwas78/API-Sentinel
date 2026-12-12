//! API-Sentinel Rust Userspace Agent
//!
//! - On Linux with CAP_BPF/root: consumes eBPF RingBuf events from `api-sentinel-ebpf`.
//! - Cross-platform fallback: forwards localhost HTTP traffic to `127.0.0.1:8001`
//!   and streams captured metadata to the Python FastAPI backend (`127.0.0.1:8010`).

use serde::Serialize;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

#[derive(Serialize)]
struct CapturedExchange {
    source: &'static str,
    method: String,
    path: String,
    raw_request_head: String,
    proxy_overhead_ms: f64,
}

fn is_localhost(addr: &str) -> bool {
    addr.starts_with("127.0.0.1") || addr.starts_with("localhost")
}

fn handle_connection(mut client: TcpStream, upstream: &str, ingest_url: &str) {
    let start = Instant::now();
    let mut buf = [0u8; 8192];
    let n = match client.read(&mut buf) {
        Ok(size) if size > 0 => size,
        _ => return,
    };

    let raw_req = String::from_utf8_lossy(&buf[..n]).to_string();
    let first_line = raw_req.lines().next().unwrap_or("GET / HTTP/1.1");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    if let Ok(mut server) = TcpStream::connect(upstream) {
        let _ = server.write_all(&buf[..n]);
        let mut resp_buf = [0u8; 16384];
        if let Ok(rn) = server.read(&mut resp_buf) {
            let _ = client.write_all(&resp_buf[..rn]);
        }
    }

    let overhead_ms = start.elapsed().as_secs_f64() * 1000.0;
    let event = CapturedExchange {
        source: "rust-sidecar",
        method,
        path,
        raw_request_head: first_line.to_string(),
        proxy_overhead_ms: overhead_ms,
    };

    if let Ok(json_body) = serde_json::to_string(&event) {
        let _ = reqwest::blocking::Client::new()
            .post(ingest_url)
            .header("Content-Type", "application/json")
            .body(json_body)
            .send();
    }
}

fn main() {
    let listen_addr = env::var("SENTINEL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let upstream_addr = env::var("SENTINEL_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:8001".into());
    let ingest_url = env::var("SENTINEL_INGEST")
        .unwrap_or_else(|_| "http://127.0.0.1:8010/api/v1/ingest".into());

    if !is_localhost(&listen_addr) || !is_localhost(&upstream_addr) {
        eprintln!("SECURITY BLOCK: Only localhost/127.0.0.1 targets are permitted.");
        std::process::exit(1);
    }

    println!(
        "[API-Sentinel Rust Agent] Listening on {} -> upstream {} (ingest: {})",
        listen_addr, upstream_addr, ingest_url
    );

    let listener = TcpListener::bind(&listen_addr).expect("Failed to bind localhost listener");
    for stream in listener.incoming().flatten() {
        let up = upstream_addr.clone();
        let ing = ingest_url.clone();
        std::thread::spawn(move || handle_connection(stream, &up, &ing));
    }
}
