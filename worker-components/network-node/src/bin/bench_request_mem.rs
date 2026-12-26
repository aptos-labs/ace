// Copyright (c) Aptos Labs
// SPDX-License-Identifier: Apache-2.0

//! Benchmark: steady-state heap memory per in-flight request.
//!
//! Models the hot path of `handle_request` for a PQ PRF request:
//!   open the request envelope → RPC verify (slow) → partial + response encryption → return
//!
//! For each concurrency level N, spawns N tasks that each hold simulated
//! request-parse allocations across a slow mock-RPC `.await`.  The main
//! thread samples the heap at the midpoint when all N tasks are blocked,
//! producing a table and a `max_concurrent` formula.
//!
//! Usage (release build for representative numbers):
//!   cargo run -p network-node --bin bench-request-mem --release

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vss_common::pke_xwing;

static CURRENT: AtomicUsize = AtomicUsize::new(0);

struct TrackingAlloc;

unsafe impl GlobalAlloc for TrackingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            CURRENT.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            if new_size > layout.size() {
                CURRENT.fetch_add(new_size - layout.size(), Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: TrackingAlloc = TrackingAlloc;

// Simulates a chain RPC endpoint that takes ~300 ms to respond.
const MOCK_DELAY_MS: u64 = 300;

async fn start_mock_server() -> SocketAddr {
    use axum::{routing::get, Router};
    let app = Router::new().route(
        "/verify",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(MOCK_DELAY_MS)).await;
            "ok"
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// Size of the response plaintext: the pilvi partial `01 02 i ‖ 3040 B`.
const PARTIAL_LEN: usize = 3 + 3040;

/// Mimics `handle_request` memory footprint:
///   - allocates typical-sized parse buffers that live across the RPC await
///   - calls the mock server (slow — this is where tasks pile up)
///   - encrypts a partial-sized response to the client's X-Wing key after the await returns
async fn simulate_request(client: &reqwest::Client, url: &str, response_key: &pke_xwing::EncryptionKey) {
    // Typical wire sizes of a PQ PRF request:
    //   request envelope (X-Wing)  ≈ 2.6 KiB  (1120 B KEM ciphertext + AEAD of the request)
    //   decrypted WorkerRequest    ≈ 1.5 KiB  (payload with a 1216 B X-Wing response key + proof)
    //   signed full message        ≈ 300 B
    let _ct_bytes: Vec<u8> = vec![1u8; 2_650];
    let _req_bytes: Vec<u8> = vec![2u8; 1_500];
    let _message_bytes: Vec<u8> = vec![3u8; 300];

    // Chain RPC verification — the slow step that keeps all these allocations live.
    let _ = client.get(url).send().await;

    // The partial is evaluated and encrypted to the client after verification returns.
    let partial = vec![4u8; PARTIAL_LEN];
    let _ = pke_xwing::encrypt(response_key, &partial, b"ACE-PQPRF-v1/response");
}

/// Spawns `n` simulated requests, sleeps to the midpoint of the mock delay
/// (when all tasks are blocked waiting for RPC), snapshots the heap, then
/// waits for all tasks to finish.  Returns the raw heap counter at midpoint.
async fn sample_at_concurrency(
    n: usize,
    url: &str,
    client: &reqwest::Client,
    response_key: &pke_xwing::EncryptionKey,
) -> usize {
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let c = client.clone();
            let u = url.to_string();
            let k = response_key.clone();
            tokio::spawn(async move { simulate_request(&c, &u, &k).await })
        })
        .collect();

    // All N tasks should be blocked inside the server's delay by this point.
    tokio::time::sleep(Duration::from_millis(MOCK_DELAY_MS / 2)).await;
    let snapshot = CURRENT.load(Ordering::Relaxed);

    for h in handles {
        let _ = h.await;
    }
    snapshot
}

#[tokio::main]
async fn main() {
    let addr = start_mock_server().await;
    let url = format!("http://{}/verify", addr);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let (response_key, _) = pke_xwing::keygen_from_seed(&[0x22; 32]);

    // Warm up: one full request to stabilise the tokio runtime, reqwest
    // connection pool, and any lazy-init allocations before recording baseline.
    simulate_request(&client, &url, &response_key).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let baseline = CURRENT.load(Ordering::Relaxed);
    println!(
        "baseline heap (after warm-up): {} B  ({:.1} KiB)",
        baseline,
        baseline as f64 / 1024.0,
    );
    println!();

    const LEVELS: &[usize] = &[1, 5, 10, 25, 50, 100];

    println!(
        "{:>8}  {:>16}  {:>12}  {:>13}",
        "n_conc", "heap_at_midpoint", "delta_bytes", "per_req_bytes",
    );
    println!("{}", "-".repeat(58));

    let mut per_req_at_100 = 0usize;

    for &n in LEVELS {
        let snapshot = sample_at_concurrency(n, &url, &client, &response_key).await;
        let delta = snapshot.saturating_sub(baseline);
        let per_req = delta / n.max(1);
        if n == *LEVELS.last().unwrap() {
            per_req_at_100 = per_req;
        }
        println!(
            "{:>8}  {:>16}  {:>12}  {:>13}",
            n, snapshot, delta, per_req,
        );
        // Let connections drain between levels to keep measurements independent.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let per_req_kib = per_req_at_100 as f64 / 1024.0;
    println!();
    println!("=== Recommendation ===");
    println!(
        "  per_request_heap  ≈  {} B  ({:.1} KiB)   [at n={}]",
        per_req_at_100,
        per_req_kib,
        LEVELS.last().unwrap(),
    );
    println!(
        "  max_concurrent = (memory_limit_bytes - {}) / {}",
        baseline, per_req_at_100,
    );
    println!();
    if per_req_at_100 > 0 {
        println!("  Examples:");
        for &mb in &[128usize, 256, 512, 1024, 2048] {
            let limit: usize = mb * 1024 * 1024;
            let max = limit.saturating_sub(baseline) / per_req_at_100;
            println!("    {:5} MiB  →  max_concurrent ≈ {}", mb, max);
        }
    }
}
