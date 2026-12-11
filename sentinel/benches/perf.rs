use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use sentinel::config::{Config, RateLimitConfig, SuppressionConfig};
use sentinel::enricher::Enricher;
use sentinel::k8s::container_id_from_cgroup;
use sentinel::metrics::SentinelMetrics;
use sentinel::pipeline::{parse_ring_event, Pipeline};
use sentinel::rules::RuleEngine;
use sentinel::sinks::{EventSink, MultiSink, NdjsonSink};
use sentinel::suppress::AlertSuppressor;
use sentinel_common::{EventKind, SentinelEvent, AF_INET, AF_INET6, MAX_COMM_LEN, MAX_PATH_LEN};

fn make_comm(s: &str) -> [u8; MAX_COMM_LEN] {
    let mut buf = [0u8; MAX_COMM_LEN];
    let bytes = s.as_bytes();
    let len = bytes.len().min(MAX_COMM_LEN - 1);
    buf[..len].copy_from_slice(&bytes[..len]);
    buf
}

fn make_path(s: &str) -> [u8; MAX_PATH_LEN] {
    let mut buf = [0u8; MAX_PATH_LEN];
    let bytes = s.as_bytes();
    let len = bytes.len().min(MAX_PATH_LEN - 1);
    buf[..len].copy_from_slice(&bytes[..len]);
    buf
}

struct EventSpec<'a> {
    kind: EventKind,
    pid: u32,
    ppid: u32,
    comm: &'a str,
    path: &'a str,
    addr_family: u8,
    dst_addr: u32,
    dst_port: u16,
    dst_addr_v6: [u8; 16],
    timestamp_ns: u64,
}

fn make_raw_event(spec: EventSpec<'_>) -> SentinelEvent {
    let path_len = spec.path.len().min(MAX_PATH_LEN - 1) as u8;
    SentinelEvent {
        timestamp_ns: spec.timestamp_ns,
        kind: spec.kind as u32,
        pid: spec.pid,
        ppid: spec.ppid,
        uid: 1000,
        gid: 1000,
        flags: 0,
        dst_addr: spec.dst_addr,
        dst_port: spec.dst_port,
        addr_family: spec.addr_family,
        path_len,
        dst_addr_v6: spec.dst_addr_v6,
        comm: make_comm(spec.comm),
        path: make_path(spec.path),
    }
}

fn build_workload(n: usize) -> Vec<SentinelEvent> {
    let mut events = Vec::with_capacity(n);
    // Realistic ML training node workload:
    // 70% benign openat, 10% benign connect (IPv4), 8% benign exec, 5% fork,
    // 2% IPv6 connect, 2% credential open, 2% ML exfil open, 1% reverse shell exec
    for i in 0..n {
        let timestamp_ns = 1_000_000_000 + (i as u64) * 1_000;
        let pid = 10_000 + (i % 500) as u32;
        let ppid = 1000 + (i % 20) as u32;
        let ev = match i % 100 {
            0..=69 => make_raw_event(EventSpec {
                kind: EventKind::Open,
                pid,
                ppid,
                comm: "python3",
                path: "/data/imagenet/train/shard_0042.tar",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            70..=79 => make_raw_event(EventSpec {
                kind: EventKind::Connect,
                pid,
                ppid,
                comm: "python3",
                path: "",
                addr_family: AF_INET,
                dst_addr: u32::from_ne_bytes([10, 0, 1, 42]),
                dst_port: 29500,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            80..=87 => make_raw_event(EventSpec {
                kind: EventKind::Exec,
                pid,
                ppid,
                comm: "bash",
                path: "/usr/bin/python3",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            88..=92 => make_raw_event(EventSpec {
                kind: EventKind::ProcessFork,
                pid,
                ppid,
                comm: "python3",
                path: "",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            93..=94 => make_raw_event(EventSpec {
                kind: EventKind::Connect,
                pid,
                ppid,
                comm: "curl",
                path: "",
                addr_family: AF_INET6,
                dst_addr: 0,
                dst_port: 443,
                dst_addr_v6: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                timestamp_ns,
            }),
            95..=96 => make_raw_event(EventSpec {
                kind: EventKind::Open,
                pid,
                ppid,
                comm: "cat",
                path: "/etc/shadow",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            97..=98 => make_raw_event(EventSpec {
                kind: EventKind::Open,
                pid,
                ppid,
                comm: "curl",
                path: "/mnt/nvme/checkpoints/llama-70b/model.safetensors",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
            _ => make_raw_event(EventSpec {
                kind: EventKind::Exec,
                pid,
                ppid: 4241,
                comm: "nc",
                path: "/tmp/payload",
                addr_family: 0,
                dst_addr: 0,
                dst_port: 0,
                dst_addr_v6: [0; 16],
                timestamp_ns,
            }),
        };
        events.push(ev);
    }
    events
}

fn report(name: &str, iters: usize, elapsed: std::time::Duration) {
    let secs = elapsed.as_secs_f64();
    let ns_per_op = (elapsed.as_nanos() as f64) / (iters as f64);
    let ops_per_sec = (iters as f64) / secs;
    println!(
        "{name:<28} {:>10.1} ns/op  |  {:>12.0} ops/s  ({iters} ops in {:.3}s)",
        ns_per_op, ops_per_sec, secs
    );
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load rules");
    let workload = build_workload(100_000);

    // 1. parse_ring_event
    let raw_bytes: Vec<[u8; core::mem::size_of::<SentinelEvent>()]> = workload
        .iter()
        .take(1024)
        .map(|ev| unsafe { core::mem::transmute_copy(ev) })
        .collect();
    let t0 = Instant::now();
    let mut checksum = 0u64;
    for i in 0..1_000_000 {
        let parsed = parse_ring_event(&raw_bytes[i & 1023]).unwrap();
        checksum = checksum.wrapping_add(parsed.pid as u64);
    }
    report("parse_ring_event", 1_000_000, t0.elapsed());
    std::hint::black_box(checksum);

    // 2. Enricher::enrich (mixed workload)
    let mut enricher = Enricher::new("bench-host");
    let t0 = Instant::now();
    let mut enriched = Vec::with_capacity(workload.len());
    for &ev in &workload {
        enriched.push(enricher.enrich(ev));
    }
    report("enrich_mixed", workload.len(), t0.elapsed());

    // 3. RuleEngine::evaluate (mixed workload)
    let t0 = Instant::now();
    let mut total_alerts = 0usize;
    for ev in &enriched {
        total_alerts += engine.evaluate(ev).len();
    }
    report("rule_eval_mixed", enriched.len(), t0.elapsed());
    std::hint::black_box(total_alerts);

    // 4. container_id_from_cgroup
    let cgroups = [
        "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice/cri-containerd-a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456.scope\n",
        "12:memory:/crio-a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456\n",
        "0::/user.slice/user-1000.slice/session-2.scope\n",
    ];
    let t0 = Instant::now();
    let mut found = 0usize;
    for i in 0..200_000 {
        if container_id_from_cgroup(cgroups[i % 3]).is_some() {
            found += 1;
        }
    }
    report("cgroup_parse", 200_000, t0.elapsed());
    std::hint::black_box(found);

    // 5. AlertSuppressor::allow
    let suppressor = AlertSuppressor::new(&SuppressionConfig {
        default: RateLimitConfig {
            max_alerts: 10,
            window_secs: 60,
        },
        rules: std::collections::HashMap::new(),
    });
    let t0 = Instant::now();
    let mut allowed = 0usize;
    for i in 0..200_000 {
        if suppressor.allow("T1574.006-001", (i % 1000) as u32, (i as u64) * 1_000_000) {
            allowed += 1;
        }
    }
    report("suppressor_allow", 200_000, t0.elapsed());
    std::hint::black_box(allowed);

    // 6. SentinelMetrics::inc_event
    let metrics = SentinelMetrics::new().unwrap();
    metrics.bind_host("bench-host");
    let kinds = ["open", "connect", "exec", "processfork", "fileintegrity"];
    let t0 = Instant::now();
    for i in 0..500_000 {
        metrics.inc_event(kinds[i % 5], "bench-host");
    }
    report("metrics_inc_event", 500_000, t0.elapsed());

    // 7. NdjsonSink::emit_event (20,000 events)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ndjson_path =
        std::env::temp_dir().join(format!("sentinel-bench-{}.ndjson", std::process::id()));
    let _ = std::fs::remove_file(&ndjson_path);
    let sink = NdjsonSink::new(ndjson_path.to_str().unwrap()).unwrap();
    let t0 = Instant::now();
    rt.block_on(async {
        for ev in enriched.iter().take(20_000) {
            sink.emit_event(ev).await.unwrap();
        }
        sink.flush().await.unwrap();
    });
    report("ndjson_emit_event", 20_000, t0.elapsed());
    let _ = std::fs::remove_file(&ndjson_path);

    // 8. End-to-end alerts-only loop (compat harness)
    let mut enricher2 = Enricher::new("bench-host");
    let suppressor2 = AlertSuppressor::new(&config.suppression);
    let metrics2 = SentinelMetrics::new().unwrap();
    metrics2.bind_host("bench-host");
    let t0 = Instant::now();
    let mut fired = 0usize;
    for &raw in &workload {
        let ev = enricher2.enrich(raw);
        metrics2.inc_event(&ev.kind, &ev.host);
        let alerts = engine.evaluate(&ev);
        for alert in alerts {
            if engine.should_alert(&alert.rule_id)
                && suppressor2.allow(&alert.rule_id, alert.event.pid, alert.timestamp_ns)
            {
                metrics2.inc_alert(&alert.rule_id, &alert.severity, &alert.event.host);
                fired += 1;
            }
        }
    }
    report("e2e_alerts_only_compat", workload.len(), t0.elapsed());

    // 9. Production Pipeline zero-alloc fast path (--no-emit-events)
    let engine_arc = Arc::new(engine);
    let suppressor_arc = Arc::new(AlertSuppressor::new(&config.suppression));
    let metrics_arc = Arc::new(SentinelMetrics::new().unwrap());
    let sinks_arc = Arc::new(MultiSink::new(vec![]));
    let mut pipeline = Pipeline::new(
        Enricher::new("bench-host"),
        engine_arc,
        sinks_arc,
        suppressor_arc,
        metrics_arc,
        None,
        false,
    );
    let t0 = Instant::now();
    rt.block_on(async {
        pipeline.process_batch(&workload).await;
    });
    report("e2e_pipeline_fast_path", workload.len(), t0.elapsed());

    println!("(total_alerts={total_alerts}, fired_after_suppress={fired})");
}
