use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sentinel::config::{Config, TriageConfig};
use sentinel::enricher::Enricher;
use sentinel::event::{Alert, EnrichedEvent};
use sentinel::k8s::container_id_from_cgroup;
use sentinel::loader::{ensure_btf_available, raise_memlock_limit, ProbeLoader};
use sentinel::metrics::SentinelMetrics;
use sentinel::pipeline::{parse_ring_event, Pipeline, TriageDispatcher};
use sentinel::rules::RuleEngine;
use sentinel::sinks::{EventSink, MultiSink, NdjsonSink};
use sentinel::suppress::AlertSuppressor;
use sentinel::triage::ClaudeTriage;
use sentinel_common::{EventKind, SentinelEvent, AF_INET6, MAX_COMM_LEN, MAX_PATH_LEN};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn loads_examples_custom_rule_lab() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("examples/rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("examples/sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load example rules");
    assert!(
        engine.len() >= 2,
        "expected demo rule + sigma import, got {}",
        engine.len()
    );

    // Verify custom-rule.sh trigger shape (`/tmp/sentinel-echo-lab.XXXXXX/echo`) fires DEMO-TMP-ECHO-001
    let mut enricher = Enricher::new("lab");
    let mut path = [0u8; MAX_PATH_LEN];
    let p = b"/tmp/sentinel-echo-lab.abc123/echo";
    path[..p.len()].copy_from_slice(p);
    let ev = enricher.enrich(SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 10,
        path,
        path_len: p.len() as u8,
        ..SentinelEvent::zeroed()
    });
    let alerts = engine.evaluate(&ev);
    assert!(alerts.iter().any(|a| a.rule_id == "DEMO-TMP-ECHO-001"));
}

#[test]
fn loads_native_and_sigma_rules() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load rules");
    assert!(engine.len() >= 7, "expected native + sigma rules");
}

#[test]
fn validates_all_bundled_and_example_configs() {
    let root = workspace_root();
    let configs = [
        "config/sentinel.yaml",
        "config/sentinel-grpc.yaml",
        "examples/config/alerts-only.yaml",
        "examples/config/custom-rule-lab.yaml",
        "examples/config/fim-lab.yaml",
        "examples/config/k8s-node.yaml",
        "examples/config/triage.yaml",
    ];
    for rel in configs {
        let mut cfg = Config::load(&root.join(rel)).unwrap_or_else(|e| panic!("load {rel}: {e:#}"));
        // Resolve relative rules_dir against workspace root for validation
        cfg.rules_dir = root.join(&cfg.rules_dir).to_string_lossy().into_owned();
        if let Some(ref s) = cfg.sigma_dir {
            cfg.sigma_dir = Some(root.join(s).to_string_lossy().into_owned());
        }
        cfg.validate()
            .unwrap_or_else(|e| panic!("validate {rel}: {e:#}"));
    }
}

#[test]
fn end_to_end_rule_match_without_ebpf() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load rules");
    let mut enricher = Enricher::new("integration-test");

    let mut parent_comm = [0u8; MAX_COMM_LEN];
    parent_comm[..2].copy_from_slice(b"nc");
    enricher.enrich(SentinelEvent {
        kind: EventKind::ProcessFork as u32,
        pid: 4242,
        ppid: 4241,
        uid: 1000,
        gid: 1000,
        timestamp_ns: 0,
        comm: parent_comm,
        ..SentinelEvent::zeroed()
    });

    // Parent nc (4241) recorded via fork; exec carries stale comm but correct path.
    let mut comm = [0u8; MAX_COMM_LEN];
    comm[..2].copy_from_slice(b"nc");
    let mut path = [0u8; MAX_PATH_LEN];
    path[..9].copy_from_slice(b"/bin/bash");
    let raw = SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 4242,
        ppid: 4241,
        uid: 1000,
        gid: 1000,
        timestamp_ns: 1,
        comm,
        path_len: 9,
        path,
        ..SentinelEvent::zeroed()
    };
    let event = enricher.enrich(raw);

    let alerts = engine.evaluate(&event);
    assert!(
        alerts
            .iter()
            .any(|a| a.rule_id.contains("T1059") || a.rule_id.contains("sigma")),
        "expected reverse-shell style alert, got: {:?}",
        alerts.iter().map(|a| &a.rule_id).collect::<Vec<_>>()
    );
}

#[test]
fn bundled_rules_negative_and_evasion_regression_suite() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load rules");
    let mut enricher = Enricher::new("regression");

    // 1. `runc` spawning `bash` MUST NOT trigger Sigma netcat rule (`endswith: '/nc'`)
    let mut runc_comm = [0u8; MAX_COMM_LEN];
    runc_comm[..4].copy_from_slice(b"runc");
    enricher.enrich(SentinelEvent {
        kind: EventKind::ProcessFork as u32,
        pid: 8001,
        ppid: 8000,
        comm: runc_comm,
        ..SentinelEvent::zeroed()
    });
    let mut bash_path = [0u8; MAX_PATH_LEN];
    bash_path[..9].copy_from_slice(b"/bin/bash");
    let runc_exec = enricher.enrich(SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 8001,
        ppid: 8000,
        comm: runc_comm,
        path: bash_path,
        path_len: 9,
        ..SentinelEvent::zeroed()
    });
    let runc_alerts = engine.evaluate(&runc_exec);
    assert!(
        runc_alerts.is_empty(),
        "runc -> bash must not false-positive: {:?}",
        runc_alerts.iter().map(|a| &a.rule_id).collect::<Vec<_>>()
    );

    // 2. Newline in `/tmp/evil\npayload` MUST still trigger T1574.006-001
    let mut nl_path = [0u8; MAX_PATH_LEN];
    let nl = b"/tmp/evil\npayload";
    nl_path[..nl.len()].copy_from_slice(nl);
    let nl_exec = enricher.enrich(SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 8002,
        ppid: 1,
        path: nl_path,
        path_len: nl.len() as u8,
        ..SentinelEvent::zeroed()
    });
    assert!(engine
        .evaluate(&nl_exec)
        .iter()
        .any(|a| a.rule_id == "T1574.006-001"));

    // 3. Benign `python3` reading checkpoints MUST NOT trigger CUSTOM-ML-EXFIL-001
    let mut py_comm = [0u8; MAX_COMM_LEN];
    py_comm[..7].copy_from_slice(b"python3");
    let mut ckpt_path = [0u8; MAX_PATH_LEN];
    let ckpt = b"/mnt/nvme/checkpoints/step-1000.pt";
    ckpt_path[..ckpt.len()].copy_from_slice(ckpt);
    let py_open = enricher.enrich(SentinelEvent {
        kind: EventKind::Open as u32,
        pid: 8003,
        comm: py_comm,
        path: ckpt_path,
        path_len: ckpt.len() as u8,
        ..SentinelEvent::zeroed()
    });
    assert!(engine.evaluate(&py_open).is_empty());
}

#[test]
fn bundled_ipv6_rule_matches_external_and_excludes_loopback() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        ..Config::default()
    };
    let engine = RuleEngine::load_from_config(&config).expect("load rules");
    let mut enricher = Enricher::new("integration-test");

    // External IPv6 (2001:db8::1) -> fires NET-IPv6-001
    let ext = SentinelEvent {
        kind: EventKind::Connect as u32,
        pid: 1,
        ppid: 0,
        timestamp_ns: 1,
        addr_family: AF_INET6,
        dst_port: 443,
        dst_addr_v6: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ..SentinelEvent::zeroed()
    };
    let ext_ev = enricher.enrich(ext);
    let alerts = engine.evaluate(&ext_ev);
    assert!(
        alerts.iter().any(|a| a.rule_id == "NET-IPv6-001"),
        "expected NET-IPv6-001, got {:?}",
        alerts.iter().map(|a| &a.rule_id).collect::<Vec<_>>()
    );

    // Loopback IPv6 (::1) -> excluded to reduce dual-stack noise
    let lo = SentinelEvent {
        kind: EventKind::Connect as u32,
        pid: 1,
        ppid: 0,
        timestamp_ns: 2,
        addr_family: AF_INET6,
        dst_port: 443,
        dst_addr_v6: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ..SentinelEvent::zeroed()
    };
    let lo_ev = enricher.enrich(lo);
    assert!(engine.evaluate(&lo_ev).is_empty());
}

#[test]
fn cgroup_fixture_parses_in_container_context() {
    let fixture = "0::/kubepods.slice/cri-containerd-deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef.scope\n";
    let id = container_id_from_cgroup(fixture).expect("parse");
    assert_eq!(id.len(), 64);
}

struct RecordingSink {
    events: Arc<Mutex<Vec<EnrichedEvent>>>,
    alerts: Arc<Mutex<Vec<Alert>>>,
}

#[async_trait]
impl EventSink for RecordingSink {
    async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }

    async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        self.alerts.lock().unwrap().push(alert.clone());
        Ok(())
    }
}

struct FailingSink;

#[async_trait]
impl EventSink for FailingSink {
    async fn emit_event(&self, _event: &EnrichedEvent) -> anyhow::Result<()> {
        anyhow::bail!("simulated sink outage")
    }

    async fn emit_alert(&self, _alert: &Alert) -> anyhow::Result<()> {
        anyhow::bail!("simulated sink outage")
    }
}

#[tokio::test]
async fn pipeline_fast_path_matches_full_enrichment_alerts() {
    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: Some(root.join("sigma").to_string_lossy().into_owned()),
        ..Config::default()
    };
    let rules = Arc::new(RuleEngine::load_from_config(&config).expect("load rules"));

    let mut parent_comm = [0u8; MAX_COMM_LEN];
    parent_comm[..2].copy_from_slice(b"nc");
    let mut bash_path = [0u8; MAX_PATH_LEN];
    bash_path[..9].copy_from_slice(b"/bin/bash");
    let mut shadow_path = [0u8; MAX_PATH_LEN];
    shadow_path[..11].copy_from_slice(b"/etc/shadow");
    let mut tmp_path = [0u8; MAX_PATH_LEN];
    tmp_path[..12].copy_from_slice(b"/tmp/payload");
    let mut curl_comm = [0u8; MAX_COMM_LEN];
    curl_comm[..4].copy_from_slice(b"curl");
    let mut model_path = [0u8; MAX_PATH_LEN];
    model_path[..27].copy_from_slice(b"/data/checkpoints/model.bin");

    let events = vec![
        SentinelEvent {
            kind: EventKind::ProcessFork as u32,
            pid: 5000,
            ppid: 4999,
            comm: parent_comm,
            timestamp_ns: 100,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 5000,
            ppid: 4999,
            comm: parent_comm,
            path: bash_path,
            path_len: 9,
            timestamp_ns: 200,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 5001,
            ppid: 1,
            path: tmp_path,
            path_len: 12,
            timestamp_ns: 300,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::Open as u32,
            pid: 5002,
            ppid: 1,
            path: shadow_path,
            path_len: 11,
            timestamp_ns: 400,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::Open as u32,
            pid: 5003,
            ppid: 1,
            comm: curl_comm,
            path: model_path,
            path_len: 27,
            timestamp_ns: 500,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::Connect as u32,
            pid: 5004,
            ppid: 1,
            addr_family: AF_INET6,
            dst_port: 443,
            dst_addr_v6: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            timestamp_ns: 600,
            ..SentinelEvent::zeroed()
        },
        SentinelEvent {
            kind: EventKind::FileIntegrity as u32,
            pid: 5005,
            ppid: 1,
            path: shadow_path,
            path_len: 11,
            timestamp_ns: 700,
            ..SentinelEvent::zeroed()
        },
    ];

    let mut collected: Vec<Vec<String>> = Vec::new();
    for emit_events in [false, true] {
        let ev_buf = Arc::new(Mutex::new(Vec::new()));
        let al_buf = Arc::new(Mutex::new(Vec::new()));
        let sinks = Arc::new(MultiSink::new(vec![Box::new(RecordingSink {
            events: Arc::clone(&ev_buf),
            alerts: Arc::clone(&al_buf),
        })]));
        let suppressor = Arc::new(AlertSuppressor::new(&config.suppression));
        let metrics = Arc::new(SentinelMetrics::new().unwrap());
        let mut pipeline = Pipeline::new(
            Enricher::new("test-host"),
            Arc::clone(&rules),
            sinks,
            suppressor,
            metrics,
            None,
            emit_events,
        );
        pipeline.process_batch(&events).await;
        if emit_events {
            assert_eq!(ev_buf.lock().unwrap().len(), events.len());
        } else {
            assert!(ev_buf.lock().unwrap().is_empty());
        }
        let mut ids: Vec<String> = al_buf
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.rule_id.clone())
            .collect();
        ids.sort();
        collected.push(ids);
    }

    assert_eq!(
        collected[0], collected[1],
        "fast path vs full path mismatch"
    );
    assert!(collected[0].len() >= 6, "got alerts: {:?}", collected[0]);
}

#[tokio::test]
async fn multisink_isolates_failing_sink_from_healthy_sinks() {
    let ev_buf = Arc::new(Mutex::new(Vec::new()));
    let al_buf = Arc::new(Mutex::new(Vec::new()));
    let multi = MultiSink::new(vec![
        Box::new(FailingSink),
        Box::new(RecordingSink {
            events: Arc::clone(&ev_buf),
            alerts: Arc::clone(&al_buf),
        }),
    ]);

    let mut enricher = Enricher::new("test-host");
    let event = enricher.enrich(SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 10,
        ..SentinelEvent::zeroed()
    });
    let alert = Alert {
        rule_id: "R1".into(),
        title: "test".into(),
        severity: "high".into(),
        description: String::new(),
        tags: vec![],
        mitre: None,
        event: event.clone(),
        triage: None,
        timestamp_ns: 1,
    };

    assert!(multi.emit_event(&event).await.is_err());
    assert!(multi.emit_alert(&alert).await.is_err());
    assert_eq!(ev_buf.lock().unwrap().len(), 1);
    assert_eq!(al_buf.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ndjson_sink_writes_valid_envelopes() {
    let path =
        std::env::temp_dir().join(format!("sentinel-int-test-{}.ndjson", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let sink = NdjsonSink::new(path.to_str().unwrap()).expect("ndjson sink");
    let mut enricher = Enricher::new("test-host");
    let event = enricher.enrich(SentinelEvent {
        kind: EventKind::Exec as u32,
        pid: 77,
        ..SentinelEvent::zeroed()
    });
    let alert = Alert {
        rule_id: "TEST-001".into(),
        title: "test".into(),
        severity: "high".into(),
        description: String::new(),
        tags: vec![],
        mitre: None,
        event: event.clone(),
        triage: None,
        timestamp_ns: 1,
    };
    sink.emit_event(&event).await.unwrap();
    sink.emit_alert(&alert).await.unwrap();
    sink.flush().await.unwrap();

    let raw = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 2);
    let v0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let v1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(v0["record_type"], "event");
    assert_eq!(v0["data"]["pid"], 77);
    assert_eq!(v1["record_type"], "alert");
    assert_eq!(v1["data"]["rule_id"], "TEST-001");
}

#[tokio::test]
async fn pipeline_end_to_end_triage_attaches_outcome_to_emitted_alert() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let _ = stream.read(&mut buf).await;
        let body = r#"{"content":[{"text":"{\"severity\":\"critical\",\"summary\":\"verified staging exec\",\"reasoning\":\"binary executed from /tmp\",\"mitre\":[\"T1574.006\"],\"remediation\":[\"terminate pid\"],\"false_positive_likelihood\":0.05}"}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
    });

    let root = workspace_root();
    let config = Config {
        rules_dir: root.join("rules").to_string_lossy().into_owned(),
        sigma_dir: None,
        ..Config::default()
    };
    let rules = Arc::new(RuleEngine::load_from_config(&config).expect("load rules"));
    let ev_buf = Arc::new(Mutex::new(Vec::new()));
    let al_buf = Arc::new(Mutex::new(Vec::new()));
    let sinks = Arc::new(MultiSink::new(vec![Box::new(RecordingSink {
        events: Arc::clone(&ev_buf),
        alerts: Arc::clone(&al_buf),
    })]));
    let suppressor = Arc::new(AlertSuppressor::new(&config.suppression));
    let metrics = Arc::new(SentinelMetrics::new().unwrap());
    let triager = Arc::new(ClaudeTriage::with_api_key(
        TriageConfig {
            enabled: true,
            api_url: format!("http://{addr}/v1/messages"),
            ..TriageConfig::default()
        },
        Some("test-key".into()),
    ));
    let dispatcher = TriageDispatcher::spawn(triager, Arc::clone(&sinks), Arc::clone(&metrics));

    let mut pipeline = Pipeline::new(
        Enricher::new("triage-e2e"),
        rules,
        sinks,
        suppressor,
        Arc::clone(&metrics),
        Some(dispatcher),
        false,
    );

    let mut tmp_path = [0u8; MAX_PATH_LEN];
    let p = b"/tmp/triage-test-bin";
    tmp_path[..p.len()].copy_from_slice(p);
    pipeline
        .process_event(&SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 9123,
            ppid: 1,
            path: tmp_path,
            path_len: p.len() as u8,
            timestamp_ns: 42,
            ..SentinelEvent::zeroed()
        })
        .await;

    // Wait for the triage HTTP request to complete before initiating graceful shutdown.
    tokio::time::timeout(std::time::Duration::from_secs(5), mock_server)
        .await
        .expect("mock triage server timed out")
        .unwrap();
    pipeline.shutdown().await.unwrap();

    let alerts = al_buf.lock().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "T1574.006-001");
    let triage = alerts[0].triage.as_ref().expect("triage attached");
    assert_eq!(triage.summary, "verified staging exec");
    assert_eq!(triage.mitre, vec!["T1574.006"]);
}

#[tokio::test]
async fn testcontainers_privileged_smoke() {
    use testcontainers::runners::AsyncRunner;
    use testcontainers::{GenericImage, ImageExt};

    if std::env::var("DOCKER_HOST").is_err()
        && !std::path::Path::new("/var/run/docker.sock").exists()
    {
        eprintln!("skipping testcontainers smoke: docker unavailable");
        return;
    }

    let image = GenericImage::new("alpine", "3.20").with_privileged(true);
    let container = image.start().await.expect("start privileged container");
    assert!(!container.id().is_empty());
}

#[test]
#[ignore = "requires root, BTF, and CAP_BPF"]
fn ebpf_probe_loader_attaches() {
    if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!("skipping ebpf_probe_loader_attaches: kernel BTF unavailable");
        return;
    }
    raise_memlock_limit();
    ensure_btf_available().expect("BTF");

    // Exercise the exact race-free production startup sequence:
    // load_unattached -> populate_monitored_paths -> configure_filter -> seed_process_tree -> attach_all
    let fim_dir = format!("/tmp/sentinel-ebpf-it-{}", std::process::id());
    let _ = std::fs::create_dir_all(&fim_dir);

    let run_result: anyhow::Result<()> = (|| {
        let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
            .try_init();

        let mut loader = ProbeLoader::load_unattached()?;
        let loaded = loader.populate_monitored_paths(std::slice::from_ref(&fim_dir))?;
        assert_eq!(loaded, 1);
        loader.configure_filter(loaded, true, true, false)?;
        loader.seed_process_tree()?;
        loader.attach_all()?;

        let mut ring = loader.ring_buf()?;
        let stats = loader.stats_reader()?;

        let online_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let test_cpus: Vec<usize> = if online_cpus >= 2 {
            vec![0, 1]
        } else {
            vec![0]
        };

        // Spawn a shell pinned to CPU 0 and (on multi-core hosts) CPU 1 to verify that every
        // online core captures Exec, LPM-trie FileIntegrity, and ProcessFork with valid PPID.
        let mut child_pids = Vec::new();
        for &cpu in &test_cpus {
            let target_file = format!("{fim_dir}/probe-cpu{cpu}.txt");
            let script = format!("echo sentinel > '{target_file}' && /bin/true");
            let mut child = std::process::Command::new("taskset")
                .args(["-c", &cpu.to_string(), "/bin/sh", "-c", &script])
                .spawn()?;
            child_pids.push((cpu, child.id()));
            let status = child.wait()?;
            assert!(status.success(), "child on cpu {cpu} exited with {status}");
        }

        let mut saw_exec_cpu = vec![false; test_cpus.len()];
        let mut saw_fim_cpu = vec![false; test_cpus.len()];
        let mut saw_fork_with_ppid = false;
        let mut total_drained = 0usize;
        let mut by_kind = [0usize; 8];
        let mut recent_events: Vec<String> = Vec::new();

        let all_satisfied = |execs: &[bool], fims: &[bool], fork: bool| {
            execs.iter().all(|&b| b) && fims.iter().all(|&b| b) && fork
        };

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline
            && !all_satisfied(&saw_exec_cpu, &saw_fim_cpu, saw_fork_with_ppid)
        {
            let mut got_any = false;
            while let Some(item) = ring.next() {
                got_any = true;
                total_drained += 1;
                let ev = parse_ring_event(&item).expect("valid SentinelEvent size");
                if (ev.kind as usize) < by_kind.len() {
                    by_kind[ev.kind as usize] += 1;
                }
                let path_end = (ev.path_len as usize).min(MAX_PATH_LEN);
                let path_str = String::from_utf8_lossy(&ev.path[..path_end]);
                if recent_events.len() < 64 {
                    let comm_end = ev
                        .comm
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(ev.comm.len());
                    let comm_str = String::from_utf8_lossy(&ev.comm[..comm_end]);
                    recent_events.push(format!(
                        "kind={} pid={} ppid={} flags=0x{:x} comm={:?} path={:?}",
                        ev.kind, ev.pid, ev.ppid, ev.flags, comm_str, path_str
                    ));
                }
                match EventKind::from_u32(ev.kind) {
                    Some(EventKind::Exec) => {
                        for (i, &(_, cpid)) in child_pids.iter().enumerate() {
                            if ev.pid == cpid || ev.ppid == cpid {
                                saw_exec_cpu[i] = true;
                            }
                        }
                    }
                    Some(EventKind::FileIntegrity) if path_str.starts_with(&fim_dir) => {
                        for (i, &(cpu, _)) in child_pids.iter().enumerate() {
                            if path_str.contains(&format!("probe-cpu{cpu}.txt")) {
                                saw_fim_cpu[i] = true;
                            }
                        }
                    }
                    Some(EventKind::ProcessFork)
                        if ev.ppid != 0 && child_pids.iter().any(|&(_, cpid)| ev.ppid == cpid) =>
                    {
                        saw_fork_with_ppid = true;
                    }
                    _ => {}
                }
            }
            if !got_any {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        let snap = stats.snapshot()?;
        if !all_satisfied(&saw_exec_cpu, &saw_fim_cpu, saw_fork_with_ppid) {
            eprintln!(
                "ebpf_it diagnostics: self_pid={} child_pids={:?} emitted={} dropped={} drained={} by_kind={:?} saw_exec_cpu={:?} saw_fim_cpu={:?} saw_fork_with_ppid={}",
                std::process::id(),
                child_pids,
                snap.events_emitted,
                snap.events_dropped,
                total_drained,
                by_kind,
                saw_exec_cpu,
                saw_fim_cpu,
                saw_fork_with_ppid,
            );
            for line in &recent_events {
                eprintln!("  ev: {line}");
            }
        }
        assert!(
            snap.events_emitted > 0,
            "expected kernel STATS events_emitted > 0"
        );
        assert!(
            saw_fork_with_ppid,
            "expected live ProcessFork event with non-zero parent PID from child shell"
        );
        for (i, &(cpu, _)) in child_pids.iter().enumerate() {
            assert!(
                saw_exec_cpu[i],
                "expected live Exec event on cpu {cpu} (saw_exec_cpu={saw_exec_cpu:?})"
            );
            assert!(
                saw_fim_cpu[i],
                "expected live FileIntegrity event on cpu {cpu} under {fim_dir} (saw_fim_cpu={saw_fim_cpu:?})"
            );
        }
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&fim_dir);

    if let Err(err) = run_result {
        let msg = format!("{err:#}");
        // On restricted CI runners, only skip permission/tracefs environment failures —
        // NEVER swallow BPF verifier, map-load, or event assertion failures!
        let is_env_restricted = msg.contains("Operation not permitted")
            || msg.contains("EPERM")
            || msg.contains("Permission denied")
            || msg.contains("tracefs");
        if std::env::var_os("CI").is_some() && is_env_restricted {
            eprintln!("skipping ebpf_probe_loader_attaches on restricted CI runner: {msg}");
            return;
        }
        panic!("load and attach eBPF programs: {msg}");
    }
}
