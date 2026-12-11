# ebpf-sentinel

**🛡️ eBPF-native Linux endpoint detection · 📜 detection-as-code · 🤖 Claude-powered alert triage**

[![CI](https://github.com/xonoxitron/ebpf-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/xonoxitron/ebpf-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.2.0-blue)
![Rust](https://img.shields.io/badge/rust-nightly%20+%20stable-orange)
![eBPF](https://img.shields.io/badge/eBPF-Linux%205.8%2B-green)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)

> Production-oriented **kernel-level Linux endpoint security** agent: Rust + Aya eBPF sensors, high-throughput telemetry pipelines, YAML/Sigma detection-as-code, and **Claude-assisted SOAR triage** — engineered for AI/ML infrastructure where security observability must not compete with GPU workloads.

---

## Why this project exists

**ebpf-sentinel** is a hands-on implementation of a modern **Linux node sensor** — the kind of system used on detection platforms that protect large fleets of training and inference hosts. It demonstrates:

- **eBPF kernel instrumentation** (classic tracepoints, 4 MiB ring buffer, `LpmTrie` FIM prefix matching, thread-safe process lineage maps) with minimal kernel and userspace overhead
- **Detection engineering** via version-controlled YAML and fail-closed Sigma rules mapped to **MITRE ATT&CK**
- **High-throughput telemetry pipelines** (10M+ events/s single-threaded alerts-only fast path; buffered NDJSON; batched gRPC/Protobuf with TLS)
- **AI-assisted detection & response** using the Anthropic Messages API with prompt-injection hardening and non-blocking async triage workers

---

## Architecture

```mermaid
flowchart TB
    subgraph kernel["Linux kernel · sentinel-ebpf"]
        direction TB
        TP["Classic Tracepoints<br/>execve · execveat · connect<br/>openat · openat2 · open · creat<br/>clone/clone3 (enter+exit) · fork · exec · exit"]
        MAPS["BPF Maps<br/>PROCESS_TREE (LRU 64K) · MONITORED_PATHS (LpmTrie)<br/>THREAD_CLONE_TIDS (LRU) · PATH_SCRATCH (PerCpu)<br/>FILTER_CONFIG · STATS (PerCpu)"]
        RB[("EVENTS RingBuf<br/>4 MiB · zero-copy reserve")]
        TP --> MAPS
        TP --> RB
    end

    subgraph types["sentinel-common"]
        EVT["SentinelEvent<br/>200B zero-padding #[repr(C)] Pod"]
    end

    subgraph daemon["sentinel daemon · Rust + Tokio"]
        direction TB
        LOAD["ProbeLoader<br/>BTF verify · map seeding · tracepoint attach"]
        CONS["Epoll AsyncFd consumer<br/>zero-sleep · 512-event batching · Dekker barrier"]
        ENR["Enricher<br/>32B inline lineage · division-free timestamps<br/>cached K8s CRI metadata"]
        RULES["RuleEngine<br/>kind-indexed · bitmask/SIMD strength-reduction<br/>64B L1 HotRule · YAML + Sigma"]
        SUP["AlertSuppressor<br/>specialized circular slab · stale-ts clamp · GC"]
        TRI["TriageDispatcher<br/>non-blocking Claude pool · graceful alert flush"]
        MET["Prometheus 127.0.0.1:9090<br/>/metrics · /healthz · /readyz · 8 metrics"]
        SINK["MultiSink<br/>buffered stdout/NDJSON · zero-copy batched gRPC"]

        LOAD --> CONS
        CONS --> ENR
        ENR -->|"when emit_events=true"| SINK
        ENR --> RULES
        RULES --> SUP
        SUP -->|"triage action"| TRI
        TRI --> SINK
        SUP -->|"alert action"| SINK
        ENR --> MET
        RULES --> MET
        SUP --> MET
    end

    subgraph config["Configuration & rules"]
        CFG["config/sentinel.yaml"]
        RULES_DIR["rules/ · sigma/"]
        CFG --> LOAD
        CFG --> ENR
        CFG --> SINK
        CFG --> MET
        RULES_DIR --> RULES
    end

    subgraph external["Downstream"]
        ANTH["Anthropic Messages API"]
        PLATFORM["SIEM / platform<br/>grpc-ingest · log aggregation"]
        TRI -.-> ANTH
        SINK --> PLATFORM
    end

    RB -->|"zero-copy events"| CONS
    EVT -.-> kernel
    EVT -.-> daemon
```

**Telemetry path** — kernel probes filter self-PID, non-IP connects, and optional read-only opens in-kernel; userspace consumes 512-event batches via epoll `AsyncFd`, updates 32B inline process lineage, and optionally exports enriched events to sinks.

**Detection path** — in alerts-only mode (`emit_events: false` / `--no-emit-events`), events are evaluated directly against a zero-allocation borrowed `RawEventView` using kind-indexed, strength-reduced matchers; `EnrichedEvent` is materialized only when an unsuppressed alert fires.

### Design principles for ML workloads

| Concern | Approach |
|--------|----------|
| **CPU overhead** | Classic tracepoints + in-kernel self-PID/non-IP/read-only-open filtering; O(log N) `LpmTrie` FIM; zero-copy `RingBuf::reserve`; epoll batching; 10M+ ops/s synchronous alerts-only fast path |
| **Memory** | Zero-padding 200B `#[repr(C)]` events; 64K kernel `LruHashMap` + `sched_process_exit` eviction; 32B inline `ProcessInfo`; circular slab suppressor; bounded caches throughout |
| **False positives on training nodes** | Claude triage prompt encodes ML context (PyTorch, checkpoints, GPU telemetry) with `<untrusted_alert_json>` delimiter escaping |
| **Fleet scale** | Stateless daemon; batched gRPC/TLS ingest for centralized pipelines; hardened NDJSON (`0o640`, `O_NOFOLLOW`, FIFO-safe) for log aggregation |
| **Maintainability** | Pure Rust userspace + Rust eBPF ([Aya](https://aya-rs.dev)); shared `sentinel-common` `Pod` types |

---

## Performance benchmarks

Measured on Linux x86_64 (`cargo bench -p sentinel --bench perf`, single-threaded release build) comparing initial `v0.1.0` against `v0.2.0`:

| Benchmark | `v0.1.0` Baseline | `v0.2.0` Release | Throughput (`v0.2.0`) | Speedup |
|-----------|------------------:|-----------------:|----------------------:|--------:|
| `parse_ring_event` | 1.3 ns/op | **1.3 ns/op** | **771M ops/s** | Zero-padding UB-free 200B |
| `enrich_mixed` | 972.7 ns/op | **689.8 ns/op** | **1.45M ops/s** | **1.41x** |
| `rule_eval_mixed` | 782.3 ns/op | **96.5 ns/op** | **10.36M ops/s** | **8.11x** |
| `cgroup_parse` | 1,061.7 ns/op | **45.8 ns/op** | **21.85M ops/s** | **23.18x** |
| `suppressor_allow` | 194.8 ns/op | **40.7 ns/op** | **24.55M ops/s** | **4.79x** |
| `metrics_inc_event` | 86.2 ns/op | **14.6 ns/op** | **68.64M ops/s** | **5.90x** |
| `ndjson_emit_event` | 9,557.7 ns/op | **862.0 ns/op** | **1.16M ops/s** | **11.09x** |
| `e2e_pipeline_fast_path` (alerts-only) | 1,509.4 ns/op | **99.8 ns/op** | **10.02M ops/s** | **15.12x** |

Kernel eBPF probe bytecode size (verified via `readelf` with zero `memcpy`/`memmove` subcalls):
- `sys_enter_openat`: **10,968 B → 3,568 B** (**3.07x smaller**, O(log N) `LpmTrie` + zero-copy fast path)
- `sys_enter_execve`: **6,168 B → 1,512 B** (**4.08x smaller**)

Reproduce locally: `make bench`

---

## Feature matrix

| Capability | Implementation |
|-----------|----------------|
| **eBPF / kernel sensors** | `sentinel-ebpf`: `execve`, `execveat`, `connect` (IPv4+IPv6), `openat`, `openat2`, `open`/`creat` (x86_64), `clone`/`clone3` enter+exit, `sched_process_{fork,exec,exit}` |
| **Rust systems programming** | Workspace crates, `no_std` eBPF, epoll async daemon, zero-UB `#[repr(C)]` IPC |
| **Detection-as-code** | YAML + fail-closed Sigma rules, regex strength-reduction (`ExactOneOf`, `PrefixOneOf`, `PathSegmentOneOf`), MITRE ATT&CK metadata |
| **SIEM / log aggregation** | Structured JSON alerts (`ALERT <json>` on stderr); hardened 64 KiB buffered NDJSON sink |
| **Internal platform / API design** | gRPC + Protobuf (`SentinelIngest`: `PublishEventBatch`, `PublishEvent`, `PublishAlert`, `StreamEvents`, `StreamAlerts`) with HTTPS/TLS support; reference `grpc-ingest` server |
| **SOAR / automation** | Rule `actions: [alert, triage]` → bounded async `TriageDispatcher` with graceful shutdown alert flushing |
| **AI for security operations** | Anthropic Messages API with system-prompt separation, `<untrusted_alert_json>` escaping, retry/backoff, and bounded JSON parsing |
| **Process lineage** | Thread-aware in-kernel `PROCESS_TREE` + `THREAD_CLONE_TIDS` + `/proc` seeding + 32B inline userspace lineage |
| **File integrity monitoring** | In-kernel `LpmTrie` monitored path prefixes (`MAX_MONITORED_PATHS = 256`); write-capable open detection |
| **Observability** | Prometheus HTTP exporter (`/metrics`, `/healthz`, `/readyz`) exposing 8 metrics including kernel emit/drop counters and background sink errors |
| **CI/CD & testing** | GitHub Actions: release build, 82 unit/binary/integration tests, strict `clippy -D warnings`, `rustfmt`, and privileged live eBPF integration test |

---

## Quick start

> **Run commands from the repository root** so relative paths like `rules_dir: rules` resolve correctly.

### Prerequisites

```bash
# Toolchain (see rust-toolchain.toml)
rustup toolchain install nightly
rustup component add --toolchain nightly rust-src clippy
rustup toolchain install stable --component rustfmt

# bpf-linker (prebuilt musl binary — recommended by aya-rs/bpf-linker)
curl -fsSL https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-x86_64-unknown-linux-musl.tar.zst \
  | tar --zstd -x -C "$HOME/.cargo/bin"
# or: cargo binstall bpf-linker

# System (Debian/Ubuntu)
sudo apt-get install -y clang llvm libelf-dev

# Kernel: Linux ≥ 5.8 with BTF
test -f /sys/kernel/btf/vmlinux && echo "BTF OK" || echo "install kernel BTF package"
```

### Build

```bash
git clone https://github.com/xonoxitron/ebpf-sentinel.git
cd ebpf-sentinel
make build
# binaries: target/release/sentinel, target/release/grpc-ingest
```

### Try detection without root (30 seconds)

```bash
make demo
# or: ./examples/demo-detection.sh
```

Runs rule-engine unit tests and a synthetic reverse-shell pipeline test — no `sudo` required.

### Run the live sensor

```bash
# CAP_BPF + CAP_PERFMON + CAP_SYS_ADMIN, or root
export ANTHROPIC_API_KEY="sk-ant-..."   # optional, for Claude triage

sudo -E ./target/release/sentinel --config config/sentinel.yaml
```

**Safe trigger** (second terminal) — bundled writable-staging rule:

```bash
cp /bin/ls /tmp/sentinel-demo && /tmp/sentinel-demo --version
rm -f /tmp/sentinel-demo
```

Expect alert `T1574.006-001` on **stderr** (and `/var/log/sentinel/events.ndjson` when using `config/sentinel.yaml`). Full walkthrough: [`examples/README.md`](examples/README.md).

### Alerts-only mode

```bash
sudo -E ./target/release/sentinel --config config/sentinel.yaml --no-emit-events
# alias: --alerts-only
```

### Claude triage

Enable in `config/sentinel.yaml`:

```yaml
triage:
  enabled: true
  api_key_env: ANTHROPIC_API_KEY
  api_url: https://api.anthropic.com/v1/messages
  model: claude-sonnet-4-20250514
  max_tokens: 1024
```

Rules with `actions: [alert, triage]` receive structured triage JSON on export.

### gRPC ingest pipeline

```bash
# Terminal A — reference ingest server (defaults to 127.0.0.1:50051; override via SENTINEL_GRPC_ADDR)
./target/release/grpc-ingest

# Terminal B — agent with gRPC sink
sudo -E ./target/release/sentinel --config config/sentinel-grpc.yaml
```

See [`config/sentinel-grpc.yaml`](config/sentinel-grpc.yaml) and [`examples/docker-compose.yml`](examples/docker-compose.yml).

---

## Example output

### Sink formats

| Sink | Events | Alerts |
|------|--------|--------|
| **stdout** | `<json>` on stdout | `ALERT <json>` on **stderr** |
| **ndjson** | `{"record_type":"event","data":{...}}` | `{"record_type":"alert","data":{...}}` (flushed immediately) |
| **grpc** | `SentinelIngest.PublishEventBatch` (auto-falls back to `PublishEvent`; server also supports `StreamEvents`) | `SentinelIngest.PublishAlert` (server also supports `StreamAlerts`) |

### Alert payload (core fields)

```json
{
  "rule_id": "T1059.004-001",
  "title": "Interactive Shell Spawned by Network Utility",
  "severity": "critical",
  "mitre": {
    "tactic": "Execution",
    "technique": "T1059.004"
  },
  "event": {
    "kind": "exec",
    "pid": 18341,
    "ppid": 18340,
    "comm": "bash",
    "parent_comm": "nc",
    "path": "/bin/bash",
    "lineage": ["nc", "systemd"]
  }
}
```

> **Note:** At `sys_enter_execve`, kernel `comm` is still the *pre-exec* task name. The enricher derives `comm` from the executable `path` basename so rules match the real binary.

### NDJSON envelope

Default path in `config/sentinel.yaml`: `/var/log/sentinel/events.ndjson` (created with mode `0o640`, parent dir `0o750`, `O_NOFOLLOW`, and FIFO/ownership verification).

```json
{"record_type":"alert","data":{"rule_id":"T1574.006-001","title":"...","event":{...}}}
```

### Claude triage enrichment (`triage` field on alert)

```json
{
  "triage": {
    "severity": "critical",
    "summary": "Reverse shell pattern: bash spawned directly by netcat.",
    "reasoning": "Interactive shell with network utility parent is a high-fidelity execution chain.",
    "mitre": ["T1059.004", "T1071.001"],
    "remediation": [
      "Isolate the node from the network.",
      "Kill PID 18341 and parent 18340; preserve memory if feasible.",
      "Audit UID 1000 credentials and recent outbound connections."
    ],
    "false_positive_likelihood": 0.03
  }
}
```

---

## Detection-as-code

Rules live in [`rules/`](rules/) — one YAML file per detection (or a `rules:` list). Each rule supports:

- **Field matchers**: `eq` (ASCII case-insensitive), `eq_case` (exact case-sensitive), `ne`, `prefix`, `prefix_i`, `suffix`, `suffix_i`, `contains`, `contains_i`, `matches` / `regex`, `gt`, `lt`
- **Boolean logic**: nested `all`, `any`, and `not` condition groups (strict schema with `deny_unknown_fields`)
- **MITRE ATT&CK** metadata (`tactic`, `technique`, optional `subtechnique`)
- **Actions**: `alert`, `triage`

```yaml
id: T1059.004-001
title: Interactive Shell Spawned by Network Utility
severity: critical
mitre:
  tactic: Execution
  technique: T1059.004
conditions:
  all:
    - field: kind
      op: eq
      value: exec
    - field: comm
      op: matches
      value: "^(bash|sh|zsh|dash|fish)$"
    - field: parent_comm
      op: matches
      value: "^(nc(\\.[a-z0-9]+)?|ncat|netcat|socat|python3?(\\.[0-9]+)?|perl|ruby[0-9.]*|php[0-9.]*|curl)$"
actions: [alert, triage]
```

### Event fields (enriched in userspace)

| Kind | Key fields |
|------|------------|
| `exec` | `comm` (from path basename), `parent_comm`, `path`, `lineage`, `uid`, `gid`, `pid`, `ppid` |
| `connect` | `comm`, `addr_family`, `dst_addr`, `dst_port` (IPv4 and IPv6) |
| `open` | `comm`, `path`, `flags` |
| `fileintegrity` | `comm`, `path`, `flags` |
| `processfork` | `comm` (parent), `parent_comm`, `pid`, `ppid`, `uid` |
| *(enriched)* | `host`, `container_id`, `pod_name`, `pod_namespace` (alias: `namespace`), `pod_image` when K8s enabled |

### Bundled detections

| ID | Name | Severity |
|----|------|----------|
| `T1059.004-001` | Interactive shell spawned by network utility | Critical |
| `T1574.006-001` | Binary executed from writable staging directory | High |
| `CUSTOM-ML-EXFIL-001` | Model artifact accessed by transfer utility | High |
| `T1003.008-001` | Access to credential store (`/etc/shadow`) | High |
| `FIM-001` | File integrity violation on monitored path | Critical |
| `NET-IPv6-001` | Outbound non-loopback IPv6 connect | Low |
| `sigma-sentinel-sigma-nc-shell` | Sigma: shell spawned by netcat | Critical |

---

## Project layout

```
ebpf-sentinel/
├── .github/workflows/ci.yml     # Build + unit/binary + clippy + rustfmt + privileged eBPF CI
├── config/
│   ├── sentinel.yaml            # Default agent config
│   └── sentinel-grpc.yaml       # gRPC sink example
├── examples/
│   ├── demo-detection.sh        # Hands-on demo (no root)
│   ├── config/                  # alerts-only, FIM lab, triage, K8s, …
│   ├── rules/                   # Custom rule lab (DEMO-TMP-ECHO-001)
│   ├── sigma/                   # Sample Sigma imports
│   ├── triggers/                # Safe detection fire scripts
│   ├── scripts/                 # preflight, live-sensor, watch-alerts, gRPC pipeline
│   ├── deploy/                  # systemd + Kubernetes DaemonSet manifests
│   ├── prometheus/              # Scrape config
│   ├── docker-compose.yml       # grpc-ingest reference stack
│   └── README.md                # Full examples catalog
├── rules/                       # Native YAML detections (MITRE-mapped)
├── sigma/                       # Sigma rules (imported at startup)
├── docs/                        # PORTABILITY.md, K8S.md
├── sentinel-common/             # Shared #[repr(C)] zero-padding Pod event types
├── sentinel-ebpf/               # Kernel probes (Aya, bpfel-unknown-none)
│   └── src/
│       ├── main.rs              # BPF maps (RingBuf, LpmTrie, LRU, PerCpu)
│       ├── probes.rs            # execve/execveat · connect · open* · clone* · sched_*
│       ├── helpers.rs           # Zero-copy reserve · LPM FIM · aligned stores
│       └── tracepoint_offsets.rs # Verified x86_64 & aarch64 tracepoint ABI offsets
└── sentinel/                    # Userspace daemon + gRPC ingest server
    ├── proto/sentinel.proto     # gRPC telemetry schema
    ├── benches/perf.rs          # Micro- and pipeline throughput benchmarks
    ├── tests/integration.rs     # Pipeline, triage, sink & live eBPF loader tests
    └── src/
        ├── main.rs              # Epoll AsyncFd ring consumer + graceful shutdown
        ├── pipeline.rs          # Zero-alloc fast path + async TriageDispatcher
        ├── loader.rs            # BTF check · map seeding · tracepoint attach
        ├── enricher.rs          # /proc seed · 32B inline lineage · K8s · timestamps
        ├── event.rs             # Typed FieldId + EventFields zero-alloc trait
        ├── rules/               # YAML + fail-closed Sigma engine
        ├── suppress.rs          # Circular slab per-rule rate limiter
        ├── metrics.rs           # Prometheus HTTP exporter (/metrics, /healthz, /readyz)
        ├── k8s.rs               # Cgroup parser + CRI RuntimeService cache
        ├── triage.rs            # Hardened Claude Messages API client
        ├── sinks/               # stdout · hardened NDJSON · batched TLS gRPC
        └── bin/grpc-ingest.rs   # Reference gRPC SOAR ingest server
```

---

## Technology stack

| Layer | Technology |
|-------|------------|
| Kernel probes | Rust eBPF ([Aya](https://aya-rs.dev)), classic tracepoints, 4 MiB ring buffer, `LpmTrie` |
| Userspace agent | Rust, Tokio (`AsyncFd` epoll), `aya`, `clap`, `parking_lot`, `memchr`, `rustc-hash` |
| Rules | YAML + Sigma, `serde`, `regex` (compile-time strength reduction) |
| Triage | Anthropic Messages API (`reqwest` + `rustls`), structured JSON |
| Telemetry | JSON, NDJSON, gRPC/Protobuf (`tonic` + `webpki-roots` TLS) |
| Build | `aya-build`, `bpf-linker`, nightly `build-std`, thin LTO |

---

## Configuration reference

[`config/sentinel.yaml`](config/sentinel.yaml):

| Key | Description |
|-----|-------------|
| `host` | Hostname label on events/alerts (auto-detected via `gethostname` if omitted) |
| `emit_events` | Stream all raw telemetry events to sinks (`true` by default; `false` enables alerts-only fast path) |
| `rules_dir` | Path to native YAML detection rules |
| `sigma_dir` | Optional Sigma rule import directory (`sigma-{id}` prefix; `null` disables) |
| `monitored_paths` | FIM path prefixes pushed to kernel `LpmTrie` map (up to 256 unique paths, max 127 bytes each) |
| `sinks` | List of `stdout`, `ndjson` (`path`), or `grpc` (`endpoint`, `http://` or `https://`) outputs |
| `triage` | Claude `enabled`, `api_key_env`, `api_url`, `model`, `max_tokens` |
| `metrics` | Prometheus `enabled` and `listen` bind address (default `127.0.0.1:9090`) |
| `k8s` | Kubernetes CRI enrichment: `enabled`, `cri_socket`, `cache_ttl_secs` |
| `suppression` | Default and per-rule alert rate limits (`max_alerts`, `window_secs`) |

### Sigma import (fail-closed)

Sigma YAML rules under `sigma_dir` are translated into native rules at startup (`sigma-{id}` prefix). Unsupported `logsource.product` (non-Linux), unsupported `logsource.category`, unknown fields, unsupported modifiers, or unrepresentable `ParentImage` directory constraints are rejected cleanly with a warning rather than producing overly broad rules.

| Sigma field / feature | Sentinel mapping | Notes |
|-----------------------|------------------|-------|
| `Image` | `comm` or `path` | Single-segment `endswith: '/bash'` → exact `comm`; directory prefixes & multi-segment paths → full `path`; wildcards without `/` → `comm` |
| `ParentImage` | `parent_comm` | Path suffixes (`'/nc'`) → exact `parent_comm` (prevents `runc`/`rsync` false positives); directory constraints rejected fail-closed |
| `CommandLine`, `TargetFilename` | `path` | Supports `startswith`, `endswith`, `contains`, `re`, `all`, `cased`, and `*`/`?` wildcards (matching across `\n`) |
| `DestinationIp` | `dst_addr` | IPv4 and IPv6 |
| `DestinationPort` | `dst_port` | Numeric match |
| `logsource.category` | `kind` | `process_creation` → `exec`, `network_connection` → `connect`, `file_event` → `open` |
| `detection.condition` | `all`/`any`/`not` | Full recursive-descent boolean parser supporting `AND`, `OR`, `NOT`, `(...)`, `1 of ...`, `all of ...`, and `[a, b]` lists |

### Prometheus

When `metrics.enabled: true` (default bind: `127.0.0.1:9090`), the HTTP exporter serves:
- `/metrics` (and `/`): Prometheus text exposition format (`GET` and `HEAD`)
- `/healthz` and `/readyz`: liveness/readiness probes (`200 OK`)

Exported metrics:
- `sentinel_events_total{kind,host}`
- `sentinel_alerts_total{rule_id,severity,host}`
- `sentinel_alerts_suppressed_total{rule_id}`
- `sentinel_ring_parse_errors_total`
- `sentinel_sink_errors_total` (includes async gRPC worker failures)
- `sentinel_triage_total{status}` (`ok`, `error`, `dropped`)
- `sentinel_kernel_events_total` (synced from kernel per-CPU `STATS`)
- `sentinel_ringbuf_drops_total` (synced from kernel per-CPU `STATS`)

```bash
curl -s 127.0.0.1:9090/metrics | grep sentinel_
```

---

## Roadmap

- [x] CO-RE / BTF portability hardening across `x86_64` and `aarch64` (`Linux ≥ 5.8`)
- [x] IPv6 connect telemetry (`sys_enter_connect` v4 + v6 parsing)
- [x] Thread-aware process lineage (`clone`/`clone3` enter+exit + `sched_process_{fork,exec,exit}`)
- [x] In-kernel `LpmTrie` FIM prefix matching + `openat2`/`open`/`creat` coverage
- [x] Alert suppression and per-rule rate limiting
- [x] Prometheus metrics + `/healthz` & `/readyz` endpoints
- [x] Kubernetes pod metadata enrichment (CRI + cgroup parser)
- [x] Fail-closed Sigma rule import
- [x] Integration tests with `testcontainers` + live privileged eBPF CI verification

---

## Development

```bash
make build       # release build (eBPF + sentinel + grpc-ingest)
make demo        # hands-on detection demo (no root)
make test        # unit & binary tests
make integration # userspace integration + privileged sudo eBPF loader test
make bench       # micro- and pipeline throughput benchmarks
make preflight   # BTF + binary + capability checks
make triggers    # run bundled safe detection triggers
make fmt         # cargo +stable fmt --all
make clippy      # cargo clippy --all-targets -- -D warnings
make ingest      # run reference gRPC ingest server
```

### Troubleshooting

| Symptom | Fix |
|---------|-----|
| `kernel BTF not found` | Install `linux-image-$(uname -r)` debug/BTF package; see [`docs/PORTABILITY.md`](docs/PORTABILITY.md) |
| `Operation not permitted` loading BPF | Run as root or grant `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_SYS_RESOURCE` |
| No rules match | Run from repo root; check `rules_dir` path in config |
| No alerts on stderr | Alerts go to **stderr** (`ALERT <json>`); events go to **stdout** when using the stdout sink |
| gRPC connection refused | Start `grpc-ingest` before the agent; verify `endpoint` (`http://` or `https://`) in config |

---

## Security note

This agent loads eBPF programs into the kernel. Run only on systems you own. Review rules before enabling Claude triage in production — alerts may contain sensitive host telemetry.

---

## License

[MIT](LICENSE)

---

## Keywords

`eBPF` · `Linux kernel security` · `endpoint detection` · `EDR` · `detection engineering` · `detection-as-code` · `MITRE ATT&CK` · `Rust` · `Aya` · `tracepoints` · `ring buffer` · `SIEM` · `SOAR` · `Claude` · `Anthropic` · `security automation` · `ML infrastructure security` · `GPU training nodes` · `telemetry pipeline` · `gRPC` · `NDJSON` · `file integrity monitoring` · `process lineage` · `reverse shell detection`
