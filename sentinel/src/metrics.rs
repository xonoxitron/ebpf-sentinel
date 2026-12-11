use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
use prometheus::{Encoder, IntCounter, IntCounterVec, Opts, Registry, TextEncoder};
use sentinel_common::{EventKind, EVENT_KIND_COUNT};
use tokio::sync::{watch, Semaphore};

use crate::loader::KernelStatsReader;

const MAX_CONCURRENT_SCRAPES: usize = 64;
const SCRAPE_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_REQ_BYTES: usize = 4096;

static NEXT_THREAD_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static THREAD_ID: u64 = NEXT_THREAD_ID.fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn current_thread_id() -> u64 {
    THREAD_ID.with(|&id| id)
}

struct FastEventCounters {
    host: String,
    by_kind: [Option<IntCounter>; EVENT_KIND_COUNT],
    /// Monotonic thread ID of the single hot-path consumer owning `owner_counts`.
    /// That thread updates `owner_counts` with plain Relaxed load+store (zero `lock xadd` RMW);
    /// all other threads safely fall back to `by_kind[i].inc()`.
    owner_tid: AtomicU64,
    owner_counts: [AtomicU64; EVENT_KIND_COUNT],
    flushed_owner_counts: [AtomicU64; EVENT_KIND_COUNT],
}

impl FastEventCounters {
    #[inline]
    fn inc_index(&self, idx: usize) -> bool {
        let Some(ref counter) = self.by_kind[idx] else {
            return false;
        };
        let tid = current_thread_id();
        let owner = self.owner_tid.load(Ordering::Relaxed);
        if owner == tid
            || (owner == 0
                && self
                    .owner_tid
                    .compare_exchange(0, tid, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok())
        {
            let slot = &self.owner_counts[idx];
            slot.store(slot.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
        } else {
            counter.inc();
        }
        true
    }

    fn flush_owner_counts(&self) {
        for idx in 0..EVENT_KIND_COUNT {
            if let Some(ref counter) = self.by_kind[idx] {
                let current = self.owner_counts[idx].load(Ordering::Relaxed);
                update_monotonic_counter(&self.flushed_owner_counts[idx], counter, current);
            }
        }
    }
}

struct SinkErrorSource {
    source: Arc<AtomicU64>,
    last_synced: AtomicU64,
}

#[derive(Clone)]
pub struct SentinelMetrics {
    registry: Registry,
    events_total: IntCounterVec,
    alerts_total: IntCounterVec,
    alerts_suppressed_total: IntCounterVec,
    ring_parse_errors_total: IntCounter,
    sink_errors_total: IntCounter,
    triage_total: IntCounterVec,
    kernel_events_total: IntCounter,
    ringbuf_drops_total: IntCounter,
    last_kernel_emitted: Arc<AtomicU64>,
    last_kernel_dropped: Arc<AtomicU64>,
    /// Background sink error counters (e.g. async gRPC workers) folded into `sink_errors_total`.
    sink_error_sources: Arc<Mutex<Vec<SinkErrorSource>>>,
    /// Pre-resolved fast-path counters for the primary host's `EventKind`s.
    fast_events: Arc<OnceLock<FastEventCounters>>,
    kernel_stats: Arc<OnceLock<Arc<KernelStatsReader>>>,
}

impl SentinelMetrics {
    pub fn new() -> anyhow::Result<Self> {
        let registry = Registry::new();

        let events_total = IntCounterVec::new(
            Opts::new("sentinel_events_total", "Telemetry events processed"),
            &["kind", "host"],
        )?;
        registry.register(Box::new(events_total.clone()))?;

        let alerts_total = IntCounterVec::new(
            Opts::new("sentinel_alerts_total", "Alerts emitted to sinks"),
            &["rule_id", "severity", "host"],
        )?;
        registry.register(Box::new(alerts_total.clone()))?;

        let alerts_suppressed_total = IntCounterVec::new(
            Opts::new(
                "sentinel_alerts_suppressed_total",
                "Alerts suppressed by rate limiting",
            ),
            &["rule_id"],
        )?;
        registry.register(Box::new(alerts_suppressed_total.clone()))?;

        let ring_parse_errors_total = IntCounter::new(
            "sentinel_ring_parse_errors_total",
            "Ring buffer records dropped due to invalid size",
        )?;
        registry.register(Box::new(ring_parse_errors_total.clone()))?;

        let sink_errors_total = IntCounter::new(
            "sentinel_sink_errors_total",
            "Errors encountered while writing events or alerts to sinks",
        )?;
        registry.register(Box::new(sink_errors_total.clone()))?;

        let triage_total = IntCounterVec::new(
            Opts::new(
                "sentinel_triage_total",
                "Alert triage outcomes (ok, error, dropped)",
            ),
            &["status"],
        )?;
        registry.register(Box::new(triage_total.clone()))?;

        let kernel_events_total = IntCounter::new(
            "sentinel_kernel_events_total",
            "Total events emitted by eBPF kernel probes across all CPUs",
        )?;
        registry.register(Box::new(kernel_events_total.clone()))?;

        let ringbuf_drops_total = IntCounter::new(
            "sentinel_ringbuf_drops_total",
            "Total events dropped in kernel because the ring buffer was full",
        )?;
        registry.register(Box::new(ringbuf_drops_total.clone()))?;

        Ok(Self {
            registry,
            events_total,
            alerts_total,
            alerts_suppressed_total,
            ring_parse_errors_total,
            sink_errors_total,
            triage_total,
            kernel_events_total,
            ringbuf_drops_total,
            last_kernel_emitted: Arc::new(AtomicU64::new(0)),
            last_kernel_dropped: Arc::new(AtomicU64::new(0)),
            sink_error_sources: Arc::new(Mutex::new(Vec::new())),
            fast_events: Arc::new(OnceLock::new()),
            kernel_stats: Arc::new(OnceLock::new()),
        })
    }

    /// Pre-warm fast per-kind counters for `host`.
    pub fn bind_host(&self, host: &str) {
        let _ = self
            .fast_events
            .get_or_init(|| self.build_fast_counters(host));
    }

    /// Attach the kernel `STATS` map reader so scrapes report live kernel emit/drop counts.
    pub fn attach_kernel_stats(&self, reader: Arc<KernelStatsReader>) {
        let _ = self.kernel_stats.set(reader);
    }

    /// Attach an external monotonic background sink error counter (e.g. `GrpcSink::error_counter`).
    pub fn attach_sink_error_source(&self, source: Arc<AtomicU64>) {
        self.sink_error_sources.lock().push(SinkErrorSource {
            source,
            last_synced: AtomicU64::new(0),
        });
    }

    fn build_fast_counters(&self, host: &str) -> FastEventCounters {
        let mut by_kind: [Option<IntCounter>; EVENT_KIND_COUNT] = Default::default();
        // Exclude ProcessExit (internal lifecycle eviction only) so we don't expose a permanently-0 series.
        for kind in [
            EventKind::Exec,
            EventKind::Connect,
            EventKind::Open,
            EventKind::FileIntegrity,
            EventKind::ProcessFork,
        ] {
            by_kind[kind.as_index()] =
                Some(self.events_total.with_label_values(&[kind.as_str(), host]));
        }
        FastEventCounters {
            host: host.to_owned(),
            by_kind,
            owner_tid: AtomicU64::new(0),
            owner_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            flushed_owner_counts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Ultra-fast increment for callers that already called [`Self::bind_host`].
    /// Skips host string comparison and uses non-atomic Relaxed increments on the owner thread.
    #[inline]
    pub fn inc_event_kind_bound(&self, kind: EventKind) {
        if let Some(fast) = self.fast_events.get() {
            if fast.inc_index(kind.as_index()) {
                return;
            }
            self.events_total
                .with_label_values(&[kind.as_str(), &fast.host])
                .inc();
            return;
        }
        self.inc_event_kind(kind, "localhost");
    }

    /// Fast O(1) counter increment for a typed [`EventKind`].
    #[inline]
    pub fn inc_event_kind(&self, kind: EventKind, host: &str) {
        let fast = self
            .fast_events
            .get_or_init(|| self.build_fast_counters(host));
        if fast.host == host && fast.inc_index(kind.as_index()) {
            return;
        }
        self.events_total
            .with_label_values(&[kind.as_str(), host])
            .inc();
    }

    #[inline]
    pub fn inc_event(&self, kind: &str, host: &str) {
        if let Some(k) = EventKind::from_name(kind) {
            self.inc_event_kind(k, host);
            return;
        }
        self.events_total.with_label_values(&[kind, host]).inc();
    }

    pub fn inc_alert(&self, rule_id: &str, severity: &str, host: &str) {
        self.alerts_total
            .with_label_values(&[rule_id, severity, host])
            .inc();
    }

    /// Resolve and return a cached per-rule suppressed `IntCounter` handle.
    pub fn suppressed_counter(&self, rule_id: &str) -> IntCounter {
        self.alerts_suppressed_total.with_label_values(&[rule_id])
    }

    pub fn inc_suppressed(&self, rule_id: &str) {
        self.alerts_suppressed_total
            .with_label_values(&[rule_id])
            .inc();
    }

    pub fn inc_ring_parse_error(&self) {
        self.ring_parse_errors_total.inc();
    }

    pub fn inc_sink_error(&self) {
        self.sink_errors_total.inc();
    }

    pub fn inc_triage(&self, status: &str) {
        self.triage_total.with_label_values(&[status]).inc();
    }

    /// Synchronize monotonic per-CPU kernel `STATS` and background sink error counters
    /// into Prometheus counters without overflow.
    pub fn sync_kernel_stats(&self) {
        if let Some(fast) = self.fast_events.get() {
            fast.flush_owner_counts();
        }
        self.sync_sink_errors();
        let Some(reader) = self.kernel_stats.get() else {
            return;
        };
        match reader.snapshot() {
            Ok(stats) => self.apply_kernel_snapshot(stats.events_emitted, stats.events_dropped),
            Err(e) => log::debug!("kernel STATS snapshot failed: {e:#}"),
        }
    }

    fn sync_sink_errors(&self) {
        let sources = self.sink_error_sources.lock();
        for entry in sources.iter() {
            let cur = entry.source.load(Ordering::Relaxed);
            update_monotonic_counter(&entry.last_synced, &self.sink_errors_total, cur);
        }
    }

    fn apply_kernel_snapshot(&self, emitted: u64, dropped: u64) {
        update_monotonic_counter(
            &self.last_kernel_emitted,
            &self.kernel_events_total,
            emitted,
        );
        update_monotonic_counter(
            &self.last_kernel_dropped,
            &self.ringbuf_drops_total,
            dropped,
        );
    }

    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        self.sync_kernel_stats();
        let metric_families = self.registry.gather();
        let mut buf = Vec::with_capacity(4096);
        TextEncoder::new().encode(&metric_families, &mut buf)?;
        Ok(buf)
    }

    pub fn metric_names(&self) -> Vec<&'static str> {
        vec![
            "sentinel_events_total",
            "sentinel_alerts_total",
            "sentinel_alerts_suppressed_total",
            "sentinel_ring_parse_errors_total",
            "sentinel_sink_errors_total",
            "sentinel_triage_total",
            "sentinel_kernel_events_total",
            "sentinel_ringbuf_drops_total",
        ]
    }
}

fn update_monotonic_counter(prev_atom: &AtomicU64, counter: &IntCounter, current: u64) {
    let mut prev = prev_atom.load(Ordering::Relaxed);
    loop {
        if current <= prev {
            return;
        }
        match prev_atom.compare_exchange_weak(prev, current, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => {
                counter.inc_by(current - prev);
                return;
            }
            Err(actual) => prev = actual,
        }
    }
}

pub async fn serve_metrics(listen: String, metrics: Arc<SentinelMetrics>) -> anyhow::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_metrics_with_shutdown(listen, metrics, rx).await
}

pub async fn serve_metrics_with_shutdown(
    listen: String,
    metrics: Arc<SentinelMetrics>,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    log::info!("Prometheus metrics on http://{listen}/metrics");
    serve_metrics_listener(listener, metrics, shutdown).await
}

pub async fn serve_metrics_listener(
    listener: tokio::net::TcpListener,
    metrics: Arc<SentinelMetrics>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    if *shutdown.borrow() {
        return Ok(());
    }

    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));

    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        log::warn!("metrics accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let metrics = Arc::clone(&metrics);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_metrics_conn(stream, &metrics).await;
                });
            }
        }
    }

    // Drain in-flight scrapes cleanly (bounded at 1s).
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        permits.acquire_many(MAX_CONCURRENT_SCRAPES as u32),
    )
    .await;

    Ok(())
}

#[inline]
fn has_header_end(req: &[u8]) -> bool {
    memchr::memmem::find(req, b"\r\n\r\n").is_some() || memchr::memmem::find(req, b"\n\n").is_some()
}

async fn handle_metrics_conn(mut stream: tokio::net::TcpStream, metrics: &SentinelMetrics) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _ = stream.set_nodelay(true);

    // Read request headers in a loop up to MAX_HTTP_REQ_BYTES until `\r\n\r\n` or `\n\n`.
    let mut req = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let mut overflow = false;
    let read_res = tokio::time::timeout(SCRAPE_IO_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let remaining = MAX_HTTP_REQ_BYTES.saturating_sub(req.len());
            req.extend_from_slice(&chunk[..n.min(remaining)]);
            if has_header_end(&req) {
                break;
            }
            if req.len() >= MAX_HTTP_REQ_BYTES {
                overflow = true;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    if read_res.is_err() || req.is_empty() {
        return;
    }

    let response = if overflow {
        b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 26\r\nConnection: close\r\n\r\nrequest headers too large\n"
            .to_vec()
    } else {
        build_http_response(&req, metrics)
    };
    let _ = tokio::time::timeout(SCRAPE_IO_TIMEOUT, stream.write_all(&response)).await;
    let _ = stream.shutdown().await;
}

fn build_http_response(req: &[u8], metrics: &SentinelMetrics) -> Vec<u8> {
    const BAD_REQUEST: &[u8] =
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nConnection: close\r\n\r\nbad request\n";

    // Decode ONLY the request line as UTF-8 so opaque bytes in optional headers cannot fail valid requests.
    let line_end = memchr::memchr(b'\n', req).unwrap_or(req.len());
    let first_line = req[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&req[..line_end]);
    let Ok(req_line) = std::str::from_utf8(first_line) else {
        return BAD_REQUEST.to_vec();
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return BAD_REQUEST.to_vec();
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return BAD_REQUEST.to_vec();
    }

    let is_head = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            return b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 19\r\nConnection: close\r\n\r\nmethod not allowed\n"
                .to_vec();
        }
    };

    let path = raw_target.split('?').next().unwrap_or(raw_target);
    match path {
        "/metrics" | "/" => match metrics.encode() {
            Ok(encoded) => {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    encoded.len()
                );
                let mut out =
                    Vec::with_capacity(header.len() + if is_head { 0 } else { encoded.len() });
                out.extend_from_slice(header.as_bytes());
                if !is_head {
                    out.extend_from_slice(&encoded);
                }
                out
            }
            Err(e) => {
                log::error!("prometheus encode failed: {e:#}");
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 15\r\nConnection: close\r\n\r\ninternal error\n"
                    .to_vec()
            }
        },
        "/healthz" | "/readyz" => {
            let mut out =
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
                    .to_vec();
            if !is_head {
                out.extend_from_slice(b"ok\n");
            }
            out
        }
        _ => {
            let mut out =
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
                    .to_vec();
            if !is_head {
                out.extend_from_slice(b"not found\n");
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn exposes_expected_metric_names() {
        let m = SentinelMetrics::new().expect("metrics");
        let names = m.metric_names();
        assert!(names.contains(&"sentinel_events_total"));
        assert!(names.contains(&"sentinel_alerts_total"));
        assert!(names.contains(&"sentinel_ringbuf_drops_total"));
    }

    #[test]
    fn encodes_prometheus_text_monotonic_kernel_stats_and_sink_errors() {
        let m = SentinelMetrics::new().expect("metrics");
        m.bind_host("host1");
        m.inc_event("exec", "host1");
        m.inc_event_kind_bound(EventKind::Exec);
        m.inc_alert("R1", "high", "host1");
        m.inc_suppressed("R1");
        m.inc_ring_parse_error();
        m.inc_sink_error();
        m.inc_triage("ok");

        let bg_err = Arc::new(AtomicU64::new(3));
        m.attach_sink_error_source(Arc::clone(&bg_err));

        // Verify large u64 values (> i64::MAX) do not wrap negative.
        let large = (i64::MAX as u64) + 42;
        m.apply_kernel_snapshot(large, 5);
        m.apply_kernel_snapshot(large + 10, 7);

        let body = m.encode().expect("encode");
        let text = String::from_utf8(body).expect("utf8");
        assert!(text.contains("sentinel_events_total{host=\"host1\",kind=\"exec\"} 2"));
        assert!(text.contains("sentinel_alerts_total"));
        assert!(text.contains("sentinel_ringbuf_drops_total 7"));
        assert!(text.contains("sentinel_sink_errors_total 4"));
        assert!(!text.contains("sentinel_kernel_events_total -"));

        // Second encode must not double-count owner counts or background sink errors.
        bg_err.fetch_add(2, Ordering::Relaxed);
        let text2 = String::from_utf8(m.encode().expect("encode2")).expect("utf8");
        assert!(text2.contains("sentinel_events_total{host=\"host1\",kind=\"exec\"} 2"));
        assert!(text2.contains("sentinel_sink_errors_total 6"));
    }

    #[tokio::test]
    async fn metrics_http_server_routes_methods_versions_and_errors() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metrics = Arc::new(SentinelMetrics::new().unwrap());
        metrics.inc_event("open", "test");
        let (tx, rx) = watch::channel(false);

        let server = tokio::spawn(serve_metrics_listener(listener, metrics, rx));

        async fn send(addr: std::net::SocketAddr, req: &[u8]) -> String {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp).into_owned()
        }

        let r_metrics = send(addr, b"GET /metrics?foo=1 HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(r_metrics.starts_with("HTTP/1.1 200 OK"));
        assert!(r_metrics.contains("sentinel_events_total"));

        let r_root = send(addr, b"GET / HTTP/1.0\r\n\r\n").await;
        assert!(r_root.starts_with("HTTP/1.1 200 OK"));
        assert!(r_root.contains("sentinel_events_total"));

        let r_head = send(addr, b"HEAD /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(r_head.starts_with("HTTP/1.1 200 OK"));
        assert!(r_head.ends_with("\r\n\r\n"));

        let r_health = send(addr, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(r_health.starts_with("HTTP/1.1 200 OK"));
        assert!(r_health.ends_with("\r\n\r\nok\n"));

        // LF-only termination and /readyz
        let r_ready = send(addr, b"GET /readyz HTTP/1.1\nHost: x\n\n").await;
        assert!(r_ready.starts_with("HTTP/1.1 200 OK"));
        assert!(r_ready.ends_with("\r\n\r\nok\n"));

        let r_404 = send(addr, b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(r_404.starts_with("HTTP/1.1 404 Not Found"));

        let r_405 = send(addr, b"POST /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(r_405.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let r_400_utf8 = send(addr, &[0xff, 0xfe, 0x0d, 0x0a, 0x0d, 0x0a]).await;
        assert!(r_400_utf8.starts_with("HTTP/1.1 400 Bad Request"));

        let r_400_ver = send(addr, b"GET /metrics HTTP/1.99\r\n\r\n").await;
        assert!(r_400_ver.starts_with("HTTP/1.1 400 Bad Request"));

        let r_400_extra = send(addr, b"GET /metrics HTTP/1.1 EXTRA\r\n\r\n").await;
        assert!(r_400_extra.starts_with("HTTP/1.1 400 Bad Request"));

        // Oversized headers without terminator -> 431
        let mut oversized = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.resize(MAX_HTTP_REQ_BYTES + 128, b'a');
        let r_431 = send(addr, &oversized).await;
        assert!(r_431.starts_with("HTTP/1.1 431"));

        // Split TCP packets across request line
        {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /he").await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            s.write_all(b"althz HTTP/1.1\r\n\r\n").await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));
        }

        let _ = tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn metrics_listener_exits_immediately_when_shutdown_pre_signaled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics = Arc::new(SentinelMetrics::new().unwrap());
        let (_tx, rx) = watch::channel(true);
        serve_metrics_listener(listener, metrics, rx).await.unwrap();
    }
}
