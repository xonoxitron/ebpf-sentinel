use std::sync::Arc;
use std::time::Duration;

use prometheus::IntCounter;
use sentinel_common::{EventKind, SentinelEvent};
use tokio::sync::{mpsc, watch, Semaphore};

use crate::enricher::Enricher;
use crate::event::Alert;
use crate::metrics::SentinelMetrics;
use crate::rules::RuleEngine;
use crate::sinks::MultiSink;
use crate::suppress::AlertSuppressor;
use crate::triage::ClaudeTriage;

const TRIAGE_QUEUE_CAPACITY: usize = 256;
const TRIAGE_MAX_CONCURRENCY: usize = 4;
const TRIAGE_SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// Parse a ring-buffer record into a [`SentinelEvent`].
///
/// Returns `None` when the payload is missing or the size does not match exactly.
#[inline]
pub fn parse_ring_event(item: &[u8]) -> Option<SentinelEvent> {
    let expected = core::mem::size_of::<SentinelEvent>();
    if item.len() != expected {
        return None;
    }
    Some(unsafe { (item.as_ptr() as *const SentinelEvent).read_unaligned() })
}

struct TriageJob {
    alert: Box<Alert>,
    wants_alert: bool,
}

/// Non-blocking bounded async worker pool for Claude alert triage.
///
/// Decouples multi-second HTTPS API calls from the kernel ring-buffer consumer so
/// telemetry ingestion never stalls under triage load or API latency.
pub struct TriageDispatcher {
    tx: Option<mpsc::Sender<TriageJob>>,
    sd_tx: watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

async fn flush_queued_job(job: TriageJob, sinks: &MultiSink, metrics: &SentinelMetrics) {
    metrics.inc_triage("dropped");
    if job.wants_alert {
        let alert = &job.alert;
        metrics.inc_alert(&alert.rule_id, &alert.severity, &alert.event.host);
        if let Err(e) = sinks.emit_alert(alert).await {
            metrics.inc_sink_error();
            log::error!("emit queued alert during shutdown failed: {e:#}");
        }
    }
}

impl TriageDispatcher {
    pub fn spawn(
        triage: Arc<ClaudeTriage>,
        sinks: Arc<MultiSink>,
        metrics: Arc<SentinelMetrics>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<TriageJob>(TRIAGE_QUEUE_CAPACITY);
        let (sd_tx, mut sd_rx) = watch::channel(false);

        let handle = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(TRIAGE_MAX_CONCURRENCY));
            let mut tasks = tokio::task::JoinSet::new();

            while let Some(job) = rx.recv().await {
                // Reap completed worker tasks continuously so JoinSet memory stays O(concurrency).
                while tasks.try_join_next().is_some() {}

                // Once shutdown begins, stop starting new multi-second Claude API calls and
                // flush remaining queued alerts directly to sinks so no alert is lost.
                if *sd_rx.borrow() {
                    flush_queued_job(job, &sinks, &metrics).await;
                    continue;
                }

                let permit = tokio::select! {
                    biased;
                    res = sd_rx.changed() => {
                        if res.is_err() || *sd_rx.borrow() {
                            flush_queued_job(job, &sinks, &metrics).await;
                            while let Ok(rem) = rx.try_recv() {
                                flush_queued_job(rem, &sinks, &metrics).await;
                            }
                            break;
                        }
                        continue;
                    }
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                if *sd_rx.borrow() {
                    drop(permit);
                    flush_queued_job(job, &sinks, &metrics).await;
                    continue;
                }

                let triage = Arc::clone(&triage);
                let sinks = Arc::clone(&sinks);
                let metrics = Arc::clone(&metrics);
                tasks.spawn(async move {
                    let _permit = permit;
                    let mut alert = *job.alert;
                    match triage.triage(&alert).await {
                        Ok(outcome) => {
                            metrics.inc_triage("ok");
                            alert.triage = Some(outcome);
                        }
                        Err(e) => {
                            metrics.inc_triage("error");
                            log::warn!("triage failed for {}: {e:#}", alert.rule_id);
                        }
                    }
                    if job.wants_alert || alert.triage.is_some() {
                        metrics.inc_alert(&alert.rule_id, &alert.severity, &alert.event.host);
                        if let Err(e) = sinks.emit_alert(&alert).await {
                            metrics.inc_sink_error();
                            log::error!("emit triaged alert failed: {e:#}");
                        }
                    }
                });
            }

            while tasks.join_next().await.is_some() {}
        });

        Self {
            tx: Some(tx),
            sd_tx,
            handle: Some(handle),
        }
    }

    fn try_dispatch(&self, alert: Alert, wants_alert: bool) -> Result<(), Box<Alert>> {
        let Some(ref tx) = self.tx else {
            return Err(Box::new(alert));
        };
        match tx.try_send(TriageJob {
            alert: Box::new(alert),
            wants_alert,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(job))
            | Err(mpsc::error::TrySendError::Closed(job)) => Err(job.alert),
        }
    }

    pub async fn shutdown(&mut self) {
        self.shutdown_with_timeout(TRIAGE_SHUTDOWN_DRAIN).await;
    }

    async fn shutdown_with_timeout(&mut self, timeout: Duration) {
        let _ = self.sd_tx.send(true);
        self.tx.take();
        if let Some(mut handle) = self.handle.take() {
            tokio::select! {
                _ = &mut handle => {}
                _ = tokio::time::sleep(timeout) => {
                    handle.abort();
                    log::warn!("timed out waiting for in-flight triage tasks on shutdown; aborted remaining workers");
                }
            }
        }
    }
}

/// Core single-threaded event processing pipeline owned by the ring-buffer consumer loop.
///
/// Uses a zero-allocation synchronous fast path when `emit_events == false` and an event
/// either matches no rules or all matched rules are suppressed by rate limiting.
pub struct Pipeline {
    enricher: Enricher,
    rules: Arc<RuleEngine>,
    sinks: Arc<MultiSink>,
    suppressor: Arc<AlertSuppressor>,
    metrics: Arc<SentinelMetrics>,
    triage: Option<TriageDispatcher>,
    emit_events: bool,
    match_scratch: Vec<usize>,
    surviving_scratch: Vec<(usize, bool, bool)>,
    /// Per-rule cached Prometheus suppressed counters indexed by `rule_idx`.
    suppressed_counters: Vec<Option<IntCounter>>,
}

impl Pipeline {
    pub fn new(
        enricher: Enricher,
        rules: Arc<RuleEngine>,
        sinks: Arc<MultiSink>,
        suppressor: Arc<AlertSuppressor>,
        metrics: Arc<SentinelMetrics>,
        triage: Option<TriageDispatcher>,
        emit_events: bool,
    ) -> Self {
        metrics.bind_host(enricher.host());
        let rule_count = rules.len();
        Self {
            enricher,
            rules,
            sinks,
            suppressor,
            metrics,
            triage,
            emit_events,
            match_scratch: Vec::with_capacity(8),
            surviving_scratch: Vec::with_capacity(8),
            suppressed_counters: vec![None; rule_count],
        }
    }

    /// Synchronous zero-allocation hot path: updates lineage, increments metrics, evaluates rules,
    /// and applies suppression. Returns `true` when processing is complete (no async work needed).
    #[inline]
    fn try_process_fast(&mut self, raw: &SentinelEvent) -> bool {
        let kind = EventKind::from_u32(raw.kind);

        // ProcessExit evicts exited PIDs cleanly from userspace caches without emitting telemetry.
        if kind == Some(EventKind::ProcessExit) {
            self.enricher.handle_exit(raw.pid);
            return true;
        }

        {
            let view = self.enricher.update_and_view_with_kind(raw, kind);
            match kind {
                Some(k) => self.metrics.inc_event_kind_bound(k),
                // Bucket any unknown event kind to a constant label to prevent cardinality explosion.
                None => self.metrics.inc_event("unknown", view.host()),
            }
            self.rules.matching_indices(&view, &mut self.match_scratch);
        }

        // Filter matched rules through action & rate-limit suppression BEFORE materializing
        // `EnrichedEvent` (massive allocation savings in alerts-only mode during alert bursts).
        self.surviving_scratch.clear();
        if !self.match_scratch.is_empty() {
            let has_triage = self.triage.is_some();
            for i in 0..self.match_scratch.len() {
                let rule_idx = self.match_scratch[i];
                let (wants_alert, wants_triage) = self.rules.rule_actions(rule_idx);
                let will_triage = wants_triage && has_triage;
                if !wants_alert && !will_triage {
                    continue;
                }
                let rule_id = self.rules.rule_id(rule_idx);
                // Apply suppression to BOTH alert and triage-only rules to prevent Claude API cost DoS.
                if !self.suppressor.allow(rule_id, raw.pid, raw.timestamp_ns) {
                    if let Some(slot) = self.suppressed_counters.get_mut(rule_idx) {
                        let counter =
                            slot.get_or_insert_with(|| self.metrics.suppressed_counter(rule_id));
                        counter.inc();
                    } else {
                        self.metrics.inc_suppressed(rule_id);
                    }
                    log::debug!("suppressed alert {rule_id} for pid {}", raw.pid);
                    continue;
                }
                self.surviving_scratch
                    .push((rule_idx, wants_alert, will_triage));
            }
        }

        !self.emit_events && self.surviving_scratch.is_empty()
    }

    /// Cold async path invoked only when `emit_events == true` or at least one unsuppressed alert fired.
    #[cold]
    async fn finish_event_async(&mut self, raw: &SentinelEvent) {
        let event = self.enricher.materialize_from_raw(raw);

        if self.emit_events {
            if let Err(e) = self.sinks.emit_event(&event).await {
                self.metrics.inc_sink_error();
                log::error!("sink emit_event error: {e:#}");
            }
        }

        let surviving_count = self.surviving_scratch.len();
        if surviving_count == 0 {
            return;
        }

        // Move `event` into the final alert (avoiding a full EnrichedEvent clone on single-rule hits).
        let mut owned_event = Some(event);
        for i in 0..surviving_count {
            let (rule_idx, wants_alert, will_triage) = self.surviving_scratch[i];
            let alert_event = if i + 1 == surviving_count {
                owned_event.take().unwrap()
            } else {
                owned_event.as_ref().unwrap().clone()
            };
            let alert = self.rules.build_alert(rule_idx, alert_event);

            if will_triage {
                if let Some(ref dispatcher) = self.triage {
                    match dispatcher.try_dispatch(alert, wants_alert) {
                        Ok(()) => continue,
                        Err(fallback_alert) => {
                            self.metrics.inc_triage("dropped");
                            log::warn!(
                                "triage queue full for {}; emitting alert without triage",
                                fallback_alert.rule_id
                            );
                            if wants_alert {
                                self.emit_alert_now(&fallback_alert).await;
                            }
                            continue;
                        }
                    }
                }
            }

            if wants_alert {
                self.emit_alert_now(&alert).await;
            }
        }
    }

    /// Process a single raw kernel event through enrichment, detection, suppression, triage, and sinks.
    pub async fn process_event(&mut self, raw: &SentinelEvent) {
        if !self.try_process_fast(raw) {
            self.finish_event_async(raw).await;
        }
    }

    async fn emit_alert_now(&self, alert: &Alert) {
        self.metrics
            .inc_alert(&alert.rule_id, &alert.severity, &alert.event.host);
        if let Err(e) = self.sinks.emit_alert(alert).await {
            self.metrics.inc_sink_error();
            log::error!("sink emit_alert error: {e:#}");
        }
    }

    pub async fn process_batch(&mut self, batch: &[SentinelEvent]) {
        for raw in batch {
            if !self.try_process_fast(raw) {
                self.finish_event_async(raw).await;
            }
        }
    }

    pub async fn flush(&self) -> anyhow::Result<()> {
        self.sinks.flush().await
    }

    pub async fn shutdown(&mut self) -> anyhow::Result<()> {
        if let Some(ref mut triage) = self.triage {
            triage.shutdown().await;
        }
        self.sinks.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RateLimitConfig, SuppressionConfig, TriageConfig};
    use crate::event::EnrichedEvent;
    use crate::rules::{Condition, ConditionGroup, Operator, Rule};
    use crate::sinks::EventSink;
    use async_trait::async_trait;
    use sentinel_common::{EventKind, MAX_COMM_LEN, MAX_PATH_LEN};
    use std::collections::HashMap;
    use std::sync::Mutex;

    fn sample_raw() -> SentinelEvent {
        let mut path = [0u8; MAX_PATH_LEN];
        path[..4].copy_from_slice(b"/tmp");
        let mut comm = [0u8; MAX_COMM_LEN];
        comm[..4].copy_from_slice(b"bash");
        SentinelEvent {
            timestamp_ns: 99,
            kind: EventKind::Exec as u32,
            pid: 42,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            path_len: 4,
            comm,
            path,
            ..SentinelEvent::zeroed()
        }
    }

    struct CaptureSink {
        alerts: Arc<Mutex<Vec<Alert>>>,
    }

    #[async_trait]
    impl EventSink for CaptureSink {
        async fn emit_event(&self, _event: &EnrichedEvent) -> anyhow::Result<()> {
            Ok(())
        }

        async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
            self.alerts.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    #[test]
    fn parses_exact_sized_event() {
        let raw = sample_raw();
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw as *const SentinelEvent).cast::<u8>(),
                core::mem::size_of::<SentinelEvent>(),
            )
        };
        let parsed = parse_ring_event(bytes).expect("parse");
        assert_eq!(parsed.pid, 42);
        assert_eq!(parsed.kind, EventKind::Exec as u32);
        assert_eq!(parsed.path_len, 4);
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(parse_ring_event(&[0u8; 8]).is_none());
    }

    #[test]
    fn rejects_oversized_buffer() {
        let raw = sample_raw();
        let mut bytes = vec![0u8; core::mem::size_of::<SentinelEvent>() + 4];
        bytes[..core::mem::size_of::<SentinelEvent>()].copy_from_slice(unsafe {
            core::slice::from_raw_parts(
                (&raw as *const SentinelEvent).cast::<u8>(),
                core::mem::size_of::<SentinelEvent>(),
            )
        });
        assert!(parse_ring_event(&bytes).is_none());
    }

    #[tokio::test]
    async fn triage_only_rules_are_subject_to_suppression() {
        let rules = Arc::new(
            RuleEngine::from_rules(vec![Rule {
                id: "TRIAGE-ONLY".into(),
                title: "triage only".into(),
                description: String::new(),
                severity: "high".into(),
                enabled: true,
                tags: vec![],
                mitre: None,
                conditions: ConditionGroup::Single(Condition {
                    field: "kind".into(),
                    op: Operator::Eq,
                    value: serde_yaml::Value::String("exec".into()),
                }),
                actions: vec!["triage".into()],
            }])
            .unwrap(),
        );
        let suppressor = Arc::new(AlertSuppressor::new(&SuppressionConfig {
            default: RateLimitConfig {
                max_alerts: 1,
                window_secs: 60,
            },
            rules: HashMap::new(),
        }));
        let metrics = Arc::new(SentinelMetrics::new().unwrap());
        let sinks = Arc::new(MultiSink::new(vec![]));
        let triager = Arc::new(ClaudeTriage::with_api_key(
            TriageConfig {
                enabled: true,
                api_url: "http://127.0.0.1:1/unreachable".into(),
                ..TriageConfig::default()
            },
            Some("key".into()),
        ));
        let dispatcher = TriageDispatcher::spawn(triager, Arc::clone(&sinks), Arc::clone(&metrics));

        let mut pipeline = Pipeline::new(
            Enricher::new("h"),
            rules,
            sinks,
            Arc::clone(&suppressor),
            metrics,
            Some(dispatcher),
            false,
        );
        let raw = sample_raw();
        pipeline.process_event(&raw).await;
        pipeline.process_event(&raw).await;
        pipeline.process_event(&raw).await;

        assert_eq!(suppressor.suppressed_total(), 2);
        pipeline.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn triage_dispatcher_shutdown_flushes_queued_alerts_and_aborts_stalled_calls() {
        // TCP listener that accepts connections and intentionally never replies (simulates hung API).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _blackhole = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let captured = Arc::new(Mutex::new(Vec::new()));
        let sinks = Arc::new(MultiSink::new(vec![Box::new(CaptureSink {
            alerts: Arc::clone(&captured),
        })]));
        let metrics = Arc::new(SentinelMetrics::new().unwrap());
        let triager = Arc::new(ClaudeTriage::with_api_key(
            TriageConfig {
                enabled: true,
                api_url: format!("http://{addr}/v1/messages"),
                ..TriageConfig::default()
            },
            Some("key".into()),
        ));
        let mut dispatcher =
            TriageDispatcher::spawn(triager, Arc::clone(&sinks), Arc::clone(&metrics));

        let mut enricher = Enricher::new("h");
        let base_event = enricher.enrich(sample_raw());
        // Enqueue 8 alerts: 4 fill concurrency slots (hung on blackhole), 4 remain queued.
        for i in 0..8u32 {
            let alert = Alert {
                rule_id: format!("R-{i}"),
                title: "t".into(),
                severity: "high".into(),
                description: String::new(),
                tags: vec![],
                mitre: None,
                event: base_event.clone(),
                triage: None,
                timestamp_ns: i as u64,
            };
            dispatcher.try_dispatch(alert, true).unwrap();
        }
        // Let the first 4 tasks acquire concurrency permits and hang on HTTP connect/read.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let start = std::time::Instant::now();
        dispatcher
            .shutdown_with_timeout(Duration::from_millis(120))
            .await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "shutdown must abort stalled triage tasks within timeout"
        );
        // The 4 alerts queued behind the 4 stalled Claude API calls MUST be flushed directly to sinks!
        assert_eq!(
            captured.lock().unwrap().len(),
            4,
            "expected all 4 queued alerts to be flushed to sinks during shutdown"
        );
    }
}
