use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};

use crate::event::{Alert, EnrichedEvent, MitreAttack, TriageOutcome};
use crate::sinks::EventSink;

#[allow(clippy::all)]
pub mod pb {
    tonic::include_proto!("sentinel.v1");
}

use pb::sentinel_ingest_client::SentinelIngestClient;
use pb::{
    Alert as PbAlert, Event as PbEvent, EventBatch, MitreAttack as PbMitre,
    TriageOutcome as PbTriage,
};

const EVENT_QUEUE_CAPACITY: usize = 8192;
const ALERT_QUEUE_CAPACITY: usize = 512;
const EVENT_BATCH_SIZE: usize = 128;
const EVENT_FLUSH_INTERVAL: Duration = Duration::from_millis(25);
const GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const GRPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const GRPC_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

enum EventCmd {
    Event(Box<PbEvent>),
    Flush(Option<oneshot::Sender<()>>),
}

enum AlertCmd {
    Alert(Box<PbAlert>),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchSupport {
    Unknown,
    Supported,
    Unimplemented,
}

pub struct GrpcSink {
    client: SentinelIngestClient<Channel>,
    event_tx: mpsc::Sender<EventCmd>,
    alert_tx: mpsc::Sender<AlertCmd>,
    event_worker: Option<tokio::task::JoinHandle<()>>,
    alert_worker: Option<tokio::task::JoinHandle<()>>,
    error_count: Arc<AtomicU64>,
}

impl GrpcSink {
    pub fn new(endpoint: &str) -> anyhow::Result<Self> {
        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            anyhow::bail!("grpc sink endpoint must use http:// or https://: {endpoint}");
        }
        let uri: Uri = endpoint
            .parse()
            .with_context(|| format!("invalid grpc sink endpoint URI: {endpoint}"))?;
        if uri.authority().is_none() {
            anyhow::bail!("grpc sink endpoint must include a host: {endpoint}");
        }

        let mut ep = Endpoint::from_shared(endpoint.to_string())?
            .connect_timeout(GRPC_CONNECT_TIMEOUT)
            .timeout(GRPC_REQUEST_TIMEOUT)
            .tcp_nodelay(true);
        if endpoint.starts_with("https://") {
            ep = ep
                .tls_config(ClientTlsConfig::new().with_webpki_roots())
                .context("configure gRPC TLS client")?;
        }
        let channel = ep.connect_lazy();

        let client = SentinelIngestClient::new(channel);
        let (event_tx, mut event_rx) = mpsc::channel::<EventCmd>(EVENT_QUEUE_CAPACITY);
        let (alert_tx, mut alert_rx) = mpsc::channel::<AlertCmd>(ALERT_QUEUE_CAPACITY);
        let error_count = Arc::new(AtomicU64::new(0));

        let (event_worker, alert_worker) = if tokio::runtime::Handle::try_current().is_ok() {
            let ev_client = client.clone();
            let ev_errs = Arc::clone(&error_count);
            let ev_handle = tokio::spawn(async move {
                run_event_worker(ev_client, &mut event_rx, ev_errs).await;
            });

            let al_client = client.clone();
            let al_errs = Arc::clone(&error_count);
            let al_handle = tokio::spawn(async move {
                run_alert_worker(al_client, &mut alert_rx, al_errs).await;
            });

            (Some(ev_handle), Some(al_handle))
        } else {
            (None, None)
        };

        Ok(Self {
            client,
            event_tx,
            alert_tx,
            event_worker,
            alert_worker,
            error_count,
        })
    }

    /// Total background RPC errors observed by the gRPC workers.
    pub fn background_errors(&self) -> u64 {
        self.error_count.load(Ordering::Relaxed)
    }

    /// Shared monotonic background RPC error counter for Prometheus synchronization.
    pub fn error_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.error_count)
    }
}

impl Drop for GrpcSink {
    fn drop(&mut self) {
        if let Some(h) = self.event_worker.take() {
            h.abort();
        }
        if let Some(h) = self.alert_worker.take() {
            h.abort();
        }
    }
}

async fn run_event_worker(
    mut client: SentinelIngestClient<Channel>,
    rx: &mut mpsc::Receiver<EventCmd>,
    errors: Arc<AtomicU64>,
) {
    let mut batch: Vec<PbEvent> = Vec::with_capacity(EVENT_BATCH_SIZE);
    let mut interval = tokio::time::interval(EVENT_FLUSH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut batch_support = BatchSupport::Unknown;

    loop {
        tokio::select! {
            cmd = rx.recv() => {
                match cmd {
                    Some(EventCmd::Event(ev)) => {
                        batch.push(*ev);
                        while batch.len() < EVENT_BATCH_SIZE {
                            match rx.try_recv() {
                                Ok(EventCmd::Event(next)) => batch.push(*next),
                                Ok(EventCmd::Flush(ack)) => {
                                    flush_batch(
                                        &mut client,
                                        &mut batch,
                                        &mut batch_support,
                                        &errors,
                                    )
                                    .await;
                                    if let Some(tx) = ack {
                                        let _ = tx.send(());
                                    }
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= EVENT_BATCH_SIZE {
                            flush_batch(&mut client, &mut batch, &mut batch_support, &errors).await;
                        }
                    }
                    Some(EventCmd::Flush(ack)) => {
                        flush_batch(&mut client, &mut batch, &mut batch_support, &errors).await;
                        if let Some(tx) = ack {
                            let _ = tx.send(());
                        }
                    }
                    None => {
                        flush_batch(&mut client, &mut batch, &mut batch_support, &errors).await;
                        break;
                    }
                }
            }
            _ = interval.tick(), if !batch.is_empty() => {
                flush_batch(&mut client, &mut batch, &mut batch_support, &errors).await;
            }
        }
    }
}

async fn flush_batch(
    client: &mut SentinelIngestClient<Channel>,
    batch: &mut Vec<PbEvent>,
    batch_support: &mut BatchSupport,
    errors: &AtomicU64,
) {
    if batch.is_empty() {
        return;
    }
    let events = std::mem::replace(batch, Vec::with_capacity(EVENT_BATCH_SIZE));
    let count = events.len();

    match *batch_support {
        BatchSupport::Supported => {
            // Zero-copy move once server support for PublishEventBatch is confirmed.
            if let Err(e) = client
                .publish_event_batch(tonic::Request::new(EventBatch { events }))
                .await
            {
                errors.fetch_add(1, Ordering::Relaxed);
                log::warn!("grpc batch publish failed ({count} events): {e}");
            }
            return;
        }
        BatchSupport::Unknown => {
            match client
                .publish_event_batch(tonic::Request::new(EventBatch {
                    events: events.clone(),
                }))
                .await
            {
                Ok(_) => {
                    *batch_support = BatchSupport::Supported;
                    return;
                }
                Err(status) if status.code() == tonic::Code::Unimplemented => {
                    log::info!(
                        "gRPC server does not implement PublishEventBatch; falling back to PublishEvent"
                    );
                    *batch_support = BatchSupport::Unimplemented;
                }
                Err(e) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                    log::warn!("grpc batch publish failed ({count} events): {e}");
                    return;
                }
            }
        }
        BatchSupport::Unimplemented => {}
    }

    for ev in events {
        if let Err(e) = client.publish_event(tonic::Request::new(ev)).await {
            errors.fetch_add(1, Ordering::Relaxed);
            log::warn!("grpc unary publish_event failed: {e}");
            break;
        }
    }
}

async fn run_alert_worker(
    mut client: SentinelIngestClient<Channel>,
    rx: &mut mpsc::Receiver<AlertCmd>,
    errors: Arc<AtomicU64>,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            AlertCmd::Alert(alert) => {
                if let Err(e) = client.publish_alert(tonic::Request::new(*alert)).await {
                    errors.fetch_add(1, Ordering::Relaxed);
                    log::warn!("grpc publish_alert failed: {e}");
                }
            }
            AlertCmd::Flush(ack) => {
                let _ = ack.send(());
            }
        }
    }
}

pub(crate) fn event_to_pb(event: &EnrichedEvent) -> PbEvent {
    let dst_addr = if event.addr_family == Some(sentinel_common::AF_INET) {
        event
            .dst_addr
            .as_ref()
            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
            .map(u32::from)
            .unwrap_or(0)
    } else {
        0
    };

    PbEvent {
        kind: event.kind.clone(),
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        gid: event.gid,
        timestamp_ns: event.timestamp_ns,
        comm: event.comm.clone(),
        path: event.path.clone(),
        dst_addr,
        dst_port: event.dst_port.unwrap_or(0) as u32,
        flags: event.flags,
        lineage: event.lineage.clone(),
        host: event.host.clone(),
        parent_comm: event.parent_comm.clone(),
        addr_family: event.addr_family.unwrap_or(0) as u32,
        dst_addr_v6: if event.addr_family == Some(sentinel_common::AF_INET6) {
            event.dst_addr.clone().unwrap_or_default()
        } else {
            String::new()
        },
        container_id: event.container_id.clone().unwrap_or_default(),
        pod_name: event.pod_name.clone().unwrap_or_default(),
        pod_namespace: event.pod_namespace.clone().unwrap_or_default(),
        pod_image: event.pod_image.clone().unwrap_or_default(),
    }
}

fn mitre_to_pb(m: &MitreAttack) -> PbMitre {
    PbMitre {
        tactic: m.tactic.clone(),
        technique: m.technique.clone(),
        subtechnique: m.subtechnique.clone().unwrap_or_default(),
    }
}

fn triage_to_pb(t: &TriageOutcome) -> PbTriage {
    PbTriage {
        severity: t.severity.clone(),
        summary: t.summary.clone(),
        reasoning: t.reasoning.clone(),
        mitre: t.mitre.clone(),
        remediation: t.remediation.clone(),
        false_positive_likelihood: t.false_positive_likelihood,
    }
}

pub(crate) fn alert_to_pb(alert: &Alert) -> PbAlert {
    PbAlert {
        rule_id: alert.rule_id.clone(),
        title: alert.title.clone(),
        severity: alert.severity.clone(),
        description: alert.description.clone(),
        tags: alert.tags.clone(),
        event: Some(event_to_pb(&alert.event)),
        timestamp_ns: alert.timestamp_ns,
        host: alert.event.host.clone(),
        mitre: alert.mitre.as_ref().map(mitre_to_pb),
        triage: alert.triage.as_ref().map(triage_to_pb),
    }
}

#[async_trait]
impl EventSink for GrpcSink {
    async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()> {
        let pb = Box::new(event_to_pb(event));
        match self.event_tx.try_send(EventCmd::Event(pb)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                anyhow::bail!("grpc event batch queue full ({EVENT_QUEUE_CAPACITY})")
            }
            Err(mpsc::error::TrySendError::Closed(EventCmd::Event(pb))) => {
                let mut client = self.client.clone();
                let _ = client.publish_event(tonic::Request::new(*pb)).await?;
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
        }
    }

    async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        let pb = Box::new(alert_to_pb(alert));
        match self.alert_tx.try_send(AlertCmd::Alert(pb)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                anyhow::bail!("grpc alert queue full ({ALERT_QUEUE_CAPACITY})")
            }
            Err(mpsc::error::TrySendError::Closed(AlertCmd::Alert(pb))) => {
                let mut client = self.client.clone();
                let _ = client.publish_alert(tonic::Request::new(*pb)).await?;
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
        }
    }

    /// Periodic flush is non-blocking and zero-allocation for `GrpcSink`,
    /// ensuring a slow/unreachable gRPC server never stalls the eBPF ring-buffer consumer.
    async fn flush(&self) -> anyhow::Result<()> {
        let _ = self.event_tx.try_send(EventCmd::Flush(None));
        Ok(())
    }

    /// Bounded concurrent drain invoked on graceful shutdown.
    async fn shutdown(&self) -> anyhow::Result<()> {
        let ev_drain = async {
            let (tx, rx) = oneshot::channel();
            if self.event_tx.send(EventCmd::Flush(Some(tx))).await.is_ok() {
                let _ = rx.await;
            }
        };
        let al_drain = async {
            let (tx, rx) = oneshot::channel();
            if self.alert_tx.send(AlertCmd::Flush(tx)).await.is_ok() {
                let _ = rx.await;
            }
        };
        if tokio::time::timeout(GRPC_SHUTDOWN_TIMEOUT, async {
            tokio::join!(ev_drain, al_drain);
        })
        .await
        .is_err()
        {
            log::warn!("grpc sink shutdown drain timed out after {GRPC_SHUTDOWN_TIMEOUT:?}");
        }
        Ok(())
    }

    fn background_error_counter(&self) -> Option<Arc<AtomicU64>> {
        Some(self.error_counter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::sentinel_ingest_server::{SentinelIngest, SentinelIngestServer};
    use pb::StreamAck;
    use sentinel_common::{AF_INET, AF_INET6};
    use std::sync::Mutex;
    use tokio::sync::watch;
    use tonic::{Request, Response, Status, Streaming};

    #[derive(Clone, Default)]
    struct MockIngest {
        events: Arc<Mutex<Vec<PbEvent>>>,
        alerts: Arc<Mutex<Vec<PbAlert>>>,
        batch_calls: Arc<AtomicU64>,
        reject_batch: bool,
    }

    #[tonic::async_trait]
    impl SentinelIngest for MockIngest {
        async fn publish_event(
            &self,
            request: Request<PbEvent>,
        ) -> Result<Response<StreamAck>, Status> {
            self.events.lock().unwrap().push(request.into_inner());
            Ok(Response::new(StreamAck { received: 1 }))
        }

        async fn publish_event_batch(
            &self,
            request: Request<EventBatch>,
        ) -> Result<Response<StreamAck>, Status> {
            self.batch_calls.fetch_add(1, Ordering::Relaxed);
            if self.reject_batch {
                return Err(Status::unimplemented("batch unsupported"));
            }
            let batch = request.into_inner();
            let n = batch.events.len() as u64;
            self.events.lock().unwrap().extend(batch.events);
            Ok(Response::new(StreamAck { received: n }))
        }

        async fn stream_events(
            &self,
            _request: Request<Streaming<PbEvent>>,
        ) -> Result<Response<StreamAck>, Status> {
            Ok(Response::new(StreamAck { received: 0 }))
        }

        async fn publish_alert(
            &self,
            request: Request<PbAlert>,
        ) -> Result<Response<StreamAck>, Status> {
            self.alerts.lock().unwrap().push(request.into_inner());
            Ok(Response::new(StreamAck { received: 1 }))
        }

        async fn stream_alerts(
            &self,
            _request: Request<Streaming<PbAlert>>,
        ) -> Result<Response<StreamAck>, Status> {
            Ok(Response::new(StreamAck { received: 0 }))
        }
    }

    fn sample_event(family: u8, addr: &str) -> EnrichedEvent {
        EnrichedEvent {
            kind: "connect".into(),
            pid: 99,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            timestamp_ns: 123,
            timestamp: None,
            comm: "curl".into(),
            parent_comm: "bash".into(),
            path: String::new(),
            addr_family: Some(family),
            dst_addr: Some(addr.into()),
            dst_port: Some(443),
            flags: 0,
            lineage: vec!["bash".into()],
            host: "node-1".into(),
            container_id: Some("cid123".into()),
            pod_name: Some("pod-a".into()),
            pod_namespace: Some("ml".into()),
            pod_image: Some("pytorch:latest".into()),
        }
    }

    #[test]
    fn converts_ipv4_ipv6_and_full_alert_to_protobuf() {
        let pb4 = event_to_pb(&sample_event(AF_INET, "10.0.1.5"));
        assert_eq!(
            pb4.dst_addr,
            u32::from(std::net::Ipv4Addr::new(10, 0, 1, 5))
        );
        assert!(pb4.dst_addr_v6.is_empty());
        assert_eq!(pb4.pod_name, "pod-a");

        let pb6 = event_to_pb(&sample_event(AF_INET6, "2001:db8::1"));
        assert_eq!(pb6.dst_addr, 0);
        assert_eq!(pb6.dst_addr_v6, "2001:db8::1");

        let alert = Alert {
            rule_id: "R1".into(),
            title: "Reverse shell".into(),
            severity: "critical".into(),
            description: "desc".into(),
            tags: vec!["exec".into()],
            mitre: Some(MitreAttack {
                tactic: "Execution".into(),
                technique: "T1059".into(),
                subtechnique: Some("T1059.004".into()),
            }),
            event: sample_event(AF_INET, "10.0.1.5"),
            triage: Some(TriageOutcome {
                severity: "critical".into(),
                summary: "confirmed".into(),
                reasoning: "nc->bash".into(),
                mitre: vec!["T1059.004".into()],
                remediation: vec!["isolate".into()],
                false_positive_likelihood: 0.01,
            }),
            timestamp_ns: 999,
        };
        let pb_alert = alert_to_pb(&alert);
        let mitre = pb_alert.mitre.expect("mitre");
        assert_eq!(mitre.technique, "T1059");
        assert_eq!(mitre.subtechnique, "T1059.004");
        let triage = pb_alert.triage.expect("triage");
        assert_eq!(triage.summary, "confirmed");
        assert_eq!(triage.remediation, vec!["isolate"]);
    }

    #[tokio::test]
    async fn validates_uri_and_configures_https_tls() {
        assert!(GrpcSink::new("ftp://example.com:50051").is_err());
        assert!(GrpcSink::new("http://").is_err());
        assert!(GrpcSink::new("not a uri").is_err());

        // HTTPS endpoint should construct with webpki TLS roots without error.
        let tls_sink = GrpcSink::new("https://ingest.example.com:443").expect("https tls sink");
        assert!(tls_sink.background_error_counter().is_some());
    }

    #[tokio::test]
    async fn grpc_sink_splits_large_batches_delivers_alerts_and_falls_back() {
        for reject_batch in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let mock = MockIngest {
                reject_batch,
                ..MockIngest::default()
            };
            let ev_ref = Arc::clone(&mock.events);
            let al_ref = Arc::clone(&mock.alerts);
            let calls_ref = Arc::clone(&mock.batch_calls);
            let (sd_tx, mut sd_rx) = watch::channel(false);

            let srv = tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(SentinelIngestServer::new(mock))
                    .serve_with_incoming_shutdown(incoming, async move {
                        let _ = sd_rx.changed().await;
                    })
                    .await
                    .unwrap();
            });

            let sink = GrpcSink::new(&format!("http://{addr}")).unwrap();
            let ev = sample_event(AF_INET, "10.0.0.1");
            // 135 events exceeds EVENT_BATCH_SIZE (128), exercising multi-batch splitting + zero-copy Supported path
            let total = if reject_batch { 5 } else { 135 };
            for _ in 0..total {
                sink.emit_event(&ev).await.unwrap();
            }
            let alert = Alert {
                rule_id: "R1".into(),
                title: "alert".into(),
                severity: "high".into(),
                description: "d".into(),
                tags: vec!["t".into()],
                mitre: None,
                event: ev,
                triage: None,
                timestamp_ns: 123,
            };
            sink.emit_alert(&alert).await.unwrap();
            sink.shutdown().await.unwrap();

            assert_eq!(ev_ref.lock().unwrap().len(), total);
            assert_eq!(al_ref.lock().unwrap().len(), 1);
            assert_eq!(sink.background_errors(), 0);
            if !reject_batch {
                assert!(calls_ref.load(Ordering::Relaxed) >= 2);
            }

            let _ = sd_tx.send(true);
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unreachable_endpoint_increments_background_error_counter() {
        // Bind and immediately drop a port so TCP connect fails fast with ECONNREFUSED.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let sink = GrpcSink::new(&format!("http://{addr}")).unwrap();
        sink.emit_event(&sample_event(AF_INET, "10.0.0.1"))
            .await
            .unwrap();
        sink.shutdown().await.unwrap();
        assert!(sink.background_errors() >= 1);
    }
}
