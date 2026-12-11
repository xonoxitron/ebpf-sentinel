//! Reference SOAR ingest server that receives sentinel events and alerts over gRPC.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::time::Duration;

use tokio::sync::watch;
use tokio_stream::StreamExt;
use tonic::{transport::Server, Request, Response, Status, Streaming};

#[allow(clippy::all)]
pub mod pb {
    tonic::include_proto!("sentinel.v1");
}

use pb::sentinel_ingest_server::{SentinelIngest, SentinelIngestServer};
use pb::{Alert, Event, EventBatch, StreamAck};

const MAX_BATCH_EVENTS: usize = 1024;
const MAX_DECODING_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONCURRENCY_PER_CONN: usize = 64;

struct IngestService {
    shutdown: watch::Receiver<bool>,
}

impl IngestService {
    fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self { shutdown }
    }
}

/// Write `input` into `out`, replacing control characters to prevent log forging and ANSI injection.
fn push_sanitized(out: &mut String, input: &str) {
    out.reserve(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
}

fn format_event_line(event: &Event, out: &mut String) {
    out.push_str("EVENT kind=");
    push_sanitized(out, &event.kind);
    let _ = write!(out, " pid={} comm=", event.pid);
    push_sanitized(out, &event.comm);
    out.push_str(" parent_comm=");
    push_sanitized(out, &event.parent_comm);
    out.push('\n');
}

fn format_alert_block(alert: &Alert, out: &mut String) {
    out.push_str("ALERT [");
    push_sanitized(out, &alert.rule_id);
    out.push_str("] ");
    push_sanitized(out, &alert.title);
    out.push_str(" severity=");
    push_sanitized(out, &alert.severity);
    out.push('\n');
    if let Some(ref triage) = alert.triage {
        out.push_str("  triage: ");
        push_sanitized(out, &triage.summary);
        let _ = writeln!(out, " (fp={:.2})", triage.false_positive_likelihood);
        for step in &triage.remediation {
            out.push_str("    - ");
            push_sanitized(out, step);
            out.push('\n');
        }
    }
}

fn write_stdout_safe(buf: &[u8]) {
    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(buf);
}

fn write_stderr_safe(buf: &[u8]) {
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(buf);
}

#[tonic::async_trait]
impl SentinelIngest for IngestService {
    async fn publish_event(&self, request: Request<Event>) -> Result<Response<StreamAck>, Status> {
        let mut buf = String::with_capacity(128);
        format_event_line(&request.into_inner(), &mut buf);
        write_stdout_safe(buf.as_bytes());
        Ok(Response::new(StreamAck { received: 1 }))
    }

    async fn publish_event_batch(
        &self,
        request: Request<EventBatch>,
    ) -> Result<Response<StreamAck>, Status> {
        let batch = request.into_inner();
        if batch.events.len() > MAX_BATCH_EVENTS {
            return Err(Status::invalid_argument(format!(
                "batch size {} exceeds maximum of {MAX_BATCH_EVENTS}",
                batch.events.len()
            )));
        }
        let count = batch.events.len() as u64;
        let mut buf = String::with_capacity(batch.events.len() * 80);
        for event in &batch.events {
            format_event_line(event, &mut buf);
        }
        write_stdout_safe(buf.as_bytes());
        Ok(Response::new(StreamAck { received: count }))
    }

    async fn stream_events(
        &self,
        request: Request<Streaming<Event>>,
    ) -> Result<Response<StreamAck>, Status> {
        let mut stream = request.into_inner();
        let mut shutdown = self.shutdown.clone();
        let mut count = 0u64;
        let mut buf = String::with_capacity(256);
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                item = stream.next() => {
                    match item {
                        Some(event) => {
                            buf.clear();
                            format_event_line(&event?, &mut buf);
                            write_stdout_safe(buf.as_bytes());
                            count += 1;
                        }
                        None => break,
                    }
                }
            }
        }
        Ok(Response::new(StreamAck { received: count }))
    }

    async fn publish_alert(&self, request: Request<Alert>) -> Result<Response<StreamAck>, Status> {
        let mut buf = String::with_capacity(256);
        format_alert_block(&request.into_inner(), &mut buf);
        write_stderr_safe(buf.as_bytes());
        Ok(Response::new(StreamAck { received: 1 }))
    }

    async fn stream_alerts(
        &self,
        request: Request<Streaming<Alert>>,
    ) -> Result<Response<StreamAck>, Status> {
        let mut stream = request.into_inner();
        let mut shutdown = self.shutdown.clone();
        let mut count = 0u64;
        let mut buf = String::with_capacity(256);
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                item = stream.next() => {
                    match item {
                        Some(alert) => {
                            buf.clear();
                            format_alert_block(&alert?, &mut buf);
                            write_stderr_safe(buf.as_bytes());
                            count += 1;
                        }
                        None => break,
                    }
                }
            }
        }
        Ok(Response::new(StreamAck { received: count }))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let addr = std::env::var("SENTINEL_GRPC_ADDR").unwrap_or_else(|_| "127.0.0.1:50051".into());
    let addr = addr.parse()?;

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (sd_tx, sd_rx) = watch::channel(false);

    write_stdout_safe(format!("sentinel gRPC ingest listening on {addr}\n").as_bytes());
    Server::builder()
        .tcp_nodelay(true)
        .concurrency_limit_per_connection(MAX_CONCURRENCY_PER_CONN)
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .add_service(
            SentinelIngestServer::new(IngestService::new(sd_rx))
                .max_decoding_message_size(MAX_DECODING_MESSAGE_BYTES),
        )
        .serve_with_shutdown(addr, async move {
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
            let _ = sd_tx.send(true);
            write_stdout_safe(b"sentinel gRPC ingest shutting down\n");
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb::sentinel_ingest_client::SentinelIngestClient;
    use pb::TriageOutcome;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

    #[test]
    fn sanitizes_control_and_ansi_escape_sequences_in_place() {
        let mut out = String::new();
        push_sanitized(&mut out, "evil\x1b[31m\nfake ALERT");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\n'));

        out.clear();
        format_alert_block(
            &Alert {
                rule_id: "R1\n".into(),
                title: "Bad\x1b[0m".into(),
                severity: "high".into(),
                triage: Some(TriageOutcome {
                    summary: "ok\r\n".into(),
                    remediation: vec!["kill\t-9".into()],
                    false_positive_likelihood: 0.1,
                    ..TriageOutcome::default()
                }),
                ..Alert::default()
            },
            &mut out,
        );
        assert!(!out.contains('\x1b'));
        assert!(out.contains("ALERT [R1 ] Bad [0m severity=high"));
        assert!(out.contains("triage: ok   (fp=0.10)"));
    }

    #[tokio::test]
    async fn handles_unary_batch_and_stream_rpcs_with_graceful_shutdown() {
        let (_sd_tx, sd_rx) = watch::channel(false);
        let svc = IngestService::new(sd_rx);

        let ev_ack = svc
            .publish_event(Request::new(Event {
                kind: "exec".into(),
                pid: 42,
                comm: "bash".into(),
                ..Event::default()
            }))
            .await
            .unwrap();
        assert_eq!(ev_ack.into_inner().received, 1);

        let al_ack = svc
            .publish_alert(Request::new(Alert {
                rule_id: "R1".into(),
                title: "t".into(),
                severity: "high".into(),
                ..Alert::default()
            }))
            .await
            .unwrap();
        assert_eq!(al_ack.into_inner().received, 1);

        let ok = svc
            .publish_event_batch(Request::new(EventBatch {
                events: vec![Event::default(); 3],
            }))
            .await
            .expect("valid batch");
        assert_eq!(ok.into_inner().received, 3);

        let too_big = svc
            .publish_event_batch(Request::new(EventBatch {
                events: vec![Event::default(); MAX_BATCH_EVENTS + 1],
            }))
            .await;
        assert_eq!(too_big.unwrap_err().code(), tonic::Code::InvalidArgument);

        // End-to-end streaming RPC + shutdown cancellation test over loopback TCP
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = TcpListenerStream::new(listener);
        let (srv_sd_tx, mut srv_sd_rx) = watch::channel(false);
        let svc_sd_rx = srv_sd_rx.clone();

        let srv = tokio::spawn(async move {
            Server::builder()
                .add_service(SentinelIngestServer::new(IngestService::new(svc_sd_rx)))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = srv_sd_rx.changed().await;
                })
                .await
                .unwrap();
        });

        let mut client = SentinelIngestClient::connect(format!("http://{addr}"))
            .await
            .unwrap();

        // Stream 2 alerts and close cleanly
        let alerts = tokio_stream::iter(vec![Alert::default(), Alert::default()]);
        let al_stream_ack = client.stream_alerts(alerts).await.unwrap().into_inner();
        assert_eq!(al_stream_ack.received, 2);

        // Open an event stream that stays open, send 1 event, then trigger server shutdown
        let (ev_tx, ev_rx) = mpsc::channel::<Event>(4);
        ev_tx.send(Event::default()).await.unwrap();
        let mut client2 = client.clone();
        let stream_task = tokio::spawn(async move {
            client2
                .stream_events(ReceiverStream::new(ev_rx))
                .await
                .unwrap()
                .into_inner()
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = srv_sd_tx.send(true);
        let ev_stream_ack = tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("stream must terminate on shutdown")
            .unwrap();
        assert_eq!(ev_stream_ack.received, 1);
        drop(ev_tx);
        srv.await.unwrap();
    }
}
