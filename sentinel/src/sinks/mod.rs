mod grpc;
mod ndjson;
mod stdout;

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use async_trait::async_trait;

use crate::config::SinkConfig;
use crate::event::{Alert, EnrichedEvent};

pub use grpc::GrpcSink;
pub use ndjson::NdjsonSink;
pub use stdout::StdoutSink;

#[async_trait]
pub trait EventSink: Send + Sync {
    async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()>;
    async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()>;
    async fn flush(&self) -> anyhow::Result<()> {
        Ok(())
    }
    async fn shutdown(&self) -> anyhow::Result<()> {
        self.flush().await
    }
    /// Optional monotonic background error counter (e.g. async gRPC worker failures)
    /// that [`crate::metrics::SentinelMetrics`] folds into `sentinel_sink_errors_total`.
    fn background_error_counter(&self) -> Option<Arc<AtomicU64>> {
        None
    }
}

pub fn build_sinks(configs: &[SinkConfig]) -> anyhow::Result<Vec<Box<dyn EventSink>>> {
    let mut sinks: Vec<Box<dyn EventSink>> = Vec::with_capacity(configs.len());
    for cfg in configs {
        let sink: Box<dyn EventSink> = match cfg {
            SinkConfig::Stdout => Box::new(StdoutSink::new()),
            SinkConfig::Ndjson { path } => Box::new(NdjsonSink::new(path)?),
            SinkConfig::Grpc { endpoint } => Box::new(GrpcSink::new(endpoint)?),
        };
        sinks.push(sink);
    }
    Ok(sinks)
}

pub struct MultiSink {
    sinks: Vec<Box<dyn EventSink>>,
}

impl MultiSink {
    pub fn new(sinks: Vec<Box<dyn EventSink>>) -> Self {
        Self { sinks }
    }

    /// Return monotonic background error counters exposed by child sinks (e.g. `GrpcSink`).
    pub fn background_error_counters(&self) -> Vec<Arc<AtomicU64>> {
        self.sinks
            .iter()
            .filter_map(|s| s.background_error_counter())
            .collect()
    }

    /// Deliver `event` to every configured sink independently so one failing sink
    /// never suppresses delivery to other sinks.
    pub async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for sink in &self.sinks {
            if let Err(e) = sink.emit_event(event).await {
                if first_err.is_none() {
                    first_err = Some(e);
                } else {
                    log::error!("additional sink emit_event error: {e:#}");
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Deliver `alert` to every configured sink independently.
    pub async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for sink in &self.sinks {
            if let Err(e) = sink.emit_alert(alert).await {
                if first_err.is_none() {
                    first_err = Some(e);
                } else {
                    log::error!("additional sink emit_alert error: {e:#}");
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn flush(&self) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for sink in &self.sinks {
            if let Err(e) = sink.flush().await {
                if first_err.is_none() {
                    first_err = Some(e);
                } else {
                    log::error!("additional sink flush error: {e:#}");
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for sink in &self.sinks {
            if let Err(e) = sink.shutdown().await {
                if first_err.is_none() {
                    first_err = Some(e);
                } else {
                    log::error!("additional sink shutdown error: {e:#}");
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}
