use std::path::PathBuf;
use std::sync::atomic::{fence, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use sentinel_common::SentinelEvent;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::watch;

use sentinel::config::Config;
use sentinel::enricher::Enricher;
use sentinel::k8s::K8sMetadataCache;
use sentinel::loader::{raise_memlock_limit, ProbeLoader};
use sentinel::metrics::{serve_metrics_with_shutdown, SentinelMetrics};
use sentinel::pipeline::{parse_ring_event, Pipeline, TriageDispatcher};
use sentinel::rules::RuleEngine;
use sentinel::sinks::{build_sinks, MultiSink};
use sentinel::suppress::AlertSuppressor;
use sentinel::triage::ClaudeTriage;

const DEFAULT_CONFIG_PATH: &str = "config/sentinel.yaml";
/// Maximum ring-buffer records drained per epoll wakeup before yielding to signal/timer checks.
const RING_BATCH_SIZE: usize = 512;
/// Maximum remaining ring-buffer records drained after probe detach on shutdown.
const SHUTDOWN_DRAIN_CAP: usize = RING_BATCH_SIZE * 4;
/// Periodic flush & kernel-stats sync cadence (alerts always flush immediately).
const SINK_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Parser)]
#[command(name = "sentinel", about = "eBPF Linux endpoint detection agent")]
struct Opt {
    /// Path to agent configuration YAML (defaults to config/sentinel.yaml if present)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Alerts-only mode: do not stream raw telemetry events to sinks
    #[arg(long, visible_alias = "alerts-only")]
    no_emit_events: bool,

    /// Disable Claude-powered alert triage even if configured
    #[arg(long)]
    no_triage: bool,
}

fn load_config(explicit: Option<&PathBuf>) -> anyhow::Result<Config> {
    let mut config = match explicit {
        Some(path) => {
            if !path.exists() {
                anyhow::bail!("specified config file does not exist: {}", path.display());
            }
            Config::load(path)?
        }
        None => {
            let default_path = PathBuf::from(DEFAULT_CONFIG_PATH);
            if default_path.exists() {
                Config::load(&default_path)?
            } else {
                log::warn!(
                    "default config {} not found, using built-in defaults",
                    default_path.display()
                );
                Config::default()
            }
        }
    };
    config.normalize();
    config.validate()?;
    Ok(config)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let config = load_config(opt.config.as_ref())?;
    let emit_events = config.emit_events && !opt.no_emit_events;

    let rules = Arc::new(RuleEngine::load_from_config(&config)?);
    let sinks = Arc::new(MultiSink::new(build_sinks(&config.sinks)?));
    let triage = Arc::new(ClaudeTriage::new(config.triage.clone()));
    let host = config.host.clone();
    let triage_enabled = triage.enabled() && !opt.no_triage;

    let k8s_cache = if config.k8s.enabled {
        let cache = Arc::new(K8sMetadataCache::new(config.k8s.clone()));
        let refresh = Arc::clone(&cache);
        tokio::spawn(async move {
            refresh.refresh_loop().await;
        });
        Some(cache)
    } else {
        None
    };

    // Seed userspace process lineage BEFORE attaching kernel tracepoints so the very first
    // ring-buffer events already resolve parent_comm and ancestor chains.
    let mut enricher = Enricher::new(host.clone());
    if let Some(cache) = k8s_cache {
        enricher = enricher.with_k8s(cache);
    }

    raise_memlock_limit();

    // Race-free startup sequence: load ELF + populate maps + configure self-PID filter + seed
    // /proc BEFORE attaching any kernel tracepoints.
    let mut loader = ProbeLoader::load_unattached()?;
    let monitored_count = loader.populate_monitored_paths(&config.monitored_paths)?;
    let filter_readonly_open = !emit_events && !rules.watches_open_events();
    loader.configure_filter(monitored_count, true, true, filter_readonly_open)?;
    loader.seed_process_tree()?;
    loader.attach_all()?;

    let ring_buf = loader.ring_buf()?;
    let stats_reader = match loader.stats_reader() {
        Ok(reader) => Some(Arc::new(reader)),
        Err(e) => {
            log::warn!("could not open kernel STATS map: {e:#}");
            None
        }
    };

    let suppressor = Arc::new(AlertSuppressor::new(&config.suppression));
    let metrics = Arc::new(SentinelMetrics::new()?);
    metrics.bind_host(&host);
    if let Some(reader) = stats_reader {
        metrics.attach_kernel_stats(reader);
    }
    for counter in sinks.background_error_counters() {
        metrics.attach_sink_error_source(counter);
    }

    let triage_dispatcher = if triage_enabled {
        Some(TriageDispatcher::spawn(
            Arc::clone(&triage),
            Arc::clone(&sinks),
            Arc::clone(&metrics),
        ))
    } else {
        None
    };

    let (metrics_sd_tx, metrics_sd_rx) = watch::channel(false);
    let metrics_handle = if config.metrics.enabled {
        let listen = config.metrics.listen.clone();
        let metrics_server = Arc::clone(&metrics);
        Some(tokio::spawn(async move {
            if let Err(e) = serve_metrics_with_shutdown(listen, metrics_server, metrics_sd_rx).await
            {
                log::error!("metrics server failed: {e:#}");
            }
        }))
    } else {
        None
    };

    let mut pipeline = Pipeline::new(
        enricher,
        rules,
        sinks,
        suppressor,
        Arc::clone(&metrics),
        triage_dispatcher,
        emit_events,
    );

    // Epoll-driven ring-buffer consumer: zero idle CPU and sub-microsecond wakeup latency.
    let mut async_ring = AsyncFd::with_interest(ring_buf, Interest::READABLE)?;
    let mut batch: Vec<SentinelEvent> = Vec::with_capacity(RING_BATCH_SIZE);
    let mut flush_tick = tokio::time::interval(SINK_FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    log::info!(
        "sentinel running on {} (emit_events={}, triage={}, filter_readonly_open={})",
        host,
        emit_events,
        triage_enabled,
        filter_readonly_open
    );

    loop {
        tokio::select! {
            biased;

            _ = sigint.recv() => {
                log::info!("SIGINT received; shutting down");
                break;
            }
            _ = sigterm.recv() => {
                log::info!("SIGTERM received; shutting down");
                break;
            }
            // Placed above `async_ring` so sustained high-rate bursts cannot starve periodic
            // sink flushing, kernel drop-counter sync, or EPOLLET safety sweep.
            _ = flush_tick.tick() => {
                drain_ring_batch(async_ring.get_mut(), &mut batch, &metrics, RING_BATCH_SIZE);
                if !batch.is_empty() {
                    pipeline.process_batch(&batch).await;
                }
                if emit_events {
                    if let Err(e) = pipeline.flush().await {
                        metrics.inc_sink_error();
                        log::error!("periodic sink flush error: {e:#}");
                    }
                }
                metrics.sync_kernel_stats();
            }
            ready = async_ring.readable_mut() => {
                let mut guard = ready?;
                let mut drained = drain_ring_batch(
                    guard.get_inner_mut(),
                    &mut batch,
                    &metrics,
                    RING_BATCH_SIZE,
                );
                if drained {
                    // Full StoreLoad barrier closes the EPOLLET + BPF adaptive-wakeup Dekker race
                    // before clearing readiness: if a producer committed just as we updated
                    // consumer_pos, this second check catches it immediately.
                    fence(Ordering::SeqCst);
                    if let Some(item) = guard.get_inner_mut().next() {
                        drained = false;
                        match parse_ring_event(&item) {
                            Some(ev) => batch.push(ev),
                            None => {
                                metrics.inc_ring_parse_error();
                                log::warn!(
                                    "dropping ring buffer record with invalid size (got {}, expected {})",
                                    item.len(),
                                    core::mem::size_of::<SentinelEvent>()
                                );
                            }
                        }
                    }
                }
                if drained {
                    guard.clear_ready();
                } else {
                    guard.retain_ready();
                }
                if !batch.is_empty() {
                    pipeline.process_batch(&batch).await;
                }
            }
        }
    }

    // Detach all kernel tracepoints FIRST so no new events enter the ring buffer during drain.
    drop(loader);

    // Bounded chunked drain of already-queued ring-buffer records (never grows `batch` past 512).
    let mut drained_total = 0usize;
    while drained_total < SHUTDOWN_DRAIN_CAP {
        let remaining = SHUTDOWN_DRAIN_CAP - drained_total;
        let hit_eof = drain_ring_batch(
            async_ring.get_mut(),
            &mut batch,
            &metrics,
            remaining.min(RING_BATCH_SIZE),
        );
        if !batch.is_empty() {
            drained_total += batch.len();
            pipeline.process_batch(&batch).await;
        }
        if hit_eof {
            break;
        }
    }

    // Brief grace window for any in-flight kernel `ringbuf.reserve()` committing as tracepoints detached.
    if drained_total < SHUTDOWN_DRAIN_CAP {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let remaining = (SHUTDOWN_DRAIN_CAP - drained_total).min(RING_BATCH_SIZE);
        drain_ring_batch(async_ring.get_mut(), &mut batch, &metrics, remaining);
        if !batch.is_empty() {
            pipeline.process_batch(&batch).await;
        }
    }

    metrics.sync_kernel_stats();

    let _ = metrics_sd_tx.send(true);
    if let Some(handle) = metrics_handle {
        let _ = tokio::time::timeout(Duration::from_secs(1), handle).await;
    }

    pipeline.shutdown().await?;
    Ok(())
}

/// Drain up to `limit` records from `ring` into `batch`. Returns `true` if `ring` hit EOF.
fn drain_ring_batch(
    ring: &mut aya::maps::RingBuf<aya::maps::MapData>,
    batch: &mut Vec<SentinelEvent>,
    metrics: &SentinelMetrics,
    limit: usize,
) -> bool {
    batch.clear();
    while batch.len() < limit {
        match ring.next() {
            Some(item) => match parse_ring_event(&item) {
                Some(event) => batch.push(event),
                None => {
                    metrics.inc_ring_parse_error();
                    log::warn!(
                        "dropping ring buffer record with invalid size (got {}, expected {})",
                        item.len(),
                        core::mem::size_of::<SentinelEvent>()
                    );
                }
            },
            None => return true,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_flags_and_aliases() {
        let opt = Opt::try_parse_from([
            "sentinel",
            "--config",
            "custom.yaml",
            "--alerts-only",
            "--no-triage",
        ])
        .unwrap();
        assert_eq!(opt.config, Some(PathBuf::from("custom.yaml")));
        assert!(opt.no_emit_events);
        assert!(opt.no_triage);
    }

    #[test]
    fn explicit_missing_config_fails_fast() {
        let missing = PathBuf::from("/nonexistent/sentinel-config-does-not-exist.yaml");
        assert!(load_config(Some(&missing)).is_err());
    }
}
