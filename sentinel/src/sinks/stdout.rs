use std::io::{self, BufWriter, Stdout, Write as _};

use async_trait::async_trait;
use parking_lot::Mutex;

use crate::event::{Alert, EnrichedEvent};
use crate::sinks::EventSink;

struct StdoutState {
    writer: BufWriter<Stdout>,
    buf: Vec<u8>,
    broken_pipe: bool,
}

struct StderrState {
    buf: Vec<u8>,
    broken_pipe: bool,
}

pub struct StdoutSink {
    out: Mutex<StdoutState>,
    err: Mutex<StderrState>,
}

impl Default for StdoutSink {
    fn default() -> Self {
        Self::new()
    }
}

impl StdoutSink {
    pub fn new() -> Self {
        Self {
            out: Mutex::new(StdoutState {
                writer: BufWriter::with_capacity(64 * 1024, io::stdout()),
                buf: Vec::with_capacity(1024),
                broken_pipe: false,
            }),
            err: Mutex::new(StderrState {
                buf: Vec::with_capacity(2048),
                broken_pipe: false,
            }),
        }
    }

    pub(crate) fn format_event_line(
        event: &EnrichedEvent,
        buf: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        buf.clear();
        serde_json::to_writer(&mut *buf, event)?;
        buf.push(b'\n');
        Ok(())
    }

    pub(crate) fn format_alert_line(alert: &Alert, buf: &mut Vec<u8>) -> anyhow::Result<()> {
        buf.clear();
        buf.extend_from_slice(b"ALERT ");
        serde_json::to_writer(&mut *buf, alert)?;
        buf.push(b'\n');
        Ok(())
    }
}

#[async_trait]
impl EventSink for StdoutSink {
    async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()> {
        let mut state = self.out.lock();
        if state.broken_pipe {
            return Ok(());
        }
        Self::format_event_line(event, &mut state.buf)?;
        let StdoutState {
            writer,
            buf,
            broken_pipe,
        } = &mut *state;
        if let Err(e) = writer.write_all(buf) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                *broken_pipe = true;
                log::warn!("stdout pipe closed (EPIPE); silencing further stdout event writes");
                return Ok(());
            }
            return Err(e.into());
        }
        Ok(())
    }

    async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        let mut state = self.err.lock();
        if state.broken_pipe {
            return Ok(());
        }
        Self::format_alert_line(alert, &mut state.buf)?;
        let mut stderr = io::stderr().lock();
        if let Err(e) = stderr.write_all(&state.buf).and_then(|()| stderr.flush()) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                state.broken_pipe = true;
                log::warn!("stderr pipe closed (EPIPE); silencing further stderr alert writes");
                return Ok(());
            }
            return Err(e.into());
        }
        Ok(())
    }

    async fn flush(&self) -> anyhow::Result<()> {
        let mut state = self.out.lock();
        if state.broken_pipe {
            return Ok(());
        }
        if let Err(e) = state.writer.flush() {
            if e.kind() == io::ErrorKind::BrokenPipe {
                state.broken_pipe = true;
                log::warn!("stdout pipe closed (EPIPE) on flush; silencing further stdout writes");
                return Ok(());
            }
            return Err(e.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_event_and_alert_lines() {
        let event = EnrichedEvent {
            kind: "exec".into(),
            pid: 7,
            ppid: 1,
            uid: 0,
            gid: 0,
            timestamp_ns: 1,
            timestamp: None,
            comm: "sh".into(),
            parent_comm: String::new(),
            path: "/bin/sh".into(),
            addr_family: None,
            dst_addr: None,
            dst_port: None,
            flags: 0,
            lineage: vec![],
            host: "h".into(),
            container_id: None,
            pod_name: None,
            pod_namespace: None,
            pod_image: None,
        };
        let mut buf = Vec::new();
        StdoutSink::format_event_line(&event, &mut buf).unwrap();
        assert!(buf.ends_with(b"\n"));
        let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(v["pid"], 7);

        let alert = Alert {
            rule_id: "R1".into(),
            title: "t".into(),
            severity: "high".into(),
            description: String::new(),
            tags: vec![],
            mitre: None,
            event,
            triage: None,
            timestamp_ns: 1,
        };
        StdoutSink::format_alert_line(&alert, &mut buf).unwrap();
        assert!(buf.starts_with(b"ALERT "));
        assert!(buf.ends_with(b"\n"));
        let va: serde_json::Value = serde_json::from_slice(&buf[6..]).unwrap();
        assert_eq!(va["rule_id"], "R1");
    }
}
