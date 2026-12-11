use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{BufWriter, Write as _};
use std::path::Path;

use anyhow::Context as _;
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::Serialize;

use crate::event::{Alert, EnrichedEvent};
use crate::sinks::EventSink;

const WRITE_BUF_CAPACITY: usize = 64 * 1024;

#[derive(Serialize)]
struct NdjsonRecord<'a, T: Serialize> {
    record_type: &'static str,
    data: &'a T,
}

struct WriterState {
    writer: BufWriter<File>,
    line_buf: Vec<u8>,
}

pub struct NdjsonSink {
    path: String,
    state: Mutex<WriterState>,
}

impl NdjsonSink {
    pub fn new(path: &str) -> anyhow::Result<Self> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                match std::fs::symlink_metadata(parent) {
                    Ok(pmeta) => {
                        if pmeta.file_type().is_symlink() {
                            anyhow::bail!(
                                "ndjson parent directory must not be a symlink: {}",
                                parent.display()
                            );
                        }
                        if !pmeta.is_dir() {
                            anyhow::bail!(
                                "ndjson parent path is not a directory: {}",
                                parent.display()
                            );
                        }
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            let mode = pmeta.mode();
                            if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
                                anyhow::bail!(
                                    "ndjson parent directory {} is world-writable without sticky bit (mode {:o})",
                                    parent.display(),
                                    mode & 0o7777
                                );
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let mut builder = DirBuilder::new();
                        builder.recursive(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirBuilderExt;
                            builder.mode(0o750);
                        }
                        builder.create(parent).with_context(|| {
                            format!("create ndjson parent directory {}", parent.display())
                        })?;
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("stat ndjson parent directory {}", parent.display())
                        });
                    }
                }
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW blocks symlink attacks; O_NONBLOCK prevents FIFO hang on open;
            // mode 0o640 restricts telemetry visibility to owner + group.
            opts.mode(0o640)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        let file = opts
            .open(p)
            .with_context(|| format!("open ndjson sink {path}"))?;

        let meta = file
            .metadata()
            .with_context(|| format!("stat ndjson sink {path}"))?;
        if !meta.file_type().is_file() {
            anyhow::bail!("ndjson sink path is not a regular file: {path}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::io::AsRawFd;

            let euid = unsafe { libc::geteuid() };
            if meta.uid() != euid {
                anyhow::bail!(
                    "ndjson sink {path} is owned by uid {}, expected current euid {euid}",
                    meta.uid()
                );
            }
            let mode = meta.mode();
            if (mode & 0o002) != 0 {
                anyhow::bail!(
                    "ndjson sink {path} must not be world-writable (mode {:o})",
                    mode & 0o777
                );
            }

            // Clear O_NONBLOCK now that we have verified `file` is a regular file.
            let fd = file.as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags >= 0 {
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
            }
        }

        Ok(Self {
            path: path.to_string(),
            state: Mutex::new(WriterState {
                writer: BufWriter::with_capacity(WRITE_BUF_CAPACITY, file),
                line_buf: Vec::with_capacity(1024),
            }),
        })
    }

    fn write_record<T: Serialize>(
        &self,
        record_type: &'static str,
        data: &T,
        flush_now: bool,
    ) -> anyhow::Result<()> {
        let record = NdjsonRecord { record_type, data };
        let mut state = self.state.lock();
        state.line_buf.clear();
        serde_json::to_writer(&mut state.line_buf, &record)?;
        state.line_buf.push(b'\n');
        let WriterState { writer, line_buf } = &mut *state;
        writer.write_all(line_buf)?;
        if flush_now {
            writer.flush()?;
        }
        Ok(())
    }
}

#[async_trait]
impl EventSink for NdjsonSink {
    async fn emit_event(&self, event: &EnrichedEvent) -> anyhow::Result<()> {
        self.write_record("event", event, false)
    }

    async fn emit_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        // Always flush alerts immediately so log tailers / SIEM shippers see them in real time.
        self.write_record("alert", alert, true)
    }

    async fn flush(&self) -> anyhow::Result<()> {
        self.state.lock().writer.flush()?;
        Ok(())
    }
}

impl Drop for NdjsonSink {
    fn drop(&mut self) {
        if let Err(e) = self.state.lock().writer.flush() {
            log::warn!("failed to flush ndjson sink {} on drop: {e}", self.path);
        }
        log::debug!("closing ndjson sink {}", self.path);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::CString;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::io::AsRawFd;

    use super::*;

    #[test]
    fn rejects_symlink_fifo_symlink_parent_and_clears_nonblock() {
        let dir = std::env::temp_dir().join(format!("sentinel-ndjson-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let target = dir.join("real.ndjson");
        let link = dir.join("link.ndjson");
        std::fs::write(&target, "").unwrap();
        symlink(&target, &link).unwrap();

        // Opening a symlink must fail with O_NOFOLLOW (ELOOP)
        assert!(NdjsonSink::new(link.to_str().unwrap()).is_err());

        // Opening through a symlink parent directory must be rejected
        let parent_link = dir.join("parent-link");
        symlink(&dir, &parent_link).unwrap();
        assert!(NdjsonSink::new(parent_link.join("out.ndjson").to_str().unwrap()).is_err());

        // Opening a FIFO must fail immediately without blocking
        let fifo = dir.join("pipe.ndjson");
        let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o640) }, 0);
        assert!(NdjsonSink::new(fifo.to_str().unwrap()).is_err());

        // Creating a fresh file in a new subdir applies restrictive permissions & clears O_NONBLOCK
        let nested_dir = dir.join("auto-created");
        let fresh = nested_dir.join("fresh.ndjson");
        let sink = NdjsonSink::new(fresh.to_str().unwrap()).expect("create fresh");
        let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode & 0o007,
            0,
            "parent dir should not be world-accessible: {dir_mode:o}"
        );
        let file_mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            file_mode & 0o007,
            0,
            "file should not be world-accessible: {file_mode:o}"
        );

        let fd = sink.state.lock().writer.get_ref().as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0, "O_NONBLOCK must be cleared");

        drop(sink);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
