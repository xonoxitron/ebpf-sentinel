use std::borrow::Cow;
use std::cell::OnceCell;
use std::io::Write as _;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;

use chrono::{Datelike, Timelike};
use rustc_hash::FxHashMap;
use sentinel_common::{EventKind, SentinelEvent, AF_INET, AF_INET6, MAX_COMM_LEN, MAX_PATH_LEN};

use crate::event::{format_ipv4_stack, format_u64_stack, EnrichedEvent, EventFields, FieldId};
use crate::k8s::{ContainerMeta, K8sMetadataCache};
use crate::loader::parse_ppid;

const MAX_PROCESSES: usize = 32_768;
/// Epoch threshold (2020-01-01T00:00:00Z in ns): timestamps below this are treated as
/// `CLOCK_MONOTONIC` kernel boot timestamps (`bpf_ktime_get_ns`) and offset to UTC wall time.
const MONOTONIC_THRESHOLD_NS: u64 = 1_577_836_800_000_000_000;
/// Recalibrate monotonic→realtime offset every 60 seconds to prevent drift after NTP/suspend.
const OFFSET_RECALIBRATE_NS: u64 = 60_000_000_000;

/// Two-digit ASCII lookup table for fast timestamp formatting.
const DIGITS_2: &[u8; 200] = b"0001020304050607080910111213141516171819\
                               2021222324252627282930313233343536373839\
                               4041424344454647484950515253545556575859\
                               6061626364656667686970717273747576777879\
                               8081828384858687888990919293949596979899";

#[inline]
fn write_2d(dst: &mut [u8], offset: usize, val: usize) {
    let idx = val * 2;
    dst[offset] = DIGITS_2[idx];
    dst[offset + 1] = DIGITS_2[idx + 1];
}

const INLINE_COMM_CAP: usize = 19;
const LONG_COMM_SENTINEL: u8 = u8::MAX;

/// Fixed 32-byte `Copy` entry for L1-dense process table storage.
///
/// Virtually all Linux task names fit inline (`TASK_COMM_LEN = 16` bytes; exec basenames <= 19B).
/// Longer executable basenames spill to `Enricher::long_comms` keyed by PID.
#[derive(Clone, Copy)]
struct ProcessInfo {
    last_seen: u64,
    ppid: u32,
    comm_len: u8,
    comm_buf: [u8; INLINE_COMM_CAP],
}

const _: () = assert!(std::mem::size_of::<ProcessInfo>() == 32);

impl ProcessInfo {
    #[inline]
    const fn empty(ppid: u32, last_seen: u64) -> Self {
        Self {
            last_seen,
            ppid,
            comm_len: 0,
            comm_buf: [0u8; INLINE_COMM_CAP],
        }
    }

    #[inline]
    fn set_comm(&mut self, pid: u32, comm: &str, long_comms: &mut FxHashMap<u32, Box<str>>) {
        let bytes = comm.as_bytes();
        if bytes.len() <= INLINE_COMM_CAP {
            if self.comm_len == LONG_COMM_SENTINEL {
                long_comms.remove(&pid);
            }
            self.comm_len = bytes.len() as u8;
            self.comm_buf[..bytes.len()].copy_from_slice(bytes);
        } else {
            self.comm_len = LONG_COMM_SENTINEL;
            long_comms.insert(pid, comm.into());
        }
    }

    #[inline]
    fn is_comm_empty(&self) -> bool {
        self.comm_len == 0
    }
}

/// Fast UTC RFC3339 timestamp formatter with a division-free same-second fast path and
/// periodic recalibration of the monotonic→realtime offset against NTP/suspend drift.
struct TimestampFormatter {
    mono_to_realtime_offset_ns: i128,
    last_recalibrate_mono_ns: u64,
    cached_secs: i64,
    cached_sec_start_raw_ns: Option<u64>,
    cached_raw_is_mono: bool,
    cached_prefix: [u8; 20], // "YYYY-MM-DDTHH:MM:SS."
}

impl TimestampFormatter {
    fn new() -> Self {
        let (offset_ns, mono_ns) = compute_mono_to_realtime_offset_ns();
        Self {
            mono_to_realtime_offset_ns: offset_ns,
            last_recalibrate_mono_ns: mono_ns,
            cached_secs: i64::MIN,
            cached_sec_start_raw_ns: None,
            cached_raw_is_mono: true,
            cached_prefix: [0u8; 20],
        }
    }

    #[inline]
    fn wall_clock_ns(&self, raw_ns: u64, is_mono: bool) -> i128 {
        if is_mono {
            (raw_ns as i128).saturating_add(self.mono_to_realtime_offset_ns)
        } else {
            raw_ns as i128
        }
    }

    fn format_rfc3339(&mut self, raw_ns: u64) -> Option<String> {
        let is_mono = raw_ns < MONOTONIC_THRESHOLD_NS;

        // Division-free fast path when `raw_ns` falls within the cached UTC second.
        if self.cached_secs != i64::MIN && self.cached_raw_is_mono == is_mono {
            if let Some(sec_start) = self.cached_sec_start_raw_ns {
                let delta = raw_ns.wrapping_sub(sec_start);
                if delta < 1_000_000_000 {
                    return Some(format_from_cached_prefix(&self.cached_prefix, delta as u32));
                }
            }
        }

        if is_mono && raw_ns.saturating_sub(self.last_recalibrate_mono_ns) >= OFFSET_RECALIBRATE_NS
        {
            let (offset_ns, mono_ns) = compute_mono_to_realtime_offset_ns();
            self.mono_to_realtime_offset_ns = offset_ns;
            self.last_recalibrate_mono_ns = raw_ns.max(mono_ns);
            self.cached_sec_start_raw_ns = None;
        }

        let wall_ns = self.wall_clock_ns(raw_ns, is_mono);
        if wall_ns < 0 {
            return None;
        }
        // Fast 64-bit division path (valid until year 2554, avoids software `__udivti3`).
        let (secs, nanos) = if wall_ns <= u64::MAX as i128 {
            let w = wall_ns as u64;
            let s = w / 1_000_000_000;
            (s as i64, (w - s * 1_000_000_000) as u32)
        } else {
            (
                (wall_ns / 1_000_000_000) as i64,
                (wall_ns % 1_000_000_000) as u32,
            )
        };

        if secs != self.cached_secs {
            let dt = chrono::DateTime::from_timestamp(secs, nanos)?;
            let year = dt.year();
            if !(0..=9999).contains(&year) {
                return Some(dt.to_rfc3339());
            }
            // Format into a local buffer first so cached_prefix is updated atomically.
            let mut tmp = [0u8; 20];
            let y = year as usize;
            write_2d(&mut tmp, 0, y / 100);
            write_2d(&mut tmp, 2, y % 100);
            tmp[4] = b'-';
            write_2d(&mut tmp, 5, dt.month() as usize);
            tmp[7] = b'-';
            write_2d(&mut tmp, 8, dt.day() as usize);
            tmp[10] = b'T';
            write_2d(&mut tmp, 11, dt.hour() as usize);
            tmp[13] = b':';
            write_2d(&mut tmp, 14, dt.minute() as usize);
            tmp[16] = b':';
            write_2d(&mut tmp, 17, dt.second() as usize);
            tmp[19] = b'.';
            self.cached_prefix = tmp;
            self.cached_secs = secs;
        }

        self.cached_raw_is_mono = is_mono;
        self.cached_sec_start_raw_ns = raw_ns.checked_sub(nanos as u64);

        Some(format_from_cached_prefix(&self.cached_prefix, nanos))
    }
}

#[inline]
fn format_from_cached_prefix(prefix: &[u8; 20], nanos: u32) -> String {
    let mut out = Vec::with_capacity(30);
    out.extend_from_slice(prefix);
    let ms = (nanos / 1_000_000) as usize;
    let rem = (nanos - (ms as u32) * 1_000_000) as usize;
    let us = rem / 1_000;
    let ns = rem - us * 1_000;
    let mut tail = [0u8; 10];
    tail[0] = b'0' + (ms / 100) as u8;
    write_2d(&mut tail, 1, ms % 100);
    tail[3] = b'0' + (us / 100) as u8;
    write_2d(&mut tail, 4, us % 100);
    tail[6] = b'0' + (ns / 100) as u8;
    write_2d(&mut tail, 7, ns % 100);
    tail[9] = b'Z';
    out.extend_from_slice(&tail);
    // SAFETY: `prefix` and `tail` contain strictly ASCII digits and punctuation.
    unsafe { String::from_utf8_unchecked(out) }
}

fn compute_mono_to_realtime_offset_ns() -> (i128, u64) {
    let mut rt = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let r1 = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut rt) };
    let r2 = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) };
    if r1 == 0 && r2 == 0 {
        let rt_ns = (rt.tv_sec as i128) * 1_000_000_000 + (rt.tv_nsec as i128);
        let mono_ns = (mono.tv_sec as i128) * 1_000_000_000 + (mono.tv_nsec as i128);
        (rt_ns - mono_ns, mono_ns.max(0) as u64)
    } else {
        (0, 0)
    }
}

/// Zero-allocation borrowed view of a kernel event against the `Enricher` process table.
///
/// Resolves `comm`, `path`, `parent_comm`, `dst_addr`, `lineage`, and K8s metadata lazily
/// ONLY if a rule actually queries those fields, achieving zero heap allocations on
/// non-matching events.
pub struct RawEventView<'a> {
    enricher: &'a Enricher,
    raw: &'a SentinelEvent,
    kind: Option<EventKind>,
    comm: OnceCell<Cow<'a, str>>,
    path: OnceCell<Cow<'a, str>>,
    k8s_memo: OnceCell<Option<Arc<ContainerMeta>>>,
}

impl<'a> RawEventView<'a> {
    #[inline]
    pub fn kind(&self) -> Option<EventKind> {
        self.kind
    }

    #[inline]
    pub fn raw(&self) -> &'a SentinelEvent {
        self.raw
    }

    #[inline]
    pub fn host(&self) -> &'a str {
        &self.enricher.host
    }

    #[inline]
    fn path_str(&self) -> &str {
        self.path
            .get_or_init(|| cstr_path_cow(&self.raw.path, self.raw.path_len))
            .as_ref()
    }

    #[inline]
    fn comm_str(&self) -> &str {
        self.comm
            .get_or_init(|| {
                if self.kind == Some(EventKind::Exec) {
                    let path = self.path_str();
                    if !path.is_empty() {
                        return Cow::Owned(path_basename_str(path).to_owned());
                    }
                }
                cstr_comm_cow(&self.raw.comm)
            })
            .as_ref()
    }

    #[inline]
    fn k8s_meta(&self) -> Option<&ContainerMeta> {
        self.k8s_memo
            .get_or_init(|| {
                self.enricher
                    .k8s
                    .as_ref()
                    .and_then(|cache| cache.lookup_arc_by_pid(self.raw.pid))
            })
            .as_deref()
    }
}

impl<'a> EventFields for RawEventView<'a> {
    #[inline]
    fn event_kind(&self) -> Option<EventKind> {
        self.kind
    }

    #[inline]
    fn field_u64(&self, id: FieldId) -> Option<u64> {
        match id {
            FieldId::Pid => Some(self.raw.pid as u64),
            FieldId::Ppid => Some(self.raw.ppid as u64),
            FieldId::Uid => Some(self.raw.uid as u64),
            FieldId::Gid => Some(self.raw.gid as u64),
            FieldId::AddrFamily => {
                (self.raw.addr_family != 0).then_some(self.raw.addr_family as u64)
            }
            FieldId::DstPort => (self.raw.dst_port != 0).then_some(self.raw.dst_port as u64),
            FieldId::Flags => Some(self.raw.flags as u64),
            _ => None,
        }
    }

    #[inline]
    fn with_field_str<R>(&self, id: FieldId, f: impl FnOnce(Option<&str>) -> R) -> R {
        match id {
            FieldId::Kind => match self.kind {
                Some(k) => f(Some(k.as_str())),
                None => {
                    let s = format!("unknown({})", self.raw.kind);
                    f(Some(&s))
                }
            },
            FieldId::Comm => f(Some(self.comm_str())),
            FieldId::ParentComm => {
                if self.kind == Some(EventKind::ProcessFork) {
                    f(Some(self.comm_str()))
                } else if self.raw.ppid != 0 {
                    let parent = self
                        .enricher
                        .processes
                        .get(&self.raw.ppid)
                        .map(|p| self.enricher.process_comm(self.raw.ppid, p))
                        .unwrap_or("");
                    f(Some(parent))
                } else {
                    f(Some(""))
                }
            }
            FieldId::Path => f(Some(self.path_str())),
            FieldId::Host => f(Some(&self.enricher.host)),
            FieldId::DstAddr => {
                if self.raw.addr_family == AF_INET6 {
                    let mut buf = [0u8; 48];
                    let mut cursor = std::io::Cursor::new(&mut buf[..]);
                    let _ = write!(cursor, "{}", Ipv6Addr::from(self.raw.dst_addr_v6));
                    let len = cursor.position() as usize;
                    let s = unsafe { std::str::from_utf8_unchecked(&buf[..len]) };
                    f(Some(s))
                } else if self.raw.addr_family == AF_INET || self.raw.dst_addr != 0 {
                    let mut buf = [0u8; 15];
                    let s = format_ipv4_stack(self.raw.dst_addr, &mut buf);
                    f(Some(s))
                } else {
                    f(None)
                }
            }
            FieldId::Lineage => {
                let chain = self.enricher.lineage(self.raw.ppid);
                if chain.is_empty() {
                    f(Some(""))
                } else {
                    let joined = chain.join(",");
                    f(Some(&joined))
                }
            }
            FieldId::ContainerId | FieldId::PodName | FieldId::PodNamespace | FieldId::PodImage => {
                let val = self.k8s_meta().and_then(|m| match id {
                    FieldId::ContainerId => Some(m.container_id.as_str()),
                    FieldId::PodName => (!m.pod_name.is_empty()).then_some(m.pod_name.as_str()),
                    FieldId::PodNamespace => {
                        (!m.pod_namespace.is_empty()).then_some(m.pod_namespace.as_str())
                    }
                    FieldId::PodImage => (!m.pod_image.is_empty()).then_some(m.pod_image.as_str()),
                    _ => None,
                });
                f(val)
            }
            FieldId::Pid
            | FieldId::Ppid
            | FieldId::Uid
            | FieldId::Gid
            | FieldId::AddrFamily
            | FieldId::DstPort
            | FieldId::Flags => {
                if let Some(n) = self.field_u64(id) {
                    let mut buf = [0u8; 20];
                    let s = format_u64_stack(n, &mut buf);
                    f(Some(s))
                } else {
                    f(None)
                }
            }
        }
    }
}

pub struct Enricher {
    host: String,
    processes: FxHashMap<u32, ProcessInfo>,
    /// Spillover storage for process names longer than `INLINE_COMM_CAP` bytes.
    long_comms: FxHashMap<u32, Box<str>>,
    generation: u64,
    max_lineage: usize,
    k8s: Option<Arc<K8sMetadataCache>>,
    ts_fmt: TimestampFormatter,
}

impl Enricher {
    pub fn new(host: impl Into<String>) -> Self {
        let mut enricher = Self {
            host: host.into(),
            processes: FxHashMap::default(),
            long_comms: FxHashMap::default(),
            generation: 0,
            max_lineage: 8,
            k8s: None,
            ts_fmt: TimestampFormatter::new(),
        };
        if let Err(e) = enricher.seed_from_proc() {
            log::warn!("could not seed process tree from /proc: {e:#}");
        }
        enricher
    }

    #[inline]
    fn process_comm<'a>(&'a self, pid: u32, info: &'a ProcessInfo) -> &'a str {
        if info.comm_len <= INLINE_COMM_CAP as u8 {
            // SAFETY: bytes stored in `comm_buf[..comm_len]` always come from valid `&str`.
            unsafe { std::str::from_utf8_unchecked(&info.comm_buf[..info.comm_len as usize]) }
        } else {
            self.long_comms.get(&pid).map(Box::as_ref).unwrap_or("")
        }
    }

    /// Seed userspace lineage from running processes (mirrors BPF map seeding).
    pub fn seed_from_proc(&mut self) -> anyhow::Result<()> {
        let proc_dir = Path::new("/proc");
        for entry in std::fs::read_dir(proc_dir)? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            let pid_dir = proc_dir.join(name_str);
            // Skip processes that vanished mid-scan rather than inserting ghost entries.
            let Ok(comm_raw) = std::fs::read_to_string(pid_dir.join("comm")) else {
                continue;
            };
            let Some(ppid) = parse_ppid(&pid_dir.join("stat")) else {
                continue;
            };
            self.generation += 1;
            let mut info = ProcessInfo::empty(ppid, self.generation);
            info.set_comm(pid, comm_raw.trim_end_matches('\n'), &mut self.long_comms);
            self.processes.insert(pid, info);
        }
        log::info!(
            "enricher seeded {} processes from /proc",
            self.processes.len()
        );
        Ok(())
    }

    pub fn with_k8s(mut self, cache: Arc<K8sMetadataCache>) -> Self {
        self.k8s = Some(cache);
        self
    }

    #[inline]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Fast-path PID eviction on `EventKind::ProcessExit`.
    #[inline]
    pub fn handle_exit(&mut self, pid: u32) {
        if let Some(removed) = self.processes.remove(&pid) {
            if removed.comm_len == LONG_COMM_SENTINEL {
                self.long_comms.remove(&pid);
            }
        }
        if let Some(ref k8s) = self.k8s {
            k8s.evict_pid(pid);
        }
    }

    /// Update the process tree from `raw` and return a zero-allocation `RawEventView`.
    #[inline]
    pub fn update_and_view<'a>(&'a mut self, raw: &'a SentinelEvent) -> RawEventView<'a> {
        self.update_and_view_with_kind(raw, EventKind::from_u32(raw.kind))
    }

    /// Same as [`Self::update_and_view`] when the caller already decoded `EventKind`.
    #[inline]
    pub fn update_and_view_with_kind<'a>(
        &'a mut self,
        raw: &'a SentinelEvent,
        kind: Option<EventKind>,
    ) -> RawEventView<'a> {
        match kind {
            Some(EventKind::ProcessExit) => {
                self.generation += 1;
                if raw.pid != 0 {
                    self.handle_exit(raw.pid);
                }
                RawEventView {
                    enricher: self,
                    raw,
                    kind,
                    comm: OnceCell::new(),
                    path: OnceCell::new(),
                    k8s_memo: OnceCell::new(),
                }
            }
            Some(EventKind::Exec) => {
                let path = cstr_path_cow(&raw.path, raw.path_len);
                let comm: Cow<'a, str> = if !path.is_empty() {
                    match &path {
                        Cow::Borrowed(p) => Cow::Borrowed(path_basename_str(p)),
                        Cow::Owned(p) => Cow::Owned(path_basename_str(p).to_owned()),
                    }
                } else {
                    cstr_comm_cow(&raw.comm)
                };
                self.update_tree_with_comm(raw, kind, &comm);
                RawEventView {
                    enricher: self,
                    raw,
                    kind,
                    comm: OnceCell::from(comm),
                    path: OnceCell::from(path),
                    k8s_memo: OnceCell::new(),
                }
            }
            Some(EventKind::ProcessFork) => {
                let comm = cstr_comm_cow(&raw.comm);
                self.update_tree_with_comm(raw, kind, &comm);
                RawEventView {
                    enricher: self,
                    raw,
                    kind,
                    comm: OnceCell::from(comm),
                    path: OnceCell::new(),
                    k8s_memo: OnceCell::new(),
                }
            }
            _ => {
                // Hot path for Open / Connect / FileIntegrity:
                // When the PID is already cached with a non-empty comm, update `last_seen`
                // in-place and defer `comm` and `path` decoding until a rule requests them.
                self.generation += 1;
                let gen = self.generation;
                let mut decoded_comm: Option<Cow<'a, str>> = None;
                if raw.pid != 0 {
                    if let Some(info) = self.processes.get_mut(&raw.pid) {
                        info.last_seen = gen;
                        if info.ppid == 0 && raw.ppid != 0 {
                            info.ppid = raw.ppid;
                        }
                        if info.is_comm_empty() {
                            let comm = cstr_comm_cow(&raw.comm);
                            if !comm.is_empty() {
                                info.set_comm(raw.pid, &comm, &mut self.long_comms);
                            }
                            decoded_comm = Some(comm);
                        }
                    } else {
                        let comm = cstr_comm_cow(&raw.comm);
                        let mut info = ProcessInfo::empty(raw.ppid, gen);
                        if !comm.is_empty() {
                            info.set_comm(raw.pid, &comm, &mut self.long_comms);
                        }
                        self.processes.insert(raw.pid, info);
                        if self.processes.len() > MAX_PROCESSES {
                            self.evict_stale_processes();
                        }
                        decoded_comm = Some(comm);
                    }
                }
                let comm_cell = match decoded_comm {
                    Some(c) => OnceCell::from(c),
                    None => OnceCell::new(),
                };
                RawEventView {
                    enricher: self,
                    raw,
                    kind,
                    comm: comm_cell,
                    path: OnceCell::new(),
                    k8s_memo: OnceCell::new(),
                }
            }
        }
    }

    /// Materialize a full owned `EnrichedEvent` from `raw` (updating process lineage first).
    pub fn enrich(&mut self, raw: SentinelEvent) -> EnrichedEvent {
        let kind = EventKind::from_u32(raw.kind);
        let path_cow = cstr_path_cow(&raw.path, raw.path_len);
        let comm_str = if kind == Some(EventKind::Exec) && !path_cow.is_empty() {
            path_basename_str(&path_cow).to_owned()
        } else {
            cstr_comm_cow(&raw.comm).into_owned()
        };

        self.update_tree_with_comm(&raw, kind, &comm_str);
        let path = path_cow.into_owned();
        self.materialize_parts(&raw, kind, comm_str, path)
    }

    /// Materialize a full `EnrichedEvent` after `update_and_view` has already updated state.
    pub fn materialize_from_raw(&mut self, raw: &SentinelEvent) -> EnrichedEvent {
        let kind = EventKind::from_u32(raw.kind);
        let path_cow = cstr_path_cow(&raw.path, raw.path_len);
        let comm_str = if kind == Some(EventKind::Exec) && !path_cow.is_empty() {
            path_basename_str(&path_cow).to_owned()
        } else {
            cstr_comm_cow(&raw.comm).into_owned()
        };
        let path = path_cow.into_owned();
        self.materialize_parts(raw, kind, comm_str, path)
    }

    fn materialize_parts(
        &mut self,
        raw: &SentinelEvent,
        kind: Option<EventKind>,
        comm: String,
        path: String,
    ) -> EnrichedEvent {
        let kind_str = match kind {
            Some(k) => k.as_str().to_owned(),
            None => format!("unknown({})", raw.kind),
        };

        // Resolve `parent_comm` directly from `raw.ppid` (matching `RawEventView`) so an
        // empty-comm parent never misattributes the grandparent as `parent_comm`.
        let parent_comm = if kind == Some(EventKind::ProcessFork) {
            comm.clone()
        } else if raw.ppid != 0 {
            self.processes
                .get(&raw.ppid)
                .map(|p| self.process_comm(raw.ppid, p).to_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };
        let lineage = self.lineage(raw.ppid);

        let addr_family = (raw.addr_family != 0).then_some(raw.addr_family);

        let dst_addr = if raw.addr_family == AF_INET6 {
            Some(Ipv6Addr::from(raw.dst_addr_v6).to_string())
        } else if raw.addr_family == AF_INET || raw.dst_addr != 0 {
            let mut buf = [0u8; 15];
            Some(format_ipv4_stack(raw.dst_addr, &mut buf).to_owned())
        } else {
            None
        };

        let dst_port = (raw.dst_port != 0).then_some(raw.dst_port);
        let timestamp = self.ts_fmt.format_rfc3339(raw.timestamp_ns);

        let k8s = self
            .k8s
            .as_ref()
            .and_then(|cache| cache.lookup_arc_by_pid(raw.pid));

        EnrichedEvent {
            kind: kind_str,
            pid: raw.pid,
            ppid: raw.ppid,
            uid: raw.uid,
            gid: raw.gid,
            timestamp_ns: raw.timestamp_ns,
            timestamp,
            comm,
            parent_comm,
            path,
            addr_family,
            dst_addr,
            dst_port,
            flags: raw.flags,
            lineage,
            host: self.host.clone(),
            container_id: k8s.as_deref().map(|m| m.container_id.clone()),
            pod_name: k8s
                .as_deref()
                .filter(|m| !m.pod_name.is_empty())
                .map(|m| m.pod_name.clone()),
            pod_namespace: k8s
                .as_deref()
                .filter(|m| !m.pod_namespace.is_empty())
                .map(|m| m.pod_namespace.clone()),
            pod_image: k8s
                .as_deref()
                .filter(|m| !m.pod_image.is_empty())
                .map(|m| m.pod_image.clone()),
        }
    }

    fn update_tree_with_comm(&mut self, raw: &SentinelEvent, kind: Option<EventKind>, comm: &str) {
        self.generation += 1;
        let gen = self.generation;

        if raw.pid == 0 {
            return;
        }

        match kind {
            Some(EventKind::ProcessExit) => {
                self.handle_exit(raw.pid);
                return;
            }
            Some(EventKind::ProcessFork) => {
                if let Some(ref k8s) = self.k8s {
                    k8s.evict_pid(raw.pid);
                }
                if let Some(child) = self.processes.get_mut(&raw.pid) {
                    child.ppid = raw.ppid;
                    child.last_seen = gen;
                    child.set_comm(raw.pid, comm, &mut self.long_comms);
                } else {
                    let mut child = ProcessInfo::empty(raw.ppid, gen);
                    child.set_comm(raw.pid, comm, &mut self.long_comms);
                    self.processes.insert(raw.pid, child);
                }

                if raw.ppid != 0 {
                    if let Some(parent) = self.processes.get_mut(&raw.ppid) {
                        parent.last_seen = gen;
                        if !comm.is_empty() {
                            parent.set_comm(raw.ppid, comm, &mut self.long_comms);
                        }
                    } else {
                        let mut parent = ProcessInfo::empty(0, gen);
                        parent.set_comm(raw.ppid, comm, &mut self.long_comms);
                        self.processes.insert(raw.ppid, parent);
                    }
                }
            }
            Some(EventKind::Exec) => {
                // Evict K8s PID cache on exec so container entrypoints moved into a pod cgroup
                // by `runc init` between fork and exec never stay permanently negative-cached.
                if let Some(ref k8s) = self.k8s {
                    k8s.evict_pid(raw.pid);
                }
                if raw.ppid != 0 {
                    if let Some(parent) = self.processes.get_mut(&raw.ppid) {
                        parent.last_seen = gen;
                    }
                }
                if let Some(info) = self.processes.get_mut(&raw.pid) {
                    if raw.ppid != 0 {
                        info.ppid = raw.ppid;
                    }
                    info.last_seen = gen;
                    info.set_comm(raw.pid, comm, &mut self.long_comms);
                } else {
                    let mut info = ProcessInfo::empty(raw.ppid, gen);
                    info.set_comm(raw.pid, comm, &mut self.long_comms);
                    self.processes.insert(raw.pid, info);
                }
            }
            _ => {
                if let Some(info) = self.processes.get_mut(&raw.pid) {
                    info.last_seen = gen;
                    if info.ppid == 0 && raw.ppid != 0 {
                        info.ppid = raw.ppid;
                    }
                    if info.is_comm_empty() && !comm.is_empty() {
                        info.set_comm(raw.pid, comm, &mut self.long_comms);
                    }
                } else {
                    let mut info = ProcessInfo::empty(raw.ppid, gen);
                    info.set_comm(raw.pid, comm, &mut self.long_comms);
                    self.processes.insert(raw.pid, info);
                }
            }
        }

        if self.processes.len() > MAX_PROCESSES {
            self.evict_stale_processes();
        }
    }

    /// Evict only the oldest ~25% of entries (protecting PID 1 and active ancestors)
    /// instead of wiping the entire lineage cache.
    fn evict_stale_processes(&mut self) {
        let target_drop = self.processes.len() / 4;
        if target_drop == 0 {
            return;
        }
        let mut gens: Vec<u64> = self
            .processes
            .iter()
            .filter(|(&pid, _)| pid != 1)
            .map(|(_, p)| p.last_seen)
            .collect();
        if gens.is_empty() {
            return;
        }
        let nth = target_drop.min(gens.len().saturating_sub(1));
        let (_, threshold, _) = gens.select_nth_unstable(nth);
        let cutoff = *threshold;
        let before = self.processes.len();
        let long_comms = &mut self.long_comms;
        self.processes.retain(|&pid, info| {
            let keep = pid == 1 || info.last_seen > cutoff;
            if !keep && info.comm_len == LONG_COMM_SENTINEL {
                long_comms.remove(&pid);
            }
            keep
        });
        log::warn!(
            "process cache exceeded {MAX_PROCESSES}; evicted {} stale entries ({} remaining)",
            before - self.processes.len(),
            self.processes.len()
        );
    }

    fn lineage(&self, mut pid: u32) -> Vec<String> {
        let mut chain = Vec::new();
        for _ in 0..self.max_lineage {
            if pid == 0 {
                break;
            }
            let Some(info) = self.processes.get(&pid) else {
                break;
            };
            let comm = self.process_comm(pid, info);
            if !comm.is_empty() {
                chain.push(comm.to_owned());
            }
            if info.ppid == pid {
                break;
            }
            pid = info.ppid;
        }
        chain
    }
}

#[inline]
fn cstr_comm_cow(buf: &[u8; MAX_COMM_LEN]) -> Cow<'_, str> {
    if buf[0] == 0 {
        return Cow::Borrowed("");
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(MAX_COMM_LEN);
    let slice = &buf[..end];
    if slice.is_ascii() {
        // SAFETY: ASCII is a strict subset of UTF-8.
        Cow::Borrowed(unsafe { std::str::from_utf8_unchecked(slice) })
    } else {
        String::from_utf8_lossy(slice)
    }
}

#[inline]
fn cstr_path_cow(buf: &[u8; MAX_PATH_LEN], path_len: u8) -> Cow<'_, str> {
    let limit = if path_len > 0 {
        (path_len as usize).min(MAX_PATH_LEN)
    } else if buf[0] == 0 {
        return Cow::Borrowed("");
    } else {
        MAX_PATH_LEN
    };
    let end = memchr::memchr(0, &buf[..limit]).unwrap_or(limit);
    let slice = &buf[..end];
    if slice.is_ascii() {
        // SAFETY: ASCII is a strict subset of UTF-8.
        Cow::Borrowed(unsafe { std::str::from_utf8_unchecked(slice) })
    } else {
        String::from_utf8_lossy(slice)
    }
}

#[inline]
fn path_basename_str(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return path;
    }
    match trimmed.rsplit_once('/') {
        Some((_, name)) if !name.is_empty() => name,
        _ => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_common::{SentinelEvent, AF_INET, AF_INET6};

    fn insert_proc(enricher: &mut Enricher, pid: u32, ppid: u32, last_seen: u64, comm: &str) {
        let mut info = ProcessInfo::empty(ppid, last_seen);
        info.set_comm(pid, comm, &mut enricher.long_comms);
        enricher.processes.insert(pid, info);
    }

    #[test]
    fn enriches_ipv6_and_ipv4_zero_connect() {
        let mut enricher = Enricher::new("test-host");
        let mut v6 = [0u8; 16];
        v6[15] = 1; // ::1
        let raw = SentinelEvent {
            kind: EventKind::Connect as u32,
            pid: 1,
            ppid: 0,
            addr_family: AF_INET6,
            dst_port: 443,
            dst_addr_v6: v6,
            ..SentinelEvent::zeroed()
        };
        let event = enricher.enrich(raw);
        assert_eq!(event.addr_family, Some(AF_INET6));
        assert_eq!(event.dst_addr.as_deref(), Some("::1"));
        assert_eq!(event.dst_port, Some(443));
        let ts = event.timestamp.as_deref().expect("timestamp");
        assert!(!ts.starts_with("1970-"), "unexpected 1970 timestamp: {ts}");
        assert!(ts.ends_with('Z'));

        // AF_INET with 0.0.0.0 must not be dropped (Linux routes 0.0.0.0 to loopback)
        let raw_v4_zero = SentinelEvent {
            kind: EventKind::Connect as u32,
            pid: 2,
            addr_family: AF_INET,
            dst_addr: 0,
            dst_port: 8080,
            ..SentinelEvent::zeroed()
        };
        let ev_zero = enricher.enrich(raw_v4_zero);
        assert_eq!(ev_zero.dst_addr.as_deref(), Some("0.0.0.0"));
        assert_eq!(ev_zero.dst_port, Some(8080));
    }

    #[test]
    fn exec_comm_derived_from_path() {
        let mut enricher = Enricher::new("test-host");
        insert_proc(&mut enricher, 4241, 1, 1, "nc");

        let mut path = [0u8; MAX_PATH_LEN];
        let binary = b"/bin/bash";
        path[..binary.len()].copy_from_slice(binary);
        let mut comm = [0u8; MAX_COMM_LEN];
        comm[..2].copy_from_slice(b"nc");

        let raw = SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 4242,
            ppid: 4241,
            uid: 1000,
            gid: 1000,
            timestamp_ns: 1,
            comm,
            path_len: binary.len() as u8,
            path,
            ..SentinelEvent::zeroed()
        };
        let event = enricher.enrich(raw);
        assert_eq!(event.comm, "bash");
        assert_eq!(event.parent_comm, "nc");
    }

    #[test]
    fn empty_comm_parent_does_not_misattribute_grandparent() {
        let mut enricher = Enricher::new("test-host");
        insert_proc(&mut enricher, 5000, 1, 1, "sshd");
        insert_proc(&mut enricher, 5001, 5000, 2, "");

        let raw = SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 5002,
            ppid: 5001,
            ..SentinelEvent::zeroed()
        };
        {
            let view = enricher.update_and_view(&raw);
            view.with_field_str(FieldId::ParentComm, |val| assert_eq!(val, Some("")));
        }
        let enriched = enricher.materialize_from_raw(&raw);
        assert_eq!(enriched.parent_comm, "");
        assert_eq!(enriched.lineage.first().map(String::as_str), Some("sshd"));
    }

    #[test]
    fn exec_with_zero_ppid_preserves_prior_parent() {
        let mut enricher = Enricher::new("test-host");
        insert_proc(&mut enricher, 6001, 1, 1, "sshd");
        insert_proc(&mut enricher, 6002, 6001, 2, "sh");

        let mut path = [0u8; MAX_PATH_LEN];
        let bin = b"/usr/bin/extremely-long-binary-basename-over-19-bytes";
        path[..bin.len()].copy_from_slice(bin);
        let raw = SentinelEvent {
            kind: EventKind::Exec as u32,
            pid: 6002,
            ppid: 0,
            path_len: bin.len() as u8,
            path,
            ..SentinelEvent::zeroed()
        };
        let _ = enricher.update_and_view(&raw);
        let info = enricher.processes.get(&6002).expect("pid 6002");
        assert_eq!(info.ppid, 6001);
        assert_eq!(
            enricher.process_comm(6002, info),
            "extremely-long-binary-basename-over-19-bytes"
        );
        enricher.handle_exit(6002);
        assert!(!enricher.long_comms.contains_key(&6002));
    }

    #[test]
    fn timestamp_formatter_fast_path_and_no_spurious_recalibrate() {
        let mut fmt = TimestampFormatter::new();
        let initial_mono = fmt.last_recalibrate_mono_ns;
        let ts0 = fmt.format_rfc3339(0).expect("ts0");
        assert!(ts0.ends_with('Z'));
        // Synthetic `raw_ns == 0` must not trigger spurious recalibration.
        assert_eq!(fmt.last_recalibrate_mono_ns, initial_mono);

        // Two wall-clock timestamps inside the same second hit the division-free fast path.
        let base = 1_700_000_000_000_000_000u64;
        let a = fmt.format_rfc3339(base + 123_456_789).expect("a");
        let b = fmt.format_rfc3339(base + 987_654_321).expect("b");
        assert_eq!(a, "2023-11-14T22:13:20.123456789Z");
        assert_eq!(b, "2023-11-14T22:13:20.987654321Z");
    }

    #[test]
    fn lineage_handles_empty_comm_cycle_without_hanging() {
        let mut enricher = Enricher::new("test-host");
        insert_proc(&mut enricher, 100, 101, 1, "");
        insert_proc(&mut enricher, 101, 100, 2, "");
        let chain = enricher.lineage(100);
        assert!(chain.is_empty());
    }

    #[test]
    fn process_exit_evicts_pid_and_fork_inherits_comm() {
        let mut enricher = Enricher::new("test-host");
        let mut parent_comm = [0u8; MAX_COMM_LEN];
        parent_comm[..5].copy_from_slice(b"nginx");
        let fork = SentinelEvent {
            kind: EventKind::ProcessFork as u32,
            pid: 99999,
            ppid: 99998,
            comm: parent_comm,
            ..SentinelEvent::zeroed()
        };
        let _ = enricher.update_and_view(&fork);
        let info = enricher.processes.get(&99999).expect("99999");
        assert_eq!(enricher.process_comm(99999, info), "nginx");

        enricher.handle_exit(99999);
        assert!(!enricher.processes.contains_key(&99999));
    }

    #[test]
    fn eviction_preserves_pid_1_and_active_ancestors() {
        let mut enricher = Enricher::new("test-host");
        enricher.processes.clear();
        insert_proc(&mut enricher, 1, 0, 1, "systemd");
        for pid in 2..=100u32 {
            insert_proc(&mut enricher, pid, 1, pid as u64, "worker");
        }
        enricher.evict_stale_processes();
        assert!(enricher.processes.contains_key(&1));
        assert!(enricher.processes.contains_key(&100));
        assert!(enricher.processes.len() < 100);
    }
}
