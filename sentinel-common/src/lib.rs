#![no_std]

pub const MAX_COMM_LEN: usize = 16;
pub const MAX_PATH_LEN: usize = 128;
pub const MAX_MONITORED_PATHS: usize = 1024;

/// Kernel → userspace event kinds.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    Exec = 1,
    Connect = 2,
    Open = 3,
    FileIntegrity = 4,
    ProcessFork = 5,
    ProcessExit = 6,
}

/// Number of `EventKind` index slots (`0..EVENT_KIND_COUNT`).
pub const EVENT_KIND_COUNT: usize = 7;

impl EventKind {
    #[inline]
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Exec),
            2 => Some(Self::Connect),
            3 => Some(Self::Open),
            4 => Some(Self::FileIntegrity),
            5 => Some(Self::ProcessFork),
            6 => Some(Self::ProcessExit),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Connect => "connect",
            Self::Open => "open",
            Self::FileIntegrity => "fileintegrity",
            Self::ProcessFork => "processfork",
            Self::ProcessExit => "processexit",
        }
    }

    #[inline]
    pub const fn as_index(self) -> usize {
        self as usize
    }

    /// Fast exact-lowercase first path with ASCII case-insensitive fallback.
    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        let b = name.as_bytes();
        match b {
            b"open" => return Some(Self::Open),
            b"exec" => return Some(Self::Exec),
            b"connect" => return Some(Self::Connect),
            b"processfork" => return Some(Self::ProcessFork),
            b"fileintegrity" => return Some(Self::FileIntegrity),
            b"processexit" => return Some(Self::ProcessExit),
            _ => {}
        }
        match b.len() {
            4 => {
                if name.eq_ignore_ascii_case("open") {
                    Some(Self::Open)
                } else if name.eq_ignore_ascii_case("exec") {
                    Some(Self::Exec)
                } else {
                    None
                }
            }
            7 if name.eq_ignore_ascii_case("connect") => Some(Self::Connect),
            11 => {
                if name.eq_ignore_ascii_case("processfork") {
                    Some(Self::ProcessFork)
                } else if name.eq_ignore_ascii_case("processexit") {
                    Some(Self::ProcessExit)
                } else {
                    None
                }
            }
            13 if name.eq_ignore_ascii_case("fileintegrity") => Some(Self::FileIntegrity),
            _ => None,
        }
    }
}

/// Fixed-size process tree node stored in BPF maps (zero implicit padding).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessNode {
    pub ppid: u32,
    pub uid: u32,
    pub comm: [u8; MAX_COMM_LEN],
}

/// Runtime filter configuration shared from userspace to kernel probes (zero implicit padding).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FilterConfig {
    /// Sentinel's own PID (TGID); probes skip events from this process.
    pub self_pid: u32,
    /// Number of valid prefixes loaded into the `MONITORED_PATHS` LPM trie.
    pub monitored_count: u32,
    /// Bitflags (`CFG_*`).
    pub flags: u32,
    /// Byte offset of `child_pid` in `sched/sched_process_fork` tracepoint context
    /// (`44` on Linux 5.8–6.11; `20` on Linux ≥ 6.12 after `__data_loc` comm fields).
    /// `0` falls back to `44`.
    pub fork_child_pid_offset: u16,
    /// Byte offset of `pid` in `sched/sched_process_exec` tracepoint context (default `12`).
    /// `0` falls back to `12`.
    pub exec_pid_offset: u16,
}

/// Filter out non-IP (`AF_UNIX`, `AF_NETLINK`, etc.) `connect` syscalls in-kernel.
pub const CFG_FILTER_NON_IP_CONNECT: u32 = 1 << 0;
/// Emit `EventKind::ProcessExit` notifications so userspace can evict exited PIDs cleanly.
pub const CFG_EMIT_PROCESS_EXIT: u32 = 1 << 1;
/// Skip emitting read-only `openat`/`openat2` events in-kernel (only enabled when safe).
pub const CFG_FILTER_READONLY_OPEN: u32 = 1 << 2;

/// Per-CPU kernel telemetry counters (zero implicit padding).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KernelStats {
    pub events_emitted: u64,
    pub events_dropped: u64,
}

/// Unified ring-buffer event emitted by all probes.
///
/// Fields are ordered by descending alignment so there are **zero** implicit
/// padding bytes, satisfying `aya::Pod` soundness invariants.
/// `dst_addr_v6` (offset 40), `comm` (offset 56), and `path` (offset 72) are
/// all 8-byte aligned for fast word-sized BPF stores.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SentinelEvent {
    pub timestamp_ns: u64,
    pub kind: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    /// IPv4 destination address in network byte order (when `addr_family == AF_INET`).
    pub dst_addr: u32,
    /// Destination port in host byte order.
    pub dst_port: u16,
    pub addr_family: u8,
    /// Length of `path` in bytes (excluding NUL terminator), or `0` if empty/unset.
    pub path_len: u8,
    pub dst_addr_v6: [u8; 16],
    pub comm: [u8; MAX_COMM_LEN],
    pub path: [u8; MAX_PATH_LEN],
}

impl Default for SentinelEvent {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl SentinelEvent {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            kind: 0,
            pid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            flags: 0,
            dst_addr: 0,
            dst_port: 0,
            addr_family: 0,
            path_len: 0,
            dst_addr_v6: [0u8; 16],
            comm: [0u8; MAX_COMM_LEN],
            path: [0u8; MAX_PATH_LEN],
        }
    }
}

/// `AF_INET` / `AF_INET6` values from Linux `socket.h`.
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

// Compile-time layout & zero-padding proofs for `aya::Pod` soundness.
const _: () = {
    assert!(core::mem::size_of::<ProcessNode>() == 4 + 4 + MAX_COMM_LEN);
    assert!(core::mem::size_of::<FilterConfig>() == 16);
    assert!(core::mem::offset_of!(FilterConfig, fork_child_pid_offset) == 12);
    assert!(core::mem::offset_of!(FilterConfig, exec_pid_offset) == 14);
    assert!(core::mem::size_of::<KernelStats>() == 16);
    assert!(
        core::mem::size_of::<SentinelEvent>()
            == 8 + (7 * 4) + 2 + 1 + 1 + 16 + MAX_COMM_LEN + MAX_PATH_LEN
    );
    assert!(core::mem::size_of::<SentinelEvent>() == 200);
    assert!(core::mem::align_of::<SentinelEvent>() == 8);
    assert!(core::mem::offset_of!(SentinelEvent, dst_addr_v6) == 40);
    assert!(core::mem::offset_of!(SentinelEvent, comm) == 56);
    assert!(core::mem::offset_of!(SentinelEvent, path) == 72);
};

#[cfg(feature = "user")]
unsafe impl aya::Pod for ProcessNode {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FilterConfig {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for KernelStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SentinelEvent {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_kind_roundtrip() {
        for kind in [
            EventKind::Exec,
            EventKind::Connect,
            EventKind::Open,
            EventKind::FileIntegrity,
            EventKind::ProcessFork,
            EventKind::ProcessExit,
        ] {
            assert_eq!(EventKind::from_u32(kind as u32), Some(kind));
            assert_eq!(EventKind::from_name(kind.as_str()), Some(kind));
            assert_eq!(
                EventKind::from_name(&kind.as_str().to_uppercase()),
                Some(kind)
            );
        }
        assert_eq!(EventKind::from_u32(0), None);
        assert_eq!(EventKind::from_u32(99), None);
        assert_eq!(EventKind::from_name("unknown"), None);
    }

    #[test]
    fn pod_structs_have_exact_sizes() {
        assert_eq!(core::mem::size_of::<SentinelEvent>(), 200);
        assert_eq!(core::mem::size_of::<ProcessNode>(), 24);
        assert_eq!(core::mem::size_of::<FilterConfig>(), 16);
        assert_eq!(core::mem::size_of::<KernelStats>(), 16);
    }
}
