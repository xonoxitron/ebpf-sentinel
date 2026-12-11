use core::ffi::c_void;
use core::ptr;

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        gen::bpf_probe_read_user_str,
    },
    maps::{lpm_trie::Key, ring_buf::RingBufEntry},
    programs::TracePointContext,
};
use sentinel_common::{
    EventKind, FilterConfig, ProcessNode, SentinelEvent, MAX_COMM_LEN, MAX_PATH_LEN,
};

use crate::{EVENTS, FILTER_CONFIG, MONITORED_PATHS, PATH_SCRATCH, PROCESS_TREE, STATS};

#[inline(always)]
pub fn current_pid_tgid() -> (u32, u32) {
    let val = bpf_get_current_pid_tgid();
    ((val >> 32) as u32, val as u32)
}

#[inline(always)]
pub fn current_pid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

#[inline(always)]
pub fn filter_config() -> Option<&'static FilterConfig> {
    FILTER_CONFIG.get(0)
}

#[inline(always)]
pub fn is_self_pid(cfg: Option<&FilterConfig>, pid: u32) -> bool {
    match cfg {
        Some(c) => c.self_pid != 0 && c.self_pid == pid,
        None => false,
    }
}

#[inline(always)]
pub fn cfg_flags(cfg: Option<&FilterConfig>) -> u32 {
    match cfg {
        Some(c) => c.flags,
        None => 0,
    }
}

#[inline(always)]
pub fn cfg_monitored_count(cfg: Option<&FilterConfig>) -> u32 {
    match cfg {
        Some(c) => c.monitored_count,
        None => 0,
    }
}

#[inline(always)]
pub fn cfg_fork_child_pid_offset(cfg: Option<&FilterConfig>) -> u16 {
    match cfg {
        Some(c) if c.fork_child_pid_offset != 0 => c.fork_child_pid_offset,
        _ => 44,
    }
}

#[inline(always)]
pub fn lookup_ppid(pid: u32) -> u32 {
    unsafe {
        if let Some(node) = PROCESS_TREE.get(&pid) {
            return node.ppid;
        }
    }
    0
}

#[inline(always)]
pub fn read_comm() -> [u8; MAX_COMM_LEN] {
    bpf_get_current_comm().unwrap_or([0u8; MAX_COMM_LEN])
}

#[inline(always)]
pub fn read_uid_gid() -> (u32, u32) {
    let val = bpf_get_current_uid_gid();
    (val as u32, (val >> 32) as u32)
}

#[inline(always)]
fn record_emitted() {
    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).events_emitted += 1;
        }
    }
}

#[inline(always)]
fn record_dropped() {
    if let Some(stats) = STATS.get_ptr_mut(0) {
        unsafe {
            (*stats).events_dropped += 1;
        }
    }
}

/// Write 16 bytes into an 8-byte-aligned destination using two `u64` stores
/// (eliminates LLVM `align 1` `memcpy` BPF-to-BPF subcalls).
#[inline(always)]
pub unsafe fn write_u8x16_aligned(dst: *mut [u8; 16], src: &[u8; 16]) {
    let d = dst.cast::<u64>();
    let lo = u64::from_ne_bytes([
        src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
    ]);
    let hi = u64::from_ne_bytes([
        src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
    ]);
    ptr::write_volatile(d, lo);
    ptr::write_volatile(d.add(1), hi);
}

/// Zero 16 bytes at an 8-byte-aligned destination using two `u64` stores.
#[inline(always)]
pub unsafe fn zero_u8x16_aligned(dst: *mut [u8; 16]) {
    let d = dst.cast::<u64>();
    ptr::write_volatile(d, 0u64);
    ptr::write_volatile(d.add(1), 0u64);
}

/// Zero all 128 bytes of an 8-byte-aligned `[u8; 128]` via 16 unrolled `u64` volatile stores.
/// Defeats LLVM `LoopIdiomRecognize` so zero BPF-to-BPF `memset` byte-loop subcalls are emitted.
#[inline(always)]
pub unsafe fn zero_u8x128_aligned(dst: *mut [u8; MAX_PATH_LEN]) {
    let d = dst.cast::<u64>();
    ptr::write_volatile(d.add(0), 0u64);
    ptr::write_volatile(d.add(1), 0u64);
    ptr::write_volatile(d.add(2), 0u64);
    ptr::write_volatile(d.add(3), 0u64);
    ptr::write_volatile(d.add(4), 0u64);
    ptr::write_volatile(d.add(5), 0u64);
    ptr::write_volatile(d.add(6), 0u64);
    ptr::write_volatile(d.add(7), 0u64);
    ptr::write_volatile(d.add(8), 0u64);
    ptr::write_volatile(d.add(9), 0u64);
    ptr::write_volatile(d.add(10), 0u64);
    ptr::write_volatile(d.add(11), 0u64);
    ptr::write_volatile(d.add(12), 0u64);
    ptr::write_volatile(d.add(13), 0u64);
    ptr::write_volatile(d.add(14), 0u64);
    ptr::write_volatile(d.add(15), 0u64);
}

/// Copy 128 bytes between 8-byte-aligned buffers (`PathScratch.data` → `SentinelEvent.path`)
/// via 16 unrolled `u64` loads/stores (zero `memcpy` BPF-to-BPF subcalls).
#[inline(always)]
pub unsafe fn copy_u8x128_aligned(dst: *mut [u8; MAX_PATH_LEN], src: *const [u8; MAX_PATH_LEN]) {
    let d = dst.cast::<u64>();
    let s = src.cast::<u64>();
    ptr::write_volatile(d.add(0), ptr::read(s.add(0)));
    ptr::write_volatile(d.add(1), ptr::read(s.add(1)));
    ptr::write_volatile(d.add(2), ptr::read(s.add(2)));
    ptr::write_volatile(d.add(3), ptr::read(s.add(3)));
    ptr::write_volatile(d.add(4), ptr::read(s.add(4)));
    ptr::write_volatile(d.add(5), ptr::read(s.add(5)));
    ptr::write_volatile(d.add(6), ptr::read(s.add(6)));
    ptr::write_volatile(d.add(7), ptr::read(s.add(7)));
    ptr::write_volatile(d.add(8), ptr::read(s.add(8)));
    ptr::write_volatile(d.add(9), ptr::read(s.add(9)));
    ptr::write_volatile(d.add(10), ptr::read(s.add(10)));
    ptr::write_volatile(d.add(11), ptr::read(s.add(11)));
    ptr::write_volatile(d.add(12), ptr::read(s.add(12)));
    ptr::write_volatile(d.add(13), ptr::read(s.add(13)));
    ptr::write_volatile(d.add(14), ptr::read(s.add(14)));
    ptr::write_volatile(d.add(15), ptr::read(s.add(15)));
}

/// Direct wrapper around `bpf_probe_read_user_str` avoiding `aya_ebpf::read_str_bytes` subcall.
/// Returns byte length excluding NUL terminator (`0..=MAX_PATH_LEN - 1`).
#[inline(always)]
unsafe fn read_user_str_len(dst: *mut [u8; MAX_PATH_LEN], ptr_user: *const u8) -> usize {
    if ptr_user.is_null() {
        return 0;
    }
    let ret = bpf_probe_read_user_str(
        dst.cast::<c_void>(),
        MAX_PATH_LEN as u32,
        ptr_user.cast::<c_void>(),
    );
    if ret > 1 {
        ((ret as usize) - 1).min(MAX_PATH_LEN - 1)
    } else {
        0
    }
}

/// Reserve a ring-buffer slot and initialize common header fields directly in place.
/// When `zero_path` is `true`, zeroes all 128 bytes of `path` with aligned `u64` stores
/// so reused ring-buffer pages never leak stale path bytes from prior processes.
#[inline(always)]
pub fn reserve_event(
    kind: EventKind,
    pid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    comm: &[u8; MAX_COMM_LEN],
    flags: u32,
    zero_path: bool,
) -> Option<RingBufEntry<SentinelEvent>> {
    match EVENTS.reserve::<SentinelEvent>(0) {
        Some(mut entry) => {
            let p = entry.as_mut_ptr();
            unsafe {
                ptr::write(&raw mut (*p).timestamp_ns, bpf_ktime_get_ns());
                ptr::write(&raw mut (*p).kind, kind as u32);
                ptr::write(&raw mut (*p).pid, pid);
                ptr::write(&raw mut (*p).ppid, ppid);
                ptr::write(&raw mut (*p).uid, uid);
                ptr::write(&raw mut (*p).gid, gid);
                ptr::write(&raw mut (*p).flags, flags);
                ptr::write(&raw mut (*p).dst_addr, 0);
                ptr::write(&raw mut (*p).dst_port, 0);
                ptr::write(&raw mut (*p).addr_family, 0);
                ptr::write(&raw mut (*p).path_len, 0);
                zero_u8x16_aligned(&raw mut (*p).dst_addr_v6);
                write_u8x16_aligned(&raw mut (*p).comm, comm);
                if zero_path {
                    zero_u8x128_aligned(&raw mut (*p).path);
                }
            }
            record_emitted();
            Some(entry)
        }
        None => {
            record_dropped();
            None
        }
    }
}

/// Read a NUL-terminated userspace path directly into a reserved ring-buffer entry's `path`
/// buffer (zeroing all 128 bytes first so ring-buffer slots never retain stale tail bytes).
#[inline(always)]
pub fn read_user_path_into(entry: &mut RingBufEntry<SentinelEvent>, ptr_user: *const u8) -> usize {
    let p = entry.as_mut_ptr();
    unsafe {
        let path_ptr = &raw mut (*p).path;
        zero_u8x128_aligned(path_ptr);
        let len = read_user_str_len(path_ptr, ptr_user);
        ptr::write(&raw mut (*p).path_len, len as u8);
        len
    }
}

/// Stage a userspace path ONCE into the 8-byte-aligned per-CPU `PATH_SCRATCH` buffer and
/// perform an O(1) `LpmTrie` FIM prefix check — zero TOCTOU, zero loops, zero ringbuf HOL block.
#[inline(always)]
pub fn stage_path_and_check_fim(
    ptr_user: *const u8,
) -> Option<(usize, bool, *const [u8; MAX_PATH_LEN])> {
    let scratch = PATH_SCRATCH.get_ptr_mut(0)?;
    unsafe {
        let data_ptr = &raw mut (*scratch).data;
        zero_u8x128_aligned(data_ptr);
        let path_len = read_user_str_len(data_ptr, ptr_user);

        let mut is_fim = false;
        if path_len > 0 {
            ptr::write(&raw mut (*scratch).prefix_len, (path_len as u32) * 8);
            let key_ptr = (&raw const (*scratch).prefix_len).cast::<Key<[u8; MAX_PATH_LEN]>>();
            if let Some(&matched_len) = MONITORED_PATHS.get(&*key_ptr) {
                if path_len >= matched_len as usize {
                    is_fim = true;
                }
            }
        }

        Some((path_len, is_fim, data_ptr as *const [u8; MAX_PATH_LEN]))
    }
}

#[inline(always)]
pub fn upsert_process(pid: u32, ppid: u32, comm: &[u8; MAX_COMM_LEN], uid: u32) {
    let mut node = ProcessNode {
        ppid,
        uid,
        comm: [0u8; MAX_COMM_LEN],
    };
    unsafe {
        let d = (&raw mut node.comm).cast::<u64>();
        let lo = u64::from_ne_bytes([
            comm[0], comm[1], comm[2], comm[3], comm[4], comm[5], comm[6], comm[7],
        ]);
        let hi = u64::from_ne_bytes([
            comm[8], comm[9], comm[10], comm[11], comm[12], comm[13], comm[14], comm[15],
        ]);
        ptr::write_unaligned(d, lo);
        ptr::write_unaligned(d.add(1), hi);
    }
    let _ = PROCESS_TREE.insert(&pid, &node, 0);
}

#[inline(always)]
pub fn remove_process(pid: u32) {
    let _ = PROCESS_TREE.remove(&pid);
}

#[inline(always)]
pub fn read_at<T>(ctx: &TracePointContext, offset: usize) -> Result<T, ()> {
    unsafe { ctx.read_at(offset).map_err(|_| ()) }
}
