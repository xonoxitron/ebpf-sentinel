#![no_std]
#![no_main]

mod helpers;
mod probes;
mod tracepoint_offsets;

use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    macros::map,
    maps::{Array, LpmTrie, LruHashMap, PerCpuArray, RingBuf},
};

use sentinel_common::{FilterConfig, KernelStats, ProcessNode, MAX_MONITORED_PATHS, MAX_PATH_LEN};

/// 8-byte aligned per-CPU scratch wrapper around `LpmTrie::Key<[u8; MAX_PATH_LEN]>`.
///
/// `_pad` places `prefix_len` at offset 4 (4-byte aligned) and `data` at offset 8
/// (8-byte aligned), enabling 16× aligned `u64` stores/copies with zero `memset`/`memcpy` subcalls.
#[repr(C, align(8))]
pub struct PathScratch {
    pub _pad: u32,
    pub prefix_len: u32,
    pub data: [u8; MAX_PATH_LEN],
}

const _: () = {
    assert!(core::mem::offset_of!(PathScratch, prefix_len) == 4);
    assert!(core::mem::offset_of!(PathScratch, data) == 8);
    assert!(core::mem::size_of::<PathScratch>() == 8 + MAX_PATH_LEN);
};

/// 4 MiB ring buffer (~20,971 fixed-size events) to absorb heavy syscall bursts without drops.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Kernel-managed LRU process table — O(1) eviction ensures inserts never fail with -E2BIG.
#[map]
static PROCESS_TREE: LruHashMap<u32, ProcessNode> = LruHashMap::with_max_entries(65_536, 0);

/// Tracks in-flight `clone`/`clone3` callers with `CLONE_THREAD | CLONE_SIGHAND` so
/// `sched_process_fork` ignores thread creations (cleaned up on both fork and failed syscall exit).
#[map]
static THREAD_CLONE_TIDS: LruHashMap<u32, u8> = LruHashMap::with_max_entries(16_384, 0);

/// O(1) in-kernel Longest Prefix Match (LPM) trie for FIM monitored path prefixes.
/// Eliminates nested loops and BPF verifier complexity risks while supporting up to 1,024 prefixes.
#[map]
static MONITORED_PATHS: LpmTrie<[u8; MAX_PATH_LEN], u32> =
    LpmTrie::with_max_entries(MAX_MONITORED_PATHS as u32, BPF_F_NO_PREALLOC);

/// Per-CPU 8-byte aligned scratch key for write-mode `open*` single-read path staging + LPM lookup.
#[map]
static PATH_SCRATCH: PerCpuArray<PathScratch> = PerCpuArray::with_max_entries(1, 0);

/// Runtime filter configuration (self-PID exclusion, monitored path count, filter flags).
#[map]
static FILTER_CONFIG: Array<FilterConfig> = Array::with_max_entries(1, 0);

/// Lock-free per-CPU counters for emitted and dropped ring buffer events.
#[map]
static STATS: PerCpuArray<KernelStats> = PerCpuArray::with_max_entries(1, 0);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
