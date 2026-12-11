use std::collections::HashSet;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::path::Path;

use anyhow::Context as _;
use aya::maps::{
    lpm_trie::{Key as LpmKey, LpmTrie},
    Array, HashMap, MapData, PerCpuArray, RingBuf,
};
use aya::programs::TracePoint;
use aya::Ebpf;
use sentinel_common::{
    FilterConfig, KernelStats, ProcessNode, CFG_EMIT_PROCESS_EXIT, CFG_FILTER_NON_IP_CONNECT,
    CFG_FILTER_READONLY_OPEN, MAX_COMM_LEN, MAX_MONITORED_PATHS, MAX_PATH_LEN,
};

const BTF_VMLINUX: &str = "/sys/kernel/btf/vmlinux";
/// Linux `BPF_NOEXIST` flag for `bpf_map_update_elem`: only insert if key does not yet exist.
const BPF_NOEXIST: u64 = 1;
/// Linux `PERF_TYPE_TRACEPOINT` from `<linux/perf_event.h>`.
const PERF_TYPE_TRACEPOINT: u32 = 2;
/// Linux `PERF_ATTR_SIZE_VER0` (64 bytes, ABI-stable across Linux 2.6.31–7.x on x86_64/aarch64).
const PERF_ATTR_SIZE_VER0: u32 = 64;
/// Linux `PERF_FLAG_FD_CLOEXEC` from `<linux/perf_event.h>`.
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;

#[repr(C)]
struct PerfEventAttrV0 {
    type_: u32,
    size: u32,
    config: u64,
    _rest: [u64; 6],
}

const _: () = {
    assert!(core::mem::size_of::<PerfEventAttrV0>() == PERF_ATTR_SIZE_VER0 as usize);
};

pub struct ProbeLoader {
    ebpf: Ebpf,
    attached: bool,
    /// Per-CPU `perf_event` guards for faultable (`__data_loc`) syscall tracepoints on CPUs != 0.
    ///
    /// On Linux 7.0-stable kernels carrying the `perf_syscall_enter` stale-head backport
    /// (`2c2b322acd` without `57918341dd`), `perf_syscall_enter` checks
    /// `hlist_empty(this_cpu_ptr(perf_events))` before `perf_call_bpf_enter()`. Because
    /// `aya::programs::TracePoint::attach` opens a single `perf_event` on CPU 0, syscalls on
    /// CPUs 1..N-1 would otherwise be silently skipped. Opening a lightweight non-sampling
    /// `perf_event` on each online CPU != 0 keeps `perf_events` non-empty across all cores while
    /// the BPF program remains attached once globally (and returns `0`, skipping perf samples).
    _perf_cpu_guards: Vec<OwnedFd>,
}

/// Handle to the per-CPU kernel telemetry stats map (`STATS`).
pub struct KernelStatsReader {
    map: PerCpuArray<MapData, KernelStats>,
}

impl KernelStatsReader {
    /// Sum per-CPU emitted and ring-buffer dropped event counters across all online CPUs.
    pub fn snapshot(&self) -> anyhow::Result<KernelStats> {
        let values = self.map.get(&0, 0).context("read kernel STATS map")?;
        let mut total = KernelStats::default();
        for cpu in values.iter() {
            total.events_emitted = total.events_emitted.saturating_add(cpu.events_emitted);
            total.events_dropped = total.events_dropped.saturating_add(cpu.events_dropped);
        }
        Ok(total)
    }
}

impl ProbeLoader {
    /// Load eBPF bytecode into memory and attach all tracepoints (convenience constructor).
    ///
    /// For zero startup race in production, prefer [`Self::load_unattached`], populate maps and
    /// filter config, seed the process tree, and then call [`Self::attach_all`].
    pub fn load() -> anyhow::Result<Self> {
        let mut loader = Self::load_unattached()?;
        loader.configure_filter(0, true, true, false)?;
        loader.seed_process_tree()?;
        loader.attach_all()?;
        Ok(loader)
    }

    /// Load eBPF bytecode and create BPF maps WITHOUT attaching tracepoints yet.
    pub fn load_unattached() -> anyhow::Result<Self> {
        ensure_btf_available()?;
        log_kernel_info();

        let ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/sentinel"
        )))?;

        Ok(Self {
            ebpf,
            attached: false,
            _perf_cpu_guards: Vec::new(),
        })
    }

    /// Attach all kernel tracepoints (paired clone exit+enter, sched lifecycle, re-seed, syscalls).
    pub fn attach_all(&mut self) -> anyhow::Result<()> {
        if self.attached {
            return Ok(());
        }

        // Pair sys_exit_clone BEFORE sys_enter_clone so no THREAD_CLONE_TIDS flag can ever be
        // inserted without its failed-clone cleanup handler already attached.
        if self
            .attach_tracepoint("sys_exit_clone", "syscalls", "sys_exit_clone")
            .is_ok()
        {
            if let Err(e) = self.attach_tracepoint("sys_enter_clone", "syscalls", "sys_enter_clone")
            {
                log::warn!("optional tracepoint syscalls/sys_enter_clone unavailable: {e:#}");
            }
        } else {
            log::warn!("optional tracepoint syscalls/sys_exit_clone unavailable; skipping clone thread filter");
        }

        if self
            .attach_tracepoint("sys_exit_clone3", "syscalls", "sys_exit_clone3")
            .is_ok()
        {
            if let Err(e) =
                self.attach_tracepoint("sys_enter_clone3", "syscalls", "sys_enter_clone3")
            {
                log::warn!("optional tracepoint syscalls/sys_enter_clone3 unavailable: {e:#}");
            }
        } else {
            log::warn!("optional tracepoint syscalls/sys_exit_clone3 unavailable; skipping clone3 thread filter");
        }

        self.attach_tracepoint("sched_process_fork", "sched", "sched_process_fork")?;
        self.attach_tracepoint("sched_process_exec", "sched", "sched_process_exec")?;
        self.attach_tracepoint("sched_process_exit", "sched", "sched_process_exit")?;

        // Re-seed with BPF_NOEXIST so processes created right before sched attach aren't missed
        // while live kernel inserts are never overwritten (zombies are filtered in parse_ppid_str).
        if let Err(e) = self.seed_process_tree_with_flags(BPF_NOEXIST) {
            log::warn!("post-attach BPF_NOEXIST /proc re-seed failed: {e:#}");
        }

        // Attach syscall telemetry probes.
        self.attach_tracepoint("sys_enter_execve", "syscalls", "sys_enter_execve")?;
        if let Err(e) =
            self.attach_tracepoint("sys_enter_execveat", "syscalls", "sys_enter_execveat")
        {
            log::warn!("optional tracepoint syscalls/sys_enter_execveat unavailable: {e:#}");
        }
        self.attach_tracepoint("sys_enter_connect", "syscalls", "sys_enter_connect")?;
        self.attach_tracepoint("sys_enter_openat", "syscalls", "sys_enter_openat")?;
        if let Err(e) = self.attach_tracepoint("sys_enter_openat2", "syscalls", "sys_enter_openat2")
        {
            log::warn!("optional tracepoint syscalls/sys_enter_openat2 unavailable: {e:#}");
        }

        // Legacy x86_64 open/creat syscalls (optional — absent on aarch64).
        if self.ebpf.program("sys_enter_open").is_some() {
            if let Err(e) = self.attach_tracepoint("sys_enter_open", "syscalls", "sys_enter_open") {
                log::warn!("optional tracepoint syscalls/sys_enter_open unavailable: {e:#}");
            }
        }
        if self.ebpf.program("sys_enter_creat").is_some() {
            if let Err(e) = self.attach_tracepoint("sys_enter_creat", "syscalls", "sys_enter_creat")
            {
                log::warn!("optional tracepoint syscalls/sys_enter_creat unavailable: {e:#}");
            }
        }

        self.attached = true;
        Ok(())
    }

    fn attach_tracepoint(
        &mut self,
        program: &str,
        category: &str,
        name: &str,
    ) -> anyhow::Result<()> {
        let prog: &mut TracePoint = self
            .ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} not found"))?
            .try_into()?;
        prog.load()
            .with_context(|| format!("load tracepoint {category}/{name}"))?;
        prog.attach(category, name)
            .with_context(|| format!("attach {category}/{name}"))?;

        let extra_cpus = if category == "syscalls" && tracepoint_has_dataloc(category, name) {
            self.arm_faultable_syscall_all_cpus(category, name)
        } else {
            0
        };
        if extra_cpus > 0 {
            log::info!(
                "attached tracepoint {category}/{name} (+{extra_cpus} per-CPU perf guards for __data_loc syscall)"
            );
        } else {
            log::info!("attached tracepoint {category}/{name}");
        }
        Ok(())
    }

    /// Open lightweight non-sampling `perf_event` guards on every online CPU != 0 for faultable
    /// (`__data_loc`) syscall tracepoints so Linux 7.0-stable kernels dispatch BPF on all cores.
    fn arm_faultable_syscall_all_cpus(&mut self, category: &str, name: &str) -> usize {
        let Some(tp_id) = read_tracepoint_id(category, name) else {
            return 0;
        };
        let cpus = read_online_cpus();
        let needed_extra = cpus.iter().filter(|&&c| c != 0).count();
        if needed_extra == 0 {
            return 0;
        }
        ensure_nofile_headroom(needed_extra.saturating_mul(8));

        let mut armed = 0usize;
        for cpu in cpus {
            if cpu == 0 {
                continue;
            }
            match open_perf_tracepoint_cpu(tp_id, cpu) {
                Ok(fd) => {
                    self._perf_cpu_guards.push(fd);
                    armed += 1;
                }
                Err(err) => {
                    log::warn!(
                        "failed to open per-CPU perf guard for {category}/{name} on cpu {cpu}: {err}"
                    );
                }
            }
        }
        armed
    }

    pub fn ring_buf(&mut self) -> anyhow::Result<RingBuf<MapData>> {
        Ok(RingBuf::try_from(
            self.ebpf.take_map("EVENTS").context("EVENTS map")?,
        )?)
    }

    pub fn stats_reader(&mut self) -> anyhow::Result<KernelStatsReader> {
        let map: PerCpuArray<MapData, KernelStats> =
            PerCpuArray::try_from(self.ebpf.take_map("STATS").context("STATS map")?)?;
        Ok(KernelStatsReader { map })
    }

    /// Populate the in-kernel `LpmTrie` with deduplicated valid monitored FIM path prefixes.
    ///
    /// Returns the number of unique prefixes successfully loaded into BPF.
    pub fn populate_monitored_paths(&mut self, paths: &[String]) -> anyhow::Result<u32> {
        let mut trie: LpmTrie<_, [u8; MAX_PATH_LEN], u32> = LpmTrie::try_from(
            self.ebpf
                .map_mut("MONITORED_PATHS")
                .context("MONITORED_PATHS map")?,
        )?;

        let mut seen: HashSet<&str> = HashSet::new();
        let mut valid: Vec<&str> = Vec::new();
        for path in paths {
            if path.is_empty() || path.contains('\0') {
                log::warn!("skipping invalid empty/NUL monitored path entry");
                continue;
            }
            if path.len() >= MAX_PATH_LEN {
                log::warn!(
                    "monitored path exceeds {} bytes and is skipped to prevent prefix widening: {path}",
                    MAX_PATH_LEN - 1
                );
                continue;
            }
            if seen.insert(path.as_str()) {
                valid.push(path.as_str());
            }
        }

        if valid.len() > MAX_MONITORED_PATHS {
            log::warn!(
                "monitored_paths has {} unique valid entries; only the first {} are loaded into BPF",
                valid.len(),
                MAX_MONITORED_PATHS
            );
        }

        let mut loaded: u32 = 0;
        for path in valid.into_iter().take(MAX_MONITORED_PATHS) {
            let bytes = path.as_bytes();
            let mut data = [0u8; MAX_PATH_LEN];
            data[..bytes.len()].copy_from_slice(bytes);
            let key = LpmKey::new((bytes.len() as u32) * 8, data);
            trie.insert(&key, bytes.len() as u32, 0)?;
            loaded += 1;
            log::info!("monitoring path prefix: {path}");
        }

        Ok(loaded)
    }

    /// Push runtime kernel filter settings (self-PID exclusion, monitored path count, flags).
    pub fn configure_filter(
        &mut self,
        monitored_count: u32,
        filter_non_ip_connect: bool,
        emit_process_exit: bool,
        filter_readonly_open: bool,
    ) -> anyhow::Result<()> {
        let mut map: Array<_, FilterConfig> = Array::try_from(
            self.ebpf
                .map_mut("FILTER_CONFIG")
                .context("FILTER_CONFIG map")?,
        )?;

        let mut flags = 0u32;
        if filter_non_ip_connect {
            flags |= CFG_FILTER_NON_IP_CONNECT;
        }
        if emit_process_exit {
            flags |= CFG_EMIT_PROCESS_EXIT;
        }
        if filter_readonly_open {
            flags |= CFG_FILTER_READONLY_OPEN;
        }

        let fork_child_pid_offset =
            detect_tracepoint_field_offset("sched", "sched_process_fork", "child_pid", 44);
        if !matches!(fork_child_pid_offset, 20 | 44) {
            log::warn!(
                "unexpected sched/sched_process_fork child_pid offset={fork_child_pid_offset}; falling back to legacy 44"
            );
        }
        let exec_pid_offset =
            detect_tracepoint_field_offset("sched", "sched_process_exec", "pid", 12);
        if exec_pid_offset != 12 {
            log::warn!(
                "unexpected sched/sched_process_exec pid offset={exec_pid_offset}; expected 12"
            );
        }

        let cfg = FilterConfig {
            self_pid: std::process::id(),
            monitored_count: monitored_count.min(MAX_MONITORED_PATHS as u32),
            flags,
            fork_child_pid_offset,
            exec_pid_offset,
        };
        map.set(0, cfg, 0)?;
        log::info!(
            "configured kernel filter: self_pid={} monitored_paths={} filter_non_ip_connect={} filter_readonly_open={} fork_child_pid_offset={} exec_pid_offset={}",
            cfg.self_pid,
            cfg.monitored_count,
            filter_non_ip_connect,
            filter_readonly_open,
            cfg.fork_child_pid_offset,
            cfg.exec_pid_offset,
        );
        Ok(())
    }

    pub fn seed_process_tree(&mut self) -> anyhow::Result<()> {
        self.seed_process_tree_with_flags(0)
    }

    fn seed_process_tree_with_flags(&mut self, flags: u64) -> anyhow::Result<()> {
        let mut map: HashMap<_, u32, ProcessNode> = HashMap::try_from(
            self.ebpf
                .map_mut("PROCESS_TREE")
                .context("PROCESS_TREE map")?,
        )?;

        let proc_dir = Path::new("/proc");
        let mut seeded = 0usize;
        for entry in std::fs::read_dir(proc_dir).context("read /proc")? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            let pid_dir = proc_dir.join(name_str);
            // Skip vanished or zombie/dead processes rather than inserting ghost entries.
            let Ok(comm_str) = std::fs::read_to_string(pid_dir.join("comm")) else {
                continue;
            };
            let Some(ppid) = parse_ppid(&pid_dir.join("stat")) else {
                continue;
            };
            let Some(uid) = parse_uid(&pid_dir.join("status")) else {
                continue;
            };

            let trimmed = comm_str.trim_end_matches('\n').as_bytes();
            let mut comm_arr = [0u8; MAX_COMM_LEN];
            let copy_len = trimmed.len().min(MAX_COMM_LEN - 1);
            comm_arr[..copy_len].copy_from_slice(&trimmed[..copy_len]);

            let node = ProcessNode {
                ppid,
                uid,
                comm: comm_arr,
            };
            if map.insert(pid, node, flags).is_ok() {
                seeded += 1;
            }
        }
        log::info!("seeded {seeded} processes into kernel PROCESS_TREE from /proc (flags={flags})");
        Ok(())
    }
}

/// Require kernel BTF before loading eBPF programs.
pub fn ensure_btf_available() -> anyhow::Result<()> {
    if !Path::new(BTF_VMLINUX).exists() {
        anyhow::bail!(
            "kernel BTF not found at {BTF_VMLINUX}. \
             Enable CONFIG_DEBUG_INFO_BTF (Linux ≥ 5.8) or install the kernel BTF package. \
             See docs/PORTABILITY.md."
        );
    }
    Ok(())
}

fn read_tracefs_event_file(category: &str, name: &str, file: &str) -> Option<String> {
    for base in [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ] {
        let path = Path::new(base).join(category).join(name).join(file);
        if let Ok(text) = std::fs::read_to_string(&path) {
            return Some(text);
        }
    }
    None
}

fn tracepoint_has_dataloc(category: &str, name: &str) -> bool {
    read_tracefs_event_file(category, name, "format")
        .is_some_and(|text| text.contains("__data_loc"))
}

fn read_tracepoint_id(category: &str, name: &str) -> Option<u32> {
    read_tracefs_event_file(category, name, "id")?
        .trim()
        .parse::<u32>()
        .ok()
}

fn read_online_cpus() -> Vec<i32> {
    if let Ok(text) = std::fs::read_to_string("/sys/devices/system/cpu/online") {
        let cpus = parse_online_cpus(&text);
        if !cpus.is_empty() {
            return cpus;
        }
    }
    let count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    (0..count as i32).collect()
}

/// Parse Linux cpulist syntax (e.g. `"0-3"`, `"0,2-5,7\n"`) into sorted unique CPU indices.
pub(crate) fn parse_online_cpus(text: &str) -> Vec<i32> {
    let mut out = Vec::new();
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<i32>(), end_s.trim().parse::<i32>())
            {
                if start >= 0 && end >= start && (end - start) <= 65_536 {
                    out.extend(start..=end);
                }
            }
        } else if let Ok(cpu) = part.parse::<i32>() {
            if cpu >= 0 {
                out.push(cpu);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn open_perf_tracepoint_cpu(tp_id: u32, cpu: i32) -> std::io::Result<OwnedFd> {
    let attr = PerfEventAttrV0 {
        type_: PERF_TYPE_TRACEPOINT,
        size: PERF_ATTR_SIZE_VER0,
        config: u64::from(tp_id),
        _rest: [0; 6],
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttrV0,
            -1 as libc::pid_t,
            cpu as libc::c_int,
            -1 as libc::c_int,
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(ret as libc::c_int) })
    }
}

fn ensure_nofile_headroom(extra_fds: usize) {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return;
    }
    let desired = (extra_fds as libc::rlim_t).saturating_add(1024);
    if rlim.rlim_cur < desired {
        let target = desired.min(rlim.rlim_max).min(65_536);
        if target > rlim.rlim_cur {
            let next = libc::rlimit {
                rlim_cur: target,
                rlim_max: rlim.rlim_max,
            };
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &next) };
        }
    }
}

fn detect_tracepoint_field_offset(
    category: &str,
    name: &str,
    field_name: &str,
    default: u16,
) -> u16 {
    if let Some(text) = read_tracefs_event_file(category, name, "format") {
        if let Some(off) = parse_tracepoint_field_offset(&text, field_name) {
            return off;
        }
    }
    default
}

/// Parse `offset:<N>` for an exact tracepoint field name from a tracefs `format` file.
///
/// Example lines:
/// - `field:pid_t child_pid; offset:20; size:4; signed:1;`
/// - `field:char parent_comm[16]; offset:8; size:16; signed:0;`
pub(crate) fn parse_tracepoint_field_offset(format_text: &str, field_name: &str) -> Option<u16> {
    for line in format_text.lines() {
        let mut decl: Option<&str> = None;
        let mut offset: Option<u16> = None;
        for part in line.split(';') {
            let trimmed = part.trim();
            if let Some(rest) = trimmed.strip_prefix("field:") {
                decl = Some(rest.trim());
            } else if let Some(rest) = trimmed.strip_prefix("offset:") {
                offset = rest.trim().parse::<u16>().ok();
            }
        }
        let (Some(decl), Some(off)) = (decl, offset) else {
            continue;
        };
        // Last whitespace-separated token in `field:` is `<name>` or `<name>[N]` or `*<name>`.
        let Some(last_tok) = decl.split_whitespace().last() else {
            continue;
        };
        let ident = last_tok
            .trim_start_matches('*')
            .split('[')
            .next()
            .unwrap_or("");
        if ident == field_name {
            return Some(off);
        }
    }
    None
}

fn log_kernel_info() {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let arch = std::env::consts::ARCH;
    log::info!("kernel {release} ({arch}), BTF available at {BTF_VMLINUX}");
}

/// Parse PPID (field 4) from `/proc/<pid>/stat` without allocating, panicking on truncated
/// input, or seeding dead/zombie tasks (`Z`/`X`/`x`).
pub(crate) fn parse_ppid(stat_path: &Path) -> Option<u32> {
    let stat = std::fs::read_to_string(stat_path).ok()?;
    parse_ppid_str(&stat)
}

pub(crate) fn parse_ppid_str(stat: &str) -> Option<u32> {
    // Format: pid (comm) state ppid ...
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    fields.next()?.parse().ok()
}

fn parse_uid(status_path: &Path) -> Option<u32> {
    let status = std::fs::read_to_string(status_path).ok()?;
    for line in status.lines() {
        if let Some(val) = line.strip_prefix("Uid:") {
            return val.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

pub fn raise_memlock_limit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        log::warn!(
            "could not raise memlock rlimit: {}",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btf_path_constant() {
        assert!(BTF_VMLINUX.contains("vmlinux"));
    }

    #[test]
    fn parse_ppid_handles_parens_zombies_and_truncated_input() {
        assert_eq!(parse_ppid_str("1234 (my (weird) proc) S 42 1234"), Some(42));
        // Zombies / dead tasks must be filtered out to prevent ghost entries
        assert_eq!(parse_ppid_str("1234 (defunct) Z 42 1234"), None);
        assert_eq!(parse_ppid_str("1234 (dead) X 42 1234"), None);
        assert_eq!(parse_ppid_str("1234 (dead) x 42 1234"), None);
        assert_eq!(parse_ppid_str("1234 (proc)"), None);
        assert_eq!(parse_ppid_str("1234 (proc) S"), None);
        assert_eq!(parse_ppid_str(""), None);
    }

    #[test]
    fn parse_tracepoint_field_offset_supports_legacy_and_dataloc_sched_fork() {
        let linux_6_8 = "\
name: sched_process_fork
ID: 312
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char child_comm[16];\toffset:28;\tsize:16;\tsigned:0;
\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;
";
        assert_eq!(
            parse_tracepoint_field_offset(linux_6_8, "child_pid"),
            Some(44)
        );
        assert_eq!(
            parse_tracepoint_field_offset(linux_6_8, "parent_comm"),
            Some(8)
        );

        let linux_7_0 = "\
name: sched_process_fork
ID: 304
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;
";
        assert_eq!(
            parse_tracepoint_field_offset(linux_7_0, "child_pid"),
            Some(20)
        );

        let sched_exec = "\
name: sched_process_exec
format:
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:pid_t old_pid;\toffset:16;\tsize:4;\tsigned:1;
";
        assert_eq!(parse_tracepoint_field_offset(sched_exec, "pid"), Some(12));
        assert_eq!(
            parse_tracepoint_field_offset(sched_exec, "old_pid"),
            Some(16)
        );
        assert_eq!(parse_tracepoint_field_offset(sched_exec, "missing"), None);
    }

    #[test]
    fn parse_online_cpus_handles_ranges_lists_and_duplicates() {
        assert_eq!(parse_online_cpus("0\n"), vec![0]);
        assert_eq!(parse_online_cpus("0-3\n"), vec![0, 1, 2, 3]);
        assert_eq!(parse_online_cpus("0,2-4,7,3"), vec![0, 2, 3, 4, 7]);
        assert!(parse_online_cpus("").is_empty());
        assert!(parse_online_cpus("invalid").is_empty());
    }
}
