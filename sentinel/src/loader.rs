use std::collections::HashSet;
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

pub struct ProbeLoader {
    ebpf: Ebpf,
    attached: bool,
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
        })
    }

    /// Attach all kernel tracepoints (paired clone exit+enter, sched lifecycle, re-seed, syscalls).
    pub fn attach_all(&mut self) -> anyhow::Result<()> {
        if self.attached {
            return Ok(());
        }

        // Pair sys_exit_clone BEFORE sys_enter_clone so no THREAD_CLONE_TIDS flag can ever be
        // inserted without its failed-clone cleanup handler already attached.
        if Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_exit_clone",
            "syscalls",
            "sys_exit_clone",
        )
        .is_ok()
        {
            if let Err(e) = Self::attach_tracepoint(
                &mut self.ebpf,
                "sys_enter_clone",
                "syscalls",
                "sys_enter_clone",
            ) {
                log::warn!("optional tracepoint syscalls/sys_enter_clone unavailable: {e:#}");
            }
        } else {
            log::warn!("optional tracepoint syscalls/sys_exit_clone unavailable; skipping clone thread filter");
        }

        if Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_exit_clone3",
            "syscalls",
            "sys_exit_clone3",
        )
        .is_ok()
        {
            if let Err(e) = Self::attach_tracepoint(
                &mut self.ebpf,
                "sys_enter_clone3",
                "syscalls",
                "sys_enter_clone3",
            ) {
                log::warn!("optional tracepoint syscalls/sys_enter_clone3 unavailable: {e:#}");
            }
        } else {
            log::warn!("optional tracepoint syscalls/sys_exit_clone3 unavailable; skipping clone3 thread filter");
        }

        Self::attach_tracepoint(
            &mut self.ebpf,
            "sched_process_fork",
            "sched",
            "sched_process_fork",
        )?;
        Self::attach_tracepoint(
            &mut self.ebpf,
            "sched_process_exec",
            "sched",
            "sched_process_exec",
        )?;
        Self::attach_tracepoint(
            &mut self.ebpf,
            "sched_process_exit",
            "sched",
            "sched_process_exit",
        )?;

        // Re-seed with BPF_NOEXIST so processes created right before sched attach aren't missed
        // while live kernel inserts are never overwritten (zombies are filtered in parse_ppid_str).
        if let Err(e) = self.seed_process_tree_with_flags(BPF_NOEXIST) {
            log::warn!("post-attach BPF_NOEXIST /proc re-seed failed: {e:#}");
        }

        // Attach syscall telemetry probes.
        Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_enter_execve",
            "syscalls",
            "sys_enter_execve",
        )?;
        if let Err(e) = Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_enter_execveat",
            "syscalls",
            "sys_enter_execveat",
        ) {
            log::warn!("optional tracepoint syscalls/sys_enter_execveat unavailable: {e:#}");
        }
        Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_enter_connect",
            "syscalls",
            "sys_enter_connect",
        )?;
        Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_enter_openat",
            "syscalls",
            "sys_enter_openat",
        )?;
        if let Err(e) = Self::attach_tracepoint(
            &mut self.ebpf,
            "sys_enter_openat2",
            "syscalls",
            "sys_enter_openat2",
        ) {
            log::warn!("optional tracepoint syscalls/sys_enter_openat2 unavailable: {e:#}");
        }

        // Legacy x86_64 open/creat syscalls (optional — absent on aarch64).
        if self.ebpf.program("sys_enter_open").is_some() {
            if let Err(e) = Self::attach_tracepoint(
                &mut self.ebpf,
                "sys_enter_open",
                "syscalls",
                "sys_enter_open",
            ) {
                log::warn!("optional tracepoint syscalls/sys_enter_open unavailable: {e:#}");
            }
        }
        if self.ebpf.program("sys_enter_creat").is_some() {
            if let Err(e) = Self::attach_tracepoint(
                &mut self.ebpf,
                "sys_enter_creat",
                "syscalls",
                "sys_enter_creat",
            ) {
                log::warn!("optional tracepoint syscalls/sys_enter_creat unavailable: {e:#}");
            }
        }

        self.attached = true;
        Ok(())
    }

    fn attach_tracepoint(
        ebpf: &mut Ebpf,
        program: &str,
        category: &str,
        name: &str,
    ) -> anyhow::Result<()> {
        let prog: &mut TracePoint = ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} not found"))?
            .try_into()?;
        prog.load()
            .with_context(|| format!("load tracepoint {category}/{name}"))?;
        prog.attach(category, name)
            .with_context(|| format!("attach {category}/{name}"))?;
        log::info!("attached tracepoint {category}/{name}");
        Ok(())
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

        let cfg = FilterConfig {
            self_pid: std::process::id(),
            monitored_count: monitored_count.min(MAX_MONITORED_PATHS as u32),
            flags,
            _pad: 0,
        };
        map.set(0, cfg, 0)?;
        log::info!(
            "configured kernel filter: self_pid={} monitored_paths={} filter_non_ip_connect={} filter_readonly_open={}",
            cfg.self_pid,
            cfg.monitored_count,
            filter_non_ip_connect,
            filter_readonly_open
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
}
