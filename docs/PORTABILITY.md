# Portability and BTF

ebpf-sentinel targets Linux fleets running **kernel ≥ 5.8** with **BTF** enabled (`/sys/kernel/btf/vmlinux`).

## Supported architectures

| Arch | Status |
|------|--------|
| `x86_64` | Supported |
| `aarch64` | Supported |

Other architectures will fail at eBPF compile time.

## How probes attach

| Probe | Mechanism | Notes |
|-------|-----------|-------|
| `sys_enter_execve`, `sys_enter_execveat` | Classic syscall tracepoints (`syscalls`) | Verified per-arch argument offsets (`x86_64` and `aarch64`) |
| `sys_enter_connect` | Classic syscall tracepoint (`syscalls`) | Binary `sockaddr` reads (`AF_INET` and `AF_INET6`) via `bpf_probe_read_user_buf` |
| `sys_enter_openat`, `sys_enter_openat2` | Classic syscall tracepoints (`syscalls`) | `openat2` attaches opportunistically on kernels ≥ 5.6; `openat2` validates `open_how` size and reads `open_how.flags` |
| `sys_enter_open`, `sys_enter_creat` | Classic syscall tracepoints (`syscalls`, `x86_64` only) | Attached opportunistically for legacy binaries calling `open(2)`/`creat(2)` |
| `sys_enter_clone`, `sys_exit_clone`, `sys_enter_clone3`, `sys_exit_clone3` | Classic syscall tracepoints (`syscalls`) | Distinguishes `CLONE_THREAD` worker threads from child processes so thread creation/exit never corrupts `PROCESS_TREE` |
| `sched_process_fork`, `sched_process_exec`, `sched_process_exit` | Classic sched tracepoints (`sched`) | Loader dynamically detects `sched_process_fork` `child_pid` offset from tracefs (`44` on Linux 5.8–6.11, `20` on Linux ≥ 6.12 `__data_loc` format) |

Syscall and sched offsets are defined in [`sentinel-ebpf/src/tracepoint_offsets.rs`](../sentinel-ebpf/src/tracepoint_offsets.rs). Verify against your kernel:

```bash
sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_connect/format
sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_openat2/format
sudo cat /sys/kernel/tracing/events/sched/sched_process_fork/format
sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format
```

## Path and FIM caveats

- `openat`/`openat2` probes read the userspace `filename` string passed to the syscall. Relative paths opened against a non-`AT_FDCWD` directory file descriptor (`dirfd`) are reported as passed to the syscall and are not resolved to canonical absolute paths in the kernel; FIM `LpmTrie` prefixes match paths whose string begins with a configured monitored prefix.
- `sys_enter_connect` reads binary `sockaddr` structs via `bpf_probe_read_user_buf` (never string helpers) and validates `addrlen` before reading `AF_INET` (≥ 16B) or `AF_INET6` (≥ 24B for family, port, and 128-bit address).
- On Linux ≥ 6.19 / 7.0 kernels that expose `__data_loc` user-string fields on filename syscall tracepoints (`sys_enter_execve*`, `sys_enter_open*`, `sys_enter_creat`), `ProbeLoader` automatically arms lightweight non-sampling per-CPU `perf_event` guards across all online CPUs so kernels carrying the `perf_syscall_enter` stale-head backport dispatch BPF on every core (not only CPU 0), with zero extra FDs on Linux 5.8–6.18.

## BTF requirement

The userspace loader calls `ensure_btf_available()` before loading programs. If BTF is missing:

1. Enable `CONFIG_DEBUG_INFO_BTF=y` and rebuild the kernel, or
2. Install your distro's `kernel-debug` / BTF package (e.g. Fedora `kernel-debug`, Ubuntu HWE with BTF).

## Troubleshooting

| Symptom | Likely cause |
|---------|----------------|
| `kernel BTF not found` | BTF not enabled or `/sys/kernel/btf` not mounted |
| `attach tracepoint sched_process_fork` | `/sys/kernel/tracing` (tracefs) not mounted or tracing disabled |
| Wrong connect IPs | Check sockaddr parsing; IPv4 (`AF_INET`) and IPv6 (`AF_INET6`) are supported |
| Fork events missing | Confirm `sched_process_fork` in `/sys/kernel/tracing/events/sched/` |

## CO-RE limits

All probes attach via classic tracepoints (`syscalls` and `sched`) with centralized per-architecture offset tables in `sentinel-ebpf/src/tracepoint_offsets.rs` and dynamic tracefs layout detection for `sched_process_fork` rather than C-shim CO-RE `task_struct` relocations. This keeps the probes portable across Linux 5.8 through 7.0+ (`x86_64` and `aarch64`) with zero kernel-struct layout dependencies.
