//! Architecture-specific tracepoint argument offsets.
//!
//! Verified against Linux BTF (`trace_event_raw_sys_enter`, `trace_event_raw_sys_exit`,
//! `trace_event_raw_sched_process_fork`, `trace_event_raw_sched_process_exec`)
//! and `/sys/kernel/tracing/events/{syscalls,sched}/*/format` on `x86_64` and `aarch64`.

#[cfg(bpf_target_arch = "x86_64")]
mod arch {
    // struct trace_entry (8B) + int __syscall_nr (4B) + pad (4B) = 16B header,
    // followed by 8-byte syscall argument slots (or `long ret` for sys_exit).
    pub const SYS_EXIT_RET: usize = 16;

    pub const SYS_ENTER_EXECVE_FILENAME: usize = 16;
    pub const SYS_ENTER_EXECVEAT_FILENAME: usize = 24;
    pub const SYS_ENTER_EXECVEAT_FLAGS: usize = 48;

    pub const SYS_ENTER_CONNECT_ADDR: usize = 24;
    pub const SYS_ENTER_CONNECT_ADDRLEN: usize = 32;

    pub const SYS_ENTER_OPEN_FILENAME: usize = 16;
    pub const SYS_ENTER_OPEN_FLAGS: usize = 24;
    pub const SYS_ENTER_CREAT_FILENAME: usize = 16;

    pub const SYS_ENTER_OPENAT_FILENAME: usize = 24;
    pub const SYS_ENTER_OPENAT_FLAGS: usize = 32;
    pub const SYS_ENTER_OPENAT2_FILENAME: usize = 24;
    pub const SYS_ENTER_OPENAT2_HOW: usize = 32;
    pub const SYS_ENTER_OPENAT2_SIZE: usize = 40;

    pub const SYS_ENTER_CLONE_FLAGS: usize = 16;
    pub const SYS_ENTER_CLONE3_UARGS: usize = 16;
    pub const SYS_ENTER_CLONE3_SIZE: usize = 24;

    // struct trace_event_raw_sched_process_fork:
    //   Linux 5.8–6.11: fixed char[16] parent_comm/child_comm -> child_pid at offset 44
    //   Linux >= 6.12:  __data_loc char[] parent_comm/child_comm -> child_pid at offset 20
    pub const SCHED_PROCESS_FORK_CHILD_PID_LEGACY: usize = 44;
    pub const SCHED_PROCESS_FORK_CHILD_PID_DATALOC: usize = 20;

    // struct trace_event_raw_sched_process_exec:
    //   ent (0..8), __data_loc_filename (8..12), pid (12..16), old_pid (16..20)
    pub const SCHED_PROCESS_EXEC_PID: usize = 12;
}

#[cfg(bpf_target_arch = "aarch64")]
mod arch {
    pub const SYS_EXIT_RET: usize = 16;

    pub const SYS_ENTER_EXECVE_FILENAME: usize = 16;
    pub const SYS_ENTER_EXECVEAT_FILENAME: usize = 24;
    pub const SYS_ENTER_EXECVEAT_FLAGS: usize = 48;

    pub const SYS_ENTER_CONNECT_ADDR: usize = 24;
    pub const SYS_ENTER_CONNECT_ADDRLEN: usize = 32;

    pub const SYS_ENTER_OPENAT_FILENAME: usize = 24;
    pub const SYS_ENTER_OPENAT_FLAGS: usize = 32;
    pub const SYS_ENTER_OPENAT2_FILENAME: usize = 24;
    pub const SYS_ENTER_OPENAT2_HOW: usize = 32;
    pub const SYS_ENTER_OPENAT2_SIZE: usize = 40;

    pub const SYS_ENTER_CLONE_FLAGS: usize = 16;
    pub const SYS_ENTER_CLONE3_UARGS: usize = 16;
    pub const SYS_ENTER_CLONE3_SIZE: usize = 24;

    pub const SCHED_PROCESS_FORK_CHILD_PID_LEGACY: usize = 44;
    pub const SCHED_PROCESS_FORK_CHILD_PID_DATALOC: usize = 20;
    pub const SCHED_PROCESS_EXEC_PID: usize = 12;
}

#[cfg(not(any(bpf_target_arch = "x86_64", bpf_target_arch = "aarch64")))]
compile_error!("sentinel-ebpf supports only x86_64 and aarch64 BPF targets");

pub use arch::*;
