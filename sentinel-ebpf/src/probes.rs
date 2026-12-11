use core::ptr;

use aya_ebpf::{
    helpers::{bpf_probe_read_user, bpf_probe_read_user_buf},
    macros::tracepoint,
    programs::TracePointContext,
};
use sentinel_common::{
    EventKind, AF_INET, AF_INET6, CFG_EMIT_PROCESS_EXIT, CFG_FILTER_NON_IP_CONNECT,
    CFG_FILTER_READONLY_OPEN, MAX_COMM_LEN,
};

use crate::helpers::{
    cfg_flags, cfg_fork_child_pid_offset, cfg_monitored_count, copy_u8x128_aligned, current_pid,
    current_pid_tgid, filter_config, is_self_pid, lookup_ppid, read_at, read_comm, read_uid_gid,
    read_user_path_into, remove_process, reserve_event, stage_path_and_check_fim, upsert_process,
};
use crate::tracepoint_offsets::{
    SCHED_PROCESS_EXEC_PID, SCHED_PROCESS_FORK_CHILD_PID_DATALOC,
    SCHED_PROCESS_FORK_CHILD_PID_LEGACY, SYS_ENTER_CLONE3_SIZE, SYS_ENTER_CLONE3_UARGS,
    SYS_ENTER_CLONE_FLAGS, SYS_ENTER_CONNECT_ADDR, SYS_ENTER_CONNECT_ADDRLEN,
    SYS_ENTER_EXECVEAT_FILENAME, SYS_ENTER_EXECVEAT_FLAGS, SYS_ENTER_EXECVE_FILENAME,
    SYS_ENTER_OPENAT2_FILENAME, SYS_ENTER_OPENAT2_HOW, SYS_ENTER_OPENAT2_SIZE,
    SYS_ENTER_OPENAT_FILENAME, SYS_ENTER_OPENAT_FLAGS, SYS_EXIT_RET,
};
#[cfg(bpf_target_arch = "x86_64")]
use crate::tracepoint_offsets::{
    SYS_ENTER_CREAT_FILENAME, SYS_ENTER_OPEN_FILENAME, SYS_ENTER_OPEN_FLAGS,
};
use crate::{PROCESS_TREE, THREAD_CLONE_TIDS};

const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_THREAD_VALID_MASK: u64 = CLONE_THREAD | CLONE_SIGHAND;
const CLONE_ARGS_SIZE_VER0: u64 = 64;
const OPEN_HOW_SIZE_VER0: u64 = 24;
const OPEN_HOW_SIZE_MAX: u64 = 4096;
const SOCKADDR_MAX_LEN: i32 = 128;
const AF_MAX: u16 = 46;

#[tracepoint(category = "syscalls", name = "sys_enter_execve")]
pub fn sys_enter_execve(ctx: TracePointContext) -> u32 {
    let _ = try_exec_common(&ctx, SYS_ENTER_EXECVE_FILENAME, 0);
    0
}

#[tracepoint(category = "syscalls", name = "sys_enter_execveat")]
pub fn sys_enter_execveat(ctx: TracePointContext) -> u32 {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return 0;
    }
    let flags = read_at::<u64>(&ctx, SYS_ENTER_EXECVEAT_FLAGS).unwrap_or(0) as u32;
    let _ = try_exec_common(&ctx, SYS_ENTER_EXECVEAT_FILENAME, flags);
    0
}

#[inline(always)]
fn try_exec_common(ctx: &TracePointContext, filename_offset: usize, flags: u32) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }

    let filename_ptr: *const u8 = read_at(ctx, filename_offset)?;
    let comm = read_comm();
    let ppid = lookup_ppid(pid);
    let (uid, gid) = read_uid_gid();

    if let Some(mut entry) =
        reserve_event(EventKind::Exec, pid, ppid, uid, gid, &comm, flags, false)
    {
        let _ = read_user_path_into(&mut entry, filename_ptr);
        entry.submit(0);
    }
    Ok(())
}

#[tracepoint(category = "syscalls", name = "sys_enter_connect")]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let _ = try_connect(ctx);
    0
}

#[inline(always)]
fn try_connect(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }

    let addr_ptr: *const u8 = read_at(&ctx, SYS_ENTER_CONNECT_ADDR)?;
    let addrlen = read_at::<u64>(&ctx, SYS_ENTER_CONNECT_ADDRLEN)? as i32;
    if addr_ptr.is_null() || !(2..=SOCKADDR_MAX_LEN).contains(&addrlen) {
        return Ok(());
    }

    let filter_non_ip = (cfg_flags(cfg) & CFG_FILTER_NON_IP_CONNECT) != 0;
    // IPv4 sockaddr_in requires 16 bytes; IPv6 requires >= 24 bytes.
    if filter_non_ip && addrlen < 16 {
        return Ok(());
    }

    let addr_family: u8;
    let mut dst_port = 0u16;
    let mut dst_addr = 0u32;
    let mut v6_lo = 0u64;
    let mut v6_hi = 0u64;

    if addrlen >= 24 {
        // Single userspace read handles both AF_INET and AF_INET6 without TOCTOU.
        let mut sa = [0u8; 24];
        if unsafe { bpf_probe_read_user_buf(addr_ptr, &mut sa) }.is_err() {
            return Ok(());
        }
        let fam = u16::from_ne_bytes([sa[0], sa[1]]);
        if fam == AF_INET as u16 {
            addr_family = AF_INET;
            dst_port = u16::from_be_bytes([sa[2], sa[3]]);
            dst_addr = u32::from_ne_bytes([sa[4], sa[5], sa[6], sa[7]]);
        } else if fam == AF_INET6 as u16 {
            addr_family = AF_INET6;
            dst_port = u16::from_be_bytes([sa[2], sa[3]]);
            v6_lo =
                u64::from_ne_bytes([sa[8], sa[9], sa[10], sa[11], sa[12], sa[13], sa[14], sa[15]]);
            v6_hi = u64::from_ne_bytes([
                sa[16], sa[17], sa[18], sa[19], sa[20], sa[21], sa[22], sa[23],
            ]);
        } else if filter_non_ip || fam >= AF_MAX {
            return Ok(());
        } else {
            addr_family = fam as u8;
        }
    } else if addrlen >= 16 {
        let mut sa = [0u8; 8];
        if unsafe { bpf_probe_read_user_buf(addr_ptr, &mut sa) }.is_err() {
            return Ok(());
        }
        let fam = u16::from_ne_bytes([sa[0], sa[1]]);
        if fam == AF_INET as u16 {
            addr_family = AF_INET;
            dst_port = u16::from_be_bytes([sa[2], sa[3]]);
            dst_addr = u32::from_ne_bytes([sa[4], sa[5], sa[6], sa[7]]);
        } else if filter_non_ip || fam == AF_INET6 as u16 || fam >= AF_MAX {
            // Short addrlen (<24) for AF_INET6 or out-of-range sa_family fails with -EINVAL.
            return Ok(());
        } else {
            addr_family = fam as u8;
        }
    } else {
        // Non-IP filter is off and 2 <= addrlen < 16.
        let Ok(fam) = (unsafe { bpf_probe_read_user(addr_ptr as *const u16) }) else {
            return Ok(());
        };
        if fam == AF_INET as u16 || fam == AF_INET6 as u16 || fam >= AF_MAX {
            return Ok(());
        }
        addr_family = fam as u8;
    }

    let comm = read_comm();
    let ppid = lookup_ppid(pid);
    let (uid, gid) = read_uid_gid();

    if let Some(mut entry) = reserve_event(EventKind::Connect, pid, ppid, uid, gid, &comm, 0, true)
    {
        let p = entry.as_mut_ptr();
        unsafe {
            ptr::write(&raw mut (*p).addr_family, addr_family);
            ptr::write(&raw mut (*p).dst_port, dst_port);
            ptr::write(&raw mut (*p).dst_addr, dst_addr);
            if addr_family == AF_INET6 {
                let d = (&raw mut (*p).dst_addr_v6).cast::<u64>();
                ptr::write_volatile(d, v6_lo);
                ptr::write_volatile(d.add(1), v6_hi);
            }
        }
        entry.submit(0);
    }
    Ok(())
}

#[cfg(bpf_target_arch = "x86_64")]
#[tracepoint(category = "syscalls", name = "sys_enter_open")]
pub fn sys_enter_open(ctx: TracePointContext) -> u32 {
    let _ = try_open_legacy(ctx);
    0
}

#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn try_open_legacy(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }
    let filename_ptr: *const u8 = read_at(&ctx, SYS_ENTER_OPEN_FILENAME)?;
    let flags = read_at::<u64>(&ctx, SYS_ENTER_OPEN_FLAGS)? as u32;
    try_open_common(cfg, pid, filename_ptr, flags)
}

#[cfg(bpf_target_arch = "x86_64")]
#[tracepoint(category = "syscalls", name = "sys_enter_creat")]
pub fn sys_enter_creat(ctx: TracePointContext) -> u32 {
    let _ = try_creat_legacy(ctx);
    0
}

#[cfg(bpf_target_arch = "x86_64")]
#[inline(always)]
fn try_creat_legacy(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }
    let filename_ptr: *const u8 = read_at(&ctx, SYS_ENTER_CREAT_FILENAME)?;
    const CREAT_FLAGS: u32 = 0o1 | 0o100 | 0o1000; // O_WRONLY | O_CREAT | O_TRUNC
    try_open_common(cfg, pid, filename_ptr, CREAT_FLAGS)
}

#[tracepoint(category = "syscalls", name = "sys_enter_openat")]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let _ = try_openat(ctx);
    0
}

#[inline(always)]
fn try_openat(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }
    let filename_ptr: *const u8 = read_at(&ctx, SYS_ENTER_OPENAT_FILENAME)?;
    let flags = read_at::<u64>(&ctx, SYS_ENTER_OPENAT_FLAGS)? as u32;
    try_open_common(cfg, pid, filename_ptr, flags)
}

#[tracepoint(category = "syscalls", name = "sys_enter_openat2")]
pub fn sys_enter_openat2(ctx: TracePointContext) -> u32 {
    let _ = try_openat2(ctx);
    0
}

#[inline(always)]
fn try_openat2(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid = current_pid();
    if is_self_pid(cfg, pid) {
        return Ok(());
    }
    let filename_ptr: *const u8 = read_at(&ctx, SYS_ENTER_OPENAT2_FILENAME)?;
    let how_ptr: *const u64 = read_at(&ctx, SYS_ENTER_OPENAT2_HOW)?;
    let how_size: u64 = read_at(&ctx, SYS_ENTER_OPENAT2_SIZE)?;
    if how_ptr.is_null() || !(OPEN_HOW_SIZE_VER0..=OPEN_HOW_SIZE_MAX).contains(&how_size) {
        return Ok(());
    }
    let flags_u64 = unsafe { bpf_probe_read_user(how_ptr).map_err(|_| ())? };
    // Linux openat2 rejects any non-zero upper 32 bits in `open_how.flags` with -EINVAL.
    if (flags_u64 >> 32) != 0 {
        return Ok(());
    }
    try_open_common(cfg, pid, filename_ptr, flags_u64 as u32)
}

#[inline(always)]
fn try_open_common(
    cfg: Option<&'static sentinel_common::FilterConfig>,
    pid: u32,
    filename_ptr: *const u8,
    flags: u32,
) -> Result<(), ()> {
    const O_ACCMODE: u32 = 0o3;
    const O_WRONLY: u32 = 0o1;
    const O_RDWR: u32 = 0o2;
    const O_CREAT: u32 = 0o100;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;
    const O_PATH: u32 = 0o1000_0000;

    let access = flags & O_ACCMODE;
    let is_path_only = (flags & O_PATH) != 0;
    let is_write = !is_path_only
        && (access == O_WRONLY
            || access == O_RDWR
            || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0);

    let filter_ro = (cfg_flags(cfg) & CFG_FILTER_READONLY_OPEN) != 0;
    if !is_write && filter_ro {
        return Ok(());
    }

    let check_fim = is_write && cfg_monitored_count(cfg) > 0;
    let comm = read_comm();
    let ppid = lookup_ppid(pid);
    let (uid, gid) = read_uid_gid();

    // Direct zero-copy fast path for >90% of opens (read-only or no FIM prefixes configured):
    // skips PATH_SCRATCH lookup and 128-byte copy completely.
    if !check_fim {
        if let Some(mut open_entry) =
            reserve_event(EventKind::Open, pid, ppid, uid, gid, &comm, flags, false)
        {
            let _ = read_user_path_into(&mut open_entry, filename_ptr);
            open_entry.submit(0);
        }
        return Ok(());
    }

    let Some((path_len, is_fim, scratch_path)) = stage_path_and_check_fim(filename_ptr) else {
        return Ok(());
    };

    // Emit high-priority FIM event FIRST so it survives burst ring-buffer pressure,
    // copying from the single staged scratch buffer (zero TOCTOU).
    if is_fim {
        if let Some(mut fim_entry) = reserve_event(
            EventKind::FileIntegrity,
            pid,
            ppid,
            uid,
            gid,
            &comm,
            flags,
            false,
        ) {
            let p = fim_entry.as_mut_ptr();
            unsafe {
                ptr::write(&raw mut (*p).path_len, path_len as u8);
                copy_u8x128_aligned(&raw mut (*p).path, scratch_path);
            }
            fim_entry.submit(0);
        }
    }

    if let Some(mut open_entry) =
        reserve_event(EventKind::Open, pid, ppid, uid, gid, &comm, flags, false)
    {
        let p = open_entry.as_mut_ptr();
        unsafe {
            ptr::write(&raw mut (*p).path_len, path_len as u8);
            copy_u8x128_aligned(&raw mut (*p).path, scratch_path);
        }
        open_entry.submit(0);
    }
    Ok(())
}

#[inline(always)]
fn clear_thread_clone_flag(tid: u32) {
    // Lockless RCU check avoids LRU bucket spinlock on the common absent case.
    if unsafe { THREAD_CLONE_TIDS.get(&tid).is_some() } {
        let _ = THREAD_CLONE_TIDS.remove(&tid);
    }
}

#[tracepoint(category = "syscalls", name = "sys_enter_clone")]
pub fn sys_enter_clone(ctx: TracePointContext) -> u32 {
    let cfg = filter_config();
    let (tgid, tid) = current_pid_tgid();
    if is_self_pid(cfg, tgid) {
        return 0;
    }
    if let Ok(flags) = read_at::<u64>(&ctx, SYS_ENTER_CLONE_FLAGS) {
        // Linux copy_process() rejects CLONE_THREAD without CLONE_SIGHAND with -EINVAL.
        if (flags & CLONE_THREAD_VALID_MASK) == CLONE_THREAD_VALID_MASK {
            let _ = THREAD_CLONE_TIDS.insert(&tid, &1u8, 0);
        } else {
            clear_thread_clone_flag(tid);
        }
    }
    0
}

#[tracepoint(category = "syscalls", name = "sys_exit_clone")]
pub fn sys_exit_clone(ctx: TracePointContext) -> u32 {
    if let Ok(ret) = read_at::<i64>(&ctx, SYS_EXIT_RET) {
        // Only clean up on failed clone so a failed CLONE_THREAD can never poison a later fork().
        if ret < 0 {
            let (_, tid) = current_pid_tgid();
            clear_thread_clone_flag(tid);
        }
    }
    0
}

#[tracepoint(category = "syscalls", name = "sys_enter_clone3")]
pub fn sys_enter_clone3(ctx: TracePointContext) -> u32 {
    let cfg = filter_config();
    let (tgid, tid) = current_pid_tgid();
    if is_self_pid(cfg, tgid) {
        return 0;
    }
    if let (Ok(uargs), Ok(size)) = (
        read_at::<*const u64>(&ctx, SYS_ENTER_CLONE3_UARGS),
        read_at::<u64>(&ctx, SYS_ENTER_CLONE3_SIZE),
    ) {
        if !uargs.is_null() && size >= CLONE_ARGS_SIZE_VER0 {
            if let Ok(flags) = unsafe { bpf_probe_read_user(uargs) } {
                if (flags & CLONE_THREAD_VALID_MASK) == CLONE_THREAD_VALID_MASK {
                    let _ = THREAD_CLONE_TIDS.insert(&tid, &1u8, 0);
                    return 0;
                }
            }
        }
        clear_thread_clone_flag(tid);
    }
    0
}

#[tracepoint(category = "syscalls", name = "sys_exit_clone3")]
pub fn sys_exit_clone3(ctx: TracePointContext) -> u32 {
    if let Ok(ret) = read_at::<i64>(&ctx, SYS_EXIT_RET) {
        if ret < 0 {
            let (_, tid) = current_pid_tgid();
            clear_thread_clone_flag(tid);
        }
    }
    0
}

#[tracepoint(category = "sched", name = "sched_process_fork")]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    let _ = try_fork(ctx);
    0
}

#[inline(always)]
fn try_fork(ctx: TracePointContext) -> Result<(), ()> {
    // `sched_process_fork` always executes in the parent task's context.
    // Use `current_pid_tgid()` so multi-threaded parents record their real TGID (not worker TID).
    let (parent_tgid, parent_tid) = current_pid_tgid();

    let cfg = filter_config();
    if is_self_pid(cfg, parent_tgid) {
        return Ok(());
    }

    // Skip thread spawns (`clone(CLONE_THREAD)` / `clone3(CLONE_THREAD)`).
    if unsafe { THREAD_CLONE_TIDS.get(&parent_tid).is_some() } {
        let _ = THREAD_CLONE_TIDS.remove(&parent_tid);
        return Ok(());
    }

    // Constant-offset branch satisfies the BPF verifier (no variable PTR_TO_CTX arithmetic)
    // while supporting both Linux 5.8–6.11 (fixed comm arrays, offset 44) and Linux >= 6.12
    // (__data_loc comm strings, offset 20).
    let child_pid: i32 = match cfg_fork_child_pid_offset(cfg) {
        20 => read_at(&ctx, SCHED_PROCESS_FORK_CHILD_PID_DATALOC)?,
        _ => read_at(&ctx, SCHED_PROCESS_FORK_CHILD_PID_LEGACY)?,
    };
    if child_pid <= 0 {
        return Ok(());
    }
    let child_u32 = child_pid as u32;
    if is_self_pid(cfg, child_u32) {
        return Ok(());
    }

    // `sched_process_fork` fires in the parent task right after copy_process(), when
    // `child->comm` is an exact copy of `parent->comm` (`bpf_get_current_comm()`).
    let comm = read_comm();
    let (uid, gid) = read_uid_gid();
    upsert_process(child_u32, parent_tgid, &comm, uid);

    if let Some(entry) = reserve_event(
        EventKind::ProcessFork,
        child_u32,
        parent_tgid,
        uid,
        gid,
        &comm,
        0,
        true,
    ) {
        entry.submit(0);
    }
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let _ = try_exec(ctx);
    0
}

#[inline(always)]
fn try_exec(ctx: TracePointContext) -> Result<(), ()> {
    let cfg = filter_config();
    let pid_i32: i32 = read_at(&ctx, SCHED_PROCESS_EXEC_PID)?;
    let pid = if pid_i32 > 0 {
        pid_i32 as u32
    } else {
        current_pid()
    };
    if is_self_pid(cfg, pid) {
        return Ok(());
    }
    let comm = read_comm();
    let ppid = lookup_ppid(pid);
    let (uid, _) = read_uid_gid();
    upsert_process(pid, ppid, &comm, uid);
    Ok(())
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    let (tgid, tid) = current_pid_tgid();
    clear_thread_clone_flag(tid);

    if tid != tgid {
        // Guard LRU bucket spinlock behind lockless RCU lookup on worker thread exit.
        if unsafe { PROCESS_TREE.get(&tid).is_some() } {
            remove_process(tid);
        }
        return 0;
    }

    remove_process(tgid);

    let cfg = filter_config();
    if (cfg_flags(cfg) & CFG_EMIT_PROCESS_EXIT) != 0 && !is_self_pid(cfg, tgid) {
        let (uid, gid) = read_uid_gid();
        let empty = [0u8; MAX_COMM_LEN];
        if let Some(entry) =
            reserve_event(EventKind::ProcessExit, tgid, 0, uid, gid, &empty, 0, true)
        {
            entry.submit(0);
        }
    }
    0
}
