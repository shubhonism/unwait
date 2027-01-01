//! The seccomp filter that decides which system calls stop the program.
//!
//! Everything that can't wait for a time passes at full speed. A wait without a
//! timeout also passes: unwait sees from /proc that the thread is asleep.

use std::io;

use libc::{sock_filter, sock_fprog};

const LD_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const JGE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const JSET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_BIT: u32 = 0x4000_0000;
const TRACE: u32 = libc::SECCOMP_RET_TRACE;
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

pub const SYS_FUTEX_WAIT: i64 = 455;
pub const FUTEX_LOCK_PI2: i32 = 13;
pub const FUTEX_CMD: i32 = 0x7f;

/// Clocks that unwait moves, as a bit per clock id. Everything but CPU time.
pub const MOVED_CLOCKS: u32 = 0b1011_1111_0011;

fn op(code: u16, k: u32) -> sock_filter {
    sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

fn arg_lo(n: u32) -> sock_filter {
    op(LD_ABS, 16 + n * 8)
}

fn arg_hi(n: u32) -> sock_filter {
    op(LD_ABS, 20 + n * 8)
}

/// Stop if argument `n` is a pointer other than NULL.
fn if_pointer(n: u32) -> Vec<sock_filter> {
    vec![arg_lo(n), jump(JEQ, 0, 0, 2), arg_hi(n), jump(JEQ, 0, 1, 0), op(RET, TRACE), op(RET, ALLOW)]
}

/// Stop if argument `n` is a positive number of milliseconds.
fn if_millis(n: u32) -> Vec<sock_filter> {
    vec![arg_lo(n), jump(JEQ, 0, 1, 0), jump(JGE, 0x8000_0000, 0, 1), op(RET, ALLOW), op(RET, TRACE)]
}

fn futex() -> Vec<sock_filter> {
    let waits =
        [libc::FUTEX_WAIT, libc::FUTEX_WAIT_BITSET, libc::FUTEX_LOCK_PI, libc::FUTEX_WAIT_REQUEUE_PI, FUTEX_LOCK_PI2];
    let mut p = vec![arg_lo(1), op(AND, FUTEX_CMD as u32)];
    for (i, cmd) in waits.iter().enumerate() {
        // Skip the remaining comparisons and the "allow" that follows them.
        p.push(jump(JEQ, *cmd as u32, (waits.len() - i) as u8, 0));
    }
    p.push(op(RET, ALLOW));
    p.extend(if_pointer(3));
    p
}

fn clock_gettime() -> Vec<sock_filter> {
    let moved: Vec<u32> = (0..32).filter(|c| MOVED_CLOCKS >> c & 1 == 1).collect();
    let mut p = vec![arg_lo(0)];
    for (i, clock) in moved.iter().enumerate() {
        p.push(jump(JEQ, *clock, (moved.len() - i) as u8, 0));
    }
    p.push(op(RET, ALLOW));
    p.push(op(RET, TRACE));
    p
}

/// Calls that report when a file was changed.
pub const FILE_CALLS: [i64; 5] =
    [libc::SYS_stat, libc::SYS_fstat, libc::SYS_lstat, libc::SYS_newfstatat, libc::SYS_statx];

pub fn program(file_times: bool) -> Vec<sock_filter> {
    let always = || vec![op(RET, TRACE)];
    let mut rules: Vec<(i64, Vec<sock_filter>)> = vec![
        (libc::SYS_futex, futex()),
        (libc::SYS_epoll_wait, if_millis(3)),
        (libc::SYS_epoll_pwait, if_millis(3)),
        (libc::SYS_poll, if_millis(2)),
        (libc::SYS_clock_gettime, clock_gettime()),
        (libc::SYS_nanosleep, always()),
        (libc::SYS_clock_nanosleep, always()),
        (libc::SYS_epoll_pwait2, if_pointer(3)),
        (libc::SYS_ppoll, if_pointer(2)),
        (libc::SYS_select, if_pointer(4)),
        (libc::SYS_pselect6, if_pointer(4)),
        (SYS_FUTEX_WAIT, if_pointer(4)),
        (libc::SYS_futex_waitv, if_pointer(3)),
        (libc::SYS_rt_sigtimedwait, if_pointer(2)),
        (libc::SYS_semtimedop, if_pointer(3)),
        (libc::SYS_mq_timedsend, if_pointer(4)),
        (libc::SYS_mq_timedreceive, if_pointer(4)),
        (libc::SYS_gettimeofday, always()),
        (libc::SYS_time, always()),
        (libc::SYS_alarm, always()),
        (libc::SYS_setitimer, always()),
        (libc::SYS_getitimer, always()),
        (libc::SYS_timer_create, always()),
        (libc::SYS_timer_settime, always()),
        (libc::SYS_timer_gettime, always()),
        (libc::SYS_timer_delete, always()),
        (libc::SYS_timerfd_settime, always()),
    ];
    if file_times {
        rules.extend(FILE_CALLS.map(|nr| (nr, always())));
    }
    let mut p = vec![
        op(LD_ABS, 4),
        jump(JEQ, AUDIT_ARCH_X86_64, 1, 0),
        op(RET, ALLOW),
        op(LD_ABS, 0),
        jump(JSET, X32_BIT, 0, 1),
        op(RET, ALLOW),
    ];
    for (nr, rule) in rules {
        p.push(jump(JEQ, nr as u32, 0, rule.len() as u8));
        p.extend(rule);
    }
    p.push(op(RET, ALLOW));
    p
}

/// Install the filter in the calling thread. Runs between fork and exec, so it
/// must not allocate: build `program` beforehand.
pub fn install(program: &[sock_filter]) -> io::Result<()> {
    let prog = sock_fprog { len: program.len() as u16, filter: program.as_ptr() as *mut _ };
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // Without this flag some kernels slow the whole program down.
        let flags = libc::SECCOMP_FILTER_FLAG_SPEC_ALLOW;
        let mode = libc::SECCOMP_SET_MODE_FILTER;
        if libc::syscall(libc::SYS_seccomp, mode, flags, &prog) != 0
            && libc::syscall(libc::SYS_seccomp, mode, 0, &prog) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny interpreter for the instructions the filter uses.
    fn run(nr: i64, args: [u64; 6]) -> u32 {
        run_arch(&program(false), AUDIT_ARCH_X86_64, nr as u32, args)
    }

    fn run_arch(prog: &[sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = vec![];
        data.extend(nr.to_le_bytes());
        data.extend(arch.to_le_bytes());
        data.extend(0u64.to_le_bytes());
        for a in args {
            data.extend(a.to_le_bytes());
        }
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = prog[pc];
            pc += 1;
            let mut branch = |yes: bool| pc += if yes { i.jt } else { i.jf } as usize;
            match i.code {
                LD_ABS => {
                    let k = i.k as usize;
                    acc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                }
                AND => acc &= i.k,
                JEQ => branch(acc == i.k),
                JGE => branch(acc >= i.k),
                JSET => branch(acc & i.k != 0),
                RET => return i.k,
                code => panic!("unknown instruction {code:#x}"),
            }
        }
    }

    #[test]
    fn ordinary_calls_run_at_full_speed() {
        for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_openat, libc::SYS_mmap, 9999] {
            assert_eq!(run(nr, [1; 6]), ALLOW);
        }
    }

    #[test]
    fn only_waits_with_a_timeout_stop() {
        for (nr, arg) in [(libc::SYS_poll, 2), (libc::SYS_epoll_wait, 3)] {
            for (ms, want) in [(0i32, ALLOW), (-1, ALLOW), (1, TRACE), (i32::MAX, TRACE)] {
                let mut args = [0; 6];
                args[arg] = ms as u32 as u64;
                assert_eq!(run(nr, args), want, "call {nr}, {ms} ms");
            }
        }
        assert_eq!(run(libc::SYS_ppoll, [1, 1, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(libc::SYS_ppoll, [1, 1, 0x1234, 0, 0, 0]), TRACE);
        // A pointer whose low half is zero is still a pointer.
        assert_eq!(run(libc::SYS_ppoll, [1, 1, 0x7f00_0000_0000, 0, 0, 0]), TRACE);
    }

    #[test]
    fn futex_wake_never_stops() {
        let private = libc::FUTEX_PRIVATE_FLAG as u64;
        let call = |cmd: i32, timeout| run(libc::SYS_futex, [1, cmd as u64 | private, 0, timeout, 0, 0]);
        // The timeout argument is garbage for FUTEX_WAKE.
        assert_eq!(call(libc::FUTEX_WAKE, 0xdead), ALLOW);
        assert_eq!(call(libc::FUTEX_WAIT, 0), ALLOW);
        for cmd in [libc::FUTEX_WAIT, libc::FUTEX_WAIT_BITSET, libc::FUTEX_LOCK_PI, FUTEX_LOCK_PI2] {
            assert_eq!(call(cmd, 0xdead), TRACE, "futex command {cmd}");
        }
    }

    #[test]
    fn cpu_time_stays_real() {
        let clock = |c: i32| run(libc::SYS_clock_gettime, [c as u32 as u64, 1, 0, 0, 0, 0]);
        assert_eq!(clock(libc::CLOCK_REALTIME), TRACE);
        assert_eq!(clock(libc::CLOCK_MONOTONIC), TRACE);
        assert_eq!(clock(libc::CLOCK_BOOTTIME), TRACE);
        assert_eq!(clock(libc::CLOCK_PROCESS_CPUTIME_ID), ALLOW);
        assert_eq!(clock(libc::CLOCK_THREAD_CPUTIME_ID), ALLOW);
        assert_eq!(clock(-6), ALLOW);
    }

    #[test]
    fn other_architectures_pass() {
        assert_eq!(run_arch(&program(false), 0x4000_0003, 162, [1; 6]), ALLOW);
        assert_eq!(run_arch(&program(false), AUDIT_ARCH_X86_64, X32_BIT | 35, [1; 6]), ALLOW);
    }

    #[test]
    fn file_calls_stop_only_on_request() {
        for nr in FILE_CALLS {
            assert_eq!(run_arch(&program(false), AUDIT_ARCH_X86_64, nr as u32, [1; 6]), ALLOW);
            assert_eq!(run_arch(&program(true), AUDIT_ARCH_X86_64, nr as u32, [1; 6]), TRACE);
        }
    }
}
