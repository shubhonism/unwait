//! What each system call with a timeout means: how long it waits, and what it
//! returns when the time is up.

use std::io;

use crate::filter::{FUTEX_CMD, FUTEX_LOCK_PI2, SYS_FUTEX_WAIT};
use crate::sys::{self, Pid, NS};

/// When a wait ends.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Until {
    /// This many nanoseconds from now.
    After(i64),
    /// At a time on a clock, which the program read from a moved clock.
    /// `arg` is the argument that points to the `timespec`.
    At { clock: i32, time: i64, arg: usize },
}

/// Read the timeout of a system call. `None` if it isn't a wait that unwait can
/// end, or if the kernel is going to reject it.
pub fn timeout(tid: Pid, nr: i64, a: &[u64; 6]) -> Option<Until> {
    let after = |ns: io::Result<i64>| Some(Until::After(ns.ok()?));
    let at = |clock, arg: usize| Some(Until::At { clock, time: sys::read_timespec(tid, a[arg]).ok()?, arg });
    let millis = |ms: u64| Some(Until::After(ms as i32 as i64 * 1_000_000));
    match nr {
        libc::SYS_nanosleep => after(sys::read_timespec(tid, a[0])),
        libc::SYS_clock_nanosleep => match (is_moved(a[0] as i32), a[1] as i32 & libc::TIMER_ABSTIME != 0) {
            (false, _) => None,
            (true, false) => after(sys::read_timespec(tid, a[2])),
            (true, true) => at(a[0] as i32, 2),
        },
        libc::SYS_poll => millis(a[2]),
        libc::SYS_epoll_wait | libc::SYS_epoll_pwait => millis(a[3]),
        libc::SYS_epoll_pwait2 | libc::SYS_semtimedop => after(sys::read_timespec(tid, a[3])),
        libc::SYS_ppoll | libc::SYS_rt_sigtimedwait => after(sys::read_timespec(tid, a[2])),
        libc::SYS_select => after(sys::read_timeval(tid, a[4])),
        libc::SYS_pselect6 => after(sys::read_timespec(tid, a[4])),
        libc::SYS_futex => {
            let op = a[1] as i32;
            let real = op & libc::FUTEX_CLOCK_REALTIME != 0;
            match op & FUTEX_CMD {
                libc::FUTEX_WAIT => after(sys::read_timespec(tid, a[3])),
                libc::FUTEX_LOCK_PI => at(libc::CLOCK_REALTIME, 3),
                libc::FUTEX_WAIT_BITSET | libc::FUTEX_WAIT_REQUEUE_PI | FUTEX_LOCK_PI2 => {
                    at(if real { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC }, 3)
                }
                _ => None,
            }
        }
        SYS_FUTEX_WAIT => at(a[5] as i32, 4),
        libc::SYS_futex_waitv => at(a[4] as i32, 3),
        libc::SYS_mq_timedsend | libc::SYS_mq_timedreceive => at(libc::CLOCK_REALTIME, 4),
        _ => None,
    }
}

pub fn is_moved(clock: i32) -> bool {
    (0..32).contains(&clock) && crate::filter::MOVED_CLOCKS >> clock & 1 == 1
}

/// Return value after a timeout.
pub fn timed_out(nr: i64) -> i64 {
    let errno = match nr {
        libc::SYS_futex
        | SYS_FUTEX_WAIT
        | libc::SYS_futex_waitv
        | libc::SYS_mq_timedsend
        | libc::SYS_mq_timedreceive => libc::ETIMEDOUT,
        libc::SYS_rt_sigtimedwait | libc::SYS_semtimedop => libc::EAGAIN,
        _ => 0,
    };
    -errno as i64
}

/// Leave memory as the kernel would after a timeout. `select` reports through
/// its arguments: no descriptor is ready, and no time is left.
pub fn clear_results(tid: Pid, nr: i64, a: &[u64; 6]) -> io::Result<()> {
    if nr == libc::SYS_select || nr == libc::SYS_pselect6 {
        let bytes = (a[0] as usize).min(65536).div_ceil(64) * 8;
        for set in a[1..4].iter().filter(|&&p| p != 0) {
            sys::write_mem(tid, *set, &vec![0; bytes])?;
        }
        // May be read-only for pselect6, and the kernel ignores that too.
        let _ = sys::write_mem(tid, a[4], &[0; 16]);
    }
    Ok(())
}

/// Where an interrupted sleep stores how much time is left.
pub fn remaining_at(nr: i64, a: &[u64; 6]) -> Option<u64> {
    match nr {
        libc::SYS_nanosleep => Some(a[1]),
        libc::SYS_clock_nanosleep if a[1] as i32 & libc::TIMER_ABSTIME == 0 => Some(a[3]),
        _ => None,
    }
    .filter(|&p| p != 0)
}

pub fn name(nr: i64) -> &'static str {
    match nr {
        libc::SYS_nanosleep | libc::SYS_clock_nanosleep => "sleep",
        libc::SYS_futex | SYS_FUTEX_WAIT | libc::SYS_futex_waitv => "lock or condition",
        libc::SYS_rt_sigtimedwait => "signal wait",
        _ => "event loop or poll",
    }
}

/// Nanoseconds as people write them, rounded to what matters.
pub fn human(ns: i64) -> String {
    let seconds = ns as f64 / NS as f64;
    let (s, m, h) = ((ns + NS / 2) / NS, (ns + 30 * NS) / (60 * NS), (ns + 1800 * NS) / (3600 * NS));
    match s {
        _ if ns < NS / 100 => format!("{:.1}ms", seconds * 1e3),
        _ if ns < NS => format!("{:.0}ms", seconds * 1e3),
        0..=119 => format!("{seconds:.1}s"),
        120..=7199 => format!("{}m{:02}s", s / 60, s % 60),
        7200..=172_799 => format!("{}h{:02}m", m / 60, m % 60),
        _ => format!("{}d{:02}h", h / 24, h % 24),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Pid {
        std::process::id() as Pid
    }

    #[test]
    fn reads_relative_and_absolute_timeouts() {
        let ts = [2u64, 500];
        let p = ts.as_ptr() as u64;
        let after = Some(Until::After(2 * NS + 500));
        assert_eq!(timeout(me(), libc::SYS_nanosleep, &[p, 0, 0, 0, 0, 0]), after);
        assert_eq!(timeout(me(), libc::SYS_clock_nanosleep, &[1, 0, p, 0, 0, 0]), after);
        let at = |clock, arg| Some(Until::At { clock, time: 2 * NS + 500, arg });
        assert_eq!(timeout(me(), libc::SYS_clock_nanosleep, &[0, 1, p, 0, 0, 0]), at(0, 2));
        let bitset = libc::FUTEX_WAIT_BITSET as u64 | 128;
        assert_eq!(timeout(me(), libc::SYS_futex, &[1, bitset, 0, p, 0, 0]), at(1, 3));
        assert_eq!(timeout(me(), libc::SYS_futex, &[1, bitset | 256, 0, p, 0, 0]), at(0, 3));
        assert_eq!(timeout(me(), libc::SYS_poll, &[0, 0, 1500, 0, 0, 0]), Some(Until::After(1_500_000_000)));
    }

    #[test]
    fn leaves_invalid_calls_to_the_kernel() {
        let bad = [0u64, NS as u64];
        assert_eq!(timeout(me(), libc::SYS_nanosleep, &[bad.as_ptr() as u64, 0, 0, 0, 0, 0]), None);
        assert_eq!(timeout(me(), libc::SYS_nanosleep, &[1, 0, 0, 0, 0, 0]), None);
        // Sleeping on CPU time is real work, not waiting.
        let ok = [1u64, 0];
        assert_eq!(timeout(me(), libc::SYS_clock_nanosleep, &[2, 0, ok.as_ptr() as u64, 0, 0, 0]), None);
    }

    #[test]
    fn select_results_are_cleared() {
        let set = [u64::MAX; 3];
        let tv = [9u64, 9];
        let args = [65, set.as_ptr() as u64, 0, 0, tv.as_ptr() as u64, 0];
        clear_results(me(), libc::SYS_select, &args).unwrap();
        unsafe {
            assert_eq!(std::ptr::read_volatile(&set), [0, 0, u64::MAX]);
            assert_eq!(std::ptr::read_volatile(&tv), [0, 0]);
        }
    }

    #[test]
    fn durations() {
        for (ns, want) in [
            (1_500_000, "1.5ms"),
            (250_000_000, "250ms"),
            (38 * NS + NS / 5, "38.2s"),
            (86_400 * NS - 5_000_000, "24h00m"),
            (150 * NS, "2m30s"),
            (86_400 * NS, "24h00m"),
            (400 * 86_400 * NS, "400d00h"),
        ] {
            assert_eq!(human(ns), want);
        }
    }
}
