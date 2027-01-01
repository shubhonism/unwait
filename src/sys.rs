//! Thin wrappers over the kernel interfaces unwait needs.

use std::ffi::c_void;
use std::io;
use std::mem;

pub type Pid = libc::pid_t;
pub type Regs = libc::user_regs_struct;

pub const PTRACE_EVENT_STOP: i32 = 128;
/// Signal number used for syscall stops once `PTRACE_O_TRACESYSGOOD` is set.
pub const SYSCALL_STOP: i32 = libc::SIGTRAP | 0x80;

pub const NS: i64 = 1_000_000_000;

fn check(ret: libc::c_long) -> io::Result<libc::c_long> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

pub fn now() -> i64 {
    clock(libc::CLOCK_MONOTONIC)
}

pub fn clock(id: libc::clockid_t) -> i64 {
    let mut ts: libc::timespec = unsafe { mem::zeroed() };
    unsafe { libc::clock_gettime(id, &mut ts) };
    ts.tv_sec * NS + ts.tv_nsec
}

pub fn seize(pid: Pid) -> io::Result<()> {
    let options = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_TRACESECCOMP
        | libc::PTRACE_O_EXITKILL;
    check(unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, options as usize) }).map(drop)
}

pub fn cont(pid: Pid, sig: i32) {
    // The only failure is that the thread was killed, which waitpid reports.
    unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, sig as usize) };
}

/// Continue until the running system call returns.
pub fn cont_to_exit(pid: Pid, sig: i32) {
    unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, sig as usize) };
}

/// Leave a thread in its job-control stop, as if no tracer was there.
pub fn listen(pid: Pid) {
    unsafe { libc::ptrace(libc::PTRACE_LISTEN, pid, 0, 0) };
}

pub fn interrupt(pid: Pid) -> io::Result<()> {
    check(unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0) }).map(drop)
}

pub fn event_msg(pid: Pid) -> u64 {
    let mut msg: libc::c_ulong = 0;
    unsafe { libc::ptrace(libc::PTRACE_GETEVENTMSG, pid, 0, &mut msg) };
    msg
}

pub fn get_regs(pid: Pid) -> io::Result<Regs> {
    let mut regs: Regs = unsafe { mem::zeroed() };
    check(unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) })?;
    Ok(regs)
}

pub fn set_regs(pid: Pid, regs: &Regs) -> io::Result<()> {
    check(unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid, 0, regs as *const Regs) }).map(drop)
}

/// `waitpid` for any traced thread. `Ok(None)` means nothing is ready.
pub fn wait_any(flags: i32) -> io::Result<Option<(Pid, i32)>> {
    wait_for(-1, flags)
}

pub fn wait_for(pid: Pid, flags: i32) -> io::Result<Option<(Pid, i32)>> {
    loop {
        let mut status = 0;
        let got = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | flags) };
        if got > 0 {
            return Ok(Some((got, status)));
        }
        if got == 0 {
            return Ok(None);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

/// Read exactly `buf.len()` bytes of another process.
pub fn read_mem(pid: Pid, addr: u64, buf: &mut [u8]) -> io::Result<()> {
    let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: buf.len() };
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if n as usize == buf.len() {
        Ok(())
    } else if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Write to memory the program itself could write to.
pub fn write_mem(pid: Pid, addr: u64, buf: &[u8]) -> io::Result<()> {
    let local = libc::iovec { iov_base: buf.as_ptr() as *mut c_void, iov_len: buf.len() };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: buf.len() };
    let n = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
    if n as usize == buf.len() {
        Ok(())
    } else if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Write to read-only pages as well, the way a debugger sets a breakpoint.
pub fn poke_mem(pid: Pid, addr: u64, buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mem = std::fs::OpenOptions::new().write(true).open(format!("/proc/{pid}/mem"))?;
    mem.write_all_at(buf, addr)
}

pub fn read_u64s<const N: usize>(pid: Pid, addr: u64) -> io::Result<[u64; N]> {
    let mut out = [0u64; N];
    for (i, word) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        read_mem(pid, addr + i as u64 * 8, &mut b)?;
        *word = u64::from_ne_bytes(b);
    }
    Ok(out)
}

pub fn u64_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_ne_bytes()).collect()
}

/// Read a `timespec` and return nanoseconds. Invalid values give an error, and
/// the caller then leaves the system call alone so the kernel can reject it.
pub fn read_timespec(pid: Pid, addr: u64) -> io::Result<i64> {
    let [sec, nsec] = read_u64s::<2>(pid, addr)?;
    to_ns(sec as i64, nsec as i64, 1)
}

pub fn read_timeval(pid: Pid, addr: u64) -> io::Result<i64> {
    let [sec, usec] = read_u64s::<2>(pid, addr)?;
    to_ns(sec as i64, usec as i64, 1000)
}

fn to_ns(sec: i64, sub: i64, unit: i64) -> io::Result<i64> {
    if sec < 0 || sub < 0 || sub >= NS / unit {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // "Forever" is often written as the largest number of seconds.
    Ok(sec.saturating_mul(NS).saturating_add(sub * unit))
}

pub fn timespec_bytes(ns: i64) -> Vec<u8> {
    let ns = ns.max(0);
    u64_bytes(&[(ns / NS) as u64, (ns % NS) as u64])
}

pub fn timeval_bytes(ns: i64) -> Vec<u8> {
    let ns = ns.max(0);
    u64_bytes(&[(ns / NS) as u64, (ns % NS / 1000) as u64])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_times_the_kernel_would_reject() {
        assert!(to_ns(-1, 0, 1).is_err());
        assert!(to_ns(0, NS, 1).is_err());
        assert!(to_ns(0, 1_000_000, 1000).is_err());
        assert_eq!(to_ns(2, 5, 1000).unwrap(), 2 * NS + 5000);
    }

    #[test]
    fn forever_does_not_overflow() {
        assert_eq!(to_ns(i64::MAX, 999_999_999, 1).unwrap(), i64::MAX);
    }

    #[test]
    fn negative_times_are_written_as_zero() {
        assert_eq!(timespec_bytes(-5), vec![0; 16]);
    }

    #[test]
    fn reads_and_writes_its_own_memory() {
        let pid = std::process::id() as Pid;
        let src = [3u64, 7];
        assert_eq!(read_timespec(pid, src.as_ptr() as u64).unwrap(), 3 * NS + 7);
        let mut dst = [0u8; 4];
        write_mem(pid, dst.as_mut_ptr() as u64, &[1, 2, 3, 4]).unwrap();
        assert_eq!(unsafe { std::ptr::read_volatile(&dst) }, [1, 2, 3, 4]);
    }
}
