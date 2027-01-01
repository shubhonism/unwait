//! Runs real programs under unwait.
//!
//! Most of them are probes: functions in this file that wait in one particular
//! way and check what they see. `probe()` starts this test binary again under
//! unwait, with the name of the function in an environment variable.

use std::io::{Read, Write};
use std::mem::zeroed;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const UNWAIT: &str = env!("CARGO_BIN_EXE_unwait");
const SEC: Duration = Duration::from_secs(1);

fn unwait(args: &[&str]) -> Output {
    Command::new(UNWAIT).args(args).stdin(Stdio::null()).output().unwrap()
}

fn sh(script: &str) -> Output {
    unwait(&["sh", "-c", script])
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

/// Run a probe, which must take much less real time than it sees.
fn probe(name: &str) {
    let start = Instant::now();
    // A probe that hangs would otherwise hang the whole test run.
    let mut command = Command::new("timeout");
    command.args(["-s", "KILL", "20", UNWAIT]).arg(std::env::current_exe().unwrap());
    let out = command.env("PROBE", name).stdin(Stdio::null()).output().unwrap();
    let took = start.elapsed();
    assert!(out.status.success(), "{name} failed:\n{}\n{}", stdout(&out), stderr(&out));
    assert!(stderr(&out).contains("skipped"), "{name} did not skip: {}", stderr(&out));
    assert!(took < 5 * SEC, "{name} took {took:?}");
}

macro_rules! probes {
    ($($name:ident)*) => {
        fn run_probe(name: &str) {
            match name {
                $(stringify!($name) => probes::$name(),)*
                other => panic!("no probe named {other}"),
            }
        }
        $(#[test] fn $name() { probe(stringify!($name)); })*
    };
}

probes! {
    sleep_moves_all_clocks
    raw_clock_calls_agree
    cpu_time_is_real
    condition_variables
    condition_variable_on_wall_clock
    poll_select_epoll
    select_clears_its_results
    absolute_sleep_after_a_jump
    signal_wait
    semaphore_operation
    message_queue
    alarm_interrupts_sleep
    interval_timer
    posix_timer
    posix_timer_absolute
    timerfd_in_epoll
    timerfd_absolute
    threads_wake_in_order
    time_does_not_jump_while_busy
    data_wins_over_timeout
    signals_during_waits
    timers_with_many_signals
    locks_stay_locked
    stopped_child
    killed_child
    child_killed_at_birth
    program_killed_at_start
    main_thread_ends_first
    invalid_calls_still_fail
}

/// Runs before `main`, so that probes are alone in their process. The test
/// harness would add a thread that catches their signals.
#[used]
#[link_section = ".init_array"]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn before_main() {
        if let Ok(name) = std::env::var("PROBE") {
            run_probe(&name);
            std::process::exit(0);
        }
    }
    before_main
};

/// Asserts that `f` seems to take `want`, and returns its result. Never less,
/// because programs rely on that.
fn lasts<T>(want: Duration, f: impl FnOnce() -> T) -> T {
    measure(want, want, f)
}

/// The same for a wait whose end was set a moment before this is called.
fn ends_in<T>(want: Duration, f: impl FnOnce() -> T) -> T {
    measure(want.saturating_sub(SEC / 100), want, f)
}

fn measure<T>(least: Duration, want: Duration, f: impl FnOnce() -> T) -> T {
    let (mono, wall) = (Instant::now(), SystemTime::now());
    let result = f();
    for took in [mono.elapsed(), wall.elapsed().unwrap()] {
        assert!(took >= least, "ended early: {took:?} instead of {want:?}");
        assert!(took < want + SEC, "ended late: {took:?} instead of {want:?}");
    }
    result
}

fn check(ret: i32) -> i32 {
    assert!(ret >= 0, "{}", std::io::Error::last_os_error());
    ret
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap()
}

fn ts(d: Duration) -> libc::timespec {
    libc::timespec { tv_sec: d.as_secs() as i64, tv_nsec: d.subsec_nanos() as i64 }
}

fn clock(id: i32) -> Duration {
    let mut t = ts(Duration::ZERO);
    check(unsafe { libc::clock_gettime(id, &mut t) });
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_: i32) {
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

fn on_signal(sig: i32) {
    unsafe {
        let mut action: libc::sigaction = zeroed();
        action.sa_sigaction = count as extern "C" fn(i32) as usize;
        check(libc::sigaction(sig, &action, null_mut()));
    }
}

fn block(sig: i32) -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut());
        set
    }
}

mod probes {
    use super::*;

    pub fn sleep_moves_all_clocks() {
        let clocks = [
            libc::CLOCK_REALTIME,
            libc::CLOCK_MONOTONIC,
            libc::CLOCK_MONOTONIC_RAW,
            libc::CLOCK_REALTIME_COARSE,
            libc::CLOCK_MONOTONIC_COARSE,
            libc::CLOCK_BOOTTIME,
            libc::CLOCK_TAI,
        ];
        let before = clocks.map(clock);
        let time = unsafe { libc::time(null_mut()) };
        lasts(3600 * SEC, || thread::sleep(3600 * SEC));
        for (id, before) in clocks.into_iter().zip(before) {
            let moved = clock(id) - before;
            assert!(moved.as_secs().abs_diff(3600) <= 1, "clock {id} moved by {moved:?}");
        }
        assert!(unsafe { libc::time(null_mut()) }.abs_diff(time + 3600) <= 1);
    }

    pub fn raw_clock_calls_agree() {
        thread::sleep(1000 * SEC);
        unsafe {
            let mut raw = ts(Duration::ZERO);
            libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC, &mut raw);
            let raw = Duration::new(raw.tv_sec as u64, raw.tv_nsec as u32);
            assert!(clock(libc::CLOCK_MONOTONIC) - raw < SEC);
            let wall = clock(libc::CLOCK_REALTIME).as_secs() as i64;
            let mut stored = 0i64;
            assert_eq!(libc::syscall(libc::SYS_time, &mut stored), stored);
            assert!(stored.abs_diff(wall) <= 1);
            let mut tv: libc::timeval = zeroed();
            libc::syscall(libc::SYS_gettimeofday, &mut tv, 0);
            assert!(tv.tv_sec.abs_diff(wall) <= 1);
        }
    }

    pub fn cpu_time_is_real() {
        thread::sleep(1000 * SEC);
        assert!(clock(libc::CLOCK_PROCESS_CPUTIME_ID) < 10 * SEC);
    }

    pub fn condition_variables() {
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        let guard = pair.0.lock().unwrap();
        let (guard, result) = lasts(90 * SEC, || pair.1.wait_timeout(guard, 90 * SEC).unwrap());
        assert!(result.timed_out());
        let other = pair.clone();
        thread::spawn(move || {
            thread::sleep(20 * SEC);
            *other.0.lock().unwrap() = true;
            other.1.notify_all();
        });
        let (guard, result) = ends_in(20 * SEC, || pair.1.wait_timeout(guard, 90 * SEC).unwrap());
        assert!(*guard && !result.timed_out());
    }

    /// `pthread_cond_timedwait` takes a time of day, which the kernel compares
    /// with the real clock.
    pub fn condition_variable_on_wall_clock() {
        unsafe {
            let mut mutex: libc::pthread_mutex_t = libc::PTHREAD_MUTEX_INITIALIZER;
            let mut cond: libc::pthread_cond_t = libc::PTHREAD_COND_INITIALIZER;
            for _ in 0..3 {
                let until = ts(clock(libc::CLOCK_REALTIME) + 50 * SEC);
                libc::pthread_mutex_lock(&mut mutex);
                let ret = ends_in(50 * SEC, || libc::pthread_cond_timedwait(&mut cond, &mut mutex, &until));
                assert_eq!(ret, libc::ETIMEDOUT);
                libc::pthread_mutex_unlock(&mut mutex);
            }
        }
    }

    pub fn poll_select_epoll() {
        unsafe {
            let t = ts(30 * SEC);
            let mut tv = libc::timeval { tv_sec: 30, tv_usec: 0 };
            assert_eq!(lasts(30 * SEC, || libc::poll(null_mut(), 0, 30_000)), 0);
            assert_eq!(lasts(30 * SEC, || libc::ppoll(null_mut(), 0, &t, null())), 0);
            let none = null_mut();
            assert_eq!(lasts(30 * SEC, || libc::select(0, none, none, none, &mut tv)), 0);
            assert_eq!(lasts(30 * SEC, || libc::pselect(0, none, none, none, &t, null())), 0);
            let ep = check(libc::epoll_create1(0));
            let mut ev: libc::epoll_event = zeroed();
            assert_eq!(lasts(30 * SEC, || libc::epoll_wait(ep, &mut ev, 1, 30_000)), 0);
            let ret = lasts(30 * SEC, || libc::syscall(libc::SYS_epoll_pwait2, ep, &mut ev, 1, &t, 0, 8));
            assert_eq!(ret, 0);
        }
    }

    pub fn select_clears_its_results() {
        unsafe {
            let mut pipe = [0; 2];
            check(libc::pipe(pipe.as_mut_ptr()));
            let mut set: libc::fd_set = zeroed();
            libc::FD_SET(pipe[0], &mut set);
            let mut tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
            assert_eq!(libc::select(pipe[0] + 1, &mut set, null_mut(), null_mut(), &mut tv), 0);
            assert!(!libc::FD_ISSET(pipe[0], &set));
            assert_eq!((tv.tv_sec, tv.tv_usec), (0, 0));
        }
    }

    pub fn absolute_sleep_after_a_jump() {
        thread::sleep(1000 * SEC);
        for id in [libc::CLOCK_REALTIME, libc::CLOCK_MONOTONIC] {
            let until = ts(clock(id) + 40 * SEC);
            let ret =
                ends_in(40 * SEC, || unsafe { libc::clock_nanosleep(id, libc::TIMER_ABSTIME, &until, null_mut()) });
            assert_eq!(ret, 0);
            // In the past.
            let ret = ends_in(Duration::ZERO, || unsafe {
                libc::clock_nanosleep(id, libc::TIMER_ABSTIME, &until, null_mut())
            });
            assert_eq!(ret, 0);
        }
    }

    pub fn signal_wait() {
        let set = block(libc::SIGUSR1);
        let ret = lasts(15 * SEC, || unsafe { libc::sigtimedwait(&set, null_mut(), &ts(15 * SEC)) });
        assert_eq!((ret, errno()), (-1, libc::EAGAIN));
    }

    pub fn semaphore_operation() {
        unsafe {
            let id = check(libc::semget(libc::IPC_PRIVATE, 1, 0o600));
            let mut op = libc::sembuf { sem_num: 0, sem_op: -1, sem_flg: 0 };
            let ret = lasts(15 * SEC, || libc::syscall(libc::SYS_semtimedop, id, &mut op, 1, &ts(15 * SEC)));
            let error = errno();
            libc::semctl(id, 0, libc::IPC_RMID);
            assert_eq!((ret, error), (-1, libc::EAGAIN));
        }
    }

    pub fn message_queue() {
        unsafe {
            let name = format!("/unwait-test-{}\0", std::process::id());
            let name = name.as_ptr() as *const libc::c_char;
            let queue = libc::mq_open(name, libc::O_CREAT | libc::O_RDONLY, 0o600, 0);
            if queue < 0 && errno() != libc::EMFILE {
                // Not every kernel has message queues. Skip something anyway.
                return thread::sleep(SEC);
            }
            check(queue);
            libc::mq_unlink(name);
            thread::sleep(1000 * SEC);
            let mut buf = vec![0u8; 65536];
            let until = ts(clock(libc::CLOCK_REALTIME) + 15 * SEC);
            let ret = ends_in(15 * SEC, || {
                libc::mq_timedreceive(queue, buf.as_mut_ptr() as *mut _, buf.len(), null_mut(), &until)
            });
            assert_eq!((ret, errno()), (-1, libc::ETIMEDOUT));
        }
    }

    pub fn alarm_interrupts_sleep() {
        on_signal(libc::SIGALRM);
        unsafe {
            assert_eq!(libc::alarm(50), 0);
            assert_eq!(libc::alarm(10), 50);
            let mut left = ts(Duration::ZERO);
            let (ret, error) = ends_in(10 * SEC, || (libc::nanosleep(&ts(60 * SEC), &mut left), errno()));
            assert_eq!((ret, error), (-1, libc::EINTR));
            assert_eq!(SIGNALS.load(Ordering::SeqCst), 1);
            assert!(left.tv_sec == 49 || left.tv_sec == 50, "{} s left", left.tv_sec);
            assert_eq!(libc::alarm(0), 0);
        }
    }

    pub fn interval_timer() {
        on_signal(libc::SIGALRM);
        unsafe {
            let second = |s| libc::timeval { tv_sec: s, tv_usec: 0 };
            let every = libc::itimerval { it_interval: second(3), it_value: second(2) };
            let start = Instant::now();
            check(libc::setitimer(libc::ITIMER_REAL, &every, null_mut()));
            while SIGNALS.load(Ordering::SeqCst) < 5 {
                libc::pause();
            }
            let took = start.elapsed();
            assert!(took >= 14 * SEC && took < 15 * SEC, "{took:?}");
            let mut old: libc::itimerval = zeroed();
            let off: libc::itimerval = zeroed();
            check(libc::setitimer(libc::ITIMER_REAL, &off, &mut old));
            assert_eq!(old.it_interval.tv_sec, 3);
            assert!(old.it_value.tv_sec == 2);
        }
    }

    fn make_timer(clock: i32) -> libc::timer_t {
        on_signal(libc::SIGUSR2);
        unsafe {
            let mut event: libc::sigevent = zeroed();
            event.sigev_notify = libc::SIGEV_SIGNAL;
            event.sigev_signo = libc::SIGUSR2;
            let mut timer = null_mut();
            check(libc::timer_create(clock, &mut event, &mut timer));
            timer
        }
    }

    pub fn posix_timer() {
        let timer = make_timer(libc::CLOCK_MONOTONIC);
        thread::sleep(100 * SEC);
        unsafe {
            let every = libc::itimerspec { it_interval: ts(7 * SEC), it_value: ts(5 * SEC) };
            let start = Instant::now();
            check(libc::timer_settime(timer, 0, &every, null_mut()));
            for round in 1..=4 {
                while SIGNALS.load(Ordering::SeqCst) < round {
                    libc::pause();
                }
                let (took, want) = (start.elapsed(), (5 + 7 * (round - 1)) * SEC);
                assert!(took >= want && took < want + SEC, "round {round}: {took:?}");
            }
            let mut left: libc::itimerspec = zeroed();
            check(libc::timer_gettime(timer, &mut left));
            assert_eq!((left.it_interval.tv_sec, left.it_value.tv_sec), (7, 6));
            check(libc::timer_delete(timer));
            thread::sleep(30 * SEC);
            assert_eq!(SIGNALS.load(Ordering::SeqCst), 4);
        }
    }

    pub fn posix_timer_absolute() {
        let timer = make_timer(libc::CLOCK_REALTIME);
        thread::sleep(100 * SEC);
        unsafe {
            let at = ts(clock(libc::CLOCK_REALTIME) + 12 * SEC);
            let spec = libc::itimerspec { it_interval: ts(Duration::ZERO), it_value: at };
            check(libc::timer_settime(timer, libc::TIMER_ABSTIME, &spec, null_mut()));
            ends_in(12 * SEC, || {
                while SIGNALS.load(Ordering::SeqCst) == 0 {
                    libc::pause();
                }
            });
        }
    }

    pub fn timerfd_in_epoll() {
        unsafe {
            let fd = check(libc::timerfd_create(libc::CLOCK_MONOTONIC, 0));
            let ep = check(libc::epoll_create1(0));
            let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: 7 };
            check(libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev));
            thread::sleep(100 * SEC);
            let every = libc::itimerspec { it_interval: ts(4 * SEC), it_value: ts(20 * SEC) };
            let start = Instant::now();
            check(libc::timerfd_settime(fd, 0, &every, null_mut()));
            for want in [20, 24, 28] {
                // Without a timeout: only the timer can end this.
                assert_eq!(libc::epoll_wait(ep, &mut ev, 1, -1), 1);
                let took = start.elapsed();
                assert!(took >= want * SEC && took < (want + 1) * SEC, "{took:?} instead of {want}s");
                let mut ticks = 0u64;
                assert_eq!(libc::read(fd, &mut ticks as *mut u64 as *mut _, 8), 8);
                assert_eq!(ticks, 1);
            }
            // The timeout comes first.
            assert_eq!(lasts(SEC, || libc::epoll_wait(ep, &mut ev, 1, 1000)), 0);
        }
    }

    pub fn timerfd_absolute() {
        unsafe {
            thread::sleep(100 * SEC);
            for id in [libc::CLOCK_REALTIME, libc::CLOCK_MONOTONIC] {
                let fd = check(libc::timerfd_create(id, 0));
                let zero = ts(Duration::ZERO);
                let spec = libc::itimerspec { it_interval: zero, it_value: ts(clock(id) + 9 * SEC) };
                check(libc::timerfd_settime(fd, libc::TFD_TIMER_ABSTIME, &spec, null_mut()));
                let mut ticks = 0u64;
                let n = ends_in(9 * SEC, || libc::read(fd, &mut ticks as *mut u64 as *mut _, 8));
                assert_eq!((n, ticks), (8, 1));
            }
        }
    }

    pub fn threads_wake_in_order() {
        let (tx, rx) = mpsc::channel();
        let start = Instant::now();
        for i in (0..50u32).rev() {
            let tx = tx.clone();
            thread::spawn(move || {
                thread::sleep(i * 10 * SEC);
                tx.send((i, start.elapsed())).unwrap();
            });
        }
        drop(tx);
        let seen: Vec<_> = rx.iter().collect();
        assert_eq!(seen.len(), 50);
        for (n, (i, at)) in seen.into_iter().enumerate() {
            assert_eq!(n as u32, i);
            assert!(at >= i * 10 * SEC && at < i * 10 * SEC + SEC);
        }
    }

    /// While one thread computes, a timeout in another must not come early.
    pub fn time_does_not_jump_while_busy() {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let start = clock(libc::CLOCK_THREAD_CPUTIME_ID);
            let mut x = 1u64;
            while clock(libc::CLOCK_THREAD_CPUTIME_ID) - start < SEC / 2 {
                for _ in 0..10_000 {
                    x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
                }
            }
            tx.send(x).unwrap();
        });
        rx.recv_timeout(20 * SEC).expect("timed out although the worker was busy");
        thread::sleep(5 * SEC);
    }

    /// Two processes pass a token back and forth, with a timeout on each side
    /// that would only be hit if the clock jumped while the token was moving.
    pub fn data_wins_over_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut byte = [0];
            while peer.read_exact(&mut byte).is_ok() {
                thread::sleep(SEC / 100);
                peer.write_all(&byte).unwrap();
            }
        });
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        for i in 0..300u32 {
            stream.write_all(&[i as u8]).unwrap();
            let mut fd =
                libc::pollfd { fd: std::os::fd::AsRawFd::as_raw_fd(&stream), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut fd, 1, 1000) }, 1, "timeout in round {i}");
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [i as u8]);
        }
        drop(stream);
        echo.join().unwrap();
    }

    /// Signals that arrive all the time must not end waits early or lose them.
    pub fn signals_during_waits() {
        on_signal(libc::SIGURG);
        let me = unsafe { libc::pthread_self() };
        let (tx, rx) = mpsc::channel::<()>();
        let storm = thread::spawn(move || {
            while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(SEC / 200) {
                unsafe { libc::pthread_kill(me, libc::SIGURG) };
            }
        });
        for _ in 0..20 {
            // std continues its sleep after a signal with the time that is left.
            lasts(2 * SEC, || thread::sleep(2 * SEC));
        }
        drop(tx);
        storm.join().unwrap();
        assert!(SIGNALS.load(Ordering::SeqCst) > 100);
    }

    /// Kernel timers and waits of several threads, mixed.
    pub fn timers_with_many_signals() {
        let timer = make_timer(libc::CLOCK_MONOTONIC);
        let every = libc::itimerspec { it_interval: ts(SEC / 20), it_value: ts(SEC / 20) };
        check(unsafe { libc::timer_settime(timer, 0, &every, null_mut()) });
        let start = Instant::now();
        let sleepers: Vec<_> = (1..=4u32)
            .map(|i| {
                thread::spawn(move || {
                    for _ in 0..30 {
                        let want = i * SEC / 10;
                        let begin = Instant::now();
                        thread::sleep(want);
                        let took = begin.elapsed();
                        assert!(took >= want && took < want + SEC / 10, "{took:?} instead of {want:?}");
                    }
                })
            })
            .collect();
        for s in sleepers {
            s.join().unwrap();
        }
        check(unsafe { libc::timer_delete(timer) });
        let ticks = SIGNALS.load(Ordering::SeqCst) as u128;
        let want = start.elapsed().as_millis() / 50;
        assert!(ticks.abs_diff(want) <= want / 10, "{ticks} ticks instead of {want}");
    }

    /// Waiting for a lock has no timeout, but otherwise looks the same as a wait
    /// with one. Ending the wrong one would let two threads in.
    pub fn locks_stay_locked() {
        let shared = Arc::new((Mutex::new(0u32), Condvar::new()));
        let threads: Vec<_> = (0..8u32)
            .map(|n| {
                let shared = shared.clone();
                thread::spawn(move || {
                    for i in 0..400u32 {
                        let mut guard = shared.0.lock().unwrap();
                        let before = *guard;
                        if (i + n) % 16 == 0 {
                            thread::sleep(SEC / 2000);
                        }
                        *guard = before + 1;
                        if i % 4 == 0 {
                            drop(shared.1.wait_timeout(guard, n * SEC / 5000).unwrap());
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*shared.0.lock().unwrap(), 8 * 400);
        thread::sleep(SEC);
    }

    pub fn stopped_child() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        let pid = child.id() as i32;
        thread::sleep(3 * SEC);
        check(unsafe { libc::kill(pid, libc::SIGSTOP) });
        lasts(100 * SEC, || thread::sleep(100 * SEC));
        assert!(child.try_wait().unwrap().is_none(), "ended while it was stopped");
        check(unsafe { libc::kill(pid, libc::SIGCONT) });
        assert!(lasts(Duration::ZERO, || child.wait().unwrap()).success());
    }

    /// Between the death of a process and the moment its parent hears of it,
    /// everything else may be asleep. That is not the time to jump.
    pub fn killed_child() {
        thread::spawn(|| loop {
            thread::sleep(50 * SEC);
        });
        for _ in 0..100 {
            let mut child = Command::new("sleep").arg("20").spawn().unwrap();
            thread::sleep(SEC / 10);
            child.kill().unwrap();
            lasts(Duration::ZERO, || child.wait().unwrap());
        }
    }

    /// The news of its end can overtake the news of its start.
    pub fn child_killed_at_birth() {
        for _ in 0..500 {
            unsafe {
                let pid = check(libc::fork());
                if pid == 0 {
                    libc::pause();
                }
                check(libc::kill(pid, libc::SIGKILL));
                assert_eq!(libc::waitpid(pid, null_mut(), 0), pid);
            }
        }
        lasts(100 * SEC, || thread::sleep(100 * SEC));
    }

    /// Killed while its clock is being set up.
    pub fn program_killed_at_start() {
        for i in 0..300 {
            let mut child = Command::new("/bin/sleep").arg("1000").spawn().unwrap();
            thread::yield_now();
            for _ in 0..i * 20 {
                std::hint::spin_loop();
            }
            child.kill().unwrap();
            child.wait().unwrap();
        }
        lasts(100 * SEC, || thread::sleep(100 * SEC));
    }

    pub fn main_thread_ends_first() {
        thread::spawn(|| {
            lasts(100 * SEC, || thread::sleep(100 * SEC));
            std::process::exit(0);
        });
        unsafe {
            libc::syscall(libc::SYS_exit, 0);
        }
    }

    pub fn invalid_calls_still_fail() {
        unsafe {
            let bad = libc::timespec { tv_sec: 1, tv_nsec: 1_000_000_000 };
            assert_eq!((libc::nanosleep(&bad, null_mut()), errno()), (-1, libc::EINVAL));
            let ret = libc::syscall(libc::SYS_nanosleep, 8, 0);
            assert_eq!((ret, errno()), (-1, libc::EFAULT));
            let mut ev: libc::epoll_event = zeroed();
            assert_eq!((libc::epoll_wait(-1, &mut ev, 1, 1000), errno()), (-1, libc::EBADF));
            let ret = libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC, 8);
            assert_eq!((ret, errno()), (-1, libc::EFAULT));
        }
        thread::sleep(SEC);
    }
}

// ---- The command line ----

#[test]
fn a_day_passes() {
    let start = Instant::now();
    let out = sh("date +%s; sleep 86400; date +%s");
    assert!(start.elapsed() < 2 * SEC);
    let times: Vec<i64> = stdout(&out).lines().map(|l| l.parse().unwrap()).collect();
    assert!((times[1] - times[0]).abs_diff(86400) <= 1, "{times:?}");
    assert!(stderr(&out).contains("24h00m"), "{}", stderr(&out));
}

#[test]
fn exit_codes_pass_through() {
    assert_eq!(sh("sleep 5; exit 42").status.code(), Some(42));
    assert_eq!(sh("kill -TERM $$").status.code(), Some(128 + 15));
    assert_eq!(unwait(&["true"]).status.code(), Some(0));
    let out = unwait(&["/nonexistent/command"]);
    assert_eq!(out.status.code(), Some(127));
    assert!(stderr(&out).contains("No such file"), "{}", stderr(&out));
    assert_eq!(unwait(&["/etc/hostname"]).status.code(), Some(126));
    assert_eq!(unwait(&["--nonsense"]).status.code(), Some(2));
}

#[test]
fn timeout_command() {
    let out = unwait(&["timeout", "30", "sleep", "100"]);
    assert_eq!(out.status.code(), Some(124));
    assert!(stderr(&out).contains("30.0s"), "{}", stderr(&out));
}

#[test]
fn background_jobs_and_pipes() {
    let out = sh("(sleep 30; echo late) & sleep 10; echo early; wait; seq 3 | while read n; do sleep 5; echo $n; done");
    assert_eq!(stdout(&out), "early\nlate\n1\n2\n3");
}

#[test]
fn quiet_and_explain() {
    assert_eq!(stderr(&unwait(&["-q", "sleep", "5"])), "");
    let out = stderr(&unwait(&["--explain", "sh", "-c", "sleep 7; sleep 1"]));
    assert!(out.contains("sleep 7") && out.contains("7.0s"), "{out}");
}

#[test]
fn leftover_processes_are_stopped() {
    let start = Instant::now();
    let out = unwait(&["sh", "-c", "sh -c 'while :; do sleep 1; done' > /dev/null 2>&1 & sleep 3"]);
    assert!(out.status.success());
    assert!(stderr(&out).contains("left running"), "{}", stderr(&out));
    assert!(start.elapsed() < 5 * SEC);
}

#[test]
fn the_limit_ends_the_skipping() {
    let start = Instant::now();
    let out = unwait(&["--limit", "1h", "sh", "-c", "sleep 3599.5; sleep 1.5"]);
    assert!(start.elapsed() > SEC / 2, "ran fast to the end");
    assert!(start.elapsed() < 5 * SEC);
    assert!(stderr(&out).contains("60m00s"), "{}", stderr(&out));
}

#[test]
fn nested_use() {
    let out = unwait(&["sh", "-c", &format!("'{UNWAIT}' sleep 50; echo ok")]);
    assert_eq!(stdout(&out), "ok");
    assert_eq!(stderr(&out).matches("instead of").count(), 1, "{}", stderr(&out));
}

#[test]
fn file_times() {
    let dir = std::env::temp_dir().join(format!("unwait-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = "cd \"$0\"; touch a; sleep 3600; touch b; sleep 60; stat -c %Y a b; date +%s; stat -c %Y /";
    let out = unwait(&["--file-times", "sh", "-c", script, dir.to_str().unwrap()]);
    std::fs::remove_dir_all(&dir).unwrap();
    let t: Vec<i64> = stdout(&out).lines().map(|l| l.parse().unwrap()).collect();
    assert!((t[1] - t[0]).abs_diff(3600) <= 1, "{t:?}");
    assert!((t[2] - t[1]).abs_diff(60) <= 1, "{t:?}");
    let root = std::fs::metadata("/").unwrap().modified().unwrap();
    assert_eq!(t[3], root.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64);
}

/// A server that unwait did not start takes its time to answer.
#[test]
fn waits_for_an_outside_server() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        peer.read_exact(&mut [0; 4]).unwrap();
        thread::sleep(SEC);
        peer.write_all(b"pong").unwrap();
        thread::sleep(20 * SEC);
    });
    let script = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port}; printf ping >&3
         read -t 30 -N 4 -u 3 answer; echo \"$answer\"
         read -t 500 -N 4 -u 3 answer; echo \"$? $SECONDS\""
    );
    let start = Instant::now();
    let out = unwait(&["bash", "-c", &script]);
    let took = start.elapsed();
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "pong", "{}", stderr(&out));
    // Nothing was asked the second time, so that timeout is skipped.
    assert!(lines[1].starts_with("142 50"), "{lines:?}");
    assert!(took > SEC && took < 8 * SEC, "{took:?}");
}

#[test]
fn ends_on_request() {
    let mut command = Command::new(UNWAIT);
    command.args(["sh", "-c", "trap 'echo stopping; exit 9' TERM; while :; do read x < /dev/zero & wait; done"]);
    let child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    thread::sleep(SEC / 2);
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let out = child.wait_with_output().unwrap();
    assert_eq!((stdout(&out).as_str(), out.status.code()), ("stopping", Some(9)));
}

/// Docker's small `timeout` starts us as the parent of its own helper.
#[test]
fn does_not_wait_for_children_it_did_not_start() {
    let start = Instant::now();
    let script = format!("sleep 5 >/dev/null 2>&1 & exec {UNWAIT} sleep 1d");
    let out = Command::new("sh").args(["-c", &script]).output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(start.elapsed() < 2 * SEC, "took {:?}", start.elapsed());
}
