//! Runs the program and moves its clock.
//!
//! All threads of all processes are traced, but they only stop for system calls
//! the filter picks. For each wait with a timeout we note when it ends. When all
//! threads are asleep, nothing can happen until the first of those times, so the
//! clock jumps there and that wait returns as if the time had passed.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::time::Duration;

use crate::filter;
use crate::outside::{self, Outside};
use crate::sys::{self, Pid, Regs, NS};
use crate::vdso::{self, Page};
use crate::waits::{self, Until};

/// Time jumps shorter than this cost more than they save.
const MIN_JUMP: i64 = 200_000;
/// How often to look if everything is asleep: quickly at first, then less often
/// so that a busy program keeps its CPU.
const FIRST_LOOK: i64 = 50_000;
const LAST_LOOK: i64 = 5_000_000;

pub struct Options {
    /// How long a silent outside connection is waited for.
    pub patience: i64,
    /// Stop moving the clock after this much skipped time.
    pub limit: i64,
    /// Translate the dates of files as well.
    pub file_times: bool,
}

pub struct Outcome {
    /// Exit code in the way shells report it.
    pub code: i32,
    pub skipped: i64,
    /// Skipped time by what was waiting: (program, kind) to (time, waits).
    pub causes: BTreeMap<(String, &'static str), (i64, u64)>,
    /// Processes that were still running when the command ended.
    pub leftover: usize,
    pub notes: Vec<String>,
}

/// A wait with a timeout that a thread has started.
#[derive(Clone, Copy)]
struct Wait {
    nr: i64,
    /// Arguments as the kernel sees them.
    args: [u64; 6],
    deadline: i64,
}

#[derive(Default)]
struct Thread {
    tgid: Pid,
    wait: Option<Wait>,
    /// We asked for a stop to end the current wait.
    ending: bool,
    /// Argument to put back when the system call returns: (index, value).
    restore: Option<(usize, u64)>,
    slot: Option<usize>,
    /// A wait that continues after we borrowed the thread, with its deadline.
    resumed: Option<Wait>,
    /// System calls to run in this thread, for timers of its process.
    errands: Vec<Errand>,
    /// Waiting for the return of this kind of call.
    returning: Option<Returning>,
    /// Stopped by job control (Ctrl-Z or SIGSTOP).
    suspended: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Returning {
    Exec,
    TimerCreate { id_at: u64 },
    FileTimes { at: u64, extended: bool },
}

/// Make a kernel timer expire now.
#[derive(Clone, Copy)]
enum Errand {
    Posix { id: i32, interval: i64 },
    Fd { fd: i32, interval: i64 },
}

#[derive(Clone, Copy)]
struct Timer {
    deadline: i64,
    interval: i64,
    /// The offset when the kernel's timer was set. While it is unchanged the
    /// kernel expires the timer on time by itself.
    offset: i64,
}

#[derive(Default)]
struct Process {
    page: Option<Page>,
    /// `alarm` and `setitimer(ITIMER_REAL)`.
    alarm: Option<Timer>,
    posix: HashMap<i32, Option<Timer>>,
    timerfds: HashMap<i32, Timer>,
    name: Option<String>,
}

/// Something that happens at a set time.
#[derive(Clone, Copy, PartialEq)]
enum Event {
    Wait(Pid),
    Alarm(Pid),
    Posix(Pid, i32),
    Fd(Pid, i32),
}

struct Glance {
    asleep: bool,
    /// Ended, with a parent that we have not told yet.
    ended: bool,
    switches: u64,
}

/// What happened to a thread while we ran a system call in it.
#[derive(Default)]
struct Meanwhile {
    signals: Vec<i32>,
    /// Its exit status. The main loop has to hear of it.
    end: Option<i32>,
}

pub struct Tracer {
    root: Pid,
    options: Options,
    threads: HashMap<Pid, Thread>,
    processes: HashMap<Pid, Process>,
    /// Program time minus real time, in nanoseconds.
    offset: i64,
    /// Each jump as (real time of day, offset from then on), oldest first.
    jumps: Vec<(i64, i64)>,
    free_slots: Vec<usize>,
    next_slot: usize,
    /// The thread that was awake at the last look, to find it again quickly.
    last_awake: Option<Pid>,
    outside: Outside,
    /// Threads that ended while we ran a system call in them.
    ends: Vec<(Pid, i32)>,
    outcome: Outcome,
}

impl Tracer {
    /// `root` must be seized and not yet running the command.
    pub fn new(root: Pid, options: Options) -> Tracer {
        let outside = Outside::new(options.patience);
        let mut tracer = Tracer {
            root,
            options,
            threads: HashMap::new(),
            processes: HashMap::new(),
            offset: 0,
            jumps: vec![],
            free_slots: vec![],
            next_slot: 0,
            last_awake: None,
            outside,
            ends: vec![],
            outcome: Outcome { code: 1, skipped: 0, causes: BTreeMap::new(), leftover: 0, notes: vec![] },
        };
        tracer.threads.insert(root, Thread { tgid: root, ..Thread::default() });
        tracer.processes.insert(root, Process::default());
        tracer
    }

    /// Run until the command exits. SIGCHLD must be blocked.
    pub fn run(mut self) -> io::Result<Outcome> {
        let mut pause = FIRST_LOOK;
        loop {
            let mut busy = false;
            while let Some((pid, status)) = self.news()? {
                busy = true;
                if self.handle(pid, status) {
                    self.finish();
                    return Ok(self.outcome);
                }
            }
            if busy {
                pause = FIRST_LOOK;
            }
            let next = self.next_event();
            let now = self.now();
            if let Some((deadline, _)) = next {
                if deadline <= now {
                    self.fire_due(now, None);
                    continue;
                }
            }
            let mut timeout = pause;
            match next {
                // Without a pending timeout there is nowhere to jump to.
                None => timeout = i64::MAX,
                Some((deadline, _)) => timeout = timeout.min(deadline - now),
            }
            if wait_for_child(timeout) {
                continue;
            }
            pause = (pause * 2).min(LAST_LOOK);
            if next.is_some() && self.try_jump() {
                pause = FIRST_LOOK;
            }
        }
    }

    fn news(&mut self) -> io::Result<Option<(Pid, i32)>> {
        match self.ends.pop() {
            Some(end) => Ok(Some(end)),
            None => sys::wait_any(libc::WNOHANG),
        }
    }

    fn now(&self) -> i64 {
        sys::now() + self.offset
    }

    // ---- Moving the clock ----

    fn next_event(&self) -> Option<(i64, Event)> {
        let mut first: Option<(i64, Event)> = None;
        self.each_event(|deadline, event| {
            if first.map_or(true, |(d, _)| deadline < d) {
                first = Some((deadline, event));
            }
        });
        first
    }

    fn each_event(&self, mut f: impl FnMut(i64, Event)) {
        for (&tid, t) in &self.threads {
            if let Some(w) = t.wait.filter(|_| !t.ending && !t.suspended) {
                f(w.deadline, Event::Wait(tid));
            }
        }
        for (&pid, p) in &self.processes {
            if let Some(t) = p.alarm {
                f(t.deadline, Event::Alarm(pid));
            }
            for (&id, t) in &p.posix {
                if let Some(t) = t {
                    f(t.deadline, Event::Posix(pid, id));
                }
            }
            for (&fd, t) in &p.timerfds {
                f(t.deadline, Event::Fd(pid, fd));
            }
        }
    }

    /// If the whole program is asleep, move the clock to the next event.
    fn try_jump(&mut self) -> bool {
        if self.outcome.skipped >= self.options.limit {
            return false;
        }
        let Some(first) = self.look() else { return false };
        self.forget_finished();
        let Some((deadline, event)) = self.next_event() else { return false };
        if deadline - self.now() < MIN_JUMP || deadline == i64::MAX {
            return false;
        }
        if self.awaits_outside() {
            return false;
        }
        // One look at many threads is not enough: one may have been woken by
        // another that we saw a moment later, asleep again. If none of them ran
        // between two looks, they all slept at the same time.
        match self.look() {
            Some(second) if first == second => {}
            _ => return false,
        }
        let jump = deadline - self.now();
        if jump <= 0 {
            return false;
        }
        let allowed = self.options.limit - self.outcome.skipped;
        let arrived = (jump <= allowed).then_some(event);
        let jump = jump.min(allowed);
        self.offset += jump;
        self.outcome.skipped += jump;
        if self.options.file_times {
            // Files get the time of the last clock tick. Wait for a new one, so
            // that no file from before the jump shares it with one from after.
            let tick = || sys::clock(libc::CLOCK_REALTIME_COARSE);
            let before = tick();
            while jump >= NS / 10 && tick() == before {
                std::thread::sleep(Duration::from_micros(500));
            }
            self.jumps.push((tick(), self.offset));
        }
        for (&pid, process) in &self.processes {
            if let Some(page) = process.page {
                // Fails only for a process that just died.
                let _ = page.set_offset(pid, self.offset);
            }
        }
        self.blame(event, jump);
        self.fire_due(self.now(), arrived);
        true
    }

    /// Context switches per thread, or `None` if any thread is running.
    fn look(&mut self) -> Option<Vec<(Pid, u64)>> {
        if let Some(tid) = self.last_awake {
            let suspended = self.threads.get(&tid).map_or(true, |t| t.suspended);
            if !suspended && glance(tid).is_some_and(|g| !g.asleep && !g.ended) {
                return None;
            }
        }
        let mut seen = Vec::with_capacity(self.threads.len());
        for (&tid, thread) in &self.threads {
            if thread.suspended {
                continue;
            }
            // A 32-bit program has no page and keeps real time.
            let ready = self.processes.get(&thread.tgid).is_some_and(|p| p.page.is_some());
            match glance(tid) {
                // The main thread of a process may end before the others do. Any
                // other thread in this state is news that someone may wait for.
                Some(g) if g.ended && self.threads.iter().any(|(&t, o)| o.tgid == tid && t != tid) => {}
                Some(g) if g.asleep && ready && !thread.ending && thread.errands.is_empty() => {
                    seen.push((tid, g.switches))
                }
                Some(_) => {
                    self.last_awake = Some(tid);
                    return None;
                }
                // Gone. Its exit will be reported.
                None => return None,
            }
        }
        seen.sort_unstable();
        Some(seen)
    }

    /// Drop waits and timers that ended without a stop that told us.
    fn forget_finished(&mut self) {
        for (&tid, thread) in &mut self.threads {
            if let Some(wait) = &thread.wait {
                // Without an answer the thread has just been woken. We don't know
                // yet what it does, and the next look will see that it ran.
                if blocked_in(tid).is_some_and(|(nr, args)| !is_same(wait, nr, &args)) {
                    thread.wait = None;
                }
            }
        }
        for (&pid, process) in &mut self.processes {
            process.timerfds.retain(|fd, _| {
                std::fs::read_link(format!("/proc/{pid}/fd/{fd}"))
                    .is_ok_and(|l| l.to_string_lossy().contains("[timerfd]"))
            });
        }
    }

    fn awaits_outside(&mut self) -> bool {
        let mut waits = vec![];
        for (&tid, thread) in &self.threads {
            if let Some((nr, args)) = blocked_in(tid).filter(|_| !thread.suspended) {
                waits.extend(outside::waited_fds(tid, nr, &args).into_iter().map(|fd| (tid, fd)));
            }
        }
        if waits.is_empty() {
            return false;
        }
        let processes: Vec<Pid> = self.processes.keys().copied().collect();
        self.outside.is_awaited(&processes, &waits)
    }

    /// Let everything happen whose time has come. `chosen` is the event the
    /// clock just jumped to.
    fn fire_due(&mut self, now: i64, chosen: Option<Event>) {
        let mut due = vec![];
        self.each_event(|deadline, event| {
            if deadline <= now || Some(event) == chosen {
                due.push((deadline, event));
            }
        });
        due.sort_by_key(|(deadline, _)| *deadline);
        for (_, event) in due {
            self.fire(event, now);
        }
    }

    fn fire(&mut self, event: Event, now: i64) {
        match event {
            Event::Wait(tid) => {
                let Some(thread) = self.threads.get_mut(&tid) else { return };
                let Some(wait) = thread.wait else { return };
                match blocked_in(tid) {
                    Some((nr, args)) if !is_same(&wait, nr, &args) => thread.wait = None,
                    // Running: it may be about to enter the call. The registers
                    // tell for sure once it has stopped.
                    _ => thread.ending = sys::interrupt(tid).is_ok(),
                }
            }
            Event::Alarm(pid) => {
                let Some(process) = self.processes.get_mut(&pid) else { return };
                let Some(timer) = process.alarm else { return };
                process.alarm = next_round(timer, now, self.offset);
                unsafe { libc::kill(pid, libc::SIGALRM) };
            }
            Event::Posix(pid, id) => {
                let Some(process) = self.processes.get_mut(&pid) else { return };
                let Some(Some(timer)) = process.posix.get(&id).copied() else { return };
                process.posix.insert(id, next_round(timer, now, self.offset));
                if timer.offset != self.offset {
                    self.send_errand(pid, Errand::Posix { id, interval: timer.interval });
                }
            }
            Event::Fd(pid, fd) => {
                let Some(process) = self.processes.get_mut(&pid) else { return };
                let Some(timer) = process.timerfds.remove(&fd) else { return };
                if let Some(next) = next_round(timer, now, self.offset) {
                    process.timerfds.insert(fd, next);
                }
                if timer.offset != self.offset {
                    self.send_errand(pid, Errand::Fd { fd, interval: timer.interval });
                }
            }
        }
    }

    /// Kernel timers can only be changed from within their process, so borrow
    /// one of its threads. It continues its own system call afterwards.
    fn send_errand(&mut self, pid: Pid, errand: Errand) {
        let found = self
            .threads
            .iter_mut()
            .filter(|(_, t)| t.tgid == pid && !t.suspended && !t.ending && t.returning.is_none())
            .min_by_key(|(&tid, t)| (t.errands.is_empty(), !glance(tid).is_some_and(|g| g.asleep), tid));
        if let Some((&tid, thread)) = found {
            if !thread.errands.is_empty() || sys::interrupt(tid).is_ok() {
                thread.errands.push(errand);
            }
        }
    }

    fn blame(&mut self, event: Event, jump: i64) {
        let (pid, kind) = match event {
            Event::Wait(tid) => {
                let thread = &self.threads[&tid];
                (thread.tgid, waits::name(thread.wait.map_or(0, |w| w.nr)))
            }
            Event::Alarm(pid) | Event::Posix(pid, _) | Event::Fd(pid, _) => (pid, "timer"),
        };
        let Some(process) = self.processes.get_mut(&pid) else { return };
        let name = process.name.get_or_insert_with(|| command_line(pid)).clone();
        let cause = self.outcome.causes.entry((name, kind)).or_default();
        cause.0 += jump;
        cause.1 += 1;
    }

    // ---- Stops ----

    /// Returns true when the command itself has ended.
    fn handle(&mut self, pid: Pid, status: i32) -> bool {
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            self.remove_thread(pid);
            if pid == self.root {
                self.outcome.code =
                    if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) };
                return true;
            }
            return false;
        }
        if !libc::WIFSTOPPED(status) {
            return false;
        }
        if !self.threads.contains_key(&pid) {
            // New, and seen before its parent told us. The parent may even have
            // been killed before it could, so don't wait for that.
            self.adopt(pid);
            sys::cont(pid, 0);
            return false;
        }
        let sig = libc::WSTOPSIG(status);
        let event = status >> 16;
        if event != sys::PTRACE_EVENT_STOP && !self.threads[&pid].errands.is_empty() {
            // Any other stop cancels the one we asked for, so ask again.
            let _ = sys::interrupt(pid);
        }
        match event {
            libc::PTRACE_EVENT_SECCOMP => self.on_call(pid),
            libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE => {
                self.adopt(sys::event_msg(pid) as Pid);
                sys::cont(pid, 0);
            }
            libc::PTRACE_EVENT_EXEC => {
                self.replace_process(pid);
                // Registers can be changed once exec has returned.
                sys::cont_to_exit(pid, 0);
            }
            sys::PTRACE_EVENT_STOP => self.on_interrupt(pid, sig),
            0 if sig == sys::SYSCALL_STOP => self.on_return(pid),
            0 => self.on_signal(pid, sig),
            _ => sys::cont(pid, 0),
        }
        false
    }

    /// Start to keep track of a new thread, unless we do already.
    fn adopt(&mut self, tid: Pid) {
        if self.threads.contains_key(&tid) {
            return;
        }
        // The news of its start can come after the news of its end.
        if !is_ours(tid) {
            return;
        }
        let Some(tgid) = status_field(tid, "Tgid:") else { return };
        let tgid = tgid as Pid;
        self.threads.insert(tid, Thread { tgid, ..Thread::default() });
        // A new process has a copy of its parent's memory, with our page in it.
        self.processes.entry(tgid).or_insert_with(|| Process { page: vdso::find(tgid), ..Process::default() });
    }

    fn remove_thread(&mut self, tid: Pid) {
        let Some(thread) = self.threads.remove(&tid) else { return };
        self.free_slots.extend(thread.slot);
        if !self.threads.values().any(|t| t.tgid == thread.tgid) {
            self.processes.remove(&thread.tgid);
        }
    }

    /// After exec only one thread is left, and it has the process id.
    fn replace_process(&mut self, pid: Pid) {
        let old: Vec<Pid> = self.threads.iter().filter(|(_, t)| t.tgid == pid).map(|(&t, _)| t).collect();
        for tid in old {
            let thread = self.threads.remove(&tid).unwrap();
            self.free_slots.extend(thread.slot);
        }
        let returning = Some(Returning::Exec);
        self.threads.insert(pid, Thread { tgid: pid, returning, ..Thread::default() });
        let process = self.processes.entry(pid).or_default();
        // An alarm survives exec. Timers made with timer_create don't.
        process.posix.clear();
        process.page = None;
        process.name = None;
    }

    /// The new program is loaded and has not run yet.
    fn on_exec(&mut self, pid: Pid) {
        let offset = self.offset;
        let mut meanwhile = Meanwhile::default();
        let mut set_up = || -> io::Result<Option<Page>> {
            let regs = sys::get_regs(pid)?;
            if regs.cs != 0x33 {
                return Ok(None);
            }
            map_page(pid, &regs, offset, &mut meanwhile).map(Some)
        };
        let page = set_up();
        self.ends.extend(meanwhile.end.map(|status| (pid, status)));
        match page {
            Ok(Some(page)) => self.processes.get_mut(&pid).unwrap().page = Some(page),
            Ok(None) => self.note(format!("{} is a 32-bit program, so time ran normally", command_line(pid))),
            // Killed before it could start.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
            Err(e) => self.note(format!("could not change the clock of {}: {e}", command_line(pid))),
        }
    }

    fn note(&mut self, note: String) {
        if !self.outcome.notes.contains(&note) {
            self.outcome.notes.push(note);
        }
    }

    /// A system call that the filter picked is about to run.
    fn on_call(&mut self, tid: Pid) {
        let Ok(mut regs) = sys::get_regs(tid) else { return };
        let nr = regs.orig_rax as i64;
        let args = arguments(&regs);
        let thread = self.threads.get_mut(&tid).unwrap();
        let tgid = thread.tgid;
        // If we were about to end a wait, it is over already.
        thread.wait = None;
        thread.ending = false;
        let resumed = thread.resumed.take();
        let Some(page) = self.processes.get(&tgid).and_then(|p| p.page) else {
            return sys::cont(tid, 0);
        };

        if let Some(until) = waits::timeout(tid, nr, &args) {
            let now = self.now();
            let deadline = match until {
                Until::After(ns) => match resumed {
                    Some(w) if w.nr == nr && w.args == args => w.deadline,
                    _ => now.saturating_add(ns),
                },
                Until::At { time: i64::MAX, .. } => i64::MAX,
                Until::At { clock, time, .. } => {
                    now.saturating_add(time.saturating_sub(sys::clock(clock) + self.offset))
                }
            };
            let mut wait = Wait { nr, args, deadline };
            // The kernel does not know about our clock, so tell it the real time.
            if let Until::At { time, arg, .. } = until {
                if self.offset != 0 && time != i64::MAX {
                    if let Some(at) = self.write_slot(tid, &page, &sys::timespec_bytes(time - self.offset)) {
                        set_argument(&mut regs, arg, at);
                        if sys::set_regs(tid, &regs).is_ok() {
                            wait.args[arg] = at;
                            let thread = self.threads.get_mut(&tid).unwrap();
                            thread.restore = Some((arg, args[arg]));
                            thread.wait = Some(wait);
                            return sys::cont_to_exit(tid, 0);
                        }
                    }
                }
            }
            self.threads.get_mut(&tid).unwrap().wait = Some(wait);
            return sys::cont(tid, 0);
        }

        match self.answer(tid, tgid, nr, &args, &regs, &page) {
            Ok(Some(result)) => {
                regs.orig_rax = u64::MAX; // Skip the system call.
                regs.rax = result as u64;
                let _ = sys::set_regs(tid, &regs);
                sys::cont(tid, 0);
            }
            Ok(None) | Err(_) => {
                let thread = &self.threads[&tid];
                if thread.returning.is_some() || thread.restore.is_some() {
                    sys::cont_to_exit(tid, 0)
                } else {
                    sys::cont(tid, 0)
                }
            }
        }
    }

    /// Answer a system call about clocks and timers in place of the kernel.
    /// `None` or an error leaves it to the kernel.
    fn answer(
        &mut self,
        tid: Pid,
        tgid: Pid,
        nr: i64,
        a: &[u64; 6],
        regs: &Regs,
        page: &Page,
    ) -> io::Result<Option<i64>> {
        let now = self.now();
        let offset = self.offset;
        let process = self.processes.get_mut(&tgid).unwrap();
        // A `struct itimerval` or `itimerspec` for a timer.
        let left = |t: Option<Timer>, bytes: fn(i64) -> Vec<u8>| {
            let (left, interval) = t.map_or((0, 0), |t| ((t.deadline - now).max(1000), t.interval));
            [bytes(interval), bytes(left)].concat()
        };
        let armed = |value: i64, interval: i64| {
            (value > 0).then_some(Timer { deadline: now.saturating_add(value), interval, offset })
        };
        match nr {
            libc::SYS_clock_gettime | libc::SYS_gettimeofday | libc::SYS_time if page.in_vdso(regs.rip) => {
                // The vDSO asks the kernel for real time, and we add the offset after.
                Ok(None)
            }
            libc::SYS_clock_gettime => {
                let time = sys::clock(a[0] as i32) + offset;
                sys::write_mem(tid, a[1], &sys::timespec_bytes(time))?;
                Ok(Some(0))
            }
            libc::SYS_gettimeofday => {
                if a[1] != 0 {
                    return Ok(None);
                }
                let time = sys::clock(libc::CLOCK_REALTIME) + offset;
                sys::write_mem(tid, a[0], &sys::timeval_bytes(time))?;
                Ok(Some(0))
            }
            libc::SYS_time => {
                let time = (sys::clock(libc::CLOCK_REALTIME) + offset) / NS;
                if a[0] != 0 {
                    sys::write_mem(tid, a[0], &time.to_ne_bytes())?;
                }
                Ok(Some(time))
            }
            libc::SYS_alarm => {
                let old = process.alarm.map_or(0, |t| (t.deadline - now).max(1));
                process.alarm = armed(a[0] as u32 as i64 * NS, 0);
                // The kernel rounds to the nearest second, but never to zero.
                Ok(Some(if old == 0 { 0 } else { ((old + NS / 2) / NS).max(1) }))
            }
            libc::SYS_setitimer if a[0] as i32 == libc::ITIMER_REAL => {
                let new = match a[1] {
                    0 => None,
                    p => armed(sys::read_timeval(tid, p + 16)?, sys::read_timeval(tid, p)?),
                };
                if a[2] != 0 {
                    sys::write_mem(tid, a[2], &left(process.alarm, sys::timeval_bytes))?;
                }
                process.alarm = new;
                Ok(Some(0))
            }
            libc::SYS_getitimer if a[0] as i32 == libc::ITIMER_REAL => {
                sys::write_mem(tid, a[1], &left(process.alarm, sys::timeval_bytes))?;
                Ok(Some(0))
            }
            libc::SYS_timer_create if waits::is_moved(a[0] as i32) => {
                let thread = self.threads.get_mut(&tid).unwrap();
                thread.returning = Some(Returning::TimerCreate { id_at: a[2] });
                Ok(None)
            }
            libc::SYS_timer_delete => {
                process.posix.remove(&(a[0] as i32));
                Ok(None)
            }
            libc::SYS_timer_gettime => {
                let Some(timer) = process.posix.get(&(a[0] as i32)) else { return Ok(None) };
                sys::write_mem(tid, a[1], &left(*timer, sys::timespec_bytes))?;
                Ok(Some(0))
            }
            libc::SYS_timer_settime | libc::SYS_timerfd_settime => {
                let posix = nr == libc::SYS_timer_settime;
                let id = a[0] as i32;
                if posix && !process.posix.contains_key(&id) {
                    return Ok(None); // Counts CPU time.
                }
                let interval = sys::read_timespec(tid, a[2])?;
                let value = sys::read_timespec(tid, a[2] + 16)?;
                let absolute = a[1] & 1 != 0 && value != 0;
                let mut timer = armed(value, interval);
                if absolute {
                    let clock = if posix { None } else { timerfd_clock(tid, id) }.unwrap_or_else(|| {
                        // Times of the two clocks are decades apart.
                        let real = value > sys::clock(libc::CLOCK_REALTIME) / 2;
                        if real {
                            libc::CLOCK_REALTIME
                        } else {
                            libc::CLOCK_MONOTONIC
                        }
                    });
                    let wait = value.saturating_sub(sys::clock(clock) + offset).max(1);
                    timer = armed(wait, interval);
                    if offset != 0 {
                        let real = sys::timespec_bytes((value - offset).max(1));
                        let spec = [sys::timespec_bytes(interval), real].concat();
                        if let Some(at) = self.write_slot(tid, page, &spec) {
                            let mut regs = *regs;
                            set_argument(&mut regs, 2, at);
                            sys::set_regs(tid, &regs)?;
                            let thread = self.threads.get_mut(&tid).unwrap();
                            thread.restore = Some((2, a[2]));
                            thread.returning = None;
                        }
                    }
                }
                let process = self.processes.get_mut(&tgid).unwrap();
                if posix {
                    process.posix.insert(id, timer);
                } else if let Some(timer) = timer {
                    process.timerfds.insert(id, timer);
                } else {
                    process.timerfds.remove(&id);
                }
                Ok(None)
            }
            _ if filter::FILE_CALLS.contains(&nr) && offset != 0 => {
                let (arg, extended) = match nr {
                    libc::SYS_newfstatat => (2, false),
                    libc::SYS_statx => (4, true),
                    _ => (1, false),
                };
                let thread = self.threads.get_mut(&tid).unwrap();
                thread.returning = Some(Returning::FileTimes { at: a[arg], extended });
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// The kernel stamps files with real time. Turn the dates in a `struct stat`
    /// into what the program's clock showed at that moment.
    fn translate_file_times(&self, tid: Pid, at: u64, extended: bool) -> io::Result<()> {
        // Both structures hold 16 bytes per date, seconds first.
        let dates: &[u64] = if extended { &[64, 80, 96, 112] } else { &[72, 88, 104] };
        let now = sys::clock(libc::CLOCK_REALTIME);
        for date in dates {
            let mut raw = [0u8; 12];
            sys::read_mem(tid, at + date, &mut raw)?;
            let sec = i64::from_ne_bytes(raw[..8].try_into().unwrap());
            let nsec = u32::from_ne_bytes(raw[8..].try_into().unwrap()) as i64;
            let real = sec.saturating_mul(NS).saturating_add(nsec);
            // A date in the future was set by the program, not by the kernel.
            if real > now {
                continue;
            }
            let past = self.jumps.partition_point(|(when, _)| *when <= real);
            if past > 0 {
                let moved = real + self.jumps[past - 1].1;
                let mut raw = (moved / NS).to_ne_bytes().to_vec();
                raw.extend(((moved % NS) as u32).to_ne_bytes());
                sys::write_mem(tid, at + date, &raw)?;
            }
        }
        Ok(())
    }

    /// A system call returned, and we wanted to know.
    fn on_return(&mut self, tid: Pid) {
        let Ok(mut regs) = sys::get_regs(tid) else { return };
        let thread = self.threads.get_mut(&tid).unwrap();
        match thread.returning.take() {
            Some(Returning::Exec) => self.on_exec(tid),
            Some(Returning::TimerCreate { id_at }) => {
                let mut id = [0; 4];
                if regs.rax == 0 && sys::read_mem(tid, id_at, &mut id).is_ok() {
                    let tgid = thread.tgid;
                    let process = self.processes.get_mut(&tgid).unwrap();
                    process.posix.insert(i32::from_ne_bytes(id), None);
                }
            }
            Some(Returning::FileTimes { at, extended }) => {
                if regs.rax == 0 {
                    let _ = self.translate_file_times(tid, at, extended);
                }
            }
            None => {
                if let Some((arg, value)) = thread.restore.take() {
                    self.free_slots.extend(thread.slot.take());
                    set_argument(&mut regs, arg, value);
                    if let Some(wait) = &mut thread.wait {
                        wait.args[arg] = value;
                    }
                    self.end_wait(tid, &mut regs);
                    let _ = sys::set_regs(tid, &regs);
                }
            }
        }
        sys::cont(tid, 0);
    }

    /// If we interrupted a wait because its time is up, make it look like that.
    fn end_wait(&mut self, tid: Pid, regs: &mut Regs) {
        let thread = self.threads.get_mut(&tid).unwrap();
        if !std::mem::take(&mut thread.ending) {
            return;
        }
        let Some(wait) = thread.wait.take() else { return };
        // Otherwise it returned for a reason of its own, just before, and the
        // thread may already be in another call that looks much the same.
        if was_interrupted(regs) && is_same(&wait, regs.orig_rax as i64, &arguments(regs)) {
            if waits::clear_results(tid, wait.nr, &wait.args).is_err() {
                return;
            }
            regs.rax = waits::timed_out(wait.nr) as u64;
            regs.orig_rax = u64::MAX; // Don't restart it.
        }
    }

    /// We stopped a thread in the middle of a system call, which the program must
    /// not notice. The kernel continues most calls by itself after such a stop.
    fn hide_interruption(&mut self, tid: Pid, regs: &mut Regs) {
        let nr = regs.orig_rax as i64;
        if nr < 0 || !was_interrupted(regs) {
            return;
        }
        if regs.rax as i64 == -ERESTART_RESTARTBLOCK {
            return; // Goes on where it was, without passing the filter.
        }
        // Starts from the beginning. A wait keeps its deadline.
        let thread = self.threads.get_mut(&tid).unwrap();
        thread.resumed = thread.wait.filter(|w| is_same(w, nr, &arguments(regs)));
        if regs.rax as i64 == -libc::EINTR as i64 {
            regs.rax = nr as u64;
            regs.rip -= 2;
            regs.orig_rax = u64::MAX;
        }
    }

    /// A stop that we asked for, the start of a new thread, or job control.
    fn on_interrupt(&mut self, tid: Pid, sig: i32) {
        let thread = self.threads.get_mut(&tid).unwrap();
        if matches!(sig, libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU) {
            thread.suspended = true;
            return sys::listen(tid);
        }
        let continued = std::mem::take(&mut thread.suspended);
        let Ok(mut regs) = sys::get_regs(tid) else { return };
        if thread.ending {
            self.end_wait(tid, &mut regs);
        }
        if !continued {
            self.hide_interruption(tid, &mut regs);
        }
        let _ = sys::set_regs(tid, &regs);
        let errands = std::mem::take(&mut self.threads.get_mut(&tid).unwrap().errands);
        let mut signal = 0;
        if !errands.is_empty() {
            signal = self.run_errands(tid, regs, errands);
        }
        sys::cont(tid, signal);
    }

    /// Returns a signal that arrived in the meantime, to be delivered now.
    fn run_errands(&mut self, tid: Pid, regs: Regs, errands: Vec<Errand>) -> i32 {
        let thread = &self.threads[&tid];
        let Some(page) = self.processes.get(&thread.tgid).and_then(|p| p.page) else { return 0 };
        let mut meanwhile = Meanwhile::default();
        for errand in errands {
            let (nr, id, interval) = match errand {
                Errand::Posix { id, interval } => (libc::SYS_timer_settime, id, interval),
                Errand::Fd { fd, interval } => (libc::SYS_timerfd_settime, fd, interval),
            };
            let spec = [sys::timespec_bytes(interval), sys::timespec_bytes(1)].concat();
            let Some(at) = self.write_slot(tid, &page, &spec) else { continue };
            // The filter would stop this call again, which is harmless but slow
            // to sort out, so run_call lets that stop pass.
            let _ = run_call(tid, &regs, page.syscall_insn(), nr, [id as u64, 0, at, 0, 0, 0], &mut meanwhile);
            let slot = self.threads.get_mut(&tid).unwrap().slot.take();
            self.free_slots.extend(slot);
        }
        self.ends.extend(meanwhile.end.map(|status| (tid, status)));
        let pending = meanwhile.signals;
        let mut regs = regs;
        if pending.is_empty() {
            self.hide_interruption(tid, &mut regs);
        }
        let _ = sys::set_regs(tid, &regs);
        let first = pending.first().copied().unwrap_or(0);
        for sig in pending.iter().skip(1) {
            unsafe { libc::syscall(libc::SYS_tgkill, self.threads[&tid].tgid, tid, *sig) };
        }
        first
    }

    fn on_signal(&mut self, tid: Pid, sig: i32) {
        if let (Some(wait), Ok(mut regs)) = (self.threads[&tid].wait, sys::get_regs(tid)) {
            if self.threads[&tid].ending {
                // The signal came at the moment the time was up.
                self.end_wait(tid, &mut regs);
                let _ = sys::set_regs(tid, &regs);
            } else if was_interrupted(&regs) && is_same(&wait, regs.orig_rax as i64, &arguments(&regs)) {
                // A sleep that a signal cuts short reports the time that is left.
                if let Some(at) = waits::remaining_at(wait.nr, &wait.args) {
                    let left = sys::timespec_bytes(wait.deadline.saturating_sub(self.now()));
                    let _ = sys::write_mem(tid, at, &left);
                }
            }
        }
        sys::cont(tid, sig);
    }

    /// Put bytes in the program's memory where nothing else uses them.
    fn write_slot(&mut self, tid: Pid, page: &Page, bytes: &[u8]) -> Option<u64> {
        let thread = self.threads.get_mut(&tid)?;
        let slot = match thread.slot {
            Some(slot) => slot,
            None => self.free_slots.pop().or_else(|| {
                self.next_slot += 1;
                (self.next_slot <= vdso::SLOTS).then_some(self.next_slot - 1)
            })?,
        };
        thread.slot = Some(slot);
        let at = page.slot(slot);
        sys::poke_mem(tid, at, bytes).ok()?;
        Some(at)
    }

    /// The command has ended. Without a tracer its helpers could not make
    /// system calls anymore, so they can't outlive it.
    fn finish(&mut self) {
        self.outcome.leftover = self.processes.len();
        let pids: Vec<Pid> = self.processes.keys().copied().collect();
        for pid in pids {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        // We may have children that we don't trace, if whoever started us had
        // some before exec. Don't wait for those.
        while self.threads.keys().any(|&tid| is_ours(tid)) {
            while let Ok(Some(_)) = sys::wait_any(libc::WNOHANG) {}
            wait_for_child(NS / 100);
        }
    }
}

fn next_round(timer: Timer, now: i64, offset: i64) -> Option<Timer> {
    if timer.interval == 0 {
        return None;
    }
    // Rounds that were missed because the program was busy are dropped.
    let missed = ((now - timer.deadline) / timer.interval).max(0);
    let deadline = timer.deadline + (missed + 1) * timer.interval;
    // Once we expire it by hand, the kernel counts on from there.
    Some(Timer { deadline, offset, ..timer })
}

/// Whether a thread sleeps, and how often it has been switched in and out.
fn glance(tid: Pid) -> Option<Glance> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
    let state = field("State:")?.as_bytes().first().copied()?;
    let count = |name| field(name).and_then(|v| v.parse::<u64>().ok());
    Some(Glance {
        asleep: state == b'S',
        ended: matches!(state, b'Z' | b'X'),
        switches: count("voluntary_ctxt_switches:")? + count("nonvoluntary_ctxt_switches:")?,
    })
}

/// Whether we trace this thread and have not collected its exit.
fn is_ours(tid: Pid) -> bool {
    status_field(tid, "TracerPid:") == Some(std::process::id() as u64)
}

fn status_field(pid: Pid, name: &str) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix(name))?.trim().parse().ok()
}

/// The system call a thread is blocked in.
fn blocked_in(tid: Pid) -> Option<(i64, [u64; 6])> {
    let text = std::fs::read_to_string(format!("/proc/{tid}/syscall")).ok()?;
    let mut words = text.split_whitespace();
    let nr: i64 = words.next()?.parse().ok().filter(|&n| n >= 0)?;
    let mut args = [0; 6];
    for a in &mut args {
        *a = u64::from_str_radix(words.next()?.strip_prefix("0x")?, 16).ok()?;
    }
    Some((nr, args))
}

fn is_same(wait: &Wait, nr: i64, args: &[u64; 6]) -> bool {
    // The kernel resumes some calls after a signal under another number.
    (nr == wait.nr || nr == libc::SYS_restart_syscall) && *args == wait.args
}

/// The clock of a timerfd, as the kernel lists it.
fn timerfd_clock(pid: Pid, fd: i32) -> Option<i32> {
    let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).ok()?;
    info.lines().find_map(|l| l.strip_prefix("clockid:"))?.trim().parse().ok()
}

fn command_line(pid: Pid) -> String {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut words = raw.split(|&b| b == 0).filter(|w| !w.is_empty()).map(String::from_utf8_lossy);
    let program = words.next().unwrap_or_default();
    let mut line = program.rsplit('/').next().unwrap_or_default().to_string();
    for word in words {
        line.push(' ');
        line.push_str(word.trim_start().lines().next().unwrap_or_default());
        if line.chars().count() > 48 {
            return line.chars().take(47).chain(['…']).collect();
        }
    }
    line
}

fn arguments(r: &Regs) -> [u64; 6] {
    [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9]
}

fn set_argument(r: &mut Regs, n: usize, value: u64) {
    *[&mut r.rdi, &mut r.rsi, &mut r.rdx, &mut r.r10, &mut r.r8, &mut r.r9][n] = value;
}

/// A kernel-internal return code: continue with `restart_syscall`.
const ERESTART_RESTARTBLOCK: i64 = 516;

/// Whether the return value says that a system call was cut short. The codes
/// from 512 on are internal to the kernel, and programs never see them.
fn was_interrupted(regs: &Regs) -> bool {
    matches!(-(regs.rax as i64), 512..=514 | ERESTART_RESTARTBLOCK) || regs.rax as i64 == -libc::EINTR as i64
}

/// Map our page into a program that has just been loaded.
fn map_page(pid: Pid, regs: &Regs, offset: i64, meanwhile: &mut Meanwhile) -> io::Result<Page> {
    // There is no code of ours in there yet, so borrow the entry point.
    let mut original = [0u8; 8];
    sys::read_mem(pid, regs.rip, &mut original)?;
    let mut patched = original;
    patched[..3].copy_from_slice(&[0x0f, 0x05, 0xcc]); // syscall; int3
    sys::poke_mem(pid, regs.rip, &patched)?;
    let args = [
        0,
        vdso::MAP_SIZE,
        (libc::PROT_READ | libc::PROT_EXEC) as u64,
        (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64,
        u64::MAX,
        0,
    ];
    let base = run_call(pid, regs, regs.rip, libc::SYS_mmap, args, meanwhile);
    sys::poke_mem(pid, regs.rip, &original)?;
    let mut clean = *regs;
    clean.orig_rax = u64::MAX;
    sys::set_regs(pid, &clean)?;
    for sig in meanwhile.signals.drain(..) {
        unsafe { libc::kill(pid, sig) };
    }
    vdso::redirect(pid, base? as u64, offset)
}

/// Run one system call in a stopped thread. `at` must hold `syscall; int3`.
/// Afterwards the thread is stopped again, with changed registers. Signals that
/// arrive meanwhile go to `signals`.
fn run_call(tid: Pid, regs: &Regs, at: u64, nr: i64, args: [u64; 6], meanwhile: &mut Meanwhile) -> io::Result<i64> {
    let mut call = *regs;
    call.rip = at;
    call.rax = nr as u64;
    call.orig_rax = u64::MAX;
    for (i, a) in args.into_iter().enumerate() {
        set_argument(&mut call, i, a);
    }
    sys::set_regs(tid, &call)?;
    loop {
        sys::cont(tid, 0);
        let Some((_, status)) = sys::wait_for(tid, 0)? else { continue };
        if !libc::WIFSTOPPED(status) {
            meanwhile.end = Some(status);
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        match (status >> 16, libc::WSTOPSIG(status)) {
            (0, libc::SIGTRAP) => {
                let result = sys::get_regs(tid)?.rax as i64;
                return if result < 0 { Err(io::Error::from_raw_os_error(-result as i32)) } else { Ok(result) };
            }
            (0, sig) => meanwhile.signals.push(sig),
            _ => {}
        }
    }
}

/// Sleep until a child changes state. Returns false on timeout.
fn wait_for_child(ns: i64) -> bool {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        let time = Duration::from_nanos(ns.max(0) as u64);
        let ts = libc::timespec { tv_sec: time.as_secs() as i64, tv_nsec: time.subsec_nanos() as i64 };
        libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_timers_keep_their_rhythm() {
        let t = Timer { deadline: 100, interval: 10, offset: 0 };
        assert_eq!(next_round(t, 100, 0).unwrap().deadline, 110);
        assert_eq!(next_round(t, 137, 0).unwrap().deadline, 140);
        assert!(next_round(Timer { interval: 0, ..t }, 100, 0).is_none());
    }

    #[test]
    fn a_blocked_call_is_recognised() {
        let wait = Wait { nr: libc::SYS_futex, args: [1, 2, 3, 4, 5, 6], deadline: 0 };
        assert!(is_same(&wait, libc::SYS_futex, &[1, 2, 3, 4, 5, 6]));
        assert!(is_same(&wait, libc::SYS_restart_syscall, &[1, 2, 3, 4, 5, 6]));
        // The same lock, now without a timeout.
        assert!(!is_same(&wait, libc::SYS_futex, &[1, 2, 3, 0, 5, 6]));
    }

    #[test]
    fn sees_a_sleeping_thread() {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            tx.send(unsafe { libc::syscall(libc::SYS_gettid) } as Pid).unwrap();
            std::thread::sleep(Duration::from_millis(300));
        });
        let tid = rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(glance(tid).unwrap().asleep);
        assert_eq!(blocked_in(tid).unwrap().0, libc::SYS_clock_nanosleep);
        handle.join().unwrap();
        // The kernel lists a thread for a moment after `join` returns.
        let gone = (0..1000).any(|_| {
            std::thread::sleep(Duration::from_millis(1));
            glance(tid).is_none()
        });
        assert!(gone);
    }
}
