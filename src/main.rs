//! unwait: run any command without the waiting.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("unwait runs on 64-bit x86 Linux only. See https://github.com/shubhonism/unwait#limits");

mod filter;
mod outside;
mod sys;
mod tracer;
mod vdso;
mod waits;

use std::ffi::{CString, OsString};
use std::io::{self, IsTerminal, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::process::{exit, Command};

use sys::{Pid, NS};
use tracer::{Options, Outcome, Tracer};
use waits::human;

const HELP: &str = "\
Run any command without the waiting.

Usage: unwait [options] <command> [arguments]

  unwait npm test
  unwait pytest -q
  unwait go test ./...

Whenever every process of the command is asleep, its clock jumps to the moment
the next sleep, timeout or timer ends. Programs see the time pass as usual.

Options:
  -x, --explain          Show which programs were waiting, and for how long
  -q, --quiet            Print nothing of its own
      --file-times       Move the dates of files too (slower if it opens many)
      --limit <time>     Run at normal speed after skipping this much, like 1h
      --patience <time>  How long to wait in real time for a server that was not
                         started by the command to answer (default 60s)
  -h, --help             Show this help
  -V, --version          Show the version

unwait exits with the exit code of the command. It writes to standard error, and
only when the command has ended.";

/// Set for the command, so that programs can tell.
const MARKER: &str = "UNWAIT";

struct Args {
    options: Options,
    explain: bool,
    quiet: bool,
    command: Vec<OsString>,
}

fn main() {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("unwait: {message}\nTry 'unwait --help'.");
            exit(2);
        }
    };
    if std::env::var_os(MARKER).is_some() && is_traced() {
        // Already inside another unwait, which covers this command too.
        let error = Command::new(&args.command[0]).args(&args.command[1..]).exec();
        fail_to_start(&args.command[0], error);
    }
    let start = sys::now();
    match run(&args.command, args.options) {
        Ok(outcome) => {
            if !args.quiet {
                let _ = report(&outcome, sys::now() - start, args.explain);
            }
            exit(outcome.code);
        }
        Err(error) => {
            eprintln!("unwait: {error}");
            exit(125);
        }
    }
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Args, String> {
    let options = Options { patience: 60 * NS, limit: i64::MAX, file_times: false };
    let mut parsed = Args { options, explain: false, quiet: false, command: vec![] };
    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        let (name, inline) = match text.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (&*text, None),
        };
        let mut value = || {
            let given = inline.clone().or_else(|| args.next().map(|v| v.to_string_lossy().into_owned()));
            let given = given.ok_or(format!("{name} needs a time, like 90s, 5m or 1h"))?;
            duration(&given).ok_or(format!("can't read '{given}' as a time. Use 90s, 5m or 1h"))
        };
        match name {
            "-x" | "--explain" => parsed.explain = true,
            "-q" | "--quiet" => parsed.quiet = true,
            "--file-times" => parsed.options.file_times = true,
            "--limit" => parsed.options.limit = value()?,
            "--patience" => parsed.options.patience = value()?,
            "-h" | "--help" => {
                println!("{HELP}");
                exit(0);
            }
            "-V" | "--version" => {
                println!("unwait {}", env!("CARGO_PKG_VERSION"));
                exit(0);
            }
            "--" => {
                parsed.command = args.collect();
                break;
            }
            _ if name.starts_with('-') => return Err(format!("unknown option '{name}'")),
            _ => {
                parsed.command = std::iter::once(arg).chain(args).collect();
                break;
            }
        }
    }
    if parsed.command.is_empty() {
        return Err("no command given".into());
    }
    Ok(parsed)
}

fn duration(text: &str) -> Option<i64> {
    let digits = text.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(text.len());
    let (number, unit) = text.split_at(digits);
    let unit = match unit {
        "ms" => 1e6,
        "" | "s" => 1e9,
        "m" => 60e9,
        "h" => 3600e9,
        "d" => 86400e9,
        _ => return None,
    };
    Some((number.parse::<f64>().ok()? * unit) as i64)
}

fn is_traced() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .is_ok_and(|s| s.lines().any(|l| l.starts_with("TracerPid:") && !l.ends_with("\t0")))
}

fn run(command: &[OsString], options: Options) -> io::Result<Outcome> {
    let program = filter::program(options.file_times);
    let argv: Vec<CString> = command
        .iter()
        .map(|a| CString::new(a.clone().into_vec()))
        .collect::<Result<_, _>>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "argument with a zero byte"))?;
    let mut pointers: Vec<_> = argv.iter().map(|a| a.as_ptr()).collect();
    pointers.push(std::ptr::null());
    std::env::set_var(MARKER, "1");

    let (mut go, mut failed) = ([0; 2], [0; 2]);
    unsafe {
        if libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) != 0 || libc::pipe2(failed.as_mut_ptr(), libc::O_CLOEXEC) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe { child(&program, &pointers, go, failed) };
    }

    // Ctrl-C goes to the command as well, which decides what to do.
    handle_signals(pid);
    let seized = sys::seize(pid);
    unsafe {
        libc::close(go[0]);
        libc::close(failed[1]);
        if seized.is_ok() {
            libc::write(go[1], b"1".as_ptr() as *const _, 1);
        }
        libc::close(go[1]);
    }
    if let Err(error) = seized {
        sys::wait_for(pid, 0)?;
        return Err(io::Error::new(
            error.kind(),
            format!(
                "not allowed to trace programs here ({error}).\n\
                 In Docker, add --cap-add=SYS_PTRACE. Elsewhere, see /proc/sys/kernel/yama/ptrace_scope."
            ),
        ));
    }
    let outcome = Tracer::new(pid, options).run()?;

    let mut report = [0u8; 8];
    let n = unsafe { libc::read(failed[0], report.as_mut_ptr() as *mut _, 8) };
    if n == 8 {
        let step = i32::from_ne_bytes(report[..4].try_into().unwrap());
        let error = io::Error::from_raw_os_error(i32::from_ne_bytes(report[4..].try_into().unwrap()));
        if step == 0 {
            return Err(io::Error::new(error.kind(), format!("can't install a system call filter: {error}")));
        }
        fail_to_start(&command[0], error);
    }
    Ok(outcome)
}

/// Runs in the new process. Only async-signal-safe calls are allowed here.
unsafe fn child(program: &[libc::sock_filter], argv: &[*const libc::c_char], go: [i32; 2], failed: [i32; 2]) -> ! {
    libc::close(go[1]);
    let mut byte = 0u8;
    if libc::read(go[0], &mut byte as *mut u8 as *mut _, 1) != 1 {
        libc::_exit(125);
    }
    let fail = |step: i32, error: i32| -> ! {
        let report = [step.to_ne_bytes(), error.to_ne_bytes()];
        libc::write(failed[1], report.as_ptr() as *const _, 8);
        libc::_exit(127);
    };
    if let Err(error) = filter::install(program) {
        fail(0, error.raw_os_error().unwrap_or(0));
    }
    libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    libc::execvp(argv[0], argv.as_ptr());
    fail(1, *libc::__errno_location());
}

static COMMAND: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

fn handle_signals(pid: Pid) {
    extern "C" fn forward(sig: i32) {
        unsafe { libc::kill(COMMAND.load(std::sync::atomic::Ordering::Relaxed), sig) };
    }
    COMMAND.store(pid, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        for sig in [libc::SIGINT, libc::SIGQUIT] {
            libc::signal(sig, libc::SIG_IGN);
        }
        for sig in [libc::SIGTERM, libc::SIGHUP] {
            libc::signal(sig, forward as extern "C" fn(i32) as libc::sighandler_t);
        }
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

fn fail_to_start(command: &OsString, error: io::Error) -> ! {
    eprintln!("unwait: can't run '{}': {error}", command.to_string_lossy());
    exit(if error.kind() == io::ErrorKind::NotFound { 127 } else { 126 });
}

fn report(outcome: &Outcome, took: i64, explain: bool) -> io::Result<()> {
    let err = io::stderr();
    let color = err.is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (bold, dim, reset) = if color { ("\x1b[1m", "\x1b[2m", "\x1b[0m") } else { ("", "", "") };
    let mut out = err.lock();
    let skipped = outcome.skipped;
    if skipped == 0 {
        writeln!(out, "{dim}unwait:{reset} nothing to skip, took {}", human(took))?;
    } else {
        writeln!(
            out,
            "{dim}unwait:{reset} {bold}{}{reset} instead of {}, skipped {} of waiting",
            human(took),
            human(took + skipped),
            human(skipped)
        )?;
    }
    if explain && skipped > 0 {
        let mut causes: Vec<_> = outcome.causes.iter().collect();
        causes.sort_by_key(|(_, (time, _))| -time);
        writeln!(out, "\n{dim}{:>9} {:>7}  {:<19} program{reset}", "skipped", "times", "waiting in")?;
        for ((name, kind), (time, count)) in causes.iter().take(15) {
            writeln!(out, "{:>9} {count:>7}  {kind:<19} {name}", human(*time))?;
        }
        if causes.len() > 15 {
            writeln!(out, "{dim}          and {} more{reset}", causes.len() - 15)?;
        }
    }
    if outcome.leftover > 0 {
        let s = if outcome.leftover == 1 { "process" } else { "processes" };
        writeln!(out, "{dim}unwait:{reset} stopped {} {s} that the command left running", outcome.leftover)?;
    }
    for note in &outcome.notes {
        writeln!(out, "{dim}unwait:{reset} {note}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Result<Args, String> {
        parse(words.iter().map(OsString::from))
    }

    #[test]
    fn options_end_at_the_command() {
        let a = args(&["-x", "--limit=2h", "--patience", "5s", "npm", "test", "-q"]).unwrap();
        assert!(a.explain && !a.quiet);
        assert_eq!((a.options.limit, a.options.patience), (7200 * NS, 5 * NS));
        assert_eq!(a.command, ["npm", "test", "-q"]);
        assert_eq!(args(&["--", "-odd"]).unwrap().command, ["-odd"]);
    }

    #[test]
    fn mistakes_are_explained() {
        for bad in [&[][..], &["-x"], &["--nope", "ls"], &["--limit"], &["--limit", "soon", "ls"]] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(duration("1.5s"), Some(3 * NS / 2));
        assert_eq!(duration("250ms"), Some(NS / 4));
        assert_eq!(duration("2"), Some(2 * NS));
        assert_eq!(duration("2w"), None);
        assert_eq!(duration("s"), None);
    }
}
