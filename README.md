# unwait

**Run any command without the waiting.** Put `unwait` in front of a slow test suite. Every sleep, timeout and timer ends at once, in any language, and no code changes.

![go test takes 39 seconds. With unwait in front it takes 0.28 seconds, with the same result.](assets/demo.gif)

Tests wait a lot: for a retry, a debounce, a cache entry to expire, a cron job to tick. While they do, the computer does nothing. unwait notices when all processes of your command are asleep, and moves their clock to the moment the next one would wake up. The programs see the full time go by. You don't.

## Try it

Linux on 64-bit x86, no root, one file of 0.6 MB:

```sh
curl -fsSL https://github.com/shubhonism/unwait/releases/latest/download/unwait-x86_64-linux -o unwait
chmod +x unwait
./unwait sleep 1d
```

```
unwait: 1.8ms instead of 24h00m, skipped 24h00m of waiting
```

With Rust installed, `cargo install --git https://github.com/shubhonism/unwait` builds it from source.

Then put it in front of what you run every day:

```sh
unwait npm test
unwait pytest
unwait go test ./...
```

In GitHub Actions:

```yaml
- uses: shubhonism/unwait@v0.1.0
- run: unwait npm test
```

## What it does to real test suites

Each suite ran three times with and three times without unwait, and every test gave the same result. Times are medians. [How this was measured](docs/measurements.md).

| Tests of | Tests | Normal | With unwait |
|---|--:|--:|--:|
| [robfig/cron](https://github.com/robfig/cron) | 75 | 38.9 s | **0.07 s** |
| [go-retryablehttp](https://github.com/hashicorp/go-retryablehttp) | 75 | 22.6 s | **1.5 s** |
| [gocron](https://github.com/go-co-op/gocron) | 689 | 65.5 s | **11.4 s** |
| CPython's `selectors` | 121 | 14.4 s | **0.4 s** |
| CPython's `queue` | 164 | 7.5 s | **1.0 s** |
| CPython's `subprocess` | 354 | 14.9 s | **5.1 s** |
| CPython's `threading` | 213 | 15.8 s | **5.6 s** |

What is left is real work. gocron's tests, for example, have loops that keep checking the clock, and a CPU that is busy can't be skipped.

`unwait --explain` shows who was waiting:

```
unwait: 75ms instead of 38.7s, skipped 38.6s of waiting

  skipped   times  waiting in          program
    37.2s      84  event loop or poll  cron.test
     1.0s      54  lock or condition   cron.test
    420ms      48  sleep               cron.test
```

## Why not mock the clock?

Mock it if you can. Fake timers in Jest or Go's `testing/synctest` are precise and work on every system. They need a clock that your code lets you replace, though, and they stop at the edge of the process. unwait works from the outside, so it also covers:

- a server and a client in different processes, or in different languages
- shell scripts, `timeout`, `wait-for-it` loops and retries inside tools you didn't write
- static binaries, and Go programs, which don't use libc to read the clock
- an old test suite with 400 calls to `sleep` that nobody is going to rewrite

## Can I trust the results?

Time only jumps when nothing else can happen:

- **Something is computing:** time runs at normal speed. A timeout never fires early because the work took a while.
- **Data is on its way between your processes:** it arrives first.
- **A server that unwait didn't start has to answer,** like an API or a database on your machine: unwait waits for the answer in real time.

Order is kept as well. If one thread sleeps for 2 seconds and another for 3, they wake up in that order, one second apart, as far as they can tell.

To check this, CPython's and Go's own tests for threads, signals, sockets, processes and timers run under unwait with the same results as without. The [exceptions](docs/measurements.md#differences) are listed. A program that passes only because two things happen to take different amounts of real time can behave differently, like on any other machine.

Programs that don't wait are hardly slowed down. In our measurements a Rust build took 2% longer, and starting a process took 0.3 ms more.

## Limits

- **Linux on x86-64 only.** It builds on features of the Linux kernel. ARM is next on the list. macOS and Windows are not possible this way. It works in Docker with default settings.
- **The dates of files stay real,** because that keeps programs that open many files fast. If a test compares the date of a file with the clock, use `--file-times`.
- **Programs outside keep real time.** If your tests skip an hour, a database that was already running has not. Start it with the command, `unwait sh -c 'postgres & npm test'`, or expect its `now()` to lag behind.
- **Debuggers and `strace` don't work inside,** because Linux allows one tracer per process. Programs that need `sudo` rights don't get them.
- **Some waits are not skipped:** loops that keep checking the clock, io_uring timeouts, and socket timeouts set with `SO_RCVTIMEO`. They take their normal time.
- **32-bit programs** run at normal speed, and so does everything else while they do.
- **Background processes end with the command.** Ones it leaves behind are stopped.

## Options

```
-x, --explain          Show which programs were waiting, and for how long
-q, --quiet            Print nothing of its own
    --file-times       Move the dates of files too (slower if it opens many)
    --limit <time>     Run at normal speed after skipping this much, like 1h
    --patience <time>  How long to wait in real time for a server that was not
                       started by the command to answer (default 60s)
```

The exit code is that of your command. Programs can tell that they run under unwait by the environment variable `UNWAIT`.

## How it works

unwait traces the command with `ptrace`, like a debugger. A seccomp filter makes the kernel stop a program only for the roughly 30 system calls that wait or read a timer, so everything else runs at full speed.

1. When a thread starts a wait with a timeout, unwait writes down when it ends.
2. When all threads of all processes are asleep, it checks that none was switched in between two looks, and that no answer from outside is due.
3. It adds the time until the first deadline to an offset, interrupts that one wait, and makes it return what it returns after a timeout.

Programs don't ask the kernel for the time. They call a function in the vDSO, a small library the kernel puts into every process. That is why tools based on `LD_PRELOAD` miss static binaries and Go. Right after a program is loaded, unwait points the symbols of that library at 275 bytes of its own, which call the original function and add the offset. Reading the clock takes about 2 ns longer.

More in [docs/how-it-works.md](docs/how-it-works.md).

## Related tools

- [fluxcapacitor](https://github.com/majek/fluxcapacitor) had this idea in 2012 and is the reason unwait exists. It needs `LD_PRELOAD`, so static programs are out, and it doesn't handle `timerfd`, `setitimer` or `alarm`. Its last change was in 2019.
- [libfaketime](https://github.com/wolfcw/libfaketime) sets the clock to another date or speed. It doesn't know when a program is idle. It runs on macOS too.
- [datebomb](https://github.com/Maliplt/datebomb) and [epochd](https://github.com/bkaznowski/epochd) find tests that will fail on a future date.

## Contributing

Is a command not faster, or does it behave differently? [Open an issue](https://github.com/shubhonism/unwait/issues/new/choose) with the output of `--explain`. That is the most useful thing you can do. To change code, see [CONTRIBUTING.md](CONTRIBUTING.md).

[MIT](LICENSE)
