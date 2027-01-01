# Contributing

Reports about commands that behave differently under unwait are welcome, and so are fixes. For a new feature, please open an issue first.

## Run the tests

You need Rust and a 64-bit x86 Linux machine or container. Root is not needed.

```sh
cargo test --release
cargo fmt --check
cargo clippy --release --all-targets -- -D warnings
```

Changes to `src/tracer.rs` can add races that show up in one run out of fifty. Repeat the tests before you send them:

```sh
for i in $(seq 50); do cargo test --release --test cli || break; done
```

## Where things are

| File | What it does |
|---|---|
| `src/main.rs` | Options, starting the command, the summary |
| `src/tracer.rs` | The main loop: stops, deadlines, jumps |
| `src/waits.rs` | What each waiting system call means, and what it returns after a timeout |
| `src/filter.rs` | The seccomp filter that picks system calls |
| `src/vdso.rs` | The clock functions that programs call |
| `src/outside.rs` | Whether an answer from another program is due |
| `src/sys.rs` | Wrappers for kernel interfaces |
| `tests/cli.rs` | Small programs that wait in every way we know |

[docs/how-it-works.md](docs/how-it-works.md) explains the parts that are not obvious.

## Add a system call

1. Pick it in `filter::program`, only for arguments that wait for a time.
2. Read its timeout in `waits::timeout`, and say what it returns in `waits::timed_out`.
3. Add a probe to `tests/cli.rs` that checks the result and the time that seems to have passed.

Bug fixes need a test that fails without the fix.
