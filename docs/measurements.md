# Measurements

Measured with unwait 0.1.0 on a 4-core Intel Xeon at 2.3 GHz with Linux 6.18, Go 1.27.5 and Python 3.13.18. Times are milliseconds of real time for the whole command.

## Test suites

Each suite ran three times normally and three times with `unwait`, in turns, with at most one other suite next to it. "Same results" means that the list of tests with their outcomes was identical in all six runs, and so was the exit code.

| Suite | Version | Tests | Normal | With unwait | Same results |
|---|---|--:|--:|--:|---|
| [robfig/cron](https://github.com/robfig/cron) | `bc59245` | 75 | 38,907 | 74 | yes |
| CPython `test_poll` | 3.13.18 | 7 | 11,175 | 73 | yes |
| CPython `test_selectors` | 3.13.18 | 121 | 14,373 | 400 | yes |
| [hashicorp/go-retryablehttp](https://github.com/hashicorp/go-retryablehttp) | `7e8e6f4` | 75 | 22,591 | 1,508 | yes |
| CPython `test_signal` | 3.13.18 | 57 | 24,273 | 2,498 | yes |
| CPython `test_queue` | 3.13.18 | 164 | 7,548 | 1,013 | yes |
| [go-co-op/gocron](https://github.com/go-co-op/gocron) | `e214278` | 689 | 65,520 | 11,379 | yes |
| CPython `test_subprocess` | 3.13.18 | 354 | 14,897 | 5,146 | yes |
| CPython `test_threading` | 3.13.18 | 213 | 15,820 | 5,559 | yes |

The Go tests were compiled first, so the time of the compiler is not in here:

```sh
go test -c -o suite.test .
./suite.test -test.v
unwait ./suite.test -test.v
```

The Python tests ran from a checkout of CPython's `Lib` folder:

```sh
PYTHONPATH=Lib python3 -m unittest -v test.test_queue
PYTHONPATH=Lib unwait python3 -m unittest -v test.test_queue
```

These suites were picked because they wait a lot. A suite that only computes gains nothing.

## Differences

What we found when we looked for tests that don't give the same result:

- CPython's `test_logging` fails in 2 tests, because it compares the dates of files with the clock. With `--file-times` it passes.
- The tests of [jellydator/ttlcache](https://github.com/jellydator/ttlcache) failed in one of three runs normally, and in one of three with unwait. We didn't look for the cause, and left the suite out of the table.
- Go's `net` package has a test that starts `strace`. Linux allows one tracer per process, so the test skips itself under unwait.
- CPython's `test_socket` and `test_concurrent_futures` had failures on this machine. They were the same with and without unwait.

## Overhead

| | Normal | With unwait |
|---|--:|--:|
| Release build of unwait itself with cargo | 6,010 | 6,116 |
| Shell script that starts `/bin/true` 2,000 times | 1,735 | 2,316 |

So a build took 2% longer, and starting a process about 0.3 ms. Reading the clock took 65.0 ns instead of 63.5 ns.
