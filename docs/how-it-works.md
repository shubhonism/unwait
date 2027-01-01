# How it works

This is for people who want to change unwait, or wonder whether it can be right.

## When is a program idle?

All threads must be asleep at the same moment. Looking at them one by one can't show that: thread A may wake B after we looked at B, and be asleep itself when we get to A. So unwait looks twice and compares the number of context switches of every thread. If none was switched in, each slept from its first look to its second, and all of them slept at the moment between the two rounds.

A thread in uninterruptible sleep, like one that reads from a disk, counts as busy.

## When is an answer due?

If a thread waits for a socket, the kernel's socket tables (`sock_diag`, which `ss` uses too) tell what is on the other end:

- A process of the same command: nothing can arrive while all of them sleep, unless bytes are still on the way. The size of the send queue shows that.
- Anything else over TCP: an answer is due if the program sent something after it last received something, or received something in the last 250 ms. After `--patience` without any traffic, unwait stops waiting.
- Anything else over UDP or a Unix socket: there are no statistics, so the first 10 seconds count as busy.

Without this, a 30 second timeout on a request that takes 200 ms would always fire.

## How does a wait end early?

`PTRACE_INTERRUPT` makes the system call return to the tracer with an internal code like `ERESTARTSYS`, which programs never see. unwait replaces it with the result of a timeout: 0 for `poll`, `ETIMEDOUT` for a futex, and for `select` also cleared sets. If the call returned for its own reason a moment before, the code is different, and the result stays.

The order of stops matters. A thread can be on its way into another call of the same kind when the interrupt hits, so the arguments are compared too. Ending a wait for a lock that has no timeout would let two threads in. There is a test for that.

Any other stop cancels a requested interrupt, so unwait has to ask again.

## Absolute times

`pthread_cond_timedwait` passes a time of day to the kernel, computed from the moved clock. To the kernel that time may be hours away. unwait passes a corrected copy and puts the original pointer back when the call returns, because compilers expect registers to keep their values.

## Timers

`alarm` and `setitimer` are answered by unwait, which sends the signal itself. Timers from `timer_create` and `timerfd_create` stay with the kernel, since programs expect details in the signal or a readable descriptor. To make one expire, unwait borrows a sleeping thread of the process, runs one system call in it, and lets it continue with what it was doing.

## The clock

After each `exec`, before the first instruction of the program runs, unwait maps 33 pages into it. The first holds the offset and the replacements for `clock_gettime`, `gettimeofday` and `time`. The rest are small buffers for corrected arguments. Then it changes the addresses in the symbol table of the vDSO. The C library and the Go runtime look the functions up there.

A program that makes the system call directly is caught by the filter. The vDSO does that as well for some clocks, and those calls are told apart by their address.

CPU time clocks are never moved.

## File dates

The kernel stamps files with real time. With `--file-times`, unwait keeps a list of its jumps and translates the results of `stat` to what the clock showed when the file was written. Dates in the future were set by the program and stay as they are.
