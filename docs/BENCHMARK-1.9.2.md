# Sentinel 1.9.2 benchmark baseline

This records the isolated correctness-and-benchmark run completed on 2026-08-20.
The diagnostic bookkeeping added in 1.9.2 was active. Values are one-host,
single-run observations, not service guarantees or universal regression limits.

## Environment

```text
Operating system:       Ubuntu 24.04.4 LTS
Kernel:                 Linux 7.0.0-29-generic x86_64
CPU:                    Intel Core i5-8365U @ 1.60 GHz
Logical CPUs:           8 (2 threads per core)
Memory:                 16181132 KiB
Compiler:               g++ 13.3.0
nftables:               1.0.9
GTK4:                   4.14.5
OpenSSL:                3.0.13
libnetfilter_queue:     1.0.5
libmnl:                 1.0.5
unprivileged BPF:       disabled (kernel.unprivileged_bpf_disabled=2)
Yama ptrace scope:      2
Sentinel:               1.9.2
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200          452927717 ns     2264.64 us    441.572 flows/s
Saved-rule UDP flows             500          468202450 ns      936.405 us  1067.91 flows/s
UDP destination churn, 32 ports  320          435663932 ns     1361.45 us    734.511 flows/s
Interactive allow-once TCP        20           89090676 ns     4454.53 us    224.49 flows/s
Restart/migration scenario       128        21171882974 ns       n/a          n/a
Prompt/backpressure scenario     128        10111174522 ns       n/a          n/a
```

Daemon resource readings around the saved, churn and interactive phases:

```text
CPU ticks delta:         128
Clock ticks per second:  100
RSS before:              9288 KiB
RSS after:               9288 KiB
Peak RSS:                9288 KiB
```

The kernel changed from 7.0.0-28 in the 1.9.1 baseline to 7.0.0-29 in this run,
and neither run contains repeated trials or percentile distributions. Differences
between the two files therefore must not be attributed solely to 1.9.2.

The run also passed the complete isolated firewall integration suite, including
startup phase notification, passive-FTP RELATED enforcement, fail-closed crash
handoff, persistent audit reconstruction, and private structured diagnostic
persistence/retrieval after injected mark-registry loss.
