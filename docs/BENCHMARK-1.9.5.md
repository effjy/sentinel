# Sentinel 1.9.5 benchmark baseline

This records the isolated correctness-and-benchmark run completed on 2026-08-22.
Optional fs-verity rule enforcement was compiled in; the existing compatibility
SHA-256 path remained the benchmark fixture. Values are one-host, single-run
observations, not service guarantees or universal regression limits.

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
Sentinel:               1.9.5
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200          698002822 ns     3490.01 us    286.532 flows/s
Saved-rule UDP flows             500          789338702 ns     1578.68 us    633.442 flows/s
UDP destination churn, 32 ports  320          560375372 ns     1751.17 us    571.046 flows/s
Interactive allow-once TCP        20          104399450 ns     5219.97 us    191.572 flows/s
Restart/migration scenario       128        21123485719 ns       n/a          n/a
Prompt/backpressure scenario     128        10109432630 ns       n/a          n/a
```

Daemon resource readings around the saved, churn and interactive phases:

```text
CPU ticks delta:         199
Clock ticks per second:  100
RSS before:              9476 KiB
RSS after:               9476 KiB
Peak RSS:                9476 KiB
```

This single run was slower than the single 1.9.4 observation for the short
saved-flow and prompt scenarios, while restart migration and memory remained
similar. Neither baseline contains percentile distributions or repeated runs,
so the difference is not statistically conclusive and must not be treated as a
release guarantee.

The same run passed the complete isolated firewall integration suite. Separate
private-mount ext4 testing proved that a strict rule accepts its measured
fs-verity image across rename and rejects protection loss, same-content copies,
and inode replacement. No staged install, live daemon reload, or host-firewall
operation was part of either run.
