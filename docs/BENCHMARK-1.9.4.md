# Sentinel 1.9.4 benchmark baseline

This records the isolated correctness-and-benchmark run completed on 2026-08-22.
Descriptor-bound observational fs-verity measurement was active. Values are
one-host, single-run observations, not service guarantees or universal
regression limits.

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
Sentinel:               1.9.4
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200          384248132 ns     1921.24 us    520.497 flows/s
Saved-rule UDP flows             500          441773051 ns      883.546 us  1131.8 flows/s
UDP destination churn, 32 ports  320          281092136 ns      878.413 us  1138.42 flows/s
Interactive allow-once TCP        20           79934435 ns     3996.72 us    250.205 flows/s
Restart/migration scenario       128        21728987616 ns       n/a          n/a
Prompt/backpressure scenario     128        10075057457 ns       n/a          n/a
```

Daemon resource readings around the saved, churn and interactive phases:

```text
CPU ticks delta:         106
Clock ticks per second:  100
RSS before:              9496 KiB
RSS after:               9496 KiB
Peak RSS:                9496 KiB
```

The host and kernel match the 1.9.3 baseline, but both files contain only one
run and no percentile distributions. The measured values show no clear broad
regression and must not be treated as a statistically conclusive comparison.

The run also passed the complete isolated firewall integration suite and its
new checks that fs-verity status/filesystem telemetry reaches the private audit
record without changing verdict behavior.

A separate private-mount runtime regression passed on a disposable ext4 image
formatted with the `verity` feature. It measured a real SHA-256 fs-verity
digest, retained that identity across rename, and classified a same-content
plain copy as protection loss. `mkfs.btrfs` was not installed on this host, so
Btrfs behavior was not measured and must not be inferred from the ext4 result.
