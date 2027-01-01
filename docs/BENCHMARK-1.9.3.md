# Sentinel 1.9.3 benchmark baseline

This records the isolated correctness-and-benchmark run completed on 2026-08-21.
The pre-NFQUEUE UDP service attribution added in 1.9.3 was active. Values are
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
Sentinel:               1.9.3
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200          387386102 ns     1936.93 us    516.281 flows/s
Saved-rule UDP flows             500          405966619 ns      811.933 us  1231.63 flows/s
UDP destination churn, 32 ports  320          436782322 ns     1364.94 us    732.63 flows/s
Interactive allow-once TCP        20           92016578 ns     4600.83 us    217.352 flows/s
Restart/migration scenario       128        21303177018 ns       n/a          n/a
Prompt/backpressure scenario     128        10079995775 ns       n/a          n/a
```

Daemon resource readings around the saved, churn and interactive phases:

```text
CPU ticks delta:         118
Clock ticks per second:  100
RSS before:              9456 KiB
RSS after:               9456 KiB
Peak RSS:                9456 KiB
```

The host and kernel match the 1.9.2 baseline, but both files contain only a
single run and no percentile distributions. Small differences therefore must
not be treated as conclusive performance changes.

The run also passed the complete isolated firewall integration suite, including
the 128-flow restart migration, prompt backpressure, passive-FTP RELATED
enforcement, fail-closed crash handoff, persistent audit reconstruction, and
private structured diagnostics after injected mark-registry loss.
