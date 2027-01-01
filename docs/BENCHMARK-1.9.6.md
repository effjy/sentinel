# Sentinel 1.9.6 benchmark baseline

This records the isolated correctness-and-benchmark run completed on 2026-08-22
(America/New_York). Optional fs-verity enforcement remained available but the
compatibility SHA-256 path was used. Values are one-host, single-run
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
GTK4:                    4.14.5
OpenSSL:                3.0.13
libnetfilter_queue:     1.0.5
libmnl:                 1.0.5
unprivileged BPF:       disabled (kernel.unprivileged_bpf_disabled=2)
Yama ptrace scope:      2
Sentinel:               1.9.6
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200         1365973770 ns     6829.87 us    146.416 flows/s
Saved-rule UDP flows             500          765530987 ns     1531.06 us    653.141 flows/s
UDP destination churn, 32 ports  320          369538045 ns     1154.81 us    865.946 flows/s
Interactive allow-once TCP        20           85956996 ns     4297.85 us    232.674 flows/s
Restart/migration scenario       128        21211191765 ns       n/a          n/a
Prompt/backpressure scenario     128        10065627380 ns       n/a          n/a
```

Daemon resource readings around the saved, churn, and interactive phases:

```text
CPU ticks delta:         230
Clock ticks per second:  100
RSS before:              9592 KiB
RSS after:               9592 KiB
Peak RSS:                9592 KiB
```

Compared with the single 1.9.5 observation on the same host, UDP, churn,
interactive, restart, prompt, and memory measurements remained in the same
general range or improved. The saved-rule TCP observation was slower. Neither
run contains percentile distributions or repeated samples, so this difference
is not statistically conclusive and is not a release guarantee.

The same run passed the complete isolated firewall integration suite, including
monotonic rollback, generation reconciliation, and denial of an injected
historical conntrack mark. No staged install, live daemon reload, or host
firewall operation was part of the run.
