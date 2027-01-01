# Sentinel 1.9.1 benchmark baseline

This file records the first reproducible Sentinel firewall benchmark run. The
benchmark completed successfully on 2026-08-17 EDT (2026-08-18 01:13 UTC) using
the isolated mount, PID, and network namespace harness.

These values describe one host under one run. They are not enforcement
thresholds, service-level guarantees, or substitutes for correctness tests.
Compare releases only on an otherwise idle host with equivalent configuration.

## Environment

```text
Operating system:       Ubuntu 24.04.4 LTS
Kernel:                 Linux 7.0.0-28-generic x86_64
CPU:                    Intel Core i5-8365U @ 1.60 GHz
Logical CPUs:           8 (2 threads per core)
Memory:                 16181148 KiB
Compiler:               g++ 13.3.0
nftables:               1.0.9
GTK4:                   4.14.5
OpenSSL:                3.0.13
libnetfilter_queue:     1.0.5
libmnl:                 1.0.5
unprivileged BPF:       disabled (kernel.unprivileged_bpf_disabled=2)
Yama ptrace scope:      2
Sentinel:               1.9.1
```

## Results

```text
Scenario                         Iterations   Elapsed          Average       Rate
Saved-rule TCP flows             200          513282017 ns     2566.41 us    389.649 flows/s
Saved-rule UDP flows             500          450484510 ns      900.969 us  1109.92 flows/s
UDP destination churn, 32 ports  320          372371946 ns     1163.66 us    859.356 flows/s
Interactive allow-once TCP        20           82277719 ns     4113.89 us    243.079 flows/s
Restart/migration scenario       128        21415386079 ns       n/a          n/a
Prompt/backpressure scenario     128        10124361906 ns       n/a          n/a
```

The restart/migration measurement includes creation of 128 preactive saved-rule
connections, daemon activation, a forced handoff, dormant-flow revalidation,
controller attachment, and completion of the bounded migration. The
prompt/backpressure measurement includes launching 128 simultaneous flows,
holding their prompts, disconnecting the controller, and waiting for every flow
to resolve denied. These are end-to-end scenario durations, not per-flow
latencies.

Daemon resource readings around the saved, churn, and interactive phases:

```text
CPU ticks delta:         127
Clock ticks per second:  100
RSS before:              9032 KiB
RSS after:               9032 KiB
Peak RSS:                9032 KiB
```

The benchmark run also completed the full isolated firewall integration suite,
including the 1.9.1 passive-FTP helper expectation test. That test proved a
kernel-classified RELATED TCP flow was denied without a controller and that a
fresh RELATED flow succeeded only after a normal prompt and issued mark.

## Reproducing the run

Build as an unprivileged user, then invoke only the isolated runner through
`sudo`:

```sh
make firewall-benchmark-build
sudo -- tests/run-firewall-benchmark \
  "$(pwd)/sentinel-daemon" \
  "$(pwd)/.build/tests/sentinel-integration-peer" | tee benchmark-1.9.1.txt
```

The runner emits its complete environment record before executing the
correctness suite and benchmark. Do not run the privileged harness over a
remote-only session; fail-closed networking tests should always have a trusted
local recovery path.
