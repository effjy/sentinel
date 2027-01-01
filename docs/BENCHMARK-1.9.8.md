# Sentinel 1.9.8 provenance-telemetry benchmark record

## Fixed budgets

The fixed release budgets are defined in `PROVENANCE-1.9.8.md` and the private
roadmap. They may be tightened with evidence but not loosened after a failure.

## Starting evidence — 2026-08-31

- Verified source artifact: `sentinel-1.9.7.tar.gz`, SHA-256
  `35a16316b6daf41885db17bde353504ba8f109d9787fa786de7a540a13bf5964`.
- Host: Ubuntu 24.04.4 LTS, kernel `7.0.0-30-generic`, x86-64.
- Installed services: active; daemon PID 81256, `NRestarts=0`.
- Fail-closed `inet sentinel` table present; BPF policy mirror `ready`.
- A rule-store commit during the baseline advanced requested/kernel generation
  to 36 while the startup nft marker remained 35. This is the documented live-
  edit state: the exact issued-mark nftables set remained active and the daemon
  did not restart. No service or firewall mutation was performed for capture.

Historical 1.9.7 context: 597.420 saved TCP flows/s, 1,544.74 saved UDP flows/s,
interactive p50/p95/p99 1,869.30/2,726.55/4,474.53 microseconds, 9,372 KiB
steady/peak RSS, and 21.5724 seconds for 128-flow restart/migration.

## Matched firewall control and candidate — 2026-08-31

The namespace-isolated firewall runner deliberately sets
`SENTINEL_DISABLE_BPF=1`; these pairs therefore measure enforcement-path
equivalence and host noise, not active provenance overhead. Both complete
integration matrices passed with zero verdict, prompt, rule, mark, revocation,
or nftables trace difference.

| Measurement | Pair 1 change | Pair 2 change | Pair 3 change | Budget |
|---|---:|---:|---:|---:|
| Saved TCP flows/s | +0.136% | -0.291% | +7.322% | no worse than -10% |
| Saved UDP flows/s | -2.051% | +2.331% | +2.369% | no worse than -10% |
| UDP churn flows/s | -3.670% | +2.373% | +1.479% | contextual |
| Interactive p50 | +1.985% | +1.082% | -0.744% | at most +15% |
| Interactive p95 | **+21.417%** | -3.565% | -15.142% | at most +15% |
| Interactive p99 | -2.397% | -10.374% | +1.911% | at most +20% |
| Restart/migration 128 | +1.023% | +0.655% | -0.277% | provenance addition at most 1 s |
| Daemon CPU ticks | +2.609% | -0.855% | -1.681% | at most +15% |
| Daemon RSS | +48 KiB | -32 KiB | -4 KiB | at most +16 MiB steady |

Pair 1's interactive p95 exceeded the fixed gate. Pair 2 was retained as an
immediately adjacent repeat because pair 1 p99 improved while p95 regressed,
which indicated distribution noise; pair 2 passed every threshold. The first
failure is not discarded or waived. At the owner's request, pair 3 was one
final retained adjacent run on 2026-09-01. It passed every threshold and its
p95 improved 15.142%. Two subsequent pairs therefore failed to reproduce pair
1's isolated p95 spike while all functional traces remained equivalent.

Pair 1 control/candidate collection began at 23:24:08/23:28:53 UTC. Pair 2
began at 23:35:50/23:37:58 UTC. Host metadata matched the starting evidence;
the compiler was GCC 13.3.0 and nftables 1.0.9.

Pair 3 began at 05:30:53/05:33:13 UTC on 2026-09-01. The host was intentionally
not idle: load average was 0.72/0.98/0.94; Firefox, Discord, the desktop,
`sentinel-monitor` (about 2.7% CPU), and the installed `sentinel-daemon` (about
2.5% CPU) remained active. Neither service was stopped or changed. This context
supports treating tail-latency results as busy-host operational evidence rather
than clean-lab microbenchmarks.

## Active provenance transport

The validated privileged wrapper used a disposable child cgroup and private
bpffs, while the raw tracepoint programs filtered events to the exact test
TGID. It did not start the production daemon or touch nftables.

- Required mapping, W+X, ptrace, and executable-page `process_vm_writev`
  fixtures all passed.
- Two 300-transition below-capacity samples reported p95/p99 of 472/491 µs
  and 679/708 µs, respectively, against 50/250 ms budgets.
- Below-capacity loss was zero.
- Each deliberate 20,000-transition overflow reported 8,085 cumulative kernel
  drops; the model copied exactly 8,085 and marked the affected task uncertain.
- File-backed, anonymous, memfd, and deleted mapping resolution fixtures passed
  without placing paths in the event or audit schema.

The configured state bounds are 32,768 tasks, 64 mappings per task, and a
196,608 global mapping ceiling. At 56 bytes per mapping observation, the global
payload ceiling is 10.5 MiB before container overhead; this ceiling prevents
simultaneous per-task maxima from violating the release memory budget. A final
active-daemon RSS/CPU and restart-reconciliation measurement remains required
before release activation.
