# Sentinel 1.9.7 predeclared performance and reliability budgets

## Status

These budgets were fixed for the immutable-map implementation before release
verification. The final matched run completed on 2026-08-29 UTC (2026-08-29
EDT) on the same host, with a 1.9.6 control immediately followed by the 1.9.7
candidate. Both ran in private mount, PID, and network namespaces and completed
the full correctness suite. These remain one-host observations rather than
universal hardware thresholds.

## Zero-tolerance security and reliability gates

- partial or mixed kernel policy generations observed: **0**;
- historical or delayed generation made active: **0**;
- fail-open verdicts, cross-generation mark authorization, or silent map
  downgrade: **0**;
- lost publication/reconciliation failure reports: **0**;
- application-visible failures attributable to the diagnostic mirror: **0**.

These gates cannot be waived by a performance result. nftables/NFQUEUE must
remain authoritative throughout 1.9.7 testing.

## Baseline-relative budgets

- saved TCP and UDP throughput regression: no more than **10%** versus a fresh
  1.9.6 control run on the same otherwise-idle host;
- interactive decision p50/p95 latency regression: no more than **15%**;
- interactive decision p99 latency regression: no more than **20%**;
- steady daemon RSS increase: no more than **16 MiB**;
- kernel memory for the current and retained previous maps: no more than
  **1 MiB + 256 bytes per registered mark per retained generation**;
- immutable-map publication p95: at most **250 ms** and p99: at most **500 ms**
  at the reference host's real registered-mark count;
- startup reconciliation: at most **1 second** beyond the matched 1.9.6
  startup on the same host;
- bounded garbage collection: at most **32 unpins per reconciliation pass**,
  with remaining work explicitly reported rather than hidden.

## Required measurement record

The release run must record the 1.9.6 control and 1.9.7 candidate back-to-back,
the active mark count, publication and reconciliation distributions, current
and peak RSS, kernel map memory when the host exposes it, event/failure counts,
and the existing isolated firewall benchmark fields. A budget change requires
new evidence and review; it cannot be made retrospectively to turn a failing
run into a pass.

## Final matched firewall result

The common instrumented peer recorded 100 interactive samples. A temporary
copy of the verified 1.9.6 integration runner changed only that sample count
from 20 to 100; the 1.9.6 source tree was not modified. The final pair began
after the owner stopped a separate monitoring workload. Earlier exploratory
runs made while that workload was active varied sharply and are deliberately
not used as release evidence.

| Measurement | 1.9.6 control | 1.9.7 candidate | Candidate change |
|---|---:|---:|---:|
| saved TCP flows/s | 526.771 | 597.420 | +13.412% |
| saved UDP flows/s | 1,344.09 | 1,544.74 | +14.928% |
| UDP destination-churn flows/s | 1,090.61 | 1,237.74 | +13.491% |
| interactive p50 | 2,326.82 us | 1,869.30 us | -19.663% |
| interactive p95 | 4,408.86 us | 2,726.55 us | -38.157% |
| interactive p99 | 12,319.9 us | 4,474.53 us | -63.680% |
| restart/migration 128 | 21.2853 s | 21.5724 s | +287.127 ms |
| prompt backpressure 128 | 10.0782 s | 10.0747 s | -0.035% |
| daemon steady/peak RSS | 9,276 KiB | 9,372 KiB | +96 KiB |
| daemon CPU ticks during benchmark | 122 | 102 | -20 ticks |

Saved throughput, interactive percentiles, RSS, and startup/reconciliation
allowance all pass their predeclared budgets. The 1.9.7 run completed every
migration, flow, prompt, timeout, revocation, crash/restart, rollback,
historical-mark, audit reconstruction, and registry-loss assertion.

## Immutable-map publication result

The private-bpffs runtime harness used the installed 1.9.6 registry's real
count of 22 active marks and collected 100 complete publications followed by
100 fresh-manager restart reconciliations:

- publication p95: **272.545 us**; p99: **286.436 us**;
- restart reconciliation p95: **100.967 us**; p99: **142.502 us**;
- current plus retained-previous map memlock: **9,808 bytes**;
- two-generation memory budget at 22 marks: **2,108,416 bytes**;
- partial/mixed generations, historical activation, fail-open verdicts,
  silent downgrade, lost failure reports, and mirror-attributed application
  failures: **0**.

The first memory measurement exposed a 67,117,648-byte failure caused by sizing
every hash at the parser's one-million-mark ceiling. The implementation was
corrected to make each immutable map exactly `active marks + metadata`; the
figures above are from the rebuilt final source and pass the original budget.
Garbage collection remains capped at 32 unpins per reconciliation pass.
