# Sentinel 2.0.1 desktop activity test

The visible Activity tab handled 10,000 simulated decisions in **0.494 seconds**
in the median of five runs. Each run counted 7,500 allows and 2,500 denies.
The newest 1,000 entries remained searchable and 250 matched the blocked
program filter.

| Run | Elapsed (s) | Process CPU (s) | CPU (% of one core) | Resident memory before / after (MiB) | Longest read callback (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.483 | 0.147 | 30.5 | 120.6 / 125.1 | 0.5 |
| 2 | 0.425 | 0.087 | 20.6 | 119.5 / 123.5 | 0.2 |
| 3 | 0.494 | 0.148 | 29.9 | 119.9 / 123.7 | 0.6 |
| 4 | 0.523 | 0.179 | 34.2 | 120.1 / 126.4 | 0.5 |
| 5 | 0.606 | 0.232 | 38.4 | 119.7 / 123.6 | 0.7 |

Median CPU time was 0.148 seconds. Median resident memory growth was about
4 MiB. These are process measurements for a short burst. Long-running memory
use, network throughput and packet verdict latency require separate tests.

## Method

Run `make test-ui` as a regular user with Xvfb, xauth and the normal GTK build
dependencies. The activity test runs the production GTK table and socket
reader in a 1000 × 600 test window on a private 1366 × 768 X11 display.
These measurements used GTK 4.14.5 and the Cairo renderer. Each run starts
a fresh test process and uses a local socket pair. It never connects to the
system firewall.

The timer starts after the window opens and a simulated daemon sends its
greeting and rules. The test feeds 200 groups of 50 decisions, lets GTK
process events for at least 1 ms per group and includes 120 ms for the last
display updates. The read callback measurement covers socket input and
dispatch. Painting runs separately on the GTK main loop. CPU time includes
the generator and GTK work in the test process. The two memory samples
come from `/proc/self/statm`.

After timing, the test checks scrolling to the oldest entry, resizing,
filtering, clipboard contents and keeping a visible entry in place during a
new insertion. The adjacent desktop test exercises disconnects, stale actions,
scanner feedback and the consistency of text and PDF report inputs.
