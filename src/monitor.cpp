// Build the posture-only entry point from the shared, regression-tested
// scanner/watcher implementation. Link-time section collection removes the
// firewall broker's unreachable implementation from this executable; the
// service also has no network-administration, BPF, or rules-store access.
#define SENTINEL_MONITOR_BUILD 1
#include "daemon.cpp"
