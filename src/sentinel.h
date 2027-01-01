// sentinel.h — internal contract between the unified GUI's page modules and the
// application shell (main.cpp).
//
// Sentinel is one window with a top-level GtkStack of three modules, each built by
// its own translation unit:
//   * vitals.cpp   — live system vitals (ported from Pulse), unprivileged
//   * firewall.cpp — per-process outbound firewall (ported from Warden)
//   * posture.cpp  — live security posture (ported from Envision)
//
// The firewall and posture pages both talk to sentinel-daemon over one shared
// Unix-socket connection owned by firewall.cpp; posture frames received there are
// handed to posture.cpp through posture_on_line().
//
// Author: Jean-Francois Lachance-Caumartin
#pragma once
#include <gtk/gtk.h>
#include <string>

// The shell puts all resource views on the same stack as Firewall and Posture.
// A single firewall state backs the session summary and the full event list.
void vitals_build(GtkStack *stack, GtkWindow *parent);
GtkWidget *firewall_build(GtkWindow *parent, GtkWidget *status);
GtkWidget *firewall_summary();
GtkWidget *posture_build(GtkWindow *parent);

// Start socket I/O only after both views and the status indicator exist.
void firewall_start();

// firewall.cpp owns the daemon socket. It forwards any line beginning with a
// posture opcode (PBEGIN/PFINDING/PEND/PALERT) to this handler in posture.cpp.
void posture_on_line(const std::string &line);
void posture_set_connected(bool connected);

// posture.cpp asks firewall.cpp to send a control line to the daemon (e.g.
// "SCANNOW") over the shared socket. Returns false if not connected.
bool daemon_send(const char *line);
