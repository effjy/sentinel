// tray.h — minimal StatusNotifierItem (system tray) support for Sentinel.
//
// GTK4 removed GtkStatusIcon, so Sentinel speaks the freedesktop/KDE
// StatusNotifierItem D-Bus protocol directly through GDBus (part of GLib —
// no extra dependency). Supported by KDE, MATE/XFCE/GNOME (with the usual
// tray applet/extension), and any tray that implements the spec.
//
// Author: Jean-Francois Lachance-Caumartin
#pragma once
#include <gio/gio.h>

typedef void (*TrayCb)(void *user);

typedef void (*TrayStateCb)(bool active, void *user);

// Watch the desktop panel and register the icon when it becomes available.
// The state callback reports actual registration, including panel restarts.
bool tray_init(GApplication *app, const char *icon_name,
               TrayCb on_show, TrayCb on_quit, TrayStateCb on_state, void *user);
