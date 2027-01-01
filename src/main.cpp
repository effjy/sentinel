// sentinel — unified, real-time machine guardian (GTK4 / C++).
//
// One window that reunites three of the author's tools behind a single
// sidebar:
//
//   Vitals    (Pulse)    — live CPU / temperature / memory / disk / network
//   Firewall  (Warden)   — per-process outbound-connection approvals + log
//   Posture   (Envision) — continuous security-posture scan with live change
//                          alerts, served by sentinel-daemon
//
// This file is just the shell: it owns the GtkApplication, the window, the
// app-wide theme, the system tray, and the About dialog. The pages
// build themselves and run their own timers / socket I/O (see sentinel.h).
//
// Author: Jean-Francois Lachance-Caumartin

#include <gtk/gtk.h>
#include <algorithm>
#include <string>
#include <sys/prctl.h>
#ifdef GDK_WINDOWING_X11
#include <gdk/x11/gdkx.h>
#endif

#include "sentinel.h"
#include "sentinel_proto.h"
#include "tray.h"
#include "ui_theme.h"

struct Shell {
    GtkApplication *app   = nullptr;
    GtkWidget      *window = nullptr;
    bool            tray_active = false;
    bool            start_in_tray = false;
    guint           tray_timeout = 0;
    GtkWidget      *stack = nullptr;
    GtkWidget      *title = nullptr;
    GtkWidget      *status = nullptr;
};

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------
struct Page {
    const char *key, *name, *title, *icon;
};

static constexpr Page pages[] = {
    {"overview", "Overview", "System overview", "overview"},
    {"firewall", "Firewall", "Outbound firewall", "shield"},
    {"posture", "Posture", "Security posture", "posture"},
    {"cpu", "Processor", "Processor", "cpu"},
    {"memory", "Memory", "Memory", "memory"},
    {"disk", "Storage", "Storage", "disk"},
    {"network", "Network", "Network", "network"}
};

static void sync_page(GtkStack *stack, GParamSpec *, gpointer data) {
    auto *s = static_cast<Shell *>(data);
    const char *key = gtk_stack_get_visible_child_name(stack);
    for (const auto &page : pages) {
        if (g_strcmp0(key, page.key) != 0) continue;
        gtk_label_set_text(GTK_LABEL(s->title), page.title);
        auto *btn = GTK_TOGGLE_BUTTON(g_object_get_data(G_OBJECT(stack), key));
        gtk_toggle_button_set_active(btn, TRUE);
        break;
    }
}

// Fine contour lines in the unused part of the rail. They scale with the
// available height, disappearing entirely at compact window sizes.
static void draw_contours(GtkDrawingArea *, cairo_t *cr, int w, int h, gpointer) {
    if (h < 72) return;
    double depth = std::min(125., h * .85);
    cairo_set_line_width(cr, 1.);
    for (int i = 0; i < 16; ++i) {
        const double a = i / 15.;
        cairo_set_source_rgba(cr, .57, .51, 1., .16 - .11 * a);
        cairo_move_to(cr, 0, h - depth * (.35 + .21 * a));
        cairo_curve_to(cr, w*.41, h-depth*(1.45-.9*a),
                            w*.54, h-depth*(-.4+.35*a), w, h-depth*(.85-.65*a));
        cairo_stroke(cr);
    }
}

// About
// ---------------------------------------------------------------------------
static void on_about(GtkButton *, gpointer data) {
    Shell *s = (Shell *)data;
    const char *authors[] = { "Jean-Francois Lachance-Caumartin", nullptr };
    auto *logo = gdk_texture_new_from_resource("/org/jflc/sentinel/icons/sentinel.svg");
    gtk_show_about_dialog(GTK_WINDOW(s->window),
        "program-name", "Sentinel",
        "version", SENTINEL_VERSION,
        "logo", logo,
        "comments", "System monitoring, outbound connection approvals and live security checks.\n"
                    "Use Ctrl+1 through Ctrl+7 to switch views.",
        "copyright", "© 2026 Jean-Francois Lachance-Caumartin",
        "license-type", GTK_LICENSE_MIT_X11,
        "authors", authors,
        nullptr);
    g_object_unref(logo);
}

// ---------------------------------------------------------------------------
// System tray — close / minimize to tray, restore from it
// ---------------------------------------------------------------------------
static void raise_front(GtkWidget *window) {
    gtk_window_unminimize(GTK_WINDOW(window));
#ifdef GDK_WINDOWING_X11
    GdkSurface *surf = gtk_native_get_surface(GTK_NATIVE(window));
    if (surf && GDK_IS_X11_SURFACE(surf))
        gdk_x11_surface_set_user_time(surf, gdk_x11_get_server_time(surf));
#endif
    gtk_window_present(GTK_WINDOW(window));
}

static void on_map_raise(GtkWidget *window, gpointer) {
    g_signal_handlers_disconnect_by_func(window, (gpointer)on_map_raise, nullptr);
    raise_front(window);
}

static void present_front(Shell *s) {
    if (!s->window) return;
    if (gtk_widget_get_mapped(s->window)) { raise_front(s->window); return; }
    g_signal_handlers_disconnect_by_func(s->window, (gpointer)on_map_raise, nullptr);
    g_signal_connect(s->window, "map", G_CALLBACK(on_map_raise), nullptr);
    gtk_widget_set_visible(s->window, TRUE);
}

static void tray_show_cb(void *user) { present_front((Shell *)user); }
static void tray_quit_cb(void *user) { g_application_quit(G_APPLICATION(((Shell *)user)->app)); }

// Start the firewall client immediately. The desktop panel can appear later
// than login applications, or restart while the main window is hidden.
static void tray_state_cb(bool active, void *user) {
    auto *s = static_cast<Shell *>(user);
    s->tray_active = active;
    if (active && s->tray_timeout) {
        g_source_remove(s->tray_timeout);
        s->tray_timeout = 0;
    } else if (!active && !s->tray_timeout && !gtk_widget_get_visible(s->window)) {
        s->tray_timeout = g_timeout_add_seconds(12, [](gpointer data) -> gboolean {
            auto *s = static_cast<Shell *>(data);
            s->tray_timeout = 0;
            if (!s->tray_active && !gtk_widget_get_visible(s->window)) present_front(s);
            return G_SOURCE_REMOVE;
        }, s);
    }
}

static gboolean on_window_close(GtkWindow *win, gpointer data) {
    Shell *s = (Shell *)data;
    if (s->tray_active) { gtk_widget_set_visible(GTK_WIDGET(win), FALSE); return TRUE; }
    return FALSE;
}

static void on_surface_state(GdkToplevel *tl, GParamSpec *, gpointer data) {
    Shell *s = (Shell *)data;
    if (!s->tray_active || !s->window) return;
    if (gdk_toplevel_get_state(tl) & GDK_TOPLEVEL_STATE_MINIMIZED)
        gtk_widget_set_visible(s->window, FALSE);
}

static void on_window_realize(GtkWidget *w, gpointer data) {
    GdkSurface *surf = gtk_native_get_surface(GTK_NATIVE(w));
    if (surf && GDK_IS_TOPLEVEL(surf))
        g_signal_connect(surf, "notify::state", G_CALLBACK(on_surface_state), data);
}

// ---------------------------------------------------------------------------
// Window and navigation
// ---------------------------------------------------------------------------
static GtkWidget *sidebar(Shell *s) {
    using namespace ui;
    auto *rail = box(GTK_ORIENTATION_VERTICAL, 4, "rail");
    gtk_widget_set_hexpand(rail, FALSE);
    auto *nav = box(GTK_ORIENTATION_VERTICAL, 4, "rail-body");
    auto *keys = gtk_shortcut_controller_new();
    gtk_widget_add_controller(s->window, GTK_EVENT_CONTROLLER(keys));
    GtkToggleButton *first = nullptr;
    unsigned index = 0;
    for (const Page &page : pages) {
        if (index == 0 || index == 3)
            append(nav, style(label(index ? "RESOURCES" : "WORKSPACE", "eyebrow"), "rail-group"));
        auto *button = style(gtk_toggle_button_new(), "nav");
        auto *row = box(GTK_ORIENTATION_HORIZONTAL, 12);
        append(row, icon(page.icon, 19));
        append(row, label(page.name));
        gtk_button_set_child(GTK_BUTTON(button), row);
        if (first) gtk_toggle_button_set_group(GTK_TOGGLE_BUTTON(button), first);
        else first = GTK_TOGGLE_BUTTON(button);
        g_object_set_data(G_OBJECT(s->stack), page.key, button);
        g_object_set_data(G_OBJECT(button), "target", (gpointer)page.key);
        g_signal_connect(button, "toggled", G_CALLBACK(+[](GtkToggleButton *btn, gpointer stack) {
            if (gtk_toggle_button_get_active(btn))
                gtk_stack_set_visible_child_name(GTK_STACK(stack),
                    (const char *)g_object_get_data(G_OBJECT(btn), "target"));
        }), s->stack);
        ++index;
        const auto tip = std::string(page.title) + "  ·  Ctrl+" + std::to_string(index);
        gtk_widget_set_tooltip_text(button, tip.c_str());
        auto *action = gtk_callback_action_new(+[](GtkWidget *, GVariant *, gpointer data) -> gboolean {
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(data), TRUE);
            return TRUE;
        }, button, nullptr);
        gtk_shortcut_controller_add_shortcut(GTK_SHORTCUT_CONTROLLER(keys), gtk_shortcut_new(
            gtk_keyval_trigger_new(GDK_KEY_0 + index, GDK_CONTROL_MASK), action));
        append(nav, button);
    }

    append(rail, nav);
    auto *art = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(art), draw_contours, nullptr, nullptr);
    gtk_widget_set_vexpand(art, TRUE);
    append(rail, art);
    auto *footer = box(GTK_ORIENTATION_VERTICAL, 0, "rail-body");
    auto *about = style(gtk_button_new(), "nav");
    auto *row = box(GTK_ORIENTATION_HORIZONTAL, 10);
    append(row, icon("info", 18));
    auto *name = label("About");
    gtk_widget_set_hexpand(name, TRUE);
    append(row, name);
    append(row, label("v" SENTINEL_VERSION, "version"));
    gtk_button_set_child(GTK_BUTTON(about), row);
    gtk_widget_set_tooltip_text(about, "About Sentinel");
    g_signal_connect(about, "clicked", G_CALLBACK(on_about), s);
    append(footer, about);
    append(rail, style(footer, "rail-footer"));
    return rail;
}

static void build_window(GtkApplication *app, Shell *s) {
    using namespace ui;
    s->app = app;
    apply_theme();
    s->window = style(gtk_application_window_new(app), "sentinel");
    auto *window = GTK_WINDOW(s->window);
    gtk_window_set_title(window, "Sentinel");
    gtk_window_set_default_size(window, 1200, 656);
    gtk_window_set_icon_name(window, "sentinel");

    auto *bar = box(GTK_ORIENTATION_HORIZONTAL, 0);
    auto *brand = style(box(GTK_ORIENTATION_HORIZONTAL, 9, "rail"), "brand");
    auto *logo = gtk_image_new_from_resource("/org/jflc/sentinel/icons/sentinel.svg");
    gtk_image_set_pixel_size(GTK_IMAGE(logo), 37);
    append(brand, logo);
    append(brand, label("Sentinel", "wordmark"));
    append(bar, brand);

    auto *head = box(GTK_ORIENTATION_HORIZONTAL, 12, "page-bar");
    gtk_widget_set_hexpand(head, TRUE);
    auto *left = gtk_window_controls_new(GTK_PACK_START);
    g_object_bind_property(left, "empty", left, "visible",
        GBindingFlags(G_BINDING_SYNC_CREATE | G_BINDING_INVERT_BOOLEAN));
    append(head, left);
    s->title = label("", "page-name");
    gtk_widget_set_hexpand(s->title, TRUE);
    append(head, s->title);
    s->status = label("Connecting…", "status");
    gtk_widget_set_valign(s->status, GTK_ALIGN_CENTER);
    append(head, s->status);
    append(head, style(gtk_window_controls_new(GTK_PACK_END), "controls"));
    append(bar, head);
    auto *handle = gtk_window_handle_new();
    gtk_window_handle_set_child(GTK_WINDOW_HANDLE(handle), bar);
    gtk_window_set_titlebar(window, handle);

    auto *body = box(GTK_ORIENTATION_HORIZONTAL, 0);
    s->stack = gtk_stack_new();
    auto *stack = GTK_STACK(s->stack);
    gtk_widget_set_hexpand(s->stack, TRUE);
    gtk_widget_set_vexpand(s->stack, TRUE);
    gtk_stack_set_transition_type(stack, GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(stack, 130);
    vitals_build(stack, window);
    gtk_stack_add_titled(stack, firewall_build(window, s->status), "firewall", "Firewall");
    gtk_stack_add_titled(stack, posture_build(window), "posture", "Posture");
    auto *rail = sidebar(s);
    auto *sizes = gtk_size_group_new(GTK_SIZE_GROUP_HORIZONTAL);
    gtk_size_group_add_widget(sizes, brand);
    gtk_size_group_add_widget(sizes, rail);
    g_object_unref(sizes);
    append(body, rail);
    append(body, s->stack);
    gtk_window_set_child(window, body);
    g_signal_connect(stack, "notify::visible-child", G_CALLBACK(sync_page), s);
    sync_page(stack, nullptr, s);
}

static void activate(GtkApplication *app, gpointer data) {
    auto *s = static_cast<Shell *>(data);
    if (s->window) { present_front(s); return; }
    build_window(app, s);
    firewall_start();

    // Offer a tray icon: closing/minimizing then hides to the tray (so the
    // firewall page keeps answering prompts and the posture feed keeps running).
    const bool pending = tray_init(G_APPLICATION(app), "sentinel",
                                   tray_show_cb, tray_quit_cb, tray_state_cb, s);
    g_signal_connect(s->window, "close-request", G_CALLBACK(on_window_close), s);
    g_signal_connect(s->window, "realize", G_CALLBACK(on_window_realize), s);

    if (pending && s->start_in_tray) tray_state_cb(false, s);
    else present_front(s);
}

static gint local_options(GApplication *app, GVariantDict *options, gpointer data) {
    if (!g_variant_dict_contains(options, "start-in-tray")) return -1;
    static_cast<Shell *>(data)->start_in_tray = true;
    // A second login launcher must leave an already-running controller alone.
    if (!g_application_register(app, nullptr, nullptr)) return 1;
    return g_application_get_is_remote(app) ? 0 : -1;
}

int main(int argc, char **argv) {
    // Same-UID processes must not be able to ptrace the trusted controller and
    // steal or alter its control session. This is defense in depth alongside
    // the daemon's executable/MAC-label verification.
    if (prctl(PR_SET_DUMPABLE, 0) != 0) {
        g_printerr("Sentinel: cannot secure the controller against same-UID "
                   "process inspection; refusing to start.\n");
        return 1;
    }

    if (argc == 2 && g_strcmp0(argv[1], "--version") == 0) {
        g_print("Sentinel %s\n", SENTINEL_VERSION);
        return 0;
    }

    Shell shell;
    shell.app = gtk_application_new("org.jflc.sentinel", G_APPLICATION_DEFAULT_FLAGS);
    g_application_add_main_option(G_APPLICATION(shell.app), "start-in-tray", 0,
        G_OPTION_FLAG_NONE, G_OPTION_ARG_NONE, "Start in the system tray at login", nullptr);
    g_signal_connect(shell.app, "handle-local-options", G_CALLBACK(local_options), &shell);
    g_signal_connect(shell.app, "activate", G_CALLBACK(activate), &shell);
    int status = g_application_run(G_APPLICATION(shell.app), argc, argv);
    g_object_unref(shell.app);
    return status;
}
