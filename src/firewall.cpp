// firewall.cpp — Sentinel's per-process outbound firewall page (ported from
// Warden's GUI). It owns the single Unix-socket connection to sentinel-daemon
// and is the I/O hub for the whole GUI:
//
//   * firewall traffic (ASK / EVENT) drives the connection-request prompt and
//     the live activity log on this page, and the Rules tab, and
//   * posture frames (PBEGIN/PFINDING/PEND/PALERT) that arrive on the same
//     socket are forwarded verbatim to the Posture page via posture_on_line().
//
// The Posture page sends control lines back to the daemon (e.g. "SCANNOW")
// through daemon_send(), which writes on this page's socket.
//
// Author: Jean-Francois Lachance-Caumartin

#include <gtk/gtk.h>
#include <glib-unix.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <limits.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

#include "sentinel.h"
#include "sentinel_proto.h"
#include "rule_snapshot.hpp"
#include "ui_theme.h"

// ---------------------------------------------------------------------------
// Page state (one instance for the unified app)
// ---------------------------------------------------------------------------
struct App {
    GtkWidget *window      = nullptr;   // top-level, for transient dialogs
    GtkWidget *status_lbl  = nullptr;
    GtkStringList *events = nullptr;
    std::deque<std::string> pending_events;
    guint flush_source = 0;
    GtkCustomFilter *filter = nullptr;
    GtkFilterListModel *filtered = nullptr;
    std::string query;
    GtkWidget *event_list = nullptr;
    GtkWidget *above = nullptr, *below = nullptr;
    GtkAdjustment *scroll_position = nullptr;
    std::vector<GtkWidget *> visible_rows;
    int first = -1, shown = -1, row_height = 0;
    bool batching = false;
    GtkWidget *tabs = nullptr;
    GtkWidget *empty = nullptr, *copy = nullptr, *session = nullptr;
    GtkWidget *ring = nullptr, *total = nullptr;
    GtkWidget *allow_count = nullptr, *deny_count = nullptr;
    guint64 allowed = 0, denied = 0;
    GtkWidget *rules_box   = nullptr;   // GtkListBox of stored rules
    GtkWidget *allow_prog = nullptr, *block_prog = nullptr, *reload = nullptr;
    // Created only on HELLO. All file-picker operations belong to this session.
    GCancellable *session_token = nullptr;
    int        sock_fd     = -1;
    guint      io_source   = 0;
    guint      retry_source = 0;
    std::string rx;                     // partial-line receive buffer
    std::unordered_map<guint, GtkWidget *> prompts;
    sentinel_rule_snapshot::Parser rule_parser;
};

static App g_fw;

static bool connect_daemon(App *app);

static void close_all_prompts(App *app) {
    std::vector<GtkWidget *> dialogs;
    for (auto &entry : app->prompts) dialogs.push_back(entry.second);
    app->prompts.clear();
    for (GtkWidget *dlg : dialogs) {
        g_object_set_data(G_OBJECT(dlg), "answered", GINT_TO_POINTER(1));
        gtk_window_destroy(GTK_WINDOW(dlg));
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
static std::vector<std::string> split_tabs(const std::string &s) {
    std::vector<std::string> out;
    std::string cur;
    for (char ch : s) { if (ch == '\t') { out.push_back(cur); cur.clear(); } else cur += ch; }
    out.push_back(cur);
    return out;
}

static bool send_line(App *app, const std::string &s) {
    if (app->sock_fd < 0 || !app->session_token) return false;
    std::string l = s + "\n";
    size_t off = 0;
    while (off < l.size()) {                       // loop on short writes
        ssize_t w = send(app->sock_fd, l.data() + off, l.size() - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        // A short command must never be completed by a later command. Signal
        // the read watch to tear down the session after this UI callback.
        shutdown(app->sock_fd, SHUT_RDWR);
        return false;
    }
    return true;
}

// Exposed to posture.cpp so it can ask the daemon to scan immediately.
bool daemon_send(const char *line) {
    return send_line(&g_fw, line);
}

// Session totals are independent of the bounded, filterable event list.
static void draw_decisions(GtkDrawingArea *, cairo_t *cr, int width, int height, gpointer data) {
    auto *app = static_cast<App *>(data);
    double radius = std::min(78., std::min(width, height) * .42);
    if (radius <= 0) return;
    cairo_translate(cr, width * .5, height * .5);
    cairo_set_line_width(cr, std::min(14., radius * .19));
    auto arc = [&](double start, double end, double r, double g, double b) {
        if (end <= start) return;
        cairo_set_source_rgb(cr, r, g, b);
        cairo_arc(cr, 0, 0, radius, start - G_PI_2, end - G_PI_2);
        cairo_stroke(cr);
    };
    const auto total = app->allowed + app->denied;
    if (!total) { arc(0, 2*G_PI, .20, .23, .32); return; }
    const double ratio = double(app->allowed) / total;
    const double split = 2*G_PI*ratio;
    const double gap = std::min(.028, std::min(split, 2*G_PI - split) / 5.);
    arc(gap, split-gap, .37, .88, .73);
    arc(split+gap, 2*G_PI-gap, 1., .52, .60);
}

GtkWidget *firewall_summary() {
    using namespace ui;
    auto *app = &g_fw;
    auto *panel = style(box(GTK_ORIENTATION_VERTICAL, 9, "panel"), "padded");
    gtk_widget_set_size_request(panel, 286, -1);
    gtk_widget_set_hexpand(panel, FALSE);
    auto *head = box(GTK_ORIENTATION_HORIZONTAL, 6);
    append(head, panel_title("shield", "Firewall"));
    auto *link = button("arrow", "Activity", "flat");
    link_to(link, "firewall");
    g_signal_connect(link, "clicked", G_CALLBACK(+[](GtkWidget *, gpointer data) {
        gtk_stack_set_visible_child_name(GTK_STACK(static_cast<App *>(data)->tabs), "activity");
    }), app);
    gtk_widget_set_tooltip_text(link, "Open the outbound firewall");
    append(head, link);
    append(panel, head);
    auto *ring = gtk_overlay_new();
    app->ring = gtk_drawing_area_new();
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(app->ring), 116);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(app->ring), draw_decisions, app, nullptr);
    gtk_overlay_set_child(GTK_OVERLAY(ring), app->ring);
    auto *center = box(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_halign(center, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(center, GTK_ALIGN_CENTER);
    app->total = label("0", "total");
    gtk_label_set_xalign(GTK_LABEL(app->total), .5);
    append(center, app->total);
    append(center, style(label("This session", "caption"), "small"));
    gtk_overlay_add_overlay(GTK_OVERLAY(ring), center);
    gtk_widget_set_vexpand(ring, TRUE);
    append(panel, ring);
    auto counter = [&](const char *text, const char *color, GtkWidget **count) {
        auto *row = box(GTK_ORIENTATION_HORIZONTAL, 8, "counter");
        append(row, style(label("●"), color));
        auto *title = label(text, "muted");
        gtk_widget_set_hexpand(title, TRUE);
        append(row, title);
        *count = label("0", "reading-value");
        append(row, *count);
        append(panel, row);
    };
    counter("Allowed", "ok", &app->allow_count);
    counter("Denied", "bad", &app->deny_count);
    return panel;
}

static void update_counters(App *app) {
    auto count = app->allowed + app->denied;
    const auto number = std::to_string(count);
    gtk_label_set_text(GTK_LABEL(app->total), number.c_str());
    if (count >= 1000000) gtk_widget_add_css_class(app->total, "compact-total");
    gtk_label_set_text(GTK_LABEL(app->allow_count), std::to_string(app->allowed).c_str());
    gtk_label_set_text(GTK_LABEL(app->deny_count), std::to_string(app->denied).c_str());
    const auto summary = std::to_string(app->allowed) + " allowed    ·    " +
                         std::to_string(app->denied) + " denied";
    gtk_label_set_text(GTK_LABEL(app->session), summary.c_str());
    gtk_widget_queue_draw(app->ring);
}

static std::string endpoint(const std::string &ip, const std::string &port) {
    return ip.find(':') == std::string::npos ? ip + ":" + port : "[" + ip + "]:" + port;
}

// GTK rebinds visible list items on each prepend. Coalesce only their
// presentation, never prompt delivery, verdicts or session accounting.
static constexpr guint activity_limit = 1000;
static void draw_visible_events(App *app);
static void flush_events(App *app) {
    if (app->flush_source) g_source_remove(app->flush_source);
    app->flush_source = 0;
    if (app->pending_events.empty()) return;
    const double previous = gtk_adjustment_get_value(app->scroll_position);
    app->batching = true;
    const guint count = g_list_model_get_n_items(G_LIST_MODEL(app->events));
    const guint keep = std::min(count, activity_limit - guint(app->pending_events.size()));
    std::vector<const char *> values;
    values.reserve(app->pending_events.size() + 1);
    for (const auto &line : app->pending_events) values.push_back(line.c_str());
    values.push_back(nullptr);
    if (keep && count > keep) gtk_string_list_splice(app->events, keep, count - keep, nullptr);
    auto *model = G_LIST_MODEL(app->filtered);
    const guint kept_matches = keep ? g_list_model_get_n_items(model) : 0;
    gtk_string_list_splice(app->events, 0, keep ? 0 : count, values.data());
    app->pending_events.clear();
    update_counters(app);
    // Follow at the top. Otherwise keep the same older entry in view.
    if (previous >= 1 && keep) {
        guint inserted = g_list_model_get_n_items(model) - kept_matches;
        gtk_adjustment_set_value(app->scroll_position, previous + inserted * app->row_height);
    }
    app->batching = false;
    draw_visible_events(app);
}

// Five tab-separated fields, newest first. Never put an untrusted program name
// in the decision column. Only instantiate the rows visible to the user.
static void log_append(App *app, const std::string &verdict, const std::string &program,
                       const std::string &destination, const std::string &detail) {
    char ts[16];
    time_t now = time(nullptr);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
    std::string line = std::string(ts) + "\t" + verdict + "\t" + program +
                       "\t" + destination + "\t" + detail;
    if (app->pending_events.size() == activity_limit) app->pending_events.pop_back();
    if (!g_utf8_validate(line.data(), line.size(), nullptr)) {
        char *valid = g_utf8_make_valid(line.data(), line.size());
        line = valid;
        g_free(valid);
    }
    app->pending_events.push_front(std::move(line));
    if (!app->flush_source) {
        app->flush_source = g_timeout_add(50, [](gpointer data) -> gboolean {
            auto *app = static_cast<App *>(data);
            app->flush_source = 0;
            flush_events(app);
            return G_SOURCE_REMOVE;
        }, app);
    }
}

static GtkWidget *event_row(bool heading) {
    using namespace ui;
    auto *row = box(GTK_ORIENTATION_HORIZONTAL, 14, heading ? "table-header" : "event");
    const char *titles[] = {"Time", "Decision", "Program", "Destination", "Reason"};
    const int widths[] = {78, 85, 110, 145, 116};
    for (int i = 0; i < 5; ++i) {
        auto *cell = box(GTK_ORIENTATION_HORIZONTAL, 0);
        gtk_widget_set_size_request(cell, widths[i], -1);
        gtk_widget_set_hexpand(cell, i >= 2);
        auto *text = label(heading ? titles[i] : "");
        if (!heading) {
            if (i == 0 || i == 4) style(text, "caption");
            if (i == 3 || i == 0) style(text, "mono");
            if (i == 1) style(text, "badge");
            if (i == 2) style(text, "program");
            gtk_label_set_single_line_mode(GTK_LABEL(text), TRUE);
            gtk_label_set_ellipsize(GTK_LABEL(text), PANGO_ELLIPSIZE_END);
            gtk_widget_set_valign(text, GTK_ALIGN_CENTER);
        }
        append(cell, text);
        append(row, cell);
    }
    return row;
}

static void bind_event(GtkWidget *row, GtkStringObject *object) {
    auto fields = g_strsplit(gtk_string_object_get_string(object), "\t", 5);
    auto *cell = gtk_widget_get_first_child(row);
    for (int i = 0; i < 5; ++i, cell = gtk_widget_get_next_sibling(cell)) {
        auto *widget = gtk_widget_get_first_child(cell);
        const char *value = fields[i];
        if (i == 1) {
            for (const char *css : {"allow", "deny", "rule"})
                gtk_widget_remove_css_class(widget, css);
            ui::style(widget, strcmp(value, "Allowed") == 0 ? "allow" :
                              strcmp(value, "Rule") == 0 ? "rule" : "deny");
        }
        gtk_widget_set_tooltip_text(cell, value);
        if (i == 2 && strrchr(value, '/')) value = strrchr(value, '/') + 1;
        gtk_label_set_text(GTK_LABEL(widget), value);
    }
    g_strfreev(fields);
}

static gboolean event_matches(gpointer item, gpointer data) {
    auto *app = static_cast<App *>(data);
    const char *text = gtk_string_object_get_string(GTK_STRING_OBJECT(item));
    return app->query.empty() || g_str_match_string(app->query.c_str(), text, TRUE);
}

// Rows are single-line and have a common measured height. Reuse just the
// viewport plus one row at each edge, leaving the full filtered model
// available for search, scrolling and copy. GTK's default list overscan can
// otherwise rebind hundreds of offscreen rows on every prepend.
static void draw_visible_events(App *app) {
    if (app->batching || !app->row_height) return;
    auto *model = G_LIST_MODEL(app->filtered);
    const int count = int(g_list_model_get_n_items(model));
    auto *adj = app->scroll_position;
    const int height = app->row_height;
    const int capacity = int(gtk_adjustment_get_page_size(adj)) / height + 3;
    const int shown = std::min(count, capacity);
    const int first = std::clamp(int(gtk_adjustment_get_value(adj)) / height - 1,
                                 0, count - shown);
    if (app->first == first && app->shown == shown) return;
    app->first = first;
    app->shown = shown;
    gtk_widget_set_size_request(app->above, -1, first * height);
    gtk_widget_set_size_request(app->below, -1, (count - first - shown) * height);
    while (int(app->visible_rows.size()) < shown) {
        auto *row = event_row(false);
        gtk_box_insert_child_after(GTK_BOX(app->event_list), row, app->visible_rows.back());
        app->visible_rows.push_back(row);
    }
    for (int i = 0; i < int(app->visible_rows.size()); ++i) {
        auto *row = app->visible_rows[i];
        gtk_widget_set_visible(row, i < shown);
        if (i >= shown) continue;
        auto *item = GTK_STRING_OBJECT(g_list_model_get_item(model, first + i));
        bind_event(row, item);
        g_object_unref(item);
    }
    gtk_widget_set_visible(app->empty, !count);
    gtk_label_set_text(GTK_LABEL(app->empty), app->query.empty()
        ? "Waiting for connection decisions…" : "No matching events");
    gtk_widget_set_sensitive(app->copy, count > 0);
}

static void refresh_events(GListModel *, guint, guint, guint, gpointer data) {
    auto *app = static_cast<App *>(data);
    app->first = -1;
    draw_visible_events(app);
}

static GtkWidget *activity_page(App *app) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 0, "panel");
    auto *tools = box(GTK_ORIENTATION_HORIZONTAL, 12, "panel-toolbar");
    append(tools, panel_title("activity", "Connection activity"));
    app->session = label("0 allowed    ·    0 denied", "caption");
    gtk_widget_set_tooltip_text(app->session, "All decisions since this session started");
    append(tools, app->session);
    app->copy = button("copy", "Copy log");
    gtk_widget_set_tooltip_text(app->copy, "Copy matching events, including full program paths");
    g_signal_connect(app->copy, "clicked", G_CALLBACK(+[](GtkWidget *button, gpointer data) {
        auto *app = static_cast<App *>(data);
        flush_events(app);
        auto *model = G_LIST_MODEL(app->filtered);
        std::string text;
        for (guint i = 0; i < g_list_model_get_n_items(model); ++i) {
            auto *item = GTK_STRING_OBJECT(g_list_model_get_item(model, i));
            text += gtk_string_object_get_string(item);
            text += "\n";
            g_object_unref(item);
        }
        gdk_clipboard_set_text(gtk_widget_get_clipboard(button), text.c_str());
    }), app);
    append(tools, app->copy);
    append(root, tools);
    append(root, event_row(true));
    app->empty = label("", "placeholder");
    gtk_label_set_xalign(GTK_LABEL(app->empty), .5);
    append(root, app->empty);
    app->events = gtk_string_list_new(nullptr);
    app->filter = gtk_custom_filter_new(event_matches, app, nullptr);
    app->filtered = gtk_filter_list_model_new(G_LIST_MODEL(app->events), GTK_FILTER(app->filter));
    app->event_list = box(GTK_ORIENTATION_VERTICAL, 0);
    g_object_set_data_full(G_OBJECT(app->event_list), "activity-model", app->filtered, g_object_unref);
    auto *pane = scroll(app->event_list);
    append(root, pane);
    app->above = box(GTK_ORIENTATION_VERTICAL, 0);
    app->below = box(GTK_ORIENTATION_VERTICAL, 0);
    append(app->event_list, app->above);
    auto *sample = event_row(false);
    app->visible_rows.push_back(sample);
    append(app->event_list, sample);
    append(app->event_list, app->below);
    // Wait until the list is in its window so the theme and font metrics
    // are available. Repeat on map to handle scaling or theme changes.
    g_signal_connect(pane, "map", G_CALLBACK(+[](GtkWidget *, gpointer data) {
        auto *app = static_cast<App *>(data);
        auto *first_row = app->visible_rows.front();
        gtk_widget_set_visible(first_row, TRUE);
        gtk_widget_measure(first_row, GTK_ORIENTATION_VERTICAL, -1, &app->row_height,
                           nullptr, nullptr, nullptr);
        app->row_height = std::max(1, app->row_height);
        app->first = -1;
        draw_visible_events(app);
    }), app);
    app->scroll_position = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(pane));
    auto redraw = +[](GtkAdjustment *, gpointer data) { draw_visible_events(static_cast<App *>(data)); };
    g_signal_connect(app->scroll_position, "changed", G_CALLBACK(redraw), app);
    g_signal_connect(app->scroll_position, "value-changed", G_CALLBACK(redraw), app);
    g_signal_connect(app->filtered, "items-changed", G_CALLBACK(refresh_events), app);
    draw_visible_events(app);
    return root;
}

static void set_status(App *app, const char *text, const char *css_class) {
    std::string display = std::string("●  ") + text;
    gtk_label_set_text(GTK_LABEL(app->status_lbl), display.c_str());
    gtk_widget_remove_css_class(app->status_lbl, "ok");
    gtk_widget_remove_css_class(app->status_lbl, "bad");
    gtk_widget_remove_css_class(app->status_lbl, "pending");
    gtk_widget_add_css_class(app->status_lbl, css_class);
}

// ---------------------------------------------------------------------------
// Rules view — populated only by bounded snapshots from the authenticated daemon
// ---------------------------------------------------------------------------
static void on_forget_clicked(GtkButton *, gpointer data);
static void on_identity_clicked(GtkButton *, gpointer data);

static void clear_rule_rows(App *app) {
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(app->rules_box)))
        gtk_list_box_remove(GTK_LIST_BOX(app->rules_box), child);
}

static void show_rule_message(App *app, const char *message) {
    clear_rule_rows(app);
    GtkWidget *row = gtk_label_new(message);
    gtk_widget_add_css_class(row, "placeholder");
    gtk_list_box_append(GTK_LIST_BOX(app->rules_box), row);
}

static std::string fsverity_display(const std::string &status,
                                    const std::string &algorithm,
                                    const std::string &digest) {
    if (status == "measured")
        return "fs-verity: kernel measured " + algorithm +
               (digest.empty() ? std::string() : " " + digest);
    if (status == "not-enabled") return "fs-verity: not enabled";
    if (status == "kernel-unsupported") return "fs-verity: kernel unsupported";
    if (status == "filesystem-unsupported")
        return "fs-verity: filesystem unsupported";
    if (status == "mount-unsupported")
        return "fs-verity: mount or superblock unsupported";
    if (status == "replacement") return "fs-verity: executable replaced";
    if (status == "copied-file-loss")
        return "fs-verity: copied file lost protection";
    if (status == "measurement-failed") return "fs-verity: measurement failed";
    return "fs-verity: unavailable";
}

static GtkWidget *wrapped_text(const std::string &text, const char *css) {
    auto *widget = ui::label(text.c_str(), css);
    // Never add apparent punctuation to a wrapped digest, address or path.
    auto *attrs = pango_attr_list_new();
    pango_attr_list_insert(attrs, pango_attr_insert_hyphens_new(FALSE));
    gtk_label_set_attributes(GTK_LABEL(widget), attrs);
    pango_attr_list_unref(attrs);
    gtk_label_set_wrap(GTK_LABEL(widget), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(widget), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(widget), TRUE);
    gtk_widget_set_hexpand(widget, TRUE);
    return widget;
}

static void render_rules(App *app) {
    using namespace ui;
    clear_rule_rows(app);
    if (app->rule_parser.rules.empty()) {
        show_rule_message(app, "No rules saved yet.");
        return;
    }
    for (const auto &rule : app->rule_parser.rules) {
        auto *row = box(GTK_ORIENTATION_HORIZONTAL, 15, "fw-rule-row");
        auto *badge = style(label(rule.allow ? "Allow" : "Deny", "badge"), rule.allow ? "allow" : "deny");
        gtk_widget_set_valign(badge, GTK_ALIGN_START);
        gtk_label_set_xalign(GTK_LABEL(badge), .5);
        gtk_widget_set_size_request(badge, 46, -1);

        auto *labels = box(GTK_ORIENTATION_VERTICAL, 5);
        gtk_widget_set_hexpand(labels, TRUE);
        auto *path = label(rule.executable.c_str(), "program");
        gtk_label_set_single_line_mode(GTK_LABEL(path), TRUE);
        gtk_label_set_ellipsize(GTK_LABEL(path), PANGO_ELLIPSIZE_START);
        gtk_widget_set_tooltip_text(path, rule.executable.c_str());
        append(labels, path);
        const std::string scope = rule.proto == "*"
            ? "Global   ·   All protocols, destinations and ports"
            : rule.proto + "   ·   " + endpoint(rule.destination, std::to_string(rule.port));
        auto *scope_line = label(scope.c_str(), "muted");
        gtk_label_set_wrap(GTK_LABEL(scope_line), TRUE);
        gtk_label_set_wrap_mode(GTK_LABEL(scope_line), PANGO_WRAP_WORD_CHAR);
        append(labels, scope_line);
        const bool pinned = rule.identity_type == "fs-verity-sha256";
        const std::string identity = pinned ? "Pinned · fs-verity SHA-256" :
            (rule.identity_digest.empty() ? "Executable identity" : "Compatibility · SHA-256");
        auto *details = style(gtk_expander_new(identity.c_str()), "identity");
        auto *info = box(GTK_ORIENTATION_VERTICAL, 6, "rule-details");
        append(info, wrapped_text(rule.executable, "mono"));
        if (!rule.identity_digest.empty())
            append(info, wrapped_text(identity + "  " + rule.identity_digest, "mono"));
        append(info, wrapped_text("Current " + fsverity_display(
            rule.fsverity_status, rule.fsverity_algorithm, rule.fsverity_digest), "mono"));
        std::string reference = "Rule ID  " + rule.id;
        if (app->rule_parser.generation)
            reference += "   ·   Policy generation " + std::to_string(app->rule_parser.generation);
        append(info, wrapped_text(reference, "caption"));
        gtk_expander_set_child(GTK_EXPANDER(details), info);
        append(labels, details);
        const auto searchable = rule.executable + " " + scope + " " + rule.id + " " +
            identity + " " + rule.identity_digest + (rule.allow ? " allow" : " deny");
        g_object_set_data_full(G_OBJECT(row), "rule-text", g_strdup(searchable.c_str()), g_free);

        GtkWidget *forget = gtk_button_new_with_label("Forget");
        const std::string deletion = "DELRULE\t" + rule.id;
        g_object_set_data_full(G_OBJECT(forget), "delete-request",
                               g_strdup(deletion.c_str()), g_free);
        g_signal_connect(forget, "clicked", G_CALLBACK(on_forget_clicked), app);

        GtkWidget *identity_action = nullptr;
        if (rule.allow) {
            const bool strict = rule.identity_type == "fs-verity-sha256";
            identity_action = gtk_button_new_with_label(
                strict ? "Use SHA-256" : "Require fs-verity");
            const std::string request = "RULEIDENTITY\t" + rule.id + "\t" +
                (strict ? "sha256" : "fs-verity-sha256");
            g_object_set_data_full(G_OBJECT(identity_action), "identity-request",
                                   g_strdup(request.c_str()), g_free);
            g_signal_connect(identity_action, "clicked",
                             G_CALLBACK(on_identity_clicked), app);
            if (!strict && (rule.fsverity_status != "measured" ||
                            rule.fsverity_algorithm != "sha256")) {
                gtk_widget_set_sensitive(identity_action, FALSE);
                gtk_widget_set_tooltip_text(identity_action,
                    "The current executable does not have measurable SHA-256 fs-verity");
            }
        }

        if (!app->session_token) {
            gtk_widget_set_sensitive(forget, FALSE);
            if (identity_action) gtk_widget_set_sensitive(identity_action, FALSE);
        }
        gtk_widget_set_valign(forget, GTK_ALIGN_CENTER);
        gtk_widget_add_css_class(forget, "forget");
        if (identity_action) gtk_widget_set_valign(identity_action, GTK_ALIGN_CENTER);
        gtk_box_append(GTK_BOX(row), badge);
        gtk_box_append(GTK_BOX(row), labels);
        if (identity_action) gtk_box_append(GTK_BOX(row), identity_action);
        gtk_box_append(GTK_BOX(row), forget);
        gtk_list_box_append(GTK_LIST_BOX(app->rules_box), row);
    }
}

static void set_rule_actions(App *app, bool available) {
    gtk_widget_set_sensitive(app->allow_prog, available);
    gtk_widget_set_sensitive(app->block_prog, available);
    gtk_widget_set_sensitive(app->reload, available);
}

static void reload_rules(App *app) {
    if (!app->session_token) return;
    app->rule_parser.reset();
    show_rule_message(app, "Loading rules…");
    if (!send_line(app, "GETRULES"))
        show_rule_message(app, "Could not refresh rules.");
}

static void on_forget_clicked(GtkButton *btn, gpointer data) {
    App *app = (App *)data;
    const char *request = (const char *)g_object_get_data(G_OBJECT(btn), "delete-request");
    if (request && gtk_widget_is_ancestor(GTK_WIDGET(btn), app->rules_box))
        send_line(app, request);
}

static void on_identity_clicked(GtkButton *btn, gpointer data) {
    App *app = (App *)data;
    const char *request = (const char *)g_object_get_data(
        G_OBJECT(btn), "identity-request");
    if (request && gtk_widget_is_ancestor(GTK_WIDGET(btn), app->rules_box))
        send_line(app, request);
}

static void on_reload_clicked(GtkButton *, gpointer data) { reload_rules((App *)data); }

struct PickCtx { App *app; bool allow; GCancellable *session; };

static void on_pick_done(GObject *src, GAsyncResult *res, gpointer data) {
    PickCtx *pc = (PickCtx *)data;
    GError *err = nullptr;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, &err);
    if (f) {
        char *path = g_file_get_path(f);
        if (path && pc->session == pc->app->session_token && !g_cancellable_is_cancelled(pc->session)) {
            send_line(pc->app, std::string("RULEB64\t") +
                       (pc->allow ? "allow" : "deny") + "\tsha256\t" +
                       sentinel_b64::encode(path));
        }
        g_free(path);
        g_object_unref(f);
    }
    if (err) g_error_free(err);
    g_object_unref(pc->session);
    g_free(pc);
}

static void pick_program(App *app, bool allow) {
    if (!app->session_token) return;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, allow
        ? "Allow a program globally (advanced)" : "Block a program");
    GFile *folder = g_file_new_for_path("/usr/bin");
    gtk_file_dialog_set_initial_folder(d, folder);
    g_object_unref(folder);
    PickCtx *pc = g_new0(PickCtx, 1); pc->app = app; pc->allow = allow;
    pc->session = G_CANCELLABLE(g_object_ref(app->session_token));
    gtk_file_dialog_open(d, GTK_WINDOW(app->window), pc->session, on_pick_done, pc);
    g_object_unref(d);
}

static void on_allow_prog_clicked(GtkButton *, gpointer data) { pick_program((App *)data, true); }
static void on_block_prog_clicked(GtkButton *, gpointer data) { pick_program((App *)data, false); }

// ---------------------------------------------------------------------------
// Connection-request prompt
// ---------------------------------------------------------------------------
struct Verdict {
    App *app;
    guint id;
    bool allow;
    const char *persistence;
    GtkWidget *dialog;
    GtkWidget *identity_toggle;
};

static void answer(GtkButton *btn, gpointer data) {
    Verdict *v = (Verdict *)data;
    // A queued click must still belong to the original, open request.
    // The daemon may reuse a request number after a reconnect.
    auto active = v->app->prompts.find(v->id);
    if (active == v->app->prompts.end() || active->second != v->dialog ||
        !gtk_widget_is_ancestor(GTK_WIDGET(btn), active->second)) return;
    const bool permanent = strcmp(v->persistence, "once") != 0;
    const bool require_verity = v->allow && permanent && v->identity_toggle &&
        gtk_check_button_get_active(GTK_CHECK_BUTTON(v->identity_toggle));
    char msg[112];
    snprintf(msg, sizeof(msg), "VERDICT\t%u\t%s\t%s\t%s", v->id,
             v->allow ? "allow" : "deny", v->persistence,
             require_verity ? "fs-verity-sha256" : "sha256");
    send_line(v->app, msg);
    g_object_set_data(G_OBJECT(v->dialog), "answered", GINT_TO_POINTER(1));
    v->app->prompts.erase(v->id);
    gtk_window_destroy(GTK_WINDOW(v->dialog));
}

static gboolean on_prompt_close(GtkWindow *win, gpointer data) {
    App *app = (App *)data;
    guint id = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(win), "ask-id"));
    auto active = app->prompts.find(id);
    if (active == app->prompts.end() || active->second != GTK_WIDGET(win)) return FALSE;
    app->prompts.erase(active);
    if (g_object_get_data(G_OBJECT(win), "answered")) return FALSE;
    char msg[64];
    snprintf(msg, sizeof(msg), "VERDICT\t%u\tdeny\tonce", id);
    send_line(app, msg);
    return FALSE;
}

static GtkWidget *mk_button(const char *label, const char *css, App *app, guint id,
                            bool allow, const char *persistence, GtkWidget *dialog,
                            GtkWidget *identity_toggle = nullptr) {
    GtkWidget *b = gtk_button_new_with_label(label);
    gtk_widget_add_css_class(b, css);
    Verdict *v = g_new0(Verdict, 1);
    v->app = app; v->id = id; v->allow = allow;
    v->persistence = persistence; v->dialog = dialog;
    v->identity_toggle = identity_toggle;
    g_signal_connect_data(b, "clicked", G_CALLBACK(answer), v,
                          [](gpointer d, GClosure *) { g_free(d); }, (GConnectFlags)0);
    return b;
}

static void show_prompt(App *app, guint id, const std::string &proto, const std::string &pid,
                        const std::string &comm, const std::string &exe,
                        const std::string &dst_ip, const std::string &dst_port,
                        const std::string &uid, const std::string &attribution,
                        const std::string &cmdline, const std::string &cgroup,
                        const std::string &src_ip, const std::string &src_port,
                        const std::string &fsverity_status,
                        const std::string &fsverity_algorithm,
                        const std::string &fsverity_digest,
                        const std::string &fsverity_policy) {
    GtkWidget *dlg = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(dlg), "Connection request");
    if (app->window && gtk_widget_get_visible(app->window))
        gtk_window_set_transient_for(GTK_WINDOW(dlg), GTK_WINDOW(app->window));
    gtk_window_set_modal(GTK_WINDOW(dlg), app->window && gtk_widget_get_visible(app->window));
    gtk_window_set_default_size(GTK_WINDOW(dlg), 638, -1);
    gtk_widget_add_css_class(dlg, "request");
    gtk_window_set_icon_name(GTK_WINDOW(dlg), "sentinel");
    g_object_set_data(G_OBJECT(dlg), "ask-id", GUINT_TO_POINTER(id));
    g_signal_connect(dlg, "close-request", G_CALLBACK(on_prompt_close), app);
    app->prompts[id] = dlg;

    std::string display = comm == "?" ? "Unknown process" : comm;
    if (exe != "?") {
        size_t slash = exe.find_last_of('/');
        std::string base = slash == std::string::npos ? exe : exe.substr(slash + 1);
        if (!base.empty() && base != comm) display = base + " — " + comm;
    }
    using namespace ui;
    auto *titlebar = box(GTK_ORIENTATION_HORIZONTAL, 10, "request-bar");
    append(titlebar, style(icon("shield", 22), "accent"));
    auto *title = label("Connection request", "panel-title");
    gtk_widget_set_hexpand(title, TRUE);
    append(titlebar, title);
    auto *controls = style(gtk_window_controls_new(GTK_PACK_END), "controls");
    gtk_window_controls_set_decoration_layout(GTK_WINDOW_CONTROLS(controls), ":close");
    append(titlebar, controls);
    auto *handle = gtk_window_handle_new();
    gtk_window_handle_set_child(GTK_WINDOW_HANDLE(handle), titlebar);
    gtk_window_set_titlebar(GTK_WINDOW(dlg), handle);
    auto *body = box(GTK_ORIENTATION_VERTICAL, 14, "request-body");
    gtk_window_set_child(GTK_WINDOW(dlg), body);
    auto *card = style(box(GTK_ORIENTATION_VERTICAL, 12, "panel"), "padded");
    auto *route = box(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_set_size_request(route, -1, 32);
    auto *program = label(display.c_str(), "request-name");
    gtk_widget_set_hexpand(program, TRUE);
    gtk_widget_set_tooltip_text(program, display.c_str());
    gtk_label_set_single_line_mode(GTK_LABEL(program), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(program), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_max_width_chars(GTK_LABEL(program), 26);
    append(route, program);
    append(route, style(icon("arrow", 20), "accent"));
    const auto address = endpoint(dst_ip, dst_port);
    auto *target = wrapped_text(address, "request-target");
    gtk_label_set_max_width_chars(GTK_LABEL(target), 26);
    gtk_widget_set_hexpand(target, FALSE);
    append(route, target);
    append(route, style(label(proto.c_str(), "badge"), "rule"));
    append(card, route);

    const std::string shown_path = exe == "?"
        ? "Unavailable (kernel-generated, exited, or genuinely ambiguous)" : exe;
    const std::string shown_pid = pid == "-1" ? "unavailable" : pid;
    const std::string shown_source = attribution == "unknown" ? "unattributable" : attribution;
    auto *grid = gtk_grid_new();
    gtk_grid_set_column_spacing(GTK_GRID(grid), 14);
    gtk_grid_set_row_spacing(GTK_GRID(grid), 9);
    int row = 0;
    auto field = [&](const char *key, const std::string &value) {
        auto *name = label(key, "caption");
        gtk_widget_set_valign(name, GTK_ALIGN_START);
        gtk_grid_attach(GTK_GRID(grid), name, 0, row, 1, 1);
        auto *text = wrapped_text(value, "mono");
        gtk_label_set_max_width_chars(GTK_LABEL(text), 55);
        gtk_grid_attach(GTK_GRID(grid), text, 1, row++, 1, 1);
    };
    field("Executable", shown_path);
    field("Process", "PID " + shown_pid + "    UID " + uid + "    Source " + shown_source);
    if (!src_ip.empty()) field("Local address", endpoint(src_ip, src_port));
    if (!cmdline.empty()) field("Command", cmdline);
    if (!cgroup.empty()) field("Control group", cgroup);
    field("Identity", fsverity_display(fsverity_status,
        fsverity_algorithm == "-" ? std::string() : fsverity_algorithm,
        fsverity_digest == "-" ? std::string() : fsverity_digest));
    auto *details = scroll(grid);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(details), 124);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(details), 218);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(details), TRUE);
    append(card, details);
    append(body, card);
    auto *once = box(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_box_set_homogeneous(GTK_BOX(once), TRUE);
    append(once, mk_button("Deny once", "deny", app, id, false, "once", dlg));
    append(once, mk_button("Allow once", "allow", app, id, true, "once", dlg));
    append(body, once);
    append(body, label("SAVE A RULE", "eyebrow"));

    const bool verity_available = fsverity_status == "measured" &&
        fsverity_algorithm == "sha256" && fsverity_digest.size() == 64;
    GtkWidget *require_verity = gtk_check_button_new_with_label(
        "Require kernel-enforced fs-verity for the saved allow");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(require_verity),
                                fsverity_policy == "required");
    gtk_widget_set_sensitive(require_verity,
        verity_available && fsverity_policy != "required");
    gtk_widget_set_tooltip_text(require_verity,
        verity_available
            ? "Pins the measured fs-verity digest and executable inode; loss or replacement prompts again"
            : "This executable does not currently have measurable SHA-256 fs-verity protection");
    append(body, require_verity);
    auto *saved = box(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *allow_forever = mk_button("Always allow this destination", "allow",
                                         app, id, true, "forever", dlg,
                                         require_verity);
    gtk_widget_set_tooltip_text(
        allow_forever,
        "Saved executable rules are delegatable: programs that invoke or control "
        "this executable can inherit this destination's access");
    GtkWidget *allow_global = mk_button("Always allow this program", "allow",
                                        app, id, true, "global", dlg,
                                        require_verity);
    gtk_widget_set_tooltip_text(
        allow_global,
        "Allow all protocols, destinations and ports. Programs that invoke or "
        "control this executable can inherit this access");
    if (fsverity_policy == "required" && !verity_available) {
        gtk_widget_set_sensitive(allow_forever, FALSE);
        gtk_widget_set_sensitive(allow_global, FALSE);
        gtk_widget_set_tooltip_text(
            allow_forever,
            "The required fs-verity profile cannot save an allow for this executable");
        gtk_widget_set_tooltip_text(
            allow_global,
            "The required fs-verity profile cannot save an allow for this executable");
    }
    GtkWidget *deny_forever = mk_button("Always deny this program", "deny",
                                        app, id, false, "forever", dlg);
    if (exe == "?") {
        gtk_widget_set_sensitive(allow_forever, FALSE);
        gtk_widget_set_sensitive(allow_global, FALSE);
        gtk_widget_set_sensitive(deny_forever, FALSE);
        gtk_widget_set_tooltip_text(allow_forever, "A permanent rule needs a resolved executable path");
        gtk_widget_set_tooltip_text(allow_global, "A permanent rule needs a resolved executable path");
        gtk_widget_set_tooltip_text(deny_forever, "A permanent rule needs a resolved executable path");
    }
    for (auto *choice : {deny_forever, allow_forever, allow_global}) {
        gtk_widget_set_hexpand(choice, TRUE);
        append(saved, choice);
    }
    append(body, saved);
    auto *warning = label("A program-wide rule covers every destination, port and protocol. Other apps that control an allowed program can inherit its access.", "caption");
    gtk_label_set_wrap(GTK_LABEL(warning), TRUE);
    append(body, warning);

    // Keep the initial keyboard focus away from all five decisions.
    gtk_widget_set_focusable(body, TRUE);
    gtk_window_set_focus(GTK_WINDOW(dlg), body);
    gtk_window_present(GTK_WINDOW(dlg));
    gtk_label_select_region(GTK_LABEL(target), 0, 0);
}

// ---------------------------------------------------------------------------
// Daemon socket I/O
// ---------------------------------------------------------------------------
static void dispatch(App *app, const std::string &line) {
    // Posture frames share this socket; hand them straight to the Posture page.
    if (line.compare(0, 6, "PBEGIN") == 0 || line.compare(0, 8, "PFINDING") == 0 ||
        line.compare(0, 4, "PEND") == 0 || line == "PALERTRESET" ||
        line.compare(0, 7, "PALERT\t") == 0) {
        posture_on_line(line);
        return;
    }

    auto f = split_tabs(line);
    if (f.empty()) return;

    const auto rule_result = app->rule_parser.consume(line);
    if (rule_result != sentinel_rule_snapshot::Result::NotFrame) {
        if (rule_result == sentinel_rule_snapshot::Result::Complete)
            render_rules(app);
        else if (rule_result == sentinel_rule_snapshot::Result::Progress && f[0] == "RULESBEGIN")
            show_rule_message(app, "Loading rules…");
        else if (rule_result == sentinel_rule_snapshot::Result::Rejected)
            show_rule_message(app, "Invalid or incomplete rule snapshot rejected.");
        return;
    }

    if (f[0] == "ASK" && f.size() >= 8) {
        show_prompt(app, (guint)strtoul(f[1].c_str(), nullptr, 10),
                    f[2], f[3], f[4], f[5], f[6], f[7],
                    f.size() >= 9 ? f[8] : "?", f.size() >= 10 ? f[9] : "proc",
                    f.size() >= 11 ? sentinel_b64::decode(f[10]) : std::string(),
                    f.size() >= 12 ? sentinel_b64::decode(f[11]) : std::string(),
                    f.size() >= 13 ? f[12] : std::string(),
                    f.size() >= 14 ? f[13] : std::string(),
                    f.size() >= 15 ? f[14] : "unavailable",
                    f.size() >= 16 ? f[15] : "-",
                    f.size() >= 17 ? f[16] : "-",
                    f.size() >= 18 ? f[17] : "optional");
    } else if (f[0] == "EVENT" && f.size() >= 6) {
        if (f.size() >= 7) {
            guint id = (guint)strtoul(f[6].c_str(), nullptr, 10);
            auto prompt = app->prompts.find(id);
            if (id && prompt != app->prompts.end()) {
                GtkWidget *dlg = prompt->second;
                app->prompts.erase(prompt);
                g_object_set_data(G_OBJECT(dlg), "answered", GINT_TO_POINTER(1));
                gtk_window_destroy(GTK_WINDOW(dlg));
            }
        }
        const bool allowed = f[1] == "allow";
        if (allowed) ++app->allowed; else ++app->denied;
        log_append(app, allowed ? "Allowed" : "Denied", f[2], endpoint(f[3], f[4]), f[5]);
    } else if (f[0] == "RULERESULT" && f.size() >= 4) {
        const bool ok = f[2] == "ok";
        const std::string detail = sentinel_b64::decode(f[3]);
        log_append(app, ok ? "Rule" : "Error", "Rule update", "—", detail);
        if (!ok) {
            GtkAlertDialog *d = gtk_alert_dialog_new("%s", detail.c_str());
            gtk_alert_dialog_show(d, app->window ? GTK_WINDOW(app->window) : nullptr);
            g_object_unref(d);
        }
    }
}

// The daemon always sends HELLO, then its own rule snapshot and posture
// replay. Keep the activity history, but never carry live commands, partial
// input or actionable rule rows across this boundary.
static void end_session(App *app) {
    if (app->sock_fd >= 0) close(app->sock_fd);
    app->sock_fd = -1;
    app->io_source = 0;
    if (app->session_token) {
        g_cancellable_cancel(app->session_token);
        g_clear_object(&app->session_token);
    }
    close_all_prompts(app);
    app->rx.clear();
    app->rule_parser.reset();
    set_rule_actions(app, false);
    show_rule_message(app, "Waiting for sentinel-daemon…");
    posture_set_connected(false);
    set_status(app, "Reconnecting…", "bad");
}

static void schedule_retry(App *app) {
    if (app->retry_source) return;
    app->retry_source = g_timeout_add_seconds(2, [](gpointer data) -> gboolean {
        auto *app = static_cast<App *>(data);
        if (!connect_daemon(app)) return G_SOURCE_CONTINUE;
        app->retry_source = 0;
        return G_SOURCE_REMOVE;
    }, app);
}

static bool receive_line(App *app, const std::string &line) {
    if (!app->session_token) {
        if (line.compare(0, 6, "HELLO\t") != 0 || line.size() == 6 ||
            line.find('\t', 6) != std::string::npos) return false;
        app->session_token = g_cancellable_new();
        set_status(app, "Daemon connected", "ok");
        posture_set_connected(true);
        set_rule_actions(app, true);
        show_rule_message(app, "Loading rules…");
        return true;
    }
    if (line.compare(0, 6, "HELLO\t") == 0) return false;
    dispatch(app, line);
    return true;
}

static gboolean on_sock_readable(gint fd, GIOCondition cond, gpointer data) {
    auto *app = static_cast<App *>(data);
    if (fd != app->sock_fd) return G_SOURCE_REMOVE;
    if (cond & G_IO_IN) {
        char buf[4096];
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) return G_SOURCE_CONTINUE;
        if (n > 0 && !memchr(buf, 0, size_t(n)) && app->rx.size() + size_t(n) <= (4u << 20)) {
            app->rx.append(buf, n);
            size_t start = 0, nl;
            while ((nl = app->rx.find('\n', start)) != std::string::npos) {
                if (!receive_line(app, app->rx.substr(start, nl - start))) break;
                start = nl + 1;
            }
            if (nl == std::string::npos) {
                app->rx.erase(0, start);
                return G_SOURCE_CONTINUE;
            }
        }
    }
    end_session(app);
    schedule_retry(app);
    return G_SOURCE_REMOVE;
}

static bool connect_daemon(App *app) {
    if (app->sock_fd >= 0) return true;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct sockaddr_un a; memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SENTINEL_SOCK, sizeof(a.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { close(fd); return false; }
    app->sock_fd = fd;
    app->io_source = g_unix_fd_add(fd, (GIOCondition)(G_IO_IN | G_IO_HUP | G_IO_ERR),
                                   on_sock_readable, app);
    set_status(app, "Connecting…", "pending");
    return true;
}

// ---------------------------------------------------------------------------
// The widget builder has no transport side effects. The controller starts its
// authenticated connection after every consumer of daemon frames is ready.
GtkWidget *firewall_build(GtkWindow *parent, GtkWidget *status) {
    using namespace ui;
    App *app = &g_fw;
    app->window = GTK_WIDGET(parent);
    app->status_lbl = status;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 14, "page");
    auto *tabs = gtk_stack_new();
    app->tabs = tabs;
    gtk_stack_set_transition_type(GTK_STACK(tabs), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(tabs), 100);
    auto *bar = box(GTK_ORIENTATION_HORIZONTAL, 14);
    auto *switcher = style(gtk_stack_switcher_new(), "tabs");
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(switcher), GTK_STACK(tabs));
    append(bar, switcher);
    auto *spacer = box(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(spacer, TRUE);
    append(bar, spacer);
    auto *search = style(gtk_search_entry_new(), "search-field");
    g_object_set(search, "placeholder-text", "Search activity and rules", nullptr);
    gtk_widget_set_size_request(search, 248, -1);
    append(bar, search);
    append(root, bar);
    gtk_stack_add_titled(GTK_STACK(tabs), activity_page(app), "activity", "Activity");

    auto *rules_page = box(GTK_ORIENTATION_VERTICAL, 0, "panel");
    auto *toolbar = box(GTK_ORIENTATION_HORIZONTAL, 8, "panel-toolbar");
    append(toolbar, panel_title("list", "Saved rules"));
    app->allow_prog = button("check", "Allow globally…", "allow");
    gtk_widget_set_tooltip_text(app->allow_prog,
        "Advanced delegatable capability: allow every destination, port and "
        "protocol for this executable and programs that invoke or control it");
    g_signal_connect(app->allow_prog, "clicked", G_CALLBACK(on_allow_prog_clicked), app);
    app->block_prog = button("block", "Block a program…", "deny");
    g_signal_connect(app->block_prog, "clicked", G_CALLBACK(on_block_prog_clicked), app);
    app->reload = button("refresh", "Reload");
    g_signal_connect(app->reload, "clicked", G_CALLBACK(on_reload_clicked), app);
    append(toolbar, app->allow_prog);
    append(toolbar, app->block_prog);
    append(toolbar, app->reload);
    app->rules_box = gtk_list_box_new();
    auto *list = GTK_LIST_BOX(app->rules_box);
    gtk_list_box_set_selection_mode(list, GTK_SELECTION_NONE);
    gtk_list_box_set_filter_func(list, +[](GtkListBoxRow *row, gpointer data) -> gboolean {
        auto *app = static_cast<App *>(data);
        auto *child = gtk_list_box_row_get_child(row);
        const auto *text = (const char *)g_object_get_data(G_OBJECT(child), "rule-text");
        return !text || app->query.empty() || g_str_match_string(app->query.c_str(), text, TRUE);
    }, app, nullptr);
    gtk_list_box_set_placeholder(list, label("No matching rules", "placeholder"));
    g_signal_connect(search, "search-changed", G_CALLBACK(+[](GtkSearchEntry *entry, gpointer data) {
        auto *app = static_cast<App *>(data);
        app->query = gtk_editable_get_text(GTK_EDITABLE(entry));
        gtk_adjustment_set_value(app->scroll_position, 0.);
        gtk_filter_changed(GTK_FILTER(app->filter), GTK_FILTER_CHANGE_DIFFERENT);
        refresh_events(G_LIST_MODEL(app->filtered), 0, 0, 0, app);
        gtk_list_box_invalidate_filter(GTK_LIST_BOX(app->rules_box));
    }), app);
    append(rules_page, toolbar);
    append(rules_page, scroll(app->rules_box));
    gtk_stack_add_titled(GTK_STACK(tabs), rules_page, "rules", "Rules");
    gtk_widget_set_vexpand(tabs, TRUE);
    append(root, tabs);
    auto *scope = box(GTK_ORIENTATION_HORIZONTAL, 8, "caption");
    append(scope, icon("info", 16));
    auto *boundary = label("Host traffic only. Forwarded VM and container traffic and separate network namespaces are excluded. Local proxies appear as the originator.");
    gtk_label_set_wrap(GTK_LABEL(boundary), TRUE);
    append(scope, boundary);
    append(root, scope);
    set_rule_actions(app, false);
    show_rule_message(app, "Waiting for sentinel-daemon…");
    return root;
}

void firewall_start() {
    auto *app = &g_fw;
    if (!connect_daemon(app)) {
        set_status(app, "Reconnecting…", "bad");
        schedule_retry(app);
    }
}
