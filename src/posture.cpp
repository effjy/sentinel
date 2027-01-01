// posture.cpp — Sentinel's live security-posture page (ported from Envision and
// turned real-time).
//
// Unlike Envision's one-shot scan, this page is *fed* by sentinel-daemon, which
// re-runs the full posture scan on an interval. Each scan arrives as a framed
// snapshot (PBEGIN .. PFINDING* .. PEND) that rebuilds the findings list, and
// the daemon also pushes PALERT lines for anything that changed since the last
// scan — those stream into a live "Changes" feed so a newly-opened port or a
// failed service shows up the moment it happens.
//
// firewall.cpp owns the daemon socket and forwards posture lines here via
// posture_on_line(); the "Scan now" button asks for an immediate scan through
// daemon_send("SCANNOW").
//
// Author: Jean-Francois Lachance-Caumartin

#include <gtk/gtk.h>
#include <sys/utsname.h>

#include <cstdio>
#include <algorithm>
#include <string>
#include <vector>

#include "sentinel.h"
#include "sentinel_proto.h"
#include "scan.hpp"
#include "ui_theme.h"

#include "posture_snapshot.hpp"

// ---------------------------------------------------------------------------
// Page state (one instance)
// ---------------------------------------------------------------------------
struct Post {
    GtkWidget *window      = nullptr;   // top-level, for dialogs
    GtkWidget *count_lbl[5]= {nullptr,nullptr,nullptr,nullptr,nullptr};
    GtkWidget *filter[5] = {};
    GtkWidget *filter_lbl = nullptr;
    int selected = -1;
    GtkWidget *scanned_lbl = nullptr;
    GtkWidget *findings_box= nullptr;   // GtkListBox of expanders
    GtkWidget *changes_box = nullptr;   // GtkListBox of change alerts
    GtkWidget *pdf_btn     = nullptr;
    GtkWidget *txt_btn     = nullptr;

    sentinel_posture::Snapshot current;
    sentinel_posture::Parser parser;
    GtkWidget *scan_btn = nullptr;
    GtkWidget *spinner = nullptr, *clock = nullptr;
    bool connected = false, current_session = false;
    bool exporting_pdf = false;
    guint scan_timeout = 0;
    std::string feedback;
    bool changes_seen = false;
};

static Post g_po;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
static std::vector<std::string> split_tabs(const char *s) {
    std::vector<std::string> out; std::string cur;
    for (const char *p = s; *p; ++p) { if (*p == '\t') { out.push_back(cur); cur.clear(); } else cur += *p; }
    out.push_back(cur);
    return out;
}

static constexpr const char *severity_labels[] = {"OK", "Low", "Medium", "High", "Critical"};
static constexpr const char *severity_classes[] = {"sev-ok", "sev-low", "sev-medium", "sev-high", "sev-critical"};

static GtkWidget *severity_badge(int sev, bool change = false) {
    auto *tag = ui::label(change && sev == SEV_OK ? "Cleared" : severity_labels[sev], "badge");
    gtk_widget_set_valign(tag, GTK_ALIGN_CENTER);
    gtk_label_set_xalign(GTK_LABEL(tag), .5);
    gtk_widget_set_size_request(tag, 52, -1);
    return ui::style(tag, severity_classes[sev]);
}

static GtkWidget *prose(const std::string &value, const char *css) {
    auto *line = ui::label(value.c_str(), css);
    gtk_label_set_wrap(GTK_LABEL(line), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(line), PANGO_WRAP_WORD_CHAR);
    return line;
}

// Findings list — one expander per finding, most severe first
// ---------------------------------------------------------------------------
static void clear_box(GtkWidget *box) {
    GtkWidget *c;
    while ((c = gtk_widget_get_first_child(box)))
        gtk_list_box_remove(GTK_LIST_BOX(box), c);
}

static GtkWidget *detail_label(const char *prefix, const std::string &body, bool mono) {
    GtkWidget *l = gtk_label_new(nullptr);
    char *esc = g_markup_escape_text(body.c_str(), -1);
    std::string m = std::string("<b>") + prefix + "</b> ";
    if (mono) m += std::string("<tt>") + esc + "</tt>"; else m += esc;
    gtk_label_set_markup(GTK_LABEL(l), m.c_str());
    g_free(esc);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_label_set_selectable(GTK_LABEL(l), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(l), PANGO_WRAP_WORD_CHAR);
    return l;
}

static void rebuild_findings(Post *p) {
    using namespace ui;
    clear_box(p->findings_box);
    gtk_label_set_text(GTK_LABEL(p->filter_lbl),
        p->selected >= 0 ? severity_labels[p->selected] : "All severities");
    for (int sev = SEV_CRITICAL; sev >= SEV_OK; sev--) {
        if (p->selected >= 0 && p->selected != sev) continue;
        for (const auto &f : p->current.findings) {
            if (f.sev != sev) continue;
            auto *header = box(GTK_ORIENTATION_HORIZONTAL, 11);
            append(header, severity_badge(sev));
            auto *text = box(GTK_ORIENTATION_VERTICAL, 3);
            append(text, prose(f.title, "program"));
            append(text, prose(f.cat, "caption"));
            append(header, text);
            auto *exp = style(gtk_expander_new(nullptr), "finding");
            gtk_expander_set_label_widget(GTK_EXPANDER(exp), header);
            auto *body = box(GTK_ORIENTATION_VERTICAL, 8, "finding-body");
            if (!f.detail.empty())
                gtk_box_append(GTK_BOX(body), detail_label("Observed:", f.detail, false));
            if (!f.suggest.empty())
                gtk_box_append(GTK_BOX(body), detail_label("Advice:", f.suggest, false));
            if (!f.fix.empty())
                gtk_box_append(GTK_BOX(body), detail_label("Fix:", f.fix, true));
            gtk_expander_set_child(GTK_EXPANDER(exp), body);

            gtk_list_box_append(GTK_LIST_BOX(p->findings_box), exp);
        }
    }
    if (!gtk_widget_get_first_child(p->findings_box)) {
        const char *message = p->current.scanned_at.empty() ? "Waiting for the first posture scan…"
                                                   : "No findings at this severity.";
        gtk_list_box_append(GTK_LIST_BOX(p->findings_box), label(message, "placeholder"));
    }
}

static void update_summary(Post *p) {
    for (int i = 0; i < 5; i++)
        gtk_label_set_text(GTK_LABEL(p->count_lbl[i]),
            p->current.scanned_at.empty() ? "—" : std::to_string(p->current.counts[i]).c_str());
    const bool have_scan = !p->current.scanned_at.empty();
    const bool busy = p->scan_timeout != 0;
    std::string when = p->feedback;
    if (!p->connected) when = "Offline";
    else if (!p->current_session && when.empty()) when = "Waiting for a scan";
    if (have_scan) {
        if (!when.empty()) when += "   ·   ";
        when += "Last scan   " + p->current.scanned_at;
    }
    gtk_label_set_text(GTK_LABEL(p->scanned_lbl), when.c_str());
    gtk_widget_set_tooltip_text(p->scanned_lbl, when.c_str());
    gtk_widget_set_visible(p->clock, !busy);
    gtk_widget_set_visible(p->spinner, busy);
    gtk_spinner_set_spinning(GTK_SPINNER(p->spinner), busy);
    gtk_widget_set_sensitive(p->scan_btn, p->connected && !busy);
    gtk_widget_set_sensitive(p->pdf_btn, have_scan && !p->exporting_pdf);
    gtk_widget_set_sensitive(p->txt_btn, have_scan);
}

static void finish_wait(Post *p, const char *feedback) {
    if (p->scan_timeout) g_source_remove(p->scan_timeout);
    p->scan_timeout = 0;
    p->feedback = feedback;
    update_summary(p);
}

static gboolean scan_timed_out(gpointer data) {
    auto *p = static_cast<Post *>(data);
    p->scan_timeout = 0;
    p->parser.reset();
    finish_wait(p, "No complete scan received. Retry.");
    return G_SOURCE_REMOVE;
}

static void await_scan(Post *p, const char *feedback) {
    if (!p->scan_timeout)
        p->scan_timeout = g_timeout_add_seconds(90, scan_timed_out, p);
    p->feedback = feedback;
    update_summary(p);
}

void posture_set_connected(bool connected) {
    auto *p = &g_po;
    p->connected = connected;
    p->current_session = false;
    p->parser.reset();
    // A completed report remains available for local export, with its date.
    finish_wait(p, "");
}

// Live "Changes" feed (PALERT)
// ---------------------------------------------------------------------------
static void changes_add(Post *p, int sev, const std::string &cat, const std::string &title,
                         const std::string &detail = "", time_t occurred_at = 0) {
    if (!p->changes_seen) {        // drop the placeholder on first real alert
        clear_box(p->changes_box);
        p->changes_seen = true;
    }
    char ts[16];
    { time_t now = occurred_at > 0 ? occurred_at : time(nullptr);
      struct tm tm; localtime_r(&now, &tm);
      strftime(ts, sizeof(ts), "%H:%M:%S", &tm); }

    using namespace ui;
    auto *row = box(GTK_ORIENTATION_VERTICAL, 5, "change");
    auto *meta = box(GTK_ORIENTATION_HORIZONTAL, 8);
    append(meta, severity_badge(sev, true));
    auto *time_label = style(label(ts, "mono"), "caption");
    gtk_label_set_xalign(GTK_LABEL(time_label), 1.);
    gtk_widget_set_hexpand(time_label, TRUE);
    append(meta, time_label);
    append(row, meta);
    append(row, prose(title, "program"));
    append(row, prose(cat, "caption"));
    if (!detail.empty()) append(row, prose(detail, "muted"));
    gtk_list_box_insert(GTK_LIST_BOX(p->changes_box), row, 0);   // newest on top
    constexpr int max_change_rows = 500;
    int count = 0;
    for (GtkWidget *child = gtk_widget_get_first_child(p->changes_box);
         child; child = gtk_widget_get_next_sibling(child))
        ++count;
    while (count-- > max_change_rows) {
        GtkWidget *last = gtk_widget_get_last_child(p->changes_box);
        if (!last) break;
        gtk_list_box_remove(GTK_LIST_BOX(p->changes_box), last);
    }
}

// ---------------------------------------------------------------------------
// Wire handler — called by firewall.cpp for every posture line
// ---------------------------------------------------------------------------
void posture_on_line(const std::string &line) {
    Post *p = &g_po;
    if (!p->findings_box) return;

    if (line == "PALERTRESET") {
        clear_box(p->changes_box);
        p->changes_seen = false;
        GtkWidget *row = gtk_label_new("No posture changes recorded yet.");
        gtk_widget_add_css_class(row, "placeholder");
        gtk_list_box_append(GTK_LIST_BOX(p->changes_box), row);
    } else if (line.compare(0, 7, "PALERT\t") == 0) {
        auto f = split_tabs(line.c_str() + 7); // sev, cat, title, detail, [epoch]
        if (f.size() >= 3)
            changes_add(p, std::clamp(atoi(f[0].c_str()),
                                      static_cast<int>(SEV_OK),
                                      static_cast<int>(SEV_CRITICAL)),
                        sentinel_b64::decode(f[1]), sentinel_b64::decode(f[2]),
                        f.size() >= 4 ? sentinel_b64::decode(f[3]) : std::string(),
                        f.size() >= 5 ? static_cast<time_t>(g_ascii_strtoll(
                                                f[4].c_str(), nullptr, 10)) : 0);
    } else {
        using sentinel_posture::Result;
        const auto result = p->parser.consume(line, p->current);
        if (result == Result::Rejected) {
            finish_wait(p, "Incomplete scan discarded");
        } else if (result == Result::Complete) {
            p->current_session = true;
            rebuild_findings(p);
            finish_wait(p, "");
        } else if (line.compare(0, 7, "PBEGIN\t") == 0) {
            await_scan(p, "Receiving findings…");
        }
    }
}

// ---------------------------------------------------------------------------
// Export — reconstruct a ScanReport from the live findings and reuse report.cpp
// ---------------------------------------------------------------------------
static ScanReport *make_report(Post *p, std::vector<Finding> &storage) {
    storage.clear();
    storage.reserve(p->current.findings.size());
    GPtrArray *items = g_ptr_array_new();     // no free func: points into `storage`
    for (auto &f : p->current.findings) {
        Finding fd;
        fd.category    = const_cast<char *>(f.cat.c_str());
        fd.title       = const_cast<char *>(f.title.c_str());
        fd.severity    = (Severity)f.sev;
        fd.detail      = const_cast<char *>(f.detail.c_str());
        fd.suggestion  = const_cast<char *>(f.suggest.c_str());
        fd.fix_command = f.fix.empty() ? nullptr : const_cast<char *>(f.fix.c_str());
        storage.push_back(fd);
    }
    for (Finding &fd : storage) g_ptr_array_add(items, &fd);

    ScanReport *r = g_new0(ScanReport, 1);
    r->items = items;
    for (int i = 0; i < 5; i++) r->counts[i] = p->current.counts[i];
    r->hostname   = g_strdup(g_get_host_name());
    struct utsname un; r->kernel = g_strdup(uname(&un) == 0 ? un.release : "");
    char *os = nullptr; gsize len = 0;
    if (g_file_get_contents("/etc/os-release", &os, &len, nullptr) && os) {
        char *pp = strstr(os, "PRETTY_NAME=");
        std::string pretty;
        if (pp) { pp += 12; if (*pp=='"') pp++; while (*pp && *pp!='"' && *pp!='\n') pretty += *pp++; }
        r->os_pretty = g_strdup(pretty.c_str());
        g_free(os);
    } else r->os_pretty = g_strdup("");
    r->scanned_at = g_strdup(p->current.scanned_at.c_str());
    r->is_root = TRUE;            // the daemon scans as root
    return r;
}

static void free_report(ScanReport *r) {
    g_ptr_array_unref(r->items);   // no element destroy function, storage owns the findings
    g_free(r->hostname); g_free(r->os_pretty); g_free(r->kernel); g_free(r->scanned_at);
    g_free(r);
}

static void show_msg(Post *p, const char *m) {
    GtkAlertDialog *d = gtk_alert_dialog_new("%s", m);
    gtk_alert_dialog_show(d, p->window ? GTK_WINDOW(p->window) : nullptr);
    g_object_unref(d);
}

static void on_save_pdf_ready(GObject *src, GAsyncResult *res, gpointer data) {
    Post *p = (Post *)data;
    GError *err = nullptr;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, &err);
    if (!f) { if (err) g_error_free(err); return; }
    char *path = g_file_get_path(f); g_object_unref(f);
    if (!path) return;
    if (!g_str_has_suffix(path, ".pdf")) { char *q = g_strconcat(path, ".pdf", nullptr); g_free(path); path = q; }

    std::vector<Finding> storage;
    ScanReport *r = make_report(p, storage);
    char *tex = report_to_latex(r);
    free_report(r);

    struct PdfJob {
        Post *post;
        std::string path;
        std::string latex;
    };
    struct PdfResult {
        bool ok;
        std::string path;
        std::string error;
    };
    PdfJob *job = new PdfJob{p, path, tex ? tex : ""};
    g_free(tex);
    g_free(path);
    p->exporting_pdf = true;
    update_summary(p);

    GTask *task = g_task_new(nullptr, nullptr,
        [](GObject *, GAsyncResult *result, gpointer user) {
            Post *post = static_cast<Post *>(user);
            GError *task_error = nullptr;
            PdfResult *finished = static_cast<PdfResult *>(
                g_task_propagate_pointer(G_TASK(result), &task_error));
            post->exporting_pdf = false;
            update_summary(post);
            if (task_error) {
                show_msg(post, task_error->message);
                g_error_free(task_error);
                return;
            }
            if (!finished) {
                show_msg(post, "PDF generation failed.");
                return;
            }
            char *message = finished->ok
                ? g_strdup_printf("PDF saved to:\n%s", finished->path.c_str())
                : g_strdup_printf("Could not create PDF.\n%s",
                                  finished->error.empty() ? "Unknown error"
                                                          : finished->error.c_str());
            show_msg(post, message);
            g_free(message);
            delete finished;
        }, p);
    g_task_set_task_data(task, job,
                         [](gpointer value) { delete static_cast<PdfJob *>(value); });
    g_task_run_in_thread(task,
        [](GTask *running, gpointer, gpointer task_data, GCancellable *) {
            PdfJob *work = static_cast<PdfJob *>(task_data);
            char *error = nullptr;
            const gboolean ok = report_write_pdf(work->latex.c_str(),
                                                 work->path.c_str(), &error);
            PdfResult *result = new PdfResult{
                ok != FALSE, work->path, error ? error : ""
            };
            g_free(error);
            g_task_return_pointer(running, result, nullptr);
        });
    g_object_unref(task);
}

static void on_save_txt_ready(GObject *src, GAsyncResult *res, gpointer data) {
    Post *p = (Post *)data;
    GError *err = nullptr;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, &err);
    if (!f) { if (err) g_error_free(err); return; }
    char *path = g_file_get_path(f); g_object_unref(f);
    if (!path) return;

    std::vector<Finding> storage;
    ScanReport *r = make_report(p, storage);
    char *txt = report_to_text(r);
    GError *werr = nullptr;
    if (!g_file_set_contents(path, txt, -1, &werr)) {
        show_msg(p, werr ? werr->message : "write failed");
        if (werr) g_error_free(werr);
    }
    g_free(txt); free_report(r); g_free(path);
}

static GtkFileDialog *save_dialog(const char *title, const char *name) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    gtk_file_dialog_set_initial_name(d, name);
    GFile *folder = g_file_new_for_path(g_get_home_dir());
    gtk_file_dialog_set_initial_folder(d, folder);
    g_object_unref(folder);
    return d;
}

static void on_pdf_clicked(GtkButton *, gpointer data) {
    Post *p = (Post *)data;
    if (p->current.scanned_at.empty()) return;
    GtkFileDialog *d = save_dialog("Save posture report as PDF", "sentinel-posture.pdf");
    gtk_file_dialog_save(d, p->window ? GTK_WINDOW(p->window) : nullptr, nullptr, on_save_pdf_ready, p);
    g_object_unref(d);
}

static void on_txt_clicked(GtkButton *, gpointer data) {
    Post *p = (Post *)data;
    if (p->current.scanned_at.empty()) return;
    GtkFileDialog *d = save_dialog("Save posture report as text", "sentinel-posture.txt");
    gtk_file_dialog_save(d, p->window ? GTK_WINDOW(p->window) : nullptr, nullptr, on_save_txt_ready, p);
    g_object_unref(d);
}

static void on_scan_now(GtkButton *, gpointer data) {
    auto *p = static_cast<Post *>(data);
    if (!p->connected || p->scan_timeout) return;
    // SCANNOW has no request ID or acknowledgement. Wait for a *complete*
    // report, including a scan the monitor had already started.
    if (daemon_send("SCANNOW")) await_scan(p, "Scan requested…");
    else finish_wait(p, "Scan request failed");
}

// ---------------------------------------------------------------------------
// Selection narrows the findings view only. Reports always use the full scan.
static void on_severity_toggled(GtkToggleButton *button, gpointer data) {
    auto *p = static_cast<Post *>(data);
    int index = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button), "severity"));
    if (gtk_toggle_button_get_active(button)) {
        int previous = p->selected;
        p->selected = index;
        if (previous >= 0 && previous != index)
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(p->filter[previous]), FALSE);
    } else {
        if (p->selected != index) return;
        p->selected = -1;
    }
    rebuild_findings(p);
}

GtkWidget *posture_build(GtkWindow *parent) {
    using namespace ui;
    auto *p = &g_po;
    p->window = GTK_WIDGET(parent);
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *tools = box(GTK_ORIENTATION_HORIZONTAL, 9);
    p->clock = style(icon("clock", 17), "caption");
    p->spinner = style(gtk_spinner_new(), "accent");
    append(tools, p->clock);
    append(tools, p->spinner);
    p->scanned_lbl = label("", "muted");
    gtk_label_set_ellipsize(GTK_LABEL(p->scanned_lbl), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(p->scanned_lbl, TRUE);
    append(tools, p->scanned_lbl);
    p->pdf_btn = button("save", "Save PDF");
    gtk_widget_set_sensitive(p->pdf_btn, FALSE);
    g_signal_connect(p->pdf_btn, "clicked", G_CALLBACK(on_pdf_clicked), p);
    p->txt_btn = button("save", "Save text");
    gtk_widget_set_sensitive(p->txt_btn, FALSE);
    g_signal_connect(p->txt_btn, "clicked", G_CALLBACK(on_txt_clicked), p);
    p->scan_btn = button("scan", "Scan now", "primary");
    g_signal_connect(p->scan_btn, "clicked", G_CALLBACK(on_scan_now), p);
    append(tools, p->pdf_btn);
    append(tools, p->txt_btn);
    append(tools, p->scan_btn);
    append(root, tools);

    auto *counts = box(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_box_set_homogeneous(GTK_BOX(counts), TRUE);
    for (int i = SEV_CRITICAL; i >= SEV_OK; --i) {
        auto *filter = style(gtk_toggle_button_new(), "severity-filter");
        p->filter[i] = filter;
        auto *row = box(GTK_ORIENTATION_HORIZONTAL, 8);
        append(row, style(label("●"), severity_classes[i]));
        auto *name = label(severity_labels[i], "muted");
        gtk_widget_set_hexpand(name, TRUE);
        append(row, name);
        p->count_lbl[i] = style(label("—", "severity-total"), severity_classes[i]);
        append(row, p->count_lbl[i]);
        gtk_button_set_child(GTK_BUTTON(filter), row);
        gtk_widget_set_tooltip_text(filter, "Filter findings by severity. Click again to show all.");
        g_object_set_data(G_OBJECT(filter), "severity", GINT_TO_POINTER(i));
        g_signal_connect(filter, "toggled", G_CALLBACK(on_severity_toggled), p);
        append(counts, filter);
    }
    append(root, counts);

    auto *panes = box(GTK_ORIENTATION_HORIZONTAL, 16);
    auto pane = [&](const char *glyph, const char *title, GtkWidget **list) {
        auto *panel = box(GTK_ORIENTATION_VERTICAL, 0, "panel");
        auto *header = box(GTK_ORIENTATION_HORIZONTAL, 6, "panel-toolbar");
        append(header, panel_title(glyph, title));
        if (list == &p->findings_box) {
            p->filter_lbl = label("", "caption");
            append(header, p->filter_lbl);
            gtk_widget_set_hexpand(panel, TRUE);
        } else {
            gtk_widget_set_size_request(panel, 318, -1);
            gtk_widget_set_hexpand(panel, FALSE);
        }
        append(panel, header);
        *list = gtk_list_box_new();
        gtk_list_box_set_selection_mode(GTK_LIST_BOX(*list), GTK_SELECTION_NONE);
        append(panel, scroll(*list));
        append(panes, panel);
    };
    pane("posture", "Findings", &p->findings_box);
    pane("activity", "Live changes", &p->changes_box);
    gtk_list_box_append(GTK_LIST_BOX(p->changes_box),
                        label("No posture changes recorded yet.", "placeholder"));
    append(root, panes);
    update_summary(p);
    rebuild_findings(p);
    return root;
}
