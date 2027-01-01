// GTK regression tests for the unprivileged controller. A local socket pair
// supplies frames and captures requests. Do not start the tray or daemon.
#include "firewall.cpp"
#include "posture.cpp"

static int peer = -1;

static void open_pair() {
    int fds[2];
    g_assert_cmpint(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds), ==, 0);
    g_fw.sock_fd = fds[0];
    peer = fds[1];
}

static void feed(const std::string &data) {
    g_assert_cmpuint(data.size(), <=, 4096);
    g_assert_cmpint(send(peer, data.data(), data.size(), MSG_NOSIGNAL), ==, (ssize_t)data.size());
    g_assert_true(on_sock_readable(g_fw.sock_fd, G_IO_IN, &g_fw));
}

static void drop() {
    close(peer);
    peer = -1;
    g_assert_false(on_sock_readable(g_fw.sock_fd, G_IO_HUP, &g_fw));
    // The tests themselves supply the next connection.
    g_assert_cmpuint(g_fw.retry_source, !=, 0);
    g_source_remove(g_fw.retry_source);
    g_fw.retry_source = 0;
}

static GtkWidget *find_button(GtkWidget *widget, const char *label) {
    if (GTK_IS_BUTTON(widget) && !g_strcmp0(gtk_button_get_label(GTK_BUTTON(widget)), label))
        return widget;
    for (auto *w = gtk_widget_get_first_child(widget); w; w = gtk_widget_get_next_sibling(w))
        if (auto *found = find_button(w, label)) return found;
    return nullptr;
}

static void controls(bool enabled) {
    for (auto *w : {g_fw.allow_prog, g_fw.block_prog, g_fw.reload, g_po.scan_btn})
        g_assert_cmpint(gtk_widget_is_sensitive(w), ==, enabled);
}

static void check_previous_export() {
    std::vector<Finding> storage;
    auto *report = make_report(&g_po, storage);
    g_assert_cmpstr(report->scanned_at, ==, "first");
    g_assert_cmpint(report->counts[0], ==, 1);
    g_assert_cmpint(report->counts[3], ==, 0);
    g_assert_cmpuint(report->items->len, ==, 1);
    auto *txt = report_to_text(report);
    auto *tex = report_to_latex(report);
    for (auto *rendered : {txt, tex}) {
        g_assert_nonnull(strstr(rendered, "Original"));
        g_assert_null(strstr(rendered, "Unfinished"));
        g_free(rendered);
    }
    free_report(report);
}

static std::string begin(const char *stamp, const char *counts) {
    return "PBEGIN\t" + sentinel_b64::encode(stamp) + "\t" + counts + "\n";
}

static std::string finding(int severity, const char *title, const char *category = "System") {
    return "PFINDING\t" + std::to_string(severity) + "\t" + sentinel_b64::encode(category) +
           "\t" + sentinel_b64::encode(title) + "\t\t\t\n";
}

int main() {
    if (!g_getenv("SENTINEL_UI_TEST")) {
        g_printerr("Use make test-ui for an isolated test display.\n");
        return 2;
    }
    gtk_init();
    ui::apply_theme();
    auto *window = ui::style(gtk_window_new(), "sentinel");
    auto *body = ui::box(GTK_ORIENTATION_VERTICAL, 0);
    auto *status = ui::label("Test");
    ui::append(body, status);
    ui::append(body, firewall_summary());
    ui::append(body, firewall_build(GTK_WINDOW(window), status));
    ui::append(body, posture_build(GTK_WINDOW(window)));
    gtk_window_set_child(GTK_WINDOW(window), body);
    controls(false);
    g_assert_false(daemon_send("SCANNOW"));
    g_assert_false(gtk_widget_is_sensitive(g_po.pdf_btn));

    const std::string hello = "HELLO\t" SENTINEL_VERSION "\n";
    const std::string path = "/usr/bin/example";
    const auto rule = "RULE\t" + std::string(32, 'a') + "\tdeny\t-\t*\t*\t0\t" +
                      sentinel_b64::encode(path) + "\n";
    const auto rules = "RULESBEGIN\t1\t" + std::to_string(rule.size()) + "\t7\n" + rule;
    open_pair();
    g_assert_false(receive_line(&g_fw, "HELLO\t"));
    g_assert_false(receive_line(&g_fw, "RULESBEGIN\t0\t0\t1"));
    feed(hello.substr(0, 3));
    controls(false);
    feed(hello.substr(3) + rules + "RULESEND\n");
    controls(true);
    g_assert_cmpuint(g_fw.rule_parser.rules.size(), ==, 1);
    auto *row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(g_fw.rules_box), 0);
    g_assert_nonnull(g_object_get_data(G_OBJECT(gtk_list_box_row_get_child(row)), "rule-text"));

    auto *old_forget = find_button(GTK_WIDGET(row), "Forget");
    g_assert_nonnull(old_forget);
    g_object_ref(old_forget);
    feed(begin("first", "1\t0\t0\t0\t0") + finding(0, "Original") + "PEND\n");
    check_previous_export();
    g_assert_true(gtk_widget_is_sensitive(g_po.pdf_btn));
    g_assert_true(gtk_widget_is_sensitive(g_po.txt_btn));
    g_signal_emit_by_name(g_po.scan_btn, "clicked");
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(g_po.scanned_lbl)), "Scan requested"));
    g_assert_true(gtk_spinner_get_spinning(GTK_SPINNER(g_po.spinner)));
    g_assert_false(gtk_widget_is_sensitive(g_po.scan_btn));
    on_scan_now(nullptr, &g_po);
    char message[128]{};
    g_assert_cmpint(recv(peer, message, sizeof(message)-1, MSG_DONTWAIT), ==, 8);
    g_assert_cmpstr(message, ==, "SCANNOW\n");

    const auto second = begin("second", "0\t0\t0\t2\t0") + finding(3, "Unfinished");
    feed(second);
    check_previous_export();
    g_assert_cmpstr(gtk_label_get_text(GTK_LABEL(g_po.count_lbl[3])), ==, "0");
    feed("PEND\n");
    check_previous_export();
    controls(true);
    g_assert_false(gtk_spinner_get_spinning(GTK_SPINNER(g_po.spinner)));
    g_assert_nonnull(strstr(g_po.feedback.c_str(), "discarded"));

    const auto one = begin("partial", "0\t1\t0\t0\t0");
    for (const auto &bad : std::vector<std::string>{
             "PEND\n", "PBEGIN\t!!!!\t0\t0\t0\t0\t0\nPEND\n",
             begin("bad","1x\t0\t0\t0\t0") + finding(0,"bad") + "PEND\n",
             one + finding(2, "Wrong severity") + "PEND\n",
             one + finding(1, "Extra") + finding(1, "Extra") + "PEND\n",
             one + "PFINDING\t1\t!!!!\tYWJj\t\t\t\nPEND\n",
             one + "PFINDING\t1\tYWJj\tAA==\t\t\t\nPEND\n",
             one + "PFINDING\t1\tYWJj\t/w==\t\t\t\nPEND\n",
             one + finding(1, "Snapshot truncated", "Scanner") + "PEND\n"}) {
        feed(bad);
        check_previous_export();
    }
    feed(second);
    g_source_remove(g_po.scan_timeout);
    scan_timed_out(&g_po);
    controls(true);
    g_assert_false(g_po.parser.active());
    check_previous_export();

    auto *token = G_CANCELLABLE(g_object_ref(g_fw.session_token));
    feed("ASK\t32\ttcp\t128\ttest\t/usr/bin/test\t192.0.2.15\t443\n");
    g_assert_cmpuint(g_fw.prompts.size(), ==, 1);
    auto *old_allow = find_button(g_fw.prompts.at(32), "Allow once");
    g_assert_nonnull(old_allow);
    g_object_ref(old_allow);
    feed(second + rules + "RULESE");
    g_assert_cmpstr(g_fw.rx.c_str(), ==, "RULESE");
    drop();
    controls(false);
    g_assert_true(g_cancellable_is_cancelled(token));
    g_assert_true(g_fw.rx.empty());
    g_assert_true(g_fw.prompts.empty());
    g_assert_true(g_fw.rule_parser.rules.empty());
    g_assert_false(g_po.parser.active());
    g_assert_cmpuint(g_po.scan_timeout, ==, 0);
    g_assert_nonnull(strstr(gtk_label_get_text(GTK_LABEL(g_po.scanned_lbl)), "Offline"));
    check_previous_export();
    row = gtk_list_box_get_row_at_index(GTK_LIST_BOX(g_fw.rules_box), 0);
    g_assert_true(GTK_IS_LABEL(gtk_list_box_row_get_child(row)));

    open_pair();
    controls(false);
    feed(hello + "RULESEND\nPEND\n");
    g_assert_true(g_fw.session_token != token);
    g_object_unref(token);
    g_assert_true(g_fw.rule_parser.rules.empty());
    check_previous_export();
    feed("ASK\t32\ttcp\t232\tother\t/usr/bin/other\t192.0.2.16\t443\n");
    g_signal_emit_by_name(old_allow, "clicked");
    g_signal_emit_by_name(old_forget, "clicked");
    g_object_unref(old_allow);
    g_object_unref(old_forget);
    g_assert_cmpint(recv(peer, message, sizeof(message), MSG_DONTWAIT), ==, -1);
    g_assert_cmpint(errno, ==, EAGAIN);
    auto *deny = find_button(g_fw.prompts.at(32), "Deny once");
    g_assert_nonnull(deny);
    g_signal_emit_by_name(deny, "clicked");
    auto reply = recv(peer, message, sizeof(message)-1, MSG_DONTWAIT);
    g_assert_cmpint(reply, >, 0);
    message[reply] = 0;
    g_assert_cmpstr(message, ==, "VERDICT\t32\tdeny\tonce\tsha256\n");
    g_assert_true(g_fw.prompts.empty());
    feed("RULESBEGIN\t0\t0\t8\nRULESEND\n");
    feed(second + begin("third", "0\t0\t0\t0\t1") + finding(4, "New report") + "PEND\n");
    g_assert_cmpuint(g_fw.rule_parser.generation, ==, 8);
    g_assert_cmpstr(g_po.current.scanned_at.c_str(), ==, "third");
    g_assert_cmpint(g_po.current.counts[4], ==, 1);
    g_assert_cmpuint(g_po.current.findings.size(), ==, 1);
    g_assert_cmpstr(g_po.current.findings[0].title.c_str(), ==, "New report");
    controls(true);
    feed(begin("empty", "0\t0\t0\t0\t0") + "PEND\n");
    g_assert_cmpstr(g_po.current.scanned_at.c_str(), ==, "empty");
    g_assert_true(g_po.current.findings.empty());
    shutdown(peer, SHUT_RDWR);
    g_assert_false(daemon_send("SCANNOW"));
    drop();
    gtk_window_destroy(GTK_WINDOW(window));
    g_print("Desktop disconnect, replay, scan feedback, validation and report tests passed\n");
}
