// Exercise the production GTK list, filtering and event dispatcher. No service
// is started and no socket is opened to the installed firewall.
#include "firewall.cpp"
#include <fstream>
#include <ctime>

static double rss_mib() {
    long pages = 0, resident = 0;
    std::ifstream("/proc/self/statm") >> pages >> resident;
    return resident * sysconf(_SC_PAGESIZE) / 1048576.;
}

static void pump(int ms) {
    const gint64 end = g_get_monotonic_time() + 1000 * ms;
    do {
        if (!g_main_context_iteration(nullptr, FALSE)) g_usleep(500);
    } while (g_get_monotonic_time() < end);
}

int main() {
    if (!g_getenv("SENTINEL_UI_TEST")) {
        g_printerr("Use make test-ui for an isolated test display.\n");
        return 2;
    }
    gtk_init();
    ui::apply_theme();
    auto *window = ui::style(gtk_window_new(), "sentinel");
    gtk_window_set_default_size(GTK_WINDOW(window), 1000, 600);
    auto *body = ui::box(GTK_ORIENTATION_VERTICAL, 0);
    auto *status = ui::label("Test");
    ui::append(body, status);
    auto *summary = firewall_summary();
    ui::append(body, summary);
    gtk_widget_set_visible(summary, FALSE);
    auto *fw = firewall_build(GTK_WINDOW(window), status);
    ui::append(body, fw);
    auto *posture = posture_build(GTK_WINDOW(window));
    ui::append(body, posture);
    gtk_widget_set_visible(posture, FALSE);
    gtk_window_set_child(GTK_WINDOW(window), body);
    gtk_window_present(GTK_WINDOW(window));
    pump(180);
    g_assert_true(gtk_widget_get_mapped(g_fw.event_list));

    int fds[2];
    g_assert_cmpint(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds), ==, 0);
    g_fw.sock_fd = fds[0];
    auto feed = [&](const std::string &chunk) {
        g_assert_cmpuint(chunk.size(), <=, 4096);
        g_assert_cmpint(send(fds[1], chunk.data(), chunk.size(), MSG_NOSIGNAL), ==, (ssize_t)chunk.size());
        g_assert_true(on_sock_readable(fds[0], G_IO_IN, &g_fw));
        g_assert_true(g_fw.rx.empty());
    };
    feed("HELLO\t" SENTINEL_VERSION "\nRULESBEGIN\t0\t0\t1\nRULESEND\n");
    const double before = rss_mib();
    const gint64 start = g_get_monotonic_time();
    const clock_t cpu = std::clock();
    double slowest = 0;
    constexpr int events = 10000, batch = 50;
    for (int i = 0; i < events; i += batch) {
        std::string chunk;
        for (int j = i; j < i + batch; ++j) {
            chunk += j % 4 ? "EVENT\tallow\t/usr/bin/client-" : "EVENT\tdeny\t/usr/bin/blocked-";
            chunk += std::to_string(j) + "\t192.0.2.15\t443\trule\t0\n";
        }
        const gint64 tick = g_get_monotonic_time();
        feed(chunk);
        slowest = std::max(slowest, (g_get_monotonic_time() - tick) / 1000.);
        pump(1);
    }
    pump(120);
    const double seconds = (g_get_monotonic_time() - start) / 1e6;
    const double cpu_s = double(std::clock() - cpu) / CLOCKS_PER_SEC;
    const auto after = rss_mib();
    g_assert_cmpuint(g_fw.allowed, ==, 7500);
    g_assert_cmpuint(g_fw.denied, ==, 2500);
    g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(g_fw.events)), ==, 1000);
    g_assert_nonnull(strstr(gtk_string_list_get_string(g_fw.events, 0), "client-9999\t"));
    g_assert_nonnull(strstr(gtk_string_list_get_string(g_fw.events, 999), "blocked-9000\t"));
    auto *adj = g_fw.scroll_position;
    const int h = g_fw.row_height;
    g_print("height %d, viewport %.0f, content %.0f, rows %d\n", h,
            gtk_adjustment_get_page_size(adj), gtk_adjustment_get_upper(adj), g_fw.shown);
    g_assert_cmpint(h, >=, 20);
    g_assert_cmpint(g_fw.shown, >=, 4);
    g_assert_cmpint(g_fw.shown, <, 40);
    g_assert_cmpfloat(gtk_adjustment_get_upper(adj), ==, h * 1000);
    g_assert_cmpint(g_fw.first, ==, 0);
    auto program = [](int index) {
        auto *cell = gtk_widget_get_first_child(g_fw.visible_rows.at(index));
        cell = gtk_widget_get_next_sibling(gtk_widget_get_next_sibling(cell));
        return gtk_label_get_text(GTK_LABEL(gtk_widget_get_first_child(cell)));
    };
    g_assert_cmpstr(program(0), ==, "client-9999");
    gtk_adjustment_set_value(adj, gtk_adjustment_get_upper(adj));
    pump(80);
    g_assert_cmpint(g_fw.first + g_fw.shown, ==, 1000);
    g_assert_cmpstr(program(g_fw.shown - 1), ==, "blocked-9000");
    gtk_adjustment_set_value(adj, 500 * h);
    pump(60);
    g_assert_cmpint(g_fw.first, ==, 499);
    g_assert_cmpstr(program(1), ==, "client-9499");
    gtk_window_set_default_size(GTK_WINDOW(window), 1050, 680);
    pump(80);
    g_assert_cmpfloat(gtk_adjustment_get_upper(adj), ==, h * 1000);
    g_assert_cmpstr(program(1), ==, "client-9499");
    gtk_adjustment_set_value(adj, 0.);
    g_fw.query = "blocked";
    gtk_filter_changed(GTK_FILTER(g_fw.filter), GTK_FILTER_CHANGE_DIFFERENT);
    g_assert_cmpuint(g_list_model_get_n_items(G_LIST_MODEL(g_fw.filtered)), ==, 250);
    g_print("%d decisions, 7500 allowed, 2500 denied, newest 1000 retained, 250 matches\n"
            "wall %.3f s, CPU %.3f s (%.1f%% of one core), RSS %.1f -> %.1f MiB, "
            "longest read callback %.1f ms\n", events, seconds,
            cpu_s, cpu_s * 100 / seconds, before, after, slowest);
    pump(80);
    g_assert_cmpfloat(gtk_adjustment_get_upper(adj), ==, h * 250);
    g_assert_cmpstr(program(0), ==, "blocked-9996");
    g_signal_emit_by_name(g_fw.copy, "clicked");
    char *clipboard = nullptr;
    gdk_clipboard_read_text_async(gtk_widget_get_clipboard(window), nullptr,
        [](GObject *src, GAsyncResult *res, gpointer data) {
            *static_cast<char **>(data) = gdk_clipboard_read_text_finish(GDK_CLIPBOARD(src), res, nullptr);
        }, &clipboard);
    for (int attempt = 0; !clipboard && attempt < 100; ++attempt) pump(5);
    g_assert_nonnull(clipboard);
    g_assert_nonnull(strstr(clipboard, "/usr/bin/blocked-9996"));
    g_assert_nonnull(strstr(clipboard, "/usr/bin/blocked-9000"));
    g_assert_null(strstr(clipboard, "client-"));
    g_assert_cmpint(std::count(clipboard, clipboard + strlen(clipboard), '\n'), ==, 250);
    g_free(clipboard);
    g_fw.query.clear();
    gtk_filter_changed(GTK_FILTER(g_fw.filter), GTK_FILTER_CHANGE_DIFFERENT);
    pump(50);
    gtk_adjustment_set_value(adj, 400 * h);
    pump(50);
    std::string anchor = program(1);
    feed("EVENT\tallow\t/usr/bin/last\t2001:db8::1\t443\trule\t0\n");
    pump(120);
    g_assert_cmpstr(program(1), ==, anchor.c_str());
    gtk_adjustment_set_value(adj, 0);
    pump(50);
    g_assert_cmpstr(program(0), ==, "last");
    g_print("Scroll, resize, filtered clipboard and live insertion passed\n");
    end_session(&g_fw);
    close(fds[1]);
    gtk_window_destroy(GTK_WINDOW(window));
}
