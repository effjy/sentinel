// Standalone, uninstalled GTK preview. Use the real view builders and frame
// parser without running the controller entry point, tray, or firewall_start.
// The production build never includes this translation unit.
#define main sentinel_controller_main
#include "../src/main.cpp"
#undef main
#include "../src/firewall.cpp"
#include "../src/vitals.cpp"

static Shell demo;
static bool fixtures = false;
static bool empty_page = false;
static bool long_form = false;

static void sample_posture() {
    auto encode = [](const char *value) { return sentinel_b64::encode(value); };
    auto finding = [&](int severity, const char *group, const char *name, const char *detail) {
        dispatch(&g_fw, "PFINDING\t" + std::to_string(severity) + "\t" +
            encode(group) + "\t" + encode(name) + "\t" + encode(detail) + "\t" +
            encode("Review this setting against the intended configuration for this machine.") + "\t");
    };
    dispatch(&g_fw, "PBEGIN\t" + encode("Today, 14:32:06") + "\t4\t2\t2\t1\t0");
    finding(3, "Remote access", "SSH permits password authentication", "Password authentication is enabled in this sample.");
    finding(2, "System updates", "Security updates available", "Two packages have updates available.");
    finding(2, "File permissions", "Shared folder writable by all users", "The example shared folder is world-writable.");
    finding(1, "Network", "Additional listening service", "A local development service is listening.");
    finding(1, "System configuration", "Automatic updates are disabled", "Updates are applied manually.");
    finding(0, "Firewall", "Outbound filtering active", "The firewall is configured.");
    finding(0, "Kernel", "Address space randomization enabled", "Randomization is enabled.");
    finding(0, "Access control", "AppArmor profiles loaded", "Profiles are active.");
    finding(0, "Accounts", "No empty passwords found", "The account check passed.");
    dispatch(&g_fw, "PEND");
    auto change = [&](int severity, const char *group, const char *name, const char *detail, int seconds) {
        dispatch(&g_fw, "PALERT\t" + std::to_string(severity) + "\t" + encode(group) +
            "\t" + encode(name) + "\t" + encode(detail) + "\t" + std::to_string(time(nullptr)-seconds));
    };
    change(1, "Network", "Local service started", "A new listener appeared on localhost.", 340);
    change(0, "System services", "Service recovered", "The time synchronization service is running again.", 108);
    change(2, "System updates", "Security updates available", "Two new package updates are ready.", 16);
}

static void sample_rules() {
    std::string body;
    auto rule = [&](char id, const char *path, const char *scope, bool allow, bool pinned) {
        const auto hash = allow ? std::string(64, id) : "-";
        body += "RULE\t" + std::string(32, id) + (allow ? "\tallow\t" : "\tdeny\t") +
                hash + "\t" + scope + "\t" + sentinel_b64::encode(path);
        body += pinned ? "\tmeasured\tsha256\t" + hash + "\tfs-verity-sha256"
                       : "\tnot-enabled\t-\t-\tsha256";
        body += "\t" + hash + "\n";
    };
    rule('a', "/usr/lib/firefox/firefox", "tcp\t192.0.2.84\t443", true, true);
    rule('b', "/opt/example/telemetry-helper", "*\t*\t0", false, false);
    rule('c', "/usr/bin/syncthing", "tcp\t198.51.100.5\t22000", true, false);
    rule('d', "/usr/bin/thunderbird", "tcp\t203.0.113.42\t993", true, false);
    rule('e', "/usr/bin/systemd-resolved", "udp\t192.0.2.53\t53", true, true);
    dispatch(&g_fw, "RULESBEGIN\t5\t" + std::to_string(body.size()) + "\t12");
    std::istringstream in(body);
    std::string line;
    while (std::getline(in, line)) dispatch(&g_fw, line);
    dispatch(&g_fw, "RULESEND");
    g_assert_cmpuint(g_fw.rule_parser.rules.size(), ==, 5);
}

static void sample_activity() {
    const char *events[] = {
        "allow\t/usr/lib/firefox/firefox\t192.0.2.84\t443\tSaved rule",
        "deny\t/opt/example/telemetry-helper\t203.0.113.23\t443\tProgram blocked",
        "allow\t/usr/bin/thunderbird\t203.0.113.42\t993\tSaved rule",
        "allow\t/usr/bin/syncthing\t198.51.100.5\t22000\tSaved rule",
        "allow\t/usr/bin/systemd-resolved\t192.0.2.53\t53\tSaved rule",
        "deny\t/usr/bin/curl\t198.51.100.27\t80\tDenied once",
        "allow\t/usr/lib/firefox/firefox\t192.0.2.12\t443\tAllowed once",
        "allow\t/usr/bin/git\t203.0.113.12\t443\tAllowed once",
        "allow\t/usr/bin/ssh\t2001:db8::4\t22\tAllowed once",
        "allow\t/usr/bin/syncthing\t198.51.100.5\t22000\tSaved rule",
        "allow\t/usr/bin/evince\t203.0.113.17\t443\tAllowed once",
        "allow\t/usr/bin/thunderbird\t203.0.113.42\t993\tSaved rule"
    };
    for (int i = 59; i >= 0; --i) {
        dispatch(&g_fw, std::string("EVENT\t") + events[i % 12]);
        auto &entry = g_fw.pending_events.front();
        time_t when = time(nullptr) - i * 11;
        char stamp[16];
        strftime(stamp, sizeof(stamp), "%H:%M:%S", localtime(&when));
        entry.replace(0, 8, stamp);
    }
    flush_events(&g_fw);
}

// Keep screenshots of the resource views reproducible and free of host details.
static void sample_vitals() {
    g_object_set_data(G_OBJECT(demo.window), "vitals-timer", nullptr);
    auto &s = g_vit;
    for (int i = 0; i < HISTORY_MAX; ++i) {
        const double burst = std::max(0., std::sin(i*.38)) * (12 + 17 * std::sin(i*.095));
        s.h_cpu.push(15 + std::sin(i*.81)*6 + std::sin(i*2.9)*4 + burst + (i == 33 ? 31 : 0));
        s.h_mem.push(41 + std::sin(i*.37)*1.4 + std::sin(i*.14)*2 + (i > 30 ? 6 : 0));
        s.h_dread.push((4 + 3*std::sin(i * .35) + burst)*131072);
        s.h_dwrite.push((4 + 2*std::sin(i * .82))*131072);
        s.h_nrx.push((12 + 3*std::sin(i*.54) + burst)*196608);
        s.h_ntx.push((5 + 3*std::sin(i*.63) + burst)*49152);
    }
    auto put = [](GtkWidget *widget, const std::string &text) { gtk_label_set_text(GTK_LABEL(widget), text.c_str()); };
    put(s.cpu_model, "Intel Core i5-8365U · 1.60 GHz");
    put(s.ov_cpu, fmt_pct(s.h_cpu.v[59]));
    put(s.ov_cpu_sub, "8 cores · 2.40 GHz");
    put(s.ov_mem, fmt_pct(s.h_mem.v[59]));
    put(s.ov_mem_sub, fmt_bytes(s.h_mem.v[59]*.16*1073741824) + " / 16.0 GB");
    put(s.ov_disk, "36.8%");
    put(s.ov_disk_sub, "188.4 GB / 512.0 GB");
    put(s.ov_net, fmt_speed(s.h_nrx.v[59]));
    put(s.ov_net_sub, "Upload  " + fmt_speed(s.h_ntx.v[59]));
    put(s.ov_uptime, "1d 05h 27m");
    s.temperature = 52;
    put(s.ov_temp, "52 °C");
    put(s.ov_conns, "24");
    put(s.cpu_pct, fmt_pct(s.h_cpu.v[59]));
    put(s.cpu_temp, "52 °C");
    put(s.cpu_freq, "2.40 GHz");
    s.core_pct = {14, 25, 32, 17, 22, 16, 12, 28};
    put(s.cpu_l1, "1.05"); put(s.cpu_l5, "1.32"); put(s.cpu_l15, "1.14");
    put(s.mem_pct, fmt_pct(s.h_mem.v[59]));
    put(s.mem_used, "7.8 GB"); put(s.mem_avail, "8.2 GB");
    put(s.mem_cached, "2.3 GB"); put(s.mem_swap, "0.0 GB / 4.0 GB");
    g_mem_rows = {{"Used", "7.8 GB", .491, COL_PURPLE}, {"Cache/Buf", "2.3 GB", .144, COL_CYAN},
                  {"Available", "8.2 GB", .509, COL_GREEN}, {"Swap", "0.0 GB", 0., COL_ORANGE}};
    put(s.net_iface, "eth0");
    put(s.net_conns, "24");
    put(s.net_down, fmt_speed(s.h_nrx.v[59]));
    put(s.net_up, fmt_speed(s.h_ntx.v[59]));
    put(s.net_rx_total, "1.2 GB"); put(s.net_tx_total, "90.2 MB");
    put(s.disk_total, "512.0 GB"); put(s.disk_used, "36.8%");
    put(s.disk_read, fmt_speed(s.h_dread.v[59]));
    put(s.disk_write, fmt_speed(s.h_dwrite.v[59]));
    g_fs_rows = {{"/", "188.4 GB / 512.0 GB", .368, COL_BLUE}};
}

static void sample_prompt(GtkButton *, gpointer) {
    if (long_form) {
        const std::string path = "/opt/example/" + std::string(512, 'a');
        show_prompt(&g_fw, 42, "TCP6", "2481", "example", path,
            "2001:db8:1200:3456:abcd:ffff:1234:abcd", "65535", "1000", "ebpf",
            path + " --argument " + std::string(2000, 'x'), "/user.slice/app-example.scope",
            "2001:db8::1", "51482", "measured", "sha256", std::string(64, 'a'), "required");
    } else show_prompt(&g_fw, 42, "TCP", "2481", "firefox", "/usr/lib/firefox/firefox",
        "192.0.2.84", "443", "1000", "ebpf", "/usr/lib/firefox/firefox --new-window",
        "/user.slice/app-firefox.scope", "192.0.2.10", "51482", "not-enabled", "-", "-", "optional");
    auto *popup = GTK_WINDOW(g_fw.prompts.at(42));
    gtk_window_set_title(popup, "Sample connection request");
    auto *handle = GTK_WINDOW_HANDLE(gtk_window_get_titlebar(popup));
    auto *row = gtk_window_handle_get_child(handle);
    auto *text = gtk_widget_get_next_sibling(gtk_widget_get_first_child(row));
    gtk_label_set_text(GTK_LABEL(text), "Sample connection request");
}

static void preview_activate(GtkApplication *app, gpointer) {
    build_window(app, &demo);
    gtk_window_set_title(GTK_WINDOW(demo.window), "Sentinel Preview");
    set_status(&g_fw, "Preview data", "pending");
    auto *preview = ui::button("shield", "Sample request");
    g_signal_connect(preview, "clicked", G_CALLBACK(sample_prompt), nullptr);
    gtk_box_insert_child_after(GTK_BOX(gtk_widget_get_parent(demo.status)), preview, demo.status);
    if (fixtures) sample_vitals();
    if (!empty_page) {
        sample_rules();
        sample_activity();
        sample_posture();
    }
    g_assert_cmpint(g_fw.sock_fd, ==, -1);
    gtk_window_present(GTK_WINDOW(demo.window));
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sample-vitals") == 0) fixtures = true;
        else if (strcmp(argv[i], "--empty") == 0) empty_page = true;
        else if (strcmp(argv[i], "--long-request") == 0) long_form = true;
        else return 2;
    }
    auto *app = gtk_application_new("org.jflc.sentinel.Preview", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app, "activate", G_CALLBACK(preview_activate), nullptr);
    int result = g_application_run(G_APPLICATION(app), 1, argv);
    g_object_unref(app);
    return result;
}
