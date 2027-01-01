// Pulse — unified system-vitals monitor (GTK4 / C++)
//
// One window that assembles real-time monitoring of the whole machine:
// CPU load & per-core usage, CPU temperature (°C / °F), load averages and
// frequency, RAM & swap, per-filesystem disk usage with live I/O throughput,
// and network up/down speed with live connection counts.
//
// One sampler and shared histories for the overview and four resource views.
//
// Author: Jean-Francois Lachance-Caumartin
// Assembles and extends the author's diskmon, usage, connmon and ram tools.

#include <gtk/gtk.h>
#ifdef GDK_WINDOWING_X11
#include <gdk/x11/gdkx.h>   // gdk_x11_get_server_time / set_user_time (raise-to-front)
#endif

#include "sentinel.h"
#include "ui_theme.h"

#include <sys/statvfs.h>

#include <algorithm>
#include <cmath>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <map>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

static const int HISTORY_MAX = 60;

struct RGB { double r, g, b; };
static const RGB COL_BLUE   = {.63, .56, 1.00};
static const RGB COL_GREEN  = {.37, .88, .73};
static const RGB COL_RED    = {1.0, .52, .60};
static const RGB COL_PURPLE = {.38, .84, .91};
static const RGB COL_CYAN   = {.51, .72, 1.00};
static const RGB COL_ORANGE = {1.0, .80, .47};

// Formatting helpers
// ---------------------------------------------------------------------------
static std::string fmt_speed(double bps) {
    const char *u[] = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};
    int i = 0;
    while (bps >= 1024.0 && i < 4) { bps /= 1024.0; i++; }
    char b[48]; snprintf(b, sizeof(b), "%.1f %s", bps, u[i]);
    return b;
}
static std::string fmt_bytes(double v) {
    const char *u[] = {"B", "KB", "MB", "GB", "TB"};
    int i = 0;
    while (v >= 1024.0 && i < 4) { v /= 1024.0; i++; }
    char b[48]; snprintf(b, sizeof(b), "%.1f %s", v, u[i]);
    return b;
}
static std::string fmt_pct(double p) {
    char b[32]; snprintf(b, sizeof(b), "%.1f%%", p); return b;
}
static std::string fmt_duration(double s) {
    long t = (long)s;
    long d = t / 86400; t %= 86400;
    long h = t / 3600;  t %= 3600;
    long m = t / 60;
    char b[48];
    if (d > 0) snprintf(b, sizeof(b), "%ldd %02ldh %02ldm", d, h, m);
    else       snprintf(b, sizeof(b), "%02ldh %02ldm", h, m);
    return b;
}

// ---------------------------------------------------------------------------
// History ring buffer
// ---------------------------------------------------------------------------
struct History {
    double v[HISTORY_MAX] = {0};
    int    len = 0;
    void push(double x) {
        if (len < HISTORY_MAX) { v[len++] = x; }
        else { memmove(v, v + 1, (HISTORY_MAX - 1) * sizeof(double)); v[HISTORY_MAX - 1] = x; }
    }
};

// ---------------------------------------------------------------------------
// Data collectors
// ---------------------------------------------------------------------------
struct CpuTimes { uint64_t idle = 0, total = 0; };

// Read aggregate + per-core jiffies from /proc/stat.
static void read_cpu(CpuTimes &agg, std::vector<CpuTimes> &cores) {
    cores.clear();
    std::ifstream f("/proc/stat");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("cpu", 0) != 0) break;
        std::istringstream ss(line);
        std::string tag; ss >> tag;
        uint64_t user, nice, sys, idle, iowait, irq, softirq, steal;
        user = nice = sys = idle = iowait = irq = softirq = steal = 0;
        ss >> user >> nice >> sys >> idle >> iowait >> irq >> softirq >> steal;
        CpuTimes t;
        t.idle  = idle + iowait;
        t.total = user + nice + sys + idle + iowait + irq + softirq + steal;
        if (tag == "cpu") agg = t;
        else              cores.push_back(t);
    }
}

static double cpu_pct(const CpuTimes &a, const CpuTimes &b) {
    if (b.total < a.total || b.idle < a.idle) return 0.0;
    double dt = (double)(b.total - a.total);
    double di = (double)(b.idle  - a.idle);
    if (dt <= 0) return 0.0;
    double p = (1.0 - di / dt) * 100.0;
    return std::clamp(p, 0.0, 100.0);
}

// Average current CPU frequency across cores (MHz). 0 if unavailable.
static double read_cpu_mhz() {
    double sum = 0; int n = 0;
    DIR *d = opendir("/sys/devices/system/cpu");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (strncmp(e->d_name, "cpu", 3) != 0 || !isdigit((unsigned char)e->d_name[3]))
                continue;
            std::string p = std::string("/sys/devices/system/cpu/") + e->d_name +
                            "/cpufreq/scaling_cur_freq";
            std::ifstream f(p);
            long khz;
            if (f >> khz) { sum += khz / 1000.0; n++; }
        }
        closedir(d);
    }
    if (n) return sum / n;
    // Fallback: /proc/cpuinfo "cpu MHz"
    std::ifstream f("/proc/cpuinfo");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("cpu MHz", 0) == 0) {
            auto pos = line.find(':');
            if (pos != std::string::npos) { sum += atof(line.c_str() + pos + 1); n++; }
        }
    }
    return n ? sum / n : 0.0;
}

static std::string read_cpu_model() {
    std::ifstream f("/proc/cpuinfo");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("model name", 0) == 0) {
            auto pos = line.find(':');
            if (pos != std::string::npos) {
                std::string s = line.substr(pos + 1);
                size_t a = s.find_first_not_of(" \t");
                if (a != std::string::npos) s = s.substr(a);
                return s;
            }
        }
    }
    return "Unknown CPU";
}

// CPU package temperature in °C. Prefers coretemp/k10temp "Package id 0",
// falls back to the x86_pkg_temp thermal zone, then any hwmon temp.
static double read_cpu_temp_c() {
    const char *prefer[] = {"coretemp", "k10temp", "zenpower", "cpu_thermal", nullptr};
    std::string best_name;
    double best = -1000.0;
    DIR *d = opendir("/sys/class/hwmon");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (e->d_name[0] == '.') continue;
            std::string base = std::string("/sys/class/hwmon/") + e->d_name;
            std::ifstream nf(base + "/name");
            std::string name; std::getline(nf, name);
            bool preferred = false;
            for (int i = 0; prefer[i]; i++) if (name == prefer[i]) preferred = true;

            // Look for a temp*_input, preferring the one labelled "Package".
            for (int i = 1; i <= 16; i++) {
                std::string in = base + "/temp" + std::to_string(i) + "_input";
                std::ifstream tf(in);
                long milli;
                if (!(tf >> milli)) continue;
                double c = milli / 1000.0;
                std::ifstream lf(base + "/temp" + std::to_string(i) + "_label");
                std::string label; std::getline(lf, label);
                bool pkg = label.find("Package") != std::string::npos ||
                           label.find("Tdie")    != std::string::npos;
                if (preferred && (pkg || best_name.empty())) {
                    if (pkg) { closedir(d); return c; }
                    if (best_name.empty()) { best = c; best_name = name; }
                }
                if (best < -500.0) { best = c; best_name = name; }
            }
        }
        closedir(d);
    }
    if (best > -500.0) return best;
    // Fallback: enumerate thermal zones instead of assuming a machine-specific
    // zone number.
    DIR *zones = opendir("/sys/class/thermal");
    if (zones) {
        double fallback = std::numeric_limits<double>::quiet_NaN();
        struct dirent *entry;
        while ((entry = readdir(zones))) {
            if (strncmp(entry->d_name, "thermal_zone", 12) != 0) continue;
            const std::string zone = std::string("/sys/class/thermal/") + entry->d_name;
            std::ifstream type_file(zone + "/type");
            std::ifstream temp_file(zone + "/temp");
            std::string type;
            long milli = 0;
            std::getline(type_file, type);
            if (!(temp_file >> milli)) continue;
            const double value = milli / 1000.0;
            if (type.find("x86_pkg_temp") != std::string::npos ||
                type.find("cpu") != std::string::npos) {
                closedir(zones);
                return value;
            }
            if (!std::isfinite(fallback)) fallback = value;
        }
        closedir(zones);
        if (std::isfinite(fallback)) return fallback;
    }
    return std::numeric_limits<double>::quiet_NaN();
}

struct MemInfo { double total=0, avail=0, used=0, swap_total=0, swap_used=0, cached=0, buffers=0; };
static MemInfo read_mem() {
    std::map<std::string, double> kv;
    std::ifstream f("/proc/meminfo");
    std::string k; double val; std::string unit;
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        ss >> k >> val >> unit;
        if (!k.empty() && k.back() == ':') k.pop_back();
        kv[k] = val * 1024.0;  // kB -> bytes
    }
    MemInfo m;
    m.total      = kv["MemTotal"];
    m.avail      = kv.count("MemAvailable") ? kv["MemAvailable"] : kv["MemFree"];
    m.cached     = kv["Cached"];
    m.buffers    = kv["Buffers"];
    m.used       = m.total - m.avail;
    m.swap_total = kv["SwapTotal"];
    m.swap_used  = kv["SwapTotal"] - kv["SwapFree"];
    return m;
}

// Aggregate disk I/O across physical block devices (skip loop/ram/zram and
// partitions like nvme0n1p1 by only counting whole devices in /sys/block).
static void read_diskio(uint64_t &rd, uint64_t &wr) {
    rd = wr = 0;
    std::vector<std::string> whole;
    DIR *d = opendir("/sys/block");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            std::string n = e->d_name;
            if (n[0] == '.') continue;
            if (n.rfind("loop",0)==0 || n.rfind("ram",0)==0 || n.rfind("zram",0)==0) continue;
            DIR *slaves = opendir((std::string("/sys/block/") + n + "/slaves").c_str());
            bool stacked = false;
            if (slaves) {
                struct dirent *child;
                while ((child = readdir(slaves)))
                    if (child->d_name[0] != '.') { stacked = true; break; }
                closedir(slaves);
            }
            if (stacked) continue; // count the leaf devices, not dm/md plus their backing I/O
            whole.push_back(n);
        }
        closedir(d);
    }
    std::ifstream f("/proc/diskstats");
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line);
        unsigned maj, min; std::string name;
        uint64_t r_ios, r_mrg, r_sec, r_tk, w_ios, w_mrg, w_sec;
        if (!(ss >> maj >> min >> name >> r_ios >> r_mrg >> r_sec >> r_tk
                 >> w_ios >> w_mrg >> w_sec)) continue;
        if (std::find(whole.begin(), whole.end(), name) == whole.end()) continue;
        rd += r_sec * 512;
        wr += w_sec * 512;
    }
}

struct FsUsage { std::string mount; double total=0, used=0; };

static std::string unescape_mount_field(std::string value) {
    for (size_t pos = 0; (pos = value.find('\\', pos)) != std::string::npos;) {
        if (pos + 3 < value.size() &&
            value[pos + 1] >= '0' && value[pos + 1] <= '7' &&
            value[pos + 2] >= '0' && value[pos + 2] <= '7' &&
            value[pos + 3] >= '0' && value[pos + 3] <= '7') {
            value.replace(pos, 4, 1, static_cast<char>(
                (value[pos + 1] - '0') * 64 + (value[pos + 2] - '0') * 8 +
                value[pos + 3] - '0'));
        } else {
            ++pos;
        }
    }
    return value;
}

static std::vector<FsUsage> read_filesystems() {
    std::vector<FsUsage> out;
    std::set<std::string> devices;
    std::ifstream f("/proc/self/mountinfo");
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream fields(line);
        std::string id, parent, device, root, mount, opts, token;
        if (!(fields >> id >> parent >> device >> root >> mount >> opts)) continue;
        while (fields >> token && token != "-") {}
        std::string type, source, super_opts;
        if (!(fields >> type >> source >> super_opts)) continue;
        if (source.rfind("/dev/", 0) != 0 || type == "squashfs") continue;
        mount = unescape_mount_field(mount);
        struct statvfs st;
        if (statvfs(mount.c_str(), &st) != 0) continue;
        if (!devices.insert(device).second) continue;
        double total = (double)st.f_blocks * st.f_frsize;
        double avail = (double)st.f_bavail * st.f_frsize;
        if (total < 1.0) continue;
        FsUsage u; u.mount = mount; u.total = total; u.used = total - avail;
        out.push_back(u);
    }
    std::sort(out.begin(), out.end(),
              [](const FsUsage&x, const FsUsage&y){ return x.total > y.total; });
    if (out.size() > 6) out.resize(6);
    return out;
}

// Pick the network interface tied to the default route; fallback to the
// non-loopback interface carrying the most traffic.
static std::string detect_iface() {
    std::ifstream r("/proc/net/route");
    std::string line; std::getline(r, line);  // header
    std::string iface;
    unsigned best_metric = UINT_MAX;
    while (std::getline(r, line)) {
        std::istringstream ss(line);
        std::string ifc, dst, gateway;
        unsigned flags = 0, refcnt = 0, use = 0, metric = 0;
        if (!(ss >> ifc >> dst >> gateway >> std::hex >> flags >> std::dec
                 >> refcnt >> use >> metric))
            continue;
        if (dst == "00000000" && (flags & 0x1u) && metric < best_metric) {
            iface = ifc;
            best_metric = metric;
        }
    }
    if (!iface.empty()) return iface;

    // IPv6 default route: destination all zeroes with prefix length 00.
    std::ifstream r6("/proc/net/ipv6_route");
    unsigned long best6 = ULONG_MAX;
    while (std::getline(r6, line)) {
        std::istringstream ss(line);
        std::string dst, dst_prefix, src, src_prefix, next_hop;
        std::string metric_hex, ref_hex, use_hex, flags_hex, ifc;
        if (!(ss >> dst >> dst_prefix >> src >> src_prefix >> next_hop >>
                  metric_hex >> ref_hex >> use_hex >> flags_hex >> ifc))
            continue;
        if (dst != std::string(32, '0') || dst_prefix != "00") continue;
        char *end = nullptr;
        const unsigned long metric = strtoul(metric_hex.c_str(), &end, 16);
        if (end && !*end && metric < best6) {
            best6 = metric;
            iface = ifc;
        }
    }
    if (!iface.empty()) return iface;
    // Fallback
    std::ifstream f("/proc/net/dev");
    std::string best; double bestv = -1;
    std::getline(f, line); std::getline(f, line);
    while (std::getline(f, line)) {
        auto c = line.find(':');
        if (c == std::string::npos) continue;
        std::string name = line.substr(0, c);
        name.erase(0, name.find_first_not_of(" \t"));
        if (name == "lo") continue;
        std::istringstream ss(line.substr(c + 1));
        double rx, t; ss >> rx;
        for (int i = 0; i < 7; i++) ss >> t;
        double tx; ss >> tx;
        if (rx + tx > bestv) { bestv = rx + tx; best = name; }
    }
    return best;
}

static void read_netdev(const std::string &iface, uint64_t &rx, uint64_t &tx) {
    rx = tx = 0;
    std::ifstream f("/proc/net/dev");
    std::string line;
    while (std::getline(f, line)) {
        auto c = line.find(':');
        if (c == std::string::npos) continue;
        std::string name = line.substr(0, c);
        name.erase(0, name.find_first_not_of(" \t"));
        if (name != iface) continue;
        std::istringstream ss(line.substr(c + 1));
        uint64_t v[16] = {0};
        for (int i = 0; i < 16 && (ss >> v[i]); i++) {}
        rx = v[0];   // bytes received
        tx = v[8];   // bytes transmitted
        return;
    }
}

// Count established TCP connections across IPv4 and IPv6.
static int count_connections() {
    int est = 0;
    const char *paths[] = {"/proc/net/tcp", "/proc/net/tcp6"};
    for (auto p : paths) {
        std::ifstream f(p);
        std::string line; std::getline(f, line);  // header
        while (std::getline(f, line)) {
            std::istringstream ss(line);
            std::string sl, local, rem, state;
            ss >> sl >> local >> rem >> state;
            if (state == "01") est++;  // TCP_ESTABLISHED
        }
    }
    return est;
}

static double read_uptime() {
    std::ifstream f("/proc/uptime");
    double up = 0; f >> up; return up;
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------
struct GraphSpec;  // fwd

struct AppState {
    bool fahrenheit = false;
    GtkWidget *unit_btn = nullptr;
    GtkWidget *ov_conns = nullptr;
    double temperature = 0;


    // --- Overview labels ---
    GtkWidget *ov_cpu=nullptr, *ov_temp=nullptr, *ov_mem=nullptr,
              *ov_disk=nullptr, *ov_net=nullptr;
    GtkWidget *ov_cpu_sub=nullptr, *ov_mem_sub=nullptr,
              *ov_disk_sub=nullptr, *ov_net_sub=nullptr;
    GtkWidget *ov_uptime=nullptr;
    GtkWidget *ov_graph=nullptr;

    // --- CPU page ---
    GtkWidget *cpu_pct=nullptr, *cpu_temp=nullptr, *cpu_freq=nullptr,
              *cpu_l1=nullptr, *cpu_l5=nullptr, *cpu_l15=nullptr, *cpu_model=nullptr;
    GtkWidget *cpu_graph=nullptr, *cpu_cores=nullptr;

    // --- Memory page ---
    GtkWidget *mem_pct=nullptr, *mem_used=nullptr, *mem_avail=nullptr,
              *mem_cached=nullptr, *mem_swap=nullptr;
    GtkWidget *mem_graph=nullptr, *mem_bars=nullptr;

    // --- Disk page ---
    GtkWidget *disk_used=nullptr, *disk_read=nullptr, *disk_write=nullptr,
              *disk_total=nullptr;
    GtkWidget *disk_graph=nullptr, *disk_bars=nullptr;

    // --- Network page ---
    GtkWidget *net_down=nullptr, *net_up=nullptr, *net_conns=nullptr,
              *net_iface=nullptr, *net_rx_total=nullptr, *net_tx_total=nullptr;
    GtkWidget *net_graph=nullptr;

    // --- Histories ---
    History h_cpu, h_mem, h_dread, h_dwrite, h_nrx, h_ntx;

    // --- Collector bookkeeping ---
    CpuTimes              prev_agg;
    std::vector<CpuTimes> prev_cores;
    std::vector<double>   core_pct;

    uint64_t prev_drd=0, prev_dwr=0;
    uint64_t prev_rx=0,  prev_tx=0;
    uint64_t base_rx=0,  base_tx=0;       // session baseline
    gint64   last_us=0;
    std::string iface;

    std::vector<FsUsage> fs;
    bool first_tick = true;
};

// A graph spec is attached to each drawing area.
struct GraphSpec {
    AppState *s;
    History *a;  RGB ca;          // series A (required)
    History *b;  RGB cb; bool has_b = false;   // series B (optional)
    int mode;    // 0 = percent (0..100), 1 = speed (auto-scaled bytes/s)
};

// ---------------------------------------------------------------------------
// Cairo graph drawing (smooth signal area + line) — adapted from diskmon
// ---------------------------------------------------------------------------
static void rounded_rect(cairo_t *cr, double x, double y, double w, double h, double r) {
    if (w <= 0 || h <= 0) return;
    r = std::min(r, std::min(w, h) / 2.);
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r,     r, -G_PI/2, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0,        G_PI/2);
    cairo_arc(cr, x + r,     y + h - r, r, G_PI/2,   G_PI);
    cairo_arc(cr, x + r,     y + r,     r, G_PI,     3*G_PI/2);
    cairo_close_path(cr);
}

// Graphs use the same frame for every view. New samples enter at the right
// edge, so the axis always ends at the newest available reading.
static void draw_graph(GtkDrawingArea *, cairo_t *cr, int width, int height, gpointer data) {
    auto *g = static_cast<GraphSpec *>(data);
    const int left = g->mode == 0 ? 44 : 94;
    const int w = width - left - 12, h = height - 39;
    if (w < 40 || h < 20) return;

    double maximum = 100.;
    if (g->mode == 1) {
        maximum = 1024.;
        for (auto *history : {g->a, g->b})
            if (history)
                for (int i = 0; i < history->len; i++)
                    maximum = std::max(maximum, history->v[i] * 1.15);
    }

    cairo_translate(cr, left, 10);
    cairo_select_font_face(cr, "Lato", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
    cairo_set_font_size(cr, 12);
    auto annotate = [&](const std::string &text, double x, double y, double align) {
        cairo_text_extents_t label;
        cairo_text_extents(cr, text.c_str(), &label);
        cairo_set_source_rgb(cr, .63, .68, .78);
        cairo_move_to(cr, std::round(x - label.width * align), std::round(y));
        cairo_show_text(cr, text.c_str());
    };
    const int steps = h >= 100 ? 4 : 2;
    const double dash[] = {3., 4.};
    cairo_set_line_width(cr, 1.);
    for (int i = 0; i <= steps; ++i) {
        double y = std::floor(h * i / double(steps)) + .5;
        cairo_set_source_rgb(cr, .21, .24, .32);
        if (i == steps) cairo_set_dash(cr, nullptr, 0, 0);
        else cairo_set_dash(cr, dash, 2, 0);
        cairo_move_to(cr, 0, y);
        cairo_line_to(cr, w, y);
        cairo_stroke(cr);
        const double value = maximum * (steps - i) / steps;
        annotate(g->mode ? fmt_speed(value) : std::to_string(int(value)) + "%", -12, y + 4, 1.);
    }
    for (int i = 0; i <= 4; ++i) {
        auto age = i == 4 ? "Now" : std::to_string((4-i)*15) + "s ago";
        annotate(age, w * i / 4., h + 22, i == 0 ? 0. : (i == 4 ? 1. : .5));
    }

    auto plot = [&](const History &history, RGB color) {
        if (!history.len) return;
        const double dx = w / double(HISTORY_MAX);
        const double start = w - (history.len - 1) * dx;
        auto y = [&](int i) {
            return h * (1. - std::clamp(history.v[i] / maximum, 0., 1.));
        };
        auto path = [&]() {
            cairo_move_to(cr, start, y(0));
            for (int i = 1; i < history.len; ++i) {
                double x = start + i * dx;
                // Horizontal tangents keep the curve between the two samples.
                cairo_curve_to(cr, x - .65*dx, y(i-1), x - .35*dx, y(i), x, y(i));
            }
        };
        path();
        cairo_line_to(cr, w, h);
        cairo_line_to(cr, start, h);
        cairo_close_path(cr);
        auto *fill = cairo_pattern_create_linear(0, 0, 0, h);
        cairo_pattern_add_color_stop_rgba(fill, 0., color.r, color.g, color.b, .42);
        cairo_pattern_add_color_stop_rgba(fill, 1., color.r, color.g, color.b, .025);
        cairo_set_source(cr, fill);
        cairo_fill(cr);
        cairo_pattern_destroy(fill);
        path();
        cairo_set_line_width(cr, 2.3);
        cairo_set_source_rgb(cr, color.r, color.g, color.b);
        cairo_stroke(cr);
        cairo_arc(cr, w, y(history.len-1), 4.3, 0, 2*G_PI);
        cairo_fill_preserve(cr);
        cairo_set_source_rgb(cr, .10, .12, .18);
        cairo_set_line_width(cr, 1.6);
        cairo_stroke(cr);
    };
    if (g->has_b) plot(*g->b, g->cb);
    plot(*g->a, g->ca);
}

// Per-core CPU bars
// ---------------------------------------------------------------------------
static void draw_cores(GtkDrawingArea *, cairo_t *cr, int width, int height, gpointer data) {
    AppState *s = static_cast<AppState *>(data);
    int n = (int)s->core_pct.size();
    if (n == 0) return;

    double gap = std::min(9., width / (n * 3.));
    double bw  = (width - gap * (n - 1)) / n;
    cairo_select_font_face(cr, "Lato", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 11.0);

    for (int i = 0; i < n; i++) {
        double x = i * (bw + gap);
        double p = s->core_pct[i] / 100.0;
        double track_top = 16.0;
        double track_h   = height - 30.0;

        // Track
        rounded_rect(cr, x, track_top, bw, track_h, 4);
        cairo_set_source_rgba(cr, 0.18, 0.21, 0.29, 0.95);
        cairo_fill(cr);

        // Fill (green -> orange -> red by load)
        RGB c = COL_BLUE;
        if (p > 0.85) c = COL_RED; else if (p > 0.6) c = COL_ORANGE;
        double fh = track_h * p;
        rounded_rect(cr, x, track_top + (track_h - fh), bw, fh, 4);
        cairo_set_source_rgb(cr, c.r, c.g, c.b);
        cairo_fill(cr);

        if (bw < 21 && i % (int)std::ceil(21. / (gap+bw)) != 0) continue;
        // Labels
        cairo_set_source_rgba(cr, 0.69, 0.74, 0.84, 0.95);
        char lbl[16]; snprintf(lbl, sizeof(lbl), "%d", i);
        cairo_text_extents_t te; cairo_text_extents(cr, lbl, &te);
        cairo_move_to(cr, x + bw/2 - te.width/2, height - 4);
        cairo_show_text(cr, lbl);

        char pv[16]; snprintf(pv, sizeof(pv), "%d", (int)s->core_pct[i]);
        cairo_text_extents(cr, pv, &te);
        cairo_move_to(cr, x + bw/2 - te.width/2, 11);
        cairo_show_text(cr, pv);
    }
}

// ---------------------------------------------------------------------------
// Horizontal usage bars (memory breakdown / filesystems)
// ---------------------------------------------------------------------------
struct BarRow { std::string label; std::string value; double frac; RGB color; };

static void draw_bars(GtkDrawingArea *, cairo_t *cr, int width, int height, gpointer data) {
    std::vector<BarRow> *rows = static_cast<std::vector<BarRow> *>(data);
    int n = (int)rows->size();
    if (n == 0) return;

    double rowh = (double)height / n;
    double label_w = std::clamp(width * .22, 105., 270.);
    double value_w = 169.0;
    double bx = label_w;
    double bw = width - label_w - value_w;
    if (bw < 40) { bw = width - label_w; value_w = 0; }

    cairo_select_font_face(cr, "Lato", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 12.0);

    for (int i = 0; i < n; i++) {
        BarRow &r = (*rows)[i];
        double cy = i * rowh + rowh/2.0;
        double barh = std::clamp(rowh - 10., 2., 9.);
        double by = cy - barh/2.0;

        // Label
        cairo_set_source_rgba(cr, 0.91, 0.93, 0.96, 0.95);
        auto *layout = pango_cairo_create_layout(cr);
        pango_layout_set_width(layout, int(label_w - 14) * PANGO_SCALE);
        pango_layout_set_ellipsize(layout, PANGO_ELLIPSIZE_MIDDLE);
        pango_layout_set_text(layout, r.label.c_str(), -1);
        auto *font = pango_font_description_from_string("Lato Bold 12px");
        pango_layout_set_font_description(layout, font);
        pango_font_description_free(font);
        cairo_move_to(cr, 0, cy - 8);
        pango_cairo_show_layout(cr, layout);
        g_object_unref(layout);

        // Track
        rounded_rect(cr, bx, by, bw, barh, barh/2);
        cairo_set_source_rgba(cr, 0.18, 0.21, 0.29, 0.95);
        cairo_fill(cr);

        // Fill
        double fw = std::max(0.0, std::min(1.0, r.frac)) * bw;
        if (fw > 2) {
            rounded_rect(cr, bx, by, fw, barh, barh/2);
            RGB c = r.color;
            if (r.label != "Available") {
                if (r.frac > .9) c = COL_RED; else if (r.frac > .75) c = COL_ORANGE;
            }
            cairo_set_source_rgb(cr, c.r, c.g, c.b);
            cairo_fill(cr);
        }

        // Value
        if (value_w > 0) {
            cairo_set_source_rgba(cr, 0.69, 0.74, 0.84, 0.95);
            cairo_text_extents_t te; cairo_text_extents(cr, r.value.c_str(), &te);
            cairo_move_to(cr, width - te.width, cy + 4);
            cairo_show_text(cr, r.value.c_str());
        }
    }
}

// ---------------------------------------------------------------------------
// Temperature unit helper
// ---------------------------------------------------------------------------
static std::string fmt_temp(AppState *s, double c) {
    if (!std::isfinite(c)) return "unavailable";
    if (s->fahrenheit) { char b[32]; snprintf(b, sizeof(b), "%.0f °F", c*9.0/5.0+32.0); return b; }
    char b[32]; snprintf(b, sizeof(b), "%.0f °C", c); return b;
}

// ---------------------------------------------------------------------------
// UI construction helpers
// ---------------------------------------------------------------------------
static GtkWidget *metric(GtkWidget *row, const char *title, const char *icon_name,
                         const char *color, GtkWidget **value, GtkWidget **detail,
                         const char *page) {
    using namespace ui;
    auto *tile = style(gtk_button_new(), "metric");
    auto *body = box(GTK_ORIENTATION_VERTICAL, 3);
    auto *top = box(GTK_ORIENTATION_HORIZONTAL, 9);
    append(top, style(style(icon(icon_name, 17), "tile-icon"), color));
    auto *name = label(title, "metric-name");
    gtk_widget_set_hexpand(name, TRUE);
    append(top, name);
    append(top, style(icon("arrow", 15), "go"));
    append(body, top);
    *value = label("—", "metric-value");
    *detail = label("", "caption");
    gtk_label_set_ellipsize(GTK_LABEL(*detail), PANGO_ELLIPSIZE_END);
    gtk_label_set_ellipsize(GTK_LABEL(*value), PANGO_ELLIPSIZE_END);
    append(body, *value);
    append(body, *detail);
    gtk_button_set_child(GTK_BUTTON(tile), body);
    gtk_widget_set_hexpand(tile, TRUE);
    link_to(tile, page);
    append(row, tile);
    return tile;
}

static GtkWidget *reading(GtkWidget *row, const char *title, GtkWidget **value,
                          const char *icon_name = nullptr) {
    using namespace ui;
    auto *cell = box(GTK_ORIENTATION_HORIZONTAL, 11, "reading");
    if (icon_name) append(cell, style(icon(icon_name, 20), "caption"));
    auto *text = box(GTK_ORIENTATION_VERTICAL, 4);
    append(text, label(title, "caption"));
    *value = label("—", "reading-value");
    append(text, *value);
    append(cell, text);
    gtk_widget_set_hexpand(cell, TRUE);
    append(row, cell);
    return cell;
}

static GtkWidget *graph_panel(const char *title, GtkWidget **area, GraphSpec *spec,
                              const char *first, const char *second = nullptr) {
    using namespace ui;
    auto *panel = style(box(GTK_ORIENTATION_VERTICAL, 18, "panel"), "padded");
    gtk_widget_set_hexpand(panel, TRUE);
    gtk_widget_set_vexpand(panel, TRUE);
    auto *head = box(GTK_ORIENTATION_HORIZONTAL, 14);
    append(head, panel_title("activity", title));
    auto legend = [&](const char *name, const char *color) {
        auto *item = box(GTK_ORIENTATION_HORIZONTAL, 6, "legend");
        append(item, style(label("●"), color));
        append(item, label(name));
        append(head, item);
    };
    legend(first, "accent");
    if (second) legend(second, "teal");
    append(panel, head);
    *area = gtk_drawing_area_new();
    gtk_widget_set_vexpand(*area, TRUE);
    gtk_widget_set_hexpand(*area, TRUE);
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(*area), 130);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(*area), draw_graph, spec, nullptr);
    append(panel, *area);
    return panel;
}

// Bar-row storage (heap, so draw funcs can read them between ticks)
// ---------------------------------------------------------------------------
static std::vector<BarRow> g_mem_rows;
static std::vector<BarRow> g_fs_rows;

// GraphSpecs (one per drawing area; kept alive for program lifetime)
static GraphSpec gs_ov, gs_cpu, gs_mem, gs_disk, gs_net;

// ---------------------------------------------------------------------------
// Periodic tick — collect everything, update whichever widgets exist
// ---------------------------------------------------------------------------
static gboolean on_tick(gpointer data) {
    AppState *s = static_cast<AppState *>(data);
    gint64 now_us = g_get_monotonic_time();
    double dt = s->last_us ? (now_us - s->last_us) / 1e6 : 1.0;
    if (dt <= 0) dt = 1.0;

    // ---- CPU ----
    CpuTimes agg; std::vector<CpuTimes> cores;
    read_cpu(agg, cores);
    double cpu = 0;
    if (!s->first_tick) cpu = cpu_pct(s->prev_agg, agg);
    s->core_pct.assign(cores.size(), 0.0);
    if (!s->first_tick && s->prev_cores.size() == cores.size())
        for (size_t i = 0; i < cores.size(); i++)
            s->core_pct[i] = cpu_pct(s->prev_cores[i], cores[i]);
    s->prev_agg = agg; s->prev_cores = cores;

    double temp = read_cpu_temp_c();
    double mhz  = read_cpu_mhz();

    double l1=0,l5=0,l15=0;
    { std::ifstream f("/proc/loadavg"); f >> l1 >> l5 >> l15; }

    // ---- Memory ----
    MemInfo mem = read_mem();
    double mem_pct = mem.total ? mem.used / mem.total * 100.0 : 0.0;

    // ---- Disk I/O ----
    uint64_t drd, dwr; read_diskio(drd, dwr);
    double dread=0, dwrite=0;
    if (!s->first_tick) {
        dread  = (drd > s->prev_drd) ? (drd - s->prev_drd) / dt : 0;
        dwrite = (dwr > s->prev_dwr) ? (dwr - s->prev_dwr) / dt : 0;
    }
    s->prev_drd = drd; s->prev_dwr = dwr;

    s->fs = read_filesystems();
    double disk_used_b=0, disk_total_b=0;
    for (auto &u : s->fs) { disk_used_b += u.used; disk_total_b += u.total; }
    double disk_pct = disk_total_b ? disk_used_b/disk_total_b*100.0 : 0.0;

    // ---- Network ----
    std::string detected_iface = detect_iface();
    bool net_reset = s->iface.empty() ||
                     (!detected_iface.empty() && detected_iface != s->iface);
    if (net_reset) s->iface = detected_iface;
    uint64_t rx, tx; read_netdev(s->iface, rx, tx);
    double down=0, up=0;
    if (!s->first_tick && !net_reset) {
        down = (rx > s->prev_rx) ? (rx - s->prev_rx) / dt : 0;
        up   = (tx > s->prev_tx) ? (tx - s->prev_tx) / dt : 0;
    } else { s->base_rx = rx; s->base_tx = tx; }
    s->prev_rx = rx; s->prev_tx = tx;
    int conns = count_connections();

    double uptime = read_uptime();

    s->last_us = now_us;
    s->first_tick = false;

    // ---- Push histories ----
    s->h_cpu.push(cpu);
    s->h_mem.push(mem_pct);
    s->h_dread.push(dread);
    s->h_dwrite.push(dwrite);
    s->h_nrx.push(down);
    s->h_ntx.push(up);

    // ---- Update Overview ----
    if (s->ov_cpu)  gtk_label_set_text(GTK_LABEL(s->ov_cpu),  fmt_pct(cpu).c_str());
    if (s->ov_cpu_sub) {
        char b[64]; snprintf(b, sizeof(b), "%.0f cores · %.2f GHz", (double)cores.size(), mhz/1000.0);
        gtk_label_set_text(GTK_LABEL(s->ov_cpu_sub), b);
    }
    s->temperature = temp;
    if (s->ov_conns) gtk_label_set_text(GTK_LABEL(s->ov_conns), std::to_string(conns).c_str());
    if (s->ov_temp) gtk_label_set_text(GTK_LABEL(s->ov_temp), fmt_temp(s, temp).c_str());
    if (s->ov_mem)  gtk_label_set_text(GTK_LABEL(s->ov_mem),  fmt_pct(mem_pct).c_str());
    if (s->ov_mem_sub) {
        std::string b = fmt_bytes(mem.used) + " / " + fmt_bytes(mem.total);
        gtk_label_set_text(GTK_LABEL(s->ov_mem_sub), b.c_str());
    }
    if (s->ov_disk) gtk_label_set_text(GTK_LABEL(s->ov_disk), fmt_pct(disk_pct).c_str());
    if (s->ov_disk_sub) {
        std::string b = fmt_bytes(disk_used_b) + " / " + fmt_bytes(disk_total_b);
        gtk_label_set_text(GTK_LABEL(s->ov_disk_sub), b.c_str());
    }
    if (s->ov_net) {
        std::string b = fmt_speed(down);
        gtk_label_set_text(GTK_LABEL(s->ov_net), b.c_str());
    }
    if (s->ov_net_sub) {
        std::string b = "Upload  " + fmt_speed(up);
        gtk_label_set_text(GTK_LABEL(s->ov_net_sub), b.c_str());
    }
    if (s->ov_uptime) gtk_label_set_text(GTK_LABEL(s->ov_uptime), fmt_duration(uptime).c_str());

    // ---- Update CPU page ----
    if (s->cpu_pct)  gtk_label_set_text(GTK_LABEL(s->cpu_pct),  fmt_pct(cpu).c_str());
    if (s->cpu_temp) gtk_label_set_text(GTK_LABEL(s->cpu_temp), fmt_temp(s, temp).c_str());
    if (s->cpu_freq) { char b[32]; snprintf(b,sizeof(b),"%.2f GHz", mhz/1000.0);
                       gtk_label_set_text(GTK_LABEL(s->cpu_freq), b); }
    if (s->cpu_l1)   { char b[16]; snprintf(b,sizeof(b),"%.2f", l1);  gtk_label_set_text(GTK_LABEL(s->cpu_l1), b); }
    if (s->cpu_l5)   { char b[16]; snprintf(b,sizeof(b),"%.2f", l5);  gtk_label_set_text(GTK_LABEL(s->cpu_l5), b); }
    if (s->cpu_l15)  { char b[16]; snprintf(b,sizeof(b),"%.2f", l15); gtk_label_set_text(GTK_LABEL(s->cpu_l15), b); }

    // ---- Update Memory page ----
    if (s->mem_pct)    gtk_label_set_text(GTK_LABEL(s->mem_pct), fmt_pct(mem_pct).c_str());
    if (s->mem_used)   gtk_label_set_text(GTK_LABEL(s->mem_used), fmt_bytes(mem.used).c_str());
    if (s->mem_avail)  gtk_label_set_text(GTK_LABEL(s->mem_avail), fmt_bytes(mem.avail).c_str());
    if (s->mem_cached) gtk_label_set_text(GTK_LABEL(s->mem_cached), fmt_bytes(mem.cached + mem.buffers).c_str());
    if (s->mem_swap) {
        std::string b = mem.swap_total > 0
            ? fmt_bytes(mem.swap_used) + " / " + fmt_bytes(mem.swap_total)
            : std::string("none");
        gtk_label_set_text(GTK_LABEL(s->mem_swap), b.c_str());
    }
    g_mem_rows.clear();
    g_mem_rows.push_back({"Used",     fmt_bytes(mem.used),            mem.total?mem.used/mem.total:0,           COL_PURPLE});
    g_mem_rows.push_back({"Cache/Buf",fmt_bytes(mem.cached+mem.buffers), mem.total?(mem.cached+mem.buffers)/mem.total:0, COL_CYAN});
    g_mem_rows.push_back({"Available",fmt_bytes(mem.avail),           mem.total?mem.avail/mem.total:0,          COL_GREEN});
    if (mem.swap_total > 0)
        g_mem_rows.push_back({"Swap", fmt_bytes(mem.swap_used), mem.swap_used/mem.swap_total, COL_ORANGE});

    // ---- Update Disk page ----
    if (s->disk_used)  gtk_label_set_text(GTK_LABEL(s->disk_used),  fmt_pct(disk_pct).c_str());
    if (s->disk_read)  gtk_label_set_text(GTK_LABEL(s->disk_read),  fmt_speed(dread).c_str());
    if (s->disk_write) gtk_label_set_text(GTK_LABEL(s->disk_write), fmt_speed(dwrite).c_str());
    if (s->disk_total) gtk_label_set_text(GTK_LABEL(s->disk_total), fmt_bytes(disk_total_b).c_str());
    g_fs_rows.clear();
    for (auto &u : s->fs) {
        double frac = u.total ? u.used/u.total : 0;
        std::string val = fmt_bytes(u.used) + "/" + fmt_bytes(u.total);
        g_fs_rows.push_back({u.mount, val, frac, COL_BLUE});
    }

    if (s->disk_bars) {
        auto *bars = GTK_DRAWING_AREA(s->disk_bars);
        const int height = std::max(66, int(g_fs_rows.size()) * 28);
        if (gtk_drawing_area_get_content_height(bars) != height)
            gtk_drawing_area_set_content_height(bars, height);
    }

    // ---- Update Network page ----
    if (s->net_down)  gtk_label_set_text(GTK_LABEL(s->net_down),  fmt_speed(down).c_str());
    if (s->net_up)    gtk_label_set_text(GTK_LABEL(s->net_up),    fmt_speed(up).c_str());
    if (s->net_conns) gtk_label_set_text(GTK_LABEL(s->net_conns), std::to_string(conns).c_str());
    if (s->net_iface) gtk_label_set_text(GTK_LABEL(s->net_iface), s->iface.empty()?"—":s->iface.c_str());
    if (s->net_rx_total) gtk_label_set_text(GTK_LABEL(s->net_rx_total),
        fmt_bytes((double)(rx >= s->base_rx ? rx - s->base_rx : 0)).c_str());
    if (s->net_tx_total) gtk_label_set_text(GTK_LABEL(s->net_tx_total),
        fmt_bytes((double)(tx >= s->base_tx ? tx - s->base_tx : 0)).c_str());

    // ---- Redraw graphs ----
    if (s->ov_graph)   gtk_widget_queue_draw(s->ov_graph);
    if (s->cpu_graph)  gtk_widget_queue_draw(s->cpu_graph);
    if (s->cpu_cores)  gtk_widget_queue_draw(s->cpu_cores);
    if (s->mem_graph)  gtk_widget_queue_draw(s->mem_graph);
    if (s->mem_bars)   gtk_widget_queue_draw(s->mem_bars);
    if (s->disk_graph) gtk_widget_queue_draw(s->disk_graph);
    if (s->disk_bars)  gtk_widget_queue_draw(s->disk_bars);
    if (s->net_graph)  gtk_widget_queue_draw(s->net_graph);

    return G_SOURCE_CONTINUE;
}

// ---------------------------------------------------------------------------
// Page builders
// ---------------------------------------------------------------------------
static void on_unit_toggle(GtkButton *btn, gpointer data) {
    auto *s = static_cast<AppState *>(data);
    s->fahrenheit = !s->fahrenheit;
    gtk_button_set_label(btn, s->fahrenheit ? "°F" : "°C");
    const auto temperature = fmt_temp(s, s->temperature);
    gtk_label_set_text(GTK_LABEL(s->ov_temp), temperature.c_str());
    gtk_label_set_text(GTK_LABEL(s->cpu_temp), temperature.c_str());
    gtk_button_set_label(GTK_BUTTON(g_object_get_data(G_OBJECT(btn), "peer")),
                         s->fahrenheit ? "°F" : "°C");
}

static GtkWidget *unit_control(AppState *s) {
    auto *btn = ui::style(gtk_button_new_with_label("°C"), "units");
    gtk_widget_set_valign(btn, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(btn, "Switch between Celsius and Fahrenheit");
    g_signal_connect(btn, "clicked", G_CALLBACK(on_unit_toggle), s);
    if (s->unit_btn) {
        g_object_set_data(G_OBJECT(btn), "peer", s->unit_btn);
        g_object_set_data(G_OBJECT(s->unit_btn), "peer", btn);
    } else {
        s->unit_btn = btn;
    }
    return btn;
}

static GtkWidget *build_overview(AppState *s) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *cards = box(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_box_set_homogeneous(GTK_BOX(cards), TRUE);
    metric(cards, "CPU usage", "cpu", "accent", &s->ov_cpu, &s->ov_cpu_sub, "cpu");
    metric(cards, "Memory", "memory", "teal", &s->ov_mem, &s->ov_mem_sub, "memory");
    metric(cards, "Storage", "disk", "sky", &s->ov_disk, &s->ov_disk_sub, "disk");
    metric(cards, "Download", "down", "ok", &s->ov_net, &s->ov_net_sub, "network");
    append(root, cards);

    auto *activity = box(GTK_ORIENTATION_HORIZONTAL, 16);
    gs_ov = {s, &s->h_cpu, COL_BLUE, &s->h_mem, COL_PURPLE, true, 0};
    append(activity, graph_panel("System activity", &s->ov_graph, &gs_ov, "CPU", "Memory"));
    append(activity, firewall_summary());
    append(root, activity);

    auto *strip = box(GTK_ORIENTATION_HORIZONTAL, 0, "panel");
    auto *chip = reading(strip, "Processor", &s->cpu_model, "cpu");
    auto *model = s->cpu_model;
    const auto name = read_cpu_model();
    gtk_label_set_text(GTK_LABEL(model), name.c_str());
    gtk_label_set_ellipsize(GTK_LABEL(model), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(model, TRUE);
    gtk_widget_set_tooltip_text(chip, name.c_str());
    auto *heat = reading(strip, "CPU temperature", &s->ov_temp, "thermometer");
    append(heat, unit_control(s));
    reading(strip, "Uptime", &s->ov_uptime, "clock");
    reading(strip, "Connections", &s->ov_conns, "network");
    append(root, strip);
    return root;
}

static GtkWidget *stats(GtkWidget *page) {
    auto *strip = ui::box(GTK_ORIENTATION_HORIZONTAL, 0, "panel");
    ui::append(page, strip);
    return strip;
}

static void breakdown(GtkWidget *root, const char *title, GtkWidget **area,
                      GtkDrawingAreaDrawFunc draw, gpointer data) {
    using namespace ui;
    auto *panel = style(box(GTK_ORIENTATION_VERTICAL, 10, "panel"), "padded");
    append(panel, panel_title(nullptr, title));
    *area = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(*area), draw, data, nullptr);
    auto *viewport = scroll(*area);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(viewport), 108);
    gtk_widget_set_vexpand(viewport, FALSE);
    gtk_widget_set_vexpand(*area, TRUE);
    append(panel, viewport);
    append(root, panel);
}

static GtkWidget *build_cpu(AppState *s) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *row = stats(root);
    reading(row, "CPU usage", &s->cpu_pct, "cpu");
    auto *heat = reading(row, "Temperature", &s->cpu_temp);
    append(heat, unit_control(s));
    reading(row, "Frequency", &s->cpu_freq);
    reading(row, "Load · 1 min", &s->cpu_l1);
    reading(row, "Load · 5 min", &s->cpu_l5);
    reading(row, "Load · 15 min", &s->cpu_l15);
    gs_cpu = {s, &s->h_cpu, COL_BLUE, nullptr, {}, false, 0};
    append(root, graph_panel("Processor activity", &s->cpu_graph, &gs_cpu, "CPU"));
    breakdown(root, "Per-core load (%)", &s->cpu_cores, draw_cores, s);
    return root;
}

static GtkWidget *build_memory(AppState *s) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *row = stats(root);
    reading(row, "Memory usage", &s->mem_pct, "memory");
    reading(row, "In use", &s->mem_used);
    reading(row, "Available", &s->mem_avail);
    reading(row, "Cache / buffers", &s->mem_cached);
    reading(row, "Swap", &s->mem_swap);
    gs_mem = {s, &s->h_mem, COL_BLUE, nullptr, {}, false, 0};
    append(root, graph_panel("Memory usage", &s->mem_graph, &gs_mem, "Memory"));
    breakdown(root, "Memory breakdown", &s->mem_bars, draw_bars, &g_mem_rows);
    return root;
}

static GtkWidget *build_disk(AppState *s) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *row = stats(root);
    reading(row, "Storage used", &s->disk_used, "disk");
    reading(row, "Total capacity", &s->disk_total);
    reading(row, "Read", &s->disk_read, "down");
    reading(row, "Write", &s->disk_write, "up");
    gs_disk = {s, &s->h_dread, COL_BLUE, &s->h_dwrite, COL_PURPLE, true, 1};
    append(root, graph_panel("Disk I/O", &s->disk_graph, &gs_disk, "Read", "Write"));
    breakdown(root, "Filesystems", &s->disk_bars, draw_bars, &g_fs_rows);
    return root;
}

static GtkWidget *build_network(AppState *s) {
    using namespace ui;
    auto *root = box(GTK_ORIENTATION_VERTICAL, 16, "page");
    auto *row = stats(root);
    reading(row, "Download", &s->net_down, "down");
    reading(row, "Upload", &s->net_up, "up");
    reading(row, "Connections", &s->net_conns);
    reading(row, "Interface", &s->net_iface);
    gtk_label_set_ellipsize(GTK_LABEL(s->net_iface), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(s->net_iface), 16);
    gs_net = {s, &s->h_nrx, COL_BLUE, &s->h_ntx, COL_PURPLE, true, 1};
    append(root, graph_panel("Network throughput", &s->net_graph, &gs_net, "Download", "Upload"));
    auto *session = stats(root);
    reading(session, "Received this session", &s->net_rx_total, "down");
    reading(session, "Sent this session", &s->net_tx_total, "up");
    return root;
}

static AppState g_vit;

void vitals_build(GtkStack *stack, GtkWindow *parent) {
    auto *s = &g_vit;
    gtk_stack_add_titled(stack, build_overview(s), "overview", "Overview");
    gtk_stack_add_titled(stack, build_cpu(s), "cpu", "Processor");
    gtk_stack_add_titled(stack, build_memory(s), "memory", "Memory");
    gtk_stack_add_titled(stack, build_disk(s), "disk", "Storage");
    gtk_stack_add_titled(stack, build_network(s), "network", "Network");

    on_tick(s);
    const guint timer = g_timeout_add(1000, on_tick, s);
    g_object_set_data_full(G_OBJECT(parent), "vitals-timer", GUINT_TO_POINTER(timer),
        [](gpointer id) { g_source_remove(GPOINTER_TO_UINT(id)); });
}
