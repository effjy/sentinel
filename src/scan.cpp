#include "scan.hpp"
#include <gio/gio.h>
#include <glib/gstdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <glob.h>
#include <dirent.h>
#include <grp.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <algorithm>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "firewall_core.h"
#include "fs_verity.h"
#include "mountinfo.hpp"

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

const char *severity_name(Severity s) {
    switch (s) {
        case SEV_OK:       return "OK";
        case SEV_LOW:      return "LOW";
        case SEV_MEDIUM:   return "MEDIUM";
        case SEV_HIGH:     return "HIGH";
        case SEV_CRITICAL: return "CRITICAL";
    }
    return "?";
}

const char *severity_color(Severity s) {
    switch (s) {
        case SEV_OK:       return "#2e7d32"; /* green  */
        case SEV_LOW:      return "#0277bd"; /* blue   */
        case SEV_MEDIUM:   return "#f9a825"; /* amber  */
        case SEV_HIGH:     return "#e65100"; /* orange */
        case SEV_CRITICAL: return "#c62828"; /* red    */
    }
    return "#000000";
}

static void finding_free(gpointer p) {
    Finding *f = static_cast<Finding *>(p);
    if (!f) return;
    g_free(f->category);
    g_free(f->title);
    g_free(f->detail);
    g_free(f->suggestion);
    g_free(f->fix_command);
    g_free(f);
}

/* Append a finding to the report and bump the severity counter. */
static void add_finding(ScanReport *r, const char *cat, const char *title,
                        Severity sev, const char *detail,
                        const char *suggestion, const char *fix) {
    Finding *f = g_new0(Finding, 1);
    f->category    = g_strdup(cat);
    f->title       = g_strdup(title);
    f->severity    = sev;
    f->detail      = g_strdup(detail ? detail : "");
    f->suggestion  = g_strdup(suggestion ? suggestion : "");
    f->fix_command = fix ? g_strdup(fix) : NULL;
    g_ptr_array_add(r->items, f);
    r->counts[sev]++;
}

struct CommandOutcome {
    bool spawned = false;
    bool timed_out = false;
    bool cancelled = false;
    bool output_limited = false;
    int spawn_error = 0;
    int status = -1;
    std::string error_output;
};

static thread_local const ScanOptions *active_options = nullptr;
static thread_local CommandOutcome last_command;
static thread_local std::vector<std::string> command_issues;

static bool scan_was_cancelled() {
    return active_options && active_options->cancelled &&
           active_options->cancelled(active_options->cancel_data);
}

static bool command_reliable(bool allow_no_match = false) {
    if (!last_command.spawned || last_command.timed_out || last_command.cancelled ||
        last_command.output_limited || !WIFEXITED(last_command.status))
        return false;
    const int code = WEXITSTATUS(last_command.status);
    return code == 0 || (allow_no_match && code == 1);
}

static bool parse_nonnegative_count(const char *text, int &value) {
    if (!text) return false;
    while (g_ascii_isspace(*text)) ++text;
    if (!g_ascii_isdigit(*text)) return false;
    char *end = nullptr;
    errno = 0;
    const long parsed = strtol(text, &end, 10);
    while (end && g_ascii_isspace(*end)) ++end;
    if (errno || !end || *end || parsed < 0 || parsed > G_MAXINT) return false;
    value = static_cast<int>(parsed);
    return true;
}

static char *keep_first_lines(char *text, int max_lines) {
    if (!text || max_lines <= 0) return text;
    int lines = 0;
    for (char *p = text; *p; ++p) {
        if (*p == '\n' && ++lines >= max_lines) {
            p[1] = '\0';
            break;
        }
    }
    return text;
}

static size_t count_nonempty_lines(const char *text) {
    if (!text) return 0;
    size_t count = 0;
    const char *line = text;
    for (const char *p = text;; ++p) {
        if (*p == '\n' || *p == '\0') {
            const char *q = line;
            while (q < p && g_ascii_isspace(*q)) ++q;
            if (q < p) ++count;
            if (*p == '\0') break;
            line = p + 1;
        }
    }
    return count;
}

static void remember_command_issue(const char *cmd, const char *why) {
    if (command_issues.size() >= 20) return;
    std::string brief = cmd ? cmd : "";
    if (brief.size() > 180) brief.resize(180);
    command_issues.push_back(std::string(why) + ": " + brief);
}

namespace {

enum class StderrMode { Capture, Discard, Stdout };

struct ExecStage {
    std::vector<std::string> argv;
    StderrMode stderr_mode = StderrMode::Capture;
};

using Pipeline = std::vector<ExecStage>;

static bool secure_tool_ancestors(const char *path) {
    if (!path || path[0] != '/') return false;
    std::string parent(path);
    for (;;) {
        const size_t slash = parent.find_last_of('/');
        parent = slash == 0 ? "/" : parent.substr(0, slash);
        struct stat st{};
        if (stat(parent.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
            st.st_uid != 0 || (st.st_mode & 0022) != 0)
            return false;
        if (parent == "/") return true;
    }
}

struct VerifiedTool {
    std::string path;
    int fd = -1;

    VerifiedTool() = default;
    VerifiedTool(std::string verified_path, int descriptor)
        : path(std::move(verified_path)), fd(descriptor) {}
    VerifiedTool(const VerifiedTool &) = delete;
    VerifiedTool &operator=(const VerifiedTool &) = delete;
    VerifiedTool(VerifiedTool &&other) noexcept
        : path(std::move(other.path)), fd(other.fd) { other.fd = -1; }
    VerifiedTool &operator=(VerifiedTool &&other) noexcept {
        if (this != &other) {
            if (fd >= 0) close(fd);
            path = std::move(other.path);
            fd = other.fd;
            other.fd = -1;
        }
        return *this;
    }
    ~VerifiedTool() { if (fd >= 0) close(fd); }
    explicit operator bool() const { return fd >= 0; }
};

static VerifiedTool open_tool(const std::string &name) {
    struct Tool { const char *name; const char *paths[4]; };
    static const Tool tools[] = {
        {"apt-get", {"/usr/bin/apt-get", nullptr}},
        {"dpkg", {"/usr/bin/dpkg", nullptr}},
        {"grep", {"/usr/bin/grep", "/bin/grep", nullptr}},
        {"ufw", {"/usr/sbin/ufw", "/usr/bin/ufw", nullptr}},
        {"firewall-cmd", {"/usr/bin/firewall-cmd", "/usr/sbin/firewall-cmd", nullptr}},
        {"ss", {"/usr/bin/ss", "/usr/sbin/ss", nullptr}},
        {"sshd", {"/usr/sbin/sshd", "/usr/bin/sshd", nullptr}},
        {"cat", {"/usr/bin/cat", "/bin/cat", nullptr}},
        {"awk", {"/usr/bin/awk", "/bin/awk", nullptr}},
        {"find", {"/usr/bin/find", "/bin/find", nullptr}},
        {"systemctl", {"/usr/bin/systemctl", "/bin/systemctl", nullptr}},
        {"sysctl", {"/usr/sbin/sysctl", "/usr/bin/sysctl", nullptr}},
        {"getenforce", {"/usr/sbin/getenforce", "/usr/bin/getenforce", nullptr}},
        {"aa-status", {"/usr/sbin/aa-status", "/usr/bin/aa-status", nullptr}},
        {"head", {"/usr/bin/head", "/bin/head", nullptr}},
        {"getent", {"/usr/bin/getent", "/bin/getent", nullptr}},
        {"cut", {"/usr/bin/cut", "/bin/cut", nullptr}},
        {"sort", {"/usr/bin/sort", "/bin/sort", nullptr}},
        {"tr", {"/usr/bin/tr", "/bin/tr", nullptr}},
        {"uname", {"/usr/bin/uname", "/bin/uname", nullptr}},
        {"ls", {"/usr/bin/ls", "/bin/ls", nullptr}},
        {"sed", {"/usr/bin/sed", "/bin/sed", nullptr}},
        {"tail", {"/usr/bin/tail", "/bin/tail", nullptr}},
        {"mokutil", {"/usr/bin/mokutil", "/usr/sbin/mokutil", nullptr}},
        {"od", {"/usr/bin/od", "/bin/od", nullptr}},
        {"findmnt", {"/usr/bin/findmnt", "/bin/findmnt", nullptr}},
        {"printf", {"/usr/bin/printf", "/bin/printf", nullptr}},
        {"sleep", {"/usr/bin/sleep", "/bin/sleep", nullptr}},
        {"yes", {"/usr/bin/yes", "/bin/yes", nullptr}},
        {"false", {"/usr/bin/false", "/bin/false", nullptr}},
        {"true", {"/usr/bin/true", "/bin/true", nullptr}},
        {"auditctl", {"/usr/sbin/auditctl", "/usr/bin/auditctl", nullptr}},
        {"chkrootkit", {"/usr/sbin/chkrootkit", "/usr/bin/chkrootkit", nullptr}},
        {"chronyd", {"/usr/sbin/chronyd", "/usr/bin/chronyd", nullptr}},
        {"clamdscan", {"/usr/bin/clamdscan", nullptr}},
        {"clamscan", {"/usr/bin/clamscan", nullptr}},
        {"docker", {"/usr/bin/docker", nullptr}},
        {"fail2ban-client", {"/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client", nullptr}},
        {"ntpd", {"/usr/sbin/ntpd", "/usr/bin/ntpd", nullptr}},
        {"pwscore", {"/usr/bin/pwscore", "/usr/sbin/pwscore", nullptr}},
        {"rkhunter", {"/usr/bin/rkhunter", "/usr/sbin/rkhunter", nullptr}},
        {"sshguard", {"/usr/sbin/sshguard", "/usr/bin/sshguard", nullptr}},
    };
    for (const Tool &tool : tools) {
        if (name != tool.name) continue;
        for (const char *path : tool.paths) {
            if (!path) break;
            if (!secure_tool_ancestors(path)) continue;
            const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0) continue;
            struct stat st{};
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                (st.st_mode & 0111) != 0 && st.st_uid == 0 &&
                (st.st_mode & 0022) == 0)
                return VerifiedTool(path, fd);
            close(fd);
        }
        return {};
    }
    return {};
}

static bool have_cmd(const char *name) {
    return name && static_cast<bool>(open_tool(name));
}

static bool tokenize_restricted(const std::string &input,
                                std::vector<std::string> &tokens) {
    std::string token;
    char quote = 0;
    bool escaped = false;
    auto flush = [&] {
        if (!token.empty()) {
            tokens.push_back(token);
            token.clear();
        }
    };
    for (size_t i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (escaped) {
            token += c;
            escaped = false;
            continue;
        }
        if (c == '\\' && quote != '\'') {
            escaped = true;
            continue;
        }
        if (quote) {
            if (c == quote) quote = 0;
            else token += c;
            continue;
        }
        if (c == '\'' || c == '"') {
            quote = c;
            continue;
        }
        if (g_ascii_isspace(c)) {
            flush();
            continue;
        }
        if (c == '|') {
            flush();
            if (i + 1 < input.size() && input[i + 1] == '|') {
                tokens.emplace_back("||");
                ++i;
            } else {
                tokens.emplace_back("|");
            }
            continue;
        }
        if (c == ';') {
            flush();
            tokens.emplace_back(";");
            continue;
        }
        token += c;
    }
    if (escaped || quote) return false;
    flush();
    return true;
}

static void expand_globs(std::vector<std::string> &argv) {
    std::vector<std::string> expanded;
    for (const std::string &arg : argv) {
        // Scanner globs are absolute kernel/boot paths. Never expand patterns
        // in regex/awk arguments against the daemon's working directory.
        if (arg.empty() || arg[0] != '/' || arg.find_first_of("*?[") == std::string::npos) {
            expanded.push_back(arg);
            continue;
        }
        glob_t matches{};
        const int rc = glob(arg.c_str(), GLOB_NOSORT, nullptr, &matches);
        if (rc == 0) {
            for (size_t i = 0; i < matches.gl_pathc; ++i)
                expanded.emplace_back(matches.gl_pathv[i]);
        } else {
            expanded.push_back(arg);
        }
        globfree(&matches);
    }
    argv.swap(expanded);
}

static bool parse_pipeline_tokens(const std::vector<std::string> &tokens,
                                  size_t begin, size_t end, Pipeline &pipeline) {
    ExecStage stage;
    for (size_t i = begin; i < end; ++i) {
        const std::string &tok = tokens[i];
        if (tok == "|") {
            if (stage.argv.empty()) return false;
            expand_globs(stage.argv);
            pipeline.push_back(std::move(stage));
            stage = ExecStage{};
        } else if (tok == "2>/dev/null") {
            stage.stderr_mode = StderrMode::Discard;
        } else if (tok == "2>&1") {
            stage.stderr_mode = StderrMode::Stdout;
        } else if (tok.find('>') != std::string::npos || tok.find('<') != std::string::npos ||
                   tok == "&&" || tok == "||" || tok == ";") {
            return false;
        } else {
            stage.argv.push_back(tok);
        }
    }
    if (stage.argv.empty()) return false;
    expand_globs(stage.argv);
    pipeline.push_back(std::move(stage));
    return true;
}

static void apply_child_limits(guint timeout_ms) {
    struct rlimit lim{};
    lim.rlim_cur = lim.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &lim);
    lim.rlim_cur = lim.rlim_max = 64u << 20;
    (void)setrlimit(RLIMIT_FSIZE, &lim);
    const rlim_t cpu = std::max<rlim_t>(2, static_cast<rlim_t>(timeout_ms / 1000 + 2));
    lim.rlim_cur = lim.rlim_max = cpu;
    (void)setrlimit(RLIMIT_CPU, &lim);
}

static char *run_pipeline(const Pipeline &pipeline, const char *label) {
    last_command = {};
    if (pipeline.empty()) return nullptr;

    // Resolve, open and validate every executable before forking. Each child
    // executes this same descriptor, so a pathname replacement after
    // validation cannot substitute different root-context code.
    std::vector<VerifiedTool> tools;
    tools.reserve(pipeline.size());
    for (const ExecStage &stage : pipeline) {
        if (stage.argv.empty()) {
            last_command.spawn_error = EINVAL;
            remember_command_issue(label, strerror(EINVAL));
            return nullptr;
        }
        VerifiedTool tool = open_tool(stage.argv.front());
        if (!tool) {
            last_command.spawn_error = ENOENT;
            remember_command_issue(label, strerror(ENOENT));
            return nullptr;
        }
        tools.push_back(std::move(tool));
    }

    int outpipe[2] = {-1, -1}, errpipe[2] = {-1, -1};
    if (pipe2(outpipe, O_CLOEXEC) != 0 || pipe2(errpipe, O_CLOEXEC) != 0) {
        if (outpipe[0] >= 0) { close(outpipe[0]); close(outpipe[1]); }
        remember_command_issue(label, "pipe failed");
        return nullptr;
    }
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) {
        close(outpipe[0]); close(outpipe[1]); close(errpipe[0]); close(errpipe[1]);
        remember_command_issue(label, "cannot open /dev/null");
        return nullptr;
    }

    const guint timeout_ms = active_options && active_options->command_timeout_ms
                           ? active_options->command_timeout_ms : 30000;
    std::vector<pid_t> pids;
    pid_t pgid = -1;
    int previous_read = -1;
    int spawn_error = 0;

    for (size_t index = 0; index < pipeline.size(); ++index) {
        const ExecStage &stage = pipeline[index];
        const int executable_fd = tools[index].fd;

        int next_pipe[2] = {-1, -1};
        if (index + 1 < pipeline.size() && pipe2(next_pipe, O_CLOEXEC) != 0) {
            spawn_error = errno;
            break;
        }

        // Build argv before fork: the monitor/GUI may be multithreaded, so the
        // child must not allocate from the process heap before execve().
        std::vector<char *> child_argv;
        child_argv.reserve(stage.argv.size() + 1);
        for (const std::string &arg : stage.argv)
            child_argv.push_back(const_cast<char *>(arg.c_str()));
        child_argv.push_back(nullptr);

        pid_t pid = fork();
        if (pid < 0) {
            spawn_error = errno;
            if (next_pipe[0] >= 0) { close(next_pipe[0]); close(next_pipe[1]); }
            break;
        }
        if (pid == 0) {
            const pid_t child_group = pgid > 0 ? pgid : 0;
            (void)setpgid(0, child_group);
            apply_child_limits(timeout_ms);

            if (previous_read >= 0) (void)dup2(previous_read, STDIN_FILENO);
            else (void)dup2(devnull, STDIN_FILENO);
            if (index + 1 < pipeline.size()) (void)dup2(next_pipe[1], STDOUT_FILENO);
            else (void)dup2(outpipe[1], STDOUT_FILENO);
            if (stage.stderr_mode == StderrMode::Discard)
                (void)dup2(devnull, STDERR_FILENO);
            else if (stage.stderr_mode == StderrMode::Stdout)
                (void)dup2(STDOUT_FILENO, STDERR_FILENO);
            else
                (void)dup2(errpipe[1], STDERR_FILENO);

#ifdef SYS_close_range
            if (executable_fd > 3)
                (void)syscall(SYS_close_range, 3u,
                              static_cast<unsigned>(executable_fd - 1), 0u);
            (void)syscall(SYS_close_range,
                          static_cast<unsigned>(executable_fd + 1), ~0u, 0u);
#else
            const long maxfd = std::min<long>(4096, sysconf(_SC_OPEN_MAX));
            for (int fd = 3; fd < maxfd; ++fd)
                if (fd != executable_fd) close(fd);
#endif
            char env_path[] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
            char env_lang[] = "LANG=C";
            char env_lc[] = "LC_ALL=C";
            char env_home[] = "HOME=/";
            char *envp[] = {env_path, env_lang, env_lc, env_home, nullptr};
            // Keep the descriptor across interpreter startup as well: Linux
            // cannot execute a script by fd when that fd is close-on-exec.
            const int fd_flags = fcntl(executable_fd, F_GETFD, 0);
            if (fd_flags >= 0)
                (void)fcntl(executable_fd, F_SETFD, fd_flags & ~FD_CLOEXEC);
            fexecve(executable_fd, child_argv.data(), envp);
            _exit(127);
        }

        if (pgid < 0) pgid = pid;
        (void)setpgid(pid, pgid);
        pids.push_back(pid);
        if (previous_read >= 0) close(previous_read);
        if (next_pipe[1] >= 0) close(next_pipe[1]);
        previous_read = next_pipe[0];
    }

    if (previous_read >= 0) close(previous_read);
    close(outpipe[1]);
    close(errpipe[1]);
    close(devnull);

    if (spawn_error != 0) {
        if (pgid > 0) kill(-pgid, SIGKILL);
        for (pid_t pid : pids) (void)waitpid(pid, nullptr, 0);
        close(outpipe[0]); close(errpipe[0]);
        last_command.spawn_error = spawn_error;
        remember_command_issue(label, strerror(spawn_error));
        return nullptr;
    }
    last_command.spawned = true;
    fcntl(outpipe[0], F_SETFL, fcntl(outpipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(errpipe[0], F_SETFL, fcntl(errpipe[0], F_GETFL, 0) | O_NONBLOCK);

    std::string output;
    constexpr size_t max_output = 1u << 20;
    const gint64 started = g_get_monotonic_time();
    size_t remaining = pids.size();
    bool stdout_eof = false, stderr_eof = false;
    auto drain = [&](int fd, std::string &destination, bool &eof) {
        char buffer[8192];
        for (;;) {
            const ssize_t n = read(fd, buffer, sizeof(buffer));
            if (n > 0) {
                if (output.size() + last_command.error_output.size() +
                    static_cast<size_t>(n) > max_output) {
                    last_command.output_limited = true;
                    return;
                }
                destination.append(buffer, static_cast<size_t>(n));
                continue;
            }
            if (n == 0) eof = true;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                eof = true;
            return;
        }
    };

    while (remaining > 0 || !stdout_eof || !stderr_eof) {
        drain(outpipe[0], output, stdout_eof);
        drain(errpipe[0], last_command.error_output, stderr_eof);
        if (last_command.output_limited || scan_was_cancelled() ||
            g_get_monotonic_time() - started > static_cast<gint64>(timeout_ms) * 1000) {
            last_command.cancelled = scan_was_cancelled();
            last_command.timed_out = !last_command.cancelled && !last_command.output_limited;
            kill(-pgid, SIGKILL);
        }

        remaining = 0;
        for (size_t i = 0; i < pids.size(); ++i) {
            if (pids[i] <= 0) continue;
            int status = 0;
            const pid_t waited = waitpid(pids[i], &status, WNOHANG);
            if (waited == pids[i]) {
                if (i + 1 == pids.size()) last_command.status = status;
                pids[i] = -1;
            } else if (waited == 0 || (waited < 0 && errno == EINTR)) {
                ++remaining;
            } else {
                pids[i] = -1;
                if (i + 1 == pids.size()) last_command.status = -1;
            }
        }
        if ((last_command.timed_out || last_command.cancelled || last_command.output_limited) &&
            remaining > 0) {
            for (pid_t &pid : pids) {
                if (pid > 0) {
                    int status = 0;
                    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                    pid = -1;
                }
            }
            remaining = 0;
        }
        if (remaining > 0 || !stdout_eof || !stderr_eof) {
            struct pollfd pfds[2] = {
                {outpipe[0], static_cast<short>(POLLIN | POLLHUP), 0},
                {errpipe[0], static_cast<short>(POLLIN | POLLHUP), 0},
            };
            (void)poll(pfds, 2, 50);
        }
    }
    close(outpipe[0]); close(errpipe[0]);

    if (last_command.cancelled) remember_command_issue(label, "cancelled");
    else if (last_command.timed_out) remember_command_issue(label, "timed out");
    else if (last_command.output_limited) remember_command_issue(label, "output limit exceeded");
    else if (last_command.status < 0 || !WIFEXITED(last_command.status))
        remember_command_issue(label, "terminated abnormally");
    else {
        const int code = WEXITSTATUS(last_command.status);
        if (code == 2 || code >= 4) {
            std::string why = "exit " + std::to_string(code);
            if (!last_command.error_output.empty()) {
                std::string error = last_command.error_output;
                while (!error.empty() && g_ascii_isspace(error.back())) error.pop_back();
                if (error.size() > 160) error.resize(160);
                if (!error.empty()) why += " (" + error + ")";
            }
            remember_command_issue(label, why.c_str());
        }
    }

    char *result = static_cast<char *>(g_malloc(output.size() + 1));
    memcpy(result, output.data(), output.size());
    result[output.size()] = '\0';
    return result;
}

static char *run_firewalld_policy(const char *label) {
    Pipeline active{{{{"firewall-cmd", "--get-active-zones"}, StderrMode::Discard}}};
    char *raw = run_pipeline(active, label);
    std::vector<std::string> zones;
    if (raw && command_reliable()) {
        std::istringstream lines(raw);
        std::string line;
        while (std::getline(lines, line)) {
            if (!line.empty() && !g_ascii_isspace(line[0])) {
                const size_t space = line.find_first_of(" \t");
                zones.push_back(line.substr(0, space));
            }
        }
    }
    g_free(raw);
    if (zones.empty()) {
        Pipeline def{{{{"firewall-cmd", "--get-default-zone"}, StderrMode::Discard}}};
        raw = run_pipeline(def, label);
        if (!raw || !command_reliable()) { g_free(raw); return g_strdup(""); }
        char *zone = g_strstrip(raw);
        if (*zone) zones.emplace_back(zone);
        g_free(raw);
    }
    std::string result;
    for (const std::string &zone : zones) {
        Pipeline target{{{{"firewall-cmd", "--zone=" + zone, "--get-target"},
                           StderrMode::Discard}}};
        raw = run_pipeline(target, label);
        if (!raw || !command_reliable()) { g_free(raw); return g_strdup(""); }
        result += zone + "\t" + std::string(g_strstrip(raw)) + "\n";
        g_free(raw);
    }
    last_command.spawned = true;
    last_command.status = 0;
    return g_strdup(result.c_str());
}

/* Restricted command compatibility layer. It accepts only the small shell-like
 * grammar used by Sentinel's own static scanner commands. Executables are
 * resolved through tool_path(), never PATH; there is no expansion, command
 * substitution, shell, or inherited environment. */
static char *run_cmd(const char *cmd) {
    if (!cmd) return nullptr;
    const std::string input(cmd);
    if (input.rfind("zones=\"$(firewall-cmd", 0) == 0)
        return run_firewalld_policy(cmd);

    std::vector<std::string> tokens;
    if (!tokenize_restricted(input, tokens) || tokens.empty()) {
        last_command = {};
        last_command.spawn_error = EINVAL;
        remember_command_issue(cmd, "unsupported command syntax");
        return nullptr;
    }

    // The only scanner sequence is `aa-status --enabled ...; echo $?`. Preserve
    // its historical output without invoking a shell or a second executable.
    auto semicolon = std::find(tokens.begin(), tokens.end(), ";");
    if (semicolon != tokens.end()) {
        const size_t pos = static_cast<size_t>(semicolon - tokens.begin());
        if (pos + 2 == tokens.size() && tokens[pos + 1] == "echo" &&
            tokens[pos + 2] == "$?") {
            Pipeline first;
            if (!parse_pipeline_tokens(tokens, 0, pos, first)) return nullptr;
            char *ignored = run_pipeline(first, cmd);
            g_free(ignored);
            const int code = last_command.status >= 0 && WIFEXITED(last_command.status)
                           ? WEXITSTATUS(last_command.status) : 127;
            last_command.spawned = true;
            last_command.status = 0;
            return g_strdup_printf("%d\n", code);
        }
        last_command = {};
        last_command.spawn_error = EINVAL;
        remember_command_issue(cmd, "unsupported sequence");
        return nullptr;
    }

    auto or_it = std::find(tokens.begin(), tokens.end(), "||");
    if (or_it != tokens.end()) {
        const size_t pos = static_cast<size_t>(or_it - tokens.begin());
        Pipeline first, fallback;
        if (!parse_pipeline_tokens(tokens, 0, pos, first) ||
            !parse_pipeline_tokens(tokens, pos + 1, tokens.size(), fallback)) {
            last_command = {};
            last_command.spawn_error = EINVAL;
            remember_command_issue(cmd, "unsupported fallback");
            return nullptr;
        }
        char *out = run_pipeline(first, cmd);
        if (command_reliable()) return out;
        g_free(out);
        return run_pipeline(fallback, cmd);
    }

    Pipeline pipeline;
    if (!parse_pipeline_tokens(tokens, 0, tokens.size(), pipeline)) {
        last_command = {};
        last_command.spawn_error = EINVAL;
        remember_command_issue(cmd, "unsupported command syntax");
        return nullptr;
    }
    return run_pipeline(pipeline, cmd);
}

} // namespace

static char *chomp_dup(const char *s) {
    if (!s) return g_strdup("");
    char *d = g_strdup(s);
    g_strstrip(d);
    return d;
}

static std::string os_pretty_name() {
    std::ifstream release("/etc/os-release");
    std::string line;
    while (std::getline(release, line)) {
        if (line.rfind("PRETTY_NAME=", 0) != 0) continue;
        std::string value = line.substr(strlen("PRETTY_NAME="));
        if (value.size() >= 2 &&
            ((value.front() == '"' && value.back() == '"') ||
             (value.front() == '\'' && value.back() == '\'')))
            value = value.substr(1, value.size() - 2);
        std::string decoded;
        for (size_t i = 0; i < value.size(); ++i) {
            if (value[i] == '\\' && i + 1 < value.size() &&
                (value[i + 1] == '\\' || value[i + 1] == '"' ||
                 value[i + 1] == '\'' || value[i + 1] == '$' ||
                 value[i + 1] == '`'))
                decoded += value[++i];
            else
                decoded += value[i];
        }
        return decoded;
    }
    return "";
}

/* ------------------------------------------------------------------ */
/* Individual checks. Each takes the report and appends findings.      */
/* ------------------------------------------------------------------ */

static void check_updates(ScanReport *r) {
    if (have_cmd("apt-get")) {
        char *out = run_cmd("apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null "
                            "| grep -c '^Inst' ");
        int pending = 0;
        const bool pending_ok = command_reliable(true) &&
                                parse_nonnegative_count(out, pending);
        g_free(out);
        char *sec = run_cmd("apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null "
                            "| grep -i '^Inst' | grep -ci security");
        int secn = 0;
        const bool security_ok = command_reliable(true) &&
                                 parse_nonnegative_count(sec, secn);
        g_free(sec);
        if (!pending_ok || !security_ok) {
            add_finding(r, "Updates", "Package update check unavailable", SEV_LOW,
                        "apt-get did not return a reliable upgrade simulation.",
                        "Fix the package-manager error and scan again; do not assume "
                        "the system is current from this scan.", NULL);
            return;
        }
        if (pending == 0) {
            add_finding(r, "Updates", "System packages up to date", SEV_OK,
                        "No pending package upgrades detected.", "", NULL);
        } else {
            char d[256];
            g_snprintf(d, sizeof d, "%d package(s) can be upgraded, "
                       "%d of which are security updates.", pending, secn);
            add_finding(r, "Updates", "Pending package updates",
                        secn > 0 ? SEV_HIGH : SEV_MEDIUM, d,
                        "Apply outstanding updates, especially security ones. "
                        "Reboot afterwards if the kernel was updated.",
                        "sudo apt-get update && sudo apt-get upgrade -y");
        }
    }
    /* Unattended-upgrades present? */
    if (have_cmd("apt-get")) {
        char *u = run_cmd("dpkg -l unattended-upgrades 2>/dev/null | grep -c '^ii'");
        int has = u ? atoi(u) : 0;
        g_free(u);
        if (!has) {
            add_finding(r, "Updates", "Automatic security updates not installed",
                        SEV_LOW, "The unattended-upgrades package is not installed.",
                        "Install and enable unattended-upgrades so security "
                        "patches are applied automatically.",
                        "sudo apt-get install -y unattended-upgrades && "
                        "sudo dpkg-reconfigure -plow unattended-upgrades");
        } else {
            add_finding(r, "Updates", "Automatic security updates available",
                        SEV_OK, "unattended-upgrades is installed.", "", NULL);
        }
    }
}

static void check_firewall(ScanReport *r) {
    if (have_cmd("ufw")) {
        /* `ufw status` needs root; capture stderr so we can tell "inactive"
         * apart from "permission denied" and avoid a false HIGH finding. */
        char *out = run_cmd("ufw status verbose 2>&1");
        char *s = chomp_dup(out);
        g_free(out);
        UfwState ufw = classify_ufw_status(s ? s : "");
        if (ufw == UfwState::Unknown) {
            add_finding(r, "Firewall", "Firewall status unknown (needs root)",
                        SEV_LOW, "UFW is installed but its status could not be "
                        "read without root.",
                        "Run Sentinel's scanner as root to verify the "
                        "firewall is active.", NULL);
            g_free(s);
            return;
        }
        if (ufw == UfwState::Active) {
            char *lower = g_ascii_strdown(s, -1);
            const bool deny_incoming =
                g_strstr_len(lower, -1, "default: deny (incoming)") ||
                g_strstr_len(lower, -1, "default: reject (incoming)");
            g_free(lower);
            r->firewall_active = deny_incoming;
            if (deny_incoming)
                add_finding(r, "Firewall", "UFW default-deny firewall is active",
                            SEV_OK, s, "", NULL);
            else
                add_finding(r, "Firewall",
                            "UFW active without default-deny incoming",
                            SEV_MEDIUM, s,
                            "Set the incoming default policy to deny or reject; an "
                            "active service alone does not prove unsolicited traffic "
                            "is blocked.",
                            "sudo ufw default deny incoming");
        } else {
            add_finding(r, "Firewall", "Firewall inactive", SEV_HIGH,
                        "UFW is installed but not active.",
                        "Enable a default-deny firewall. Allow only services "
                        "you intentionally expose.",
                        "sudo ufw default deny incoming && "
                        "sudo ufw default allow outgoing && sudo ufw enable");
        }
        g_free(s);
    } else if (have_cmd("firewall-cmd")) {
        char *state_out = run_cmd("firewall-cmd --state 2>/dev/null");
        const bool state_checked = command_reliable();
        char *state = chomp_dup(state_out); g_free(state_out);
        if (!state_checked || !g_str_equal(state, "running")) {
            add_finding(r, "Firewall", "firewalld not running", SEV_HIGH,
                        "firewalld is installed but did not report a running state.",
                        "Start and enable firewalld.",
                        "sudo systemctl enable --now firewalld");
            g_free(state);
            return;
        }
        g_free(state);

        // A running daemon is not enough: an active zone with target ACCEPT is
        // effectively permissive. Inspect all active zones, falling back to the
        // default zone when no interface/source is currently assigned.
        char *policy_out = run_cmd(
            "zones=\"$(firewall-cmd --get-active-zones 2>/dev/null | "
            "sed -n '/^[^[:space:]]/s/[[:space:]].*//p')\"; "
            "[ -n \"$zones\" ] || zones=\"$(firewall-cmd --get-default-zone 2>/dev/null)\"; "
            "for zone in $zones; do "
            "printf '%s\\t' \"$zone\"; "
            "firewall-cmd --zone=\"$zone\" --get-target 2>/dev/null || exit 2; "
            "done");
        const bool policy_checked = command_reliable();
        char *policy = chomp_dup(policy_out); g_free(policy_out);
        if (!policy_checked || !policy || !*policy) {
            r->firewall_active = FALSE;
            add_finding(r, "Firewall", "firewalld policy could not be verified",
                        SEV_LOW,
                        "firewalld is running, but Sentinel could not read the "
                        "effective target for its active/default zones.",
                        "Inspect each active zone and ensure its target is not ACCEPT.",
                        "sudo firewall-cmd --get-active-zones");
        } else {
            std::string targets = policy;
            bool permissive = false;
            std::istringstream lines(targets);
            std::string line;
            while (std::getline(lines, line))
                if (line.size() >= 7 &&
                    line.compare(line.size() - 6, 6, "ACCEPT") == 0)
                    permissive = true;
            r->firewall_active = !permissive;
            add_finding(r, "Firewall",
                        permissive ? "firewalld has an ACCEPT-target zone"
                                   : "firewalld default-deny policy is active",
                        permissive ? SEV_MEDIUM : SEV_OK,
                        policy,
                        permissive
                            ? "Change ACCEPT-target zones to a restrictive target "
                              "and allow only intended services."
                            : "",
                        permissive
                            ? "sudo firewall-cmd --permanent --zone=<zone> "
                              "--set-target=default && sudo firewall-cmd --reload"
                            : NULL);
        }
        g_free(policy);
    } else {
        add_finding(r, "Firewall", "No host firewall detected", SEV_MEDIUM,
                    "Neither ufw nor firewalld is installed.",
                    "Install a host firewall and enable a default-deny policy.",
                    "sudo apt-get install -y ufw && sudo ufw enable");
    }
}

/* TRUE if a "addr:port" local endpoint is bound to a wildcard (all-interface)
 * address rather than a specific IP or loopback. */
/* Parse `ss -tulpn` and report publicly-bound endpoints. TCP listeners are
 * treated as genuine exposed services (more serious); UDP sockets are usually
 * a client/browser side-effect (QUIC/HTTP-3, WebRTC, mDNS) so they are noted
 * far more gently. An active host firewall reduces the severity of TCP cases. */
static void check_listening_ports(ScanReport *r) {
    if (!have_cmd("ss")) return;
    char *out = run_cmd("ss -tulpnH 2>/dev/null");
    const bool checked = command_reliable();
    if (!checked) {
        g_free(out);
        add_finding(r, "Network", "Listening-port check unavailable", SEV_LOW,
                    "The socket inventory command failed, timed out, or exceeded "
                    "its output limit; no clean network conclusion was made.",
                    "Resolve the ss command error and scan again.", NULL);
        return;
    }
    char **lines = g_strsplit(out, "\n", -1);
    g_free(out);

    GString *tcp_pub = g_string_new(NULL);
    GString *udp_pub = g_string_new(NULL);
    int tcp_count = 0, udp_count = 0;

    for (int i = 0; lines[i]; i++) {
        if (!*lines[i]) continue;
        /* Columns: Netid State Recv-Q Send-Q LocalAddr:Port PeerAddr:Port Process */
        char **col = g_strsplit_set(lines[i], " \t", -1);
        char *tok[16]; int n = 0;
        for (int j = 0; col[j] && n < 16; j++)
            if (*col[j]) tok[n++] = col[j];
        if (n >= 5) {
            const char *netid = tok[0];
            const char *local = tok[4];
            /* Process column only present when we have privilege; guard it. */
            const char *proc  = (n >= 7) ? tok[n-1] : "(process hidden — run as root)";
            if (endpoint_is_externally_bound(local)) {
                gboolean is_tcp = g_str_has_prefix(netid, "tcp");
                char *line = g_strdup_printf("  %-4s %-24s %s\n",
                                             netid, local, proc);
                if (is_tcp) { g_string_append(tcp_pub, line); tcp_count++; }
                else        { g_string_append(udp_pub, line); udp_count++; }
                g_free(line);
            }
        }
        g_strfreev(col);
    }
    g_strfreev(lines);

    if (tcp_count == 0 && udp_count == 0) {
        add_finding(r, "Network", "No services bound to externally reachable addresses",
                    SEV_OK, "All listening sockets are bound to localhost "
                    "(127.0.0.0/8 / ::1).", "", NULL);
    }

    /* --- TCP listeners: the ones that actually matter --- */
    if (tcp_count > 0) {
        Severity sev = r->firewall_active ? SEV_MEDIUM : SEV_HIGH;
        char d[2048];
        g_snprintf(d, sizeof d,
                   "%d TCP service(s) are LISTENING on wildcard or non-loopback "
                   "addresses, i.e. potentially reachable from other machines%s:\n%s",
                   tcp_count,
                   r->firewall_active ? " (a host firewall is active, which "
                   "limits who can reach them)" : "",
                   tcp_pub->str);
        add_finding(r, "Network", "TCP services exposed on reachable addresses",
                    sev, d,
                    r->firewall_active
                    ? "These are real network services. Your firewall is "
                      "active, so the immediate risk is reduced, but confirm "
                      "each one is meant to be reachable. If a service only "
                      "needs local access, bind it to 127.0.0.1; otherwise make "
                      "sure it is patched and requires authentication."
                    : "A TCP service bound to 0.0.0.0 accepts connections from "
                      "anywhere that can route to this host. Bind it to "
                      "127.0.0.1 if it only needs to be local, and/or enable a "
                      "firewall. Make sure each exposed service is patched and "
                      "authenticated.",
                    "sudo ss -tlpn   # review each listener, then restrict it "
                    "in the app config or firewall");
    }

    /* --- UDP sockets: almost always benign client-side traffic --- */
    if (udp_count > 0) {
        char d[2048];
        g_snprintf(d, sizeof d,
                   "%d UDP socket(s) are bound to wildcard or non-loopback addresses. "
                   "NOTE: this is often NOT a security "
                   "problem — web browsers, media apps and system services open "
                   "outbound UDP ports for QUIC/HTTP-3, WebRTC and mDNS, and the "
                   "port number is random and changes each run:\n%s",
                   udp_count, udp_pub->str);
        add_finding(r, "Network", "UDP sockets bound to all interfaces (usually benign)",
                    SEV_LOW, d,
                    "Unlike TCP, a UDP socket here is normally a client (e.g. a "
                    "browser doing QUIC/HTTP-3 or a video call), not a server "
                    "waiting for inbound connections. Only investigate if you "
                    "recognise a server process you did not intend to expose. "
                    "Closing the application removes the socket.",
                    NULL);
    }

    g_string_free(tcp_pub, TRUE);
    g_string_free(udp_pub, TRUE);
}

static void check_ssh(ScanReport *r) {
    if (!g_file_test("/etc/ssh/sshd_config", G_FILE_TEST_EXISTS)) {
        add_finding(r, "SSH", "OpenSSH server not configured", SEV_OK,
                    "No /etc/ssh/sshd_config present; SSH server likely not "
                    "installed.", "", NULL);
        return;
    }
    char *cfg = run_cmd("sshd -T 2>/dev/null || cat /etc/ssh/sshd_config");
    if (!command_reliable() || !cfg) {
        g_free(cfg);
        add_finding(r, "SSH", "SSH configuration check unavailable", SEV_LOW,
                    "Neither effective sshd configuration nor its source file "
                    "could be read reliably.",
                    "Validate sshd_config permissions and run sshd -T manually.",
                    NULL);
        return;
    }
    char *low = g_ascii_strdown(cfg, -1);
    g_free(cfg);

    if (g_strstr_len(low, -1, "permitrootlogin yes")) {
        add_finding(r, "SSH", "Root SSH login permitted", SEV_HIGH,
                    "PermitRootLogin is set to yes.",
                    "Disable direct root login over SSH; log in as a normal "
                    "user and escalate with sudo.",
                    "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' "
                    "/etc/ssh/sshd_config && sudo systemctl restart ssh");
    }
    if (g_strstr_len(low, -1, "passwordauthentication yes")) {
        add_finding(r, "SSH", "SSH password authentication enabled", SEV_MEDIUM,
                    "PasswordAuthentication is enabled.",
                    "Prefer key-based authentication and disable passwords to "
                    "defeat brute-force and credential-stuffing.",
                    "sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' "
                    "/etc/ssh/sshd_config && sudo systemctl restart ssh");
    }
    if (g_strstr_len(low, -1, "permitemptypasswords yes")) {
        add_finding(r, "SSH", "SSH permits empty passwords", SEV_CRITICAL,
                    "PermitEmptyPasswords is enabled — an account with a blank "
                    "password could be logged into over the network.",
                    "Never allow empty-password SSH logins.",
                    "sudo sed -i 's/^#\\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' "
                    "/etc/ssh/sshd_config && sudo systemctl restart ssh");
    }
    if (g_strstr_len(low, -1, "x11forwarding yes")) {
        add_finding(r, "SSH", "SSH X11 forwarding enabled", SEV_LOW,
                    "X11Forwarding is enabled.",
                    "Disable X11 forwarding unless you genuinely need it; it widens "
                    "the trust boundary between the server and connecting clients.",
                    "sudo sed -i 's/^#\\?X11Forwarding.*/X11Forwarding no/' "
                    "/etc/ssh/sshd_config && sudo systemctl restart ssh");
    }
    g_free(low);
}

static void check_sudoers(ScanReport *r) {
    if (g_access("/etc/sudoers", R_OK) != 0) {
        add_finding(r, "Privileges", "Sudo rule check skipped (needs root)",
                    SEV_LOW, "/etc/sudoers is not readable without root, so "
                    "passwordless-sudo rules could not be checked.",
                    "Run Sentinel's scanner as root for the full check.",
                    NULL);
        return;
    }
    char *out = run_cmd("grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null");
    const bool checked = command_reliable(true);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Privileges", "Sudo rule check unavailable", SEV_LOW,
                    "The sudoers search failed, so NOPASSWD rules were not verified.",
                    "Check sudoers readability and scan again.", NULL);
    } else if (s && *s) {
        add_finding(r, "Privileges", "Passwordless sudo (NOPASSWD) configured",
                    SEV_HIGH, s,
                    "A NOPASSWD sudo rule lets this user — and anything running "
                    "as them, including a compromised app — become root without "
                    "re-entering a password. This is sometimes set intentionally "
                    "for convenience on a single-user machine; if so, understand "
                    "that it removes a key barrier to privilege escalation. The "
                    "safer setup is to scope NOPASSWD to a specific command, or "
                    "remove it and accept the occasional password prompt.",
                    "sudo visudo   # remove or narrow the NOPASSWD rule");
    } else {
        add_finding(r, "Privileges", "No passwordless sudo rules", SEV_OK,
                    "No NOPASSWD entries found in sudoers.", "", NULL);
    }
    g_free(s);
}

static void check_accounts(ScanReport *r) {
    /* Non-root UID 0 accounts. */
    char *uid0 = run_cmd("awk -F: '($3==0){print $1}' /etc/passwd | grep -v '^root$'");
    const bool uid0_checked = command_reliable(true);
    char *u = chomp_dup(uid0); g_free(uid0);
    if (!uid0_checked) {
        add_finding(r, "Accounts", "UID 0 account check unavailable", SEV_LOW,
                    "The passwd database query did not complete reliably.",
                    "Check /etc/passwd readability and scan again.", NULL);
    } else if (u && *u) {
        add_finding(r, "Accounts", "Extra UID 0 (root-equivalent) account",
                    SEV_CRITICAL, u,
                    "Accounts other than root with UID 0 have full root power. "
                    "Investigate and remove unless intentional.",
                    "sudo passwd -l <user>   # and review /etc/passwd");
    }
    g_free(u);

    /* Empty password fields. Reading /etc/shadow needs root; never shell out to
     * sudo here — in a GUI with no terminal that would hang waiting for input. */
    if (g_access("/etc/shadow", R_OK) != 0) {
        add_finding(r, "Accounts", "Empty-password check skipped (needs root)",
                    SEV_LOW, "/etc/shadow is not readable, so accounts with "
                    "empty passwords could not be checked.",
                    "Run Sentinel's scanner as root for the full account "
                    "audit.", NULL);
    } else {
        char *empty = run_cmd("awk -F: '($2==\"\"){print $1}' /etc/shadow 2>/dev/null");
        const bool checked = command_reliable();
        char *e = chomp_dup(empty); g_free(empty);
        if (!checked) {
            add_finding(r, "Accounts", "Empty-password check unavailable", SEV_LOW,
                        "The shadow-password query failed; empty passwords were not verified.",
                        "Check /etc/shadow and scan again.", NULL);
        } else if (e && *e) {
            add_finding(r, "Accounts", "Account(s) with empty password",
                        SEV_CRITICAL, e,
                        "These accounts can be logged into with no password at "
                        "all. Lock the account or set a password immediately.",
                        "sudo passwd -l <user>");
        } else {
            add_finding(r, "Accounts", "No accounts with empty passwords", SEV_OK,
                        "Every account in /etc/shadow has a password set or is "
                        "locked.", "", NULL);
        }
        g_free(e);
    }
}

static void check_world_writable(ScanReport *r) {
    /* World-writable files in sensitive dirs, excluding sticky-bit dirs. */
    char *out = run_cmd("find /etc /usr/bin /usr/sbin /bin /sbin -xdev -type f "
                        "-perm -0002 2>/dev/null");
    const bool checked = command_reliable();
    keep_first_lines(out, 20);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Filesystem", "World-writable file check unavailable",
                    SEV_LOW, "The filesystem query failed or exceeded its deadline.",
                    "Resolve the scanner error and scan again.", NULL);
    } else if (s && *s) {
        add_finding(r, "Filesystem", "World-writable files in system dirs",
                    SEV_HIGH, s,
                    "Any user can modify these files. Remove the world-writable "
                    "bit.", "sudo chmod o-w <file>");
    } else {
        add_finding(r, "Filesystem", "No world-writable system files", SEV_OK,
                    "No world-writable files found in core system directories.",
                    "", NULL);
    }
    g_free(s);
}

static void check_suid(ScanReport *r) {
    /* Inventory the root filesystem, count everything, and bound display size. */
    char *out = run_cmd("find / -xdev -perm -4000 -type f 2>/dev/null");
    const bool checked = command_reliable();
    const size_t total = checked ? count_nonempty_lines(out) : 0;
    keep_first_lines(out, 40);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Filesystem", "SUID inventory unavailable", SEV_LOW,
                    "The filesystem-wide SUID query failed or exceeded its deadline.",
                    "Resolve the scanner error and scan again.", NULL);
        g_free(s);
        return;
    }
    const size_t shown = std::min<size_t>(total, 40);
    const size_t omitted = total - shown;
    std::string detail = std::to_string(total) +
        " SUID binaries found on the root filesystem; showing " +
        std::to_string(shown) + "; " + std::to_string(omitted) +
        " additional entries omitted from this view. This is informational — "
        "a typical Linux system has 15-30, and most below are standard system "
        "tools like sudo, passwd, mount and su):\n" + (s ? s : "");
    if (omitted)
        detail += "\nReview the complete command output for the omitted entries.";
    add_finding(r, "Filesystem", "SUID binaries inventory (informational)", SEV_LOW,
                detail.c_str(),
                "SUID binaries run with their owner's privileges (often root). "
                "Having them is normal and expected. Only act if you spot a "
                "binary you do not recognise or that was added by a non-standard "
                "package — those are worth investigating. There is nothing to "
                "fix here by default.",
                "sudo chmod u-s <binary>   # ONLY for an unexpected binary you "
                "have confirmed does not need SUID");
    g_free(s);
}

static void check_kernel_hardening(ScanReport *r) {
    /* "atleast" = TRUE means any value >= want is acceptable (so a stricter
     * setting such as kptr_restrict=2 or rp_filter=2 is not flagged). */
    struct { const char *key; const char *want; gboolean atleast; const char *why; const char *sev_detail; Severity sev; } params[] = {
        { "kernel.randomize_va_space", "2", FALSE,
          "ASLR should be set to 2 (full randomization).", "ASLR", SEV_HIGH },
        { "net.ipv4.conf.all.rp_filter", "1", TRUE,
          "Reverse-path filtering helps block spoofed packets (1=strict, 2=loose).", "rp_filter", SEV_LOW },
        { "net.ipv4.tcp_syncookies", "1", TRUE,
          "SYN cookies mitigate SYN-flood denial of service.", "syncookies", SEV_LOW },
        { "net.ipv4.conf.all.accept_redirects", "0", FALSE,
          "ICMP redirects should not be accepted on a host.", "accept_redirects", SEV_LOW },
        { "kernel.kptr_restrict", "1", TRUE,
          "Restricting kernel pointer exposure hampers exploit development.", "kptr_restrict", SEV_LOW },
    };
    for (size_t i = 0; i < G_N_ELEMENTS(params); i++) {
        char cmd[128];
        g_snprintf(cmd, sizeof cmd, "sysctl -n %s 2>/dev/null", params[i].key);
        char *out = run_cmd(cmd);
        char *v = chomp_dup(out); g_free(out);
        if (!v || !*v) { g_free(v); continue; } /* key not present on this kernel */
        gboolean ok = params[i].atleast ? (atoi(v) >= atoi(params[i].want))
                                         : g_str_equal(v, params[i].want);
        if (!ok) {
            char d[256], fix[256], title[128];
            g_snprintf(title, sizeof title, "Kernel param %s = %s (want %s)",
                       params[i].sev_detail, v, params[i].want);
            g_snprintf(d, sizeof d, "%s is %s; recommended %s. %s",
                       params[i].key, v, params[i].want, params[i].why);
            g_snprintf(fix, sizeof fix,
                       "printf '%s = %s\\n' | sudo tee "
                       "/etc/sysctl.d/99-sentinel-%s.conf "
                       "&& sudo sysctl --system", params[i].key, params[i].want,
                       params[i].sev_detail);
            add_finding(r, "Kernel", title, params[i].sev, d, params[i].why, fix);
        }
        g_free(v);
    }
}

static std::string unescape_mountinfo(std::string value) {
    for (size_t pos = 0; (pos = value.find('\\', pos)) != std::string::npos;) {
        if (pos + 3 < value.size() &&
            value[pos + 1] >= '0' && value[pos + 1] <= '7' &&
            value[pos + 2] >= '0' && value[pos + 2] <= '7' &&
            value[pos + 3] >= '0' && value[pos + 3] <= '7') {
            const char decoded = static_cast<char>((value[pos + 1] - '0') * 64 +
                                                   (value[pos + 2] - '0') * 8 +
                                                   value[pos + 3] - '0');
            value.replace(pos, 4, 1, decoded);
        } else {
            ++pos;
        }
    }
    return value;
}

static std::string mount_device_number(const std::string &wanted) {
    std::ifstream mounts("/proc/self/mountinfo");
    std::string line, best;
    size_t best_len = 0;
    while (std::getline(mounts, line)) {
        std::istringstream fields(line);
        std::string id, parent, device, root, mountpoint;
        if (!(fields >> id >> parent >> device >> root >> mountpoint)) continue;
        mountpoint = unescape_mountinfo(mountpoint);
        const bool contains = wanted == mountpoint ||
            (mountpoint != "/" && wanted.rfind(mountpoint + "/", 0) == 0) ||
            (mountpoint == "/" && !wanted.empty() && wanted[0] == '/');
        if (contains && mountpoint.size() >= best_len) {
            best = device;
            best_len = mountpoint.size();
        }
    }
    return best;
}

static std::string read_trimmed_file(const std::string &path) {
    std::ifstream input(path);
    std::string value;
    std::getline(input, value);
    while (!value.empty() && g_ascii_isspace(value.back())) value.pop_back();
    return value;
}

static bool device_tree_has_crypt(const std::string &device,
                                  std::set<std::string> &visited) {
    if (device.empty() || !visited.insert(device).second) return false;
    char resolved[PATH_MAX + 1];
    const std::string link = "/sys/dev/block/" + device;
    if (!realpath(link.c_str(), resolved)) return false;
    const std::string base = resolved;
    const std::string dm_uuid = read_trimmed_file(base + "/dm/uuid");
    if (dm_uuid.rfind("CRYPT-", 0) == 0) return true;

    DIR *slaves = opendir((base + "/slaves").c_str());
    if (!slaves) return false;
    bool encrypted = false;
    while (struct dirent *entry = readdir(slaves)) {
        if (entry->d_name[0] == '.') continue;
        const std::string child =
            read_trimmed_file(base + "/slaves/" + entry->d_name + "/dev");
        if (device_tree_has_crypt(child, visited)) {
            encrypted = true;
            break;
        }
    }
    closedir(slaves);
    return encrypted;
}

static bool path_is_on_crypt(const std::string &path, bool &known) {
    const std::string device = mount_device_number(path);
    known = !device.empty() && device != "0:0";
    if (!known) return false;
    std::set<std::string> visited;
    return device_tree_has_crypt(device, visited);
}

static bool swap_is_fully_encrypted(bool &known) {
    std::ifstream swaps("/proc/swaps");
    std::string line;
    std::getline(swaps, line);
    known = true;
    while (std::getline(swaps, line)) {
        std::istringstream fields(line);
        std::string path, type;
        if (!(fields >> path >> type)) continue;
        path = unescape_mountinfo(path);
        bool item_known = false;
        bool encrypted = false;
        struct stat st{};
        if (type == "partition" && stat(path.c_str(), &st) == 0 &&
            S_ISBLK(st.st_mode)) {
            const std::string device =
                std::to_string(major(st.st_rdev)) + ":" +
                std::to_string(minor(st.st_rdev));
            std::set<std::string> visited;
            item_known = true;
            encrypted = device_tree_has_crypt(device, visited);
        } else {
            encrypted = path_is_on_crypt(path, item_known);
        }
        if (!item_known) known = false;
        if (item_known && !encrypted) return false;
    }
    return true;
}

static void check_disk_encryption(ScanReport *r) {
    bool root_known = false, home_known = false, swap_known = false;
    const bool root_crypt = path_is_on_crypt("/", root_known);
    const bool home_crypt = path_is_on_crypt("/home", home_known);
    const bool swap_crypt = swap_is_fully_encrypted(swap_known);
    if (!root_known) {
        add_finding(r, "Storage", "System-disk encryption status unavailable",
                    SEV_LOW,
                    "The root filesystem is not backed by a traceable block device "
                    "(common in containers and live environments).",
                    "Verify encryption from the host or hypervisor.", NULL);
        return;
    }
    if (root_crypt && (!home_known || home_crypt) && swap_crypt && swap_known) {
        add_finding(r, "Storage", "System data is backed by dm-crypt/LUKS",
                    SEV_OK,
                    "The block-device ancestry for /, /home, and configured swap "
                    "contains a dm-crypt device.", "", NULL);
    } else {
        std::string detail;
        if (!root_crypt) detail += "/ is not backed by dm-crypt/LUKS. ";
        if (home_known && !home_crypt) detail += "/home is not encrypted. ";
        if (!swap_crypt) detail += "At least one swap area is not encrypted. ";
        if (!swap_known) detail += "Swap encryption could not be fully verified.";
        add_finding(r, "Storage", "System data is not fully encrypted", SEV_MEDIUM,
                    detail.c_str(),
                    "Full-disk encryption protects data at rest if the machine is "
                    "lost or stolen. Back up before changing disk layout.",
                    "Back up your data and enable LUKS encryption during the next "
                    "OS installation or migration.");
    }
}

static void check_aslr_services(ScanReport *r) {
    /* Failed systemd units can indicate a misconfigured / abandoned service. */
    if (!have_cmd("systemctl")) return;
    char *out = run_cmd("systemctl list-units --failed --no-legend --plain "
                        "2>/dev/null | awk '{print $1}' | grep -v '^$'");
    char *s = chomp_dup(out); g_free(out);
    if (s && *s) {
        add_finding(r, "Services", "Failed systemd units", SEV_LOW, s,
                    "Failed units may be misconfigured or abandoned services. "
                    "Review and either fix or disable them.",
                    "systemctl status <unit>");
    }
    g_free(s);
}

static void check_coredumps(ScanReport *r) {
    char *out = run_cmd("sysctl -n fs.suid_dumpable 2>/dev/null");
    char *v = chomp_dup(out); g_free(out);
    if (v && g_str_equal(v, "1")) {
        add_finding(r, "Kernel", "SUID core dumps enabled", SEV_MEDIUM,
                    "fs.suid_dumpable = 1 allows SUID programs to dump core, "
                    "potentially leaking sensitive memory.",
                    "Set fs.suid_dumpable to 0.",
                    "printf 'fs.suid_dumpable = 0\\n' | sudo tee "
                    "/etc/sysctl.d/99-sentinel-coredump.conf && sudo sysctl --system");
    }
    g_free(v);
}

/* Mandatory Access Control: AppArmor or SELinux in enforcing mode confines
 * services so a compromised process cannot freely touch the rest of the system. */
static bool apparmor_enabled_from_evidence(const char *kernel_flag,
                                           bool command_ran,
                                           int command_exit) {
    if (kernel_flag) {
        while (g_ascii_isspace(*kernel_flag)) ++kernel_flag;
        return *kernel_flag == 'Y' || *kernel_flag == 'y' ||
               *kernel_flag == '1';
    }
    return command_ran && command_exit == 0;
}

static bool apparmor_is_enabled() {
    char *kernel_flag = nullptr;
    gsize length = 0;
    if (g_file_get_contents("/sys/module/apparmor/parameters/enabled",
                            &kernel_flag, &length, nullptr)) {
        const bool enabled = apparmor_enabled_from_evidence(
            kernel_flag, false, -1);
        g_free(kernel_flag);
        return enabled;
    }

    /* Older kernels may not expose the module parameter.  In that case use
     * aa-status's documented exit status, without parsing localized output. */
    char *out = run_cmd("aa-status --enabled 2>/dev/null");
    g_free(out);
    const bool ran = last_command.spawned && last_command.status >= 0 &&
                     WIFEXITED(last_command.status);
    const int exit_code = ran ? WEXITSTATUS(last_command.status) : -1;
    return apparmor_enabled_from_evidence(nullptr, ran, exit_code);
}

static void check_mac(ScanReport *r) {
    /* SELinux first (Fedora/RHEL/CentOS). */
    if (g_file_test("/sys/fs/selinux/enforce", G_FILE_TEST_EXISTS) ||
        have_cmd("getenforce")) {
        char *out = run_cmd("getenforce 2>/dev/null");
        char *s = chomp_dup(out); g_free(out);
        if (g_ascii_strcasecmp(s, "Enforcing") == 0) {
            add_finding(r, "Hardening", "SELinux is enforcing", SEV_OK,
                        "SELinux is in enforcing mode.", "", NULL);
        } else if (g_ascii_strcasecmp(s, "Permissive") == 0) {
            add_finding(r, "Hardening", "SELinux is only permissive", SEV_MEDIUM,
                        "SELinux is loaded but in permissive mode: it logs "
                        "violations but does not block them.",
                        "Switch SELinux to enforcing once you have confirmed no "
                        "legitimate service is being denied.",
                        "sudo setenforce 1 && sudo sed -i "
                        "'s/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config");
        } else if (g_ascii_strcasecmp(s, "Disabled") == 0) {
            add_finding(r, "Hardening", "SELinux is disabled", SEV_MEDIUM,
                        "SELinux is present but disabled.",
                        "Enable SELinux in enforcing mode for defence-in-depth "
                        "confinement of services.",
                        "sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' "
                        "/etc/selinux/config   # then reboot");
        }
        g_free(s);
        return;
    }
    /* AppArmor (Debian/Ubuntu/SUSE). */
    if (have_cmd("aa-status") || g_file_test("/sys/module/apparmor",
                                             G_FILE_TEST_IS_DIR)) {
        const bool enabled = apparmor_is_enabled();
        if (enabled) {
            char *prof = run_cmd("aa-status 2>/dev/null | "
                                 "grep -oE '[0-9]+ profiles are in enforce' "
                                 "| grep -oE '^[0-9]+'");
            char *p = chomp_dup(prof); g_free(prof);
            char d[160];
            g_snprintf(d, sizeof d, "AppArmor is enabled%s%s.",
                       (p && *p) ? " with " : "", (p && *p) ? p : "");
            add_finding(r, "Hardening", "AppArmor is enabled", SEV_OK, d, "", NULL);
            g_free(p);
        } else {
            add_finding(r, "Hardening", "AppArmor present but not enabled",
                        SEV_MEDIUM, "The AppArmor module is available but no "
                        "profiles are being enforced.",
                        "Enable AppArmor so packaged service profiles confine "
                        "daemons such as the browser, CUPS and MySQL.",
                        "sudo systemctl enable --now apparmor");
        }
        return;
    }
    add_finding(r, "Hardening", "No Mandatory Access Control system", SEV_MEDIUM,
                "Neither SELinux nor AppArmor was detected.",
                "Install a MAC framework (AppArmor on Debian/Ubuntu, SELinux on "
                "RHEL-family) so that a compromised service is confined rather "
                "than able to touch the whole system.",
                "sudo apt-get install -y apparmor apparmor-profiles "
                "&& sudo systemctl enable --now apparmor");
}

/* Brute-force protection: fail2ban (or sshguard) bans IPs after repeated
 * failed logins. Especially important on any host exposing SSH. */
static void check_intrusion_prevention(ScanReport *r) {
    gboolean f2b = have_cmd("fail2ban-client") ||
                   g_file_test("/etc/fail2ban/jail.conf", G_FILE_TEST_EXISTS);
    gboolean sg  = have_cmd("sshguard");
    if (!f2b && !sg) {
        add_finding(r, "Intrusion prevention",
                    "No brute-force protection (fail2ban/sshguard)", SEV_MEDIUM,
                    "Neither fail2ban nor sshguard is installed.",
                    "Install fail2ban to automatically ban hosts that hammer SSH "
                    "or other services with failed logins. This is one of the "
                    "highest-value defences for any internet-facing machine.",
                    "sudo apt-get install -y fail2ban "
                    "&& sudo systemctl enable --now fail2ban");
        return;
    }
    if (f2b) {
        char *out = run_cmd("systemctl is-active fail2ban 2>/dev/null");
        char *s = chomp_dup(out); g_free(out);
        if (g_str_equal(s, "active")) {
            add_finding(r, "Intrusion prevention", "fail2ban is active", SEV_OK,
                        "fail2ban is installed and running.", "", NULL);
        } else {
            add_finding(r, "Intrusion prevention",
                        "fail2ban installed but not running", SEV_MEDIUM,
                        "The fail2ban package is present but the service is not "
                        "active.",
                        "Start and enable fail2ban so its jails actually ban "
                        "abusive hosts.",
                        "sudo systemctl enable --now fail2ban");
        }
        g_free(s);
    } else {
        add_finding(r, "Intrusion prevention", "sshguard present", SEV_OK,
                    "sshguard is installed to throttle brute-force logins.",
                    "", NULL);
    }
}

/* Malware / rootkit tooling: not a real-time scan, just whether the box has any
 * means to detect known malware or rootkits. */
static void check_malware_tools(ScanReport *r) {
    gboolean clam = have_cmd("clamscan") || have_cmd("clamdscan");
    gboolean rk   = have_cmd("rkhunter") || have_cmd("chkrootkit");
    if (clam || rk) {
        char d[160];
        g_snprintf(d, sizeof d, "Detected:%s%s.",
                   clam ? " ClamAV" : "", rk ? " rootkit checker" : "");
        add_finding(r, "Malware", "Malware/rootkit tooling present", SEV_OK,
                    d, "", NULL);
        return;
    }
    add_finding(r, "Malware", "No malware or rootkit scanner installed", SEV_LOW,
                "Neither an antivirus (ClamAV) nor a rootkit checker "
                "(rkhunter/chkrootkit) is installed.",
                "On a server, install rkhunter to baseline the system and detect "
                "known rootkits; on a host that exchanges files with Windows "
                "machines, ClamAV is useful for scanning shared content. Schedule "
                "periodic scans rather than relying on real-time protection.",
                "sudo apt-get install -y rkhunter && sudo rkhunter --propupd "
                "&& sudo rkhunter --check --sk");
}

/* Audit logging: auditd records security-relevant events (logins, privilege
 * use, file access) needed for forensics after an incident. */
static void check_auditd(ScanReport *r) {
    gboolean installed = have_cmd("auditctl") ||
                         g_file_test("/etc/audit/auditd.conf", G_FILE_TEST_EXISTS);
    if (!installed) {
        add_finding(r, "Logging", "Audit daemon (auditd) not installed", SEV_LOW,
                    "The Linux audit framework is not installed.",
                    "On a server, install auditd so that logins, privilege "
                    "escalation and changes to sensitive files are recorded — "
                    "without it there is little forensic trail after a breach.",
                    "sudo apt-get install -y auditd && sudo systemctl enable "
                    "--now auditd");
        return;
    }
    char *out = run_cmd("systemctl is-active auditd 2>/dev/null");
    char *s = chomp_dup(out); g_free(out);
    if (g_str_equal(s, "active"))
        add_finding(r, "Logging", "Audit daemon is running", SEV_OK,
                    "auditd is active and recording security events.", "", NULL);
    else
        add_finding(r, "Logging", "Audit daemon installed but not running",
                    SEV_LOW, "auditd is present but not active.",
                    "Start and enable auditd to retain a security audit trail.",
                    "sudo systemctl enable --now auditd");
    g_free(s);
}

enum class TimeSyncState {
    synchronized,
    unsynchronized,
    unavailable,
};

/* Query timedated directly instead of spawning timedatectl. The daemon runs
 * this check every minute, and the short-lived timedatectl child used to race
 * process observers while it exited. A bounded D-Bus call provides the same
 * property without creating a process. */
static TimeSyncState query_time_sync() {
    GError *error = NULL;
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!bus) {
        if (error) g_error_free(error);
        return TimeSyncState::unavailable;
    }

    GVariant *reply = g_dbus_connection_call_sync(
        bus,
        "org.freedesktop.timedate1",
        "/org/freedesktop/timedate1",
        "org.freedesktop.DBus.Properties",
        "Get",
        g_variant_new("(ss)", "org.freedesktop.timedate1", "NTPSynchronized"),
        G_VARIANT_TYPE("(v)"),
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        NULL,
        &error);
    g_object_unref(bus);

    if (!reply) {
        if (error) g_error_free(error);
        return TimeSyncState::unavailable;
    }

    GVariant *boxed = NULL;
    g_variant_get(reply, "(@v)", &boxed);
    GVariant *value = boxed ? g_variant_get_variant(boxed) : NULL;
    const gboolean valid = value && g_variant_is_of_type(value, G_VARIANT_TYPE_BOOLEAN);
    const gboolean synchronized = valid ? g_variant_get_boolean(value) : FALSE;
    if (value) g_variant_unref(value);
    if (boxed) g_variant_unref(boxed);
    g_variant_unref(reply);

    if (!valid) return TimeSyncState::unavailable;
    return synchronized ? TimeSyncState::synchronized
                        : TimeSyncState::unsynchronized;
}

/* Accurate time matters for log correlation, TLS certificate validation,
 * Kerberos/2FA and detecting replay. Check that an NTP client is syncing. */
static void check_time_sync(ScanReport *r) {
    const TimeSyncState state = query_time_sync();
    if (state == TimeSyncState::synchronized) {
        add_finding(r, "Time", "Clock is synchronised (NTP)", SEV_OK,
                    "The system clock is synchronised to a time source.",
                    "", NULL);
        return;
    }
    if (state == TimeSyncState::unsynchronized) {
        add_finding(r, "Time", "System clock not synchronised", SEV_LOW,
                    "The system time service reports that the clock is not "
                    "NTP-synchronised.",
                    "Enable network time synchronisation. A drifting clock breaks "
                    "TLS certificate checks, log correlation and time-based "
                    "authentication.",
                    "sudo timedatectl set-ntp true");
        return;
    }
    gboolean any = have_cmd("chronyd") || have_cmd("ntpd") ||
                   g_file_test("/etc/chrony/chrony.conf", G_FILE_TEST_EXISTS);
    if (!any) {
        add_finding(r, "Time", "No time-synchronisation client", SEV_LOW,
                    "No NTP client (systemd-timesyncd, chrony or ntpd) was found.",
                    "Install and enable a time client so the clock stays accurate.",
                    "sudo apt-get install -y chrony && sudo systemctl enable "
                    "--now chrony");
    } else {
        add_finding(r, "Time", "Time synchronisation status unavailable", SEV_LOW,
                    "An NTP client is present, but the system time service did "
                    "not provide its current synchronisation state.",
                    "Check the time service and system bus before relying on "
                    "time-sensitive logs or authentication.", NULL);
    }
}

/* Password aging / strength policy from /etc/login.defs. Weak defaults let a
 * leaked password stay valid forever. */
static void check_password_policy(ScanReport *r) {
    if (!g_file_test("/etc/login.defs", G_FILE_TEST_EXISTS)) return;
    char *out = run_cmd("awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs "
                        "2>/dev/null | head -1");
    char *s = chomp_dup(out); g_free(out);
    if (s && *s) {
        int maxd = atoi(s);
        if (maxd <= 0 || maxd > 365) {
            char d[200];
            g_snprintf(d, sizeof d, "PASS_MAX_DAYS is %s; passwords effectively "
                       "never expire.", s);
            add_finding(r, "Accounts", "No password-expiry policy", SEV_LOW, d,
                        "Set a reasonable maximum password age (e.g. 365 days) in "
                        "/etc/login.defs so that long-lived credentials are "
                        "rotated. On a personal single-user laptop this matters "
                        "less; on a multi-user server it is important.",
                        "sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' "
                        "/etc/login.defs");
        } else {
            add_finding(r, "Accounts", "Password-expiry policy configured",
                        SEV_OK, "PASS_MAX_DAYS is set to a finite value.", "",
                        NULL);
        }
    }
    g_free(s);
    /* Is a password-quality module enforced at all? */
    gboolean pq = g_file_test("/usr/lib/x86_64-linux-gnu/security/pam_pwquality.so",
                              G_FILE_TEST_EXISTS) ||
                  g_file_test("/lib/x86_64-linux-gnu/security/pam_pwquality.so",
                              G_FILE_TEST_EXISTS) ||
                  have_cmd("pwscore");
    if (!pq)
        add_finding(r, "Accounts", "No password-strength enforcement (pwquality)",
                    SEV_LOW, "The pam_pwquality module does not appear to be "
                    "installed, so weak passwords can be set without complaint.",
                    "Install libpam-pwquality to reject trivially weak passwords "
                    "when they are created or changed.",
                    "sudo apt-get install -y libpam-pwquality");
}

/* Automatic login / autologin in the display manager hands a powered-on machine
 * straight to a desktop session with no authentication. */
static void check_autologin(ScanReport *r) {
    char *out = run_cmd(
        "grep -riEl '^[^#]*autologin-user[[:space:]]*=[[:space:]]*[^[:space:]]|"
        "^[^#]*AutomaticLogin[[:space:]]*=[[:space:]]*[^[:space:]]' "
        "/etc/lightdm /etc/gdm3 /etc/gdm /etc/sddm.conf /etc/sddm.conf.d "
        "2>/dev/null");
    const bool checked = command_reliable(true);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Login", "Automatic-login check unavailable", SEV_LOW,
                    "Display-manager configuration could not be searched reliably.",
                    "Check the configuration paths and scan again.", NULL);
    } else if (s && *s) {
        char d[512];
        g_snprintf(d, sizeof d, "Autologin appears to be configured in:\n%s", s);
        add_finding(r, "Login", "Automatic graphical login enabled", SEV_MEDIUM,
                    d,
                    "Autologin means anyone who powers on or reboots this machine "
                    "reaches a full desktop session with no password. Disable it "
                    "unless this is a kiosk or appliance where that is intended; "
                    "combine with full-disk encryption if data matters.",
                    "Edit the listed file(s) and remove the autologin-user / "
                    "AutomaticLogin lines, then reboot.");
    } else {
        add_finding(r, "Login", "No automatic-login configured", SEV_OK,
                    "No display-manager autologin entries were found.", "", NULL);
    }
    g_free(s);
}

/* Scheduled tasks are a classic persistence mechanism. Flag world-writable cron
 * files/dirs, which would let any user alter what runs (often as root). */
static void check_cron(ScanReport *r) {
    /* Follow symlinks before checking permissions.  A symlink itself is
     * conventionally reported as 0777 on Linux, but those mode bits are not
     * access-control permissions; testing them directly produces false
     * positives such as Ubuntu's google-chrome cron link.  Restrict the match
     * to regular-file targets and real directories so a writable target (or
     * cron directory) is still reported. */
    char *out = run_cmd("find -L /etc/crontab /etc/cron.d /etc/cron.daily "
                        "/etc/cron.hourly /etc/cron.weekly /etc/cron.monthly "
                        "/var/spool/cron -xdev \\( -type f -o -type d \\) "
                        "-perm -0002 2>/dev/null");
    const bool checked = command_reliable();
    keep_first_lines(out, 20);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Scheduled tasks", "Cron permission check unavailable",
                    SEV_LOW, "Cron paths could not be searched reliably.",
                    "Resolve the scanner error and scan again.", NULL);
    } else if (s && *s) {
        add_finding(r, "Scheduled tasks", "World-writable cron files", SEV_HIGH,
                    s,
                    "Any local user can edit these scheduled tasks, which "
                    "typically run as root — a direct path to privilege "
                    "escalation and persistence. Remove the world-writable bit.",
                    "sudo chmod o-w <path>");
    } else {
        add_finding(r, "Scheduled tasks", "Cron files not world-writable", SEV_OK,
                    "No world-writable cron jobs were found.", "", NULL);
    }
    g_free(s);
}

/* An exposed/over-privileged container runtime is effectively root access.
 * Membership of the docker group, or a world-accessible docker socket, both
 * grant trivial host root. */
static void check_docker(ScanReport *r) {
    if (!g_file_test("/var/run/docker.sock", G_FILE_TEST_EXISTS) &&
        !have_cmd("docker"))
        return;
    /* Non-root users in the docker group can escalate to root via `docker run`. */
    char *grp = run_cmd("getent group docker 2>/dev/null | cut -d: -f4");
    char *g = chomp_dup(grp); g_free(grp);
    if (g && *g) {
        char d[256];
        g_snprintf(d, sizeof d, "Members of the docker group: %s", g);
        add_finding(r, "Containers", "Users in docker group (root-equivalent)",
                    SEV_MEDIUM, d,
                    "Anyone in the docker group can mount the host filesystem "
                    "inside a container and become root — it is equivalent to "
                    "passwordless sudo. Only grant it to trusted admins, or use "
                    "rootless Docker / Podman instead.",
                    "sudo gpasswd -d <user> docker   # remove unneeded members");
    }
    g_free(g);
    /* Socket exposed over TCP without TLS is remote root for the network. */
    char *tcp = run_cmd("ss -tlnH 2>/dev/null | grep -E ':2375( |$)'");
    char *t = chomp_dup(tcp); g_free(tcp);
    if (t && *t) {
        add_finding(r, "Containers", "Docker API exposed on TCP 2375 (no TLS)",
                    SEV_CRITICAL, t,
                    "An unauthenticated Docker daemon on port 2375 gives anyone "
                    "who can reach it full root on this host. Disable the TCP "
                    "listener or protect it with mutual TLS on 2376.",
                    "Remove '-H tcp://0.0.0.0:2375' from the docker daemon options "
                    "and restart docker.");
    }
    g_free(t);
}

/* A kernel/library update that requires a reboot leaves the running system on
 * the old, potentially-vulnerable code until it is restarted. */
static void check_reboot_required(ScanReport *r) {
    if (g_file_test("/var/run/reboot-required", G_FILE_TEST_EXISTS) ||
        g_file_test("/run/reboot-required", G_FILE_TEST_EXISTS)) {
        char *who = run_cmd("cat /var/run/reboot-required.pkgs 2>/dev/null "
                            "/run/reboot-required.pkgs 2>/dev/null | sort -u "
                            "| tr '\\n' ' '");
        char *w = chomp_dup(who); g_free(who);
        char d[512];
        g_snprintf(d, sizeof d, "A reboot is required to finish applying "
                   "updates.%s%s", (w && *w) ? " Packages: " : "", (w && *w) ? w : "");
        add_finding(r, "Updates", "Reboot required to apply updates", SEV_MEDIUM,
                    d,
                    "Updated packages (often the kernel or core libraries) only "
                    "take effect after a reboot; until then the old, possibly "
                    "vulnerable code keeps running. Schedule a reboot.",
                    "sudo reboot");
        g_free(w);
        return;
    }
    /* Fallback: compare the running kernel to the newest installed one. */
    char *running = run_cmd("uname -r");
    char *latest  = run_cmd("ls -1 /boot/vmlinuz-* 2>/dev/null | sed "
                            "'s#.*/vmlinuz-##' | sort -V | tail -1");
    char *run = chomp_dup(running); g_free(running);
    char *lat = chomp_dup(latest);  g_free(latest);
    if (run && *run && lat && *lat && !g_str_equal(run, lat)) {
        char d[256];
        g_snprintf(d, sizeof d, "Running kernel %s, but %s is installed.",
                   run, lat);
        add_finding(r, "Updates", "Newer kernel installed but not running",
                    SEV_MEDIUM, d,
                    "A newer kernel is installed but the system is still running "
                    "the old one. Reboot to run the patched kernel.",
                    "sudo reboot");
    }
    g_free(run); g_free(lat);
}

/* UEFI Secure Boot verifies the bootloader/kernel signature and is a baseline
 * defence against boot-level (pre-OS) tampering and bootkits. */
static void check_secure_boot(ScanReport *r) {
    if (!g_file_test("/sys/firmware/efi", G_FILE_TEST_IS_DIR))
        return; /* Legacy BIOS boot — Secure Boot not applicable. */
    char *out = NULL;
    if (have_cmd("mokutil"))
        out = run_cmd("mokutil --sb-state 2>/dev/null");
    if (!out || !*out) {
        g_free(out);
        out = run_cmd("od -An -t u1 "
                      "/sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null "
                      "| awk '{print $NF}'");
    }
    char *s = chomp_dup(out); g_free(out);
    if (!s || !*s) { g_free(s); return; }
    gboolean enabled = g_strstr_len(s, -1, "enabled") || g_str_has_suffix(s, "1");
    if (enabled)
        add_finding(r, "Boot", "UEFI Secure Boot enabled", SEV_OK,
                    "Secure Boot is enabled.", "", NULL);
    else
        add_finding(r, "Boot", "UEFI Secure Boot disabled", SEV_LOW,
                    "The system boots via UEFI but Secure Boot is off.",
                    "Enable Secure Boot in firmware so only signed bootloaders "
                    "and kernels run, reducing the risk of bootkits. Verify your "
                    "distribution supports it before enabling.",
                    "Enable Secure Boot from the UEFI/BIOS setup screen.");
    g_free(s);
}

static sentinel_mountinfo::Lookup host_mount_lookup(const char *target) {
    sentinel_mountinfo::Lookup unavailable;
    std::ifstream input("/proc/1/mountinfo", std::ios::in | std::ios::binary);
    if (!input) {
        unavailable.error = "cannot open /proc/1/mountinfo";
        return unavailable;
    }
    std::string text;
    char buffer[8192];
    while (input) {
        input.read(buffer, sizeof(buffer));
        const std::streamsize used = input.gcount();
        if (used > 0) text.append(buffer, static_cast<size_t>(used));
        if (text.size() > (1u << 20)) {
            unavailable.error = "host mountinfo exceeds 1 MiB";
            return unavailable;
        }
    }
    if (!input.eof()) {
        unavailable.error = "error reading /proc/1/mountinfo";
        return unavailable;
    }
    std::vector<sentinel_mountinfo::Entry> entries;
    std::string error;
    if (!sentinel_mountinfo::parse(text, entries, error)) {
        unavailable.error = error;
        return unavailable;
    }
    return sentinel_mountinfo::lookup(entries, target);
}

static std::string mount_options_text(const sentinel_mountinfo::Lookup &lookup) {
    std::string text;
    for (const std::string &option : lookup.options) {
        if (!text.empty()) text += ',';
        text += option;
    }
    return text.empty() ? "none reported" : text;
}

static void check_world_writable_mount(ScanReport *r, const char *target) {
    const sentinel_mountinfo::Lookup lookup = host_mount_lookup(target);
    if (!lookup.available) {
        const std::string detail = std::string(
            "The host mount view is unavailable; Sentinel cannot verify effective flags for ") +
            target + ". Reason: " + lookup.error + ".";
        const std::string title = std::string(target) + " mount posture unavailable";
        add_finding(r, "Filesystem", title.c_str(), SEV_LOW, detail.c_str(),
                    "Restore read access to /proc/1/mountinfo and scan again.", NULL);
        return;
    }
    const bool noexec = sentinel_mountinfo::has_option(lookup, "noexec");
    const bool nosuid = sentinel_mountinfo::has_option(lookup, "nosuid");
    const bool nodev = sentinel_mountinfo::has_option(lookup, "nodev");
    const std::string options = mount_options_text(lookup);
    if (!lookup.exact) {
        const std::string title = std::string(target) + " is not a separate mount";
        const std::string detail = std::string(target) + " inherits the host mount " +
            lookup.mount_point + " flags: " + options + ". Effective noexec=" +
            (noexec ? "yes" : "no") + ", nosuid=" + (nosuid ? "yes" : "no") +
            ", nodev=" + (nodev ? "yes" : "no") + ".";
        add_finding(r, "Filesystem", title.c_str(), SEV_LOW, detail.c_str(),
                    "Consider a dedicated mount with noexec,nosuid,nodev for this "
                    "world-writable directory.", NULL);
        return;
    }
    if (noexec && nosuid) {
        const std::string title = std::string(target) + " mounted with noexec,nosuid";
        const std::string detail = std::string("Host mount flags: ") + options +
            ". nodev=" + (nodev ? "yes" : "no") + ".";
        add_finding(r, "Filesystem", title.c_str(), SEV_OK, detail.c_str(), "", NULL);
    } else {
        const std::string title = std::string(target) + " missing noexec/nosuid";
        const std::string detail = std::string("Host mount flags: ") + options + ".";
        const std::string fix = std::string(
            "sudo mount -o remount,noexec,nosuid,nodev ") + target +
            "   # and update /etc/fstab to persist";
        add_finding(r, "Filesystem", title.c_str(), SEV_LOW, detail.c_str(),
                    "Add noexec,nosuid,nodev to this world-writable mount.",
                    fix.c_str());
    }
}

/* Read PID 1's mount table so PrivateTmp cannot make the monitor certify its
 * own sandbox instead of the host. */
static void check_tmp_hardening(ScanReport *r) {
    check_world_writable_mount(r, "/tmp");
}

/* Additional kernel-hardening sysctls beyond the core set in
 * check_kernel_hardening(). Individually each is a minor information leak or
 * stack-hardening gap; together they meaningfully shrink local attack surface.
 * Reported LOW so they never drown out the higher-severity findings. */
static void check_kernel_hardening_extra(ScanReport *r) {
    struct { const char *key; const char *want; gboolean atleast; const char *label; const char *why; } params[] = {
        { "kernel.dmesg_restrict", "1", TRUE, "dmesg_restrict",
          "Restricting dmesg keeps kernel addresses/log data away from unprivileged users." },
        { "kernel.yama.ptrace_scope", "1", TRUE, "ptrace_scope",
          "Limiting ptrace stops one of your processes reading another's memory (credential theft)." },
        { "kernel.kexec_load_disabled", "1", TRUE, "kexec_load_disabled",
          "Disabling kexec prevents booting an unverified kernel at runtime, which would bypass Secure Boot." },
        { "kernel.unprivileged_bpf_disabled", "1", TRUE, "unprivileged_bpf_disabled",
          "Blocking unprivileged BPF removes a large and historically buggy kernel attack surface." },
        { "kernel.sysrq", "0", FALSE, "sysrq",
          "The magic SysRq key allows low-level actions from an attached keyboard; disable it unless you rely on it." },
        { "fs.protected_hardlinks", "1", TRUE, "protected_hardlinks",
          "Blocks hardlink-based race attacks in world-writable directories such as /tmp." },
        { "fs.protected_symlinks", "1", TRUE, "protected_symlinks",
          "Blocks symlink-following attacks in world-writable directories such as /tmp." },
        { "net.ipv4.conf.all.send_redirects", "0", FALSE, "send_redirects",
          "A host (non-router) should never send ICMP redirects." },
        { "net.ipv4.conf.all.accept_source_route", "0", FALSE, "accept_source_route",
          "Source-routed packets are a spoofing/route-bypass vector and should be dropped." },
        { "net.ipv4.conf.all.log_martians", "1", TRUE, "log_martians",
          "Logging martian packets records spoofed/impossible source addresses for later investigation." },
    };
    for (size_t i = 0; i < G_N_ELEMENTS(params); i++) {
        char cmd[160];
        g_snprintf(cmd, sizeof cmd, "sysctl -n %s 2>/dev/null", params[i].key);
        char *out = run_cmd(cmd);
        char *v = chomp_dup(out); g_free(out);
        if (!v || !*v) { g_free(v); continue; } /* key not present on this kernel */
        gboolean ok = params[i].atleast ? (atoi(v) >= atoi(params[i].want))
                                        : g_str_equal(v, params[i].want);
        if (!ok) {
            char d[384], fix[256], title[128];
            g_snprintf(title, sizeof title, "Kernel param %s = %s (want %s)",
                       params[i].label, v, params[i].want);
            g_snprintf(d, sizeof d, "%s is %s; recommended %s. %s",
                       params[i].key, v, params[i].want, params[i].why);
            g_snprintf(fix, sizeof fix,
                       "printf '%s = %s\\n' | sudo tee "
                       "/etc/sysctl.d/99-sentinel-%s.conf "
                       "&& sudo sysctl --system", params[i].key, params[i].want,
                       params[i].label);
            add_finding(r, "Kernel", title, SEV_LOW, d, params[i].why, fix);
        }
        g_free(v);
    }
}

/* A GRUB superuser password stops someone at the console from editing a boot
 * entry (e.g. appending init=/bin/bash) to get a root shell with no login. */
static void check_grub_password(ScanReport *r) {
    if (!g_file_test("/boot/grub/grub.cfg", G_FILE_TEST_EXISTS) &&
        !g_file_test("/boot/grub2/grub.cfg", G_FILE_TEST_EXISTS))
        return; /* not a GRUB system (e.g. systemd-boot) */
    char *out = run_cmd("grep -rhsE '^[[:space:]]*password(_pbkdf2)?[[:space:]]' "
                        "/etc/grub.d /boot/grub/grub.cfg /boot/grub2/grub.cfg "
                        "2>/dev/null");
    char *s = chomp_dup(out); g_free(out);
    if (s && *s) {
        add_finding(r, "Boot", "GRUB bootloader password set", SEV_OK,
                    "A GRUB superuser password is configured.", "", NULL);
    } else {
        add_finding(r, "Boot", "No GRUB bootloader password", SEV_LOW,
                    "GRUB has no superuser password, so anyone at the console can "
                    "edit a boot entry and the kernel command line.",
                    "Set a GRUB password so boot parameters cannot be altered to "
                    "bypass authentication (e.g. booting straight to a root shell). "
                    "Less critical when the disk is encrypted, but still recommended "
                    "for a machine others can physically reach.",
                    "grub-mkpasswd-pbkdf2   # then add 'set superusers' / "
                    "'password_pbkdf2' to /etc/grub.d/40_custom and run "
                    "'sudo update-grub'");
    }
    g_free(s);
}

/* /dev/shm and /var/tmp are world-writable like /tmp and are equally good spots
 * to drop and execute malware, so they deserve the same noexec,nosuid,nodev.
 * (check_tmp_hardening already covers /tmp itself.) */
static void check_extra_mount_hardening(ScanReport *r) {
    const char *mounts[] = { "/dev/shm", "/var/tmp" };
    for (size_t i = 0; i < G_N_ELEMENTS(mounts); i++)
        check_world_writable_mount(r, mounts[i]);
}

/* Loose permissions on the credential/policy files below would let any local
 * user read password hashes or tamper with trusted configuration. */
static void check_sensitive_file_perms(ScanReport *r) {
    struct { const char *path; int max; bool shadow_group_ok; } files[] = {
        { "/etc/shadow",  0640, true }, { "/etc/gshadow", 0640, true },
        { "/etc/passwd",  0644, false }, { "/etc/group",   0644, false },
        { "/etc/sudoers", 0440, false },
    };
    GString *bad = g_string_new(NULL);
    GString *fix = g_string_new(NULL);
    struct group *shadow_group = getgrnam("shadow");
    for (size_t i = 0; i < G_N_ELEMENTS(files); i++) {
        GStatBuf st;
        if (g_stat(files[i].path, &st) != 0) continue;
        int mode = st.st_mode & 07777;
        const bool owner_ok = st.st_uid == 0;
        const bool group_ok = st.st_gid == 0 ||
            (files[i].shadow_group_ok && shadow_group &&
             st.st_gid == shadow_group->gr_gid);
        const int excessive = mode & ~files[i].max;
        if (excessive || !owner_ok || !group_ok) {
            g_string_append_printf(bad,
                "  %s mode=%04o uid=%u gid=%u (maximum mode %04o; trusted owner/group required)\n",
                files[i].path, mode, static_cast<unsigned>(st.st_uid),
                static_cast<unsigned>(st.st_gid), files[i].max);
            if (fix->len) g_string_append(fix, " && ");
            if (!owner_ok || !group_ok)
                g_string_append_printf(fix, "sudo chown root:root %s && ",
                                       files[i].path);
            // Remove only excessive bits; never grant permissions that were not
            // already present on an already-stricter file.
            g_string_append_printf(fix, "sudo chmod %04o %s",
                                   mode & files[i].max, files[i].path);
        }
    }
    if (bad->len) {
        add_finding(r, "Filesystem",
                    "Over-permissive permissions on sensitive files", SEV_HIGH,
                    bad->str,
                    "These files hold credentials or trusted configuration; loose "
                    "permissions let a local user read password hashes or alter "
                    "policy. The generated fix touches only files actually found "
                    "unsafe and never adds permission bits.",
                    fix->str);
    } else {
        add_finding(r, "Filesystem", "Sensitive file permissions OK", SEV_OK,
                    "Credential and policy files have safe permissions.", "", NULL);
    }
    g_string_free(bad, TRUE);
    g_string_free(fix, TRUE);
}

/* Files owned by a UID/GID with no matching account usually remain from a
 * deleted user. They are a tidiness/forensics problem and become a real risk if
 * that numeric ID is later reused — a new user would silently inherit them. */
static void check_unowned_files(ScanReport *r) {
    char *out = run_cmd("find / -xdev \\( -nouser -o -nogroup \\) "
                        "-not -path '/proc/*' 2>/dev/null");
    const bool checked = command_reliable();
    keep_first_lines(out, 20);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Filesystem", "Unowned-file check unavailable", SEV_LOW,
                    "The filesystem-wide ownership query failed or exceeded its deadline.",
                    "Resolve the scanner error and scan again.", NULL);
    } else if (s && *s) {
        add_finding(r, "Filesystem", "Files with no owner (unowned)", SEV_LOW, s,
                    "These files belong to a user or group that no longer exists. "
                    "Review them and either delete or re-assign ownership; "
                    "otherwise a future account created with the same numeric ID "
                    "would inherit them.",
                    "sudo chown root:root <path>   # or remove if not needed");
    } else {
        add_finding(r, "Filesystem", "No unowned files", SEV_OK,
                    "Every file maps to a valid user and group.", "", NULL);
    }
    g_free(s);
}

/* Locking an account after repeated failed logins slows password guessing.
 * On modern Linux this is pam_faillock (older systems used pam_tally2). */
static void check_account_lockout(ScanReport *r) {
    char *out = run_cmd("grep -rslE 'pam_faillock|pam_tally2?' /etc/pam.d 2>/dev/null");
    const bool checked = command_reliable(true);
    char *s = chomp_dup(out); g_free(out);
    if (!checked) {
        add_finding(r, "Accounts", "Account-lockout check unavailable", SEV_LOW,
                    "The PAM configuration search failed.",
                    "Check /etc/pam.d and scan again.", NULL);
    } else if (s && *s) {
        add_finding(r, "Accounts", "Account-lockout policy configured", SEV_OK,
                    "pam_faillock/pam_tally is present in the PAM stack.", "", NULL);
    } else {
        add_finding(r, "Accounts", "No account-lockout policy (pam_faillock)",
                    SEV_LOW,
                    "No PAM module locks an account after repeated failed logins, "
                    "so password guessing is unthrottled.",
                    "Configure pam_faillock so that repeated wrong passwords "
                    "temporarily lock the account. This is most valuable where "
                    "logins are network-reachable (SSH, a display manager).",
                    "sudo pam-auth-update   # enable faillock, then tune "
                    "/etc/security/faillock.conf");
    }
    g_free(s);
}

/* Cleartext / legacy network services (telnet, rsh, FTP, TFTP, NIS, finger)
 * transmit credentials in the clear or have a long history of remote exploits.
 * Their mere presence on a host is worth flagging. */
static void check_legacy_services(ScanReport *r) {
    char *out = run_cmd(
        "dpkg -l 2>/dev/null | awk '/^ii/{print $2}' | sed 's/:.*//' | grep -xE "
        "'(telnetd|telnet-server|inetutils-telnetd|krb5-telnetd|rsh-server|"
        "rsh-redone-server|vsftpd|proftpd-basic|pure-ftpd|tftpd|tftpd-hpa|"
        "atftpd|nis|ypserv|finger|fingerd|talkd|xinetd|openbsd-inetd)' "
        "| tr '\\n' ' '");
    char *s = chomp_dup(out); g_free(out);
    if (s && *s) {
        add_finding(r, "Services", "Legacy/insecure network services installed",
                    SEV_MEDIUM, s,
                    "These services send credentials in cleartext or have a poor "
                    "security history. Remove any you are not deliberately using; "
                    "prefer SSH/SFTP over telnet/rsh/FTP.",
                    "sudo apt-get purge <package>");
    } else {
        add_finding(r, "Services", "No legacy insecure services installed", SEV_OK,
                    "No telnet/rsh/FTP/TFTP/NIS-style packages were found.", "",
                    NULL);
    }
    g_free(s);
}

static void check_fsverity_telemetry(ScanReport *r) {
    const int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        add_finding(r, "Executable identity", "fs-verity telemetry unavailable",
                    SEV_LOW, "The posture monitor could not open its own stable "
                    "executable descriptor. Firewall policy is unaffected.",
                    "This is observational telemetry; inspect the monitor's "
                    "service confinement and executable permissions.", NULL);
        return;
    }
    const sentinel_fsverity::Measurement measurement =
        sentinel_fsverity::measure_fd(fd);
    close(fd);
    const char *state = sentinel_fsverity::state_name(measurement.state);
    char detail[512];
    if (measurement.state == sentinel_fsverity::State::Measured) {
        snprintf(detail, sizeof(detail),
                 "The running posture monitor is protected by kernel-measured "
                 "fs-verity (%s:%s). Filesystem magic: 0x%lx.",
                 measurement.algorithm.c_str(), measurement.digest.c_str(),
                 static_cast<unsigned long>(measurement.filesystem_magic));
        add_finding(r, "Executable identity", "fs-verity identity measured",
                    SEV_OK, detail, "", NULL);
        return;
    }
    snprintf(detail, sizeof(detail),
             "The running posture monitor reports fs-verity status '%s' "
             "(errno=%d, filesystem magic=0x%lx). Sentinel 1.9.7 continues to "
             "enforce compatibility SHA-256 rules; explicit strict rules "
             "remain unavailable until fs-verity is measurable.",
             state, measurement.error_number,
             static_cast<unsigned long>(measurement.filesystem_magic));
    add_finding(r, "Executable identity", "fs-verity identity not measured",
                SEV_LOW, detail,
                "No action is required for compatibility rules. Files copied or "
                "restored onto another filesystem may not retain fs-verity.",
                NULL);
}

/* ------------------------------------------------------------------ */
/* Orchestration                                                       */
/* ------------------------------------------------------------------ */

typedef void (*CheckFn)(ScanReport *);

ScanReport *scan_run(ScanProgressFn progress, gpointer user_data,
                     const ScanOptions *options) {
    active_options = options;
    command_issues.clear();
    ScanReport *r = g_new0(ScanReport, 1);
    r->items = g_ptr_array_new_with_free_func(finding_free);

    char hostname[HOST_NAME_MAX + 1] = {};
    if (gethostname(hostname, HOST_NAME_MAX) != 0) hostname[0] = '\0';
    hostname[HOST_NAME_MAX] = '\0';
    r->hostname = g_strdup(hostname);
    const std::string pretty = os_pretty_name();
    r->os_pretty = g_strdup(pretty.c_str());
    struct utsname system_info{};
    if (uname(&system_info) == 0) {
        const std::string kernel = std::string(system_info.sysname) + " " +
                                   system_info.release;
        r->kernel = g_strdup(kernel.c_str());
    } else {
        r->kernel = g_strdup("");
    }

    time_t now = time(NULL);
    char buf[64];
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S %Z", localtime(&now));
    r->scanned_at = g_strdup(buf);

    r->is_root = (geteuid() == 0);
    if (!r->is_root)
        add_finding(r, "General", "Scan running without root privileges",
                    SEV_LOW, "Some checks (shadow passwords, sudoers, a full "
                    "filesystem sweep) need root and were limited or skipped.",
                    "For a complete report, run Sentinel's scanner as root so it "
                    "runs as root.", NULL);

    struct { const char *name; CheckFn fn; } checks[] = {
        { "Updates",   check_updates },
        { "Firewall",  check_firewall },
        { "Network",   check_listening_ports },
        { "SSH",       check_ssh },
        { "Privileges",check_sudoers },
        { "Accounts",  check_accounts },
        { "Filesystem (world-writable)", check_world_writable },
        { "Filesystem (SUID)", check_suid },
        { "Kernel",    check_kernel_hardening },
        { "Kernel (extra)", check_kernel_hardening_extra },
        { "Storage",   check_disk_encryption },
        { "Services",  check_aslr_services },
        { "Core dumps",check_coredumps },
        { "Access control", check_mac },
        { "Intrusion prevention", check_intrusion_prevention },
        { "Account lockout", check_account_lockout },
        { "Malware tooling", check_malware_tools },
        { "Audit logging", check_auditd },
        { "Time sync", check_time_sync },
        { "Password policy", check_password_policy },
        { "Autologin", check_autologin },
        { "Scheduled tasks", check_cron },
        { "Legacy services", check_legacy_services },
        { "Executable identity", check_fsverity_telemetry },
        { "Containers", check_docker },
        { "Reboot required", check_reboot_required },
        { "Secure Boot", check_secure_boot },
        { "GRUB password", check_grub_password },
        { "/tmp hardening", check_tmp_hardening },
        { "Mount hardening", check_extra_mount_hardening },
        { "File permissions", check_sensitive_file_perms },
        { "Unowned files", check_unowned_files },
    };
    int total = G_N_ELEMENTS(checks);
    for (int i = 0; i < total; i++) {
        if (scan_was_cancelled()) break;
        if (progress) progress(checks[i].name, (double)i / total, user_data);
        checks[i].fn(r);
    }
    if (!scan_was_cancelled() && !command_issues.empty()) {
        GString *detail = g_string_new(
            "One or more checks could not complete reliably. Their results must "
            "not be treated as verified clean:\n");
        for (const std::string &issue : command_issues)
            g_string_append_printf(detail, "  %s\n", issue.c_str());
        add_finding(r, "Scanner", "Posture checks unavailable or incomplete",
                    SEV_LOW, detail->str,
                    "Resolve the command failures or increase the per-command "
                    "deadline, then scan again.", NULL);
        g_string_free(detail, TRUE);
    }
    if (progress) progress("Done", 1.0, user_data);
    active_options = nullptr;
    return r;
}

void scan_report_free(ScanReport *r) {
    if (!r) return;
    g_ptr_array_free(r->items, TRUE);
    g_free(r->hostname);
    g_free(r->os_pretty);
    g_free(r->kernel);
    g_free(r->scanned_at);
    g_free(r);
}

#ifdef SENTINEL_SCAN_TESTING
ScanCommandTestResult scan_test_command(
    const char *command, guint timeout_ms,
    gboolean (*cancelled)(gpointer), gpointer cancel_data) {
    ScanOptions options;
    options.cancelled = cancelled;
    options.cancel_data = cancel_data;
    options.command_timeout_ms = timeout_ms;
    const ScanOptions *previous = active_options;
    active_options = &options;
    char *raw = run_cmd(command);
    ScanCommandTestResult result;
    result.reliable = command_reliable();
    result.timed_out = last_command.timed_out;
    result.cancelled = last_command.cancelled;
    result.output_limited = last_command.output_limited;
    result.spawn_error = last_command.spawn_error;
    result.exit_code = last_command.status >= 0 && WIFEXITED(last_command.status)
                     ? WEXITSTATUS(last_command.status) : -1;
    result.output = raw ? raw : "";
    result.error_output = last_command.error_output;
    g_free(raw);
    active_options = previous;
    return result;
}

bool scan_test_nonnegative_count(const char *text, int &value) {
    return parse_nonnegative_count(text, value);
}

bool scan_test_apparmor_enabled(const char *kernel_flag,
                                bool command_ran, int command_exit) {
    return apparmor_enabled_from_evidence(kernel_flag, command_ran,
                                          command_exit);
}

size_t scan_test_count_nonempty_lines(const char *text) {
    return count_nonempty_lines(text);
}
#endif
