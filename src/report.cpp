#include "scan.hpp"
#include <glib/gstdio.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Plain-text rendering                                                */
/* ------------------------------------------------------------------ */

char *report_to_text(const ScanReport *r) {
    GString *s = g_string_new(NULL);
    g_string_append(s, "SENTINEL SECURITY POSTURE REPORT\n");
    g_string_append(s, "================================\n\n");
    g_string_append_printf(s, "Host     : %s\n", r->hostname);
    g_string_append_printf(s, "OS       : %s\n", r->os_pretty);
    g_string_append_printf(s, "Kernel   : %s\n", r->kernel);
    g_string_append_printf(s, "Scanned  : %s\n\n", r->scanned_at);

    g_string_append(s, "Summary: ");
    for (int sev = SEV_CRITICAL; sev >= SEV_OK; sev--)
        g_string_append_printf(s, "%s=%d  ",
                               severity_name((Severity)sev), r->counts[sev]);
    g_string_append(s, "\n\n");

    /* Sort: most severe first. */
    for (int sev = SEV_CRITICAL; sev >= SEV_OK; sev--) {
        for (guint i = 0; i < r->items->len; i++) {
            Finding *f = static_cast<Finding *>(g_ptr_array_index(r->items, i));
            if (f->severity != (Severity)sev) continue;
            g_string_append_printf(s, "[%s] (%s) %s\n",
                                   severity_name(f->severity),
                                   f->category, f->title);
            if (f->detail && *f->detail)
                g_string_append_printf(s, "    Observed: %s\n", f->detail);
            if (f->suggestion && *f->suggestion)
                g_string_append_printf(s, "    Advice  : %s\n", f->suggestion);
            if (f->fix_command)
                g_string_append_printf(s, "    Fix     : %s\n", f->fix_command);
            g_string_append(s, "\n");
        }
    }
    return g_string_free(s, FALSE);
}

/* ------------------------------------------------------------------ */
/* LaTeX rendering                                                     */
/* ------------------------------------------------------------------ */

/* Escape a string for LaTeX. Caller frees. */
static char *tex_escape(const char *in) {
    if (!in) return g_strdup("");
    GString *o = g_string_new(NULL);
    for (const char *p = in; *p; p++) {
        switch (*p) {
            case '\\': g_string_append(o, "\\textbackslash{}"); break;
            case '&': case '%': case '$': case '#': case '_':
            case '{': case '}':
                g_string_append_c(o, '\\'); g_string_append_c(o, *p); break;
            case '~': g_string_append(o, "\\textasciitilde{}"); break;
            case '^': g_string_append(o, "\\textasciicircum{}"); break;
            case '\n': g_string_append(o, "\\newline "); break;
            default:
                /* Drop non-ASCII bytes: stock pdflatex has no glyph set up for
                 * arbitrary Unicode (e.g. the ● systemd bullet) and would abort. */
                if ((unsigned char)*p >= 0x80 || (unsigned char)*p < 0x20)
                    break;
                g_string_append_c(o, *p);
        }
    }
    return g_string_free(o, FALSE);
}

/* Monospace-escape (for verbatim-ish detail/fix). Keep newlines as breaks. */
static char *tex_escape_mono(const char *in) {
    return tex_escape(in);
}

char *report_to_latex(const ScanReport *r) {
    GString *s = g_string_new(NULL);
    char *host = tex_escape(r->hostname);
    char *os   = tex_escape(r->os_pretty);
    char *kern = tex_escape(r->kernel);
    char *when = tex_escape(r->scanned_at);

    g_string_append(s,
        "\\documentclass[11pt]{article}\n"
        "\\usepackage[margin=2cm]{geometry}\n"
        "\\usepackage[table]{xcolor}\n"
        "\\usepackage{longtable}\n"
        "\\usepackage{enumitem}\n"
        "\\usepackage{parskip}\n"
        "\\usepackage{tcolorbox}\n"
        "\\usepackage{hyperref}\n"
        "\\hypersetup{colorlinks=true,linkcolor=blue}\n"
        "\\definecolor{sevok}{HTML}{2E7D32}\n"
        "\\definecolor{sevlow}{HTML}{0277BD}\n"
        "\\definecolor{sevmed}{HTML}{F9A825}\n"
        "\\definecolor{sevhigh}{HTML}{E65100}\n"
        "\\definecolor{sevcrit}{HTML}{C62828}\n"
        "\\setlength{\\parindent}{0pt}\n"
        "\\begin{document}\n");

    g_string_append(s,
        "\\begin{center}\n"
        "{\\Huge\\bfseries Sentinel Security Report}\\\\[4pt]\n"
        "{\\large System hardening assessment}\n"
        "\\end{center}\n\\vspace{6pt}\n");

    g_string_append_printf(s,
        "\\begin{tabular}{ll}\n"
        "\\textbf{Host} & %s\\\\\n"
        "\\textbf{Operating system} & %s\\\\\n"
        "\\textbf{Kernel} & %s\\\\\n"
        "\\textbf{Scanned at} & %s\\\\\n"
        "\\end{tabular}\n\\vspace{8pt}\n\n",
        host, os, kern, when);

    /* Summary box. */
    g_string_append(s, "\\begin{tcolorbox}[colback=black!5,colframe=black!40,"
                       "title=Summary]\n");
    const char *cols[] = {"sevok","sevlow","sevmed","sevhigh","sevcrit"};
    for (int sev = SEV_CRITICAL; sev >= SEV_OK; sev--)
        g_string_append_printf(s, "\\textcolor{%s}{\\textbf{%s: %d}}\\quad ",
                               cols[sev], severity_name((Severity)sev), r->counts[sev]);
    g_string_append(s, "\n\\end{tcolorbox}\n\n");

    for (int sev = SEV_CRITICAL; sev >= SEV_OK; sev--) {
        for (guint i = 0; i < r->items->len; i++) {
            Finding *f = static_cast<Finding *>(g_ptr_array_index(r->items, i));
            if (f->severity != (Severity)sev) continue;
            char *title = tex_escape(f->title);
            char *cat   = tex_escape(f->category);
            char *det   = tex_escape_mono(f->detail);
            char *sug   = tex_escape(f->suggestion);
            g_string_append_printf(s,
                "\\begin{tcolorbox}[colback=white,colframe=%s,"
                "title={\\textbf{[%s]} %s \\hfill\\small %s}]\n",
                cols[sev], severity_name((Severity)sev), title, cat);
            if (f->detail && *f->detail)
                g_string_append_printf(s, "\\textbf{Observed:} %s\\par\\smallskip\n", det);
            if (f->suggestion && *f->suggestion)
                g_string_append_printf(s, "\\textbf{Advice:} %s\\par\\smallskip\n", sug);
            if (f->fix_command) {
                char *fix = tex_escape_mono(f->fix_command);
                g_string_append_printf(s,
                    "\\textbf{Fix:}\\\\\n{\\ttfamily\\small %s}\n", fix);
                g_free(fix);
            }
            g_string_append(s, "\\end{tcolorbox}\n\\vspace{4pt}\n\n");
            g_free(title); g_free(cat); g_free(det); g_free(sug);
        }
    }

    g_string_append(s,
        "\\vfill\\begin{center}\\small\n"
        "Generated by \\textbf{Sentinel} --- "
        "by Jean-Francois Lachance-Caumartin.\\\\\n"
        "This report reflects the system state at scan time; re-scan after "
        "applying fixes.\n"
        "\\end{center}\n"
        "\\end{document}\n");

    g_free(host); g_free(os); g_free(kern); g_free(when);
    return g_string_free(s, FALSE);
}

/* ------------------------------------------------------------------ */
/* PDF generation via pdflatex                                         */
/* ------------------------------------------------------------------ */

/* Run pdflatex directly with a fixed environment and bounded resources. */
static const char *pdflatex_path() {
    static const char *candidates[] = { "/usr/bin/pdflatex", "/usr/local/bin/pdflatex", nullptr };
    for (const char **p = candidates; *p; ++p) {
        struct stat st{};
        if (stat(*p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) &&
            st.st_uid == 0 && (st.st_mode & 0022) == 0)
            return *p;
    }
    return nullptr;
}

static int run_pdflatex_once(const char *directory) {
    const char *exe = pdflatex_path();
    if (!exe) return 127;
    // Prepare environment data before fork so the child performs only
    // async-signal-safe setup before execve().
    const std::string home = std::string("HOME=") + directory;
    char *home_env = const_cast<char *>(home.c_str());
    const pid_t pid = fork();
    if (pid < 0) return 126;
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (chdir(directory) != 0) _exit(126);
        const int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nullfd < 0) _exit(126);
        (void)dup2(nullfd, STDIN_FILENO);
        (void)dup2(nullfd, STDOUT_FILENO);
        (void)dup2(nullfd, STDERR_FILENO);

        struct rlimit lim{};
        lim.rlim_cur = lim.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &lim);
        lim.rlim_cur = lim.rlim_max = 64u << 20;
        (void)setrlimit(RLIMIT_FSIZE, &lim);
        lim.rlim_cur = lim.rlim_max = 65;
        (void)setrlimit(RLIMIT_CPU, &lim);
#ifdef SYS_close_range
        (void)syscall(SYS_close_range, 3u, ~0u, 0u);
#else
        for (int fd = 3; fd < 4096; ++fd) close(fd);
#endif
        char arg0[] = "pdflatex";
        char arg1[] = "-no-shell-escape";
        char arg2[] = "-interaction=nonstopmode";
        char arg3[] = "-halt-on-error";
        char arg4[] = "report.tex";
        char *argv[] = {arg0, arg1, arg2, arg3, arg4, nullptr};
        char env_path[] = "PATH=/usr/bin:/bin";
        char env_lang[] = "LANG=C";
        char env_lc[] = "LC_ALL=C";
        char *envp[] = {env_path, env_lang, env_lc, home_env, nullptr};
        execve(exe, argv, envp);
        _exit(127);
    }
    (void)setpgid(pid, pid);
    const gint64 started = g_get_monotonic_time();
    int status = 0;
    for (;;) {
        const pid_t waited = waitpid(pid, &status, WNOHANG);
        if (waited == pid) break;
        if (waited < 0 && errno != EINTR) return 126;
        if (g_get_monotonic_time() - started > 60 * G_USEC_PER_SEC) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return 124;
        }
        g_usleep(20 * 1000);
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}

gboolean report_write_pdf(const char *latex_src, const char *out_path,
                          char **err_out) {
    if (err_out) *err_out = NULL;
    char *tmpl = g_strdup("/tmp/envision-XXXXXX");
    char *dir  = g_mkdtemp(tmpl);
    if (!dir) {
        if (err_out) *err_out = g_strdup("Could not create temp directory.");
        g_free(tmpl);
        return FALSE;
    }
    char *texpath = g_build_filename(dir, "report.tex", NULL);
    GError *werr = NULL;
    if (!g_file_set_contents(texpath, latex_src, -1, &werr)) {
        if (err_out) *err_out = g_strdup(werr ? werr->message : "write failed");
        if (werr) g_error_free(werr);
        g_remove(texpath);
        g_rmdir(dir);
        g_free(texpath); g_free(dir);
        return FALSE;
    }

    /* Run pdflatex twice for references/longtable. No shell, no inherited
     * environment, and TeX shell escape is explicitly disabled. */
    int rc = run_pdflatex_once(dir);
    if (rc == 0) rc = run_pdflatex_once(dir);

    char *pdfpath = g_build_filename(dir, "report.pdf", NULL);
    gboolean ok = FALSE;
    if (g_file_test(pdfpath, G_FILE_TEST_EXISTS)) {
        char *data = NULL; gsize len = 0;
        if (g_file_get_contents(pdfpath, &data, &len, &werr)) {
            if (g_file_set_contents(out_path, data, len, &werr))
                ok = TRUE;
            g_free(data);
        }
        if (!ok && err_out && werr)
            *err_out = g_strdup(werr->message);
        if (werr) g_error_free(werr);
    } else if (err_out) {
        *err_out = g_strdup_printf("pdflatex did not produce a PDF (exit %d). "
                                   "Is texlive installed?", rc);
    }

    /* Best-effort cleanup without invoking a shell. */
    GDir *temp = g_dir_open(dir, 0, NULL);
    if (temp) {
        const char *name;
        while ((name = g_dir_read_name(temp))) {
            char *path = g_build_filename(dir, name, NULL);
            g_remove(path);
            g_free(path);
        }
        g_dir_close(temp);
    }
    g_rmdir(dir);
    g_free(pdfpath); g_free(texpath); g_free(dir);
    return ok;
}
