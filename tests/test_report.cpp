#include "scan.hpp"

#include <glib.h>
#include <cassert>
#include <cstdio>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static bool have_pdflatex() {
    return access("/usr/bin/pdflatex", X_OK) == 0 ||
           access("/usr/local/bin/pdflatex", X_OK) == 0;
}

int main() {
    if (!have_pdflatex()) {
        std::cout << "sentinel PDF test skipped (pdflatex unavailable)\n";
        return 0;
    }

    char directory[] = "/tmp/sentinel-report-test-XXXXXX";
    assert(mkdtemp(directory));
    const std::string output = std::string(directory) + "/report ; touch PWNED.pdf";
    const std::string injected = std::string(directory) + "/PWNED.pdf";

    const char document[] =
        "\\documentclass{article}\n"
        "\\begin{document}\nSentinel PDF regression test.\n"
        "\\end{document}\n";
    char *error = nullptr;
    assert(report_write_pdf(document, output.c_str(), &error));
    assert(error == nullptr);
    assert(access(injected.c_str(), F_OK) != 0); // filename is data, never shell syntax

    FILE *pdf = fopen(output.c_str(), "rb");
    assert(pdf != nullptr);
    char magic[5] = {};
    assert(fread(magic, 1, 4, pdf) == 4);
    fclose(pdf);
    assert(std::string(magic, 4) == "%PDF");
    assert(unlink(output.c_str()) == 0);
    assert(rmdir(directory) == 0);

    std::cout << "sentinel PDF export test passed\n";
    return 0;
}
