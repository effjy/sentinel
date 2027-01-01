#include "audit.hpp"

#include <cassert>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

static std::string read_file(const std::string &path) {
    std::ifstream input(path);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

int main() {
    char directory[] = "/tmp/sentinel-audit-test-XXXXXX";
    assert(mkdtemp(directory));
    const std::string path = std::string(directory) + "/audit.jsonl";

    sentinel_audit::Config config;
    config.path = path;
    config.max_bytes = 4096;
    config.retained_files = 2;
    config.rate_per_second = 1;
    config.burst = 2;

    sentinel_audit::Log log;
    std::string error;
    assert(log.open(config, error));
    assert(log.write("decision", {{"reason", "quoted \"value\"\nnext"}}));
    assert(log.write("prompt", {{"ask_id", "7"}}));
    assert(log.write("dropped", {}, true));
    assert(log.suppressed() == 1);
    log.flush();

    struct stat st{};
    assert(stat(path.c_str(), &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    const std::string initial = read_file(path);
    assert(initial.find("\"schema\":1") != std::string::npos);
    assert(initial.find("quoted \\\"value\\\"\\nnext") != std::string::npos);
    assert(initial.find("\"event\":\"dropped\"") == std::string::npos);

    for (int i = 0; i < 100; ++i)
        assert(log.write("lifecycle", {{"padding", std::string(200, 'x')}}, false));
    log.flush();
    assert(stat(path.c_str(), &st) == 0);
    assert(static_cast<size_t>(st.st_size) <= config.max_bytes);
    assert(stat((path + ".1").c_str(), &st) == 0);
    assert(static_cast<size_t>(st.st_size) <= config.max_bytes);
    log.close();

    assert(unlink(path.c_str()) == 0);
    assert(unlink((path + ".1").c_str()) == 0);

    // Refuse an existing log that another local account could read.
    const int unsafe = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(unsafe >= 0);
    close(unsafe);
    assert(chmod(path.c_str(), 0644) == 0);
    error.clear();
    assert(!log.open(config, error));
    assert(!error.empty());
    assert(unlink(path.c_str()) == 0);

    // O_NOFOLLOW prevents redirecting root audit writes through a symlink.
    assert(symlink("/dev/null", path.c_str()) == 0);
    error.clear();
    assert(!log.open(config, error));
    assert(unlink(path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    std::cout << "sentinel audit tests passed\n";
    return 0;
}
