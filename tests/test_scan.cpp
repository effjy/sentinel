#include "scan.hpp"
#include "../src/mountinfo.hpp"

#include <cassert>
#include <chrono>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

static gboolean always_cancel(gpointer) { return TRUE; }

int main() {
    auto ok = scan_test_command("printf sentinel", 1000);
    assert(ok.reliable);
    assert(ok.output == "sentinel");
    assert(ok.exit_code == 0);
    assert(ok.spawn_error == 0);

    auto failed = scan_test_command("ls /sentinel/path-that-must-not-exist-74f12", 1000);
    assert(!failed.reliable);
    assert(failed.exit_code != 0);
    assert(!failed.error_output.empty());

    auto missing = scan_test_command(
        "sentinel-command-that-must-not-exist-74f12", 1000);
    assert(!missing.reliable);
    assert(missing.spawn_error == ENOENT);

    // Hostile PATH content must never replace a scanner executable.
    char directory[] = "/tmp/sentinel-path-test-XXXXXX";
    assert(mkdtemp(directory));
    const std::string fake = std::string(directory) + "/printf";
    {
        std::ofstream output(fake);
        output << "#!/bin/sh\necho poisoned\n";
    }
    assert(chmod(fake.c_str(), 0755) == 0);
    const char *old_path = getenv("PATH");
    const std::string saved_path = old_path ? old_path : "";
    assert(setenv("PATH", directory, 1) == 0);
    auto unpoisoned = scan_test_command("printf sentinel", 1000);
    assert(unpoisoned.reliable && unpoisoned.output == "sentinel");
    assert(setenv("PATH", saved_path.c_str(), 1) == 0);
    assert(unlink(fake.c_str()) == 0);
    assert(rmdir(directory) == 0);

    int count = -1;
    assert(scan_test_nonnegative_count(" 42\n", count) && count == 42);
    assert(!scan_test_nonnegative_count("42 packages", count));
    assert(!scan_test_nonnegative_count("-1", count));
    assert(!scan_test_nonnegative_count("", count));

    std::string suid_inventory;
    for (int i = 0; i < 45; ++i)
        suid_inventory += "/usr/bin/suid-" + std::to_string(i) + "\n";
    suid_inventory += "   \n";
    assert(scan_test_count_nonempty_lines(suid_inventory.c_str()) == 45);

    const std::string mountinfo =
        "24 1 8:1 / / rw,relatime - ext4 /dev/root rw,errors=remount-ro\n"
        "25 24 0:20 / /dev/shm rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=1024k\n"
        "26 24 0:21 / /path\\040with\\040spaces rw,nodev - tmpfs tmpfs rw,nosuid\n";
    std::vector<sentinel_mountinfo::Entry> mounts;
    std::string mount_error;
    assert(sentinel_mountinfo::parse(mountinfo, mounts, mount_error));
    auto shm = sentinel_mountinfo::lookup(mounts, "/dev/shm");
    assert(shm.available && shm.exact);
    assert(sentinel_mountinfo::has_option(shm, "noexec"));
    assert(sentinel_mountinfo::has_option(shm, "nosuid"));
    auto inherited = sentinel_mountinfo::lookup(mounts, "/var/tmp");
    assert(inherited.available && !inherited.exact && inherited.mount_point == "/");
    auto escaped = sentinel_mountinfo::lookup(mounts, "/path with spaces/file");
    assert(escaped.available && !escaped.exact &&
           escaped.mount_point == "/path with spaces");
    mounts.push_back(mounts[1]);
    auto stacked = sentinel_mountinfo::lookup(mounts, "/dev/shm");
    assert(!stacked.available && !stacked.error.empty());
    assert(!sentinel_mountinfo::parse("malformed\n", mounts, mount_error));

    // The kernel module flag is authoritative even when aa-status cannot run
    // inside the isolated posture-monitor service.
    assert(scan_test_apparmor_enabled("Y\n", false, -1));
    assert(scan_test_apparmor_enabled(" 1\n", false, -1));
    assert(!scan_test_apparmor_enabled("N\n", true, 0));
    assert(scan_test_apparmor_enabled(nullptr, true, 0));
    assert(!scan_test_apparmor_enabled(nullptr, true, 1));
    assert(!scan_test_apparmor_enabled(nullptr, false, -1));

    const auto started = std::chrono::steady_clock::now();
    auto timeout = scan_test_command("sleep 5", 50);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    assert(timeout.timed_out);
    assert(elapsed.count() < 1500);

    auto cancelled = scan_test_command("sleep 5", 1000, always_cancel);
    assert(cancelled.cancelled);

    auto limited = scan_test_command("yes x", 1000);
    assert(limited.output_limited);

    // Shell syntax is intentionally not a supported execution surface.
    auto shell = scan_test_command("printf safe; printf unsafe", 1000);
    assert(!shell.reliable);
    assert(shell.spawn_error == EINVAL);

    std::cout << "sentinel constrained command tests passed\n";
    return 0;
}
