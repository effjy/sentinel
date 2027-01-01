#include "runtime_diagnostics.hpp"

#include <cassert>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int main() {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) == 0);
    std::string ordinary(32, 'a');
    assert(write(sockets[0], ordinary.data(), ordinary.size()) ==
           static_cast<ssize_t>(ordinary.size()));
    char buffer[128]{};
    auto received = sentinel_diag::receive_datagram(sockets[1], buffer,
                                                     sizeof(buffer));
    assert(received.length == 32 && received.copied == 32 &&
           !received.truncated && received.error_number == 0 &&
           !received.kernel_netlink_sender);

    std::string oversized(512, 'b');
    assert(write(sockets[0], oversized.data(), oversized.size()) ==
           static_cast<ssize_t>(oversized.size()));
    received = sentinel_diag::receive_datagram(sockets[1], buffer, sizeof(buffer));
    assert(received.length == 512 && received.copied == sizeof(buffer) &&
           received.truncated);
    close(sockets[0]); close(sockets[1]);

    char directory[] = "/tmp/sentinel-diagnostics-test-XXXXXX";
    assert(mkdtemp(directory));
    assert(chmod(directory, 0700) == 0);
    const std::string path = std::string(directory) + "/last-failure.json";
    sentinel_diag::Recorder recorder;
    recorder.reset("handoff-test");
    for (size_t index = 0; index < sentinel_diag::MAX_EVENTS + 5; ++index) {
        sentinel_diag::Event event;
        event.kind = "test";
        event.stage = "receive";
        event.result = -1;
        event.error_number = EBADMSG;
        event.received_bytes = index;
        event.required_bytes = index + 1;
        event.detail = "bounded diagnostic";
        recorder.note(std::move(event));
    }
    assert(recorder.events().size() == sentinel_diag::MAX_EVENTS);
    recorder.set_phase("steady-state");
    std::string error;
    assert(recorder.persist(path, "netlink-truncated", -1, EMSGSIZE,
                            "queue=0 depth=1", "received=1 handled=0", error));
    struct stat st{};
    assert(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
    std::string report;
    assert(sentinel_diag::read_private_report(path, report, error));
    assert(report.size() <= sentinel_diag::MAX_REPORT_BYTES);
    assert(report.find("\"failure_class\":\"netlink-truncated\"") !=
           std::string::npos);
    assert(report.find("handoff-test") != std::string::npos);
    assert(report.find("packet payload") == std::string::npos);
    assert(unlink(path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    std::cout << "sentinel runtime diagnostic tests passed\n";
    return 0;
}
