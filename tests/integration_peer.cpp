#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "sentinel_proto.h"
#include "rule_snapshot.hpp"

static int make_bound(int family, int type, uint16_t port) {
    int fd = socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    if (family == AF_INET) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
            close(fd); return -1;
        }
    } else {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(port);
        address.sin6_addr = in6addr_any;
        if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
            close(fd); return -1;
        }
    }
    if (type == SOCK_STREAM && listen(fd, 128) != 0) { close(fd); return -1; }
    return fd;
}

static int run_server(uint16_t port) {
    std::vector<int> listeners;
    for (int family : {AF_INET, AF_INET6}) {
        for (int type : {SOCK_STREAM, SOCK_DGRAM}) {
            int fd = make_bound(family, type, port);
            if (fd < 0) return 2;
            listeners.push_back(fd);
        }
    }
    std::vector<int> clients;
    for (;;) {
        std::vector<pollfd> events;
        for (int fd : listeners) events.push_back({fd, POLLIN, 0});
        for (int fd : clients) events.push_back({fd, POLLIN, 0});
        const size_t client_count = clients.size();
        if (poll(events.data(), events.size(), -1) < 0) {
            if (errno == EINTR) continue;
            return 3;
        }
        for (size_t i = 0; i < listeners.size(); ++i) {
            if (!(events[i].revents & POLLIN)) continue;
            const bool stream = (i % 2) == 0;
            if (stream) {
                int client = accept4(listeners[i], nullptr, nullptr,
                                     SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (client >= 0) clients.push_back(client);
            } else {
                char byte = 0;
                sockaddr_storage peer{};
                socklen_t peer_len = sizeof(peer);
                const ssize_t used = recvfrom(listeners[i], &byte, 1, 0,
                    reinterpret_cast<sockaddr *>(&peer), &peer_len);
                if (used == 1)
                    (void)sendto(listeners[i], &byte, 1, MSG_NOSIGNAL,
                        reinterpret_cast<sockaddr *>(&peer), peer_len);
            }
        }
        for (size_t i = client_count; i-- > 0;) {
            const pollfd &event = events[listeners.size() + i];
            if (!event.revents) continue;
            char byte = 0;
            const ssize_t used = recv(clients[i], &byte, 1, 0);
            if (used == 1 && send(clients[i], &byte, 1, MSG_NOSIGNAL) == 1)
                continue;
            close(clients[i]);
            clients.erase(clients.begin() + static_cast<long>(i));
        }
    }
}

static bool wait_connected(int fd, const sockaddr *address, socklen_t length,
                           int timeout_ms) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) return false;
    if (connect(fd, address, length) != 0 && errno != EINPROGRESS) return false;
    pollfd event{fd, POLLOUT, 0};
    if (poll(&event, 1, timeout_ms) <= 0) return false;
    int error = 0;
    socklen_t error_len = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 || error)
        return false;
    return fcntl(fd, F_SETFL, flags) == 0;
}

static int run_client(const char *protocol, const char *family_text,
                      const char *host, uint16_t port, int hold_ms,
                      int timeout_ms, int initial_delay_ms = 0) {
    const int family = strcmp(family_text, "6") == 0 ? AF_INET6 : AF_INET;
    const int type = strcmp(protocol, "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;
    int fd = socket(family, type | SOCK_CLOEXEC, 0);
    if (fd < 0) return 2;
    timeval timeout{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    sockaddr_storage storage{};
    socklen_t length = 0;
    if (family == AF_INET) {
        auto *address = reinterpret_cast<sockaddr_in *>(&storage);
        address->sin_family = AF_INET;
        address->sin_port = htons(port);
        if (inet_pton(AF_INET, host, &address->sin_addr) != 1) return 2;
        length = sizeof(*address);
    } else {
        auto *address = reinterpret_cast<sockaddr_in6 *>(&storage);
        address->sin6_family = AF_INET6;
        address->sin6_port = htons(port);
        if (inet_pton(AF_INET6, host, &address->sin6_addr) != 1) return 2;
        length = sizeof(*address);
    }
    if (!wait_connected(fd, reinterpret_cast<sockaddr *>(&storage), length,
                        timeout_ms)) {
        close(fd); return 3;
    }
    if (initial_delay_ms > 0)
        usleep(static_cast<useconds_t>(initial_delay_ms) * 1000u);
    const auto until = std::chrono::steady_clock::now() +
                       std::chrono::milliseconds(hold_ms);
    do {
        const char byte = 'x';
        char reply = 0;
        if (send(fd, &byte, 1, MSG_NOSIGNAL) != 1 || recv(fd, &reply, 1, 0) != 1 ||
            reply != byte) {
            close(fd); return 4;
        }
        if (hold_ms) usleep(100000);
    } while (hold_ms && std::chrono::steady_clock::now() < until);
    close(fd);
    return 0;
}

static bool send_all(int fd, const std::string &data) {
    size_t offset = 0;
    while (offset < data.size()) {
        const ssize_t used = send(fd, data.data() + offset, data.size() - offset,
                                  MSG_NOSIGNAL);
        if (used > 0) { offset += static_cast<size_t>(used); continue; }
        if (used < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static bool receive_line(int fd, std::string &line, int timeout_ms) {
    line.clear();
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    while (line.size() < 4096) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return false;
        const int left = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd event{fd, POLLIN, 0};
        if (poll(&event, 1, left > 0 ? left : 1) <= 0) return false;
        char byte = 0;
        const ssize_t used = recv(fd, &byte, 1, 0);
        if (used != 1) return false;
        line.push_back(byte);
        if (byte == '\n') return true;
    }
    return false;
}

// A deliberately tiny passive-FTP control fixture. The kernel FTP conntrack
// helper parses the 227 response and creates an expectation for the subsequent
// client-originated data connection. Data sockets are served by run_server().
static int run_ftp_control_server(uint16_t control_port, uint16_t first_data_port,
                                  unsigned int sessions) {
    int listener = make_bound(AF_INET, SOCK_STREAM, control_port);
    if (listener < 0) return 2;
    for (unsigned int session = 0; session < sessions; ++session) {
        pollfd event{listener, POLLIN, 0};
        if (poll(&event, 1, 10000) <= 0) { close(listener); return 3; }
        int client = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) { close(listener); return 3; }
        const uint16_t data_port = static_cast<uint16_t>(first_data_port + session);
        const std::string greeting = "220 Sentinel integration fixture\r\n";
        std::string command;
        if (!send_all(client, greeting) ||
            !receive_line(client, command, 5000) ||
            command.rfind("PASV", 0) != 0) {
            close(client); close(listener); return 4;
        }
        const std::string response =
            "227 Entering Passive Mode (192,0,2,2," +
            std::to_string(data_port / 256) + "," +
            std::to_string(data_port % 256) + ")\r\n";
        if (!send_all(client, response)) {
            close(client); close(listener); return 4;
        }
        close(client);
    }
    close(listener);
    return 0;
}

static int run_ftp_control_client(const char *host, uint16_t control_port,
                                  int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 2;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(control_port);
    if (inet_pton(AF_INET, host, &address.sin_addr) != 1 ||
        !wait_connected(fd, reinterpret_cast<sockaddr *>(&address),
                        sizeof(address), timeout_ms)) {
        close(fd); return 3;
    }
    std::string line;
    if (!receive_line(fd, line, timeout_ms) || line.rfind("220 ", 0) != 0 ||
        !send_all(fd, "PASV\r\n") ||
        !receive_line(fd, line, timeout_ms) || line.rfind("227 ", 0) != 0) {
        close(fd); return 4;
    }
    close(fd);
    return 0;
}

static int run_benchmark(const char *protocol, const char *family_text,
                         const char *host, uint16_t port,
                         unsigned int iterations, int timeout_ms) {
    if (iterations == 0 || iterations > 100000) return 2;
    std::vector<long long> samples_ns;
    samples_ns.reserve(iterations);
    const auto started = std::chrono::steady_clock::now();
    for (unsigned int iteration = 0; iteration < iterations; ++iteration) {
        const auto sample_started = std::chrono::steady_clock::now();
        const int result = run_client(protocol, family_text, host, port, 0, timeout_ms);
        if (result != 0) return result;
        samples_ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now() - sample_started).count());
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - started).count();
    const double average_us = static_cast<double>(elapsed) /
                              static_cast<double>(iterations) / 1000.0;
    const double per_second = elapsed > 0
        ? static_cast<double>(iterations) * 1000000000.0 / static_cast<double>(elapsed)
        : 0.0;
    std::sort(samples_ns.begin(), samples_ns.end());
    const auto percentile_us = [&](size_t percentile) {
        const size_t rank = (samples_ns.size() * percentile + 99) / 100;
        return static_cast<double>(samples_ns[rank ? rank - 1 : 0]) / 1000.0;
    };
    std::cout << "BENCH result=" << protocol
              << " iterations=" << iterations
              << " elapsed_ns=" << elapsed
              << " average_us=" << average_us
              << " p50_us=" << percentile_us(50)
              << " p95_us=" << percentile_us(95)
              << " p99_us=" << percentile_us(99)
              << " flows_per_second=" << per_second << '\n';
    return 0;
}

static int run_udp_range_server(uint16_t first_port, unsigned int port_count) {
    if (port_count == 0 || port_count > 1024 ||
        static_cast<unsigned int>(first_port) + port_count > 65536) return 2;
    std::vector<int> listeners;
    for (unsigned int offset = 0; offset < port_count; ++offset) {
        int fd = make_bound(AF_INET, SOCK_DGRAM,
                            static_cast<uint16_t>(first_port + offset));
        if (fd < 0) return 2;
        listeners.push_back(fd);
    }
    for (;;) {
        std::vector<pollfd> events;
        for (int fd : listeners) events.push_back({fd, POLLIN, 0});
        if (poll(events.data(), events.size(), -1) < 0) {
            if (errno == EINTR) continue;
            return 3;
        }
        for (size_t index = 0; index < listeners.size(); ++index) {
            if (!(events[index].revents & POLLIN)) continue;
            char byte = 0;
            sockaddr_storage peer{};
            socklen_t peer_len = sizeof(peer);
            const ssize_t used = recvfrom(listeners[index], &byte, 1, 0,
                reinterpret_cast<sockaddr *>(&peer), &peer_len);
            if (used == 1)
                (void)sendto(listeners[index], &byte, 1, MSG_NOSIGNAL,
                    reinterpret_cast<sockaddr *>(&peer), peer_len);
        }
    }
}

static int run_udp_churn(const char *host, uint16_t first_port,
                         unsigned int port_count, unsigned int iterations,
                         int timeout_ms) {
    if (port_count == 0 || port_count > 1024 ||
        static_cast<unsigned int>(first_port) + port_count > 65536 ||
        iterations == 0 || iterations > 100000) return 2;
    const auto started = std::chrono::steady_clock::now();
    for (unsigned int iteration = 0; iteration < iterations; ++iteration) {
        const uint16_t port = static_cast<uint16_t>(first_port + iteration % port_count);
        const int result = run_client("udp", "4", host, port, 0, timeout_ms);
        if (result != 0) {
            std::cerr << "UDP churn failed at iteration " << iteration
                      << " port " << port << " result " << result << '\n';
            return result;
        }
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - started).count();
    const double average_us = static_cast<double>(elapsed) /
                              static_cast<double>(iterations) / 1000.0;
    const double per_second = elapsed > 0
        ? static_cast<double>(iterations) * 1000000000.0 / static_cast<double>(elapsed)
        : 0.0;
    std::cout << "BENCH result=udp_destination_churn"
              << " iterations=" << iterations
              << " destinations=" << port_count
              << " elapsed_ns=" << elapsed
              << " average_us=" << average_us
              << " flows_per_second=" << per_second << '\n';
    return 0;
}

static uint16_t internet_checksum(const void *data, size_t length) {
    const auto *bytes = static_cast<const unsigned char *>(data);
    uint32_t sum = 0;
    while (length > 1) {
        sum += static_cast<uint16_t>(bytes[0] << 8 | bytes[1]);
        bytes += 2; length -= 2;
    }
    if (length) sum += static_cast<uint16_t>(bytes[0] << 8);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return htons(static_cast<uint16_t>(~sum));
}

static int run_icmp4(const char *host, int timeout_ms) {
    const int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0) return 2;
    timeval timeout{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    if (inet_pton(AF_INET, host, &peer.sin_addr) != 1) { close(fd); return 2; }
    struct icmphdr echo{};
    echo.type = ICMP_ECHO;
    echo.un.echo.id = htons(static_cast<uint16_t>(getpid()));
    echo.un.echo.sequence = htons(1);
    echo.checksum = internet_checksum(&echo, sizeof(echo));
    if (sendto(fd, &echo, sizeof(echo), 0,
               reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) != sizeof(echo)) {
        close(fd); return 3;
    }
    unsigned char packet[256];
    for (;;) {
        const ssize_t used = recv(fd, packet, sizeof(packet), 0);
        if (used <= 0) { close(fd); return 4; }
        if (static_cast<size_t>(used) < sizeof(iphdr) + sizeof(icmphdr)) continue;
        const auto *ip = reinterpret_cast<const iphdr *>(packet);
        const size_t offset = static_cast<size_t>(ip->ihl) * 4;
        if (offset + sizeof(icmphdr) > static_cast<size_t>(used)) continue;
        const auto *icmp = reinterpret_cast<const icmphdr *>(packet + offset);
        if (icmp->type == ICMP_ECHOREPLY &&
            icmp->un.echo.id == echo.un.echo.id) { close(fd); return 0; }
    }
}

static std::string b64(const std::string &input) {
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string output;
    for (size_t i = 0; i < input.size(); i += 3) {
        uint32_t value = static_cast<unsigned char>(input[i]) << 16;
        const size_t left = input.size() - i;
        if (left > 1) value |= static_cast<unsigned char>(input[i + 1]) << 8;
        if (left > 2) value |= static_cast<unsigned char>(input[i + 2]);
        output += table[(value >> 18) & 63];
        output += table[(value >> 12) & 63];
        output += left > 1 ? table[(value >> 6) & 63] : '=';
        output += left > 2 ? table[value & 63] : '=';
    }
    return output;
}

static int connect_controller(const char *path) {
    for (int attempt = 0; attempt < 100; ++attempt) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
            if (connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0)
                return fd;
            close(fd);
        }
        usleep(50000);
    }
    return -1;
}

static int run_notify_receiver(const char *path) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 2;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
    unlink(path);
    if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
        return 2;
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::seconds(10);
    for (unsigned int messages = 0; messages < 64; ++messages) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        const int left = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        pollfd event{fd, POLLIN, 0};
        if (poll(&event, 1, left > 0 ? left : 1) <= 0) break;
        char message[512] = {};
        const ssize_t used = recv(fd, message, sizeof(message), 0);
        if (used <= 0) break;
        std::cout.write(message, used);
        std::cout.put('\n');
        const std::string frame(message, static_cast<size_t>(used));
        if (frame.find("READY=1\n") != std::string::npos) {
            close(fd);
            unlink(path);
            return 0;
        }
    }
    close(fd);
    unlink(path);
    return 3;
}

static int run_controller(int argc, char **argv) {
    int fd = connect_controller(argv[2]);
    if (fd < 0) return 2;
    const std::string mode = argv[3];
    unsigned int verdicts_left = 1;
    if (mode == "verdict-many") {
        if (argc != 7) return 2;
        verdicts_left = static_cast<unsigned int>(atoi(argv[6]));
        if (verdicts_left == 0 || verdicts_left > 10000) return 2;
    }
    if (mode == "deny-path" || mode == "allow-path") {
        if (argc != 5) return 2;
        const std::string action = mode == "allow-path" ? "allow" : "deny";
        const std::string line = "RULEB64\t" + action +
            "\tsha256\t" + b64(argv[4]) + "\n";
        if (write(fd, line.data(), line.size()) != static_cast<ssize_t>(line.size()))
            return 3;
    }
    std::string input;
    bool deletion_sent = false;
    char buffer[2048];
    for (;;) {
        const ssize_t used = read(fd, buffer, sizeof(buffer));
        if (used <= 0) return mode == "disconnect" ? 0 : 4;
        input.append(buffer, static_cast<size_t>(used));
        size_t newline = 0;
        while ((newline = input.find('\n')) != std::string::npos) {
            std::string line = input.substr(0, newline);
            input.erase(0, newline + 1);
            if (mode == "hello" && line.rfind("HELLO\t", 0) == 0) {
                close(fd); return 0;
            }
            if ((mode == "deny-path" || mode == "allow-path") &&
                line.rfind("RULERESULT\t0\tok\t", 0) == 0) {
                close(fd); return 0;
            }
            if (mode == "delete-path" && line.rfind("RULE\t", 0) == 0 &&
                !deletion_sent) {
                std::vector<std::string> fields;
                size_t start = 0;
                for (;;) {
                    const size_t tab = line.find('\t', start);
                    fields.push_back(line.substr(start, tab == std::string::npos
                        ? std::string::npos : tab - start));
                    if (tab == std::string::npos) break;
                    start = tab + 1;
                }
                std::string path;
                const bool telemetry_valid = fields.size() == 8 ||
                    (fields.size() == 11 &&
                     sentinel_rule_snapshot::fsverity_state(fields[8]) &&
                     sentinel_rule_snapshot::fsverity_algorithm(fields[9]) &&
                     sentinel_rule_snapshot::fsverity_digest(fields[10])) ||
                    (fields.size() == 13 &&
                     sentinel_rule_snapshot::fsverity_state(fields[8]) &&
                     sentinel_rule_snapshot::fsverity_algorithm(fields[9]) &&
                     sentinel_rule_snapshot::fsverity_digest(fields[10]) &&
                     (fields[11] == "sha256" ||
                      fields[11] == "fs-verity-sha256") &&
                     (fields[12] == "-" ||
                      sentinel_rule_snapshot::lower_hex(fields[12], 64)));
                if (argc == 5 && telemetry_valid &&
                    sentinel_b64::decode_strict(fields[7], path, PATH_MAX) &&
                    path == argv[4]) {
                    const std::string request = "DELRULE\t" + fields[1] + "\n";
                    if (write(fd, request.data(), request.size()) !=
                        static_cast<ssize_t>(request.size())) return 3;
                    deletion_sent = true;
                }
                continue;
            }
            if (mode == "delete-path" && deletion_sent &&
                line.rfind("RULERESULT\t0\tok\t", 0) == 0) {
                close(fd); return 0;
            }
            if (line.rfind("ASK\t", 0) != 0) continue;
            if (mode == "disconnect") { close(fd); return 0; }
            if (mode == "ignore") {
                const int seconds = argc > 4 ? atoi(argv[4]) : 25;
                sleep(seconds); close(fd); return 0;
            }
            if ((mode != "verdict" && mode != "verdict-many") ||
                (mode == "verdict" && argc != 6)) return 2;
            const size_t id_end = line.find('\t', 4);
            if (id_end == std::string::npos) return 3;
            const std::string response = "VERDICT\t" + line.substr(4, id_end - 4) +
                "\t" + argv[4] + "\t" + argv[5] + "\n";
            if (write(fd, response.data(), response.size()) !=
                static_cast<ssize_t>(response.size())) return 3;
            if (--verdicts_left == 0) { close(fd); return 0; }
        }
    }
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "server") == 0)
        return run_server(static_cast<uint16_t>(atoi(argv[2])));
    if (argc == 4 && strcmp(argv[1], "udp-range-server") == 0)
        return run_udp_range_server(static_cast<uint16_t>(atoi(argv[2])),
                                    static_cast<unsigned int>(atoi(argv[3])));
    if ((argc == 8 || argc == 9) && strcmp(argv[1], "client") == 0)
        return run_client(argv[2], argv[3], argv[4],
                          static_cast<uint16_t>(atoi(argv[5])),
                          atoi(argv[6]), atoi(argv[7]),
                          argc == 9 ? atoi(argv[8]) : 0);
    if (argc == 4 && strcmp(argv[1], "icmp4") == 0)
        return run_icmp4(argv[2], atoi(argv[3]));
    if (argc == 5 && strcmp(argv[1], "ftp-control-server") == 0)
        return run_ftp_control_server(static_cast<uint16_t>(atoi(argv[2])),
                                      static_cast<uint16_t>(atoi(argv[3])),
                                      static_cast<unsigned int>(atoi(argv[4])));
    if (argc == 5 && strcmp(argv[1], "ftp-control-client") == 0)
        return run_ftp_control_client(argv[2],
                                      static_cast<uint16_t>(atoi(argv[3])),
                                      atoi(argv[4]));
    if (argc == 8 && strcmp(argv[1], "benchmark") == 0)
        return run_benchmark(argv[2], argv[3], argv[4],
                             static_cast<uint16_t>(atoi(argv[5])),
                             static_cast<unsigned int>(atoi(argv[6])),
                             atoi(argv[7]));
    if (argc == 7 && strcmp(argv[1], "benchmark-udp-churn") == 0)
        return run_udp_churn(argv[2], static_cast<uint16_t>(atoi(argv[3])),
                             static_cast<unsigned int>(atoi(argv[4])),
                             static_cast<unsigned int>(atoi(argv[5])),
                             atoi(argv[6]));
    if (argc >= 4 && strcmp(argv[1], "controller") == 0)
        return run_controller(argc, argv);
    if (argc == 3 && strcmp(argv[1], "notify") == 0)
        return run_notify_receiver(argv[2]);
    std::cerr << "invalid integration-peer arguments\n";
    return 2;
}
