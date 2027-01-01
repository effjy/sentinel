#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <cstdlib>

int main(int argc, char **argv) {
    if (argc > 2 && strcmp(argv[1], "signal") == 0) {
        const int ready_fd = atoi(argv[2]);
        const char ready = 'x';
        if (ready_fd < 0 || write(ready_fd, &ready, 1) != 1) return 3;
        sleep(2);
        return 0;
    }
    const bool ipv6 = argc > 1 && strcmp(argv[1], "6") == 0;
    const bool udp = argc > 2 && strcmp(argv[2], "udp") == 0;
    const int port = argc > 3 ? atoi(argv[3]) : 9;
    if (port < 1 || port > 65535) return 4;
    const int fd = socket(ipv6 ? AF_INET6 : AF_INET,
                          udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) return 2;
    if (ipv6) {
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET6, "::1", &address.sin6_addr);
        if (udp) {
            const char byte = 'x';
            (void)sendto(fd, &byte, 1, 0,
                         reinterpret_cast<sockaddr *>(&address), sizeof(address));
        } else {
            (void)connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
        }
    } else {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        if (udp) {
            const char byte = 'x';
            (void)sendto(fd, &byte, 1, 0,
                         reinterpret_cast<sockaddr *>(&address), sizeof(address));
        } else {
            (void)connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
        }
    }
    close(fd);
    return 0;
}
