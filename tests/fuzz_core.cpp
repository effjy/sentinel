#include "firewall_core.h"
#include "rule_snapshot.hpp"
#include "sentinel_proto.h"

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ParsedTransportPacket packet;
    (void)parse_transport_packet(data, size, packet);
    const std::string text(reinterpret_cast<const char *>(data), size);
    (void)classify_ufw_status(text);
    std::string decoded;
    (void)sentinel_b64::decode_strict(text, decoded, 4096);
    sentinel_rule_snapshot::Parser parser;
    size_t start = 0;
    for (int lines = 0; lines < 16 && start <= text.size(); ++lines) {
        const size_t end = text.find('\n', start);
        (void)parser.consume(text.substr(start, end == std::string::npos ? end : end - start));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return 0;
}
