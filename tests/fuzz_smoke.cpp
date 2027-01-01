#include "firewall_core.h"
#include "rule_snapshot.hpp"
#include "sentinel_proto.h"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

static uint64_t rng = 0x53454e54494e454cULL;
static uint32_t next_u32() {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return static_cast<uint32_t>(rng);
}

static void exercise(const std::vector<unsigned char> &bytes) {
    ParsedTransportPacket packet;
    (void)parse_transport_packet(bytes.empty() ? nullptr : bytes.data(), bytes.size(), packet);

    const std::string text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
    (void)classify_ufw_status(text);
    std::string decoded;
    (void)sentinel_b64::decode_strict(text, decoded, 4096);

    sentinel_rule_snapshot::Parser parser;
    size_t start = 0;
    for (int lines = 0; lines < 8 && start <= text.size(); ++lines) {
        const size_t end = text.find('\n', start);
        (void)parser.consume(text.substr(start, end == std::string::npos ? end : end - start));
        if (end == std::string::npos) break;
        start = end + 1;
    }
}

int main() {
    const std::vector<std::string> seeds = {
        "", "====", "AAAA", "RULESBEGIN\t1\t1\nRULESEND",
        "Status: active", "Status: inactive", "permission denied",
        std::string("\x45\x00\x00\x28", 4), std::string("\x60\x00\x00\x00", 4)
    };
    for (const auto &seed : seeds)
        exercise(std::vector<unsigned char>(seed.begin(), seed.end()));

    for (int iteration = 0; iteration < 20000; ++iteration) {
        const size_t length = next_u32() % 2048;
        std::vector<unsigned char> bytes(length);
        for (auto &byte : bytes) byte = static_cast<unsigned char>(next_u32());
        exercise(bytes);
    }
    std::cout << "sentinel parser fuzz-smoke passed (20000 deterministic cases)\n";
    return 0;
}
