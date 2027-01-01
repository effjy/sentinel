#include "nfq_netlink.hpp"
#include <array>
#include <cassert>
#include <iostream>
#include <random>

int main() {
    std::array<char, 128> seed{};
    nlmsghdr header{};
    header.nlmsg_len = 52;
    header.nlmsg_type = NLMSG_ERROR;
    memcpy(seed.data(), &header, sizeof(header));
    nlmsgerr error{};
    error.error = -ENOENT;
    error.msg.nlmsg_len = 32;
    error.msg.nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    error.msg.nlmsg_flags = NLM_F_REQUEST;
    memcpy(seed.data() + 16, &error, sizeof(error));
    nlattr attr{12, NFQA_VERDICT_HDR};
    memcpy(seed.data() + 40, &attr, sizeof(attr));
    nfqnl_msg_verdict_hdr verdict{htonl(NF_DROP), htonl(1234)};
    memcpy(seed.data() + 44, &verdict, sizeof(verdict));
    assert(sentinel_nfq::inspect(seed.data(), 52, 0).kind == sentinel_nfq::Kind::StaleVerdict);
    auto configuration = seed;
    uint16_t config_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    memcpy(configuration.data() + 24, &config_type, sizeof(config_type));
    assert(sentinel_nfq::inspect(configuration.data(), 52, 0).kind == sentinel_nfq::Kind::KernelError);
    auto duplicate = seed;
    uint32_t total_length = 64, request_length = 44;
    memcpy(duplicate.data(), &total_length, sizeof(total_length));
    memcpy(duplicate.data() + 20, &request_length, sizeof(request_length));
    memcpy(duplicate.data() + 52, &attr, sizeof(attr));
    memcpy(duplicate.data() + 56, &verdict, sizeof(verdict));
    assert(sentinel_nfq::inspect(duplicate.data(), 64, 0).kind == sentinel_nfq::Kind::KernelError);
    auto capped = seed;
    uint16_t capped_flag = NLM_F_CAPPED;
    total_length = 36;
    memcpy(capped.data(), &total_length, sizeof(total_length));
    memcpy(capped.data() + 6, &capped_flag, sizeof(capped_flag));
    assert(sentinel_nfq::inspect(capped.data(), 36, 0).kind == sentinel_nfq::Kind::KernelError);
    std::mt19937 random(0x534e4651);
    for (unsigned trial = 0; trial < 20000; ++trial) {
        auto bytes = seed;
        for (unsigned mutation = 0; mutation < trial % 9; ++mutation)
            bytes[random() % bytes.size()] = static_cast<char>(random());
        size_t length = trial % 2 ? 52 : random() % (bytes.size() + 1);
        // Also inspect unaligned input and every short prefix under sanitizers.
        const char *data = bytes.data() + trial % 2;
        if (length > bytes.size() - trial % 2) --length;
        auto first = sentinel_nfq::inspect(data, length, 0);
        assert(sentinel_nfq::metadata(first).size() < 256);
        if (!sentinel_nfq::valid_framing(data, length)) continue;
        for (size_t offset = 0; offset < length;) {
            auto message = sentinel_nfq::inspect(data + offset, length - offset, 0);
            size_t step = (static_cast<size_t>(message.header.nlmsg_len) + 3) & ~size_t(3);
            if (step > length - offset) step = message.header.nlmsg_len;
            assert(step > 0 && step <= length - offset);
            offset += step;
        }
    }
    std::cout << "NFQUEUE decoder fuzz smoke passed: 20000 mutations\n";
}
