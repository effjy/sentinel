#pragma once

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <linux/netfilter.h>
#include <linux/netlink.h>
#include <libnetfilter_queue/libnetfilter_queue.h>

namespace sentinel_nfq {
enum class Kind { Packet, Ack, StaleVerdict, KernelError, Invalid };
struct Message {
    Kind kind = Kind::Invalid;
    nlmsghdr header{}, request{};
    int error = EBADMSG;
    uint32_t packet_id = 0;
};

// Validate every header before dispatch: the legacy parser ignores short tails.
inline bool valid_framing(const char *bytes, size_t length) {
    if (!bytes || !length) return false;
    while (length) {
        if (length < sizeof(nlmsghdr)) return false;
        nlmsghdr h{};
        memcpy(&h, bytes, sizeof(h));
        if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > length) return false;
        size_t aligned = (static_cast<size_t>(h.nlmsg_len) + 3) & ~size_t(3);
        size_t step = aligned <= length ? aligned : h.nlmsg_len;
        bytes += step;
        length -= step;
    }
    return true;
}

inline Message inspect(const char *bytes, size_t length, uint16_t queue) {
    Message result;
    if (!bytes || length < sizeof(nlmsghdr)) return result;
    memcpy(&result.header, bytes, sizeof(result.header));
    const auto &h = result.header;
    if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > length) return result;
    length = h.nlmsg_len;
    constexpr uint16_t packet_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
    constexpr uint16_t verdict_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    constexpr uint16_t config_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    if (h.nlmsg_type == packet_type) {
        if (length < sizeof(h) + sizeof(nfgenmsg)) return result;
        nfgenmsg generic{};
        memcpy(&generic, bytes + sizeof(h), sizeof(generic));
        if (generic.version || ntohs(generic.res_id) != queue) return result;
        result.kind = Kind::Packet;
        result.error = 0;
        return result;
    }
    if (h.nlmsg_type == NLMSG_OVERRUN) {
        result.kind = Kind::KernelError;
        result.error = ENOBUFS;
        return result;
    }
    if (h.nlmsg_type != NLMSG_ERROR || length < sizeof(h) + sizeof(nlmsgerr))
        return result;
    nlmsgerr reply{};
    memcpy(&reply, bytes + sizeof(h), sizeof(reply));
    result.request = reply.msg;
    if (reply.error > 0 || reply.error < -4095 ||
        reply.msg.nlmsg_len < sizeof(nlmsghdr) + sizeof(nfgenmsg) ||
        reply.msg.nlmsg_seq != h.nlmsg_seq ||
        !(reply.msg.nlmsg_flags & NLM_F_REQUEST)) return result;
    if (!reply.error) {
        // Success ACKs contain the request header, not its payload.
        if (length != sizeof(h) + sizeof(nlmsgerr) ||
            (h.nlmsg_flags & ~NLM_F_CAPPED) ||
            (reply.msg.nlmsg_type != verdict_type && reply.msg.nlmsg_type != config_type))
            return result;
        result.kind = Kind::Ack;
        result.error = 0;
        return result;
    }
    result.kind = Kind::KernelError;
    result.error = -reply.error;
    // Only recover a full ENOENT reply for our single-packet verdict format.
    // Linux returns ENODEV for a lost queue and EPERM for a different owner;
    // ENOENT means this packet has left the queue. Never send a retry verdict.
    if (reply.error != -ENOENT || h.nlmsg_flags ||
        reply.msg.nlmsg_type != verdict_type ||
        reply.msg.nlmsg_flags != NLM_F_REQUEST || reply.msg.nlmsg_pid != 0 ||
        static_cast<size_t>(reply.msg.nlmsg_len) + sizeof(h) + sizeof(int) != length)
        return result;
    constexpr size_t generic_offset = sizeof(nlmsghdr) + sizeof(nlmsgerr);
    if (length < generic_offset + sizeof(nfgenmsg)) return result;
    nfgenmsg generic{};
    memcpy(&generic, bytes + generic_offset, sizeof(generic));
    if (generic.nfgen_family != AF_UNSPEC || generic.version || ntohs(generic.res_id) != queue)
        return result;
    bool verdict_seen = false, mark_seen = false;
    for (size_t offset = generic_offset + sizeof(generic); offset < length;) {
        if (length - offset < sizeof(nlattr)) return result;
        nlattr attr{};
        memcpy(&attr, bytes + offset, sizeof(attr));
        if (attr.nla_len < sizeof(attr) || attr.nla_len > length - offset) return result;
        if (attr.nla_type == NFQA_VERDICT_HDR && !verdict_seen &&
            attr.nla_len == sizeof(attr) + sizeof(nfqnl_msg_verdict_hdr)) {
            nfqnl_msg_verdict_hdr verdict{};
            memcpy(&verdict, bytes + offset + sizeof(attr), sizeof(verdict));
            uint32_t value = ntohl(verdict.verdict);
            if (value != NF_DROP && value != NF_ACCEPT) return result;
            result.packet_id = ntohl(verdict.id);
            verdict_seen = true;
        } else if (attr.nla_type == NFQA_MARK && !mark_seen &&
                   attr.nla_len == sizeof(attr) + sizeof(uint32_t)) {
            mark_seen = true;
        } else return result;
        size_t step = (static_cast<size_t>(attr.nla_len) + 3) & ~size_t(3);
        if (step > length - offset) return result;
        offset += step;
    }
    if (verdict_seen) result.kind = Kind::StaleVerdict;
    return result;
}

inline std::string metadata(const Message &m) {
    // Protocol metadata only; never packet payload or addresses.
    return "type=" + std::to_string(m.header.nlmsg_type) +
        " len=" + std::to_string(m.header.nlmsg_len) +
        " flags=" + std::to_string(m.header.nlmsg_flags) +
        " seq=" + std::to_string(m.header.nlmsg_seq) +
        " pid=" + std::to_string(m.header.nlmsg_pid) +
        " kernel_errno=" + std::to_string(m.error) +
        " request_type=" + std::to_string(m.request.nlmsg_type) +
        " request_len=" + std::to_string(m.request.nlmsg_len);
}
} // namespace sentinel_nfq
