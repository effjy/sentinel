// Pure helpers shared by sentinel-daemon and the unit tests.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

struct ParsedTransportPacket {
    bool        ipv6 = false;
    uint8_t     protocol = IPPROTO_TCP;
    std::string src_ip;
    std::string dst_ip;
    uint16_t    src_port = 0;
    uint16_t    dst_port = 0;
    uint16_t    src_port_be = 0;
    uint16_t    dst_port_be = 0;
    uint32_t    src_addr_words[4] = {0, 0, 0, 0};
    uint32_t    dst_addr_words[4] = {0, 0, 0, 0};
};

// Parse a complete IPv4/IPv6 TCP or UDP header. IPv6 extension headers are walked
// explicitly; non-initial fragments and truncated/unknown headers fail closed.
inline bool parse_transport_packet(const unsigned char *payload, size_t len,
                                   ParsedTransportPacket &out) {
    out = ParsedTransportPacket{};
    if (!payload || len < 1) return false;
    const unsigned version = payload[0] >> 4;
    size_t transport_off = 0;
    size_t packet_end = 0; // end of the IP-declared packet, excluding trailing capture bytes
    int family = AF_UNSPEC;
    bool fragmented = false;

    if (version == 4) {
        if (len < sizeof(struct iphdr)) return false;
        const auto *ip = reinterpret_cast<const struct iphdr *>(payload);
        const size_t ihl = static_cast<size_t>(ip->ihl) * 4;
        const size_t total_len = ntohs(ip->tot_len);
        if (ihl < sizeof(struct iphdr) || len < ihl || total_len < ihl || total_len > len)
            return false;
        if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP) return false;
        const uint16_t frag = ntohs(ip->frag_off);
        // Only the first fragment can contain the transport header.  Keep track
        // of MF because a first UDP fragment legitimately declares a datagram
        // longer than the bytes present in this fragment.
        if ((frag & IP_OFFMASK) != 0) return false;
        fragmented = (frag & IP_MF) != 0;
        transport_off = ihl;
        packet_end = total_len;
        family = AF_INET;
        out.ipv6 = false;
        out.protocol = ip->protocol;
        char src[INET_ADDRSTRLEN] = {}, dst[INET_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET, &ip->saddr, src, sizeof(src)) ||
            !inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst))) return false;
        out.src_ip = src;
        out.dst_ip = dst;
        memcpy(&out.src_addr_words[0], &ip->saddr, sizeof(ip->saddr));
        memcpy(&out.dst_addr_words[0], &ip->daddr, sizeof(ip->daddr));
    } else if (version == 6) {
        if (len < sizeof(struct ip6_hdr)) return false;
        const auto *ip6 = reinterpret_cast<const struct ip6_hdr *>(payload);
        const size_t payload_len = ntohs(ip6->ip6_plen);
        // IPv6 jumbograms use ip6_plen == 0 and a Jumbo Payload hop-by-hop
        // option. Sentinel does not implement that option, so fail closed.
        if (payload_len == 0 || payload_len > len - sizeof(struct ip6_hdr)) return false;
        packet_end = sizeof(struct ip6_hdr) + payload_len;
        uint8_t next = ip6->ip6_nxt;
        size_t off = sizeof(struct ip6_hdr);
        int walked = 0;
        while (next != IPPROTO_TCP && next != IPPROTO_UDP) {
            if (++walked > 8) return false;
            if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
                next == IPPROTO_DSTOPTS) {
                if (packet_end < off + 2) return false;
                const uint8_t following = payload[off];
                const size_t ext_len = (static_cast<size_t>(payload[off + 1]) + 1) * 8;
                if (ext_len < 8 || packet_end < off + ext_len) return false;
                next = following;
                off += ext_len;
            } else if (next == IPPROTO_AH) {
                if (packet_end < off + 2) return false;
                const uint8_t following = payload[off];
                const size_t ext_len = (static_cast<size_t>(payload[off + 1]) + 2) * 4;
                if (ext_len < 8 || packet_end < off + ext_len) return false;
                next = following;
                off += ext_len;
            } else if (next == IPPROTO_FRAGMENT) {
                if (packet_end < off + 8) return false;
                uint16_t frag = 0;
                memcpy(&frag, payload + off + 2, sizeof(frag));
                frag = ntohs(frag);
                if ((frag & 0xfff8u) != 0) return false;
                fragmented = (frag & 0x0001u) != 0;
                next = payload[off];
                off += 8;
            } else {
                return false;
            }
        }
        transport_off = off;
        family = AF_INET6;
        out.ipv6 = true;
        out.protocol = next;
        char src[INET6_ADDRSTRLEN] = {}, dst[INET6_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src)) ||
            !inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst))) return false;
        out.src_ip = src;
        out.dst_ip = dst;
        memcpy(out.src_addr_words, &ip6->ip6_src, sizeof(out.src_addr_words));
        memcpy(out.dst_addr_words, &ip6->ip6_dst, sizeof(out.dst_addr_words));
    } else {
        return false;
    }

    const size_t transport_min = out.protocol == IPPROTO_TCP
        ? sizeof(struct tcphdr) : sizeof(struct udphdr);
    if (family == AF_UNSPEC || transport_off > packet_end ||
        packet_end - transport_off < transport_min) return false;

    if (out.protocol == IPPROTO_TCP) {
        const auto *tcp = reinterpret_cast<const struct tcphdr *>(payload + transport_off);
        const size_t tcp_header_len = static_cast<size_t>(tcp->doff) * 4;
        if (tcp_header_len < sizeof(struct tcphdr) ||
            tcp_header_len > packet_end - transport_off) return false;
    } else {
        uint16_t udp_len_be = 0;
        memcpy(&udp_len_be, payload + transport_off + 4, sizeof(udp_len_be));
        const size_t udp_len = ntohs(udp_len_be);
        if (udp_len < sizeof(struct udphdr)) return false;
        // A first IP fragment can legitimately contain only the beginning of a
        // larger UDP datagram.  For unfragmented packets, the UDP declaration
        // must fit entirely inside the IP-declared payload.
        if (!fragmented && udp_len > packet_end - transport_off) return false;
    }

    // TCP and UDP place source/destination ports in the first four bytes.
    uint16_t source = 0, destination = 0;
    memcpy(&source, payload + transport_off, sizeof(source));
    memcpy(&destination, payload + transport_off + sizeof(source), sizeof(destination));
    out.src_port = ntohs(source);
    out.dst_port = ntohs(destination);
    out.src_port_be = source;
    out.dst_port_be = destination;
    return true;
}

// Compatibility wrapper retained for callers that specifically require TCP.
using ParsedTcpPacket = ParsedTransportPacket;
inline bool parse_tcp_packet(const unsigned char *payload, size_t len,
                             ParsedTcpPacket &out) {
    if (!parse_transport_packet(payload, len, out)) return false;
    return out.protocol == IPPROTO_TCP;
}

enum class UfwState { Unknown, Inactive, Active };

inline UfwState classify_ufw_status(const std::string &line) {
    std::string lower;
    lower.reserve(line.size());
    for (unsigned char c : line)
        lower += static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
    if (lower.find("permission") != std::string::npos ||
        lower.find("need to be root") != std::string::npos ||
        lower.find("error") != std::string::npos || lower.empty())
        return UfwState::Unknown;
    if (lower.find("status: inactive") != std::string::npos) return UfwState::Inactive;
    if (lower.find("status: active") != std::string::npos) return UfwState::Active;
    return UfwState::Unknown;
}

// `ss` local endpoints are reachable when they are wildcard or any address
// other than loopback. Specific LAN/public bindings must not be called local.
inline bool endpoint_is_externally_bound(const std::string &endpoint) {
    std::string host;
    if (!endpoint.empty() && endpoint[0] == '[') {
        const size_t rb = endpoint.find(']');
        if (rb == std::string::npos) return true;
        host = endpoint.substr(1, rb - 1);
    } else {
        const size_t colon = endpoint.rfind(':');
        if (colon == std::string::npos) return true;
        host = endpoint.substr(0, colon);
    }
    if (host == "*" || host == "0.0.0.0" || host == "::" || host.empty()) return true;
    if (host == "localhost" || host == "127.0.0.1" || host == "::1") return false;
    if (host.rfind("127.", 0) == 0) return false;
    return true;
}
