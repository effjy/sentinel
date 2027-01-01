#include "firewall_core.h"
#include "sentinel_proto.h"
#include "rule_snapshot.hpp"
#include "sha256.h"
#include "fs_verity.h"
#include "rule_identity.hpp"
#include "policy_generation.hpp"
#include "executable_identity.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static void test_rule_snapshot_protocol() {
    using namespace sentinel_rule_snapshot;
    const std::string id = "0123456789abcdef0123456789abcdef";
    const std::string row = "RULE\t" + id +
        "\tallow\t-\ttcp\t198.51.100.8\t443\t" +
        sentinel_b64::encode("/usr/bin/example");
    Parser parser;
    assert(parser.consume("RULESBEGIN\t1\t" + std::to_string(row.size() + 1)) ==
           Result::Progress);
    assert(parser.consume(row) == Result::Progress);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(parser.rules.size() == 1 && parser.rules[0].id == id);
    assert(parser.generation == 0); // legacy 1.9.5 snapshot
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(row.size() + 1) + "\t42") ==
           Result::Progress);
    assert(parser.generation == 42);
    assert(parser.consume(row) == Result::Progress);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(parser.generation == 42);
    assert(parser.consume("RULESBEGIN\t0\t0\t18446744073709551615") ==
           Result::Progress);
    assert(parser.generation == UINT64_MAX);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(parser.consume("RULESBEGIN\t0\t0\t18446744073709551616") ==
           Result::Rejected);

    const std::string verity_row = row + "\tmeasured\tsha256\t" +
        std::string(64, 'b');
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(verity_row.size() + 1)) ==
           Result::Progress);
    assert(parser.consume(verity_row) == Result::Progress);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(parser.rules[0].fsverity_status == "measured");
    assert(parser.rules[0].fsverity_algorithm == "sha256");
    assert(parser.rules[0].fsverity_digest == std::string(64, 'b'));

    const std::string strict_base = "RULE\t" + id + "\tallow\t" +
        std::string(64, 'b') + "\ttcp\t198.51.100.8\t443\t" +
        sentinel_b64::encode("/usr/bin/example");
    const std::string strict_row = strict_base + "\tmeasured\tsha256\t" +
        std::string(64, 'b') + "\tfs-verity-sha256\t" + std::string(64, 'b');
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(strict_row.size() + 1)) ==
           Result::Progress);
    assert(parser.consume(strict_row) == Result::Progress);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(parser.rules[0].identity_type == "fs-verity-sha256");
    assert(parser.rules[0].identity_digest == std::string(64, 'b'));

    const std::string downgraded_row = strict_base + "\tmeasured\tsha256\t" +
        std::string(64, 'b') + "\tfs-verity-sha256\t" + std::string(64, 'c');
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(downgraded_row.size() + 1)) ==
           Result::Progress);
    assert(parser.consume(downgraded_row) == Result::Rejected);

    const std::string false_measurement = row + "\tmeasured\t-\t-";
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(false_measurement.size() + 1)) ==
           Result::Progress);
    assert(parser.consume(false_measurement) == Result::Rejected);

    const std::string deny_row = "RULE\t" + id +
        "\tdeny\t" + std::string(64, 'a') + "\t*\t*\t0\t" +
        sentinel_b64::encode("/usr/bin/blocked");
    assert(parser.consume("RULESBEGIN\t1\t" +
                          std::to_string(deny_row.size() + 1)) == Result::Progress);
    assert(parser.consume(deny_row) == Result::Progress);
    assert(parser.consume("RULESEND") == Result::Complete);
    assert(!parser.rules[0].allow && parser.rules[0].sha == std::string(64, 'a'));

    assert(parser.consume("RULESBEGIN\t1025\t0") == Result::Rejected);
    assert(parser.consume("RULESBEGIN\t1\t999999999") == Result::Rejected);
    assert(parser.consume("RULESBEGIN\t1\t1") == Result::Progress);
    assert(parser.consume("RULE\tbad\tallow\t-\t*\t*\t0\tL2Jpbi90cnVl") ==
           Result::Rejected);

    assert(parser.consume("RULESBEGIN\t2\t" + std::to_string((row.size() + 1) * 2)) ==
           Result::Progress);
    assert(parser.consume(row) == Result::Progress);
    assert(parser.consume(row) == Result::Rejected); // duplicate stable ID
}

static void test_optional_fsverity_rule_identity() {
    using namespace sentinel_rule_identity;
    const std::string sha(64, 'a');
    const std::string verity_digest(64, 'b');

    Pin compatibility;
    compatibility.type = Type::Sha256;
    compatibility.digest = sha;
    assert(matches(compatibility, sha, nullptr, 0, 0));
    assert(!matches(compatibility, std::string(64, 'c'), nullptr, 0, 0));

    sentinel_fsverity::Measurement measured;
    measured.state = sentinel_fsverity::State::Measured;
    measured.algorithm = "sha256";
    measured.digest = verity_digest;
    Pin strict;
    strict.type = Type::FsVeritySha256;
    strict.digest = verity_digest;
    strict.device = 11;
    strict.inode = 22;
    assert(valid(strict));
    assert(matches(strict, sha, &measured, 11, 22));
    assert(!matches(strict, sha, &measured, 11, 23));
    assert(!matches(strict, sha, &measured, 12, 22));
    measured.state = sentinel_fsverity::State::NotEnabled;
    assert(!matches(strict, sha, &measured, 11, 22));
    measured.state = sentinel_fsverity::State::Measured;
    measured.digest = std::string(64, 'd');
    assert(!matches(strict, sha, &measured, 11, 22));

    Type parsed = Type::Sha256;
    assert(parse("fs-verity-sha256", parsed));
    assert(parsed == Type::FsVeritySha256);
    assert(!parse("fs-verity", parsed));
}

static void test_policy_generation_manifest() {
    using namespace sentinel_policy_generation;
    const std::string rules = digest("rules-v3");
    const std::string marks = digest("marks-v1");
    Manifest expected{42, rules, marks};
    Manifest parsed;
    assert(parse(serialize(expected), parsed));
    assert(parsed.generation == 42 && parsed.rules_digest == rules &&
           parsed.marks_digest == marks);
    assert(matches(parsed, "rules-v3", "marks-v1"));
    assert(!matches(parsed, "rules-v4", "marks-v1"));
    assert(!parse("generation 0\nrules " + rules + "\nmarks " + marks + "\n",
                  parsed));
    assert(!parse(serialize(expected) + "extra field\n", parsed));
    uint64_t next = 0;
    assert(next_generation(42, 41, next) && next == 43);
    assert(next_generation(41, 42, next) && next == 43); // rollback is monotonic
    assert(!next_generation(UINT64_MAX, 42, next));
}

static void test_ipv4() {
    std::vector<unsigned char> packet(sizeof(iphdr) + sizeof(tcphdr), 0);
    auto *ip = reinterpret_cast<iphdr *>(packet.data());
    ip->version = 4;
    ip->ihl = 5;
    ip->protocol = IPPROTO_TCP;
    ip->tot_len = htons(static_cast<uint16_t>(packet.size()));
    inet_pton(AF_INET, "192.0.2.4", &ip->saddr);
    inet_pton(AF_INET, "198.51.100.9", &ip->daddr);
    auto *tcp = reinterpret_cast<tcphdr *>(packet.data() + sizeof(iphdr));
    tcp->source = htons(42424);
    tcp->dest = htons(443);
    tcp->doff = 5;

    ParsedTcpPacket parsed;
    assert(parse_tcp_packet(packet.data(), packet.size(), parsed));
    assert(!parsed.ipv6);
    assert(parsed.src_ip == "192.0.2.4");
    assert(parsed.dst_ip == "198.51.100.9");
    assert(parsed.src_port == 42424 && parsed.dst_port == 443);

    ip->frag_off = htons(1);
    assert(!parse_tcp_packet(packet.data(), packet.size(), parsed));

    // Every truncated prefix must fail closed without reading beyond the input.
    ip->frag_off = 0;
    for (size_t len = 0; len < packet.size(); ++len)
        assert(!parse_tcp_packet(packet.data(), len, parsed));
    ip->ihl = 4;
    assert(!parse_tcp_packet(packet.data(), packet.size(), parsed));
    ip->ihl = 5;
    ip->protocol = IPPROTO_UDP;
    assert(!parse_tcp_packet(packet.data(), packet.size(), parsed));
}

static void test_udp() {
    std::vector<unsigned char> packet(sizeof(iphdr) + sizeof(udphdr), 0);
    auto *ip = reinterpret_cast<iphdr *>(packet.data());
    ip->version = 4;
    ip->ihl = 5;
    ip->protocol = IPPROTO_UDP;
    ip->tot_len = htons(static_cast<uint16_t>(packet.size()));
    inet_pton(AF_INET, "192.0.2.8", &ip->saddr);
    inet_pton(AF_INET, "203.0.113.53", &ip->daddr);
    auto *udp = reinterpret_cast<udphdr *>(packet.data() + sizeof(iphdr));
    udp->source = htons(53000);
    udp->dest = htons(53);
    udp->len = htons(sizeof(udphdr));

    ParsedTransportPacket parsed;
    assert(parse_transport_packet(packet.data(), packet.size(), parsed));
    assert(!parsed.ipv6 && parsed.protocol == IPPROTO_UDP);
    assert(parsed.src_ip == "192.0.2.8" && parsed.dst_ip == "203.0.113.53");
    assert(parsed.src_port == 53000 && parsed.dst_port == 53);
    assert(!parse_tcp_packet(packet.data(), packet.size(), parsed));

    for (size_t len = 0; len < packet.size(); ++len)
        assert(!parse_transport_packet(packet.data(), len, parsed));

    std::vector<unsigned char> packet6(sizeof(ip6_hdr) + sizeof(udphdr), 0);
    auto *ip6 = reinterpret_cast<ip6_hdr *>(packet6.data());
    ip6->ip6_vfc = 6u << 4;
    ip6->ip6_nxt = IPPROTO_UDP;
    ip6->ip6_plen = htons(sizeof(udphdr));
    inet_pton(AF_INET6, "2001:db8::10", &ip6->ip6_src);
    inet_pton(AF_INET6, "2001:db8::53", &ip6->ip6_dst);
    udp = reinterpret_cast<udphdr *>(packet6.data() + sizeof(ip6_hdr));
    udp->source = htons(53001);
    udp->dest = htons(443);
    udp->len = htons(sizeof(udphdr));
    assert(parse_transport_packet(packet6.data(), packet6.size(), parsed));
    assert(parsed.ipv6 && parsed.protocol == IPPROTO_UDP);
    assert(parsed.dst_ip == "2001:db8::53" && parsed.dst_port == 443);
}

static void test_ipv6_extensions() {
    constexpr size_t ext_len = 8;
    std::vector<unsigned char> packet(sizeof(ip6_hdr) + ext_len + sizeof(tcphdr), 0);
    auto *ip = reinterpret_cast<ip6_hdr *>(packet.data());
    ip->ip6_vfc = 6u << 4;
    ip->ip6_nxt = IPPROTO_HOPOPTS;
    ip->ip6_plen = htons(static_cast<uint16_t>(ext_len + sizeof(tcphdr)));
    inet_pton(AF_INET6, "2001:db8::1", &ip->ip6_src);
    inet_pton(AF_INET6, "2001:db8::2", &ip->ip6_dst);
    packet[sizeof(ip6_hdr)] = IPPROTO_TCP;
    packet[sizeof(ip6_hdr) + 1] = 0; // (0 + 1) * 8 bytes
    auto *tcp = reinterpret_cast<tcphdr *>(packet.data() + sizeof(ip6_hdr) + ext_len);
    tcp->source = htons(50000);
    tcp->dest = htons(8443);
    tcp->doff = 5;

    ParsedTcpPacket parsed;
    assert(parse_tcp_packet(packet.data(), packet.size(), parsed));
    assert(parsed.ipv6);
    assert(parsed.src_ip == "2001:db8::1" && parsed.dst_ip == "2001:db8::2");
    assert(parsed.dst_port == 8443);

    packet[sizeof(ip6_hdr) + 1] = 10; // claims more bytes than the packet contains
    assert(!parse_tcp_packet(packet.data(), packet.size(), parsed));

    packet[sizeof(ip6_hdr) + 1] = 0;
    for (size_t len = 0; len < packet.size(); ++len)
        assert(!parse_tcp_packet(packet.data(), len, parsed));

    // A non-initial IPv6 fragment cannot safely be associated with a TCP header.
    std::vector<unsigned char> fragmented(
        sizeof(ip6_hdr) + 8 + sizeof(tcphdr), 0);
    auto *frag6 = reinterpret_cast<ip6_hdr *>(fragmented.data());
    frag6->ip6_vfc = 6u << 4;
    frag6->ip6_nxt = IPPROTO_FRAGMENT;
    frag6->ip6_plen = htons(static_cast<uint16_t>(8 + sizeof(tcphdr)));
    fragmented[sizeof(ip6_hdr)] = IPPROTO_TCP;
    const uint16_t non_initial = htons(8);
    memcpy(fragmented.data() + sizeof(ip6_hdr) + 2,
           &non_initial, sizeof(non_initial));
    assert(!parse_tcp_packet(fragmented.data(), fragmented.size(), parsed));
}

static void test_declared_packet_lengths() {
    ParsedTransportPacket parsed;

    // IPv4 capture bytes beyond tot_len must never be treated as transport data.
    std::vector<unsigned char> tcp4(sizeof(iphdr) + sizeof(tcphdr), 0);
    auto *ip4 = reinterpret_cast<iphdr *>(tcp4.data());
    ip4->version = 4;
    ip4->ihl = 5;
    ip4->protocol = IPPROTO_TCP;
    ip4->tot_len = htons(sizeof(iphdr));
    auto *tcp = reinterpret_cast<tcphdr *>(tcp4.data() + sizeof(iphdr));
    tcp->source = htons(12345);
    tcp->dest = htons(443);
    tcp->doff = 5;
    assert(!parse_transport_packet(tcp4.data(), tcp4.size(), parsed));

    ip4->tot_len = htons(sizeof(iphdr) - 1);
    assert(!parse_transport_packet(tcp4.data(), tcp4.size(), parsed));
    ip4->tot_len = htons(static_cast<uint16_t>(tcp4.size() + 1));
    assert(!parse_transport_packet(tcp4.data(), tcp4.size(), parsed));
    ip4->tot_len = htons(static_cast<uint16_t>(tcp4.size()));
    tcp->doff = 4;
    assert(!parse_transport_packet(tcp4.data(), tcp4.size(), parsed));
    tcp->doff = 15;
    assert(!parse_transport_packet(tcp4.data(), tcp4.size(), parsed));
    tcp->doff = 5;
    assert(parse_transport_packet(tcp4.data(), tcp4.size(), parsed));

    // IPv6 payload length, not trailing capture bytes, bounds extension/transport parsing.
    std::vector<unsigned char> tcp6(sizeof(ip6_hdr) + sizeof(tcphdr), 0);
    auto *ip6 = reinterpret_cast<ip6_hdr *>(tcp6.data());
    ip6->ip6_vfc = 6u << 4;
    ip6->ip6_nxt = IPPROTO_TCP;
    tcp = reinterpret_cast<tcphdr *>(tcp6.data() + sizeof(ip6_hdr));
    tcp->source = htons(12345);
    tcp->dest = htons(443);
    tcp->doff = 5;
    ip6->ip6_plen = 0; // unsupported jumbogram semantics / impossible plain TCP payload
    assert(!parse_transport_packet(tcp6.data(), tcp6.size(), parsed));
    ip6->ip6_plen = htons(sizeof(tcphdr) - 1);
    assert(!parse_transport_packet(tcp6.data(), tcp6.size(), parsed));
    ip6->ip6_plen = htons(sizeof(tcphdr) + 1);
    assert(!parse_transport_packet(tcp6.data(), tcp6.size(), parsed));
    ip6->ip6_plen = htons(sizeof(tcphdr));
    assert(parse_transport_packet(tcp6.data(), tcp6.size(), parsed));

    // UDP's own declared length must be sane and fit an unfragmented IP payload.
    std::vector<unsigned char> udp4(sizeof(iphdr) + sizeof(udphdr), 0);
    ip4 = reinterpret_cast<iphdr *>(udp4.data());
    ip4->version = 4;
    ip4->ihl = 5;
    ip4->protocol = IPPROTO_UDP;
    ip4->tot_len = htons(static_cast<uint16_t>(udp4.size()));
    auto *udp = reinterpret_cast<udphdr *>(udp4.data() + sizeof(iphdr));
    udp->source = htons(5353);
    udp->dest = htons(53);
    udp->len = htons(7);
    assert(!parse_transport_packet(udp4.data(), udp4.size(), parsed));
    udp->len = htons(sizeof(udphdr) + 1);
    assert(!parse_transport_packet(udp4.data(), udp4.size(), parsed));
    udp->len = htons(sizeof(udphdr));
    assert(parse_transport_packet(udp4.data(), udp4.size(), parsed));

    // A valid first fragment may advertise the full UDP datagram length even
    // though only its first bytes are present in this fragment.
    ip4->frag_off = htons(IP_MF);
    udp->len = htons(sizeof(udphdr) + 100);
    assert(parse_transport_packet(udp4.data(), udp4.size(), parsed));
}

static void test_manual_rule_executable_identity() {
    char dir_template[] = "/tmp/sentinel-rule-id-XXXXXX";
    char *dir = mkdtemp(dir_template);
    assert(dir != nullptr);
    const std::string real = std::string(dir) + "/real-app";
    const std::string link = std::string(dir) + "/selected-app";
    const std::string replacement = std::string(dir) + "/replacement";

    auto write_file = [](const std::string &path, const std::string &data) {
        int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
        assert(fd >= 0);
        assert(write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
        assert(close(fd) == 0);
        assert(chmod(path.c_str(), 0700) == 0);
    };

    const std::string original_data = std::string("\x7f", 1) + "ELFabc";
    const std::string replacement_data = std::string("\x7f", 1) + "ELFxyz";
    write_file(real, original_data);
    write_file(replacement, replacement_data);
    assert(symlink(real.c_str(), link.c_str()) == 0);

    sentinel_executable_identity::ManualRuleImage image;
    std::string error;
    assert(sentinel_executable_identity::verify_manual_rule_executable(
        link, true, image, error));
    assert(image.canonical_path == real);
    assert(image.sha256 == sha256::file_hex(real));
    assert(image.device != 0 && image.inode != 0);
    assert(std::string(sentinel_fsverity::state_name(image.fsverity.state)) !=
           "replacement");

    sentinel_executable_identity::ManualRuleImage deny_image;
    assert(sentinel_executable_identity::verify_manual_rule_executable(
        link, true, deny_image, error));
    assert(deny_image.canonical_path == real);
    assert(deny_image.sha256 == image.sha256);

    // The FD hashing primitive remains attached to the originally-opened inode
    // even if the pathname is replaced. This is the property manual allows now use.
    const int original_fd = open(real.c_str(), O_RDONLY | O_CLOEXEC);
    assert(original_fd >= 0);
    const std::string moved = std::string(dir) + "/old-app";
    assert(rename(real.c_str(), moved.c_str()) == 0);
    assert(rename(replacement.c_str(), real.c_str()) == 0);
    assert(sha256::fd_hex(original_fd) == sha256::file_hex(moved));
    assert(sha256::file_hex(real) != sha256::fd_hex(original_fd));
    assert(close(original_fd) == 0);

    const std::string script = std::string(dir) + "/script-app";
    write_file(script, "#!/bin/sh\nexec /usr/bin/true\n");
    sentinel_executable_identity::ManualRuleImage script_image;
    assert(!sentinel_executable_identity::verify_manual_rule_executable(
        script, false, script_image, error));
    assert(error.find("native ELF executable") != std::string::npos);

    assert(unlink(link.c_str()) == 0);
    assert(unlink(real.c_str()) == 0);
    assert(unlink(moved.c_str()) == 0);
    assert(unlink(script.c_str()) == 0);
    assert(rmdir(dir) == 0);
}

static int fake_measured_verity(int, unsigned long, void *argument) {
    auto *digest = static_cast<fsverity_digest *>(argument);
    digest->digest_algorithm = FS_VERITY_HASH_ALG_SHA256;
    digest->digest_size = 32;
    for (unsigned i = 0; i < digest->digest_size; ++i)
        digest->digest[i] = static_cast<unsigned char>(i);
    return 0;
}

static void test_fsverity_telemetry() {
    char path[] = "/tmp/sentinel-verity-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char payload[] = "descriptor-bound";
    assert(write(fd, payload, sizeof(payload) - 1) ==
           static_cast<ssize_t>(sizeof(payload) - 1));

    auto measured = sentinel_fsverity::measure_fd_with(fd,
                                                        fake_measured_verity);
    assert(measured.state == sentinel_fsverity::State::Measured);
    assert(measured.algorithm == "sha256");
    assert(measured.digest.size() == 64);
    assert(measured.digest.substr(0, 8) == "00010203");

    assert(sentinel_fsverity::classify_measure_error(
               ENODATA, true) == sentinel_fsverity::State::NotEnabled);
    assert(sentinel_fsverity::classify_measure_error(
               ENOTTY, false) ==
           sentinel_fsverity::State::FilesystemUnsupported);
    assert(sentinel_fsverity::classify_measure_error(
               ENOTTY, true) == sentinel_fsverity::State::KernelUnsupported);
    assert(sentinel_fsverity::classify_measure_error(
               EOPNOTSUPP, true) ==
           sentinel_fsverity::State::MountUnsupported);
    assert(sentinel_fsverity::classify_measure_error(
               EOPNOTSUPP, false) ==
           sentinel_fsverity::State::FilesystemUnsupported);
    assert(sentinel_fsverity::classify_measure_error(
               EIO, true) == sentinel_fsverity::State::MeasurementFailed);

    assert(sentinel_fsverity::classify_continuity(
               "aa", "bb", false, measured.state) ==
           sentinel_fsverity::State::Replaced);
    assert(sentinel_fsverity::classify_continuity(
               "aa", "aa", true, sentinel_fsverity::State::NotEnabled) ==
           sentinel_fsverity::State::CopiedFileLoss);

    // Exercise the real kernel API when this test filesystem supports it.
    // The fixture is disposable; production Sentinel never enables verity.
    fsverity_enable_arg enable{};
    enable.version = 1;
    enable.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    enable.block_size = 4096;
    assert(fsync(fd) == 0);
    assert(close(fd) == 0);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    errno = 0;
    const int enabled = ioctl(fd, FS_IOC_ENABLE_VERITY, &enable);
    if (enabled == 0) {
        const auto real_measurement = sentinel_fsverity::measure_fd(fd);
        assert(real_measurement.state == sentinel_fsverity::State::Measured);
        assert(real_measurement.algorithm == "sha256");
        assert(real_measurement.digest.size() == 64);

        const std::string copied = std::string(path) + ".copy";
        const int copy_fd = open(copied.c_str(),
                                 O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        assert(copy_fd >= 0);
        assert(write(copy_fd, payload, sizeof(payload) - 1) ==
               static_cast<ssize_t>(sizeof(payload) - 1));
        const auto copy_measurement = sentinel_fsverity::measure_fd(copy_fd);
        assert(copy_measurement.state == sentinel_fsverity::State::NotEnabled);
        assert(sentinel_fsverity::classify_continuity(
                   "same-content", "same-content", true,
                   copy_measurement.state) ==
               sentinel_fsverity::State::CopiedFileLoss);
        assert(close(copy_fd) == 0);
        assert(unlink(copied.c_str()) == 0);
        std::cout << "fs-verity ext4 fixture measured; plain copy classified "
                     "as protection loss\n";
    } else {
        assert(errno == EOPNOTSUPP || errno == ENOTTY || errno == EPERM ||
               errno == EACCES || errno == EINVAL);
        std::cout << "fs-verity enable fixture unavailable (errno=" << errno
                  << "); observational fallback tested\n";
    }

    assert(close(fd) == 0);
    assert(unlink(path) == 0);
}

static void test_posture_classification() {
    assert(classify_ufw_status("Status: active") == UfwState::Active);
    assert(classify_ufw_status("Status: inactive") == UfwState::Inactive);
    assert(classify_ufw_status("ERROR: You need to be root") == UfwState::Unknown);

    assert(!endpoint_is_externally_bound("127.0.0.1:8080"));
    assert(!endpoint_is_externally_bound("[::1]:8080"));
    assert(endpoint_is_externally_bound("0.0.0.0:22"));
    assert(endpoint_is_externally_bound("192.168.1.20:22"));
    assert(endpoint_is_externally_bound("[2001:db8::2]:443"));
}

static void test_protocol_codec() {
    const std::string input("python\0worker\targ\n", 18);
    assert(sentinel_b64::decode(sentinel_b64::encode(input)) == input);
    std::string decoded;
    assert(sentinel_b64::decode_strict(sentinel_b64::encode(input), decoded, 64));
    assert(decoded == input);
    assert(!sentinel_b64::decode_strict("YQ=", decoded));
    assert(!sentinel_b64::decode_strict("YQ==!", decoded));
    assert(!sentinel_b64::decode_strict("YR==", decoded));
    assert(!sentinel_b64::decode_strict("YQ==", decoded, 0));

    std::string all_bytes;
    for (int value = 0; value <= 255; ++value)
        all_bytes.push_back(static_cast<char>(value));
    assert(sentinel_b64::decode_strict(
        sentinel_b64::encode(all_bytes), decoded, all_bytes.size()));
    assert(decoded == all_bytes);
}

static void test_sha256_file() {
    char path[] = "/tmp/sentinel-sha-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    const char input[] = "abc";
    assert(write(fd, input, 3) == 3);
    assert(close(fd) == 0);
    assert(sha256::file_hex(path) ==
           "ba7816bf8f01cfea414140de5dae2223"
           "b00361a396177a9cb410ff61f20015ad");
    assert(unlink(path) == 0);
}

int main() {
    test_rule_snapshot_protocol();
    test_optional_fsverity_rule_identity();
    test_policy_generation_manifest();
    test_ipv4();
    test_udp();
    test_ipv6_extensions();
    test_declared_packet_lengths();
    test_manual_rule_executable_identity();
    test_fsverity_telemetry();
    test_posture_classification();
    test_protocol_codec();
    test_sha256_file();
    std::cout << "sentinel core tests passed\n";
    return 0;
}
