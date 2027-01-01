#ifndef SENTINEL_PROC_CONNECTOR_HPP
#define SENTINEL_PROC_CONNECTOR_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <sys/types.h>
#include <linux/netlink.h>
#include <linux/connector.h>
#include <linux/cn_proc.h>

namespace sentinel_proc_connector {

enum class Kind {
    Ignore,
    SubscriptionAck,
    Exec,
    Loss,
    NetlinkError,
    Malformed,
};

struct Decoded {
    Kind kind = Kind::Ignore;
    int error_number = 0;
    pid_t pid = -1;
    uint32_t sequence = 0;
    uint32_t event_type = 0;
};

inline Decoded decode(const nlmsghdr *header, size_t available) {
    Decoded result;
    if (!header || available < sizeof(nlmsghdr) ||
        header->nlmsg_len < sizeof(nlmsghdr) ||
        header->nlmsg_len > available) {
        result.kind = Kind::Malformed;
        return result;
    }
    if (header->nlmsg_type == NLMSG_NOOP) return result;
    if (header->nlmsg_type == NLMSG_OVERRUN) {
        result.kind = Kind::Loss;
        return result;
    }
    const size_t payload_size = header->nlmsg_len - NLMSG_HDRLEN;
    if (header->nlmsg_type == NLMSG_ERROR) {
        if (payload_size < sizeof(nlmsgerr)) {
            result.kind = Kind::Malformed;
            return result;
        }
        nlmsgerr error{};
        std::memcpy(&error, NLMSG_DATA(header), sizeof(error));
        result.kind = error.error == 0 ? Kind::Ignore : Kind::NetlinkError;
        result.error_number = error.error < 0 ? -error.error : error.error;
        return result;
    }
    if (header->nlmsg_type != NLMSG_DONE) return result;
    if (payload_size < sizeof(cn_msg)) {
        result.kind = Kind::Malformed;
        return result;
    }
    cn_msg connector{};
    std::memcpy(&connector, NLMSG_DATA(header), sizeof(connector));
    if (connector.id.idx != CN_IDX_PROC || connector.id.val != CN_VAL_PROC)
        return result;
    if (connector.len < sizeof(proc_event) ||
        connector.len > payload_size - sizeof(cn_msg)) {
        result.kind = Kind::Malformed;
        return result;
    }
    proc_event event{};
    std::memcpy(&event,
                static_cast<const unsigned char *>(NLMSG_DATA(header)) +
                    sizeof(cn_msg),
                sizeof(event));
    result.sequence = connector.seq;
    result.event_type = static_cast<uint32_t>(event.what);
    if (event.what == PROC_EVENT_NONE) {
        result.kind = Kind::SubscriptionAck;
        result.error_number = static_cast<int>(event.event_data.ack.err);
    } else if (event.what == PROC_EVENT_EXEC) {
        result.kind = Kind::Exec;
        result.pid = event.event_data.exec.process_pid;
        if (result.pid <= 0) result.kind = Kind::Malformed;
    }
    return result;
}

} // namespace sentinel_proc_connector

#endif
