#ifndef SENTINEL_MOUNTINFO_HPP
#define SENTINEL_MOUNTINFO_HPP

#include <cctype>
#include <sstream>
#include <string>
#include <vector>

namespace sentinel_mountinfo {

struct Entry {
    std::string mount_point;
    std::vector<std::string> options;
};

struct Lookup {
    bool available = false;
    bool exact = false;
    std::string mount_point;
    std::vector<std::string> options;
    std::string error;
};

inline bool decode_field(const std::string &input, std::string &output) {
    output.clear();
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] != '\\') {
            output.push_back(input[i]);
            continue;
        }
        if (i + 3 >= input.size() || input[i + 1] < '0' ||
            input[i + 1] > '7' || input[i + 2] < '0' ||
            input[i + 2] > '7' || input[i + 3] < '0' ||
            input[i + 3] > '7') return false;
        const unsigned value = static_cast<unsigned>(input[i + 1] - '0') * 64u +
                               static_cast<unsigned>(input[i + 2] - '0') * 8u +
                               static_cast<unsigned>(input[i + 3] - '0');
        if (value == 0) return false;
        output.push_back(static_cast<char>(value));
        i += 3;
    }
    return true;
}

inline void split_options(const std::string &text,
                          std::vector<std::string> &options) {
    std::stringstream stream(text);
    std::string option;
    while (std::getline(stream, option, ','))
        if (!option.empty()) options.push_back(option);
}

inline bool parse(const std::string &text, std::vector<Entry> &entries,
                  std::string &error) {
    entries.clear();
    if (text.empty() || text.size() > (1u << 20)) {
        error = text.empty() ? "mountinfo is empty" : "mountinfo exceeds 1 MiB";
        return false;
    }
    std::istringstream lines(text);
    std::string line;
    size_t count = 0;
    while (std::getline(lines, line)) {
        if (line.empty() || line.size() > 16384 || ++count > 8192) {
            error = "mountinfo has an invalid line or record count";
            return false;
        }
        std::istringstream fields_stream(line);
        std::vector<std::string> fields;
        std::string field;
        while (fields_stream >> field) fields.push_back(field);
        size_t separator = 0;
        while (separator < fields.size() && fields[separator] != "-") ++separator;
        if (separator < 6 || separator + 3 >= fields.size()) {
            error = "mountinfo record is malformed";
            return false;
        }
        Entry entry;
        if (!decode_field(fields[4], entry.mount_point) ||
            entry.mount_point.empty() || entry.mount_point[0] != '/') {
            error = "mountinfo mount point is malformed";
            return false;
        }
        split_options(fields[5], entry.options);
        split_options(fields[separator + 3], entry.options);
        entries.push_back(std::move(entry));
    }
    if (entries.empty()) {
        error = "mountinfo has no records";
        return false;
    }
    return true;
}

inline bool contains_path(const std::string &mount, const std::string &target) {
    if (mount == "/") return !target.empty() && target[0] == '/';
    return target == mount ||
           (target.size() > mount.size() && target.compare(0, mount.size(), mount) == 0 &&
            target[mount.size()] == '/');
}

inline Lookup lookup(const std::vector<Entry> &entries,
                     const std::string &target) {
    Lookup result;
    size_t best = 0;
    size_t best_count = 0;
    for (const Entry &entry : entries) {
        if (!contains_path(entry.mount_point, target)) continue;
        if (entry.mount_point.size() > best) {
            best = entry.mount_point.size();
            best_count = 1;
            result.mount_point = entry.mount_point;
            result.options = entry.options;
        } else if (entry.mount_point.size() == best) {
            ++best_count;
        }
    }
    if (!best_count) {
        result.error = "no containing mount found";
        return result;
    }
    if (best_count > 1) {
        result.error = "stacked mount records are ambiguous";
        return result;
    }
    result.available = true;
    result.exact = result.mount_point == target;
    return result;
}

inline bool has_option(const Lookup &lookup, const std::string &wanted) {
    for (const std::string &option : lookup.options)
        if (option == wanted) return true;
    return false;
}

} // namespace sentinel_mountinfo

#endif
