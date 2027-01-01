#define SENTINEL_DAEMON_TESTING 1
#define main sentinel_daemon_program_main
#include "../src/daemon.cpp"
#undef main

#include <cassert>
#include <chrono>
#include <iostream>
#include <spawn.h>

static bool identity_epoch_ok = true;
static std::mutex mark_test_mutex;
static std::condition_variable mark_test_cv;
static bool mark_test_block_save = false;
static bool mark_test_save_started = false;
static bool mark_test_release_save = false;
static int mark_test_save_calls = 0;
static int mark_test_activate_calls = 0;
static int mark_test_fail_activations = 0;
static std::vector<bool> mark_test_completions;
static std::deque<bool> rule_save_results;
static std::deque<bool> rule_reconcile_results;

static std::vector<unsigned char> proc_connector_message(proc_cn_event what,
                                                          int value) {
    const size_t payload = sizeof(cn_msg) + sizeof(proc_event);
    std::vector<unsigned char> bytes(NLMSG_SPACE(payload), 0);
    auto *header = reinterpret_cast<nlmsghdr *>(bytes.data());
    header->nlmsg_len = NLMSG_LENGTH(payload);
    header->nlmsg_type = NLMSG_DONE;
    auto *connector = reinterpret_cast<cn_msg *>(NLMSG_DATA(header));
    connector->id.idx = CN_IDX_PROC;
    connector->id.val = CN_VAL_PROC;
    connector->seq = 41;
    connector->len = sizeof(proc_event);
    proc_event event{};
    event.what = what;
    if (what == PROC_EVENT_EXEC)
        event.event_data.exec.process_pid = value;
    else
        event.event_data.ack.err = static_cast<uint32_t>(value);
    memcpy(connector->data, &event, sizeof(event));
    return bytes;
}

static void test_proc_connector_decoder_and_subscription_state() {
    using Kind = sentinel_proc_connector::Kind;
    auto exec = proc_connector_message(PROC_EVENT_EXEC, 1234);
    auto decoded = sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(exec.data()), exec.size());
    assert(decoded.kind == Kind::Exec && decoded.pid == 1234 &&
           decoded.sequence == 41 && decoded.event_type == PROC_EVENT_EXEC);

    auto ack = proc_connector_message(PROC_EVENT_NONE, 0);
    decoded = sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(ack.data()), ack.size());
    assert(decoded.kind == Kind::SubscriptionAck && decoded.error_number == 0);

    auto rejected = proc_connector_message(PROC_EVENT_NONE, EPERM);
    decoded = sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(rejected.data()), rejected.size());
    assert(decoded.kind == Kind::SubscriptionAck && decoded.error_number == EPERM);

    auto malformed = exec;
    reinterpret_cast<cn_msg *>(NLMSG_DATA(
        reinterpret_cast<nlmsghdr *>(malformed.data())))->len = UINT16_MAX;
    assert(sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(malformed.data()), malformed.size()).kind ==
        Kind::Malformed);

    auto short_event = exec;
    reinterpret_cast<cn_msg *>(NLMSG_DATA(
        reinterpret_cast<nlmsghdr *>(short_event.data())))->len =
        sizeof(proc_event) - 1;
    assert(sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(short_event.data()), short_event.size()).kind ==
        Kind::Malformed);

    nlmsghdr noop{};
    noop.nlmsg_len = sizeof(noop);
    noop.nlmsg_type = NLMSG_NOOP;
    assert(sentinel_proc_connector::decode(&noop, sizeof(noop)).kind == Kind::Ignore);

    auto wrong_id = exec;
    reinterpret_cast<cn_msg *>(NLMSG_DATA(
        reinterpret_cast<nlmsghdr *>(wrong_id.data())))->id.idx = CN_IDX_PROC + 1;
    assert(sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(wrong_id.data()), wrong_id.size()).kind ==
        Kind::Ignore);

    assert(sentinel_proc_connector::decode(
        reinterpret_cast<nlmsghdr *>(exec.data()), sizeof(nlmsghdr) - 1).kind ==
        Kind::Malformed);

    nlmsghdr overrun{};
    overrun.nlmsg_len = sizeof(overrun);
    overrun.nlmsg_type = NLMSG_OVERRUN;
    assert(sentinel_proc_connector::decode(&overrun, sizeof(overrun)).kind ==
           Kind::Loss);

    std::vector<unsigned char> error_bytes(
        NLMSG_SPACE(sizeof(nlmsgerr)), 0);
    auto *error_header = reinterpret_cast<nlmsghdr *>(error_bytes.data());
    error_header->nlmsg_len = NLMSG_LENGTH(sizeof(nlmsgerr));
    error_header->nlmsg_type = NLMSG_ERROR;
    auto *error = reinterpret_cast<nlmsgerr *>(NLMSG_DATA(error_header));
    error->error = -EACCES;
    decoded = sentinel_proc_connector::decode(error_header, error_bytes.size());
    assert(decoded.kind == Kind::NetlinkError && decoded.error_number == EACCES);

    std::vector<unsigned char> combined;
    combined.insert(combined.end(), ack.begin(), ack.end());
    combined.insert(combined.end(), exec.begin(), exec.end());
    int remaining = static_cast<int>(combined.size());
    nlmsghdr *current = reinterpret_cast<nlmsghdr *>(combined.data());
    int decoded_messages = 0;
    while (NLMSG_OK(current, remaining)) {
        const auto item = sentinel_proc_connector::decode(current, remaining);
        assert(item.kind == (decoded_messages == 0 ? Kind::SubscriptionAck : Kind::Exec));
        ++decoded_messages;
        current = NLMSG_NEXT(current, remaining);
    }
    assert(decoded_messages == 2 && remaining == 0);

    sockaddr_nl sender{};
    sender.nl_pid = 0;
    assert(exec_watch_sender_is_kernel(sender, sizeof(sender)));
    sender.nl_pid = 123;
    assert(!exec_watch_sender_is_kernel(sender, sizeof(sender)));
    sender.nl_pid = 0;
    assert(!exec_watch_sender_is_kernel(sender, sizeof(sender) - 1));

    g_exec_watch_state = ExecWatchState::Pending;
    g_exec_ack_deadline_ms = now_ms() - 1;
    check_exec_watch_ack_timeout();
    assert(g_exec_watch_state == ExecWatchState::Failed &&
           g_exec_ack_deadline_ms == -1);
}

static bool test_save_rules(std::string &error) {
    assert(!rule_save_results.empty());
    const bool result = rule_save_results.front();
    rule_save_results.pop_front();
    if (!result) error = "injected rule-store failure";
    return result;
}

static bool test_reconcile_rule_mark(uint32_t, std::string &error) {
    assert(!rule_reconcile_results.empty());
    const bool result = rule_reconcile_results.front();
    rule_reconcile_results.pop_front();
    if (!result) error = "injected blocked-mark failure";
    return result;
}

static bool fail_rule_directory_sync(const std::string &, std::string &error) {
    error = "injected rule-directory sync failure";
    return false;
}

static bool test_save_mark_snapshot(const MarkRegistrySnapshot &, std::string &) {
    std::unique_lock<std::mutex> lock(mark_test_mutex);
    ++mark_test_save_calls;
    mark_test_save_started = true;
    mark_test_cv.notify_all();
    if (mark_test_block_save)
        mark_test_cv.wait(lock, [] { return mark_test_release_save; });
    return true;
}

static bool test_activate_issued_mark(uint32_t, std::string &error) {
    std::lock_guard<std::mutex> lock(mark_test_mutex);
    ++mark_test_activate_calls;
    if (mark_test_fail_activations > 0) {
        --mark_test_fail_activations;
        error = "injected issued-mark activation failure";
        return false;
    }
    return true;
}

static void test_mark_completion(const DeferredMarkAction &, bool ready,
                                 const std::string &) {
    std::lock_guard<std::mutex> lock(mark_test_mutex);
    mark_test_completions.push_back(ready);
}

static void reset_mark_test_state() {
    stop_mark_worker();
    g_path_marks.clear();
    g_mark_paths.clear();
    g_retired_marks.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
    g_mark_waiters.clear();
    g_mark_inflight.clear();
    g_mark_waiter_count = 0;
    g_next_mark_id = 1;
    g_mark_registry_generation = 1;
    g_last_persisted_mark_generation = 0;
    g_policy_installed = true;
    mark_test_block_save = false;
    mark_test_save_started = false;
    mark_test_release_save = false;
    mark_test_save_calls = 0;
    mark_test_activate_calls = 0;
    mark_test_fail_activations = 0;
    mark_test_completions.clear();
    g_test_save_mark_snapshot = test_save_mark_snapshot;
    g_test_activate_issued_mark = test_activate_issued_mark;
    g_test_deferred_mark_completion = test_mark_completion;
}

static void collect_mark_test_result() {
    bool ready = false;
    for (int attempt = 0; attempt < 300; ++attempt) {
        {
            std::lock_guard<std::mutex> lock(g_mark_worker_mutex);
            ready = !g_mark_results.empty();
        }
        if (ready) break;
        usleep(10 * 1000);
    }
    assert(ready);
    struct pollfd wake{g_mark_wake_read, POLLIN, 0};
    assert(g_mark_wake_read >= 0);
    assert(poll(&wake, 1, 0) == 1);
    assert(wake.revents & POLLIN);
    collect_mark_activation_results();
}

static void finish_mark_tests() {
    stop_mark_worker();
    g_test_save_mark_snapshot = nullptr;
    g_test_activate_issued_mark = nullptr;
    g_test_deferred_mark_completion = nullptr;
    g_policy_installed = false;
}

static bool test_epoch_matcher(uint32_t, uint64_t) {
    return identity_epoch_ok;
}

static void invalidate_epoch_after_open(const char *stage) {
    if (strcmp(stage, "after-open") == 0) identity_epoch_ok = false;
}

static Conn current_process_identity() {
    Conn connection;
    connection.pid = getpid();
    connection.uid = static_cast<uint32_t>(getuid());
    assert(populate_process(connection.pid, connection, "ebpf"));
    BpfProcessIdentity identity;
    identity.tgid = static_cast<uint32_t>(connection.pid);
    identity.uid = connection.uid;
    identity.exec_epoch = 42;
    assert(bind_exec_identity(connection, identity));
    return connection;
}

static void test_sha_decisions_revalidate_exact_process_identity() {
    g_test_exec_epoch_matcher = test_epoch_matcher;
    identity_epoch_ok = true;
    Conn connection = current_process_identity();
    assert(valid_sha256(saved_allow_process_hex(connection)));
    assert(valid_sha256(permanent_allow_process_hex(connection)));

    // A verified prompt descriptor remains usable after the process identity is
    // no longer live. This is what lets short-lived network helpers receive a
    // SHA-pinned permanent rule after the user has read the dialog.
    const int prompt_fd = open_verified_process_image(connection);
    assert(prompt_fd >= 0);
    assert(retain_verified_process_image(connection));
    assert(valid_sha256(retained_process_image_hex(connection)));
    Conn exited = connection;
    ++exited.proc_starttime;
    assert(permanent_allow_process_hex(exited).empty());
    assert(valid_sha256(verified_open_image_hex(prompt_fd, exited)));
    assert(valid_sha256(retained_process_image_hex(exited)));
    close(prompt_fd);

    // Automatic saved-rule consumption fails if exec occurs after /proc/exe
    // is opened but before the hash can authorize the packet.
    identity_epoch_ok = true;
    g_test_identity_hook = invalidate_epoch_after_open;
    assert(saved_allow_process_hex(connection).empty());
    identity_epoch_ok = true;
    assert(permanent_allow_process_hex(connection).empty());
    g_test_identity_hook = nullptr;

    // A delayed prompt cannot persist an allow after the original TGID exits
    // and its numeric PID is reused by a process with a different lifetime.
    identity_epoch_ok = true;
    Conn reused = connection;
    ++reused.proc_starttime;
    assert(saved_allow_process_hex(reused).empty());
    assert(permanent_allow_process_hex(reused).empty());

    // Reuse also cannot pass merely by executing an image with the same path.
    reused = connection;
    ++reused.exe_ino;
    assert(saved_allow_process_hex(reused).empty());
    assert(permanent_allow_process_hex(reused).empty());
    g_test_exec_epoch_matcher = nullptr;
}

static void test_image_digest_binding() {
    Conn c = current_process_identity();
    struct stat st{};
    assert(stat("/proc/self/exe", &st) == 0);
    st.st_uid = 0;
    st.st_mode = S_IFREG | 0755;
    assert(reusable_image(c, st, EXT4_SUPER_MAGIC));
    assert(!reusable_image(c, st, 0));
    auto changed = st;
    changed.st_uid = 1000;
    assert(!reusable_image(c, changed, EXT4_SUPER_MAGIC));
    changed = st;
    changed.st_mode |= S_IWGRP;
    assert(!reusable_image(c, changed, EXT4_SUPER_MAGIC));
    changed = st;
    changed.st_mode |= S_IWOTH;
    assert(!reusable_image(c, changed, EXT4_SUPER_MAGIC));
    changed = st;
    changed.st_nlink = 0;
    assert(!reusable_image(c, changed, EXT4_SUPER_MAGIC));
    Conn other = c;
    other.exec_epoch_bound = false;
    assert(!reusable_image(other, st, EXT4_SUPER_MAGIC));
    other = c;
    other.exec_epoch = 0;
    assert(!reusable_image(other, st, EXT4_SUPER_MAGIC));

    LiveImageDigest entry{c.exec_tgid, c.uid, c.proc_starttime, c.exec_epoch,
                          g_policy_generation.load(), 100, st, c.exe,
                          std::string(64, 'a')};
    assert(entry.matches(c, st, 100));
    assert(!entry.matches(c, st, 99));
    assert(!entry.matches(c, st, 100 + IMAGE_DIGEST_LIFETIME_MS));
    other = c; ++other.exec_epoch;
    assert(!entry.matches(other, st, 100));
    other = c; ++other.proc_starttime;
    assert(!entry.matches(other, st, 100));
    other = c; ++other.uid;
    assert(!entry.matches(other, st, 100));
    other = c; other.exe += ".new";
    assert(!entry.matches(other, st, 100));
    other = c; other.exec_tgid += 128;
    assert(&image_digest_slot(c.exec_tgid) == &image_digest_slot(other.exec_tgid));
    assert(!entry.matches(other, st, 100));
    changed = st; ++changed.st_ino;
    assert(!entry.matches(c, changed, 100));
    changed = st; ++changed.st_dev;
    assert(!entry.matches(c, changed, 100));
    changed = st; ++changed.st_size;
    assert(!entry.matches(c, changed, 100));
    changed = st; ++changed.st_mtim.tv_nsec;
    assert(!entry.matches(c, changed, 100));
    changed = st; ++changed.st_ctim.tv_nsec;
    assert(!entry.matches(c, changed, 100));
    ++entry.generation;
    assert(!entry.matches(c, st, 100));
    --entry.generation;
    entry.digest.clear();
    assert(!entry.matches(c, st, 100));
}

// Exercise separate descriptors, as the NFQUEUE callbacks do. A user namespace
// can map the installed helper to a non-root UID. Check the full-hash fallback
// there, and exercise actual hits on an eligible host.
static void test_live_image_digest_reuse() {
    char program[] = "/usr/bin/sleep", seconds[] = "15";
    char *args[] = {program, seconds, nullptr};
    pid_t child = 0;
    assert(posix_spawn(&child, program, nullptr, nullptr, args, environ) == 0);
    g_test_exec_epoch_matcher = test_epoch_matcher;
    identity_epoch_ok = true;
    Conn c;
    c.uid = getuid();
    assert(populate_process(child, c, "ebpf"));
    BpfProcessIdentity id{};
    id.tgid = child;
    id.uid = c.uid;
    id.exec_epoch = 42;
    assert(bind_exec_identity(c, id));
    struct stat st{};
    struct statfs fs{};
    assert(stat(program, &st) == 0 && statfs(program, &fs) == 0);
    const bool eligible = reusable_image(c, st, fs.f_type);
    LiveImageDigest &slot = image_digest_slot(id.tgid);
    slot = {};
    static int reads, hits;
    reads = hits = 0;
    g_test_identity_hook = [](const char *stage) {
        if (!strcmp(stage, "image-full-hash")) ++reads;
        if (!strcmp(stage, "image-digest-hit")) ++hits;
    };
    Rule rule;
    rule.allow = true;
    rule.exe = c.exe;
    rule.sha = sha256::file_hex(program);
    assert(valid_sha256(rule.sha));
    auto check = [&](const Rule &requested) {
        Conn fresh = c;
        assert(retain_verified_process_image(fresh));
        std::string actual;
        bool ok = allow_rule_identity_matches(requested, fresh, actual);
        assert(actual == rule.sha);
        return ok;
    };
    assert(check(rule) && reads == 1 && hits == 0);
    assert(check(rule));
    Rule different = rule;
    different.sha[0] = rule.sha[0] == '0' ? '1' : '0';
    assert(!check(different));
    assert(reads == (eligible ? 1 : 3) && hits == (eligible ? 2 : 0));
    assert(eligible || slot.digest.empty());
    if (eligible) {
        slot.measured_ms -= IMAGE_DIGEST_LIFETIME_MS;
        assert(check(rule) && reads == 2);
        ++slot.snapshot.st_ctim.tv_nsec;
        assert(check(rule) && reads == 3);
        ++c.exec_epoch;
        assert(check(rule) && reads == 4);
        assert(check(rule) && hits == 3);
    }
    const int fd = open_verified_process_image(c);
    assert(fd >= 0);
    identity_epoch_ok = false;
    const int before = reads;
    assert(verified_open_image_hex(fd, c) == rule.sha && reads == before + 1);
    assert(open_verified_process_image(c) == -1);
    assert(kill(child, SIGTERM) == 0);
    assert(waitpid(child, nullptr, 0) == child);
    identity_epoch_ok = true;
    assert(verified_open_image_hex(fd, c) == rule.sha && reads == before + 2);
    close(fd);
    slot = {};
    g_test_identity_hook = nullptr;
    g_test_exec_epoch_matcher = nullptr;
    std::cout << "descriptor digest checks passed, eligible=" << eligible
              << " full reads=" << reads << " hits=" << hits << "\n";
}

static void test_pre_activation_proc_identity_is_narrowly_bound() {
    Conn connection;
    connection.pid = getpid();
    connection.uid = static_cast<uint32_t>(getuid());
    connection.revalidation = true;
    assert(populate_process(connection.pid, connection, "proc"));
    assert(bind_revalidation_identity(connection));
    assert(connection.attribution == "proc-revalidation");
    assert(attribution_can_use_allow_rules(connection));
    assert(process_identity_still_current(connection));
    assert(valid_sha256(saved_allow_process_hex(connection)));

    Conn ordinary = connection;
    ordinary.revalidation = false;
    ordinary.attribution = "proc";
    ordinary.exec_identity_bound = false;
    assert(bind_proc_identity(ordinary));
    assert(!attribution_can_use_allow_rules(ordinary));
    assert(!ordinary.exec_epoch_bound);
    assert(valid_sha256(saved_allow_process_hex(ordinary)));
}

static ScanReport *one_finding(Severity severity, const char *detail) {
    ScanReport *report = g_new0(ScanReport, 1);
    report->items = g_ptr_array_new();
    Finding *finding = g_new0(Finding, 1);
    finding->category = g_strdup("Network");
    finding->title = g_strdup("TCP services exposed on reachable addresses");
    finding->severity = severity;
    finding->detail = g_strdup(detail);
    g_ptr_array_add(report->items, finding);
    return report;
}

static void free_test_report(ScanReport *report) {
    for (guint i = 0; i < report->items->len; ++i) {
        Finding *finding =
            static_cast<Finding *>(g_ptr_array_index(report->items, i));
        g_free(finding->category);
        g_free(finding->title);
        g_free(finding->detail);
        g_free(finding);
    }
    g_ptr_array_free(report->items, TRUE);
    g_free(report);
}

static void test_slow_reader_is_dropped() {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    int flags = fcntl(sockets[0], F_GETFL, 0);
    assert(flags >= 0);
    assert(fcntl(sockets[0], F_SETFL, flags | O_NONBLOCK) == 0);
    int small_buffer = 4096;
    // Some restricted CI sandboxes deny buffer tuning; queue overflow remains
    // deterministic because the peer never reads and we enqueue over 2 MiB.
    (void)setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF,
                     &small_buffer, sizeof(small_buffer));

    g_client_fd = sockets[0];
    g_rx.clear();
    g_tx.clear();
    g_tx_bytes = 0;
    g_pending.clear();
    const std::string frame(64u << 10, 'x');
    const auto started = std::chrono::steady_clock::now();
    for (int i = 0; i < 40 && g_client_fd >= 0; ++i)
        send_line(g_client_fd, frame);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started);
    assert(g_client_fd == -1);
    assert(g_tx.empty());
    assert(g_tx_bytes == 0);
    assert(elapsed.count() < 1000);
    close(sockets[1]);
}

static void test_evidence_diff_and_history_bound() {
    g_client_fd = -1;
    g_prev_findings.clear();
    g_alert_history.clear();
    g_have_prev = false;

    ScanReport *first = one_finding(SEV_HIGH, "tcp 0.0.0.0:22");
    diff_and_emit_alerts(first);
    assert(g_alert_history.empty()); // initial snapshot establishes the baseline

    ScanReport *second =
        one_finding(SEV_HIGH, "tcp 0.0.0.0:22\ntcp 0.0.0.0:8080");
    diff_and_emit_alerts(second);
    assert(g_alert_history.size() == 1);
    assert(g_alert_history.back().find("PALERT\t3\t") == 0);

    ScanReport *cleared = one_finding(SEV_OK, "no public listeners");
    diff_and_emit_alerts(cleared);
    assert(g_alert_history.size() == 2);
    assert(g_alert_history.back().find("PALERT\t0\t") == 0);

    for (int i = 0; i < 250; ++i)
        send_alert(SEV_LOW, "Test", "bounded history", std::to_string(i));
    assert(g_alert_history.size() == MAX_ALERT_HISTORY);

    free_test_report(first);
    free_test_report(second);
    free_test_report(cleared);
}

static void test_posture_relay_cannot_reach_firewall_protocol() {
    g_client_fd = -1;
    g_last_snapshot.clear();
    g_alert_history.clear();
    g_monitor_snapshot_build.clear();
    g_monitor_in_snapshot = false;

    assert(process_monitor_line("PBEGIN\tMjAyNi0wOC0wOA==\t1\t0\t0\t0\t0"));
    assert(process_monitor_line(
        "PFINDING\t1\tTmV0d29yaw==\tVGl0bGU=\tRGV0YWls\tRml4\t"));
    assert(process_monitor_line("PEND"));
    assert(g_last_snapshot.find("PBEGIN\t") == 0);

    assert(process_monitor_line("PALERT\t2\tQXV0aA==\tVGl0bGU=\tRGV0YWls\t1"));
    assert(g_alert_history.size() == 1);
    assert(!process_monitor_line("VERDICT\t1\tallow\tforever"));
    assert(!process_monitor_line("RULEB64\tallow\tL2Jpbi90cnVl"));
    assert(!process_monitor_line("PFINDING\t1\t***\tVGl0bGU=\tRGV0YWls\tRml4\t"));
}

static std::string read_test_relay_line(int fd) {
    char buffer[8192];
    const ssize_t used = read(fd, buffer, sizeof(buffer));
    assert(used > 0);
    const std::string framed(buffer, static_cast<size_t>(used));
    assert(framed.back() == '\n');
    return framed.substr(0, framed.size() - 1);
}

static void test_posture_exec_resolver_is_identity_bound_and_narrow() {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    g_monitor_fd = sockets[0];
    g_monitor_exec_resolution_requests.clear();

    const int pid = getpid();
    const uint64_t starttime = process_starttime(pid);
    assert(starttime != 0);
    const std::string query = "PEXECQUERY\t" + std::to_string(pid) + "\t" +
                              std::to_string(starttime) + "\t17";
    assert(process_monitor_line(query));
    const std::vector<std::string> result = tab_fields(read_test_relay_line(sockets[1]));
    assert(result.size() == 5);
    assert(result[0] == "PEXECRESULT");
    assert(result[1] == std::to_string(pid));
    assert(result[2] == std::to_string(starttime));
    assert(result[3] == "17");
    std::string path;
    assert(sentinel_b64::decode_strict(result[4], path, PATH_MAX));
    assert(!path.empty());

    assert(process_monitor_line("PEXECQUERY\t" + std::to_string(pid) + "\t" +
                                std::to_string(starttime + 1) + "\t18"));
    const std::vector<std::string> miss = tab_fields(read_test_relay_line(sockets[1]));
    assert(miss.size() == 4 && miss[0] == "PEXECMISS" && miss[3] == "18");

    assert(!process_monitor_line("PEXECQUERY\t0\t1\t1"));
    assert(!process_monitor_line("PEXECQUERY\t1\t+1\t1"));
    assert(!process_monitor_line("PEXECQUERY\t1\t1\t0"));
    assert(!process_monitor_line("PEXECQUERY\t1\t1\t1\textra"));
    assert(!process_monitor_line("PEXECRESULT\t1\t1\t1\tL3RtcC94"));
    assert(!process_monitor_line("VERDICT\t1\tallow\tforever"));

    close(sockets[1]);
    drop_monitor();
}

static void test_posture_exec_resolver_reply_is_bounded_and_matched() {
    g_client_fd = -1;
    g_alert_history.clear();
    g_exec_cooldown.clear();
    g_exec_resolution_pending.clear();
    g_exec_watch_counters = {};
    const int pid = getpid();
    const uint64_t starttime = process_starttime(pid);
    assert(starttime != 0);
    g_exec_resolution_pending[pid] = {starttime, 23, now_ms() + 1000};
    const std::string prefix = "PEXECRESULT\t" + std::to_string(pid) + "\t" +
                               std::to_string(starttime) + "\t23\t";
    assert(process_exec_resolution_reply(
        prefix + sentinel_b64::encode("/tmp/sentinel-exec-watch-test")));
    assert(g_exec_resolution_pending.empty());
    assert(g_exec_watch_counters.identity_resolved == 1);
    assert(g_exec_watch_counters.suspicious_alerts == 1);
    assert(g_alert_history.size() == 1);
    assert(g_alert_history.back().find("PALERT\t3\t") == 0);

    // A syntactically valid response for an expired/reused identity is ignored,
    // while malformed encoding and fields remain protocol violations.
    assert(process_exec_resolution_reply(
        prefix + sentinel_b64::encode("/tmp/stale")));
    assert(g_alert_history.size() == 1);
    g_exec_resolution_pending[pid] = {starttime, 23, now_ms() + 1000};
    assert(!process_exec_resolution_reply(prefix + "***"));
    g_exec_resolution_pending.clear();
    assert(!process_exec_resolution_reply("PEXECMISS\t0\t1\t1"));

    // A later EXEC within the same PID lifetime invalidates the delayed reply
    // even though /proc starttime remains unchanged.
    g_exec_resolution_pending[pid] = {starttime, 25, now_ms() + 1000};
    assert(process_exec_resolution_reply(prefix +
        sentinel_b64::encode("/tmp/old-exec-image")));
    assert(g_exec_resolution_pending.at(pid).observation_id == 25);
    assert(g_alert_history.size() == 1);
    g_exec_resolution_pending.clear();
}

static void test_same_uid_untrusted_executable_is_rejected() {
    if (getuid() == 0) return; // root is explicitly trusted by the daemon
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    g_owner_uid = getuid();
    g_controller_exe = "/bin/true";
    g_controller_peersec.clear();
    struct ucred credential{};
    credential.pid = getpid();
    credential.uid = getuid();
    credential.gid = getgid();
    std::string reason;
    assert(!controller_peer_allowed(sockets[0], credential, reason));
    assert(reason == "peer executable is not SENTINEL_CONTROLLER_EXE");
    close(sockets[0]);
    close(sockets[1]);
}

static void test_controller_injection_environment_is_complete() {
    auto environ = [](std::initializer_list<const char *> entries) {
        std::string result;
        for (const char *entry : entries) {
            result += entry;
            result.push_back('\0');
        }
        return result;
    };
    assert(!environment_has_injection(
        environ({"LANG=C", "DISPLAY=:0", "WAYLAND_DISPLAY=wayland-0"})));
    static const char *dangerous[] = {
        "LD_PRELOAD=/tmp/inject.so", "LD_AUDIT=/tmp/audit.so",
        "LD_LIBRARY_PATH=/tmp", "GCONV_PATH=/tmp", "GTK_PATH=/tmp",
        "GTK_EXE_PREFIX=/tmp", "GIO_MODULE_DIR=/tmp",
        "GIO_EXTRA_MODULES=/tmp", "GDK_PIXBUF_MODULE_FILE=/tmp/loaders.cache",
        "GDK_PIXBUF_MODULEDIR=/tmp", "GI_TYPELIB_PATH=/tmp",
    };
    for (const char *entry : dangerous)
        assert(environment_has_injection(environ({entry})));
    assert(!environment_has_injection(environ({"NOT_GIO_MODULE_DIR=/tmp"})));
}

static void test_controller_launch_requires_non_parent_ptrace_policy() {
    assert(!ptrace_scope_blocks_same_uid_launch(nullptr));
    assert(!ptrace_scope_blocks_same_uid_launch(""));
    assert(!ptrace_scope_blocks_same_uid_launch("0\n"));
    assert(!ptrace_scope_blocks_same_uid_launch("1\n"));
    assert(ptrace_scope_blocks_same_uid_launch("2\n"));
    assert(ptrace_scope_blocks_same_uid_launch("3"));
    assert(!ptrace_scope_blocks_same_uid_launch("2 trailing"));

    std::string reason;
    g_controller_peersec = "sentinel-controller-domain";
    assert(controller_launch_protection_active(reason));
    g_controller_peersec.clear();
}

static void test_deleted_mapping_requires_trusted_backing() {
    struct stat metadata{};
    metadata.st_mode = S_IFREG | 0755;
    metadata.st_uid = 0;
    assert(trusted_root_owned_regular_file(metadata));
    metadata.st_mode = S_IFREG | 0775;
    assert(!trusted_root_owned_regular_file(metadata));
    metadata.st_mode = S_IFREG | 0755;
    metadata.st_uid = getuid() == 0 ? 1 : getuid();
    assert(!trusted_root_owned_regular_file(metadata));
    metadata.st_uid = 0;
    metadata.st_mode = S_IFDIR | 0755;
    assert(!trusted_root_owned_regular_file(metadata));

    struct stat installed{};
    assert(stat("/bin/true", &installed) == 0);
    char installed_device[64] = {};
    snprintf(installed_device, sizeof(installed_device), "%x:%x",
             major(installed.st_dev), minor(installed.st_dev));
    assert(mapping_device_is_current(installed, installed_device, "123"));
    assert(!mapping_device_is_current(installed, installed_device, "0"));
    assert(!mapping_device_is_current(installed, "not-a-device", "123"));

    char path[] = "/tmp/sentinel-mapping-test-XXXXXX";
    const int untrusted_fd = mkstemp(path);
    assert(untrusted_fd >= 0);
    assert(fchmod(untrusted_fd, 0755) == 0);
    close(untrusted_fd);
    assert(!trusted_replaced_executable_mapping(
        std::string(path) + " (deleted)", installed_device, "123"));
    assert(!trusted_replaced_executable_mapping(
        "/usr/lib/example.so (deleted)", "not-a-device", "123"));
    assert(unlink(path) == 0);
}

static void test_unconnected_udp_proc_fallback() {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 && (errno == EPERM || errno == EACCES || errno == EAFNOSUPPORT))
        return; // restricted build/test sandbox; privileged runtime test covers UDP
    assert(fd >= 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = 0;
    inet_pton(AF_INET, "127.0.0.1", &local.sin_addr);
    assert(bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    socklen_t local_len = sizeof(local);
    assert(getsockname(fd, reinterpret_cast<sockaddr *>(&local), &local_len) == 0);

    const uint16_t port = ntohs(local.sin_port);
    const unsigned long inode = find_inode(
        "127.0.0.1", port, "198.51.100.25", 443, false, IPPROTO_UDP,
        static_cast<uint32_t>(getuid()));
    assert(inode != 0);
    Conn resolved;
    resolved.uid = static_cast<uint32_t>(getuid());
    assert(inode_to_proc(inode, resolved));
    assert(resolved.exe != "?");
    assert(resolved.pid == getpid());
    close(fd);
}

static void test_connected_udp_proc_fallback() {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 && (errno == EPERM || errno == EACCES || errno == EAFNOSUPPORT))
        return;
    assert(fd >= 0);
    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(443);
    inet_pton(AF_INET, "198.51.100.25", &remote.sin_addr);
    assert(connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0);
    sockaddr_in local{};
    socklen_t local_len = sizeof(local);
    assert(getsockname(fd, reinterpret_cast<sockaddr *>(&local), &local_len) == 0);
    char local_text[INET_ADDRSTRLEN] = {};
    assert(inet_ntop(AF_INET, &local.sin_addr, local_text,
                     sizeof(local_text)) != nullptr);

    const unsigned long inode = find_inode(
        local_text, ntohs(local.sin_port), "198.51.100.25", 443, false,
        IPPROTO_UDP, static_cast<uint32_t>(getuid()));
    assert(inode != 0);
    Conn resolved;
    resolved.uid = static_cast<uint32_t>(getuid());
    assert(inode_to_proc(inode, resolved));
    assert(resolved.exe != "?");
    assert(resolved.pid == getpid());
    close(fd);
}

static void test_reused_udp_port_stays_ambiguous() {
#ifdef SO_REUSEPORT
    int first = socket(AF_INET, SOCK_DGRAM, 0);
    int second = socket(AF_INET, SOCK_DGRAM, 0);
    if ((first < 0 || second < 0) &&
        (errno == EPERM || errno == EACCES || errno == EAFNOSUPPORT)) {
        if (first >= 0) close(first);
        if (second >= 0) close(second);
        return;
    }
    assert(first >= 0 && second >= 0);
    int one = 1;
    assert(setsockopt(first, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0);
    assert(setsockopt(second, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &local.sin_addr);
    assert(bind(first, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    socklen_t local_len = sizeof(local);
    assert(getsockname(first, reinterpret_cast<sockaddr *>(&local), &local_len) == 0);
    assert(bind(second, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0);
    assert(find_inode("127.0.0.1", ntohs(local.sin_port), "198.51.100.25", 443,
                      false, IPPROTO_UDP, static_cast<uint32_t>(getuid())) == 0);
    close(second);
    close(first);
#endif
}

static void test_stale_bpf_candidate_policy() {
    // A fresh unique sender is stronger than an old durable observation whose
    // process has exited. Recent dead senders and multiple live executables
    // remain ambiguous and must continue to fail closed.
    assert(bpf_candidate_resolution_safe(false, true, 1, true));
    assert(!bpf_candidate_resolution_safe(true, true, 1, true));
    assert(!bpf_candidate_resolution_safe(false, true, 1, false));
    assert(!bpf_candidate_resolution_safe(false, true, 2, true));
    // A single durable connected-UDP process remains valid on its own.
    assert(bpf_candidate_resolution_safe(false, false, 1, false));

    BpfLookupDiagnostics lookup;
    lookup.exact_checked = true;
    lookup.coarse_hit = true;
    lookup.candidate_scan = true;
    BpfProcessIdentity live;
    live.tgid = static_cast<uint32_t>(getpid());
    live.pid = live.tgid;
    live.uid = static_cast<uint32_t>(getuid());
    live.observed_ns = 9000000000ULL;
    live.exec_epoch = 7;
    live.observation_source = "candidate-map";
    BpfProcessIdentity dead = live;
    dead.tgid = UINT32_MAX;
    dead.pid = dead.tgid;
    dead.observation_source = "destination-map";
    identity_epoch_ok = true;
    g_test_exec_epoch_matcher = test_epoch_matcher;
    const std::string detail = bpf_lookup_diagnostic(
        lookup, {live, dead}, live.uid, 10000000000ULL);
    assert(detail.find("exact_checked=1") != std::string::npos);
    assert(detail.find("source=candidate-map") != std::string::npos);
    assert(detail.find("source=destination-map") != std::string::npos);
    assert(detail.find("live=1") != std::string::npos);
    assert(detail.find("live=0") != std::string::npos);
    g_test_exec_epoch_matcher = nullptr;
}

static void test_runtime_failure_classification_is_bounded() {
    g_runtime_diagnostics.reset("unit-handoff");
    g_nfq_counters = {};
    g_nfq_callback_failure = {};
    g_enforcement_failure_class.clear();
    set_enforcement_failure("netlink-datagram-truncated", -1, EMSGSIZE,
                            "recvmsg", 131072, 140000, MSG_TRUNC);
    assert(g_enforcement_failure_class == "netlink-datagram-truncated");
    assert(g_enforcement_failure_result == -1);
    assert(g_enforcement_failure_errno == EMSGSIZE);
    assert(!g_runtime_diagnostics.events().empty());
    for (size_t index = 0; index < sentinel_diag::MAX_EVENTS + 10; ++index)
        diagnostic_note("test-storm", "unit");
    assert(g_runtime_diagnostics.events().size() == sentinel_diag::MAX_EVENTS);
    const std::string counters = nfq_counter_snapshot();
    assert(counters.find("truncated=0") != std::string::npos);
}

static void test_bound_live_attribution_can_use_allows() {
    Conn connection;
    connection.attribution = "ebpf";
    connection.exec_identity_bound = true;
    assert(attribution_can_use_allow_rules(connection));
    connection.attribution = "ebpf-same-exe";
    assert(attribution_can_use_allow_rules(connection));
    connection.attribution = "ebpf-proc";
    assert(attribution_can_use_allow_rules(connection));
    connection.attribution = "ebpf-socket";
    assert(attribution_can_use_allow_rules(connection));
    connection.attribution = "proc";
    assert(!attribution_can_use_allow_rules(connection));
    connection.attribution = "proc-root";
    connection.uid = 0;
    assert(attribution_can_use_allow_rules(connection));
    connection.uid = 1000;
    assert(!attribution_can_use_allow_rules(connection));
    connection.attribution = "proc";
    connection.uid = 0;
    assert(!attribution_can_use_allow_rules(connection));
    connection.attribution = "proc-revalidation";
    assert(attribution_can_use_allow_rules(connection));
    connection.attribution = "proc-handoff";
    connection.handoff_allow_sha = std::string(64, 'a');
    assert(attribution_can_use_allow_rules(connection));
    assert(!attribution_can_create_allow_rules(connection));
    connection.handoff_allow_sha.clear();
    assert(!attribution_can_use_allow_rules(connection));
    connection.attribution = "unknown";
    assert(!attribution_can_use_allow_rules(connection));

    connection.pid = -1;
    connection.exe = "?";
    assert(!connection_can_prompt(connection));
    connection.pid = 42;
    connection.exe = "/usr/bin/example";
    assert(connection_can_prompt(connection));
}

static void test_restart_handoff_is_socket_and_identity_bound() {
    Conn connection;
    connection.pid = getpid();
    connection.uid = static_cast<uint32_t>(getuid());
    assert(populate_process(connection.pid, connection, "proc"));
    assert(bind_proc_identity(connection));

    HandoffSocketIdentity saved;
    saved.pid = connection.pid;
    saved.uid = connection.uid;
    saved.proc_starttime = connection.proc_starttime;
    saved.exe_dev = connection.exe_dev;
    saved.exe_ino = connection.exe_ino;
    saved.exe = connection.exe;
    saved.allow_sha = std::string(64, 'b');
    g_handoff_sockets.clear();
    g_handoff_sockets[12345].push_back(saved);

    Conn promoted = connection;
    assert(promote_handoff_socket(12345, promoted));
    assert(promoted.attribution == "proc-handoff");
    assert(promoted.handoff_allow_sha == saved.allow_sha);
    assert(attribution_can_use_allow_rules(promoted));
    assert(!attribution_can_create_allow_rules(promoted));

    Conn wrong_socket = connection;
    assert(!promote_handoff_socket(12346, wrong_socket));
    Conn wrong_lifetime = connection;
    ++wrong_lifetime.proc_starttime;
    assert(!promote_handoff_socket(12345, wrong_lifetime));
    saved.uid = connection.uid == 0 ? 1 : 0;
    g_handoff_sockets[12345] = {saved};
    Conn wrong_uid = connection;
    assert(!promote_handoff_socket(12345, wrong_uid));
    g_handoff_sockets.clear();
}

static void test_observed_udp_socket_reuses_strong_identity() {
    Conn strong;
    strong.pid = getpid();
    strong.uid = static_cast<uint32_t>(getuid());
    strong.proto = "udp";
    strong.src_ip = "192.0.2.10";
    strong.src_port = 42424;
    assert(populate_process(strong.pid, strong, "ebpf"));
    assert(bind_proc_identity(strong));
    strong.attribution = "ebpf";
    strong.exec_epoch = 987;
    strong.exec_epoch_bound = true;
    g_observed_sockets.clear();
    identity_epoch_ok = true;
    g_test_exec_epoch_matcher = test_epoch_matcher;
    remember_observed_socket(strong);
    assert(g_observed_sockets.count(observed_socket_key(strong)) == 1);

    Conn fallback = strong;
    fallback.attribution = "proc";
    fallback.exec_epoch = 0;
    fallback.exec_epoch_bound = false;
    assert(promote_observed_socket(fallback));
    assert(fallback.attribution == "ebpf-socket");
    assert(fallback.exec_epoch == 987 && fallback.exec_epoch_bound);
    assert(attribution_can_use_allow_rules(fallback));

    Conn wrong_lifetime = fallback;
    ++wrong_lifetime.proc_starttime;
    assert(!promote_observed_socket(wrong_lifetime));
    remember_observed_socket(strong);
    Conn reused_port = strong;
    reused_port.pid = strong.pid + 1;
    reused_port.exec_tgid = static_cast<uint32_t>(reused_port.pid);
    reused_port.exec_epoch_bound = false;
    reused_port.attribution = "proc";
    assert(!promote_observed_socket(reused_port));
    remember_observed_socket(strong);
    identity_epoch_ok = false;
    Conn after_exec = strong;
    after_exec.exec_epoch_bound = false;
    after_exec.attribution = "proc";
    assert(!promote_observed_socket(after_exec));
    identity_epoch_ok = true;
    remember_observed_socket(strong);
    Conn other_endpoint = strong;
    other_endpoint.src_port = 42425;
    other_endpoint.exec_epoch_bound = false;
    other_endpoint.attribution = "proc";
    assert(!promote_observed_socket(other_endpoint));
    g_test_exec_epoch_matcher = nullptr;
    g_observed_sockets.clear();
}

static void test_proc_owner_selects_only_its_bpf_candidate() {
    Conn connection;
    connection.uid = 1000;
    connection.pid = 42;
    std::vector<BpfProcessIdentity> identities(3);
    identities[0].uid = 1000;
    identities[0].tgid = 17;
    identities[1].uid = 1001;
    identities[1].tgid = 42;
    identities[2].uid = 1000;
    identities[2].tgid = 42;
    identities[2].exec_epoch = 1234;
    const BpfProcessIdentity *matched =
        matching_bpf_proc_owner(identities, connection);
    assert(matched == &identities[2]);
    connection.pid = 99;
    assert(matching_bpf_proc_owner(identities, connection) == nullptr);
}

static void test_scoped_rule_matching_and_marks() {
    Conn connection;
    connection.exe = "/usr/bin/browser";
    connection.proto = "udp";
    connection.dst_ip = "203.0.113.8";
    connection.dst_port = 443;

    Rule exact;
    exact.allow = true;
    exact.exe = connection.exe;
    exact.proto = "udp";
    exact.dst_ip = connection.dst_ip;
    exact.dst_port = 443;
    assert(rule_matches(exact, connection));
    exact.dst_ip = "203.0.113.9";
    assert(!rule_matches(exact, connection));
    exact.dst_ip = "*";
    assert(rule_matches(exact, connection));
    exact.dst_port = 53;
    assert(!rule_matches(exact, connection));

    Rule global;
    global.exe = connection.exe;
    assert(rule_matches(global, connection));
    global.exe = "/usr/bin/other";
    assert(!rule_matches(global, connection));

    g_path_marks.clear();
    g_mark_paths.clear();
    g_next_mark_id = 1;
    std::string mark_error;
    uint32_t mark = 0;
    assert(allocate_mark_in_memory(connection.exe, mark, mark_error));
    assert((mark & SENTINEL_MARK_MASK) == SENTINEL_MARK_PREFIX);
    assert(mark == connection_mark(connection.exe));
    assert(connection_mark("/usr/bin/other") == 0);

    const Rule prompted_scoped =
        prompt_rule(connection, true, VerdictPersistence::Scoped);
    assert(prompted_scoped.allow);
    assert(prompted_scoped.proto == "udp");
    assert(prompted_scoped.dst_ip == "203.0.113.8");
    assert(prompted_scoped.dst_port == 443);

    const Rule prompted_global =
        prompt_rule(connection, true, VerdictPersistence::Global);
    assert(prompted_global.allow);
    assert(prompted_global.proto == "*");
    assert(prompted_global.dst_ip == "*");
    assert(prompted_global.dst_port == 0);

    Conn different_flow = connection;
    different_flow.proto = "tcp6";
    different_flow.dst_ip = "2001:db8::42";
    different_flow.dst_port = 8443;
    assert(!rule_matches(prompted_scoped, different_flow));
    assert(rule_matches(prompted_global, different_flow));
}

static void test_fsverity_telemetry_cannot_change_rule_matching() {
    Conn connection;
    connection.exe = "/usr/bin/observational";
    connection.proto = "udp";
    connection.dst_ip = "192.0.2.53";
    connection.dst_port = 53;

    Rule rule;
    rule.id = "abcdefabcdefabcdefabcdefabcdefab";
    rule.allow = true;
    rule.sha = std::string(64, 'a');
    rule.exe = connection.exe;
    rule.proto = connection.proto;
    rule.dst_ip = connection.dst_ip;
    rule.dst_port = connection.dst_port;
    const bool baseline = rule_matches(rule, connection);
    assert(baseline);

    const sentinel_fsverity::State states[] = {
        sentinel_fsverity::State::Measured,
        sentinel_fsverity::State::NotEnabled,
        sentinel_fsverity::State::KernelUnsupported,
        sentinel_fsverity::State::FilesystemUnsupported,
        sentinel_fsverity::State::MountUnsupported,
        sentinel_fsverity::State::MeasurementFailed,
        sentinel_fsverity::State::Replaced,
        sentinel_fsverity::State::CopiedFileLoss,
    };
    for (const auto state : states) {
        rule.fsverity.state = state;
        rule.fsverity_observed = true;
        assert(rule_matches(rule, connection) == baseline);
    }

    auto image = std::make_shared<VerifiedProcessImage>(-1);
    connection.verified_image = image;
    for (const auto state : states) {
        image->fsverity.state = state;
        image->fsverity_observed = true;
        assert(rule_matches(rule, connection) == baseline);
    }
}

static void test_provenance_telemetry_cannot_change_rule_matching() {
    Conn connection;
    connection.pid = 7001;
    connection.exec_tgid = 7001;
    connection.proc_starttime = 9001;
    connection.exec_epoch = 11001;
    connection.exe = "/usr/bin/provenance-observational";
    connection.proto = "tcp";
    connection.dst_ip = "198.51.100.44";
    connection.dst_port = 443;

    Rule rule;
    rule.id = "12345678123456781234567812345678";
    rule.allow = true;
    rule.exe = connection.exe;
    rule.proto = connection.proto;
    rule.dst_ip = connection.dst_ip;
    rule.dst_port = connection.dst_port;
    const bool baseline = rule_matches(rule, connection);
    assert(baseline);

    g_provenance_model = sentinel_provenance::Model();
    sentinel_provenance::ResolvedEvent observed;
    observed.event.kind = static_cast<uint16_t>(
        sentinel_provenance::EventKind::Mmap);
    observed.event.tgid = connection.exec_tgid;
    observed.event.pid = connection.exec_tgid;
    observed.event.observed_ns = 12001;
    observed.event.exec_token = connection.exec_epoch;
    observed.event.address = 0x1000;
    observed.event.length = 4096;
    observed.subject_tgid = connection.exec_tgid;
    observed.proc_starttime = connection.proc_starttime;
    observed.current_exec_token = connection.exec_epoch;
    observed.process_alive = true;
    observed.mapping.kind = sentinel_provenance::MappingKind::Anonymous;
    assert(g_provenance_model.ingest(observed));
    bool present = false;
    const sentinel_provenance::TaskSnapshot snapshot =
        provenance_connection_snapshot(connection, present);
    assert(present && snapshot.code_epoch == 1);
    assert(snapshot.classification ==
           sentinel_provenance::Classification::JitActivity);
    const std::string report = provenance_status_report();
    assert(report.find("provenance_enforcement=audit-only\n") !=
           std::string::npos);
    assert(report.find("provenance_class_jit_activity_tasks=1\n") !=
           std::string::npos);
    assert(rule_matches(rule, connection) == baseline);

    g_provenance_model.report_dropped(3);
    const sentinel_provenance::TaskSnapshot uncertain =
        provenance_connection_snapshot(connection, present);
    assert(present && uncertain.confidence ==
        sentinel_provenance::Confidence::Uncertain);
    assert(uncertain.classification ==
           sentinel_provenance::Classification::Uncertain);
    assert(rule_matches(rule, connection) == baseline);

    const sentinel_provenance::PruneResult pruned = g_provenance_model.prune(
        1, 13001, [](const sentinel_provenance::TaskKey &) { return false; });
    assert(pruned.checked == 1 && pruned.removed == 1);
    (void)provenance_connection_snapshot(connection, present);
    assert(!present);
    assert(rule_matches(rule, connection) == baseline);
    g_provenance_model = sentinel_provenance::Model();
}

static void test_provenance_mapping_taxonomy_is_path_private() {
    const long page_size = sysconf(_SC_PAGESIZE);
    assert(page_size > 0);
    void *anonymous = mmap(nullptr, static_cast<size_t>(page_size),
                           PROT_READ | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(anonymous != MAP_FAILED);
    assert(provenance_mapping_identity(
        static_cast<uint32_t>(getpid()),
        reinterpret_cast<uintptr_t>(anonymous)).kind ==
        sentinel_provenance::MappingKind::Anonymous);
    assert(provenance_classify_mapping("[vdso]", "r-xp", 0, 0, 0).kind ==
           sentinel_provenance::MappingKind::Kernel);
    assert(provenance_classify_mapping("[vsyscall]", "--xp", 0, 0, 0).kind ==
           sentinel_provenance::MappingKind::Kernel);
    assert(provenance_classify_mapping("[heap]", "rwxp", 0, 0, 0).kind ==
           sentinel_provenance::MappingKind::Anonymous);

    const int image_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    assert(image_fd >= 0);
    void *file_mapping = mmap(nullptr, static_cast<size_t>(page_size),
                              PROT_READ | PROT_EXEC, MAP_PRIVATE,
                              image_fd, 0);
    assert(file_mapping != MAP_FAILED);
    const auto file_identity = provenance_mapping_identity(
        static_cast<uint32_t>(getpid()),
        reinterpret_cast<uintptr_t>(file_mapping));
    assert(file_identity.kind == sentinel_provenance::MappingKind::File);
    assert(file_identity.device != 0 && file_identity.inode != 0);
    // Linux may deny map_files traversal to an otherwise unprivileged test
    // process. Runtime verification is capability-dependent; failure must be
    // represented as unverified rather than making the parser unusable.

    const auto cached = provenance_mapping_identities(
        static_cast<uint32_t>(getpid()),
        {reinterpret_cast<uintptr_t>(anonymous),
         reinterpret_cast<uintptr_t>(file_mapping),
         reinterpret_cast<uintptr_t>(file_mapping), 1});
    assert(cached.size() == 3);
    assert(cached.at(reinterpret_cast<uintptr_t>(anonymous)).kind ==
           sentinel_provenance::MappingKind::Anonymous);
    assert(cached.at(reinterpret_cast<uintptr_t>(file_mapping)).kind ==
           sentinel_provenance::MappingKind::File);
    assert(cached.at(1).kind == sentinel_provenance::MappingKind::Unresolved);

    const int memory_fd = memfd_create("sentinel-provenance-test", MFD_CLOEXEC);
    assert(memory_fd >= 0 && ftruncate(memory_fd, page_size) == 0);
    void *memory_mapping = mmap(nullptr, static_cast<size_t>(page_size),
                                PROT_READ | PROT_EXEC, MAP_PRIVATE,
                                memory_fd, 0);
    assert(memory_mapping != MAP_FAILED);
    assert(provenance_mapping_identity(
        static_cast<uint32_t>(getpid()),
        reinterpret_cast<uintptr_t>(memory_mapping)).kind ==
        sentinel_provenance::MappingKind::Memfd);

    char deleted_name[] = "/tmp/sentinel-provenance-deleted-XXXXXX";
    const int deleted_fd = mkstemp(deleted_name);
    assert(deleted_fd >= 0 && ftruncate(deleted_fd, page_size) == 0);
    void *deleted_mapping = mmap(nullptr, static_cast<size_t>(page_size),
                                 PROT_READ | PROT_EXEC, MAP_PRIVATE,
                                 deleted_fd, 0);
    assert(deleted_mapping != MAP_FAILED && unlink(deleted_name) == 0);
    assert(provenance_mapping_identity(
        static_cast<uint32_t>(getpid()),
        reinterpret_cast<uintptr_t>(deleted_mapping)).kind ==
        sentinel_provenance::MappingKind::Deleted);

    assert(munmap(deleted_mapping, static_cast<size_t>(page_size)) == 0);
    assert(munmap(memory_mapping, static_cast<size_t>(page_size)) == 0);
    assert(munmap(file_mapping, static_cast<size_t>(page_size)) == 0);
    assert(munmap(anonymous, static_cast<size_t>(page_size)) == 0);
    close(deleted_fd);
    close(memory_fd);
    close(image_fd);
}

static void test_provenance_approved_plugin_is_identity_bound() {
    const long page_size = sysconf(_SC_PAGESIZE);
    assert(page_size > 0);
    char plugin_path[] = "/tmp/sentinel-approved-plugin-XXXXXX";
    const int plugin_fd = mkstemp(plugin_path);
    assert(plugin_fd >= 0 && ftruncate(plugin_fd, page_size) == 0);
    std::string error;
    assert(load_provenance_approved_plugins(plugin_path, error));
    assert(g_provenance_approved_plugin_status == "configured-1");
    void *mapping = mmap(nullptr, static_cast<size_t>(page_size),
                         PROT_READ | PROT_EXEC, MAP_PRIVATE, plugin_fd, 0);
    assert(mapping != MAP_FAILED);
    const auto identity = provenance_mapping_identity(
        static_cast<uint32_t>(getpid()),
        reinterpret_cast<uintptr_t>(mapping));
    assert(identity.kind == sentinel_provenance::MappingKind::File);
    if (identity.verified)
        assert(identity.administrator_approved);
    else
        assert(!identity.administrator_approved);

    assert(!load_provenance_approved_plugins("relative-plugin", error));
    assert(g_provenance_approved_plugins.empty());
    assert(g_provenance_approved_plugin_status == "invalid");
    assert(load_provenance_approved_plugins(nullptr, error));

    assert(munmap(mapping, static_cast<size_t>(page_size)) == 0);
    assert(close(plugin_fd) == 0);
    assert(unlink(plugin_path) == 0);
}

static void test_fsverity_allow_identity_never_downgrades() {
    Conn connection;
    connection.exe = "/usr/bin/verity-app";
    connection.proto = "tcp";
    connection.dst_ip = "198.51.100.9";
    connection.dst_port = 443;
    connection.exe_dev = 41;
    connection.exe_ino = 73;
    connection.verified_image = std::make_shared<VerifiedProcessImage>(-1);
    connection.verified_image->fsverity_observed = true;
    connection.verified_image->fsverity.state =
        sentinel_fsverity::State::Measured;
    connection.verified_image->fsverity.algorithm = "sha256";
    connection.verified_image->fsverity.digest = std::string(64, 'b');

    Rule strict;
    strict.id = "fedcbafedcbafedcbafedcbafedcbafe";
    strict.allow = true;
    strict.exe = connection.exe;
    strict.sha = std::string(64, 'b');
    strict.identity.type = sentinel_rule_identity::Type::FsVeritySha256;
    strict.identity.digest = strict.sha;
    strict.identity.device = 41;
    strict.identity.inode = 73;
    assert(validate_rule(strict));
    assert(fsverity_rule_matches_image(strict, connection));
    std::string actual_sha;
    g_require_fsverity_allows = true;
    assert(allow_rule_identity_matches(strict, connection, actual_sha));

    Rule compatibility = strict;
    compatibility.identity = {};
    compatibility.sha = std::string(64, 'a');
    assert(validate_rule(compatibility));
    assert(!allow_rule_identity_matches(compatibility, connection, actual_sha));
    Rule unchanged;
    std::string migration_error;
    g_rules = {strict};
    assert(!change_rule_identity(strict.id,
                                 sentinel_rule_identity::Type::Sha256,
                                 unchanged, migration_error));
    assert(migration_error.find("required fs-verity") != std::string::npos);
    g_rules.clear();
    g_require_fsverity_allows = false;

    connection.verified_image->fsverity.state =
        sentinel_fsverity::State::NotEnabled;
    assert(!fsverity_rule_matches_image(strict, connection));
    connection.verified_image->fsverity.state =
        sentinel_fsverity::State::Measured;
    connection.verified_image->fsverity.digest = std::string(64, 'c');
    assert(!fsverity_rule_matches_image(strict, connection));
    connection.verified_image->fsverity.digest = strict.identity.digest;
    connection.exe_ino++;
    assert(!fsverity_rule_matches_image(strict, connection));

    assert(!fsverity_rule_matches_image(compatibility, connection));
}

static void test_deleted_executable_requires_matching_deny_hash() {
    g_test_exec_epoch_matcher = test_epoch_matcher;
    identity_epoch_ok = true;
    Conn connection = current_process_identity();
    assert(retain_verified_process_image(connection));

    Rule denied;
    denied.id = "0123456789abcdef0123456789abcdef";
    denied.exe = connection.exe;
    denied.sha = retained_process_image_hex(connection);
    assert(valid_sha256(denied.sha));

    connection.exe += " (deleted)";
    std::string verified_hash;
    assert(deny_rule_matches(denied, connection, verified_hash));
    assert(verified_hash == denied.sha);

    denied.sha[0] = denied.sha[0] == '0' ? '1' : '0';
    verified_hash.clear();
    assert(!deny_rule_matches(denied, connection, verified_hash));
    denied.exe = "/usr/bin/unrelated";
    assert(!deny_rule_matches(denied, connection, verified_hash));
    g_test_exec_epoch_matcher = nullptr;
}

static void test_collision_checked_mark_registry() {
    g_path_marks.clear();
    g_mark_paths.clear();
    g_retired_marks.clear();
    g_next_mark_id = 1;
    std::string error;
    uint32_t first = 0, second = 0;
    assert(allocate_mark_in_memory("/usr/bin/first", first, error));
    assert(first == (SENTINEL_MARK_PREFIX | 1u));
    g_next_mark_id = 1; // deterministically force an allocator collision
    assert(allocate_mark_in_memory("/usr/bin/second", second, error));
    assert(second == (SENTINEL_MARK_PREFIX | 2u));
    assert(first != second);
    uint32_t stable = 0;
    assert(allocate_mark_in_memory("/usr/bin/first", stable, error));
    assert(stable == first);
    assert(g_mark_paths[first] == "/usr/bin/first");

    g_retired_marks.insert(SENTINEL_MARK_PREFIX | 3u);

    g_next_mark_id = 0x00ffffffu;
    uint32_t last = 0, wrapped = 0;
    assert(allocate_mark_in_memory("/usr/bin/last", last, error));
    assert(last == (SENTINEL_MARK_PREFIX | 0x00ffffffu));
    assert(allocate_mark_in_memory("/usr/bin/wrapped", wrapped, error));
    assert(wrapped == (SENTINEL_MARK_PREFIX | 4u));

    uint32_t invalid = 0;
    assert(!ensure_connection_mark("?", invalid, error));
}

static void test_issued_mark_failure_reconciles_without_restart() {
    reset_mark_test_state();
    mark_test_fail_activations = 1;
    std::string error;
    uint32_t mark = 0;
    assert(!ensure_connection_mark("/usr/bin/reconcile", mark, error));
    assert(mark != 0);
    assert(g_durable_marks.count(mark));
    assert(!g_kernel_issued_marks.count(mark));
    assert(mark_test_save_calls == 1);
    assert(mark_test_activate_calls == 1);

    error.clear();
    uint32_t retried = 0;
    assert(ensure_connection_mark("/usr/bin/reconcile", retried, error));
    assert(retried == mark);
    assert(g_kernel_issued_marks.count(mark));
    assert(mark_test_save_calls == 1);
    assert(mark_test_activate_calls == 2);
    finish_mark_tests();
}

static void test_mark_activation_worker_does_not_block_caller() {
    reset_mark_test_state();
    mark_test_block_save = true;
    std::string error;
    assert(start_mark_worker(error));

    DeferredMarkAction first;
    first.conn.exe = "/usr/bin/slow-first-allow";
    const auto started = std::chrono::steady_clock::now();
    assert(prepare_mark_async(first.conn.exe, first, error) ==
           MarkPreparation::Deferred);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    assert(elapsed < 100);

    {
        std::unique_lock<std::mutex> lock(mark_test_mutex);
        assert(mark_test_cv.wait_for(lock, std::chrono::seconds(3), [] {
            return mark_test_save_started;
        }));
    }
    DeferredMarkAction coalesced;
    coalesced.conn.exe = "/usr/bin/slow-first-allow";
    assert(prepare_mark_async(coalesced.conn.exe, coalesced, error) ==
           MarkPreparation::Deferred);
    assert(g_mark_waiter_count == 2);
    assert(g_mark_inflight.size() == 1);

    {
        std::lock_guard<std::mutex> lock(mark_test_mutex);
        mark_test_release_save = true;
    }
    mark_test_cv.notify_all();
    collect_mark_test_result();
    assert(mark_test_completions == std::vector<bool>({true, true}));
    assert(mark_test_save_calls == 1);
    assert(mark_test_activate_calls == 1);
    assert(g_mark_waiter_count == 0);
    finish_mark_tests();
}

static void test_async_mark_activation_retries_failed_kernel_state() {
    reset_mark_test_state();
    mark_test_fail_activations = 1;
    std::string error;
    assert(start_mark_worker(error));

    DeferredMarkAction first;
    first.conn.exe = "/usr/bin/async-reconcile";
    assert(prepare_mark_async(first.conn.exe, first, error) ==
           MarkPreparation::Deferred);
    collect_mark_test_result();
    assert(mark_test_completions == std::vector<bool>({false}));
    const uint32_t mark = g_path_marks["/usr/bin/async-reconcile"];
    assert(g_durable_marks.count(mark));
    assert(!g_kernel_issued_marks.count(mark));

    DeferredMarkAction retry;
    retry.conn.exe = "/usr/bin/async-reconcile";
    assert(prepare_mark_async(retry.conn.exe, retry, error) ==
           MarkPreparation::Deferred);
    collect_mark_test_result();
    assert(mark_test_completions == std::vector<bool>({false, true}));
    assert(g_kernel_issued_marks.count(mark));
    assert(mark_test_save_calls == 1);
    assert(mark_test_activate_calls == 2);
    finish_mark_tests();
}

static void test_nfqueue_verdict_is_stamped_in_later_base_chain() {
    const std::string policy = nft_filter_policy();
    const std::string queue_rule =
        "out meta l4proto { tcp, udp } ct state { new, related } counter queue num ";
    const std::string stamp_chain =
        "stamp { type filter hook output priority 10; policy accept; }";
    const std::string stamp_rule =
        "stamp meta mark @issued_marks "
        "counter ct mark set meta mark accept";
    const std::string preserve_existing =
        "out ct state established accept";
    const std::string preserve_related_errors =
        "out ct state related meta l4proto { icmp, ipv6-icmp } accept";
    const std::string migration_jump = "out jump revalidate";
    const std::string migration_reject = "out ct mark 0x52000002 drop";
    const std::string migration_stamp =
        "stamp meta mark 0x52000002 counter ct mark set meta mark drop";
    const std::string reject_unmarked_new =
        "stamp meta l4proto { tcp, udp } ct state { new, related } drop";
    const std::string preserve_loopback = "stamp oifname lo accept";

    assert(policy.find(queue_rule) != std::string::npos);
    assert(policy.find(stamp_chain) != std::string::npos);
    assert(policy.find(stamp_rule) != std::string::npos);
    assert(policy.find(preserve_existing) != std::string::npos);
    assert(policy.find(preserve_related_errors) != std::string::npos);
    assert(policy.find("ct state established,related accept") == std::string::npos);
    assert(policy.find(migration_jump) != std::string::npos);
    assert(policy.find(migration_reject) != std::string::npos);
    assert(policy.find(migration_stamp) != std::string::npos);
    assert(policy.find("out ct mark 0x52000001 drop") != std::string::npos);
    const std::string migration = nft_revalidation_policy();
    assert(migration.find("ct state established ct direction original ct mark 0 "
                          "limit rate 64/second") != std::string::npos);
    assert(migration.find("burst 64 packets") != std::string::npos);
    assert(migration.find("ct mark set 0x52000001 meta mark set 0x52000001") !=
           std::string::npos);
    assert(nft_install_revalidation_policy(false).empty());
    assert(nft_install_revalidation_policy(true) == migration);
    assert(policy.find(preserve_loopback) != std::string::npos);
    assert(policy.find(reject_unmarked_new) != std::string::npos);
    const size_t issued_accept =
        policy.find("out ct mark @issued_marks accept");
    const size_t stale_generation_drop =
        policy.find("out ct mark & 0xff000000 == 0x53000000 drop");
    const size_t established_accept = policy.find(preserve_existing);
    assert(issued_accept != std::string::npos);
    assert(stale_generation_drop != std::string::npos);
    assert(issued_accept < stale_generation_drop);
    assert(stale_generation_drop < established_accept);
    assert(policy.find("meta l4proto != tcp") == std::string::npos);
    assert(policy.find("out ip protocol igmp ip ttl 1 accept") != std::string::npos);
    assert(policy.find("ip6 hoplimit 255 icmpv6 type") != std::string::npos);
    assert(policy.find("hook forward") == std::string::npos);
    // An NF_ACCEPT verdict exits the queueing base chain. Keeping this copy in
    // `stamp`, a later base chain, is what makes subsequent packets recognizable.
    assert(policy.find("out meta mark @issued_marks "
                       "counter ct mark set meta mark") == std::string::npos);
}

static void test_restart_preserves_policy_but_stop_removes_it() {
    g_stop = 0;
    g_shutdown_requested = 0;
    g_restart_requested = 0;
    on_restart_signal(SIGUSR1);
    assert(g_stop == 1);
    assert(g_shutdown_requested == 1);
    assert(g_restart_requested == 1);
    assert(should_preserve_policy(false));

    g_stop = 0;
    g_shutdown_requested = 0;
    g_restart_requested = 0;
    on_stop_signal(SIGTERM);
    assert(g_stop == 1);
    assert(g_shutdown_requested == 1);
    assert(g_restart_requested == 0);
    assert(!should_preserve_policy(false));
    assert(should_preserve_policy(true));
    assert(!should_preserve_policy_after_startup_failure(false));
    assert(should_preserve_policy_after_startup_failure(true));

    g_stop = 0;
    g_shutdown_requested = 0;
    g_restart_requested = 0;
}

static void test_rule_rollback_failure_stops_fail_closed() {
    const std::string executable = "/usr/bin/example";
    const uint32_t mark = SENTINEL_MARK_PREFIX | 7u;
    g_path_marks.clear();
    g_mark_paths.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
    g_path_marks[executable] = mark;
    g_mark_paths[mark] = executable;
    g_durable_marks.insert(mark);
    g_kernel_issued_marks.insert(mark);
    g_policy_installed = true;

    Rule deny;
    deny.id = "11111111111111111111111111111111";
    deny.allow = false;
    deny.exe = executable;
    g_rules = {deny};

    Rule allow;
    allow.allow = true;
    allow.sha = std::string(64, 'a');
    allow.exe = executable;

    g_test_save_rules = test_save_rules;
    g_test_reconcile_blocked_mark = test_reconcile_rule_mark;
    rule_save_results = {true, true};
    rule_reconcile_results = {false, true};
    g_stop = 0;
    g_policy_consistency_failed = false;
    std::string error;
    assert(!store_rule(allow, error));
    assert(!g_policy_consistency_failed);
    assert(g_stop == 0);
    assert(g_rules.size() == 1 && !g_rules.front().allow);

    allow.id.clear();
    rule_save_results = {true, false};
    rule_reconcile_results = {false, true};
    assert(!store_rule(allow, error));
    assert(g_policy_consistency_failed);
    assert(g_stop == 1);
    assert(should_preserve_policy(false));
    assert(error.find("rollback failed") != std::string::npos);

    g_test_save_rules = nullptr;
    g_test_reconcile_blocked_mark = nullptr;
    g_policy_consistency_failed = false;
    g_stop = 0;
    g_policy_installed = false;
    g_rules.clear();
    g_path_marks.clear();
    g_mark_paths.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
}

static void test_post_rename_sync_failure_enters_lockdown_recovery() {
    char directory[] = "/tmp/sentinel-rule-sync-test-XXXXXX";
    assert(mkdtemp(directory));
    g_rules_path = std::string(directory) + "/rules.conf";

    Rule deny;
    deny.id = "22222222222222222222222222222222";
    deny.allow = false;
    deny.exe = "/usr/bin/example";
    g_rules = {deny};
    g_test_sync_rule_directory = fail_rule_directory_sync;
    g_stop = 0;
    g_policy_consistency_failed = false;

    std::string error;
    assert(!save_rules(error));
    assert(error == "injected rule-directory sync failure");
    assert(g_policy_consistency_failed);
    assert(g_stop == 1);

    const int fd = open(g_rules_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    assert(fd >= 0); // rename happened before the injected directory-sync failure
    close(fd);

    g_test_sync_rule_directory = nullptr;
    g_policy_consistency_failed = false;
    g_stop = 0;
    g_rules.clear();
    assert(unlink(g_rules_path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    g_rules_path = SENTINEL_RULES;
}

static void test_readiness_notification() {
    unsetenv("NOTIFY_SOCKET");
    g_runtime_diagnostics.reset("readiness-test");
    set_runtime_phase("policy-installed", "test phase");
    assert(g_runtime_diagnostics.phase() == "policy-installed");
    assert(notify_systemd("READY=1\nSTATUS=test-ready"));
    const std::string oversized(sizeof(sockaddr_un{}.sun_path) + 1, 'x');
    assert(setenv("NOTIFY_SOCKET", oversized.c_str(), 1) == 0);
    assert(!notify_systemd("READY=1"));
    unsetenv("NOTIFY_SOCKET");
}

static void write_rule_fixture(const std::string &path, const std::string &text,
                               mode_t mode = 0644) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    assert(fchmod(fd, mode) == 0);
    size_t offset = 0;
    while (offset < text.size()) {
        const ssize_t used = write(fd, text.data() + offset, text.size() - offset);
        assert(used > 0);
        offset += static_cast<size_t>(used);
    }
    assert(close(fd) == 0);
}

static std::string read_private_fixture(const std::string &path) {
    std::string text, error;
    bool present = false;
    assert(read_policy_file(path, 64u << 20, false, text, present, error));
    assert(present);
    return text;
}

static void configure_policy_test_paths(const std::string &directory) {
    g_rules_path = directory + "/rules.conf";
    g_marks_path = directory + "/marks.conf";
    g_policy_state_path = directory + "/policy.conf";
    g_policy_generation_floor_path = directory + "/floor";
    g_runtime_policy_generation_path = directory + "/runtime-generation";
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_generation_ready.store(false);
    g_policy_commit_uncertain.store(false);
    g_nft_active_policy_generation.store(0);
    g_test_policy_failure_stage.clear();
}

static void reset_policy_test_paths() {
    g_rules_path = SENTINEL_RULES;
    g_marks_path = SENTINEL_MARKS;
    g_policy_state_path = SENTINEL_POLICY_STATE;
    g_policy_generation_floor_path = SENTINEL_POLICY_GENERATION_FLOOR;
    g_runtime_policy_generation_path = SENTINEL_RUNTIME_POLICY_GENERATION;
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_generation_ready.store(false);
    g_policy_commit_uncertain.store(false);
    g_nft_active_policy_generation.store(0);
    g_test_policy_failure_stage.clear();
    g_policy_consistency_failed = false;
    g_stop = 0;
}

static uint64_t active_generation_fixture() {
    uint64_t active = 0;
    assert(parse_runtime_generation(
        read_private_fixture(g_runtime_policy_generation_path), active));
    return active;
}

static void test_runtime_generation_waits_for_complete_live_sets() {
    char directory[] = "/tmp/sentinel-runtime-publication-test-XXXXXX";
    assert(mkdtemp(directory));
    assert(chmod(directory, 0700) == 0);
    configure_policy_test_paths(directory);
    write_rule_fixture(g_rules_path,
        "# sentinel rule store v3+identity — rollback-compatible base rules\n",
        0600);
    write_rule_fixture(g_marks_path,
        "# sentinel append-only mark registry v1\nnext 1\n", 0600);
    std::string error;
    assert(initialize_policy_generation(error));
    g_policy_installed = true;
    g_rules.clear();
    g_path_marks.clear();
    g_mark_paths.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
    g_kernel_blocked_marks.clear();
    g_next_mark_id = 1;
    g_mark_registry_generation = 1;
    g_last_persisted_mark_generation = 0;
    assert(publish_runtime_policy_generation(error));
    assert(active_generation_fixture() == 1);

    uint32_t mark = 0;
    assert(allocate_mark_in_memory("/usr/bin/runtime-publication", mark, error));
    assert(save_mark_registry(error));
    g_durable_marks.insert(mark);
    assert(g_policy_generation.load() == 2);
    assert(publish_runtime_policy_generation_if_current(error));
    assert(active_generation_fixture() == 1); // activation is still pending

    g_test_activate_issued_mark = test_activate_issued_mark;
    mark_test_activate_calls = 0;
    mark_test_fail_activations = 1;
    assert(!activate_issued_mark(mark, error));
    assert(mark_test_activate_calls == 1);
    assert(publish_runtime_policy_generation_if_current(error));
    assert(active_generation_fixture() == 1); // failed activation cannot publish

    error.clear();
    assert(activate_issued_mark(mark, error));
    g_kernel_issued_marks.insert(mark);
    assert(publish_runtime_policy_generation_if_current(error));
    assert(active_generation_fixture() == 2);
    g_test_activate_issued_mark = nullptr;

    Rule deny;
    deny.id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    deny.allow = false;
    deny.exe = "/usr/bin/runtime-publication";
    g_rules = {deny};
    assert(save_rules(error));
    assert(g_policy_generation.load() == 3);
    assert(active_generation_fixture() == 2); // blocked set not reconciled

    g_kernel_blocked_marks[mark] = true;
    assert(publish_runtime_policy_generation_if_current(error));
    assert(active_generation_fixture() == 3);

    g_policy_installed = false;
    g_rules.clear();
    g_path_marks.clear();
    g_mark_paths.clear();
    g_durable_marks.clear();
    g_kernel_issued_marks.clear();
    g_kernel_blocked_marks.clear();
    g_test_activate_issued_mark = nullptr;
    assert(unlink(g_rules_path.c_str()) == 0);
    assert(unlink(g_marks_path.c_str()) == 0);
    assert(unlink(g_policy_state_path.c_str()) == 0);
    assert(unlink(g_policy_generation_floor_path.c_str()) == 0);
    assert(unlink(g_runtime_policy_generation_path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    reset_policy_test_paths();
}

static void test_attribution_retry_diagnostics_are_first_and_final_only() {
    assert(attribution_retry_should_emit(1, false));
    for (uint32_t attempt = 2; attempt < 50; ++attempt)
        assert(!attribution_retry_should_emit(attempt, false));
    assert(attribution_retry_should_emit(50, true));
}

static void test_runtime_generation_rotates_historical_marks() {
    char directory[] = "/tmp/sentinel-runtime-generation-test-XXXXXX";
    assert(mkdtemp(directory));
    assert(chmod(directory, 0700) == 0);
    configure_policy_test_paths(directory);

    const uint32_t old_a = SENTINEL_MARK_PREFIX | 1u;
    const uint32_t old_b = SENTINEL_MARK_PREFIX | 2u;
    const std::string path_a = "/usr/bin/example-a";
    const std::string path_b = "/usr/bin/example-b";
    const std::string marks =
        "# sentinel append-only mark registry v1\nnext 3\n"
        "mark 0x53000001 " + sentinel_b64::encode(path_a) + "\n"
        "mark 0x53000002 " + sentinel_b64::encode(path_b) + "\n";
    write_rule_fixture(g_rules_path, "# rules\n", 0600);
    write_rule_fixture(g_marks_path, marks, 0600);
    std::string error;
    assert(initialize_policy_generation(error));
    assert(g_policy_generation.load() == 1);

    g_path_marks = {{path_a, old_a}, {path_b, old_b}};
    g_mark_paths = {{old_a, path_a}, {old_b, path_b}};
    g_retired_marks.clear();
    g_durable_marks = {old_a, old_b};
    g_next_mark_id = 3;
    g_mark_registry_generation = 3;
    g_last_persisted_mark_generation = 3;

    // No active-generation marker means startup cannot prove that conntrack
    // marks belong to the loaded generation. Every old value is tombstoned.
    assert(reconcile_runtime_policy_generation(error));
    const uint32_t new_a = g_path_marks.at(path_a);
    const uint32_t new_b = g_path_marks.at(path_b);
    assert(new_a != old_a && new_a != old_b);
    assert(new_b != old_a && new_b != old_b && new_b != new_a);
    assert(g_retired_marks.count(old_a) && g_retired_marks.count(old_b));
    assert(g_policy_generation.load() == 2);
    assert(publish_runtime_policy_generation(error));

    const std::string persisted = read_private_fixture(g_marks_path);
    assert(persisted.find("retired 0x53000001") != std::string::npos);
    assert(persisted.find("retired 0x53000002") != std::string::npos);
    uint64_t active = 0;
    assert(parse_runtime_generation(
        read_private_fixture(g_runtime_policy_generation_path), active));
    assert(active == g_policy_generation.load());

    // A normal restart of the same complete generation is stable.
    const uint64_t stable_generation = g_policy_generation.load();
    assert(reconcile_runtime_policy_generation(error));
    assert(g_policy_generation.load() == stable_generation);
    assert(g_path_marks.at(path_a) == new_a);
    assert(g_path_marks.at(path_b) == new_b);

    g_rules.clear();
    g_path_marks.clear();
    g_mark_paths.clear();
    g_retired_marks.clear();
    g_durable_marks.clear();
    assert(unlink(g_rules_path.c_str()) == 0);
    assert(unlink(g_marks_path.c_str()) == 0);
    assert(unlink(g_policy_state_path.c_str()) == 0);
    assert(unlink(g_policy_generation_floor_path.c_str()) == 0);
    assert(unlink(g_runtime_policy_generation_path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    reset_policy_test_paths();
}

static void test_policy_generation_migration_restart_and_rollback() {
    char directory[] = "/tmp/sentinel-policy-generation-test-XXXXXX";
    assert(mkdtemp(directory));
    assert(chmod(directory, 0700) == 0);
    configure_policy_test_paths(directory);
    const std::string mark_store =
        "# sentinel append-only mark registry v1\nnext 1\n";
    const std::string rule_v1 =
        "# sentinel rule store v3+identity — rollback-compatible base rules\n";
    write_rule_fixture(g_rules_path, rule_v1, 0600);
    write_rule_fixture(g_marks_path, mark_store, 0600);

    std::string error;
    assert(initialize_policy_generation(error));
    assert(g_policy_generation.load() == 1 && g_policy_generation_floor == 1);
    const std::string manifest_v1 = read_private_fixture(g_policy_state_path);
    sentinel_policy_generation::Manifest manifest;
    assert(sentinel_policy_generation::parse(manifest_v1, manifest));
    assert(manifest.generation == 1);
    assert(sentinel_policy_generation::matches(manifest, rule_v1, mark_store));

    Rule rule;
    rule.id = "0123456789abcdef0123456789abcdef";
    rule.allow = true;
    rule.sha = std::string(64, 'a');
    rule.identity.digest = rule.sha;
    rule.exe = "/usr/bin/example";
    g_rules = {rule};
    assert(save_rules(error));
    assert(g_policy_generation.load() == 2 && g_policy_generation_floor == 2);
    const std::string rules_v2 = read_private_fixture(g_rules_path);
    const std::string manifest_v2 = read_private_fixture(g_policy_state_path);

    // An ordinary restart keeps the complete generation; it does not advance.
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_generation_ready.store(false);
    assert(initialize_policy_generation(error));
    assert(g_policy_generation.load() == 2 && g_policy_generation_floor == 2);

    rule.dst_port = 443;
    rule.proto = "tcp";
    g_rules = {rule};
    assert(save_rules(error));
    assert(g_policy_generation.load() == 3 && g_policy_generation_floor == 3);

    // Restore generation-2 contents and manifest while leaving the floor at 3.
    // Startup republishes those contents as generation 4, never as generation 2.
    write_rule_fixture(g_rules_path, rules_v2, 0600);
    write_rule_fixture(g_policy_state_path, manifest_v2, 0600);
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_generation_ready.store(false);
    assert(initialize_policy_generation(error));
    assert(g_policy_generation.load() == 4 && g_policy_generation_floor == 4);

    // A mixed snapshot is rejected rather than being assigned a generation.
    write_rule_fixture(g_rules_path, rules_v2 + "# tampered\n", 0600);
    g_policy_generation.store(0);
    g_policy_generation_floor = 0;
    g_policy_generation_ready.store(false);
    assert(!initialize_policy_generation(error));
    assert(error.find("does not match") != std::string::npos);

    g_rules.clear();
    assert(unlink(g_rules_path.c_str()) == 0);
    assert(unlink(g_marks_path.c_str()) == 0);
    assert(unlink(g_policy_state_path.c_str()) == 0);
    assert(unlink(g_policy_generation_floor_path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    reset_policy_test_paths();
}

static void test_policy_generation_failure_boundaries() {
    static const char *stages[] = {
        "migration", "manifest-allocation", "manifest-serialization",
        "manifest-fsync", "manifest-rename", "manifest-directory-sync",
        "floor-allocation", "floor-serialization", "floor-fsync",
        "floor-rename", "floor-directory-sync",
    };
    for (const char *stage : stages) {
        char directory[] = "/tmp/sentinel-policy-failure-test-XXXXXX";
        assert(mkdtemp(directory));
        assert(chmod(directory, 0700) == 0);
        configure_policy_test_paths(directory);
        write_rule_fixture(g_rules_path, "# rules\n", 0600);
        write_rule_fixture(g_marks_path, "# marks\n", 0600);
        g_test_policy_failure_stage = stage;
        std::string error;
        assert(!initialize_policy_generation(error));
        assert(!error.empty());
        if (std::string(stage) == "migration")
            assert(!g_policy_commit_uncertain.load());

        // Failures after a rename remain recoverable only if a complete
        // manifest was published. All others retry as a clean migration.
        g_test_policy_failure_stage.clear();
        assert(initialize_policy_generation(error));
        assert(g_policy_generation.load() >= 1);

        assert(unlink(g_rules_path.c_str()) == 0);
        assert(unlink(g_marks_path.c_str()) == 0);
        assert(unlink(g_policy_state_path.c_str()) == 0);
        assert(unlink(g_policy_generation_floor_path.c_str()) == 0);
        assert(rmdir(directory) == 0);
        reset_policy_test_paths();
    }
}

static void test_private_rule_store_migration_and_bounds() {
    char directory[] = "/tmp/sentinel-rules-test-XXXXXX";
    assert(mkdtemp(directory));
    const std::string path = std::string(directory) + "/rules.conf";
    const std::string legacy =
        "# v2 fixture\n"
        "allow aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
        "tcp * 443 /usr/bin/example\n"
        "deny - * * 0 /usr/bin/blocked\n";
    write_rule_fixture(path, legacy);
    g_rules_path = path;
    std::string error;
    assert(load_rules(error));
    assert(g_rules.size() == 2);
    assert(valid_rule_id(g_rules[0].id) && valid_rule_id(g_rules[1].id));
    assert(g_rules[0].id != g_rules[1].id);
    const std::string first_id = g_rules[0].id;
    struct stat st{};
    assert(stat(path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
    std::string migrated;
    {
        const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        assert(fd >= 0);
        char buffer[8192];
        const ssize_t used = read(fd, buffer, sizeof(buffer));
        assert(used > 0);
        migrated.assign(buffer, static_cast<size_t>(used));
        close(fd);
    }
    assert(migrated.find("rule " + first_id + " allow ") != std::string::npos);
    assert(load_rules(error));
    assert(g_rules.size() == 2 && g_rules[0].id == first_id);

    const std::string duplicate =
        "rule 0123456789abcdef0123456789abcdef allow - tcp * 443 /bin/true\n"
        "rule 0123456789abcdef0123456789abcdef deny - * * 0 /bin/false\n";
    write_rule_fixture(path, duplicate, 0600);
    assert(!load_rules(error));
    assert(g_rules.empty());

    write_rule_fixture(path, legacy);
    assert(chmod(directory, 0500) == 0);
    assert(!load_rules(error)); // migration cannot commit, so startup must fail
    assert(chmod(directory, 0700) == 0);
    struct stat rollback{};
    assert(stat(path.c_str(), &rollback) == 0 && (rollback.st_mode & 0777) == 0644);

    const int oversized = open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert(oversized >= 0);
    assert(ftruncate(oversized, static_cast<off_t>(MAX_RULE_STORE_BYTES + 1)) == 0);
    close(oversized);
    assert(!load_rules(error));

    assert(unlink(path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    g_rules_path = SENTINEL_RULES;
    g_rules.clear();
}

static void test_fsverity_rule_store_round_trip_is_rollback_fail_closed() {
    char directory[] = "/tmp/sentinel-verity-rules-test-XXXXXX";
    assert(mkdtemp(directory));
    const std::string path = std::string(directory) + "/rules.conf";
    g_rules_path = path;

    Rule strict;
    strict.id = "abcdefabcdefabcdefabcdefabcdefab";
    strict.allow = true;
    strict.exe = "/usr/bin/verity-app";
    strict.sha = std::string(64, 'b');
    strict.identity.type = sentinel_rule_identity::Type::FsVeritySha256;
    strict.identity.digest = strict.sha;
    strict.identity.device = 12;
    strict.identity.inode = 34;
    g_rules = {strict};
    std::string error;
    assert(save_rules(error));

    std::string stored;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    char bytes[4096];
    const ssize_t used = read(fd, bytes, sizeof(bytes));
    assert(used > 0);
    stored.assign(bytes, static_cast<size_t>(used));
    close(fd);
    assert(stored.find("rule " + strict.id + " allow " + strict.sha) !=
           std::string::npos);
    assert(stored.find("# identity " + strict.id +
                       " fs-verity-sha256 " + strict.sha + " 12 34") !=
           std::string::npos);

    g_rules.clear();
    assert(load_rules(error));
    assert(g_rules.size() == 1);
    const auto restored = effective_rule_identity(g_rules.front());
    assert(restored.type == sentinel_rule_identity::Type::FsVeritySha256);
    assert(restored.digest == strict.sha && restored.device == 12 &&
           restored.inode == 34);

    // Sentinel 1.9.4, or a metadata-stripping rollback/import, sees only this
    // base line. Its SHA identity is the fs-verity digest, not the file-content
    // SHA, so it cannot silently authorize the executable.
    const std::string rollback_base =
        "rule " + strict.id + " allow " + strict.sha +
        " * * 0 /usr/bin/verity-app\n";
    write_rule_fixture(path, rollback_base, 0600);
    assert(load_rules(error));
    const auto rollback_identity = effective_rule_identity(g_rules.front());
    assert(rollback_identity.type == sentinel_rule_identity::Type::Sha256);
    assert(!sentinel_rule_identity::matches(
        rollback_identity, std::string(64, 'a'), nullptr, 0, 0));

    const std::string malformed = rollback_base + "# identity " + strict.id +
        " fs-verity-sha256 " + std::string(64, 'c') + " 12 34\n";
    write_rule_fixture(path, malformed, 0600);
    assert(!load_rules(error));
    assert(g_rules.empty());

    assert(unlink(path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    g_rules_path = SENTINEL_RULES;
    g_rules.clear();
}

static void test_unsafe_starter_allows_are_retired_once() {
    char directory[] = "/tmp/sentinel-starter-policy-test-XXXXXX";
    assert(mkdtemp(directory));
    g_rules_path = std::string(directory) + "/rules.conf";
    g_starter_policy_marker = std::string(directory) + "/.starter-policy-1.8.2";

    Rule apt;
    apt.id = "11111111111111111111111111111111";
    apt.allow = true;
    apt.sha = std::string(64, 'a');
    apt.exe = "/usr/bin/apt-get";
    apt.proto = "tcp";
    apt.dst_ip = "*";
    apt.dst_port = 443;
    Rule browser = apt;
    browser.id = "22222222222222222222222222222222";
    browser.exe = "/usr/bin/browser";
    g_rules = {apt, browser};

    std::string error;
    assert(migrate_unsafe_starter_allows(error));
    assert(g_rules.size() == 1 && g_rules[0].exe == browser.exe);
    assert(valid_policy_marker(g_starter_policy_marker));

    // Once the security migration is recorded, an administrator may knowingly
    // create a new delegatable rule for the tool without every restart deleting it.
    apt.id = "33333333333333333333333333333333";
    g_rules.push_back(apt);
    assert(migrate_unsafe_starter_allows(error));
    assert(g_rules.size() == 2);

    assert(unlink(g_rules_path.c_str()) == 0);
    assert(unlink(g_starter_policy_marker.c_str()) == 0);
    assert(rmdir(directory) == 0);
    g_rules_path = SENTINEL_RULES;
    g_starter_policy_marker = SENTINEL_STARTER_POLICY_V182;
    g_rules.clear();
}

static void test_legacy_deny_gains_stable_image_hash() {
    char directory[] = "/tmp/sentinel-deny-hash-test-XXXXXX";
    assert(mkdtemp(directory));
    g_rules_path = std::string(directory) + "/rules.conf";

    Rule denied;
    denied.id = "44444444444444444444444444444444";
    denied.exe = "/proc/self/exe";
    g_rules = {denied};

    std::string error;
    assert(pin_legacy_rule_hashes(error));
    assert(g_rules.size() == 1);
    assert(valid_sha256(g_rules[0].sha));
    assert(g_rules[0].exe != "/proc/self/exe");

    assert(unlink(g_rules_path.c_str()) == 0);
    assert(rmdir(directory) == 0);
    g_rules_path = SENTINEL_RULES;
    g_rules.clear();
}

static std::vector<char> stale_verdict_message() {
    // Exact kernel reply reproduced on 7.0.0-34: a verdict for an absent
    // packet produces 52 bytes, NLMSG_ERROR(-ENOENT), not a packet event.
    std::vector<char> bytes(52, 0);
    nlmsghdr header{};
    header.nlmsg_len = bytes.size();
    header.nlmsg_type = NLMSG_ERROR;
    memcpy(bytes.data(), &header, sizeof(header));
    nlmsgerr reply{};
    reply.error = -ENOENT;
    reply.msg.nlmsg_len = 32;
    reply.msg.nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    reply.msg.nlmsg_flags = NLM_F_REQUEST;
    memcpy(bytes.data() + 16, &reply, sizeof(reply));
    nfgenmsg generic{};
    generic.res_id = htons(SENTINEL_QUEUE_NUM);
    memcpy(bytes.data() + 36, &generic, sizeof(generic));
    nlattr attribute{12, NFQA_VERDICT_HDR};
    memcpy(bytes.data() + 40, &attribute, sizeof(attribute));
    nfqnl_msg_verdict_hdr verdict{htonl(NF_DROP), htonl(1234)};
    memcpy(bytes.data() + 44, &verdict, sizeof(verdict));
    return bytes;
}

static void test_stale_verdict_does_not_stop_daemon() {
    auto bytes = stale_verdict_message();
    g_nfq_counters = {};
    errno = 0;
    assert(handle_nfq_datagram(nullptr, bytes.data(), bytes.size()) == 0);
    assert(g_nfq_counters.stale_verdicts == 1 && !g_nfq_counters.kernel_errors);
    const auto &event = g_runtime_diagnostics.events().back();
    assert(event.kind == "stale-packet-verdict" && event.packet_id == 1234);
    assert(event.detail.find("request_type=769") != std::string::npos);

    // Mixed control replies are processed completely.
    auto combined = bytes;
    combined.insert(combined.end(), bytes.begin(), bytes.end());
    assert(handle_nfq_datagram(nullptr, combined.data(), combined.size()) == 0);
    assert(g_nfq_counters.stale_verdicts == 3);

    for (int error : {EPERM, ENODEV, EINVAL, EBADMSG, ENOBUFS}) {
        auto bad = bytes;
        int code = -error;
        memcpy(bad.data() + sizeof(nlmsghdr), &code, sizeof(code));
        g_nfq_callback_failure = {};
        assert(handle_nfq_datagram(nullptr, bad.data(), bad.size()) == -1);
        assert(errno == error && g_nfq_callback_failure.kind == "netlink-kernel-error");
    }
    // Never recover wrong queues, config replies, truncated echoes, malformed
    // attributes, duplicate verdicts, or fabricated/positive error values.
    for (size_t offset : {size_t(24), size_t(38), size_t(40), size_t(42)}) {
        auto bad = bytes;
        bad[offset] ^= 0x80;
        assert(handle_nfq_datagram(nullptr, bad.data(), bad.size()) == -1);
    }
    auto malformed = bytes;
    malformed.push_back(0);
    uint64_t before = g_nfq_counters.stale_verdicts;
    assert(handle_nfq_datagram(nullptr, malformed.data(), malformed.size()) == -1);
    assert(errno == EBADMSG && g_nfq_counters.stale_verdicts == before);
    for (size_t length = 0; length < bytes.size(); ++length)
        assert(handle_nfq_datagram(nullptr, bytes.data(), length) == -1);

    auto ack = bytes;
    ack.resize(36);
    uint32_t ack_length = ack.size();
    int code = 0;
    memcpy(ack.data(), &ack_length, sizeof(ack_length));
    memcpy(ack.data() + 16, &code, sizeof(code));
    assert(handle_nfq_datagram(nullptr, ack.data(), ack.size()) == 0);
    assert(g_nfq_counters.acknowledgements == 1);
    code = 1;
    memcpy(ack.data() + 16, &code, sizeof(code));
    assert(handle_nfq_datagram(nullptr, ack.data(), ack.size()) == -1);
    assert(errno == EBADMSG);
    g_nfq_callback_failure = {};
    g_nfq_counters = {};
}

static uint32_t runtime_packet_id = 0;
static unsigned runtime_packets = 0;
static int runtime_nfq_callback(nfq_q_handle *queue, nfgenmsg *, nfq_data *data, void *) {
    auto *header = nfq_get_msg_packet_hdr(data);
    assert(header);
    runtime_packet_id = ntohl(header->packet_id);
    ++runtime_packets;
    return nfq_set_verdict(queue, runtime_packet_id, NF_DROP, 0, nullptr);
}

static int test_nfq_control_runtime(const std::string &host_namespace) {
    char name[128]{};
    ssize_t length = readlink("/proc/self/ns/net", name, sizeof(name) - 1);
    assert(length > 0 && host_namespace.rfind("net:[", 0) == 0);
    assert(std::string(name, length) != host_namespace && geteuid() == 0);
    assert(system("/usr/sbin/ip link set lo up") == 0);
    FILE *nft = popen("/usr/sbin/nft -f -", "w");
    assert(nft);
    assert(fputs("table ip sentinel_nfq_test {\n chain out {\n type filter hook output priority 0;\n"
                 "policy accept;\n ip daddr 127.0.0.1 udp dport 42424 queue num 0;\n }\n}\n", nft) >= 0);
    assert(pclose(nft) == 0);
    auto *handle = nfq_open();
    assert(handle && nfq_bind_pf(handle, AF_INET) >= 0);
    auto *queue = nfq_create_queue(handle, SENTINEL_QUEUE_NUM, runtime_nfq_callback, nullptr);
    assert(queue && nfq_set_mode(queue, NFQNL_COPY_PACKET, 65535) >= 0);
    int sender = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int receiver = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    assert(sender >= 0 && receiver >= 0);
    sockaddr_in destination{};
    destination.sin_family = AF_INET;
    destination.sin_port = htons(42424);
    destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(receiver, reinterpret_cast<sockaddr *>(&destination), sizeof(destination)) == 0);
    auto receive = [&] {
        pollfd descriptor{nfq_fd(handle), POLLIN, 0};
        assert(poll(&descriptor, 1, 2000) == 1);
        alignas(nlmsghdr) char buffer[8192]{};
        auto received = sentinel_diag::receive_datagram(descriptor.fd, buffer, sizeof(buffer));
        assert(received.length > 0 && !received.truncated && received.kernel_netlink_sender);
        errno = 0;
        return std::make_pair(received.length,
            handle_nfq_datagram(handle, buffer, received.copied));
    };
    auto send = [&] {
        assert(sendto(sender, "denied", 6, 0, reinterpret_cast<sockaddr *>(&destination),
                      sizeof(destination)) == 6);
        assert(receive().second == 0);
        char byte;
        assert(recv(receiver, &byte, 1, 0) == -1 && errno == EAGAIN);
    };
    send();
    assert(runtime_packets == 1);
    assert(nfq_set_verdict(queue, runtime_packet_id, NF_DROP, 0, nullptr) >= 0);
    auto stale = receive();
    assert(stale.first == 52 && stale.second == 0 && g_nfq_counters.stale_verdicts == 1);
    assert(nfq_set_verdict2(queue, runtime_packet_id, NF_ACCEPT, 42, 0, nullptr) >= 0);
    stale = receive();
    assert(stale.first == 60 && stale.second == 0 && g_nfq_counters.stale_verdicts == 2);
    send();
    assert(runtime_packets == 2);
    assert(nfq_set_verdict(queue, runtime_packet_id, NF_STOLEN, 0, nullptr) >= 0);
    assert(receive().second == -1 && errno == EINVAL);
    assert(g_nfq_counters.kernel_errors == 1);
    nfq_destroy_queue(queue);
    nfq_close(handle);
    close(sender);
    close(receiver);
    std::cout << "NFQUEUE runtime passed: 52/60-byte stale replies recovered; "
                 "subsequent packets still denied; invalid verdict remains fatal\n";
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && std::string(argv[1]) == "--nfq-runtime")
        return test_nfq_control_runtime(argv[2]);
    test_stale_verdict_does_not_stop_daemon();
    test_proc_connector_decoder_and_subscription_state();
    test_sha_decisions_revalidate_exact_process_identity();
    test_image_digest_binding();
    test_live_image_digest_reuse();
    test_pre_activation_proc_identity_is_narrowly_bound();
    test_slow_reader_is_dropped();
    test_evidence_diff_and_history_bound();
    test_posture_relay_cannot_reach_firewall_protocol();
    test_posture_exec_resolver_is_identity_bound_and_narrow();
    test_posture_exec_resolver_reply_is_bounded_and_matched();
    test_same_uid_untrusted_executable_is_rejected();
    test_controller_injection_environment_is_complete();
    test_controller_launch_requires_non_parent_ptrace_policy();
    test_deleted_mapping_requires_trusted_backing();
    test_unconnected_udp_proc_fallback();
    test_connected_udp_proc_fallback();
    test_reused_udp_port_stays_ambiguous();
    test_stale_bpf_candidate_policy();
    test_runtime_failure_classification_is_bounded();
    test_bound_live_attribution_can_use_allows();
    test_restart_handoff_is_socket_and_identity_bound();
    test_observed_udp_socket_reuses_strong_identity();
    test_proc_owner_selects_only_its_bpf_candidate();
    test_scoped_rule_matching_and_marks();
    test_fsverity_telemetry_cannot_change_rule_matching();
    test_provenance_telemetry_cannot_change_rule_matching();
    test_provenance_mapping_taxonomy_is_path_private();
    test_provenance_approved_plugin_is_identity_bound();
    test_fsverity_allow_identity_never_downgrades();
    test_deleted_executable_requires_matching_deny_hash();
    test_collision_checked_mark_registry();
    test_issued_mark_failure_reconciles_without_restart();
    test_mark_activation_worker_does_not_block_caller();
    test_async_mark_activation_retries_failed_kernel_state();
    test_nfqueue_verdict_is_stamped_in_later_base_chain();
    test_restart_preserves_policy_but_stop_removes_it();
    test_rule_rollback_failure_stops_fail_closed();
    test_post_rename_sync_failure_enters_lockdown_recovery();
    test_readiness_notification();
    test_private_rule_store_migration_and_bounds();
    test_attribution_retry_diagnostics_are_first_and_final_only();
    test_runtime_generation_waits_for_complete_live_sets();
    test_policy_generation_migration_restart_and_rollback();
    test_policy_generation_failure_boundaries();
    test_runtime_generation_rotates_historical_marks();
    test_fsverity_rule_store_round_trip_is_rollback_fail_closed();
    test_unsafe_starter_allows_are_retired_once();
    test_legacy_deny_gains_stable_image_hash();
    std::cout << "sentinel daemon state tests passed\n";
    return 0;
}
