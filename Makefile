# Sentinel — unified real-time machine guardian (GTK4 / C++).
#
# Builds three binaries:
#   sentinel         the unprivileged GTK4 GUI (Vitals + Firewall + Posture)
#   sentinel-daemon  the narrow root firewall broker
#   sentinel-monitor the isolated posture scanner and live watchers

CXX      = g++
HARDEN_CXXFLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE
HARDEN_LDFLAGS  = -pie -Wl,-z,relro,-z,now,-z,noexecstack
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 $(HARDEN_CXXFLAGS)
LDFLAGS  = $(HARDEN_LDFLAGS)
BUILD_DIR ?= .build
TEST_DIR  = $(BUILD_DIR)/tests
TEST_CXXFLAGS ?= -std=c++17 -Wall -Wextra -Werror -O2
TEST_LDFLAGS  ?=
TEST_ENV      ?=

ASAN_FLAGS  = -O1 -g -fno-omit-frame-pointer -fsanitize=address
UBSAN_FLAGS = -O1 -g -fno-omit-frame-pointer -fsanitize=undefined

GTK_CF   = $(shell pkg-config --cflags gtk4)
GTK_LIB  = $(shell pkg-config --libs gtk4)
GLIB_CF  = $(shell pkg-config --cflags glib-2.0 gio-2.0)
GLIB_LIB = $(shell pkg-config --libs glib-2.0 gio-2.0)
NFQ_CF   = $(shell pkg-config --cflags libnetfilter_queue libmnl)
NFQ_LIB  = $(shell pkg-config --libs libnetfilter_queue libmnl) -lnetfilter_queue -lnfnetlink
CRYPTO_CF  = $(shell pkg-config --cflags openssl)
CRYPTO_LIB = $(shell pkg-config --libs openssl)

GUI      = sentinel
DAEMON   = sentinel-daemon
MONITOR  = sentinel-monitor

# GUI: shell + three pages + the (shared) scan/report engines + tray.
GUI_SRC  = src/main.cpp src/ui.cpp src/vitals.cpp src/firewall.cpp src/posture.cpp \
           src/scan.cpp src/report.cpp src/tray.cpp
# Production service sources. The monitor's entry point shares tested runtime
# helpers, while linker section collection leaves firewall code out of its ELF.
DMN_SRC  = src/daemon.cpp src/bpf_attribution.cpp src/provenance_bpf.cpp \
           src/provenance_epoch.cpp src/kernel_policy_maps.cpp \
           src/audit.cpp src/runtime_diagnostics.cpp
MON_SRC  = src/monitor.cpp src/scan.cpp

PREFIX   = /usr/local
BINDIR   = $(PREFIX)/bin
SBINDIR  = $(PREFIX)/sbin
LIBEXECDIR = $(PREFIX)/libexec
APPDIR   = /usr/share/applications
ICONDIR  = /usr/share/icons/hicolor/256x256/apps
SVGDIR   = /usr/share/icons/hicolor/scalable/apps
UNITDIR  = /etc/systemd/system
CONFDIR  = /etc/sentinel
SENTINEL_UID ?= $(shell if [ -n "$$SUDO_UID" ] && [ "$$SUDO_UID" != 0 ]; then echo "$$SUDO_UID"; else id -u; fi)
START_SERVICE ?= 1

# Tools used to rasterize the SVG icon for the 256px PNG (first found wins).
RSVG     = $(shell command -v rsvg-convert 2>/dev/null)
INKSCAPE = $(shell command -v inkscape 2>/dev/null)
CONVERT  = $(shell command -v convert 2>/dev/null)

all: $(GUI) $(DAEMON) $(MONITOR)

release: clean all verify-hardening

verify-hardening: all
	tests/verify-elf-hardening $(GUI) $(DAEMON) $(MONITOR)

verify-units:
	tests/verify-systemd-units

verify-nft:
	/usr/sbin/nft -c -f tests/sentinel-preflight.nft

# Compile the stylesheet and vector icons into the controller. No runtime files
# are loaded from the source tree or from the current working directory.
UI_RES = $(BUILD_DIR)/ui-resources.o
$(UI_RES): ui/resources.xml ui/style.css icons/sentinel.svg $(wildcard ui/icons/*.svg)
	mkdir -p $(BUILD_DIR)
	glib-compile-resources --sourcedir=. --generate-source --target=$(BUILD_DIR)/ui-resources.c $<
	$(CC) $(HARDEN_CXXFLAGS) $(GLIB_CF) -c -o $@ $(BUILD_DIR)/ui-resources.c

# The GUI links GTK + glib; scan.cpp/report.cpp use glib (GPtrArray, GString).
$(GUI): $(UI_RES) $(GUI_SRC) src/sentinel.h src/sentinel_proto.h src/scan.hpp src/tray.h \
        src/mountinfo.hpp src/firewall_core.h src/fs_verity.h src/rule_identity.hpp src/policy_generation.hpp src/ui_theme.h src/posture_snapshot.hpp src/rule_snapshot.hpp
	$(CXX) $(CXXFLAGS) $(GTK_CF) -o $@ $(GUI_SRC) $(UI_RES) $(GTK_LIB) -lpthread $(LDFLAGS)

# The daemon needs nftables/NFQUEUE; the monitor needs glib for scan.cpp.
$(DAEMON): $(DMN_SRC) src/sentinel_proto.h src/scan.hpp src/sha256.h \
           src/executable_identity.h src/fs_verity.h src/rule_identity.hpp src/policy_generation.hpp src/kernel_policy_maps.hpp src/firewall_core.h src/bpf_attribution.h src/provenance_bpf.hpp src/provenance_epoch.hpp \
           src/audit.hpp src/runtime_diagnostics.hpp src/nfq_netlink.hpp src/proc_connector.hpp
	$(CXX) $(CXXFLAGS) -DSENTINEL_FIREWALL_BUILD $(NFQ_CF) $(GLIB_CF) $(CRYPTO_CF) \
	    -o $@ $(DMN_SRC) $(NFQ_LIB) $(GLIB_LIB) $(CRYPTO_LIB) -lpthread $(LDFLAGS)
	chmod 0755 $@

$(MONITOR): $(MON_SRC) src/daemon.cpp src/nfq_netlink.hpp src/sentinel_proto.h src/scan.hpp \
            src/mountinfo.hpp src/proc_connector.hpp src/executable_identity.h src/fs_verity.h src/rule_identity.hpp src/policy_generation.hpp src/kernel_policy_maps.hpp src/firewall_core.h src/bpf_attribution.h src/sha256.h
	$(CXX) $(CXXFLAGS) -Wno-unused-function -Wno-unused-variable \
	    -ffunction-sections -fdata-sections $(NFQ_CF) $(GLIB_CF) $(CRYPTO_CF) \
	    -o $@ $(MON_SRC) $(GLIB_LIB) $(CRYPTO_LIB) -lpthread -Wl,--gc-sections $(LDFLAGS)
	chmod 0755 $@

clean:
	rm -f $(GUI) $(DAEMON) $(MONITOR) $(UI_RES) $(PREVIEW) $(BUILD_DIR)/ui-resources.c \
	      $(UI_TEST_BINS) $(TEST_DIR)/sentinel-test-core \
	      $(TEST_DIR)/sentinel-test-diagnostics \
	      $(TEST_DIR)/sentinel-test-kernel-policy \
	      $(TEST_DIR)/sentinel-test-provenance \
	      $(TEST_DIR)/sentinel-test-scan \
	      $(TEST_DIR)/sentinel-test-daemon \
	      $(TEST_DIR)/sentinel-test-audit \
	      $(TEST_DIR)/sentinel-test-report \
	      $(TEST_DIR)/sentinel-fuzz-smoke \
	      $(TEST_DIR)/sentinel-fuzz-core \
	      $(TEST_DIR)/sentinel-test-bpf-runtime \
	      $(TEST_DIR)/sentinel-test-kernel-policy-runtime \
	      $(TEST_DIR)/sentinel-test-fsverity-runtime \
	      $(TEST_DIR)/sentinel-bpf-connector \
	      $(TEST_DIR)/sentinel-integration-peer
	rm -f $(BUILD_DIR)/asan/tests/sentinel-test-core \
	      $(BUILD_DIR)/asan/tests/sentinel-test-diagnostics \
	      $(BUILD_DIR)/asan/tests/sentinel-test-kernel-policy \
	      $(BUILD_DIR)/asan/tests/sentinel-test-provenance \
	      $(BUILD_DIR)/asan/tests/sentinel-test-scan \
	      $(BUILD_DIR)/asan/tests/sentinel-test-daemon \
	      $(BUILD_DIR)/asan/tests/sentinel-test-audit \
	      $(BUILD_DIR)/asan/tests/sentinel-test-report \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-core \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-diagnostics \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-kernel-policy \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-provenance \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-scan \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-daemon \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-audit \
	      $(BUILD_DIR)/ubsan/tests/sentinel-test-report
	-rmdir $(BUILD_DIR)/asan/tests $(BUILD_DIR)/asan \
	        $(BUILD_DIR)/ubsan/tests $(BUILD_DIR)/ubsan 2>/dev/null || true
	-rmdir $(TEST_DIR) $(BUILD_DIR) 2>/dev/null || true

icons/sentinel.png: icons/sentinel.svg
	@if [ -n "$(RSVG)" ]; then $(RSVG) -w 256 -h 256 $< -o $@; \
	elif [ -n "$(INKSCAPE)" ]; then $(INKSCAPE) $< -w 256 -h 256 -o $@ >/dev/null 2>&1; \
	elif [ -n "$(CONVERT)" ]; then $(CONVERT) -background none -resize 256x256 $< $@; \
	else echo "  (no rsvg-convert/inkscape/convert — only the SVG icon will be installed)"; fi

install: all icons/sentinel.png
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" = 0 ]; then \
	    echo "Refusing root make from a mutable source tree." >&2; \
	    echo "Prepare and activate a verified install bundle instead." >&2; exit 1; \
	fi
	@if [ -z "$(DESTDIR)" ] && [ "$(SENTINEL_UID)" = 0 ]; then \
	    echo "Cannot infer the desktop UID from a direct root install."; \
	    echo "Run: make install SENTINEL_UID=<desktop-user-uid>"; exit 1; \
	fi
	@echo "Installing binaries..."
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(SBINDIR) $(DESTDIR)$(LIBEXECDIR)
	install -m 0755 $(GUI)    $(DESTDIR)$(BINDIR)/$(GUI)
	install -m 0755 $(DAEMON) $(DESTDIR)$(SBINDIR)/$(DAEMON)
	install -m 0755 $(MONITOR) $(DESTDIR)$(LIBEXECDIR)/$(MONITOR)
	install -m 0755 scripts/install-staged \
	    $(DESTDIR)$(LIBEXECDIR)/sentinel-install-staged
	install -m 0755 scripts/install-bundle \
	    $(DESTDIR)$(SBINDIR)/sentinel-install-bundle
	install -m 0755 scripts/export-provenance-replay \
	    $(DESTDIR)$(LIBEXECDIR)/sentinel-export-provenance-replay
	@if [ -z "$(DESTDIR)" ] && pgrep -x $(GUI) >/dev/null 2>&1; then \
	    echo "NOTICE: Sentinel is currently open. Close and relaunch it so the"; \
	    echo "        daemon can authenticate the newly installed executable inode."; \
	fi

	@echo "Installing desktop entry and icons..."
	install -d $(DESTDIR)$(APPDIR) $(DESTDIR)$(SVGDIR)
	install -m 0644 sentinel.desktop $(DESTDIR)$(APPDIR)/sentinel.desktop
	install -m 0644 icons/sentinel.svg $(DESTDIR)$(SVGDIR)/sentinel.svg
	@if [ -f icons/sentinel.png ]; then \
	    install -d $(DESTDIR)$(ICONDIR); \
	    install -m 0644 icons/sentinel.png $(DESTDIR)$(ICONDIR)/sentinel.png; \
	fi

	@echo "Installing systemd unit..."
	install -d $(DESTDIR)$(UNITDIR)
	install -m 0644 systemd/sentinel-daemon.service $(DESTDIR)$(UNITDIR)/sentinel-daemon.service
	install -m 0644 systemd/sentinel-monitor.service $(DESTDIR)$(UNITDIR)/sentinel-monitor.service
	install -d $(DESTDIR)/usr/share/sentinel
	install -m 0644 tests/sentinel-preflight.nft \
	    $(DESTDIR)/usr/share/sentinel/sentinel-preflight.nft

	@echo "Installing starter firewall rule store (only if none exists)..."
	install -d $(DESTDIR)$(CONFDIR)
	@if [ ! -f $(DESTDIR)$(CONFDIR)/sentinel.conf ]; then \
	    sed -e 's|@SENTINEL_UID@|$(if $(filter 0,$(SENTINEL_UID)),1000,$(SENTINEL_UID))|' \
	        -e 's|@SENTINEL_CONTROLLER_EXE@|$(BINDIR)/$(GUI)|' \
	        sentinel.default.conf > $(DESTDIR)$(CONFDIR)/sentinel.conf; \
	    chmod 0644 $(DESTDIR)$(CONFDIR)/sentinel.conf; \
	    echo "  -> pinned GUI control access to UID $(if $(filter 0,$(SENTINEL_UID)),1000,$(SENTINEL_UID))"; \
	else \
	    echo "  -> $(CONFDIR)/sentinel.conf already present, keeping it"; \
	fi
	@if [ ! -f $(DESTDIR)$(CONFDIR)/rules.conf ]; then \
	    install -m 0600 rules.default.conf $(DESTDIR)$(CONFDIR)/rules.conf; \
	    echo "  -> wrote $(CONFDIR)/rules.conf"; \
	else \
	    echo "  -> $(CONFDIR)/rules.conf already present, keeping your rules"; \
	fi

	@if [ -z "$(DESTDIR)" ]; then \
	    gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true; \
	    update-desktop-database $(APPDIR) 2>/dev/null || true; \
	fi

	@# Enable + start the daemon unless explicitly suppressed for a safe upgrade.
	@if [ -z "$(DESTDIR)" ] && [ "$(START_SERVICE)" = "1" ] && command -v systemctl >/dev/null 2>&1; then \
	    echo "Enabling and starting sentinel-daemon service..."; \
	    systemctl daemon-reload; \
	    systemctl reset-failed sentinel-daemon sentinel-monitor 2>/dev/null || true; \
	    systemctl enable sentinel-daemon; \
	    if ! systemctl restart sentinel-daemon; then \
	        echo "ERROR: sentinel-daemon failed to restart; installation is not active." >&2; \
	        exit 1; \
	    fi; \
	    if ! systemctl is-active --quiet sentinel-daemon; then \
	        echo "ERROR: sentinel-daemon did not remain active." >&2; \
	        exit 1; \
	    fi; \
	    echo; \
	    echo "Daemon is running. Launch 'Sentinel' from your menu (or run 'sentinel')."; \
	elif [ -z "$(DESTDIR)" ] && [ "$(START_SERVICE)" != "1" ]; then \
	    echo; \
	    echo "Installed without starting sentinel-daemon (START_SERVICE=$(START_SERVICE))."; \
	    echo "Run: systemctl daemon-reload && systemctl start sentinel-daemon"; \
	else \
	    echo; \
	    echo "Installed. Start the daemon with:  systemctl enable --now sentinel-daemon"; \
	fi

uninstall:
	-systemctl disable --now sentinel-monitor 2>/dev/null || true
	-systemctl disable --now sentinel-daemon 2>/dev/null || true
	-rm -f /sys/fs/bpf/sentinel/sentinel_conn \
	       /sys/fs/bpf/sentinel/sentinel_cand \
	       /sys/fs/bpf/sentinel/sentinel_exact \
	       /sys/fs/bpf/sentinel/sentinel_port \
	       /sys/fs/bpf/sentinel/sentinel_cookie
	-rm -f /sys/fs/bpf/sentinel/policy/active
	-find /sys/fs/bpf/sentinel/policy -maxdepth 1 -type f \
	       -name 'generation-*' -delete 2>/dev/null || true
	-rmdir /sys/fs/bpf/sentinel/policy 2>/dev/null || true
	-rmdir /sys/fs/bpf/sentinel 2>/dev/null || true
	rm -f $(DESTDIR)$(BINDIR)/$(GUI)
	rm -f $(DESTDIR)$(SBINDIR)/$(DAEMON)
	rm -f $(DESTDIR)$(SBINDIR)/sentinel-install-bundle
	rm -f $(DESTDIR)$(LIBEXECDIR)/$(MONITOR)
	rm -f $(DESTDIR)$(LIBEXECDIR)/sentinel-install-staged
	rm -f $(DESTDIR)$(LIBEXECDIR)/sentinel-export-provenance-replay
	rm -f $(DESTDIR)$(APPDIR)/sentinel.desktop
	rm -f $(DESTDIR)$(ICONDIR)/sentinel.png
	rm -f $(DESTDIR)$(SVGDIR)/sentinel.svg
	rm -f $(DESTDIR)$(UNITDIR)/sentinel-daemon.service
	rm -f $(DESTDIR)$(UNITDIR)/sentinel-monitor.service
	rm -f $(DESTDIR)/usr/share/sentinel/sentinel-preflight.nft
	-rmdir $(DESTDIR)/usr/share/sentinel 2>/dev/null || true
	-gtk-update-icon-cache -f -t /usr/share/icons/hicolor 2>/dev/null || true
	-update-desktop-database $(DESTDIR)$(APPDIR) 2>/dev/null || true
	@echo "Uninstalled. (Rule store /etc/sentinel left intact; remove it manually if desired.)"

TEST_BINS = $(TEST_DIR)/sentinel-test-core \
            $(TEST_DIR)/sentinel-test-diagnostics \
            $(TEST_DIR)/sentinel-test-kernel-policy \
            $(TEST_DIR)/sentinel-test-provenance \
            $(TEST_DIR)/sentinel-test-scan \
            $(TEST_DIR)/sentinel-test-daemon \
            $(TEST_DIR)/sentinel-test-audit \
            $(TEST_DIR)/sentinel-test-report

test: test-unit test-build-path-regression fuzz-smoke

test-release-artifacts:
	tests/test_release_artifacts.sh

test-install-bundle:
	tests/test_install_bundle.sh

test-provenance-replay:
	tests/test_provenance_replay.sh

fuzz-smoke: $(TEST_DIR)/sentinel-fuzz-smoke $(TEST_DIR)/sentinel-fuzz-nfq
	$(TEST_DIR)/sentinel-fuzz-smoke
	$(TEST_DIR)/sentinel-fuzz-nfq

$(TEST_DIR)/sentinel-fuzz-nfq: tests/fuzz_nfq_smoke.cpp src/nfq_netlink.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ $< $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-fuzz-smoke: tests/fuzz_smoke.cpp src/firewall_core.h src/sentinel_proto.h src/rule_snapshot.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/fuzz_smoke.cpp $(TEST_LDFLAGS)

fuzz-core: | $(TEST_DIR)
	clang++ -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined \
	    -Isrc -o $(TEST_DIR)/sentinel-fuzz-core tests/fuzz_core.cpp
	@echo "Run: $(TEST_DIR)/sentinel-fuzz-core tests/corpus/core -max_total_time=60"

test-unit: $(TEST_BINS)
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-core
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-diagnostics
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-kernel-policy
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-provenance
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-scan
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-daemon
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-audit
	$(TEST_ENV) $(TEST_DIR)/sentinel-test-report

# Keep instrumented objects separate from normal build artifacts. Running these
# targets never replaces the production binaries in the repository root.
test-asan:
	$(MAKE) BUILD_DIR=$(BUILD_DIR)/asan \
	    TEST_CXXFLAGS="-std=c++17 -Wall -Wextra -Werror $(ASAN_FLAGS)" \
	    TEST_LDFLAGS="-fsanitize=address" \
	    TEST_ENV="ASAN_OPTIONS=detect_leaks=0:halt_on_error=1" test-unit

test-ubsan:
	$(MAKE) BUILD_DIR=$(BUILD_DIR)/ubsan \
	    TEST_CXXFLAGS="-std=c++17 -Wall -Wextra -Werror $(UBSAN_FLAGS)" \
	    TEST_LDFLAGS="-fsanitize=undefined" \
	    TEST_ENV="UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1" test-unit

test-sanitize: test-asan test-ubsan

# Compile as the invoking user. Only the small runner below receives privilege.
bpf-runtime-build: $(TEST_DIR)/sentinel-test-bpf-runtime \
                   $(TEST_DIR)/sentinel-bpf-connector

bpf-runtime-test: bpf-runtime-build
	@echo "Build complete. Run the validated privileged test with:"
	@echo "  sudo -- tests/run-bpf-runtime-test $(abspath $(TEST_DIR))"

kernel-policy-runtime-build: $(TEST_DIR)/sentinel-test-kernel-policy-runtime

kernel-policy-runtime-test: kernel-policy-runtime-build
	@echo "Build complete. Run the private-bpffs immutable-map test with:"
	@echo "  sudo -- tests/run-kernel-policy-runtime $(abspath $(TEST_DIR)/sentinel-test-kernel-policy-runtime)"

fsverity-runtime-build: $(TEST_DIR)/sentinel-test-fsverity-runtime

fsverity-runtime-test: fsverity-runtime-build
	@echo "Build complete. Run the private-mount ext4 harness with:"
	@echo "  sudo -- tests/run-fsverity-runtime $(abspath $(TEST_DIR)/sentinel-test-fsverity-runtime)"

firewall-integration-build: $(DAEMON) $(TEST_DIR)/sentinel-integration-peer

firewall-integration-test: firewall-integration-build
	@echo "Build complete. Run the network/mount namespace harness with:"
	@echo "  sudo -- tests/run-firewall-integration $(abspath $(DAEMON)) $(abspath $(TEST_DIR)/sentinel-integration-peer)"

firewall-benchmark-build: firewall-integration-build

firewall-benchmark: firewall-benchmark-build
	@echo "Build complete. Run the isolated benchmark through the validated runner:"
	@echo "  sudo -- tests/run-firewall-benchmark $(abspath $(DAEMON)) $(abspath $(TEST_DIR)/sentinel-integration-peer)"

test-build-path-regression:
	tests/test_build_paths.sh

$(TEST_DIR):
	mkdir -p $@

$(TEST_DIR)/sentinel-test-core: tests/test_core.cpp src/firewall_core.h src/executable_identity.h \
                               src/sentinel_proto.h src/rule_snapshot.hpp \
                               src/sha256.h src/fs_verity.h src/rule_identity.hpp src/policy_generation.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(CRYPTO_CF) -o $@ tests/test_core.cpp \
	    $(CRYPTO_LIB) $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-diagnostics: tests/test_diagnostics.cpp \
                                      src/runtime_diagnostics.cpp \
                                      src/runtime_diagnostics.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/test_diagnostics.cpp \
	    src/runtime_diagnostics.cpp $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-kernel-policy: tests/test_kernel_policy_maps.cpp \
                                        src/kernel_policy_maps.cpp \
                                        src/kernel_policy_maps.hpp \
                                        src/policy_generation.hpp src/sha256.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/test_kernel_policy_maps.cpp \
	    src/kernel_policy_maps.cpp $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-provenance: tests/test_provenance_epoch.cpp \
                                      src/provenance_epoch.cpp \
                                      src/provenance_epoch.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/test_provenance_epoch.cpp \
	    src/provenance_epoch.cpp $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-bpf-runtime: tests/test_bpf_runtime.cpp \
                                src/bpf_attribution.cpp src/bpf_attribution.h \
                                src/provenance_bpf.cpp src/provenance_bpf.hpp \
                                src/provenance_epoch.cpp src/provenance_epoch.hpp \
                                src/firewall_core.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ -DSENTINEL_BPF_TESTING \
	    tests/test_bpf_runtime.cpp src/bpf_attribution.cpp \
	    src/provenance_bpf.cpp src/provenance_epoch.cpp $(TEST_LDFLAGS)
	chmod 0755 $@

$(TEST_DIR)/sentinel-test-kernel-policy-runtime: \
        tests/test_kernel_policy_runtime.cpp src/kernel_policy_maps.cpp \
        src/kernel_policy_maps.hpp src/policy_generation.hpp src/sha256.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/test_kernel_policy_runtime.cpp \
	    src/kernel_policy_maps.cpp $(TEST_LDFLAGS)
	chmod 0755 $@

$(TEST_DIR)/sentinel-test-fsverity-runtime: tests/test_fsverity_runtime.cpp \
                                           src/fs_verity.h src/rule_identity.hpp \
                                           src/sha256.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(CRYPTO_CF) -o $@ $< \
	    $(CRYPTO_LIB) $(TEST_LDFLAGS)
	chmod 0755 $@

$(TEST_DIR)/sentinel-bpf-connector: tests/bpf_connector.cpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -o $@ $< $(TEST_LDFLAGS)
	chmod 0755 $@

$(TEST_DIR)/sentinel-integration-peer: tests/integration_peer.cpp \
                                      src/sentinel_proto.h src/rule_snapshot.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ $< $(TEST_LDFLAGS)
	chmod 0755 $@

$(TEST_DIR)/sentinel-test-scan: tests/test_scan.cpp src/scan.cpp src/scan.hpp \
                               src/mountinfo.hpp src/firewall_core.h src/fs_verity.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -DSENTINEL_SCAN_TESTING -Isrc $(GLIB_CF) \
	    -o $@ tests/test_scan.cpp src/scan.cpp $(GLIB_LIB) $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-daemon: tests/test_daemon.cpp src/daemon.cpp \
                           src/scan.cpp src/bpf_attribution.cpp src/provenance_bpf.cpp src/provenance_epoch.cpp src/kernel_policy_maps.cpp src/audit.cpp \
                           src/runtime_diagnostics.cpp \
                           src/sentinel_proto.h src/firewall_core.h \
                           src/executable_identity.h src/fs_verity.h src/rule_identity.hpp src/policy_generation.hpp src/kernel_policy_maps.hpp src/sha256.h src/audit.hpp \
                           src/runtime_diagnostics.hpp src/nfq_netlink.hpp src/provenance_bpf.hpp src/provenance_epoch.hpp \
                           src/proc_connector.hpp src/mountinfo.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(NFQ_CF) $(GLIB_CF) $(CRYPTO_CF) \
	    -o $@ tests/test_daemon.cpp src/scan.cpp src/bpf_attribution.cpp src/provenance_bpf.cpp src/provenance_epoch.cpp src/kernel_policy_maps.cpp src/audit.cpp \
	    src/runtime_diagnostics.cpp \
	    $(NFQ_LIB) $(GLIB_LIB) $(CRYPTO_LIB) -lpthread $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-audit: tests/test_audit.cpp src/audit.cpp \
                           src/audit.hpp | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc -o $@ tests/test_audit.cpp src/audit.cpp \
	    $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-report: tests/test_report.cpp src/report.cpp \
                           src/scan.cpp src/scan.hpp src/firewall_core.h src/fs_verity.h | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(GLIB_CF) -o $@ tests/test_report.cpp \
	    src/report.cpp src/scan.cpp $(GLIB_LIB) $(TEST_LDFLAGS)

.PHONY: all release verify-hardening verify-units verify-nft clean install uninstall test test-unit test-asan test-ubsan \
	    test-sanitize test-build-path-regression fuzz-smoke fuzz-core \
	    bpf-runtime-build bpf-runtime-test fsverity-runtime-build fsverity-runtime-test \
	    kernel-policy-runtime-build kernel-policy-runtime-test \
	    firewall-integration-build \
	    firewall-integration-test firewall-benchmark-build firewall-benchmark \
	    test-release-artifacts test-install-bundle test-provenance-replay

# Optional offline UI preview. Kept out of all, install and release payloads.
PREVIEW = $(BUILD_DIR)/sentinel-preview
.PHONY: preview
preview: $(PREVIEW)
	$(PREVIEW)

$(PREVIEW): tests/ui_preview.cpp $(GUI_SRC) $(UI_RES) src/sentinel.h src/ui_theme.h \
            src/sentinel_proto.h src/posture_snapshot.hpp src/rule_snapshot.hpp src/scan.hpp src/tray.h
	$(CXX) $(CXXFLAGS) $(GTK_CF) -o $@ tests/ui_preview.cpp src/ui.cpp src/posture.cpp \
	    src/scan.cpp src/report.cpp src/tray.cpp $(UI_RES) $(GTK_LIB) -lpthread $(LDFLAGS)

# Optional GTK tests use local socket pairs and an isolated Xvfb display.
UI_TEST_BINS = $(TEST_DIR)/sentinel-test-desktop $(TEST_DIR)/sentinel-test-activity
UI_TEST_COMMON = src/ui.cpp src/scan.cpp src/report.cpp $(UI_RES)
UI_TEST_DEPS = $(UI_TEST_COMMON) src/firewall.cpp src/posture.cpp src/sentinel.h src/ui_theme.h \
               src/sentinel_proto.h src/rule_snapshot.hpp src/posture_snapshot.hpp src/scan.hpp \
               src/firewall_core.h src/fs_verity.h
.PHONY: test-ui
test-ui: $(UI_TEST_BINS)
	tests/run-ui-tests $(UI_TEST_BINS)

$(TEST_DIR)/sentinel-test-desktop: tests/test_desktop.cpp $(UI_TEST_DEPS) | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(GTK_CF) -o $@ $< $(UI_TEST_COMMON) $(GTK_LIB) -lpthread $(TEST_LDFLAGS)

$(TEST_DIR)/sentinel-test-activity: tests/test_activity.cpp $(UI_TEST_DEPS) | $(TEST_DIR)
	$(CXX) $(TEST_CXXFLAGS) -Isrc $(GTK_CF) -o $@ $< src/posture.cpp $(UI_TEST_COMMON) $(GTK_LIB) -lpthread $(TEST_LDFLAGS)
