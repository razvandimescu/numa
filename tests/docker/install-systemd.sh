#!/usr/bin/env bash
#
# Systemd service install verification for the DynamicUser-based Linux
# service unit. Stands up a privileged ubuntu:24.04 container with systemd
# as PID 1, builds numa inside, runs seven scenarios that CI does not:
#
#   A. Fresh install — every advertised port is not just bound but
#      functional (DNS resolves on :53, TLS handshake validates against
#      numa's CA on :853/:443, HTTP responds on :80, API on :5380) and
#      the system trust store accepts numa's certificate.
#   B. Upgrade from pre-drop layout (root-owned /var/lib/numa) preserves
#      the CA fingerprint — users' browser-installed CA trust survives.
#   C. Install from a 0700 source directory stages the binary under
#      /usr/local/bin/numa and the service starts from there.
#   D. Without systemd-resolved, the service keeps the original resolv.conf
#      nameserver as its upstream after install rewrites resolv.conf.
#   E. Uninstall gives port 53 back to systemd-resolved: its stub listens
#      on 127.0.0.53 again.
#   F. A fresh install waits for systemd to set up the StateDirectory
#      before writing numa.toml into it.
#   G. Install rolls back when numa never starts, even while another program
#      holds its API port and keeps a numa whose API port is taken (#299).
#
# First run is slow (~5-10 min): image pull + apt + cold cargo build.
# Subsequent runs reuse cached docker volumes for cargo + target (~30s).
#
# Requirements: docker
# Usage:        ./tests/docker/install-systemd.sh

set -u
set -o pipefail

GREEN="\033[32m"; RED="\033[31m"; RESET="\033[0m"

pass() { printf "  ${GREEN}PASS${RESET}: %s\n" "$*"; }
fail() { printf "  ${RED}FAIL${RESET}: %s\n" "$*"; FAIL=1; }

# ============================================================
# Mode B: running inside the systemd container — run scenarios
# ============================================================
if [ "${NUMA_INSIDE:-}" = "1" ]; then
    set +e  # assertions report pass/fail, don't abort
    FAIL=0
    NUMA=/work/target/release/numa

    reset_state() {
        "$NUMA" uninstall >/dev/null 2>&1 || true
        systemctl reset-failed numa 2>/dev/null || true
        rm -rf /var/lib/numa /var/lib/private/numa /etc/numa /home/builder /usr/local/bin/numa
        systemctl daemon-reload 2>/dev/null || true
    }

    main_pid_user() {
        local pid
        pid=$(systemctl show -p MainPID --value numa)
        [ "$pid" != "0" ] || { echo ""; return; }
        ps -o user= -p "$pid" 2>/dev/null | tr -d ' '
    }

    # MainPID + user briefly stabilize after a fresh restart. Retry so we
    # don't race the moment systemd flips the service to "active" vs when
    # the forked numa process actually owns MainPID.
    assert_nonroot() {
        local pid user comm n=0
        while [ $n -lt 20 ]; do
            pid=$(systemctl show -p MainPID --value numa)
            if [ "$pid" != "0" ]; then
                comm=$(ps -o comm= -p "$pid" 2>/dev/null | tr -d ' ')
                user=$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')
                if [ "$comm" = "numa" ]; then
                    if [ "$user" = "root" ]; then
                        fail "daemon runs as root (expected transient UID)"
                    else
                        pass "daemon runs as $user (non-root)"
                    fi
                    return
                fi
            fi
            sleep 0.2
            n=$((n + 1))
        done
        fail "numa MainPID did not settle (last: pid=${pid:-?} comm=${comm:-?} user=${user:-?})"
    }

    # Functional DNS check: just "port 53 bound" isn't enough — systemd-resolved
    # listens on 127.0.0.53 and would satisfy a bind test. Retries for ~15s
    # to tolerate cold-start upstream / blocklist warmup.
    assert_dns_works() {
        local n=0
        while [ $n -lt 15 ]; do
            if dig @127.0.0.1 -p 53 example.com +short +timeout=2 +tries=1 2>/dev/null \
                 | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
                pass "DNS resolves on :53 (A record returned)"
                return
            fi
            sleep 1
            n=$((n + 1))
        done
        fail "DNS did not return an A record on :53 within 15s"
    }

    # TLS handshake: cert must validate against numa's CA when connecting
    # to a .numa SNI. Catches port-not-bound, wrong cert, missing CA file.
    assert_tls_handshake() {
        local port=$1 sni=${2:-numa.numa} out
        if out=$(openssl s_client -connect "127.0.0.1:${port}" \
                    -servername "$sni" \
                    -CAfile /var/lib/numa/ca.pem \
                    -verify_return_error </dev/null 2>&1); then
            if echo "$out" | grep -q 'Verify return code: 0 (ok)'; then
                pass "TLS handshake + cert chain verified on :${port}"
            else
                fail "TLS handshake on :${port} did not report 'Verify return code: 0'"
            fi
        else
            fail "openssl s_client failed connecting to :${port}"
        fi
    }

    assert_http_responds() {
        local code
        code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1/ || echo 000)
        if [ "$code" != "000" ]; then
            pass "HTTP responds on :80 (status $code)"
        else
            fail "HTTP :80 connection failed"
        fi
    }

    assert_api_healthy() {
        if curl -sf --max-time 3 http://127.0.0.1:5380/health >/dev/null; then
            pass "API /health OK on :5380"
        else
            fail "API /health failed on :5380"
        fi
    }

    ca_fingerprint() {
        openssl x509 -in /var/lib/numa/ca.pem -noout -fingerprint -sha256 2>/dev/null \
            | sed 's/.*=//'
    }

    wait_active() {
        local n=0
        while [ $n -lt 20 ]; do
            systemctl is-active --quiet numa && return 0
            sleep 0.5
            n=$((n + 1))
        done
        fail "service did not become active within 10s"
        systemctl status numa --no-pager -l 2>&1 | head -20 || true
        return 1
    }

    # ---- Scenario A ----
    printf "\n=== Scenario A: fresh install — every advertised port is functional ===\n"
    reset_state
    "$NUMA" install >/tmp/installA.log 2>&1 || { fail "install failed"; tail -20 /tmp/installA.log; }
    wait_active || true
    assert_nonroot
    assert_dns_works
    assert_tls_handshake 853
    assert_tls_handshake 443
    assert_http_responds
    assert_api_healthy
    if openssl s_client -connect 127.0.0.1:443 -servername numa.numa \
            -verify_return_error </dev/null >/dev/null 2>&1; then
        pass "system trust store accepts numa's certificate on :443"
    else
        fail "system trust store rejects numa's certificate on :443" "$(grep 'trust CA' /tmp/installA.log)"
    fi

    # ---- Scenario B ----
    # Pre-drop installs left /var/lib/numa as a plain root-owned tree.
    # Flattening the current DynamicUser layout back into that shape
    # simulates the upgrade path without needing an actual old binary.
    printf "\n=== Scenario B: CA fingerprint survives upgrade from pre-drop layout ===\n"
    fp_before=$(ca_fingerprint)
    if [ -z "$fp_before" ]; then
        fail "could not read initial CA fingerprint (skipping scenario B)"
    else
        echo "  CA fingerprint before: $fp_before"
        "$NUMA" uninstall >/dev/null 2>&1 || true
        tmp=$(mktemp -d)
        cp -a /var/lib/private/numa/. "$tmp"/ 2>/dev/null || true
        rm -rf /var/lib/numa /var/lib/private/numa
        mv "$tmp" /var/lib/numa
        chown -R root:root /var/lib/numa
        chmod 755 /var/lib/numa
        [ -f /var/lib/numa/ca.pem ] || fail "ca.pem missing from seeded legacy tree"

        "$NUMA" install >/tmp/installB.log 2>&1 || { fail "upgrade install failed"; tail -20 /tmp/installB.log; }
        wait_active || true
        assert_nonroot
        fp_after=$(ca_fingerprint)
        if [ -z "$fp_after" ]; then
            fail "could not read CA fingerprint after upgrade"
        elif [ "$fp_before" = "$fp_after" ]; then
            pass "CA fingerprint preserved across upgrade"
        else
            fail "CA fingerprint changed: before=$fp_before after=$fp_after"
        fi
        assert_dns_works
    fi

    # ---- Scenario C ----
    printf "\n=== Scenario C: install from unreachable source stages binary to /usr/local/bin ===\n"
    reset_state
    mkdir -p /home/builder
    chmod 700 /home/builder
    cp "$NUMA" /home/builder/numa
    chmod 755 /home/builder/numa
    /home/builder/numa install >/tmp/installC.log 2>&1 || { fail "install failed"; tail -20 /tmp/installC.log; }
    wait_active || true
    if [ -x /usr/local/bin/numa ]; then
        pass "binary staged to /usr/local/bin/numa"
    else
        fail "/usr/local/bin/numa missing after install from 0700 source"
    fi
    exec_line=$(grep '^ExecStart=' /etc/systemd/system/numa.service 2>/dev/null || echo "ExecStart=<unit missing>")
    if echo "$exec_line" | grep -q '/usr/local/bin/numa'; then
        pass "unit ExecStart points to staged path"
    else
        fail "unit ExecStart wrong: $exec_line"
    fi
    assert_nonroot
    assert_dns_works

    reset_state
    rm -rf /home/builder

    # ---- Scenario D ----
    # Raspberry Pi OS / minimal Debian shape: no systemd-resolved, a plain
    # resolv.conf from DHCP. install rewrites it to 127.0.0.1, so the daemon
    # can only learn the original nameserver from install's backup. The
    # nameserver needn't answer: the assertion is on which upstream is chosen.
    printf "\n=== Scenario D: no systemd-resolved — original nameserver survives install ===\n"
    systemctl stop systemd-resolved 2>/dev/null || true
    systemctl mask systemd-resolved >/dev/null 2>&1 || true
    resolv_before=$(cat /etc/resolv.conf)
    install_keeps_nameserver() {
        printf 'nameserver 10.53.0.1\nsearch lan\n' > /etc/resolv.conf
        "$NUMA" install >/tmp/installD.log 2>&1 || { fail "install failed"; tail -20 /tmp/installD.log; }
        wait_active || true
        upstream=""
        for _ in $(seq 1 20); do
            upstream=$(curl -s --max-time 2 http://127.0.0.1:5380/stats \
                | grep -o '"upstream": *"[^"]*"' | cut -d'"' -f4)
            [ -n "$upstream" ] && break
            sleep 0.5
        done
        if [[ "$upstream" == 10.53.0.1:53* ]]; then
            pass "$1: daemon upstream is the original nameserver ($upstream)"
        else
            fail "$1: daemon upstream is '${upstream:-<none>}', expected 10.53.0.1:53"
            grep -i 'saved\|backup' /tmp/installD.log
        fi
        "$NUMA" uninstall >/dev/null 2>&1 || true
        if grep -q '^nameserver 10.53.0.1' /etc/resolv.conf; then
            pass "$1: uninstall restored the original resolv.conf"
        else
            fail "$1: uninstall did not restore resolv.conf: $(tr '\n' ' ' < /etc/resolv.conf)"
        fi
    }
    install_keeps_nameserver "fresh layout"

    # Pre-FHS installs have /usr/local/var/numa and no /var/lib/numa until the
    # service starts, so data_dir() differs between install and the daemon.
    reset_state
    mkdir -p /usr/local/var/numa
    install_keeps_nameserver "legacy /usr/local/var/numa layout"
    rm -rf /usr/local/var/numa

    # Installs from before the data-dir backup left it in /root/.numa.
    mkdir -p /root/.numa
    printf 'nameserver 10.53.0.1\n' > /root/.numa/original-resolv.conf
    printf '# Generated by Numa\nnameserver 127.0.0.1\n' > /etc/resolv.conf
    "$NUMA" uninstall >/dev/null 2>&1 || true
    if grep -q '^nameserver 10.53.0.1' /etc/resolv.conf; then
        pass "uninstall restored resolv.conf from a legacy /root/.numa backup"
    else
        fail "legacy backup not restored: $(tr '\n' ' ' < /etc/resolv.conf)"
    fi
    rm -rf /root/.numa
    reset_state
    printf '%s\n' "$resolv_before" > /etc/resolv.conf
    systemctl unmask systemd-resolved >/dev/null 2>&1 || true

    # ---- Scenario E ----
    # Uninstall restarts resolved without numa's drop-in. If numa still holds
    # :53 then, resolved turns its stub off for good and a stock Ubuntu
    # resolv.conf (nameserver 127.0.0.53) is left with no DNS.
    printf "\n=== Scenario E: uninstall gives port 53 back to systemd-resolved ===\n"
    systemctl reset-failed systemd-resolved 2>/dev/null || true
    systemctl restart systemd-resolved
    "$NUMA" install >/tmp/installE1.log 2>&1 || { fail "install failed"; tail -20 /tmp/installE1.log; }
    mkdir -p /etc/systemd/system/systemd-resolved.service.d
    printf '[Service]\nExecStartPre=/bin/false\n' > /etc/systemd/system/systemd-resolved.service.d/fail.conf
    systemctl daemon-reload
    "$NUMA" uninstall >/tmp/uninstallE1.log 2>&1
    if grep -q "DNS restored" /tmp/uninstallE1.log; then
        fail "uninstall says DNS restored while systemd-resolved is down"
    elif grep -q "failed to restore system DNS: systemctl restart systemd-resolved" /tmp/uninstallE1.log; then
        pass "uninstall warns when systemd-resolved does not come back"
    else
        fail "uninstall says nothing about DNS" "$(tail -5 /tmp/uninstallE1.log)"
    fi
    rm -r /etc/systemd/system/systemd-resolved.service.d
    reset_state
    # Installs and uninstalls restart resolved too, so clear its start limit.
    systemctl reset-failed systemd-resolved 2>/dev/null || true
    systemctl restart systemd-resolved
    ss -lnup 'sport = :53' | grep -q systemd-resolve \
        || fail "setup: systemd-resolved stub is not on port 53" \
                "$(systemctl status systemd-resolved --no-pager 2>&1 | tail -3)"
    "$NUMA" install >/tmp/installE.log 2>&1 || { fail "install failed"; tail -20 /tmp/installE.log; }
    wait_active || true
    "$NUMA" uninstall >/tmp/uninstallE.log 2>&1 || { fail "uninstall failed"; tail -20 /tmp/uninstallE.log; }
    if ss -lnup 'sport = :53' | grep -q '127\.0\.0\.53'; then
        pass "resolved's stub listens on 127.0.0.53:53 after uninstall"
    else
        fail "resolved's stub is off after uninstall:" \
             "$(journalctl -u systemd-resolved --no-pager | grep 'stub support' | tail -1)"
    fi
    reset_state

    # ---- Scenario F ----
    printf "\n=== Scenario F: a fresh install waits for the StateDirectory setup ===\n"
    systemctl stop systemd-resolved 2>/dev/null || true
    reset_state
    # A cold machine: no DynamicUser service has kept state yet.
    rm -rf /var/lib/private
    "$NUMA" install --no-system-dns >/tmp/installF.log 2>&1 || { fail "install failed"; tail -20 /tmp/installF.log; }
    unit_type=$(systemctl show -p Type --value numa)
    if [ "$unit_type" = notify ]; then
        pass "numa.service is Type=notify"
    else
        fail "numa.service is Type=$unit_type: systemctl returns before numa serves DNS"
    fi
    sleep 1
    if systemctl is-active --quiet numa; then
        pass "numa came up after a fresh install"
    else
        fail "numa is down after a fresh install (exit status $(systemctl show -p ExecMainStatus --value numa))"
    fi
    reset_state

    # ---- Scenario G ----
    printf "\n=== Scenario G: an install whose daemon never starts rolls back ===\n"
    reset_state
    systemctl reset-failed systemd-resolved 2>/dev/null || true
    systemctl restart systemd-resolved
    ip addr add 10.99.0.1/32 dev lo
    dnsmasq -C /dev/null --listen-address=10.99.0.1 --bind-interfaces \
        --no-resolv --no-hosts --pid-file=/run/dnsmasq-bridge.pid
    if "$NUMA" install >/tmp/installG.log 2>&1; then
        fail "install reported success while dnsmasq holds 10.99.0.1:53"
    elif grep -q "numa did not start" /tmp/installG.log; then
        pass "install fails and says numa did not start"
    else
        fail "install failed without saying why" "$(tail -5 /tmp/installG.log)"
    fi
    [ -e /etc/systemd/system/numa.service ] && fail "unit file left behind" || pass "unit file removed"
    [ -e /etc/systemd/resolved.conf.d/numa.conf ] && fail "resolved drop-in left behind" || pass "resolved drop-in removed"
    if ss -lnup 'sport = :53' | grep -q '127\.0\.0\.53'; then
        pass "resolved's stub is back"
    else
        fail "resolved's stub is off after the rollback"
    fi
    kill "$(cat /run/dnsmasq-bridge.pid)"
    ip addr del 10.99.0.1/32 dev lo

    "$NUMA" install >/tmp/installG-full.log 2>&1 || { fail "install failed"; tail -20 /tmp/installG-full.log; }
    mkdir -p /etc/systemd/system/numa.service.d
    printf '[Service]\nExecStartPre=/bin/false\n' > /etc/systemd/system/numa.service.d/fail.conf
    "$NUMA" install --no-system-dns >/tmp/installG-restart.log 2>&1 && fail "install reported success while systemctl restart fails"
    [ -e /etc/systemd/system/numa.service ] && fail "unit file left behind after a failed restart" || pass "unit file removed after a failed restart"
    [ -e /etc/systemd/resolved.conf.d/numa.conf ] && fail "a failed --no-system-dns reinstall left the resolved drop-in" || pass "a failed --no-system-dns reinstall removed the resolved drop-in"
    if ss -lnup 'sport = :53' | grep -q '127\.0\.0\.53'; then
        pass "resolved's stub is back after a failed --no-system-dns reinstall"
    else
        fail "resolved's stub is off after a failed --no-system-dns reinstall"
    fi
    rm -r /etc/systemd/system/numa.service.d
    reset_state

    # Masked: starting dnsmasq would bring resolved back otherwise.
    systemctl stop systemd-resolved
    systemctl mask systemd-resolved >/dev/null 2>&1
    resolv_before=$(cat /etc/resolv.conf)
    systemctl start dnsmasq.service
    if "$NUMA" install >/tmp/installG2.log 2>&1; then
        fail "install reported success while dnsmasq holds :53"
    else
        pass "install fails while dnsmasq holds :53"
    fi
    grep -q 'Set /etc/resolv.conf' /tmp/installG2.log \
        || fail "setup: install did not rewrite resolv.conf" "$(tail -5 /tmp/installG2.log)"
    if [ "$(cat /etc/resolv.conf)" = "$resolv_before" ]; then
        pass "/etc/resolv.conf restored"
    else
        fail "/etc/resolv.conf not restored: $(tr '\n' ' ' < /etc/resolv.conf)"
    fi
    systemctl stop dnsmasq.service
    "$NUMA" install >/tmp/installG3.log 2>&1 || { fail "install failed after freeing :53"; tail -20 /tmp/installG3.log; }
    wait_active || true
    assert_dns_works
    reset_state
    systemctl unmask systemd-resolved >/dev/null 2>&1

    "$NUMA" install >/tmp/installG4-full.log 2>&1 || { fail "install failed"; tail -20 /tmp/installG4-full.log; }
    printf '[server]\napi_port = 5381\nallow_from = ["bogus"]\n' > /var/lib/numa/numa.toml
    dnsmasq -C /dev/null --port=5381 --listen-address=127.0.0.1 --bind-interfaces \
        --no-resolv --no-hosts --pid-file=/run/dnsmasq-api.pid
    "$NUMA" install >/tmp/installG4.log 2>&1 \
        && fail "install reported success while another program answers on numa's API port" \
        || pass "install fails while another program answers on numa's API port"
    kill "$(cat /run/dnsmasq-api.pid)"
    reset_state

    dnsmasq -C /dev/null --port=5380 --listen-address=127.0.0.1 --bind-interfaces \
        --no-resolv --no-hosts --pid-file=/run/dnsmasq-api.pid
    "$NUMA" install >/tmp/installG5.log 2>&1 \
        && pass "install succeeds while another program holds numa's API port" \
        || fail "install failed while only numa's API port is taken" "$(tail -5 /tmp/installG5.log)"
    assert_dns_works
    kill "$(cat /run/dnsmasq-api.pid)"
    reset_state

    echo
    if [ "$FAIL" -eq 0 ]; then
        printf "${GREEN}── all scenarios passed ──${RESET}\n"
        exit 0
    else
        printf "${RED}── some scenarios failed ──${RESET}\n"
        exit 1
    fi
fi

# ============================================================
# Mode A: host-side bootstrap
# ============================================================
set -e
cd "$(dirname "$0")/../.."

IMAGE=numa-install-systemd:local
CONTAINER="numa-install-systemd-$$"
trap 'docker rm -f "$CONTAINER" >/dev/null 2>&1 || true' EXIT

echo "── building systemd-in-container image (cached after first run) ──"
docker build --quiet -t "$IMAGE" -f - . <<'DOCKERFILE' >/dev/null
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq \
      systemd systemd-sysv systemd-resolved \
      ca-certificates curl build-essential \
      pkg-config libssl-dev cmake make perl \
      dnsutils iproute2 openssl dnsmasq \
    && rm -rf /var/lib/apt/lists/* \
    && for u in dev-hugepages.mount sys-fs-fuse-connections.mount \
                systemd-logind.service systemd-binfmt.service getty.target console-getty.service; do \
         systemctl mask $u; \
       done \
    && systemctl disable dnsmasq.service
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
DOCKERFILE

echo "── starting systemd container ──"
docker run -d --name "$CONTAINER" \
    --privileged --cgroupns=host \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp:exec \
    -v "$PWD:/src:ro" \
    -v numa-install-systemd-cargo:/root/.cargo \
    -v numa-install-systemd-work:/work \
    "$IMAGE" >/dev/null

# Wait for systemd to be up
for _ in $(seq 1 30); do
    state=$(docker exec "$CONTAINER" systemctl is-system-running 2>&1 || true)
    case "$state" in running|degraded) break ;; esac
    sleep 0.5
done

echo "── copying source into /work (writable) ──"
docker exec "$CONTAINER" bash -c '
mkdir -p /work
tar -C /src --exclude=./target --exclude=./.git --exclude=./.claude -cf - . | tar -C /work -xf -
'

echo "── rustup + cargo build --release --locked ──"
docker exec "$CONTAINER" bash -c '
set -e
if ! command -v cargo &>/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --quiet
fi
. "$HOME/.cargo/env"
cd /work
cargo build --release --locked 2>&1 | tail -5
'

echo "── running scenarios ──"
docker exec -e NUMA_INSIDE=1 "$CONTAINER" bash /src/tests/docker/install-systemd.sh
