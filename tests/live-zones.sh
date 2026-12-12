#!/usr/bin/env bash
# Checks a strict recursive numa against public DNSSEC and resolver test zones.
#
#   tests/live-zones.sh [rows-file...]    default: tests/live-zones.txt
#
# NUMA_BIN picks the binary (default ./target/release/numa), PORT its port
# (default 5356), REF the reference resolver, asked over TCP (default 1.1.1.1).
# A row whose reference answer no longer matches its file is DRIFT: the zone
# changed, so numa is not judged. Rows tagged gap=<id> track a known open gap
# and never fail the run.
set -uo pipefail

BIN="${NUMA_BIN:-./target/release/numa}"
REF="${REF:-1.1.1.1}"
PORT="${PORT:-5356}"
TMP="${TMPDIR:-/tmp}"; TMP="${TMP%/}"
DIR=$(mktemp -d "$TMP/numa-live-zones.XXXXXX")
ID=$(printf '%04x%04x' $RANDOM $RANDOM)
[ $# -gt 0 ] || set -- "$(dirname "$0")/live-zones.txt"

cat > "$DIR/numa.toml" <<CONF
[server]
bind_addr = "127.0.0.1:$PORT"
api_port = $((PORT + 1))
api_bind_addr = "127.0.0.1"
data_dir = "$DIR"
rebind_protect = true

[upstream]
mode = "recursive"

[dnssec]
enabled = true
strict = true

[blocking]
enabled = false

[proxy]
enabled = false

[mobile]
enabled = false

[dot]
enabled = false
CONF

"$BIN" "$DIR/numa.toml" > "$DIR/numa.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true; rm -rf "$DIR"' EXIT

# Where UDP 53 is blocked, numa SERVFAILs until it has moved to TCP.
for _ in $(seq 10); do
    dig @127.0.0.1 -p "$PORT" . NS +tries=1 +time=5 2>/dev/null | grep -q 'status: NOERROR' && break
done

query() {
    local out
    out=$(dig "$@" +tries=1 +time=20 +noall +comments +answer 2>&1)
    ANSWER=$(grep -v '^;' <<<"$out")
    VERDICT=$(grep -oE 'status: [A-Z]+' <<<"$out" | head -1 | cut -d' ' -f2)
    VERDICT=${VERDICT:-TIMEOUT}
    if grep -E '^;; flags:' <<<"$out" | grep -qw ad; then VERDICT+="+AD"; fi
}

pass=0 fail=0 drift=0 open=0 fixed=0
while read -r name type want ref rest; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    name=${name//\{id\}/$ID}
    [ "$ref" = "=" ] && ref=$want
    gap="" lacks=""
    for kv in $rest; do
        case $kv in
            gap=*) gap=${kv#gap=} ;;
            lacks=*) lacks=${kv#lacks=} ;;
        esac
    done

    query @"$REF" +tcp "$name" "$type"
    if [ "$VERDICT" != "$ref" ]; then
        drift=$((drift + 1))
        printf "DRIFT  %-50s %-6s %s gives %s, file says %s\n" "$name" "$type" "$REF" "$VERDICT" "$ref"
        continue
    fi

    query @127.0.0.1 -p "$PORT" "$name" "$type"
    ok=true
    [ "$VERDICT" = "$want" ] || ok=false
    if [ -n "$lacks" ] && grep -q -- "$lacks" <<<"$ANSWER"; then ok=false; fi

    if [ -n "$gap" ]; then
        if $ok; then
            fixed=$((fixed + 1)); printf "FIXED  %-50s %-6s %s now passes: move the row to the public list\n" "$name" "$type" "$gap"
        else
            open=$((open + 1)); printf "OPEN   %-50s %-6s %s, got %s\n" "$name" "$type" "$gap" "$VERDICT"
        fi
    elif $ok; then
        pass=$((pass + 1)); printf "pass   %-50s %-6s %s\n" "$name" "$type" "$VERDICT"
    else
        fail=$((fail + 1)); printf "FAIL   %-50s %-6s got %s, want %s %s\n" "$name" "$type" "$VERDICT" "$want" "${lacks:+lacks=$lacks}"
    fi
done < <(cat "$@")

echo "pass $pass, fail $fail, drift $drift, open gaps $open, fixed gaps $fixed"
[ "$fail" -eq 0 ]
