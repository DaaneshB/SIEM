#!/usr/bin/env bash
# Start the whole SOC platform: collector, dashboard, and both sensors.
#
# Six processes, started in an order that matters:
#
#   1. soc-ingest listen      the collector, TCP 5140, writes the event store
#   2. soc-ingest backfill    the bundled sample logs, so the dashboard has
#                             history under "All time" (they are from July)
#   3. soc-dashboard          HTTP 5100, reads the store
#   4. labctl watch           CLI_lab's live push -- follows the access log
#                             and pushes each request to the collector
#   5. soc-ingest tail        the IPS log -> the store
#   6. traffic                ipsd playing a recorded capture, and labctl's
#                             simulator writing an access log
#
# The collector goes first because the sensors push fire-and-forget: start a
# sensor before the collector is listening and those events are simply gone.
#
# Most attacks in the capture come from the three addresses that labctl's
# simulator also uses, so some appear on BOTH sensors -- which is what the
# correlation view exists to find.
#
#   ./scripts/run-stack.sh                    # until Ctrl+C
#   ./scripts/run-stack.sh --fresh --rate 20
#   ./scripts/run-stack.sh --no-traffic       # then: labctl up juice-shop
#
# Live packet capture is NOT part of this: ipsd finds real alerts in recorded
# packets, and blocks nothing. To watch a real lab target, use --no-traffic
# and IPS/tools/watch_lab.py.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DURATION=0
RATE=8
NO_TRAFFIC=0
FRESH=0
while [ $# -gt 0 ]; do
    case "$1" in
        --duration) DURATION="$2"; shift 2 ;;
        --rate) RATE="$2"; shift 2 ;;
        --no-traffic) NO_TRAFFIC=1; shift ;;
        --fresh) FRESH=1; shift ;;
        -h|--help) sed -n '2,31p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

# One environment variable needs care here, and getting it wrong is silent.
#
# SOC_IPS_LOG_TZ tells the IPS mapper how to read naive timestamps. The
# BUNDLED SAMPLE logs are written in UTC, so backfilling them needs
# SOC_IPS_LOG_TZ=UTC -- which is what the README shows. The LIVE log that
# ipsd writes uses naive local time, so it needs the default, 'local'.
#
# Setting UTC globally, as the first version of this script did, applies the
# sample-log rule to the live log: on a machine at UTC-8 every live event
# lands eight hours in the past, and `soc-ingest health` reports a sensor
# that is receiving traffic right now as "stale". Nothing errors. The
# dashboard just quietly shows the wrong times.
#
# So it is set per command, not for the whole script, and one from the
# caller's shell (the README has you export it) is dropped.
unset SOC_IPS_LOG_TZ
export SOC_INGEST_HOST=127.0.0.1
export SOC_INGEST_PORT=5140
export SOC_STORE_PATH="$ROOT/soc_events.db"
export LABCTL_ACCESS_LOG="$ROOT/lab-access.log"
IPS_LOG="$ROOT/ips_events.log"

SIEM_PY="$ROOT/.venv/bin/python"
IPSD="$ROOT/IPS/ipsd/target/release/ipsd"
LAB_PY="$ROOT/CLI_lab/.venv/bin/python"
for pair in "root:$SIEM_PY" "CLI_lab:$LAB_PY"; do
    name="${pair%%:*}"; path="${pair#*:}"
    if [ ! -x "$path" ]; then
        echo "error: no virtual environment for $name. Run ./scripts/setup-venvs.sh first." >&2
        exit 1
    fi
done
if [ "$NO_TRAFFIC" = 0 ]; then
    # Every time, or an old ipsd would play on after a change to its source.
    # Without a change it takes a second.
    if command -v cargo >/dev/null 2>&1; then
        echo "building ipsd (a minute or two the first time)"
        ( cd "$ROOT/IPS/ipsd" && cargo build --release --locked --quiet \
            --target-dir target ) || exit 1
    elif [ ! -x "$IPSD" ]; then
        echo "error: ipsd is not built, and there is no cargo to build it." >&2
        echo "  Install Rust from https://rustup.rs, or use --no-traffic." >&2
        exit 1
    fi
fi

if [ "$FRESH" = 1 ]; then
    echo "clearing the event store and sensor logs"
    rm -f "$SOC_STORE_PATH" "$SOC_STORE_PATH-wal" "$SOC_STORE_PATH-shm" \
          "$LABCTL_ACCESS_LOG" "$IPS_LOG"
fi
: > "$LABCTL_ACCESS_LOG" 2>/dev/null || true
touch "$IPS_LOG"

PIDS=()
CLEANED=0
cleanup() {
    # Guarded: the trap is on EXIT as well as INT/TERM, so Ctrl+C fired it
    # twice and printed the whole shutdown block two times over.
    [ "$CLEANED" = 1 ] && return
    CLEANED=1
    echo
    echo "stopping"
    for pid in "${PIDS[@]:-}"; do kill -INT "$pid" 2>/dev/null || true; done
    sleep 1
    for pid in "${PIDS[@]:-}"; do kill -KILL "$pid" 2>/dev/null || true; done
    echo "Event store kept at $SOC_STORE_PATH -- inspect it with:"
    echo "  $SIEM_PY -m soc_core.ingest stats"
    echo "  $SIEM_PY -m soc_core.ingest correlate"
}
trap cleanup EXIT INT TERM

step() {
    printf '  %-22s ' "$1"; shift
    "$@" >/dev/null 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    echo "pid $pid"
}

echo
echo "1. collector"
# First, and nothing else until it is listening: the sensors push
# fire-and-forget, so anything emitted before this binds is lost.
step 'soc-ingest listen' "$SIEM_PY" -m soc_core.ingest --db "$SOC_STORE_PATH" listen
sleep 2

echo
echo "2. sample history"
# Idempotent: event ids are derived from content, so re-running this on every
# start adds nothing the second time.
SOC_IPS_LOG_TZ=UTC "$SIEM_PY" -m soc_core.ingest --db "$SOC_STORE_PATH" \
    backfill --source ips --path "$ROOT/samples/ips_events.log" || true
SOC_IPS_LOG_TZ=UTC "$SIEM_PY" -m soc_core.ingest --db "$SOC_STORE_PATH" \
    backfill --source labctl --path "$ROOT/samples/access.log" \
    --target juice-shop || true

echo
echo "3. dashboard + sensor feeds"
step 'soc-dashboard' "$SIEM_PY" -m soc_core.dashboard
( cd "$ROOT/CLI_lab" && exec "$LAB_PY" -m labctl.cli watch --target juice-shop >/dev/null 2>&1 ) &
PIDS+=($!); printf '  %-22s pid %s\n' 'labctl watch' "$!"
# No SOC_IPS_LOG_TZ: the live log is naive local time, which is the default.
step 'soc-ingest tail (IPS)' "$SIEM_PY" -m soc_core.ingest --db "$SOC_STORE_PATH" \
    tail --source ips --path "$IPS_LOG"
sleep 2

if [ "$NO_TRAFFIC" = 0 ]; then
    echo
    echo "4. traffic"
    LENGTH=()
    [ "$DURATION" = 0 ] || LENGTH=(--seconds "$DURATION")
    # exec: the pid to stop is then ipsd's, not a shell's around it.
    ( cd "$ROOT/IPS" && IPS_LOG_FILE="$IPS_LOG" exec "$IPSD" demo --pcap demo/traffic.pcap \
        --rate "$RATE" ${LENGTH[@]+"${LENGTH[@]}"} >/dev/null 2>&1 ) &
    PIDS+=($!); printf '  %-22s pid %s\n' 'ipsd demo' "$!"
    ( cd "$ROOT/CLI_lab" && exec "$LAB_PY" tools/lab_traffic_simulator.py --rate "$RATE" \
        --duration "$DURATION" --seed 11 --log-file "$LABCTL_ACCESS_LOG" >/dev/null 2>&1 ) &
    PIDS+=($!); printf '  %-22s pid %s\n' 'CLI_lab simulator' "$!"
fi

echo
echo "5. checking the dashboard is listening"
ready=0
for _ in $(seq 1 20); do
    if command -v curl >/dev/null 2>&1; then
        code=$(curl -s -o /dev/null -w '%{http_code}' \
               http://127.0.0.1:5100/api/stats 2>/dev/null || echo 000)
    else
        code=$("$SIEM_PY" - <<'PY' 2>/dev/null || echo 000
import urllib.request
try:
    print(urllib.request.urlopen("http://127.0.0.1:5100/api/stats", timeout=2).status)
except Exception:
    print("000")
PY
)
    fi
    [ "$code" = "200" ] && { ready=1; break; }
    sleep 0.5
done
if [ "$ready" = 1 ]; then
    echo "  /api/stats -> 200 OK"
else
    echo "  NOT LISTENING on 127.0.0.1:5100 after 10s."
    echo "  The dashboard process failed to start. To see its error on its own:"
    echo "    $SIEM_PY -m soc_core.dashboard"
fi

cat <<INFO

  Dashboard:  http://127.0.0.1:5100
  Collector:  127.0.0.1:5140
  Store:      $SOC_STORE_PATH

  Ctrl+C stops everything.
INFO
if [ "$NO_TRAFFIC" = 1 ]; then
    echo "  No synthetic traffic. For real targets (needs Docker):"
    echo "    (cd CLI_lab && .venv/bin/labctl up juice-shop)"
    echo "    .venv/bin/python IPS/tools/watch_lab.py juice-shop"
    echo "  and, in another window:"
    echo "    (cd CLI_lab && .venv/bin/labctl attack juice-shop)"
    echo
fi

while true; do
    sleep 5
    alive=0
    for pid in "${PIDS[@]}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
    [ "$alive" = 0 ] && { echo "all processes exited"; break; }
done
