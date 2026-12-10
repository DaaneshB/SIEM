#!/usr/bin/env bash
# Create and populate a virtual environment for each of the three projects.
#
# One venv per project, not one shared: these are three separate repositories
# with three separate dependency sets, and a shared environment would hide a
# missing dependency in whichever project did not declare it.
#
#   ./scripts/setup-venvs.sh              # create what is missing, install, verify
#   ./scripts/setup-venvs.sh --recreate   # delete and rebuild from scratch
#   ./scripts/setup-venvs.sh --test       # also run each project's test suite
#
# Idempotent: safe to re-run after changing a dependency list.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RECREATE=0
RUN_TESTS=0
for arg in "$@"; do
    case "$arg" in
        --recreate) RECREATE=1 ;;
        --test) RUN_TESTS=1 ;;
        -h|--help) sed -n '2,12p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
    echo "error: $PY not found. Set PYTHON=/path/to/python and re-run." >&2
    exit 1
fi

# name | directory | install arguments | import check
PROJECTS=(
    "siem|.|-e .[dev,detect,dashboard]|soc_core,yaml,flask,pytest"
    "ips|IPS|-e .[dev,dashboard]|scapy,flask,pytest,ahocorasick"
    "cli_lab|CLI_lab|-e .[dev,dashboard]|labctl,yaml,flask,pytest"
)

failed=0
summary=()

for entry in "${PROJECTS[@]}"; do
    IFS='|' read -r name dir install checks <<< "$entry"
    project="$ROOT/$dir"
    venv="$project/.venv"
    printf '\n=== %s (%s) ===\n' "$name" "$dir"

    if [ ! -d "$project" ]; then
        echo "  SKIP: $project does not exist"
        summary+=("$name|MISSING|-")
        continue
    fi

    if [ "$RECREATE" = 1 ] && [ -d "$venv" ]; then
        echo "  removing existing .venv"
        rm -rf "$venv"
    fi

    if [ ! -d "$venv" ]; then
        echo "  creating .venv"
        "$PY" -m venv "$venv"
    else
        echo "  .venv already present"
    fi

    vpy="$venv/bin/python"
    [ -x "$vpy" ] || vpy="$venv/Scripts/python.exe"

    echo "  upgrading pip"
    "$vpy" -m pip install --disable-pip-version-check --upgrade pip

    echo "  installing: $install"
    # shellcheck disable=SC2086
    if ! (cd "$project" && "$vpy" -m pip install --disable-pip-version-check $install); then
        echo "  FAILED to install dependencies"
        summary+=("$name|INSTALL FAILED|-")
        failed=1
        continue
    fi

    echo -n "  verifying imports: "
    if "$vpy" - <<PYEOF
import sys
missing = []
for module in "$checks".split(","):
    try:
        __import__(module)
    except ImportError:
        missing.append(module)
if missing:
    print("MISSING " + ", ".join(missing))
    sys.exit(1)
print("ok")
PYEOF
    then
        version="$("$vpy" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
        summary+=("$name|ready|$version")
    else
        summary+=("$name|IMPORTS FAILED|-")
        failed=1
        continue
    fi

    # pyahocorasick is optional in the IPS -- the matcher falls back to a
    # naive scan without it -- so a miss is a warning, never a failure.
    if [ "$name" = "ips" ]; then
        if ! "$vpy" -c "import ahocorasick" 2>/dev/null; then
            echo "  note: pyahocorasick absent; the matcher will fall back to naive scanning"
        fi
    fi

    if [ "$RUN_TESTS" = 1 ]; then
        echo "  running the test suite"
        (cd "$project" && IPS_SIEM_EMIT=0 "$vpy" -m pytest -q 2>&1 | tail -2) || failed=1
    fi
done

printf '\n%-10s %-16s %s\n' "project" "status" "python"
printf '%-10s %-16s %s\n' "-------" "------" "------"
for row in "${summary[@]}"; do
    IFS='|' read -r n s v <<< "$row"
    printf '%-10s %-16s %s\n' "$n" "$s" "$v"
done

cat <<'USAGE'

Activate, then run:

  SIEM       source .venv/bin/activate
             python -m pytest -q
             python scripts/preflight.py
             python -m soc_core.dashboard
             python tools/bench_store.py

  IPS        cd IPS && source .venv/bin/activate
             python -m pytest -q

  CLI_lab    cd CLI_lab && source .venv/bin/activate
             python -m pytest -q
             labctl --help
USAGE

exit "$failed"
