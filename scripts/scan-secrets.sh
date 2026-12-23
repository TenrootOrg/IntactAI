#!/usr/bin/env bash
# Scan the repo for secrets — full history + working tree + staged diff.
# Useful before a force-push, before tagging a release, or when adding
# a new template that might inadvertently contain a literal key.
#
# Exit code: 0 if clean, 1 if any leak detected, 2 if betterleaks is missing
# or a scan could not run.
#
# Usage:
#   bash scripts/scan-secrets.sh           # all three scans
#   bash scripts/scan-secrets.sh --staged  # just the pre-commit-style scan
#   bash scripts/scan-secrets.sh --history # just the historical commits
#   bash scripts/scan-secrets.sh --tree    # just the working tree

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR" || exit 2

CONFIG=".betterleaks.toml"
RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; NC=$'\033[0m'

if ! command -v betterleaks >/dev/null 2>&1; then
    echo "${RED}betterleaks is not installed.${NC}"
    echo "  Install: bash scripts/ci/install_scanner.sh betterleaks"
    exit 2
fi

mode="${1:-all}"
fail=0

# betterleaks exits 1 for a finding and 2 when the scan itself failed: a scan
# that did not run must never read as clean, nor as a leak.
report() {
    case "$1" in
        0) echo "${GREEN}clean${NC}" ;;
        1) echo "${RED}LEAK DETECTED${NC}"; (( fail )) || fail=1 ;;
        *) echo "${RED}SCAN FAILED (exit $1)${NC}"; fail=2 ;;
    esac
}

# No -v anywhere: in betterleaks it means "try the found keys at their provider".
OPTS=(--config "$CONFIG" --redact --no-banner)

scan_staged() {
    echo; echo "${YELLOW}== staged diff ==${NC}"
    git diff --cached --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ \
        | betterleaks stdin --git-diff "${OPTS[@]}"
    report $?
}

run_scan() {
    echo; echo "${YELLOW}== $1 ==${NC}"
    betterleaks "$2" . "${OPTS[@]}" --max-archive-depth=0
    report $?
}

case "$mode" in
    --staged)  scan_staged ;;
    --tree)    run_scan "working tree" fs ;;
    --history) run_scan "history"      git ;;
    all|"")
        scan_staged
        run_scan "working tree" fs
        run_scan "history"      git
        ;;
    *)
        echo "${RED}Unknown mode: $mode${NC}"
        echo "  Usage: $0 [--staged|--tree|--history]"
        exit 2
        ;;
esac

echo
if (( fail == 2 )); then
    echo "${RED}== a scan could not run — this is NOT a clean result ==${NC}"
    exit 2
elif (( fail )); then
    echo "${RED}== one or more scans found secrets — fix before pushing ==${NC}"
    exit 1
fi
echo "${GREEN}== all scans clean ==${NC}"
