#!/bin/bash
# A run that leaves timesketch out must still leave it startable.
#
# Upgrade review 2026-11-30: Timesketch's compose requires secrets/sso.env, which
# only the timesketch module writes. `--skip timesketch` (or `--only` without it)
# never ran that module, so the refreshed compose refused to start Timesketch.
# lib/upgrade/intact/assets.sh:_intact_ts_sso_marker writes the "off" marker then.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
source ../lib/common.sh
read_config() { echo "${TS_ENABLED:-True}"; }
source ../lib/upgrade/intact/assets.sh

_box() { SCRIPT_DIR="$(mktemp -d)"; F="${SCRIPT_DIR}/modules/timesketch/secrets/sso.env"; }

test_skip_writes_the_off_marker() {
    _box
    UPGRADE_SKIP=timesketch UPGRADE_ONLY="" _intact_ts_sso_marker
    assert_eq "INTACT_SSO_HEADER=off" "$(cat "$F")"
    assert_eq "600" "$(stat -c %a "$F")"
}

test_only_without_timesketch_writes_it() {
    _box
    UPGRADE_SKIP="" UPGRADE_ONLY=elk,iris _intact_ts_sso_marker
    assert_eq "INTACT_SSO_HEADER=off" "$(cat "$F" 2>/dev/null)"
}

test_a_run_with_timesketch_leaves_it_to_the_module() {
    _box
    UPGRADE_SKIP="" UPGRADE_ONLY="" _intact_ts_sso_marker
    assert_eq "absent" "$([[ -e "$F" ]] && echo present || echo absent)"
    UPGRADE_SKIP="" UPGRADE_ONLY=elk,timesketch _intact_ts_sso_marker
    assert_eq "absent" "$([[ -e "$F" ]] && echo present || echo absent)"
}

test_an_existing_file_and_a_disabled_module_are_left_alone() {
    _box
    mkdir -p "$(dirname "$F")" && echo "INTACT_SSO_HEADER=on" > "$F"
    UPGRADE_SKIP=timesketch _intact_ts_sso_marker
    assert_eq "INTACT_SSO_HEADER=on" "$(cat "$F")"
    _box
    TS_ENABLED=false UPGRADE_SKIP=timesketch _intact_ts_sso_marker
    assert_eq "absent" "$([[ -e "$F" ]] && echo present || echo absent)"
}

run_all_tests; _rc=$?
rm -f "$LOG_FILE"
exit $_rc
