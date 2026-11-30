#!/bin/bash
# _pin_module_version / _unpin_module_version / versions_migrate_legacy
# (lib/config.sh): the box's record of what is INSTALLED, data/state/versions.yaml.
#
# Versions used to be written into config.yaml's versions: block. They moved out
# (the operator's file keeps only operator choices), so the invariants here are:
#
#   * config.yaml is NEVER touched by a pin. It is bind-mounted into the backend
#     by inode and carries the operator's comments; a pin has no business there.
#   * An OLD box (release intact-20261118 and earlier) has no record, only the
#     versions: block. The first write -- or versions_migrate_legacy, which the
#     upgrade engine calls at its start -- carries that block over unchanged and
#     adds nothing the box did not have (a missing key means "not installed").

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
source ../lib/common.sh

WORK=""
_setup() {
    WORK="$(mktemp -d)"
    CONFIG_FILE="${WORK}/config.yaml"
    export INTACT_VERSIONS_STATE="${WORK}/data/state/versions.yaml"
    cat > "$CONFIG_FILE" <<'YAML'
domain: 192.168.1.1
modules:
  elk:
    enabled: true
project_name: intact
versions:
  elk: '9.4.4'
  iris: v2.4.27
  # The AWS rule pack has no container image; this pins the rule-pack version.
  aws_sigma: '2026.04'
options:
  github_token: ''
YAML
}
_teardown() { [[ -n "$WORK" ]] && rm -rf "$WORK"; WORK=""; unset INTACT_VERSIONS_STATE; }

_record() {  # _record <key> -> the parsed value in the record, or <absent>
    python3 -c "
import yaml
print((yaml.safe_load(open('${INTACT_VERSIONS_STATE}')) or {}).get('$1','<absent>'))"
}

source ../lib/config.sh

test_pin_writes_the_record_and_mirrors_an_old_block() {
    _setup
    local inode; inode="$(stat -c %i "$CONFIG_FILE")"
    assert_true _pin_module_version elk 9.4.5
    assert_eq "9.4.5" "$(_record elk)"
    # While the old block exists, old code on the box reads it: same value there.
    assert_contains "$(cat "$CONFIG_FILE")" "  elk: '9.4.5'"
    assert_eq "$inode" "$(stat -c %i "$CONFIG_FILE")" "config.yaml is mounted by inode"
    assert_true _unpin_module_version elk
    assert_not_contains "$(cat "$CONFIG_FILE")" "  elk: '"
    # No block (a migrated box): a pin never touches config.yaml.
    sed -i '/^versions:/,$d' "$CONFIG_FILE"
    local before; before="$(md5sum < "$CONFIG_FILE")"
    assert_true _pin_module_version elk 9.4.6
    assert_eq "$before" "$(md5sum < "$CONFIG_FILE")"
    _teardown
}

test_first_write_on_an_old_box_carries_its_block_over() {
    _setup
    assert_true _pin_module_version logstash 9.4.5
    assert_eq "9.4.5" "$(_record logstash)"
    assert_eq "v2.4.27" "$(_record iris)" "the old block's pins must not be forgotten"
    assert_eq "2026.04" "$(_record aws_sigma)"
    _teardown
}

test_numeric_looking_value_stays_a_string() {
    # '9.4' unquoted parses as a float, and a float pin reaches docker as
    # "9.4" or "9.400000000000001" depending on the round-trip.
    _setup
    assert_true _pin_module_version newmod 9.4
    assert_eq "str" "$(python3 -c "
import yaml
print(type(yaml.safe_load(open('${INTACT_VERSIONS_STATE}'))['newmod']).__name__)")"
    assert_eq "str" "$(python3 -c "
import yaml
print(type(yaml.safe_load(open('${INTACT_VERSIONS_STATE}'))['aws_sigma']).__name__)")" \
        "a migrated '2026.04' must stay a string too"
    _teardown
}

test_setting_the_value_it_already_has_does_not_rewrite_the_record() {
    _setup
    assert_true _pin_module_version elk 9.4.4
    local before after
    before="$(stat -c %i:%Y "$INTACT_VERSIONS_STATE")"
    sleep 1
    assert_true _pin_module_version elk 9.4.4
    after="$(stat -c %i:%Y "$INTACT_VERSIONS_STATE")"
    assert_eq "$before" "$after" "an already-correct pin must not touch the record"
    _teardown
}

test_empty_or_bad_key_or_value_is_refused() {
    _setup
    assert_false _pin_module_version elk ""
    assert_false _pin_module_version "" 9.4.5
    assert_false _pin_module_version "elk'" 9.4.5
    assert_false _unpin_module_version "a b"
    assert_eq "9.4.4" "$(read_config "['versions']['elk']")"
    _teardown
}

test_unpin_removes_and_an_absent_key_is_a_noop() {
    _setup
    assert_true _unpin_module_version iris
    assert_eq "<absent>" "$(_record iris)"
    assert_eq "9.4.4" "$(_record elk)" "only the named key goes"
    # An undo must tolerate a write that never landed.
    assert_true _unpin_module_version iris
    _teardown
}

test_migrate_legacy_follows_the_block_and_adds_nothing() {
    _setup
    assert_true versions_migrate_legacy
    assert_eq "9.4.4" "$(_record elk)"
    assert_eq "<absent>" "$(_record timesketch)" "a module the box never had stays not installed"
    # Old code still on the box changed the block: while it exists, it wins.
    sed -i "s/elk: '9.4.4'/elk: '1.0.0'/" "$CONFIG_FILE"
    assert_true versions_migrate_legacy
    assert_eq "1.0.0" "$(_record elk)"
    _teardown
}

test_read_config_prefers_the_record_and_falls_back_to_the_block() {
    _setup
    assert_eq "v2.4.27" "$(read_config "['versions']['iris']")" "no record yet: the old block"
    assert_true _pin_module_version iris v2.4.28
    assert_eq "v2.4.28" "$(read_config "['versions']['iris']")"
    _teardown
}

test_a_box_without_any_versions_still_gets_a_record() {
    # A config.yaml with no versions: block is what every box has after the
    # upgrade that stripped it -- pins must keep working there.
    _setup
    printf 'domain: x\n' > "$CONFIG_FILE"
    assert_true _pin_module_version elk 9.4.5
    assert_eq "9.4.5" "$(_record elk)"
    assert_eq "domain: x" "$(cat "$CONFIG_FILE")"
    _teardown
}

run_all_tests; _rc=$?
rm -f "$LOG_FILE"
exit $_rc
