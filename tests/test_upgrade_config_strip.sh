#!/bin/bash
# An intact-20261118 box (on customers) through the config.yaml cleanup.
#
# That release keeps its installed versions in config.yaml's versions: block,
# next to modules.<m>.id / password lines. This release keeps versions in the
# box record (data/state/versions.yaml) and config.yaml only for operator
# choices. The upgrade must:
#   * create the record from the block at engine start (plan_current_versions),
#     with exactly the block's versions -- but not on --plan / --dry-run;
#   * keep the block through the pre-swap migrations: the old backend, still
#     running then, rewrites versions.backend there and spins without it;
#   * strip it (schema 3 -> 4) only in the post-swap step, and only once no
#     password is left that the stores might not hold;
#   * edit config.yaml in place (the backend mounts it by inode).

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
source ../lib/common.sh
source ../lib/config.sh
source ../lib/upgrade/plan.sh
source ../lib/upgrade/intact/config.sh
source ../lib/upgrade/intact/assets.sh
source ../lib/upgrade/intact/tree.sh
UPGRADE_ORDER=()   # plan_current_versions: only its engine-start hook, no docker

# config_strip_moved_fields is lib/config.sh's (another change). Until it is
# there, a stand-in with the contract: in place, versions block with its
# comments, project_name, and every modules.<m>.id/api_id/password/api_password.
if ! declare -F config_strip_moved_fields >/dev/null; then
    config_strip_moved_fields() {
        python3 - "$CONFIG_FILE" <<'PY'
import re, sys
p = sys.argv[1]; out = []; skip = False
for ln in open(p).readlines():
    if re.match(r"^\S", ln) and not ln.startswith("#"):
        skip = bool(re.match(r"^(versions|project_name)\s*:", ln))
    elif re.match(r"^\s+(id|api_id|password|api_password)\s*:", ln):
        continue
    if not skip:
        out.append(ln)
open(p, "w").write("".join(out))
PY
    }
fi

WORK=""
_old_box() {
    WORK="$(mktemp -d)"
    CONFIG_FILE="${WORK}/config.yaml"
    SCRIPT_DIR="$WORK"
    export INTACT_VERSIONS_STATE="${WORK}/data/state/versions.yaml"
    # Every box has its rendered module .env files; the strip saves each admin
    # name there before it drops the config.yaml id (and keeps the id if it can't).
    local m; for m in elk velociraptor iris timesketch volweb backend; do
        mkdir -p "${WORK}/modules/${m}" && : > "${WORK}/modules/${m}/.env"; done
    cat > "$CONFIG_FILE" <<'YAML'
schema_version: 3
first_login: false
domain: 10.0.0.5
project_name: intact
modules:
  elk:
    enabled: true
    id: elastic
    password: 'live-elastic-pw'
  velociraptor:
    enabled: true
    id: admin
    api_id: api
    password: ''
    api_password: ''
  # Operator note that must survive.
  iris:
    enabled: false
    id: administrator
    password: ''
options:
  github_token: ''
versions:
  # The platform
  backend: intact-20261118
  elk: '9.5.6'
  velociraptor: 0.76.5
YAML
}
_teardown() { rm -rf "$WORK"; WORK=""; unset INTACT_VERSIONS_STATE; }
_record() { python3 -c "
import yaml; print((yaml.safe_load(open('${INTACT_VERSIONS_STATE}')) or {}).get('$1','<absent>'))"; }
_cfg() { python3 -c "
import yaml; d=yaml.safe_load(open('${CONFIG_FILE}')) or {}
for k in '$1'.split('.'):
    d = d.get(k, '<absent>') if isinstance(d, dict) else '<absent>'
print(d)"; }

test_plan_and_dry_run_create_no_record() {
    _old_box
    UPGRADE_PLAN_TAG=intact-new UPGRADE_DRY_RUN=0 plan_current_versions
    UPGRADE_PLAN_TAG="" UPGRADE_DRY_RUN=1 plan_current_versions
    assert_false test -e "$INTACT_VERSIONS_STATE"
    assert_eq "intact-20261118" "$(read_config "['versions']['backend']")" "the block is still read"
    _teardown
}

test_an_old_box_through_the_whole_cleanup() {
    _old_box
    local inode; inode="$(stat -c %i "$CONFIG_FILE")"

    # Engine start.
    UPGRADE_PLAN_TAG="" UPGRADE_DRY_RUN=0 plan_current_versions
    assert_eq "intact-20261118" "$(_record backend)"
    assert_eq "9.5.6" "$(_record elk)"
    assert_eq "0.76.5" "$(_record velociraptor)"
    assert_eq "<absent>" "$(_record iris)" "a module the box never had stays not installed"

    # Pre-swap: the merge pins the record; the block stays for the old backend.
    assert_true _intact_config_migrations
    assert_true _pin_module_version backend intact-new
    assert_eq "3" "$(_cfg schema_version)"
    assert_eq "intact-new" "$(_cfg versions.backend)" "old code still running here sees the same pin"
    assert_eq "intact-new" "$(read_config "['versions']['backend']")"

    # Old code changes the block behind the record's back (an --only run, a
    # rollback): the next engine start takes the block.
    sed -i "s/^  elk: '9.5.6'/  elk: '9.5.5'/" "$CONFIG_FILE"
    assert_true versions_migrate_legacy
    assert_eq "9.5.5" "$(_record elk)" "the block wins while it exists"
    sed -i "s/^  elk: '9.5.5'/  elk: '9.5.6'/" "$CONFIG_FILE"
    assert_true versions_migrate_legacy
    inode="$(stat -c %i "$CONFIG_FILE")"   # sed -i above made a new file; the code must not

    # Post-swap, a password not stored yet: everything else goes, it stays.
    assert_true _intact_config_migrations "$_CONFIG_SCHEMA_TARGET"
    assert_eq "4" "$(_cfg schema_version)"
    assert_eq "live-elastic-pw" "$(_cfg modules.elk.password)" "never the only copy"
    assert_eq "<absent>" "$(_cfg versions)"

    # _u_creds_after_all stored and blanked it; the next strip removes the line.
    assert_true blank_config_passwords
    assert_true config_strip_moved_fields
    assert_eq "4" "$(_cfg schema_version)"
    assert_eq "<absent>" "$(_cfg versions)"
    assert_eq "<absent>" "$(_cfg project_name)"
    assert_eq "<absent>" "$(_cfg modules.elk.id)"
    assert_eq "ELASTIC_USER=elastic" "$(grep '^ELASTIC_USER=' "${WORK}/modules/elk/.env")" "the name moved, not lost"
    assert_eq "<absent>" "$(_cfg modules.velociraptor.api_id)"
    assert_eq "<absent>" "$(_cfg modules.elk.password)"
    assert_eq "True" "$(_cfg modules.elk.enabled)"
    assert_contains "$(cat "$CONFIG_FILE")" "# Operator note that must survive."
    assert_eq "intact-new" "$(_record backend)"
    assert_eq "9.5.6" "$(_record elk)"
    assert_eq "$inode" "$(stat -c %i "$CONFIG_FILE")" "config.yaml is mounted by inode"

    # A re-run is a no-op.
    cp "$CONFIG_FILE" "${WORK}/once"
    assert_true _intact_config_migrations "$_CONFIG_SCHEMA_TARGET"
    assert_eq "$(cat "${WORK}/once")" "$(cat "$CONFIG_FILE")"
    _teardown
}

test_the_strip_runs_after_the_swap_and_the_password_step() {
    local f=../lib/upgrade/intact/intact.sh commit creds strip pre
    commit="$(grep -n 'u_end intact rollback' "$f" | cut -d: -f1)"
    creds="$(grep -n '^ *_u_creds_after_all$' "$f" | cut -d: -f1)"
    strip="$(grep -n '_intact_config_migrations "\$_CONFIG_SCHEMA_TARGET"' "$f" | cut -d: -f1)"
    pre="$(grep -n 'u_do "apply config.yaml schema migrations" -- _intact_config_migrations$' "$f" | cut -d: -f1)"
    assert_true test -n "$commit" -a -n "$creds" -a -n "$strip" -a -n "$pre"
    assert_true test "$pre" -lt "$commit"
    assert_true test "$creds" -gt "$commit"
    assert_true test "$strip" -gt "$creds"
}

# The box's versions.yaml (what a later install.sh seeds from) becomes the
# target's; the old one is kept for the rollback.
test_versions_yaml_follows_the_release() {
    _old_box
    local pkg="${WORK}/pkg" snap="${WORK}/snap"
    mkdir -p "$pkg"
    printf "backend: 'intact-old'\n" > "${WORK}/versions.yaml"
    printf "backend: 'intact-new'\n" > "${pkg}/versions.yaml"
    _INTACT_SIDECAR_SNAP="$snap"
    assert_true _intact_mirror_versions_yaml "$pkg"
    assert_eq "backend: 'intact-new'" "$(cat "${WORK}/versions.yaml")"
    assert_eq "backend: 'intact-old'" "$(cat "${snap}/files/versions.yaml")"
    rm -f "${pkg}/versions.yaml"
    assert_true _intact_mirror_versions_yaml "$pkg"   # legacy package: left alone
    assert_eq "backend: 'intact-new'" "$(cat "${WORK}/versions.yaml")"
    _INTACT_SIDECAR_SNAP=""
    _teardown
}

run_all_tests; _rc=$?
rm -f "$LOG_FILE"
exit $_rc
