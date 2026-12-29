#!/bin/bash
# lib/upgrade/plan.sh — what is installed, what the package offers, what to do.
#
# The comparator is the sharp edge here. A false "older" verdict lets a real
# downgrade through, and a downgrade is unrecoverable for the modules that
# matter: Elasticsearch refuses to open a data directory written by a newer
# version, and Postgres and OpenSearch forward-migrate their volumes on first
# boot with no way back. So the rule is conservative -- when the comparator
# cannot be sure, it must say "not older" and let the upgrade be refused
# elsewhere, never guess.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
SCRIPT_DIR="$(mktemp -d)"
DOCKER_BIN=docker
source ../lib/common.sh
source ../lib/upgrade/core.sh
source ../lib/upgrade/health/core.sh
source ../lib/upgrade/plan.sh
source ../lib/upgrade/package.sh

log_info()    { echo "[INFO] $*" >> "$LOG_FILE"; }
log_success() { echo "[SUCCESS] $*" >> "$LOG_FILE"; }
log_warn()    { echo "[WARN] $*" >> "$LOG_FILE"; }
log_error()   { echo "[ERROR] $*" >> "$LOG_FILE"; }

_setup() {
    # `X=()` on a `declare -A` array silently converts it to an INDEXED array,
    # after which PLAN_ACTION[elk] evaluates 'elk' as arithmetic and dies under
    # set -u. Re-declare instead of clearing.
    unset PLAN_CURRENT PLAN_TARGET PLAN_ACTION UPKG_VERSIONS
    declare -gA PLAN_CURRENT=() PLAN_TARGET=() PLAN_ACTION=() UPKG_VERSIONS=()
    UPGRADE_ONLY=""; UPGRADE_SKIP=""
    : > "$LOG_FILE"
    # Everything enabled and installed unless a test says otherwise.
    read_config() { echo "True"; }
    _plan_module_enabled() { return 0; }
    # "Cannot tell" by default -- a pin-vs-container drift is real production
    # behavior (plan_build), but exercising it here would mean these tests'
    # PLAN_CURRENT[elk]=9.4.4-style synthetic setups start depending on
    # whatever container actually happens to be running on the machine the
    # suite executes on. A dedicated test overrides this stub explicitly.
    _plan_running_image_tag() { return 1; }
}

# ---------------------------------------------------------------------------
# The comparator
# ---------------------------------------------------------------------------

test_dotted_numeric_versions_compare_correctly() {
    _setup
    assert_true  _version_is_older 9.4.2 9.4.4
    assert_true  _version_is_older 9.4.4 9.5.0
    assert_true  _version_is_older 2.39.5 2.44.0
    assert_false _version_is_older 9.4.4 9.4.2
    assert_false _version_is_older 9.4.4 9.4.4
}

test_component_count_differences_are_handled() {
    # 2.39 vs 2.39.5 -- the missing component is zero, not "greater".
    _setup
    assert_true  _version_is_older 2.39 2.39.5
    assert_false _version_is_older 2.39.5 2.39
    assert_false _version_is_older 2.39 2.39.0
}

test_numeric_components_are_compared_as_numbers_not_strings() {
    # The one that bites: "10" < "9" lexically but 10 > 9 numerically.
    _setup
    assert_true  _version_is_older 9.9.9 9.10.0
    assert_false _version_is_older 9.10.0 9.9.9
    assert_true  _version_is_older 2.9.0 2.44.0
}

test_leading_zero_components_do_not_break_arithmetic() {
    # A bare 08 in $((...)) is an invalid octal literal and aborts the shell;
    # the comparator forces base 10.
    _setup
    assert_true  _version_is_older 2026.04 2026.08
    assert_false _version_is_older 2026.08 2026.04
    assert_true  _version_is_older 1.08.0 1.09.0
}

test_a_leading_v_is_ignored() {
    _setup
    assert_true  _version_is_older v2.4.26 v2.4.27
    assert_false _version_is_older v2.4.27 v2.4.26
    assert_true  _version_is_older v2.4.26 2.4.27
}

test_release_tags_compare_by_date() {
    _setup
    assert_true  _version_is_older intact-20260726 intact-20260809
    assert_false _version_is_older intact-20260809 intact-20260726
    assert_false _version_is_older intact-20260809 intact-20260809
}

test_timesketch_style_date_pins_compare_numerically() {
    _setup
    assert_true  _version_is_older 20260617 20260630
    assert_false _version_is_older 20260630 20260617
}

test_unorderable_versions_are_never_called_older() {
    # 'latest', a branch name, an alpine suffix, a git sha -- none of these
    # have an order. Saying nothing is the safe answer; saying "older" would
    # permit a downgrade.
    _setup
    assert_false _version_is_older latest 9.4.4
    assert_false _version_is_older 9.4.4 latest
    assert_false _version_is_older development intact-20260809
    assert_false _version_is_older 3-management-alpine 4-management-alpine
    assert_false _version_is_older 7.2.11-alpine 7.4.9-alpine
    assert_false _version_is_older "" 9.4.4
    assert_false _version_is_older 9.4.4 ""
}

# ---------------------------------------------------------------------------
# Downgrade refusal
# ---------------------------------------------------------------------------

test_a_downgrade_is_refused() {
    _setup
    PLAN_CURRENT[elk]=9.4.4; PLAN_TARGET[elk]=9.4.2; PLAN_ACTION[elk]=upgrade
    assert_false plan_reject_downgrades
    assert_contains "$(cat "$LOG_FILE")" "DOWNGRADE REFUSED: elk 9.4.4 -> 9.4.2"
}

test_every_downgrading_module_is_named_not_just_the_first() {
    # An operator who fixes only the module they were told about and re-runs
    # gets refused again. Name them all in one pass.
    _setup
    PLAN_CURRENT[elk]=9.4.4;    PLAN_TARGET[elk]=9.4.2;    PLAN_ACTION[elk]=upgrade
    PLAN_CURRENT[portainer]=2.39.5; PLAN_TARGET[portainer]=2.39.2; PLAN_ACTION[portainer]=upgrade
    assert_false plan_reject_downgrades
    assert_contains "$(cat "$LOG_FILE")" "elk 9.4.4 -> 9.4.2"
    assert_contains "$(cat "$LOG_FILE")" "portainer 2.39.5 -> 2.39.2"
}

test_a_genuine_upgrade_is_not_refused() {
    _setup
    PLAN_CURRENT[elk]=9.4.2; PLAN_TARGET[elk]=9.4.4; PLAN_ACTION[elk]=upgrade
    assert_true plan_reject_downgrades
}

test_modules_not_being_upgraded_are_not_downgrade_checked() {
    # A skipped or no-op module's target is irrelevant; checking it would
    # refuse the whole run over a module nothing is going to touch.
    _setup
    PLAN_CURRENT[elk]=9.4.4; PLAN_TARGET[elk]=9.4.2; PLAN_ACTION[elk]="skip:disabled in config.yaml"
    assert_true plan_reject_downgrades
}

# ---------------------------------------------------------------------------
# plan_build
# ---------------------------------------------------------------------------

test_same_version_is_a_noop() {
    _setup
    UPKG_VERSIONS[elk]=9.4.4; PLAN_CURRENT[elk]=9.4.4
    plan_build
    assert_contains "${PLAN_ACTION[elk]}" "noop"
}

test_a_module_absent_from_the_box_is_an_install() {
    _setup
    UPKG_VERSIONS[elk]=9.4.4; PLAN_CURRENT[elk]=""
    plan_build
    assert_eq "${PLAN_ACTION[elk]}" "install"
}

test_an_always_installed_module_absent_from_the_box_is_an_upgrade() {
    # An "install" row is optional and unticked in the dashboard of the release
    # being upgraded from, so a box predating Presidio would skip it.
    _setup
    UPKG_VERSIONS[presidio]=2.2.364; PLAN_CURRENT[presidio]=""
    plan_build
    assert_eq "${PLAN_ACTION[presidio]}" "upgrade"
}

test_presidio_follows_intact_through_only() {
    # The old dashboard's --only never names a module it has not heard of.
    _setup
    UPKG_VERSIONS[intact]=intact-20261008; PLAN_CURRENT[intact]=intact-20261005
    UPKG_VERSIONS[presidio]=2.2.364; PLAN_CURRENT[presidio]=""
    UPGRADE_ONLY="intact,velociraptor"
    plan_build
    assert_eq "${PLAN_ACTION[presidio]}" "upgrade"
}

# Timesketch 20261014 reads our .plaso files with its own Plaso >= 20260720,
# which cannot read a .plaso made by an older Plaso: Plaso must move first,
# must come along with Timesketch, and Timesketch must not move without it.
test_plaso_is_upgraded_before_timesketch() {
    _setup
    local i p=-1 t=-1
    for i in "${!UPGRADE_ORDER[@]}"; do
        [[ "${UPGRADE_ORDER[$i]}" == plaso ]] && p=$i
        [[ "${UPGRADE_ORDER[$i]}" == timesketch ]] && t=$i
    done
    assert_true test "$p" -ge 0 -a "$p" -lt "$t"
}

test_plaso_follows_timesketch_through_only() {
    _setup
    _plan_module_enabled() { return 0; }
    UPKG_VERSIONS[timesketch]=20261014; PLAN_CURRENT[timesketch]=20260630
    UPKG_VERSIONS[plaso]=20260720; PLAN_CURRENT[plaso]=20260512
    UPGRADE_ONLY="timesketch"
    plan_build
    assert_eq "${PLAN_ACTION[plaso]}" "upgrade"
}

test_timesketch_waits_for_a_plaso_that_failed() {
    _setup
    UPGRADE_FAILED=(); UPGRADE_ROLLED_BACK=()
    assert_false _u_failed_requirement timesketch
    UPGRADE_ROLLED_BACK=("plaso — health gate (rc=1); restored to 20260512")
    assert_eq "$(_u_failed_requirement timesketch)" "plaso"
    UPGRADE_ROLLED_BACK=("plasoish — not plaso")
    assert_false _u_failed_requirement timesketch
    UPGRADE_ROLLED_BACK=(); UPGRADE_FAILED=("plaso")
    assert_eq "$(_u_failed_requirement timesketch)" "plaso"
    assert_false _u_failed_requirement elk
}

test_presidio_stays_out_of_a_run_without_intact() {
    _setup
    UPKG_VERSIONS[presidio]=2.2.364; PLAN_CURRENT[presidio]=""
    UPGRADE_ONLY="velociraptor"
    plan_build
    assert_contains "${PLAN_ACTION[presidio]}" "excluded by --only"
}

_presidio_plan() {   # <docker images output> <docker exit code> -> the planned action
    FAKE_OUT="$1" FAKE_RC="$2"
    _setup
    UPKG_VERSIONS[presidio]=2.2.366; PLAN_CURRENT[presidio]=2.2.366
    UPKG_VERSIONS[elk]=9.6.0;        PLAN_CURRENT[elk]=9.6.0
    _fake_docker() { echo "$*" >> "$LOG_FILE"; printf '%s' "$FAKE_OUT"; return "$FAKE_RC"; }
    DOCKER_BIN=_fake_docker
    plan_build
    DOCKER_BIN=docker
}

test_presidio_comes_back_when_its_image_is_missing() {
    _presidio_plan "" 0
    assert_eq "${PLAN_ACTION[presidio]}" "upgrade"
    assert_contains "$(cat "$LOG_FILE")" "images -q intact-presidio:2.2.366"
    assert_contains "${PLAN_ACTION[elk]}" "noop"
}

test_presidio_with_its_image_is_a_noop() {
    _presidio_plan "0fa1b2c3" 0
    assert_contains "${PLAN_ACTION[presidio]}" "noop"
}

test_no_answer_from_docker_is_not_a_missing_image() {
    _presidio_plan "" 1
    assert_contains "${PLAN_ACTION[presidio]}" "noop"
}

test_a_module_absent_from_the_package_is_skipped() {
    _setup
    PLAN_CURRENT[volweb]=3.16.0
    plan_build
    assert_contains "${PLAN_ACTION[volweb]}" "not in this package"
}

test_intact_is_never_a_noop_when_the_package_carries_it() {
    # A rolling tag can map to different commits, and skipping intact would
    # leave the box on the old backend code while every other module moved.
    _setup
    UPKG_VERSIONS[intact]=intact-20260809; PLAN_CURRENT[intact]=intact-20260809
    plan_build
    assert_eq "${PLAN_ACTION[intact]}" "upgrade"
}

test_velociraptor_is_never_a_noop_when_the_package_carries_it() {
    # Its image bakes our artifacts under upstream's tag: same version on both
    # sides, different content. Planned noop, the asset is never fetched
    # (2026-11-16: an upgraded box had no Generic.Intact.RunScript).
    _setup
    UPKG_VERSIONS[velociraptor]=0.77.3; PLAN_CURRENT[velociraptor]=0.77.3
    plan_build
    assert_eq "${PLAN_ACTION[velociraptor]}" "upgrade"
    assert_contains "${PLAN_NOTE[velociraptor]}" "always re-applied"
}

test_only_without_velociraptor_still_leaves_it_alone() {
    _setup
    UPKG_VERSIONS[velociraptor]=0.77.3; PLAN_CURRENT[velociraptor]=0.77.3
    UPKG_VERSIONS[elk]=9.4.5; PLAN_CURRENT[elk]=9.4.4
    UPGRADE_ONLY="elk"
    plan_build
    assert_contains "${PLAN_ACTION[velociraptor]}" "excluded by --only"
}

test_only_restricts_the_set() {
    _setup
    UPKG_VERSIONS[elk]=9.4.5; PLAN_CURRENT[elk]=9.4.4
    UPKG_VERSIONS[iris]=v2.4.28; PLAN_CURRENT[iris]=v2.4.27
    UPGRADE_ONLY="elk"
    plan_build
    assert_eq "${PLAN_ACTION[elk]}" "upgrade"
    assert_contains "${PLAN_ACTION[iris]}" "excluded by --only"
}

test_skip_removes_from_the_set() {
    _setup
    UPKG_VERSIONS[elk]=9.4.5; PLAN_CURRENT[elk]=9.4.4
    UPKG_VERSIONS[iris]=v2.4.28; PLAN_CURRENT[iris]=v2.4.27
    UPGRADE_SKIP="elk"
    plan_build
    assert_contains "${PLAN_ACTION[elk]}" "excluded by --skip"
    assert_eq "${PLAN_ACTION[iris]}" "upgrade"
}

test_only_does_not_accidentally_match_a_substring() {
    # ",elk," inside ",velociraptor," must not match. The membership test is
    # comma-delimited for exactly this reason.
    _setup
    UPKG_VERSIONS[velociraptor]=0.77.1; PLAN_CURRENT[velociraptor]=0.76.6
    UPGRADE_ONLY="elk"
    plan_build
    assert_contains "${PLAN_ACTION[velociraptor]}" "excluded by --only"
}

test_a_disabled_module_is_skipped() {
    _setup
    _plan_module_enabled() { return 1; }
    UPKG_VERSIONS[elk]=9.4.5; PLAN_CURRENT[elk]=9.4.4
    plan_build
    assert_contains "${PLAN_ACTION[elk]}" "disabled in config.yaml"
}

test_a_module_with_no_enabled_key_defaults_to_enabled() {
    # Older config.yaml files predate several of these keys; defaulting them
    # off would silently skip a real upgrade.
    _setup
    read_config() { echo ""; }
    unset -f _plan_module_enabled
    source ../lib/upgrade/plan.sh
    read_config() { echo ""; }
    assert_true _plan_module_enabled elk
    read_config() { echo "None"; }
    assert_true _plan_module_enabled elk
    read_config() { echo "False"; }
    assert_false _plan_module_enabled elk
}

test_work_count_counts_only_real_work() {
    _setup
    PLAN_ACTION[elk]=upgrade
    PLAN_ACTION[iris]=install
    PLAN_ACTION[volweb]="noop:already at 3.16.0"
    PLAN_ACTION[portainer]="skip:disabled in config.yaml"
    assert_eq "$(plan_work_count)" "2"
}

test_intact_is_first_in_the_upgrade_order() {
    # It carries the new backend code, the sidecar compose files and the
    # config.yaml merge every later module reads its pins from.
    _setup
    assert_eq "${UPGRADE_ORDER[0]}" "intact"
}

test_every_module_in_the_order_has_a_pin_source() {
    # A module with no pin source reads as "not installed" forever and would
    # be reinstalled on every single upgrade.
    _setup
    local m
    for m in "${UPGRADE_ORDER[@]}"; do
        assert_ne "${_PIN_SOURCE[$m]:-}" "" "pin source for ${m}"
    done
}

# ---------------------------------------------------------------------------
# plan_image_tars — the sizing input. It got three things wrong, each of which
# pushed the estimate a different way, and the two errors happened to point in
# opposite directions so neither showed up as an obviously silly number.
# ---------------------------------------------------------------------------

_pkg_setup() {   # build a fake extracted package under UPKG_DIR
    UPKG_DIR="$(mktemp -d)"
    mkdir -p "${UPKG_DIR}/images" "${UPKG_DIR}/manifests"
}
_pkg_teardown() { [[ "${UPKG_DIR:-}" == /tmp/* ]] && rm -rf "$UPKG_DIR"; }

_sidecar() {     # <module> <img>:<size> ...
    local mod="$1"; shift
    local imgs="" sizes="" pair
    for pair in "$@"; do
        imgs="${imgs:+${imgs}, }\"${pair%%:*}\""
        sizes="${sizes:+${sizes}, }\"${pair%%:*}\": ${pair##*:}"
    done
    printf '{"contents": {"images": [%s], "image_sizes": {%s}}}\n' "$imgs" "$sizes" \
        > "${UPKG_DIR}/manifests/${mod}.json"
}

test_image_tars_counts_only_planned_modules() {
    _setup; _pkg_setup
    : > "${UPKG_DIR}/images/elk-1.tar"; : > "${UPKG_DIR}/images/iris-1.tar"
    _sidecar elk  "elk-1.tar:1000"
    _sidecar iris "iris-1.tar:9000"
    PLAN_ACTION[elk]="upgrade"
    PLAN_ACTION[iris]="noop"
    local out; out="$(plan_image_tars)"
    assert_contains "$out" "elk-1.tar" "the planned module must be counted"
    assert_not_contains "$out" "iris-1.tar" \
        "a module the plan skips must not demand headroom"
    _pkg_teardown
}

test_image_tars_uses_the_size_the_sidecar_records() {
    _setup; _pkg_setup
    : > "${UPKG_DIR}/images/elk-1.tar"     # zero bytes on disk
    _sidecar elk "elk-1.tar:1234567"
    PLAN_ACTION[elk]="upgrade"
    assert_contains "$(plan_image_tars)" "1234567" \
        "the CI-recorded size, not the placeholder on disk"
}

test_image_tars_falls_back_to_every_tar_without_sidecars() {
    _setup; _pkg_setup
    # A legacy single bundle has no manifests/ at all. Over-estimating is the
    # safe direction, so it counts everything loadable.
    printf 'x' > "${UPKG_DIR}/images/a.tar"
    printf 'x' > "${UPKG_DIR}/images/b.tar"
    _tar_is_docker_image() { return 0; }
    local out; out="$(plan_image_tars)"
    assert_contains "$out" "a.tar" "legacy fallback must count everything"
    assert_contains "$out" "b.tar" "legacy fallback must count everything"
    _pkg_teardown
}

test_image_tars_ignores_a_non_docker_data_tar() {
    _setup; _pkg_setup
    printf 'x' > "${UPKG_DIR}/images/aws_sigma-1.tar"
    # The SIGMA rule pack is streamed into /opt/sigma-rules, never docker
    # loaded, so budgeting for its layers is pure over-count.
    _tar_is_docker_image() { [[ "$1" != *aws_sigma* ]]; }
    assert_not_contains "$(plan_image_tars)" "aws_sigma" \
        "a plain data tar never enters the docker store"
    _pkg_teardown
}

test_image_tars_counts_a_tar_gz_backend_image() {
    _setup; _pkg_setup
    printf 'x' > "${UPKG_DIR}/images/intact-backend-t.tar.gz"
    _tar_is_docker_image() { return 0; }
    assert_contains "$(plan_image_tars)" "intact-backend-t.tar.gz" \
        "the .tar.gz form _intact_ensure_image accepts was sized at zero"
    _pkg_teardown
}

# ---------------------------------------------------------------------------
# plan_check_memory — advisory only. The two asserts that matter are that it
# cannot fail a run and cannot fail a run *in the dashboard*.
# ---------------------------------------------------------------------------

test_memory_preflight_never_returns_nonzero() {
    _setup
    PLAN_LARGEST_TAR=1600000000        # the customer's kibana tar
    assert_true plan_check_memory
    PLAN_LARGEST_TAR=0                 # nothing to load
    assert_true plan_check_memory
}

test_memory_preflight_never_logs_an_error_line() {
    _setup
    # upgrade_launcher.py maps any [ERROR] line to run status `failed`, so an
    # error here would mark a healthy customer upgrade as failed in the UI even
    # though this check never blocks. That is why it is log_warn throughout.
    PLAN_LARGEST_TAR=999999999999      # guarantees the warning path
    plan_check_memory
    assert_not_contains "$(cat "$LOG_FILE")" "[ERROR]" \
        "plan_check_memory must never log at error level"
}

test_memory_preflight_is_silent_when_nothing_will_be_loaded() {
    _setup
    PLAN_LARGEST_TAR=0
    plan_check_memory
    assert_not_contains "$(cat "$LOG_FILE")" "Memory looks tight" \
        "no images to load means nothing to warn about"
}

test_memory_preflight_warns_when_the_largest_tar_exceeds_available() {
    _setup
    PLAN_LARGEST_TAR=999999999999
    _plan_stack_memory() { return 0; }
    plan_check_memory
    assert_contains "$(cat "$LOG_FILE")" "Memory looks tight" \
        "a tar larger than available memory is the whole point"
}

test_memory_preflight_does_not_suggest_stopping_a_module_it_will_upgrade() {
    _setup
    PLAN_LARGEST_TAR=999999999999
    PLAN_ACTION[elk]="upgrade"
    _plan_stack_memory() { printf 'elk\t9999999999\n'; }
    plan_check_memory
    assert_not_contains "$(cat "$LOG_FILE")" "modules/elk/docker-compose.yaml stop" \
        "the module brings its own stack down -- suggesting it is noise"
}

test_memory_preflight_names_a_stack_worth_stopping() {
    _setup
    PLAN_LARGEST_TAR=999999999999
    PLAN_ACTION[timesketch]="noop"
    _plan_stack_memory() { printf 'timesketch\t4100000000\n'; }
    plan_check_memory
    local log; log="$(cat "$LOG_FILE")"
    assert_contains "$log" "timesketch" "name the heaviest stack"
    assert_contains "$log" "docker compose" "and give a runnable command"
}

# ---------------------------------------------------------------------------
# Disk refusal after extraction. plan_check_disk measures with the run's own
# scratch on disk, and the EXIT trap deletes that scratch, so `df` afterwards
# showed 24G on a box the check had just called 1G. Observed 2026-10-26.
# ---------------------------------------------------------------------------

# The stubs below replace real functions in this one shell, so every other
# test would inherit them. Keep the real ones to put back.
eval "$(declare -f _free_gb        | sed '1s/^_free_gb/_real_free_gb/')"
eval "$(declare -f plan_image_tars | sed '1s/^plan_image_tars/_real_plan_image_tars/')"
_disk_teardown() {
    eval "$(declare -f _real_free_gb        | sed '1s/^_real_free_gb/_free_gb/')"
    eval "$(declare -f _real_plan_image_tars | sed '1s/^_real_plan_image_tars/plan_image_tars/')"
    DOCKER_BIN=docker
}

_disk_setup() {   # a refusal: 1G free, one 4G tar to load
    _setup
    _free_gb() { echo 1; }
    plan_image_tars() { printf '/x/elk.tar\t4000000000\n'; }
    DOCKER_BIN=false
    UPKG_SCRATCH=""; UPKG_UNWRAP=""; UPKG_DEFERRED=""
}

test_disk_refusal_names_the_space_its_own_scratch_holds() {
    _disk_setup
    local work; work="$(mktemp -d -p "${SCRIPT_DIR}")"
    # Sparse: du -b counts the apparent size, so no real 2G is written.
    truncate -s 2G "${work}/big.tar"
    UPKG_SCRATCH=" ${work}"
    assert_false plan_check_disk
    local log; log="$(cat "$LOG_FILE")"
    assert_contains "$log" "Not enough disk: 1G free"
    assert_contains "$log" "2G of the used space is this upgrade's own extracted package" \
        "the operator must learn why df later disagrees"
    rm -rf "$work"
    _disk_teardown
}

test_disk_refusal_without_scratch_does_not_mention_it() {
    # An already-extracted --package-dir run has no scratch of its own.
    _disk_setup
    assert_false plan_check_disk
    assert_not_contains "$(cat "$LOG_FILE")" "own extracted package" \
        "zero scratch is not worth a line"
    _disk_teardown
}

test_scratch_size_ignores_paths_that_are_gone() {
    _setup
    UPKG_SCRATCH=" ${SCRIPT_DIR}/data/tmp/upgrade-pkg-gone"
    assert_eq "$(_plan_scratch_gb)" "0"
}

# ---------------------------------------------------------------------------
# upkg_release_unwrap -- the unwrap copy duplicates the operator's wrapper
# tar, so it goes as soon as extraction is done. That copy was 7.3G of the
# 23G the run above held when it refused.
# ---------------------------------------------------------------------------

_unwrap_setup() {
    _setup
    UPKG_DEFERRED=""; UPKG_LOOSE_MANIFEST=""
    mkdir -p "${SCRIPT_DIR}/data/tmp"
    UNWRAP="$(mktemp -d -p "${SCRIPT_DIR}/data/tmp" upgrade-unwrap-XXXXXX)"
    PKG="$(mktemp -d -p "${SCRIPT_DIR}/data/tmp" upgrade-pkg-XXXXXX)"
    : > "${UNWRAP}/intact-test-elk.tar.gz"
    printf '{}' > "${UNWRAP}/intact-test.manifest.json"
    UPKG_UNWRAP=" ${UNWRAP}"
    UPKG_SCRATCH=" ${UNWRAP} ${PKG}"
}
_unwrap_teardown() { rm -rf "$UNWRAP" "$PKG"; UPKG_DEFERRED=""; }

test_unwrap_dir_is_deleted_after_extraction() {
    _unwrap_setup
    UPKG_LOOSE_MANIFEST="${UNWRAP}/intact-test.manifest.json"
    upkg_release_unwrap
    assert_false test -e "$UNWRAP"
    assert_true  test -d "$PKG"           # the extracted tree is what the run uses
    assert_not_contains "$UPKG_SCRATCH" "$UNWRAP" "a deleted dir is no longer scratch"
    assert_contains     "$UPKG_SCRATCH" "$PKG"   "the extracted tree is still cleaned up at exit"
    assert_eq "$UPKG_UNWRAP" ""
    assert_eq "$UPKG_LOOSE_MANIFEST" "" "must not point at a deleted file"
    _unwrap_teardown
}

test_unwrap_dir_is_kept_in_lazy_mode() {
    # Deferred modules extract from the unwrap dir at their own turn.
    _unwrap_setup
    UPKG_DEFERRED="elk=${UNWRAP}/intact-test-elk.tar.gz"
    upkg_release_unwrap
    assert_true test -f "${UNWRAP}/intact-test-elk.tar.gz"
    assert_contains "$UPKG_SCRATCH" "$UNWRAP" "upkg_cleanup still removes it at exit"
    _unwrap_teardown
}

test_unwrap_release_is_a_noop_without_a_wrapper() {
    # A directory --package has no unwrap dir; nothing may be touched.
    _unwrap_setup
    UPKG_UNWRAP=""
    upkg_release_unwrap
    assert_true test -d "$UNWRAP"
    assert_contains "$UPKG_SCRATCH" "$UNWRAP"
    _unwrap_teardown
}

# _upkg_free_unwrapped_asset -- each unwrapped asset goes as soon as it is
# extracted. Freeing them only at the end left the whole copy on disk beside
# the growing tree, and that peak filled a 61G box mid-extraction.

test_an_extracted_unwrapped_asset_is_deleted() {
    _unwrap_setup
    _upkg_free_unwrapped_asset "${UNWRAP}/intact-test-elk.tar.gz"
    assert_false test -e "${UNWRAP}/intact-test-elk.tar.gz"
    assert_true  test -f "${UNWRAP}/intact-test.manifest.json"
    _unwrap_teardown
}

test_an_asset_outside_the_unwrap_dir_is_never_deleted() {
    # A directory --package is the operator's media, often the only copy.
    _unwrap_setup
    local media; media="$(mktemp -d)"
    : > "${media}/intact-test-elk.tar.gz"
    _upkg_free_unwrapped_asset "${media}/intact-test-elk.tar.gz"
    assert_true test -f "${media}/intact-test-elk.tar.gz"
    rm -rf "$media"
    _unwrap_teardown
}

test_no_asset_is_deleted_without_a_wrapper() {
    _unwrap_setup
    UPKG_UNWRAP=""
    _upkg_free_unwrapped_asset "${UNWRAP}/intact-test-elk.tar.gz"
    assert_true test -f "${UNWRAP}/intact-test-elk.tar.gz"
    _unwrap_teardown
}

run_all_tests; _rc=$?
rm -f "$LOG_FILE"; rm -rf "$SCRIPT_DIR"
exit $_rc
