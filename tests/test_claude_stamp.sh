#!/bin/bash
# The Claude Code mount stamp (lib/config.sh _stamp_host_claude_paths): the
# operator's version-free ~/.local/share/claude on the host, created before
# Claude Code is installed; inside the backend container (a dashboard upgrade,
# no operator home) a good earlier stamp is kept, never replaced by the
# placeholder. The backend's secrets dir is created private.
#
# getent and su are faked; the "host" is a temp dir.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
source ../lib/common.sh
source ../lib/config.sh
log_info() { :; }; log_warn() { :; }

GETENT_HOME=""
getent() { [[ -n "$GETENT_HOME" ]] && echo "op:x:1000:1000::${GETENT_HOME}:/bin/bash"; [[ -n "$GETENT_HOME" ]]; }
# `su - op -c 'mkdir -p ~/.local/share/claude'`, as the operator
su() { [[ -n "$GETENT_HOME" ]] && HOME="$GETENT_HOME" bash -c "${4:-}"; }

_fresh() {
    SCRIPT_DIR="$(mktemp -d)"; GETENT_HOME=""
    ENV="${SCRIPT_DIR}/backend.env"; : > "$ENV"
}
_env() { sed -n "s/^$1=//p" "$ENV" | tail -1; }

test_on_the_host_the_version_free_root_is_stamped_even_before_install() {
    _fresh; GETENT_HOME="$(mktemp -d)"
    _stamp_host_claude_paths "$ENV"
    assert_eq "$(_env INTACT_HOST_CLAUDE_PKG)" "${GETENT_HOME}/.local/share/claude"
    assert_true test -d "${GETENT_HOME}/.local/share/claude"
}

test_the_secrets_dir_is_private() {
    _fresh
    _stamp_host_claude_paths "$ENV"
    assert_eq "$(stat -c %a "${SCRIPT_DIR}/modules/backend/secrets")" "700"
}

test_a_good_earlier_stamp_is_never_replaced_by_the_placeholder() {
    _fresh
    printf 'INTACT_HOST_CLAUDE_PKG=/home/op/.local/share/claude\n' > "$ENV"
    _stamp_host_claude_paths "$ENV"
    assert_eq "$(_env INTACT_HOST_CLAUDE_PKG)" "/home/op/.local/share/claude"
}

test_nothing_known_falls_back_to_the_placeholder() {
    _fresh
    _stamp_host_claude_paths "$ENV"
    assert_eq "$(_env INTACT_HOST_CLAUDE_PKG)" "${SCRIPT_DIR}/data/agentic_cli/host-pkg"
}

run_all_tests; _rc=$?
exit $_rc
