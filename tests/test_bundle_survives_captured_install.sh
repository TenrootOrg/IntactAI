#!/bin/bash
# The extracted dependency bundle must live until the installer itself exits.
# install_dependencies_from_package captures _apt_install_from_bundle in $( ).
# That subshell armed an EXIT trap chained to "the previous one" -- and inside
# $( ) bash's `trap -p` shows the PARENT's traps -- so the parent's args cleanup
# ran when the subshell ended and deleted data/tmp/system-bundle-pkg. The Docker
# step then found no ubuntu-version marker and a fresh install of
# intact-20261216 aborted (2026-12-16).

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

# Prints "after-capture:<yes|no>" from inside the fake installer, then
# "after-exit:<yes|no>" once it has exited.
_installer_like() {
    local root; root="$(mktemp -d)"
    local bundle="$root/data/tmp/system-bundle-pkg/system-bundle"
    mkdir -p "$bundle" "$root/bin"
    echo 24.04 > "$bundle/ubuntu-version"
    printf '#!/bin/sh\nexit 0\n' > "$root/bin/apt-get"; chmod +x "$root/bin/apt-get"
    PATH="$root/bin:$PATH" SCRIPT_DIR="$root" BUNDLE="$bundle" bash -c '
        set -u
        LOG_FILE=/dev/null
        source ../lib/common.sh; source ../lib/args.sh; source ../lib/deps.sh
        _INTACT_BUNDLE_APT_LIST="$SCRIPT_DIR/intact-system-bundle.list"
        wait_for_dpkg_lock() { return 0; }
        INTACT_UNWRAP_DIRS=()              # as parse_install_args sets it
        _args_arm_exit_cleanup
        _bundle_list_arm_exit
        out="$(_apt_install_from_bundle "$BUNDLE" python3-pip 2>&1)"
        [[ -f "$BUNDLE/ubuntu-version" ]] && echo after-capture:yes || echo after-capture:no
        : > "$_INTACT_BUNDLE_APT_LIST"     # as if a later step were killed mid-apt
    '
    [[ -d "$root/data/tmp/system-bundle-pkg" ]] && echo after-exit:yes || echo after-exit:no
    [[ -e "$root/intact-system-bundle.list" ]] && echo list-left:yes || echo list-left:no
    rm -rf "$root"
}

test_the_bundle_outlives_a_captured_bundle_install() {
    assert_contains "$(_installer_like)" "after-capture:yes"
}

test_the_installer_still_cleans_up_when_it_exits() {
    local out; out="$(_installer_like)"
    assert_contains "$out" "after-exit:no"
    assert_contains "$out" "list-left:no"
}

run_all_tests
