#!/bin/bash
# lib/docker.sh:generate_azure_certificate made the O365 key pair at fixed
# /tmp/azure_{key,cert}.pem names as root: another local user could plant that
# pair first and it became the box's Azure credential (audit 2026-12-02). Runs
# the real function, cut out of lib/docker.sh, with the install helpers stubbed.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LIB="$(pwd)/../lib/docker.sh"
FN="$(awk '/^generate_azure_certificate\(\) \{/,/^\}/' "$LIB")"

test_no_fixed_tmp_names() {
    assert_not_contains "$(grep -v '^ *#' <<<"$FN")" "/tmp/" "the function's code names no fixed /tmp path"
}

test_makes_the_pair_in_a_private_folder_and_removes_it() {
    command -v openssl >/dev/null || { echo "  (skip: no openssl)"; return 0; }
    local box tmp
    box="$(mktemp -d)"; tmp="$(mktemp -d)"
    (
        export TMPDIR="$tmp" SCRIPT_DIR="$box" LOG_FILE=/dev/null INTACT_CERT_KEY=rsa:1024
        read_config() { echo true; }
        is_enabled() { [[ "$1" == true ]]; }
        log_info() { :; }; log_success() { :; }; log_warn() { echo "WARN $*"; }
        eval "$FN"
        generate_azure_certificate
    ) >"$box/out" 2>&1
    assert_true test -s "$box/data/azure_cert.pfx"
    assert_true test -s "$box/data/azure_cert_public.pem"
    assert_eq "600" "$(stat -c %a "$box/data/azure_cert.pfx.pass")" "passphrase file is 600"
    assert_eq "" "$(ls -A "$tmp")" "the private temp folder is gone"
    assert_not_contains "$(cat "$box/out")" "WARN" "no warning"
    rm -rf "$box" "$tmp"
}

run_all_tests
