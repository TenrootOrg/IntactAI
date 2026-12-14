#!/bin/bash
# The dashboard-login host scripts after the customer-box incident: first_login
# came back true while a login existed, the page said "Create your login", the
# operator ran reset-login.sh, the existing login was replaced, and
# nothing said who ran it or what the login had been.
#
#   _u_creds_setup_token (upgrade)  a box the backend says HAS a login gets no
#                                   token and first_login: false, in place; "no"
#                                   or no answer mints exactly as before
#   reset-login.sh                  every run leaves a who/where line: backend
#                                   audit log, else a root-only host file
#   show-credentials.sh             the login's user, when it was last set and
#                                   from where, and who is in the docker group
#
# `docker`, `who`, `getent` and `id` are executables on PATH (timeout runs
# docker, so a shell function would not be found). No real container is touched.
cd "$(dirname "$0")" || exit 1
REPO="$(cd .. && pwd)"
source ./helpers.sh
source ../lib/common.sh
source ../lib/config.sh
source ../lib/secrets.sh
source ../lib/upgrade/helpers.sh
source ../lib/upgrade/modules/creds.sh

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK" "${STUB_LOG}" "${STUB_LOG}".*.out' EXIT
LOG_FILE=/dev/null
ORIG_PATH="$PATH"

# _stubs <dir>: docker answers $T/docker_out with exit $T/docker_rc and logs its
# argv; who/getent print $T/who / $T/getent; id -u says $FAKE_UID (default 0).
_stubs() {
    local T="$1"
    mkdir -p "$T/bin"
    printf '#!/bin/bash\nT="%s"\n' "$T" > "$T/bin/docker"
    cat >> "$T/bin/docker" <<'EOF'
printf '%s\n' "$*" >> "$T/docker_calls"
if [[ -d "$T/py" && "$1" == exec ]]; then
    # Run the script's own python against the fake services package (_fake_backend).
    shift; envs=()
    while [[ "$1" == -e ]]; do envs+=("$2"); shift 2; done
    [[ "$1" == intact_backend && "$2" == python3 && "$3" == -c ]] || exit 1
    exec env "${envs[@]}" FAKE_T="$T" PYTHONPATH="$T/py" python3 -c "$4"
fi
cat "$T/docker_out" 2>/dev/null
exit "$(cat "$T/docker_rc" 2>/dev/null || echo 0)"
EOF
    printf '#!/bin/bash\ncat "%s/who" 2>/dev/null; exit 0\n' "$T" > "$T/bin/who"
    printf '#!/bin/bash\n[[ "$1 $2" == "group docker" ]] && [[ -s "%s/getent" ]] && { cat "%s/getent"; exit 0; }\nexit 2\n' \
        "$T" "$T" > "$T/bin/getent"
    printf '#!/bin/bash\n[[ "$1" == "-u" ]] && { echo "${FAKE_UID:-0}"; exit 0; }\nexec /usr/bin/id "$@"\n' > "$T/bin/id"
    chmod +x "$T/bin/"*
}

# ---------------------------------------------------------------- A1: upgrade
CONFIG_A1='schema_version: 3
# operator comment
first_login: true   # was flipped by hand
domain: box.example
modules:
  elk:
    first_login: true
'

_a1_world() {
    SCRIPT_DIR="$(mktemp -d -p "$WORK")"; T="$SCRIPT_DIR/.t"
    CONFIG_FILE="$SCRIPT_DIR/config.yaml"
    printf '%s' "$CONFIG_A1" > "$CONFIG_FILE"
    _stubs "$T"
    PATH="$T/bin:$ORIG_PATH"
    unset DOCKER_BIN
    U_CREDS_SHOW=()
    # new_setup_token [TTL] [PURPOSE] and setup_token_expired from
    # lib/setup_token.sh, recorded rather than real so the arguments the
    # upgrade passes can be checked. $T/expired says the waiting token is dead.
    setup_token_file() { printf '%s/data/state/backend/setup_token' "$SCRIPT_DIR"; }
    setup_token_expired() { [[ -e "$T/expired" ]]; }
    new_setup_token() {
        echo "$*" > "$T/ttl"
        mkdir -p "${SCRIPT_DIR}/data/state/backend"
        echo TOK-a1 > "$(setup_token_file)"
        echo TOK-a1
    }
}

test_a1_login_stored_no_token_and_flag_false_in_place() {
    _a1_world
    printf '[STORAGE] Using SQLite\nINTACT_LOGIN:yes\n' > "$T/docker_out"
    local ino out; ino="$(stat -c %i "$CONFIG_FILE")"
    out="$(_u_creds_setup_token 2>&1; declare -p U_CREDS_SHOW)"
    assert_false test -e "$SCRIPT_DIR/data/state/backend/setup_token"
    assert_false test -e "$T/ttl"
    assert_contains "$out" "U_CREDS_SHOW=()" "nothing shown"
    assert_contains "$out" "first_login set back to false" "says so in one line"
    assert_eq "$(stat -c %i "$CONFIG_FILE")" "$ino" "config.yaml inode unchanged"
    assert_eq "$(grep -c '^first_login: false$' "$CONFIG_FILE")" "1" "top-level flag false"
    assert_contains "$(cat "$CONFIG_FILE")" "    first_login: true" "nested key untouched"
    assert_eq "$(diff <(printf '%s' "$CONFIG_A1") "$CONFIG_FILE" | grep -c '^[<>]')" "2" "only that line changed"
    assert_contains "$(cat "$T/docker_calls")" "exec intact_backend python3 -c" "asked the backend"
}

test_a1_no_login_mints_with_7_day_ttl() {
    _a1_world
    printf '[STORAGE] Using SQLite\nINTACT_LOGIN:no\n' > "$T/docker_out"
    _u_creds_setup_token >/dev/null 2>&1
    assert_eq "$(cat "$T/ttl")" "604800 install" "TTL 7 days, an install token"
    assert_eq "${U_CREDS_SHOW[*]: -1}" "Dashboard setup token|-|TOK-a1" "shown with the credentials"
    assert_eq "$(cat "$CONFIG_FILE")" "$(printf '%s' "$CONFIG_A1")" "config.yaml untouched"
}

test_a1_inconclusive_mints_as_before() {
    local case
    for case in down banners-only empty-sentinel; do
        _a1_world
        case "$case" in
            down)           printf 'Error: No such container: intact_backend\n' > "$T/docker_out"; echo 1 > "$T/docker_rc" ;;
            banners-only)   printf '[STORAGE] Using SQLite\nTraceback (most recent call last):\n' > "$T/docker_out" ;;
            empty-sentinel) printf 'INTACT_LOGIN:\n' > "$T/docker_out" ;;
        esac
        _u_creds_setup_token >/dev/null 2>&1
        assert_eq "$(cat "$T/ttl" 2>/dev/null)" "604800 install" "$case: minted"
        assert_eq "${U_CREDS_SHOW[*]: -1}" "Dashboard setup token|-|TOK-a1" "$case: shown"
        assert_eq "$(cat "$CONFIG_FILE")" "$(printf '%s' "$CONFIG_A1")" "$case: config.yaml untouched"
    done
    # no docker binary at all
    _a1_world; rm "$T/bin/docker"; PATH="$T/bin:/usr/bin:/bin"
    command -v docker >/dev/null && { echo "  (skipped no-docker case: docker in /usr/bin)"; return 0; }
    _u_creds_setup_token >/dev/null 2>&1
    assert_eq "$(cat "$T/ttl" 2>/dev/null)" "604800 install" "no docker: minted"
}

test_a1_unchanged_gates() {
    _a1_world
    printf 'INTACT_LOGIN:no\n' > "$T/docker_out"
    sed -i 's/^first_login: true.*/first_login: false/' "$CONFIG_FILE"
    _u_creds_setup_token >/dev/null 2>&1
    assert_false test -e "$T/ttl"
    assert_false test -e "$T/docker_calls"
    _a1_world
    mkdir -p "$SCRIPT_DIR/data/state/backend"; echo OLD > "$SCRIPT_DIR/data/state/backend/setup_token"
    _u_creds_setup_token >/dev/null 2>&1
    assert_eq "$(cat "$SCRIPT_DIR/data/state/backend/setup_token")" "OLD" "a waiting token is kept"
    assert_false test -e "$T/docker_calls"
}

test_a1_login_stored_but_flag_unwritable_still_no_token() {
    _a1_world
    printf 'INTACT_LOGIN:yes\n' > "$T/docker_out"
    printf 'first_login: true\nfirst_login: true\n' > "$CONFIG_FILE"     # ambiguous: left alone
    local out; out="$(_u_creds_setup_token 2>&1)"
    assert_false test -e "$T/ttl"
    assert_contains "$out" "could not be set to false"
    assert_eq "$(grep -c '^first_login: true$' "$CONFIG_FILE")" "2" "not guessed at"
}

# The real lib/setup_token.sh, whatever its TTL support: the call must work.
test_a1_real_new_setup_token_accepts_the_argument() {
    _a1_world
    unset -f new_setup_token setup_token_file
    mkdir -p "$SCRIPT_DIR/lib"; cp "$REPO/lib/setup_token.sh" "$SCRIPT_DIR/lib/"
    printf 'INTACT_LOGIN:no\n' > "$T/docker_out"
    _u_creds_setup_token >/dev/null 2>&1
    local f="$SCRIPT_DIR/data/state/backend/setup_token"
    assert_eq "$(wc -c < "$f" 2>/dev/null)" "44" "43-char token written"
    assert_eq "${U_CREDS_SHOW[*]: -1}" "Dashboard setup token|-|$(cat "$f")"
}

# A waiting token is kept only while it is alive; a dead one is decided again.
test_a1_expired_token_is_decided_again() {
    _a1_world
    mkdir -p "$SCRIPT_DIR/data/state/backend"; echo DEAD > "$SCRIPT_DIR/data/state/backend/setup_token"
    touch "$T/expired"
    printf 'INTACT_LOGIN:no\n' > "$T/docker_out"
    _u_creds_setup_token >/dev/null 2>&1
    assert_eq "$(cat "$T/ttl" 2>/dev/null)" "604800 install" "expired + no login: a new token"
    assert_eq "$(cat "$SCRIPT_DIR/data/state/backend/setup_token")" "TOK-a1" "replaced"
    _a1_world
    mkdir -p "$SCRIPT_DIR/data/state/backend"; echo DEAD > "$SCRIPT_DIR/data/state/backend/setup_token"
    touch "$T/expired"
    printf 'INTACT_LOGIN:yes\n' > "$T/docker_out"
    _u_creds_setup_token >/dev/null 2>&1
    assert_false test -e "$T/ttl"
    assert_eq "$(grep -c '^first_login: false$' "$CONFIG_FILE")" "1" "expired + login stored: flag false"
    # an older setup_token.sh without setup_token_expired keeps it, as before
    _a1_world
    mkdir -p "$SCRIPT_DIR/data/state/backend"; echo OLD > "$SCRIPT_DIR/data/state/backend/setup_token"
    unset -f setup_token_expired
    _u_creds_setup_token >/dev/null 2>&1
    assert_false test -e "$T/ttl"
    assert_false test -e "$T/docker_calls"
    assert_eq "$(cat "$SCRIPT_DIR/data/state/backend/setup_token")" "OLD"
}

# ------------------------------------------------------------ C2: reset-login
_c2_box() {
    local box="$WORK/c2box$1"
    mkdir -p "$box/scripts" "$box/lib"
    cp "$REPO/scripts/reset-login.sh" "$box/scripts/"
    cp "$REPO/lib/setup_token.sh" "$box/lib/"
    # Record the arguments, keep the real token code.
    cat >> "$box/lib/setup_token.sh" <<'EOF'
eval "_real_$(declare -f new_setup_token)"
new_setup_token() { echo "$*" > "${SCRIPT_DIR}/.t/nst_args"; _real_new_setup_token "$@"; }
EOF
    printf 'schema_version: 3\nfirst_login: false\ndomain: 10.0.0.5\n' > "$box/config.yaml"
    _stubs "$box/.t"
    echo "$box"
}
_c2_run() { PATH="$1/.t/bin:$ORIG_PATH" SUDO_USER=alice SSH_CLIENT="$2" bash "$1/scripts/reset-login.sh" 2>&1 </dev/null; }

test_c2_audited_through_the_backend() {
    local box out rc tok
    box="$(_c2_box 1)"
    printf '[STORAGE] Using SQLite\nINTACT_AUDIT:ok\n' > "$box/.t/docker_out"
    out="$(_c2_run "$box" "10.9.8.7 51234 22")"; rc=$?
    assert_eq "$rc" "0"
    tok="$(cat "$box/data/state/backend/setup_token")"
    assert_eq "${#tok}" "43" "token still made"
    assert_contains "$out" "Recorded in the dashboard audit log: reset requested by alice from 10.9.8.7."
    local calls; calls="$(cat "$box/.t/docker_calls")"
    assert_contains "$calls" "exec -e R_BY=alice -e R_FROM=10.9.8.7 -e R_TTY=none intact_backend python3 -c"
    assert_contains "$calls" '"reset_requested"' "the event name"
    assert_not_contains "$calls" "$tok" "the token never reaches docker"
    assert_false test -e "$box/data/auth/reset-login.log"
    assert_eq "$(grep -c '^first_login: true$' "$box/config.yaml")" "1" "setup reopened as before"
}

test_c2_backend_down_falls_back_to_a_root_only_file() {
    local box out rc tok f
    box="$(_c2_box 2)"
    echo 1 > "$box/.t/docker_rc"
    echo 'ops  pts/3  2026-12-14 09:00 (192.0.2.44)' > "$box/.t/who"
    out="$(_c2_run "$box" "")"; rc=$?      # sudo dropped SSH_CLIENT: from `who -m`
    assert_eq "$rc" "0"
    tok="$(cat "$box/data/state/backend/setup_token")"
    f="$box/data/auth/reset-login.log"
    assert_contains "$out" "reset recorded in $f instead of the audit log"
    assert_eq "$(stat -c %a "$f")" "600" "root-only"
    assert_eq "$(python3 -c 'import json,sys; e=json.loads(open(sys.argv[1]).read()); print(e["event"], e["by"], e["from"], e["tty"], bool(e["ts"]))' "$f")" \
        "reset_requested alice 192.0.2.44 none True"
    assert_not_contains "$(cat "$f")" "$tok" "no token in the log"
    assert_contains "$out" "Setup token:  $tok" "reset output as before"
    # a second run appends
    _c2_run "$box" "" >/dev/null
    assert_eq "$(wc -l < "$f")" "2" "appended"
}

test_c2_console_and_unwritable_log_never_fail_the_reset() {
    local box out rc
    box="$(_c2_box 3)"
    echo 1 > "$box/.t/docker_rc"
    mkdir -p "$box/data"; : > "$box/data/auth"     # a file where the dir should be
    out="$(_c2_run "$box" "")"; rc=$?
    assert_eq "$rc" "0" "exit 0 although nothing could be recorded"
    assert_contains "$out" "Could not record this reset"
    assert_eq "$(wc -c < "$box/data/state/backend/setup_token")" "44" "token made"
    assert_eq "$(grep -c '^first_login: true$' "$box/config.yaml")" "1"
    # no SSH_CLIENT, no `who` address: console
    box="$(_c2_box 4)"; echo 1 > "$box/.t/docker_rc"
    _c2_run "$box" "" >/dev/null
    assert_contains "$(cat "$box/data/auth/reset-login.log")" '"from": "console"'
}

test_c2_non_root_audits_nothing() {
    local box
    box="$(_c2_box 5)"
    PATH="$box/.t/bin:$ORIG_PATH" FAKE_UID=1000 bash "$box/scripts/reset-login.sh" >/dev/null 2>&1
    assert_false test -e "$box/.t/docker_calls"
    assert_false test -e "$box/data/auth/reset-login.log"
}

# A fake `services` package the docker stub runs the script's python against:
# auth_service.audit appends to $T/audit.jsonl and calls AUDIT_SINKS; each
# sink module's install() registers a sink that logs to $T/sinks. Files in $T
# change it: trailing (N concurrent lines after ours), nowrite, nofwd.
_fake_backend() {
    local T="$1/.t" py="$1/.t/py/services"
    mkdir -p "$py"; : > "$py/__init__.py"
    cat > "$py/auth_service.py" <<'EOF'
import json, os
from datetime import datetime, timezone
T = os.environ["FAKE_T"]
AUDIT_LOG = os.path.join(T, "audit.jsonl")
AUDIT_SINKS = []
def username():
    return "boss"
def audit(event, request=None, username_value=None, **extra):
    e = dict({"ts": datetime.now(timezone.utc).isoformat(), "event": event, "user": username_value}, **extra)
    if not os.path.exists(os.path.join(T, "nowrite")):
        with open(AUDIT_LOG, "a") as fh:
            fh.write(json.dumps(e) + "\n")
            n = int(open(os.path.join(T, "trailing")).read()) if os.path.exists(os.path.join(T, "trailing")) else 0
            for _ in range(n):
                fh.write(json.dumps({"ts": e["ts"], "event": "docker_exec"}) + "\n")
    for s in AUDIT_SINKS:
        s(e)
EOF
    local m
    for m in audit_forward security_alerts; do
        cat > "$py/$m.py" <<EOF
import os
from services import auth_service
T = os.environ["FAKE_T"]
if "$m" == "audit_forward" and os.path.exists(os.path.join(T, "nofwd")):
    raise ImportError("no forwarder in this image")
_queue = []
def sink(e):
    with open(os.path.join(T, "sinks"), "a") as fh:
        fh.write("$m:" + e["event"] + "\\n")
def install():
    if sink not in auth_service.AUDIT_SINKS:
        auth_service.AUDIT_SINKS.append(sink)
EOF
    done
}

test_c2_reset_token_purpose() {
    local box
    box="$(_c2_box 6)"; echo 1 > "$box/.t/docker_rc"
    _c2_run "$box" "" >/dev/null
    assert_eq "$(cat "$box/.t/nst_args")" "86400 reset" "24 h, a reset token"
}

test_c2_line_reaches_the_backend_sinks() {
    local box out
    box="$(_c2_box 7)"; _fake_backend "$box"
    out="$(_c2_run "$box" "10.9.8.7 1 22")"
    assert_contains "$out" "Recorded in the dashboard audit log: reset requested by alice from 10.9.8.7."
    assert_eq "$(sort "$box/.t/sinks" | tr '\n' ' ')" "audit_forward:reset_requested security_alerts:reset_requested " \
        "both sinks installed and called"
    assert_contains "$(cat "$box/.t/audit.jsonl")" '"user": "boss"' "the login being reset"
    # no forwarder importable: still written and verified, alerts still installed
    box="$(_c2_box 8)"; _fake_backend "$box"; touch "$box/.t/nofwd"
    out="$(_c2_run "$box" "10.9.8.7 1 22")"
    assert_contains "$out" "Recorded in the dashboard audit log"
    assert_eq "$(cat "$box/.t/sinks")" "security_alerts:reset_requested"
}

test_c2_verification_scans_past_concurrent_lines() {
    local box out
    box="$(_c2_box 9)"; _fake_backend "$box"; echo 5 > "$box/.t/trailing"
    out="$(_c2_run "$box" "10.9.8.7 1 22")"
    assert_contains "$out" "Recorded in the dashboard audit log" "found under 5 later lines"
    assert_false test -e "$box/data/auth/reset-login.log"
    # an older identical line does not pass for a write that failed
    box="$(_c2_box 10)"; _fake_backend "$box"; touch "$box/.t/nowrite"
    echo '{"ts": "2020-01-01T00:00:00+00:00", "event": "reset_requested", "by": "alice", "from": "10.9.8.7", "tty": "none"}' \
        > "$box/.t/audit.jsonl"
    out="$(_c2_run "$box" "10.9.8.7 1 22")"
    assert_contains "$out" "did not answer" "fell back"
    assert_eq "$(wc -l < "$box/data/auth/reset-login.log")" "1" "one fallback line"
}

# ------------------------------------------------------- C3: show-credentials
# Root needed; unshare -r gives a uid-0 namespace without sudo.
_c3_box() {
    local box="$WORK/c3box$1"
    mkdir -p "$box/scripts" "$box/lib" "$box/data/state/backend" "$box/data/auth"
    cp "$REPO/lib/common.sh" "$REPO/lib/config.sh" "$REPO/lib/secrets.sh" "$box/lib/"
    cp "$REPO/scripts/show-credentials.sh" "$box/scripts/"
    printf 'schema_version: 3\nfirst_login: false\n' > "$box/config.yaml"
    echo TokEn_c3 > "$box/data/state/backend/setup_token"   # so it has something to print
    _stubs "$box/.t"
    echo "$box"
}
_c3_run() { PATH="$1/.t/bin:$ORIG_PATH" unshare -r bash "$1/scripts/show-credentials.sh" 2>&1; }

test_c3_login_user_last_change_and_docker_group() {
    unshare -r true 2>/dev/null || { echo "  (skipped: no user namespaces)"; return 0; }
    local box out row
    box="$(_c3_box 1)"
    printf '[STORAGE] Using SQLite\nops\n' > "$box/.t/docker_out"
    echo 'docker:x:998:ops,boss' > "$box/.t/getent"
    {
        echo '{"ts": "2026-12-01T10:00:00+00:00", "event": "setup", "user": "ops", "ip": "10.1.1.1", "hash": "HASHSETUP"}'
        echo '{"ts": "2026-12-05T10:00:00+00:00", "event": "password_changed", "user": "ops", "ip": "10.1.1.2", "hash": "HASHPW"}'
        echo 'not json'
        echo '{"ts": "2026-12-09T10:00:00+00:00", "event": "login_failed", "user": "x", "ip": "203.0.113.9"}'
    } > "$box/data/auth/audit.jsonl"
    out="$(_c3_run "$box")"
    assert_contains "$out" "dashboard | ops | - | your own password" "the Super-admin's name"
    row="$(grep '^dashboard last change | ' <<<"$out")"
    assert_eq "$row" "dashboard last change | ops | - | password_changed 2026-12-05T10:00:00+00:00 from 10.1.1.2"
    assert_eq "$(awk -F'|' '{print NF}' <<<"$row")" "4" "not a 3-field password row"
    assert_contains "$out" "docker group | ops,boss | - | root-equivalent: can open setup via docker exec"
    assert_not_contains "$out" "HASH" "no hash printed"
    # a newer reset in the host fallback log wins, and names the actor
    echo '{"ts": "2026-12-14T08:00:00+00:00", "event": "reset_requested", "by": "alice", "from": "192.0.2.44", "tty": "/dev/pts/3"}' \
        > "$box/data/auth/reset-login.log"
    row="$(_c3_run "$box" | grep '^dashboard last change | ')"
    assert_eq "$row" "dashboard last change | alice | - | reset_requested 2026-12-14T08:00:00+00:00 from 192.0.2.44"
    # one in a rotated file is found when the live file has none
    mv "$box/data/auth/audit.jsonl" "$box/data/auth/audit.jsonl.1"; rm "$box/data/auth/reset-login.log"
    echo '{"ts": "2026-12-13T00:00:00+00:00", "event": "login_ok"}' > "$box/data/auth/audit.jsonl"
    row="$(_c3_run "$box" | grep '^dashboard last change | ')"
    assert_contains "$row" "password_changed 2026-12-05" "read from audit.jsonl.1"
}

test_c3_backend_down_or_banner_only_shows_no_user() {
    unshare -r true 2>/dev/null || { echo "  (skipped: no user namespaces)"; return 0; }
    local box out
    box="$(_c3_box 2)"
    printf '[STORAGE] Using SQLite\n' > "$box/.t/docker_out"         # import died after the banner
    out="$(_c3_run "$box")"
    assert_not_contains "$out" "dashboard | " "a banner is not a user name"
    assert_not_contains "$out" "dashboard last change" "no audit file: no row"
    assert_not_contains "$out" "docker group" "no docker group: no row"
    echo 'docker:x:998:' > "$box/.t/getent"
    assert_contains "$(_c3_run "$box")" "docker group | none | - | root-equivalent"
}

run_all_tests
