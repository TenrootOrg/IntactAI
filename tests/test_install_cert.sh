#!/bin/bash
# scripts/install-cert.sh puts a customer's certificate on the box IN PLACE
# (same inode, or every bind mount keeps serving the old one), refuses bad
# input without touching anything, and rolls back. Runs the real script
# against a temp tree (INTACT_ROOT) with docker stubbed on PATH. Also checks
# that change_ip.sh's FORCE_CERT_REGEN no longer overwrites a customer cert.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

SCRIPT="$(pwd)/../scripts/install-cert.sh"
FIX="$(mktemp -d)"

# ---- fixtures, minted once -------------------------------------------------
(
    cd "$FIX" || exit 1
    q() { "$@" >/dev/null 2>&1 || { echo "fixture failed: $*" >&2; exit 1; }; }
    # The box's own self-signed pair, as generate_certificates makes it.
    q openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout box.key -out box.crt \
        -subj /CN=10.0.0.5 -addext subjectAltName=IP:10.0.0.5
    # A private CA and leaves signed by it (EC for one, to cover non-RSA keys).
    q openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout ca.key -out ca.crt -subj /CN=Hospital-CA
    : > index.txt; echo 01 > serial
    printf '%s\n' '[ca]' 'default_ca=d' '[d]' 'database=index.txt' 'new_certs_dir=.' 'serial=serial' \
        'default_md=sha256' 'policy=p' 'copy_extensions=copy' 'unique_subject=no' '[p]' 'commonName=supplied' > ca.cnf
    leaf() {  # leaf <name> <keyalg> <san> [ca args...]
        local n="$1" alg="$2" san="$3" cn; shift 3
        cn="${san#*:}"; cn="${cn%%,*}"
        local newkey=(-newkey "$alg"); [[ "$alg" == ec ]] && newkey+=(-pkeyopt ec_paramgen_curve:P-256)
        q openssl req -new -nodes "${newkey[@]}" -keyout "$n.key" -out "$n.csr" -subj "/CN=$cn" \
            -addext "subjectAltName=$san"
        q openssl ca -batch -config ca.cnf -cert ca.crt -keyfile ca.key -in "$n.csr" -out "$n.crt" "$@"
    }
    leaf good rsa:2048 "IP:10.0.0.5" -days 365
    leaf good2 ec "DNS:intact.test,IP:10.0.0.5" -days 365
    leaf expired rsa:2048 "IP:10.0.0.5" -startdate 20200101000000Z -enddate 20200201000000Z
    leaf nameless rsa:2048 "DNS:wrong.invalid" -days 365
    q openssl genpkey -algorithm RSA -out wrong.key
    q openssl pkey -in good.key -aes256 -passout pass:secret -out encrypted.key
    cat good.crt ca.crt > bundle.crt
    cat good.crt good.key > combined.pem     # HAProxy-style cert + key in one file
    # The same CA cert as a TRUSTED CERTIFICATE and as an old X509 CERTIFICATE block.
    q openssl x509 -in ca.crt -trustout -addtrust serverAuth -out ca-trusted.crt
    sed 's/\(BEGIN\|END\) CERTIFICATE/\1 X509 CERTIFICATE/' ca.crt > ca-x509.crt
) || exit 1

# ---- docker stub: logs calls; `info` fails unless $DOCKER_UP; ps lists $RUNNING
BIN="$FIX/bin"; mkdir -p "$BIN"
cat > "$BIN/docker" <<'STUB'
#!/bin/bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
    info) [[ -n "${DOCKER_UP:-}" ]]; exit ;;
    ps)   n="$(sed -n 's/.*name=^\([^$]*\)\$.*/\1/p' <<< "$*")"
          [[ " $RUNNING " == *" $n "* ]] || exit 0
          if [[ "$*" == *Status* ]]; then echo "Up 2 minutes"; else echo "$n"; fi ;;
esac
exit 0
STUB
# cat/df stubs: CAT_FAIL fails a cat whose argument matches the glob (a full
# disk after `> file` truncated it); CAT_TERM sends the script SIGTERM there
# (or CAT_SIGNAL) instead; FAKE_DF_AVAIL is the free space df reports.
cat > "$BIN/cat" <<STUB
#!/bin/bash
for a in "\$@"; do
    [[ -n "\${CAT_FAIL:-}" && "\$a" == \$CAT_FAIL ]] && exit 1
    [[ -n "\${CAT_TERM:-}" && "\$a" == \$CAT_TERM ]] && { kill -"\${CAT_SIGNAL:-TERM}" "\$PPID"; exit 1; }
done
exec $(command -v cat) "\$@"
STUB
cat > "$BIN/df" <<STUB
#!/bin/bash
[[ -n "\${FAKE_DF_AVAIL:-}" ]] && { echo Avail; echo "\$FAKE_DF_AVAIL"; exit 0; }
exec $(command -v df) "\$@"
STUB
chmod +x "$BIN/docker" "$BIN/cat" "$BIN/df"

WORK=""
_setup() {
    WORK="$(mktemp -d)"
    mkdir -p "$WORK/modules/nginx/ssl" "$WORK/data/state/nginx/ssl" \
             "$WORK/modules/iris/config/certificates/web_certificates"
    printf 'domain: 10.0.0.5\nmodules:\n  iris:\n    enabled: true\n' > "$WORK/config.yaml"
    # A migrated box: data/state holds the pair, modules/ hard-links it.
    cp "$FIX/box.crt" "$WORK/data/state/nginx/ssl/nginx-cert.crt"
    cp "$FIX/box.key" "$WORK/data/state/nginx/ssl/nginx-cert.key"
    chmod 640 "$WORK/data/state/nginx/ssl/nginx-cert.key"
    ln "$WORK/data/state/nginx/ssl/nginx-cert.crt" "$WORK/modules/nginx/ssl/nginx-cert.crt"
    ln "$WORK/data/state/nginx/ssl/nginx-cert.key" "$WORK/modules/nginx/ssl/nginx-cert.key"
    cp "$FIX/box.crt" "$WORK/modules/iris/config/certificates/web_certificates/iris_dev_cert.pem"
    cp "$FIX/box.key" "$WORK/modules/iris/config/certificates/web_certificates/iris_dev_key.pem"
    : > "$WORK/docker.log"
    DOCKER_UP=""; RUNNING=""; TLS_CHECK="127.0.0.1:1"
    CAT_FAIL=""; CAT_TERM=""; CAT_SIGNAL=""; FAKE_DF_AVAIL=""; NOROOT=1
}
_teardown() { [[ -n "$WORK" ]] && rm -rf "$WORK"; WORK=""; }

CRT() { echo "$WORK/modules/nginx/ssl/nginx-cert.crt"; }
KEY() { echo "$WORK/modules/nginx/ssl/nginx-cert.key"; }
_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
_sums() { sha256sum "$(CRT)" "$(KEY)" | cut -d' ' -f1 | tr '\n' ' '; }
_backups() { find "$WORK/data/state/nginx/secrets" -maxdepth 1 -name 'cert-backup-*' 2>/dev/null | wc -l; }

RUN_OUT=""; RUN_RC=0
_run() {
    RUN_OUT="$(INTACT_ROOT="$WORK" INTACT_TLS_CHECK="$TLS_CHECK" DOCKER_LOG="$WORK/docker.log" \
        DOCKER_UP="$DOCKER_UP" RUNNING="$RUNNING" PATH="$BIN:$PATH" \
        CAT_FAIL="$CAT_FAIL" CAT_TERM="$CAT_TERM" CAT_SIGNAL="$CAT_SIGNAL" FAKE_DF_AVAIL="$FAKE_DF_AVAIL" \
        INTACT_CERT_TEST_NOROOT="$NOROOT" \
        timeout 120 bash "$SCRIPT" "$@" 2>&1)"
    RUN_RC=$?
}

# ----------------------------------------------------------------------------

test_good_pair_installed_in_place() {
    _setup
    local ino_c ino_k old_fp
    ino_c="$(stat -c %i "$(CRT)")"; ino_k="$(stat -c %i "$(KEY)")"; old_fp="$(_fp "$(CRT)")"
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_eq "$RUN_RC" "0" "install rc ($RUN_OUT)"
    assert_eq "$(stat -c %i "$(CRT)")" "$ino_c" "cert inode kept"
    assert_eq "$(stat -c %i "$(KEY)")" "$ino_k" "key inode kept"
    assert_eq "$(_fp "$WORK/data/state/nginx/ssl/nginx-cert.crt")" "$(_fp "$FIX/good.crt")" "data/state copy is the new cert"
    assert_eq "$(stat -c %a "$(KEY)")" "640" "key mode"
    # The installed key is the customer's key (same public key).
    assert_eq "$(openssl pkey -in "$(KEY)" -pubout)" "$(openssl pkey -in "$FIX/good.key" -pubout)"
    # Backup of the previous pair, private.
    local b; b="$(find "$WORK/data/state/nginx/secrets" -maxdepth 1 -name 'cert-backup-*')"
    assert_eq "$(_fp "$b/nginx-cert.crt")" "$old_fp" "backup holds the old cert"
    assert_eq "$(stat -c %a "$b")" "700" "backup dir mode"
    assert_eq "$(stat -c %a "$b/nginx-cert.key")" "600" "backup key mode"
    # Marker.
    local m; m="$(cat "$WORK/data/state/custom-cert" 2>/dev/null)"
    assert_contains "$m" "sha256=$(_fp "$FIX/good.crt")"
    assert_contains "$m" "issuer=CN=Hospital-CA"
    assert_contains "$m" "notAfter="
    assert_contains "$m" "installed_at="
    # IRIS (enabled) got the new copy.
    assert_eq "$(_fp "$WORK/modules/iris/config/certificates/web_certificates/iris_dev_cert.pem")" "$(_fp "$FIX/good.crt")" "IRIS copy refreshed"
    # Docker not running: nothing restarted, said so.
    assert_contains "$RUN_OUT" "Docker is not running"
    assert_false grep -q restart "$WORK/docker.log"
    _teardown
}

test_ec_key_and_chain_file() {
    _setup
    _run "$FIX/good2.crt" "$FIX/good2.key" "$FIX/ca.crt"
    assert_eq "$RUN_RC" "0" "EC + chain rc ($RUN_OUT)"
    assert_eq "$(grep -c 'BEGIN CERTIFICATE' "$(CRT)")" "2" "chain appended"
    assert_eq "$(_fp "$(CRT)")" "$(_fp "$FIX/good2.crt")" "leaf first"
    _teardown
}

test_bundle_crt_accepted() {
    _setup
    _run "$FIX/bundle.crt" "$FIX/good.key"
    assert_eq "$RUN_RC" "0" "bundle rc ($RUN_OUT)"
    assert_eq "$(grep -c 'BEGIN CERTIFICATE' "$(CRT)")" "2"
    _teardown
}

_assert_refused() {  # _assert_refused <expected message> <args...>
    local msg="$1"; shift
    local before; before="$(_sums)"
    _run "$@"
    assert_ne "$RUN_RC" "0" "refused: $*"
    assert_contains "$RUN_OUT" "$msg"
    assert_eq "$(_sums)" "$before" "pair unchanged after: $*"
    assert_eq "$(_backups)" "0" "no backup after: $*"
    assert_false test -e "$WORK/data/state/custom-cert"
}

test_bad_inputs_are_refused_and_change_nothing() {
    _setup
    _assert_refused "does not belong to the certificate" "$FIX/good.crt" "$FIX/wrong.key"
    _assert_refused "expired"                            "$FIX/expired.crt" "$FIX/expired.key"
    _assert_refused "password-protected"                 "$FIX/good.crt" "$FIX/encrypted.key"
    _assert_refused "does not name this box"             "$FIX/nameless.crt" "$FIX/nameless.key"
    _assert_refused "not a PEM certificate"              "$FIX/good.key" "$FIX/good.key"
    _assert_refused "Cannot read"                        "$FIX/missing.crt" "$FIX/good.key"
    _assert_refused "Unknown option"                     --bogus "$FIX/good.crt" "$FIX/good.key"
    _teardown
}

test_force_name_overrides_the_name_check() {
    _setup
    _run "$FIX/nameless.crt" "$FIX/nameless.key" --force-name
    assert_eq "$RUN_RC" "0" "force-name rc ($RUN_OUT)"
    assert_eq "$(_fp "$(CRT)")" "$(_fp "$FIX/nameless.crt")"
    _teardown
}

test_check_validates_without_changes() {
    _setup
    local before; before="$(_sums)"
    _run --check "$FIX/good.crt" "$FIX/good.key"
    assert_eq "$RUN_RC" "0" "check rc ($RUN_OUT)"
    assert_contains "$RUN_OUT" "good to install"
    assert_eq "$(_sums)" "$before"
    assert_eq "$(_backups)" "0"
    _run --check "$FIX/good.crt" "$FIX/wrong.key"
    assert_ne "$RUN_RC" "0" "check refuses a wrong key"
    _teardown
}

test_rollback_restores_previous_pair_and_marker() {
    _setup
    local box_sums ino; box_sums="$(_sums)"; ino="$(stat -c %i "$(CRT)")"
    _run "$FIX/good.crt" "$FIX/good.key";   assert_eq "$RUN_RC" "0"
    local a_sums; a_sums="$(_sums)"
    _run "$FIX/good2.crt" "$FIX/good2.key"; assert_eq "$RUN_RC" "0"

    # Back to customer cert A: its marker comes back with it.
    _run --rollback
    assert_eq "$RUN_RC" "0" "rollback 1 rc ($RUN_OUT)"
    assert_eq "$(_sums)" "$a_sums" "rolled back to A"
    assert_contains "$(cat "$WORK/data/state/custom-cert")" "sha256=$(_fp "$FIX/good.crt")"
    # Back to the box's own cert: marker gone, same inode throughout.
    _run --rollback
    assert_eq "$RUN_RC" "0" "rollback 2 rc ($RUN_OUT)"
    assert_eq "$(_sums)" "$box_sums" "rolled back to the box cert"
    assert_false test -e "$WORK/data/state/custom-cert"
    assert_eq "$(stat -c %i "$(CRT)")" "$ino" "inode kept through rollback"
    # Nothing left to roll back to.
    _run --rollback
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "No certificate backup"
    _teardown
}

# A TLS server on a free port standing in for intact_nginx on 443.
_serve() {  # _serve <crt> <key>; sets TLS_CHECK and SERVER_PID
    local port=$(( 20000 + RANDOM % 20000 )) _
    openssl s_server -accept "127.0.0.1:${port}" -cert "$1" -key "$2" -quiet -www >/dev/null 2>&1 &
    SERVER_PID=$!
    TLS_CHECK="127.0.0.1:${port}"
    for _ in $(seq 1 50); do
        (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null && return 0
        sleep 0.1
    done
}

test_restarts_running_consumers_and_verifies_served_cert() {
    _setup
    DOCKER_UP=1; RUNNING="intact_nginx intact_kibana"
    _serve "$FIX/good.crt" "$FIX/good.key"   # what nginx serves once restarted
    _run "$FIX/good.crt" "$FIX/good.key"
    kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null
    assert_eq "$RUN_RC" "0" "rc ($RUN_OUT)"
    assert_true grep -q "restart intact_nginx" "$WORK/docker.log"
    assert_true grep -q "restart intact_kibana" "$WORK/docker.log"
    assert_false grep -q "restart intact_portainer" "$WORK/docker.log"
    assert_contains "$RUN_OUT" "serves the new certificate"
    _teardown
}

test_still_serving_old_cert_fails_loudly() {
    _setup
    DOCKER_UP=1; RUNNING="intact_nginx"
    _serve "$FIX/box.crt" "$FIX/box.key"     # nginx did not pick it up
    _run "$FIX/good.crt" "$FIX/good.key"
    kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null
    assert_eq "$RUN_RC" "1" "mismatch rc"
    assert_contains "$RUN_OUT" "STILL SERVES A DIFFERENT CERTIFICATE"
    _teardown
}

# change_ip.sh sets FORCE_CERT_REGEN=1; with the marker present the customer
# cert must survive generate_certificates. Without it, it regenerates (so this
# test is not passing by accident).
_regen() {
    (
        SCRIPT_DIR="$WORK"; CONFIG_FILE="$WORK/config.yaml"; LOG_FILE=/dev/null
        source ../lib/common.sh; source ../lib/config.sh; source ../lib/modules/shared.sh
        DOMAIN=10.0.0.9 FORCE_CERT_REGEN=1 generate_certificates
    ) >/dev/null 2>&1
}

test_force_cert_regen_keeps_custom_cert() {
    _setup
    _run "$FIX/good.crt" "$FIX/good.key"; assert_eq "$RUN_RC" "0"
    local sums; sums="$(_sums)"
    _regen
    assert_eq "$(_sums)" "$sums" "custom cert kept by FORCE_CERT_REGEN"
    rm -f "$WORK/data/state/custom-cert"
    _regen
    assert_ne "$(_sums)" "$sums" "without the marker it regenerates"
    _teardown
}

test_combined_pem_never_puts_the_key_in_the_crt() {
    _setup
    _run "$FIX/combined.pem" "$FIX/combined.pem"
    assert_eq "$RUN_RC" "0" "combined as cert and key ($RUN_OUT)"
    assert_false grep -q "PRIVATE KEY" "$(CRT)"
    assert_false grep -q "PRIVATE KEY" "$WORK/data/state/nginx/ssl/nginx-cert.crt"
    assert_false grep -q "PRIVATE KEY" "$WORK/modules/iris/config/certificates/web_certificates/iris_dev_cert.pem"
    assert_eq "$(_fp "$(CRT)")" "$(_fp "$FIX/good.crt")"
    assert_eq "$(openssl pkey -in "$(KEY)" -pubout)" "$(openssl pkey -in "$FIX/good.key" -pubout)"
    _run "$FIX/combined.pem" "$FIX/good.key"
    assert_eq "$RUN_RC" "0" "combined as cert only"
    assert_false grep -q "PRIVATE KEY" "$(CRT)"
    _teardown
}

test_failed_write_restores_the_previous_pair() {
    _setup
    local before ino; before="$(_sums)"; ino="$(stat -c %i "$(KEY)")"
    CAT_FAIL='*/new.key'          # the key write fails after the truncate
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "previous certificate was put back"
    assert_eq "$(_sums)" "$before" "pair restored"
    assert_eq "$(stat -c %i "$(KEY)")" "$ino" "restored in place"
    assert_false test -e "$WORK/data/state/custom-cert"
    _teardown
}

test_failed_restore_is_reported_honestly() {
    _setup
    CAT_FAIL='*.key'              # the restore of the key fails too
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "Could NOT restore the previous certificate"
    assert_contains "$RUN_OUT" "data/state/nginx/secrets/cert-backup-"
    assert_not_contains "$RUN_OUT" "was put back"
    _teardown
}

test_interrupted_write_restores_the_previous_pair() {
    _setup
    local before; before="$(_sums)"
    CAT_TERM='*/new.key'
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "previous certificate was put back"
    assert_eq "$(_sums)" "$before" "pair restored after SIGTERM"
    _teardown
}

test_hangup_during_the_write_restores_the_previous_pair() {
    _setup
    local before; before="$(_sums)"
    CAT_TERM='*/new.key'; CAT_SIGNAL=HUP     # an ssh drop
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "previous certificate was put back"
    assert_eq "$(_sums)" "$before" "pair restored after SIGHUP"
    _teardown
}

# Interrupted after the pair is written but during the marker write: the pair
# goes back too, so a customer pair is never left without its marker.
test_interrupted_marker_write_restores_pair_and_marker() {
    _setup
    local before; before="$(_sums)"
    CAT_TERM='*/custom-cert'
    _run "$FIX/good.crt" "$FIX/good.key"
    assert_ne "$RUN_RC" "0"
    assert_contains "$RUN_OUT" "previous certificate was put back"
    assert_eq "$(_sums)" "$before" "pair restored"
    assert_false test -e "$WORK/data/state/custom-cert"
    _teardown
}

test_trusted_and_x509_certificate_blocks_are_kept() {
    _setup
    local f
    for f in ca-trusted.crt ca-x509.crt; do
        _run "$FIX/good.crt" "$FIX/good.key" "$FIX/$f"
        assert_eq "$RUN_RC" "0" "$f ($RUN_OUT)"
        assert_eq "$(grep -c -- '-----BEGIN CERTIFICATE-----' "$(CRT)")" "2" "$f: chain kept as a plain block"
        assert_false grep -qE "TRUSTED|X509 CERTIFICATE" "$(CRT)"
        assert_eq "$(awk '/BEGIN CERTIFICATE/{n++} n==2' "$(CRT)" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)" "$(_fp "$FIX/ca.crt")" "$f: second block is the CA"
        assert_eq "$(_fp "$(CRT)")" "$(_fp "$FIX/good.crt")" "$f: leaf first"
    done
    _teardown
}

test_not_enough_disk_space_changes_nothing() {
    _setup
    FAKE_DF_AVAIL=100
    _assert_refused "Not enough free disk space" "$FIX/good.crt" "$FIX/good.key"
    _teardown
}

test_install_and_rollback_need_root_check_does_not() {
    _setup
    NOROOT=""
    if [[ $EUID -ne 0 ]]; then
        _assert_refused "Run with sudo" "$FIX/good.crt" "$FIX/good.key"
        _run --rollback
        assert_ne "$RUN_RC" "0"
        assert_contains "$RUN_OUT" "Run with sudo"
    fi
    _run --check "$FIX/good.crt" "$FIX/good.key"
    assert_eq "$RUN_RC" "0" "--check without root ($RUN_OUT)"
    _teardown
}

test_rollback_backs_up_the_pair_it_replaces() {
    _setup
    _run "$FIX/good.crt" "$FIX/good.key"; assert_eq "$RUN_RC" "0"
    _run --rollback;                      assert_eq "$RUN_RC" "0" "rollback ($RUN_OUT)"
    local b; b="$(find "$WORK/data/state/nginx/secrets" -maxdepth 1 -name 'before-rollback-*')"
    assert_ne "$b" "" "before-rollback backup exists"
    assert_eq "$(_fp "$b/nginx-cert.crt")" "$(_fp "$FIX/good.crt")" "it holds the replaced customer cert"
    assert_true test -f "$b/custom-cert"
    assert_eq "$(stat -c %a "$b/nginx-cert.key")" "600"
    _teardown
}

# A marker with no certificate behind it must not protect the cert generated next.
test_stale_marker_is_removed_when_the_cert_is_regenerated() {
    _setup
    rm -f "$(CRT)" "$WORK/data/state/nginx/ssl/nginx-cert.crt"
    echo "sha256=stale" > "$WORK/data/state/custom-cert"
    (
        SCRIPT_DIR="$WORK"; CONFIG_FILE="$WORK/config.yaml"; LOG_FILE=/dev/null
        source ../lib/common.sh; source ../lib/config.sh; source ../lib/modules/shared.sh
        generate_certificates
    ) >/dev/null 2>&1
    assert_true test -s "$(CRT)"
    assert_false test -e "$WORK/data/state/custom-cert"
    _teardown
}

# change_ip.sh must not take the "old IP" from a customer cert's CN on a box
# without Velociraptor: that IP may not be this box's.
test_change_ip_ignores_a_customer_cert_cn() {
    _setup
    printf 'domain: 10.0.0.9\nmodules:\n  velociraptor:\n    enabled: false\n' > "$WORK/config.yaml"
    # The live cert names 10.0.0.77 (not this box's applied IP, 10.0.0.5).
    openssl req -x509 -nodes -days 30 -newkey rsa:2048 -keyout "$WORK/k" -out "$WORK/c" \
        -subj /CN=10.0.0.77 >/dev/null 2>&1
    cat "$WORK/c" > "$(CRT)"
    _applied() (
        LOG_FILE=/dev/null
        source ../scripts/change_ip.sh    # sets SCRIPT_DIR to this repo: override after
        SCRIPT_DIR="$WORK"; CONFIG_FILE="$WORK/config.yaml"
        _applied_ip 2>/dev/null
    )
    assert_eq "$(_applied)" "10.0.0.77" "no marker: the self-signed CN is the applied IP"
    echo "sha256=x" > "$WORK/data/state/custom-cert"
    assert_eq "$(_applied)" "10.0.0.9" "marker, no VolWeb: config.yaml domain"
    mkdir -p "$WORK/modules/volweb"
    echo "VOLWEB_CSRF_TRUSTED_ORIGINS=https://10.0.0.5,http://intact_nginx" > "$WORK/modules/volweb/.env"
    assert_eq "$(_applied)" "10.0.0.5" "marker: VolWeb's CSRF origin"
    _teardown
}

run_all_tests; _rc=$?
rm -rf "$FIX"
exit $_rc
