#!/bin/bash
# Intact.AI — install the customer's own TLS certificate on the appliance.
#
# One pair serves every web UI: modules/nginx/ssl/nginx-cert.{crt,key} is
# bind-mounted by intact_nginx (443), Kibana's native TLS, the Timesketch and
# IRIS nginx, and Portainer; IRIS also keeps a copy. On a migrated box those
# paths are hard links (or symlinks) into data/state/nginx/ssl/.
#
# THE TRAP: the files are rewritten IN PLACE (`cat new > file`, same inode).
# rm + recreate leaves every bind mount pinned to the old inode, and a restart
# keeps serving the OLD certificate. It would also split the data/state link.
#
# data/state/custom-cert marks the pair as the customer's: generate_certificates
# (install, change_ip.sh's FORCE_CERT_REGEN) never regenerates over it.
#
# Usage: see usage() below. INTACT_ROOT points it at another appliance tree
# (the tests use a temp tree); INTACT_TLS_CHECK is the host:port it verifies.
# INTACT_CERT_TEST_NOROOT=1 skips the root check: for the test suite only.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="${INTACT_ROOT:-$REPO_DIR}"
# shellcheck disable=SC2034  # read by lib/config.sh:read_config
CONFIG_FILE="${SCRIPT_DIR}/config.yaml"
LOG_FILE="${LOG_FILE:-/dev/null}"

# Same libs change_ip.sh uses: read_config, is_enabled, log_*, and
# recreate_cert_consumers (lib/health.sh); sync_iris_web_cert (the install
# path's lib/modules/shared.sh) refreshes IRIS's copy.
source "${REPO_DIR}/lib/common.sh"
source "${REPO_DIR}/lib/config.sh"
source "${REPO_DIR}/lib/health.sh"
source "${REPO_DIR}/lib/modules/shared.sh"

CRT="${SCRIPT_DIR}/modules/nginx/ssl/nginx-cert.crt"
KEY="${SCRIPT_DIR}/modules/nginx/ssl/nginx-cert.key"
MARKER="${SCRIPT_DIR}/data/state/custom-cert"
# Under a secrets/ dir on purpose: fix_source_permissions (every install and
# upgrade) resets other files to 644 and dirs to 755, which would leave the
# backed-up private key world-readable. */secrets/* is exempt and kept 0700.
BACKUP_ROOT="${SCRIPT_DIR}/data/state/nginx/secrets"
TLS_CHECK="${INTACT_TLS_CHECK:-127.0.0.1:443}"

usage() {
    cat <<EOF
Usage: sudo bash scripts/install-cert.sh <cert.pem> <key.pem> [chain.pem] [--force-name]
       sudo bash scripts/install-cert.sh --check <cert.pem> <key.pem> [chain.pem]
       sudo bash scripts/install-cert.sh --rollback

Install your own TLS certificate for the dashboard and every Intact web UI.

  cert.pem      The server certificate (PEM). May already contain the chain.
  key.pem       Its private key (PEM, not password-protected).
  chain.pem     Intermediate certificates, appended after the certificate.

Options:
  --check       Only validate the files; change nothing.
  --force-name  Install even though the certificate does not name this box's
                address (config.yaml domain or a server IP), e.g. when users
                reach it by a DNS name this box cannot resolve.
  --rollback    Put back the certificate that was there before the last install.
  -h, --help    Show this help.

The current pair is backed up to data/state/nginx/secrets/cert-backup-<time>/.
Upgrades and change_ip.sh keep an installed certificate.
EOF
}

die() { log_error "$1"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
chmod 700 "$TMP"

_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
_field() { openssl x509 -in "$1" -noout "-$2" -nameopt RFC2253 | cut -d= -f2-; }

# Every name the certificate is valid for: SAN entries, then the CN.
_cert_names() {
    {
        openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n' \
            | sed -n 's/^ *\(DNS\|IP Address\):\(.*\)$/\2/p'
        openssl x509 -in "$1" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= *//p'
    } | awk '!seen[$0]++'
}

# Addresses users reach this box at: config.yaml domain and the server's IPs.
_box_addresses() {
    local d
    d="$(read_config "['domain']")"
    [[ -n "$d" && "$d" != CHANGE-ME && "$d" != localhost ]] && echo "$d"
    hostname -I 2>/dev/null | tr ' ' '\n' | sed '/^$/d'
}

# True when a certificate name covers one of the box addresses: exactly, by a
# one-label wildcard, or as a DNS name that resolves to one of them.
_names_cover_box() {
    local names="$1" addrs="$2" n a ip
    while IFS= read -r n; do
        [[ -n "$n" ]] || continue
        while IFS= read -r a; do
            [[ -n "$a" ]] || continue
            [[ "${n,,}" == "${a,,}" ]] && return 0
            [[ "$n" == '*.'* && "${a#*.}" == "${n#\*.}" && "$a" == *.* ]] && return 0
        done <<< "$addrs"
        [[ "$n" == *'*'* ]] && continue
        while read -r ip _; do
            grep -qxF -- "$ip" <<< "$addrs" && return 0
        done < <(timeout 5 getent ahosts "$n" 2>/dev/null)
    done <<< "$names"
    return 1
}

# Validate the files and build the new pair in $TMP/new.crt + $TMP/new.key.
# Exits non-zero (nothing changed) on any refusal.
validate() {
    local cert="$1" key="$2" chain="${3:-}" force_name="$4" f
    for f in "$cert" "$key" ${chain:+"$chain"}; do
        [[ -f "$f" && -r "$f" ]] || die "Cannot read $f"
    done

    grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$key" || die "$key is not a PEM private key"
    if grep -qE -- '-----BEGIN ENCRYPTED PRIVATE KEY-----|^Proc-Type: 4,ENCRYPTED' "$key"; then
        die "$key is password-protected. Remove the password first: openssl pkey -in $key -out key-plain.pem"
    fi
    # Written as openssl re-emits it (PKCS#8): the form every consumer reads.
    ( umask 077; openssl pkey -in "$key" -passin pass: -out "$TMP/new.key" 2>/dev/null ) \
        || die "openssl cannot read the private key in $key"

    # Plain, TRUSTED and old-style X509 CERTIFICATE blocks are all certificates.
    local any_cert='-----BEGIN (TRUSTED |X509 )?CERTIFICATE-----'
    grep -qE -- "$any_cert" "$cert" || die "$cert is not a PEM certificate"
    openssl crl2pkcs7 -nocrl -certfile "$cert" >/dev/null 2>&1 || die "$cert holds a damaged certificate"
    if [[ -n "$chain" ]]; then
        grep -qE -- "$any_cert" "$chain" || die "$chain is not a PEM certificate chain"
        openssl crl2pkcs7 -nocrl -certfile "$chain" >/dev/null 2>&1 || die "$chain holds a damaged certificate"
    fi
    # Certificates only, re-emitted by openssl in order as plain CERTIFICATE
    # blocks: a combined cert+key file (HAProxy style) would otherwise put the
    # private key into the world-readable .crt and IRIS's copy.
    openssl crl2pkcs7 -nocrl -certfile "$cert" ${chain:+-certfile "$chain"} | openssl pkcs7 -print_certs \
        | awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' > "$TMP/new.crt"
    grep -q -- '-----BEGIN CERTIFICATE-----' "$TMP/new.crt" || die "$cert holds no certificate"
    local given kept
    given="$(cat "$cert" ${chain:+"$chain"} | grep -cE -- "$any_cert")"
    kept="$(grep -c -- '-----BEGIN CERTIFICATE-----' "$TMP/new.crt")"
    (( kept >= given )) || log_warn "Only ${kept} of the ${given} certificate blocks given could be read; the rest are left out."
    # The first certificate is the one nginx presents with the key.
    openssl x509 -in "$TMP/new.crt" -out "$TMP/leaf.crt"
    # Everything after the leaf: the chain, from either file.
    awk '/-----BEGIN CERTIFICATE-----/{n++} n>1' "$TMP/new.crt" > "$TMP/chain.pem"

    if ! cmp -s <(openssl x509 -in "$TMP/leaf.crt" -noout -pubkey) <(openssl pkey -in "$TMP/new.key" -pubout); then
        die "The private key does not belong to the certificate (the first certificate in $cert)."
    fi

    local not_after; not_after="$(_field "$TMP/leaf.crt" enddate)"
    openssl x509 -in "$TMP/leaf.crt" -noout -checkend 0 >/dev/null || die "The certificate expired on $not_after."
    openssl x509 -in "$TMP/leaf.crt" -noout -checkend 2592000 >/dev/null \
        || log_warn "The certificate expires within 30 days ($not_after)."

    local names addrs
    names="$(_cert_names "$TMP/leaf.crt")"
    addrs="$(_box_addresses)"
    openssl x509 -in "$TMP/leaf.crt" -noout -ext subjectAltName 2>/dev/null | grep -q . \
        || log_warn "The certificate has no subjectAltName: browsers ignore the CN and will reject it."
    if ! _names_cover_box "$names" "$addrs"; then
        if [[ "$force_name" == true ]]; then
            log_warn "The certificate does not name this box (--force-name given, continuing)."
        else
            log_error "The certificate does not name this box."
            log_error "  Certificate names: $(tr '\n' ' ' <<< "$names")"
            log_error "  This box is:       $(tr '\n' ' ' <<< "$addrs")"
            die "Use a certificate for the name users type, or add --force-name if that name does not resolve here."
        fi
    fi

    if [[ -s "$TMP/chain.pem" ]]; then
        openssl verify -untrusted "$TMP/chain.pem" "$TMP/leaf.crt" >/dev/null 2>&1 \
            || log_warn "Could not verify the chain against this box's trusted CAs (normal for a private CA). Browsers must trust its root."
    else
        openssl verify "$TMP/leaf.crt" >/dev/null 2>&1 \
            || log_warn "No chain given and the certificate does not verify on its own: include the intermediate certificates if your CA has any."
    fi

    log_info "Certificate: $(_field "$TMP/leaf.crt" subject)"
    log_info "  Issuer:    $(_field "$TMP/leaf.crt" issuer)"
    log_info "  Expires:   $not_after"
    log_info "  Names:     $(tr '\n' ' ' <<< "$names")"
}

# Write a pair over the live files IN PLACE (see the header), then re-assert
# the modes: 640 so Kibana (uid 1000, gid 0) reads the key; never world-read.
_write_pair() {
    cat "$1" > "$CRT" && cat "$2" > "$KEY" || return 1
    chmod 644 "$CRT"; chmod 640 "$KEY"
}

# Refresh IRIS's copy, restart every container serving the pair, and check what
# 443 now serves. Returns 1 when 443 serves a different certificate.
_apply() {
    if is_enabled "$(read_config "['modules']['iris']['enabled']")"; then
        sync_iris_web_cert || log_warn "Could not refresh IRIS's copy of the certificate."
    fi
    if ! docker info >/dev/null 2>&1; then
        log_warn "Docker is not running: restart the stacks yourself to serve the new certificate."
        return 0
    fi
    recreate_cert_consumers || true

    local want served="" _
    want="$(_fp "$CRT")"
    for _ in 1 2 3 4 5; do
        served="$(timeout 10 openssl s_client -connect "$TLS_CHECK" </dev/null 2>/dev/null \
            | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)" || true
        [[ -n "$served" ]] && break
        sleep 2
    done
    if [[ -z "$served" ]]; then
        log_warn "Could not read the certificate served on $TLS_CHECK; check: docker logs intact_nginx"
    elif [[ "$served" != "$want" ]]; then
        log_error "=================================================================="
        log_error "$TLS_CHECK STILL SERVES A DIFFERENT CERTIFICATE ($served)."
        log_error "The files are written, but nginx did not pick them up."
        log_error "Try: docker restart intact_nginx   (or re-run with --rollback)"
        log_error "=================================================================="
        return 1
    else
        log_success "$TLS_CHECK serves the new certificate ($want)."
    fi
}

# Put the live pair back from backup dir $1, saying honestly whether it worked.
# Make the live marker match dir $1: its custom-cert, or no marker at all.
_marker_from() {
    if [[ -f "$1/custom-cert" ]]; then cat "$1/custom-cert" > "$MARKER"; else rm -f "$MARKER"; fi
}

_restore_from() {
    if _write_pair "$1/nginx-cert.crt" "$1/nginx-cert.key" && _marker_from "$1"; then
        log_warn "The previous certificate was put back."
    else
        log_error "Could NOT restore the previous certificate: copy it back by hand from $1"
    fi
}

# _write_guarded <crt> <key> <backup dir> <marker dir>: write the pair and the
# marker of <marker dir> as one step. If any of it fails (full disk: `cat > file`
# has already truncated it) or the run is interrupted (HUP: an ssh drop), the
# pair AND marker are restored from <backup dir>, so a customer pair is never
# left unmarked, nor a self-signed one marked.
_write_guarded() {
    RESTORE_FROM="$3"
    trap '_restore_from "$RESTORE_FROM"; exit 1' INT TERM HUP
    if ! { _write_pair "$1" "$2" && _marker_from "$4"; }; then
        trap - INT TERM HUP
        log_error "Writing the certificate failed."
        _restore_from "$3"
        return 1
    fi
    trap - INT TERM HUP
}

# The new pair and the backup must fit on the target filesystem, with a margin.
_check_space() {
    local need=1048576 f avail
    for f in "$@" "$CRT" "$KEY"; do need=$(( need + $(stat -c %s "$f") )); done
    avail="$(df -B1 --output=avail "$CRT" 2>/dev/null | tail -1 | tr -d ' ')"
    if [[ ! "$avail" =~ ^[0-9]+$ ]]; then
        log_warn "Could not check the free disk space; continuing."
    elif (( avail < need )); then
        die "Not enough free disk space next to ${CRT#"$SCRIPT_DIR"/} (${avail} bytes free, ${need} needed); nothing changed."
    fi
}

# Copy the live pair (and marker) to $BACKUP_ROOT/<prefix>-<UTC time>; sets BDIR.
_backup_current() {
    # Nanoseconds: two runs in one second must not collide, and names sort by time.
    BDIR="${BACKUP_ROOT}/$1-$(date -u +%Y%m%dT%H%M%S.%NZ)"
    mkdir -p "$BACKUP_ROOT"; chmod 700 "$BACKUP_ROOT"
    ( umask 077; mkdir "$BDIR" ) || die "Could not create the backup $BDIR"
    { cp "$CRT" "$BDIR/nginx-cert.crt" && cp "$KEY" "$BDIR/nginx-cert.key"; } \
        || die "Could not back up the current certificate to $BDIR; nothing changed."
    [[ ! -f "$MARKER" ]] || cp "$MARKER" "$BDIR/custom-cert"
    chmod 600 "$BDIR"/*
    log_info "Backed up the current certificate to ${BDIR#"$SCRIPT_DIR"/}"
}

_require_live_pair() {
    [[ -f "$CRT" && -f "$KEY" ]] || die "No certificate at ${CRT#"$SCRIPT_DIR"/}; install Intact.AI first."
    [[ -w "$CRT" && -w "$KEY" ]] || die "Cannot write ${CRT#"$SCRIPT_DIR"/}; run with sudo."
}

do_install() {
    _require_live_pair
    validate "$@"

    _check_space "$TMP/new.crt" "$TMP/new.key"
    _backup_current cert-backup
    {
        echo "subject=$(_field "$TMP/leaf.crt" subject)"
        echo "issuer=$(_field "$TMP/leaf.crt" issuer)"
        echo "notAfter=$(_field "$TMP/leaf.crt" enddate)"
        echo "sha256=$(_fp "$TMP/leaf.crt")"
        echo "installed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } > "$TMP/custom-cert"
    _write_guarded "$TMP/new.crt" "$TMP/new.key" "$BDIR" "$TMP" || exit 1
    log_success "Certificate installed. Undo with: sudo bash scripts/install-cert.sh --rollback"
    _apply
}

do_rollback() {
    _require_live_pair
    local bdir
    bdir="$(find "$BACKUP_ROOT" -maxdepth 1 -type d -name 'cert-backup-*' 2>/dev/null | sort | tail -1)"
    [[ -n "$bdir" ]] || die "No certificate backup to roll back to."
    [[ -f "$bdir/nginx-cert.crt" && -f "$bdir/nginx-cert.key" ]] || die "Backup $bdir is incomplete; nothing changed."
    cmp -s <(openssl x509 -in "$bdir/nginx-cert.crt" -noout -pubkey) <(openssl pkey -in "$bdir/nginx-cert.key" -pubout) \
        || die "Backup $bdir holds a key that does not match its certificate; nothing changed."

    _check_space "$bdir/nginx-cert.crt" "$bdir/nginx-cert.key"
    # Named so --rollback never picks it: a second rollback goes further back,
    # not back to the pair this one replaces.
    _backup_current before-rollback
    # The backup carries the marker only when the pair it replaced was a customer one.
    _write_guarded "$bdir/nginx-cert.crt" "$bdir/nginx-cert.key" "$BDIR" "$bdir" || exit 1
    # Renamed, not deleted: the next --rollback goes one install further back.
    mv "$bdir" "${BACKUP_ROOT}/rolled-back-${bdir##*/}"
    log_success "Restored the certificate from ${bdir#"$SCRIPT_DIR"/}"
    _apply
}

main() {
    local mode=install force_name=false args=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)    usage; return 0 ;;
            --check)      mode=check ;;
            --rollback)   mode=rollback ;;
            --force-name) force_name=true ;;
            -*)           usage >&2; die "Unknown option: $1" ;;
            *)            args+=("$1") ;;
        esac
        shift
    done
    # INTACT_CERT_TEST_NOROOT=1 is for tests/test_install_cert.sh only.
    if [[ "$mode" != check && $EUID -ne 0 && "${INTACT_CERT_TEST_NOROOT:-}" != 1 ]]; then
        die "Run with sudo: installing or rolling back a certificate needs root (--check does not)."
    fi
    case "$mode" in
        rollback)
            [[ ${#args[@]} -eq 0 ]] || die "--rollback takes no files"
            do_rollback ;;
        *)
            [[ ${#args[@]} -eq 2 || ${#args[@]} -eq 3 ]] || { usage >&2; exit 1; }
            if [[ "$mode" == check ]]; then
                validate "${args[0]}" "${args[1]}" "${args[2]:-}" "$force_name"
                log_success "The certificate and key are good to install."
            else
                do_install "${args[0]}" "${args[1]}" "${args[2]:-}" "$force_name"
            fi ;;
    esac
}

main "$@"
