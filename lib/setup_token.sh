#!/bin/bash
# Intact.AI — the dashboard's one-time setup token.
#
# WHY. While config.yaml has first_login: true (every fresh install, and every
# password recovery) /api/auth/setup used to accept the FIRST visitor from the
# network. QA: an attacker locks the operator out, waits for them to reopen
# setup, and claims the appliance. Setup now also needs this token. It lives in
# data/state/backend/setup_token -- root-only on the host, read by the backend
# through its /app/data mount (services/auth_service.py:setup_token_path) -- so
# reaching the page is no longer enough. The backend deletes the file when
# setup succeeds; that is how the token is spent.
#
# Callers set SCRIPT_DIR to the Intact.AI root (install.sh, scripts/*.sh do).

setup_token_file() { printf '%s/data/state/backend/setup_token' "${SCRIPT_DIR}"; }

# new_setup_token [TTL_SECONDS] [PURPOSE] -- replace any token with a fresh one
# and print it on stdout. It expires TTL_SECONDS from now (default 24 h; install passes
# 7 days): a token printed into a terminal, a ticket or a screenshot should not
# stay a way to claim the box forever. The expiry is a Unix epoch in
# <token>.expires, written BEFORE the token so the backend never sees the new
# token next to the old expiry. A token without one (older code) lives 7 days
# from its file time (auth_service.SETUP_TOKEN_LEGACY_LIFE), and the sidecar can
# only shorten that.
# PURPOSE (<token>.purpose, also written first): "reset" -- reset-login.sh, the
# one token that may reopen setup on a box that has users -- or "install" (the
# default): claims a box with no users only. A re-run install on a claimed box
# with a stale first_login: true used to mint a token that reopened setup.
new_setup_token() {
    local f dir tok ttl="${1:-86400}" purpose="${2:-install}"
    [[ "$ttl" =~ ^[0-9]+$ ]] || return 1
    [[ "$purpose" == install || "$purpose" == reset ]] || return 1
    f="$(setup_token_file)"
    dir="${f%/*}"
    # 43 url-safe chars = 256 bits from the kernel CSPRNG: typed or pasted once,
    # never worth guessing behind a per-client lockout.
    tok="$(LC_ALL=C tr -dc 'A-Za-z0-9_-' </dev/urandom 2>/dev/null | head -c 43)"
    [[ ${#tok} -eq 43 ]] || return 1
    # A directory bind mount, not a single-file one, so a temp+rename is safe
    # here and means the backend never reads a half-written token.
    (
        umask 077
        mkdir -p "$dir" && chmod 700 "$dir" &&
            printf '%s\n' "$(( $(date +%s) + ttl ))" >"${f}.expires.tmp" &&
            chmod 600 "${f}.expires.tmp" && mv -f "${f}.expires.tmp" "${f}.expires" &&
            printf '%s\n' "$purpose" >"${f}.purpose.tmp" &&
            chmod 600 "${f}.purpose.tmp" && mv -f "${f}.purpose.tmp" "${f}.purpose" &&
            printf '%s\n' "$tok" >"${f}.tmp" && chmod 600 "${f}.tmp" &&
            mv -f "${f}.tmp" "$f"
    ) || {
        # A sidecar may already sit beside the OLD token: without its purpose
        # file that token reads as install again, never as a reset (review).
        rm -f "${f}.tmp" "${f}.expires.tmp" "${f}.purpose.tmp" "${f}.purpose"
        return 1
    }
    printf '%s\n' "$tok"
}

# setup_token_expired -- true when the token has passed its expiry (the same
# rules as auth_service._token_expires_at: the earlier of the sidecar and the
# file time + 7 days; an unreadable sidecar = expired).
setup_token_expired() {
    local f exp cap
    f="$(setup_token_file)"
    cap="$(stat -c %Y "$f" 2>/dev/null)" || return 0
    cap=$(( cap + 604800 ))
    exp=$cap
    if [[ -e "${f}.expires" ]]; then
        exp="$(tr -d '[:space:]' <"${f}.expires" 2>/dev/null)"
        [[ "$exp" =~ ^[0-9]+$ ]] || return 0
        (( exp < cap )) || exp=$cap
    fi
    (( exp <= $(date +%s) ))
}

# ensure_setup_token [TTL_SECONDS] [PURPOSE] -- keep an existing, unexpired token
# (a re-run of the install must not invalidate the one already shown), else make
# one with new_setup_token TTL_SECONDS PURPOSE; print it either way.
ensure_setup_token() {
    local f tok
    f="$(setup_token_file)"
    if [[ -s "$f" ]] && ! setup_token_expired; then
        tok="$(tr -d '[:space:]' <"$f")"
        if [[ -n "$tok" ]]; then
            chmod 600 "$f" 2>/dev/null
            printf '%s\n' "$tok"
            return 0
        fi
    fi
    new_setup_token "$@"
}
