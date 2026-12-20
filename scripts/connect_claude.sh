#!/bin/bash
# Intact.AI — connect the backend to the operator's Claude Code subscription.
#
# The appliance does not install Claude Code or sign in to it, the same as codex
# (scripts/refresh_codex.sh). The operator does both on the host, as the user
# who owns the appliance directory:
#
#   curl -fsSL https://claude.ai/install.sh | bash
#   claude setup-token            # prints a long-lived token for servers
#
# then, in the appliance directory:
#
#   sudo ./scripts/connect_claude.sh      # paste the token when asked
#
# This script:
#   1. stores the token in modules/backend/secrets/claude_oauth_token (0600 in a
#      0700 dir, gitignored), read by the backend through a read-only mount;
#   2. stamps where Claude Code lives on the host (~/.local/share/claude) into
#      modules/backend/.env;
#   3. recreates the backend ONLY when its mounts are missing or point elsewhere.
#      A restart would not do: compose resolves mounts when a container is
#      CREATED. With the mounts already in place, a new token is read on the
#      next call and nothing restarts;
#   4. asks the backend itself whether it now sees the CLI and the token.
#
# Why a setup-token and not the normal `claude` login: that login's access token
# expires within hours, and refreshing it from the box could invalidate your own
# copy on the host. A setup-token is made for servers and nothing refreshes it.
#
# Usage:
#   sudo ./scripts/connect_claude.sh                 # asks for the token
#   echo "$TOKEN" | sudo ./scripts/connect_claude.sh # or reads it from stdin
#   sudo ./scripts/connect_claude.sh --disconnect    # deletes the stored token

set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/config.yaml"
LOG_FILE="${SCRIPT_DIR}/connect_claude_$(date +%Y%m%d_%H%M%S).log"
export INTACT_HOST_PATH="$SCRIPT_DIR"

source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/config.sh"
source "${SCRIPT_DIR}/lib/docker.sh"

BACKEND_ENV="${SCRIPT_DIR}/modules/backend/.env"
COMPOSE_FILE="${SCRIPT_DIR}/modules/backend/docker-compose.yaml"
SECRET_DIR="${SCRIPT_DIR}/modules/backend/secrets"
TOKEN_FILE="${SECRET_DIR}/claude_oauth_token"
# What `claude setup-token` prints (services/agentic/claude_cli.py TOKEN_RE).
TOKEN_RE='^sk-ant-oat[0-9][0-9]-[A-Za-z0-9_-]{20,}$'

usage() {
    sed -n '2,34p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
}
[[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && usage

check_root
[[ -f "$BACKEND_ENV" ]] || { log_error "not an installed appliance: ${BACKEND_ENV} is missing"; exit 1; }

if [[ "${1:-}" == "--disconnect" ]]; then
    rm -f "$TOKEN_FILE"
    log_success "Claude token deleted. Case Analysis stops using the Claude subscription at its next call."
    exit 0
fi

# --- 1. the token -------------------------------------------------------------------
token=""
if [[ -t 0 ]]; then
    read -r -s -p "Paste the token that \`claude setup-token\` printed: " token
    echo
else
    read -r token
fi
token="$(printf '%s' "$token" | tr -d '[:space:]')"
if [[ ! "$token" =~ $TOKEN_RE ]]; then
    log_error "that is not a setup-token (it starts with sk-ant-oat01-). Run \`claude setup-token\` and paste what it prints."
    exit 1
fi
mkdir -p "$SECRET_DIR" && chmod 700 "$SECRET_DIR"
( umask 077 && printf '%s\n' "$token" > "${TOKEN_FILE}.tmp" ) && mv -f "${TOKEN_FILE}.tmp" "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
unset token
log_success "Token stored in ${TOKEN_FILE} (0600)."

# --- 2. where Claude Code lives -------------------------------------------------------
before="$(sed -n 's/^INTACT_HOST_CLAUDE_PKG=//p' "$BACKEND_ENV" 2>/dev/null | tail -1)"
_stamp_host_claude_paths "$BACKEND_ENV"
after="$(sed -n 's/^INTACT_HOST_CLAUDE_PKG=//p' "$BACKEND_ENV" 2>/dev/null | tail -1)"

# --- 3. recreate only when the mounts are not what .env now says --------------------
mounted="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/host/claude-pkg"}}{{.Source}}{{end}}{{end}}' intact_backend 2>/dev/null)"
secrets_mounted="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/host/backend-secrets"}}yes{{end}}{{end}}' intact_backend 2>/dev/null)"
if [[ "$mounted" != "$after" || "$secrets_mounted" != "yes" || "$before" != "$after" ]]; then
    log_info "Recreating intact_backend so the Claude mounts take effect…"
    if ! ( cd "$(dirname "$COMPOSE_FILE")" && \
           docker compose up -d --force-recreate --no-deps --no-build backend 2>&1 \
             | tee -a "$LOG_FILE" ); then
        log_error "backend recreate failed — check: docker ps -a | grep intact_backend"
        exit 1
    fi
else
    log_info "The backend already has the Claude mounts: no restart needed."
fi

# --- 4. ask the backend ---------------------------------------------------------------
log_info "Asking the backend whether it can see Claude Code and the token…"
for _ in $(seq 1 30); do
    docker exec intact_backend true 2>/dev/null && break
    sleep 2
done
if docker exec intact_backend sh -lc \
       'PYTHONPATH=/app python3 -c "
from services.agentic import claude_cli as c
d = c.detect()
print(\"PATH:\", d.get(\"path\") or \"(not found)\")
print(\"VERSION:\", d.get(\"version\") or \"-\")
print(\"CONNECTED:\", bool(d.get(\"authenticated\")))
raise SystemExit(0 if d.get(\"installed\") and d.get(\"authenticated\") else 1)
"' 2>&1 | grep -v '^\[' | tee -a "$LOG_FILE"; then
    log_success "Claude is connected. In Settings → Agentic choose Anthropic (Subscription), then Test connection."
else
    log_error "the backend cannot use Claude yet."
    log_info  "Claude Code is looked for in: ${after}/versions/  (install it there with the official installer)"
    exit 1
fi
