#!/bin/bash
# nginx.conf is the one file that takes the whole dashboard down if it is wrong,
# and an upgrade cannot repair it (it reverts nginx's image version, not its
# config). So: both configs must pass nginx's own check in the real image, and a
# broken nginx.conf must make nginx start on nginx-safe.conf instead of dying.
#
# The docker parts need a docker daemon and the pinned nginx image; they skip
# (not fail) where neither is available, e.g. a laptop without docker.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

NGX_DIR="$(cd ../modules/nginx && pwd)"
COMPOSE="${NGX_DIR}/docker-compose.yaml"
# The version installs and upgrades actually run: config.yaml versions.nginx
# (lib/config.sh stamps it into the module .env).
IMAGE="nginx:$(grep -oP "^\s+nginx:\s+'\K[^']+" ../config.yaml 2>/dev/null \
    || grep -oP 'image: nginx:\$\{NGINX_VERSION:-\K[^}]+' "$COMPOSE")"

_docker_ready() {
    docker info >/dev/null 2>&1 || return 1
    docker image inspect "$IMAGE" >/dev/null 2>&1 && return 0
    timeout 120 docker pull -q "$IMAGE" >/dev/null 2>&1
}

CERTS=""
_certs() {
    [[ -n "$CERTS" ]] && return 0
    CERTS="$(mktemp -d)"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=t" \
        -keyout "${CERTS}/k" -out "${CERTS}/c" >/dev/null 2>&1
    chmod 644 "${CERTS}/k"
}

# nginx -t on one config file, mounted where the real container mounts it.
_nginx_t() {
    _certs
    docker run --rm -v "$1:/etc/nginx/nginx.conf:ro" \
        -v "${CERTS}/c:/etc/nginx/cert.crt:ro" -v "${CERTS}/k:/etc/nginx/cert.key:ro" \
        "$IMAGE" nginx -t >/dev/null 2>&1
}

test_compose_checks_the_config_and_falls_back() {
    local c; c="$(cat "$COMPOSE")"
    assert_contains "$c" "nginx -t -q" "startup checks nginx.conf first"
    assert_contains "$c" "nginx -c /etc/nginx/nginx-safe.conf" "falls back to the safe config"
    assert_contains "$c" "./config/nginx-safe.conf:/etc/nginx/nginx-safe.conf:ro" "safe config is mounted"
    assert_true test -s "${NGX_DIR}/config/nginx-safe.conf"
}

test_safe_config_keeps_the_essentials() {
    local s; s="$(cat "${NGX_DIR}/config/nginx-safe.conf")"
    local loc
    for loc in "location = /api/auth/verify" "location /api/" "location /velociraptor/" \
               "location /api/uploads/" "listen 443 ssl" "listen 80"; do
        assert_contains "$s" "$loc" "safe config has: $loc"
    done
}

# One location of nginx.conf with everything nested in it.
_location() {
    python3 - "$1" "${NGX_DIR}/config/nginx.conf" <<'EOF'
import sys
text = open(sys.argv[2]).read()
start = text.find("\n        location " + sys.argv[1] + " {")
print(text[start:text.index("\n        }\n", start)] if start >= 0 else "")
EOF
}

# Every web tool is a path on 443, and only behind the Intact login and its role check
# (the verify location hands $intact_tool to /api/auth/verify?tool=).
test_every_proxied_tool_is_gated() {
    local t tool blk n="${NGX_DIR}/config/nginx.conf"
    assert_eq "$(grep -oE '^\s*listen [^; ]+' "$n" | tr -s ' ' | sort -u | tr '\n' ' ')" " listen 443  listen 80 " "no other port"
    for t in kibana portainer iris timesketch volweb volweb/admin; do
        tool="${t/\//_}"
        blk="$(_location "/$t/")"
        assert_contains "$blk" "set \$intact_tool ${tool};" "/$t/ says which tool it is"
        assert_contains "$blk" "auth_request /api/auth/verify;" "/$t/ is gated"
        assert_contains "$blk" "error_page 401 = @login_redirect;" "/$t/ sends the browser to the login"
        assert_contains "$blk" "error_page 403 = @tool_forbidden;" "/$t/ refuses a role that may not"
        assert_contains "$blk" 'proxy_set_header Cookie $intact_tool_cookie;' "/$t/ keeps the dashboard's cookie from the tool"
        assert_contains "$blk" "proxy_cookie_path / /${t%%/*}/;" "/$t/ keeps the tool's cookies to its path"
        [[ "$t" == volweb/admin ]] ||
            assert_contains "$blk" 'proxy_set_header Upgrade $http_upgrade;' "/$t/ passes WebSocket upgrades"
        assert_false grep -q "auth_request off" <<< "$blk"
    done
    # Signed in as the dashboard user: the tool's own credential, from the verify.
    for t in iris volweb; do
        blk="$(_location "/$t/")"
        assert_contains "$blk" 'auth_request_set $intact_auth $upstream_http_x_intact_auth;' "/$t/ takes the user's tool credential"
        assert_contains "$blk" 'proxy_set_header Authorization $intact_tool_authz;' "/$t/ injects it"
    done
    assert_contains "$(_location "/kibana/")" '"intact_kibana:5601"'
    assert_contains "$(_location "/portainer/")" '"intact_portainer:9443"'
    assert_contains "$(_location "/iris/")" '"intact_iris_nginx:8443"'
    assert_contains "$(_location "/timesketch/")" '"intact_timesketch_nginx:5000"'

    # A literal hostname or upstream block would stop nginx starting when the
    # module is not installed.
    assert_false grep -qE '^\s*upstream\s' "$n"
}

# The tools share the dashboard's origin, so a page taken out of evidence and opened here
# could act as the signed-in user: it must be sandboxed, without scripts.
test_files_from_evidence_are_sandboxed() {
    assert_contains "$(_location /volweb/)" "sandbox allow-downloads"
    assert_contains "$(_location /iris/)" "sandbox allow-downloads"
    assert_not_contains "$(cat "${NGX_DIR}/config/nginx.conf")" "allow-scripts"
}

# The fallback must not open what the main config gates.
test_safe_config_gates_every_https_server() {
    local out
    out="$(python3 - "${NGX_DIR}/config/nginx-safe.conf" <<'EOF'
import re, sys
for block in open(sys.argv[1]).read().split("\n    server {")[1:]:
    port = re.search(r"listen (\d+) ssl", block)
    if port and "auth_request" not in block:
        print("ungated:" + port.group(1))
EOF
)"
    assert_eq "$out" "" "every https server in nginx-safe.conf has auth_request"
}

# proxy_intercept_errors in a backend location turned the backend's own
# 502/503 answers ("no API key", "pdf render failed") into "backend is
# restarting (upgrade in progress)" (2026-12-03).
test_backend_errors_reach_the_dashboard() {
    local f out
    for f in nginx.conf nginx-safe.conf; do
        out="$(python3 - "${NGX_DIR}/config/${f}" <<'EOF'
import re, sys
for loc in re.split(r"\n\s+location ", open(sys.argv[1]).read())[1:]:
    if "@backend_unavailable;" in loc and re.search(r"^\s*proxy_intercept_errors\s+on", loc, re.M):
        print(loc.split("{", 1)[0].strip())
EOF
)"
        assert_eq "$out" "" "${f}: no backend location intercepts the backend's errors"
        assert_eq "$(grep -c 'error_page 502 503 504 = @backend_unavailable;' "${NGX_DIR}/config/${f}")" "3" \
            "${f}: nginx's own 502/504 still answer JSON"
    done
}

test_both_configs_pass_nginx_t() {
    _docker_ready || { echo "  (skipped: no docker or no ${IMAGE})"; return 0; }
    assert_true _nginx_t "${NGX_DIR}/config/nginx.conf"
    assert_true _nginx_t "${NGX_DIR}/config/nginx-safe.conf"
}

test_broken_config_starts_on_the_safe_one() {
    _docker_ready || { echo "  (skipped: no docker or no ${IMAGE})"; return 0; }
    _certs
    local w name cmd up="" logs
    w="$(mktemp -d)"; name="intact-nginx-test-$$"
    printf 'events {}\nhttp { this_is_not_a_directive; }\n' > "${w}/broken.conf"
    # The real startup command, read from the compose file, not a copy of it.
    cmd="$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["services"]["nginx"]["command"][2])' "$COMPOSE")"
    docker run -d --name "$name" -v "${w}/broken.conf:/etc/nginx/nginx.conf:ro" \
        -v "${NGX_DIR}/config/nginx-safe.conf:/etc/nginx/nginx-safe.conf:ro" \
        -v "${CERTS}/c:/etc/nginx/cert.crt:ro" -v "${CERTS}/k:/etc/nginx/cert.key:ro" \
        "$IMAGE" /bin/sh -c "$cmd" >/dev/null 2>&1
    for _ in $(seq 1 20); do
        up="$(docker exec "$name" sh -c 'wget -qS -O /dev/null http://127.0.0.1:80/ 2>&1 | head -1' 2>/dev/null)"
        [[ -n "$up" ]] && break; sleep 0.5
    done
    logs="$(docker logs "$name" 2>&1)"
    docker rm -f "$name" >/dev/null 2>&1; rm -rf "$w"
    assert_contains "$logs" "starting the SAFE config" "says it fell back"
    assert_contains "$up" "301" "safe nginx answers (port 80 redirects to https)"
}

run_all_tests; _rc=$?
[[ -n "$CERTS" ]] && rm -rf "$CERTS"
exit $_rc
