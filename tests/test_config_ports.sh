#!/bin/bash
# The Velociraptor agents' port set in config.yaml (lib/config.sh config_public_ports,
# write_public_port_env, update_env_files). It is the only public port an operator can
# choose: the web tools are paths on 443. scripts/change_ip.sh, which applies it to a
# running box, is covered by tests/test_change_ip_ports.sh.

set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
source ./helpers.sh

LOG_FILE="$(mktemp)"
source ../lib/common.sh
source ../lib/config.sh

WORK=""
_setup() {  # _setup [extra yaml lines appended under modules.velociraptor]
    WORK="$(mktemp -d)"
    SCRIPT_DIR="$WORK"
    CONFIG_FILE="${WORK}/config.yaml"
    mkdir -p "$WORK/modules/nginx" "$WORK/modules/velociraptor" "$WORK/modules/backend" "$WORK/scripts"
    echo "NGINX_VERSION=1.31.2-alpine" > "$WORK/modules/nginx/.env"
    echo "VELOX_SERVER_URL=https://10.0.0.5:8000/" > "$WORK/modules/velociraptor/.env"
    : > "$WORK/modules/backend/.env"
    : > "$WORK/scripts/generate_clients.sh"
    cat > "$CONFIG_FILE" <<'YAML'
domain: 10.0.0.5
modules:
  elk:
    enabled: false
  velociraptor:
    enabled: true
YAML
}
_teardown() { [[ -n "$WORK" ]] && rm -rf "$WORK"; WORK=""; }

_set_ports() {  # writes the given modules.<m>.<key>: <v> triples into config.yaml
    python3 - "$CONFIG_FILE" "$@" <<'PY'
import sys, yaml
p, args = sys.argv[1], sys.argv[2:]
c = yaml.safe_load(open(p))
for i in range(0, len(args), 3):
    c["modules"].setdefault(args[i], {})[args[i + 1]] = yaml.safe_load(args[i + 2])
yaml.safe_dump(c, open(p, "w"))
PY
}

# update_env_files also stamps codex paths through docker/npm: keep the real
# daemon out of a unit test.
_update_env_files() { stub _stamp_host_codex_paths; stub docker; update_env_files </dev/null >/dev/null 2>&1; }

_env() { sed -n "s/^$2=//p" "$WORK/modules/$1/.env"; }

test_missing_key_means_the_default() {
    _setup
    assert_eq "$(config_public_ports)" "VELOX_AGENT_PORT=8000"
    _teardown
}

# Boxes installed from 20261116 to 20261217 have a port per web tool in config.yaml, some
# of them chosen by the operator or no longer possible. None may stop an install, an
# upgrade or change_ip.sh.
test_the_former_tool_ports_are_ignored() {
    _setup
    _set_ports elk kibana_port 5603 portainer port 9444 iris port abc timesketch port 443 volweb port 8000
    assert_eq "$(config_public_ports 2>&1)" "VELOX_AGENT_PORT=8000"
    assert_true config_public_ports
    _update_env_files
    assert_eq "$(cat "$WORK/modules/nginx/.env")" "NGINX_VERSION=1.31.2-alpine" "no tool port is written"
    _teardown
}

test_custom_agent_port_lands_in_the_env_file() {
    _setup
    _set_ports velociraptor agent_port "'9100'"
    _update_env_files
    assert_eq "$(_env velociraptor VELOX_AGENT_PORT)" "9100" "a quoted number is accepted"
    assert_eq "$(_env velociraptor VELOX_SERVER_URL)" "https://10.0.0.5:9100/"
    _teardown
}

test_bad_values_are_refused() {
    local port
    for port in 0 70000 abc true 443 5601 9443; do
        _setup
        _set_ports velociraptor agent_port "$port"
        assert_false config_public_ports
        _teardown
    done
}

test_install_check_config_refuses_a_bad_port() {
    _setup
    _set_ports velociraptor agent_port 80
    local out rc
    out="$(check_config 2>&1)"; rc=$?
    assert_eq "$rc" "1"
    assert_contains "$out" "modules.velociraptor.agent_port: 80 is already used by the dashboard"
    out="$(INTACT_CONFIG_DOMAIN_SOFT=1 check_config 2>&1)"; rc=$?
    assert_eq "$rc" "0" "an upgrade only warns"
    _teardown
}

test_bad_config_keeps_the_current_env_port() {
    _setup
    echo "VELOX_AGENT_PORT=9100" >> "$WORK/modules/velociraptor/.env"
    _set_ports velociraptor agent_port 443
    _update_env_files
    assert_eq "$(_env velociraptor VELOX_SERVER_URL)" "https://10.0.0.5:9100/"
    _teardown
}

# An upgrade runs update_env_files ADD-ONLY: a box whose agent port was moved keeps
# it even when config.yaml (or a missing key's default) says otherwise.
test_upgrade_add_only_keeps_the_custom_agent_port() {
    _setup
    echo "VELOX_AGENT_PORT=9100" >> "$WORK/modules/velociraptor/.env"
    sed -i 's|:8000/|:9100/|' "$WORK/modules/velociraptor/.env"
    stub _stamp_host_codex_paths; stub docker
    UPDATE_ENV_ADD_ONLY=1 update_env_files </dev/null >/dev/null 2>&1
    assert_eq "$(_env velociraptor VELOX_AGENT_PORT)" "9100"
    assert_eq "$(_env velociraptor VELOX_SERVER_URL)" "https://10.0.0.5:9100/"
    _teardown
}

run_all_tests; _rc=$?
rm -f "$LOG_FILE"
exit $_rc
