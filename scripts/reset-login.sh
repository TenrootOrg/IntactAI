#!/bin/bash
# Intact.AI — reopen the dashboard's setup page with a new one-time token.
#
# The recovery for a forgotten Super-admin password (or a box with no usable
# login). It resets ONLY the Super-admin; every other user keeps their account
# (an Admin resets other users from Settings -> Users). It used to be "set first_login: true in config.yaml", which opened
# setup to the first visitor from the network (QA: lock the operator out, wait
# for the recovery, claim the box). Now setup also needs a token only root on
# the host can read, so recovery is this script, run as root.
#
# Usage: sudo scripts/reset-login.sh
#
# Order: the token first, then first_login. If the config edit fails, a token
# exists but setup stays closed -- harmless. The reverse would open setup with
# no way to complete it.

set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/config.yaml"
# shellcheck source=../lib/setup_token.sh
source "${SCRIPT_DIR}/lib/setup_token.sh"

# id -u rather than $EUID so tests can stub it.
if [[ "$(id -u)" != "0" ]]; then
    echo "This script must be run as root: sudo scripts/reset-login.sh" >&2
    exit 1
fi
if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "config.yaml not found at ${CONFIG_FILE}" >&2
    exit 1
fi

# Who asked, from where. On a customer box a reset replaced the existing
# login and nothing said who had run it, so every run leaves a
# line first. Written by the backend so it lands in the hash-chained audit log
# that Settings -> Security shows; with no backend, a root-only file on the
# host. Never fatal, and never given the token: the reset must work as before.
audit_reset() {
    local by from tty_name ok f="${SCRIPT_DIR}/data/auth/reset-login.log"
    by="${SUDO_USER:-${USER:-$(id -un 2>/dev/null)}}"
    from="${SSH_CLIENT%% *}"
    # sudo's env_reset drops SSH_CLIENT; the terminal's login record keeps the address.
    [[ -n "$from" ]] || from="$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' | head -1)"
    from="${from:-console}"
    tty_name="$(tty 2>/dev/null)" || tty_name=none
    # Values go in through the env, not the code. "[STORAGE] ..." banners share
    # stdout, hence the sentinel; it is printed only once the line is on disk
    # (audit() never raises, it just prints when it cannot write).
    ok="$(timeout 30 docker exec -e R_BY="$by" -e R_FROM="$from" -e R_TTY="$tty_name" \
        intact_backend python3 -c '
import json, os, sys, time; sys.path.insert(0, "/app")
from datetime import datetime, timezone
from services import auth_service as a
e = os.environ
try:
    who = a.username()
except Exception:
    who = None
# The backend registers its sinks (syslog forwarder, security alerts) at start,
# inside its own process; without them this line would never leave the box.
fwd = None
try:
    from services import audit_forward
    audit_forward.install()
    fwd = audit_forward
except Exception:
    pass
try:
    from services import security_alerts
    security_alerts.install()
except Exception:
    pass
f = {"by": e["R_BY"], "from": e["R_FROM"], "tty": e["R_TTY"]}
t0 = datetime.now(timezone.utc).isoformat()
a.audit("reset_requested", None, username_value=who, **f)
# The forwarder sends from a daemon thread that dies with this process: give it
# up to 5 s. shortcut: a syslog server down longer than that misses this line.
for _ in range(25):
    if fwd is None or not getattr(fwd, "_queue", None):
        break
    time.sleep(0.2)
# Not just the last line: a concurrent line (the backend, a docker-exec watcher)
# can land after ours. ts >= t0 so an older identical reset does not count.
def ours(line):
    try:
        x = json.loads(line)
    except ValueError:
        return False
    return (x.get("event") == "reset_requested" and str(x.get("ts", "")) >= t0
            and all(x.get(k) == v for k, v in f.items()))
with open(a.AUDIT_LOG, "rb") as h:
    h.seek(0, 2); h.seek(max(0, h.tell() - 65536))
    tail = h.read().splitlines()[-20:]
if any(ours(l) for l in tail):
    print("INTACT_AUDIT:ok")
' 2>/dev/null | grep -o 'INTACT_AUDIT:ok' | tail -1)"
    if [[ "$ok" == "INTACT_AUDIT:ok" ]]; then
        echo "Recorded in the dashboard audit log: reset requested by ${by} from ${from}."
        return 0
    fi
    if python3 - "$f" "$by" "$from" "$tty_name" <<'PYLOG'
import json, os, sys
from datetime import datetime, timezone
path, by, frm, tty = sys.argv[1:5]
os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
os.fchmod(fd, 0o600)
with os.fdopen(fd, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "event": "reset_requested",
                         "by": by, "from": frm, "tty": tty}) + "\n")
PYLOG
    then
        echo "The dashboard backend did not answer: reset recorded in ${f} instead of the audit log."
    else
        echo "Could not record this reset (backend down, ${f} not writable); continuing." >&2
    fi
    return 0
}
audit_reset

# 24 h; "reset": the backend lets only a reset token reopen setup on a box that
# already has users. An older new_setup_token ignores the arguments.
if ! token="$(new_setup_token 86400 reset)"; then
    echo "Could not write the setup token to $(setup_token_file)" >&2
    exit 1
fi

# In place, inode preserved: config.yaml is bind-mounted into the backend BY
# INODE, so temp+mv would leave the container reading the old first_login
# forever. Same line edit as auth_service.write_first_login: the top-level key
# only, inserted after schema_version when absent, nothing else touched.
if ! python3 - "$CONFIG_FILE" <<'PYRESET'
import re, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    lines = fh.read().splitlines(keepends=True)
hits = [i for i, l in enumerate(lines) if re.match(r"first_login\s*:", l)]
if len(hits) > 1:
    sys.exit("config.yaml has more than one top-level first_login line")
if hits:
    nl = "\n" if lines[hits[0]].endswith("\n") else ""
    lines[hits[0]] = "first_login: true" + nl
else:
    at = next((i + 1 for i, l in enumerate(lines) if re.match(r"schema_version\s*:", l)), 0)
    lines.insert(at, "first_login: true\n")
with open(path, "r+", encoding="utf-8") as fh:   # truncate in place
    fh.seek(0)
    fh.write("".join(lines))
    fh.truncate()
PYRESET
then
    echo "Could not set first_login: true in ${CONFIG_FILE}; setup was not reopened." >&2
    exit 1
fi

host="$(sed -n 's/^domain:[[:space:]]*["'\'']\{0,1\}\([^"'\''#[:space:]]*\).*/\1/p' "$CONFIG_FILE" | head -1)"
if [[ -z "$host" || "$host" == "CHANGE-ME" ]]; then
    host="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi

cat <<EOF
Dashboard setup reopened.

  Open:         https://${host:-<appliance-address>}/setup.html
  Setup token:  ${token}

Enter the token there and choose the Super-admin's username and password. The
token works once. Only the Super-admin is reset: other users keep their
accounts. The current login keeps working until setup is completed; after that
the old password stops working and every open session is signed out.
EOF
