#!/bin/bash
# Print every module login stored on this box: module | user | password (and
# the dashboard setup token while setup is still open).
#
#   sudo bash scripts/show-credentials.sh
#
# The stores (modules/<module>/secrets, see lib/secrets.sh) are the only copy
# of these passwords -- installs generate them, config.yaml holds none -- so this
# is how an operator reads one back after the install's one-time display. The
# user column comes from module_admin_user (lib/secrets.sh). Root only: the
# stores are 0600/0700, and a non-root run would print a silently partial table.
# Velociraptor's `api` user and Elasticsearch's kibana_system are machine-only
# and never listed (credential_lines in lib/config.sh).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/config.yaml"
LOG_FILE=/dev/null

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo bash scripts/show-credentials.sh" >&2
    exit 1
fi

source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/config.sh"

lines="$(credential_lines --ids)"
# The dashboard setup token while setup is still open (the backend deletes the
# file when setup succeeds): an admin who missed the install's one-time
# display can still claim the box.
tok=""
[[ -s "${SCRIPT_DIR}/data/state/backend/setup_token" ]] && \
    tok="$(tr -d '[:space:]' < "${SCRIPT_DIR}/data/state/backend/setup_token")"
if [[ -z "$lines" && -z "$tok" ]]; then
    echo "No stored credentials under ${SCRIPT_DIR}/modules/*/secrets" >&2
    exit 1
fi
printf '%s\n' "module | user | password"
if [[ -n "$lines" ]]; then
    # A 4th field is a note (Portainer "unknown"): printed as a 4th column, so a
    # parser of `module | user | password` lines skips it.
    while IFS='|' read -r module user pw note; do
        printf '%s | %s | %s%s\n' "$module" "$user" "$pw" "${note:+ | $note}"
    done <<< "$lines"
fi
[[ -n "$tok" ]] && printf 'Dashboard setup token | - | %s\n' "$tok"
# The dashboard login: the operator set it at first sign-in and only its hash is
# stored, so the user is shown and the password cannot be. Asked of the running
# backend (it is in the encrypted DB). 4 fields, like Portainer's note: QA reads
# the 3-field rows as passwords.
# The legacy single-login secret is the fallback for a DB from before users.
dash_user="$(timeout 30 docker exec intact_backend python3 -c '
from services.storage.secret_store import get_secret
try:
    from services.auth_service import username
    u = username()
except Exception:
    u = None
print(u or get_secret("auth_username") or "")' 2>/dev/null | tail -1)"
# A failed import leaves its "[STORAGE] ..." banner as the last line, not a name.
[[ "$dash_user" == \[* ]] && dash_user=""
[[ -n "$dash_user" ]] && printf 'dashboard | %s | - | your own password; forgot it: sudo bash scripts/reset-login.sh\n' "${dash_user//|//}"
# When the login was last set or reset, and from where: on a customer box the
# existing login was replaced, and finding out who and when meant
# digging through the audit log by hand. Read on the host, so it works with the
# backend down. 4 fields, so QA's 3-field password rows skip it.
python3 - "${SCRIPT_DIR}/data/auth" <<'PYLAST' 2>/dev/null
import json, os, sys
d = sys.argv[1]
EVENTS = ("setup", "password_changed", "reset_requested")
def last(paths):
    for p in paths:                      # newest file first; stop at the first hit
        hit = None
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    try:
                        e = json.loads(ln)
                    except ValueError:
                        continue
                    if isinstance(e, dict) and e.get("event") in EVENTS:
                        hit = e
        except OSError:
            continue
        if hit:
            return hit
audit = os.path.join(d, "audit.jsonl")
found = [e for e in (last([audit] + ["%s.%d" % (audit, i) for i in range(1, 41)]),
                     last([os.path.join(d, "reset-login.log")])) if e]
if found:
    e = max(found, key=lambda x: str(x.get("ts", "")))
    clean = lambda v: str(v).replace("|", "/")
    who = e.get("by") or e.get("user") or "-"
    note = "%s %s from %s" % (e["event"], e.get("ts", "?"), e.get("ip") or e.get("from") or "unknown")
    if e.get("by") and e.get("user"):
        note += " (login %s)" % e["user"]
    print("dashboard last change | %s | - | %s" % (clean(who), clean(note)))
PYLAST
# docker group members are root-equivalent: `docker exec intact_backend` alone
# can write a setup token and claim the dashboard, with no sudo and no trace here.
docker_grp="$(getent group docker 2>/dev/null)"
[[ -n "$docker_grp" ]] && docker_members="$(cut -d: -f4 <<<"$docker_grp")" && \
    printf 'docker group | %s | - | root-equivalent: can open setup via docker exec\n' "${docker_members:-none}"

# The admin has now seen every password, so the backend's "Passwords were
# changed for: ..." banner (the marker's "rotated" list) has done its job.
# "modules" (machine logins still on a default) stays. In place, so the 0600
# mode and inode are kept; gone once both lists are empty.
marker="${SCRIPT_DIR}/data/state/default-passwords.json"
if [[ -n "$lines" && -f "$marker" ]]; then
    python3 - "$marker" <<'PYMARK' || echo "Could not clear the 'rotated' list in ${marker}" >&2
import json, os, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    d = json.load(fh)
if d.get("rotated"):
    d["rotated"] = []
    if not d.get("modules"):
        os.unlink(path)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(d, fh)
            fh.write("\n")
elif not d.get("modules"):
    os.unlink(path)
PYMARK
fi
exit 0
