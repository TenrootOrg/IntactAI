#!/usr/bin/env python3
"""IRIS provider: one IRIS user per Intact user, inside intact_iris_app.

IRIS has an admin API, but no service key the backend could use without reading
IRIS's secrets, so users go through IRIS's own models in its container, the way
the VolWeb provider uses Django's: the container loads its secrets from
/run/secrets exactly as its start script does (scripts/iriswebapp_start_with_
secrets.sh), so they never leave it.

Sign-in: IRIS signs a request in by `Authorization: Bearer <the user's API key>`
(app/views.py load_user_from_request, every page and API route). The account's
generated password IS its API key, so auth_value() needs no call into IRIS:
nginx's auth_request must answer in ~3 s and an IRIS shell takes several.

Read-only gets no account: IRIS has no read-only group, and the dashboard is a
Read-only user's whole view (access_policy.TOOLS).
"""
import os
import subprocess
from typing import Dict, Optional

from config import module_admin_user

TOOL = "iris"
NEEDS_PASSWORD = True
# The install admin plus IRIS's own default name. `tenroot` was the install
# admin's default before 2026-11-30: kept reserved, like the VolWeb provider.
RESERVED = {module_admin_user("iris").strip().lower(), "administrator", "tenroot"}
CONTAINER = "intact_iris_app"
EXEC_TIMEOUT = 90

# The container's own secrets, then IRIS's code with the request read from stdin.
_RUN = ('cd /run/secrets && for f in *; do export "$f=$(cat "$f")"; done; '
        'cd /iriswebapp && exec python3 -')


def tool_role(intact_role: str) -> Optional[str]:
    if intact_role in ("superadmin", "admin"):
        return "Administrators"
    if intact_role == "operator":
        return "Analysts"
    return None


def _shell(script: str, **env: str) -> str:
    """Run `script` with IRIS's app context. Values travel as -e NAME with the value
    in docker's own environment: never in argv (ps) or the script text."""
    names = {f"_IR_{k.upper()}": v for k, v in env.items()}
    cmd = ["docker", "exec", "-i"]
    for n in names:
        cmd += ["-e", n]
    cmd += [CONTAINER, "sh", "-c", _RUN]
    r = subprocess.run(cmd, input=script, capture_output=True, text=True,
                       timeout=EXEC_TIMEOUT, env={**os.environ, **names})
    if r.returncode != 0 or "IR_OK" not in r.stdout:
        raise RuntimeError(f"iris shell rc={r.returncode}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


# Group membership is written directly: update_user_groups() reads current_user,
# which does not exist outside a request.
_ENSURE = """
import os
from app import app, db
from app.models.authorization import User, Group, UserGroup
from app.datamgmt.manage.manage_users_db import create_user, update_user
from app.iris_engine.access_control.utils import ac_auto_update_user_effective_access
with app.app_context():
    login, pw = os.environ['_IR_USER'], os.environ['_IR_PASSWORD']
    u = User.query.filter(User.user == login).first()
    if u is None:
        u = create_user(login, login, pw, login + '@intact.invalid', True)
    elif os.environ['_IR_SETPW'] == '1':
        update_user(u, password=pw)
    u.active = True
    u.api_key = pw
    g = Group.query.filter(Group.group_name == os.environ['_IR_ROLE']).first()
    UserGroup.query.filter(UserGroup.user_id == u.id, UserGroup.group_id != g.group_id).delete()
    if not UserGroup.query.filter(UserGroup.user_id == u.id, UserGroup.group_id == g.group_id).first():
        db.session.add(UserGroup(user_id=u.id, group_id=g.group_id))
    db.session.commit()
    ac_auto_update_user_effective_access(u.id)
    print('IR_OK')
"""

# Not deleted: cases and notes link to their users. A fresh random API key, so the
# old one (nginx's credential) is dead at once.
_DISABLE = """
import os, secrets
from app import app, db
from app.models.authorization import User
with app.app_context():
    u = User.query.filter(User.user == os.environ['_IR_USER']).first()
    if u:
        u.active = False
        u.api_key = secrets.token_urlsafe(64)
        db.session.commit()
    print('IR_OK')
"""


def ensure(tool_user: str, password: str, role: str, set_password: bool = True) -> None:
    _shell(_ENSURE, user=tool_user, password=password, role=role,
           setpw="1" if set_password else "0")


def disable(tool_user: str) -> None:
    _shell(_DISABLE, user=tool_user)


def auth_value(tool_user: str, password: Optional[str]) -> Optional[str]:
    return f"Bearer {password}" if password else None


# IRIS's pages also need its session: the key alone signs a request in, but every
# page reads session['current_case'], which only IRIS's own login writes (a page
# opened with the key alone answered 500, KeyError 'current_case'). So the first
# visit (/__intact_sso) logs in through IRIS's form as this user, and the browser
# gets IRIS's session cookie. IRIS's cookie is `session`; no other tool here uses
# that name (Timesketch's is timesketch_session).
IRIS_URL = os.environ.get("IRIS_INTERNAL_URL", "https://intact_iris_nginx:8443")
LOGIN_TIMEOUT = 20


def sso_cookies(tool_user: str, password: str) -> Dict[str, str]:
    """{cookie name: value} of an IRIS session signed in as tool_user, or raise."""
    import re
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    s = requests.Session()
    s.verify = False                  # IRIS's internal self-signed certificate
    # Flask-WTF checks the Referer against the host on HTTPS: same origin as IRIS.
    hdrs = {"Referer": IRIS_URL + "/login"}
    page = s.get(IRIS_URL + "/login", headers=hdrs, timeout=LOGIN_TIMEOUT)
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page.text) \
        or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', page.text)
    if not m:
        raise RuntimeError(f"IRIS login page has no form token (HTTP {page.status_code})")
    r = s.post(IRIS_URL + "/login", headers=hdrs, timeout=LOGIN_TIMEOUT, allow_redirects=False,
               data={"username": tool_user, "password": password, "csrf_token": m.group(1)})
    if r.status_code not in (301, 302) or "/login" in r.headers.get("Location", ""):
        raise RuntimeError(f"IRIS refused the sign-in (HTTP {r.status_code})")
    jar = {c.name: c.value for c in s.cookies}
    if "session" not in jar:
        raise RuntimeError("IRIS sent no session")
    return {"session": jar["session"]}
