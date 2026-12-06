# Splunk: Intact's audit log in, Intact's API out

Two independent links. Use either or both.

| | Audit forwarding | API token |
|---|---|---|
| Direction | Intact **sends** to Splunk | Splunk (or a SOAR / script) **calls** Intact |
| What | every audit log line, live | anything the API offers, within the token's scope |
| How | syslog, RFC 5424, JSON message, UDP or TCP | HTTPS, `Authorization: Bearer <token>` |
| Credential | none: Splunk only listens on a port | the token (expires, revocable, read or write) |

## In a customer environment

**Audit forwarding (Intact → Splunk)**

1. **Splunk:** install the small add-on [below](#splunk-add-on) on the indexer
   (or heavy forwarder) that receives syslog. It opens TCP `5515` (and UDP
   `5514`) into the index `intact`; change the ports to the site's.
2. **Intact:** Settings → **Security** → **Audit forwarding**: tick **Forward**,
   choose **TCP**, enter the Splunk server and port → **Save** → **Send test
   message**.
3. **Splunk:** search `index=intact sourcetype=intact_audit`. The test message
   is there as `event=forward_test`.

Prefer **TCP**: Intact keeps up to 5,000 entries while Splunk is unreachable
and sends them when it is back. UDP cannot know a message was lost.

**API token (Splunk / SOAR → Intact)**

1. **Intact:** Settings → **Security** → **API tokens** → **Manage tokens** →
   name, **Read only** or **Write**, days → **Create token**. It is shown once.
2. **The caller** sends it as `Authorization: Bearer <token>` to
   `https://<intact>/api/...`. A read token acts as Read-only; a write token
   acts as the Admin who made it. No token can manage users, passwords,
   two-step login or tokens.
3. **Revoke** it in the same dialog when the integration is retired.

---

## Splunk add-on

Put these files in `$SPLUNK_HOME/etc/apps/TA-intact/default/` and restart
Splunk. `metadata/default.meta` holds `[]` and `export = system`, so the
fields are seen from every app.

`inputs.conf` (ports and index are the site's choice):

```ini
[tcp://5515]
index = intact
sourcetype = intact_audit
connection_host = ip

[udp://5514]
index = intact
sourcetype = intact_audit
connection_host = ip
no_appending_timestamp = true
no_priority_stripping = true
```

`indexes.conf` (or use an existing index and change `inputs.conf`):

```ini
[intact]
homePath   = $SPLUNK_DB/intact/db
coldPath   = $SPLUNK_DB/intact/colddb
thawedPath = $SPLUNK_DB/intact/thaweddb
```

`props.conf`: splits TCP's `<length> <message>` framing, turns each entry into
plain JSON (every field extracted, no `spath`), and adds the CIM names:

```ini
[intact_audit]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+|\d+ (?=<\d{1,3}>1 ))
TIME_PREFIX = <\d{1,3}>1\s
MAX_TIMESTAMP_LOOKAHEAD = 40
SEDCMD-intact_json = s/^(?:\d+ )?<(\d{1,3})>1 \S+ (\S+) \S+ \S+ (\S+) \S+ \{/{"syslog_pri":\1,"syslog_host":"\2","syslog_msgid":"\3",/
KV_MODE = json
FIELDALIAS-intact_src = ip AS src
FIELDALIAS-intact_action = action AS intact_action
EVAL-app = "intact"
EVAL-dest = syslog_host
EVAL-event = coalesce(event, syslog_msgid)
EVAL-severity = case(syslog_pri % 8 <= 3, "high", syslog_pri % 8 == 4, "medium", syslog_pri % 8 == 5, "low", true(), "informational")
EVAL-action = case(in(event, "login_ok", "directory_login", "reauth"), "success", in(event, "login_failed", "directory_login_failed", "reauth_failed"), "failure", in(event, "locked", "login_blocked"), "blocked", true(), action)
EVAL-signature = coalesce(intact_action, event)
EVAL-object = target
EVAL-status = result
```

`eventtypes.conf` and `tags.conf`: the CIM Authentication, Change and Alerts
data models:

```ini
# eventtypes.conf
[intact_authentication]
search = sourcetype=intact_audit (event=login_ok OR event=login_failed OR event=locked OR event=login_blocked OR event=directory_login OR event=directory_login_failed OR event=reauth OR event=reauth_failed OR event=logout)

[intact_change]
search = sourcetype=intact_audit (event=action OR event=user_created OR event=user_role_changed OR event=user_enabled OR event=user_password_reset OR event=user_mfa_reset OR event=audit_forward_changed OR event=directory_login_changed OR event=token_created OR event=token_revoked OR event=sign_in_lock_cleared)

[intact_alert]
search = sourcetype=intact_audit type=security_alert

# tags.conf
[eventtype=intact_authentication]
authentication = enabled

[eventtype=intact_change]
change = enabled

[eventtype=intact_alert]
alert = enabled
```

## What each entry carries

| Field | Meaning |
|---|---|
| `_time`, `ts` | when, UTC, to the microsecond |
| `user`, `actor_role` | who, and their role |
| `src` (`ip`), `user_agent` | from where: the client address and browser or script |
| `session` | a random id of that sign-in (never the cookie): one person's lines from one session |
| `event` | the kind, e.g. `login_failed`, `locked`, `action`, `token_denied` |
| `category`, `intact_action` | `Sign-in`, `Users`, `Settings`, `Cases`, ... and what happened in words ("Sign-in locked") |
| `target` | on what or whom: the user, case or setting |
| `result` | `done`, `failed`, `refused`, `locked`, `slowed`, `alert` |
| `action` | CIM: `success` / `failure` / `blocked` for sign-ins; otherwise the same words as `intact_action` |
| `reason` | why a sign-in or token was refused (`wrong`, `forbidden`, `token_invalid`, ...) |
| `locked_for_seconds`, `failures`, `locked_from` | on a lockout: how long, after how many failures, from which address |
| `fields`, `old` / `new` | what a change touched; old → new for settings, never a secret's value |
| `token`, `scope`, `path`, `method` | on API token use: the token's prefix (never the token), read/write, the call |
| `severity` | `high` (security alerts), `medium` (lockouts), `low` (failed sign-ins, refused tokens), `informational` |
| `hash`, `prev` | the hash chain: a deleted or edited line shows; alerts carry `source_hash`, the line that raised them |

## If something does not arrive

- **Intact shows the state** under the Audit forwarding box: last sent, waiting,
  dropped and the last error. `Connection refused` means nothing listens on that
  host and port (wrong port, or Splunk down).
- **Nothing at all:** Splunk's input is on another port, or a firewall between
  them drops it. On the Intact box: `nc -vz <splunk> 5515` (TCP).
- **Several entries glued into one event (TCP):** `props.conf` is missing on the
  machine that parses the data (indexer or heavy forwarder, not a universal
  forwarder).
- **Fields empty in Search & Reporting:** `metadata/default.meta` with
  `export = system` is missing, so the extractions stay inside the add-on's app.
- **A gap after a long outage:** the queue holds the newest 5,000 entries and is
  not kept across a backend restart. Intact's own audit log is the full record:
  Settings → Security → Audit log → **Export CSV** for the missing period.
- **Token answers 401:** expired, revoked, or the owner's password or role
  changed. **403:** the token's scope or role does not allow that call, or it is
  a call no token may make (users, passwords, two-step login, tokens).

---

## The test we ran (2026-12-06)

A throwaway Splunk 9.4.3 in Docker on the Intact box, with the add-on above,
receiving on UDP `15514` and TCP `15515`. Every check below passed.

**Start Splunk (lab only):**

```bash
docker run -d --name intact-splunk-test --memory 3g \
  -p 18000:8000 -p 127.0.0.1:18089:8089 -p 15514:5514/udp -p 15515:5515 \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD='<choose one>' \
  splunk/splunk:9.4.3
# then copy the add-on into /opt/splunk/etc/apps/ and restart Splunk
```

### Audit forwarding

| Check | Result |
|---|---|
| UDP: test message, sign-ins, a settings change | arrived within a second, one event each |
| 10 wrong passwords for one user | 10 × `login_failed` (`action=failure`, `target=<user>`, `reason=wrong`), then `locked`: `action=blocked`, `result=locked`, `locked_for_seconds=900`, `failures=10`, `severity=medium` |
| The alerts it raised | `type=security_alert`, `severity=high/medium`, with `src` and `source_event` |
| TCP: two entries sent back to back in one connection | two separate events, no length prefix left |
| TCP, Splunk stopped: 3 entries made while it was down | Intact queued 3 (0 dropped) and delivered them 2 minutes later, when Splunk was back, with their original times |
| Clearing the lock | `sign_in_lock_cleared`, with who cleared it and for whom |

### API tokens

A read token and a write token, then these calls (`curl -sk -o /dev/null -w '%{http_code}'`):

| Call | Expected | Got |
|---|---|---|
| `GET /api/cases`, no token | 401 | 401 |
| `GET /api/cases`, made-up token | 401 | 401 |
| `GET /api/cases`, read token | 200 | 200 |
| `GET /api/security/audit`, read token (Admin only) | 403 | 403 |
| `POST /api/cases`, read token (a write) | 403 | 403 |
| `GET /api/security/audit`, write token | 200 | 200 |
| `GET /api/users`, write token (never for tokens) | 403 | 403 |
| Splunk pulling `/api/cases` and `/api/security/audit` every 60 s with the write token | 200 | 200 (3 cases, 163 audit lines) |
| The same pull after the write token was revoked | 401 | 401, 13 s after the revoke |

Each call was also in Splunk through audit forwarding: `token_first_use` on a
token's first allowed call, and `token_denied` with the reason (`token_invalid`,
`forbidden`, `token_refused`) and the token's prefix.

Splunk's pull, as a scripted input (`bin/intact_api_pull.py`, every 60 s):

```python
import json, os, ssl, urllib.error, urllib.request
cfg = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "local", "intact_pull.json")))
ctx = ssl._create_unverified_context()          # lab only: use the site's CA in production
for path in cfg["paths"]:
    req = urllib.request.Request(cfg["base"] + path, headers={"Authorization": "Bearer " + cfg["token"]})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            status, data = r.status, json.load(r)
    except urllib.error.HTTPError as e:
        print(json.dumps({"intact_path": path, "http_status": e.code})); continue
    rows = data if isinstance(data, list) else (data.get("rows") or data.get("cases") or [data])
    for row in rows[:500]:
        print(json.dumps({"intact_path": path, "http_status": status, "item": row}))
```

Searches used:

```
index=intact sourcetype=intact_audit | table _time event user target action intact_action result severity src session
index=intact sourcetype=intact_api | stats count by intact_path http_status
```
