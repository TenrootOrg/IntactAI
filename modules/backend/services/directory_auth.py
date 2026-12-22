#!/usr/bin/env python3
"""Sign in with the organisation's Active Directory, over LDAPS only.

auth_service.authenticate_why() calls authenticate() for a name that is not a
local user (or is the shadow row of a directory user, services/users.DIRECTORY):
bind AS THE USER with the password they typed, read their own entry, and map
their nested group membership to a role. No service account: an authenticated
AD user can read their own entry and the groups' membership by default, so no
stored directory password exists to leak. The Super-admin is never a directory
user (break-glass: it must work when the DC does not).

The config is one JSON row in the secrets table (services/storage/secret_store),
which export_db() leaves out: a backup restored on another box does not carry
who may become an Admin there.

TLS is not optional anywhere in here: ldaps:// only (no plain LDAP, no StartTLS
that could fall back to clear), CERT_REQUIRED against the CA the customer
uploaded, and ldap3 checks the host name once the handshake is done. An empty
password is refused before any bind: AD answers an empty-password simple bind
as an ANONYMOUS bind, which "succeeds" for any name.

ldap3 is imported lazily so the backend starts without it; directory sign-in
then answers "unavailable".
"""

import json
import re
import ssl
import time
from typing import Optional, Tuple

from services import users
from services.storage.secret_store import get_secret, set_secret

_KEY = "directory_login_config"

# AD's "transitive member" matching rule (LDAP_MATCHING_RULE_IN_CHAIN): one query
# answers nested membership, however deep.
IN_CHAIN = "1.2.840.113556.1.4.1941"
UAC_ACCOUNTDISABLE = 0x2

# Roles a group may map to. Never the Super-admin.
MAPPABLE = (users.READONLY, users.OPERATOR, users.ADMIN)

DEFAULTS = {"enabled": False, "servers": [], "ca_pem": "", "base_dn": "", "upn_suffix": "",
            "netbios_domain": "", "group_roles": [], "timeout": 5, "recheck_hours": 8}

# Which directory is asked and how long a sign-in stands: with these an Admin
# could point sign-in at a server of their own and collect passwords, or keep
# removed users in. Only the Super-admin changes them (routes/user_routes.py).
SUPERADMIN_FIELDS = ("servers", "ca_pem", "base_dn", "upn_suffix", "netbios_domain", "recheck_hours")
# Changing any of these (or turning sign-in off) ends every directory session.
IDENTITY_FIELDS = SUPERADMIN_FIELDS + ("group_roles",)

# A DC that did not answer is not asked again for this long: each sign-in
# would otherwise hold a worker for the whole timeout (DOWN_SECONDS), and one
# sign-in never waits longer than TOTAL_SECONDS over all servers.
DOWN_SECONDS = 30
TOTAL_SECONDS = 10
_down_until = [0.0]

_URI_RE = re.compile(r"^ldaps://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]+\])(?::(\d{1,5}))?/?$")
_IP_RE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|\[.*\])$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$")
_NETBIOS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")
MAX_PEM = 64 * 1024
MAX_GROUPS = 50
MAX_DN = 1024
# A group by its name (sAMAccountName, unique within the domain) instead of its
# full DN: what an admin knows. AD's own forbidden characters, and no '=' so a
# name can never be mistaken for a DN.
_GROUP_NAME_RE = re.compile(r'^[^"/\\\[\]:;|=,+*?<>\x00-\x1f]{1,256}$')


def ldap3_module():
    try:
        import ldap3
        return ldap3
    except ImportError:
        return None


def available() -> bool:
    return ldap3_module() is not None


# --- config ------------------------------------------------------------------

def get_config() -> dict:
    cfg = dict(DEFAULTS)
    raw = get_secret(_KEY)
    if raw:
        try:
            stored = json.loads(raw)
            cfg.update({k: stored[k] for k in DEFAULTS if k in stored})
        except ValueError:
            print("[DIRECTORY] stored config unreadable: directory sign-in is off", flush=True)
            cfg["enabled"] = False
    return cfg


def enabled() -> bool:
    # DISABLED for this release: directory (AD/LDAP) sign-in must not be an entry path until
    # the feature is reviewed. Hard kill-switch -- the stored config is ignored, so no API call
    # or saved setting can turn it on, and no one can sign in through it. Restore by removing
    # this line (and authenticate()'s guard below) and un-commenting the UI panel in
    # modules/nginx/html/partials/settings.html.
    return False
    return bool(get_config()["enabled"])  # noqa: unreachable -- kept for when it is restored


_recheck = {"at": 0.0, "seconds": DEFAULTS["recheck_hours"] * 3600}


def recheck_seconds() -> int:
    """How long a directory user's sign-in stands before AD must be asked again
    (auth_service.evaluate_session). Cached: the gate runs on every request
    and reads no SQLite there."""
    if time.monotonic() - _recheck["at"] > 30:
        _recheck.update(at=time.monotonic(), seconds=int(get_config()["recheck_hours"]) * 3600)
    return _recheck["seconds"]


def ca_summary(pem: str) -> Optional[dict]:
    """What the Settings page shows about the stored CA (never the PEM itself)."""
    certs = _parse_pem(pem)
    if not certs:
        return None
    from cryptography.hazmat.primitives import hashes
    c = certs[0]
    after = getattr(c, "not_valid_after_utc", None) or c.not_valid_after
    return {"subject": c.subject.rfc4514_string(), "not_after": after.isoformat(),
            "sha256": c.fingerprint(hashes.SHA256()).hex(), "count": len(certs)}


def public_config(cfg: Optional[dict] = None) -> dict:
    cfg = cfg or get_config()
    out = {k: v for k, v in cfg.items() if k != "ca_pem"}
    out["ca"] = ca_summary(cfg["ca_pem"]) if cfg["ca_pem"] else None
    return out


def _parse_pem(pem: str):
    try:
        from cryptography import x509
        return x509.load_pem_x509_certificates(pem.encode())
    except Exception:                       # noqa: BLE001 -- any parse failure is "not a certificate"
        return []


def _dn_ok(dn) -> bool:
    return isinstance(dn, str) and "=" in dn and 0 < len(dn) <= MAX_DN and not any(
        ord(ch) < 32 for ch in dn)


def validate(data: dict, old: Optional[dict] = None) -> Tuple[Optional[dict], Optional[str]]:
    """(clean config, None) or (None, message). The PUT body is a trust
    boundary: these values end up in a socket and in LDAP filters."""
    if not isinstance(data, dict):
        return None, "Expected a JSON object."
    cfg = dict(old or get_config())
    cfg.update({k: data[k] for k in DEFAULTS if k in data and k != "ca_pem"})
    # Write-only: absent or empty keeps the stored CA.
    if isinstance(data.get("ca_pem"), str) and data["ca_pem"].strip():
        cfg["ca_pem"] = data["ca_pem"].strip() + "\n"
    if not isinstance(cfg["enabled"], bool):
        return None, "enabled must be true or false."
    servers = cfg["servers"]
    if isinstance(servers, str):
        servers = [s for s in re.split(r"[\s,]+", servers) if s]
    if not isinstance(servers, list) or not all(isinstance(s, str) for s in servers) or len(servers) > 10:
        return None, "Servers must be a list of up to 10 ldaps:// addresses."
    cfg["servers"] = [s.strip() for s in servers]
    for uri in cfg["servers"]:
        m = _URI_RE.match(uri)
        if not m:
            return None, (f"{uri!r} is not allowed: use ldaps://host or ldaps://host:636. "
                          "Plain ldap:// (and StartTLS) are refused, so passwords never cross the network in clear.")
        if m.group(2) and not 1 <= int(m.group(2)) <= 65535:
            return None, f"{uri!r}: the port must be between 1 and 65535."
        if _IP_RE.match(m.group(1)):
            return None, (f"{uri!r}: use the domain controller's DNS name as it appears in its "
                          "certificate, not an IP address (the name is what the certificate is checked against).")
    if len(cfg["ca_pem"]) > MAX_PEM:
        return None, "The CA certificate file is too large."
    if cfg["ca_pem"] and not _parse_pem(cfg["ca_pem"]):
        return None, "The CA certificate is not a PEM certificate (-----BEGIN CERTIFICATE-----)."
    cfg["base_dn"] = str(cfg["base_dn"] or "").strip()
    if cfg["base_dn"] and not _dn_ok(cfg["base_dn"]):
        return None, "Base DN must look like DC=corp,DC=example,DC=com."
    cfg["upn_suffix"] = str(cfg["upn_suffix"] or "").strip().lstrip("@").lower()
    if cfg["upn_suffix"] and not _DOMAIN_RE.match(cfg["upn_suffix"]):
        return None, "UPN suffix must be a domain name, like corp.example.com."
    cfg["netbios_domain"] = str(cfg["netbios_domain"] or "").strip().upper()
    if cfg["netbios_domain"] and not _NETBIOS_RE.match(cfg["netbios_domain"]):
        return None, "The NetBIOS domain is up to 15 letters, digits or dashes, like CORP."
    rows = cfg["group_roles"]
    if not isinstance(rows, list) or len(rows) > MAX_GROUPS:
        return None, f"Group mappings must be a list of up to {MAX_GROUPS}."
    clean = []
    for r in rows:
        if not isinstance(r, dict):
            return None, "Each group mapping needs a group DN and a role."
        dn, role = str(r.get("group_dn") or "").strip(), r.get("role")
        if not (_dn_ok(dn) or _GROUP_NAME_RE.match(dn)):
            return None, "Each group is its name in AD, like IR-Analysts (a full DN also works)."
        if role not in MAPPABLE:
            return None, ("A group can map to Read-only, Operator or Admin. The Super-admin is "
                          "always a local account.")
        clean.append({"group_dn": dn, "role": role})
    cfg["group_roles"] = clean
    try:
        if isinstance(cfg["timeout"], bool):
            raise ValueError
        cfg["timeout"] = int(cfg["timeout"])
    except (TypeError, ValueError):
        return None, "Timeout must be a number of seconds."
    if not 1 <= cfg["timeout"] <= TOTAL_SECONDS:
        return None, f"Timeout must be between 1 and {TOTAL_SECONDS} seconds."
    try:
        if isinstance(cfg["recheck_hours"], bool):
            raise ValueError
        cfg["recheck_hours"] = int(cfg["recheck_hours"])
    except (TypeError, ValueError):
        return None, "Re-check interval must be a number of hours."
    if not 1 <= cfg["recheck_hours"] <= 12:
        return None, "Re-check interval must be between 1 and 12 hours."
    if cfg["enabled"]:
        missing = [what for what, ok in (
            ("at least one server", cfg["servers"]), ("the CA certificate", cfg["ca_pem"]),
            ("the base DN", cfg["base_dn"]), ("at least one group mapping", clean),
            # Every sign-in is checked to be an account OF this domain (who am I).
            ("the NetBIOS domain", cfg["netbios_domain"])) if not ok]
        if missing:
            return None, "To turn directory sign-in on, enter " + ", ".join(missing) + "."
    return cfg, None


def save_config(cfg: dict) -> bool:
    _recheck["at"] = 0.0
    _down_until[0] = 0.0                # new servers: try them straight away
    return set_secret(_KEY, json.dumps(cfg))


# --- the directory -----------------------------------------------------------

class _Fail(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(detail or reason)
        self.reason, self.detail = reason, detail or reason


def _split_uri(uri: str) -> Tuple[str, int]:
    m = _URI_RE.match(uri)
    return m.group(1).strip("[]"), int(m.group(2) or 636)


def _bind_name(cfg: dict, typed: str) -> str:
    """The name to bind with: user@upn-suffix as typed, DOMAIN\\user only for
    the configured domain, a bare name as DOMAIN\\user. Which account the
    bind really was is then asked of AD (who am I), never assumed from this."""
    typed = (typed or "").strip()
    if not typed or len(typed) > 256 or any(ord(ch) < 32 for ch in typed):
        raise _Fail("wrong", "unusable user name")
    if "@" in typed:
        return typed
    if "\\" in typed:
        domain, sam = typed.split("\\", 1)
        if not sam or domain.upper() != cfg["netbios_domain"]:
            raise _Fail("wrong", f"domain {domain!r} is not {cfg['netbios_domain']}")
        return typed
    return f"{cfg['netbios_domain']}\\{typed}"


def canonical_name(typed: str) -> str:
    """The sAMAccountName a typed alice / CORP\\alice / alice@corp.com most
    likely means, lower-case: the key failed sign-ins count under."""
    return (typed or "").strip().split("\\")[-1].split("@")[0].lower()


def _check_password(password: str) -> None:
    """ldap3 refuses (SASLprep, RFC 4013) a password of only characters such as
    U+2060 or a soft hyphen -- inside bind(), after TLS. Checked first, so it
    is a wrong password and never looks like a DC that is down."""
    if not available():
        raise _Fail("unavailable", "the ldap3 library is not installed in this backend image")
    from ldap3.core.exceptions import LDAPException
    from ldap3.protocol.sasl.sasl import validate_simple_password
    try:
        validate_simple_password(password)
    except LDAPException:
        raise _Fail("wrong", "unusable password") from None


def _whoami(conn) -> str:
    """AD's answer to "who am I" (RFC 4532) for this bind: "u:CORP\\alice"."""
    return conn.extend.standard.who_am_i() or ""


# AD's bind error 49 carries "data <code>" for why (only when the password was right,
# except 52e itself): https://ldapwiki.com/wiki/Common%20Active%20Directory%20Bind%20Errors
_AD_SUBCODES = {"525": ("wrong", "no such user"), "52e": ("wrong", "invalid credentials"),
                "530": ("refused", "not allowed to sign in at this time"),
                "531": ("refused", "not allowed to sign in from this workstation"),
                "532": ("refused", "password expired"), "533": ("disabled", "account disabled"),
                "701": ("refused", "account expired"), "773": ("refused", "must change password"),
                "775": ("locked", "account locked out in AD")}


def _tls(cfg: dict):
    ldap3 = ldap3_module()
    # version=None: ssl.create_default_context (TLS 1.2+), only the uploaded CA
    # trusted, certificate required; ldap3 then matches the host name.
    return ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=cfg["ca_pem"])


def _connect(cfg: dict, bind_name: Optional[str], password: Optional[str]):
    """A connection to the first server that answers, bound as `bind_name` (or
    only opened, for the connection test). _Fail("wrong"/...) when the DC said
    no, _Fail("unreachable") when none could be reached over verified TLS.
    TOTAL_SECONDS caps the whole walk; name resolution is the OS resolver's
    and is not bounded here (docs/DIRECTORY_LOGIN.md)."""
    ldap3 = ldap3_module()
    if ldap3 is None:
        raise _Fail("unavailable", "the ldap3 library is not installed in this backend image")
    if not cfg["ca_pem"]:
        raise _Fail("unreachable", "no CA certificate configured")
    from ldap3.core.exceptions import LDAPCommunicationError, LDAPException
    errors = []
    deadline = time.monotonic() + TOTAL_SECONDS
    for uri in cfg["servers"]:
        host, port = _split_uri(uri)
        left = deadline - time.monotonic()
        if left < 1:
            errors.append(f"{host}:{port}: not tried, {TOTAL_SECONDS} s spent")
            break
        wait = min(cfg["timeout"], left)
        server = ldap3.Server(host, port=port, use_ssl=True, tls=_tls(cfg), get_info=ldap3.NONE,
                              connect_timeout=wait)
        conn = ldap3.Connection(server, user=bind_name, password=password,
                                authentication=ldap3.SIMPLE if bind_name else ldap3.ANONYMOUS,
                                receive_timeout=wait, read_only=True,
                                auto_referrals=False, raise_exceptions=False)
        try:
            conn.open()         # TCP, TLS, the certificate: a failure here is the server's
        except LDAPException as exc:
            errors.append(f"{host}:{port}: {explain_error(exc)}")
            continue
        if bind_name is None:
            return conn
        try:
            if conn.bind():
                return conn
        except (LDAPCommunicationError, OSError) as exc:
            errors.append(f"{host}:{port}: {explain_error(exc)}")
            continue
        except LDAPException as exc:
            # The client library refused what was typed (not the server's fault):
            # never "unreachable", or one bad password would mark every DC down.
            raise _Fail("wrong", f"bind not sent: {type(exc).__name__}")
        result = conn.result or {}
        try:
            conn.unbind()
        except LDAPException:
            pass
        if result.get("result") == 49:
            m = re.search(r"data ([0-9a-f]{3})", result.get("message") or "")
            raise _Fail(*_AD_SUBCODES.get(m.group(1) if m else "52e", ("wrong", "invalid credentials")))
        errors.append(f"{host}:{port}: bind refused ({result.get('description')})")
    raise _Fail("unreachable", "; ".join(errors) or "no server configured")


def explain_error(exc) -> str:
    """One plain-English line for a connection failure."""
    text = str(exc)
    low = text.lower()
    if "certificate verify failed" in low:
        return ("the server's certificate is not signed by the CA certificate uploaded here "
                "(or it has expired)")
    if "doesn't match" in low or ("hostname" in low and "match" in low):
        return "the server's certificate does not name this host: use the DC's name as it appears in its certificate"
    if "timed out" in low or "timeout" in low:
        return "no answer in time: is TCP port 636 open from this appliance to the DC?"
    if "refused" in low:
        return "connection refused: nothing listens on that port (is LDAPS enabled on the DC?)"
    if ("name or service not known" in low or "nodename" in low or "getaddrinfo" in low
            or "invalid server address" in low):
        return "the host name does not resolve from this appliance"
    if "wrong version number" in low or "unexpected eof" in low:
        return "the server did not speak TLS on that port (ldaps:// needs port 636)"
    # Never echo the raw text to the page: it goes to the backend log.
    print(f"[DIRECTORY] connection failed: {text[:500]}", flush=True)
    return "the connection failed (details in the backend log)"


def _domain_root(base_dn: str) -> str:
    """DC=corp,DC=com from any base DN: groups often live outside the users' OU."""
    dcs = re.findall(r"(?i)(?:^|,)\s*(DC=[^,]+)", base_dn)
    return ",".join(d.strip() for d in dcs) or base_dn


def _group_dn(conn, cfg: dict, group: str) -> Optional[str]:
    """The DN of a mapped group: given as-is, or looked up by its name. None
    when the name matches no group (or, impossibly, two): then nobody is a
    member through it, and the log says why."""
    if "=" in group:
        return group
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars
    conn.search(_domain_root(cfg["base_dn"]),
                f"(&(objectClass=group)(sAMAccountName={escape_filter_chars(group)}))",
                search_scope=SUBTREE, attributes=["cn"], size_limit=2)
    found = list(conn.entries)
    if len(found) != 1:
        print(f"[DIRECTORY] mapped group {group!r}: {len(found)} groups with that name in AD", flush=True)
        return None
    return found[0].entry_dn


def _member_of(conn, group_dn: str, user_dn: str) -> bool:
    """Is the user a member of the group, nested membership included?"""
    from ldap3 import BASE
    from ldap3.utils.conv import escape_filter_chars
    conn.search(group_dn, f"(member:{IN_CHAIN}:={escape_filter_chars(user_dn)})",
                search_scope=BASE, attributes=["cn"], size_limit=1)
    return bool(conn.entries)


def _attr(entry, name):
    try:
        val = entry[name].value
    except Exception:                       # noqa: BLE001 -- ldap3 raises its own for absent ones
        return None
    return val[0] if isinstance(val, list) and val else val


def _lookup(conn, cfg: dict, sam: str, report: Optional[list] = None) -> dict:
    """The bound user's own entry (by the sAMAccountName AD said the bind was)
    and their role from the mapped groups. _Fail if refused. With `report`,
    every mapped group is checked and listed there (Test connection)."""
    from ldap3 import SUBTREE
    from ldap3.utils.conv import escape_filter_chars
    conn.search(cfg["base_dn"], f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(sam)}))",
                search_scope=SUBTREE, size_limit=2,
                attributes=["sAMAccountName", "userPrincipalName", "displayName", "userAccountControl",
                            "objectGUID"])
    entries = list(conn.entries)
    if len(entries) != 1:
        raise _Fail("not_found", f"{len(entries)} entries for sAMAccountName={sam} under {cfg['base_dn']}")
    entry = entries[0]
    try:
        uac = int(_attr(entry, "userAccountControl") or 0)
    except (TypeError, ValueError):
        uac = 0
    if uac & UAC_ACCOUNTDISABLE:
        raise _Fail("disabled", "account disabled in AD")
    found = str(_attr(entry, "sAMAccountName") or "").strip().lower()
    guid = str(_attr(entry, "objectGUID") or "").strip().lower()
    if found != sam.lower() or not guid:
        raise _Fail("not_found", f"entry for {sam} has sAMAccountName {found!r}, objectGUID {guid!r}")
    user_dn = entry.entry_dn
    # Highest mapped role first, so the first hit is the one that wins.
    role = None
    for row in sorted(cfg["group_roles"], key=lambda r: -users.rank(r["role"])):
        gdn = _group_dn(conn, cfg, row["group_dn"])
        member = bool(gdn) and _member_of(conn, gdn, user_dn)
        if report is not None:
            report.append({"group": row["group_dn"], "role": row["role"], "found": bool(gdn), "member": member})
        if member and role is None:
            role = row["role"]
            if report is None:
                break
    if role is None:
        raise _Fail("no_group", "in none of the mapped groups")
    return {"username": found, "role": role, "dn": user_dn, "guid": guid,
            "display_name": str(_attr(entry, "displayName") or found),
            "upn": str(_attr(entry, "userPrincipalName") or "")}


def authenticate(username: str, password: str, cfg: Optional[dict] = None, use_down_mark: bool = True,
                 report: Optional[list] = None):
    """(info, None, detail) on success, info = {username (sAMAccountName,
    lower-case), role, display_name, upn, dn, guid}; else (None, reason, detail).

    reason: wrong (bad name or password), disabled, locked, refused (AD said
    why: expired, must change...; or the bind was not an account of this
    domain), not_found (not under the base DN), no_group, unreachable,
    unavailable (no ldap3), off."""
    # DISABLED for this release (see enabled()): never bind to AD, even on a direct call that
    # skipped enabled(). Defence in depth so directory sign-in cannot be a way into the system.
    return None, "off", "directory sign-in is disabled in this build"
    cfg = cfg or get_config()
    if not cfg["enabled"]:
        return None, "off", "directory sign-in is off"
    # Before ANY network call: an empty password is an anonymous bind to AD,
    # and that "succeeds" for every name.
    if not password:
        return None, "wrong", "empty password"
    if use_down_mark and time.monotonic() < _down_until[0]:
        return None, "unreachable", f"no DC answered in the last {DOWN_SECONDS} s; not asked again yet"
    conn = None
    try:
        _check_password(password)
        conn = _connect(cfg, _bind_name(cfg, username), password)
        # The account the bind REALLY was. A UPN, or a name from another
        # domain of the forest, can bind as someone other than the entry a
        # search by the typed name would find (CHILD\\Administrator vs the
        # root's): so the entry is looked up by this identity, and only an
        # account of the configured domain is accepted.
        ident = _whoami(conn)
        m = re.match(r"^u:([^\\]+)\\(.+)$", ident.strip())
        if not m:
            raise _Fail("refused", f"AD answered who-am-I with {ident!r}")
        if m.group(1).upper() != cfg["netbios_domain"]:
            # The password was right: either an account of another domain, or
            # the NetBIOS domain set here is mistyped -- then EVERY sign-in
            # lands here, so it must not end sessions or count strikes.
            print(f"[DIRECTORY] WARNING: AD says {username!r} is in domain {m.group(1)!r}, "
                  f"but the NetBIOS domain configured is {cfg['netbios_domain']!r}", flush=True)
            raise _Fail("domain_mismatch", m.group(1))
        info = _lookup(conn, cfg, m.group(2), report)
        if info["role"] not in MAPPABLE:            # belt and braces: never the Super-admin
            raise _Fail("no_group", "mapped to a role a group may not grant")
        return info, None, f"{info['dn']} -> {info['role']}"
    except _Fail as f:
        if f.reason == "unreachable" and use_down_mark:
            _down_until[0] = time.monotonic() + DOWN_SECONDS
        return None, f.reason, f.detail
    except Exception as exc:                    # noqa: BLE001 -- a DC hiccup mid-search: refuse, never crash login
        return None, "unreachable", explain_error(exc)
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except Exception:                   # noqa: BLE001
                pass


_REASON_TEXT = {"wrong": "the directory refused that user name or password",
                "disabled": "the account is disabled in Active Directory",
                "refused": "Active Directory refused the sign-in",
                "locked": "the account is locked out in Active Directory",
                "not_found": "the account was not found under the base DN",
                "no_group": "the account is in none of the mapped groups, so it gets no role",
                "unreachable": "no directory server could be reached",
                "unavailable": "directory sign-in is not available in this backend build (ldap3 missing)"}


def test_connection(cfg: dict, username: str = "", password: str = ""):
    """For Settings -> Security: TLS handshake and certificate check on every
    server; with a user name and password, also a full sign-in as that user
    (bind, who am I, entry, groups -> role). (ok, plain-English result, the
    sign-in's reason or None). Fixed sentences only: raw errors go to the log."""
    if not available():
        return False, _REASON_TEXT["unavailable"] + ".", "unavailable"
    if not cfg["servers"]:
        return False, "Enter at least one ldaps:// server.", None
    if not cfg["ca_pem"]:
        return False, "Upload the CA certificate that signed the domain controllers' certificates.", None
    lines, ok, why = [], True, None
    for uri in cfg["servers"]:
        try:
            conn = _connect(dict(cfg, servers=[uri]), None, None)
            conn.unbind()
            lines.append(f"{uri}: connected, TLS certificate valid for this host.")
        except _Fail as f:
            ok = False
            lines.append(f"{f.detail}.")
    if ok and (username or password):
        groups = []
        info, why, detail = authenticate(username, password, dict(cfg, enabled=True), use_down_mark=False,
                                         report=groups)
        if info:
            label = users.ROLE_LABELS.get(info["role"], info["role"])
            lines.append(f"Test sign-in worked: role {label}. They would sign in here as "
                         f"'{info['username']}'.")
        elif why == "domain_mismatch":
            ok = False
            lines.append(f"Test sign-in failed: AD says your domain is {detail}, but the NetBIOS "
                         f"domain set here is {cfg['netbios_domain']}.")
        else:
            ok = False
            print(f"[DIRECTORY] test sign-in failed: {why}: {detail}", flush=True)
            lines.append(f"Test sign-in failed: {_REASON_TEXT.get(why, 'refused')}.")
        # Which mapped groups AD knows and this account is in: a typo in a
        # group name shows here instead of as a mystery "no group".
        for g in groups:
            label = users.ROLE_LABELS.get(g["role"], g["role"])
            state = ("member" if g["member"] else "not a member") if g["found"] else "not found in AD"
            lines.append(f"Group {g['group']} ({label}): {state}.")
    return ok, "\n".join(lines), why
