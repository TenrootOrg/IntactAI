"""Azure, Entra ID and Microsoft 365 audit rows: what happened, under one set of names.

The same act is written five ways. "A role was given" is activityDisplayName with
targetResources (Entra portal, Graph, Microsoft-Extractor-Suite), OperationName with the
same lists as JSON text (Sentinel), azure.auditlogs.properties.target_resources.0.*
(Elastic), Operation "Add member to role." with ModifiedProperties (Microsoft 365), and an
Azure role is a Microsoft.Authorization/... operation. Every published rule is written for
one of them. facts() gives a row
- the names the installed SigmaHQ and Splunk rules read (operationName, category, Category,
  TargetResources, ...), so that each works on every shape, and
- intact.* fields for what those names cannot say (which permission, to whom, by itself?),
  read by config/sigma-azure (as services/aws/cloudtrail_enrich.py does for AWS).
Facts, never a verdict: levels live in the rules. For the match only: the row stays as it is.
"""
from __future__ import annotations

import functools
import json
import re

from .keys import _public_ip

# Microsoft's published role template ids and names. "top": can take the whole tenant.
_TOP_ROLES = {"62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
              "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
              "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator"}
# Azure RBAC: can give any access to anybody. (Owner, User Access / RBAC Administrator)
_TOP_RBAC = {"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
             "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
             "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator"}   # gitleaks:allow (Microsoft's public role id)
_TOP_NAMES = {v.lower() for v in _TOP_ROLES.values()} | {"company administrator", "tenantadmins"}   # Global Admin's old names
# API permissions that let an application give itself anything, or read every mailbox.
_TOP_PERMS = {"rolemanagement.readwrite.directory", "approleassignment.readwrite.all", "application.readwrite.all",
              "full_access_as_app", "privilegedaccess.readwrite.azureadgroup",
              "roleassignmentschedule.readwrite.directory", "roleeligibilityschedule.readwrite.directory"}
_DATA_PERM = re.compile(r"(?i)(?<![\w.])(mail\.(read|readwrite|send)(\.shared)?|mailboxsettings\.readwrite|files\.(read|readwrite)"
                        r"(\.all|\.selected)?|sites\.(read|readwrite|fullcontrol|manage)\.all|directory\.readwrite\.all|"
                        r"ews\.accessasuser\.all|exchange\.manageasapp)(?![\w.])")
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_CIDR = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_ARM = re.compile(r"(?i)^microsoft\.[\w.]+/[\w./ -]+$")
_VAULT = re.compile(r"^(Secret|Key|Certificate|Vault)[A-Z][A-Za-z]+$")
_HIDING_FOLDER = re.compile(r"(?i)(^|[\\/:])(rss|conversation history|archive)")
# The first word of a Graph path that maps a tenant.
_GRAPH_MAP = {"users", "groups", "applications", "serviceprincipals", "directoryroles", "rolemanagement", "devices",
              "organization", "domains", "oauth2permissiongrants", "directoryobjects", "administrativeunits",
              "contacts", "policies", "identity"}
# users/<id>/members/$ref -> (users, members); applications(appId='...')/addPassword -> (applications, addPassword)
_GRAPH_PATH = re.compile(r"(?i)https?://[^/]+/(?:v1\.0|beta)/+([A-Za-z0-9]+)(?:\([^)]*\)|/+[^/?]+)?(?:/+([A-Za-z0-9.]+))?")
# users/<id>/messages, users('<id>')/mailFolders/...: whose mail is read
# whose files: a SharePoint site, a library, the drive of a person
_GRAPH_FILES = re.compile(r"(?i)https?://[^/]+/(?:v1\.0|beta)/+(?:sites|drives|users)/+([^/?]+)/+(?:lists|pages|drives?|items|root)(?![\w.])")
_GRAPH_MAILBOX = re.compile(r"(?i)https?://[^/]+/(?:v1\.0|beta)/+users(?:/+|\(')([^/?')]+)(?:'\))?/+(?:messages|mailfolders)(?![\w.])")
# Microsoft's own portals: the server of the portal asks for the person who has it open, and names no browser.
_PORTALS = {"00000006-0000-0ff1-ce00-000000000000": "Microsoft 365 admin center", "74658136-14ec-4630-ad9b-26e160ff0fc6": "Entra admin center",
            "c44b4083-3bb0-49c1-b47d-974e53cbdf3c": "Azure portal"}   # gitleaks:allow (public application ids)
# A program that is no Azure library: what is typed or written on a machine that was broken into.
_SCRIPT = re.compile(r"(?i)^(curl|wget|python-(requests|urllib)|python/|aiohttp|go-http-client|mozilla.*powershell|powershell)")
# What opens a machine, a storage account or a cluster to one who holds only an Azure role.
_REACH = {"/storageaccounts/listkeys/action": "storage key", "/virtualmachines/runcommand/action": "command on a machine",
          "/virtualmachines/runcommands/write": "command on a machine",
          "/managedclusters/listclusteradmincredential/action": "cluster credential",
          "/sites/publishxml/action": "publishing credential", "/vaults/accesspolicies/write": "vault access"}
_OP_TAILS = {"operation", "operationname", "operationnamevalue", "activitydisplayname", "requesturi",
             "resourcedisplayname"}
# Azure renews a managed identity's certificate itself: a new credential nobody added.
_AUTOMATIC = {"managed service identity"}
_PIM = {"ms-pim", "azure ad pim"}


@functools.lru_cache(maxsize=20000)
@functools.lru_cache(100_000, typed=True)
def _norm(key):
    """(name, last part): lower case, no "_", spaces or "-"; the az command line's
    {value, localizedValue} pairs are read as their value."""
    k = re.sub(r"[^a-z0-9.]", "", str(key).lower())
    k = re.sub(r"\b(operationname|status|category|eventname)\.value$", r"\1", k)
    return k, k.rsplit(".", 1)[-1]


def _plain(v):
    return str(v if v is not None else "").strip().strip('[]"\' \r\n')


def _list(v):
    if isinstance(v, str) and v[:1] in "[{":
        try:
            v = json.loads(v)
        except ValueError:
            return []
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, dict)]


def _lower(d):
    return {_norm(k)[0]: v for k, v in d.items()}


class _Row:
    def __init__(self, row):
        self.row, self.keys = row, {}
        for k, v in row.items():
            if v not in (None, ""):
                self.keys.setdefault(_norm(k)[0], v)

    def get(self, *names):
        """The first value whose name is, or ends in, one of these."""
        for n in names:
            if n in self.keys:
                return self.keys[n]
            end = "." + n
            for k, v in self.keys.items():
                if k.endswith(end):
                    return v
        return None

    def targets(self):
        """targetResources as [{lower-case name: value}], from a list, JSON text or Elastic's numbered fields."""
        got = [_lower(x) for x in _list(self.get("targetresources"))]
        if got:
            return got
        num = {}
        for k, v in self.keys.items():
            m = re.search(r"targetresources\.(\d+)\.(\w+)$", k)
            if m:
                num.setdefault(m.group(1), {})[m.group(2)] = v
        return [num[i] for i in sorted(num)]

    def changes(self, targets):
        """{property name: (new, old)} of what the act changed; names without dots and case."""
        out = {}
        lists = [_list(t.get("modifiedproperties")) for t in targets] + [_list(self.get("modifiedproperties"))]
        for p in (_lower(x) for ps in lists for x in ps):
            name = re.sub(r"\W", "", str(p.get("displayname") or p.get("name") or "").lower())
            if name:
                out.setdefault(name, (_plain(p.get("newvalue")), _plain(p.get("oldvalue"))))
        num = {}
        for k, v in self.keys.items():
            m = re.search(r"modifiedproperties\.(\d+)\.(\w+)$", k)
            if m:
                num.setdefault(k[:m.start(2)], {})[m.group(2)] = v
                continue
            m = re.search(r"modifiedproperties\.(.+)\.(newvalue|oldvalue)$", k)
            if m:
                name, i = m.group(1).replace(".", ""), 0 if m.group(2) == "newvalue" else 1
                cur = list(out.get(name, ("", "")))
                cur[i] = cur[i] or _plain(v)
                out[name] = tuple(cur)
        for p in num.values():
            if p.get("displayname"):
                out.setdefault(re.sub(r"\W", "", str(p["displayname"]).lower()),
                               (_plain(p.get("newvalue")), _plain(p.get("oldvalue"))))
        return out


def _outcome(*vals):
    """true / false / started: an Azure operation is logged when it starts and again when it ends."""
    for v in vals:
        s = str(v if v is not None else "").strip().lower()
        if not s or s in ("none", "null"):
            continue
        if re.match(r"(start|begin|inprogress|running)", s):
            return "started"
        if re.match(r"(fail|error|denied|forbidden|unauthori|false|timeout|clienterror|servererror|conflict)", s) \
                or re.fullmatch(r"[45]\d\d", s):
            return "false"
        return "true"
    return "true"


def facts(row) -> dict:
    """The intact.* fields of an Azure / Entra / Microsoft 365 / Google / Kubernetes audit row, {} for any other row."""
    tails = {_norm(k)[1] for k in row}
    r = None
    # "reason": what a Kubernetes cluster itself reports
    if tails & {"methodname", "verb", "reason"} or "id.applicationName" in row:
        from . import gcp_audit
        r = _Row(row)
        got = gcp_audit.facts(r.keys, row)                 # Google Cloud, Kubernetes, Workspace
        if got:
            return got
    if not tails & _OP_TAILS and not any(str(k).startswith("o365.") for k in row):
        return {}
    r = r or _Row(row)
    uri = str(r.get("requesturi", "url.original") or "")
    if "graph.microsoft." in uri[:60].lower():
        m = _GRAPH_PATH.match(uri)
        word = m.group(1).lower() if m else ""
        user = r.get("properties.userid", "userid", "user.id")
        method = str(r.get("requestmethod", "properties.requestmethod", "http.request.method") or "").upper()
        code = str(r.get("responsestatuscode", "properties.responsestatuscode", "response.statuscode", "resultsignature") or "").strip()
        app = str(r.get("properties.appid", "appid") or "")
        agent = str(r.get("useragent", "useragent.original") or "")
        script = bool(_SCRIPT.match(agent))                # PowerShell names itself Mozilla/5.0 too
        out = {"intact.cloud": "graph", "intact.op": word or "other",
               "intact.actor": app + "|" + str(user or r.get("serviceprincipalid") or ""),
               "intact.ok": _outcome(code),
               "intact.browser": str(app in _PORTALS or agent.startswith("Mozilla/") and not script).lower(),
               "intact.script": str(script).lower(),
               "intact.app": str(not user and bool(r.get("serviceprincipalid"))).lower(),
               # 401 / 403: not permitted. A 404 or a 400 is a question that was wrong.
               "intact.refused": str(code in ("401", "403")).lower()}
        if word in _GRAPH_MAP:
            out["intact.graph_map"] = word
            if method in ("POST", "PATCH", "PUT", "DELETE"):
                out["intact.change"] = word + "/" + (m.group(2) or "").lower()
        m = _GRAPH_MAILBOX.match(uri)
        if m:
            out["intact.mailbox"] = m.group(1).lower()
        m = _GRAPH_FILES.match(uri)
        if m:
            out["intact.files_of"] = m.group(1).lower()
        return out
    elastic365 = any(k.startswith("o365.") for k in r.keys)
    op = r.get("activitydisplayname")
    m365 = False
    if not op and r.get("operation") and (r.get("workload", "officeworkload") or elastic365 or (r.get("userid") and r.get("recordtype", "organizationid"))):
        op, m365 = r.get("operation"), True
    if not op and elastic365:
        op, m365 = r.get("event.action"), True
    if not op:
        op = r.get("operationnamevalue", "operationname")
    said = str(op or "")
    op = said.strip().rstrip(".")
    if not op:
        if not (r.get("serviceprincipalid") and r.get("resourcedisplayname")):
            return {}
        op = "Sign-in activity"
    if _ARM.match(op) and not m365:
        return _azure(r, op)
    m = None if m365 else _STORAGE.match(str(r.get("uri") or ""))
    if m:
        return _storage(r, op, m)
    if not m365 and _VAULT.match(op) and re.search(r"(?i)keyvault|auditevent", str(r.get("resourceprovider", "resource.provider") or "")
                                                   + str(r.get("category") or "") + str(r.get("resourceid") or "")):
        # Sentinel's identity_claim_appid_g, ..._claims_upn_s; the portal's identity.claim.appid
        who = next((v for end in ("upns", "upn", "appidg", "appid") for k, v in r.keys.items()
                    if k.startswith(("identity", "properties.identity", "azure.")) and "claim" in k and k.endswith(end)), None) \
            or r.get("calleripaddress", "source.ip")
        what = str(r.get("ids", "requesturis", "properties.id", "properties.requesturi", "resource") or "")
        m = re.search(r"(?i)https?://[^?]*?/(?:secrets|keys|certificates)/[^/?]+", what)       # without its version
        said = str(r.get("resultsignature", "resulttype") or "")
        return {"intact.cloud": "keyvault", "intact.op": op, "intact.actor": str(who or ""),
                "intact.object": (m.group(0) if m else what).lower(), "intact.ok": _outcome(said),
                "intact.ip": str(r.get("calleripaddress", "source.ip") or ""),
                # A person's row has a user name. "Unauthorized" is the vault's normal first answer, before the token.
                "intact.app": str(_GUID.fullmatch(str(who or "").lower()) is not None).lower(),
                "intact.refused": str(said.strip().lower() in ("forbidden", "403")).lower(),
                "intact.script": str(bool(_SCRIPT.match(str(r.get("clientinfos", "properties.clientinfo", "clientinfo") or "")))).lower()}
    if op.lower() == "sign-in activity" or (r.get("resourcedisplayname") and not r.get("targetresources", "initiatedby")):
        return _app_sign_in(r)
    # Sentinel's OfficeActivity: the rules ask for the log's own names, Workload and ObjectId.
    named = {k: str(r.get("office" + k.lower()) or "") for k in ("Workload", "ObjectId") if not r.get(k.lower())} if m365 and r.get("officeworkload") else {}
    if m365 and str(r.get("workload", "officeworkload", "event.provider") or "").lower() not in ("azureactivedirectory", ""):
        return {**_m365(r, op), **named}
    if named:
        return {**_entra(r, op, said), **named}
    if m365 or r.get("targetresources", "initiatedby", "loggedbyservice", "targetresources.0.id", "initiatedby.user.userprincipalname",
                     "initiatedby.app.displayname"):
        return _entra(r, op, said)
    return {}


_STORAGE = re.compile(r"(?i)https?://([\w-]+)\.(?:blob|dfs|file|queue|table)\.(?:core|storage)\.[\w.-]+(?::\d+)?/([^/?]*)")


def _storage(r, op, m):
    """A request to an Azure storage account (StorageBlobLogs, or the diagnostic JSON of the portal)."""
    ip = re.sub(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$", r"\1", str(r.get("calleripaddress", "source.ip") or ""))
    public = _public_ip(ip)
    return {"intact.cloud": "storage", "intact.op": op, "intact.actor": str(r.get("requesterupn", "requesterobjectid") or ""),
            "intact.object": f"{m.group(1)}/{m.group(2)}".lower(), "intact.ip": ip,
            **({} if public is None else {"intact.from": "internet" if public else "inside"}),
            "intact.ok": _outcome(r.get("statuscode", "statustext")), "intact.said": str(r.get("statustext") or ""),
            # accountkey, sas (a link), anonymous, oauth (a person or an application)
            "intact.auth": str(r.get("authenticationtype", "identity.type") or "").lower()}


def _app_sign_in(r):
    """An application's own sign-in. A person's belongs to the sign-in rules."""
    if not r.get("serviceprincipalid") or r.get("userprincipalname"):
        return {}
    kind = str(r.get("signineventtypes") or "") + str(r.get("category") or "") + str(r.get("type") or "")
    code = str(r.get("status.errorcode", "errorcode", "resulttype") or "0").strip()
    managed = "managedidentity" in kind.lower()
    return {"intact.cloud": "app-sign-in", "intact.op": "Sign-in activity", "intact.managed": str(managed).lower(),
            "intact.actor": str(r.get("appid", "serviceprincipalid") or ""),
            "intact.object": str(r.get("resourcedisplayname") or ""), "intact.ok": "true" if code == "0" else "false",
            "intact.ip": str(r.get("ipaddress", "calleripaddress", "source.ip") or ""),
            # 7000215: a WRONG secret. (7000222, an expired one, is every forgotten job.)
            "intact.secret": "right" if code == "0" else "wrong" if code == "7000215" else ""}


def _azure(r, op):
    res = str(r.get("resourceid", "resource.id", "authorization.scope", "properties.entity") or "")
    out = {"intact.cloud": "azure", "intact.op": op.lower(), "intact.object": res.lower(),
           # A token names the person under a whole address: "http://schemas.xmlsoap.org/.../claims/upn".
           "intact.actor": str(r.get("caller", "initiatedby.user.name", "identity.claims.upn", "claims.upn")
                               or next((v for k, v in r.keys.items() if k.endswith("claimsupn") and v), None)
                               or r.get("claimsinitiatedbyuser.fullname", "identity.claims.appid", "claims.appid", "identity") or ""),
           "intact.ok": _outcome(r.get("activitystatusvalue", "status", "properties.statuscode", "resulttype", "event.outcome")),
           # The rules written for the portal's own name read operationName; Sentinel keeps
           # it beside a localized one ("Create role assignment").
           "operationName": op}
    reach = next((v for k, v in _REACH.items() if op.lower().endswith(k)), "")
    if reach:
        out["intact.reach"] = reach
        out["intact.app"] = str(_GUID.fullmatch(out["intact.actor"].lower()) is not None).lower()
    if op.lower().endswith("/roleassignments/write"):
        ids = set(_GUID.findall(" ".join(str(v) for v in r.row.values()).lower()))
        top = [n for i, n in _TOP_RBAC.items() if i in ids]
        out["intact.act"], out["intact.role"] = "azure-role-added", ", ".join(top)
        out["intact.role_tier"] = "top" if top else "other"
        out["intact.stage"] = "access"
    if op.lower().startswith("microsoft.storage/storageaccounts/") and op.lower().endswith("/write"):
        body = re.sub(r"[\\\s]", "", " ".join(v for v in r.row.values() if isinstance(v, str) and "{" in v)).lower()
        weak = [n for n, rx in _WEAK_STORAGE if rx.search(body)]
        if weak:
            out["intact.weakened"] = ", ".join(weak)
    return out


# A protection of a storage account that the request switches off.
_WEAK_STORAGE = [(n, re.compile(rx)) for n, rx in (
    ("anonymous reading", r'"allowblobpublicaccess":"?true'),
    ("requests without encryption", r'"supportshttpstrafficonly":"?false'),
    ("no copies of deleted files", r'deleteretentionpolicy":\{"enabled":"?false'),
    ("no old versions", r'"isversioningenabled":"?false'),
    ("open to every network", r'"publicnetworkaccess":"enabled"|"defaultaction":"allow"'),
    ("shared keys", r'"allowsharedkeyaccess":"?true'))]


# Microsoft 365 says "Role" where Entra says "RoleManagement".
_CATEGORY = {"role": "RoleManagement", "user": "UserManagement", "group": "GroupManagement", "company": "DirectoryManagement",
             "serviceprincipal": "ApplicationManagement", "application": "ApplicationManagement", "device": "Device",
             "policy": "Policy"}


def _entra(r, op, said):
    low, ts = op.lower(), r.targets()
    ch = r.changes(ts)
    who = str(r.get("initiatedby.user.userprincipalname", "initiatedby.app.displayname", "userid", "initiatedby.app.serviceprincipalid",
                    "initiatedby.user.id", "identity") or "")
    ids = {str(v).lower() for v in (r.get("initiatedby.user.id"), r.get("initiatedby.app.serviceprincipalid"),
                                    r.get("initiatedby.user.userprincipalname"), r.get("userid")) if v}
    kinds = {str(t.get("type") or "").lower().replace(" ", "") for t in ts}
    mine = {str(t.get(k)).lower() for t in ts for k in ("id", "userprincipalname") if t.get(k)}
    if r.get("objectid"):
        mine.add(str(r.get("objectid")).lower())
    name = next((str(t.get(k)) for t in ts for k in ("userprincipalname", "displayname") if t.get(k)), None) or r.get("objectid")
    out = {"intact.cloud": "entra", "intact.op": op, "intact.actor": who, "intact.object": str(name or ""),
           "intact.ok": _outcome(r.get("properties.result", "resultstatus", "result", "event.outcome", "outcome"))}
    auto, act = who.lower() in _AUTOMATIC, ""
    # A person's act names the person. An application that gives itself or others rights is what an attacker with its secret does.
    if not r.get("initiatedby.user.userprincipalname", "initiatedby.user.id") and who.lower() not in _AUTOMATIC | _PIM \
            and (r.get("initiatedby.app.serviceprincipalid", "initiatedby.app.displayname") or who.lower().startswith("serviceprincipal_")):
        out["intact.by_app"] = "true"
    if "member to role" in low and low.startswith("add") and "requested" not in low and "approval" not in low:
        act = "role-activated" if who.lower() in _PIM or "activation" in low else "role-added"
        role = ch.get("roledisplayname", ("", ""))[0] or next((str(t.get("displayname")) for t in ts
                                                              if str(t.get("type") or "").lower() == "role" and t.get("displayname")), "")
        seen = {ch.get(k, ("", ""))[0].lower() for k in ("roletemplateid", "roleobjectid", "rolewellknownobjectname")} \
            | mine | {role.lower()}
        top = next((n for i, n in _TOP_ROLES.items() if i in seen), "") or (role if seen & _TOP_NAMES else "")
        out["intact.role"] = role or top
        out["intact.role_tier"] = "top" if top else "other"
        out["intact.to_app"] = str("serviceprincipal" in kinds or "serviceprincipal" in str(r.get("target") or "").lower()).lower()
        out["intact.self"] = str(bool(ids & mine)).lower()
        out["intact.stage"] = "access" if act == "role-added" else ""
    elif low == "add app role assignment to service principal":
        perm = ch.get("approlevalue", ("", ""))[0]
        act = "app-permission-added"
        out["intact.permission"] = perm
        out["intact.permission_tier"] = "top" if perm.lower() in _TOP_PERMS else "data" if _DATA_PERM.search(perm) else "other"
        out["intact.stage"] = "access"
    elif not auto and (low == "add service principal credentials" or "certificates and secrets management" in low):
        act, out["intact.stage"] = "credential-added", "credential"
    elif "federatedidentitycredentials" in ch and ch["federatedidentitycredentials"][0] not in ("", ch["federatedidentitycredentials"][1]):
        act, out["intact.stage"] = "federated-credential-added", "credential"
    elif low in ("add owner to application", "add owner to service principal"):
        act = "owner-added"
    elif "temporary access pass" in low and low.startswith(("create", "admin registered", "add")) \
            or "temporary access pass" in str(r.get("resultreason", "resultdescription") or "").lower() and "registered" in low:
        act = "temporary-pass-created"
    elif low == "consent to application":
        scopes = ch.get("consentactionpermissions", ("", ""))[0]
        got = sorted({m.group(1) for m in _DATA_PERM.finditer(scopes)})
        admin = ch.get("consentcontextisadminconsent", ("", ""))[0].lower() == "true"
        act = "consent-admin" if admin else "consent-user"
        out["intact.permission"] = ", ".join(got)
        out["intact.permission_tier"] = "data" if got else "other"
    elif low == "add delegated permission grant":
        # What a consent writes beside it -- and all that is written when a program creates the grant itself.
        got = sorted({m.group(1) for m in _DATA_PERM.finditer(ch.get("delegatedpermissiongrantscope", ("", ""))[0])})
        everybody = ch.get("delegatedpermissiongrantconsenttype", ("", ""))[0].lower() == "allprincipals"
        act = "consent-admin" if everybody else "consent-user"
        out["intact.permission"] = ", ".join(got)
        out["intact.permission_tier"] = "data" if got else "other"
    elif low == "update user" and ch.get("usertype", ("", ""))[0].lower() == "member" and ch["usertype"][1].lower() == "guest":
        act = "guest-made-member"
    elif low == "enable account":
        act, out["intact.reset"] = "account-enabled", "enabled"
    elif low.startswith("reset password") or low.startswith("reset user password"):
        act, out["intact.reset"] = "password-reset", "password"
    elif "strongauthenticationpolicy" in ch:
        new, old = (set(_CIDR.findall(x)) for x in ch["strongauthenticationpolicy"])
        if new - old:
            act = "mfa-trusted-address-added"
    if act:
        out["intact.act"] = act
    out = {k: v for k, v in out.items() if v != ""}
    category = str(r.get("properties.category") or r.get("category") or "")
    if category in ("", "AuditLogs"):
        category = _CATEGORY.get(str(r.get("extendedauditeventcategory") or "").lower(), "")
    if act == "role-activated":
        # An eligible administrator starting work: SigmaHQ's "Users Added to Global or Device Admin
        # Roles" (high) reads it as a new administrator. The medium rules about it still match.
        category = "RoleManagement (PIM activation)"
    lists = json.dumps([{"id": t.get("id"), "type": t.get("type"), "displayName": t.get("displayname"),
                         "userPrincipalName": t.get("userprincipalname")} for t in ts]
                       + [{"displayName": k, "newValue": n, "oldValue": o} for k, (n, o) in ch.items()])
    done = out["intact.ok"] == "true"
    return {**out, "operationName": said.rstrip("."), "OperationName": said.rstrip("."), "category": "AuditLogs",
            **({"Category": category} if category else {}), "TargetResources": lists, "properties.targetResources": lists,
            "targetResources.type": "Service Principal" if "serviceprincipal" in kinds or out.get("intact.to_app") == "true" else
            next((str(t.get("type")) for t in ts if t.get("type")), ""),
            "properties.result": "success" if done else "failure", "Status": "Success" if done else "Failure",
            **({"properties.initiatedBy.user.id": who} if r.get("initiatedby.user.userprincipalname", "initiatedby.user.id") else {})}


def _m365(r, op):
    low = op.lower()
    out = {"intact.cloud": "m365", "intact.op": op, "intact.actor": str(r.get("userid", "user.id") or ""),
           "intact.ok": _outcome(r.get("resultstatus", "event.outcome"))}
    par = {k.rsplit("parameters.", 1)[1]: str(v) for k, v in r.keys.items() if "parameters." in k}
    for p in _list(r.get("parameters", "operationproperties")):
        par.setdefault(re.sub(r"\W", "", str(p.get("Name") or "").lower()), str(p.get("Value") or ""))
    if low in ("new-inboxrule", "set-inboxrule", "updateinboxrules"):
        to = [par[k] for k in ("forwardto", "redirectto", "forwardasattachmentto") if par.get(k)]
        outlook = re.search(r"(?i)(forward|redirect)\w*recipients\w*action", par.get("actions", ""))
        if to or outlook:
            out.update({"intact.act": "mail-forwarded", "intact.object": ", ".join(to)})
        else:
            # Splunk's "BEC Email Hiding Rule": three of four -- a folder nobody opens, marked read, a
            # name of up to 3 characters, a name of repeated characters ("..", "a").
            name = par.get("name", "")
            if sum((bool(_HIDING_FOLDER.search(par.get("movetofolder", ""))), par.get("markasread", "").lower() == "true",
                    "name" in par and len(name) <= 3, "name" in par and len(set(name)) <= 4)) >= 3:
                out.update({"intact.act": "mail-hidden", "intact.object": par.get("movetofolder", "")})
    elif low in ("new-transportrule", "set-transportrule"):
        to = [par[k] for k in ("blindcopyto", "copyto", "redirectmessageto", "addtorecipients") if par.get(k)]
        if to:
            out.update({"intact.act": "mail-copied-for-everyone", "intact.object": ", ".join(to)})
    return out
