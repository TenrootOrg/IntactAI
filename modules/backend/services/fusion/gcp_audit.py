"""Google Cloud, Kubernetes and Google Workspace audit rows: what happened, under one set of names.

GKE writes the audit log of the Kubernetes API server into Cloud Logging under other names:
protoPayload.methodName io.k8s.core.v1.pods.create and resourceName core/v1/namespaces/x/pods/y
instead of verb and objectRef.*. Not one of the published Kubernetes rules ever read such a row:
9 GB of a cluster's log gave no detection (2026-12-27). The same Google event also has other
names in a BigQuery, a Pub/Sub, a Sentinel and an Elastic export. facts() gives a row
- the names the published rules read (verb, objectRef.*, requestObject.*, protoPayload.*), and
- intact.* fields for what those names cannot say (which role, to whom, open to whom, by whom),
  read by config/sigma-gcp (as cloud_audit.py does for Azure).
Facts, never a verdict: levels live in the rules. The one exception is intact.routine: the
platform's own controllers write most of such a log, so sigma_eval keeps a medium rule on their
rows as context (low). For the match only: the row stays as it is.
"""
from __future__ import annotations

import re

from .cloud_audit import _list, _lower, _norm

# BigQuery's names for the parts of protoPayload.
_BIGQUERY = (("requestjson.", "request."), ("servicedatav1iam.", "servicedata."), ("metadatajson.", "metadata."),
             ("responsejson.", "response."))

# -- who ------------------------------------------------------------------------------
_KUBE_OWN = re.compile(r"^(system:serviceaccount:(kube-|gke-|gmp-)|system:(?!serviceaccount:|admin$)|(eks|aks):|(aksservice|kubelet)$)")
# Google's own project names only: anybody can name an account of their project service-1.
_AGENT = re.compile(r"^(service-(org-|folder-)?\d+@(gcp-sa-[\w-]+|container-engine-robot|compute-system|containerregistry|serverless-robot-prod|"
                    r"gcf-admin-robot|gs-project-accounts|service-networking|dataflow-service-producer-prod|dataproc-accounts|"
                    r"cloudcomposer-accounts|cloud-filer|cloud-redis|cloud-tpu|bigquery-data-connectors|firebase-rules)\.iam"
                    r"|\d+@(cloudservices|cloudbuild))\.gserviceaccount\.com$")
# -- access ---------------------------------------------------------------------------
# Can give itself, or anybody, every other role.
_TOP_ROLES = {"owner", "resourcemanager.organizationadmin", "resourcemanager.projectiamadmin", "resourcemanager.folderadmin",
              "resourcemanager.folderiamadmin", "iam.securityadmin", "iam.organizationroleadmin"}
# Can act as a service account.
_ACT_AS = {"iam.serviceaccounttokencreator", "iam.serviceaccountkeyadmin", "iam.serviceaccountadmin",
           "iam.serviceaccountopenidtokencreator"}
_FREE_MAIL = {"gmail.com", "googlemail.com", "googlegroups.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
              "icloud.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.ru", "yandex.ru", "yandex.com"}
# As services/aws/cloudtrail_enrich.py (its package loads the whole AWS part).
_ADMIN_PORTS = (22, 23, 135, 139, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017)
_GPU_MACHINE = re.compile(r"(?i)(^|/)(a2|a3|a4|a4x|g2|g4)-[a-z0-9-]+$")
# -- Kubernetes -----------------------------------------------------------------------
_VERSION = re.compile(r"^v\d+((alpha|beta)\d+)?$")
_WORKLOADS = {"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs"}
_PRIVILEGED = re.compile(r'"privileged": ?true')
_CAPS = re.compile(r'"add": ?\[([^\]]*)\]')
_STRONG_CAPS = re.compile(r"\b(CAP_)?(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|SYS_RAWIO|DAC_READ_SEARCH|BPF)\b")
_HOST_PATH = re.compile(r'"hostPath": ?\{[^{}]*?"path": ?"([^"]*)"')
_NODE_PATH = re.compile(r"^(/|/(var/)?run/(docker|containerd|crio)(/[\w.-]+)?\.sock|/(var/)?run/(containerd|crio)/?)$")
# Files that give the node's own credentials. Not /proc or /var/log: each monitoring agent mounts those.
_KEY_PATH = re.compile(r"^/(etc|root|home|boot|var|var/lib|var/lib/(kubelet|docker|containerd)|etc/kubernetes)(/(pki|manifests|admin))?/?$")
_DOWNLOAD = re.compile(r"(?i)\b(curl|wget)\b.{0,400}?(\|\s*(sudo\s+)?(/(usr/)?bin/)?(ba|da|z|a)?sh\b|chmod\s+(\+x|[0-7]*7[0-7]*)\s)"
                       r"|\bbase64\s+(-d|-D|--decode)\b.{0,200}?\|\s*(/(usr/)?bin/)?(ba|da|z|a)?sh\b")
# A key file of a cloud account in a pod: the program's own setting for it, or a secret with such a name.
_KEY_FILE = re.compile(r'"name": ?"(GOOGLE_APPLICATION_CREDENTIALS|AWS_SHARED_CREDENTIALS_FILE|AZURE_CLIENT_CERTIFICATE_PATH)", ?"value": ?"')
_KEY_SECRET = re.compile(r'(?i)"secretName": ?"[^"]*((gcp|gcs|google|gsa|service-?account|sa)-?(key|cred|json)|(key|credentials?)-?json)')
# Docker Hub (no registry in the name) or another registry for everybody; without a version, or "latest".
_LOOSE_IMAGE = re.compile(r'"image": ?"((docker\.io|quay\.io|ghcr\.io|gcr\.io/google-samples|public\.ecr\.aws)/[^"@:]+|[^"@:/.]+(/[^"@:/]+)?)(:latest)?"')
# The annotations of the usual ingress controllers, as _norm writes them. What Traefik's and Kong's plug-ins do is not
# in the ingress: they count as a login, so that no protected site is called open.
_LOGIN = re.compile(r"(authtype|authurl|authsecret|authsignin|authtlssecret|authidpoidc|authidpcognito|router\.middlewares|konghq\.complugins)$")
_LIMIT = re.compile(r"(whitelistsourcerange|allowlistsourcerange|haproxy\.orgallowlist|haproxy\.orgwhitelist|inboundcidrs)$")
_LOGIN_PROXY = re.compile(r"oauth2?-?proxy|authelia|authentik|pomerium|forward-?auth")
_ADMIN_TOOL = re.compile(r"(?<![a-z])(airflow|argo|argocd|jenkins|grafana|prefect|dashboard|admin|kibana|prometheus|alertmanager|flower|jupyter(hub|lab)?|mlflow|"
                         r"adminer|pgadmin|phpmyadmin)(?![a-z])")
_OPENED = {"exec": "exec", "attach": "attach", "portforward": "port-forward"}
# The random end that a controller gives a pod's name (Kubernetes uses no vowels, 0, 1 or 3 in it).
_POD_END = re.compile(r"(-[0-9b-df-hj-np-tv-z]{8,10})?-[24-9b-df-hj-np-tv-z]{5}$|-\d{1,3}$")
_IMAGE = re.compile(r'image:? "?([\w./:@-]+)')
_DEFAULT_PUBLIC = {"system:public-info-viewer", "system:discovery", "system:basic-user"}


def _text(v):
    return str(v if v is not None else "")


def _objects(v):
    """The objects of a list kept as JSON text; of a text cut at 8,000 characters, those before the cut."""
    got = _list(v)
    if not got and isinstance(v, str) and v[:1] == "[":
        got = _list(v[:max(v.rfind("}, {"), 0)] + "}]")
    return [_lower(x) for x in got]


def _words(v):
    """A list of texts, as a list or joined by the reader."""
    return [x for x in (_text(i).strip().lower() for i in (v if isinstance(v, list) else _text(v).split(","))) if x]


def _project(mail):
    m = re.search(r"@([\w.:-]+)\.iam\.gserviceaccount\.com$|^([\w.:-]+)@appspot\.gserviceaccount\.com$", mail)
    return (m.group(1) or m.group(2)) if m else ""


def _kind(who):
    """platform (Kubernetes' and Google's own) | workload | service-account | person | anonymous"""
    low = who.lower()
    if low in ("system:anonymous", "system:unauthenticated"):
        return "anonymous"
    if _KUBE_OWN.search(low) or _AGENT.search(low):
        return "platform"
    if low.startswith("system:serviceaccount:") or ".svc.id.goog[" in low:
        return "workload"
    if low.endswith("gserviceaccount.com") or low.startswith(("serviceaccount:", "principal:", "principalset:")):
        return "service-account"
    return "person" if low else ""


def facts(keys, row) -> dict:
    """The fields of a Google Cloud, Kubernetes or Workspace audit row, {} for any other row.
    keys: {normal name (cloud_audit._norm): value}."""
    for n in keys:
        if n.endswith("methodname") and n[-11:-10] in ("", "."):
            p = n[:-10]
            if any(p + x in keys for x in ("servicename", "authenticationinfo.principalemail", "resourcename")):
                return _google(keys, p, row)
        elif n.endswith("objectref.resource") and n[:-18] + "verb" in keys:
            return _kubernetes_row(keys, n[:-18], row)
        elif n.endswith("requesturi") and n[:-10] + "verb" in keys and n[:-10] + "user.username" in keys:
            return _kubernetes_row(keys, n[:-10], row)     # /metrics, /healthz: no object
        elif n.endswith(("involvedobject.kind", "regarding.kind")):
            got = _kube_event(keys, n[:n.rfind("involvedobject" if "involvedobject" in n else "regarding")])
            if got:
                return got
        elif n == "id.applicationname":
            return _workspace(keys, _text(keys[n]).lower(), "")
    return {}


def _google(keys, p, row):
    k = {}
    for n, v in keys.items():
        if n.startswith(p):
            n = n[len(p):]
            for a, b in _BIGQUERY:
                if n.startswith(a):
                    n = b + n[len(a):]
            k.setdefault(n, v)

    def g(*names):
        return next((_text(k[n]) for n in names if k.get(n) not in (None, "")), "")
    top = p[:-13] if p.endswith("protopayload.") else ""                   # "data." of a Pub/Sub message

    def t(name):
        v = keys.get(top + name)
        return _text(v if v is not None else keys.get(name))
    method, service, res = g("methodname"), g("servicename").lower(), g("resourcename", "gcpresourcename")
    who = g("authenticationinfo.principalemail", "principalemail", "authenticationinfo.principalsubject", "authenticationinfo.authorityselector")
    m = re.search(r"(?:^|/)projects/([^/]+)", t("logname"))
    project = (t("resource.labels.projectid") or (m.group(1) if m else "")).lower()
    code = g("status.code")
    # A long operation is logged when it starts (with the request) and again when it ends. Some are logged
    # once, at the end: then the request is there.
    asked = any(n.startswith("request.") and n != "request.type" for n in k)
    ok = "false" if code not in ("", "0") or t("severity").upper() == "ERROR" or t("labels.authorization.k8s.iodecision") == "forbid" \
        else "ended" if t("operation.last").lower() == "true" and t("operation.first").lower() != "true" and not asked else "true"
    kind = _kind(who) if who else "platform" if "systemevent" in re.sub("[^a-z]", "", t("logname").lower()) else ""
    out = {"intact.cloud": "gcp", "intact.op": method, "intact.actor": who, "intact.actor_kind": kind, "intact.object": res,
           "intact.ok": ok, "intact.routine": "true" if kind == "platform" else "",
           # Not a workload in Google's cloud: a person, or an account's exported key.
           "intact.by_hand": "true" if kind in ("person", "anonymous") or g("authenticationinfo.serviceaccountkeyname") else ""}
    if p != "protopayload.":
        out.update({"protoPayload.methodName": method, "protoPayload.serviceName": service, "protoPayload.resourceName": res,
                    "protoPayload.authenticationInfo.principalEmail": who})
    low = method.lower()
    if service == "k8s.io" or low.startswith("io.k8s."):
        out.update(_gke(k, method, res, who, kind, ok, code, row, _text(keys.get(top + "operation.id") or keys.get(top + "insertid") or "-"), g, t("timestamp")))
    elif service in ("admin.googleapis.com", "login.googleapis.com"):
        out.update(_workspace(k, service, method))
    else:
        out.update(_access(k, low, service, who, kind, project, g))
        out.update(_compute(k, low, service, res, g))
        if service == "iamcredentials.googleapis.com":
            target = (re.findall(r"serviceAccounts/([^/:]+@[^/:]+)", res) + [t("resource.labels.emailid")])[0].lower()
            out["intact.self"] = str(target == who.lower()).lower() if target and who else ""
    return {a: b for a, b in out.items() if b not in ("", [])}


def _access(k, low, service, who, kind, project, g):
    """IAM: every role that the act gave, as <what it can do>/<to whom>."""
    out, given = {}, []
    deltas = [x for n in ("servicedata.policydelta.bindingdeltas", "metadata.datasetchange.bindingdeltas",
                          "metadata.tablechange.bindingdeltas") for x in _objects(k.get(n))]
    if deltas:
        given = [(_text(d.get("role")), _text(d.get("member"))) for d in deltas if _text(d.get("action")).upper() == "ADD"]
    elif low.endswith(("setiampolicy", "setiampermissions")) and service != "cloudresourcemanager.googleapis.com":
        # Compute and others log the new policy, not the change. (A project's policy always has the
        # change: read whole, its old owners would be new ones at each edit.)
        for b in _objects(k.get("request.policy.bindings")):
            given += [(_text(b.get("role")), x) for x in (b["members"] if isinstance(b.get("members"), list) else [_text(b.get("members"))])
                      if isinstance(x, str)]
    elif low.endswith("insertprojectownershipinvite"):
        given = [("roles/owner", g("request.member"))]
    grants = set()
    for role, member in given:
        role, member = role.lower().rsplit("roles/", 1)[-1], member.lower()
        what = "top" if role in _TOP_ROLES else "editor" if role == "editor" else "act-as" if role in _ACT_AS or (
            role == "iam.serviceaccountuser" and service == "cloudresourcemanager.googleapis.com") else "other"
        grants.add(f"{what}/{_whom(member, who.lower(), kind, project)}")
    out["intact.grants"] = sorted(grants)
    changes = _objects(k.get("servicedata.policydelta.auditconfigdeltas"))
    if any(_text(c.get("action")).upper() == "REMOVE" and not c.get("exemptedmember") for c in changes):
        out["intact.audit_logs"] = "removed"
    elif any(_text(c.get("action")).upper() == "ADD" and c.get("exemptedmember") for c in changes):
        out["intact.audit_logs"] = "exempted"
    return out


def _whom(member, who, kind, project):
    if member in ("allusers", "allauthenticatedusers"):
        return "public"
    typ, _, name = member.rpartition(":") if member.startswith(("user:", "group:", "serviceaccount:", "domain:", "deleted:")) else ("", "", member)
    if typ.startswith("serviceaccount") or name.endswith("gserviceaccount.com") or ".svc.id.goog[" in name:
        k = _kind(name)
        theirs = _project(name)
        return "google" if k == "platform" else "workload" if k == "workload" else \
            "other-project" if project and theirs and theirs != project else "service-account"
    if typ == "domain":
        return "domain"
    if name.startswith(("principal:", "principalset:")):
        return "federated"
    at = name.rpartition("@")[2]
    if at in _FREE_MAIL:
        return "personal-mail"
    return "other-domain" if kind == "person" and "@" in who and "@" in name and at != who.rpartition("@")[2] else "person"


def _open_ports(allowed):
    """admin | port | "" : what these protocols and ports open."""
    got = ""
    for a in allowed:
        proto = _text(a.get("ipprotocol")).lower()
        if proto not in ("all", "tcp", "udp", "sctp", "6", "17"):
            continue                                                       # ping
        got = got or "port"
        ports = a.get("ports")
        ports = ports if isinstance(ports, list) else [ports] if ports else []
        if proto == "all" or not ports:
            return "admin"
        for x in ports:
            m = re.match(r"^\s*(\d{1,5})(?:-(\d{1,5}))?\s*$", _text(x))
            if m:
                a, b = int(m.group(1)), int(m.group(2) or m.group(1))
                if b - a >= 1000 or (proto in ("tcp", "6") and any(a <= y <= b for y in _ADMIN_PORTS)):
                    return "admin"
    return got


def _compute(k, low, service, res, g):
    out = {}
    if ("firewalls." in low or "firewallpolicies." in low) and low.endswith(("insert", "patch", "update", "addrule", "patchrule")):
        sources = _words(k.get("request.sourceranges") or k.get("request.match.srcipranges"))
        # A new rule without a source is a rule for everybody.
        bare = low.endswith("firewalls.insert") and not sources and not g("request.sourcetags", "request.sourceserviceaccounts")
        allowed = _objects(k.get("request.alloweds") or k.get("request.match.layer4configs"))
        if (bare and allowed or "0.0.0.0/0" in sources or "::/0" in sources) and g("request.direction").upper() != "EGRESS" \
                and g("request.disabled").lower() != "true" and not k.get("request.denieds") and g("request.action").lower() in ("", "allow"):
            out["intact.open"] = _open_ports(allowed) if allowed else "port"
    elif service.startswith("cloudsql") or service.startswith("sqladmin"):
        if any(n.startswith("request.") and "0.0.0.0/0" in _text(v) for n, v in k.items()):
            out["intact.open"] = "admin"
    elif low.endswith((".setmetadata", ".setcommoninstancemetadata")):
        out["intact.metadata"] = ", ".join(x for a in ("instancemetadatadelta", "projectmetadatadelta") for b in ("added", "modified")
                                           for x in _words(k.get(f"metadata.{a}.{b}metadatakeys")))
    elif service == "notebooks.googleapis.com" and any(".metadata." in n and n.endswith("startupscript") for n in k):
        out["intact.metadata"] = "startup-script"
    elif low.endswith(("compute.instances.insert", "compute.instances.bulkinsert")):
        m = re.search(r"zones/([^/]+)", res)
        out["intact.zone"] = m.group(1) if m else ""
        if g("request.guestaccelerators") not in ("", "[]") or _GPU_MACHINE.search(g("request.machinetype")):
            out["intact.gpu"] = "true"
    return out


# -- Kubernetes ------------------------------------------------------------------------
def _kube_event(keys, p):
    """What the cluster itself reports (kubectl get events; Google's logName .../events), not a request to its API."""
    def g(*names):
        return next((_text(keys[p + n]) for n in names if p + n in keys), "")
    if not g("reason"):
        return {}
    o = "involvedobject." if p + "involvedobject.kind" in keys else "regarding."
    said = g("message", "note")
    image = _IMAGE.search(said)
    out = {"intact.cloud": "kubernetes", "intact.kube_event": g("reason"), "intact.kube_says": " ".join(said.lower().split())[:2000], "intact.kube_kind": g(o + "kind"),
           "intact.kube_namespace": g(o + "namespace"), "intact.kube_name": g(o + "name"), "intact.kube_image": image.group(1) if image else "",
           "intact.object": "/".join(x for x in (g(o + "namespace"), g(o + "kind"), g(o + "name")) if x)}
    return {a: b for a, b in out.items() if b}


def session(n, ev) -> None:
    """A shell, an attach or a port-forward: who in which workload, and which session. It is logged at its start and at
    its end, and a script opens thousands: the mapper makes one finding of all sessions of one person in one workload."""
    what = _OPENED.get(_text(ev.get("objectRef.subresource")))
    who = _text(ev.get("intact.actor"))
    if not what or not who or ev.get("objectRef.resource") != "pods" or ev.get("intact.ok") == "false":
        return
    name = _POD_END.sub("", _text(ev.get("objectRef.name")))
    n["opened"] = f"{who} in {'/'.join(x for x in (_text(ev.get('objectRef.namespace')), name) if x)}"
    if ev.get("auditID") not in (None, "", "-"):
        n["session"] = _text(ev["auditID"])
    n.setdefault("user", who)
    ip = _text(ev.get("sourceIPs")).split(",")[0].strip()
    if ip:
        n.setdefault("src_ip", ip)


def _gke(k, method, res, who, kind, ok, code, row, op, g, when):
    """One Kubernetes request of a cluster in Google's cloud, under the API server's own names."""
    parts, ns, group, version = res.split("/"), "", "", ""
    if len(parts) > 2 and _VERSION.search(parts[1]):
        group, version, rest = "" if parts[0] == "core" else parts[0], parts[1], parts[2:]
        if rest[0] == "namespaces" and len(rest) > 2 and rest[2] not in ("status", "finalize"):
            ns, rest = rest[1], rest[2:]
        what, name, sub = rest[0], rest[1] if len(rest) > 1 else "", "/".join(rest[2:])
    else:                                                                  # no resourceName: io.k8s.<group>.<version>.<resource>.<verb>
        seg = method.split(".")
        i = next((i for i, x in enumerate(seg) if _VERSION.search(x)), len(seg))
        what, name, sub = "".join(seg[i + 1:i + 2]) if i + 2 < len(seg) else "", "", ".".join(seg[i + 2:-1])
    verb = method.rsplit(".", 1)[-1]
    out = {"verb": verb, "objectRef.resource": what, "objectRef.subresource": sub, "objectRef.namespace": ns, "objectRef.name": name,
           "objectRef.apiGroup": group, "objectRef.apiVersion": version, "auditID": op, "user.username": who,
           "sourceIPs": g("requestmetadata.callerip"), "userAgent": g("requestmetadata.callersupplieduseragent"),
           "responseStatus.code": "" if ok == "ended" else "401" if code == "16" else "200" if ok == "true" else "403" if code in ("", "0", "7") else "",
           "annotations.authorization.k8s.io/decision": "allow" if ok == "true" else "forbid" if code in ("", "0", "7") else ""}
    for n, v in row.items():
        m = re.search(r"\.request(?:Json|_json)?\.(.+)", str(n))
        if m:
            out.setdefault("requestObject." + m.group(1), v)
    req = {n[8:]: v for n, v in k.items() if n.startswith("request.")}
    if what == "ingresses":
        out.update(_ingress(req, _emptied(row, ".request."), k.get("request"), verb, f"{ns}/{name}", when, g("response.metadata.creationtimestamp")))
    return {**out, **_request(req, verb, what, sub, ns, name, who, kind)}


def _kubernetes_row(keys, p, row):
    """An event of the API server's own audit log (audit.k8s.io)."""
    def g(n):
        return _text(keys.get(p + n))
    who, code = g("user.username"), g("responsestatus.code")
    kind = _kind(who)
    out = {}
    if p:                                                  # inside a cloud's own envelope (AKS: properties.log)
        dots = p.count(".")
        out = {str(n).split(".", dots)[-1]: v for n, v in row.items() if _norm(n)[0].startswith(p)}
    out |= {"intact.cloud": "kubernetes", "intact.op": g("verb"), "intact.actor": who, "intact.actor_kind": kind,
           "intact.object": "/".join(x for x in (g("objectref.namespace"), g("objectref.resource"), g("objectref.name")) if x),
           "intact.ok": "false" if re.match(r"[45]\d\d$", code) else "true", "intact.routine": "true" if kind == "platform" else "",
           "intact.by_hand": "true" if kind in ("person", "anonymous") else ""}
    req = {n[len(p) + 14:]: v for n, v in keys.items() if n.startswith(p + "requestobject.")}
    out.update(_request(req, g("verb"), g("objectref.resource"), g("objectref.subresource"), g("objectref.namespace"),
                        g("objectref.name"), who, kind))
    if g("objectref.resource") == "ingresses":
        out.update(_ingress(req, _emptied(row, "requestobject."), keys.get(p + "requestobject"), g("verb"), f"{g('objectref.namespace')}/{g('objectref.name')}",
                            g("requestreceivedtimestamp"), g("responseobject.metadata.creationtimestamp")))
    return {a: b for a, b in out.items() if b not in ("", [])}


def _emptied(row, part):
    """The annotations that a patch sets to null: it removes them."""
    names = (_norm(n)[0] for n, v in row.items() if v in (None, ""))
    return [n for n in names if (part in n or n.startswith(part)) and ".annotations." in n]


def _ingress(req, emptied, patch, verb, name, when, created):
    """The doors of a web site of the cluster: a login and a list of addresses, set or taken away."""
    notes = {n: _text(v).lower() for n, v in req.items() if ".annotations." in n}
    steps = [(_norm(_text(o.get("path")).replace("~1", "/"))[0], o) for o in _objects(patch)] if isinstance(patch, str) else []    # a JSON patch is a list
    gone = emptied + [n for n, o in steps if o.get("op") == "remove"]
    off = {n for n, v in notes.items() if _LOGIN.search(n) and v in ("none", "false") or _LIMIT.search(n) and "0.0.0.0/0" in v}
    login = any(_LOGIN.search(n) for n in notes if n not in off) or any(_LOGIN.search(n) for n, o in steps if o.get("op") in ("add", "replace"))
    limit = any(_LIMIT.search(n) for n in notes if n not in off)
    got = set()
    if verb in ("patch", "update", "replace"):
        gone += off
        got |= {"login-removed"} if any(_LOGIN.search(n) for n in gone) and not login else set()
        got |= {"limit-removed"} if any(_LIMIT.search(n) for n in gone) and not limit else set()
        # An update sends the whole object, a patch only what is new.
        if verb == "patch" and login and not (created and created[:10] == when[:10]):
            got.add("login-added")
    elif verb == "create" and not login and not limit:
        words = " ".join([name.lower(), *(_text(v).lower() for n, v in req.items() if n.startswith(("spec.", "metadata.name")))])
        inside = "internal" in " ".join(v for n, v in notes.items() if n.endswith(("class", "scheme"))) or "internal" in _text(req.get("spec.ingressclassname")).lower()
        if _ADMIN_TOOL.search(words) and not _LOGIN_PROXY.search(words) and not inside:
            got.add("open-admin-tool")
    return {"intact.ingress": sorted(got)}


def _request(req, verb, what, sub, ns, name, who, kind):
    out = {"intact.what": f"{verb} {what}/{sub}" if what else ""}
    change = verb in ("create", "update", "patch", "replace")
    if verb == "get" and sub in ("exec", "attach", "portforward"):
        out["verb"] = "create"            # over WebSocket (the client's default since 1.31) it is a GET; the rules know the POST
    if verb in ("list", "watch") and not ns:
        out["intact.all_namespaces"] = "true"
    if what == "serviceaccounts" and sub == "token":
        out["intact.self"] = str(who == f"system:serviceaccount:{ns}:{name}").lower()
    if change and what in _WORKLOADS and (not sub or sub == "ephemeralcontainers"):
        traits, paths, caps = set(), [], []
        for n, v in req.items():
            last = n.rsplit(".", 1)[-1]
            if last in ("hostpid", "hostipc", "hostnetwork"):
                if _text(v).lower() == "true":
                    traits.add(last)
            elif not isinstance(v, str):
                continue
            elif last in ("containers", "initcontainers", "ephemeralcontainers"):
                if _PRIVILEGED.search(v):
                    traits.add("privileged")
                if _DOWNLOAD.search(v):
                    traits.add("download")
                if _KEY_FILE.search(v):
                    traits.add("key-file")
                if _LOOSE_IMAGE.search(v):
                    traits.add("loose-image")
                caps += [c for c in _CAPS.findall(v) if c.strip()]
            elif last == "volumes":
                paths += _HOST_PATH.findall(v)
                if _KEY_SECRET.search(v):
                    traits.add("key-file")
        if any(_STRONG_CAPS.search(c) for c in caps):
            traits.add("capabilities")
        if any(_NODE_PATH.search(x) for x in paths):
            traits.add("node-path")
        elif any(_KEY_PATH.search(x) for x in paths):
            traits.add("key-path")
        if "privileged" in traits and traits & {"hostpid", "node-path"}:
            traits.add("node-takeover")
        # hostPath and capabilities: the names of two SigmaHQ rules.
        out.update({"intact.pod": sorted(traits), "hostPath": ", ".join(paths), "capabilities": ", ".join(caps)})
    elif change and what in ("roles", "clusterroles"):
        gives = set()
        for r in _objects(req.get("rules")):
            verbs, things = set(_words(r.get("verbs"))), set(_words(r.get("resources")))
            groups = r.get("apigroups")
            # All kinds of the core group: the secrets too. (An operator's "*" of its own group is ordinary.)
            if "*" in things and (not isinstance(groups, list) or "" in groups or "*" in groups):
                gives.add("everything")
            if things & {"pods/exec", "pods/attach", "pods/*"} and verbs & {"create", "get", "*"}:
                gives.add("exec")
            if things & {"nodes/proxy", "nodes/*"}:
                gives.add("node-proxy")
            if verbs & {"escalate", "bind", "impersonate"}:
                gives.add("more-rights")
            if things & {"deployments", "statefulsets", "daemonsets"} and verbs & {"patch", "update"} and not verbs & {"create", "*"}:
                gives.add("change-workloads")
            if "serviceaccounts/token" in things and verbs & {"create", "*"}:
                gives.add("tokens")
        out["intact.role_gives"] = sorted(gives)
    elif change and what in ("rolebindings", "clusterrolebindings"):
        role = _text(req.get("roleref.name")).lower()
        names = {_text(s.get("name")).lower() for s in _objects(req.get("subjects"))}
        binding = ["cluster-admin"] if role == "cluster-admin" and what == "clusterrolebindings" else []
        if names & {"system:anonymous", "system:unauthenticated", "system:authenticated"} and role not in _DEFAULT_PUBLIC:
            binding.append("everybody")   # in GKE system:authenticated is any Google account, not the cluster's users
        out["intact.binding"] = binding
    return out


# -- Google Workspace -------------------------------------------------------------------
def _workspace(k, app, method):
    """An event of the admin console, a sign-in or Drive: from the Reports API, or in Cloud Logging."""
    events = _objects(k.get("metadata.event") if method else k.get("events"))
    e = events[0] if events else {}
    par = {}
    for p in _objects(e.get("parameter") or e.get("parameters")):
        v = next((p[x] for x in ("value", "multistrvalue", "multivalue", "boolvalue", "intvalue") if p.get(x) not in (None, "")), "")
        par.setdefault(_text(p.get("name")), ", ".join(_text(x) for x in v) if isinstance(v, list) else _text(v))
    name = _text(e.get("eventname") or e.get("name") or k.get("event.name") or k.get("events.name") or k.get("name"))
    for n, v in k.items():
        m = re.search(r"(?:^|\.)parameters\.(\w+)$", n)
        if m:
            par.setdefault(m.group(1), _text(v))
    ws = {re.sub(r"[^a-z0-9]", "", n.lower()): v for n, v in par.items()}
    out = {}
    if method:                                                             # the names of the Reports API, for the rules written for it
        out = {a: b for a, b in par.items() if a and "." not in a}
        out.update({"eventService": app, "eventName": name or method, "event.name": name, "event.type": _text(e.get("eventtype"))})
    else:
        out = {"intact.cloud": "workspace", "intact.actor": _text(k.get("actor.email"))}
    out.update({"intact.app": app.split(".")[0], "intact.event": name or method.rsplit(".", 1)[-1],
                **{"intact.ws." + n: v for n, v in ws.items() if n}})
    user, group = ws.get("useremail", "").lower(), ws.get("groupemail", "").lower()
    if "@" in user and "@" in group and user.rpartition("@")[2] != group.rpartition("@")[2]:
        out["intact.outside"] = "true"
    return {a: b for a, b in out.items() if b not in ("", [])}
