//! services/fusion/gcp_audit.py: Google Cloud, Kubernetes and Google Workspace audit rows, what happened
//! under one set of names. Facts, never a verdict: levels live in the rules.
use super::cloud_audit::{norm, objects};
use crate::value::{head, lower, strip, Row, Str, Val};
use crate::{lazy_re, pyre::I};
use std::borrow::Cow;
use std::collections::BTreeSet;

// -- who
lazy_re!(KUBE_OWN, r"^(system:serviceaccount:(kube-|gke-|gmp-)|system:(?!serviceaccount:|admin$)|(eks|aks):|(aksservice|kubelet)$)");
// Google's own project names only: anybody can name an account of their project service-1.
lazy_re!(AGENT, concat!(r"^(service-(org-|folder-)?\d+@(gcp-sa-[\w-]+|container-engine-robot|compute-system|containerregistry|serverless-robot-prod|",
    r"gcf-admin-robot|gs-project-accounts|service-networking|dataflow-service-producer-prod|dataproc-accounts|",
    r"cloudcomposer-accounts|cloud-filer|cloud-redis|cloud-tpu|bigquery-data-connectors|firebase-rules)\.iam",
    r"|\d+@(cloudservices|cloudbuild))\.gserviceaccount\.com$"));
lazy_re!(OF_PROJECT, r"@([\w.:-]+)\.iam\.gserviceaccount\.com$|^([\w.:-]+)@appspot\.gserviceaccount\.com$");
lazy_re!(LOG_PROJECT, r"(?:^|/)projects/([^/]+)");
lazy_re!(TARGET, r"serviceAccounts/([^/:]+@[^/:]+)");

/// Can give itself, or anybody, every other role
fn top_role(r: &str) -> bool {
    matches!(r, "owner" | "resourcemanager.organizationadmin" | "resourcemanager.projectiamadmin" | "resourcemanager.folderadmin"
        | "resourcemanager.folderiamadmin" | "iam.securityadmin" | "iam.organizationroleadmin")
}
/// Can act as a service account
fn act_as(r: &str) -> bool {
    matches!(r, "iam.serviceaccounttokencreator" | "iam.serviceaccountkeyadmin" | "iam.serviceaccountadmin" | "iam.serviceaccountopenidtokencreator")
}
fn free_mail(d: &str) -> bool {
    matches!(d, "gmail.com" | "googlemail.com" | "googlegroups.com" | "outlook.com" | "hotmail.com" | "live.com" | "yahoo.com" | "icloud.com" | "aol.com"
        | "proton.me" | "protonmail.com" | "gmx.com" | "gmx.net" | "mail.ru" | "yandex.ru" | "yandex.com")
}
const ADMIN_PORTS: [u32; 18] = [22, 23, 135, 139, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017];
lazy_re!(PORTS, r"^\s*(\d{1,5})(?:-(\d{1,5}))?\s*$");
lazy_re!(GPU_MACHINE, r"(^|/)(a2|a3|a4|a4x|g2|g4)-[a-z0-9-]+$", I);
lazy_re!(ZONE, r"zones/([^/]+)");

// -- Kubernetes
lazy_re!(VERSION, r"^v\d+((alpha|beta)\d+)?$");
lazy_re!(REQUEST, r"\.request(?:Json|_json)?\.(.+)");
lazy_re!(HTTP_ERROR, r"[45]\d\d$");
lazy_re!(PRIVILEGED, r#""privileged": ?true"#);
lazy_re!(CAPS, r#""add": ?\[([^\]]*)\]"#);
lazy_re!(STRONG_CAPS, r"\b(CAP_)?(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|SYS_RAWIO|DAC_READ_SEARCH|BPF)\b");
lazy_re!(HOST_PATH, r#""hostPath": ?\{[^{}]*?"path": ?"([^"]*)""#);
lazy_re!(NODE_PATH, r"^(/|/(var/)?run/(docker|containerd|crio)(/[\w.-]+)?\.sock|/(var/)?run/(containerd|crio)/?)$");
// Files that give the node's own credentials. Not /proc or /var/log: each monitoring agent mounts those.
lazy_re!(KEY_PATH, r"^/(etc|root|home|boot|var|var/lib|var/lib/(kubelet|docker|containerd)|etc/kubernetes)(/(pki|manifests|admin))?/?$");
lazy_re!(DOWNLOAD, concat!(r"\b(curl|wget)\b.{0,400}?(\|\s*(sudo\s+)?(/(usr/)?bin/)?(ba|da|z|a)?sh\b|chmod\s+(\+x|[0-7]*7[0-7]*)\s)",
    r"|\bbase64\s+(-d|-D|--decode)\b.{0,200}?\|\s*(/(usr/)?bin/)?(ba|da|z|a)?sh\b"), I);
// A key file of a cloud account in a pod: the program's own setting for it, or a secret with such a name.
lazy_re!(KEY_FILE, r#""name": ?"(GOOGLE_APPLICATION_CREDENTIALS|AWS_SHARED_CREDENTIALS_FILE|AZURE_CLIENT_CERTIFICATE_PATH)", ?"value": ?""#);
lazy_re!(KEY_SECRET, r#""secretName": ?"[^"]*((gcp|gcs|google|gsa|service-?account|sa)-?(key|cred|json)|(key|credentials?)-?json)"#, I);
lazy_re!(LOOSE_IMAGE, r#""image": ?"((docker\.io|quay\.io|ghcr\.io|gcr\.io/google-samples|public\.ecr\.aws)/[^"@:]+|[^"@:/.]+(/[^"@:/]+)?)(:latest)?""#);
// The annotations of the usual ingress controllers, as `norm` writes them. Traefik's and Kong's plug-ins count as a login.
lazy_re!(LOGIN, r"(authtype|authurl|authsecret|authsignin|authtlssecret|authidpoidc|authidpcognito|router\.middlewares|konghq\.complugins)$");
lazy_re!(LIMIT, r"(whitelistsourcerange|allowlistsourcerange|haproxy\.orgallowlist|haproxy\.orgwhitelist|inboundcidrs)$");
lazy_re!(LOGIN_PROXY, r"oauth2?-?proxy|authelia|authentik|pomerium|forward-?auth");
lazy_re!(ADMIN_TOOL, concat!(r"(?<![a-z])(airflow|argo|argocd|jenkins|grafana|prefect|dashboard|admin|kibana|prometheus|alertmanager|flower|jupyter(hub|lab)?|mlflow|",
    r"adminer|pgadmin|phpmyadmin)(?![a-z])"));
// The random end that a controller gives a pod's name (Kubernetes uses no vowels, 0, 1 or 3 in it).
lazy_re!(POD_END, r"(-[0-9b-df-hj-np-tv-z]{8,10})?-[24-9b-df-hj-np-tv-z]{5}$|-\d{1,3}$");
lazy_re!(IMAGE, r#"image:? "?([\w./:@-]+)"#);
lazy_re!(PARAMETER, r"(?:^|\.)parameters\.(\w+)$");

/// "" for a value that is not there, else str(v)
fn text(v: Option<&Val>) -> Cow<'_, str> {
    v.filter(|v| !matches!(v, Val::Null)).map_or(Cow::Borrowed(""), Val::to_text)
}
fn truthy(v: Option<&Val>) -> Option<&Val> {
    v.filter(|v| v.truthy())
}

/// `_objects`: the objects of a list kept as JSON text; of a text cut at 8,000 characters, those before the cut
fn items(v: Option<&Val>) -> Vec<Row> {
    let got = objects(v, true);
    match v {
        Some(Val::Str(s)) if got.is_empty() && s.starts_with('[') => objects(Some(&format!("{}}}]", &s[..s.rfind("}, {").unwrap_or(0)]).into()), true),
        _ => got,
    }
}
/// `_words`: a list of texts, as a list or joined by the reader
fn words(v: Option<&Val>) -> Vec<String> {
    let clean = |t: &str| lower(strip(t));
    match v {
        Some(Val::List(l)) => l.iter().map(|x| clean(&text(Some(x)))).filter(|x| !x.is_empty()).collect(),
        // CSV: the list is a cell with JSON text
        v => text(v).trim_matches(['[', ']']).split(',').map(|t| clean(t.trim_matches([' ', '"']))).filter(|x| !x.is_empty()).collect(),
    }
}
fn after_at(s: &str) -> &str {
    s.rsplit_once('@').map_or(s, |(_, d)| d)
}
fn project_of(mail: &str) -> &str {
    OF_PROJECT.search(mail).and_then(|m| m.get(1).or(m.get(2))).unwrap_or("")
}

/// `_kind`: platform (Kubernetes' and Google's own) | workload | service-account | person | anonymous
fn kind_of(who: &str) -> &'static str {
    let low = lower(who);
    if low.is_empty() {
        ""
    } else if matches!(low.as_str(), "system:anonymous" | "system:unauthenticated") {
        "anonymous"
    } else if KUBE_OWN.is_match(&low) || AGENT.is_match(&low) {
        "platform"
    } else if low.starts_with("system:serviceaccount:") || low.contains(".svc.id.goog[") {
        "workload"
    } else if low.ends_with("gserviceaccount.com") || ["serviceaccount:", "principal:", "principalset:"].iter().any(|p| low.starts_with(p)) {
        "service-account"
    } else {
        "person"
    }
}

/// The fields of one part of a row, by their normal names without the part's own
struct Part<'a>(Vec<(Cow<'a, str>, &'a Val)>);

impl<'a> Part<'a> {
    fn get(&self, n: &str) -> Option<&'a Val> {
        self.0.iter().find(|(k, _)| k == n).map(|(_, v)| *v)
    }
    /// The first of these that is there
    fn text(&self, names: &[&str]) -> String {
        text(names.iter().find_map(|n| self.get(n))).into_owned()
    }
    fn under(&self, p: &str) -> Part<'a> {
        Part(self.0.iter().filter(|(k, _)| k.starts_with(p)).map(|(k, v)| (Cow::Owned(k[p.len()..].to_string()), *v)).collect())
    }
}

fn full(mut out: Row) -> Row {
    out.0.retain(|(_, v)| !matches!(v, Val::Str(s) if s.is_empty()) && !matches!(v, Val::List(l) if l.is_empty()));
    out
}
fn flag(b: bool) -> Val {
    if b { "true" } else { "" }.into()
}
fn truth(b: bool) -> Val {
    if b { "true" } else { "false" }.into()
}
fn list(l: BTreeSet<String>) -> Val {
    Val::List(l.into_iter().map(Val::from).collect())
}
fn add(out: &mut Row, more: Row) {
    more.0.into_iter().for_each(|(k, v)| out.set(k, v));
}

/// `facts`: {} for a row of another kind. `keys`: (normal name, value) of the cells that are not empty.
pub fn facts<'a>(keys: &[(Str, &'a Val)], cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let has = |p: &str, x: &str| keys.iter().any(|(k, _)| k.len() == p.len() + x.len() && k.starts_with(p) && k.ends_with(x));
    for (n, v) in keys {
        if let Some(p) = n.strip_suffix("methodname").filter(|p| p.is_empty() || p.ends_with('.')) {
            if has(p, "servicename") || has(p, "authenticationinfo.principalemail") || has(p, "resourcename") {
                return google(keys, p, cells);
            }
        } else if let Some(p) = n.strip_suffix("objectref.resource") {
            if has(p, "verb") {
                return kubernetes_row(keys, p, cells);
            }
        } else if let Some(p) = n.strip_suffix("requesturi") {
            if has(p, "verb") && has(p, "user.username") {
                return kubernetes_row(keys, p, cells);     // /metrics, /healthz: no object
            }
        } else if n.ends_with("involvedobject.kind") || n.ends_with("regarding.kind") {
            let got = kube_event(keys, &n[..n.rfind(if n.contains("involvedobject") { "involvedobject" } else { "regarding" }).unwrap_or(0)]);
            if !got.is_empty() {
                return got;
            }
        } else if &**n == "event" && (has("", "actor") || has("", "user")) && has("", "date") {
            let got = console(&Part(keys.iter().map(|(k, v)| (Cow::Borrowed(&**k), *v)).collect()));
            if !got.is_empty() {
                return got;
            }
        } else if &**n == "id.applicationname" {
            return workspace(&Part(keys.iter().map(|(k, v)| (Cow::Borrowed(&**k), *v)).collect()), &lower(&text(Some(v))), "");
        }
    }
    Row::new()
}

fn google<'a>(keys: &[(Str, &'a Val)], p: &str, cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    // BigQuery's names for the parts of protoPayload
    const BIGQUERY: [(&str, &str); 4] = [("requestjson.", "request."), ("servicedatav1iam.", "servicedata."), ("metadatajson.", "metadata."), ("responsejson.", "response.")];
    let mut k = Part(Vec::with_capacity(keys.len()));
    let mut renamed = false;
    for (n, v) in keys {
        let Some(n) = n.strip_prefix(p) else { continue };
        let other = BIGQUERY.iter().find_map(|(a, b)| n.strip_prefix(a).map(|r| format!("{b}{r}")));
        renamed |= other.is_some();
        let n = other.map_or(Cow::Borrowed(n), Cow::Owned);
        if !renamed || k.get(&n).is_none() {
            k.0.push((n, *v));
        }
    }
    let top = if p.ends_with("protopayload.") { &p[..p.len() - 13] } else { "" };   // "data." of a Pub/Sub message
    let find = |n: &str| keys.iter().find(|(x, _)| x.len() == top.len() + n.len() && x.starts_with(top) && x.ends_with(n)).or_else(|| keys.iter().find(|(x, _)| &**x == n)).map(|(_, v)| *v);
    let t = |n: &str| text(find(n)).into_owned();
    let (method, service, res) = (k.text(&["methodname"]), lower(&k.text(&["servicename"])), k.text(&["resourcename", "gcpresourcename"]));
    let who = k.text(&["authenticationinfo.principalemail", "principalemail", "authenticationinfo.principalsubject", "authenticationinfo.authorityselector"]);
    let log = t("logname");
    let mut project = lower(&t("resource.labels.projectid"));
    if project.is_empty() {
        project = LOG_PROJECT.search(&log).and_then(|m| m.get(1)).map(lower).unwrap_or_default();
    }
    let code = k.text(&["status.code"]);
    // A long operation is logged when it starts (with the request) and again when it ends. Some are logged
    // once, at the end: then the request is there.
    let asked = k.0.iter().any(|(n, _)| n.starts_with("request.") && n != "request.type");
    let ok = if !matches!(code.as_str(), "" | "0") || t("severity").eq_ignore_ascii_case("ERROR") || t("labels.authorization.k8s.iodecision") == "forbid" {
        "false"
    } else if lower(&t("operation.last")) == "true" && lower(&t("operation.first")) != "true" && !asked {
        "ended"
    } else {
        "true"
    };
    let kind = if !who.is_empty() {
        kind_of(&who)
    } else if lower(&log).chars().filter(char::is_ascii_lowercase).collect::<String>().contains("systemevent") {
        "platform"
    } else {
        ""
    };
    let mut out = Row(vec![("intact.cloud".into(), "gcp".into()), ("intact.op".into(), method.as_str().into()), ("intact.actor".into(), who.as_str().into()),
        ("intact.actor_kind".into(), kind.into()), ("intact.object".into(), res.as_str().into()), ("intact.ok".into(), ok.into()),
        ("intact.routine".into(), flag(kind == "platform")),
        // Not a workload in Google's cloud: a person, or an account's exported key.
        ("intact.by_hand".into(), flag(matches!(kind, "person" | "anonymous") || !k.text(&["authenticationinfo.serviceaccountkeyname"]).is_empty()))]);
    if p != "protopayload." {
        out.set("protoPayload.methodName", method.as_str().into());
        out.set("protoPayload.serviceName", service.as_str().into());
        out.set("protoPayload.resourceName", res.as_str().into());
        out.set("protoPayload.authenticationInfo.principalEmail", who.as_str().into());
    }
    let low = lower(&method);
    if service == "k8s.io" || low.starts_with("io.k8s.") {
        let own = |n: &str| keys.iter().find(|(x, _)| x.strip_prefix(top) == Some(n)).map(|(_, v)| *v);
        let op = text(truthy(own("operation.id")).or(truthy(own("insertid")))).into_owned();
        gke(&mut out, &k, &method, &res, &who, ok, &code, cells, if op.is_empty() { "-" } else { &op }, &t("timestamp"));
    } else if matches!(service.as_str(), "admin.googleapis.com" | "login.googleapis.com") {
        add(&mut out, workspace(&k, &service, &method));
    } else {
        access(&mut out, &k, &low, &service, &who, kind, &project);
        compute(&mut out, &k, &low, &service, &res);
        if service == "logging.googleapis.com" {
            // Where a copy of the log goes, or whose key closes it. A project's number does not say which project it is.
            let there = lower(&k.text(&["request.sink.destination", "request.bucket.cmeksettings.kmskeyname", "request.cmeksettings.kmskeyname"]));
            let other = there.split_once("projects/").map_or("", |(_, r)| r.split('/').next().unwrap_or(""));
            if !other.is_empty() && !project.is_empty() && other != project && !other.bytes().all(|b| b.is_ascii_digit()) {
                out.set("intact.other_project", other.into());
            }
        }
        if service == "iamcredentials.googleapis.com" {
            let target = TARGET.search(&res).and_then(|m| m.get(1).map(lower)).unwrap_or_else(|| lower(&t("resource.labels.emailid")));
            if !target.is_empty() && !who.is_empty() {
                out.set("intact.self", truth(target == lower(&who)));
            }
        }
    }
    full(out)
}

/// `_access`: every role that the act gave, as <what it can do>/<to whom>
fn access(out: &mut Row, k: &Part, low: &str, service: &str, who: &str, kind: &str, project: &str) {
    let mut given: Vec<(String, String)> = Vec::new();
    let deltas: Vec<Row> = ["servicedata.policydelta.bindingdeltas", "metadata.datasetchange.bindingdeltas", "metadata.tablechange.bindingdeltas"]
        .iter().flat_map(|n| items(k.get(n))).collect();
    let is = |d: &Row, what: &str| text(d.get("action")).eq_ignore_ascii_case(what);
    if !deltas.is_empty() {
        given.extend(deltas.iter().filter(|d| is(d, "ADD")).map(|d| (text(d.get("role")).into_owned(), text(d.get("member")).into_owned())));
    } else if (low.ends_with("setiampolicy") || low.ends_with("setiampermissions")) && service != "cloudresourcemanager.googleapis.com" {
        // Compute and others log the new policy, not the change. (A project's policy always has the change:
        // read whole, its old owners would be new ones at each edit.)
        for b in items(k.get("request.policy.bindings")) {
            let role = text(b.get("role")).into_owned();
            match b.get("members") {
                Some(Val::List(l)) => given.extend(l.iter().filter_map(Val::as_str).map(|m| (role.clone(), m.to_string()))),
                m => given.push((role, text(m).into_owned())),
            }
        }
    } else if low.ends_with("insertprojectownershipinvite") {
        given.push(("roles/owner".into(), k.text(&["request.member"])));
    }
    let who = lower(who);
    let grants = given.iter().map(|(role, member)| {
        let role = lower(role);
        let role = role.rsplit_once("roles/").map_or(role.as_str(), |(_, r)| r);
        let what = if top_role(role) { "top" } else if role == "editor" { "editor" } else if act_as(role)
            || role == "iam.serviceaccountuser" && service == "cloudresourcemanager.googleapis.com" { "act-as" } else { "other" };
        format!("{what}/{}", whom(&lower(member), &who, kind, project))
    }).collect();
    out.set("intact.grants", list(grants));
    let changes = items(k.get("servicedata.policydelta.auditconfigdeltas"));
    let exempts = |c: &Row| truthy(c.get("exemptedmember")).is_some();
    if changes.iter().any(|c| is(c, "REMOVE") && !exempts(c)) {
        out.set("intact.audit_logs", "removed".into());
    } else if changes.iter().any(|c| is(c, "ADD") && exempts(c)) {
        out.set("intact.audit_logs", "exempted".into());
    }
}

fn whom(member: &str, who: &str, kind: &str, project: &str) -> &'static str {
    if matches!(member, "allusers" | "allauthenticatedusers") {
        return "public";
    }
    let typed = ["user:", "group:", "serviceaccount:", "domain:", "deleted:"].iter().any(|p| member.starts_with(p));
    let (typ, name) = if typed { member.rsplit_once(':').unwrap_or(("", member)) } else { ("", member) };
    if typ.starts_with("serviceaccount") || name.ends_with("gserviceaccount.com") || name.contains(".svc.id.goog[") {
        let theirs = project_of(name);
        return match kind_of(name) {
            "platform" => "google",
            "workload" => "workload",
            _ if !project.is_empty() && !theirs.is_empty() && theirs != project => "other-project",
            _ => "service-account",
        };
    }
    if typ == "domain" {
        return "domain";
    }
    if name.starts_with("principal:") || name.starts_with("principalset:") {
        return "federated";
    }
    let at = after_at(name);
    if free_mail(at) {
        return "personal-mail";
    }
    if kind == "person" && who.contains('@') && name.contains('@') && at != after_at(who) { "other-domain" } else { "person" }
}

/// `_open_ports`: admin | port | "": what these protocols and ports open
fn open_ports(allowed: &[Row]) -> &'static str {
    let mut got = "";
    for a in allowed {
        let proto = lower(&text(a.get("ipprotocol")));
        if !matches!(proto.as_str(), "all" | "tcp" | "udp" | "sctp" | "6" | "17") {
            continue;                                      // ping
        }
        got = "port";
        let ports: Vec<&Val> = match a.get("ports") {
            Some(Val::List(l)) => l.iter().collect(),
            v => truthy(v).into_iter().collect(),
        };
        if proto == "all" || ports.is_empty() {
            return "admin";
        }
        for x in ports {
            let x = text(Some(x));
            let Some(m) = PORTS.begin(&x) else { continue };
            let n = |i| m.get(i).and_then(crate::value::parse_int).unwrap_or(0) as u32;
            let (a, b) = (n(1), if m.get(2).is_some() { n(2) } else { n(1) });
            if b >= a + 1000 || matches!(proto.as_str(), "tcp" | "6") && ADMIN_PORTS.iter().any(|y| a <= *y && *y <= b) {
                return "admin";
            }
        }
    }
    got
}

fn compute(out: &mut Row, k: &Part, low: &str, service: &str, res: &str) {
    let ends = |l: &[&str]| l.iter().any(|x| low.ends_with(x));
    let either = |a: &str, b: &str| truthy(k.get(a)).or(k.get(b));
    if (low.contains("firewalls.") || low.contains("firewallpolicies.")) && ends(&["insert", "patch", "update", "addrule", "patchrule"]) {
        let sources = words(either("request.sourceranges", "request.match.srcipranges"));
        // A new rule without a source is a rule for everybody.
        let bare = low.ends_with("firewalls.insert") && sources.is_empty() && k.text(&["request.sourcetags", "request.sourceserviceaccounts"]).is_empty();
        let allowed = items(either("request.alloweds", "request.match.layer4configs"));
        if (bare && !allowed.is_empty() || sources.iter().any(|s| s == "0.0.0.0/0" || s == "::/0")) && !k.text(&["request.direction"]).eq_ignore_ascii_case("EGRESS")
            && lower(&k.text(&["request.disabled"])) != "true" && truthy(k.get("request.denieds")).is_none()
            && matches!(lower(&k.text(&["request.action"])).as_str(), "" | "allow") {
            out.set("intact.open", if allowed.is_empty() { "port" } else { open_ports(&allowed) }.into());
        }
    } else if service.starts_with("cloudsql") || service.starts_with("sqladmin") {
        if k.0.iter().any(|(n, v)| n.starts_with("request.") && text(Some(v)).contains("0.0.0.0/0")) {
            out.set("intact.open", "admin".into());
        }
    } else if ends(&[".setmetadata", ".setcommoninstancemetadata"]) {
        let changed: Vec<String> = ["instancemetadatadelta.added", "instancemetadatadelta.modified", "projectmetadatadelta.added", "projectmetadatadelta.modified"]
            .iter().flat_map(|a| words(k.get(&format!("metadata.{a}metadatakeys")))).collect();
        out.set("intact.metadata", changed.join(", ").into());
    } else if service == "notebooks.googleapis.com" && k.0.iter().any(|(n, _)| n.contains(".metadata.") && n.ends_with("startupscript")) {
        out.set("intact.metadata", "startup-script".into());
    } else if ends(&["compute.instances.insert", "compute.instances.bulkinsert"]) {
        if let Some(z) = ZONE.search(res).and_then(|m| m.get(1)) {
            out.set("intact.zone", z.into());
        }
        if !matches!(k.text(&["request.guestaccelerators"]).as_str(), "" | "[]") || GPU_MACHINE.is_match(&k.text(&["request.machinetype"])) {
            out.set("intact.gpu", "true".into());
        }
    }
}

/// `_gke`: one Kubernetes request of a cluster in Google's cloud, under the API server's own names
/// `_kube_event`: what the cluster itself reports, not a request to its API
fn kube_event(keys: &[(Str, &Val)], p: &str) -> Row {
    let g = |l: &[&str]| l.iter().find_map(|n| keys.iter().find(|(k, _)| k.strip_prefix(p) == Some(*n))).map_or(String::new(), |(_, v)| text(Some(v)).into_owned());
    let reason = g(&["reason"]);
    if reason.is_empty() {
        return Row::new();
    }
    let o = if keys.iter().any(|(k, _)| k.strip_prefix(p) == Some("involvedobject.kind")) { "involvedobject." } else { "regarding." };
    let of = |n: &str| g(&[&format!("{o}{n}")]);
    let (said, kind, ns, name) = (g(&["message", "note"]), of("kind"), of("namespace"), of("name"));
    let object = [&ns, &kind, &name].into_iter().map(String::as_str).filter(|x| !x.is_empty()).collect::<Vec<_>>().join("/");
    let image = IMAGE.search(&said).and_then(|m| m.get(1)).unwrap_or("").to_string();
    let mut out = Row::new();
    for (n, v) in [("intact.cloud", "kubernetes".to_string()), ("intact.kube_event", reason), ("intact.kube_says", head(&super::db_log::small(&said), 2000).into()), ("intact.kube_kind", kind),
                   ("intact.kube_namespace", ns), ("intact.kube_name", name), ("intact.kube_image", image), ("intact.object", object)] {
        out.set(n, v.into());
    }
    full(out)
}

/// `session`: a shell, an attach or a port-forward: who in which workload, and which session
pub fn session(n: &mut Row, ev: &Row) {
    let t = |k: &str| text(ev.get(k)).into_owned();
    let who = t("intact.actor");
    if !matches!(t("objectRef.subresource").as_str(), "exec" | "attach" | "portforward") || who.is_empty() || t("objectRef.resource") != "pods" || t("intact.ok") == "false" {
        return;
    }
    let name = POD_END.sub(&t("objectRef.name"), |_| String::new());
    let place = [t("objectRef.namespace"), name].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("/");
    n.set("opened", format!("{who} in {place}").into());
    let id = t("auditID");
    if !matches!(id.as_str(), "" | "-") {
        n.set("session", id.into());
    }
    n.set_default("user", who.into());
    let ips = t("sourceIPs");
    let ip = strip(ips.split(',').next().unwrap_or(""));
    if !ip.is_empty() {
        n.set_default("src_ip", ip.into());
    }
}

/// `_emptied`: the annotations that a patch sets to null: it removes them
fn emptied<'a>(cells: impl Iterator<Item = (&'a Str, &'a Val)>, part: &str) -> Vec<String> {
    cells.filter(|(_, v)| v.blank()).map(|(n, _)| norm(n)).filter(|n| (n.contains(part) || n.starts_with(part)) && n.contains(".annotations.")).collect()
}

/// `_ingress`: the doors of a web site of the cluster: a login and a list of addresses, set or taken away
fn ingress(req: &Part, mut gone: Vec<String>, patch: Option<&Val>, verb: &str, name: &str, when: &str, created: &str) -> Val {
    let notes: Vec<(&str, String)> = req.0.iter().filter(|(n, _)| n.contains(".annotations.")).map(|(n, v)| (&**n, lower(&text(Some(v))))).collect();
    // A JSON patch is a list.
    let steps: Vec<(String, String)> = match patch {
        Some(Val::Str(_)) => items(patch).iter().map(|o| (norm(&text(o.get("path")).replace("~1", "/")), text(o.get("op")).into_owned())).collect(),
        _ => Vec::new(),
    };
    gone.extend(steps.iter().filter(|(_, op)| op == "remove").map(|(n, _)| n.clone()));
    let off = |n: &str, v: &str| LOGIN.is_match(n) && matches!(v, "none" | "false") || LIMIT.is_match(n) && v.contains("0.0.0.0/0");
    let on = |re: &crate::pyre::Re| notes.iter().any(|(n, v)| !off(n, v) && re.is_match(n));
    let login = on(&LOGIN) || steps.iter().any(|(n, op)| matches!(op.as_str(), "add" | "replace") && LOGIN.is_match(n));
    let limit = on(&LIMIT);
    let mut got: BTreeSet<String> = BTreeSet::new();
    if matches!(verb, "patch" | "update" | "replace") {
        gone.extend(notes.iter().filter(|(n, v)| off(n, v)).map(|(n, _)| n.to_string()));
        if !login && gone.iter().any(|n| LOGIN.is_match(n)) {
            got.insert("login-removed".into());
        }
        if !limit && gone.iter().any(|n| LIMIT.is_match(n)) {
            got.insert("limit-removed".into());
        }
        // An update sends the whole object, a patch only what is new.
        if verb == "patch" && login && (created.is_empty() || head(created, 10) != head(when, 10)) {
            got.insert("login-added".into());
        }
    } else if verb == "create" && !login && !limit {
        let mut words = lower(name);
        for (_, v) in req.0.iter().filter(|(n, _)| n.starts_with("spec.") || n.starts_with("metadata.name")) {
            words.push(' ');
            words.push_str(&lower(&text(Some(v))));
        }
        let inside = notes.iter().any(|(n, v)| (n.ends_with("class") || n.ends_with("scheme")) && v.contains("internal"))
            || lower(&text(req.get("spec.ingressclassname"))).contains("internal");
        if !inside && ADMIN_TOOL.is_match(&words) && !LOGIN_PROXY.is_match(&words) {
            got.insert("open-admin-tool".into());
        }
    }
    list(got)
}

#[allow(clippy::too_many_arguments)]
fn gke<'a>(out: &mut Row, k: &Part, method: &str, res: &str, who: &str, ok: &str, code: &str, cells: impl Iterator<Item = (&'a Str, &'a Val)>, op: &str, when: &str) {
    let cells: Vec<_> = cells.collect();
    let parts: Vec<&str> = res.split('/').collect();
    let (what, name, sub, ns, group, version): (&str, &str, String, &str, &str, &str);
    if parts.len() > 2 && VERSION.is_match(parts[1]) {
        (group, version) = (if parts[0] == "core" { "" } else { parts[0] }, parts[1]);
        let mut rest = &parts[2..];
        if rest[0] == "namespaces" && rest.len() > 2 && !matches!(rest[2], "status" | "finalize") {
            (ns, rest) = (rest[1], &rest[2..]);
        } else {
            ns = "";
        }
        (what, name, sub) = (rest[0], rest.get(1).copied().unwrap_or(""), rest.get(2..).unwrap_or(&[]).join("/"));
    } else {
        // no resourceName: io.k8s.<group>.<version>.<resource>.<verb>
        let seg: Vec<&str> = method.split('.').collect();
        let i = seg.iter().position(|x| VERSION.is_match(x)).unwrap_or(seg.len());
        (what, name, ns, group, version) = (if i + 2 < seg.len() { seg[i + 1] } else { "" }, "", "", "", "");
        sub = seg.get(i + 2..seg.len() - 1).unwrap_or(&[]).join(".");
    }
    let verb = method.rsplit('.').next().unwrap_or("");
    let refused = matches!(code, "" | "0" | "7");
    for (n, v) in [("verb", verb), ("objectRef.resource", what), ("objectRef.subresource", &sub), ("objectRef.namespace", ns), ("objectRef.name", name),
        ("objectRef.apiGroup", group), ("objectRef.apiVersion", version), ("auditID", op), ("user.username", who),
        ("sourceIPs", &k.text(&["requestmetadata.callerip"])), ("userAgent", &k.text(&["requestmetadata.callersupplieduseragent"])),
        ("responseStatus.code", if ok == "ended" { "" } else if code == "16" { "401" } else if ok == "true" { "200" } else if refused { "403" } else { "" }),
        ("annotations.authorization.k8s.io/decision", if ok == "true" { "allow" } else if refused { "forbid" } else { "" })] {
        out.set(n, v.into());
    }
    out.set("intact.from_internet", flag(from_internet(&k.text(&["requestmetadata.callerip"]))));
    let own = out.len();
    for (n, v) in cells.iter().copied().filter(|(n, _)| n.contains(".request")) {
        if let Some(m) = REQUEST.search(n) {
            let n: Str = format!("requestObject.{}", m.get(1).unwrap_or("")).into();
            if !out.0[own..].iter().any(|(x, _)| *x == n) {
                out.0.push((n, v.clone()));
            }
        }
    }
    let req = k.under("request.");
    if what == "ingresses" {
        out.set("intact.ingress", ingress(&req, emptied(cells.iter().copied(), ".request."), k.get("request"), verb, &format!("{ns}/{name}"), when,
                                          &k.text(&["response.metadata.creationtimestamp"])));
    }
    request(out, &req, verb, what, &sub, ns, name, who);
}

/// `_kubernetes_row`: an event of the API server's own audit log (audit.k8s.io)
fn kubernetes_row<'a>(keys: &[(Str, &'a Val)], p: &str, cells: impl Iterator<Item = (&'a Str, &'a Val)>) -> Row {
    let k = Part(keys.iter().filter_map(|(n, v)| n.strip_prefix(p).map(|n| (Cow::Borrowed(n), *v))).collect());
    let g = |n: &str| k.text(&[n]);
    let (who, verb, what, sub, ns, name) = (g("user.username"), g("verb"), g("objectref.resource"), g("objectref.subresource"), g("objectref.namespace"), g("objectref.name"));
    let kind = kind_of(&who);
    let cells: Vec<_> = cells.collect();
    let mut out = Row::new();
    if !p.is_empty() {                                     // inside a cloud's own envelope (AKS: properties.log)
        let dots = p.matches('.').count();
        for (n, v) in cells.iter().copied().filter(|(n, _)| norm(n).starts_with(p)) {
            out.set(n.splitn(dots + 1, '.').last().unwrap_or(""), v.clone());
        }
    }
    let object: Vec<&str> = [&ns, &what, &name].into_iter().map(String::as_str).filter(|x| !x.is_empty()).collect();
    for (n, v) in [("intact.cloud", "kubernetes".into()), ("intact.op", verb.as_str().into()), ("intact.actor", who.as_str().into()), ("intact.actor_kind", kind.into()),
        ("intact.object", object.join("/").into()), ("intact.ok", truth(!HTTP_ERROR.is_begin(&g("responsestatus.code")))),
        ("intact.routine", flag(kind == "platform")), ("intact.by_hand", flag(matches!(kind, "person" | "anonymous")))] {
        out.set(n, v);
    }
    out.set("intact.from_internet", flag(from_internet(&k.0.iter().filter(|(n, _)| n.starts_with("sourceips")).map(|(_, v)| v.to_text()).collect::<Vec<_>>().join(" "))));
    let req = k.under("requestobject.");
    if what == "ingresses" {
        out.set("intact.ingress", ingress(&req, emptied(cells.iter().copied(), "requestobject."), k.get("requestobject"), &verb, &format!("{ns}/{name}"),
                                          &g("requestreceivedtimestamp"), &g("responseobject.metadata.creationtimestamp")));
    }
    request(&mut out, &req, &verb, &what, &sub, &ns, &name, &who);
    full(out)
}

/// Each address of the caller is one of the internet (a proxy inside the cluster adds its own)
fn from_internet(ips: &str) -> bool {
    let mut seen = ips.split(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':').filter_map(crate::keys::public_ip).peekable();
    seen.peek().is_some() && seen.all(|p| p)
}

#[allow(clippy::too_many_arguments)]
fn request(out: &mut Row, req: &Part, verb: &str, what: &str, sub: &str, ns: &str, name: &str, who: &str) {
    out.set("intact.what", if what.is_empty() { String::new() } else { format!("{verb} {what}/{sub}") }.into());
    let change = matches!(verb, "create" | "update" | "patch" | "replace");
    if verb == "get" && matches!(sub, "exec" | "attach" | "portforward") {
        out.set("verb", "create".into());                  // over WebSocket (the client's default since 1.31) it is a GET; the rules know the POST
    }
    if matches!(verb, "list" | "watch") && ns.is_empty() {
        out.set("intact.all_namespaces", "true".into());
    }
    if what == "serviceaccounts" && sub == "token" {
        out.set("intact.self", truth(who == format!("system:serviceaccount:{ns}:{name}")));
    }
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut add = |x: &str| {
        found.insert(x.into());
    };
    if !change {
        return;
    }
    match what {
        "pods" | "deployments" | "daemonsets" | "statefulsets" | "replicasets" | "replicationcontrollers" | "jobs" | "cronjobs" if matches!(sub, "" | "ephemeralcontainers") => {
            let (mut paths, mut caps): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
            let (mut privileged, mut host_pid) = (false, false);
            for (n, v) in &req.0 {
                match n.rsplit('.').next().unwrap_or("") {
                    last @ ("hostpid" | "hostipc" | "hostnetwork") => if lower(&text(Some(v))) == "true" {
                        host_pid |= last == "hostpid";
                        add(last);
                    },
                    "containers" | "initcontainers" | "ephemeralcontainers" => if let Val::Str(v) = v {
                        if PRIVILEGED.is_match(v) {
                            privileged = true;
                            add("privileged");
                        }
                        if DOWNLOAD.is_match(v) {
                            add("download");
                        }
                        if KEY_FILE.is_match(v) {
                            add("key-file");
                        }
                        if LOOSE_IMAGE.is_match(v) {
                            add("loose-image");
                        }
                        caps.extend(CAPS.all(v).iter().filter_map(|m| m.get(1)).filter(|c| !strip(c).is_empty()));
                    },
                    "volumes" => if let Val::Str(v) = v {
                        paths.extend(HOST_PATH.all(v).iter().filter_map(|m| m.get(1)));
                        if KEY_SECRET.is_match(v) {
                            add("key-file");
                        }
                    },
                    _ => {}
                }
            }
            if caps.iter().any(|c| STRONG_CAPS.is_match(c)) {
                add("capabilities");
            }
            let node = paths.iter().any(|x| NODE_PATH.is_match(x));
            if node {
                add("node-path");
            } else if paths.iter().any(|x| KEY_PATH.is_match(x)) {
                add("key-path");
            }
            if privileged && (host_pid || node) {
                add("node-takeover");
            }
            out.set("intact.pod", list(found));
            // The names of two SigmaHQ rules
            out.set("hostPath", paths.join(", ").into());
            out.set("capabilities", caps.join(", ").into());
        }
        "roles" | "clusterroles" => {
            for r in items(req.get("rules")) {
                let (verbs, things) = (words(r.get("verbs")), words(r.get("resources")));
                let can = |l: &[&str]| verbs.iter().any(|v| l.contains(&v.as_str()));
                let on = |l: &[&str]| things.iter().any(|v| l.contains(&v.as_str()));
                // All kinds of the core group: the secrets too. (An operator's "*" of its own group is ordinary.)
                let core = !matches!(r.get("apigroups"), Some(Val::List(l)) if !l.iter().any(|x| matches!(x.as_str(), Some("" | "*"))));
                for (yes, x) in [(on(&["*"]) && core, "everything"), (on(&["pods/exec", "pods/attach", "pods/*"]) && can(&["create", "get", "*"]), "exec"),
                    (on(&["nodes/proxy", "nodes/*"]), "node-proxy"), (can(&["escalate", "bind", "impersonate"]), "more-rights"),
                    (on(&["deployments", "statefulsets", "daemonsets"]) && can(&["patch", "update"]) && !can(&["create", "*"]), "change-workloads"),
                    (on(&["serviceaccounts/token"]) && can(&["create", "*"]), "tokens")] {
                    if yes {
                        add(x);
                    }
                }
            }
            out.set("intact.role_gives", list(found));
        }
        "rolebindings" | "clusterrolebindings" => {
            let role = lower(&text(req.get("roleref.name")));
            let mut binding: Vec<Val> = Vec::new();
            if role == "cluster-admin" && what == "clusterrolebindings" {
                binding.push("cluster-admin".into());
            }
            // In GKE system:authenticated is any Google account, not the cluster's users.
            let everybody = items(req.get("subjects")).iter().any(|s| matches!(lower(&text(s.get("name"))).as_str(), "system:anonymous" | "system:unauthenticated" | "system:authenticated"));
            if everybody && !matches!(role.as_str(), "system:public-info-viewer" | "system:discovery" | "system:basic-user") {
                binding.push("everybody".into());
            }
            out.set("intact.binding", Val::List(binding));
        }
        _ => {}
    }
}

/// The table that a person downloads from the admin console of Workspace. It has the names of the page, not
/// those of the API. A name that other products use too counts only with a column that this log alone has.
const CONSOLE: [(&str, &str, &str); 24] = [
    ("user list download", "admin", "DOWNLOAD_USERLIST_CSV"), ("customer takeout created", "admin", "CUSTOMER_TAKEOUT_CREATED"),
    ("customer takeout succeeded", "admin", "CUSTOMER_TAKEOUT_SUCCEEDED"), ("batch delete operation performed", "admin", "ALERT_CENTER_BATCH_DELETE_ALERTS"),
    ("investigation query", "admin", "SECURITY_INVESTIGATION_QUERY"), ("admin privileges grant", "admin", "GRANT_ADMIN_PRIVILEGE"),
    ("admin role assignment", "admin", "ASSIGN_ROLE"), ("role assignment", "admin", "ASSIGN_ROLE"), ("api client access authorized", "admin", "AUTHORIZE_API_CLIENT_ACCESS"),
    ("device registered", "mobile", "DEVICE_REGISTER_UNREGISTER_EVENT"), ("passkey enrolled", "user_accounts", "passkey_enrolled"),
    ("2-step verification disable", "login", "2sv_disable"), ("leaked password", "login", "account_disabled_password_leak"),
    ("suspicious login", "login", "suspicious_login"), ("government-backed attack", "login", "gov_attack_warning"),
    ("successful login", "login", "login_success"), ("failed login", "login", "login_failure"), ("login challenge", "login", "login_challenge"),
    ("login verification", "login", "login_verification"),
    ("user sharing permissions change", "drive", "change_user_access"), ("download", "drive", "download"), ("item search performed", "drive", "item_search_performed"),
    ("authorize", "token", "authorize"), ("revoke", "token", "revoke"),
];

fn console(k: &Part) -> Row {
    let said = lower(strip(&k.text(&["event"])));
    let Some((_, app, name)) = CONSOLE.iter().find(|(n, _, _)| *n == said) else { return Row::new() };
    let own: &[&str] = match (*app, *name) {
        ("drive", "download") => &["documentid", "visibility"],
        ("token", _) => &["scope", "scopes", "apiname"],
        ("login", _) => &["logintype", "challengetype", "loginchallengetype", "issuspicious", "issecondfactor"],
        _ => &["actor"],
    };
    if own.iter().all(|c| !k.0.iter().any(|(n, _)| n == c)) {
        return Row::new();
    }
    let mut out = Row::new();
    out.set("intact.cloud", "workspace".into());
    out.set("intact.actor", k.text(&["actor", "user"]).into());
    out.set("intact.app", (*app).into());
    out.set("intact.event", (*name).into());
    for (n, v) in k.0.iter().filter(|(n, _)| !matches!(&**n, "event" | "actor" | "user" | "date" | "description" | "ipaddress")) {
        let n = match &**n {
            "target" => "targetuser",
            "challengetype" | "loginchallengetype" => "loginchallengemethod",
            "applicationname" => "appname",
            "scopes" => "scope",
            "documentid" => "docid",
            "challengestatus" => "loginchallengestatus",
            n => n,
        };
        // "Shared externally", "Backup code": in the API shared_externally, backup_code
        let v = text(Some(v));
        out.set(format!("intact.ws.{n}"), if matches!(n, "visibility" | "loginchallengemethod" | "logintype") { lower(&v).replace(' ', "_") } else { v.into_owned() }.into());
    }
    full(out)
}

/// `_workspace`: an event of the admin console, a sign-in or Drive: from the Reports API, or in Cloud Logging
fn workspace(k: &Part, app: &str, method: &str) -> Row {
    let events = items(k.get(if method.is_empty() { "events" } else { "metadata.event" }));
    let none = Row::new();
    let e = events.first().unwrap_or(&none);
    let mut par = Row::new();
    for p in items(truthy(e.get("parameter")).or(e.get("parameters"))) {
        let v = ["value", "multistrvalue", "multivalue", "boolvalue", "intvalue"].iter().find_map(|x| p.get(x).filter(|v| !v.blank()));
        par.set_default(text(p.get("name")).into_owned(), match v {
            Some(Val::List(l)) => l.iter().map(|x| text(Some(x))).collect::<Vec<_>>().join(", ").into(),
            v => text(v).into_owned().into(),
        });
    }
    let name = text([e.get("eventname"), e.get("name"), k.get("event.name"), k.get("events.name"), k.get("name")].into_iter().find_map(truthy)).into_owned();
    for (n, v) in k.0.iter().filter(|(n, _)| n.contains("parameters.")) {
        if let Some(m) = PARAMETER.search(n) {
            par.set_default(m.get(1).unwrap_or("").to_string(), text(Some(v)).into_owned().into());
        }
    }
    let mut out = Row::new();
    if method.is_empty() {
        out.set("intact.cloud", "workspace".into());
        out.set("intact.actor", text(k.get("actor.email")).into_owned().into());
    } else {
        // The names of the Reports API, for the rules written for it
        for (n, v) in par.iter().filter(|(n, _)| !n.is_empty() && !n.contains('.')) {
            out.set(n.clone(), v.clone());
        }
        out.set("eventService", app.into());
        out.set("eventName", if name.is_empty() { method } else { &name }.into());
        out.set("event.name", name.as_str().into());
        out.set("event.type", text(e.get("eventtype")).into_owned().into());
    }
    out.set("intact.app", app.split('.').next().unwrap_or("").into());
    out.set("intact.event", if name.is_empty() { method.rsplit('.').next().unwrap_or("") } else { &name }.into());
    let mut of = [String::new(), String::new()];
    for (n, v) in par.iter() {
        let n: String = lower(n).chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).collect();
        if !n.is_empty() {
            out.set(format!("intact.ws.{n}"), v.clone());
        }
        match n.as_str() {
            "useremail" => of[0] = lower(&text(Some(v))),
            "groupemail" => of[1] = lower(&text(Some(v))),
            _ => {}
        }
    }
    if of.iter().all(|x| x.contains('@')) && after_at(&of[0]) != after_at(&of[1]) {
        out.set("intact.outside", "true".into());
    }
    full(out)
}
