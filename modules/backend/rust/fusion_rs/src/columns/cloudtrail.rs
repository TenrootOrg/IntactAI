//! services/aws/cloudtrail_enrich.py: CloudTrail -> plain facts a Sigma rule can match ("intact.*").
//! The risk is usually in the request: WHICH port, open to WHOM, a policy granting "*", a role
//! trusting ANOTHER account. Values are "true" (absent otherwise), so every Sigma engine compares
//! them alike. An odd request costs that fact, never the event.
use super::event::loads;
use super::{or_empty, or_none, Raised};
use crate::pyre::I;
use crate::value::{head, lower, parse_int, strip, Row, Val};
use crate::{json, lazy_re};
use std::collections::BTreeSet;

const ADMIN_PORTS: [i128; 18] = [22, 23, 135, 139, 445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017];
fn is_anyone(c: &str) -> bool {
    matches!(c, "0.0.0.0/0" | "::/0")
}
// Offensive frameworks first (named in the finding), then cloud audit tools.
lazy_re!(TOOLS, concat!(r"(pacu|stratus[- ]red[- ]team|cloudgoat|weirdaal|aws_pwn|nimbostratus|endgame|",
    r"scoutsuite|scout suite|prowler|cloudsploit|pmapper|principalmapper|cloudmapper|cloudfox|",
    r"enumerate-iam|cloudbrute|s3scanner|kali|parrot ?os)"), I);
// Grants that let the holder make itself more powerful (the published IAM escalation paths):
// alone, or together with iam:PassRole (hand a stronger role to something it can create).
const PRIVESC_ALONE: [&str; 13] = ["iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy", "iam:attachrolepolicy",
    "iam:attachgrouppolicy", "iam:putuserpolicy", "iam:putrolepolicy", "iam:putgrouppolicy", "iam:updateassumerolepolicy", "iam:addusertogroup",
    "iam:createloginprofile", "iam:updateloginprofile", "iam:createaccesskey"];
const PRIVESC_WITH_PASSROLE: [&str; 11] = ["ec2:runinstances", "lambda:createfunction", "glue:createdevendpoint", "glue:createjob",
    "cloudformation:createstack", "datapipeline:createpipeline", "sagemaker:createnotebookinstance", "ecs:runtask", "ecs:registertaskdefinition",
    "codebuild:createproject", "ssm:sendcommand"];
lazy_re!(INSTANCE_SESSION, r":assumed-role/[^/]+/i-[0-9a-f]{8,17}$");
lazy_re!(BIG_INSTANCE, r"^(p[2-6]|g[3-6]|inf\d|trn\d|dl\d|x2|u-)|metal|(24|32|48)xlarge", I);
lazy_re!(ACCOUNT, r"(?:arn:aws[\w-]*:iam::)?(\d{12})");
lazy_re!(KMS_KEY, r"arn:aws[\w-]*:kms:[^:]*:(\d{12}):");
lazy_re!(TWELVE_DIGITS, r"\d{12}");

type V<'a> = Option<&'a Val>;

/// urllib.parse.unquote
pub(crate) fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |i: usize| b.get(i).and_then(|c| (*c as char).to_digit(16));
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let (b'%', Some(h), Some(l)) = (b[i], hex(i + 1), hex(i + 2)) {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `_json`: a policy document -- an object, JSON text, or URL-encoded JSON text
fn document(v: V) -> Option<Row> {
    match v? {
        Val::Dict(d) => Some(d.clone()),
        Val::Str(s) if !strip(s).is_empty() => {
            let s = strip(s);
            let read = if s.starts_with("%7B") || s.starts_with("%7b") { loads(&unquote(s)) } else { loads(s) };
            match read {
                Ok(Some(Val::Dict(d))) => Some(d),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `_list`
fn list(v: V<'_>) -> Vec<&Val> {
    match v {
        None | Some(Val::Null) => Vec::new(),
        Some(Val::List(l)) => l.iter().collect(),
        Some(v) => vec![v],
    }
}
fn dicts(v: V<'_>) -> Vec<&Row> {
    list(v).into_iter().filter_map(|x| dict(Some(x))).collect()
}
fn dict(v: V<'_>) -> Option<&Row> {
    match v {
        Some(Val::Dict(d)) => Some(d),
        _ => None,
    }
}
/// The list of a dict's `items`, or of the thing itself
fn items(v: V<'_>) -> Vec<&Val> {
    list(match dict(v) {
        Some(d) => d.get("items"),
        None => v,
    })
}
/// a or b
fn either<'a>(a: V<'a>, b: V<'a>) -> V<'a> {
    a.filter(|v| v.truthy()).or(b)
}
/// str(v).lower() == t
fn is(v: V, t: &str) -> bool {
    lower(&or_none(v)) == t
}
fn text(v: &Val) -> String {
    v.to_text().into_owned()
}

/// `_int`. int() of an infinity is an OverflowError, that nobody catches there.
fn int(v: V, default: Option<i128>) -> Result<Option<i128>, Raised> {
    Ok(match v {
        Some(Val::Int(n)) => Some(i128::from(*n)),
        Some(Val::Bool(b)) => Some(i128::from(*b)),
        Some(Val::Big(s)) => s.parse().ok(),
        Some(Val::Float(f)) if f.is_infinite() => return Err(Raised),
        Some(Val::Float(f)) if !f.is_nan() => Some(f.trunc() as i128),
        Some(Val::Str(s)) => parse_int(s).map(i128::from),
        _ => None,
    }.or(default))
}

/// `_ports`: (from, to, cidrs) from an EC2 security-group change, Lightsail ports, a network ACL entry
fn ports(rp: &Row) -> Vec<(Val, Val, Vec<String>)> {
    let own = |v: V| v.cloned().unwrap_or(Val::Null);
    let all = || (Val::Int(0), Val::Int(65535));
    let mut out = Vec::new();
    for p in dicts(rp.get("portInfos")).into_iter().chain(dicts(rp.get("portInfo"))) {
        out.push((own(p.get("fromPort")), own(p.get("toPort")), list(p.get("cidrs")).into_iter().chain(list(p.get("ipv6Cidrs"))).map(text).collect()));
    }
    for p in items(rp.get("ipPermissions")).into_iter().filter_map(|p| dict(Some(p))) {
        let mut cidrs = Vec::new();
        for (key, sub) in [("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6")] {
            cidrs.extend(items(p.get(key)).into_iter().filter_map(|x| dict(Some(x))?.get(sub)).filter(|v| v.truthy()).map(text));
        }
        let (from, to) = if or_none(p.get("ipProtocol")) == "-1" { all() } else { (own(p.get("fromPort")), own(p.get("toPort"))) };
        out.push((from, to, cidrs));
    }
    // The short form of the same request: one range, without a list
    if let Some(cidr) = either(rp.get("cidrIp"), rp.get("cidrIpv6")).filter(|v| v.truthy()) {
        let (from, to) = if or_none(rp.get("ipProtocol")) == "-1" { all() } else { (own(rp.get("fromPort")), own(rp.get("toPort"))) };
        out.push((from, to, vec![text(cidr)]));
    }
    if let Some(cidr) = either(rp.get("cidrBlock"), rp.get("ipv6CidrBlock")).filter(|v| v.truthy()) {
        let allow = rp.get("ruleAction").is_none_or(|v| is(Some(v), "allow"));
        if allow && !rp.get("egress").is_some_and(Val::truthy) {
            let range = dict(rp.get("portRange"));
            let (from, to) = (own(range.and_then(|r| r.get("from"))), own(range.and_then(|r| r.get("to"))));
            let (from, to) = if or_none(rp.get("protocol")) == "-1" || matches!(from, Val::Null) { all() } else { (from, to) };
            out.push((from, to, vec![text(cidr)]));
        }
    }
    out
}

/// Lists of words: a flattened row has them as one text.
const WORDS: [&str; 7] = ["cidrs", "ipv6Cidrs", "publicAccessCidrs", "policyArns", "principals", "accountIdsToAdd", "valuesToAdd"];

/// `_tree`: rec[root] as AWS wrote it. An uploaded file is flattened first: "root.a.b" columns, lists as text.
fn tree(rec: &Row, root: &str) -> Result<Row, Raised> {
    if let Some(d) = dict(rec.get(root)) {
        return Ok(d.clone());
    }
    let mut out = Row::new();
    for (k, v) in rec.iter() {
        let Some(rest) = k.strip_prefix(root).and_then(|r| r.strip_prefix('.')) else { continue };
        if matches!(v, Val::Null) || v.as_str() == Some("") {
            continue;
        }
        let (path, last) = rest.rsplit_once('.').map_or((None, rest), |(p, l)| (Some(p), l));
        let mut v = v.clone();
        if let Val::Str(t) = &v {
            let t = t.clone();
            match &*lower(&t) {
                "true" => v = Val::Bool(true),
                "false" => v = Val::Bool(false),
                _ if t.starts_with("[{") => v = loads(&t)?.unwrap_or(v),
                _ => {}
            }
        }
        if let (true, Val::Str(t)) = (WORDS.contains(&last), &v) {
            v = Val::List(t.split(", ").map(Val::from).collect());
        }
        let mut at = Some(&mut out);
        for part in path.into_iter().flat_map(|p| p.split('.')) {
            at = at.and_then(|d| {
                d.set_default(part, Val::Dict(Row::new()));
                match d.get_mut(part) {
                    Some(Val::Dict(d)) => Some(d),
                    _ => None,
                }
            });
        }
        if let Some(d) = at {
            d.set(last, v);
        }
    }
    Ok(out)
}

fn statements(doc: &Row) -> Vec<&Row> {
    dicts(doc.get("Statement"))
}
fn allows(s: &Row) -> bool {
    is(s.get("Effect"), "allow")
}
fn actions(s: &Row) -> Vec<String> {
    list(s.get("Action")).into_iter().map(text).collect()
}
fn allowed_actions(doc: &Row) -> Vec<String> {
    statements(doc).into_iter().filter(|s| allows(s)).flat_map(|s| list(s.get("Action"))).filter(|a| a.truthy()).map(text).collect()
}
/// Whom an allowing statement names
fn principals(s: &Row) -> Vec<String> {
    match s.get("Principal") {
        Some(Val::Str(p)) if &**p == "*" => vec!["*".into()],
        Some(Val::Dict(p)) => list(p.get("AWS")).into_iter().map(text).collect(),
        _ => Vec::new(),
    }
}
fn is_admin(a: &str) -> bool {
    matches!(a, "*" | "iam:*" | "*:*")
}

/// `enrich`: adds "intact": {fact: "true" | value} to the row, if anything applies
pub fn enrich(rec: &mut Row) {
    if !rec.get("eventName").is_some_and(Val::truthy) {
        return;
    }
    let mut facts = Row::new();
    let _ = read(rec, &mut facts);                         // a fact, never the event
    if !facts.is_empty() {
        rec.set("intact", Val::Dict(facts));
    }
}

/// `_facts`: what was found before an error stays
fn read(rec: &Row, f: &mut Row) -> Result<(), Raised> {
    let none = Row::new();
    let name = rec.text("eventName");
    let name = name.as_str();
    let (rp, ui) = (tree(rec, "requestParameters")?, tree(rec, "userIdentity")?);
    let (rp, ui) = (&rp, &ui);
    let own = or_empty(either(rec.get("recipientAccountId"), ui.get("accountId")));
    let own = &*own;
    let yes = |f: &mut Row, k: &str| f.set(k, "true".into());
    let is_foreign = |p: &str| !own.is_empty() && ACCOUNT.search(p).and_then(|m| m.get(1)).is_some_and(|a| a != own);

    // -- exposure
    let rules = ports(rp);
    if !rules.is_empty() {
        let (mut names, mut anyone, mut admin) = (BTreeSet::new(), false, false);
        for (from, to, cidrs) in &rules {
            let a = int(Some(from), Some(0))?.unwrap_or(0);
            let b = int(Some(to), Some(a))?.unwrap_or(a).max(a);
            if cidrs.iter().any(|c| is_anyone(c)) {
                anyone = true;
                admin |= b - a >= 1000 || ADMIN_PORTS.iter().any(|p| (a..=b).contains(p));
            }
            names.insert(if a == b { a.to_string() } else { format!("{a}-{b}") });
        }
        f.set("open_ports", head(&names.into_iter().collect::<Vec<_>>().join(","), 120).into());
        if anyone {
            yes(f, "open_to_internet");
        }
        if admin {
            yes(f, "admin_port_open");
        }
    }

    // -- policies
    let doc = document(either(rp.get("policyDocument"), rp.get("inlinePolicy"))).filter(|d| !d.is_empty());
    if let Some(doc) = &doc {
        let acts = allowed_actions(doc);
        if !acts.is_empty() {
            f.set("policy_actions", head(&acts[..acts.len().min(8)].join(","), 200).into());
        }
        if acts.iter().any(|a| is_admin(a)) {
            yes(f, "policy_admin");
        } else if acts.iter().any(|a| a.ends_with(":*")) {
            yes(f, "policy_wildcard");
        }
        let low: Vec<String> = acts.iter().map(|a| lower(a)).collect();
        let has = |l: &[&str]| low.iter().any(|a| l.contains(&a.as_str()));
        if !f.has("policy_admin") && (has(&PRIVESC_ALONE) || has(&["iam:passrole"]) && has(&PRIVESC_WITH_PASSROLE)) {
            yes(f, "policy_privesc");
        }
    }
    if name == "GetFederationToken" && document(rp.get("policy")).is_some_and(|d| allowed_actions(&d).iter().any(|a| is_admin(a))) {
        yes(f, "policy_admin");
    }
    let arns = [or_empty(rp.get("policyArn")), or_empty(rp.get("managedPolicyArn"))].into_iter()
        .chain(list(rp.get("policyArns")).into_iter().map(|a| or_none(dict(Some(a)).map_or(Some(a), |d| d.get("arn")))));
    for arn in arns {
        if ["/AdministratorAccess", "/IAMFullAccess", "/AWSOrganizationsFullAccess"].iter().any(|x| arn.ends_with(x)) {
            yes(f, "policy_admin");
        } else if arn.ends_with("/PowerUserAccess") || arn.contains(":aws:policy/") && arn.ends_with("FullAccess") {
            yes(f, "policy_wildcard");
        }
    }

    // -- trust
    let trust = document(rp.get("assumeRolePolicyDocument")).filter(|d| !d.is_empty()).or_else(|| doc.clone().filter(|_| name == "UpdateAssumeRolePolicy"));
    for p in trust.iter().flat_map(statements).filter(|s| allows(s)).flat_map(principals) {
        if p == "*" {
            yes(f, "trust_anyone");
        } else if is_foreign(&p) {
            yes(f, "trust_external");
        }
    }

    // -- resource policies: each service keeps the document in its own field
    let attrs = dict(rp.get("attributes")).unwrap_or(&none);
    let raw: Vec<V> = match name {
        "PutKeyPolicy" | "CreateKey" | "PutFileSystemPolicy" | "PutBackupVaultAccessPolicy" => vec![rp.get("policy")],
        "PutResourcePolicy" => vec![rp.get("resourcePolicy"), rp.get("policyDocument"), rp.get("policy")],
        "SetQueueAttributes" | "CreateQueue" | "CreateTopic" => vec![attrs.get("Policy")],
        "SetTopicAttributes" if is(rp.get("attributeName"), "policy") => vec![rp.get("attributeValue")],
        "SetRepositoryPolicy" | "PutRegistryPolicy" => vec![rp.get("policyText")],
        "CreateElasticsearchDomain" | "UpdateElasticsearchDomainConfig" | "CreateDomain" | "UpdateDomainConfig" => vec![rp.get("accessPolicies")],
        "SetVaultAccessPolicy" => vec![match dict(rp.get("policy")) {
            Some(d) => d.get("policy"),
            None => rp.get("policy"),
        }],
        "PutBucketPolicy" => vec![rp.get("bucketPolicy")],
        _ => Vec::new(),
    };
    let bucket = name == "PutBucketPolicy";
    for doc in raw.into_iter().filter_map(document) {
        for s in statements(&doc).into_iter().filter(|s| allows(s)) {
            let acts = actions(s);
            if bucket && !acts.is_empty() && acts.iter().all(|a| matches!(lower(a).as_str(), "s3:putobject" | "s3:getbucketacl")) {
                continue;                                  // log delivery into a bucket, not access to it
            }
            for p in principals(s) {
                if p == "*" {
                    if !bucket {                           // S3: bucket_public, below
                        yes(f, "resource_policy_anyone");
                    }
                } else if is_foreign(&p) {
                    yes(f, "resource_policy_external");
                }
            }
        }
    }
    if name.starts_with("AddPermission") || name.starts_with("AddLayerVersionPermission") || name == "PutPermission" {
        let p = or_empty(rp.get("principal"));
        let p = strip(&p);
        if p == "*" && !rp.get("organizationId").is_some_and(Val::truthy) {
            yes(f, "resource_policy_anyone");
        } else if is_foreign(p) {
            yes(f, "resource_policy_external");
        }
    }

    // -- containers / Kubernetes (values inside lists no Sigma path reaches)
    if name == "RegisterTaskDefinition" && dicts(rp.get("containerDefinitions")).iter().any(|c| is(c.get("privileged"), "true")) {
        yes(f, "privileged_container");
    }
    if let Some(vpc) = dict(rp.get("resourcesVpcConfig")).filter(|v| is(v.get("endpointPublicAccess"), "true")) {
        let cidrs = list(vpc.get("publicAccessCidrs"));
        if cidrs.is_empty() || cidrs.iter().any(|c| is_anyone(&c.to_text())) {
            yes(f, "k8s_api_public");
        }
    }

    // -- logging switched off at the source
    if name == "PutEventSelectors" {
        let off = dicts(rp.get("eventSelectors")).iter().any(|s| is(s.get("includeManagementEvents"), "false") || is(s.get("readWriteType"), "readonly"));
        let adv = dicts(rp.get("advancedEventSelectors"));
        let kept = adv.iter().flat_map(|s| dicts(s.get("fieldSelectors"))).any(|s| or_none(s.get("field")) == "eventCategory"
            && list(s.get("equals")).iter().any(|v| v.as_str() == Some("Management")));
        if off || !adv.is_empty() && !kept {
            yes(f, "mgmt_logging_off");
        }
    }
    let logging = dict(rp.get("logging")).unwrap_or(&none);
    if dicts(logging.get("clusterLogging")).iter().any(|c| is(c.get("enabled"), "false")) {
        yes(f, "k8s_logging_off");
    }

    // -- data handed to someone else
    let sse = dict(rp.get("ServerSideEncryptionConfiguration")).unwrap_or(&none);
    let keys = [rp.get("x-amz-server-side-encryption-aws-kms-key-id"), rp.get("kmsKeyId")].into_iter()
        .chain(dicts(sse.get("Rule")).into_iter().filter_map(|r| dict(r.get("ApplyServerSideEncryptionByDefault"))).map(|d| d.get("KMSMasterKeyID")));
    for k in keys {
        if !own.is_empty() && KMS_KEY.begin(&or_empty(k)).and_then(|m| m.get(1).map(|a| a != own)) == Some(true) {
            yes(f, "kms_foreign_key");
        }
    }
    if matches!(name, "CopyDBSnapshot" | "CopyDBClusterSnapshot" | "CopySnapshot" | "CopyImage") {
        let from = or_empty(either(rp.get("sourceRegion"), rp.get("SourceRegion")));
        let here = or_empty(rec.get("awsRegion"));
        if !from.is_empty() && !here.is_empty() && from != here {
            yes(f, "copied_cross_region");
        }
    }
    if or_none(rec.get("eventSource")).starts_with("ram.") && matches!(name, "CreateResourceShare" | "AssociateResourceShare" | "UpdateResourceShare") {
        let made = tree(rec, "responseElements")?;
        if list(rp.get("principals")).iter().map(|p| p.to_text()).any(|p| TWELVE_DIGITS.is_full(&p) && p != own)
            || is(rp.get("allowExternalPrincipals"), "true")
            || dicts(made.get("resourceShareAssociations")).iter().any(|a| is(a.get("external"), "true")) {
            yes(f, "shared_external");
        }
    }
    let share = |f: &mut Row, l: Vec<&Val>| for a in l {
        if is(Some(a), "all") {
            yes(f, "shared_public");
        } else if a.to_text() != own {
            yes(f, "shared_external");
        }
    };
    if name == "ModifyDocumentPermission" && is(rp.get("permissionType"), "share") {
        share(f, list(rp.get("accountIdsToAdd")));
    }

    // -- compute
    let it = rp.get("instanceType");
    if let Some(Val::Str(t)) = dict(it).map_or(it, |d| d.get("value")) {
        if !t.is_empty() {
            f.set("instance_type", Val::Str(t.clone()));
            if BIG_INSTANCE.is_match(t) {
                yes(f, "large_instance");
            }
        }
    }

    // -- whose credentials: a person, or a workload's
    let arn = or_empty(ui.get("arn"));
    let ua = or_empty(rec.get("userAgent"));
    if INSTANCE_SESSION.is_match(&arn) {
        yes(f, "instance_role");                           // an EC2 instance's role credentials
    }
    if ua.contains("exec-env/AWS_Lambda_") || or_empty(ui.get("invokedBy")) == "lambda.amazonaws.com" {
        yes(f, "lambda_role");
    }
    if ua.contains("CloudShell") {
        yes(f, "cloudshell");
    }

    // -- console or script
    if is(rec.get("sessionCredentialFromConsole"), "true") || ua.contains("Mozilla/") || ["console.", "signin.", "[S3Console"].iter().any(|x| ua.starts_with(x)) {
        yes(f, "console");
    }
    // A PERSON: a user, root, a federated user, or someone signed in through SSO (an assumed role
    // whose issuer is AWSReservedSSO_*).
    let kind = or_none(ui.get("type"));
    let issuer = || match dict(ui.get("sessionContext")).and_then(|s| s.get("sessionIssuer")).filter(|v| v.truthy()) {
        None => Ok(false),
        Some(Val::Dict(d)) => Ok(or_empty(d.get("userName")).starts_with("AWSReservedSSO_")),
        Some(_) => Err(Raised),
    };
    if (matches!(&*kind, "IAMUser" | "Root" | "FederatedUser") || f.has("console") || issuer()? || arn.contains(":assumed-role/AWSReservedSSO_"))
        && !f.has("instance_role") && !f.has("lambda_role") {
        yes(f, "person");
    }

    // -- sharing
    for key in ["launchPermission", "createVolumePermission"] {
        let Some(perm) = dict(rp.get(key)) else { continue };
        for it in items(perm.get("add")).into_iter().filter_map(|i| dict(Some(i))) {
            if is(it.get("group"), "all") {
                yes(f, "shared_public");
            } else if it.get("userId").is_some_and(|u| u.truthy() && u.to_text() != own) {
                yes(f, "shared_external");
            }
        }
    }
    if matches!(name, "ModifyDBSnapshotAttribute" | "ModifyDBClusterSnapshotAttribute") && is(rp.get("attributeName"), "restore") {
        share(f, list(rp.get("valuesToAdd")));
    }

    // -- S3
    if matches!(name, "PutBucketAcl" | "PutObjectAcl") {
        let mut blob = String::new();
        json::dumps(&Val::Dict(rp.clone()), &mut blob);
        let blob = lower(&blob);
        if ["allusers", "authenticatedusers", "\"public-read"].iter().any(|x| blob.contains(x)) {
            yes(f, "bucket_public");
        }
    }
    if bucket {
        let open = |s: &&Row| allows(s) && !s.get("Condition").is_some_and(Val::truthy) && principals(s).iter().any(|p| p == "*");
        if document(rp.get("bucketPolicy")).is_some_and(|d| statements(&d).iter().any(open)) {
            yes(f, "bucket_public");
        }
    }
    if matches!(name, "DeleteBucketPublicAccessBlock" | "DeletePublicAccessBlock") {
        yes(f, "bucket_public");
    }
    if matches!(name, "PutBucketPublicAccessBlock" | "PutPublicAccessBlock" | "PutAccountPublicAccessBlock") {
        let cfg = dict(either(rp.get("PublicAccessBlockConfiguration"), rp.get("publicAccessBlock"))).unwrap_or(&none);
        if cfg.iter().any(|(k, v)| &**k != "xmlns" && is(Some(v), "false")) {
            yes(f, "bucket_public");
        }
    }
    if matches!(name, "PutBucketLifecycle" | "PutBucketLifecycleConfiguration") {
        let lc = dict(rp.get("LifecycleConfiguration")).unwrap_or(&none);
        for r in dicts(lc.get("Rule")).into_iter().filter(|r| r.get("Status").is_none_or(|v| is(Some(v), "enabled"))) {
            if int(dict(r.get("Expiration")).and_then(|e| e.get("Days")), None)?.is_some_and(|d| d <= 7) {
                yes(f, "short_expiry");
            }
        }
    }
    // Our own user, the bucket of somebody else
    if matches!(name, "CopyObject" | "PutObject" | "CompleteMultipartUpload") && !own.is_empty() && or_empty(ui.get("accountId")) == own {
        let said = match rec.get("resources") {
            Some(Val::Str(s)) if s.starts_with("[{") => loads(s)?,
            v => v.cloned(),
        };
        if dicts(said.as_ref()).into_iter().any(|x| or_none(x.get("type")) == "AWS::S3::Bucket" && ![own, ""].contains(&&*or_empty(x.get("accountId")))) {
            yes(f, "bucket_foreign");
        }
    }
    if name == "CopyObject" && is(rp.get("x-amz-server-side-encryption"), "aws:kms") {
        let (src, to) = (or_empty(rp.get("x-amz-copy-source")), or_empty(rp.get("bucketName")));
        if !to.is_empty() && src.trim_start_matches('/').strip_prefix(&*to).is_some_and(|r| r.starts_with('/')) {
            yes(f, "reencrypt_in_place");
        }
    }

    // -- who / how
    if let Some(Val::Str(target)) = rp.get("userName") {
        if !target.is_empty() && matches!(&*kind, "IAMUser" | "AssumedRole" | "Root" | "FederatedUser") && lower(target) != lower(&or_empty(ui.get("userName"))) {
            yes(f, "acts_on_other_user");
        }
    }
    if matches!(lower(&or_empty(rec.get("errorCode"))).as_str(), "accessdenied" | "accessdeniedexception" | "unauthorizedoperation"
        | "client.unauthorizedoperation" | "unauthorizedaccess" | "unauthorized") || lower(&or_empty(rec.get("errorMessage"))).contains("not authorized") {
        yes(f, "denied");
    }
    if let Some(m) = TOOLS.search(&ua) {
        f.set("tool", lower(m.get(1).unwrap_or("")).into());
    }
    Ok(())
}
