//! A row as the rules see it: `sigma_event`, `rule_fields`, `_asa_fields`; who did it: `_aws_who`,
//! `_event_who`, `_cloud_who`; and what a log is: `guess_type`, `recognized`.
use super::text::is_mail;
use super::{ai_log, cloud_audit, cloudtrail, db_log, network_audit, or_empty, saas_audit, server_log, Raised};
use crate::pyre::I;
use crate::value::{head, is_space, lower, strip, Item, Row, Str, Val};
use crate::{json, lazy_re, ts};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;

thread_local! {
    /// The names inside JSON values: the same few on every row
    static NAMES: RefCell<json::Names> = RefCell::default();
}

/// json.loads(v): Err(Raised) is the RecursionError that no caller expects, None the ValueError
pub(crate) fn loads(v: &str) -> Result<Option<Val>, Raised> {
    match NAMES.with_borrow_mut(|n| json::loads(v, n)) {
        Ok(v) => Ok(Some(v)),
        Err("too deep") => Err(Raised),
        Err(_) => Ok(None),
    }
}

/// A dict that takes many keys: with an index.
#[derive(Default)]
struct Dict {
    row: Row,
    at: FxHashMap<Str, u32>,
}

impl Dict {
    fn set(&mut self, k: Str, v: Val) {
        match self.at.get(&k) {
            Some(i) => self.row.0[*i as usize].1 = v,
            None => {
                self.at.insert(k.clone(), self.row.len() as u32);
                self.row.0.push((k, v));
            }
        }
    }
    fn set_default(&mut self, k: Str, v: Val) {
        if !self.at.contains_key(&k) {
            self.set(k, v);
        }
    }
}

lazy_re!(ASA_ID, r"%(?:ASA|FTD)-\d-(\d{6}):");
lazy_re!(ASA_CMD, r"executed the '(.*)' command\.?\s*$|, executed '(.*)'\s*$|executed cmd: (.*?)\s*$");
lazy_re!(ASA_USER, r"\bUser '([^']+)'");
// Cisco IOS command accounting: "%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:no logging"
lazy_re!(IOS_CMD, r"%PARSER-\d-CFGLOG_LOGGEDCMD:\s*User:\s*(\S+)\s+logged command:\s*(.*?)\s*$");

/// `_asa_fields`, added to `out`
fn asa_fields(text: &str, out: &mut Row) {
    if !text.contains('%') {
        return;
    }
    let Some(m) = ASA_ID.search(text) else {
        // The fields give the line its own row shape: only a command log may carry the AAA rules' keywords.
        if let Some(c) = IOS_CMD.search(text) {
            out.set("user", c.get(1).unwrap_or("").into());
            out.set("cisco_command", c.get(2).unwrap_or("").into());
        }
        return;
    };
    out.set("message_id", m.get(1).unwrap_or("").into());
    if let Some(c) = ASA_CMD.search(text) {
        out.set("command", (1..4).find_map(|i| c.get(i)).unwrap_or("").into());
    }
    if let Some(u) = ASA_USER.search(text) {
        out.set("user", u.get(1).unwrap_or("").into());
    }
}

/// `c\d+`, the whole
fn is_numbered(k: &str) -> bool {
    k.strip_prefix('c').is_some_and(|d| !d.is_empty() && d.chars().all(|c| crate::value::digit(c).is_some()))
}
/// `_UNNAMED`
fn is_unnamed(k: &str) -> bool {
    k == "_line" || k == "syslog_header" || is_numbered(k)
}
fn is_text_line(raw: &Row) -> bool {
    raw.iter().all(|(k, _)| matches!(&**k, "line" | "text"))
}

lazy_re!(BEFORE_COMMAND, r"^(?:sudo|nohup|time|exec|start|call|@)\s+(?:-\S+\s+)*");
lazy_re!(WINDOWS_COMMAND, r"\.(exe|bat|cmd)\b|\s/[a-z]\b", I);

/// What a Sigma rule is matched against, without a copy of the row
pub enum Event {
    /// This, not the row
    Whole(Row),
    /// The row with these over it
    More(Row),
}

/// `sigma_event`: the row a Sigma rule is matched against
pub fn sigma_event(raw: &Row) -> Result<Row, Raised> {
    let mut ev = match sigma_extra(raw)? {
        Event::Whole(r) => r,
        Event::More(m) => with(raw, m),
    };
    // auditd's arguments hold the program as it was typed ("nc"); the rules ask for the end of a path ("/nc")
    let image = ev.text("Image");
    if !image.is_empty() && !image.contains('/') && ev.text("msg").starts_with("audit(") {
        ev.set("Image", format!("/{image}").into());
    }
    Ok(ev)
}

/// {**raw, **more}
fn with(raw: &Row, more: Row) -> Row {
    let mut out = Row(Vec::with_capacity(raw.len() + more.len()));
    out.0.extend(raw.0.iter().cloned());
    for (k, v) in more.0 {
        match out.0[..raw.len()].iter_mut().find(|(x, _)| *x == k) {
            Some(x) => x.1 = v,
            None => out.0.push((k, v)),
        }
    }
    out
}

/// `sigma_event`, as the difference from the row
pub fn sigma_extra(raw: &Row) -> Result<Event, Raised> {
    let mut text = if is_text_line(raw) { raw.get("text").filter(|v| !matches!(v, Val::Null)).cloned() } else { None };
    if text.is_none() {
        if let Some(line) = raw.get("_line").filter(|v| v.truthy()) {
            // A line split on spaces has no field a rule can name: the line is its only form.
            if !raw.iter().all(|(k, _)| is_unnamed(k)) {
                // Named fields AND a message: rules may read either.
                let row = with(raw, Row(vec![("_text".into(), line.clone()), ("text".into(), line.clone())]));
                let mut facts = server_log::facts_of(|| row.iter());
                network(raw.iter(), &mut facts);
                return Ok(Event::Whole(if facts.is_empty() { row } else { with(&row, facts) }));
            }
            text = Some(line.clone());
        }
    }
    if text.is_none() && !raw.is_empty() && raw.iter().all(|(k, _)| is_numbered(k)) {
        // A "CSV" that is really a text log (Log4j's 10:05:00,123): the line, joined again.
        let parts: Vec<_> = raw.iter().filter(|(_, v)| !matches!(v, Val::Null)).map(|(_, v)| v.to_text()).collect();
        text = Some(parts.join(",").into());
    }
    if let Some(t) = text {
        let Val::Str(s) = &t else { return Err(Raised) };
        let mut row = Row(vec![("_text".into(), t.clone()), ("text".into(), t.clone())]);
        let ping = saas_audit::ping_line(s);
        let got = if ping.is_empty() { ping } else { saas_audit::facts(&ping) };
        if !got.is_empty() {
            got.0.into_iter().for_each(|(k, v)| row.set(k, v));
            return Ok(Event::Whole(row));
        }
        for (k, v) in server_log::of_line(s, &|_| false).unwrap_or_default().0 {
            row.set(k, v);
        }
        asa_fields(s, &mut row);
        network_audit::device_line(s, &mut row);
        for (k, v) in db_log::of_line(s, "").0 {
            row.set(k, v);
        }
        return Ok(Event::Whole(row));
    }
    let mut more = rule_fields(raw)?;
    // A command from a shell history or a script, in the fields the rules read.
    let typed = || {
        const HISTORY: &str = "ConsoleHost_history.txt";                                // what a person typed or pasted
        let is = |s: &str| s.len().checked_sub(HISTORY.len()).and_then(|at| s.get(at..)).is_some_and(|end| end.eq_ignore_ascii_case(HISTORY));
        let said = |k: &str| matches!(&*lower(k), "command" | "line" | "commandline" | "text" | "content");
        // A command that names the file at its end deletes or reads it: the row is that process, not a line of the file.
        let file = raw.iter().any(|(k, v)| !said(k) && v.as_str().is_some_and(is));
        file.then(|| raw.iter().find(|(k, _)| said(k)).map(|(_, v)| v)).flatten()
    };
    if let Some(c) = raw.get("powershell_command").or_else(typed).filter(|v| v.truthy()) {
        more.set("EventID", 4104.into());
        more.set("Channel", "Microsoft-Windows-PowerShell/Operational".into());
        more.set("Provider_Name", "Microsoft-Windows-PowerShell".into());
        more.set("ScriptBlockText", c.clone());
        return Ok(Event::More(more));
    }
    // The old PowerShell log (800) is often the only one that is on: its first value, or its message, starts with the command.
    if raw.text("EventID") == "800" && lower(&raw.text("Channel")) == "windows powershell" && !raw.has("ScriptBlockText") {
        let said = ["Data", "param1", "Message", "message"].iter().map(|k| raw.text(k)).find(|s| !s.is_empty()).unwrap_or_default();
        let said = said.strip_prefix("Pipeline execution details for command line:").unwrap_or(&said);
        let command = strip(["Context Information:", "DetailSequence="].iter().fold(said, |s, end| s.split(end).next().unwrap_or("")));
        if !command.is_empty() {
            more.set("ScriptBlockText", command.into());
        }
    }
    if let Some(c) = raw.get("shell_command").filter(|v| v.truthy()) {
        let Val::Str(cmd) = c else { return Err(Raised) };
        let bare = BEFORE_COMMAND.sub(cmd, |_| String::new());
        let prog = bare.split(is_space).find(|w| !w.is_empty()).unwrap_or("").trim_matches(['"', '\'', '(']);
        let exe = if prog.contains(['\\', '/']) {
            prog.to_string()
        } else if WINDOWS_COMMAND.is_match(cmd) {
            format!("C:\\{prog}{}", if prog.contains('.') { "" } else { ".exe" })
        } else {
            format!("/{prog}")
        };
        more.set("Image", exe.into());
        more.set("CommandLine", c.clone());
        return Ok(Event::More(more));
    }
    if let Some(mut row) = aws_columns(raw, &more)? {
        cloudtrail::enrich(&mut row);                      // CloudTrail: the request's facts
        return Ok(Event::Whole(row));
    }
    if let Some(mut row) = kube_columns(raw, &more)? {
        let facts = row_facts(|| row.iter());
        for (k, v) in facts.0 {
            row.set(k, v);
        }
        return Ok(Event::Whole(row));
    }
    let facts = if more.iter().any(|(k, _)| raw.has(k)) {
        let row = with(raw, more.clone());
        row_facts(|| row.iter())
    } else {
        row_facts(|| raw.iter().chain(more.iter()))
    };
    for (k, v) in facts.0 {
        more.set(k, v);
    }
    // A sign-in from Microsoft Graph: the public rules ask for the names of the log store.
    for (rule, graph) in [("ResultType", "status.errorCode"), ("ResultDescription", "status.failureReason")] {
        if let Some(v) = more.get(graph).or_else(|| raw.get(graph)).filter(|v| !matches!(v, Val::Null)).cloned() {
            if (more.has("userPrincipalName") || raw.has("userPrincipalName")) && !more.has(rule) && !raw.has(rule) {
                more.set(rule, v.to_text().into_owned().into());
            }
        }
    }
    let paths: Vec<(Str, Val)> = raw.iter().filter(|(k, _)| !more.has(k)).chain(more.iter()).filter_map(|(k, v)| {
        let Val::Str(s) = v else { return None };
        // (Windows' firewall and Code Integrity write the device in other columns, and their rules ask for it.)
        let name = k.rsplit('.').next().unwrap_or("");
        if s.starts_with('\\') && !matches!(name, "Image" | "ParentImage" | "SourceImage" | "TargetImage" | "ImageLoaded" | "TargetFilename" | "NewProcessName" | "ParentProcessName") {
            return None;
        }
        plain_path(s, name == "Image").map(|p| (k.clone(), p.into()))
    }).collect();
    paths.into_iter().for_each(|(k, v)| more.set(k, v));
    Ok(Event::More(more))
}

/// A path as the rules write it. They leave out Windows' own programs by "C:\Windows\System32\": a normal svchost.exe
/// was an alert when an export said \Device\HarddiskVolume4\Windows\..., \\?\C:\... or doubled each backslash.
/// None: it is one already. `image`: a program by its name only is the end of a path, "\cmd.exe".
pub fn plain_path(s: &str, image: bool) -> Option<String> {
    let b = s.as_bytes();
    if b.starts_with(b"\\") {
        const VOLUME: &str = "\\Device\\HarddiskVolume";
        if s.get(..VOLUME.len()).is_some_and(|p| p.eq_ignore_ascii_case(VOLUME)) {
            let end = s[VOLUME.len()..].trim_start_matches(|c: char| c.is_ascii_digit());
            return (end.starts_with('\\') && end.len() < s.len() - VOLUME.len()).then(|| format!("C:{end}"));
        }
        return s.strip_prefix("\\\\?\\").filter(|r| r.as_bytes().get(1) == Some(&b':')).map(Into::into);
    }
    let at = usize::from(b.first() == Some(&b'"'));
    if b.get(at + 1..at + 4) == Some(b":\\\\") {
        return Some(s.replace("\\\\", "\\"));
    }
    (image && b.len() > 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".exe") && !s.contains(['\\', '/'])).then(|| format!("\\{s}"))
}

/// CloudTrail under the column names of the tools that keep it: Athena (lower case), Sentinel, Elastic.
fn aws_name(k: &str) -> Option<&'static str> {
    Some(match &*lower(k) {
        "eventname" | "event.action" => "eventName",
        "eventsource" | "event.provider" => "eventSource",
        "eventtime" => "eventTime",
        "awsregion" | "cloud.region" => "awsRegion",
        "sourceipaddress" | "source.address" | "source.ip" => "sourceIPAddress",
        "useragent" | "user_agent.original" => "userAgent",
        "errorcode" | "aws.cloudtrail.error_code" => "errorCode",
        "errormessage" | "aws.cloudtrail.error_message" => "errorMessage",
        "requestparameters" => "requestParameters",
        "responseelements" => "responseElements",
        "useridentity" => "userIdentity",
        "recipientaccountid" | "aws.cloudtrail.recipient_account_id" => "recipientAccountId",
        "eventtype" | "aws.cloudtrail.event_type" => "eventType",
        "additionaleventdata" => "additionalEventData",
        "useridentitytype" | "aws.cloudtrail.user_identity.type" => "userIdentity.type",
        "useridentityarn" | "aws.cloudtrail.user_identity.arn" => "userIdentity.arn",
        "useridentityaccountid" => "userIdentity.accountId",
        "useridentityprincipalid" => "userIdentity.principalId",
        "useridentityusername" => "userIdentity.userName",
        "useridentityaccesskeyid" | "aws.cloudtrail.user_identity.access_key_id" => "userIdentity.accessKeyId",
        "useridentityinvokedby" => "userIdentity.invokedBy",
        "sessionissuertype" => "userIdentity.sessionContext.sessionIssuer.type",
        "sessionissuerarn" | "aws.cloudtrail.user_identity.session_context.session_issuer.arn" => "userIdentity.sessionContext.sessionIssuer.arn",
        "sessionissuerusername" => "userIdentity.sessionContext.sessionIssuer.userName",
        _ => return None,
    })
}

/// Where a log store keeps the event as one JSON text: Elastic, Azure diagnostics (AKS), CloudWatch.
fn event_text<'a>(get: impl Fn(&str) -> Option<&'a Val>, mark: &str) -> Option<&'a str> {
    ["event.original", "properties.log", "log_s", "log", "message", "@message", "Message"].iter()
        .find_map(|k| get(k).and_then(Val::as_str).filter(|t| t.starts_with('{') && t.contains(mark)))
}

/// `_kube_columns`: the audit event of a Kubernetes server that a log store kept as text: the event itself.
fn kube_columns(raw: &Row, more: &Row) -> Result<Option<Row>, Raised> {
    let get = |k: &str| more.get(k).or_else(|| raw.get(k));
    let Some(v) = event_text(get, "\"audit.k8s.io").map_or(Ok(None), loads)? else { return Ok(None) };
    let mut row = flat_under("", v);
    for k in ["resourceId", "_ResourceId"] {
        if let Some(v) = get(k) {
            row.set(k, v.clone());
        }
    }
    Ok(Some(row))
}

fn flat_under(root: &str, v: Val) -> Row {
    let mut out = Row::new();
    flat(v, &mut root.to_string(), 0, &mut |k, v| out.set(k, v));
    out
}

/// The service of a call that attackers use and that only one service has
fn aws_service(call: &str) -> Option<&'static str> {
    Some(match call {
        "ConsoleLogin" | "GetSigninToken" | "SwitchRole" => "signin",
        "AssumeRole" | "AssumeRoleWithSAML" | "AssumeRoleWithWebIdentity" | "GetCallerIdentity" | "GetSessionToken" | "GetFederationToken" => "sts",
        "StopLogging" | "StartLogging" | "DeleteTrail" | "UpdateTrail" | "CreateTrail" | "PutEventSelectors" | "PutInsightSelectors" | "LookupEvents" => "cloudtrail",
        "GetSecretValue" | "BatchGetSecretValue" | "ListSecrets" | "DescribeSecret" => "secretsmanager",
        "PutKeyPolicy" | "ScheduleKeyDeletion" | "DisableKey" | "Decrypt" | "GenerateDataKey" | "CreateGrant" => "kms",
        "SendCommand" | "StartSession" | "GetParameter" | "GetParameters" | "DescribeInstanceInformation" => "ssm",
        "DeleteDetector" | "UpdateDetector" | "CreateFilter" | "DisassociateFromMasterAccount" => "guardduty",
        "InvokeModel" | "InvokeModelWithResponseStream" | "Converse" | "ListFoundationModels" => "bedrock",
        "CreateDBSnapshot" | "ModifyDBSnapshotAttribute" | "DeleteDBInstance" | "DeleteDBCluster" | "ModifyDBInstance" => "rds",
        "StopConfigurationRecorder" | "DeleteConfigurationRecorder" | "DeleteDeliveryChannel" => "config",
        "RunInstances" | "TerminateInstances" | "StopInstances" | "DescribeInstances" | "AuthorizeSecurityGroupIngress" | "AuthorizeSecurityGroupEgress"
        | "RevokeSecurityGroupIngress" | "ModifySnapshotAttribute" | "ModifyImageAttribute" | "CreateSnapshot" | "DeleteFlowLogs" | "GetPasswordData"
        | "ModifyInstanceAttribute" | "CreateKeyPair" | "ImportKeyPair" | "DisableEbsEncryptionByDefault" => "ec2",
        _ if call.starts_with("CreateFunction20") || call.starts_with("UpdateFunction") || call.starts_with("AddPermission20") => "lambda",
        _ if call.contains("Bucket") || matches!(call, "PutPublicAccessBlock" | "DeletePublicAccessBlock" | "GetObject" | "PutObject" | "DeleteObject" | "DeleteObjects") => "s3",
        "CreatePolicy" | "CreatePolicyVersion" | "SetDefaultPolicyVersion" | "AddUserToGroup" | "AddRoleToInstanceProfile" | "ListAttachedUserPolicies" => "iam",
        // (Other services have a "...Policy" of their own.)
        _ if call.ends_with("Policy") && ["User", "Role", "Group", "Password"].iter().any(|w| call.contains(w)) => "iam",
        _ if ["User", "Role", "AccessKey", "LoginProfile", "MFADevice", "InstanceProfile", "AccountAuthorizationDetails", "SAMLProvider", "OpenIDConnectProvider"]
            .iter().any(|w| call.trim_end_matches('s').ends_with(w.trim_end_matches('s'))) => "iam",
        _ => return None,
    })
}

/// `_aws_columns`: a CloudTrail row with the field names of AWS, whichever tool exported it; None for any other row.
fn aws_columns(raw: &Row, more: &Row) -> Result<Option<Row>, Raised> {
    let get = |k: &str| more.get(k).or_else(|| raw.get(k));
    let aws = |v: Option<&Val>| v.is_some_and(|v| v.to_text().ends_with(".amazonaws.com"));
    let mut row;
    if get("eventName").is_some() {
        row = with(raw, more.clone());
        if get("eventSource").is_none() {
            // A cut-down export: the call, who and from where, without the service
            let call = get("eventName").map(|v| v.to_text().into_owned()).unwrap_or_default();
            let whole = ["userIdentity", "requestParameters"].iter().any(|p| row.iter().any(|(k, _)| k.starts_with(p))) && row.has("sourceIPAddress");
            let Some(service) = aws_service(&call).filter(|_| whole) else { return Ok(None) };
            row.set("eventSource", format!("{service}.amazonaws.com").into());
        }
    } else {
        if let Some(t) = event_text(get, "\"eventSource\"") {
            if let Some(v) = loads(t)? {
                row = with(raw, more.clone());
                for (k, v) in flat_under("", v).0 {
                    row.set(k, v);
                }
                return Ok((row.has("eventName") && row.has("eventSource")).then_some(row));
            }
        }
        if !(get("event.provider").is_some_and(|v| matches!(v, Val::Str(_))) && aws(get("event.provider"))) {
            let named = |n: &str| raw.iter().chain(more.iter()).find(|(k, _)| k.len() == n.len() && lower(k) == n).map(|(_, v)| v);
            if named("eventname").is_none() || !aws(named("eventsource")) {
                return Ok(None);
            }
        }
        row = with(raw, more.clone());
        let mut new = Row::new();
        for (k, v) in row.iter().filter(|(_, v)| !matches!(v, Val::Null) && v.as_str() != Some("")) {
            let to = match k.strip_prefix("aws.cloudtrail.flattened.request_parameters.") {
                Some(rest) => Some(format!("requestParameters.{rest}")),
                None => k.strip_prefix("aws.cloudtrail.flattened.additional_eventdata.").map(|rest| format!("additionalEventData.{rest}"))
                    .or_else(|| k.strip_prefix("aws.cloudtrail.flattened.response_elements.").map(|rest| format!("responseElements.{rest}")))
                    .or_else(|| aws_name(k).map(String::from)),
            };
            if let Some(to) = to.filter(|t| !row.has(t)) {
                new.set_default(to, v.clone());
            }
        }
        for (k, v) in new.0 {
            row.set(k, v);
        }
    }
    for root in ["requestParameters", "responseElements", "userIdentity"] {  // the request as text in one column
        if let Some(t) = row.get(root).and_then(Val::as_str).filter(|t| t.starts_with('{')) {
            if let Some(v) = loads(t)? {
                for (k, v) in flat_under(root, v).0 {
                    row.set(k, v);
                }
            }
        }
    }
    Ok((row.has("eventName") && row.has("eventSource")).then_some(row))
}

/// CloudTrail that Elastic keeps: the record under AWS' own names beside Elastic's, so that the whole reader knows it, not
/// only a rule. Its "event.provider" and "event.code" are also names of a Windows event.
pub fn elastic_cloudtrail(r: &mut Row) {
    let aws = r.get("event.provider").and_then(Val::as_str).is_some_and(|p| p.ends_with(".amazonaws.com")) || r.text("event.dataset") == "aws.cloudtrail";
    if !aws || r.has("eventName") {
        return;
    }
    let Ok(Some(own)) = aws_columns(r, &Row::new()) else { return };
    let at = r.get("@timestamp").cloned();
    own.0.into_iter().for_each(|(k, v)| r.set_default(k, v));
    if let Some(at) = at {
        r.set_default("eventTime", at);
    }
}

/// `_network`: the facts of a firewall, VPN or web application firewall row, added to `out`; a line of the
/// device kept in one column of a search result gets the fields of the plain line too.
/// Whose row it is: a cloud's audit log; else a SaaS product's; else a device or a web edge; else what a server or a container wrote.
/// A database's words are read in each of them.
fn row_facts<'a, I: Iterator<Item = (&'a Str, &'a Val)>>(cells: impl Fn() -> I) -> Row {
    let mut got = cloud_audit::facts_of(&cells);
    if got.is_empty() {
        got = saas_audit::facts_of(&cells);
    }
    if got.is_empty() {
        network(cells(), &mut got);
        if !got.iter().any(|(k, _)| k.starts_with("intact.")) {
            let edge = std::mem::replace(&mut got, server_log::facts_of(&cells));
            for (k, v) in edge.0 {
                got.set(k, v);
            }
        }
    }
    for (k, v) in db_log::facts_of(&cells).0 {
        got.set(k, v);
    }
    for (k, v) in ai_log::facts(cells()).0 {
        got.set(k, v);
    }
    got
}

fn network<'a>(cells: impl Iterator<Item = (&'a Str, &'a Val)>, out: &mut Row) {
    let got = network_audit::facts(cells);
    if let Some(Val::Str(t)) = got.get("_text") {
        asa_fields(t, out);
    }
    for (k, v) in got.0 {
        out.set(k, v);
    }
}

fn first<'a>(d: &'a Row, keys: &[&str]) -> Option<&'a Val> {
    keys.iter().find_map(|k| d.get(k))
}

/// `_name_value_pairs`: [{"name": "a", "value": 1}, ...] -> {"a": 1}; a change list -> {"a.NewValue": .., "a.OldValue": ..}
fn name_value_pairs(items: &[Val]) -> Option<Row> {
    const NEW: [&str; 2] = ["NewValue", "newValue"];
    const OLD: [&str; 2] = ["OldValue", "oldValue"];
    let mut out = Row::new();
    for it in items {
        let Val::Dict(it) = it else { return None };
        let Some(Val::Str(n)) = first(it, &["Name", "name", "displayName", "DisplayName", "key", "Key"]) else { return None };
        if n.is_empty() || it.len() > 3 {
            return None;
        }
        let (new, old) = (first(it, &NEW), first(it, &OLD));
        if new.is_some() || old.is_some() {
            for (label, v) in [("NewValue", new), ("OldValue", old)] {
                if let Some(v) = v.filter(|v| !v.blank()) {
                    out.set(format!("{n}.{label}"), v.clone());
                }
            }
            continue;
        }
        let mut vals = ["value", "Value", "multiValue", "boolValue", "intValue", "multiIntValue"].iter().filter_map(|k| it.get(k));
        let (Some(v), None) = (vals.next(), vals.next()) else { return None };
        out.set(n.clone(), match v {
            Val::List(l) => joined(l),
            v => v.clone(),
        });
    }
    Some(out)
}

fn joined(l: &[Val]) -> Val {
    l.iter().map(Val::to_text).collect::<Vec<_>>().join(", ").into()
}

/// `_flat`: nested JSON -> one level of dotted keys. `pre` is the key so far, and is left as it was.
fn flat(o: Val, pre: &mut String, depth: usize, f: &mut impl FnMut(Str, Val)) {
    let v = match o {
        Val::Dict(d) if depth < 8 => {
            let n = pre.len();
            for (k, v) in d.0 {
                if n > 0 {
                    pre.push('.');
                }
                pre.push_str(&k);
                flat(v, pre, depth + 1, f);
                pre.truncate(n);
            }
            return;
        }
        Val::List(l) if l.iter().all(|x| !matches!(x, Val::List(_) | Val::Dict(_))) => joined(&l),
        Val::List(l) => {
            let mut t = String::new();
            json::dumps(&Val::List(l), &mut t);
            head(&t, 8000).into()
        }
        v => v,
    };
    f(NAMES.with_borrow_mut(|n| n.get(pre)), v);
}

lazy_re!(JSON_OBJECT, r#"\{\s*["}]"#);

/// Can this value be JSON kept as text?
fn is_json(v: &Val) -> Option<&str> {
    let s = v.as_str()?;
    let good = matches!(s.as_bytes(), [b'{' | b'[', .., b'}' | b']']) && (s.len() <= 20_000 || super::chars(s) <= 20_000)
        && (s.starts_with('[') || JSON_OBJECT.is_begin(s));   // {4F2A...}: an ID, not JSON
    good.then_some(s)
}

/// `rule_fields`: fields the rules name that live inside a value. For the rules only, never normalize().
pub fn rule_fields(raw: &Row) -> Result<Row, Raised> {
    inner_fields(raw, 0)
}

fn inner_fields(raw: &Row, depth: usize) -> Result<Row, Raised> {
    let mut have: FxHashSet<&str> = FxHashSet::default();
    let mut more = Dict::default();
    for (k, v) in raw.iter() {
        let Some(s) = is_json(v) else { continue };
        let Some(mut o) = loads(s)? else { continue };
        if let Val::List(l) = &mut o {
            // Entra targetResources: a list of one object is that object
            if matches!(l.as_slice(), [Val::Dict(_)]) && name_value_pairs(l).is_none() {
                o = l.remove(0);
            }
        }
        match o {
            Val::Dict(_) => {
                if have.is_empty() {
                    have = raw.iter().map(|(k, _)| &**k).collect();
                }
                let mut all = Dict::default();
                flat(o, &mut k.to_string(), 0, &mut |k, v| if !have.contains(&*k) { all.set(k, v) });
                // Its own change lists
                let inner = if depth < 3 && all.row.iter().any(|(_, v)| is_json(v).is_some()) { inner_fields(&all.row, depth + 1)? } else { Row::new() };
                all.row.0.into_iter().for_each(|(k, v)| more.set(k, v));
                inner.0.into_iter().for_each(|(k, v)| more.set_default(k, v));
            }
            Val::List(l) => {
                for (n, v) in name_value_pairs(&l).unwrap_or_default().0 {
                    more.set_default(format!("{k}.{n}").into(), v);
                }
            }
            _ => {}
        }
    }
    Ok(more.row)
}

/// An event of a firewall about itself (a changed setting, a sign-in of an administrator) belongs to the firewall; a connection does not.
pub fn device_itself(n: &mut Row, ev: &Row) {
    for (k, from) in [("host", "devname"), ("src_ip", "intact.source")] {
        let v = ev.text(from);
        if !v.is_empty() && !n.get(k).is_some_and(Val::truthy) {
            n.set(k, v.into());
        }
    }
}

lazy_re!(VM_COMMAND, r"/virtualmachines/([\w.-]+)");
/// `_cloud_who`: who did it and to which account, for a cloud audit row whose columns do not say
pub fn cloud_who(n: &mut Row, ev: &Row) {
    if ev.has("intact.saas") && !matches!(ev.text("intact.cloud").as_str(), "entra" | "azure") {
        return saas_audit::who(n, ev);
    }
    // Purview's CSV has the address and the outcome only in its AuditData column.
    let ip = ev.text("intact.ip");
    if !ip.is_empty() && matches!(ev.text("intact.cloud").as_str(), "entra" | "m365") && !n.get("src_ip").is_some_and(Val::truthy) {
        n.set("src_ip", ip.into());
        let sign = ev.text("intact.sign_in");
        if !sign.is_empty() && !n.get("action").is_some_and(Val::truthy) {
            n.set("action", format!("sign-in {}", if sign == "ok" { "succeeded" } else { "failed" }).into());
        }
    }
    if let Some(who) = ev.get("intact.actor").filter(|v| v.truthy()) {
        if !n.get("user").is_some_and(Val::truthy) {
            n.set("user", who.clone());
        }
    }
    let what = ev.text("intact.object");
    if ev.text("intact.cloud") == "entra" && is_mail(&what) && lower(&what) != lower(&n.text("user")) {
        let mut users: Vec<String> = match n.get("users") {
            Some(Val::List(l)) => l.iter().map(|v| v.to_text().into_owned()).collect(),
            _ => Vec::new(),
        };
        users.push(what);
        users.sort_unstable();
        users.dedup();
        n.set("users", Val::List(users.into_iter().map(Val::from).collect()));
    }
    let what = ev.text("intact.object");
    if matches!(ev.text("intact.act").as_str(), "role-added" | "azure-role-added") && !what.is_empty() && !n.get("message").is_some_and(Val::truthy) {
        let or = |k: &str, d: &str| Some(ev.text(k)).filter(|v| !v.is_empty()).unwrap_or_else(|| d.into());
        n.set("message", format!("{} gave the role {} to {what}", or("intact.actor", "Somebody"), or("intact.role", "not named")).into());
    }
    // A command that the cloud runs inside a machine belongs to that machine, not to the log file.
    if ev.text("intact.op").contains("/runcommand") && !n.get("host").is_some_and(Val::truthy) {
        if let Some(vm) = VM_COMMAND.search(&what).and_then(|m| m.get(1).map(str::to_owned)) {
            n.set("host", vm.into());
        }
    }
    // Defender's CloudAppEvents keeps what was done in ActionType, which no other table uses as its text.
    if ev.has("ActivityObjects") && !n.get("message").is_some_and(Val::truthy) {
        let (act, on) = (ev.text("ActionType"), ev.text("ObjectName"));
        let said = if act.is_empty() || act == on { on } else if on.is_empty() { act } else { format!("{act} {on}") };
        n.set("message", said.into());
    }
}

/// `_aws_who`: an IAM user, the person of an SSO session, a role, or root
pub fn aws_who(raw: &Row) -> Option<Val> {
    let (kind, arn) = (raw.text("userIdentity.type"), raw.text("userIdentity.arn"));
    if kind == "Root" || arn.ends_with(":root") && kind != "AWSAccount" {
        return Some("aws-root".into());                    // "root" alone is the Linux account elsewhere
    }
    if kind == "FederatedUser" || arn.contains(":assumed-role/AWSReservedSSO_") {
        return Some(arn.rsplit_once('/').map_or(&*arn, |(_, u)| u)).filter(|u| !u.is_empty()).map(Val::from);
    }
    ["userIdentity.userName", "userIdentity.sessionContext.sessionIssuer.userName"].iter().find_map(|k| raw.get(k).filter(|v| v.truthy()).cloned())
}

/// Events whose TargetUserName is a group, not a person
fn is_group_event(v: Option<&Val>) -> bool {
    v.and_then(Val::to_float).is_some_and(|n| n.fract() == 0.0 && matches!(n as i64, 4727..=4735 | 4737 | 4754..=4758 | 4764 | 4799))
}
const NOT_A_DOMAIN: [&str; 8] = ["nt authority", "nt service", "builtin", "window manager", "font driver host", "iis apppool", "nt virtual machine", "workgroup"];

fn before_dot(s: &str) -> String {
    lower(s.split('.').next().unwrap_or(""))
}

/// The same event in a table that a SIEM exported: its "TargetUserName" is the group, and the group became the person of the row.
pub fn group_who(n: &mut Row, raw: &Row) {
    if is_group_event(raw.get("EventID").or_else(|| raw.get("EventCode"))) && raw.get("TargetUserName").is_some_and(|g| n.get("user").is_some_and(|u| u.equals(g))) {
        match raw.get("SubjectUserName").filter(|v| v.truthy()).cloned() {
            Some(who) => n.set("user", who),
            None => {
                n.pop("user");
            }
        }
    }
}

/// `_event_who`: the machine and the person of one Windows event
pub fn event_who(n: &mut Row, raw: &Row) {
    let host = raw.get("Computer").filter(|v| v.truthy()).or_else(|| n.get("host")).cloned().unwrap_or(Val::Null);
    let here = before_dot(&or_empty(Some(&host)));
    n.set("host", host);
    let sides: &[&str] = if is_group_event(raw.get("EventID")) { &["Subject"] } else { &["Target", "Subject"] };
    for side in sides {
        let (u, d) = (raw.text(&format!("{side}UserName")), raw.text(&format!("{side}DomainName")));
        let (u, d) = (strip(&u), strip(&d));
        let low = lower(d);
        let builtin = NOT_A_DOMAIN.contains(&low.as_str());
        if matches!(u, "" | "-") || u.ends_with('$') || builtin && low != "workgroup" {
            continue;
        }
        // A local account keeps its bare name: the row's machine says whose it is.
        let bare = u.contains('@') || builtin || matches!(d, "" | "-") || before_dot(d) == here;
        n.set("user", if bare { u.into() } else { format!("{d}\\{u}").into() });
        return;
    }
    let u = n.text("user");
    let dom = lower(u.split('\\').next().unwrap_or(""));
    if (raw.has("TargetUserName") || raw.has("SubjectUserName")) && !u.ends_with('$') || dom.is_empty() || NOT_A_DOMAIN.contains(&dom.as_str()) {
        n.pop("user");
    }
}

/// `_stopped_by_shutdown`: a security service that stops in the minute of a shutdown is low
pub fn stopped_by_shutdown(rows: &mut [Item]) {
    let code = |r: &Item| {
        let id = r.raw.text("EventID");
        if id.is_empty() { r.raw.text("EventCode") } else { id }
    };
    let when = |r: &Item| r.n.get("ts").and_then(|t| ts::from_iso(head(&t.to_text(), 19))).filter(|t| *t != 0);
    let host = |r: &Item| before_dot(&r.n.text("host"));
    let stopped = |r: &Item| matches!(r.n.get("detected_by"), Some(Val::List(l)) if matches!(l.as_slice(), [Val::Str(s)] if &**s == "security-service-stopped"));
    if !rows.iter().any(|r| stopped(r) && code(r) == "7036") {
        return;
    }
    let downs: Vec<(String, i64)> = rows.iter().filter(|r| matches!(code(r).as_str(), "1074" | "6006")).filter_map(|r| Some((host(r), when(r)?))).collect();
    for r in rows.iter_mut().filter(|r| stopped(r) && code(r) == "7036") {
        let Some(at) = when(r) else { continue };
        let h = host(r);
        if downs.iter().any(|(x, t)| *x == h && (t - at).abs() <= 60_000_000) {
            r.n.set("severity", "low".into());
        }
    }
}

/// `guess_type`: the kind of log, from what its rows hold
/// `_cloud_api`: a row of the audit log of Google Cloud, Azure, AWS or Kubernetes
fn cloud_api(raw: &Row) -> bool {
    let has = |k: &str| raw.get(k).is_some_and(Val::truthy);
    has("protoPayload.serviceName") || has("eventSource") && has("eventVersion") || has("auditID") && has("verb")
        || ["resourceId", "ResourceId", "_ResourceId"].iter().find_map(|k| raw.get(k).filter(|v| v.truthy()))
            .is_some_and(|v| crate::value::lower(&v.to_text()).contains("/subscriptions/"))
            && ["operationName", "operationName.value", "OperationNameValue", "OperationName"].iter().any(|k| raw.has(k))
}

/// Logs with fixed columns say what they are: 1 the sign-ins and the directory of Entra, 4 a cloud log. By its filled columns
/// a sign-in log was a firewall, the audit log of Kubernetes "other" and the one of Microsoft 365 a proxy.
fn says_type(raw: &Row) -> Option<usize> {
    let get = |k: &str| raw.iter().find(|(n, v)| n.eq_ignore_ascii_case(k) && v.truthy()).map(|(_, v)| v);
    let has = |k: &str| get(k).is_some();
    // InitiatedBy.user.userPrincipalName, TargetResources[0].id
    let group = |k: &str| raw.iter().any(|(n, _)| n.get(..k.len()).is_some_and(|h| h.eq_ignore_ascii_case(k)));
    let sign_ins = |k: &str| get(k).is_some_and(|v| crate::value::lower(&v.to_text()).ends_with("signinlogs"));
    if sign_ins("Category") || sign_ins("Type") || has("conditionalAccessStatus") && (has("userPrincipalName") || has("servicePrincipalId"))
        || group("initiatedBy") && group("targetResources") {
        return Some(1);
    }
    (cloud_api(raw) || has("auditID") && has("verb") || has("operation") && has("recordType") && (has("workload") || has("officeWorkload"))
        || get("requestUri").is_some_and(|v| v.to_text().contains("://graph.microsoft.com/"))).then_some(4)
}

pub fn guess_type(rows: &[Item]) -> &'static str {
    let mut score = [("edr", 0usize), ("idp", 0), ("proxy", 0), ("firewall", 0), ("cloud", 0)];
    for r in rows.iter().take(5000) {
        let has = |k: &str| r.n.get(k).is_some_and(Val::truthy);
        // (In a line of text, "process" is only the program that wrote the line.)
        let line = || r.raw.len() == 2 && is_text_line(&r.raw);
        let i = if let Some(i) = says_type(&r.raw) {
            i                                              // (the address of its API is no visited site)
        } else if has("hash") || has("cmdline") || has("hashes") || has("process") && !line() {
            0
        } else if has("url") || has("domain") {
            2
        } else if has("host") && has("severity") && !has("dst_ip") {
            0                                              // an alert about a machine
        } else if has("user") && has("src_ip") && !has("dst_ip") {
            1                                              // a sign-in: who, from where
        } else if has("src_ip") && has("dst_ip") {
            3
        } else {
            continue;
        };
        score[i].1 += 1;
    }
    let best = score.iter().copied().reduce(|a, b| if b.1 > a.1 { b } else { a }).unwrap_or(("other", 0));
    if !rows.is_empty() && best.1 as f64 >= 0.3 * rows.len().min(5000) as f64 { best.0 } else { "other" }
}

/// A table with names and its own time (a statistic of a sensor, a policy change): as text, that time is lost.
/// (Not for lines of names and values: the text rules read those.)
pub fn timed_table(rows: &[Item]) -> bool {
    let timed = |r: &&Item| r.raw.len() > 2 && !r.raw.iter().all(|(k, _)| is_unnamed(k)) && !r.raw.has("_line") && !r.raw.has("_text") && r.n.get("ts").is_some_and(Val::truthy);
    2 * rows.iter().filter(timed).count() >= rows.len()
}

/// `recognized`: understood well enough to keep as structured rows?
pub fn recognized(rows: &[Item]) -> Result<bool, Raised> {
    let Some(r0) = rows.first() else { return Ok(false) };
    let half = |n: usize, of: usize| 2 * n >= of;
    let count = |f: &dyn Fn(&Item) -> bool| rows.iter().filter(|r| f(r)).count();
    // Columns WITHOUT names are only a structure when they also give a time.
    let unnamed = !r0.raw.is_empty() && r0.raw.iter().all(|(k, _)| is_unnamed(k));
    if unnamed && !half(count(&|r| r.n.get("ts").is_some_and(Val::truthy)), rows.len()) {
        return Ok(false);
    }
    // auditd PATH / CWD records carry no host or address, but the auditd rules are written for them.
    if half(count(&|r| or_empty(r.raw.get("msg")).starts_with("audit(")), rows.len()) {
        return Ok(true);
    }
    let joins = |k: &str| matches!(k, "host" | "user" | "src_ip" | "dst_ip" | "hash" | "domain" | "process" | "url" | "cmdline" | "ips" | "users"
        | "hashes" | "domains");
    if half(count(&|r| r.n.iter().any(|(k, _)| joins(k))), rows.len()) {
        return Ok(true);
    }
    // An alert about a policy or a cloud resource names no person, machine or address: as text, its name and level are lost.
    if half(count(&|r| ["rule", "severity"].iter().all(|k| r.n.get(k).is_some_and(Val::truthy))), rows.len()) {
        return Ok(true);
    }
    // A cloud audit log of what applications did, a database's log or a firewall's system log names no user, host or
    // address column; a log service's wrapper around the lines of programs does not either.
    let top = &rows[..rows.len().min(50)];
    let mut n = 0;
    for r in top {
        let ev = sigma_event(&r.raw)?;
        // (Sysmon's "a program opened LSASS" names no user: as text, no rule finds it.)
        let full = |l: &[&str]| l.iter().any(|k| ev.get(k).is_some_and(Val::truthy));
        n += usize::from(["intact.cloud", "intact.saas", "intact.db", "intact.device", "intact.web"].iter().any(|k| ev.has(k)) || !unnamed && ev.has("_text") && !r.raw.has("_line")
            || full(&["EventID"]) && full(&["Channel", "Provider_Name"]) || full(&["Image", "TargetFilename", "TargetObject"])
            || full(&["gen_ai.prompt", "gen_ai.completion", "gen_ai.tool.call.result", "gen_ai.tool.call.arguments", "gen_ai.input.messages"]));
    }
    Ok(half(n, top.len()))
}
