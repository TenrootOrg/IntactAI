//! What a log file is and where it comes from, for the case Log: "Kubernetes audit log, from Google Cloud Logging.
//! 180 detection rules read it". A file that no rule set fits says so.
use crate::columns::{sigma_event, unquote};
use crate::lazy_re;
use crate::schema::Dict;
use crate::sigma::{engine::Rules, event::Event, pass::thousands, profiles::{profiles, Profiles}};
use crate::value::{head, lower, strip, Item, Row, Val};
use rustc_hash::FxHashSet;

/// Rows that are looked at
const SAMPLE: usize = 200;
/// The names of `profiles`, the exact ones first: product, product/service, /category
const SOURCES: &[(&str, &str)] = &[
    ("auth0", "Auth0 log"), ("jumpcloud", "JumpCloud events"), ("pingone", "PingOne audit log"), ("pingfederate", "PingFederate audit log"),
    ("keycloak", "Keycloak log"), ("server/keycloak", "Keycloak log"), ("slack", "Slack audit log"), ("salesforce", "Salesforce log"),
    ("azure_devops", "Azure DevOps audit log"), ("gitlab", "GitLab audit log"), ("vault", "HashiCorp Vault audit log"), ("teleport", "Teleport audit log"),
    ("atlassian", "Atlassian audit log"), ("box", "Box events"), ("dropbox", "Dropbox team events"), ("onepassword", "1Password events"),
    ("bitwarden", "Bitwarden events"), ("databricks", "Databricks audit log"), ("mongodb_atlas", "MongoDB Atlas events"), ("openai", "OpenAI audit log"),
    ("anthropic", "Anthropic activity log"), ("notion", "Notion audit log"), ("zoom", "Zoom operation log"), ("zendesk", "Zendesk audit log"),
    ("tailscale", "Tailscale audit log"), ("sentinelone", "SentinelOne console activity log"), ("sap_btp", "SAP BTP audit log"), ("asana", "Asana audit log"), ("wiz", "Wiz audit log"), ("crowdstrike_audit", "CrowdStrike Falcon audit log"),
    ("zscaler", "Zscaler administrator log"), ("tines", "Tines audit log"), ("netskope", "Netskope administrator log"),
    ("carbonblack_audit", "Carbon Black audit log"), ("sublime", "Sublime Security audit log"), ("snyk", "Snyk audit log"),
    ("oracle_cloud", "Oracle Cloud audit log"), ("alibaba_cloud", "Alibaba Cloud ActionTrail"), ("circleci", "CircleCI audit log"),
    ("terraform_cloud", "Terraform Cloud audit log"), ("docker_hub", "Docker Hub audit log"), ("pingid", "PingID audit log"), ("gmail", "Gmail log"),
    ("proofpoint", "Proofpoint mail log"), ("canary", "Canary alerts"), ("push_security", "Push Security events"), ("snowflake", "Snowflake log"),
    ("server/falco", "Falco alerts"), ("database", "Database server log"), ("kubernetes", "Kubernetes audit log"),
    ("google_workspace", "Google Workspace audit log"), ("gcp", "Google Cloud audit log"), ("aws", "AWS CloudTrail"),
    ("azure/signinlogs", "Microsoft Entra ID sign-ins"), ("azure/riskdetection", "Microsoft Entra ID risk detections"),
    ("azure/auditlogs", "Microsoft Entra ID audit log"), ("azure", "Azure activity or resource log"), ("m365", "Microsoft 365 audit log"),
    ("docusign", "DocuSign Monitor events"), ("workday", "Workday activity log"),
    ("okta", "Okta system log"), ("onelogin", "OneLogin events"), ("github", "GitHub audit log"), ("github_webhook", "GitHub webhook events"),
    ("bitbucket", "Bitbucket audit log"), ("cisco/duo", "Duo administrator log"), ("cisco", "Cisco firewall or device log"), ("fortigate", "FortiGate log"),
    ("fortios", "FortiGate log"), ("zeek", "Zeek network log"), ("esxi", "VMware ESXi log"), ("opencanary", "OpenCanary honeypot log"),
    ("rpc_firewall", "RPC Firewall log"), ("windows", "Windows events"), ("macos", "macOS process events"), ("linux/auditd", "Linux audit log"),
    ("linux", "Linux log"), ("/proxy", "Web proxy log"), ("/webserver", "Web server log"),
    // A firewall and a proxy also tell which virus they stopped, so they come first.
    ("network_device", "Firewall, VPN gateway or network device log"), ("/firewall", "Firewall log"), ("/antivirus", "Antivirus detections"), ("/dns", "DNS log"),
];

// The programs of a Linux server in a line of text, or in a column of its own. macOS has some of them too.
lazy_re!(LINUX, r"(?:^|[\s/])(?:sshd|sudo|CRON|crond|systemd|systemd-logind|polkitd|useradd|usermod)(?:\[\d+\])?(?::|\s|$)");

/// The product of one row, when the row itself says it. The names of `profiles` are sets of rules: a row of Microsoft
/// 365 also gets the rules for Entra ID, and no order of the names is right for all files.
fn own_name(raw: &Row, cloud: &str) -> Option<String> {
    // The unified audit log of Microsoft 365 also has the events of Entra ID.
    if raw.has("Workload") && raw.has("RecordType") && raw.has("UserType") {
        return Some("Microsoft 365 audit log".into());
    }
    let known = match cloud {
        "azure" => "Azure activity or resource log",
        "keyvault" => "Azure Key Vault log",
        "storage" => "Azure Storage log",
        "graph" => "Microsoft Graph activity log",
        "user-sign-in" | "app-sign-in" => "Microsoft Entra ID sign-ins",
        "entra" => "Microsoft Entra ID audit log",
        "m365" => "Microsoft 365 audit log",
        "workspace" => "Google Workspace audit log",
        _ => "",
    };
    if !known.is_empty() {
        return Some(known.into());
    }
    if raw.has("future_use_1") && raw.has("vsys") {
        return Some("Palo Alto Networks PAN-OS log".into());
    }
    if raw.text("sourcetype").starts_with("zscalernss") {
        return Some("Zscaler web or firewall log".into());
    }
    if raw.text("category").starts_with("AdvancedHunting-") {
        return Some("Microsoft Defender XDR events".into());
    }
    if lower(&raw.text("service.serviceName")) == "guardduty" {
        return Some("Amazon GuardDuty findings".into());
    }
    let resource = raw.iter().find(|(k, _)| k.trim_start_matches('_').eq_ignore_ascii_case("resourceid")).map(|(_, v)| lower(&v.to_text()))?;
    (resource.contains("/providers/microsoft.") && !resource.contains("/microsoft.aadiam")).then(|| "Azure activity or resource log".into())
}

/// The maker and the product, as CEF and some JSON exports give them
fn maker(raw: &Row) -> Option<String> {
    let one = |l: &[&str]| l.iter().map(|k| raw.text(k)).find(|v| !strip(v).is_empty()).map(|v| head(strip(&v), 40).to_string());
    // "vendor" alone can be a column of any table: a list of machines, of purchases.
    let maker = one(&[if raw.has("signature_id") { "vendor" } else { "VendorName" }, "DeviceVendor", "device_vendor"])?;
    let product = one(&["product", "ProductName", "DeviceProduct", "device_product"]).unwrap_or_default();
    Some(if lower(&product).starts_with(&lower(&maker)) { product } else { format!("{maker} {product}").trim_end().to_string() })
}

pub fn source_of(rows: &[Item], rules: &Rules) -> String {
    let raws: Vec<&Row> = rows.iter().take(SAMPLE).map(|r| &r.raw).collect();
    if raws.is_empty() {
        return String::new();
    }
    let kinds = |raw: &Row| sigma_event(raw).map(|ev| (profiles(&Event::new(&ev)).triples(), ev.text("intact.cloud"))).unwrap_or_default();
    // A line of text is tried on the rules of each program that writes text: that names no product.
    let any_text: FxHashSet<_> = kinds(&Row(vec![("line".into(), Val::Int(1)), ("text".into(), "x".into())])).0.into_iter().collect();
    let (mut seen, mut came): (Dict<_, usize>, Dict<String, usize>) = Default::default();
    let (mut own, mut makers, mut linux): (Dict<String, usize>, Dict<String, usize>, usize) = Default::default();
    for raw in &raws {
        let (sets, cloud) = kinds(raw);
        sets.into_iter().for_each(|q| *seen.entry(q).or_default() += 1);
        if let Some(name) = own_name(raw, &cloud) {
            *own.entry(name).or_default() += 1;
        }
        if let Some(name) = maker(raw) {
            *makers.entry(name).or_default() += 1;
        }
        linux += usize::from(!raw.iter().any(|(_, v)| v.to_text().contains("com.apple"))
            && raw.iter().any(|(_, v)| v.as_str().is_some_and(|v| LINUX.is_match(head(v, 200)))));
        let name = raw.text("logName");
        let src = if let Some((_, log)) = name.rsplit_once("/logs/") {
            let kind = raw.text("resource.type");
            let of = if strip(&kind).is_empty() { String::new() } else { format!(" of {}", strip(&kind)) };
            format!("Google Cloud Logging, log \"{}\"{of}", unquote(log))
        } else if ["_BOOT_ID", "SYSLOG_IDENTIFIER"].iter().any(|k| raw.get(k).is_some_and(Val::truthy)) {
            "the systemd journal".into()
        } else {
            continue;
        };
        *came.entry(src).or_default() += 1;
    }
    let mut fits: FxHashSet<_> = seen.into_iter().filter(|(_, n)| *n as f64 >= 0.2 * raws.len() as f64).map(|(q, _)| q).collect();
    let rules = if fits.is_empty() { 0 } else { rules.engine.applying(Profiles::of(fits.iter().copied())) };
    if any_text.is_subset(&fits) {
        fits.retain(|q| !any_text.contains(q));
    }
    let named = |key: &str| fits.iter().any(|(p, c, s)| match (p, key.strip_prefix('/')) {
        (None, Some(category)) => *c == Some(category),
        (Some(p), None) => key == *p || key.split_once('/').is_some_and(|(a, b)| a == *p && Some(b) == *s),
        _ => false,
    });
    let what = SOURCES.iter().find(|(key, _)| named(key)).map_or("", |(_, label)| label);
    // The name that at least half of the rows give
    let half = |of: &Dict<String, usize>| of.iter().find(|(_, n)| **n * 2 >= raws.len()).map(|(s, _)| s.clone());
    let class = what.is_empty() || SOURCES.iter().any(|(key, label)| *label == what && (key.starts_with('/') || *key == "network_device"));
    let what = half(&own).or_else(|| half(&makers).filter(|_| class).map(|m| if what.is_empty() { m } else { format!("{m}, {what}") })).unwrap_or_else(|| what.into());
    let what = what.as_str();
    let most = came.values().max().copied();
    let mut src = came.iter().find(|(_, n)| Some(**n) == most).map_or("", |(s, _)| s);
    if what.is_empty() && src.is_empty() && linux * 3 >= raws.len() {
        src = "Linux log";
    }
    match (what, src, rules) {
        ("", "", 0) => "Data type not found. Intact examines it with the general checks only".into(),
        ("", "", n) => format!("Data type not found. The file has lines of text. {} detection rule(s) for lines of text examine it", thousands(n)),
        ("", src, n) if n > 0 => format!("Data type found: {src}. {} detection rule(s) for lines of text examine it", thousands(n)),
        (one, "", 0) | ("", one, 0) => format!("Data type found: {one}. No detection rule is for this type. Intact examines it with the general checks only"),
        (what, src, 0) => format!("Data type found: {what}, from {src}. No detection rule is for this type. Intact examines it with the general checks only"),
        (what, src, n) => format!("Data type found: {what}{}{src}. {} detection rule(s) are for this type", if src.is_empty() { "" } else { ", from " }, thousands(n)),
    }
}
