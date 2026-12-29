//! What a log file is and where it comes from, for the case Log: "Kubernetes audit log, from Google Cloud Logging.
//! 180 detection rules read it". A file that no rule set fits says so.
use crate::columns::{sigma_event, unquote};
use crate::schema::Dict;
use crate::sigma::{engine::Rules, event::Event, pass::thousands, profiles::{profiles, Profiles}};
use crate::value::{strip, Item, Row, Val};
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
    ("linux", "Linux log"), ("/proxy", "Web proxy log"), ("/antivirus", "Antivirus detections"), ("/webserver", "Web server log"),
    ("network_device", "Firewall, VPN gateway or network device log"), ("/firewall", "Firewall log"), ("/dns", "DNS log"),
];

pub fn source_of(rows: &[Item], rules: &Rules) -> String {
    let raws: Vec<&Row> = rows.iter().take(SAMPLE).map(|r| &r.raw).collect();
    if raws.is_empty() {
        return String::new();
    }
    let kinds = |raw: &Row| sigma_event(raw).map(|ev| profiles(&Event::new(&ev)).triples()).unwrap_or_default();
    // A line of text is tried on the rules of each program that writes text: that names no product.
    let any_text: FxHashSet<_> = kinds(&Row(vec![("line".into(), Val::Int(1)), ("text".into(), "x".into())])).into_iter().collect();
    let (mut seen, mut came): (Dict<_, usize>, Dict<String, usize>) = Default::default();
    for raw in &raws {
        kinds(raw).into_iter().for_each(|q| *seen.entry(q).or_default() += 1);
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
    let most = came.values().max().copied();
    let src = came.iter().find(|(_, n)| Some(**n) == most).map_or("", |(s, _)| s);
    match (what, src, rules) {
        ("", "", 0) => "Data type not found. Intact examines it with the general checks only".into(),
        ("", "", n) => format!("Data type not found. The file has lines of text. {} detection rule(s) for lines of text examine it", thousands(n)),
        ("", src, n) if n > 0 => format!("Data type found: {src}. {} detection rule(s) for lines of text examine it", thousands(n)),
        (one, "", 0) | ("", one, 0) => format!("Data type found: {one}. No detection rule is for this type. Intact examines it with the general checks only"),
        (what, src, 0) => format!("Data type found: {what}, from {src}. No detection rule is for this type. Intact examines it with the general checks only"),
        (what, src, n) => format!("Data type found: {what}{}{src}. {} detection rule(s) are for this type", if src.is_empty() { "" } else { ", from " }, thousands(n)),
    }
}
