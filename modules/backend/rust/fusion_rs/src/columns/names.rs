//! A column's name: `_norm_name`, `_cands`, `_asked_name`.
use crate::lazy_re;
use crate::value::lower;
use rustc_hash::FxHashMap;
use std::sync::LazyLock;

/// The fields, in the order they take their column (`_ORDER`), with the names that mean each (`_NAMES`).
/// Earlier in a list = a better name for that field.
pub const FIELDS: [(&str, &str); 18] = [
    ("ts", "requestreceivedtimestamp @timestamp timestamp ts eventtime createddatetime timegenerated _time time createdtime creationtime \
        alertcreationtime createdtimestamp createdat createtime detectiontimestamp detecttime detectiontime \
        alerttime activitydatetime published recordedat eventtimestamp metadataeventtimestamp messagetime \
        edgestarttimestamp eventgeneratedtime alarmdate receivetime received messagetime systemtime \
        timecreated utctime datetime date eventcreated receipttime rt devicereceipttime devicetimestamp start starttime \
        firstseen firstpacketsecond logtime generatedtime occurred occured idtime timelocal timeiso8601 msg"),
    ("src_ip", "xrealip trueclientip sourceip srcip src sourceaddress clientip httprequestremoteip cip callerip callersourceip ipaddress srcendpointip \
        srcaddr sourceipaddress clientipaddress requestip principalip idorigh actionlocalip localaddressip4 \
        devicelocalip deviceinternalip senderip fromip useripaddress originip ipaddr accessdeviceip \
        threattargetipv4address localipaddress ip srchost initiatorip \
        ipsrc idsrc saddr ipsource srcipaddress connsrcip callingstationid userip metaipaddress remoteaddr originalsrc remoteipdetailsipaddressv4"),
    ("dst_ip", "destinationip destip dstip dst dest destinationaddress serverip sip dstendpointip remoteip \
        remoteaddress remoteipaddress actionremoteip idresph dstaddr destinationipaddress targetip dsthost responderip ipdst iddst daddr ipdestination"),
    ("hash", "sha256 sha256hashdata processsha256 actionfilesha256 filesha256 filehashsha256 processhashsha256 \
        sha256hash hashsha256 hash sha1 md5 filehash imphash"),
    ("severity", "severityname severity eventseverity alertseverity threatseverity crlevel risklevelduringsignin \
        risklevel severitylevel rulelevel cefseverity riskscore riskbasedpriority magnitude severityid \
        priority priorityid level sev"),
    ("user", "userprincipalname upn username user_name accountname targetusername subjectusername user account \
        suser usr duser deviceusername processuser actoralternateid actoremail actorusername actorsusername \
        useremailaddress principalemail threattargetusername originlogin csusername srcusername srcuser \
        initiatedbyusername accountupn initiatingprocessaccountname targetuseruserid userid login loginname \
        principal principalname email recipientaddress recipient actor source authorname \
        usrname useroriginator actorname performedbyname sourceuser sourceusername combinedusername metausername lastloggedinusername \
        agentlastloggedinusername administrator requester susr who"),
    ("host", "endpointhostname computername hostname host computerdnsname devicename dvchostname agentcomputername agentname \
        agenthostname devicehostname computerhostname threattargethostname impactedhost machinename \
        endpointname agentdetectioninfoname metahostname dstendpointhostname srcendpointhostname computer endpoint workstation dvchost sourcehost srchostname clienthostname \
        hostidentifier compromisedentity location source \
        logsourcename endpointdevicename sourcehostname shost targethostname srcname pfhost systemtargetname sourcedevicehost"),
    ("domain", "domain dnsquestionname query queryname urldomain clientrequesthost requesthost destinationhostname \
        dhost fqdn sni servername"),
    ("url", "url urlfull requesturl clientrequesturi request uri csuri csuristem urloriginal"),
    ("cmdline", "commandline cmdline processcommandline actorprocesscommandline initiatingprocesscommandline \
        processcmdline command"),
    ("process", "processname imagefilename process image processexecutable executable initiatingprocessfilename \
        parentprocessname exe filename app"),
    ("rule", "ruleinfoname threatinfothreatname detectiontitle ruledescription attackname alertname alerttitle rulename intrusionrulemessage alarmrulename detectionname \
        threatname riskname searchname threatcontentname signaturename signaturemsg protectionname riskeventtype \
        displaymessage displayname title rule signature alert detectname detection attack threat reason \
        circumstances eventname cefname name model tactic category eventtype methodname"),
    ("http_method", "csmethod httpmethod requestmethod httprequestmethod clientrequestmethod method"),
    ("http_status", "scstatus httpstatus statuscode httpresponsestatuscode responsecode edgeresponsestatus"),
    ("action", "action eventaction act disposition outcome eventoutcome result deviceaction securityaction wafaction \
        acruleaction accesscontrolruleaction activity decision verdict status"),
    ("src_port", "sourceport srcport spt clientport srcendpointport idorigp initiatorport"),
    ("dst_port", "destinationport destport dstport dpt serverport dstendpointport idrespp responderport port"),
    ("message", "message msg fulllog raw description details eventmessage summary notes line"),
];

/// The place of a field in FIELDS
pub const fn field(name: &str) -> usize {
    let mut i = 0;
    while i < FIELDS.len() {
        if same(FIELDS[i].0.as_bytes(), name.as_bytes()) {
            return i;
        }
        i += 1;
    }
    panic!("no such field")
}
const fn same(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() && a[i] == b[i] {
        i += 1;
    }
    i == a.len() && i == b.len()
}

/// Normalized name -> [(field, rank)]
static CANDS: LazyLock<FxHashMap<&str, Vec<(usize, usize)>>> = LazyLock::new(|| {
    let mut out: FxHashMap<&str, Vec<(usize, usize)>> = FxHashMap::default();
    for (f, (_, names)) in FIELDS.iter().enumerate() {
        for (i, n) in names.split_whitespace().enumerate() {
            // Written as the normalized name of a column is: "user_name" -> "username", with a rank of its own.
            let plain = n.bytes().all(|c| c.is_ascii_alphanumeric());
            let n: &str = if plain { n } else { norm(n).leak() };
            out.entry(n).or_default().push((f, i));
        }
    }
    out
});

lazy_re!(UNIT, r"\s*[\[(][^\])]*[\])]\s*$");

/// `_norm_name`
pub fn norm(k: &str) -> String {
    let cut;
    let mut k = k;
    if k.contains([']', ')']) {                         // "TimeGenerated [UTC]"
        cut = UNIT.sub(k, |_| String::new());
        k = &cut;
    }
    let keep = |c: &char| c.is_ascii_lowercase() || c.is_ascii_digit();
    if k.is_ascii() {
        k.chars().map(|c| c.to_ascii_lowercase()).filter(keep).collect()
    } else {
        lower(k).chars().filter(keep).collect()
    }
}

/// k.rsplit(".", 1)[-1]
pub fn last_part(k: &str) -> &str {
    k.rsplit_once('.').map_or(k, |(_, l)| l)
}

fn is_vague(n: &str) -> bool {
    matches!(n, "name" | "type" | "id" | "value" | "ip" | "source" | "status" | "time" | "port" | "user" | "host" | "displayname")
}

/// `_cands`: [(field, rank)] for a column name
pub fn cands(col: &str) -> &'static [(usize, usize)] {
    let get = |n: &str| CANDS.get(n).map(Vec::as_slice);
    if let Some(c) = get(&norm(col)) {
        return c;
    }
    let parts: Vec<&str> = col.split('.').collect();
    for i in 1..parts.len() {
        // The relay is not the subject: Symantec SES's container.host_name is the container's.
        let owner = norm(&parts[..i].concat());
        if ["container", "collector", "observer", "proxy", "logging", "forwarder", "relay"].iter().any(|x| owner.ends_with(x)) {
            break;
        }
        let suf = norm(&parts[i..].concat());
        if let Some(c) = get(&suf).filter(|_| i < parts.len() - 1 || !is_vague(&suf)) {
            return c;
        }
    }
    if let [.., a, b] = parts[..] {                       // SentinelOne "ruleInfo.name" -> rulename
        let a = norm(a);
        let a = ["info", "details", "detail", "data"].iter().find_map(|x| a.strip_suffix(x)).unwrap_or(&a);
        if let Some(c) = get(&format!("{a}{}", norm(b))) {
            return c;
        }
    }
    &[]
}

/// What the last parts of a row's columns say together: `leaves & {...}`
pub const HAS_URI: u8 = 1;
pub const HAS_METHOD: u8 = 2;
pub const HAS_RAY: u8 = 4;
pub fn leaf_bits(leaf: &str) -> u8 {
    match leaf {
        "uri" | "csuri" | "requesturi" => HAS_URI,
        "method" | "httpmethod" | "csmethod" => HAS_METHOD,
        "rayid" | "rayname" => HAS_RAY,
        _ => 0,
    }
}

/// `_asked_name`: the name a client asked for, no machine of the row
pub fn asked(col: &str, leaves: u8) -> bool {
    let low = lower(col);
    let path: Vec<&str> = low.split('.').collect();
    let leaf = norm(path[path.len() - 1]);
    path[..path.len() - 1].iter().any(|p| matches!(*p, "http" | "tls" | "ssl" | "dns" | "url"))
        || matches!(leaf.as_str(), "query" | "queryname" | "servername" | "sni" | "rrname" | "cshost")
        || leaf == "host" && path.len() == 1 && leaves & (HAS_URI | HAS_METHOD) == HAS_URI | HAS_METHOD
        || leaf == "source" && leaves & HAS_RAY != 0              // Cloudflare: the part of its firewall
}
