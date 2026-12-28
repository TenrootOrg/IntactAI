//! The tables of sigma_eval.py, as they are there; tests/test_fusion_rs_sigma.py compares each entry.

/// A Sigma field -> where other products keep it
pub const ALIASES: &[(&str, &[&str])] = &[
    ("signature", &[
        "threatname", "threat_name", "virusname", "virus_name", "malwarename", "malware_name", "risk_name", "riskname", "detectionname",
        "detection_name", "infectionname", "infection_name", "threat", "virus", "malware",
    ]),
    ("filename", &[
        "file_name", "filepath", "file_path", "targetfilename", "path", "file.path", "file.name", "objectname", "infectedfile", "infected_file",
    ]),
    ("provider_name", &["provider", "sourcename", "providername", "winlog.provider_name", "provider.#attributes.name", "provider_attributes.name"]),
    ("eventid", &["winlog.event_id", "eventcode"]),
    ("data", &["message"]),
    ("scriptblocktext", &["powershell.file.script_block_text"]),
    ("eventlog", &["provider", "sourcename", "providername", "provider_name", "winlog.provider_name"]),
    ("properties.message", &["operationname", "properties.activitydisplayname", "activitydisplayname"]),
    ("operationname", &["properties.activitydisplayname", "activitydisplayname"]),
    ("record_type", &["qtype_name", "dns.rrtype", "query_type", "dns.question.type", "querytype"]),
    ("answer", &["answers", "dns.rdata", "dns.answers.data", "rdata"]),
    ("gcp.audit.method_name", &["protopayload.methodname"]),
    ("eventname", &["api.operation"]),
    ("eventsource", &["api.service.name"]),
    ("errorcode", &["api.response.error"]),
    ("errormessage", &["api.response.message"]),
    ("useragent", &["http_request.user_agent"]),
    ("sourceipaddress", &["src_endpoint.ip"]),
    ("useridentity.type", &["actor.user.type"]),
    ("useridentity.arn", &["actor.user.uid"]),
    ("useridentity.accountid", &["actor.user.account.uid"]),
    ("recipientaccountid", &["cloud.account.uid"]),
    ("requestparameters", &["api.request.data"]),
    ("responseelements", &["api.response.data"]),
    ("awsregion", &["cloud.region"]),
    ("image", &[
        "newprocessname", "folderpath", "imagefilename", "process.executable", "processpath", "actor_process_image_path", "exe", "columns.path",
        "processname", "processimage", "imagepath", "process",
    ]),
    ("parentimage", &[
        "parentprocessname", "initiatingprocessfolderpath", "process.parent.executable", "parentimagefilename", "causality_actor_process_image_path",
        "parentprocesspath", "parentprocess",
    ]),
    ("commandline", &["processcommandline", "process.command_line", "actor_process_command_line", "cmdline"]),
    ("parentcommandline", &["initiatingprocesscommandline", "process.parent.command_line", "parentcommandline"]),
    ("user", &["subjectusername", "targetusername", "accountname", "user.name", "username"]),
    ("originalfilename", &["processversioninfooriginalfilename", "process.pe.original_file_name"]),
    ("c-uri", &["url", "uri", "requesturl", "url.full", "url.original", "clientrequesturi"]),
    ("c-uri-query", &["cs-uri-query", "url.query", "query_string", "uri_query"]),
    ("c-uri-stem", &["cs-uri-stem", "url.path", "uri_path"]),
    ("cs-uri-query", &["c-uri-query", "url.query", "query_string", "uri_query", "url", "uri"]),
    ("cs-uri-stem", &["c-uri-stem", "url.path", "uri_path", "uri", "clientrequesturi", "url"]),
    ("c-useragent", &[
        "useragent", "user_agent", "http_user_agent", "cs(user-agent)", "user_agent.original", "http.user_agent", "clientrequestuseragent",
        "cs-user-agent", "c-user-agent",
    ]),
    ("cs-user-agent", &["c-useragent", "useragent", "user_agent", "cs(user-agent)", "user_agent.original"]),
    ("cs-host", &["host", "domain", "url.domain", "clientrequesthost", "cs(host)", "hostname"]),
    ("cs-method", &["method", "http_method", "http.request.method", "clientrequestmethod", "request_method"]),
    ("sc-status", &["status", "http.response.status_code", "edgeresponsestatus", "status_code"]),
    ("cs-referrer", &["referer", "referrer", "cs(referer)", "http.request.referrer"]),
    ("c-ip", &["clientip", "src_ip", "source.ip", "srcip", "httprequest.remoteip"]),
    ("query", &["dns.question.name", "queryname", "qname", "dns.rrname", "query_name", "domain"]),
    ("dst_ip", &["dstip", "destination.ip", "dest_ip", "id.resp_h", "dst"]),
    ("src_ip", &["srcip", "source.ip", "id.orig_h", "src"]),
    ("dst_port", &["dstport", "destination.port", "dest_port", "id.resp_p", "dpt"]),
    ("src_port", &["srcport", "source.port", "id.orig_p", "spt"]),
];

/// The threat name an AV / EDR product gave a detection
pub const THREAT_NAMES: &[&str] = &[
    "threatname", "threat_name", "virusname", "virus_name", "malwarename", "malware_name", "risk_name", "riskname", "detectionname",
    "detection_name", "infectionname", "infection_name", "threat", "virus", "malware",
];

/// Sysmon's event IDs -> Sigma category
pub const SYSMON: &[(i64, &str)] = &[
    (1, "process_creation"), (2, "file_change"), (3, "network_connection"), (4, "sysmon_status"), (5, "process_termination"), (6, "driver_load"),
    (7, "image_load"), (8, "create_remote_thread"), (9, "raw_access_thread"), (10, "process_access"), (11, "file_event"), (12, "registry_add"),
    (13, "registry_set"), (14, "registry_rename"), (15, "create_stream_hash"), (17, "pipe_created"), (18, "pipe_created"), (19, "wmi_event"),
    (20, "wmi_event"), (21, "wmi_event"), (22, "dns_query"), (23, "file_delete"), (24, "clipboard_capture"), (25, "process_tampering"),
    (26, "file_delete"), (27, "file_block_executable"), (28, "file_block_shredding"), (29, "file_executable_detected"),
    (16, "sysmon_status"), (255, "sysmon_error"),
];

/// A Windows channel, lower case -> Sigma service
pub const CHANNELS: &[(&str, &str)] = &[
    ("security", "security"),
    ("system", "system"),
    ("application", "application"),
    ("microsoft-windows-printservice/operational", "printservice-operational"),
    ("microsoft-windows-printservice/admin", "printservice-admin"),
    ("microsoft-windows-dns-server/analytical", "dns-server-analytic"),
    ("microsoft-windows-dnsserver/analytical", "dns-server-analytic"),
    ("microsoft-windows-certificateservicesclient-lifecycle-system/operational", "certificateservicesclient-lifecycle-system"),
    ("microsoft-windows-smbclient/connectivity", "smbclient-connectivity"),
    ("microsoft-windows-powershell/operational", "powershell"),
    ("powershellcore/operational", "powershell"),
    ("windows powershell", "powershell-classic"),
    ("microsoft-windows-sysmon/operational", "sysmon"),
    ("microsoft-windows-windows defender/operational", "windefend"),
    ("microsoft-windows-taskscheduler/operational", "taskscheduler"),
    ("microsoft-windows-bits-client/operational", "bits-client"),
    ("microsoft-windows-dns-client/operational", "dns-client"),
    ("microsoft-windows-dns client events/operational", "dns-client"),
    ("microsoft-windows-wmi-activity/operational", "wmi"),
    ("microsoft-windows-terminalservices-localsessionmanager/operational", "terminalservices-localsessionmanager"),
    ("microsoft-windows-codeintegrity/operational", "codeintegrity-operational"),
    ("microsoft-windows-applocker/exe and dll", "applocker"),
    ("microsoft-windows-applocker/msi and script", "applocker"),
    ("microsoft-windows-applocker/packaged app-deployment", "applocker"),
    ("microsoft-windows-applocker/packaged app-execution", "applocker"),
    ("microsoft-windows-smbclient/security", "smbclient-security"),
    ("microsoft-windows-ntlm/operational", "ntlm"),
    ("directory service", "directory-service"),
    ("dns server", "dns-server"),
    ("microsoft-windows-windows firewall with advanced security/firewall", "firewall-as"),
    ("microsoft-windows-appxdeploymentserver/operational", "appxdeployment-server"),
    ("msexchange management", "msexchange-management"),
    ("microsoft-iis-configuration/operational", "iis-configuration"),
    ("microsoft-windows-security-mitigations/kernelmode", "security-mitigations"),
    ("microsoft-windows-security-mitigations/usermode", "security-mitigations"),
    ("microsoft-windows-security-mitigations/kernel mode", "security-mitigations"),
    ("microsoft-windows-security-mitigations/user mode", "security-mitigations"),
    ("microsoft-windows-shell-core/operational", "shell-core"),
    ("microsoft-windows-driverframeworks-usermode/operational", "driver-framework"),
    ("openssh/operational", "openssh"),
    ("microsoft-windows-appxpackaging/operational", "appxpackaging-om"),
    ("microsoft-windows-appmodel-runtime/admin", "appmodel-runtime"),
    ("microsoft-windows-capi2/operational", "capi2"),
    ("microsoft-servicebus-client", "microsoft-servicebus-client"),
    ("microsoft-servicebus-client/admin", "microsoft-servicebus-client"),
    ("microsoft-servicebus-client/operational", "microsoft-servicebus-client"),
    ("microsoft-windows-diagnosis-scripted/operational", "diagnosis-scripted"),
    ("microsoft-windows-ldap-client/debug", "ldap"),
    ("microsoft-windows-lsa/operational", "lsa-server"),
    ("microsoft-windows-smbserver/connectivity", "smbserver-connectivity"),
    ("microsoft-windows-dhcp-server/operational", "dhcp"),
    ("microsoft-windows-bitlocker/bitlocker management", "bitlocker"),
    ("microsoft-windows-vhdmp/operational", "vhdmp"),
    ("microsoft-windows-kernel-shimengine/operational", "kernel-shimengine"),
    ("microsoft-windows-kernel-shimengine/diagnostic", "kernel-shimengine"),
    ("microsoft-windows-application-experience/program-telemetry", "application-experience"),
    ("microsoft-windows-application-experience/program-compatibility-assistant", "application-experience"),
    ("microsoft-windows-ntfs/operational", "ntfs"),
    ("microsoft-windows-hyper-v-worker", "hyper-v-worker"),
    ("microsoft-windows-kernel-eventtracing", "kernel-event-tracing"),
    ("microsoft-windows-sense/operational", "sense"),
];

pub type Triple = (Option<&'static str>, Option<&'static str>, Option<&'static str>);

/// Application and web-server error logs SigmaHQ writes keyword rules for
pub const APP_LOGS: &[Triple] = &[
    (None, None, Some("apache")), (None, None, Some("nginx")), (Some("django"), Some("application"), None), (Some("jvm"), Some("application"), None),
    (Some("nodejs"), Some("application"), None), (Some("ruby_on_rails"), Some("application"), None), (Some("spring"), Some("application"), None),
    (Some("sql"), Some("application"), None), (Some("velocity"), Some("application"), None),
];

/// Appliance logs SigmaHQ writes exploit-indicator keyword rules for
pub const DEVICE_INDICATORS: &[Triple] = &[
    (Some("cisco"), None, Some("bgp")), (Some("cisco"), None, Some("ldp")), (Some("cisco"), None, Some("syslog")),
    (Some("fortios"), None, Some("sslvpnd")), (Some("huawei"), None, Some("bgp")), (Some("juniper"), None, Some("bgp")),
    (Some("paloalto"), Some("appliance"), Some("globalprotect")),
];
