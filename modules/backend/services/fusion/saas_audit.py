"""SaaS and sign-in products (Okta, Auth0, GitHub, Slack, Snowflake, ...): what happened, under one set of names.

One event has another spelling in each export: actor.alternateId (API, CSV), actor_alternateId_s
(Log Analytics), okta.actor.alternate_id (Elastic), data.actor... (a webhook). fields() reads them all
as "actoralternateid". facts() gives a row of a known product
- saas.<that name> for each of its fields, a list of objects as the lists of their values
  (saas.targettype), which is what the rules in config/sigma-saas read,
- intact.saas (the product), intact.event / actor / object / ip / ok, and for a sign-in intact.sign_in
  (ok / fail) with intact.mfa,
- the names the installed SigmaHQ and Splunk rules read (_OLD_NAMES).
Facts, never a verdict: levels live in the rules. For the match only: the row stays as it is.
"""
from __future__ import annotations

import functools
import re

from .cloud_audit import _list, _outcome

_TYPE_MARK = re.compile(r"(?<=[A-Za-z0-9])_[sdbgt]$")       # Log Analytics: a custom column's type after its name
_UTC_MARK = re.compile(r"\s*\[UTC\]$", re.I)                # ... and its CSV export
# What a transport puts around the event. (Not "source" or "result": Ping has fields of these names.)
_ENVELOPE = {"_source", "json", "data", "detail", "event", "body", "attributes", "payload", "message_info"}
# Elastic puts the product's own fields under its name and the kind of log: auth0.logs.data.type
_ELASTIC = {"auth0", "jumpcloud", "ping_one", "ping_federate", "cisco_duo", "keycloak", "okta", "github", "slack", "salesforce", "snowflake"}
_KIND = _ENVELOPE | {"logs", "audit", "auth", "admin", "activity", "events", "setup_audit_trail", "login"}



@functools.lru_cache(100_000)
def _name(key):
    """(letters and digits in lower case, without the envelope and the type mark; number of parts, 0 for
    the product's own field in Elastic, which stands beside Elastic's own event.type)"""
    parts = [_TYPE_MARK.sub("", p) for p in _UTC_MARK.sub("", str(key)).split(".")]
    n, around = len(parts), _ENVELOPE
    if n > 1 and parts[0].lower() in _ELASTIC:
        parts.pop(0)
        n, around = 0, _KIND
    while len(parts) > 1 and parts[0].lower() in around:
        parts.pop(0)
    return re.sub(r"[^a-z0-9]", "", "".join(parts).lower()), n


# Microsoft's name in OktaV2_CL: Okta's own
_RENAMED = {"eventoriginaltype": "eventtype", "originaloutcomeresult": "outcomeresult", "eventoriginalresultdetails": "outcomereason", "originalactoralternateid": "actoralternateid",
            "actorsessionid": "authenticationcontextexternalsessionid", "srcipaddr": "clientipaddress", "srcdvcos": "clientuseragentos", "srcgeocountry": "clientgeographicalcontextcountry",
            "httpuseragent": "clientuseragentrawuseragent", "eventmessage": "displaymessage", "originaltarget": "target"}


def fields(row) -> dict:
    """{name: value} of the cells that are not empty; of two with one name, the one with the shorter path"""
    out, depth = {}, {}
    for k, v in row.items():
        if v in (None, "", "null"):
            continue
        n, d = _name(k)
        if n not in out or d < depth[n]:
            out[n], depth[n] = v, d
    if "eventoriginaltype" in out:
        for theirs, name in _RENAMED.items():
            if theirs in out:
                out.setdefault(name, out[theirs])
        out["eventtype"] = out["eventoriginaltype"]
        for n in [n for n in out if n.startswith("debugdata")]:
            out["debugcontextdebugdata" + n[9:]] = out[n]
    return out


_AUTH0_TYPE = re.compile(r"f|fp|fu|fc|s|w|du|slo|flo|ss|fs|sapi|fapi|scoa|fcoa|s?e?acft|[sf]e[a-z]{2,6}ft|[sf]c[a-z]{1,4}|"
                         r"(gd|limit|pwd|signup_pwd|reset_pwd|mgmt_api|api|mfar?)(_[a-z_]+)?|depnote|ssa|fsa|sv|fv|sd|fd|ublkdu")
# product: (all of these fields, one of these)
_PRODUCTS = (
    ("keycloak", ("type", "realmid"), ("clientid", "userid", "ipaddress", "error", "sessionid")),
    ("keycloak", ("operationtype", "resourcetype", "resourcepath"), ("realmid", "authdetailsuserid", "authdetailsipaddress", "authipaddress", "authuserid")),
    ("pingone", ("actiontype", "resultstatus"), ("recordedat", "actorsuserid", "actorsusername", "actorsclientid", "correlationid")),
    ("pingfederate", ("pingevent",), ("pingevent",)),
    ("duo", ("action", "username"), ("isotimestamp", "actionlabel")),
    ("duo", ("actionname", "activityid"), ("activityid",)),
    ("duo", ("factor", "result"), ("txid", "accessdeviceip", "accessip", "applicationname", "integration", "authdevicename")),
    ("jumpcloud", ("eventtype",), ("initiatedbytype", "initiatedbyid", "initiatedbyemail", "initiatedbyusername")),
    ("jumpcloud", ("eventtype", "service", "organization"), ("timestamp", "id")),
    ("azure_devops", ("actorupn", "actionid"), ("scopedisplayname", "authenticationmechanism", "area")),
    ("azure_devops", ("actorupn", "operationname", "scopedisplayname"), ("authenticationmechanism", "area")),
    ("gitlab", ("authorid", "entitytype"), ("eventname", "detailscustommessage", "change", "targetdetails", "createdat")),
    ("gitlab", ("controller", "path", "params"), ("remoteip", "format", "metacallerid")),
    ("vault", ("requestpath", "requestoperation"), ("requestremoteaddress", "authpolicies", "authdisplayname", "requestclienttoken")),
    ("teleport", ("event", "code", "uid"), ("clustername", "user", "ei")),
    ("atlassian", ("action", "context", "actorname"), ("container", "location", "locationip", "actoremail")),
    ("atlassian", ("summary", "category", "remoteaddress"), ("authoraccountid", "authorkey", "authordisplayname", "objectitemname")),
    ("box", ("eventtype", "createdbytype"), ("createdbylogin", "createdbyname", "sourceitemname")),
    ("dropbox", ("eventtypetag",), ("actortag", "actorusertag", "eventcategorytag")),
    ("onepassword", ("itemuuid", "vaultuuid"), ("useremail", "clientappname")),
    ("onepassword", ("action", "objecttype", "objectuuid"), ("actoruuid", "actordetailsemail")),
    ("onepassword", ("category", "type", "targetuseremail"), ("clientappname", "sessionuuid")),
    ("bitwarden", ("type", "actinguserid"), ("ipaddress", "device", "object")),
    ("onelogin", ("eventtypeid",), ("actorusername", "actoruserid", "ipaddr", "username")),
    ("databricks", ("servicename", "actionname"), ("useridentityemail", "auditlevel", "responsestatuscode")),
    ("mongodb_atlas", ("eventtypename",), ("orgid", "groupid", "isglobaladmin", "remoteaddress")),
    ("openai", ("type", "effectiveat"), ("actortype",)),
    ("anthropic", ("type", "organizationid", "actortype"), ("actoremailaddress", "actoruserid", "actoripaddress")),
    ("notion", ("type", "workspaceid", "actortype"), ("actorpersonemail", "actorid")),
    ("zoom", ("operator", "operationdetail"), ("categorytype", "action")),
    ("zendesk", ("action", "sourcetype", "sourcelabel"), ("changedescription", "actionlabel", "actorname")),
    ("tailscale", ("action", "targettype", "actorloginname"), ("eventgroupid", "origin", "targetproperty")),
    ("asana", ("eventtype", "eventcategory"), ("contextcontexttype", "resourceresourcetype", "actoractortype")),
    ("wiz", ("action", "requestid", "sourceip", "status"), ("actionparametersselection", "actionparametersinputid", "serviceaccountid")),
    ("crowdstrike_audit", ("operationname", "servicename"), ("metadataeventtype", "auditkeyvalues", "metadatacustomeridstring")),
    ("zscaler", ("auditlogtype", "category", "action"), ("adminid", "interface")),
    ("tines", ("operationname", "tenantid", "requestip"), ("useremail", "username")),
    ("netskope", ("auditlogevent",), ("severitylevel", "supportingdatadatatype", "user")),
    ("carbonblack_audit", ("loginname", "orgname", "description"), ("flagged", "clientip", "verbose")),
    ("sublime", ("createdbyemailaddress", "type", "requestpath"), ("requestmethod",)),
    ("snyk", ("event", "groupid"), ("orgid", "userid", "created")),
    ("oracle_cloud", ("eventname", "identityprincipalname"), ("compartmentname", "compartmentid", "identityipaddress")),
    ("alibaba_cloud", ("eventname", "servicename", "eventrw"), ("useridentitytype", "useridentityusername", "sourceipaddress")),
    ("circleci", ("action", "occurredat"), ("actorname", "actortype", "requestipaddress")),
    ("terraform_cloud", ("resourcetype", "resourceaction", "authtype"), ("authdescription", "authaccessorid", "resourceid")),
    ("docker_hub", ("account", "action", "actor"), ("name", "timestamp")),
    ("pingid", ("actors", "resources", "recorded"), ("resultstatus", "resultmessage")),
    ("gmail", ("rfc2822messageid",), ("nummessageattachments", "sourceaddress", "flattenedtriggeredrulesinfo")),
    ("proofpoint", ("malwarescore", "phishscore"), ("impostorscore", "spamscore")),
    ("canary", ("incidentkey", "description"), ("canaryid", "alerttype", "canaryname")),
    ("push_security", ("object", "newapptype"), ("newbrowser", "newemployeeemail")),
    ("okta", ("eventtype",), ("actoralternateid", "outcomeresult", "legacyeventtype")),
    ("github", ("action",), ("org", "repo", "business", "repository", "actorid", "documentid")),
    ("github_webhook", ("repositoryfullname",), ("senderlogin", "pushername")),
    ("slack", ("action", "contextlocationid"), ("actoruseremail", "actorusername", "actortype")),      # a row without an entity
    ("slack", ("action", "entitytype"), ("actortype", "actorusername", "actoruseremail", "contextlocationid", "contextipaddress")),
    ("salesforce", ("action", "section"), ("display", "delegateuser", "createdbyid", "createddate", "sourcenamespaceprefix")),
    ("salesforce", ("action", "display"), ("delegateuser", "createdbyid", "createddate")),
    ("salesforce", ("logintype", "status"), ("loginurl", "sourceip", "loginid")),
    ("salesforce", ("eventtype", "organizationid"), ("useridderived", "requestid", "cputime")),
    ("salesforce", ("eventidentifier",), ("policyoutcome", "loginkey", "sessionkey", "evaluationtime")),
    ("snowflake", ("querytext",), ("querytype", "executionstatus", "rolename", "warehousename")),
    ("snowflake", ("eventtype", "clientip", "issuccess"), ("reportedclienttype", "firstauthenticationfactor", "username")),
    ("auth0", ("type",), ("logid", "clientid", "clientname", "connection", "connectionid", "strategy", "classification")),
)
# Where the two names are common ones: what the value must look like
_LOOKS = {("keycloak", "type"): r"[A-Z][A-Z_]+", ("github", "action"): r"[a-z0-9_]+\.[a-z0-9_]+",
          ("teleport", "code"): r"(?i)T[A-Z0-9]{3,6}[IWE]",
          ("atlassian", "action"): r"[a-z_]+",
          ("docker_hub", "action"): r"[a-z_]+(\.[a-z_]+)+",
          ("snyk", "event"): r"[a-z_]+(\.[a-z_]+)+",
          ("openai", "type"): r"[a-z_]+(\.[a-z_]+)+",
          ("anthropic", "type"): r"[a-z_]+",
          ("notion", "type"): r"[a-z_]+(\.[a-z_]+)+",
          ("bitwarden", "type"): r"\d{4}|[A-Z][A-Za-z_]+"}
# product: {our name: the name that the installed rules read}
_OLD_NAMES = {
    "duo": {"eventtype": "event_type", "reason": "reason", "result": "result", "action": "action"},
    "okta": {"eventtype": "eventType", "outcomeresult": "outcome.result", "outcomereason": "outcome.reason", "actoralternateid": "actor.alternateId", "targetdisplayname": "target.displayName",
             "displaymessage": "displayMessage", "legacyeventtype": "legacyEventType", "securitycontextisproxy": "securityContext.isProxy",
             "debugcontextdebugdatarequesturi": "debugContext.debugData.requestUri", "debugcontextdebugdatabehaviors": "debugContext.debugData.behaviors",
             "debugcontextdebugdatalogonlysecuritydata": "debugContext.debugData.logOnlySecurityData", "debugcontextdebugdatafactor": "debugContext.debugData.factor"},
    "github": {"action": "action", "reason": "reason"},
}


def product_of(f, empty=()):
    """`empty`: the columns of the export that have no value in this row; they name the product too"""
    for p, every, one in _PRODUCTS:
        if all(n in f for n in every) and any(n in f or n in empty for n in one):
            if p == "auth0" and not ("logid" in f and "date" in f and "time" not in f or _AUTH0_TYPE.fullmatch(str(f["type"]))):
                continue
            if any((p, n) in _LOOKS and not re.fullmatch(_LOOKS[p, n], str(f[n])) for n in every):
                continue
            return p
    return ""


def _flat_items(v, pre, out, depth=0):
    """[{"type": "USER", "x": {"id": 1}}] -> out[pre + "type"] = ["USER"], out[pre + "xid"] = [1]"""
    for it in _list(v) if depth == 0 else [v]:
        for k, x in it.items():
            n = pre + re.sub(r"[^a-z0-9]", "", str(k).lower())
            if isinstance(x, dict) and depth < 3:
                _flat_items(x, n, out, depth + 1)
            elif x not in (None, "") and not isinstance(x, (dict, list)):
                out.setdefault(n, []).append(x)


def _first(f, *names):
    for n in names:
        v = f.get(n)
        if isinstance(v, list):
            v = v[0] if v else None
        if v not in (None, ""):
            return str(v)
    return ""


def _named(v, kind):
    """The name of the first object of this type in a list of objects"""
    return next((str(x.get("name") or x.get("id") or "") for x in _list(v) if str(x.get("type")).upper() == kind), "")


# A PingFederate audit.log line: time| tracking id| event| subject| ip| app| connection| protocol| host| role| status| adapter| description| ms
_PING_LINE = re.compile(r"^[^|]*\|\s*(tid:[^|]*)?\|\s*([A-Za-z_]+)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|"
                        r"\s*(success|failure|inprogress|in progress)\s*\|([^|]*)\|([^|]*)", re.I)


def ping_line(text) -> dict:
    m = _PING_LINE.match(text) if text.count("|") >= 11 else None
    if not m:
        return {}
    return {k: v.strip() for k, v in zip(("pingEvent", "subject", "ip", "app", "connectionId", "protocol", "host", "role", "status", "adapterId", "description"),
                                         m.groups()[1:]) if v.strip()}


# -- one function per product: (event, actor, object, ip, ok, sign-in: ok / fail / "", second factor?) ----------
_KC_STEP = {"expired_code", "cookie_not_found", "session_expired", "already_logged_in", "rejected_by_user", "invalid_redirect_uri",
            "client_not_found", "client_disabled", "invalid_code", "login_required", "interaction_required", "invalid_request"}


def _keycloak(f):
    if "operationtype" in f:
        ok = "false" if "error" in f else "true"
        return (f"{f['resourcetype']}.{f['operationtype']}", _first(f, "authdetailsusername", "authdetailsuserid", "authusername", "authuserid"),
                _first(f, "representationusername", "representationclientid", "representationname", "resourcepath"),
                _first(f, "authdetailsipaddress", "authipaddress"), ok, "", False)
    e, err = str(f["type"]), _first(f, "error")
    cred = _first(f, "detailscredentialtype", "detailsjsoncredentialtype")
    sign = "ok" if e == "LOGIN" else "fail" if e == "LOGIN_ERROR" and err not in _KC_STEP else ""
    return (e, _first(f, "detailsusername", "detailsjsonusername", "username", "userid"), _first(f, "clientid"), _first(f, "ipaddress"),
            "false" if e.endswith("_ERROR") else "true", sign, bool(re.search(r"otp|webauthn|recovery", cred)))


def _pingone(f):
    e = str(f["actiontype"]).upper()
    good = bool(re.search(r"[._](ALLOWED|SUCCEEDED|SUCCESS)$", e))
    sign = ("ok" if good else "fail") if re.match(r"(USER\.ACCESS|PASSWORD\.CHECK|OTP\.CHECK|[A-Z_]*AUTHENTICATION\.[A-Z_]*)[._](ALLOWED|SUCCEEDED|SUCCESS|DENIED|FAILED|INVALID)$", e) else ""
    who = _first(f, "actorsusername", "actorsuserid")
    user = _named(f.get("resources"), "USER")
    return (e, who or (user if sign else "") or _first(f, "actorsclientname", "actorsclientid"), user or _first(f, "resourcesname", "resourcesid"),
            _first(f, "sourceipaddress", "actorsuseripaddress", "ipaddress"), _outcome(f.get("resultstatus")), sign, e.startswith(("OTP.", "MFA", "PUSH")))


def _pingfederate(f):
    e, st = str(f["pingevent"]), _first(f, "status").lower()
    sign = ("ok" if st == "success" else "fail" if st == "failure" else "") if e.upper() in ("AUTHN_ATTEMPT", "SSO", "OAUTH", "STS") else ""
    return e, _first(f, "subject"), _first(f, "app", "connectionid"), _first(f, "ip"), _outcome(st), sign, False


# The second factor was refused. (denied_by_policy, user_disabled, ...: the sign-in was.)
_DUO_FACTOR = re.compile(r"user_mistake|user_cancelled|no_response|call_timed_out|invalid_passcode|marked_fraud|anomalous_push|verification_code|"
                         r"invalid_(device|management)|factor_restricted|no_keys_pressed|bypass", re.I)


def _duo(f):
    if "factor" not in f:                                  # the administrator log, the activity log
        return (_first(f, "action", "actionname"), _first(f, "username", "actorname"), _first(f, "object", "targetname"), _first(f, "accessdeviceip", "ip"),
                "false" if re.search(r"error|fail|lockout", _first(f, "action", "actionname")) else "true", "", False)
    res, why = str(f["result"]).lower(), _first(f, "reason")
    return ("authentication", _first(f, "username", "user", "email"), _first(f, "applicationname", "integration", "application"), _first(f, "accessdeviceip", "accessip", "ip"),
            "true" if res == "success" else "false", "ok" if res == "success" else "fail",
            not why or res == "success" or bool(_DUO_FACTOR.search(why.replace(" ", "_"))))


def _jumpcloud(f):
    e, ok = str(f["eventtype"]), _outcome(f.get("success"), f.get("ssotokensuccess"))
    sign = ("ok" if ok == "true" else "fail") if re.fullmatch(r"(user|admin)_login_attempt|sso_auth|ldap_bind|radius_auth(_attempt)?|login_attempt|user_mfa\w*|push_\w+", e) \
        and ("success" in f or "ssotokensuccess" in f) else ""
    return (e, _first(f, *(("username", "initiatedbyusername", "initiatedbyemail") if sign else ("initiatedbyemail", "initiatedbyusername", "initiatedbyid"))),
            _first(f, "resourceusername", "resourceemail", "resourcename", "applicationname", "resourceid", "systemhostname"), _first(f, "clientip", "srcip"),
            ok, sign, bool(re.search(r"mfa|push|totp|webauthn", e + " " + _first(f, "errormessage"), re.I)))


def _auth0(f):
    t = str(f["type"])
    said = _first(f, "description")
    if t in ("sapi", "fapi", "mgmt_api_read"):                # the administration API: the description names the act
        code = _first(f, "detailsresponsestatuscode")
        who = _first(f, "detailsrequestauthuseremail", "detailsrequestauthusername", "username", "userid", "clientname", "clientid")
        return said or t, who, _first(f, "detailsresponsebodyname", "detailsrequestbodyname", "detailsrequestpath"), _first(f, "ip", "detailsrequestip"), \
            "false" if t == "fapi" or code[:1] in ("4", "5") else "true", "", False
    mfa = t.startswith(("gd_auth", "gd_otp", "gd_recovery"))
    # f is also a wrong setting of the application (a callback address): no failed sign-in of a person.
    fail = t in ("fp", "fu", "fepft", "fercft", "fcoa", "pwd_leak", "gd_auth_failed", "gd_auth_rejected", "gd_auth_fail_email_verification", "gd_recovery_failed") \
        or t == "f" and bool(_first(f, "username"))
    sign = "ok" if t in ("s", "scoa", "sepft", "gd_auth_succeed", "gd_recovery_succeed") else "fail" if fail else ""
    return (t, _first(f, "username", "detailsauthenticatorusername", "userid", "detailsuserid"), _first(f, "clientname", "clientid"), _first(f, "ip"),
            "false" if fail or t[:1] == "f" or t.startswith("limit") else "true", sign, mfa)


def _snowflake(f):
    if "querytext" in f:
        return (_first(f, "querytype"), _first(f, "username"), _first(f, "databasename", "rolename"), "", _good(_first(f, "executionstatus")), "", False)
    ok = _good(_first(f, "issuccess"))
    return ("LOGIN", _first(f, "username"), _first(f, "reportedclienttype"), _first(f, "clientip"), ok, "ok" if ok == "true" else "fail", "secondauthenticationfactor" in f)


def _good(v):
    return "false" if re.match(r"(?i)(fail|error|deny|denied|forbid|unauth|false|no$|invalid|block|reject|incident)", v) else "true"


# The other products say it in one field each: event, actor, object, address, result; a good sign-in, a bad one (the event and the result, "x|y")
_SAYS = {
    "okta": (("eventtype",), ("actoralternateid", "actordisplayname", "actorid"), ("targetdisplayname", "targetalternateid"), ("clientipaddress", "clientip"), ("outcomeresult",),
             r"user\.(session\.start|authentication\.auth_via_(mfa|radius))\|(SUCCESS|ALLOW)", r"user\.(session\.start|authentication\.auth_via_(mfa|radius))\|(FAILURE|DENY)|user\.mfa\.okta_verify\.deny_push.*"),
    "github": (("action",), ("actor", "username", "user"), ("repo", "repository", "org", "business"), ("actorip", "clientip", "sourceip"), (), "", r"user\.failed_login.*"),
    "github_webhook": (("action", "ref"), ("senderlogin", "pushername"), ("repositoryfullname",), (), (), "", ""),
    "slack": (("action",), ("actoruseremail", "actorusername", "actoruserid"), ("entityusername", "entityfilename", "entitychannelname", "entityappname", "entityworkspacename", "entityid"),
              ("contextipaddress", "sourceip"), (), r"user_login\|.*", r"user_login_failed\|.*"),
    "salesforce": (("eventtype", "action", "eventname", "logintype"), ("username", "createdbyusername", "createdbyname", "createdby", "user", "useridderived", "userid"),
                   ("queriedentities", "entityname", "reportid", "delegateuser", "application"), ("sourceip", "clientip"), ("status", "loginstatus"),
                   r"[^|]*(application|login|sso|remote access|oauth|api)[^|]*\|(success|login_no_error)", r"[^|]*(application|login|sso|remote access|oauth|api)[^|]*\|.*(invalid|fail|lock|restricted|error).*"),
    "azure_devops": (("actionid", "operationname"), ("actorupn",), ("projectname", "scopedisplayname"), ("ipaddress",), (), "", ""),
    "gitlab": (("eventname", "eventtype", "detailscustommessage", "custommessage", "change", "controller"), ("authorname", "detailsauthorname", "authorid", "username"), ("targetdetails", "detailstargetdetails", "entitypath", "detailsentitypath", "path"), ("ipaddress", "detailsipaddress", "remoteip"), (), "", ""),
    "vault": (("requestoperation",), ("authdisplayname",), ("requestpath",), ("requestremoteaddress",), (), "", ""),
    "teleport": (("event",), ("user",), ("name", "login", "serverhostname", "clustername"), (), ("success",), r"user\.login\|true", r"(user\.login|auth)\|false"),
    "atlassian": (("action", "summary"), ("actoremail", "actorname", "authordisplayname", "authoraccountid", "authorkey"), ("contextattributesemail", "objectitemname", "affectedobjectname", "containerattributessitename"), ("locationip", "remoteaddress"), (), "", ""),
    "box": (("eventtype",), ("createdbylogin", "createdbyname"), ("sourceitemname", "sourcelogin", "sourcename"), ("ipaddress",), (), r"LOGIN\|.*", r"FAILED_LOGIN\|.*"),
    "dropbox": (("eventtypetag",), ("actoruseremail", "actoradminemail"), ("contextemail", "assetsdisplayname"), ("origingeolocationipaddress",), (), r"login_success\|.*", r"login_fail\|.*"),
    "onepassword": (("action", "category"), ("useremail", "actordetailsemail", "targetuseremail"), ("itemuuid", "objectuuid"), ("clientipaddress", "sessionip"), ("type",), r"success\|.*", r"(credentials|mfa|sso|user)_failed\|.*"),
    "bitwarden": (("type",), ("actinguserid",), ("itemid", "collectionid", "policyid", "memberid"), ("ipaddress",), (), r"1000\|.*", r"100[56]\|.*"),
    "onelogin": (("eventtypeid",), ("actorusername", "username"), ("username", "appname", "rolename"), ("ipaddr",), (), r"5\|.*", r"6\|.*"),
    "databricks": (("actionname",), ("useridentityemail",), ("requestparamstargetusername", "requestparamsname", "servicename"), ("sourceipaddress",), ("responsestatuscode",), r"(aadBrowserLogin|samlLogin|oidcBrowserLogin|login)\|200", r"(aadBrowserLogin|samlLogin|oidcBrowserLogin|login)\|40[013]"),
    "mongodb_atlas": (("eventtypename",), ("username",), ("targetusername", "clustername", "whitelistentry", "orgid"), ("remoteaddress",), (), "", ""),
    "openai": (("type",), ("actorsessionuseremail", "actorapikeyuseremail", "actorapikeyserviceaccountid"), (), ("actorsessionipaddress",), (), r"login\.succeeded\|.*", r"login\.failed\|.*"),
    "anthropic": (("type",), ("actoremailaddress", "actoruserid", "actorapikeyid"), (), ("actoripaddress",), (), r"sso_login_succeeded\|.*", r"sso_login_failed\|.*"),
    "notion": (("type",), ("actorpersonemail", "actorid"), ("detailsmemberpersonemail", "detailsentitypersonemail", "detailstargetpageid"), ("ipaddress",), (), r"user\.login\|.*", ""),
    "zoom": (("action",), ("operator",), ("operationdetail",), (), (), "", ""),
    "zendesk": (("action",), ("actorname", "actorid"), ("sourcelabel",), ("ipaddress",), (), "", ""),
    "tailscale": (("action",), ("actorloginname",), ("targetname", "targetproperty"), (), (), "", ""),
    "asana": (("eventtype",), ("actoremail", "actorname"), ("resourcename",), ("contextclientipaddress",), (), r"user_login_succeeded\|.*", r"user_login_failed\|.*"),
    "wiz": (("action",), ("username", "serviceaccountname", "userid"), ("actionparametersinputid",), ("sourceip",), ("status",), r"Login\|SUCCESS", r"Login\|(FAILED|ACCESS_DENIED)"),
    "crowdstrike_audit": (("operationname",), ("userid",), ("servicename",), ("userip",), ("success",), r"(userAuthenticate|twoFactorAuthenticate|saml2Assert)\|true", r"(userAuthenticate|twoFactorAuthenticate|saml2Assert)\|false"),
    "zscaler": (("action",), ("adminid",), ("resource", "preactionname", "category"), ("clientip",), ("result",), r"SIGN_IN\|SUCCESS", r"SIGN_IN\|FAILURE"),
    "tines": (("operationname",), ("useremail", "username"), (), ("requestip",), (), r"Login\|.*", ""),
    "netskope": (("auditlogevent",), ("user",), (), (), (), r"Login Successful\|.*", r"Login Failed\|.*"),
    "carbonblack_audit": (("description",), ("loginname",), ("requesturl",), ("clientip",), (), "", ""),
    "sublime": (("type",), ("createdbyemailaddress",), ("requestpath",), ("requestip",), (), "", ""),
    "snyk": (("event",), ("userid",), ("contentname", "contentemail", "contentorgname", "orgid"), (), (), "", ""),
    "oracle_cloud": (("eventname",), ("identityprincipalname",), ("resourcename", "compartmentname"), ("identityipaddress",), ("responsestatus",), "", ""),
    "alibaba_cloud": (("eventname",), ("useridentityusername", "useridentityaccesskeyid", "useridentitytype"), ("servicename",), ("sourceipaddress",), ("errorcode",), r"ConsoleSignin\|", r"ConsoleSignin\|.+"),
    "circleci": (("action",), ("actorname", "actorid"), ("targetname",), ("requestipaddress",), ("success",), "", ""),
    "terraform_cloud": (("resourceaction",), ("authdescription", "authaccessorid"), ("resourcetype", "resourceid"), (), (), "", ""),
    "docker_hub": (("action",), ("actor",), ("name",), (), (), "", ""),
    "pingid": (("resultmessage",), ("actorsname",), ("resourcesdevicemodel", "resourcesuseragent"), ("resourcesipaddress",), ("resultstatus",), "", ""),
    "gmail": (("actiontype",), ("sourceaddress",), ("subject",), ("connectioninfoclientip",), (), "", ""),
    "proofpoint": (("quarantinefolder", "quarantinerule"), ("recipient", "toaddresses"), ("sender", "fromaddress"), ("senderip",), (), "", ""),
    "canary": (("description",), (), ("canaryname", "canarytoken"), (), (), "", ""),
    "push_security": (("object",), ("newemployeeemail", "newemail"), ("newapptype",), ("newsourceipaddress",), (), "", ""),
}


def _says(p, f):
    event, who, what, ip, result, good, bad = _SAYS[p]
    e, res = _first(f, *event), _first(f, *result)
    both = f"{e}|{res}"
    sign = "ok" if good and re.fullmatch(good, both, re.I) else "fail" if bad and re.fullmatch(bad, both, re.I) else ""
    return (e, _first(f, *who), _first(f, *what), _first(f, *ip), "false" if sign == "fail" else _good(res), sign,
            bool(re.search(r"(?i)mfa|push", both)) and _first(f, "debugcontextdebugdatafactor") != "PASSWORD_AS_FACTOR")


_READ = {"keycloak": _keycloak, "pingone": _pingone, "pingfederate": _pingfederate, "duo": _duo, "jumpcloud": _jumpcloud, "auth0": _auth0, "snowflake": _snowflake}


def facts(row) -> dict:
    """The saas.* and intact.* fields of a row of a known product, {} for any other row."""
    f = fields(row)
    if "entityentitytype" in f:
        f.setdefault("entitytype", f["entityentitytype"])
    if "typeid" in f and "type" in f:                      # Elastic: "Failed login" is the type, its code is the id
        f["type"] = f["typeid"]
    if "event" in f and ("trackingid" in f and "status" in f or "ping_federate.audit.event" in row):
        f["pingevent"] = f["event"]
    if "pingevent" not in f and "PingFederate" in (f.get("cefdeviceproduct"), f.get("deviceproduct"), f.get("observerproduct")):
        for new, old in (("pingevent", ("cefdeviceeventclassid", "deviceeventclassid", "cefname", "name")), ("subject", ("cefextensionsdestinationuserid", "duid", "duser", "destinationuserid", "destinationusername")),
                         ("ip", ("cefextensionssourceaddress", "src", "sourceip", "sourceaddress")), ("status", ("cefextensionsmessage", "msg", "message"))):
            got = _first(f, *old)
            if got:
                f[new] = got
    p = product_of(f, {_name(k)[0] for k, v in row.items() if v in (None, "")})
    if not p:
        return {}
    more = {}
    for n, v in f.items():
        if isinstance(v, list) or isinstance(v, str) and v[:1] == "[" and "{" in v[:20]:
            _flat_items(v, n, more)
    for n, v in more.items():
        f.setdefault(n, v)
    event, who, what, ip, ok, sign, mfa = _READ[p](f) if p in _READ else _says(p, f)
    out = {"intact.saas": p, "intact.event": event, "intact.actor": who, "intact.object": what, "intact.ip": ip, "intact.ok": ok, "intact.reason": _first(f, "outcomereason"),
           "intact.sign_in": sign, "intact.mfa": "true" if mfa else ""}
    out = {k: v for k, v in out.items() if v != ""}
    out.update((f"saas.{n}", v) for n, v in f.items())
    out.update((old, f[n]) for n, old in _OLD_NAMES.get(p, {}).items() if n in f and old not in row)
    return out


def who(n, ev):
    """The account, the address and the outcome of a sign-in under the names that the behaviour rules read
    (brute force, password spray, MFA fatigue): the product says them in words of its own ("fp")."""
    sign = ev.get("intact.sign_in")
    for k, f in (("user", "intact.actor"), ("src_ip", "intact.ip")):
        v = ev.get(f)
        if v and (sign or not n.get(k)) and (k == "user" or re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", v)):
            n[k] = v
    if sign:
        mfa = "MFA " if ev.get("intact.mfa") else ""
        n["action"] = f"{mfa}sign-in {'succeeded' if sign == 'ok' else 'failed'}"
