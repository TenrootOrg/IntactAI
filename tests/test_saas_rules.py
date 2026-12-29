"""SaaS and sign-in products (config/sigma-saas): each rule fires on its act, and stays quiet on the
ordinary act beside it; and each product's sign-ins reach the behaviour rules.

Before 2026-12-27 Auth0, JumpCloud, Ping and Keycloak had no profile, and their result was not read
("fp", success: false, PASSWORD.CHECK_FAILED): no password spray and no refused second factor was seen.
Every row here is made up.
"""
import json
import os
import re
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")

import yaml  # noqa: E402
from _engine import X, S, lib  # noqa: E402

BOB, IP = "bob@example.org", "203.0.113.9"
_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def at(n):
    return f"2026-12-20T10:{n // 60:02d}:{n % 60:02d}Z"


# -- Auth0, JumpCloud, PingOne, Duo, Keycloak --------------------------------------------------------------
def a0(type_, n=0, **more):
    return {"date": at(n), "type": type_, "client_id": "c1", "client_name": "Shop", "ip": IP, "log_id": f"9{n}", "user_agent": "x", **more}


def a0_api(said, method, path, body=None, answer=None, code=200):
    return a0("sapi", description=said, details={"request": {"method": method, "path": "/api/v2" + path, "channel": "https://manage.auth0.com/", "body": body if body is not None else {},
                                                             "auth": {"user": {"email": BOB}}}, "response": {"statusCode": code, "body": answer if answer is not None else {}}})


def jc(event, n=0, by="admin", **more):
    return {"timestamp": at(n), "event_type": event, "service": "directory", "organization": "o1", "initiated_by": {"type": by, "email": BOB}, "client_ip": IP, "success": True, "id": f"e{n}", **more}


def p1(action, n=0, *res, status="SUCCESS", who=BOB):
    return {"id": f"e{n}", "recordedAt": at(n), "action": {"type": action, "description": "x"}, "actors": {"client": {"id": "c", "name": "Console"}, **({"user": {"id": "u", "name": who}} if who else {})},
            "resources": [{"type": t, "id": i, "name": i} for t, i in res], "source": {"ipAddress": IP}, "result": {"status": status, "description": "x"}}


def duo(action, n=0, **said):
    return {"action": action, "description": json.dumps(said), "isotimestamp": at(n), "object": "eve", "timestamp": 1797760800 + n, "username": "Bob"}


def duo_activity(before, after):
    return {"ts": "2026-12-20T10:00:00.000000+00:00", "activity_id": "1", "action": {"name": "user_update"}, "actor": {"name": "ops", "type": "admin"},
            "target": {"name": "bob", "details": json.dumps({"uname": "bob", "status": after})}, "old_target": {"details": json.dumps({"uname": "bob", "status": before})}}


def duo_auth(result, reason, n=0, who="eve", factor="duo_push"):
    return {"event_type": "authentication", "factor": factor, "result": result, "reason": reason, "txid": f"t{n}", "isotimestamp": at(n), "user": {"name": who}, "application": {"name": "VPN"}, "access_device": {"ip": IP}}


def kc(event, n=0, client="shop", realm="corp", who="eve", error=None, **details):
    return {"time": 1797760800000 + n * 1000, "type": event, "realmId": realm, "clientId": client, "userId": None, "ipAddress": IP, **({"error": error} if error else {}), "details": {"username": who, **details}}


def kca(what, op, path="x", rep=None, realm="corp", n=0, **more):
    return {"time": 1797760800000 + n * 1000, "realmId": realm, "authDetails": {"realmId": "master", "clientId": "c", "userId": "adm", "ipAddress": IP}, "operationType": op, "resourceType": what,
            "resourcePath": path, **({"representation": json.dumps(rep)} if rep is not None else {}), **more}


# -- Microsoft 365 ------------------------------------------------------------------------------------------
def m365(op, n=0, workload="Exchange", who=BOB, params=None, **more):
    return {"CreationTime": f"2026-12-20T10:{n // 60:02d}:{n % 60:02d}", "Id": f"i{n}", "Operation": op, "OrganizationId": "o1", "RecordType": 1, "ResultStatus": "True", "UserKey": "k", "UserType": 0,
            "Workload": workload, "UserId": who, "ClientIP": IP, **({"Parameters": [{"Name": k, "Value": v} for k, v in params.items()]} if params else {}), **more}


def ex(op, n=0, who=BOB, **params):
    return m365(op, n, who=who, params=params)


def spo(op, n=0, name="plan.docx", **more):
    return {**m365(op, n, "SharePoint", UserAgent="Mozilla/5.0 (Windows NT 10.0) Chrome/120", **more), "RecordType": 6, "ObjectId": f"https://x.sharepoint.com/{n}/{name}", "SourceFileName": name}


def changed(op, name, new):
    return m365(op, workload="SharePoint", ModifiedProperties=[{"Name": name, "NewValue": new, "OldValue": ""}])


SYSTEM = "NT AUTHORITY\\SYSTEM (Microsoft.Exchange.Servicehost)"
ALL_FILES = [spo("FileDownloaded", i) for i in range(100)]

SHIELD, FACTORS = "/attack-protection/brute-force-protection", "/guardian/policies"
GRANT = {"audience": "https://t.eu.auth0.com/api/v2/", "client_id": "c2", "scope": ["read:users", "update:users"]}
# -- Okta, GitHub, Slack, Salesforce, Snowflake -------------------------------------------------------------
def okta(event, n=0, *targets, who=BOB, result="SUCCESS", reason=None, debug=None, os="Windows 10", country="France", session="102SessionA", **more):
    return {"actor": {"id": "00u1", "type": "User", "alternateId": who, "displayName": "Bob"}, "client": {"userAgent": {"rawUserAgent": "x", "os": os, "browser": "CHROME"}, "device": "Computer", "ipAddress": IP,
            "geographicalContext": {"city": "x", "country": country}}, "authenticationContext": {"externalSessionId": session}, "displayMessage": "x", "eventType": event, "outcome": {"result": result, "reason": reason},
            "published": at(n), "severity": "INFO", "debugContext": {"debugData": debug or {}}, "legacyEventType": "x", "uuid": f"u{n}", "version": "0", "target": list(targets), **more}


def app(name, **more):
    return {"id": "0oa" + name, "type": "AppInstance", "alternateId": name, "displayName": name, **more}


def gh(action, n=0, repo="acme/web", actor="bob", **more):
    return {"@timestamp": 1797760800000 + n * 1000, "_document_id": f"d{n}", "action": action, "actor": actor, "actor_ip": IP, "org": "acme", **({"repo": repo} if repo else {}), **more}


def slack(action, n=0, what="user", details=None, **entity):
    return {"id": f"s{n}", "date_create": 1797760800 + n, "action": action, "actor": {"type": "user", "user": {"id": "W1", "name": "Bob", "email": BOB}}, "entity": {"type": what, what: {"id": f"E{n}", "name": "x", **entity}},
            "context": {"location": {"type": "workspace", "id": "T1", "name": "acme"}, "ua": "x", "ip_address": IP}, "details": details or {}}


def sf(action, section, display, n=0, **more):
    return {"attributes": {"type": "SetupAuditTrail"}, "Action": action, "Section": section, "Display": display, "CreatedDate": at(n), "CreatedById": "0051", "CreatedBy": {"Username": BOB}, "DelegateUser": None, **more}


def sf_log(event, n=0, **more):
    return {"EVENT_TYPE": event, "TIMESTAMP": f"20261220100{n // 60}{n % 60:02d}.000", "REQUEST_ID": f"r{n}", "ORGANIZATION_ID": "00D1", "USER_ID": "0051", "USER_ID_DERIVED": "0051AAA", "CLIENT_IP": IP, **more}


def snow(text, n=0, kind="SELECT", ok=True):
    return {"QUERY_ID": f"q{n}", "QUERY_TEXT": text, "DATABASE_NAME": "PROD", "QUERY_TYPE": kind, "USER_NAME": "BOB", "ROLE_NAME": "SYSADMIN", "EXECUTION_STATUS": "SUCCESS" if ok else "FAIL", "START_TIME": at(n)}


def snow_in(who="BOB", n=0, ok=True, second=None, first="PASSWORD"):
    return {"EVENT_ID": n, "EVENT_TIMESTAMP": at(n), "EVENT_TYPE": "LOGIN", "USER_NAME": who, "CLIENT_IP": IP, "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI", "FIRST_AUTHENTICATION_FACTOR": first,
            "SECOND_AUTHENTICATION_FACTOR": second, "IS_SUCCESS": "YES" if ok else "NO", "ERROR_MESSAGE": None if ok else "INCORRECT_USERNAME_PASSWORD"}


# rule: (each row fires alone, or all together for a counted rule; none of these does)
RULES = {
    "Auth0 Attack Protection Turned Off": (
        [a0_api("Update Brute-force settings", "patch", SHIELD, {"enabled": False}, {"enabled": False})],
        [a0_api("Update Brute-force settings", "patch", SHIELD, {"enabled": True}, {"enabled": True, "shields": ["block"]}), a0_api("x", "patch", SHIELD, {"enabled": False}, code=403)]),
    "Auth0 Attack Protection Only Reports": (
        [a0_api("Update Suspicious IP Throttling settings", "patch", SHIELD, {}, {"enabled": True, "shields": ["admin_notification"]})],
        [a0_api("Update Suspicious IP Throttling settings", "patch", SHIELD, {}, {"enabled": True, "shields": ["admin_notification", "block"]})]),
    "Auth0 Bot Detection Turned Off": (
        [a0_api("Create or update the anomaly detection captcha", "put", "/anomaly/captchas", answer={"policy": "off"})],
        [a0_api("Create or update the anomaly detection captcha", "put", "/anomaly/captchas", answer={"policy": "high_risk", "password_reset_policy": "always_on"})]),
    "Auth0 Second Factor No Longer Required": (
        [a0_api("Set the Multi-factor Authentication policies", "put", FACTORS, [], [])],
        [a0_api("Set the Multi-factor Authentication policies", "put", FACTORS, ["all-applications"], ["all-applications"]), a0_api("Get policies", "get", FACTORS, [], [])]),
    "Auth0 Second Factor or Risk Check Turned Off": (
        [a0_api("Update a factor", "put", "/guardian/factors/otp", {"enabled": False}), a0_api("Updates risk assessment configs", "patch", "/risk-assessment/config", {"AfterAuthentication": False})],
        [a0_api("Update a factor", "put", "/guardian/factors/otp", {"enabled": True})]),
    "Auth0 Second Factor of a User Removed": (
        [a0_api("Delete a user's factor", "delete", "/users/auth0%7C1/multifactor/duo"), a0_api("Delete an enrollment", "delete", "/guardian/enrollments/dev_1")],
        [a0_api("Get a user", "get", "/users/auth0%7C1/authentication-methods"), a0_api("Delete a user", "delete", "/users/auth0%7C1")]),
    "Auth0 Sign-in Flow Changed": (
        [a0_api("Update trigger bindings", "patch", "/actions/triggers/post-login/bindings", {"bindings": []})], [a0_api("Get trigger bindings", "get", "/actions/triggers/post-login/bindings")]),
    "Auth0 Tenant Owner Invited": (
        [a0_api("Create tenant invitations for a given client", "post", "/tenants/invitations", {"roles": ["owner"]})], [a0_api("Create tenant invitations for a given client", "post", "/tenants/invitations", {"roles": ["viewer"]})]),
    "Auth0 Application Got Rights on the Management API": (
        [a0_api("Create client grant", "post", "/client-grants", GRANT)], [a0_api("Create client grant", "post", "/client-grants", {**GRANT, "scope": ["read:users"]}), a0_api("Create client grant", "post", "/client-grants", {**GRANT, "audience": "https://shop"})]),
    "Auth0 Log Stream Deleted or Stopped": (
        [a0_api("Delete log stream", "delete", "/log-streams/lst_1"), a0_api("Update a log stream", "patch", "/log-streams/lst_1", {"status": "paused"})],
        [a0_api("Update a log stream", "patch", "/log-streams/lst_1", {"name": "SIEM"}), a0_api("Create a log stream", "post", "/log-streams", {"name": "SIEM"})]),
    "Auth0 Refresh Token Used Twice": (
        [a0("ferrt", description="Unsuccessful Refresh Token exchange, reused refresh token detected")], [a0("ferrt", description="Unknown or invalid refresh token."), a0("sertft")]),
    "Auth0 Many Second Factor Requests to One User": (
        [a0("gd_send_pn", i * 20, user_name="eve") for i in range(10)], [a0("gd_send_pn", i * 20, user_name=f"u{i}") for i in range(10)]),
    "Auth0 One Telephone Number for the Second Factor of Many Users": (
        [a0("gd_enrollment_complete", i, user_name=f"u{i}", details={"authenticator": {"phone_number": "XXXX42"}}) for i in range(3)],
        [a0("gd_enrollment_complete", i, user_name=f"u{i}", details={"authenticator": {"phone_number": f"XXXX4{i}"}}) for i in range(3)]),
    "Auth0 Many Applications Registered From Outside": (
        [{**a0("sapi", i), "description": "Dynamic client registration"} for i in range(5)], [{**a0("sapi", i), "description": "Dynamic client registration"} for i in range(2)]),
    "JumpCloud Administrator Created": ([jc("admin_create")], [jc("user_create"), jc("admin_update")]),
    "JumpCloud Second Factor of an Administrator Removed": ([jc("admin_totp_disable")], [jc("admin_totp_finish_enrollment")]),
    "JumpCloud User Excluded From the Second Factor": (
        [jc("user_update", changes=[{"field": "mfa", "to": {"exclusion": True}, "from": {"exclusion": False}}])], [jc("user_update", changes=[{"field": "mfa", "to": {"exclusion": False}}]), jc("user_update", changes=[{"field": "email", "to": "x"}])]),
    "JumpCloud User Became Administrator of Computers": ([jc("user_admin_granted"), jc("user_group_admin_grant")], [jc("user_admin_revoked")]),
    "JumpCloud Sign-in Policy Deleted": ([jc("authnpolicy_delete")], [jc("authnpolicy_create")]),
    "JumpCloud Identity Source Added": ([jc("idsource_create")], [jc("idsource_update")]),
    "JumpCloud API Key of an Administrator Created or Changed": ([jc("admin_apikey_update")], [jc("admin_apikey_expired")]),
    "JumpCloud Command for Computers Created": ([jc("command_create")], [jc("command_delete")]),
    "JumpCloud Stored Passwords Exported": ([jc("passwordmanager_items_export", by="user")], [jc("passwordmanager_item_copy", by="user")]),
    "JumpCloud Many Disk Recovery Keys Read": (
        [jc("system_fde_key_decrypt", i, resource={"id": f"s{i}", "type": "system"}) for i in range(5)], [jc("system_fde_key_decrypt", i, resource={"id": "s1", "type": "system"}) for i in range(5)]),
    "JumpCloud Administrator Signed In Without a Second Factor": ([jc("admin_login_attempt", mfa=False)], [jc("admin_login_attempt", mfa=True), jc("admin_login_attempt", mfa=False, success=False), jc("user_login_attempt", mfa=False)]),
    "PingOne Administrator Role Given": ([p1("ROLE_ASSIGNMENT.CREATED", 0, ("USER", "eve"))], [p1("ROLE_ASSIGNMENT.DELETED"), p1("ROLE_ASSIGNMENT.CREATED", status="FAILURE")]),
    "PingOne Sign-on or Second Factor Policy Deleted": ([p1("DEVICE_AUTHENTICATION_POLICY.DELETED"), p1("RISK_POLICY_SET.DELETED")], [p1("DEVICE_AUTHENTICATION_POLICY.UPDATED"), p1("POLICY.CREATED")]),
    "PingOne Second Factor Device Removed": ([p1("DEVICE.DELETED")], [p1("DEVICE.CREATED")]),
    "PingOne Sign-in Request Reported as Fraud": ([p1("DEVICE.FRAUD_REPORTED")], [p1("DEVICE.LOCKED")]),
    "PingOne Log Subscription Deleted": ([p1("SUBSCRIPTION.DELETED")], [p1("SUBSCRIPTION.CREATED")]),
    "PingOne Identity Provider or Trusted Issuer Added": ([p1("IDENTITY_PROVIDER.CREATED")], [p1("IDENTITY_PROVIDER.UPDATED")]),
    "PingOne Script Added to a Sign-in Flow": ([p1("DAVINCI_FLOW.CUSTOM_JAVASCRIPT_ADDED")], [p1("DAVINCI_FLOW.DEPLOYED")]),
    "PingOne Secrets of Many Applications Read": ([p1("SECRET.READ", i, ("APPLICATION", f"a{i}")) for i in range(5)], [p1("SECRET.READ", i, ("APPLICATION", "a1")) for i in range(5)]),
    "PingOne Application Created": ([p1("APPLICATION.CREATED")], [p1("APPLICATION.UPDATED")]),
    "Duo Administrator Created": ([duo("admin_create")], [duo("admin_update"), duo("admin_login")]),
    "Duo User Can Sign In Without a Second Factor": ([duo("user_update", status="Bypass"), duo_activity("Active", "Bypass")], [duo("user_update", status="Active"), duo("user_update", email="x"), duo_activity("Bypass", "Active"), duo_activity("Bypass", "Bypass")]),
    "Duo Admin API Application Created": ([duo("integration_create", type="Admin API"), duo("integration_create", type="adminapi")], [duo("integration_create", type="UNIX Application")]),
    "Duo Application Secret Key Viewed": ([duo("integration_skey_view")], [duo("integration_update")]),
    "Duo Secret Keys of Many Applications Viewed": ([{**duo("integration_skey_view", i), "object": f"app{i}"} for i in range(5)], [duo("integration_skey_view", i) for i in range(5)]),
    "Duo Second Factor Rules for Administrators Weakened or Changed": (
        [duo("update_admin_factor_restrictions"), duo("admin_single_sign_on_update", enforcement_status="optional")], [duo("admin_single_sign_on_update", enforcement_status="required"), duo("admin_single_sign_on_update", name="x")]),
    "Duo Administrator Reported a Request as Fraud": ([duo("admin_2fa_error", error="Login request reported as fraudulent.")], [duo("admin_2fa_error", error="Login timed out.")]),
    "Duo Administrator Locked Out": ([duo("admin_lockout")], [duo("admin_login_error")]),
    "Duo Push From an Unusual Place Stopped": ([duo_auth("denied", "anomalous_push")], [duo_auth("success", "user_approved"), duo_auth("denied", "no_response")]),
    "Keycloak Administrator Became Another User": ([kca("USER", "ACTION", "users/u1/impersonation"), kc("IMPERSONATE", impersonator="admin")], [kca("USER", "ACTION", "users/u1/reset-password")]),
    "Keycloak Administrator Became Many Users": ([kca("USER", "ACTION", f"users/u{i}/impersonation", n=i) for i in range(3)], [kca("USER", "ACTION", "users/u1/impersonation", n=i) for i in range(3)]),
    "Keycloak Administrator Role Given": (
        [kca("REALM_ROLE_MAPPING", "CREATE", "users/u1/role-mappings/realm", [{"id": "1", "name": "admin"}]), kca("CLIENT_ROLE_MAPPING", "CREATE", "users/u1/role-mappings/clients/c", [{"id": "0", "name": "view-users"}, {"id": "1", "name": "realm-admin"}])],
        [kca("REALM_ROLE_MAPPING", "CREATE", "users/u1/role-mappings/realm", [{"id": "1", "name": "customer"}]), kca("REALM_ROLE_MAPPING", "DELETE", "users/u1/role-mappings/realm", [{"id": "1", "name": "admin"}])]),
    "Keycloak User Created in the Master Realm": ([kca("USER", "CREATE", "users/u1", {"username": "eve"}, realm="master")], [kca("USER", "CREATE", "users/u1", {"username": "eve"})]),
    "Keycloak Event Log Turned Off": (
        [kca("REALM", "UPDATE", "events/config", {"eventsEnabled": True, "adminEventsEnabled": False}), kca("REALM", "UPDATE", "events/config", {"eventsEnabled": False, "adminEventsEnabled": True})],
        [kca("REALM", "UPDATE", "events/config", {"eventsEnabled": True, "adminEventsEnabled": True}), kca("REALM", "UPDATE", "corp", {"displayName": "x", "eventsEnabled": False, "adminEventsEnabled": True})]),
    "Keycloak Second Factor of a User Removed by an Administrator": ([kca("USER", "ACTION", "users/u1/credentials/c1")], [kca("USER", "UPDATE", "users/u1"), kca("USER", "DELETE", "users/u1")]),
    "Keycloak User Removed the Second Factor": ([kc("REMOVE_TOTP")], [kc("UPDATE_TOTP")]),
    "Keycloak Identity Provider or User Store Added": (
        [kca("IDENTITY_PROVIDER", "CREATE", "identity-provider/instances/x", {"alias": "x"}), kca("COMPONENT", "CREATE", "components/1", {"providerType": "org.keycloak.storage.UserStorageProvider"})],
        [kca("COMPONENT", "CREATE", "components/1", {"providerType": "org.keycloak.keys.KeyProvider"}), kca("IDENTITY_PROVIDER", "UPDATE")]),
    "Keycloak Sign-in Flow Changed": (
        [kca("AUTH_EXECUTION", "DELETE", "authentication/executions/1"), kca("AUTH_EXECUTION", "UPDATE", "authentication/flows/browser/executions", {"requirement": "DISABLED"})],
        [kca("AUTH_EXECUTION", "UPDATE", "authentication/flows/browser/executions", {"requirement": "REQUIRED"})]),
    "Keycloak Client With an Account of Its Own Created": ([kca("CLIENT", "CREATE", "clients/1", {"clientId": "sync", "serviceAccountsEnabled": True})], [kca("CLIENT", "CREATE", "clients/1", {"clientId": "shop", "serviceAccountsEnabled": False})]),
    "Keycloak Client Accepts Any Redirect Address": (
        [kca("CLIENT", "CREATE", "clients/1", {"clientId": "shop", "redirectUris": ["https://shop.example.org/*", "*"]}), kca("CLIENT", "UPDATE", "clients/1", {"redirectUris": ["*"]})], [kca("CLIENT", "CREATE", "clients/1", {"redirectUris": ["https://shop.example.org/*"]})]),
    "Keycloak Sign-in to the Administrator Console": ([kc("LOGIN", client="security-admin-console", realm="master")], [kc("LOGIN"), kc("LOGIN", client="security-admin-console")]),
    "Keycloak Failed Sign-ins to the Administrator Console": (
        [kc("LOGIN_ERROR", i, "security-admin-console", "master", "admin", "invalid_user_credentials") for i in range(5)],
        [kc("LOGIN_ERROR", i, "security-admin-console", "master", "admin", "expired_code") for i in range(5)] + [kc("LOGIN_ERROR", i, "security-admin-console", "master", "admin", "invalid_user_credentials") for i in range(3)]),
    "Keycloak Account Locked by Brute-force Protection": ([kc("USER_DISABLED_BY_TEMPORARY_LOCKOUT")], [kc("LOGIN_ERROR", error="user_disabled")]),
    "M365 Mailbox Forwards All Its Mail": ([ex("Set-Mailbox", Identity="eve", ForwardingSmtpAddress="smtp:x@example.net"), ex("Set-Mailbox", ForwardingAddress="eve2")], [ex("Set-Mailbox", Identity="eve", ForwardingSmtpAddress=""), ex("Set-Mailbox", DisplayName="x")]),
    "M365 Full Access or Send As Given on a Mailbox": (
        [ex("Add-MailboxPermission", Identity="eve", User="mal", AccessRights="FullAccess"), ex("Add-RecipientPermission", Identity="eve", Trustee="mal", AccessRights="SendAs"), ex("Set-Mailbox", GrantSendOnBehalfTo="mal")],
        [ex("Add-MailboxPermission", who=SYSTEM, Identity="eve", User="NT AUTHORITY\\SELF", AccessRights="FullAccess"), ex("Add-MailboxPermission", Identity="eve", User="mal", AccessRights="ReadPermission")]),
    "M365 Mail Folder Opened to Everybody": (
        [ex("Add-MailboxFolderPermission", Identity="eve:\\Inbox", User="Default", AccessRights="Reviewer"), ex("Set-MailboxFolderPermission", Identity="eve", User="Anonymous", AccessRights="Owner")],
        [ex("Set-MailboxFolderPermission", Identity="eve:\\Calendar", User="Default", AccessRights="Reviewer"), ex("Set-MailboxFolderPermission", Identity="eve:\\Inbox", User="Default", AccessRights="None"),
         ex("Add-MailboxFolderPermission", Identity="eve:\\Inbox", User="bob", AccessRights="Reviewer")]),
    "M365 Application or Account Can Act as Every Mailbox": (
        [ex("New-ManagementRoleAssignment", Role="ApplicationImpersonation", User="mal"), ex("New-ManagementRoleAssignment", Role="Application Mail.Read", App="x")],
        [ex("New-ManagementRoleAssignment", Role="View-Only Recipients", User="x"), ex("New-ManagementRoleAssignment", Role="Application Mail.Read", App="x", CustomResourceScope="Shop")]),
    "M365 Member Added to a Powerful Exchange or Compliance Role Group": ([ex("Add-RoleGroupMember", Identity="eDiscoveryManager", Member="mal"), ex("Add-RoleGroupMember", Identity="Organization Management", Member="mal")], [ex("Add-RoleGroupMember", Identity="Help Desk", Member="x")]),
    "M365 One User Signs In With Many Kinds of Computer at Once": ([m365("UserLoggedIn", i, "AzureActiveDirectory", DeviceProperties=[{"Name": "OS", "Value": o}]) for i, o in enumerate(("Windows10", "MacOs", "Linux", "Android"))],
                                                                   [m365("UserLoggedIn", i, "AzureActiveDirectory", DeviceProperties=[{"Name": "OS", "Value": o}]) for i, o in enumerate(("Windows10", "Ios", "Windows10", "Ios"))]),
    "M365 Audit Log Turned Off": ([ex("Set-AdminAuditLogConfig", UnifiedAuditLogIngestionEnabled="False"), ex("Set-OrganizationConfig", AuditDisabled="True")], [ex("Set-AdminAuditLogConfig", UnifiedAuditLogIngestionEnabled="True"), ex("Set-OrganizationConfig", Name="x")]),
    "M365 Mailbox Taken Out of the Audit Log": ([ex("Set-MailboxAuditBypassAssociation", Identity="mal", AuditBypassEnabled="True"), ex("Set-Mailbox", AuditEnabled="False")], [ex("Set-MailboxAuditBypassAssociation", AuditBypassEnabled="False"), ex("Set-Mailbox", AuditEnabled="True")]),
    "M365 Mail Protection Rule or Policy Removed": ([ex("Disable-AntiPhishRule", Identity="x"), ex("Remove-SafeLinksPolicy", Identity="x")], [ex("New-SafeLinksPolicy", Name="x"), ex("Remove-Mailbox", Identity="x")]),
    "M365 Senders or Addresses That Pass the Mail Filter": (
        [ex("New-TransportRule", Name="x", SetSCL="-1"), ex("Set-HostedContentFilterPolicy", AllowedSenderDomains="example.net"), ex("Set-HostedConnectionFilterPolicy", IPAllowList="203.0.113.0/24")],
        [ex("New-TransportRule", Name="x", SetSCL="9"), ex("Set-HostedContentFilterPolicy", BlockedSenders="x@example.net", AllowedSenders=""), ex("Set-HostedConnectionFilterPolicy", IPAllowList="")]),
    "M365 Mail Connector Created or Changed": ([ex("New-InboundConnector", Name="x")], [ex("Get-InboundConnector"), ex("New-InboundConnector", who=SYSTEM)]),
    "M365 Inbox Rule Hides Mail About Money or Security": (
        [ex("New-InboxRule", Name="x", SubjectContainsWords="invoice;payment", DeleteMessage="True"), ex("Set-InboxRule", SubjectOrBodyContainsWords="phishing", MoveToFolder="RSS Feeds")],
        [ex("New-InboxRule", Name="News", SubjectContainsWords="newsletter", DeleteMessage="True"), ex("New-InboxRule", Name="Bills", SubjectContainsWords="invoice", MoveToFolder="eve:\\Bills")]),
    "M365 Inbox Rule Deletes Every Mail": ([ex("New-InboxRule", Name="x", DeleteMessage="True")], [ex("New-InboxRule", Name="x", From="shop@example.net", DeleteMessage="True"), ex("New-InboxRule", Name="x", MarkAsRead="True")]),
    "M365 Many Mailboxes Read by One Application": (
        [m365("MailItemsAccessed", i, AppId="a1", ClientAppId="a1", MailboxOwnerUPN=f"u{i}@example.org") for i in range(10)], [m365("MailItemsAccessed", i, AppId="a1", ClientAppId="a1", MailboxOwnerUPN="u1@example.org") for i in range(10)]),
    "M365 Mass Mail Deleted for Good": ([m365("HardDelete", i) for i in range(50)], [m365("HardDelete", i) for i in range(20)]),
    "M365 Mail Removed With a Compliance Search": ([ex("New-ComplianceSearchAction", SearchName="x", Purge="True", PurgeType="HardDelete")], [ex("New-ComplianceSearchAction", SearchName="x", Preview="True")]),
    "M365 Mail or File Retention Turned Off": ([ex("Remove-RetentionCompliancePolicy", Identity="x"), ex("Set-Mailbox", LitigationHoldEnabled="False")], [ex("New-RetentionCompliancePolicy", Name="x"), ex("Set-Mailbox", LitigationHoldEnabled="True")]),
    "M365 Application Access Policy Removed": ([ex("Remove-ApplicationAccessPolicy", Identity="x")], [ex("New-ApplicationAccessPolicy", AppId="x")]),
    "M365 Mass File Download": (ALL_FILES, ALL_FILES[:60] + [{**ALL_FILES[1], "Id": f"x{i}"} for i in range(60)]),
    "M365 Guest Downloaded Many Files": ([{**r, "UserId": "mal_example.net#EXT#@x.onmicrosoft.com"} for r in ALL_FILES[:25]], ALL_FILES[:25]),
    "M365 Files Downloaded by a Script": ([{**spo("FileDownloaded"), "UserAgent": "python-requests/2.31"}], [spo("FileDownloaded"), {**spo("FileDownloaded"), "UserAgent": "Microsoft SkyDriveSync 23.1 ship; Windows NT 10.0"}]),
    "M365 Mass File Deletion": ([spo("FileRecycled", i) for i in range(100)], [spo("FileRecycled", i) for i in range(30)]),
    "M365 Link for Anybody Created": ([spo("AnonymousLinkCreated")], [spo("CompanyLinkCreated"), spo("SecureLinkCreated")]),
    "M365 Many Links for Anybody Created": ([spo("AnonymousLinkCreated", i) for i in range(20)], [spo("AnonymousLinkCreated", i) for i in range(6)]),
    "M365 Sharing With the Outside Permitted": ([changed("SharingPolicyChanged", "ShareUsingAnonymousLinks", "Enabled"), changed("SharingPolicyChanged", "AllowDomainList", "example.net")], [changed("SharingPolicyChanged", "ShareUsingAnonymousLinks", "Disabled")]),
    "M365 Administrator Added to a Site": ([m365("SiteCollectionAdminAdded", workload="OneDrive")], [m365("SiteCollectionAdminAdded", workload="OneDrive", who="app@sharepoint"), m365("SiteCollectionAdminRemoved", workload="OneDrive")]),
    "M365 Search for Passwords in Files": (
        [m365("SearchQueryPerformed", i, "SharePoint", SearchQueryText=q) for i, q in enumerate(("password", "vpn config", "admin credentials"))], [m365("SearchQueryPerformed", i, "SharePoint", SearchQueryText=q) for i, q in enumerate(("holiday", "password", "plan"))]),
    "M365 Program With a Second File Ending Uploaded": ([spo("FileUploaded", name="bill.pdf.exe")], [spo("FileUploaded", name="setup.exe"), spo("FileUploaded", name="plan.v2.pdf")]),
    "M365 Many Teams Deleted": ([m365("TeamDeleted", i, "MicrosoftTeams", TeamName=f"t{i}") for i in range(10)], [m365("TeamDeleted", i, "MicrosoftTeams", TeamName=f"t{i}") for i in range(3)]),
    "M365 Teams Chat From Outside in the Name of the Help Desk": (
        [m365("ChatCreated", workload="MicrosoftTeams", ParticipantInfo={"HasForeignTenantUsers": True}, Members=[{"DisplayName": "Help Desk", "UPN": "a@example.net"}, {"DisplayName": "Eve", "UPN": "eve@example.org"}])],
        [m365("ChatCreated", workload="MicrosoftTeams", ParticipantInfo={"HasForeignTenantUsers": f}, Members=[{"DisplayName": d, "UPN": "a@example.net"}, {"DisplayName": "Eve", "UPN": "eve@example.org"}]) for f, d in ((True, "Mallory"), (False, "Help Desk"))]),
    "M365 Teams Open to Other Organisations": ([ex("Set-CsTenantFederationConfiguration", AllowFederatedUsers="True")], [ex("Set-CsTeamsMeetingPolicy", Identity="Global")]),
    "Keycloak Client Secret Guessed": ([kc("CLIENT_LOGIN_ERROR", i, error="invalid_client_credentials") for i in range(10)], [kc("CLIENT_LOGIN_ERROR", i, error="invalid_client_credentials") for i in range(4)]),
    # Okta
    "Okta Super Administrator Role Given": ([okta("user.account.privilege.grant", 0, {"id": "u2", "type": "User", "alternateId": "eve@example.org", "displayName": "Eve"}, debug={"privilegeGranted": "Super administrator"}),
                                             okta("group.privilege.grant", 1, debug={"privilegeGranted": "Organization administrator"})],
                                            [okta("user.account.privilege.grant", 0, debug={"privilegeGranted": "Help Desk administrator"})]),
    "Okta Log Stream Deleted or Stopped": ([okta("system.log_stream.lifecycle.delete"), okta("system.log_stream.lifecycle.deactivate")], [okta("system.log_stream.lifecycle.create"), okta("system.log_stream.lifecycle.activate")]),
    "Okta Sign-in Rule No Longer Asks for Two Factors": (
        [okta("policy.rule.update", 0, {"id": "r1", "type": "PolicyRule", "displayName": "Catch-all", "changeDetails": {"from": {"policyRuleActionJson": '{"appSignOn":{"verificationMethod":{"factorMode":"2FA"}}}'},
                                                                                                                       "to": {"policyRuleActionJson": '{"appSignOn":{"verificationMethod":{"factorMode":"1FA"}}}'}}})],
        [okta("policy.rule.update", 0, {"id": "r1", "type": "PolicyRule", "displayName": "Catch-all", "changeDetails": {"from": {"policyRuleActionJson": '{"appSignOn":{"verificationMethod":{"factorMode":"1FA"}}}'},
                                                                                                                       "to": {"policyRuleActionJson": '{"appSignOn":{"verificationMethod":{"factorMode":"2FA"}}}'}}})]),
    "Okta Session Probably Stolen": ([okta("user.risk.detect", debug={"risk": "{level=HIGH, detectionName=Session suspected to be hijacked}"}), okta("security.session.detect_client_roaming", result="DENY")],
                                     [okta("user.risk.detect", debug={"risk": "{level=LOW, detectionName=Entity Critical Action From High Threat IP}"})]),
    "Okta User Risk Is High": ([okta("user.risk.detect", debug={"risk": "{level=HIGH, detectionName=Suspicious App Access}"})], [okta("user.risk.detect", debug={"risk": "{level=MEDIUM, detectionName=x}"})]),
    "Okta Session Used on Two Operating Systems": ([okta("user.authentication.sso", 0), okta("user.authentication.sso", 60, os="Linux")],
                                                   [okta("user.authentication.sso", 0), okta("user.authentication.sso", 60), okta("user.session.start", 90, os="iOS", session="102SessionB"), okta("user.authentication.auth_via_mfa", 95, os="iOS"), okta("user.authentication.sso", 95, os="Unknown"),
                                                    okta("user.authentication.sso", 96, os="Linux", session="unknown"), okta("user.authentication.sso", 97, session="unknown")]),
    "Okta User Signed In From Two Countries": ([okta("user.session.start", 0), okta("user.session.start", 600, country="Brazil")],
                                               [okta("user.session.start", 0), okta("user.session.start", 60), okta("user.session.start", 90, country="Brazil", who="eve@example.org"), okta("user.session.start", 95, country="Brazil", result="FAILURE")]),
    "Okta Administrator Console Refused": ([okta("user.session.access_admin_app", result="FAILURE")], [okta("user.session.access_admin_app")]),
    "Okta Administrator Console Opened With a Weak Factor": ([okta("user.authentication.verify", 0, app("Okta Admin Console"), {"id": "f", "type": "AuthenticatorEnrollment", "displayName": "Password", "detailEntry": {"methodTypeUsed": "Password"}})],
                                                             [okta("user.authentication.verify", 0, app("Okta Admin Console"), {"id": "f", "type": "AuthenticatorEnrollment", "displayName": "Okta Verify", "detailEntry": {"methodTypeUsed": "Use Okta FastPass"}}),
                                                              okta("user.authentication.verify", 1, app("Wiki"), {"id": "f", "type": "AuthenticatorEnrollment", "displayName": "Password", "detailEntry": {"methodTypeUsed": "Password"}})]),
    "Okta One Device for Several Users": ([okta("device.user.add", i, {"id": "g1", "type": "UDDevice", "displayName": "PC", "detailEntry": {"oktaDeviceId": "guo1"}}, who=f"u{i}@example.org") for i in range(3)],
                                          [okta("device.user.add", i, {"id": "g1", "type": "UDDevice", "displayName": "PC", "detailEntry": {"oktaDeviceId": f"guo{i}"}}, who=f"u{i}@example.org") for i in range(3)]),
    "Okta One Telephone Number for Several Users": ([okta("system.sms.send_phone_verification_message", i, who=f"u{i}@example.org", debug={"phoneNumber": "+15550100"}) for i in range(3)],
                                                    [okta("system.sms.send_phone_verification_message", i, who=f"u{i}@example.org", debug={"phoneNumber": f"+1555010{i}"}) for i in range(3)]),
    "Okta Directory Agent Added": ([okta("system.agent.ad.create")], [okta("system.agent.ad.start"), okta("system.agent.ad.import_user")]),
    "Okta Organisation Connected to Another Okta": ([okta("application.lifecycle.create", 0, app("Okta Org2Org"))], [okta("application.lifecycle.create", 0, app("Wiki"))]),
    "Okta Passwords Sent to an Application": ([okta("application.lifecycle.update", 0, app("Wiki"), reason="Pushing user passwords")], [okta("application.lifecycle.update", 0, app("Wiki"), reason="Pushing profile updates")]),
    "Okta Protected Action Rule Changed": ([okta("security.protected_action.settings.update")], [okta("security.protected_action.attempt", 0, {"id": "CREATE_API_TOKEN", "type": "ProtectedAction"})]),
    "Okta Password of a Super Administrator Reset": ([okta("security.protected_action.attempt", 0, {"id": "RESET_PASSWORD_ON_SUPER_ADMIN", "type": "ProtectedAction"})], [okta("security.protected_action.attempt", 0, {"id": "CREATE_API_TOKEN", "type": "ProtectedAction"})]),
    "Okta Many Applications Opened in One Minute": ([okta("user.authentication.sso", i, app(f"App {i}")) for i in range(10)], [okta("user.authentication.sso", i, app(f"App {i % 5}")) for i in range(20)]),
    "Okta Client Secrets of Many Applications Read": ([okta("app.oauth2.client.read_client_secret", i, app(f"App {i}")) for i in range(5)], [okta("app.oauth2.client.read_client_secret", i, app("App")) for i in range(5)]),
    "Okta Refresh Token Used Twice": ([okta("app.oauth2.as.token.detect_reuse"), okta("app.oauth2.token.detect_reuse")], [okta("app.oauth2.as.token.grant.refresh_token")]),
    "Okta Second Factor Prompts Refused by the User": ([okta("user.mfa.okta_verify.deny_push", i * 60) for i in range(5)], [okta("user.mfa.okta_verify.deny_push", i * 60) for i in range(2)]),
    # GitHub
    "GitHub Audit Log Stream Deleted or Paused": ([gh("audit_log_streaming.destroy", repo=None, business="acme"), gh("audit_log_streaming.update", repo=None, business="acme", audit_log_stream_enabled=False),
                                                   gh("audit_log_streaming.update", repo=None, reason="User initiated pause")],
                                                  [gh("audit_log_streaming.create", repo=None), gh("audit_log_streaming.update", repo=None, audit_log_stream_enabled=True)]),
    "GitHub Single Sign-on Turned Off": ([gh("org.disable_saml", repo=None), gh("business.disable_oidc", repo=None)], [gh("org.enable_saml", repo=None), gh("org.sso_response", repo=None)]),
    "GitHub Single Sign-on Settings Changed": ([gh("org.update_saml_provider_settings", repo=None)], [gh("org.sso_response", repo=None)]),
    "GitHub Address Allow List Turned Off": ([gh("ip_allow_list.disable", repo=None)], [gh("ip_allow_list.enable", repo=None), gh("ip_allow_list_entry.create", repo=None)]),
    "GitHub Private Repository Made Public": ([gh("repo.access", visibility="public"), gh("repo.access", public_repo=True, previous_visibility="internal")], [gh("repo.access", visibility="private"), gh("repo.create", visibility="public")]),
    "GitHub Many Repositories Cloned": ([gh("git.clone", i, f"acme/r{i}", repository_public=False) for i in range(20)],
                                        [gh("git.clone", i, f"acme/r{i}", repository_public=True) for i in range(20)] + [gh("git.clone", i, "acme/web", repository_public=False) for i in range(25)]),
    "GitHub Many Repositories Downloaded": ([gh("repo.download_zip", i, f"acme/r{i}", public_repo=False) for i in range(10)], [gh("repo.download_zip", i, f"acme/r{i % 3}", public_repo=False) for i in range(12)]),
    "GitHub Many Repositories Deleted": ([gh("repo.destroy", i, f"acme/r{i}") for i in range(5)], [gh("repo.destroy", i, f"acme/r{i}") for i in range(2)] + [gh("repo.create", i, f"acme/n{i}") for i in range(9)]),
    "GitHub Branch Protection Removed in Many Repositories": ([gh("protected_branch.destroy", i, f"acme/r{i}") for i in range(3)], [gh("protected_branch.destroy", i, "acme/web") for i in range(3)]),
    "GitHub Branch Rule Overridden": ([gh("protected_branch.policy_override")], [gh("protected_branch.create"), gh("git.push")]),
    "GitHub Enterprise Deleted": ([gh("business.delete", repo=None, business="acme")], [gh("business.create", repo=None, business="acme")]),
    "GitHub Owner of the Organisation Added": ([gh("org.update_member", repo=None, user="eve", permission="admin"), gh("business.invite_admin", repo=None, user="eve")],
                                               [gh("org.update_member", repo=None, user="eve", permission="read"), gh("org.add_member", repo=None, user="eve", permission="read")]),
    "GitHub Recovery Codes of the Organisation Opened": ([gh("org.recovery_codes_downloaded", repo=None), gh("business.recovery_code_used", repo=None)], [gh("two_factor_authentication.recovery_codes_regenerated", repo=None)]),
    "GitHub Access Tokens Approved Without a Review": ([gh("auto_approve_personal_access_token_requests.enable", repo=None)], [gh("auto_approve_personal_access_token_requests.disable", repo=None), gh("personal_access_token.request_created", repo=None)]),
    "GitHub Deploy Key With Write Rights Created": ([gh("public_key.create", read_only=False)], [gh("public_key.create", read_only=True), gh("public_key.create", repo=None)]),
    "GitHub Webhook Created": ([gh("hook.create")], [gh("hook.config_changed"), gh("hook.destroy")]),
    "GitHub Token of Workflows Can Write": ([gh("org.set_default_workflow_permissions", repo=None)], [gh("workflows.created_workflow_run")]),
    "GitHub Secret Found in a Repository": ([gh("secret_scanning_alert.create")], [gh("secret_scanning_alert.resolve")]),
    # Slack
    "Slack Ownership Transferred": ([slack("owner_transferred"), slack("service_owner_transferred")], [slack("user_created")]),
    "Slack User Became Administrator or Owner": ([slack("role_change_to_admin"), slack("role_change_to_owner")], [slack("role_change_to_user"), slack("role_change_to_guest")]),
    "Slack Encryption With Own Keys Turned Off": ([slack("ekm_unenrolled", 0, "workspace")], [slack("ekm_enrolled", 0, "workspace")]),
    "Slack Sign-in Settings Changed": ([slack("pref.two_factor_auth_changed", 0, "workspace"), slack("idp_configuration_added", 0, "workspace")], [slack("pref.who_can_create_channels_changed", 0, "workspace")]),
    "Slack Protection of Data or Devices Turned Off": ([slack("native_dlp_rule_deactivated", 0, "workspace"), slack("intune_disabled", 0, "workspace")], [slack("native_dlp_rule_created", 0, "workspace"), slack("intune_enabled", 0, "workspace")]),
    "Slack Legal Hold Released": ([slack("legal_hold_policy_released", 0, "workspace")], [slack("legal_hold_policy_created", 0, "workspace")]),
    "Slack Messages Exported": ([slack("manual_export_started", 0, "workspace"), slack("manual_user_export_downloaded")], [slack("file_downloaded", 0, "file", name="plan.pdf")]),
    "Slack Private Channel Made Public": ([slack("private_channel_converted_to_public", 0, "channel")], [slack("public_channel_created", 0, "channel"), slack("public_channel_converted_to_private", 0, "channel")]),
    "Slack Dangerous File Found": ([slack("file_malicious_content_detected", 0, "file")], [slack("file_uploaded", 0, "file", name="plan.pdf")]),
    "Slack Reported Unusual Behaviour": ([slack("anomaly", details={"reason": ["asn", "ip_address"]})], [slack("user_login")]),
    "Slack Application Installed or Given More Rights": ([slack("app_installed", 0, "app"), slack("app_scopes_expanded", 0, "app")], [slack("app_uninstalled", 0, "app")]),
    "Slack Mass File Download": ([slack("file_downloaded", i, "file", name=f"plan{i}.pdf") for i in range(50)], [slack("file_downloaded", i, "file", id="F1", name="plan.pdf") for i in range(60)]),
    "Slack Many Archives Uploaded": ([slack("file_uploaded", i, "file", name=f"part{i}.zip") for i in range(10)], [slack("file_uploaded", i, "file", name=f"photo{i}.png") for i in range(20)] + [slack("file_uploaded", 30, "file", name="a.zip")]),
    "Slack All Sessions Ended by an Administrator": ([slack("bulk_session_reset_by_admin")], [slack("user_session_reset_by_admin"), slack("user_logout")]),
    "Slack Program Shared": ([slack("file_downloaded", 0, "file", name="Update.exe"), slack("file_downloaded", 1, "file", name="run.PS1")], [slack("file_downloaded", 0, "file", name="exe-plan.pdf"), slack("file_downloaded", 1, "file", name="img.mov")]),
    # Salesforce
    "Salesforce Reported a Stolen Session or Password Attack": ([{"attributes": {"type": "SessionHijackingEventStore"}, "EventIdentifier": "e1", "SessionKey": "k", "LoginKey": "l", "PolicyOutcome": None, "Username": BOB, "SourceIp": IP, "Score": 0.9, "EventDate": at(0)}],
                                                                [{"attributes": {"type": "LoginEventStream"}, "EventIdentifier": "e1", "SessionKey": "k", "LoginKey": "l", "Username": BOB, "SourceIp": IP, "EventDate": at(0)}]),
    "Salesforce Reported Unusual Data Access": ([sf_log("ApiAnomalyEvent"), sf_log("ReportAnomalyEventStore")], [sf_log("API"), sf_log("Report")]),
    "Salesforce Administrator Signed In as Another User": ([sf("suOrgAdminLogin", "Manage Users", "Logged in as Eve", DelegateUser="Bob"), sf_log("LoginAs", DELEGATED_USER_NAME="bob"), sf("grantedLoginAs", "", "User granted Login-As access to eve")],
                                                           [sf("changedpassword", "Manage Users", "Changed password for user Eve"), sf_log("Login")]),
    "Salesforce User Became System Administrator": ([sf("changedprofileforuser", "Manage Users", "Changed profile for user Eve from Standard User to System Administrator")], [sf("changedprofileforuser", "Manage Users", "Changed profile for user Eve from Standard User to Sales")]),
    "Salesforce Right to Read or Change All Data Given": ([sf("PermSetEnableUserPerm", "Manage Users", "Changed permission set Export: Modify All Data was changed from disabled to enabled")],
                                                          [sf("PermSetEnableUserPerm", "Manage Users", "Changed permission set Export: Run Reports was changed from disabled to enabled")]),
    "Salesforce Connected Application Added": ([sf("insertConnectedApplication", "Connected Apps", "For Connected App My Loader, installed the application")], [sf("createdcf", "Customize Accounts", "Created custom field: Region (Text)")]),
    "Salesforce Sign-in Protection Weakened": ([sf("x", "Session Settings", "Multi-factor authentication for all users was disabled"), sf("x", "Network Access", "Added trusted IP range from 198.51.100.0 to 198.51.100.255")],
                                               [sf("x", "Session Settings", "Multi-factor authentication for all users was enabled"), sf("x", "Session Settings", "Changed session timeout from 2 hours to 4 hours")]),
    "Salesforce Single Sign-on Settings Changed": ([sf("x", "Single Sign-On Settings", "Created SAML configuration Partner")], [sf("x", "Customize Accounts", "Changed page layout Partner")]),
    "Salesforce Export of All Data": ([sf("dataExport", "Data Export", "Requested an export")], [sf("x", "Manage Users", "Changed role of Eve")]),
    "Salesforce Many Reports Exported": ([sf_log("ReportExport", i, URI=f"/00O{i}") for i in range(10)], [sf_log("ReportExport", i, URI=f"/00O{i}") for i in range(3)] + [sf_log("Report", i) for i in range(20)]),
    "Salesforce Very Many Records Read Through the API": ([sf_log("BulkApi", ROWS_PROCESSED="250000", ENTITY_TYPE="Contact"), sf_log("RestApi", ROWS_PROCESSED=100000)], [sf_log("BulkApi", ROWS_PROCESSED="2000", ENTITY_TYPE="Contact"), sf_log("RestApi", ROWS_PROCESSED="")]),
    # Snowflake
    "Snowflake Administrator Role Given": ([snow("GRANT ROLE ACCOUNTADMIN TO USER eve", 0, "GRANT"), snow('-- x\ngrant role "SECURITYADMIN" to role dev;', 1, "GRANT")], [snow("GRANT ROLE analyst TO USER eve", 0, "GRANT"), snow("SHOW GRANTS OF ROLE ACCOUNTADMIN", 1, "SHOW"),
                                            snow("GRANT ROLE ACCOUNTADMIN TO USER eve", 2, "GRANT", False)]),
    "Snowflake Rights Given to Everybody": ([snow("grant select on all tables in schema prod.crm to role public", 0, "GRANT")], [snow("grant select on table t to role analyst", 0, "GRANT")]),
    "Snowflake Stage Created With a Key in the Command": ([snow("CREATE OR REPLACE STAGE tmp_s URL='s3://other-bucket/' CREDENTIALS=(AWS_KEY_ID='***' AWS_SECRET_KEY='***')", 0, "CREATE")],
                                                         [snow("CREATE STAGE in_s URL='s3://acme-in/' STORAGE_INTEGRATION = acme_s3", 0, "CREATE"), snow("CREATE STAGE tmp_s", 1, "CREATE")]),
    "Snowflake Protection of a Column or Table Removed": ([snow("ALTER TABLE crm.customers MODIFY COLUMN ssn UNSET MASKING POLICY", 0, "ALTER"), snow("drop masking policy hide_ssn", 1, "DROP")],
                                                         [snow("ALTER TABLE crm.customers MODIFY COLUMN ssn SET MASKING POLICY hide_ssn", 0, "ALTER")]),
    "Snowflake Table Copied to a Place Outside": ([snow("COPY INTO 's3://other-bucket/x/' FROM prod.crm.customers CREDENTIALS=(AWS_KEY_ID='***')", 0, "UNLOAD")], [snow("COPY INTO customers FROM 's3://acme-in/x/'", 0, "COPY"), snow("COPY INTO @nightly/x FROM customers", 1, "UNLOAD")]),
    "Snowflake Many Tables Written to a Stage": ([snow(f"copy into @~/x{i} from t{i}", i, "UNLOAD") for i in range(5)], [snow(f"copy into t{i} from @in/x{i}", i, "COPY") for i in range(9)]),
    "Snowflake Many Files Downloaded From a Stage": ([snow(f"GET @~/x{i} file:///tmp/", i, "GET_FILES") for i in range(10)], [snow(f"GET '@~/worksheet_data/{i}' 'file:///x'", i, "GET_FILES") for i in range(12)] + [snow("get @~/a file:///tmp", 20, "GET_FILES")]),
    "Snowflake Data Shared With Another Account": ([snow("ALTER SHARE crm ADD ACCOUNTS = ab12345", 0, "ALTER")], [snow("SHOW SHARES", 0, "SHOW"), snow("alter share crm set comment = 'x'", 1, "ALTER")]),
    "Snowflake Network Policy Removed": ([snow("ALTER ACCOUNT UNSET NETWORK_POLICY", 0, "ALTER"), snow("drop network policy office", 1, "DROP")], [snow("ALTER ACCOUNT SET NETWORK_POLICY = office", 0, "ALTER")]),
    "Snowflake User Needs No Second Factor or Address Limit": ([snow("ALTER USER eve SET DISABLE_MFA = TRUE", 0, "ALTER_USER"), snow("alter user eve unset network_policy", 1, "ALTER_USER")], [snow("ALTER USER eve SET DEFAULT_ROLE = analyst", 0, "ALTER_USER"), snow("alter user eve set disable_mfa = false", 1, "ALTER_USER")]),
    "Snowflake Sign-in Key or Password of a User Changed": ([snow("ALTER USER eve SET RSA_PUBLIC_KEY_2='MIIB'", 0, "ALTER_USER")], [snow("ALTER USER eve SET EMAIL = 'eve@example.org'", 0, "ALTER_USER")]),
    "Snowflake User Created or Enabled": ([snow("CREATE USER eve DEFAULT_ROLE = analyst", 0, "CREATE_USER"), snow("alter user eve set disabled = false", 1, "ALTER_USER")], [snow("alter user eve set disabled = true", 0, "ALTER_USER")]),
    "Snowflake Connection to an Outside Service Created": ([snow("CREATE OR REPLACE STORAGE INTEGRATION s3x TYPE = EXTERNAL_STAGE", 0, "CREATE")], [snow("DESC INTEGRATION s3x", 0, "DESCRIBE")]),
    "Snowflake Many Objects Dropped": ([snow(f"DROP TABLE crm.t{i}", i, "DROP") for i in range(10)], [snow(f"DROP TABLE tmp_{i}", i, "DROP") for i in range(12)] + [snow("DROP TABLE crm.t1", 20, "DROP")]),
    "Snowflake Recovery of Deleted Data Turned Off": ([snow("ALTER TABLE crm.customers SET DATA_RETENTION_TIME_IN_DAYS = 0", 0, "ALTER")], [snow("ALTER TABLE crm.customers SET DATA_RETENTION_TIME_IN_DAYS = 30", 0, "ALTER")]),
    "Snowflake Sign-in With a Password Only": ([snow_in()], [snow_in(second="DUO_PUSH"), snow_in(first="RSA_KEYPAIR"), snow_in(ok=False)]),
}

# product: a sign-in of this user (n seconds after ten), good or bad, with or without a second factor
SIGN_INS = {
    "auth0": lambda who, n, ok, mfa: a0(("gd_auth_succeed" if ok else "gd_auth_rejected") if mfa else ("s" if ok else "fp"), n, user_name=who),
    "jumpcloud": lambda who, n, ok, mfa: jc("user_mfa_attempt" if mfa else "user_login_attempt", n, by="user", username=who, success=ok),
    "pingone": lambda who, n, ok, mfa: p1(("OTP.CHECK_" + ("SUCCESS" if ok else "FAILED")) if mfa else "PASSWORD.CHECK_" + ("SUCCEEDED" if ok else "FAILED"), n, ("USER", who), who=None),
    "duo": lambda who, n, ok, mfa: duo_auth("success" if ok else "denied", "user_approved" if ok else "no_response" if mfa else "denied_by_policy", n, who),
    "keycloak": lambda who, n, ok, mfa: kc("LOGIN" if ok else "LOGIN_ERROR", n, who=who, error=None if ok else "invalid_user_credentials", **({"credential_type": "otp"} if mfa else {})),
    "okta": lambda who, n, ok, mfa: okta("user.authentication.auth_via_mfa" if mfa else "user.session.start", n, who=who, result="SUCCESS" if ok else "FAILURE", debug={"factor": "OKTA_VERIFY_PUSH"} if mfa else None),
    "salesforce": lambda who, n, ok, mfa: {"LoginType": "Application", "Status": "Success" if ok else "Invalid Password", "SourceIp": IP, "LoginTime": at(n), "UserId": who, "LoginUrl": "login.salesforce.com", "Application": "Browser"},
    "snowflake": lambda who, n, ok, mfa: snow_in(who, n, ok),
    "slack": lambda who, n, ok, mfa: {**slack("user_login" if ok else "user_login_failed", n), "actor": {"type": "user", "user": {"id": who, "name": who, "email": who}}},
}


PING_LINE = f"2026-12-20 10:00:00,123| tid:ae14b5ce8| AUTHN_ATTEMPT| eve| {IP} | | sp:shop| SAML20| sso.example.org| IdP| failure| Form| x| 12"
# Rows that give their fields other names: for the comparison of the two readers
OTHER_FORMS = [
    {"EventOriginalType": "user.session.start", "OriginalOutcomeResult": "FAILURE", "OriginalActorAlternateId": BOB, "SrcIpAddr": IP, "DebugData": {"factor": "x"}, "SecurityContextIsProxy": True},
    {"okta": {"event_type": "user.session.start", "outcome": {"result": "SUCCESS"}, "actor": {"alternate_id": BOB}}, "event": {"type": ["start"]}, "client": {"ip": IP}},
    {"auth0": {"logs": {"data": {"type": "Failed login", "type_id": "fp", "client_id": "c", "user_name": BOB}}}, "event": {"type": "info"}},
    {"slack": {"audit": {"action": "user_login", "entity": {"entity_type": "user"}, "actor": {"user": {"email": BOB}, "type": "user"}}}},
    {"deviceProduct": "PingFederate", "name": "AUTHN_ATTEMPT", "duser": "eve", "src": IP, "msg": "failure"},
    {"ping_federate": {"audit": {"event": "SSO", "status": "success", "subject": "eve"}}},
    {"event": "SSO", "trackingid": "t", "status": "failure", "subject": "eve", "ip": IP},
    {"Action": "x", "Section": "y", "Delegate User": "", "User": BOB},
    {"OfficeWorkload": "SharePoint", "Operation": "FileDownloaded", "UserId": BOB, "OfficeObjectId": "https://x/y", "RecordType": "SharePointFileOperation"},
    {"OfficeWorkload": "AzureActiveDirectory", "Operation": "Update user.", "UserId": BOB, "OfficeObjectId": "eve@example.org"},
]


# The rules of 2026-12-28: their rows stand in a file, and tests/test_rule_examples.py reads them too
import test_rule_examples as more  # noqa: E402
RULES.update({e["title"]: (more.rows_of(e), [e["everyday"]]) for e in more.EXAMPLES if e["file"].startswith("sigma-saas/")})


# The names that an export puts around the event (rust/fusion_rs/src/columns/saas_audit.rs)
_ENVELOPE = {"_source", "json", "data", "detail", "event", "body", "attributes", "payload", "message_info"}


class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old = S.RULE_DIRS
        cls.docs = {}
        for f in sorted(os.listdir(S.SAAS_BUNDLED)):
            with open(os.path.join(S.SAAS_BUNDLED, f), encoding="utf-8") as h:
                cls.docs.update({d["title"]: d for d in yaml.safe_load_all(h)})
        S.RULE_DIRS = (S.SAAS_BUNDLED,)

    @classmethod
    def tearDownClass(cls):
        S.RULE_DIRS = cls.old

    def read(self, *rows):
        text = rows[0] if isinstance(rows[0], str) else "\n".join(json.dumps(r) for r in rows)
        return X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]

    def found(self, *rows, kind="sigma"):
        """{rule: level} of what the reader says about these rows"""
        return {d.split(": ", 1)[1]: r["n"].get("severity") for r in self.read(*rows) for d in r["n"].get("detected_by") or [] if d.startswith(kind)}

    def test_each_rule_has_its_two_examples_and_fires(self):
        shown = {t for t in self.docs if not t.endswith("(counted event)")}
        self.assertEqual(shown, set(RULES))
        for title, (hits, _) in RULES.items():
            level = self.docs[title]["level"]
            for rows in ([hits] if "correlation" in self.docs[title] else [[r] for r in hits]):
                with self.subTest(title):
                    got = self.found(*rows)
                    self.assertIn(title, got)
                    self.assertGreaterEqual(_RANK[got[title]], _RANK[level])

    def test_ordinary_work_is_quiet(self):
        for title, (_, quiet) in RULES.items():
            with self.subTest(title):
                self.assertNotIn(title, self.found(*quiet))

    def test_the_same_event_in_other_exports(self):
        """In an envelope, and in Log Analytics (a_b_s for a.b)"""
        for title, (hits, _) in RULES.items():
            if "correlation" in self.docs[title] or title.startswith("M365") or "CreationTime" in hits[0]:
                continue
            law = {re.sub(r"\W", "_", k) + "_s": v for k, v in X._flat(hits[0]).items() if v not in (None, "")}
            forms = {"envelope": {"_index": "x", "_source": hits[0]}, "Log Analytics": {"TimeGenerated": at(0), **law}}
            # a table of Defender is in Log Analytics under its own names
            if any(k.split(".")[0] in _ENVELOPE for k in X._flat(hits[0])) or hits[0].get("Type") == "CloudAppEvents":
                del forms["Log Analytics"]             # data_type_s: nothing says whether "data" is around the event or in the name
            for name, r in forms.items():
                with self.subTest(f"{title}: {name}"):
                    self.assertIn(title, self.found(r))

    def test_m365_in_its_other_exports(self):
        sent = {"Workload": "OfficeWorkload", "CreationTime": "TimeGenerated", "ObjectId": "OfficeObjectId", "Id": "OfficeId"}
        text = lambda v: json.dumps(v) if isinstance(v, (dict, list)) else v  # noqa: E731
        for title, (hits, _) in RULES.items():
            if "CreationTime" not in hits[0]:      # a table of Defender has one form
                continue
            forms = {"Purview search": [{"CreationDate": r["CreationTime"], "UserIds": r["UserId"], "Operations": r["Operation"], "AuditData": json.dumps(r)} for r in hits],
                     "Sentinel": [{**{sent.get(k, k): text(v) for k, v in r.items()}, "Type": "OfficeActivity"} for r in hits],
                     "Elastic": [{"@timestamp": r["CreationTime"], "event": {"action": r["Operation"], "provider": r["Workload"], "outcome": "success"}, "user": {"id": r["UserId"]},
                                  "o365": {"audit": {**r, **({"Parameters": {p["Name"]: p["Value"] for p in r["Parameters"]}} if isinstance(r.get("Parameters"), list) else {})}}} for r in hits]}
            for name, rows in forms.items():
                with self.subTest(f"{title}: {name}"):
                    for part in ([rows] if "correlation" in self.docs[title] else [[r] for r in rows]):
                        self.assertIn(title, self.found(*part))

    def test_sign_ins_reach_the_behaviour_rules(self):
        for product, row in SIGN_INS.items():
            with self.subTest(product):
                got = lambda *rows: set(self.found(*rows, kind="behaviour"))  # noqa: E731
                self.assertIn("password-spray", got(*(row(f"u{i}", i, False, False) for i in range(12))))
                self.assertIn("brute-force", got(*(row("eve", i, False, False) for i in range(12))))
                if product not in ("salesforce", "snowflake", "slack"):      # their logs do not have the refused prompts
                    self.assertIn("mfa-fatigue", got(*(row("eve", i * 5, False, True) for i in range(6))))
                self.assertEqual(got(*(row(f"u{i}", i, True, False) for i in range(12))), set())
                r = self.read(row("eve", 1, False, False))[0]["n"]
                self.assertEqual((r["user"], r["src_ip"]), ("eve", IP))

    def test_ping_federate_audit_log(self):
        line = lambda i, st="failure": f"2026-12-20 10:00:{i:02d},123| tid:ae14b5ce8{i}| AUTHN_ATTEMPT| u{i}| {IP} | | sp:shop| SAML20| sso.example.org| IdP| {st}| Form| x| 12"  # noqa: E731
        self.assertIn("password-spray", self.found("\n".join(map(line, range(12))), kind="behaviour"))
        self.assertEqual(self.found("\n".join(line(i, "success") for i in range(12)), kind="behaviour"), {})

    def test_salesforce_console_exports(self):
        """The setup page and the login page as CSV: the act stands in Action, the time has the name of a zone"""
        setup = ('Date,User,Source Namespace Prefix,Action,Section,Delegate User\n'
                 '"12/20/2026, 10:00:00 AM PST",bob@example.org,,Changed profile for user Eve from Standard User to System Administrator,Manage Users,\n')
        self.assertIn("Salesforce User Became System Administrator", self.found(setup))
        self.assertEqual(self.read(setup)[0]["n"]["ts"], "2026-12-20T18:00:00")
        logins = "Username,Login Time,Source IP,Login Type,Status,Browser,Application,Login URL\n" + "".join(
            f'u{i}@example.org,"12/20/2026, 10:00:{i:02d} AM PDT",{IP},Application,Invalid Password,Chrome,Browser,login.salesforce.com\n' for i in range(12))
        self.assertIn("password-spray", self.found(logins, kind="behaviour"))
        self.assertEqual(X._ts("20261220100000.123"), "2026-12-20T10:00:00")
        self.assertIsNone(X._ts("20269920100000"))

    def test_the_rules_are_generic_and_say_their_source(self):
        self.assertEqual(len({d["id"] for d in self.docs.values()}), len(self.docs))
        for d in self.docs.values():
            published = [r for r in d.get("references") or [] if re.search(r"github\.com/(panther-labs|Azure/Azure-Sentinel|chronicle|okta|splunk|SigmaHQ|Yamato-Security|scanner-inc)", r)]
            self.assertEqual("condition adapted" in d["author"], bool(published), d["title"])

    def test_odd_values_break_nothing(self):
        odd = [None, "", "x", 0, 7, True, [], {}, "[", '[{"a": 1}, {"b', ["a", 1], {"a": {"b": 1}}, '[{"type": "USER", "x": {"y": 1}}]', "fp"]
        rows = [r for hits, quiet in RULES.values() for r in (*hits[:3], *quiet[:3])] + OTHER_FORMS + [row("eve", 1, ok, mfa) for row in SIGN_INS.values() for ok in (True, False) for mfa in (True, False)]
        for i, r in enumerate(rows):
            for shape in (r, {"data": r}):
                keys = list(X._flat(shape))
                for j in range(12):
                    flat = X._flat(shape)
                    if j:                                  # one field gone, one with an odd value
                        flat.pop(keys[(i * 7 + j * 3) % len(keys)])
                        flat[keys[(i * 5 + j) % len(keys)]] = odd[(i + j) % len(odd)]
                    self.assertIsInstance(lib._saas_facts(flat), dict)
                    self.assertIsInstance(X.sigma_event(flat), dict)

class Reading(unittest.TestCase):
    def test_a_product_is_not_guessed_from_two_common_names(self):
        for row in ({"type": "s", "message": "x"}, {"type": "LOGIN", "user": "x"}, {"event_type": "x", "service": "y"}, {"action": "create", "username": "x"}, {"type": "A", "clientId": "c"},
                    {"type": "http", "client_id": "c", "status": 200}):
            self.assertEqual(lib._saas_facts(row), {}, row)

    def test_salesforce_seen_by_defender(self):
        """Its own record lies in RawEventData: an object in JSON, a text in the CSV of a hunt"""
        kinds = ("Account", "Contact", "Lead", "Case", "Opportunity", "Task")
        rows = [{"Timestamp": at(n), "Application": "Salesforce", "ActionType": "UniqueQuery", "AccountId": "ann@corp.example", "IPAddress": "203.0.113.9", "UserAgent": "python-requests/2.31",
                 "RawEventData": {"USER_ID": "005A", "QUERY_IDENTIFIER": f"SELECT Id FROM {k}"}} for n, k in enumerate(kinds)]
        text = [{**r, "RawEventData": json.dumps(r["RawEventData"])} for r in rows]
        other = [{**r, "Application": "Box"} for r in rows]
        found = [any("Many Kinds of Records" in str(r["n"].get("rule")) for r in X._read_piece("c", "r", "\n".join(map(json.dumps, t)), lambda *a, **k: None, use_model=False)[0]) for t in (rows, text, other)]
        self.assertEqual(found, [True, True, False])

    def test_the_row_stays_as_it_is(self):
        flat = X._flat(p1("ROLE_ASSIGNMENT.CREATED", 0, ("USER", "eve")))
        before = dict(flat)
        X.sigma_event(flat)
        self.assertEqual(flat, before)


if __name__ == "__main__":
    unittest.main()
