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
from services.fusion import external_logs as X, native, saas_audit, sigma_eval as S  # noqa: E402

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
    "Duo User Can Sign In Without a Second Factor": ([duo("user_update", status="Bypass")], [duo("user_update", status="Active"), duo("user_update", email="x")]),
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
}

# product: a sign-in of this user (n seconds after ten), good or bad, with or without a second factor
SIGN_INS = {
    "auth0": lambda who, n, ok, mfa: a0(("gd_auth_succeed" if ok else "gd_auth_rejected") if mfa else ("s" if ok else "fp"), n, user_name=who),
    "jumpcloud": lambda who, n, ok, mfa: jc("user_mfa_attempt" if mfa else "user_login_attempt", n, by="user", username=who, success=ok),
    "pingone": lambda who, n, ok, mfa: p1(("OTP.CHECK_" + ("SUCCESS" if ok else "FAILED")) if mfa else "PASSWORD.CHECK_" + ("SUCCEEDED" if ok else "FAILED"), n, ("USER", who), who=None),
    "duo": lambda who, n, ok, mfa: duo_auth("success" if ok else "denied", "user_approved" if ok else "no_response" if mfa else "denied_by_policy", n, who),
    "keycloak": lambda who, n, ok, mfa: kc("LOGIN" if ok else "LOGIN_ERROR", n, who=who, error=None if ok else "invalid_user_credentials", **({"credential_type": "otp"} if mfa else {})),
}


class Rules(unittest.TestCase):
    """With the Python reader. `Fast` runs the same with the library."""
    fast = False

    @classmethod
    def setUpClass(cls):
        if cls.fast and not hasattr(native.lib, "_saas_facts"):
            raise unittest.SkipTest("the fast reader is not built")
        cls.old = S.load, S.RULE_DIRS, native.lib
        cls.docs = {}
        for f in sorted(os.listdir(S.SAAS_BUNDLED)):
            with open(os.path.join(S.SAAS_BUNDLED, f), encoding="utf-8") as h:
                cls.docs.update({d["title"]: d for d in yaml.safe_load_all(h)})
        S._CACHE["key"] = None
        cls.loaded = dict(S.load(dirs=(S.SAAS_BUNDLED,)))
        S.load, S.RULE_DIRS = (lambda *a, **k: cls.loaded), (S.SAAS_BUNDLED,)
        cls.env = os.environ.pop("INTACT_FUSION_RUST", None)
        if not cls.fast:
            native.lib = None

    @classmethod
    def tearDownClass(cls):
        S.load, S.RULE_DIRS, native.lib = cls.old
        if cls.env is not None:
            os.environ["INTACT_FUSION_RUST"] = cls.env
        S._CACHE["key"] = None

    def read(self, *rows):
        self.assertEqual(native.on(), self.fast)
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
            if "correlation" in self.docs[title] or title.startswith("M365"):
                continue
            law = {re.sub(r"\W", "_", k) + "_s": v for k, v in X._flat(hits[0]).items() if v not in (None, "")}
            for name, r in {"envelope": {"_index": "x", "_source": hits[0]}, "Log Analytics": {"TimeGenerated": at(0), **law}}.items():
                with self.subTest(f"{title}: {name}"):
                    self.assertIn(title, self.found(r))

    def test_m365_in_its_other_exports(self):
        sent = {"Workload": "OfficeWorkload", "CreationTime": "TimeGenerated", "ObjectId": "OfficeObjectId", "Id": "OfficeId"}
        text = lambda v: json.dumps(v) if isinstance(v, (dict, list)) else v  # noqa: E731
        for title, (hits, _) in RULES.items():
            if not title.startswith("M365"):
                continue
            forms = {"Purview search": [{"CreationDate": r["CreationTime"], "UserIds": r["UserId"], "Operations": r["Operation"], "AuditData": json.dumps(r)} for r in hits],
                     "Sentinel": [{**{sent.get(k, k): text(v) for k, v in r.items()}, "Type": "OfficeActivity"} for r in hits],
                     "Elastic": [{"@timestamp": r["CreationTime"], "event": {"action": r["Operation"], "provider": r["Workload"], "outcome": "success"}, "user": {"id": r["UserId"]},
                                  "o365": {"audit": {**r, **({"Parameters": {p["Name"]: p["Value"] for p in r["Parameters"]}} if "Parameters" in r else {})}}} for r in hits]}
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
                self.assertIn("mfa-fatigue", got(*(row("eve", i * 5, False, True) for i in range(6))))
                self.assertEqual(got(*(row(f"u{i}", i, True, False) for i in range(12))), set())
                r = self.read(row("eve", 1, False, False))[0]["n"]
                self.assertEqual((r["user"], r["src_ip"]), ("eve", IP))

    def test_ping_federate_audit_log(self):
        line = lambda i, st="failure": f"2026-12-20 10:00:{i:02d},123| tid:ae14b5ce8{i}| AUTHN_ATTEMPT| u{i}| {IP} | | sp:shop| SAML20| sso.example.org| IdP| {st}| Form| x| 12"  # noqa: E731
        self.assertIn("password-spray", self.found("\n".join(map(line, range(12))), kind="behaviour"))
        self.assertEqual(self.found("\n".join(line(i, "success") for i in range(12)), kind="behaviour"), {})

    def test_the_rules_are_generic_and_say_their_source(self):
        self.assertEqual(len({d["id"] for d in self.docs.values()}), len(self.docs))
        for d in self.docs.values():
            published = [r for r in d.get("references") or [] if re.search(r"github\.com/(panther-labs|Azure/Azure-Sentinel|chronicle|okta|splunk|SigmaHQ)", r)]
            self.assertEqual("condition adapted" in d["author"], bool(published), d["title"])


class Fast(Rules):
    fast = True

    def test_the_facts_are_the_same(self):
        odd = [None, "", "x", 0, 7, True, [], {}, "[", '[{"a": 1}, {"b', ["a", 1], {"a": {"b": 1}}, '[{"type": "USER", "x": {"y": 1}}]', "fp"]
        rows = [r for hits, quiet in RULES.values() for r in (*hits[:3], *quiet[:3])]
        for i, r in enumerate(rows):
            for shape in (r, {"data": r}):
                keys = list(X._flat(shape))
                for j in range(12):
                    flat = X._flat(shape)
                    if j:                                  # one field gone, one with an odd value
                        flat.pop(keys[(i * 7 + j * 3) % len(keys)])
                        flat[keys[(i * 5 + j) % len(keys)]] = odd[(i + j) % len(odd)]
                    self.assertEqual(native.lib._saas_facts(flat), saas_audit.facts(flat), flat)


class Reading(unittest.TestCase):
    def test_a_product_is_not_guessed_from_two_common_names(self):
        for row in ({"type": "s", "message": "x"}, {"type": "LOGIN", "user": "x"}, {"event_type": "x", "service": "y"}, {"action": "create", "username": "x"}, {"type": "A", "clientId": "c"},
                    {"type": "http", "client_id": "c", "status": 200}):
            self.assertEqual(saas_audit.facts(row), {}, row)

    def test_the_row_stays_as_it_is(self):
        flat = X._flat(p1("ROLE_ASSIGNMENT.CREATED", 0, ("USER", "eve")))
        before = dict(flat)
        X.sigma_event(flat)
        self.assertEqual(flat, before)


if __name__ == "__main__":
    unittest.main()
