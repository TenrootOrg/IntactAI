"""Rules that join two or more events about the same thing (Sigma `temporal`, `temporal_ordered`, `aliases`)
and the rules of config/sigma-cloud/intact_chains.yml: each has an attack and an everyday example."""
import glob
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import yaml  # noqa: E402
from _engine import S, X  # noqa: E402

IP, OFFICE = "203.0.113.9", "198.51.100.7"


def click(mail, at="10:00", **kw):
    return {"TimeGenerated": f"2026-09-01T{at}:00Z", "Url": "https://offer.example.net/", "ActionType": "ClickAllowed", "AccountUpn": "ann@example.org",
            "Workload": "Email", "NetworkMessageId": mail, "IPAddress": OFFICE, "ThreatTypes": "", "IsClickedThrough": "False", **kw}


def taken(mail, at="10:20", kind="Phish ZAP"):
    return {"TimeGenerated": f"2026-09-01T{at}:00Z", "NetworkMessageId": mail, "ActionType": kind, "Action": "Moved to quarantine", "ActionTrigger": "SpecialAction",
            "RecipientEmailAddress": "ann@example.org", "ThreatTypes": kind.split()[0]}


def audit(op, target, at="10:00", ip=IP, who="ann@example.org"):
    return {"TimeGenerated": f"2026-09-01T{at}:00Z", "OperationName": op, "Category": "ApplicationManagement", "LoggedByService": "Core Directory", "Result": "success",
            "InitiatedBy": json.dumps({"user": {"id": "1", "userPrincipalName": who, "ipAddress": ip}}),
            "TargetResources": json.dumps([{"id": "7", "displayName": target, "type": "Application", "modifiedProperties": []}])}


def app_in(name, at="10:30", ip=IP, code="0"):
    return {"TimeGenerated": f"2026-09-01T{at}:00Z", "OperationName": "Sign-in activity", "Category": "ServicePrincipalSignInLogs", "ServicePrincipalName": name,
            "ServicePrincipalId": "44", "AppId": "55", "IPAddress": ip, "ResultType": code, "ResourceDisplayName": "Microsoft Graph"}


def user_in(who="ann@example.org", at="10:00", risk="medium", code="0"):
    return {"TimeGenerated": f"2026-09-01T{at}:00Z", "OperationName": "Sign-in activity", "Category": "SignInLogs", "UserPrincipalName": who, "IPAddress": IP,
            "ResultType": code, "AppDisplayName": "Office portal", "RiskLevelDuringSignIn": risk, "RiskState": "none"}


def aws(name, at="10:00", who="AKIAEXAMPLEOLD", ip=IP, req=None, resp=None, **kw):
    return {"eventVersion": "1.08", "eventTime": f"2026-09-01T{at}:00Z", "eventSource": "iam.amazonaws.com", "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.15", "userIdentity": {"type": "IAMUser", "userName": "ann", "arn": "arn:aws:iam::111122223333:user/ann", "accessKeyId": who},
            "requestParameters": req, "responseElements": resp, **kw}


def log_file(name, at="10:00", bucket="corp-audit", **kw):
    return aws(name, at, eventSource="s3.amazonaws.com", req={"bucketName": bucket, "key": "AWSLogs/111122223333/CloudTrail/eu-west-1/2026/12/20/a.json.gz"}, **kw)


def machine(name, at="10:00", role="app/i-0123456789abcdef0", req=None):
    who = {"type": "AssumedRole", "arn": f"arn:aws:sts::111122223333:assumed-role/{role}", "accountId": "111122223333"}
    return {**aws(name, at, req=req), "eventSource": "ssm.amazonaws.com", "userIdentity": who}


def m365(op, box="eve@example.org", at="10:00", who="adm@example.org", **kw):
    return {"CreationTime": f"2026-09-01T{at}:00", "Id": "1", "Operation": op, "OrganizationId": "o", "RecordType": 2, "ResultStatus": "Succeeded", "UserId": who,
            "Workload": "Exchange", "ClientIP": IP, "ObjectId": box, **kw}


APP = "0f8fad5b-d9cb-469f-a165-70867728950e"


def consent(everybody="False"):
    return m365("Consent to application.", APP, who="ann@example.org", Workload="AzureActiveDirectory", RecordType=8, ModifiedProperties=[
        {"Name": "ConsentContext.IsAdminConsent", "NewValue": everybody, "OldValue": ""}, {"Name": "ConsentAction.Permissions", "NewValue": "Scope: Mail.Read User.Read", "OldValue": ""}])


def app_mail(app=APP, client="Client=REST;Client=RESTSystem"):
    return m365("MailItemsAccessed", "ann@example.org", "10:30", "ann@example.org", AppId=app, Parameters=[{"Name": "MailAccessType", "Value": "Sync"}, {"Name": "ClientInfoString", "Value": client}])


def given(who="adm"):
    return m365("Add-MailboxPermission", Parameters=[{"Name": "Identity", "Value": "eve"}, {"Name": "User", "Value": who}, {"Name": "AccessRights", "Value": "FullAccess"}])


def read_mail(who="adm@example.org", box="eve@example.org", kind=2):
    return m365("MailItemsAccessed", box, "10:30", who, MailboxOwnerUPN=box, LogonType=kind)


def mail_rule(name, value, who="ann@example.org", at="11:00"):
    return m365("New-InboxRule", at=at, who=who, Parameters=[{"Name": name, "Value": value}])


def entra_consent():
    return {**audit("Consent to application", "Mail helper"), "TargetResources": [{"displayName": "Mail helper", "id": APP, "modifiedProperties": [
        {"displayName": "ConsentContext.IsAdminConsent", "newValue": '"False"'}, {"displayName": "ConsentAction.Permissions", "newValue": '"Scope: MailboxSettings.ReadWrite"'}]}]}


def useradd(who, day="Apr 19"):
    return f"{day} 22:45:13 app1 useradd[2053]: new user: name={who}, UID=1003, GID=1003, home=/home/{who}, shell=/bin/bash"


def ssh(who, ip=IP):
    return f"Apr 19 23:01:00 app1 sshd[1082]: Accepted password for {who} from {ip} port 60189 ssh2"


def web(way, path, at="02:17", ip=IP, code=200):
    return f'{ip} - - [23/Jul/2026:07:{at} +0000] "{way} {path} HTTP/1.1" {code} 1439 "-" "Mozilla/5.0"'


ADMIN = {"userName": "help", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
KEY = {"accessKey": {"accessKeyId": "AKIAEXAMPLENEW", "userName": "help", "status": "Active"}}
TAKEOVER = [aws("CreateUser", "10:00", req={"userName": "help"}), aws("AttachUserPolicy", "10:01", req=ADMIN), aws("CreateAccessKey", "10:02", req={"userName": "help"}, resp=KEY)]
METHOD = "User registered security info"

BROKER = {**user_in(risk="none"), "AppId": "29d9ed98-a469-4536-ade2-f981bc1d605e", "AppDisplayName": "Microsoft Authentication Broker", "OriginalTransferMethod": "none"}
BROWSER = {**user_in(at="10:05", risk="none"), "AppDisplayName": "OfficeHome", "IncomingTokenType": "primaryRefreshToken", "OriginalTransferMethod": "deviceCodeFlow", "UserAgent": "Mozilla/5.0 (Windows NT 10.0)"}

# rule: (attack, [everyday, ...])
def door(who, at="10:00", ip=IP, client="IMAP4", code="50126", flow="none"):
    return {**user_in(who, at, "none", code), "IPAddress": ip, "ClientAppUsed": client, "AuthenticationProtocol": flow}


def okta(op, at="10:00", who="ann@example.org", ok=True, known=True, why=""):
    seen = "{New Geo-Location=%s, New Device=%s, New Country=%s, Velocity=NEGATIVE}" % (("NEGATIVE",) * 3 if known else ("POSITIVE",) * 3)
    return {"uuid": op + at, "published": f"2026-12-20T{at}:00.000Z", "eventType": op, "actor": {"type": "User", "alternateId": who}, "client": {"ipAddress": IP, "userAgent": {"rawUserAgent": "Mozilla/5.0"}},
            "outcome": {"result": "SUCCESS" if ok else "FAILURE", "reason": why}, "debugContext": {"debugData": {"behaviors": seen}}}


def google(app, op, at="10:00", who="ann@example.org", **parameters):
    return {"id": {"time": f"2026-12-20T{at}:00.000Z", "applicationName": app, "uniqueQualifier": op + at}, "actor": {"email": who}, "ipAddress": IP,
            "events": [{"name": op, "parameters": [{"name": k, "value": v} for k, v in parameters.items()]}]}


def prompt(at="10:00", who="ann@example.org", said="Challenge Failed."):
    return google("login", "login_challenge", at, who, login_challenge_method="google_prompt", login_challenge_status=said)


def session(country, at="10:00", sid="s-1", code="0"):
    return {**user_in(at=at, risk="none", code=code), "SessionId": sid, "Location": country}


def on_device(system, at="10:00", device="d-1", code="0"):
    return {**user_in(at=at, risk="none", code=code), "DeviceDetail": json.dumps({"deviceId": device, "operatingSystem": system})}


def reset(who, at="10:00", ip=IP):
    return {**audit("Self-service password reset flow activity progress", who, at, ip, who), "LoggedByService": "Self-service Password Management", "Category": "UserManagement"}


def center(i, said="Failure", ip=IP):
    return {"eventVersion": "1.08", "eventTime": f"2026-09-01T10:{i:02}:00Z", "eventSource": "signin.amazonaws.com", "eventName": "CredentialVerification", "awsRegion": "eu-west-1",
            "sourceIPAddress": ip, "userAgent": "Mozilla/5.0", "userIdentity": {"type": "Unknown", "accountId": "111122223333"}, "eventType": "AwsServiceEvent",
            "serviceEventDetails": {"CredentialVerification": said}, "additionalEventData": {"CredentialType": "PASSWORD", "AuthWorkflowID": f"w-{i}"}}


def started(image, cmd, at="10:00", pc="ws1"):
    return {"TimeCreated": f"2026-09-01T{at}:00Z", "Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": pc, "Image": image, "CommandLine": cmd,
            "ParentImage": "C:\\Windows\\explorer.exe", "User": "CORP\\ann"}


HELP = started("C:\\Program Files\\WindowsApps\\QuickAssist\\QuickAssist.exe", "QuickAssist.exe")
FETCH = ("C:\\Windows\\System32\\curl.exe", "curl -o C:\\ProgramData\\a.zip https://files.example.net/a.zip")


ANN, BOB, DAN = "ann@example.org", "bob@example.org", "dan@example.org"
RULES = {
    "M365 Link Opened Before Defender Took the Mail Back": (
        [click("m1"), taken("m1")],
        [[click("m1"), taken("m2")],                                        # another mail
         [taken("m1", "09:00"), click("m1", ActionType="ClickBlocked")],    # Defender stopped the click
         [click("m1"), taken("m1", kind="Spam ZAP")],                       # advertising
         [click(""), taken("")]]),
    "Entra Application Used From the Address That Gave It a New Secret": (
        [audit("Add service principal credentials", "DemoApp"), app_in("DemoApp")],
        [[audit("Add service principal credentials", "DemoApp", ip=OFFICE), app_in("DemoApp")],      # its own server
         [app_in("DemoApp", "09:00"), audit("Add service principal credentials", "DemoApp")],         # before the new secret
         [audit("Add service principal credentials", "DemoApp"), app_in("OtherApp")],
         [audit("Add service principal credentials", "DemoApp"), app_in("DemoApp", code="7000215")]]),
    "Entra Sign-in Method or Device Registered After a Risky Sign-in": (
        [user_in(), audit(METHOD, "ann@example.org", "10:05")],
        [[user_in(risk="none"), audit(METHOD, "ann@example.org", "10:05")],
         [user_in(code="50126"), audit(METHOD, "ann@example.org", "10:05")],                          # the risky sign-in was refused
         [user_in(who="bob@example.org"), audit(METHOD, "ann@example.org", "10:05")]]),
    "AWS New User With All Rights and a Sign-in Within an Hour": (
        TAKEOVER,
        [[TAKEOVER[0], TAKEOVER[2]],                                                                  # no rights
         [{**TAKEOVER[0], "userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9"}, *TAKEOVER[1:]],
         [TAKEOVER[0], {**TAKEOVER[1], "errorCode": "AccessDenied"}, TAKEOVER[2]],
         [TAKEOVER[0], TAKEOVER[1], aws("CreateAccessKey", "15:02", req={"userName": "help"}, resp=KEY)]]),
    "AWS Keys of Another User Swapped": (
        [aws("DeleteAccessKey", req={"userName": "bob", "accessKeyId": "AKIA1"}), aws("CreateAccessKey", "10:01", req={"userName": "bob"})],
        [[aws("CreateAccessKey", req={"userName": "bob"}), aws("DeleteAccessKey", "10:05", req={"userName": "bob", "accessKeyId": "AKIA1"})],       # an ordinary change
         [aws("DeleteAccessKey", req={"userName": "ann", "accessKeyId": "AKIA1"}), aws("CreateAccessKey", "10:01", req={"userName": "ann"})],       # her own key
         [aws("DeleteAccessKey", req={"userName": "bob", "accessKeyId": "AKIA1"}), aws("CreateAccessKey", "10:01", req={"userName": "carl"})],      # another user
         [aws(n, at, req={"userName": "bob"}, userAgent="APN/1.0 Terraform/1.9") for n, at in (("DeleteAccessKey", "10:00"), ("CreateAccessKey", "10:01"))]]),
    "AWS User Tagged, Then Got a New Key or Password": (
        [aws("TagUser", req={"userName": "bob", "tags": [{"key": "team", "value": "x"}]}), aws("CreateAccessKey", "10:20", req={"userName": "bob"})],
        [[aws("TagUser", req={"userName": "bob"}), aws("CreateAccessKey", "12:20", req={"userName": "bob"})],
         [aws("TagUser", req={"userName": "bob"}), aws("CreateAccessKey", "10:20", req={"userName": "carl"})],
         [aws("TagUser", req={"userName": "bob"}, errorCode="AccessDenied"), aws("CreateAccessKey", "10:20", req={"userName": "bob"})]]),
    "AWS User Asked What It May Do": (
        [aws("ListUserPolicies", req={"userName": "ann"}), aws("ListAttachedUserPolicies", "10:01", req={"userName": "ann"})],
        [[aws("ListUserPolicies", req={"userName": "ann"}), aws("ListUserPolicies", "10:01", req={"userName": "ann"})],          # one question
         [aws("ListUserPolicies", req={"userName": "bob"}), aws("ListAttachedUserPolicies", "10:01", req={"userName": "bob"})],   # an administrator
         [aws(n, req={"userName": "ann"}, sessionCredentialFromConsole="true") for n in ("ListUserPolicies", "ListAttachedUserPolicies")],
         [aws(n, req={"userName": "ann"}, userAgent="APN/1.0 Terraform/1.9") for n in ("ListUserPolicies", "ListAttachedUserPolicies")]]),
    "AWS User Asked What It May Do, Then Reached a Secret or Ran Code": (
        [aws("GetUserPolicy", req={"userName": "ann", "policyName": "p"}), aws("GetSecretValue", "10:05", req={"secretId": "s"})],
        [[aws("GetSecretValue", "09:55", req={"secretId": "s"}), aws("GetUserPolicy", req={"userName": "ann", "policyName": "p"})],
         [aws("GetUserPolicy", req={"userName": "ann", "policyName": "p"}), aws("GetSecretValue", "10:05", req={"secretId": "s"}, errorCode="AccessDenied")]]),
    "AWS Key Asked Who It Is, Then Found and Read a Secret": (
        [aws("GetCallerIdentity"), aws("ListSecrets", "10:02"), aws("GetSecretValue", "10:03", req={"secretId": "s"})],
        [[aws("GetCallerIdentity"), aws("GetSecretValue", "10:03", req={"secretId": "s"})],                                      # a program that knows its secret
         [aws("GetCallerIdentity"), aws("ListSecrets", "10:02"), aws("GetSecretValue", "10:30", req={"secretId": "s"})],
         [aws("GetCallerIdentity"), aws("ListSecrets", "10:02"), aws("GetSecretValue", "10:03", req={"secretId": "s"}, errorCode="AccessDenied")]]),
    "AWS Session on an Instance Opened, Other Ways to It Refused": (
        [aws("StartSession", req={"target": "i-1"}), aws("SendCommand", "10:01", errorCode="AccessDenied")],
        [[aws("StartSession", req={"target": "i-1"}), aws("SendCommand", "10:01")],
         [aws("StartSession", req={"target": "i-1"}), aws("SendCommand", "12:01", errorCode="AccessDenied")]]),
    "AWS Key of Another User Made and Used From One Address": (
        [TAKEOVER[2], aws("GetUser", "10:09", who="AKIAEXAMPLENEW")],
        [[TAKEOVER[2], aws("GetUser", "10:09", who="AKIAEXAMPLENEW", ip=OFFICE)],                     # the program that got the key
         [aws("CreateAccessKey", "10:02", req={"userName": "ann"}, resp=KEY), aws("GetUser", "10:09", who="AKIAEXAMPLENEW")]]),   # a new key of one's own
    "AWS Audit Log File Read and Written Back": (
        [log_file("GetObject"), log_file("PutObject", "10:04")],
        [[log_file("PutObject"), log_file("GetObject", "10:04")],                                     # CloudTrail's own order
         [log_file("GetObject"), log_file("PutObject", "10:04", bucket="copy-of-logs")],             # a copy in another place
         [log_file("GetObject"), log_file("PutObject", "10:04", errorCode="AccessDenied")]]),
    "AWS Machine Read a Protected Value, Then Sent a Command to Other Machines": (
        [machine("GetParameter", req={"name": "/app/key", "withDecryption": True}), machine("SendCommand", "10:01", req={"documentName": "AWS-RunShellScript"})],
        [[machine("GetParameter", req={"name": "/app/key", "withDecryption": False}), machine("SendCommand", "10:01", req={"documentName": "AWS-RunShellScript"})],
         [machine("GetParameter", req={"name": "/app/key", "withDecryption": True}), machine("SendCommand", "10:30", req={"documentName": "AWS-RunShellScript"})],
         [machine("GetParameter", req={"name": "/app/key", "withDecryption": True}), machine("SendCommand", "10:01", role="deploy/ci-run", req={"documentName": "AWS-RunShellScript"})]]),
    "Entra Device Registered After a Sign-in With a Device Code": (
        [{**user_in(risk="none"), "AuthenticationProtocol": "deviceCode"}, audit("Register device", "PC-1", "10:05")],
        [[user_in(risk="none"), audit("Register device", "PC-1", "10:05")],                           # an ordinary sign-in
         [{**user_in(risk="none"), "AuthenticationProtocol": "deviceCode"}, audit("Register device", "PC-1", "10:05", ip=OFFICE)],
         [{**user_in(risk="none", code="50199"), "AuthenticationProtocol": "deviceCode"}, audit("Register device", "PC-1", "10:05")]]),
    "Entra Device Code Used to Register, Then a Browser Opened the Account": (
        [{**BROKER, "AuthenticationProtocol": "deviceCode"}, BROWSER],
        [[{**BROKER, "AppId": "1", "AppDisplayName": "Microsoft Azure PowerShell", "AuthenticationProtocol": "deviceCode"}, BROWSER],     # an administrator at the command line
         [BROKER, BROWSER], [{**BROKER, "AuthenticationProtocol": "deviceCode"}, {**BROWSER, "OriginalTransferMethod": "none"}],
         [{**BROKER, "AuthenticationProtocol": "deviceCode"}, {**BROWSER, "UserPrincipalName": "bob@example.org"}]]),
    "Entra Device Registered and Removed Again Within an Hour": (
        [audit("Register device", "PC-1"), audit("Unregister device", "PC-1", "10:05")],
        [[audit("Register device", "PC-1"), audit("Unregister device", "PC-2", "10:05")],
         [audit("Register device", "PC-1"), audit("Unregister device", "PC-1", "15:05")]]),
    "Okta Sign-in Method Added After a Refused Second Factor": (
        [okta("user.authentication.auth_via_mfa", ok=False, why="User rejected Okta push verify"), okta("user.mfa.factor.activate", "10:10")],
        [[okta("user.authentication.auth_via_mfa"), okta("user.mfa.factor.activate", "10:10")],
         [okta("user.mfa.factor.activate"), okta("user.authentication.auth_via_mfa", "10:10", ok=False, why="User rejected Okta push verify")],      # the new telephone is tried
         [okta("user.authentication.auth_via_mfa", ok=False, why="User rejected Okta push verify"), okta("user.mfa.factor.activate", "10:10", who="eve@example.org")]]),
    "Google Workspace Passkey or Device Added After a Refused Prompt": (
        [prompt(), google("user_accounts", "passkey_enrolled", "10:10")],
        [[prompt(said="Challenge Passed."), google("user_accounts", "passkey_enrolled", "10:10")], [google("user_accounts", "passkey_enrolled"), prompt("10:10")],
         [prompt(), google("user_accounts", "passkey_enrolled", "10:10", "eve@example.org")], [prompt(), google("mobile", "DEVICE_REGISTER_UNREGISTER_EVENT", "10:10", ACCOUNT_STATE="UNREGISTERED")]]),
    "Google Workspace Passkey or Device Added After a Suspicious Sign-in": (
        [google("login", "login_success", is_suspicious=True), google("mobile", "DEVICE_REGISTER_UNREGISTER_EVENT", "15:10", ACCOUNT_STATE="REGISTERED")],
        [[google("login", "login_success", is_suspicious=False), google("user_accounts", "passkey_enrolled", "10:10")], [google("login", "suspicious_login"), google("drive", "view", "10:10")]]),
    "Google Workspace Data Taken and the Alerts Deleted": (
        [google("admin", "DOWNLOAD_USERLIST_CSV"), google("admin", "ALERT_CENTER_BATCH_DELETE_ALERTS", "12:00")],
        [[google("admin", "DOWNLOAD_USERLIST_CSV"), google("admin", "ALERT_CENTER_BATCH_DELETE_ALERTS", "12:00", "eve@example.org")], [google("admin", "DOWNLOAD_USERLIST_CSV"), google("admin", "CREATE_USER", "12:00")]]),
    "Okta Sign-in Method Added From a New Place on a New Computer": (
        [okta("user.session.start", known=False), okta("user.mfa.factor.activate", "10:10")],
        [[okta("user.session.start"), okta("user.mfa.factor.activate", "10:10")],
         [okta("user.session.start", known=False), okta("user.mfa.factor.activate", "14:10")],
         [okta("user.session.start", known=False), okta("user.authentication.sso", "10:10")]]),
    "Entra Account Taken Over: New Password, Old Sign-in Methods Out, New One In": (
        [audit("Reset password (self-service)", "ann@example.org"), audit("User deleted security info", "ann@example.org", "10:10"), audit("User registered security info", "ann@example.org", "10:15")],
        [[audit("User registered security info", "ann@example.org"), audit("User deleted security info", "ann@example.org", "10:10")],                    # a new telephone
         [audit("Reset password (self-service)", "ann@example.org"), audit("User registered security info", "ann@example.org", "10:10")],
         [audit("Reset password (self-service)", "ann@example.org"), audit("User deleted security info", "eve@example.org", "10:10", who="eve@example.org"),
          audit("User registered security info", "ann@example.org", "10:15")]]),
    "Entra Sign-in Method Added After a Refused Second Factor": (
        [user_in(code="500121"), audit(METHOD, "ann@example.org", "10:30")],
        [[user_in(code="50126"), audit(METHOD, "ann@example.org", "10:30")], [user_in(code="500121"), audit(METHOD, "ann@example.org", "10:30", ip=OFFICE)]]),
    "M365 New Sign-in Method, Then the Mailbox Searched for Payments": (
        [m365("User registered security info", at="10:00"), m365("SearchQueryInitiatedExchange", at="10:20", QueryText="bank details")],
        [[m365("User registered security info", at="10:00"), m365("SearchQueryInitiatedExchange", at="10:20", QueryText="holiday plan")], [m365("SearchQueryInitiatedExchange", at="10:20", QueryText="bank details")]]),
    "M365 Application Got Consent From a User and Read the Mail": (
        [consent(), app_mail()], [[consent(), app_mail("7c9e6679-7425-40de-944b-e07fc1f90ae7")], [consent("True"), app_mail()], [consent(), app_mail(client="Client=OWA")]]),
    "M365 Consent to an Application, Then a Mail Rule That Hides or Forwards": (
        [consent(), mail_rule("ForwardTo", "x@evil.example")], [[consent(), mail_rule("SubjectContainsWords", "newsletter")], [consent(), mail_rule("DeleteMessage", "True", "eve@example.org")]]),
    "Entra Consent to an Application, Then a Mail Rule That Hides or Forwards": (
        [entra_consent(), mail_rule("MoveToFolder", "RSS Feeds")], [[entra_consent(), mail_rule("MoveToFolder", "Projects")], [mail_rule("MoveToFolder", "RSS Feeds", at="08:00"), entra_consent()]]),
    "M365 Administrator Opened a Mailbox and Read It": (
        [given(), read_mail()],
        [[given("bob"), read_mail("bob@example.org")],                                                # rights for somebody else
         [given(), read_mail(box="adm@example.org", kind=0)], [given(), read_mail(box="dan@example.org")]]),
    "M365 Rights on a Mailbox Given and Removed by the Same Administrator": (
        [given(), m365("Remove-MailboxPermission", at="16:00")],
        [[given(), m365("Remove-MailboxPermission", at="16:00", box="dan@example.org")], [given(), m365("Remove-MailboxPermission", at="16:00", who="other@example.org")]]),
    "Linux New Account Signs In From the Internet Within a Day": (
        [useradd("dora"), ssh("dora")],
        [[useradd("dora"), ssh("dora", ip="10.0.0.7")], [useradd("dora"), ssh("emil")], [useradd("dora", "Apr 17"), ssh("dora")]]),
    "Web Script Uploaded and Opened by the Same Visitor": (
        [web("POST", "/shop/upload/"), web("GET", "/shop/files/a.php?x=1", "02:40")],
        [[web("POST", "/shop/upload/"), web("GET", "/shop/files/a.png", "02:40")], [web("POST", "/shop/upload/"), web("GET", "/shop/files/a.php", "02:40", OFFICE)],
         [web("POST", "/shop/upload/"), web("GET", "/shop/files/a.php", "02:40", code=404)], [web("POST", "/shop/upload/"), web("GET", "/shop/files/a.php", "40:40")]]),
    "One Address Tried Several Accounts Through an Old Mail Protocol": (
        [door(ANN), door(BOB, "10:10"), door(DAN, "10:20", client="Mobile Apps and Desktop clients", flow="ropc")],
        [[door(ANN), door(BOB, "10:10"), door(BOB, "10:20")], [door(w, client="Browser") for w in (ANN, BOB, DAN)],
         [door(ANN), door(BOB, ip=OFFICE), door(DAN, ip="192.0.2.4")], [door(ANN), door(BOB, "12:00"), door(DAN, "14:00")]]),
    "One Session Used From Two Countries": (
        [session("DE"), session("BR", "10:30")],
        [[session("DE"), session("DE", "10:30")], [session("DE"), session("BR", "10:30", "s-2")], [session("DE"), session("BR", "10:30", code="50074")], [session("DE"), session("BR", "14:00")]]),
    "One Registered Computer Seen With Two Operating Systems": (
        [on_device("Windows 10"), on_device("Linux", "10:30")],
        [[on_device("Windows"), on_device("Windows 10", "10:30")], [on_device("Ios"), on_device("MacOs", "10:30")],     # an iPad in desktop mode
         [on_device("Windows"), on_device("Linux", "10:30", "d-2")], [on_device("Windows"), on_device("Linux", "10:30", code="50074")]]),
    "One Address Started Password Resets for Several Users": (
        [reset(ANN), reset(BOB, "10:03"), reset(DAN, "10:06")],
        [[reset(ANN), reset(ANN, "10:03"), reset(BOB, "10:06")], [reset(ANN), reset(BOB, ip=OFFICE), reset(DAN, ip="192.0.2.4")], [reset(ANN), reset(BOB, "11:00"), reset(DAN, "12:00")]]),
    "Many Wrong Passwords at AWS Identity Center From One Address": (
        [center(i) for i in range(10)],
        [[center(i, "Success") for i in range(10)], [center(i) for i in range(5)], [center(i, ip=f"192.0.2.{i + 1}") for i in range(10)]]),
    "Commands on a Computer During a Quick Assist Session": (
        [HELP, started(*FETCH, at="10:06")],
        [[HELP, started(*FETCH, at="10:06", pc="ws2")],                      # another computer
         [started(*FETCH, at="09:50"), HELP],                                # before the session
         [HELP, started("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c ipconfig", at="10:06")]]),
}


def lines(rows):
    return "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows)


def found(rows):
    text = lines(rows)
    out = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
    return {r["n"]["rule"]: r["n"] for r in out if "correlation" in (r.get("raw") or {})}


class Chains(unittest.TestCase):
    with open(os.path.join(S.CLOUD_BUNDLED, "intact_chains.yml"), encoding="utf-8") as _h:
        docs = [d for d in yaml.safe_load_all(_h) if d]

    def test_each_rule_has_its_examples_and_fires_on_the_attack_only(self):
        self.assertEqual({d["title"] for d in self.docs if "correlation" in d}, set(RULES))
        for title, (attack, everyday) in RULES.items():
            with self.subTest(title):
                self.assertIn(title, found(attack))
                self.assertIn(title, found(attack[::-1]), "the order in the file is not the order in time")
            for i, rows in enumerate(everyday):
                with self.subTest(title, everyday=i):
                    self.assertNotIn(title, found(rows))

    def test_one_link_alone_is_no_detection(self):
        for title, (attack, _) in RULES.items():
            for row in attack:
                out = X._read_piece("c", "r", lines([row]), lambda *a, **k: None, use_model=False)[0]
                said = str([r["n"].get("detected_by") for r in out])
                for d in self.docs:
                    if "name" in d:
                        self.assertNotIn(d["title"], said)

    def test_a_rule_of_its_own_is_not_silent_because_a_count_uses_it(self):
        """A base rule of a count reports nothing itself, unless the count says `generate`: "Startup Script Read By A Person" was silent."""
        rules, heard, bases = {}, set(), set()
        for path in glob.glob(os.path.join(_HERE, "../modules/backend/config/sigma-*/intact*.yml")):
            with open(path) as fh:
                for d in filter(None, yaml.safe_load_all(fh)):
                    rules[d.get("name")] = d
                    c = d.get("correlation") or {}
                    (heard if c.get("generate") or d.get("generate") else bases).update(c.get("rules") or [])
        self.assertEqual([], [rules[n]["title"] for n in bases - heard if n in rules and rules[n]["level"] != "informational" and "(counted event)" not in rules[n]["title"]])

    def test_the_finding_names_its_links_and_who(self):
        n = found(RULES["M365 Link Opened Before Defender Took the Mail Back"][0])["M365 Link Opened Before Defender Took the Mail Back"]
        self.assertIn("M365 Link Opened in a Mail, then M365 Mail Judged Malicious After It Was Delivered within 7 days", n["message"])
        self.assertEqual((n["severity"], n["user"], n["ts"][:16], n["until"][:16]), ("high", "ann@example.org", "2026-09-01T10:00", "2026-09-01T10:20"))

    def test_two_files_of_one_export_are_joined(self):
        from services.fusion import native
        counts = native.sigma().counts()
        for row in RULES["M365 Link Opened Before Defender Took the Mail Back"][0]:
            s = X._read_piece("c", "r", lines([row]), lambda *a, **k: None, use_model=False)[1]
            counts.add(s.pop("counted", None))
        self.assertIn("M365 Link Opened Before Defender Took the Mail Back", str(counts.rows()))

    def test_a_chain_without_a_shared_thing_is_refused(self):
        base = {"title": "a", "name": "a", "logsource": {"product": "x"}, "detection": {"s": {"f": "1"}, "condition": "s"}}
        for bad in ({"rules": ["a", "a"]}, {"rules": ["a"], "group-by": ["h"]}):
            with self.assertRaises(S.Unsupported):
                S.compile_correlation({"title": "t", "correlation": {"type": "temporal", "timespan": "1h", **bad}}, {"a": base})


if __name__ == "__main__":
    unittest.main()
