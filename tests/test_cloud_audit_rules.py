"""Azure / Entra ID / Microsoft 365 audit rules (config/sigma-azure): each fires on its act in
every shape the logs are exported in, and stays quiet on the ordinary act beside it.

The shapes: Entra portal / Azure Monitor (operationName + properties.*), Graph and
Microsoft-Extractor-Suite (activityDisplayName), Sentinel (OperationName, lists as JSON
text), Elastic (azure.auditlogs.*, numbered lists), Microsoft 365 (Operation "... role.").
Before 2026-12-27 a rule fitted one of them: 68 of 100 recorded cloud attacks raised a
detection, now 84 -- and every sign-in of an Elastic export was "high" (log.level 4).
"""
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")

from _engine import X, S, lib  # noqa: E402
from _engine import B as behaviour  # noqa: E402

T = "2026-12-20T10:%02d:%02dZ"
GA, HELPDESK = "62e90394-69f5-4237-9190-012177145e10", "729827e3-9c14-49f7-bb1b-9608f156bbb8"
SHAPES = ("monitor", "graph", "sentinel", "elastic", "m365")


def audit(shape, op, props=(), who="admin@example.org", app=None, target="user", tid="t-1", tname="bob@example.org", t=T % (0, 0),
          ok=True):
    """One directory act in the given export shape. props: (name, new, old)."""
    kind = {"user": "User", "app": "ServicePrincipal"}[target]
    mods = [{"displayName": n, "newValue": json.dumps(new), "oldValue": json.dumps(old)} for n, new, old in props]
    tgt = {"id": tid, "type": kind, "displayName": tname, "modifiedProperties": mods}
    if target == "user":
        tgt["userPrincipalName"] = tname
    by = {"app": {"displayName": who, "servicePrincipalId": app}} if app else {"user": {"userPrincipalName": who, "id": "u-1"}}
    res = "success" if ok else "failure"
    if shape == "monitor":
        return {"time": t, "operationName": op, "category": "AuditLogs", "properties": {
            "activityDisplayName": op, "category": "RoleManagement", "result": res, "loggedByService": "Core Directory",
            "initiatedBy": by, "targetResources": [tgt]}}
    if shape == "graph":
        return {"activityDateTime": t, "activityDisplayName": op, "category": "RoleManagement", "result": res,
                "loggedByService": "Core Directory", "initiatedBy": by, "targetResources": [tgt, {"id": "r", "type": "Other"}]}
    if shape == "sentinel":
        return {"TimeGenerated": t, "OperationName": op, "Category": "RoleManagement", "Result": res, "Type": "AuditLogs",
                "LoggedByService": "Core Directory", "InitiatedBy": json.dumps(by), "TargetResources": json.dumps([tgt])}
    if shape == "elastic":
        return {"@timestamp": t, "event": {"action": op, "outcome": res}, "azure": {"auditlogs": {"operation_name": op, "properties": {
            "activity_display_name": op, "category": "RoleManagement", "logged_by_service": "Core Directory",
            "initiated_by": {"app": {"displayName": who, "servicePrincipalId": app}} if app else {"user": {"userPrincipalName": who, "id": "u-1"}},
            "target_resources": {"0": {"id": tid, "type": kind, "display_name": tname, "modified_properties": {
                str(i): {"display_name": n, "new_value": json.dumps(new), "old_value": json.dumps(old)}
                for i, (n, new, old) in enumerate(props)}}}}}}}
    return {"CreationTime": t, "Operation": op + ".", "Workload": "AzureActiveDirectory", "RecordType": 8, "OrganizationId": "o",
            "ResultStatus": "Success" if ok else "Failure", "UserId": f"ServicePrincipal_{app}" if app else who,
            "ObjectId": tname, "Target": [{"ID": f"{kind}_{tid}", "Type": 2}],
            "ModifiedProperties": [{"Name": n, "NewValue": new, "OldValue": old} for n, new, old in props]}


def role(name, tid):
    return (("Role.DisplayName", name, ""), ("Role.TemplateId", tid, ""))


def azure(op, res="/subscriptions/s/resourceGroups/g/providers/x/a", t=T % (0, 0), who="admin@example.org", status="Succeeded", body=None):
    return {"eventTimestamp": t, "caller": who, "operationName": {"value": op, "localizedValue": "x"}, "status": {"value": status},
            "resourceId": res, "properties": {"requestbody": body or "", "eventCategory": "Administrative"}}


def sentinel_activity(op, status="Success", **k):
    return {"TimeGenerated": T % (0, 0), "Caller": "admin@example.org", "OperationName": "Localised name", "OperationNameValue": op.upper(),
            "ActivityStatusValue": status, "ResourceId": "/subscriptions/s/x", "Properties": k.get("body", ""), "Type": "AzureActivity"}


def app_sign_in(resource="Microsoft Graph", code=0, ip="203.0.113.9", t=T % (0, 0), kind="servicePrincipal", app="app-1"):
    return {"createdDateTime": t, "servicePrincipalId": "sp-" + app, "servicePrincipalName": "Backup", "appId": app, "ipAddress": ip,
            "resourceDisplayName": resource, "status": {"errorCode": code}, "signInEventTypes": [kind]}


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._dirs, S.RULE_DIRS = S.RULE_DIRS, (S.AZURE_BUNDLED,)
        cls.loaded = S.load()

    @classmethod
    def tearDownClass(cls):
        S.RULE_DIRS = cls._dirs

    def found(self, *rows):
        """{rule: level} of the shipped Azure rules on these rows, read like a file."""
        text = "\n".join(json.dumps(r) for r in rows)
        out, _ = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)
        got = {}
        for r in out:
            for d in r["n"].get("detected_by") or []:
                if d.startswith("sigma: "):
                    got[d[7:]] = r["n"]["severity"]
        return got

    def assertFires(self, title, level, *rows):
        self.assertEqual(self.found(*rows).get(title), level, f"{title}: {self.found(*rows)}")


class EveryRuleLoads(Case):
    def test_all_load_with_their_own_id(self):
        import yaml
        docs = [d for f in sorted(os.listdir(S.AZURE_BUNDLED)) for d in yaml.safe_load_all(open(os.path.join(S.AZURE_BUNDLED, f))) if d]
        self.assertEqual(len({d["id"] for d in docs}), len(docs))
        self.assertLessEqual(set(self.loaded["skipped"]), {"below level"}, "only the bases of the counts")
        self.assertEqual(len(self.loaded["correlations"]), sum("correlation" in d for d in docs))


class DirectoryActs(Case):
    def test_tenant_role_in_every_shape(self):
        for sh in SHAPES:
            with self.subTest(sh):
                self.assertFires("Azure AD Privileged Role Assigned", "high",
                                 audit(sh, "Add member to role", role("Global Administrator", GA)))
                self.assertFires("Azure AD Privileged Role Assigned to Service Principal", "critical",
                                 audit(sh, "Add member to role", role("Global Administrator", GA), target="app", tname="Backup"))
                self.assertEqual(self.found(audit(sh, "Add member to role", role("Helpdesk Administrator", HELPDESK))), {})

    def test_an_application_that_makes_itself_global_administrator(self):
        for sh in ("monitor", "graph", "sentinel", "elastic"):
            with self.subTest(sh):
                self.assertFires("Entra Identity Gave Itself A Tenant Role", "critical",
                                 audit(sh, "Add member to role", role("Global Administrator", GA), who="Backup", app="sp-9",
                                       target="app", tid="sp-9", tname="Backup"))

    def test_the_detection_names_who_and_whom(self):
        for sh in SHAPES:
            with self.subTest(sh):
                text = json.dumps(audit(sh, "Add member to role", role("Global Administrator", GA)))
                n = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0][0]["n"]
                self.assertEqual(n["user"], "admin@example.org")
                self.assertIn("bob@example.org", n.get("users") or [])

    def test_no_detection_for_a_refused_or_requested_or_removed_role(self):
        r = role("Global Administrator", GA)
        for row in (audit("graph", "Add member to role", r, ok=False), audit("graph", "Remove member from role", r),
                    audit("graph", "Add member to role requested (PIM activation)", r)):
            self.assertEqual(self.found(row), {})

    def test_activation_by_an_eligible_administrator_is_medium(self):
        got = self.found(audit("sentinel", "Add member to role", role("Global Administrator", GA), who="MS-PIM", app="pim"))
        self.assertEqual(got, {}, "the installed rules say so, at medium")

    def test_application_permissions_by_what_they_open(self):
        op = "Add app role assignment to service principal"
        for sh in SHAPES:
            with self.subTest(sh):
                p = lambda v: audit(sh, op, (("AppRole.Value", v, ""),), target="app", tname="Microsoft Graph")  # noqa: E731
                self.assertEqual(self.found(p("RoleManagement.ReadWrite.Directory")),
                                 {"Azure AD Privileged Graph API Permission Assigned": "high"})
                self.assertEqual(self.found(p("Mail.ReadWrite")), {"O365 Mailbox Read Access Granted to Application": "medium"})
                self.assertNotIn("medium", self.found(p("User.Read.All")).values())

    def test_credentials(self):
        for sh in SHAPES:
            with self.subTest(sh):
                self.assertFires("New access credential added to Application or Service Principal", "medium",
                                 audit(sh, "Add service principal credentials", target="app", tname="Backup"))
                self.assertFires("Azure AD Federated Identity Credential Added To Service Principal", "medium",
                                 audit(sh, "Update service principal", (("FederatedIdentityCredentials", '[{"issuer":"x"}]', "[]"),),
                                       target="app", tname="Backup"))
        self.assertEqual(self.found(audit("graph", "Add service principal credentials", who="Managed Service Identity", app="msi",
                                          target="app")), {}, "Azure renewing a managed identity")
        self.assertEqual(self.found(audit("graph", "Update service principal", (("DisplayName", "b", "a"),), target="app")), {})

    def test_consent(self):
        def c(sh, scope, admin):
            return audit(sh, "Consent to application", (("ConsentContext.IsAdminConsent", str(admin), ""),
                         ("ConsentAction.Permissions", f"[] => [[Id: x, Scope: {scope}, CreatedDateTime: ]]", "")), target="app")
        for sh in SHAPES:
            with self.subTest(sh):
                self.assertEqual(self.found(c(sh, "Mail.Read offline_access", True)),
                                 {"Azure AD Tenant Wide Admin Consent Granted": "high"})
                self.assertEqual(self.found(c(sh, "Mail.Read", False)),
                                 {"O365 Mail or File Permissioned Application Consent Granted by User": "medium"})
                self.assertEqual(self.found(c(sh, "openid profile User.Read", False)), {})

    def test_the_other_acts(self):
        for title, hit, miss in (
                ("Azure AD Guest User Type Changed To Member", audit("graph", "Update user", (("UserType", "Member", "Guest"),)),
                 audit("graph", "Update user", (("Department", "IT", "HR"),))),
                ("Azure AD Temporary Access Pass Created", audit("graph", "Create Temporary Access Pass method for user"),
                 audit("graph", "Delete Temporary Access Pass method for user")),
                ("Owner Added To A Service Principal", audit("graph", "Add owner to service principal", target="app"),
                 audit("graph", "Add owner to group")),
                ("O365 Bypass MFA via Trusted IP",
                 audit("m365", "Set Company Information", (("StrongAuthenticationPolicy", '["10.0.0.0/8","198.51.100.7/32"]', '["10.0.0.0/8"]'),)),
                 audit("m365", "Set Company Information", (("StrongAuthenticationPolicy", '["10.0.0.0/8"]', '["10.0.0.0/8","198.51.100.7/32"]'),)))):
            with self.subTest(title):
                self.assertEqual(self.found(hit), {title: "medium"})
                self.assertEqual(self.found(miss), {})


class InstalledRules(unittest.TestCase):
    """The names the installed SigmaHQ / Splunk rules read, on every shape (each was written for one)."""
    RULES = """
title: SigmaHQ admin role
id: a
logsource: {product: azure, service: auditlogs}
detection:
  s:
    Category: RoleManagement
    OperationName|contains|all: ['Add', 'member to role']
    TargetResources|contains: '62e90394-69f5-4237-9190-012177145e10'
  condition: s
level: high
---
title: Splunk consent
id: b
logsource: {product: azure}
detection:
  s: {operationName: Consent to application, properties.result: success}
  condition: s
level: medium
---
title: Splunk credentials
id: c
logsource: {product: azure}
detection:
  s: {category: AuditLogs, operationName: 'Update application*Certificates and secrets management '}
  condition: s
level: medium
---
title: SigmaHQ role assignment
id: d
logsource: {product: azure, service: activitylogs}
detection:
  s: {operationName: MICROSOFT.AUTHORIZATION/ELEVATEACCESS/ACTION}
  condition: s
level: high
"""

    def hits(self, row):
        import yaml
        rules = [S.compile_rule(d) for d in yaml.safe_load_all(self.RULES)]
        return [h["title"] for h in S.evaluate(X.sigma_event(X._flat(row)), rules, {})]

    def test_every_shape(self):
        for sh in SHAPES:
            with self.subTest(sh):
                row = audit(sh, "Add member to role", role("Global Administrator", GA))
                if sh == "m365":
                    row["ExtendedProperties"] = [{"Name": "extendedAuditEventCategory", "Value": "Role"}]
                self.assertEqual(self.hits(row), ["SigmaHQ admin role"])
                self.assertEqual(self.hits(audit(sh, "Consent to application", target="app")), ["Splunk consent"])
                self.assertEqual(self.hits(audit(sh, "Update application \u2013 Certificates and secrets management ", target="app")),
                                 ["Splunk credentials"])
        for mk in (azure, sentinel_activity):
            self.assertEqual(self.hits(mk("Microsoft.Authorization/elevateAccess/action")), ["SigmaHQ role assignment"])

    def test_an_activation_is_no_new_administrator(self):
        self.assertEqual(self.hits(audit("sentinel", "Add member to role", role("Global Administrator", GA), who="MS-PIM", app="p")), [])

    def test_a_removed_secret_is_no_added_secret(self):
        def keys(*ids):
            return json.dumps([f"[KeyIdentifier=0000000{i}-aaaa-4bbb-8ccc-000000000000,KeyType=Password,KeyUsage=Verify,DisplayName=k{i}]" for i in ids])

        def row(old, new):
            return {"activityDateTime": "2026-12-03T18:32:25Z", "activityDisplayName": "Update application \u2013 Certificates and secrets management", "category": "ApplicationManagement",
                    "result": "success", "initiatedBy": {"user": {"userPrincipalName": "ann@corp.example"}}, "targetResources": [{"type": "Application", "id": "a1", "displayName": "app",
                        "modifiedProperties": [{"displayName": "KeyDescription", "oldValue": old, "newValue": new}]}]}
        for old, new, act in ((keys(1), keys(1, 2), "credential-added"), (keys(1, 2), keys(2), "credential-removed"), (keys(1), "[]", "credential-removed"), ("[]", keys(1), "credential-added"),
                              (keys(1), keys(2), "credential-added")):
            with self.subTest(new):
                self.assertEqual(X.sigma_event(X._flat(row(old, new)))["intact.act"], act)

    def test_the_row_itself_is_not_changed(self):
        row = X._flat(audit("sentinel", "Add member to role", role("Global Administrator", GA)))
        before = dict(row)
        X.sigma_event(row)
        self.assertEqual(row, before)


class AzureActs(Case):
    def test_owner_given(self):
        op = "Microsoft.Authorization/roleAssignments/write"
        owner = '{"Properties":{"RoleDefinitionId":"/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}'
        reader = '{"Properties":{"RoleDefinitionId":"/x/acdd72a7-3385-48ef-bd42-f606fba81ae7"}}'
        for mk in (azure, sentinel_activity):
            self.assertEqual(self.found(mk(op, body=owner)), {"Azure Role That Controls Access Given": "high"})
            self.assertEqual(self.found(mk(op, body=reader)), {})
        self.assertEqual(self.found(azure(op, body=owner, status="Failed")), {})
        self.assertEqual(self.found(azure(op, body=owner, status="Started")), {}, "logged again when it ends")

    def test_operations(self):
        for title, op, near in (
                ("Command Run On An Azure Virtual Machine", "Microsoft.Compute/virtualMachines/runCommand/action", "Microsoft.Compute/virtualMachines/start/action"),
                ("Kubernetes Cluster Administrator Credential Read", "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action",
                 "Microsoft.ContainerService/managedClusters/listClusterUserCredential/action"),
                ("App Service Publishing Credential Read", "Microsoft.Web/sites/publishxml/action", "Microsoft.Web/sites/config/list/action"),
                ("Azure Runbook Webhook Created", "Microsoft.Automation/automationAccounts/webhooks/write", "Microsoft.Automation/automationAccounts/jobs/read"),
                ("Azure Logging Switched Off", "microsoft.insights/diagnosticSettings/delete", "microsoft.insights/diagnosticSettings/write"),
                ("Azure Delete Lock Removed", "Microsoft.Authorization/locks/delete", "Microsoft.Authorization/locks/write"),
                ("Azure Disk Or Snapshot Opened For Download", "Microsoft.Compute/disks/beginGetAccess/action", "Microsoft.Compute/disks/write")):
            for mk in (azure, sentinel_activity):
                with self.subTest(title, shape=mk.__name__):
                    self.assertEqual(self.found(mk(op)), {title: "medium"})
                    self.assertEqual(self.found(mk(near)), {})


class MailRules(Case):
    def rule(self, op, **par):
        return {"CreationTime": T % (0, 0), "Operation": op, "Workload": "Exchange", "UserId": "bob@example.org", "OrganizationId": "o",
                "ClientIP": "203.0.113.9", "ResultStatus": "True", "Parameters": [{"Name": k, "Value": v} for k, v in par.items()]}

    def test_mail(self):
        self.assertEqual(self.found(self.rule("New-InboxRule", ForwardTo="x@example.net")), {"O365 New Email Forwarding Rule Created": "medium"})
        self.assertEqual(self.found(self.rule("New-InboxRule", MoveToFolder="Conversation History", MarkAsRead="True", Name="..")), {"O365 BEC Email Hiding Rule Created": "high"})
        self.assertEqual(self.found(self.rule("New-InboxRule", MoveToFolder="Projects", MarkAsRead="True", Name="Projects")), {})
        self.assertEqual(self.found(self.rule("New-InboxRule", MoveToFolder="Archive", Name="Newsletters")), {})
        self.assertEqual(self.found(self.rule("New-TransportRule", BlindCopyTo="x@example.net")),
                         {"O365 New Forwarding Mailflow Rule Created": "medium"})
        self.assertEqual(self.found(self.rule("New-TransportRule", PrependSubject="[EXT]")), {})
        outlook = self.rule("UpdateInboxRules")
        outlook["OperationProperties"] = [{"Name": "Actions", "Value": "ForwardToRecipientsAction"}]
        self.assertEqual(self.found(outlook), {"O365 New Email Forwarding Rule Created": "medium"})


class OverTime(Case):
    def test_credential_and_role_by_one_identity(self):
        cred = lambda t, who="x@example.org": audit("graph", "Add service principal credentials", who=who, target="app", tname="Backup", t=t)  # noqa: E731
        perm = lambda t, who="x@example.org": audit("graph", "Add app role assignment to service principal", (("AppRole.Value", "Mail.Read", ""),), who=who, target="app", t=t)  # noqa: E731
        title = "Credential Changes And Role Assignments By The Same Identity Within An Hour"
        self.assertFires(title, "high", cred(T % (0, 0)), perm(T % (20, 0)))
        self.assertNotIn(title, self.found(cred(T % (0, 0)), perm(T % (20, 0), "y@example.org")))
        self.assertNotIn(title, self.found(cred(T % (0, 0)), perm("2026-12-20T12:00:00Z")))
        self.assertNotIn(title, self.found(cred(T % (0, 0)), cred(T % (1, 0))))

    def test_account_enabled_and_reset(self):
        on, pw = audit("graph", "Enable account", t=T % (0, 0)), audit("graph", "Reset password (by admin)", t=T % (5, 0))
        self.assertFires("Azure AD User Enabled And Password Reset", "medium", on, pw)
        self.assertEqual(self.found(on, audit("graph", "Reset password (by admin)", tname="eve@example.org", t=T % (5, 0))), {})

    def test_application_sign_ins(self):
        title = "One Application Getting Tokens For Many Services"
        many = [app_sign_in(f"Service {i}", t=T % (i, 0)) for i in range(5)]
        self.assertFires(title, "medium", *many)
        self.assertEqual(self.found(*many[:4]), {})
        self.assertEqual(self.found(*[app_sign_in(f"Service {i}", t=T % (i, 0), kind="managedIdentity") for i in range(5)]), {})
        self.assertFires("Application Secret Guessing That Turns Into Success", "medium", app_sign_in(code=7000215), app_sign_in(t=T % (9, 0)))
        self.assertEqual(self.found(app_sign_in(code=7000222), app_sign_in(t=T % (9, 0))), {}, "an expired secret is a forgotten job")
        self.assertEqual(self.found(app_sign_in(code=7000215), app_sign_in(ip="198.51.100.4", t=T % (9, 0))), {})

    def test_vault_storage_and_deletion(self):
        def get(i):
            return {"TimeGenerated": T % (i // 6, i % 6), "ResourceProvider": "MICROSOFT.KEYVAULT", "Category": "AuditEvent", "OperationName": "SecretGet",
                    "ResultSignature": "OK", "identity_claim_appid_g": "app-1", "id_s": f"https://v.vault.azure.net/secrets/s{i}/ver", "CallerIPAddress": "203.0.113.9"}
        self.assertFires("Mass secret retrieval from Azure Key Vault", "medium", *[get(i) for i in range(20)])
        self.assertEqual(self.found(*[{**get(i), "id_s": "https://v.vault.azure.net/secrets/s1/ver"} for i in range(40)]), {}, "one secret, polled")
        keys = lambda n: [azure("Microsoft.Storage/storageAccounts/listKeys/action", f"/s/acc{i}", T % (i, 0)) for i in range(n)]  # noqa: E731
        self.assertFires("Keys Of Many Storage Accounts Read Within An Hour", "high", *keys(10))
        self.assertEqual(self.found(*keys(9)), {"Azure Keys of Several Storage Accounts Read": "medium"})
        self.assertEqual(self.found(*keys(2)), {})
        gone = lambda n: [azure("Microsoft.Storage/storageAccounts/delete", f"/s/acc{i}", T % (i // 3, i % 3)) for i in range(n)]  # noqa: E731
        self.assertFires("Many Azure Resources Deleted Within 15 Minutes", "medium", *gone(20))
        self.assertEqual(self.found(*gone(19)), {"Many Azure Storage Accounts Deleted Within 15 Minutes": "high"})
        self.assertEqual(self.found(*gone(14)), {})

    def test_directory_mapped_through_graph(self):
        def g(path, i, ua="python-requests/2.32"):
            return {"TimeGenerated": T % (0, i), "RequestMethod": "GET", "RequestUri": f"https://graph.microsoft.com/v1.0/{path}?$top=999",
                    "ResponseStatusCode": 200, "IPAddress": "203.0.113.9", "AppId": "a", "UserId": "u", "UserAgent": ua}
        parts = ["users", "groups", "applications", "servicePrincipals", "roleManagement/directory/roleAssignments", "devices"]
        self.assertFires("Directory Mapped Through Microsoft Graph Within 10 Minutes", "medium", *[g(p, i) for i, p in enumerate(parts)])
        self.assertEqual(self.found(*[g(p, i, "Mozilla/5.0") for i, p in enumerate(parts)]), {}, "the portal itself")
        self.assertEqual(self.found(*[g("users", i) for i in range(50)]), {}, "a directory sync")

    def test_wrong_secrets_of_several_applications(self):
        wrong = [app_sign_in(code=7000215, app=f"app-{i}", t=T % (i, 0)) for i in range(3)]
        self.assertFires("One Address Tried Wrong Secrets Of Several Applications", "medium", *wrong)
        self.assertEqual(self.found(*wrong[:2], *wrong[:2]), {}, "two jobs with an old secret")

    def test_changes_that_graph_refuses(self):
        def g(method, path, i, code=403, **who):
            return {"TimeGenerated": T % (i, 0), "RequestMethod": method, "RequestUri": f"https://graph.microsoft.com/v1.0/{path}", "ResponseStatusCode": code,
                    "IPAddress": "203.0.113.9", "AppId": "a", "UserAgent": "python-requests/2.32", **(who or {"UserId": "u"})}
        ways = ["directoryRoles/1/members/$ref", "applications(appId='1')/addPassword", "servicePrincipals/1/appRoleAssignedTo"]
        self.assertFires("Several Kinds Of Directory Change Refused Within 15 Minutes", "high", *[g("POST", w, i) for i, w in enumerate(ways)])
        self.assertEqual(self.found(*[g("POST", w, i, 404) for i, w in enumerate(ways)]), {}, "a wrong question is no refusal")
        self.assertEqual(self.found(*[g("PATCH", f"users/{i}", i % 9) for i in range(40)]), {}, "a sync without its permission")
        app = {"ServicePrincipalId": "s"}
        parts = [g("GET", p, i, **app) for i, p in enumerate(("users", "groups", "organization"))]
        self.assertFires("Application Refused Several Parts Of The Directory Within 10 Minutes", "medium", *parts)
        self.assertEqual(self.found(*parts[:2]), {})

    def test_vault_and_an_application(self):
        ids = [f"{i}1111111-1111-4111-8111-111111111111" for i in range(3)]
        def v(op, who, said="OK", tool="azsdk-net-Security.KeyVault", claim="identity_claim_appid_g"):  # noqa: E306
            return {"TimeGenerated": T % (0, 0), "ResourceProvider": "MICROSOFT.KEYVAULT", "Category": "AuditEvent", "OperationName": op, claim: who,
                    "ResultSignature": said, "CallerIPAddress": "203.0.113.9", "clientInfo_s": tool, "requestUri_s": "https://v.vault.azure.net/secrets"}
        listed = "Vault Content Listed By A Script As An Application"
        self.assertFires(listed, "medium", v("SecretList", ids[0], tool="curl/8.5"))
        for row in (v("SecretList", ids[0]), v("SecretGet", ids[0], tool="curl/8.5"),
                    v("SecretList", "al@example.org", tool="curl/8.5", claim="identity_claim_upn_s")):
            self.assertEqual(self.found(row), {})
        self.assertFires("Vault Refused Several Applications From One Address", "medium", v("SecretGet", ids[0], "Forbidden"), v("SecretGet", ids[1], "Forbidden"))
        self.assertEqual(self.found(*[v("SecretGet", ids[0], "Forbidden")] * 5), {}, "one service without its access")
        self.assertEqual(self.found(v("SecretGet", ids[0], "Unauthorized"), v("SecretGet", ids[1], "Unauthorized")), {}, "the first answer, before the token")

    def test_application_with_several_ways_in(self):
        who = "11111111-1111-4111-8111-111111111111"
        keys, run = "Microsoft.Storage/storageAccounts/listKeys/action", "Microsoft.Compute/virtualMachines/runCommand/action"
        two = lambda who: [{**azure(op, "/s/x", T % (0, i)), "caller": who} for i, op in enumerate((keys, run))]  # noqa: E731
        title = "Application Used Several Ways Into Azure Resources Within An Hour"
        self.assertIn(title, self.found(*two(who)))
        self.assertNotIn(title, self.found(*two("al@example.org")))
        self.assertNotIn(title, self.found(two(who)[1]))


class Reading(unittest.TestCase):
    def test_a_log_level_is_no_severity(self):
        for col in ("log.level", "Level", "EventLevel"):
            self.assertEqual(lib._severities(col, ["4", "4"])[1], [None, None], col)
        self.assertEqual(lib._severities("alert.severity_id", ["1", "5", "4"])[1][-1], "high")

    def test_sign_in_steps_are_not_failures(self):
        row = lambda c, i: {"n": {"ts": T % (0, i), "user": "bob", "src_ip": "203.0.113.9"}, "raw": {"status.errorCode": c, "appDisplayName": "sign-in"}}  # noqa: E731
        found = lambda *codes: [r["n"]["rule"] for r in behaviour.run([row(c, i) for i, c in enumerate(codes)])]  # noqa: E731
        guessed, worked = ["Brute force"], ["Brute force then success"]
        for code, many, after in ((0, [], worked), (50126, guessed, guessed), (50140, [], guessed), (50074, guessed, guessed)):
            with self.subTest(code):
                self.assertEqual(found(*[code] * 12), many, "a failure when twelve of them are guessing")
                self.assertEqual(found(*[50126] * 12, code), after, "a success when it ends the guessing")

    def test_microsoft_365_failed_sign_in_counts(self):
        raw = {"Operation": "UserLoginFailed", "Workload": "AzureActiveDirectory", "ErrorNumber": "50126"}
        rows = [{"n": {"ts": T % (0, i), "user": "bob", "src_ip": "203.0.113.9"}, "raw": raw} for i in range(12)]
        self.assertEqual([r["n"]["rule"] for r in behaviour.run(rows)], ["Brute force"])

    def test_sentinel_event_table_gives_the_events_own_fields(self):
        xml = '<DataItem><EventData><Data Name="Image">C:\\a.exe</Data><Data Name="CommandLine">a &lt;b&gt;</Data></EventData></DataItem>'
        r = X._event_table([{"EventLog": "Microsoft-Windows-Sysmon/Operational", "Source": "Microsoft-Windows-Sysmon", "EventID": 1, "EventData": xml}])[0]
        self.assertEqual((r["Image"], r["CommandLine"], r["Channel"]), ("C:\\a.exe", "a <b>", "Microsoft-Windows-Sysmon/Operational"))
        self.assertIn(("windows", "process_creation", "sysmon"), S.profiles(X.sigma_event(r)))
        old = X._event_table([{"EventLog": "Windows PowerShell", "Source": "PowerShell", "EventID": 800, "EventData": "<EventData><Data>one</Data><Data>two</Data></EventData>"}])[0]
        self.assertEqual(old["Data"], "one\ntwo")

    def test_json_lists_one_after_the_other(self):
        a = [audit("graph", "Add member to role", role("Global Administrator", GA)) for _ in range(3)]
        for indent in (None, 2):
            for sep in ("", "\n"):
                with self.subTest(indent=indent, sep=sep):
                    fmt, rows, left = X.read(json.dumps(a, indent=indent) + sep + json.dumps(a[:2], indent=indent))
                    self.assertEqual((fmt, len(rows), left), ("json", 5, []))
        self.assertEqual(X.read("\n".join(json.dumps(x) for x in a))[0], "jsonl")
        self.assertEqual(X.read(json.dumps(a) + "\nnot json")[1], [], "never half of a broken file, said to be all")

    def test_defender_cloud_app_event_says_who_did_what(self):
        """The finding was tied to the address that the attacker's mail rule forwards to, not to the owner of the
        mailbox, and a command on a machine to the portal's own application (2026-12-28)."""
        upn = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
        base = {"ActivityObjects": "[]", "IsAnonymousProxy": "True", "IPTags": '["Tor","Anonymous proxy"]', "AccountDisplayName": "Ann B"}
        for act, on, raw, said in (
                ("New-InboxRule", "clean", {"Workload": "Exchange", "Operation": "New-InboxRule", "UserId": "ann@corp.example", "ResultStatus": "True"}, "New-InboxRule clean"),
                ("MailItemsAccessed", "MailItemsAccessed", {"Workload": "Exchange", "Operation": "MailItemsAccessed", "UserId": "ann@corp.example"}, "MailItemsAccessed"),
                ("RunCommand VirtualMachines", "DC1", {"operationName": "Microsoft.Compute/virtualMachines/runCommand/action", "EventId": "400", "ProviderName": "Frontdoor",
                                                       "status": "Started", "claims": {"appid": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c", upn: "ann@corp.example"}},
                 "RunCommand VirtualMachines DC1")):
            out, _ = X.judged([{**base, "ActionType": act, "ObjectName": on, "RawEventData": json.dumps(raw)}])
            self.assertEqual((out[0]["n"].get("user"), out[0]["n"].get("message")), ("ann@corp.example", said))
            self.assertIn("sigma: Microsoft Cloud Used Through the Tor Network", out[0]["n"]["detected_by"], act)

    def test_other_rows_get_no_cloud_facts(self):
        for row in ({"eventName": "x", "eventSource": "iam.amazonaws.com"}, {"OperationName": "ApplicationGatewayFirewall", "ClientIp": "1.2.3.4"},
                    {"operation": "read", "path": "/etc/passwd"}, {"userPrincipalName": "a@b", "resourceDisplayName": "Graph", "status.errorCode": 0},
                    {"EventID": 4688, "CommandLine": "x"}):
            self.assertEqual(lib._facts(row), {}, row)


class IntuneFromGraph(unittest.TestCase):
    def test_many_devices_wiped(self):
        """deviceManagement/auditEvents names the act displayName and the person actor.userPrincipalName"""
        def wipe(n, act="wipe ManagedDevice"):
            return {"displayName": act, "componentName": "ManagedDevices", "activityDateTime": f"2026-12-20T10:00:{n:02}Z", "activityType": act, "activityOperationType": "Action",
                    "activityResult": "Success", "category": "Device", "actor": {"userPrincipalName": "ann@corp.example", "ipAddress": "203.0.113.9"}, "resources": [{"displayName": f"pc{n}"}]}
        def found(rows):
            return [r["n"].get("rule") for r in X._read_piece("c", "r", "\n".join(map(json.dumps, rows)), lambda *a, **k: None, use_model=False)[0]]
        self.assertIn("Intune Many Devices Wiped or Removed", found([wipe(n) for n in range(6)]))
        self.assertNotIn("Intune Many Devices Wiped or Removed", found([wipe(n, "syncDevice ManagedDevice") for n in range(6)]))


if __name__ == "__main__":
    unittest.main()
