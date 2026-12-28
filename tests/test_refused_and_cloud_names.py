"""A refused act is told as refused, a role names who got it, and a command that a cloud runs inside a
machine belongs to that machine (rust/fusion_rs)."""
import json
import os
import sys
import tempfile
import unittest

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules/backend")]
import _optional_deps  # noqa: F401,E402
from _engine import S  # noqa: E402
from services.fusion import external_logs as X  # noqa: E402

RULE = """title: Directory Copied
id: 00000000-0000-4000-8000-000000000001
status: test
logsource: {product: windows, service: security}
detection: {selection: {EventID: 4662, AccessMask: '0x100'}, condition: selection}
level: critical
"""


class Names(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        with open(os.path.join(cls.dir.name, "rule.yml"), "w", encoding="utf-8") as f:
            f.write(RULE)
        cls.old, S.RULE_DIRS = S.RULE_DIRS, (cls.dir.name,)

    @classmethod
    def tearDownClass(cls):
        S.RULE_DIRS = cls.old
        cls.dir.cleanup()

    def read(self, *rows):
        return [r["n"] for r in X._read_piece("c", "r", "\n".join(map(json.dumps, rows)), lambda *a, **k: None, use_model=False)[0]]

    def test_an_act_that_windows_refused(self):
        def ev(keywords):
            return {"TimeGenerated": "2026-12-20T10:00:00Z", "EventID": 4662, "Channel": "Security", "Computer": "dc-1.example.org", "Keywords": keywords,
                    "SubjectUserName": "bob", "AccessMask": "0x100"}
        for keywords, want in (("0x8010000000000000", ("Directory Copied (refused)", "high")), ("Audit Failure", ("Directory Copied (refused)", "high")),
                               ("0x8020000000000000", ("Directory Copied", "critical")), ("", ("Directory Copied", "critical"))):
            with self.subTest(keywords):
                n, = self.read(ev(keywords))
                self.assertEqual((n["rule"], n["severity"]), want)
                self.assertEqual(n["detected_by"], [f"sigma: {want[0]}"])

    def test_a_role_names_who_got_it(self):
        n, = self.read({"activityDateTime": "2026-12-20T10:00:00Z", "activityDisplayName": "Add member to role", "category": "RoleManagement", "result": "success", "loggedByService": "Core Directory",
                        "initiatedBy": {"user": {"userPrincipalName": "ann@example.org"}},
                        "targetResources": [{"type": "User", "userPrincipalName": "bob@example.org", "id": "1",
                                             "modifiedProperties": [{"displayName": "Role.DisplayName", "oldValue": None, "newValue": '"Global Administrator"'}]}]})
        self.assertEqual(n["message"], "ann@example.org gave the role Global Administrator to bob@example.org")

    def test_a_command_inside_a_machine_belongs_to_it(self):
        n, = self.read({"eventTimestamp": "2026-12-20T10:00:00Z", "operationName": {"value": "Microsoft.Compute/virtualMachines/runCommand/action"}, "status": {"value": "Succeeded"},
                        "caller": "ann@example.org", "correlationId": "c", "resourceId": "/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachines/web-1"})
        self.assertEqual((n["host"], n["user"]), ("web-1", "ann@example.org"))

    def test_a_place_is_no_machine(self):
        for place, host in (("Southeast Asia", None), ("swedencentral", None), ("eu-west-1", None), ("us-gov-west-1", None), ("europe-west4-a", None), ("WS-0412", "WS-0412"), ("srv7.example.org", "srv7.example.org")):
            with self.subTest(place):
                n, = self.read({"TimeGenerated": "2026-12-20T10:00:00Z", "Location": place, "IPAddress": "192.0.2.7", "ResponseStatusCode": 200, "RequestUri": "https://api.example.org/v1/items"})
                self.assertEqual(n.get("host"), host)


if __name__ == "__main__":
    unittest.main()
