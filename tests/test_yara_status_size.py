"""The YARA status reply leaves out each ruleset's compiled rules.

VolWeb returns compiled_rules (the compiled set as base64, ~10 MB a ruleset)
with every ruleset; passing it through made /api/maintenance/yara-rulesets/status
a 29 MB reply that nothing reads (2026-12-03).
"""

import os
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "modules", "backend"))

import _optional_deps  # noqa: F401,E402


class YaraStatus(unittest.TestCase):
    def test_compiled_rules_are_left_out(self):
        try:   # needs Flask (the backend image has it; a bare dev box skips)
            from flask import Flask
            from routes import maintenance_routes as mr
        except ImportError as e:
            self.skipTest(f"no flask here: {e}")
        rulesets = [{"id": 1, "name": "default", "rules": [{"id": 7}], "status": 100,
                     "compiled_rules": "QUJD" * 1000}]
        client = mock.Mock()
        client._get_json.return_value = rulesets
        fake = types.SimpleNamespace(VolWebClient=lambda: client)
        app = Flask(__name__)
        app.register_blueprint(mr.maintenance_bp)
        with mock.patch.dict(sys.modules, {"services.memory.volweb_client": fake}):
            body = app.test_client().get("/api/maintenance/yara-rulesets/status").get_json()
        self.assertTrue(body["available"])
        self.assertEqual(body["rulesets"], [{"id": 1, "name": "default",
                                             "rules": [{"id": 7}], "status": 100}])


if __name__ == "__main__":
    unittest.main()
