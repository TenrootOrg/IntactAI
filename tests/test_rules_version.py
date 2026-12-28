"""Which rules built a case's findings (store.findings_rules_version / rules_behind).

KESTREL, 2026-12-21: its graph was fused on 2026-12-02; the rule that called an Office process
with executable memory and a merely rare address "Injected process with C2" was fixed on
2026-12-15, and nothing said the case's findings were from before the fix."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402


class RulesBehind(unittest.TestCase):
    def test_a_graph_from_other_rules_says_so(self):
        now = store.findings_rules_version()
        self.assertEqual(store.rules_behind({"fused_at": "t", "fused_rules": now}), "")
        self.assertEqual(store.rules_behind({"fused_at": "t", "fused_rules": "older"}), "refuse")
        self.assertEqual(store.rules_behind({"fused_at": "t"}), "refuse")        # before the stamp existed
        self.assertEqual(store.rules_behind({"graph_only": True}), "frozen")      # cannot be rebuilt
        self.assertEqual(store.rules_behind({}), "")                            # never fused: nothing to say

    def test_the_version_follows_the_rules_not_the_chat(self):
        old = store._rules_hash
        try:
            store._rules_hash = None
            base = store.findings_rules_version()
            files = []
            real_open = open

            def spy(path, *a, **k):
                files.append(str(path))
                return real_open(path, *a, **k)
            store._rules_hash = None
            with mock.patch("builtins.open", spy):
                self.assertEqual(store.findings_rules_version(), base)
            names = [os.path.basename(f) for f in files]
            self.assertIn("correlate.py", names)
            self.assertIn("fusion_rs.abi3.so", names)       # the rules and the mappers
            self.assertIn("fusion_weighting.yaml", names)
            self.assertNotIn("questionnaire.py", names)     # a chat or questionnaire edit is not a rule change
            self.assertNotIn("llm_sim.py", names)
        finally:
            store._rules_hash = old


if __name__ == "__main__":
    unittest.main()
