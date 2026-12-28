"""The evidence we plant must be evidence the product actually scores.

A clean CI runner has nothing malicious on it, so a collection from one yields
`findings: 0` and the fusion check falls back to `relationships > 0` — which
process-tree edges satisfy on any Linux box, working or not. Measured on a real
run: 33 entities, 7 relationships, zero findings. Planting evidence is what
turns that check from "did anything correlate" into "did it find the thing we
put there".

Which only holds while the planted items still match the mapper's rules. If
someone tightens the words of a suspicious command or the SUID path list, the
plants would quietly stop scoring and the fusion assertion would go back to being
decorative — with nothing failing to say so. These tests give the planted values
to the PRODUCT's mapper, so the two cannot drift apart silently.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLANT = os.path.join(ROOT, "qa/lib/plant.py")
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")]

import _optional_deps  # noqa: F401,E402
from services.fusion.mappers import map_agentic  # noqa: E402


def _plant_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("qa_plant", PLANT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _scored(artifact, row):
    """(is it a detection, its score, its title) of the event for one collected row."""
    ents, _ = map_agentic({artifact: [{**row, "_hostname": "lnx-01", "_client_id": "C.1"}]}, run_id="r1")
    (e,) = [e for e in ents if e.type == "event"]
    return "detection" in e.flags, e.anomaly, e.attrs.get("title")


class TestPlantedEvidenceStillScores(unittest.TestCase):

    def setUp(self):
        self.plant = _plant_module()

    def test_the_planted_cron_command_is_one_the_mapper_calls_suspicious(self):
        src = open(PLANT, encoding="utf-8").read()
        m = re.search(r'\*/17 \* \* \* \* root ([^"\\\n]+)', src)
        self.assertTrue(m, "could not find the planted cron command")

        def cron(cmd):
            return _scored("Linux.Sys.Crontab", {"Command": cmd, "User": "root", "Path": self.plant.CRON_PATH})
        self.assertEqual((True, 60, self.plant.EXPECTED["cron"]), cron(m.group(1)))
        self.assertFalse(cron("tar -czf /var/backups/etc.tgz /etc")[0])

    def test_the_planted_suid_path_is_outside_the_standard_locations(self):
        self.assertEqual((True, 60, self.plant.EXPECTED["suid"]), _scored("Linux.Sys.SUID", {"OSPath": self.plant.SUID_PATH}))
        self.assertFalse(_scored("Linux.Sys.SUID", {"OSPath": "/usr/bin/su"})[0])

    def test_the_planted_ssh_key_carries_a_forced_command(self):
        """`command=` is what makes the mapper share the backdoor event id with
        Linux.Detection.SSHKeyFileCmd; without it the key is just a key."""
        src = open(PLANT, encoding="utf-8").read()
        m = re.search(r"key = \(f'(command=\"[^\"]*\"),", src)
        self.assertTrue(m, "the planted authorized_keys line has no forced command")

        def key(*options):
            return _scored("Linux.Ssh.AuthorizedKeys", {"OSPath": self.plant.AUTHKEYS, "keytype": "ssh-ed25519",
                                                        "comment": "admin@ws01", "options": list(options)})
        detected, score, title = key(m.group(1), "no-port-forwarding")
        self.assertEqual((True, 65), (detected, score))
        self.assertIn("forced-command", title)
        self.assertFalse(key("no-port-forwarding")[0])

    def test_planting_is_reversible(self):
        """It writes to /etc/passwd and /etc/cron.d. Every item must be removed
        again, or a machine that is not a throwaway runner keeps a uid-0
        account."""
        src = open(PLANT, encoding="utf-8").read()
        unplant = src[src.index("def unplant("):]
        for path_attr in ("CRON_PATH", "SUID_PATH", "AUTHKEYS"):
            self.assertIn(path_attr.replace("CRON_PATH", "{CRON_PATH}")
                          .replace("SUID_PATH", "{SUID_PATH}")
                          .replace("AUTHKEYS", "{AUTHKEYS}"), unplant,
                          f"unplant does not remove {path_attr}")
        self.assertIn("{FAKE_USER}", unplant,
                      "unplant does not remove the uid-0 account")

    def test_planting_is_off_by_default(self):
        cfg = open(os.path.join(ROOT, "qa/lib/config.py"), encoding="utf-8").read()
        self.assertIn('self.get("run", "plant_evidence", default=False)', cfg,
                      "planting must default to OFF — it modifies /etc/passwd")


if __name__ == "__main__":
    unittest.main(verbosity=2)
