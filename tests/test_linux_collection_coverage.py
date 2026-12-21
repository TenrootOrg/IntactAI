"""The Linux triage blueprint widens its stock globs for every collection (2026-12-21).

A raw-collection test on a real endpoint found three blind spots in agentic_linux_triage: a
backdoor ssh key in /root/.ssh (the AuthorizedKeys artifact globbed /home/* only), a setuid-root
bash in /var/tmp (SUID scanned /usr only), and a cron-run implant whose body (with its C2 address)
sat in /var/tmp (Crontab read only /etc/cron.* script bodies). Each is closed by widening that
artifact's own glob parameter -- same artifact, same fusion mapper -- via ARTIFACT_DEFAULT_PARAMS.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic.collectors._base import ARTIFACT_DEFAULT_PARAMS, build_artifact_spec  # noqa: E402


class LinuxCollectionCoverage(unittest.TestCase):
    def test_root_ssh_keys_are_collected(self):
        spec = build_artifact_spec(["Linux.Ssh.AuthorizedKeys"])
        self.assertIn("sshKeyFilesGlob='/{root,home/*}/.ssh/authorized_keys*'", spec)

    def test_suid_scan_reaches_writable_and_temp_dirs(self):
        spec = build_artifact_spec(["Linux.Sys.SUID"])
        for d in ("var/tmp", "tmp", "dev/shm", "root"):
            self.assertIn(d, spec)
        self.assertIn("usr", spec)                                   # system dirs still covered

    def test_cron_run_script_bodies_in_writable_dirs_are_read(self):
        spec = build_artifact_spec(["Linux.Sys.Crontab"])
        self.assertIn("/var/tmp/.*/*", spec)                         # catches /var/tmp/.sys/update.sh
        self.assertIn("/etc/cron.daily/*", spec)                     # the stock dirs stay
        self.assertNotIn("/usr/local/bin/*,", spec + ",")            # *.sh only there, not bare (binary noise)

    def test_an_untouched_artifact_still_gets_an_empty_dict(self):
        self.assertIn("`Linux.Sys.Pslist`=dict()", build_artifact_spec(["Linux.Sys.Pslist"]))

    def test_the_operator_override_still_wins(self):
        spec = build_artifact_spec(["Linux.Sys.SUID"],
                                   {"artifact_params": {"Linux.Sys.SUID": {"GlobExpression": "/only/here/**"}}})
        self.assertIn("GlobExpression='/only/here/**'", spec)
        self.assertNotIn("var/tmp", spec)

    def test_every_default_targets_a_blueprint_artifact(self):
        import yaml
        bp = yaml.safe_load(open(os.path.join(ROOT, "modules/backend/config/default_blueprints.yaml")))
        lin = next(b for b in bp["velociraptor"] if b.get("id") == "agentic_linux_triage")
        for art in ARTIFACT_DEFAULT_PARAMS:
            self.assertIn(art, lin["artifacts"], art)


if __name__ == "__main__":
    unittest.main()
