"""Settings -> Velociraptor -> Sysmon (services/nextron.py).

Sysmon for older Windows comes from Microsoft (download or upload), the config is
checked against the names Sysmon itself knows, and Enable / Disable start one hunt per
OS on every machine, on labels or on chosen machines. Velociraptor (registration, the
Authenticode read, the hunt) is faked at _register / _sysmon_signer / _query. THOR Lite
is paused, so its tests are summarised at the bottom, with its code.
"""
import os
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUNDLE = os.path.join(ROOT, "modules/velociraptor/bundled_artifacts")
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import services.nextron as nx  # noqa: E402


class NextronBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        state = os.path.join(base, "state", "nextron")
        tools = os.path.join(base, "tools")
        os.makedirs(tools)
        self.registered = []
        for p in (
            mock.patch.object(nx, "STATE_DIR", state),
            mock.patch.object(nx, "TOOLS_DIR", tools),
            mock.patch.object(nx, "STATE_FILE", os.path.join(state, "state.json")),
            mock.patch.object(nx, "_register", lambda tool, fn: self.registered.append((tool, fn))),
            mock.patch.object(nx, "_running", set()),
            mock.patch.object(nx, "_online", lambda: False),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.tools = tools

    def sysmon_zip(self, extra=None):
        p = os.path.join(self.tmp.name, "Sysmon.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("Sysmon64.exe", b"MZ-sysmon")
            z.writestr("Eula.txt", b"eula")
            for name, data in (extra or {}).items():
                z.writestr(name, data)
        return p

    def prepared(self):
        with mock.patch.object(nx, "_sysmon_signer", return_value="15.3"):
            nx.enable_sysmon(self.sysmon_zip())


class Prepare(NextronBase):
    def test_prepare_serves_sysmon(self):
        self.prepared()
        self.assertTrue(os.path.exists(os.path.join(self.tools, nx.SYSMON_EXE)))
        self.assertEqual([("SysmonBinary", nx.SYSMON_EXE)], self.registered)
        st = nx.status()["sysmon"]
        self.assertTrue(st["ready"])
        self.assertEqual("15.3", st["version"])

    def test_unsigned_sysmon_is_refused_and_not_left_behind(self):
        def refuse(_fn):
            raise nx.NextronError("not signed")
        with mock.patch.object(nx, "_sysmon_signer", refuse):
            with self.assertRaises(nx.NextronError):
                nx.enable_sysmon(self.sysmon_zip())
        self.assertEqual([], [f for f in os.listdir(self.tools) if f.endswith(".exe")])
        self.assertEqual([], self.registered)
        self.assertEqual("error", nx.status()["sysmon"]["state"])

    def test_unsafe_names_in_an_upload_are_refused(self):
        with self.assertRaises(nx.NextronError):
            nx.enable_sysmon(self.sysmon_zip(extra={"../evil.exe": b"x"}))

    def test_a_bad_replacement_keeps_the_working_sysmon(self):
        self.prepared()
        bad = os.path.join(self.tmp.name, "not-a-zip.zip")
        with open(bad, "wb") as f:
            f.write(b"not a zip")
        with self.assertRaises(nx.NextronError):
            nx.enable_sysmon(bad)
        st = nx.status()["sysmon"]
        self.assertTrue(st["ready"])
        self.assertIn("not Sysmon.zip", st["error"])

    def test_a_failed_download_says_why_and_leaves_no_file(self):
        def no_net(*a, **k):
            raise OSError("no route to host")
        with mock.patch.object(nx, "_download", no_net), self.assertRaises(nx.NextronError):
            nx.download_sysmon()
        self.assertIn("no route to host", nx.status()["sysmon"]["error"])
        self.assertEqual([], os.listdir(self.tools))

    def test_the_download_comes_from_microsoft_and_gets_the_same_checks(self):
        def copy(url, dest, limit):
            self.assertTrue(url.startswith("https://download.sysinternals.com/"))
            with open(self.sysmon_zip(), "rb") as a, open(dest, "wb") as b:
                b.write(a.read())
        with mock.patch.object(nx, "_download", copy), mock.patch.object(nx, "_sysmon_signer", return_value="15.3") as sig:
            nx.download_sysmon()
        sig.assert_called_once()
        self.assertTrue(nx.status()["sysmon"]["ready"])
        self.assertEqual([nx.SYSMON_EXE], os.listdir(self.tools))

    def test_a_second_prepare_is_refused_while_one_runs(self):
        nx.begin("sysmon")
        self.addCleanup(nx.end, "sysmon")
        with self.assertRaises(nx.NextronError):
            nx.begin("sysmon")

    def test_preparing_cut_by_a_restart_is_not_building_forever(self):
        nx._write_state("sysmon", state="building")          # no thread holds the slot
        st = nx.status()["sysmon"]
        self.assertEqual("error", st["state"])
        self.assertIn("interrupted", st["error"])

    def test_pinned_config_is_the_nextron_one(self):
        with open(nx.CONFIG_SRC, encoding="utf-8") as f:
            head = f.read(2000)
        self.assertIn("Creative Commons Attribution 4.0", head)  # the attribution CC BY requires


GOOD = b'''<Sysmon schemaversion="4.90"><HashAlgorithms>md5</HashAlgorithms><EventFiltering>
<RuleGroup groupRelation="or"><ProcessCreate onmatch="include"><Image condition="end with">a.exe</Image>
<Rule groupRelation="and"><CommandLine condition="contains">x</CommandLine></Rule></ProcessCreate></RuleGroup>
</EventFiltering></Sysmon>'''


class Config(NextronBase):
    def test_the_nextron_config_and_a_small_one_are_correct(self):
        with open(nx.CONFIG_SRC, "rb") as f:
            nx.check_config(f.read())
        nx.check_config(GOOD)

    def test_mistakes_are_named(self):
        for old, new, says in (
                (b"<ProcessCreate ", b"<ProcesCreate ", "XML"),               # unbalanced tag
                (b"ProcessCreate", b"ProcesCreate", "not a Sysmon event"),
                (b"CommandLine", b"ComandLine", "not a field"),
                (b"end with", b"ends with", "not a condition"),
                (b'"include"', b'"yes"', "onmatch"),
                (b"md5", b"md6", "not a hash algorithm"),
                (b"HashAlgorithms", b"Hashes", "not a Sysmon option"),
                (b'"4.90"', b'"99.0"', "newer"),
                (b"Sysmon", b"Config", "not <Sysmon>"),
                (b"<Sysmon ", b'<!DOCTYPE a [<!ENTITY b "c">]><Sysmon ', "DOCTYPE")):
            with self.assertRaises(nx.NextronError, msg=new) as cm:
                nx.check_config(GOOD.replace(old, new))
            self.assertIn(says, str(cm.exception))

    def test_a_wrong_config_does_not_replace_the_one_in_use(self):
        nx.set_config(GOOD, "mine.xml")
        with self.assertRaises(nx.NextronError):
            nx.set_config(b"<x/>", "bad.xml")
        self.assertEqual("mine.xml", nx.config_status()["name"])
        nx.reset_config()
        self.assertFalse(nx.config_status()["custom"])


class Deploy(NextronBase):
    CLIENTS = [{"id": "C.0000000000000001", "host": "WIN1", "os": "windows", "labels": ["Finance"], "seen": 0},
               {"id": "C.0000000000000002", "host": "WIN2", "os": "windows", "labels": [], "seen": time.time()},
               {"id": "C.0000000000000003", "host": "LIN1", "os": "linux", "labels": ["Finance"], "seen": time.time()}]

    def setUp(self):
        super().setUp()
        self.sent, self.state = [], "FINISHED"

        def fake_query(vql, timeout=120):
            self.sent.append(vql)
            if "FROM clients()" in vql:
                return [dict(c) for c in self.CLIENTS]
            if "FROM flows(" in vql:
                return [{"state": self.state}]
            if "FROM source(" in vql:
                return [{"Step": "install", "Stdout": "", "Stderr": "bad config"}]
            return [{"HuntId": "H.ABC123", "name": "x", "f": "F.1"}]
        for p in (mock.patch("services.velociraptor_clients._query", fake_query),
                  mock.patch.object(nx, "_prepare_linux", lambda: None),
                  mock.patch.object(nx.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def hunts(self):
        return [v for v in self.sent if "hunt(description" in v]

    def test_the_default_is_every_windows_and_linux_machine(self):
        nx.deploy_sysmon("ad'min")
        self.assertEqual(2, len(self.hunts()))
        for vql, name in zip(self.hunts(), ("windows", "linux")):
            self.assertIn(f"os='{name}'", vql)
            self.assertIn("Action='Install'", vql)
            self.assertNotIn("include_labels", vql)
            self.assertNotIn("ad'min", vql)                   # the user name cannot break the VQL

    def test_without_the_sysmon_file_windows_still_starts(self):
        # Windows 11 has Sysmon built in; a tool with no file at all would stop the hunt.
        nx.deploy_sysmon("admin", systems=["windows"])
        self.assertEqual({("SysmonConfig", nx.SYSMON_CONFIG), ("SysmonBinary", nx.NO_SYSMON)}, set(self.registered))

    def test_labels_and_os(self):
        nx.deploy_sysmon("admin", "disable", ["linux"], ["Finance"])
        self.assertEqual(1, len(self.hunts()))
        self.assertIn("Action='Remove'", self.hunts()[0])
        self.assertIn("C.0000000000000003", next(v for v in self.sent if "hunt_add" in v))

    def test_os_and_labels_never_go_into_one_hunt(self):
        # hunt(os=, include_labels=) ignores the labels: a Disable for one machine ran on
        # every Linux machine.
        for kw in ({}, {"labels": ["Finance"]}, {"client_ids": ["C.0000000000000001"]}):
            self.sent.clear()
            nx.deploy_sysmon("admin", **kw)
            for v in self.hunts():
                self.assertNotEqual("os='" in v, "include_labels" in v, v)
                self.assertEqual(not kw, "os='" in v)

    def test_chosen_machines_are_added_one_by_one(self):
        nx.deploy_sysmon("admin", client_ids=["C.0000000000000001"])
        self.assertEqual(1, len(self.hunts()))
        self.assertIn("intact-added-one-by-one", self.hunts()[0])
        self.assertIn("C.0000000000000001", next(v for v in self.sent if "hunt_add" in v))

    def test_what_the_page_sends_cannot_break_the_vql(self):
        for kw in ({"systems": ["darwin'"]}, {"labels": ["a'b"]}, {"labels": ['a"b']}, {"client_ids": ["C.1' x"]},
                   {"action": "drop"}, {"labels": ["nobody has this"]}):
            with self.assertRaises(nx.NextronError, msg=kw):
                nx.deploy_sysmon("admin", **kw)
        self.assertEqual([], self.hunts())

    def tried(self, **kw):
        with mock.patch.object(nx.threading, "Thread", lambda target, args, **k: mock.Mock(start=lambda: target(*args))):
            return nx.deploy_sysmon("admin", **kw)

    def test_a_new_config_runs_on_one_online_machine_first(self):
        nx.set_config(GOOD, "mine.xml")
        self.assertIn("WIN2", self.tried())                    # WIN1 is offline
        first = next(i for i, v in enumerate(self.sent) if "collect_client" in v)
        self.assertLess(first, next(i for i, v in enumerate(self.sent) if "hunt(description" in v))
        self.sent.clear()
        nx.deploy_sysmon("admin")                              # proven: no second test
        self.assertFalse([v for v in self.sent if "collect_client" in v])

    def test_a_config_that_fails_there_goes_nowhere_else(self):
        nx.set_config(GOOD, "mine.xml")
        self.state = "ERROR"
        self.tried()
        self.assertEqual([], self.hunts())
        self.assertIn("bad config", nx.status()["trial"]["error"])

    def test_no_online_machine_to_try_a_new_config_on(self):
        nx.set_config(GOOD, "mine.xml")
        with self.assertRaises(nx.NextronError):
            nx.deploy_sysmon("admin", client_ids=["C.0000000000000001"])
        self.assertEqual([], self.hunts())

    def test_an_older_velociraptor_without_the_artifact_is_refused_clearly(self):
        with mock.patch("services.velociraptor_clients._query", lambda vql, timeout=120: []):
            with self.assertRaises(nx.NextronError) as cm:
                nx.deploy_sysmon("admin")
        self.assertIn("update the Velociraptor module", str(cm.exception))

    def test_deploy_status_reads_the_recorded_hunt_only(self):
        self.assertIsNone(nx.deploy_status())
        nx._write_state("sysmon", deploy_hunt="H.1'; DROP")   # never sent to Velociraptor
        self.assertIsNone(nx.deploy_status())


class Linux(NextronBase):
    FILES = ["sysmonforlinux_1.6.0_amd64.deb", "sysmonforlinux_1.6.0_arm64.deb",
             "sysmonforlinux-1.6.0-0.el8.x86_64.rpm", "sysmonforlinux-1.6.0-0.el8.aarch64.rpm",
             "sysinternalsebpf_2.3.0_amd64.deb", "sysinternalsebpf_2.3.0_arm64.deb",
             "sysinternalsebpf-2.3.0-0.el8.x86_64.rpm", "sysinternalsebpf-2.3.0-0.el8.aarch64.rpm",
             "Sysmon-Linux-LICENSE.txt", "SysinternalsEBPF-source-2.3.0.tar.gz"]

    def setUp(self):
        super().setUp()
        self.vendor = os.path.join(self.tmp.name, "vendor")
        os.makedirs(self.vendor)
        for f in self.FILES:
            with open(os.path.join(self.vendor, f), "wb") as fh:
                fh.write(b"pkg")
        p = mock.patch.object(nx, "LINUX_VENDOR", self.vendor)
        p.start()
        self.addCleanup(p.stop)

    def test_the_eight_packages_map_to_the_tool_names_the_artifact_asks_for(self):
        pk = nx.linux_packages()
        self.assertEqual(8, len(pk))
        with open(os.path.join(BUNDLE, 'Custom__Intact__Windows__SysmonInstall.yaml')) as f:              # the Windows artifact asks for the tools prepare serves
            win = f.read()
        self.assertIn("- name: SysmonBinary", win)
        self.assertIn("- name: SysmonConfig", win)
        self.assertEqual("sysmonforlinux_1.6.0_amd64.deb", pk["SysmonLinuxDebAmd64"])
        self.assertEqual("sysinternalsebpf-2.3.0-0.el8.aarch64.rpm", pk["SysinternalsEbpfRpmArm64"])
        with open(os.path.join(BUNDLE, 'Custom__Intact__Linux__SysmonInstall.yaml')) as f:
            artifact = f.read()
        for tool in pk:                                     # every tool is declared in the artifact
            self.assertIn(f"- name: {tool}", artifact)
        st = nx.status()["sysmon_linux"]
        self.assertTrue(st["ready"])
        self.assertEqual("1.6.0", st["version"])

    def test_a_missing_package_is_not_ready_and_deploy_says_why(self):
        os.remove(os.path.join(self.vendor, "sysmonforlinux_1.6.0_arm64.deb"))
        self.assertFalse(nx.status()["sysmon_linux"]["ready"])
        with self.assertRaises(nx.NextronError):
            nx._prepare_linux()

    def test_linux_deploy_serves_the_packages_loads_the_artifact_and_hunts_linux(self):
        sent = []

        def fake_query(vql, timeout=120):
            sent.append(vql)
            return [{"HuntId": "H.LIN1"}]
        with mock.patch("services.velociraptor_clients._query", fake_query):
            nx.deploy_sysmon("admin", systems=["linux"])
        self.assertEqual(8, len(self.registered))
        self.assertTrue(os.path.exists(os.path.join(self.tools, "sysmonforlinux_1.6.0_amd64.deb")))
        self.assertIn(f"artifacts='{nx.LINUX_ARTIFACT}'", sent[-1])
        self.assertIn("os='linux'", sent[-1])
        self.assertEqual("H.LIN1", nx.status()["sysmon_linux"]["deploy_hunt"])


class Collector(unittest.TestCase):
    def test_a_generic_only_blueprint_keeps_its_artifacts_on_every_os(self):
        # A blueprint made only of Generic.* artifacts once fell back to the Windows
        # triage set (the THOR Lite collector held no THOR at all).
        from services.offline_collector.constants import artifacts_for_os
        for os_type in ("windows", "linux", "darwin"):
            self.assertEqual(["Generic.Scanner.ThorZIP"], artifacts_for_os(os_type, ["Generic.Scanner.ThorZIP"]))


# THOR Lite (paused 2026-12-15, see services/nextron.py). Its tests, for when it
# comes back: two uploaded packages become one zip with the licence at the top
# and any packaged .lic dropped; "THOR not Lite" is refused and nothing served;
# the online build downloads both platforms; Remove re-registers ThorZIP to an
# empty placeholder and deletes Velociraptor's copy; a second build and Remove
# are refused while a build runs. The code and tests are in commit 8bac028f.


if __name__ == "__main__":
    unittest.main()
