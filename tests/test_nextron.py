"""Nextron tools (services/nextron.py): the THOR Lite ZIP the box builds from the
operator's licence, Sysmon with the pinned Nextron config, and the blueprints
that stay hidden until their tool is ready.

Velociraptor (tool registration, the Authenticode read) is faked at
_register / _sysmon_signer; the network at _download.
"""
import io
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import services.nextron as nx  # noqa: E402


def _package(path, binary, lite=True, extra=None):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("docs/manifest.yml", f"version: 10.7.34\nlite: {str(lite).lower()}\n")
        z.writestr(binary, b"MZ-binary")
        z.writestr("signatures/sigma/thor.yms", b"rules")
        z.writestr("config/thor.yml", b"cfg")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return path


class NextronBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        state = os.path.join(base, "state", "nextron")
        tools = os.path.join(base, "tools")
        os.makedirs(tools)
        self.registered = []
        self.forgotten = []
        for p in (
            mock.patch.object(nx, "STATE_DIR", state),
            mock.patch.object(nx, "TOOLS_DIR", tools),
            mock.patch.object(nx, "LICENCE", os.path.join(state, "thor-lite.lic")),
            mock.patch.object(nx, "STATE_FILE", os.path.join(state, "state.json")),
            mock.patch.object(nx, "_register", lambda tool, fn: self.registered.append((tool, fn))),
            mock.patch.object(nx, "_forget_served", lambda tool: self.forgotten.append(tool)),
            mock.patch.object(nx, "_running", set()),
            mock.patch("services.connectivity.has_internet", lambda **k: True),
            mock.patch.object(nx, "_online_cache", [0.0, False]),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)
        self.tools = tools

    def pkg(self, name, binary, **kw):
        return _package(os.path.join(self.tmp.name, name), binary, **kw)


class ThorLite(NextronBase):
    def test_licence_must_be_a_small_lic_file_and_is_private(self):
        with self.assertRaises(nx.NextronError):
            nx.save_licence(b"x", "licence.txt")
        with self.assertRaises(nx.NextronError):
            nx.save_licence(b"x" * (nx.MAX_LICENCE + 1), "big.lic")
        nx.save_licence(b"LICENCE", "mine.lic")
        self.assertEqual(stat.S_IMODE(os.stat(nx.LICENCE).st_mode), 0o600)

    def test_build_needs_the_licence_first(self):
        with self.assertRaises(nx.NextronError):
            nx.build_thor([])

    def test_two_uploaded_packages_become_one_zip_with_the_licence(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        win = self.pkg("win.zip", "thor64-lite.exe", extra={"stray.lic": b"theirs"})
        lin = self.pkg("lin.zip", "thor-lite-linux-64")
        nx.build_thor([win, lin])
        with zipfile.ZipFile(os.path.join(self.tools, nx.THOR_ZIP)) as z:
            names = z.namelist()
            self.assertIn("thor64-lite.exe", names)            # top level, where ThorZIP runs it
            self.assertIn("thor-lite-linux-64", names)
            self.assertEqual(1, names.count("signatures/sigma/thor.yms"))
            self.assertEqual(["intact-thor-lite.lic"], [n for n in names if n.endswith(".lic")])
            self.assertEqual(b"LICENCE", z.read("intact-thor-lite.lic"))
        self.assertEqual([("ThorZIP", nx.THOR_ZIP)], self.registered)
        st = nx.status()["thor"]
        self.assertTrue(st["ready"])
        self.assertEqual("10.7.34", st["version"])

    def test_thor_not_lite_is_refused_and_nothing_is_served(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        with self.assertRaises(nx.NextronError):
            nx.build_thor([self.pkg("full.zip", "thor64-lite.exe", lite=False)])
        self.assertFalse(os.path.exists(os.path.join(self.tools, nx.THOR_ZIP)))
        self.assertEqual("error", nx.status()["thor"]["state"])
        self.assertEqual([], self.registered)

    def test_online_build_downloads_both_platforms(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        srcs = {"thor10lite-win": self.pkg("w.zip", "thor64-lite.exe"),
                "thor10lite-linux": self.pkg("l.zip", "thor-lite-linux-64")}

        def fake_download(url, dest, timeout=300):
            with open(srcs[url.rsplit("=", 1)[1]], "rb") as s, open(dest, "wb") as d:
                d.write(s.read())
        with mock.patch.object(nx, "_download", fake_download):
            nx.build_thor()
        self.assertEqual(["thor-lite-linux-64", "thor64-lite.exe"], nx.status()["thor"]["platforms"])

    def test_remove_stops_serving_the_licence(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        nx.build_thor([self.pkg("w.zip", "thor64-lite.exe")])
        nx.remove_thor()
        self.assertFalse(os.path.exists(nx.LICENCE))
        self.assertIn(nx.THOR_BLUEPRINT, nx.hidden_blueprints())
        # Velociraptor's copy is deleted and ThorZIP points at a placeholder without a licence.
        self.assertEqual(["ThorZIP"], self.forgotten)
        self.assertEqual(("ThorZIP", nx.THOR_REMOVED), self.registered[-1])
        with zipfile.ZipFile(os.path.join(self.tools, nx.THOR_REMOVED)) as z:
            self.assertEqual([], [n for n in z.namelist() if n.endswith(".lic")])

    def test_remove_and_a_second_build_are_refused_while_one_runs(self):
        nx.begin("thor")
        self.addCleanup(nx.end, "thor")
        with self.assertRaises(nx.NextronError):
            nx.begin("thor")
        with self.assertRaises(nx.NextronError):
            nx.remove_thor()

    def test_a_build_cut_by_a_restart_is_not_building_forever(self):
        nx._write_state("thor", state="building")         # no thread holds the slot
        st = nx.status()["thor"]
        self.assertEqual("error", st["state"])
        self.assertIn("interrupted", st["error"])

    def test_a_failed_refresh_keeps_the_working_package(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        nx.build_thor([self.pkg("w.zip", "thor64-lite.exe")])
        def offline(*a, **k):
            raise OSError("no route to host")
        with mock.patch.object(nx, "_download", offline):
            with self.assertRaises(OSError):
                nx.build_thor()
        st = nx.status()["thor"]
        self.assertTrue(st["ready"])
        self.assertIn("no route", st["error"])

    def test_unsafe_names_in_a_package_are_refused(self):
        nx.save_licence(b"LICENCE", "mine.lic")
        for bad in ("../evil.exe", "/etc/evil", "sub\\evil.exe"):
            p = self.pkg("bad.zip", "thor64-lite.exe", extra={bad: b"x"})
            with self.assertRaises(nx.NextronError, msg=bad):
                nx.build_thor([p])


class Sysmon(NextronBase):
    def sysmon_zip(self):
        p = os.path.join(self.tmp.name, "Sysmon.zip")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("Sysmon64.exe", b"MZ-sysmon")
            z.writestr("Eula.txt", b"eula")
        return p

    def test_enable_serves_sysmon_and_the_pinned_config(self):
        with mock.patch.object(nx, "_sysmon_signer", return_value="15.3"):
            nx.enable_sysmon(self.sysmon_zip())
        self.assertTrue(os.path.exists(os.path.join(self.tools, nx.SYSMON_EXE)))
        with open(os.path.join(self.tools, nx.SYSMON_CONFIG), "rb") as a, open(nx.CONFIG_SRC, "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual({"SysmonBinary", "SysmonConfig"}, {t for t, _ in self.registered})
        self.assertTrue(nx.status()["sysmon"]["ready"])
        nx.disable_sysmon()
        self.assertIn(nx.SYSMON_BLUEPRINT, nx.hidden_blueprints())

    def test_unsigned_sysmon_is_refused_and_not_left_behind(self):
        def refuse(_fn):
            raise nx.NextronError("not signed")
        with mock.patch.object(nx, "_sysmon_signer", refuse):
            with self.assertRaises(nx.NextronError):
                nx.enable_sysmon(self.sysmon_zip())
        self.assertEqual([], [f for f in os.listdir(self.tools) if f.endswith(".exe")])
        self.assertEqual([], self.registered)

    def test_pinned_config_is_the_nextron_one(self):
        with open(nx.CONFIG_SRC, encoding="utf-8") as f:
            head = f.read(2000)
        self.assertIn("Creative Commons Attribution 4.0", head)  # the attribution CC BY requires


class Blueprints(NextronBase):
    def test_the_thor_offline_collector_keeps_thor_on_every_os(self):
        # Generic.Scanner.ThorZIP has no OS prefix; it once fell back to the Windows
        # triage set and the collector held no THOR at all.
        from services.offline_collector.constants import artifacts_for_os
        for os_type in ("windows", "linux", "darwin"):
            self.assertEqual(["Generic.Scanner.ThorZIP"], artifacts_for_os(os_type, ["Generic.Scanner.ThorZIP"]))

    def test_both_hidden_until_ready_and_shown_after(self):
        self.assertEqual({nx.THOR_BLUEPRINT, nx.SYSMON_BLUEPRINT}, nx.hidden_blueprints())
        nx.save_licence(b"LICENCE", "mine.lic")
        nx.build_thor([self.pkg("w.zip", "thor64-lite.exe")])
        self.assertEqual({nx.SYSMON_BLUEPRINT}, nx.hidden_blueprints())

    def test_blueprint_ids_exist_in_the_defaults(self):
        import yaml
        with open(os.path.join(ROOT, "modules/backend/config/default_blueprints.yaml")) as f:
            ids = {b["id"] for b in yaml.safe_load(f)["velociraptor"]}
        self.assertLessEqual({nx.THOR_BLUEPRINT, nx.SYSMON_BLUEPRINT}, ids)


if __name__ == "__main__":
    unittest.main()
