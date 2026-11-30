"""A support bundle must state what the box is, without a round trip.

A bundle arrived on 2026-09-14 with a fusion crash in it. Answering it needed
the release the box was on -- the failure turned out to be a known bug, already
fixed in the next release -- and the bundle said so only as one line inside
versions.txt. The host OS was not in there at all: `uname` runs inside the
backend CONTAINER, so system_info.txt named the container's kernel and nothing
about the appliance. config.yaml, which holds the enabled modules, the domain
and the pinned versions the upgrade plans against, was not collected either.

So the bundle now carries versions.json -- release, module pins, containers with
image tag and health, and the host OS as the DOCKER DAEMON reports it -- plus a
redacted config.yaml, and the release is named in manifest.json itself.

These tests run the collectors against a fake appliance tree; the docker calls
are stubbed, because what is being pinned is the SHAPE of the output a support
engineer (or a script) reads, not this box's own docker.
"""

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(os.path.abspath(__file__)),
           os.path.join(ROOT, "modules", "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402

from services import support_bundle as sb  # noqa: E402

PS_JSON = (
    '{"Names":"intact_backend","Image":"intact-backend:intact-20260903",'
    '"State":"running","Status":"Up 2 hours (healthy)",'
    '"CreatedAt":"2026-09-14 12:00:00 +0000 UTC"}\n'
    '{"Names":"intact_velociraptor","Image":"velociraptor-server:0.77.2",'
    '"State":"running","Status":"Up 2 hours",'
    '"CreatedAt":"2026-09-14 12:00:00 +0000 UTC"}\n'
    # a registry with a port: the colon in the HOST is not a tag
    '{"Names":"intact_odd","Image":"localhost:5000/thing","State":"exited",'
    '"Status":"Exited (0) 1 day ago","CreatedAt":"x"}\n'
)
INFO_JSON = json.dumps({
    "OperatingSystem": "Ubuntu 24.04.3 LTS", "OSType": "linux", "OSVersion": "24.04",
    "KernelVersion": "6.8.0-86-generic", "Architecture": "x86_64", "NCPU": 6,
    "MemTotal": 16324251648, "ServerVersion": "29.6.2",
})


def fake_run(cmd, timeout=60):
    if "docker ps" in cmd:
        return {"stdout": PS_JSON, "stderr": "", "rc": 0}
    if "docker info" in cmd:
        return {"stdout": INFO_JSON, "stderr": "", "rc": 0}
    if "compose version" in cmd:
        return {"stdout": "5.4.0\n", "stderr": "", "rc": 0}
    return {"stdout": "", "stderr": "", "rc": 0}


def appliance(tmp, version="intact-20260903", config="domain: box.local\n"):
    """A fake /app/workdir: VERSION, module .envs and config.yaml."""
    with open(os.path.join(tmp, "VERSION"), "w") as fh:
        fh.write(version + "\n")
    for mod, body in (("backend", "BACKEND_VERSION=intact-20260903\nDB_PASSWORD=hunter2\n"),
                      ("velociraptor", "VELOCIRAPTOR_VERSION=0.77.2\n")):
        d = os.path.join(tmp, "modules", mod)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, ".env"), "w") as fh:
            fh.write(body)
    if config is not None:
        with open(os.path.join(tmp, "config.yaml"), "w") as fh:
            fh.write(config)
    return tmp


class VersionsJson(unittest.TestCase):

    def setUp(self):
        self._run, sb._run = sb._run, fake_run
        self.tmp = tempfile.mkdtemp()
        self.dest = os.path.join(self.tmp, "versions.json")
        appliance(self.tmp)
        self.env = sb._environment_json(self.tmp, self.dest, lambda *a, **k: None)

    def tearDown(self):
        sb._run = self._run

    def test_it_is_valid_json_on_disk(self):
        with open(self.dest) as fh:
            self.assertEqual(self.env["intact_version"], json.load(fh)["intact_version"])

    def test_it_names_the_release(self):
        self.assertEqual("intact-20260903", self.env["intact_version"])

    def test_it_carries_every_module_pin(self):
        self.assertEqual("intact-20260903", self.env["module_pins"]["backend"]["BACKEND_VERSION"])
        self.assertEqual("0.77.2", self.env["module_pins"]["velociraptor"]["VELOCIRAPTOR_VERSION"])

    def test_no_env_value_other_than_a_version_is_collected(self):
        self.assertNotIn("hunter2", json.dumps(self.env))

    def test_it_carries_each_container_with_its_tag_and_health(self):
        by = {c["name"]: c for c in self.env["containers"]}
        self.assertEqual("intact-20260903", by["intact_backend"]["tag"])
        self.assertEqual("healthy", by["intact_backend"]["health"])
        self.assertEqual("0.77.2", by["intact_velociraptor"]["tag"])
        self.assertIsNone(by["intact_velociraptor"]["health"])
        self.assertEqual("exited", by["intact_odd"]["state"])

    def test_health_is_read_from_the_status_when_the_cli_omits_the_field(self):
        """The docker CLI inside the backend image is older than HealthStatus.

        Every container in the first real bundle read `health: null` while its
        own status text said "(healthy)". The status text is always there.
        """
        self.assertEqual("healthy", sb._health_from_status("Up 2 hours (healthy)"))
        self.assertEqual("unhealthy", sb._health_from_status("Up 2 hours (unhealthy)"))
        self.assertEqual("starting", sb._health_from_status("Up 3 seconds (health: starting)"))
        self.assertIsNone(sb._health_from_status("Up 2 hours"))
        self.assertIsNone(sb._health_from_status(""))
        self.assertIsNone(sb._health_from_status(None))

    def test_a_registry_port_is_not_read_as_a_tag(self):
        by = {c["name"]: c for c in self.env["containers"]}
        self.assertIsNone(by["intact_odd"]["tag"])

    def test_it_carries_the_host_os_not_the_containers(self):
        self.assertEqual("Ubuntu 24.04.3 LTS", self.env["host"]["os"])
        self.assertEqual("6.8.0-86-generic", self.env["host"]["kernel"])
        self.assertEqual("29.6.2", self.env["host"]["docker"])
        self.assertEqual("5.4.0", self.env["host"]["docker_compose"])

    def test_a_box_with_no_VERSION_file_still_produces_the_file(self):
        tmp = tempfile.mkdtemp()
        env = sb._environment_json(tmp, os.path.join(tmp, "v.json"), lambda *a, **k: None)
        self.assertIsNone(env["intact_version"])
        self.assertTrue(os.path.isfile(os.path.join(tmp, "v.json")))


class InstalledVersionsRecord(unittest.TestCase):
    """The versions left config.yaml on 2026-11-30 for data/state/versions.yaml;
    the bundle carries that record instead."""

    def test_both_files_carry_it(self):
        from unittest import mock
        tmp = appliance(tempfile.mkdtemp())
        run, sb._run = sb._run, fake_run
        self.addCleanup(setattr, sb, "_run", run)
        with mock.patch("config.load_versions", return_value={"nginx": "1.31.3-alpine"}):
            env = sb._environment_json(tmp, os.path.join(tmp, "v.json"), lambda *a, **k: None)
            sb._version_manifest(tmp, os.path.join(tmp, "versions.txt"), lambda *a, **k: None)
        self.assertEqual({"nginx": "1.31.3-alpine"}, env["installed_versions"])
        self.assertIn("data/state/versions.yaml  nginx = 1.31.3-alpine",
                      open(os.path.join(tmp, "versions.txt")).read())


class VersionsTxtAndJsonAgree(unittest.TestCase):

    def test_one_parser_feeds_both(self):
        tmp = appliance(tempfile.mkdtemp())
        sb._version_manifest(tmp, os.path.join(tmp, "versions.txt"), lambda *a, **k: None)
        txt = open(os.path.join(tmp, "versions.txt")).read()
        self.assertIn("VERSION = intact-20260903", txt)
        for mod, key, val in sb._read_version_pins(tmp):
            self.assertIn(f"modules/{mod}/.env  {key} = {val}", txt)


class ConfigYaml(unittest.TestCase):

    def test_it_is_collected(self):
        tmp = appliance(tempfile.mkdtemp())
        out = tempfile.mkdtemp()
        res = sb._copy_config_yaml(tmp, out, lambda *a, **k: None)
        self.assertTrue(res["included"])
        self.assertIn("domain: box.local", open(os.path.join(out, "config.yaml")).read())

    def test_secrets_in_it_are_redacted_before_it_is_archived(self):
        tmp = appliance(tempfile.mkdtemp(),
                        config="domain: box.local\nadmin_password: hunter2\napi_key: sk-abcdefghijklmnopqrstuvwx\n")
        out = tempfile.mkdtemp()
        res = sb._copy_config_yaml(tmp, out, lambda *a, **k: None)
        body = open(os.path.join(out, "config.yaml")).read()
        self.assertNotIn("hunter2", body)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwx", body)
        self.assertIn("domain: box.local", body)
        self.assertGreater(res["redacted_lines"], 0)

    def test_a_box_without_one_does_not_fail_the_bundle(self):
        tmp = appliance(tempfile.mkdtemp(), config=None)
        res = sb._copy_config_yaml(tmp, tempfile.mkdtemp(), lambda *a, **k: None)
        self.assertFalse(res["included"])


class WorkflowRows(unittest.TestCase):
    """Decision 8 (QA F-037): case content stays on the box, the rest is redacted."""

    def test_case_content_is_left_out_and_secrets_redacted(self):
        import types
        run = {"run_id": "c1", "automation_type": "case",
               "details": {"name": "Case A", "report_md": "# evil.example found",
                           "chat_messages": [{"content": "who is bob"}],
                           "chat_threads": {"ana": [{"role": "user", "content": "ana asked about carol"}]},
                           "fusion_graph": {"entities": ["bob"]},
                           "scopes": [{"id": "s1", "report_md": "scope report", "chat_messages": ["x"]}],
                           "note": "password: hunter2", "token": "kept-literal-secret"}}
        fake = types.ModuleType("services.workflow_service")
        fake.get_all_automation_runs = lambda: [run]
        saved = sys.modules.get("services.workflow_service")
        sys.modules["services.workflow_service"] = fake
        real_values = sb.known_secret_values
        sb.known_secret_values = lambda *a: ["kept-literal-secret"]
        try:
            out = tempfile.mkdtemp()
            self.assertEqual(sb._dump_workflow_runs(out, lambda *a, **k: None), 1)
            with open(os.path.join(out, "c1.json")) as fh:
                body = fh.read()
        finally:
            sb.known_secret_values = real_values
            if saved is None:
                sys.modules.pop("services.workflow_service", None)
            else:
                sys.modules["services.workflow_service"] = saved
        for gone in ("evil.example", "who is bob", '"bob"', "scope report", "hunter2", "kept-literal-secret",
                     "ana asked about carol"):
            self.assertNotIn(gone, body)
        self.assertEqual(json.loads(body)["details"]["name"], "Case A", "still valid JSON")


class TheManifestNamesTheRelease(unittest.TestCase):
    """manifest.json is what a support engineer opens first."""

    def test_the_builder_fills_in_the_version_and_host(self):
        src = open(os.path.join(ROOT, "modules/backend/services/support_bundle.py")).read()
        self.assertIn("manifest['intact_version'] = env.get('intact_version')", src)
        self.assertIn("manifest['host'] = env.get('host') or {}", src)
        self.assertIn("manifest['config_yaml'] = _copy_config_yaml(", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
