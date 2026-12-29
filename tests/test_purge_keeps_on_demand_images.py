"""System Purge never deletes the image of a tool that runs only on demand.

Presidio, Plaso and DFIR-O365RC have a container only while they work, so `docker image
prune -a` counted their images as unused. A purge took Presidio off a server, and its
reports then went to the model without the check for names of people (2026-12-29).
"""
import ast
import contextlib
import os
import shlex
import sys
import types
import unittest
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(_ROOT, "modules/backend/routes/maintenance_routes.py"), encoding="utf-8") as _f:
    SRC = _f.read()

ON_DEMAND = {"intact-presidio:1": 3000, "log2timeline/plaso:1": 500, "anssi/dfir-o365rc:latest": 900}


class FakeDocker:
    """An image goes with `image prune` unless a container uses it. `system prune` and
    `container prune` delete stopped containers, as Docker does; the filter keeps those
    of a compose project (a stopped module)."""

    def __init__(self, create_works=True):
        self.images = {**ON_DEMAND, "old/unused:1": 100, "timesketch:1": 700, "by/hand:1": 50}
        self.held, self.create_works = {"module": "timesketch:1", "by_hand": "by/hand:1"}, create_works

    def run(self, cmd, logger=None, **_):
        a, ok, out = shlex.split(cmd)[1:], True, ""
        if a[:2] == ["image", "inspect"]:
            ok, out = a[-1] in self.images, str(self.images.get(a[-1], ""))
        elif a[0] == "create":
            ok = self.create_works
            if ok:
                out = "id%d" % len(self.held)
                self.held[out] = a[-2]
        elif a[0] == "rm":
            for i in a[1:]:
                del self.held[i]
        elif a[:2] == ["container", "prune"]:
            keep = "label!=com.docker.compose.project" in a
            self.held = {k: v for k, v in self.held.items() if keep and k == "module"}
        elif a[:2] in (["image", "prune"], ["system", "prune"]):
            if a[0] == "system":
                self.held.clear()
            self.images = {k: v for k, v in self.images.items() if k in self.held.values()}
        return {"success": ok, "stdout": out + "\n"}


def purge_code(docker):
    want = {"_on_demand_images", "_keep_on_demand_images", "_purge_docker_images", "_purge_docker_deep"}
    m = types.ModuleType("purge")
    m.__dict__.update(contextlib=contextlib, shlex=shlex, _docker_system_df=dict,
                      _scan_docker_images=lambda: (sum(docker.images.values()), ""))
    keep = [n for n in ast.parse(SRC).body if getattr(n, "name", None) in want]
    exec(compile(ast.Module(body=keep, type_ignores=[]), "maintenance_routes.py", "exec"), m.__dict__)
    return m


class PurgeKeepsOnDemandImages(unittest.TestCase):
    def purge(self, name, docker):
        presidio, plaso, o365 = ON_DEMAND
        fakes = {"config": types.SimpleNamespace(get_presidio_image=lambda: presidio, get_plaso_image=lambda: plaso,
                                                 get_dfir_o365rc_image=lambda: o365),
                 "services": types.ModuleType("services"), "services.proc": types.SimpleNamespace(run_command=docker.run)}
        with mock.patch.dict(sys.modules, fakes):
            return getattr(purge_code(docker), name)(None)

    def test_both_purges_keep_them_and_leave_no_container(self):
        for name in ("_purge_docker_images", "_purge_docker_deep"):
            d = FakeDocker()
            self.purge(name, d)
            deep = name == "_purge_docker_deep"
            left = {"timesketch:1"} | (set() if deep else {"by/hand:1"})
            self.assertEqual(set(ON_DEMAND) | left, set(d.images), name)
            self.assertEqual({"module"} | (set() if deep else {"by_hand"}), set(d.held), name)

    def test_an_image_the_server_does_not_have_is_no_error(self):
        d = FakeDocker()
        del d.images["anssi/dfir-o365rc:latest"]
        self.purge("_purge_docker_images", d)
        self.assertLess({"intact-presidio:1", "log2timeline/plaso:1"}, set(d.images))
        self.assertNotIn("old/unused:1", d.images)

    def test_nothing_is_deleted_when_an_image_cannot_be_held(self):
        d = FakeDocker(create_works=False)
        with self.assertRaises(RuntimeError):
            self.purge("_purge_docker_images", d)
        self.assertIn("old/unused:1", d.images)


if __name__ == "__main__":
    unittest.main()
