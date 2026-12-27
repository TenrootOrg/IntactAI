"""services/tool_ports.py: Kibana, IRIS, Portainer and Timesketch on their own ports.

Docker is a fake that keeps the real one's rule: a port held on every address, or on
the same address, cannot be published again. What must hold: a tool still published by an
older release is not fought over during an upgrade, one busy port does not close the other
tools, nothing is recreated while nothing changed, and a new address is followed.
"""
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
import services  # noqa: E402
from services import network_settings, tool_ports  # noqa: E402

ADDR = """1: lo    inet 127.0.0.1/8 scope host lo
2: ens160    inet 192.0.2.10/24 metric 100 brd 192.0.2.255 scope global dynamic ens160
3: ens192    inet 198.51.100.7/24 scope global ens192
4: br-3aa5d8355f68    inet 172.18.0.1/16 scope global br-3aa5d8355f68
5: docker0    inet 172.17.0.1/16 scope global docker0
6: br-lan    inet 203.0.113.5/24 scope global br-lan
7: tun0    inet 10.8.0.2/24 scope global tun0
"""


class Docker:
    def __init__(self, conf):
        self.addr, self.held, self.runs, self.removed = ADDR, {}, [], []
        mount = {"Type": "bind", "Source": conf, "Destination": "/etc/nginx/nginx.conf"}
        self.box = {"intact_nginx": {"Image": "sha256:n", "Mounts": [mount]}}
        for behind, _ in tool_ports.TOOLS.values():
            self.box[behind] = {"Id": "x"}

    def __call__(self, *a):
        out = lambda rc=0, so="", se="": types.SimpleNamespace(returncode=rc, stdout=so, stderr=se)  # noqa: E731
        if a[0] == "inspect":
            return out(so=json.dumps([self.box[a[1]]])) if a[1] in self.box else out(1)
        if a[0] == "rm":
            self.removed.append(a[2])
            return out(0 if self.box.pop(a[2], None) is not None else 1)
        if "ip" in a:
            return out(so=self.addr) if self.addr else out(1)
        name = a[a.index("--name") + 1]
        ports = [a[i + 1] for i, x in enumerate(a) if x == "-p"]
        label = a[a.index("--label") + 1].split("=", 1)
        self.box[name] = {"State": {"Running": False}, "Config": {"Labels": dict([label])}}
        for p in ports:
            ip, port, _ = p.split(":")
            if self.held.get(port) in ("0.0.0.0", ip):
                return out(125, se=f"endpoint {name} ({os.urandom(32).hex()}): Bind for {ip}:{port} "
                                   "failed: port is already allocated")
        self.box[name]["State"]["Running"] = True
        self.runs.append((name, ports))
        return out()


class ToolPorts(unittest.TestCase):
    def setUp(self):
        fd, self.conf = tempfile.mkstemp()
        os.write(fd, b"listen 5602 ssl;")
        os.close(fd)
        self.addCleanup(os.unlink, self.conf)
        self.docker = Docker(self.conf)
        self.ports = {"kibana": 5601, "portainer": 9443, "iris": 8443, "timesketch": 5000}
        self.upgrade = None
        tool_ports._said.clear()
        for target, name, new in ((tool_ports, "_docker", self.docker),
                                  # not imported: it needs werkzeug, which the offline suite lacks
                                  (services, "upgrade_lock", types.SimpleNamespace(current=lambda: self.upgrade)),
                                  (network_settings, "current", lambda: {"ports": self.ports}),
                                  (tool_ports, "print", lambda *a, **k: None)):
            p = mock.patch.object(target, name, new, create=name in ("print", "upgrade_lock"))
            p.start()
            self.addCleanup(p.stop)

    def sync(self):
        self.docker.runs, self.docker.removed = [], []
        tool_ports.sync()
        return dict(self.docker.runs)

    def test_each_tool_on_each_address_of_the_host_and_no_other(self):
        got = self.sync()
        self.assertEqual(sorted(got), ["intact_port_iris", "intact_port_kibana",
                                       "intact_port_portainer", "intact_port_timesketch"])
        self.assertEqual(got["intact_port_kibana"], ["10.8.0.2:5601:5602", "192.0.2.10:5601:5602",
                                                     "198.51.100.7:5601:5602", "203.0.113.5:5601:5602"])

    def test_a_second_pass_touches_nothing(self):
        self.sync()
        self.assertEqual((self.sync(), self.docker.removed), ({}, []))

    def test_what_changed_is_followed(self):
        self.sync()
        self.docker.addr = ADDR.replace("192.0.2.10", "192.0.2.99")
        self.assertIn("192.0.2.99:8443:8444", self.sync()["intact_port_iris"])
        self.ports["kibana"] = 5603
        self.assertEqual(list(self.sync()), ["intact_port_kibana"])
        with open(self.conf, "a") as fh:
            fh.write("# edited")
        self.assertEqual(len(self.sync()), 4, "nginx reads its files only when it starts")
        self.docker.box["intact_port_iris"]["State"]["Running"] = False
        self.assertEqual(list(self.sync()), ["intact_port_iris"], "a host restart before its network")

    def test_one_busy_port_leaves_the_others_open_and_is_tried_again(self):
        self.docker.held = {"9443": "0.0.0.0"}
        said = []
        with mock.patch.object(tool_ports, "print", lambda *a, **k: said.append(a[0])):
            self.assertEqual(len(self.sync()), 3)
            self.sync()
        self.assertEqual(sum("9443 did not open" in s for s in said), 1, "one line, not one a minute")
        self.assertNotIn("intact_port_portainer", self.docker.box, "no half-made container stays")
        self.docker.held = {}
        self.assertEqual(list(self.sync()), ["intact_port_portainer"])

    def test_a_port_of_another_service_is_never_taken(self):
        self.sync()
        self.ports.update(kibana=443, iris=5603, volweb=5603)
        self.assertEqual((self.sync(), sorted(self.docker.removed)),
                         ({}, ["intact_port_iris", "intact_port_kibana"]))

    def test_nothing_is_touched_while_an_upgrade_runs(self):
        self.upgrade = {"run_id": "r"}
        self.assertEqual((self.sync(), self.docker.removed), ({}, []))

    def test_no_address_found_keeps_what_runs(self):
        self.sync()
        self.docker.addr = ""
        self.assertEqual((self.sync(), self.docker.removed), ({}, []))

    def test_a_removed_tool_gives_its_port_back(self):
        self.sync()
        del self.docker.box["intact_iris_nginx"]
        self.assertEqual((self.sync(), self.docker.removed), ({}, ["intact_port_iris"]))

    def test_nginx_conf_has_each_inside_port(self):
        with open(os.path.join(ROOT, "modules/nginx/config/nginx.conf"), encoding="utf-8") as fh:
            conf = fh.read()
        for tool, (behind, inside) in tool_ports.TOOLS.items():
            block = conf.split(f"listen {inside} ssl;", 1)[1].split("listen ", 1)[0]
            self.assertIn(f'"{behind}:', block, tool)
            self.assertIn("auth_request /__intact_auth_verify;", block, tool)

    def test_the_audit_log_trusts_their_address_header(self):
        with open(os.path.join(ROOT, "modules/backend/services/auth_service.py"), encoding="utf-8") as fh:
            self.assertRegex(fh.read(), rf'NGINX_HOSTS = \(.*"{tool_ports.ALIAS}"\)')


if __name__ == "__main__":
    unittest.main()
