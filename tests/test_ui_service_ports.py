"""The dashboard tiles must open the port each tool really has: the operator's from
config.yaml, else the default. The page's own defaults must be the backend's, or every
tile opens a dead port until /api/system/service-ports has answered.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services import network_settings as ns  # noqa: E402

APP_JS = os.path.join(ROOT, "modules", "nginx", "html", "js", "stores", "app.js")
DEFAULTS = {key: default for key, _mod, _field, default in ns.PORTS}


class ServicePorts(unittest.TestCase):
    def ports(self, text):
        load, ns._load = ns._load, lambda: ("config.yaml", text)
        try:
            return ns.current()["ports"]
        finally:
            ns._load = load

    def test_the_tools_own_ports_are_the_default(self):
        self.assertEqual([DEFAULTS[k] for k in ("kibana", "iris", "portainer", "timesketch")],
                         [5601, 8443, 9443, 5000])
        for text in ("", "modules:\n", "modules: {elk: {enabled: true}}",
                     "modules: {iris: {port: abc}, volweb: {port: 70000}, timesketch: {port: 0}}",
                     "modules: {elk: {kibana_port: 5602}, iris: {port: '8444'}, portainer: {port: 9444},"
                     " timesketch: {port: 5443}}"):
            self.assertEqual(self.ports(text), DEFAULTS, text)

    def test_custom_values_win(self):
        got = self.ports("modules: {elk: {kibana_port: 5603}, iris: {port: '18444'}}")
        self.assertEqual((got["kibana"], got["iris"], got["timesketch"]), (5603, 18444, 5000))

    def test_frontend_defaults_match_backend(self):
        js = open(APP_JS, encoding="utf-8").read()
        for k in ("kibana", "portainer", "iris", "timesketch", "volweb"):
            m = re.search(r"\b%s: \{ port: (\d+)" % k, js)
            self.assertTrue(m, "window.services.%s has no default port" % k)
            self.assertEqual(int(m.group(1)), DEFAULTS[k], k)
        self.assertIn("velociraptor: { path: '/velociraptor/'", js)
        self.assertIn("/api/system/service-ports", js)


if __name__ == "__main__":
    unittest.main()
