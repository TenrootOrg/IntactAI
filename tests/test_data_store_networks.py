"""Timesketch's and VolWeb's data stores sit only on networks the host cannot reach.

2026-12-02 audit: the host has an address on every docker bridge, so any local
account could read Timesketch's OpenSearch (no auth) and both Redis instances (no
password) by container IP. A network that is `internal` and has
`com.docker.network.bridge.inhibit_ipv4` gives the host no route in, while the
containers on it still reach each other by name (tested on docker 29).
"""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    import yaml
except ImportError:          # pragma: no cover
    yaml = None

STORES = {"timesketch": ("timesketch_internal", ["timesketch-postgres", "timesketch-opensearch", "timesketch-redis"]),
          "volweb": ("volweb_internal", ["intact_volweb_postgresdb", "intact_volweb_redis"])}


@unittest.skipUnless(yaml, "PyYAML not installed")
class DataStoreNetworks(unittest.TestCase):
    def _compose(self, module):
        with open(os.path.join(ROOT, "modules", module, "docker-compose.yaml")) as fh:
            return yaml.safe_load(fh)

    def test_stores_are_only_on_a_host_unreachable_network(self):
        for module, (net, stores) in STORES.items():
            c = self._compose(module)
            spec = c["networks"][net]
            self.assertIs(spec.get("internal"), True, net)
            self.assertEqual(spec.get("driver_opts", {}).get("com.docker.network.bridge.inhibit_ipv4"), "true", net)
            for name in stores:
                self.assertEqual(list(c["services"][name]["networks"]), [net], name)

    def test_every_user_of_a_store_joined_its_network(self):
        for module, (net, stores) in STORES.items():
            c = self._compose(module)
            for name, svc in c["services"].items():
                if name in stores:
                    continue
                deps = svc.get("depends_on") or []
                if any(s in deps for s in stores):
                    self.assertIn(net, list(svc.get("networks") or []), name)


if __name__ == "__main__":
    unittest.main()
