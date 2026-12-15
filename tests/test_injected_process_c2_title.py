"""An injected process is called C2 only when something links it to the outside.

correlate._derive_findings titled every "injected memory + any YARA hit" process
"Injected process with C2 ... beaconing to external infrastructure", critical, with
no connection or indicator at all: a generic shellcode rule in 32-bit Office turned
ordinary PCs into C2 findings. Now: a YARA hit alone is "Injected process matching
<rule>", high; C2 (critical, T1071) needs a connection to an indicator.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import correlate  # noqa: E402
from services.fusion.schema import Entity, FusionGraph, Relationship  # noqa: E402


def _graph(with_ioc):
    g = FusionGraph(case_id="t")
    g.upsert(Entity(id="asset:pc1", type="asset", label="PC1"))
    proc = g.upsert(Entity(id="proc:1", type="process", label="OUTLOOK.EXE", flags=["injected"],
                           attrs={"_assets": ["asset:pc1"], "pid": 26180}))
    g.upsert(Entity(id="yara:1", type="detection", label="shellcode_get_eip",
                    attrs={"_assets": ["asset:pc1"]}))
    g.relate(Relationship("yara:1", proc.id, "matched"))
    if with_ioc:
        g.upsert(Entity(id="ioc:1", type="ioc", label="203.0.113.7"))
        g.relate(Relationship(proc.id, "ioc:1", "connected"))
    correlate._derive_findings(g)
    return [f for f in g.findings if "Injected process" in f.title]


class MalfindYaraName(unittest.TestCase):
    def test_a_list_of_yara_hits_is_named_by_its_rules(self):
        # Velociraptor 0.77's Malfind gives YaraHit as a list of {Rule, Meta}; its str()
        # (metadata and all) was the hit's name and so the finding's title.
        from services.fusion import store
        from services.fusion.mappers.agentic import map_agentic
        row = {"ProcessName": "OUTLOOK.EXE", "Pid": 26180, "Protection": "xrw",
               "YaraHit": [{"Rule": "shellcode_get_eip", "Meta": {"author": "x", "description": "y"}}],
               "_client_id": "C.1", "_hostname": "PC1"}
        ents, _rels = map_agentic(store._filter_supported({"Windows.Detection.Malfind": [row]}), run_id="r1")
        hits = [e for e in ents if e.type == "yarahit"]
        self.assertEqual(["shellcode_get_eip"], [e.label for e in hits])


class InjectedProcessTitle(unittest.TestCase):
    def test_a_yara_hit_alone_is_not_c2(self):
        (f,) = _graph(with_ioc=False)
        self.assertNotIn("C2", f.title)
        self.assertIn("matching shellcode_get_eip", f.title)
        self.assertEqual("high", f.severity)
        self.assertNotIn("T1071", f.mitre)
        self.assertNotIn("beaconing", f.summary)

    def test_a_connection_to_an_indicator_is_c2(self):
        (f,) = _graph(with_ioc=True)
        self.assertIn("Injected process with C2", f.title)
        self.assertEqual("critical", f.severity)
        self.assertIn("T1071", f.mitre)


if __name__ == "__main__":
    unittest.main()
