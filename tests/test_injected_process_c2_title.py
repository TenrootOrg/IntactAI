"""An injected process is called C2 only on two independent strong signals.

The engine titled every "injected memory + any YARA hit" process
"Injected process with C2 ... beaconing to external infrastructure", critical, with
no connection or indicator at all: a generic shellcode rule in 32-bit Office turned
ordinary PCs into C2 findings. Then any public address counted as the "indicator".
Now (rules audit batch 2): critical needs strong injection evidence (MZ in the
region or a family rule) AND an outbound established socket to an address flagged
on its own. A generic rule in a JIT-prone program is "executable private memory".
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


def _graph(with_ioc, *, name="OUTLOOK.EXE", rule="shellcode_get_eip", pe=False,
           ioc_flags=(), ioc_anomaly=0, edge=None):
    g = FusionGraph(case_id="t")
    g.upsert(Entity(id="asset:pc1", type="asset", label="PC1"))
    proc = g.upsert(Entity(id="proc:1", type="process", label=name, flags=["injected"],
                           attrs={"_assets": ["asset:pc1"], "pid": 26180, "name": name,
                                  "protection": "xrw", "pe_header": True if pe else None}))
    g.upsert(Entity(id="yara:1", type="detection", label=rule,
                    attrs={"_assets": ["asset:pc1"], "rule": rule}))
    g.relate(Relationship("yara:1", proc.id, "matched"))
    if with_ioc:
        g.upsert(Entity(id="ioc:1", type="ioc", label="203.0.113.7", flags=list(ioc_flags),
                        anomaly=ioc_anomaly, attrs={"ioc_kind": "ip", "_assets": ["asset:pc1"]}))
        g.relate(Relationship(proc.id, "ioc:1", "connected", attrs=dict(edge or {})))
    g = correlate.assemble("t", [(list(g.entities.values()), g.relationships)], ["r1"])
    return [f for f in g.findings if "proc:1" in f.entity_ids]


class MalfindYaraName(unittest.TestCase):
    def test_a_list_of_yara_hits_is_named_by_its_rules(self):
        # Velociraptor 0.77's Malfind gives YaraHit as a list of {Rule, Meta}; its str()
        # (metadata and all) was the hit's name and so the finding's title.
        from services.fusion import store
        from services.fusion.mappers import map_agentic
        row = {"ProcessName": "OUTLOOK.EXE", "Pid": 26180, "Protection": "xrw",
               "YaraHit": [{"Rule": "shellcode_get_eip", "Meta": {"author": "x", "description": "y"}}],
               "_client_id": "C.1", "_hostname": "PC1"}
        ents, _rels = map_agentic(store._filter_supported({"Windows.Detection.Malfind": [row]}), run_id="r1")
        hits = [e for e in ents if e.type == "yarahit"]
        self.assertEqual(["shellcode_get_eip"], [e.label for e in hits])


class InjectedProcessTitle(unittest.TestCase):
    def test_a_generic_hit_in_a_jit_program_is_executable_private_memory(self):
        (f,) = _graph(with_ioc=False)
        self.assertEqual("Executable private memory matching a generic rule — OUTLOOK.EXE on PC1", f.title)
        self.assertEqual("medium", f.severity)
        self.assertNotIn("T1071", f.mitre)
        self.assertNotIn("beaconing", f.summary)

    def test_a_plain_address_is_not_c2(self):
        # An anomaly-0 address (a detection's target IP, or a socket nothing flags).
        (f,) = _graph(with_ioc=True, edge={"live": True, "socket_states": "ESTAB"})
        self.assertNotIn("C2", f.title)
        self.assertEqual("medium", f.severity)
        self.assertIn("203.0.113.7", f.summary)
        self.assertNotIn("ioc:1", f.entity_ids)      # a plain address is not cited as an IOC

    def test_strong_injection_and_a_flagged_address_on_a_live_socket_is_c2(self):
        (f,) = _graph(with_ioc=True, name="rundll32.exe", rule="suspicious", pe=True,
                      ioc_flags=["detection"], edge={"live": True, "socket_states": "ESTAB"})
        self.assertEqual("Injected process with C2 — rundll32.exe on PC1", f.title)
        self.assertEqual("critical", f.severity)
        self.assertIn("T1071", f.mitre)
        self.assertNotIn("beaconing", f.summary)

    def test_a_closed_socket_is_not_c2(self):
        (f,) = _graph(with_ioc=True, name="rundll32.exe", rule="suspicious", pe=True,
                      ioc_flags=["detection"], edge={"socket_states": "TIME_WAIT"})
        self.assertNotIn("C2", f.title)
        self.assertEqual("high", f.severity)

    def test_a_family_rule_alone_is_high(self):
        (f,) = _graph(with_ioc=False, name="rundll32.exe", rule="win_meterpreter_auto")
        self.assertEqual("Injected process matching win_meterpreter_auto — rundll32.exe on PC1", f.title)
        self.assertEqual("high", f.severity)
        self.assertNotIn("T1071", f.mitre)


if __name__ == "__main__":
    unittest.main()
