"""Missing evidence (services/fusion/data_gaps.py): what the case lacks and how to get it.

Pinned here:
  - an exfiltration step with external indicators asks for the proxy, DNS and firewall
    logs over the step's window (day start to the hour after), naming those indicators;
  - a new account asks the identity provider, unless a domain controller is a case host
    with a Velociraptor client: then it is a Security-log collection proposal there;
  - a log already attached over the window, an artifact already collected, or a cloud
    run in the case is "have", never a request;
  - a host without a client asks for its EDR data; a client host without an event-log
    sweep gets a Hayabusa proposal; Hebrew texts; READ_TOOLS shape; as_org_questions.
"""
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import data_gaps as dg, schema  # noqa: E402

WS = "asset:endpoint:C.aaaaaaaaaaaaaaaa"
DC = "asset:endpoint:C.bbbbbbbbbbbbbbbb"
LAB = "asset:endpoint:host=lab01"            # no Velociraptor client


def graph(dc=False):
    g = schema.FusionGraph(case_id="c1")
    g.upsert(schema.Entity(id=WS, type="asset", label="WS-12"))
    g.upsert(schema.Entity(id=LAB, type="asset", label="LAB01"))
    if dc:
        g.upsert(schema.Entity(id=DC, type="asset", label="DC-01", attrs={"role": "domain controller"}))
    for eid, typ in (("ioc:domain:dom7331.example", "ioc"), ("ioc:ip:198.51.100.244", "ioc"),
                     ("account:corp\\svc_new", "account"), ("process:x:1:img=winword.exe", "process")):
        g.upsert(schema.Entity(id=eid, type=typ, label=eid.split(":")[-1].replace("img=", "")))
    g.findings += [
        schema.Finding(id="fx", title="Data upload to rare domain", severity="high", confidence="medium",
                       summary="s", mitre=["T1041"], asset_ids=[WS], ts="2027-05-15T01:30:00Z",
                       entity_ids=["ioc:domain:dom7331.example", "ioc:ip:198.51.100.244"]),
        schema.Finding(id="fa", title="User account created", severity="high", confidence="medium",
                       summary="s", mitre=["T1136.002"], asset_ids=[WS], ts="2027-04-07T09:00:00Z",
                       entity_ids=["account:corp\\svc_new"]),
        schema.Finding(id="fm", title="Script started by office document", severity="high", confidence="medium",
                       summary="s", mitre=["T1059.001"], asset_ids=[LAB], ts="2027-04-07T08:00:00Z",
                       entity_ids=["process:x:1:img=winword.exe"]),
    ]
    return g


def step(fid, tactic, start, end, hosts=("WS-12",), accounts=(), rare=(), new=(), title=None):
    return {"finding_ids": [fid], "tactic": tactic, "start": start, "end": end, "hosts": list(hosts),
            "accounts": list(accounts), "rare": list(rare), "new": list(new), "title": title or fid,
            "rule": title or fid, "severity": "high"}


def stories(*steps, evidence=()):
    return {"stories": [{"n": 1, "steps": list(steps), "evidence": list(evidence)}], "leads": []}


EXFIL = step("fx", "Exfiltration", "2027-05-15T01:30:00Z", "2027-05-15T01:45:00Z",
             title="Data upload to rare domain")
ACCOUNT = step("fa", "Persistence", "2027-04-07T09:00:00Z", "2027-04-07T09:00:00Z",
               accounts=["corp\\svc_new"], new=["corp\\svc_new"], title="User account created")
FULL = {"ws-12": {"Windows.Hayabusa.Rules"}}           # WS-12 already had an event-log sweep


def by(xs, key="source"):
    return {x[key]: x for x in xs}


class ExfilTests(unittest.TestCase):
    def test_exfil_asks_network_logs_with_window_and_indicators(self):
        r = dg.build(stories(ACCOUNT, EXFIL, evidence=["shares dom7331.example"]), graph(), [], FULL, set())
        ext = by(r["external"])
        self.assertTrue({"proxy", "firewall"} <= set(ext))
        # WS-12 has a Velociraptor client: its own DNS lookups are collected, not asked for (QA)
        self.assertNotIn("dns", ext)
        dns = next(x for x in r["system"] if x["id"].startswith("sys:dns:"))
        self.assertEqual((dns["how"]["action"], dns["how"]["args"]["hosts"]), ("collect_artifact", ["WS-12"]))
        self.assertIn("DNS-Client", dns["how"]["args"]["parameters"]["EvtxGlob"])
        self.assertIn("dom7331", dns["how"]["args"]["parameters"]["IocRegex"])
        p = ext["proxy"]
        # the story runs from the account step to the exfil step: one window for the source
        self.assertEqual(p["window"], {"start": "2027-04-07T00:00:00Z", "end": "2027-05-15T03:00:00Z"})
        self.assertEqual(p["indicators"], ["198.51.100.244", "dom7331.example"])
        self.assertEqual(p["request_text"],
                         "Please export the web proxy / secure web gateway log for 2027-04-07 00:00 to "
                         "2027-05-15 03:00 UTC for traffic to 198.51.100.244 and dom7331.example, as "
                         + dg.TEXT["en"]["fmt"]["proxy"] + ".")
        self.assertEqual(ext["firewall"]["indicators"], ["198.51.100.244"])
        # a host it cannot reach is still asked for
        lab = dict(EXFIL, hosts=["LAB01"])
        ext2 = by(dg.build(stories(lab, evidence=["shares dom7331.example"]), graph(), [], FULL, set())["external"])
        self.assertEqual((ext2["dns"]["indicators"], ext2["dns"]["hosts"]), (["dom7331.example"], ["LAB01"]))
        self.assertIn("exfiltration", p["why"])
        self.assertIn("Data upload to rare domain", p["why"])

    def test_an_upload_to_an_outside_service_does_not_ask_for_the_cloud_audit_log(self):
        # QA, 2026-12-20: the cloud audit log was asked for a case with no cloud of its own
        up = step("fx", "Exfiltration", "2027-05-29T10:00:00Z", "2027-05-29T10:00:00Z",
                  title="Exfiltration to cloud storage via rclone")
        g = graph()
        g.findings[0].mitre = ["T1567.002"]
        self.assertNotIn("cloud", by(dg.build(stories(up), g, [], FULL, set())["external"]))
        g.findings[0].mitre = ["T1078.004"]                                         # the organisation's cloud account
        self.assertIn("cloud", by(dg.build(stories(up), g, [], FULL, set())["external"]))

    def test_a_lead_from_years_before_does_not_stretch_a_story_request(self):
        # QA, 2026-12-20: a 2023 lead made a request read "2023-10-29 to 2027-06-06"
        old = step("fx", "Exfiltration", "2023-10-29T21:04:00Z", "2023-10-29T21:04:00Z", hosts=("WS-34",))
        st = stories(ACCOUNT, EXFIL, evidence=["shares dom7331.example"])
        st["leads"] = [old]
        p = by(dg.build(st, graph(), [], FULL, set())["external"])["proxy"]
        self.assertEqual(p["window"], {"start": "2027-04-07T00:00:00Z", "end": "2027-05-15T03:00:00Z"})
        self.assertNotIn("WS-34", p["hosts"])
        # with no story needing the log, a lead still asks for it, in its own window
        alone = by(dg.build({"stories": [], "leads": [old]}, graph(), [], FULL, set())["external"])
        self.assertEqual(alone["proxy"]["window"]["start"], "2023-10-29T00:00:00Z")

    def test_internal_names_are_not_indicators(self):
        s = step("fx", "Command & Control", "2027-05-15T01:30:00Z", "2027-05-15T01:30:00Z",
                 rare=["domain:corp.local", "ip:10.0.0.5", "ws-12.corp.example"])
        g = graph()
        g.findings[0].entity_ids = []
        ext = by(dg.build(stories(s), g, [], FULL, set())["external"])
        self.assertEqual(ext["proxy"]["indicators"], [])
        self.assertIn("covering the hosts WS-12", ext["proxy"]["request_text"])  # no indicator: ask by host

    def test_attached_log_covering_window_is_have(self):
        files = [{"name": "Proxy May", "data_type": "proxy", "description": "", "file_name": "p.csv",
                  "log": {"first_ts": "2027-05-01T00:00:00Z", "last_ts": "2027-05-31T00:00:00Z"}},
                 {"name": "fw export", "data_type": "siem", "description": "firewall", "file_name": "f.csv",
                  "log": {"first_ts": "2027-05-15T01:40:00Z", "last_ts": "2027-05-31T00:00:00Z"}}]
        r = dg.build(stories(EXFIL), graph(), files, FULL, set())
        ext = by(r["external"])
        self.assertNotIn("proxy", ext)
        self.assertTrue(any("Proxy May" in h for h in r["have"]))
        # a SIEM file NAMED a firewall export counts, but it starts after the step: still asked, and said why
        self.assertIn("firewall", ext)
        self.assertIn("covers only 2027-05-15 01:40", ext["firewall"]["why"])


class AccountTests(unittest.TestCase):
    def test_new_account_asks_identity_provider(self):
        ext = by(dg.build(stories(ACCOUNT), graph(), [], FULL, set())["external"])
        self.assertIn("idp", ext)
        self.assertEqual(ext["idp"]["accounts"], ["corp\\svc_new"])
        self.assertIn("for the accounts corp\\svc_new", ext["idp"]["request_text"])
        self.assertEqual(ext["idp"]["window"]["start"], "2027-04-07T00:00:00Z")

    def test_dc_case_host_is_a_collection_proposal(self):
        r = dg.build(stories(ACCOUNT), graph(dc=True), [], FULL, set())
        self.assertNotIn("idp", by(r["external"]))
        p = next(x for x in r["system"] if x["id"].startswith("sys:dc:"))
        self.assertEqual(p["how"]["action"], "collect_artifact")
        a = p["how"]["args"]
        self.assertEqual((a["artifact"], a["hosts"]), ("Windows.EventLogs.EvtxHunter", ["DC-01"]))
        self.assertIn("4720", a["parameters"]["IdRegex"])
        self.assertEqual(a["parameters"]["IocRegex"], "(?i)(svc_new)")
        self.assertEqual(a["parameters"]["DateAfter"], "2027-04-07T00:00:00Z")
        self.assertIn("DC-01", p["why"])

    def test_dc_security_log_already_collected_is_have(self):
        col = {**FULL, "dc-01": {"Windows.EventLogs.EvtxHunter"}}
        r = dg.build(stories(ACCOUNT), graph(dc=True), [], col, set())
        self.assertFalse([x for x in r["system"] if x["id"].startswith("sys:dc:")])
        self.assertTrue(any("EvtxHunter already collected on DC-01" in h for h in r["have"]))


class HostAndOtherTests(unittest.TestCase):
    def test_mail_and_no_client_host(self):
        s = step("fm", "Execution", "2027-04-07T08:00:00Z", "2027-04-07T08:05:00Z", hosts=["LAB01"],
                 title="Script started by office document")
        r = dg.build(stories(s), graph(), [], FULL, set())
        ext = by(r["external"])
        self.assertIn("mail", ext)          # winword.exe in the step
        self.assertEqual(ext["edr"]["hosts"], ["LAB01"])
        self.assertFalse(r["system"])       # LAB01 has no client: nothing the system can run there

    def test_quick_triage_host_gets_hayabusa(self):
        r = dg.build(stories(EXFIL), graph(), [], {"ws-12": {"Windows.System.Pslist"}}, set())
        p = by(r["system"], "id")["sys:deep:Windows.Hayabusa.Rules"]
        self.assertEqual(p["how"]["args"]["hosts"], ["WS-12"])
        r = dg.build(stories(EXFIL), graph(), [], FULL, set())
        self.assertNotIn("sys:deep:Windows.Hayabusa.Rules", by(r["system"], "id"))

    def test_unknown_collections_propose_nothing_and_say_so(self):
        r = dg.build(stories(EXFIL), graph(), [], None, set(), index_error="unreachable")
        self.assertFalse([x for x in r["system"] if x["id"].startswith("sys:deep")])
        self.assertIn("unreachable", r["notes"][0])

    def test_cloud_run_in_case_is_have(self):
        s = step("fx", "Exfiltration", "2027-05-15T01:30:00Z", "2027-05-15T01:45:00Z",
                 title="rclone copy to cloud bucket")
        self.assertIn("cloud", by(dg.build(stories(s), graph(), [], FULL, set())["external"]))
        r = dg.build(stories(s), graph(), [], FULL, {"aws_scan"})
        self.assertNotIn("cloud", by(r["external"]))
        self.assertTrue(any("aws_scan" in h for h in r["have"]))

    def test_impact_asks_backup_and_injection_asks_memory(self):
        s = step("fx", "Impact", "2027-05-15T01:30:00Z", "2027-05-15T01:45:00Z", title="Shadow copies deleted")
        self.assertIn("backup", by(dg.build(stories(s), graph(), [], FULL, set())["external"]))
        s = step("fx", "Defense Evasion", "2027-05-15T01:30:00Z", "2027-05-15T01:45:00Z",
                 title="Process injection")
        sys_ = by(dg.build(stories(s), graph(), [], FULL, set())["system"], "id")
        # the memory card itself, one per host (it said "manual" while the card existed)
        self.assertEqual(sys_["sys:memory:WS-12"]["how"], {"action": "containment_collect_memory",
                                                           "args": {"host": "WS-12"}})
        self.assertFalse([i for i in by(dg.build(stories(s), graph(), [], FULL, {"memory"})["system"], "id")
                          if i.startswith("sys:memory")])

    def test_nothing_missing(self):
        r = dg.build({"stories": [], "leads": []}, graph(), [], FULL, set())
        self.assertEqual((r["external"], r["system"]), ([], []))
        self.assertIn("Nothing missing", r["markdown"])


class LanguageAndApiTests(unittest.TestCase):
    def test_hebrew_keeps_names(self):
        r = dg.build(stories(ACCOUNT, EXFIL), graph(), [], FULL, set(), language="he")
        ext = by(r["external"])
        t = ext["proxy"]["request_text"]
        self.assertTrue(t.startswith("נא לייצא את"))
        self.assertIn("dom7331.example", t)
        self.assertIn("2027-05-15 00:00", t)
        self.assertIn("corp\\svc_new", ext["idp"]["request_text"])
        self.assertIn("## ראיות חסרות", r["markdown"])
        q = dg.as_org_questions(r)
        # the page prints its own "why we ask", so the reason goes in bare -- the reason
        # alone, no list of the steps behind it; no rows attached
        self.assertEqual(q[0]["why_it_matters"], r["external"][0]["reason"])
        self.assertNotIn("Data upload to rare domain", q[0]["why_it_matters"])
        self.assertEqual(q[0]["finding_ids"], [])

    def test_every_language_has_every_string(self):
        for lang, t in dg.TEXT.items():
            self.assertEqual(set(t), set(dg.TEXT["en"]), lang)
            for k in ("src", "fmt", "why"):
                self.assertEqual(set(t[k]), set(dg.TEXT["en"][k]), (lang, k))
        self.assertEqual(set(dg.TEXT["en"]["src"]), set(dg._HAVE))

    def test_org_questions(self):
        r = dg.build(stories(EXFIL), graph(), [], FULL, set())
        q = dg.as_org_questions(r)
        self.assertEqual([x["id"] for x in q], [x["id"] for x in r["external"]])
        self.assertTrue(all(x["answer_kind"] == "file" and x["text"].startswith("Please export") for x in q))

    def test_read_tool_shape_and_gaps_wiring(self):
        fn, desc = dg.READ_TOOLS["missing_data"]
        self.assertTrue(callable(fn) and desc.startswith("{} ->"))
        st = mock.MagicMock()
        st.get_case.return_value = {"name": "c1", "case_files": []}
        st.view_graph.return_value = graph()
        st.case_stories.return_value = stories(EXFIL)
        st._ws.return_value.get_automation_runs_by_case.return_value = [{"automation_type": "memory"}]
        with mock.patch.object(dg, "_store", return_value=st), \
                mock.patch.object(dg, "_collected", return_value=(FULL, None)):
            out = fn("c1", {"language": "he"})
        self.assertNotIn("markdown", out)
        self.assertEqual(out["language"], "he")
        self.assertIn("proxy", by(out["external"]))


class SoftSuggestions(unittest.TestCase):
    """The polite "other data that may help" section: a source the whole case hints at that we
    did NOT formally request and do NOT already have. Tailored, deterministic, generic."""
    def test_a_case_wide_signal_not_asked_becomes_a_suggestion(self):
        # only the exfil step is a story step, so idp is never formally requested; but a finding
        # elsewhere ("User account created", T1136) hints at the identity provider.
        r = dg.build(stories(EXFIL, evidence=["shares dom7331.example"]), graph(), [], FULL, set())
        self.assertNotIn("idp", {x["source"] for x in r["external"]})
        self.assertIn("idp", r["suggested"])
        self.assertNotIn("cloud", r["suggested"])           # no cloud signal anywhere
        lines = dg.as_org_suggestions(r)
        self.assertTrue(any("Entra" in s["text"] for s in lines))   # the idp label names Entra

    def test_a_source_already_requested_is_not_also_suggested(self):
        r = dg.build(stories(EXFIL, ACCOUNT), graph(), [], FULL, set())
        self.assertIn("idp", {x["source"] for x in r["external"]})   # the account step asks for it
        self.assertNotIn("idp", r["suggested"])                      # so it is not also suggested

    def test_a_cloud_scan_already_run_is_not_suggested(self):
        g = graph()
        g.findings.append(schema.Finding(id="fc", title="Azure AD sign-in from a new country",
                                          severity="high", confidence="medium", summary="s",
                                          mitre=["T1078.004"], asset_ids=[WS], ts="2027-04-07T09:00:00Z"))
        asked = dg.build(stories(EXFIL), g, [], FULL, set())
        self.assertIn("cloud", asked["suggested"])                   # cloud signal, nothing run -> suggested
        ran = dg.build(stories(EXFIL), g, [], FULL, {"azure_scan"})
        self.assertNotIn("cloud", ran["suggested"])                  # scan already run -> we have it


if __name__ == "__main__":
    unittest.main()
