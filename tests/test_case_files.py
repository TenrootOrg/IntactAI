"""Evidence (plan step 6): files attached to a case, each with a name and a
description (required), SHA-256, host / time / source, and the Timeline event it
belongs to when attached from there. It goes into the report when the case's
switch is on, and never to the AI.
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import case_files, llm_sim, store  # noqa: E402
from services.fusion.schema import Entity, Finding, FusionGraph  # noqa: E402

TS = "2026-09-01T07:20:51Z"


def _graph():
    g = FusionGraph(case_id="c1")
    g.entities["asset:endpoint:C.1"] = Entity(id="asset:endpoint:C.1", type="asset", label="DESKTOP-16OJFO6")
    g.findings.append(Finding(id="f_row", title="SIGMA: AnyDesk Silent Installation (+1 related) on DESKTOP-16OJFO6",
                              severity="high", confidence="high", summary="", ts=TS,
                              asset_ids=["asset:endpoint:C.1"],
                              parts=[{"id": "p1", "ids": ["p1"], "title": "A", "ts": TS, "last": None, "hits": 1, "wm": "1|" + TS,
                                      "entity_ids": [], "severity": "high"}]))
    return g


class Evidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.d = {"name": "qa"}

        def mut(cid, field, fn):
            self.d[field] = fn(self.d.get(field) or [])
        for t, a, v in ((case_files, "DATA_DIR", self.tmp), (store, "get_case", lambda cid: self.d),
                        (store, "_mutate_list_field", mut), (store, "log_case_event", mock.Mock()),
                        (store, "load_graph", lambda cid: _graph())):
            p = mock.patch.object(t, a, v)
            p.start()
            self.addCleanup(p.stop)
        self.behind = mock.patch.object(store, "_report_behind").start()
        self.addCleanup(mock.patch.stopall)

    def add(self, file_name, data, **kw):
        kw.setdefault("name", "AnyDesk prompt")
        kw.setdefault("description", "the silent-install prompt on the desktop")
        return case_files.add("c1", io.BytesIO(data), file_name, **kw)

    def test_volatile_memory_and_a_typed_other_source(self):
        # "there is no volatile memory here and if source other is chosen, writing is required"
        mem = self.add("pslist.txt", b"x", source="memory")
        self.assertEqual((mem["source"], mem["source_other"]), ("memory", ""))
        oth = self.add("splunk.csv", b"y", source="other", source_other="  Splunk  ")
        self.assertEqual((oth["source"], oth["source_other"]), ("other", "Splunk"))
        self.assertEqual(self.add("k.csv", b"z", source="kibana", source_other="ignored")["source_other"], "")
        # switching away from Other drops the typed name; editing it keeps it
        self.assertEqual(case_files.update("c1", oth["id"], {"source_other": "Splunk ES"})["source_other"], "Splunk ES")
        self.assertEqual(case_files.update("c1", oth["id"], {"source": "iris"})["source_other"], "")
        self.d["include_evidence"] = True
        md = case_files.with_evidence("# R\n\n## Findings\n- x\n", self.d)
        self.assertIn("from Volatile Memory", md)
        self.assertIn("from IRIS", md)                                             # switched away: the label
        self.add("edr.json", b"w", name="EDR alert", source="other", source_other="CrowdStrike")
        self.assertIn("**EDR alert** · from CrowdStrike", case_files.with_evidence("# R\n\n## Findings\n- x\n", self.d))

    def test_name_and_description_are_required(self):
        for kw in ({"name": ""}, {"description": "  "}):
            self.assertIn("name and a description", self.add("a.png", b"x", **kw)["error"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "c1")) and os.listdir(os.path.join(self.tmp, "c1")))

    def test_from_the_timeline_only_the_file_is_needed(self):
        it = case_files.add("c1", io.BytesIO(b"img"), "IMG_9.png", name="", description="", finding_id="f_row")
        self.assertEqual(it["name"], "SIGMA: AnyDesk Silent Installation (+1 related) — screenshot")   # made from the event
        self.assertEqual(it["description"], "")
        log = case_files.add("c1", io.BytesIO(b"x"), "fw.log", name="", description="", finding_id="f_row")
        self.assertTrue(log["name"].endswith("— log"))
        self.behind.assert_called()                                    # the report is now behind

    def test_the_report_lists_the_evidence_once_before_its_footer(self):
        self.add("popup.png", b"img", finding_id="f_row", name="", description="")
        self.add("fw.csv", b"a", name="Kibana export", description="firewall rules", host="ALDC02", source="kibana")
        md = "# Report\n\n## Findings\n- x\n\n---\n_Deterministic report — no model_\n"
        self.assertEqual(case_files.with_evidence(md, self.d), md)                # switch off: no section
        self.d["include_evidence"] = True
        once = case_files.with_evidence(md, self.d)
        pic = next(x for x in case_files.listing(self.d) if x["kind"] == "image")
        self.assertIn(f"](evidence:{pic['id']})", once)                              # the picture is in the section
        self.assertEqual(once.count("](evidence:"), 1)                                # the CSV is not a picture
        self.d["include_evidence"] = False
        self.assertNotIn("Evidence attached", case_files.with_evidence(once, self.d))  # switched off: section goes
        self.d["include_evidence"] = True
        self.assertEqual(case_files.with_evidence(once, self.d), once)          # rebuilt, never repeated
        self.assertEqual(once.count("## Evidence attached to this case"), 1)
        self.assertLess(once.index("## Evidence attached"), once.index("---\n_Deterministic report"))
        self.assertIn("supports: SIGMA: AnyDesk Silent Installation", once)
        self.assertIn("**Kibana export** — ALDC02 · from Kibana", once)
        self.assertIn("SHA-256 `" + hashlib.sha256(b"img").hexdigest() + "`", once)
        self.assertLess(once.index("screenshot"), once.index("Kibana export"))  # linked items first
        self.assertEqual(case_files.with_evidence(md, {"name": "none"}), md)    # no evidence: unchanged
        self.assertNotIn("Evidence attached", case_files.with_evidence(once, {"name": "none"}))   # all deleted: section goes

    def test_data_is_its_own_section_never_evidence(self):
        """Log imports and incident notes are data the analysis read, not proof the
        analyst attached: their own section, always in, with what was reported."""
        from services.fusion import external_logs
        runs = {"r_fw": {"status": "completed", "details": {"data_type": "firewall", "rows": 1200, "alerts": 3}},
                "r_nt": {"status": "completed", "details": {"data_type": "notes", "facts": 2, "lines": 9}}}
        with mock.patch.object(external_logs, "start", side_effect=["r_fw", "r_nt"]), \
                mock.patch("services.workflow_service.get_automation_run",
                           lambda rid, with_logs=False: runs.get(rid)):
            self.add("popup.png", b"img", name="Popup", description="the prompt")
            self.add("fw.csv", b"a", name="FortiGate export", description="Oct 1-3", data_type="firewall")
            self.add("chat.txt", b"b", name="Call with the customer", description="Teams chat", data_type="notes")
            self.d["include_evidence"] = True
            md = "# Report\n\n## Findings\n- x\n\n---\n_Deterministic report — no model_\n"
            facts = [{"kind": "customer_action", "what": "IT reimaged WS-FIN-07", "when": "Oct 3", "host": "WS-FIN-07",
                      "source": "chat.txt"},
                     {"kind": "impact", "what": "payroll down", "source": "chat.txt"}]
            out = case_files.with_data_sources(case_files.with_evidence(md, self.d), self.d, facts)
            ev = out[out.index("## Evidence attached"):]
            self.assertIn("**Popup**", ev)
            self.assertNotIn("FortiGate export", ev)
            self.assertNotIn("Call with the customer", ev)
            ds = out[out.index("## External data"):out.index("## Evidence attached")]
            self.assertIn("**FortiGate export** — Firewall · 1,200 row(s), 3 detection(s)", ds)
            self.assertIn("**Call with the customer** — Incident notes · 2 fact(s) from 9 line(s)", ds)
            self.assertIn("### Reported by the customer (not verified)", ds)
            self.assertLess(ds.index("**Impact**"), ds.index("**What the customer did**"))
            self.assertIn("- IT reimaged WS-FIN-07 — Oct 3 · WS-FIN-07 _(chat.txt)_", ds)
            self.assertEqual(out, case_files.with_data_sources(out, self.d, facts), "rebuilt, never repeated")
            old = out.replace("## External data\n", "## Data sources\n")
            self.assertEqual(out, case_files.with_data_sources(old, self.d, facts),
                             "a report with the section's first name is rebuilt, not doubled")
            self.d["include_evidence"] = False
            self.assertIn("## External data", case_files.with_data_sources(md, self.d, facts),
                          "data is in whatever the evidence switch says")

    def test_pictures_resolve_per_output(self):
        pic = self.add("popup.png", b"\x89PNGdata", finding_id="f_row", name="", description="")
        md = f"x\n\n![Popup](evidence:{pic['id']})\n\n![Gone](evidence:0000000000aa)\n"
        url = case_files.resolve_pictures(md, "c1", self.d, "url")
        self.assertIn(f"![Popup](/api/cases/c1/files/{pic['id']}?inline=1)", url)
        self.assertIn("_(picture removed: Gone)_", url)
        emb = case_files.resolve_pictures(md, "c1", self.d, "embed")
        import base64
        self.assertIn("![Popup](data:image/png;base64," + base64.b64encode(b"\x89PNGdata").decode() + ")", emb)
        with mock.patch.object(case_files, "EMBED_CAP", 3):
            self.assertIn("picture not embedded", case_files.resolve_pictures(md, "c1", self.d, "embed"))
        self.assertIn("_(picture: popup.png)_", case_files.resolve_pictures(md, "c1", self.d, "name"))

    def test_only_raster_pictures_are_ever_shown_inline(self):
        self.assertEqual(case_files.picture_mime("a.PNG"), "image/png")
        for bad in ("a.svg", "a.html", "a.htm", "a.txt", "a"):
            self.assertIsNone(case_files.picture_mime(bad), bad)

    def test_the_switch_is_off_for_old_and_damaged_cases(self):
        for d in ({"name": "old"}, {"include_evidence": "yes"}, {"include_evidence": 1}, None):
            self.assertFalse(case_files.included(d))
        self.assertTrue(case_files.included({"include_evidence": True}))

    def test_a_manual_item_keeps_what_was_typed(self):
        it = self.add("ts-export.csv", b"a,b", host="ALDC02", time="2026-09-01T08:00:00Z", source="timesketch")
        self.assertEqual((it["host"], it["time"], it["source"], it["kind"], it["ai"], it["finding_id"]),
                         ("ALDC02", "2026-09-01T08:00:00Z", "timesketch", "text", False, ""))
        self.assertEqual(it["sha256"], hashlib.sha256(b"a,b").hexdigest())
        self.assertEqual(it["file_name"], "ts-export.csv")

    def test_attached_from_the_timeline_the_case_fills_host_time_and_event(self):
        it = self.add("popup.png", b"img", finding_id="f_row", host="SPOOFED", source="other")
        self.assertEqual((it["host"], it["time"], it["source"], it["finding_id"]),
                         ("DESKTOP-16OJFO6", TS, "timeline", "f_row"))
        self.assertIn("AnyDesk Silent Installation", it["finding_title"])
        self.assertEqual(self.add("p.png", b"i", finding_id="p1")["finding_id"], "f_row")   # a part links to its row
        self.assertIn("not in the case", self.add("x.png", b"i", finding_id="gone")["error"])
        self.assertEqual(case_files.per_finding(self.d), {"f_row": 2})

    def test_edit_unlink_and_delete(self):
        it = self.add("popup.png", b"img", finding_id="f_row")
        up = case_files.update("c1", it["id"], {"name": "Renamed", "ai": True, "finding_id": ""})
        self.assertEqual((up["name"], up["ai"], up["finding_id"], up["finding_title"]), ("Renamed", True, "", ""))
        self.assertIn("cannot be empty", case_files.update("c1", it["id"], {"name": " "})["error"])
        self.assertIn("source", case_files.update("c1", it["id"], {"source": "email"})["error"])
        p = case_files.path_of("c1", it["id"])
        self.assertEqual(case_files.delete("c1", it["id"]), {"deleted": it["id"]})
        self.assertFalse(os.path.exists(p))

    def test_log_data_gets_a_run_a_switch_and_goes_with_its_rows(self):
        from services.fusion import external_logs
        import services.workflow_service as ws
        runs = {}
        start = mock.patch.object(external_logs, "start", lambda cid, item, dt: "external_log_9").start()
        get = mock.patch.object(ws, "get_automation_run",
                                lambda rid, with_logs=True: runs.get(rid)).start()
        upd = mock.patch.object(ws, "update_run_status").start()
        mock.patch.object(ws, "mutate_run_details",
                         lambda rid, fn: fn(runs[rid]["details"])).start()
        gone = mock.patch("services.file_storage_service.delete_workflow").start()
        runs["external_log_9"] = {"status": "running", "details": {"rows": 0}}
        self.d["fused_run_ids"] = ["external_log_9", "velociraptor_collection_1"]
        it = self.add("fw.csv", b"a,b\n1,2\n", name="Firewall", description="perimeter", data_type="firewall")
        self.assertEqual(("firewall", "external_log_9", True, "running"),
                         (it["data_type"], it["run_id"], it["ai"], it["log"]["status"]))
        self.assertIn("data_type", case_files.add("c1", io.BytesIO(b"x"), "a.log", name="n", description="d",
                                                  data_type="pcap")["error"])
        self.assertNotIn("error", case_files.add("c1", io.BytesIO(b"x"), "b.log", name="n", description="d",
                                                 data_type="auto"))
        case_files.update("c1", it["id"], {"ai": False})
        # C11: details only, under the run lock -- a forced status write raced the
        # parse finishing and left the run "running" for good.
        self.assertIs(False, runs["external_log_9"]["details"]["use_in_analysis"])
        self.assertFalse([c for c in upd.call_args_list if c.kwargs.get("force")],
                         "the toggle must not force a status write")
        self.assertEqual(["velociraptor_collection_1"], self.d["fused_run_ids"], "the case shows it as changed")
        case_files.delete("c1", it["id"])
        gone.assert_called_once_with("external_log_9")
        self.assertFalse(self.behind.call_count == 0)

    def test_limits_and_ids(self):
        self.assertIn("empty", self.add("a.txt", b"")["error"])
        with mock.patch.object(case_files, "MAX_BYTES", 4):
            self.assertIn("larger", self.add("a.txt", b"12345")["error"])
        for bad in ("../../etc/passwd", "..", "", "ABCDEF123456"):
            self.assertIsNone(case_files.path_of("c1", bad))

    def test_evidence_never_reaches_the_model(self):
        # "remove the AI ... no need since it had all the data in the timeline already"
        self.add("fw.log", b"line1", name="Firewall log", description="exported from Kibana", source="kibana")
        self.d["include_evidence"] = True
        self.assertFalse(hasattr(case_files, "for_model"))
        ctx = llm_sim.analyst_context(graph=FusionGraph(case_id="c1"))
        self.assertNotIn("analyst_attached_files", ctx)
        with open(os.path.join(_ROOT, "modules/backend/services/fusion/store.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("case_files = ", src)
        self.assertIn("case_files.with_evidence(report", src)                  # the report keeps it

    def test_older_and_damaged_items(self):
        # the first version of this feature: name = file name, no description / host
        old = {"case_files": [{"id": "0123456789ab", "name": "IMG_1.png", "size": 3, "sha256": "ab", "kind": "image"}]}
        it = case_files.listing(old)[0]
        self.assertEqual((it["name"], it["file_name"], it["description"], it["source"]), ("IMG_1.png", "IMG_1.png", "", "other"))
        self.assertEqual(case_files.listing({"case_files": "junk"}), [])
        self.assertEqual(case_files.listing({"case_files": [5, {"id": "../x", "name": "a"}]}), [])
        self.assertEqual(case_files.per_finding({"name": "old"}), {})


class Page(unittest.TestCase):
    def run_js(self, calls):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        parts = [re.search(r"const %s=.*?;\n" % c, src).group(0)
                 for c in ("EV_LOGTYPES", "EV_VIA", "EV_SOURCES", "EV_NOTES", "EV_VELO", "EV_TYPE_TIP", "DT_KINDS", "_dtOpened", "LIST_PAGE")] + \
                [re.search(r"function %s\(.*?\n\}" % n, src, re.S).group(0)
                 for n in ("_evFields", "_evThumb", "_evItem", "renderEvidence", "renderData", "_dtFactsHtml",
                           "_evHostList", "_evPickers", "_evLog", "_evFollow", "_dtWindow", "_dtUpHtml", "_isVeloZip", "_evBigWarning",
                           "_evNotRead", "_byReason", "_dtFold", "_evInside", "_dtInsideRow", "_dtLogs", "_dtFolderHtml", "_evDetails",
                           "_evEventLink", "_evMoreEvents", "_evIncludeBox", "listPage", "whoAt")] + \
                [re.search(r"function %s\(.*?\}\n" % n, src).group(0) for n in ("_evSize", "_evSrc", "_evList", "_evOnly",
                                                                                  "_dataList", "_evLinks", "_dtFolderOf")]
        js = ("const esc=s=>String(s), jsa=esc; const window={}; let OUT=''; const $=()=>({set innerHTML(v){OUT=v}});"
              "const api=()=>Promise.resolve({rows:[]}); let curInfo=null;\n" + "\n".join(parts) + "\n" + calls)
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            return json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)

    def test_grouped_by_host_linked_items_jump_to_the_event_ai_off(self):
        out = self.run_js("""
const it=(id,name,host,fid,ai)=>({id,name,description:'d',file_name:name+'.png',size:2048,sha256:'ab'.repeat(32),kind:'image',ai:!!ai,host,time:'',source:fid?'timeline':'other',finding_id:fid||'',finding_title:fid?'SIGMA: AnyDesk':''});
curInfo={case_id:'c1', case_files:[it('0123456789a1','Kibana export','ALDC02'), it('0123456789a2','Popup','DESKTOP-16OJFO6','f_row'), it('0123456789a3','Customer mail','')]};
renderEvidence(curInfo); const all=OUT;
window._evFilter='f_row'; renderEvidence(curInfo); const one=OUT;
curInfo={case_id:'c1', case_files:'junk'}; window._evFilter=''; renderEvidence(curInfo); const bad=OUT;
const form=_evFields('evn',{},true,false), linked=_evFields('eva',{},true,true);
console.log(JSON.stringify([all, one, bad, form, linked]));""")
        all_, one, bad, form, linked = out
        self.assertLess(all_.index("ALDC02"), all_.index("DESKTOP-16OJFO6"))          # grouped by host, A-Z
        self.assertLess(all_.index("DESKTOP-16OJFO6"), all_.index("Not linked to a host"))   # unlinked last
        self.assertIn("evGoEvent('f_row')", all_)
        # a picture shows as a thumbnail that opens full size ("show the images minimized")
        self.assertIn('<img src="/api/cases/c1/files/0123456789a1?inline=1"', all_)
        self.assertIn('href="/api/cases/c1/files/0123456789a1?inline=1" target="_blank"', all_)
        self.assertIn('loading="lazy"', all_)
        self.assertNotIn("Include in AI", all_)                                        # one switch, not per item
        self.assertIn("Evidence for: <b>SIGMA: AnyDesk</b>", one)
        self.assertNotIn("Kibana export", one)                                         # filtered to that event
        self.assertIn("No evidence yet", bad)                                          # damaged: empty, no crash
        self.assertIn('id="evn-file"', form)                                          # the add form: file,
        self.assertIn("Name <span style=\"color:var(--crit)\">*", form)               # name and description required
        self.assertIn("Description <span style=\"color:var(--crit)\">*", form)
        self.assertIn('id="evn-host" list="ev-hosts"', form)                           # host picked or typed
        self.assertIn('id="evn-time" class="ev-time"', form)                         # the date+time calendar
        self.assertIn("Date &amp; time", form)
        self.assertNotIn("the AI use", form)                                           # evidence never goes to the AI
        self.assertNotIn("evn-host", linked.replace("eva", "evn"))                     # from the Timeline: host comes from the event

    def test_the_models_window_and_a_files_description(self):
        out = self.run_js("""
const desc={text:'Staging activity (L1-L40)', lines_described:40, lines_total:90, truncated:true};
curInfo={case_id:'c1', model_window:{model:'gpt-test', context_tokens:128000, budget_chars:380000},
  case_files:[{id:'0123456789c1',name:'odd',description:'d',file_name:'odd.log',size:9,sha256:'ab'.repeat(32),kind:'text',ai:true,host:'',time:'',source:'other',source_other:'',finding_id:'',data_type:'edr',
  log:{status:'completed',rows:90,alerts:0,via:'indicators',description:desc}}]};
renderData(curInfo); const page=OUT;
window._ddOpen='0123456789c1'; renderData(curInfo); const open=OUT;
window._dtAdd=true; renderData(curInfo); const form=OUT;
curInfo.model_window=null; window._ddOpen=null; renderData(curInfo); const nomodel=OUT;
console.log(JSON.stringify([page, open, form, nomodel]));""")
        page, opened, form, nomodel = out
        self.assertNotIn("gpt-test", page)                             # the add form has the model and its limit
        self.assertIn("Model: gpt-test. Context window: 128,000 tokens.", form)
        self.assertIn("a maximum of 380,000 characters", form)
        self.assertIn("the AI model gets a part of it", form)
        self.assertIn("Show model description", page)
        self.assertIn("it read 40 of 90 lines", page)                   # did not fit the window
        self.assertNotIn("Staging activity", page)                     # shown on click
        self.assertIn("Staging activity (L1-L40)", opened)
        self.assertIn("Hide model description", opened)
        self.assertIn("No model is configured", nomodel)

    def test_a_velociraptor_collection_shows_as_one(self):
        out = self.run_js("""
const it=(id,log)=>({id,name:'HOST1 '+id,description:'d',file_name:'Collection-HOST1.zip',size:9,sha256:'ab'.repeat(32),kind:'other',ai:true,host:'',time:'',source:'velociraptor',source_other:'',finding_id:'',data_type:'velociraptor',log});
curInfo={case_id:'c1', case_files:[it('0123456789c1',{status:'completed',rows:1200,artifact_count:7}),
  it('0123456789c2',{status:'running'}), it('0123456789c3',{status:'failed',error:'not a collection'})]};
renderData(curInfo); console.log(JSON.stringify(OUT));""")
        self.assertEqual(3, out.count("Velociraptor offline collection</span>"))
        self.assertIn("Imported into Velociraptor", out)
        self.assertIn("1,200 row(s) from 7 artifact(s)", out)
        self.assertIn("import into Velociraptor in progress…", out)
        self.assertIn("import failed: not a collection", out)
        self.assertNotIn("Log data:", out)

    def test_an_uploaded_collection_has_no_file_link_and_shows_its_upload(self):
        out = self.run_js("""
const it={id:'0123456789d1',name:'HOST2',description:'d',file_name:'Collection-HOST2.zip',size:3e9,sha256:'',kind:'other',ai:true,host:'',time:'',source:'velociraptor',source_other:'',finding_id:'',data_type:'velociraptor',stored:false,log:{status:'running'}};
curInfo={case_id:'c1', case_files:[it]}; window._dtUp={file:'Collection-HOST2.zip',pct:42.5,line:'1.2 GB of 3 GB'};
renderData(curInfo); console.log(JSON.stringify(OUT));""")
        self.assertIn("Intact keeps no copy here", out)
        self.assertNotIn("/api/cases/c1/files/0123456789d1", out)
        self.assertNotIn("SHA-256", out)
        self.assertIn("42.5%, 1.2 GB of 3 GB", out)

    def test_a_collection_is_recognised_in_the_browser_from_the_zips_end(self):
        out = self.run_js("""
const mk=s=>new Blob([new Uint8Array(20*1024*1024), s]);
Promise.all([_isVeloZip(mk('PK..results/x.json..collection_context.json..')), _isVeloZip(mk('PK..data.zip..metadata.json')),
             _isVeloZip(mk('PK..export.csv..readme.txt')),
             _isVeloZip(mk('PK..hunt_info.json..H-C.1/F.1/collection_context.json..')),
             _isVeloZip(mk('PK..hunt_info.json..results/All X.json..'))]).then(r=>console.log(JSON.stringify(r)));""")
        self.assertEqual([True, True, False, True, False], out,
                         "a Full hunt download is imported into Velociraptor; a Summary is not")

    def test_the_warning_before_a_file_over_100_mb(self):
        out = self.run_js("""
const f={name:'fw.log', size:350*1024*1024};
curInfo={model_window:{model:'gpt-x', provider:'openrouter', context_tokens:272000, budget_chars:798000,
  usd_per_m_input:1.25, subscription:false, model_max_chars:{log:918000, notes:240000}}};
const log=_evBigWarning(f,'auto'), notes=_evBigWarning(f,'notes');
curInfo.model_window.subscription=true; curInfo.model_window.provider='codex'; const sub=_evBigWarning(f,'auto');
console.log(JSON.stringify([log, notes, sub]));""")
        log, notes, sub = out  # AI off: no warning at all (_evPost skips it)
        self.assertIn("about 91,750,400 tokens", log)
        self.assertIn("338 × the context window of gpt-x (272,000 tokens)", log)
        self.assertIn("a maximum of 918,000 characters (~229,500 tokens, 1 window(s))", log)
        self.assertIn("Intact parses recognised log data with no model", log)
        self.assertIn("a maximum of approximately $0.29", log)
        self.assertIn("memory", log)
        self.assertIn("a maximum of 240,000 characters", notes)
        self.assertNotIn("memory", notes)
        self.assertIn("your codex subscription pays for it", sub)

    def test_log_data_shows_how_it_was_read_and_its_switch(self):
        out = self.run_js("""
const it=(id,log,ai)=>({id,name:'FW '+id,description:'d',file_name:'fw.csv',size:9,sha256:'ab'.repeat(32),kind:'text',ai,host:'',time:'',source:'other',source_other:'',finding_id:'',data_type:'firewall',log});
curInfo={case_id:'c1', case_files:[it('0123456789b1',{status:'completed',rows:1200,alerts:3,via:'llm',first_ts:'2026-10-01T10:00:00',last_ts:'2026-10-02T11:00:00'},true),
  it('0123456789b2',{status:'running'},false), it('0123456789b3',{status:'failed',error:'empty file'},true),
  {...it('0123456789b4',{status:'completed',rows:5,via:'parser',data_type:'idp',leftover_lines:2,row_errors:1},true),data_type:'auto'}]};
renderData(curInfo); const page=OUT;
renderEvidence(curInfo); const ev=OUT;
window._dtAdd=true; renderData(curInfo); const form=OUT;
console.log(JSON.stringify([page, form, _evFields('evn',{},true,false), ev]));""")
        page, form, evform, ev = out
        self.assertIn("Log data: Firewall", page)
        self.assertIn("1,200 row(s)", page)
        self.assertIn("<b>3 alert(s)</b>", page)
        self.assertIn("each value checked against its line", page)
        self.assertIn("Intact reads the file…", page)
        self.assertIn("Intact could not read the file: empty file", page)
        self.assertEqual(4, page.count("Use in analysis</label>"))
        self.assertIn("Log data: Identity provider (Okta, Entra…)", page, "an auto item shows the type found")
        self.assertIn("2 other line(s) kept", page)
        self.assertIn("could not read some values in 1 row(s). Intact kept these rows as text", page)
        self.assertIn("evUseInAnalysis('0123456789b1',this.checked)", page)
        self.assertIn('id="dtn-dtype"', form)
        self.assertIn('<option value="edr">Log data — EDR alerts', form)
        self.assertIn('<option value="auto">Log data — any kind', form)
        self.assertIn('<option value="notes">Incident notes', form)
        self.assertNotIn("dtype", evform, "the Evidence form adds evidence only")
        self.assertNotIn("FW 0123456789b1", ev, "data is not evidence")
        self.assertIn("No evidence yet.", ev)

    def test_incident_notes_show_their_facts_on_the_data_tab(self):
        out = self.run_js("""
curInfo={case_id:'c1', case_files:[{id:'0123456789c1',name:'Call with IT',description:'Teams',file_name:'chat.txt',size:9,
  sha256:'ab'.repeat(32),kind:'text',ai:true,host:'',time:'',source:'other',source_other:'',finding_id:'',data_type:'notes',
  log:{status:'completed',data_type:'notes',facts:2,lines:9}}]};
window._dtOpen='0123456789c1'; window._dtFacts={id:'0123456789c1', facts:[
  {kind:'customer_action',what:'IT reimaged WS-FIN-07',when:'Oct 3',host:'WS-FIN-07',lines:[3,7],quote:'we reimaged'},
  {kind:'impact',what:'payroll down',lines:[1]}]};
renderData(curInfo); console.log(JSON.stringify([OUT]));""")
        page = out[0]
        self.assertIn("Incident notes</span>", page)
        self.assertIn("<b>2 fact(s)</b> from 9 line(s)", page)
        self.assertLess(page.index(">Impact<"), page.index(">What the customer did<"))
        self.assertIn(">IT reimaged WS-FIN-07 ", page)
        self.assertIn("line 3, 7", page)

    def test_a_deleted_pictures_link_is_named_not_requested(self):
        # A report written before an evidence item was deleted kept its picture link:
        # a broken image and "get files/<id> failed - no such file" in the Log per view.
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        line = src[src.index("(m,a,f)=> _evList().some(x=>x.id===f)"):][:200]
        self.assertIn("`_(picture removed: ${a})_`", line)
        md = "![gone](evidence:0123456789ab)"
        self.assertEqual(case_files.resolve_pictures(md, "c1", {"case_files": []}, "embed"),
                         "_(picture removed: gone)_")                         # the exports say the same

    def test_the_timeline_row_shows_its_evidence_count(self):
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("evShowFor('${jsa(r.finding_id)}')\">${ICON.clip}${r.evidence}", src)
        # one click: the button IS the file picker — no second "choose file" form
        self.assertIn("${ICON.clip}Attach evidence<input type=\"file\" multiple", src)
        self.assertIn("fd.append('finding_id',fid)", src)
        self.assertNotIn("evAttachForm", src)


class ReportPictures(unittest.TestCase):
    def test_the_page_shows_only_this_cases_evidence_pictures(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        fns = (re.search(r"function escape\(s\)\{.*?\n", src).group(0)
               + re.search(r"function inline\(s\)\{.*?\n\}", src, re.S).group(0))   # inline() spans lines
        js = fns + """
console.log(JSON.stringify([
  inline('![Popup](/api/cases/case_1/files/0123456789ab?inline=1)'),
  inline('![x](https://evil.example/a.png)'),
  inline('![x](/api/cases/c/files/../../etc?inline=1)')]));"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)
        self.assertIn('<img src="/api/cases/case_1/files/0123456789ab?inline=1" alt="Popup"', out[0])
        self.assertNotIn("<img", out[1])                  # nothing external
        self.assertNotIn("<img", out[2])

    def test_the_analysis_tab_has_the_switch_and_the_html_download(self):
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("Include evidence in the report</label>", src)
        self.assertIn("dl('/report/download/html','HTML')", src)             # in the Export menu


class Paste(unittest.TestCase):
    def test_only_a_picture_on_the_clipboard_is_taken(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        fn = re.search(r"function _evPastedPicture\(e\)\{.*?\n\}", src, re.S).group(0)
        js = ("class File{constructor(p,n,o){this.name=n;this.type=o.type;}}\n" + fn + """
const ev=items=>({clipboardData:{items}});
const pic={kind:'file', type:'image/jpeg', getAsFile:()=>({type:'image/jpeg'})};
const txt={kind:'string', type:'text/plain', getAsFile:()=>null};
const doc={kind:'file', type:'application/pdf', getAsFile:()=>({type:'application/pdf'})};
const a=_evPastedPicture(ev([txt,pic])), b=_evPastedPicture(ev([txt])), c=_evPastedPicture(ev([doc])), d=_evPastedPicture({});
console.log(JSON.stringify([a&&a.name, a&&a.type, b, c, d]));""")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)
        self.assertRegex(out[0], r"^pasted-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}\.jpg$")
        self.assertEqual(out[1], "image/jpeg")
        self.assertEqual(out[2:], [None, None, None])        # text / a PDF / nothing: normal paste
        self.assertIn("evPasteConfirm(window._fdFid, pic)", src)    # with an event open: asks first
        self.assertNotIn("evAttachFiles(window._fdFid,[pic])", src)  # never uploaded silently
        self.assertIn("Attach this pasted picture to the event?", src)


class PasteConfirm(unittest.TestCase):
    def test_paste_asks_first_attach_uses_the_edited_name_cancel_sends_nothing(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        fns = "\n".join(re.search(r"function %s\(.*?\n\}" % n, src, re.S).group(0)
                        for n in ("evPasteConfirm", "evPasteCancel", "evPasteAttach"))
        js = ("""class File{constructor(p,n,o){this.name=n;this.type=o.type;}}
const esc=s=>String(s), jsa=esc; const window={}; const URL={createObjectURL:()=>'blob:x',revokeObjectURL:()=>{}};
let BOX={innerHTML:''}; const inputs={}; const sent=[];
const $=sel=>sel==='#ev-attach'?BOX:(sel==='#ev-paste'?{remove(){BOX.innerHTML='';}}:null);
const document={getElementById:id=>inputs[id]||null};
const evAttachFiles=(fid,files)=>sent.push([fid,files.map(f=>f.name)]);
""" + fns + """
const pic=new File([], 'pasted-2026-09-29-10-00-00.png', {type:'image/png'});
evPasteConfirm('f_row', pic); const shown=BOX.innerHTML; const before=sent.length;
inputs['ev-paste-name']={value:'anydesk-popup'}; evPasteAttach('f_row');
evPasteConfirm('f_row', pic); evPasteCancel(); 
console.log(JSON.stringify([shown.includes('value="pasted-2026-09-29-10-00-00.png"'), before, sent]));""")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)
        self.assertTrue(out[0])                                   # the box shows the file name
        self.assertEqual(out[1], 0)                               # nothing sent before Attach
        self.assertEqual(out[2], [["f_row", ["anydesk-popup.png"]]])   # edited name, extension kept; cancel sent nothing


if __name__ == "__main__":
    unittest.main()
