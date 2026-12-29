"""Case details (plan step 3): name, status, severity, owner, description.
Labels only. Cases from older versions — and upgraded machines keep theirs — have
none of these fields and must read as Open / unset, never fail.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402


class OldCases(unittest.TestCase):
    def test_a_case_from_an_older_version_reads_as_open_and_unset(self):
        self.assertEqual(store.case_info({"name": "old"}),
                         {"case_status": "open", "case_owner": "", "case_description": "", "velo_org": "root", "ai_budget_usd": None,
                          "case_mode": "ir", "collect_from": ""})
        # a severity stored on a case from before it was removed is ignored
        self.assertNotIn("case_severity", store.case_info({"case_severity": "high"}))

    def test_damaged_values_fall_back_instead_of_failing(self):
        info = store.case_info({"case_status": 7, "case_severity": "huge", "case_owner": ["x"],
                                "case_description": None})
        self.assertEqual(info, {"case_status": "open", "case_owner": "", "case_description": "", "velo_org": "root", "ai_budget_usd": None,
                          "case_mode": "ir", "collect_from": ""})
        self.assertEqual(store.case_info({"velo_org": ["x"]})["velo_org"], "root")
        self.assertEqual(store.case_info(None)["case_status"], "open")


class Save(unittest.TestCase):
    def run_it(self, fields, case=None):
        case = {"name": "qa test"} if case is None else case
        with mock.patch.object(store, "get_case", return_value=case), \
             mock.patch.object(store, "_merge_case_details") as merge, \
             mock.patch.object(store, "log_case_event") as log, \
             mock.patch.object(store, "fuse_case") as fuse:
            res = store.update_case_info("c1", fields)
        fuse.assert_not_called()                                   # labels only
        return res, (merge.call_args.args[1] if merge.called else None), log

    def test_fields_are_saved_and_logged(self):
        res, patch, log = self.run_it({"name": " Acme IR ", "case_status": "Contained", "case_severity": "HIGH",
                                       "case_owner": "Dan", "case_description": "ransomware on 3 hosts"})
        self.assertEqual(patch, {"name": "Acme IR", "case_status": "contained",          # no severity any more
                                 "case_owner": "Dan", "case_description": "ransomware on 3 hosts"})
        self.assertEqual((res["case_status"], res["name"]), ("contained", "Acme IR"))
        log.assert_called_once()

    def test_only_the_given_fields_change(self):
        _, patch, _ = self.run_it({"case_owner": "Dan"})
        self.assertEqual(patch, {"case_owner": "Dan"})

    def test_bad_values_save_nothing(self):
        for bad in ({"case_status": "finished"}, {"case_severity": "high"}, {"name": "  "}, {}):
            res, patch, _ = self.run_it(bad)
            self.assertIn("error", res, bad)
            self.assertIsNone(patch, bad)

    def test_the_built_in_cases_keep_their_names(self):
        for case in ({"name": "Default", "is_default": True}, {"name": "System"}):
            res, patch, _ = self.run_it({"name": "Renamed"}, case)
            self.assertIn("cannot be renamed", res["error"])
            self.assertIsNone(patch)
        res, patch, _ = self.run_it({"name": "Default", "case_status": "closed"}, {"name": "Default"})
        self.assertEqual(patch["case_status"], "closed")          # same name + other fields: fine

    def test_the_velociraptor_org_is_saved_root_as_empty_and_drops_the_lookup(self):
        store._CASE_ORG["c1"] = "OLD"
        _, patch, _ = self.run_it({"velo_org": "OFM5G"})
        self.assertEqual(patch, {"velo_org": "OFM5G"})
        self.assertNotIn("c1", store._CASE_ORG)                   # the request hook re-reads it
        _, patch, _ = self.run_it({"velo_org": "root"})
        self.assertEqual(patch, {"velo_org": ""})
        res, patch, _ = self.run_it({"velo_org": "no spaces; allowed"})
        self.assertIn("error", res)
        self.assertIsNone(patch)

    def test_the_ai_budget_is_saved_from_case_management(self):
        _, patch, _ = self.run_it({"ai_budget_usd": "12.345"})
        self.assertEqual(patch, {"ai_budget_usd": 12.35})
        for empty in (None, "", 0, "0"):
            _, patch, _ = self.run_it({"ai_budget_usd": empty})
            self.assertEqual(patch, {"ai_budget_usd": None}, empty)      # = no limit
        res, patch, _ = self.run_it({"ai_budget_usd": "five"})
        self.assertIn("error", res)
        self.assertIsNone(patch)
        # A negative budget is refused, not saved as "no limit" (QA F-015)
        res, patch, _ = self.run_it({"ai_budget_usd": "-5"})
        self.assertIn("0 or more", res.get("error", ""))
        self.assertIsNone(patch)
        self.assertEqual(store.case_info({"ai_budget_usd": 5})["ai_budget_usd"], 5.0)
        self.assertIsNone(store.case_info({"ai_budget_usd": -5})["ai_budget_usd"])   # an old stored value still reads

    def test_the_request_hook_lookup_is_cached_per_case(self):
        store._CASE_ORG.clear()
        with mock.patch.object(store, "get_case", return_value={"velo_org": "OFM5G"}) as g:
            self.assertEqual(store.case_velo_org("c9"), "OFM5G")
            self.assertEqual(store.case_velo_org("c9"), "OFM5G")
        g.assert_called_once()
        with mock.patch.object(store, "get_case", return_value={}):
            self.assertEqual(store.case_velo_org("gone"), "")       # unknown id: root
        store._CASE_ORG.clear()

    def test_an_unknown_case(self):
        with mock.patch.object(store, "get_case", return_value=None):
            self.assertEqual(store.update_case_info("nope", {"case_owner": "x"}), {"error": "case not found"})


class Page(unittest.TestCase):
    def test_header_line_and_box_cope_with_missing_and_bad_fields(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        parts = [re.search(r"const CASE_STATUS_LABEL=\{.*?\};", src).group(0),
                 re.search(r"let _cdEdit=null, _cdDraft=\{\};", src).group(0),
                 # the versions a form loaded at (multi-user edit conflicts); caseEditForm sets _cdBase
                 re.search(r"let _cfgBase=0, _cdBase=null, _evBase=0;", src).group(0),
                 re.search(r"function orgLabel\([^\n]*", src).group(0),
                 re.search(r"function orgName\([^\n]*", src).group(0),
                 re.search(r"function _caseStatus\([^\n]*", src).group(0),
                 re.search(r"function _usd\([^\n]*", src).group(0)] + \
                [re.search(r"function %s\(.*?\n\}" % n, src, re.S).group(0)
                 for n in ("orgOptionsHtml", "_aiCostChip", "_caseStatusColor", "caseBadgesHtml", "caseFactsHtml", "caseMetaHtml", "caseEditForm")]
        js = "const esc=s=>String(s), jsa=esc;\nlet _orgOpts=[{id:'root',name:'root'},{id:'OFM5G',name:'Acme'}];\n" + "\n".join(parts) + """
console.log(JSON.stringify([
  caseMetaHtml({name:'old case'}),
  caseMetaHtml({case_status:'contained', case_severity:'high', case_owner:'Dan', case_description:'ransomware'}),
  caseMetaHtml({case_status:5, case_severity:'huge', case_owner:['x'], case_description:null}),
  caseMetaHtml(null),
  caseEditForm({case_id:'c1', name:'Default', is_default:true}),
  caseEditForm({case_id:'c2', name:'qa', case_status:'bogus'}),
  (()=>{ _cdDraft={'cdf-owner':'typed before a redraw'}; return caseEditForm({case_id:'c2', name:'qa', case_owner:'saved'}); })(),
  (()=>{ _cdDraft={}; return caseEditForm({case_id:'c3', name:'acme', velo_org:'OFM5G'}); })(),
  caseMetaHtml({velo_org:'OFM5G'}),
  caseEditForm({case_id:'c4', name:'gone', velo_org:'DELETED'}),
  caseMetaHtml({ai_cost_usd:0.43, ai_budget_usd:5}),
  caseEditForm({case_id:'c5', name:'b', ai_budget_usd:5, ai_cost_usd:1.24}),
  caseFactsHtml({name:'old case'}),
  caseFactsHtml({case_status:'contained', case_owner:'Dan', created_at:'2026-11-22T10:00:00Z', ai_cost_usd:0.43, ai_budget_usd:5}),
  caseFactsHtml({case_status:5, case_owner:['x']})]));"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            out = json.loads(subprocess.run([node, t.name], capture_output=True, text=True, check=True).stdout)
        finally:
            os.unlink(t.name)
        self.assertNotIn(">Open<", out[0])                       # the header: only Contained and Closed have a badge
        self.assertIn(">Contained<", out[1])
        for o in out:
            self.assertNotIn("chip c-", o)                        # no case severity shown anywhere
            self.assertNotIn("Severity", o)
            self.assertNotIn("cdf-sev", o)
        self.assertIn("Description <span", out[5])               # "(optional)"
        self.assertIn("(optional)", out[5])
        self.assertIn("Owner: Dan", out[1])
        self.assertNotIn("sg-hint", out[2])                      # damaged: defaults, no crash
        self.assertNotIn("huge", out[2])
        self.assertNotIn("sg-hint", out[3])
        self.assertIn(">Open<", out[12])                         # the case list: each card has its status
        self.assertIn("No owner", out[12])
        for want in (">Contained<", "Owner: Dan", "$0.430</span> / $5.00", "Created 2026-11-22"):
            self.assertIn(want, out[13])
        self.assertIn(">Open<", out[14])                         # damaged: defaults, no crash
        self.assertIn('id="cdf-name" value="Default" maxlength="100" disabled style="opacity:.5', out[4])
        self.assertIn("The built-in Default case keeps its name.", out[4])
        self.assertNotIn("keeps its name", out[5])
        self.assertNotIn("disabled", out[5].split('id="cdf-name"')[1].split(">")[0])
        self.assertIn('onclick="event.stopPropagation()"', out[5])    # a click in the form never switches case
        self.assertIn('<option value="open" selected>', out[5])         # damaged status: Open
        self.assertIn('value="typed before a redraw"', out[6])          # typing survives a list redraw
        self.assertNotIn("caseDetailsBox", src)                         # not in the Analysis rail any more
        self.assertNotIn("Org:", out[0])                                # an old case: root, the default, is not shown
        self.assertIn('id="cdf-org" data-was="OFM5G"', out[7])          # the case's org, editable
        self.assertIn('<option value="OFM5G" selected>Acme (OFM5G)</option>', out[7])
        self.assertIn("Org: Acme<", out[8])                             # by name (8d051425)
        self.assertIn('value="DELETED" selected>DELETED (not in Velociraptor now)', out[9])  # kept, said
        self.assertIn("AI cost", out[10])                              # the list card: cost and budget
        self.assertIn("$0.430</span> / $5.00", out[10])
        self.assertNotIn("AI cost", out[0])                            # the Analysis header: none
        self.assertIn('id="cdf-aibudget" type="number" min="0" step="0.5" style="max-width:160px" value="5"', out[11])
        self.assertIn("Spent so far: $1.24.", out[11])
        self.assertIn('style="max-width:160px" value=""', out[5])      # empty = no limit
        self.assertNotIn("Spent so far", out[5])



class CreateAsksForTheDetails(unittest.TestCase):
    """The New Case pop-up asks for the owner and an optional description, not just
    a name that then had to be edited. A new case is always Open; no severity. Runs the REAL route (case_routes needs Flask,
    so its source runs here with a stub request)."""
    SRC = open(os.path.join(_ROOT, "modules/backend/routes/case_routes.py"), encoding="utf-8").read()

    def post(self, body):
        fn = re.search(r'@case_bp.route\("/api/cases", methods=\["POST"\]\)\ndef create_case\(\):.*?(?=\n\n\n)', self.SRC, re.S).group(0)
        fn = fn.split("\n", 1)[1]                                   # drop the decorator
        made, saved = [], []
        helper = re.search(r'\ndef _velo_org_error\(d, case_id=None\):.*?(?=\n\n\n)', self.SRC, re.S).group(0)
        ns = {"request": mock.Mock(get_json=lambda silent=True: body), "jsonify": lambda x: x, "store": store,
              "session": {}, "_visible_runs": lambda rids: rids,     # no session: the box itself
              "_create_lock": threading.Lock()}
        with mock.patch.object(store, "create_case", lambda name, **kw: made.append(name) or "case_new"), \
                mock.patch.object(store, "update_case_info", lambda cid, f: saved.append((cid, f)) or {}), \
                mock.patch.object(store, "set_analysis_config", lambda cid, c: saved.append((cid, c)) or {}), \
                mock.patch("services.velociraptor_clients.org_list", lambda: [("root", "root"), ("OFM5G", "Acme")]), \
                mock.patch("services.case_access.restricted_cases", lambda: {}):
            exec(helper, ns)
            exec(fn, ns)
            out = ns["create_case"]()
        return out, made, saved

    def test_the_details_are_saved_with_the_new_case(self):
        out, made, saved = self.post({"name": "IR 05", "case_status": "contained", "case_severity": "high",
                                      "case_owner": "Dan", "case_description": "phishing"})
        self.assertEqual(out, {"case_id": "case_new", "status": "created"})
        # status and severity are not taken at creation: a new case is Open
        self.assertEqual(saved, [("case_new", {"case_owner": "Dan", "case_description": "phishing"})])

    def test_the_org_is_saved_with_the_new_case_and_checked_first(self):
        out, made, saved = self.post({"name": "IR 06", "velo_org": "OFM5G"})
        self.assertEqual(saved, [("case_new", {"velo_org": "OFM5G"})])
        out, made, saved = self.post({"name": "IR 07", "velo_org": "NOPE1"})
        self.assertEqual((out, made), (({"error": "Velociraptor has no org 'NOPE1'"}, 400), []))  # no case made
        out, made, saved = self.post({"name": "IR 08", "velo_org": "bad id!"})
        self.assertEqual(made, [])

    def test_a_name_alone_still_works(self):                      # the API and older callers
        out, made, saved = self.post({"name": "IR 05"})
        self.assertEqual((made, saved), (["IR 05"], []))

    def test_auto_report_unticked_and_a_long_name(self):          # QA E-005, F-010
        out, made, saved = self.post({"name": "IR 09", "auto_report": False})
        self.assertEqual(saved, [("case_new", {"auto_report": False})])
        out, made, saved = self.post({"name": "IR 10", "auto_report": True})
        self.assertEqual(saved, [], "ticked = the default, nothing written")
        out, made, saved = self.post({"name": "x" * 300})
        self.assertEqual(made, ["x" * 100], "capped like a rename")

    def test_the_page_sends_every_field_and_the_selector_opens_the_form(self):
        html = open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8").read()
        dlg = re.search(r'<dialog id="ncdlg">.*?</dialog>', html, re.S).group(0)
        for i in ('id="cname"', 'id="cowner"', 'id="corg"', 'id="cdesc"'):
            self.assertIn(i, dlg)                                      # in the pop-up, not always open
            self.assertEqual(html.count(i), 1)
        for gone in ('id="cstatus"', 'id="csev"', "Severity", "Status"):
            self.assertNotIn(gone, dlg)                                # always Open; no severity
        self.assertIn("(optional)", dlg.split('id="cdesc"')[0].rsplit("<label>", 1)[1])
        self.assertIn('onclick="openNewCase()"', html)
        if not shutil.which("node"):
            self.skipTest("no node on this host")
        fn = re.search(r"function createWorkspace\(\)\{.*?\n\}", html, re.S).group(0)
        js = """
const vals={cname:' IR 05 ',cowner:' Dan ',cdesc:' phishing '};
const $=s=>({value:vals[s.slice(1)]}); let sent=null;
const api=(p,o)=>{sent=JSON.parse(o.body); return {then(){return {catch(){}};}};}; const toast=()=>{}, uiClearErrors=()=>{};
""" + fn + "\ncreateWorkspace(); console.log(JSON.stringify(sent));"
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(json.loads(out.stdout), {"name": "IR 05", "case_owner": "Dan", "case_description": "phishing",
                                                  "velo_org": "root", "case_mode": "ir"},   # no mode picked: IR
                         out.stderr)
        self.assertIn('id="cauto" type="checkbox" checked', dlg)       # Auto report, ticked by default
        js2 = js.replace("const $=s=>({value:vals[s.slice(1)]});",
                         "const $=s=>(s==='#cauto'?{checked:false}:{value:vals[s.slice(1)]});")
        js2 = js2.replace("createWorkspace(); console.log", "createWorkspace(); createWorkspace(); console.log")
        js2 = js2.replace("let sent=null;", "let sent=null, posts=0;").replace("sent=JSON.parse(o.body);", "posts++; sent=JSON.parse(o.body);")
        js2 = js2.replace("const $=s=>(", "const _sb={}; const $=s=>(s==='#ncsubmit'?_sb:")
        js2 = js2.replace("console.log(JSON.stringify(sent));", "console.log(JSON.stringify([sent.auto_report, posts]));")
        out = subprocess.run(["node", "-e", js2], capture_output=True, text=True)
        self.assertEqual(json.loads(out.stdout), [False, 1], out.stderr)   # unticked sent; a double-click posts once
        ac = open(os.path.join(_ROOT, "modules/nginx/html/js/active-case.js"), encoding="utf-8").read()
        self.assertNotIn("prompt('New case name", ac)
        self.assertIn("app.switchTab('cases')", ac)

if __name__ == "__main__":
    unittest.main()
