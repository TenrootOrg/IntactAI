"""Case Analysis: values put into HTML attributes, and manual timeline events.

QA 2026-11-29 (E-029, E-057, F-012, F-013, F-014, E-028): cases.html's esc()
escaped only & < >, but fills value="…" and title="…": a case or evidence name
with a double quote was cut at the quote, the rest became new attributes on the
input (stored XSS by any Operator), and Save wrote the cut name back. esc() also
threw on a number, so a case with an AI budget could not be edited. A manual
timeline event's severity went unescaped into class="chip c-<severity>", and its
time was stored as free text. The real esc() runs under node; the real route
runs with a stub request.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import store  # noqa: E402

with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as _f:
    HTML = _f.read()
with open(os.path.join(_ROOT, "modules/backend/routes/case_routes.py"), encoding="utf-8") as _f:
    ROUTES = _f.read()


class EscIsAttributeSafe(unittest.TestCase):
    def test_quotes_numbers_and_empty_values(self):
        if not shutil.which("node"):
            self.skipTest("no node on this host")
        fn = re.search(r"\nfunction esc\(s\)\{.*?\}\n", HTML, re.S).group(0)
        js = fn + """
const name='x" autofocus onfocus="alert(1)';
console.log(JSON.stringify([esc(name), esc("it's"), esc(2.5), esc(0), esc(null), esc(undefined),
  esc(false), esc('<b>&</b>'), `<input value="${esc(name)}">`]));"""
        out = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        got = json.loads(out.stdout)
        self.assertEqual(got[0], "x&quot; autofocus onfocus=&quot;alert(1)")
        self.assertEqual(got[1], "it&#39;s")
        self.assertEqual(got[2:7], ["2.5", "0", "", "", ""], "a number is text, nothing is empty")
        self.assertEqual(got[7], "&lt;b&gt;&amp;&lt;/b&gt;")
        self.assertEqual(got[8].count('"'), 2, "the value attribute is never closed early")

    def test_the_detail_chip_escapes_the_severity(self):
        self.assertNotRegex(HTML, r"chip c-\$\{f\.severity\}")
        self.assertIn("chip c-${esc(f.severity)}", HTML)


class ManualTimelineEvents(unittest.TestCase):
    def post(self, body):
        fn = re.search(r'@case_bp.route\("/api/cases/<case_id>/timeline/event", methods=\["POST"\]\)\n'
                       r'def timeline_add_event\(case_id\):.*?(?=\n\n\n)', ROUTES, re.S).group(0)
        helpers = re.search(r'\n_MANUAL_SEVERITIES = .*?(?=\n\n\n@case_bp)', ROUTES, re.S).group(0)
        saved = []
        ns = {"request": mock.Mock(get_json=lambda silent=True: body), "jsonify": lambda x: x,
              "store": mock.Mock(get_case=lambda cid: {"name": "c"},
                                 add_manual_timeline_event=lambda cid, ev: saved.append(ev) or ev)}
        exec(helpers, ns)
        exec(fn.split("\n", 1)[1], ns)
        return ns["timeline_add_event"]("case_1"), saved

    def test_severity_is_one_of_the_five_levels(self):
        out, saved = self.post({"title": "GPO push", "severity": 'x" onmouseover="alert(1)'})
        self.assertEqual(out[1], 400)
        self.assertEqual(saved, [])
        out, saved = self.post({"title": "GPO push", "severity": " High "})
        self.assertEqual(saved[0]["severity"], "high")
        out, saved = self.post({"title": "GPO push"})
        self.assertEqual(saved[0]["severity"], "informational", "unset = informational, as before")

    def test_the_time_is_iso_8601_or_empty(self):
        out, saved = self.post({"title": "t", "ts": "not-a-date"})
        self.assertEqual((out[1], saved), (400, []))
        for ok in ("2026-06-20T14:05", "2026-06-20T14:05:00Z", "2026-06-20 14:05:00+02:00", "2026-06-20", ""):
            out, saved = self.post({"title": "t", "ts": ok})
            self.assertEqual(saved[0]["ts"], ok, ok)


class TheStoreStillTakesWhatItWasGiven(unittest.TestCase):
    """The validation is at the route; the store's own reading is unchanged, so
    an event stored before keeps rendering (escaped) rather than failing."""

    def test_store_function_unchanged(self):
        with open(store.__file__, encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"severity": (event.get("severity") or "informational").strip().lower()', src)


if __name__ == "__main__":
    unittest.main()
