"""Workflows tab fixes from the 2026-11-29 GUI audit.

B-036: Started is naive UTC; formatTime read it as local, so a UTC+2 browser
showed the run two hours early. B-033: the type filter lacked the main run types
(collection, memory, uploads). B-043: Rerun was offered for types the server can
never replay. G-058: download links shown to roles the server refuses. B-042:
run details carried container paths to the browser."""

import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF_JS = os.path.join(ROOT, "modules/nginx/html/js/stores/workflows.js")
WF_HTML = os.path.join(ROOT, "modules/nginx/html/partials/workflows.html")
ROUTES = os.path.join(ROOT, "modules/backend/routes/dashboard_routes.py")

PAGE = r"""
const fs = require('fs'), stores = {}, handlers = {};
global.window = global;
global.document = { hidden: false, addEventListener: (t, f) => { handlers[t] = f; }, getElementById: () => null };
global.Alpine = { store: (n, o) => (o ? (stores[n] = o) : stores[n]) };
eval(fs.readFileSync(process.env.WF_JS, 'utf8'));
handlers['alpine:init']();
const w = stores.workflows;
console.log(JSON.stringify([w.formatTime('2026-11-17T12:37:58.856641'), w.formatTime('2026-11-17T12:37:58Z'),
                            w.formatTime('')]));
"""


def _read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


class StartedTime(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_started_is_utc_in_a_utc_plus_2_browser(self):
        out = subprocess.run(["node", "-e", PAGE], capture_output=True, text=True, timeout=60,
                             env={**os.environ, "WF_JS": WF_JS, "TZ": "Asia/Jerusalem"})
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        naive, zoned, empty = __import__("json").loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual(naive, "2026-11-17 12:37")
        self.assertEqual(zoned, "2026-11-17 12:37")
        self.assertEqual(empty, "Unknown")
        self.assertIn(">Started (UTC)<", _read(WF_HTML))     # the column names the time zone


class TypeFilterAndRerun(unittest.TestCase):
    def test_the_filter_offers_every_case_run_type(self):
        self.assertIn("in $store.workflows.FILTER_TYPES", _read(WF_HTML).split('id="workflows-type-filter"')[1]
                      .split("</select>")[0])
        opts = set(re.findall(r"^            ([a-z_]+): '", _read(WF_JS).split("FILTER_TYPES: {")[1].split("}")[0], re.M))
        for t in ("velociraptor_collection", "velociraptor_upload", "memory", "timesketch_upload",
                  "velociraptor_hunt", "aws_scan", "azure_scan"):
            self.assertIn(t, opts)
        self.assertNotIn("agentic", opts)
        self.assertNotIn("maintenance", opts)

    def test_rerun_only_for_types_the_server_replays(self):
        html = _read(WF_HTML)
        m = re.search(r"x-if=\"\[[^\]]*\]\.includes\(run\.status\) &amp;&amp; \[([^\]]*)\]\.includes\(run\.type\)\">\s*"
                      r"<button data-needs=\"write\" @click\.stop=\"\$store\.workflows\.rerun", html)
        self.assertIsNotNone(m, "Rerun is gated on the run type")
        shown = set(re.findall(r"'([a-z_]+)'", m.group(1)))
        specs = set(re.findall(r"^    '([a-z_]+)': \('/api", _read(ROUTES), re.M))
        self.assertEqual(shown, specs)

    def test_downloads_need_the_role_the_server_needs(self):
        html = _read(WF_HTML)
        for href in ("/api/azure/data/", "/api/aws/data/", "/api/velociraptor/offline/download/",
                     "/api/cases/export/"):
            self.assertRegex(html, r'<a data-needs="write" :href="\'' + re.escape(href))
        self.assertRegex(html, r'<a data-needs="host" :href="\'/api/support-bundle/')


class NoPathsInRunDetails(unittest.TestCase):
    def test_paths_are_cut_to_file_names(self):
        src = _read(ROUTES)
        ns = {}
        exec(compile(re.search(r"^def _no_paths\(.*?(?=^def )", src, re.S | re.M).group(0), ROUTES, "exec"), ns)
        got = ns["_no_paths"]({"bundle_path": "/data/downloads/case_exports/c1/x.zip", "case_name": "/not/a/key",
                               "_cleanup_state": {"host_path": "/data/memory_dumps/raw_memory/a.raw"},
                               "file_id": "f1", "bundle_size_mb": 3})
        self.assertEqual(got, {"bundle_path": "x.zip", "case_name": "/not/a/key",
                               "_cleanup_state": {"host_path": "a.raw"}, "file_id": "f1", "bundle_size_mb": 3})


if __name__ == "__main__":
    unittest.main()
