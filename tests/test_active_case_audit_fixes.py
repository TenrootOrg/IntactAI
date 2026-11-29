"""js/active-case.js and the top bar, 2026-11-29 GUI audit.

B-080: ensureActiveCase read the active case BEFORE awaiting /api/cases, so a
case picked while it was slow was overwritten with Default. B-063: a failed
/api/cases became [] and the bar said "Case: —". D-051 (decision 12): a launch
that makes a run while the active case is Default warns. B-029: overlapping
top-bar renders let an older answer name the previous case.

The real files run under node with a stub DOM (no jsdom here)."""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AC = os.path.join(ROOT, "modules/nginx/html/js/active-case.js")
WB = os.path.join(ROOT, "modules/nginx/html/js/components/workspace-bar.js")

DRIVER = r"""
const fs = require('fs');
const store = {}, toasts = [], out = {};
global.localStorage = { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); } };
global.document = { cookie: '', readyState: 'complete', getElementById: () => null, addEventListener() {},
                    documentElement: {}, querySelectorAll: () => [] };
global.MutationObserver = class { observe() {} };
global.location = { host: 'box', replace() {} };
global.CustomEvent = class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } };
global.Headers = class { constructor(h) { this.m = Object.assign({}, h && h.m); } has(k) { return k in this.m; } set(k, v) { this.m[k] = v; } };
global.window = global;
window.top = window;
window.addEventListener = () => {};
window.dispatchEvent = e => { if (e.type === 'show-toast') toasts.push(e.detail); };
const CASES = [{ case_id: 'def', is_default: true, name: 'Default' }, { case_id: 'c1', name: 'Acme' }];
let casesMode = 'ok';
const pending = [];
const release = () => pending.splice(0).forEach(f => f());
global.fetch = (url, init) => {
  const json = b => ({ ok: true, status: 200, headers: { get: () => null }, json: async () => b,
                      clone() { return this; } });
  if (url === '/api/cases') {
    if (casesMode === 'fail') return Promise.reject(new Error('aborted'));
    if (casesMode === 'slow') return new Promise(r => pending.push(() => r(json({ cases: CASES }))));
    return Promise.resolve(json({ cases: CASES }));
  }
  return Promise.resolve(json({ run_id: 'velociraptor_collection_1' }));
};
eval(fs.readFileSync(process.argv[1], 'utf8'));
const A = window.ActiveCase;
const tick = () => new Promise(r => setTimeout(r, 20));
(async () => {
  // B-080: the case picked during a slow /api/cases survives.
  casesMode = 'slow';
  const p = A.ensureActiveCase();
  A.set('c1');
  release(); const r = await p;
  out.b080 = [r.id, A.get()];
  // B-063: a failed call falls back to the last good list.
  casesMode = 'fail';
  out.b063 = (await A.listCases()).map(c => c.case_id);
  casesMode = 'ok';
  // D-051: a POST that made a run, active case Default -> one warning; another case -> none.
  A.set('def');
  await window.fetch('/api/agentic/run', { method: 'POST' }); await tick();
  await window.fetch('/api/agentic/run', { method: 'POST' }); await tick();   // once a minute
  out.warnDefault = toasts.length;
  A.set('c1');
  await window.fetch('/api/memory/run', { method: 'POST' }); await tick();
  out.warnOther = toasts.length;
  console.log(JSON.stringify(out));
})();
"""

BAR = r"""
const fs = require('fs');
global.document = { readyState: 'loading', addEventListener() {}, getElementById: () => null };
global.window = global;
const answers = [];
window.ActiveCase = { ensureActiveCase: () => new Promise(r => answers.push(r)) };
eval(fs.readFileSync(process.argv[1], 'utf8'));
const bar = { innerHTML: '', querySelectorAll: () => [], querySelector: () => null };
(async () => {
  const first = renderTopWorkspace(bar), second = renderTopWorkspace(bar);
  answers[1]({ id: 'c2', cases: [{ case_id: 'c2', name: 'New' }] }); await second;
  answers[0]({ id: 'c1', cases: [{ case_id: 'c1', name: 'Old' }] }); await first;
  console.log(JSON.stringify({ shows: bar.innerHTML.includes('New') && !bar.innerHTML.includes('Old') }));
})();
"""


def _node(script, path):
    p = subprocess.run(["node", "-e", script, path], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return __import__("json").loads(p.stdout.strip().splitlines()[-1])


@unittest.skipUnless(shutil.which("node"), "node not installed")
class ActiveCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = _node(DRIVER, AC)

    def test_a_case_picked_during_a_slow_list_is_kept(self):
        self.assertEqual(self.out["b080"], ["c1", "c1"])

    def test_a_failed_list_keeps_the_last_good_one(self):
        self.assertEqual(self.out["b063"], ["def", "c1"])

    def test_a_run_started_in_default_warns_once(self):
        self.assertEqual(self.out["warnDefault"], 1)
        self.assertEqual(self.out["warnOther"], 1)

    def test_an_older_render_does_not_overwrite_a_newer_one(self):
        self.assertTrue(_node(BAR, WB)["shows"])


if __name__ == "__main__":
    unittest.main()
