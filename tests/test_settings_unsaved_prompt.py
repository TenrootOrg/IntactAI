"""Settings edits are not dropped without a word (F-074).

An edit on the Agentic, Timesketch or Cloud tab survived a switch between
Settings tabs, but going to another sidebar tab and back reloaded the store from
the server, and a reload dropped the page: both silently. Now leaving asks first.

The flag comes from the operator's own input events, never from diffing the
store: load() and the background refreshes rewrite config themselves, and a
diff read those as edits. Runs the REAL app.js and settings.js stores in node.
"""
import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML = os.path.join(ROOT, "modules/nginx/html")

DRIVER = r"""
const fs = require('fs');
const handlers = {}, winh = {}, stores = {}, asked = [], replaced = [];
let answer = true, putOk = true;
global.window = global;
global.location = { hostname: 'box', hash: '' };
global.history = { replaceState: (a, b, h) => { replaced.push(h); location.hash = h; } };
global.localStorage = { getItem: () => null, setItem(){} };
global.sessionStorage = global.localStorage;
global.CustomEvent = function (t, o) { this.type = t; this.detail = o && o.detail; };
global.dispatchEvent = () => true;
global.addEventListener = (t, f) => { (winh[t] = winh[t] || []).push(f); };
global.setTimeout = () => 0;
global.uiAsk = async (m) => { asked.push(m); return answer; };
global.uiNotice = () => {};
const tick = () => new Promise(r => setImmediate(r));
global.document = { addEventListener: (t, f) => { (handlers[t] = handlers[t] || []).push(f); },
                    getElementById: () => null, querySelectorAll: () => [], querySelector: () => null,
                    createElement: () => ({ style: {}, classList: { add(){}, remove(){} } }) };
global.Alpine = { store: (n, o) => (o ? (stores[n] = o) : stores[n] || { load(){}, enter(){} }) };
global.fetch = async (url, opt) => ({ ok: !(opt && opt.method === 'PUT') || putOk, status: 200,
                                      json: async () => ({}) });
eval(fs.readFileSync(process.env.HTML + '/js/stores/app.js', 'utf8'));
eval(fs.readFileSync(process.env.HTML + '/js/stores/settings.js', 'utf8'));
handlers['alpine:init'].forEach(f => f());
const app = stores.app, s = stores.settings;
s.load = async () => {};          // entering Settings would fetch the config
const leaving = () => { let p = false; (winh.beforeunload || []).forEach(f => f({ preventDefault() { p = true; } })); return p; };
(async () => {
  const out = {};
  app.switchTab('settings'); app.switchTab('dashboard');
  out.cleanLeave = [app.currentTab, asked.length, leaving()];

  app.switchTab('settings');
  s.markUnsaved('agentic'); s.markUnsaved('cloud');
  location.hash = '#dashboard';     // the back button already moved the hash
  answer = false; app.switchTab('dashboard'); app.switchTab('dashboard'); await tick();
  out.refused = [app.currentTab, replaced, asked[0], leaving()];

  await s.saveCloud();
  out.afterCloudSave = s.unsavedTabs();

  putOk = false; s.markUnsaved('timesketch'); await s.saveTimesketch(); putOk = true;
  out.afterFailedSave = s.unsavedTabs();

  answer = true; app.switchTab('workflows'); await tick();
  out.discarded = [app.currentTab, s.unsavedTabs(), leaving()];
  // NEW-R3-003: the field still focused on leaving blurs after the switch.
  s.markUnsaved('agentic');
  out.lateBlur = s.unsavedTabs();

  app.switchTab('settings');
  s.markUnsaved('agentic'); await s.saveAgentic();
  out.afterAgenticSave = s.unsavedTabs();

  // NEW-R3-004: an Admin cannot save Timesketch, so it never counts as unsaved.
  global.IntactAccess = { status: { can: { settings: true, host: false } } };
  s.markUnsaved('timesketch'); s.markUnsaved('cloud');
  out.adminMarks = s.unsavedTabs();
  s.discardUnsaved();
  IntactAccess.status.can.host = true; s.markUnsaved('timesketch');
  out.superMarks = s.unsavedTabs();
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
"""


class UnsavedSettings(unittest.TestCase):

    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_leaving_asks_and_saving_or_discarding_clears(self):
        r = subprocess.run(["node", "-e", DRIVER], capture_output=True, text=True,
                           env={**os.environ, "HTML": HTML})
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        got = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(got["cleanLeave"], ["dashboard", 0, False], "nothing typed: no prompt")
        tab, replaced, msg, prevented = got["refused"]
        self.assertEqual((tab, replaced), ("settings", ["#settings"]), "Cancel stays, hash put back")
        self.assertIn("Agentic, Cloud", msg)
        self.assertTrue(prevented, "a reload asks too")
        self.assertEqual(got["afterCloudSave"], ["agentic"], "a save clears only its own tab")
        self.assertEqual(got["afterFailedSave"], ["agentic", "timesketch"], "a failed save keeps it")
        self.assertEqual(got["discarded"], ["workflows", [], False], "OK = discard")
        self.assertEqual(got["lateBlur"], [], "a change after leaving is not an edit")
        self.assertEqual(got["afterAgenticSave"], [])
        self.assertEqual(got["adminMarks"], ["cloud"], "Admin: Timesketch is read-only")
        self.assertEqual(got["superMarks"], ["timesketch"])

    def test_the_three_panels_mark_from_input_events(self):
        with open(os.path.join(HTML, "partials/settings.html"), encoding="utf-8") as fh:
            page = fh.read()
        for tab in ("agentic", "timesketch", "cloud"):
            self.assertIn(f"@input=\"$store.settings.markUnsaved('{tab}')\"", page)
            self.assertIn(f"$store.settings.unsaved.{tab}", page, "the tab shows it")

    def test_admin_views_have_no_dead_fields_or_empty_tab(self):
        with open(os.path.join(HTML, "partials/settings.html"), encoding="utf-8") as fh:
            page = fh.read()
        # NEW-R3-004: Timesketch fields are disabled where Save is hidden.
        self.assertIn('<fieldset :disabled="!host"', page)
        # NEW-R3-005: General (Super-admin blocks only) is hidden, and the page
        # opens on Agentic for every other role.
        self.assertIn('<button data-needs="host" @click="settingsTab = \'general\'"', page)
        self.assertIn("x-show=\"settingsTab === 'general'\" data-needs=\"host\"", page)
        self.assertIn("!s.can.host && settingsTab === 'general') settingsTab = 'agentic'", page)


if __name__ == "__main__":
    unittest.main()
