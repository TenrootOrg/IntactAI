"""B-022 / B-023 / G-055: a hash naming no tab, a module that is not installed,
or a tab the role cannot open showed a blank page. app.js now falls back to the
Dashboard. B-013: the 10 s status poll skips a hidden browser tab.

The real js/stores/app.js runs under node with a stub DOM and Alpine."""

import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_JS = os.path.join(ROOT, "modules/nginx/html/js/stores/app.js")

DRIVER = r"""
const fs = require('fs');
const handlers = {}, win = {}, intervals = [], calls = [];
const el = (attrs, display) => ({ getAttribute: k => attrs[k] ?? null, hasAttribute: k => k in attrs, _d: display });
const panels = [el({ 'x-show': "$store.app.currentTab === 'dashboard'" }), el({ 'x-show': "$store.app.currentTab === 'settings'" }),
                el({ 'x-show': "$store.app.currentTab === 'cloud-azure'" }), el({ 'x-show': "$store.app.currentTab === 'cloud-aws'", 'data-automation-tab': 'cloud-aws' })];
const navs = [el({ '@click': "$store.app.switchTab('settings')" }, 'none'),          // data-needs hides it
              el({ '@click.stop': "$store.app.switchTab('cloud-azure')" }, 'none'),  // not installed
              el({ '@click.stop': "$store.app.switchTab('cloud-aws')" }, 'flex')];
let canWrite = '1';
global.document = { hidden: false, addEventListener: (t, f) => { handlers[t] = f; },
  querySelectorAll: s => s === '.tab-panel' ? panels : s === '.nav-item' ? navs : [],
  documentElement: { getAttribute: k => k === 'data-can-write' ? canWrite : null } };
global.getComputedStyle = e => ({ display: e._d || 'block' });
global.window = { location: { hash: '' }, addEventListener: (t, f) => { win[t] = f; }, dispatchEvent() {} };
global.CustomEvent = class {};
global.setInterval = (f) => intervals.push(f);
global.loadServicePorts = () => {}; global.loadBlueprints = () => new Promise(() => {});
const app = { currentTab: 'dashboard', switchTab(t) { this.currentTab = t; } };
const services = { checkAll() { calls.push('check'); return Promise.resolve(); }, loadClients() {} };
global.Alpine = { store: n => n === 'app' ? app : n === 'services' ? services : { load() {} } };
eval(fs.readFileSync(process.argv[1], 'utf8'));
handlers['alpine:initialized']();
const go = h => { window.location.hash = h; win.hashchange(); return app.currentTab; };
const out = { bogus: go('#bogus-tab'), hiddenRole: go('#settings'), notInstalled: go('#cloud-azure'), ok: go('#cloud-aws') };
canWrite = '0'; out.automationReadOnly = go('#cloud-aws');
calls.length = 0; document.hidden = true; intervals[1](); out.hiddenPolls = calls.length;
document.hidden = false; intervals[1](); out.visiblePolls = calls.length;
console.log(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "node not installed")
class TabHash(unittest.TestCase):
    def test_fallbacks_and_hidden_poll(self):
        p = subprocess.run(["node", "-e", DRIVER, APP_JS], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertEqual(out, {"bogus": "dashboard", "hiddenRole": "dashboard", "notInstalled": "dashboard",
                               "ok": "cloud-aws", "automationReadOnly": "dashboard",
                               "hiddenPolls": 0, "visiblePolls": 1})


if __name__ == "__main__":
    unittest.main()
