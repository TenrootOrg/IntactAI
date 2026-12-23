"""C-064: memory acquisition (Windows.Memory.Acquisition) was sent for a Linux
client without a word. C-065: an acquire timeout of -5 was dropped silently and
a plugin timeout of 999999 sent past the field's 60..86400.

The real js/memory.js runs under node with stub Alpine/DOM."""

import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MEM_JS = os.path.join(ROOT, "modules/nginx/html/js/memory.js")

DRIVER = r"""
const src = require('fs').readFileSync(process.argv[1], 'utf8');
const stores = {}, posts = [];
let init;
global.document = { addEventListener: (e, f) => { if (e === 'alpine:init') init = f; }, querySelector: () => null };
global.window = { addEventListener() {} };
global.TabReset = { arm() {} };
global.confirmOtherModule = async () => goOn;
let goOn = true;
global.Alpine = { store: (n, v) => (v === undefined ? stores[n] : (stores[n] = v)) };
global.fetch = async (u, o) => { posts.push(JSON.parse(o.body)); return { ok: true, json: async () => ({ run_id: 'm1' }) }; };
eval(src);
init();
stores.app = { switchTab() {} };
const m = stores.memory;
const os = { 'C.lin': 'linux', 'C.win': 'windows' };
global.ClientManager = class { getClient(id) { return { hostname: id, os: os[id] }; } load() {} };
(async () => {
  const out = {};
  const run = async (cid, patch) => { Object.assign(m, { cpuLimit: 50, acquireTimeoutS: null, pluginTimeoutS: null,
                                                         yarascanTimeoutS: null }, patch);
    m.selectedClient = cid; m.lastStatus = ''; const n = posts.length; await m.startRun();
    return { sent: posts.length > n, status: m.lastStatus, body: posts[posts.length - 1] }; };
  m.refreshBlueprints = async () => {}; m.loadDumps = async () => {};
  await m.init();                       // builds the (stub) client picker
  out.linux = await run('C.lin', {});
  out.neg = await run('C.win', { acquireTimeoutS: -5 });
  out.big = await run('C.win', { pluginTimeoutS: 999999 });
  out.ok = await run('C.win', { acquireTimeoutS: 600 });
  goOn = false;                         // Timesketch is running and the user cancels
  out.cancelled = await run('C.win', {});
  out.free = !m.dispatching;
  console.log(JSON.stringify(out));
})();
"""


@unittest.skipUnless(shutil.which("node"), "node not installed")
class MemoryStartChecks(unittest.TestCase):
    def test_checks(self):
        p = subprocess.run(["node", "-e", DRIVER, MEM_JS], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertFalse(out["linux"]["sent"])
        self.assertIn("Windows-only", out["linux"]["status"])
        self.assertFalse(out["neg"]["sent"])
        self.assertIn("between 60 and 86400", out["neg"]["status"])
        self.assertFalse(out["big"]["sent"])
        self.assertTrue(out["ok"]["sent"])
        self.assertFalse(out["cancelled"]["sent"])
        self.assertTrue(out["free"], "Start works again after a cancel")
        self.assertEqual(out["ok"]["body"]["acquire_flow_timeout_s"], 600)


if __name__ == "__main__":
    unittest.main()
