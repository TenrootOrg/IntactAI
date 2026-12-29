"""The Blueprints and Scheduler pages under an edit conflict (stage 2, multi-user).

Edit sends the version it loaded; a 409 {error:"conflict", by, at} keeps the
modal open with the analyst's input and says "Changed by X at HH:MM — reload";
Delete sends the version too; cards show "edited by X". The real blueprints.js /
scheduler.js run under node in a vm with a tolerant DOM stub (jsdom is not
installed here). Skipped where node is unavailable.
"""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "modules/nginx/html/js")

HARNESS = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const [bpSrc, schedSrc] = process.argv.slice(-2).map(p => fs.readFileSync(p, 'utf8'));
const CONFLICT = { error: 'conflict', by: 'bob', at: '2026-11-29T14:03:22.512345', version: 'v2' };

function context(values, routes) {
  const els = {};
  const el = id => els[id] || (els[id] = {
    value: values[id] ?? '', checked: false, textContent: '', innerHTML: '', style: {}, dataset: {},
    options: [], parentElement: { classList: { add() {}, remove() {}, toggle() {} }, style: {} }, hidden: false,
    classList: { add(c) { if (c === 'hidden') els[id].hidden = true; },
                 remove(c) { if (c === 'hidden') els[id].hidden = false; }, toggle() {}, contains: () => false },
    addEventListener() {}, appendChild() {}, querySelector: () => null, querySelectorAll: () => [],
  });
  const requests = [];
  const ctx = {
    console, setTimeout, clearTimeout, setInterval, clearInterval, alerts: [], requests, els,
    document: {
      getElementById: el,
      querySelectorAll: s => s === '.blueprint-artifact-cb:checked' ? [{ value: 'A' }] : [],
      querySelector: () => null, addEventListener() {},
    },
    uiNotice: m => ctx.alerts.push(m), uiFieldError: (f, m) => ctx.alerts.push(m), uiFormError: (r, m) => ctx.alerts.push(m),
    uiClearErrors() {}, uiAsk: async () => true, escapeHtml: s => String(s ?? ''),
    initForensicsTab() {}, addEventListener() {}, ActiveCase: { get: () => '', listCases: async () => [] },
    ClientManager: class { constructor() { this.totalClients = 1; } getSelected() { return ['C.1']; }
                           setSelected() {} confirmMany() { return true; } load() {} },
    fetch: async (url, opts = {}) => {
      const method = opts.method || 'GET';
      requests.push({ method, url, body: opts.body ? JSON.parse(opts.body) : undefined });
      const hit = routes.find(([m, re]) => m === method && re.test(url));
      const [status, body] = hit ? hit[2] : [200, { blueprints: [], jobs: [], cases: [] }];
      return { ok: status < 400, status, json: async () => body };
    },
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  return ctx;
}

(async () => {
  // --- Blueprints ---
  const stored = { id: 'custom_1', name: 'Mine', is_default: false, artifacts: ['A'], settings: {},
                   updated_at: '2026-11-29T14:00:00.000001', updated_by: 'alice' };
  const b = context({ 'blueprint-name': 'Mine' }, [
    ['GET', /\/api\/blueprints\/velociraptor\/custom_1$/, [200, stored]],
    ['PUT', /\/api\/blueprints\/velociraptor\/custom_1$/, [409, CONFLICT]],
    ['DELETE', /\/api\/blueprints\/velociraptor\/custom_1$/, [409, CONFLICT]],
  ]);
  vm.runInContext(bpSrc, b);
  await vm.runInContext("editBlueprint('custom_1', 'velociraptor')", b);
  b.els['blueprint-name'].value = 'My edit';
  await vm.runInContext('saveBlueprintFromModal()', b);
  const put = b.requests.find(r => r.method === 'PUT');
  assert.strictEqual(put.body.version, stored.updated_at, 'PUT must send the loaded version');
  assert.strictEqual(b.alerts.length, 1, 'alerts: ' + b.alerts);
  assert.ok(/^Changed by bob at 14:03 — reload/.test(b.alerts[0]), b.alerts[0]);
  assert.strictEqual(b.els['blueprint-modal'].hidden, false, 'the modal closed on a conflict');
  assert.strictEqual(b.els['blueprint-name'].value, 'My edit', 'the input was lost');
  // Delete sends the version of the card shown.
  vm.runInContext("allBlueprintsCache = [{ id: 'custom_1', updated_at: 'v1' }]", b);
  await vm.runInContext("deleteBlueprintById('custom_1', 'velociraptor')", b);
  assert.deepStrictEqual(b.requests.find(r => r.method === 'DELETE').body, { version: 'v1' });
  assert.ok(/^Changed by bob at 14:03 .*Nothing was deleted/.test(b.alerts[1]), b.alerts[1]);
  const card = vm.runInContext('renderBlueprintCard(' + JSON.stringify({ ...stored, _type: 'velociraptor' }) + ')', b);
  assert.ok(/edited by alice/.test(card), 'card lacks the editor');
  // Duplicate is a create: no version.
  await vm.runInContext("editBlueprint('custom_1', 'velociraptor', true)", b);
  b.requests.length = 0;
  await vm.runInContext('saveBlueprintFromModal()', b);
  assert.ok(!('version' in b.requests.find(r => r.method === 'POST').body), 'a create sent a version');

  // --- Scheduler ---
  const job = { id: 'j1', name: 'Nightly', blueprint_type: 'velociraptor', blueprint_id: 'bp', client_ids: '[]',
                interval_value: 1, interval_unit: 'days', run_time: '02:00', version: 3, updated_by: 'alice',
                enabled: 1 };
  const s = context({}, [
    ['GET', /\/api\/scheduler\/jobs\/j1$/, [200, job]],
    ['PUT', /\/api\/scheduler\/jobs\/j1$/, [409, { ...CONFLICT, version: 4 }]],
    ['DELETE', /\/api\/scheduler\/jobs\/j1$/, [409, { ...CONFLICT, version: 4 }]],
  ]);
  vm.runInContext(schedSrc, s);
  await vm.runInContext("editSchedule('j1')", s);
  s.document.getElementById('schedule-name').value = 'My edit';
  s.document.getElementById('schedule-blueprint-select').value = 'bp';
  await vm.runInContext('saveScheduleFromModal()', s);
  const sput = s.requests.find(r => r.method === 'PUT');
  assert.strictEqual(sput.body.version, 3, 'PUT must send the loaded version');
  assert.ok(/^Changed by bob at 14:03 UTC — reload/.test(s.alerts[0]), s.alerts.join(' | '));
  assert.strictEqual(s.els['schedule-modal'].hidden, false, 'the modal closed on a conflict');
  assert.strictEqual(s.els['schedule-name'].value, 'My edit');
  const scard = vm.runInContext('renderScheduleCard(' + JSON.stringify(job) + ')', s);
  assert.ok(/edited by alice/.test(scard) && /deleteSchedule\('j1', 3\)/.test(scard), 'schedule card');
  await vm.runInContext("deleteSchedule('j1', 3)", s);
  assert.deepStrictEqual(s.requests.find(r => r.method === 'DELETE').body, { version: 3 });
  assert.ok(/Nothing was deleted/.test(s.alerts[1]), s.alerts.join(' | '));
  console.log('ok');
})().catch(e => { console.error(e.stack || e.message); process.exit(1); });
"""


class EditConflictUi(unittest.TestCase):
    @unittest.skipIf(shutil.which("node") is None, "node is not installed")
    def test_real_scripts(self):
        r = subprocess.run(["node", "-e", HARNESS, "--",
                            os.path.join(JS, "blueprints.js"), os.path.join(JS, "scheduler.js")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
