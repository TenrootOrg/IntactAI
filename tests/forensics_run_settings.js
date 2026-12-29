// Runs the REAL blueprints-forensics.js against a fake page and checks what the
// Collection and Hunt start requests send. `node <file> <root>`
const fs = require('fs'), path = require('path'), assert = require('assert');
const src = fs.readFileSync(path.join(process.argv[2], 'modules/nginx/html/js/blueprints-forensics.js'), 'utf8');

function page(confirmAnswer = true, scope = 'fleet') {
  const els = {};
  const el = (id, extra = {}) => (els[id] = Object.assign({ id, value: '', textContent: '', innerHTML: '', className: '',
    classList: { add() {}, remove() {} }, checked: false }, extra));
  el('forensics-blueprint-select', { value: 'bp1' });
  ['forensics-bp-expiry', 'forensics-bp-timeout', 'forensics-bp-cpu', 'forensics-artifact-count', 'forensics-blueprint-info',
   'forensics-bp-description', 'forensics-status', 'forensics-per-artifact-toggle'].forEach(id => el(id));
  el('forensics-collection-time', { value: '30' });
  const sent = [], alerts = [], confirms = [];
  const blueprint = { id: 'bp1', name: 'QuickWins', artifacts: ['A.B'], settings: { hunt_expiry: 720, timeout: 3600, cpu_limit: 50 } };
  const ctx = {
    document: { getElementById: id => els[id] || null, querySelectorAll: () => [], addEventListener() {},
                querySelector: s => (/forensics-hunt-scope/.test(s) && scope ? { value: scope } : null) },
    uiAsk: async m => { confirms.push(m); return confirmAnswer; }, uiClearErrors() {},
    uiNotice: m => alerts.push(m), uiFieldError: (f, m) => alerts.push(m), uiFormError: (f, m) => alerts.push(m), uiSettingError: (id, m) => alerts.push(m),
    ClientManager: class { constructor() {} getSelected() { return ['C.1']; } confirmMany() { return true; } load() { return Promise.resolve(); } },
    getBlueprintById: async () => blueprint, loadBlueprints: async () => [blueprint],
    fetch: async (url, opt) => { sent.push({ url, body: JSON.parse(opt.body) }); return { ok: true, json: async () => ({ run_id: 'r1' }) }; },
    setTimeout: () => 0, Alpine: undefined, console,
    window: { addEventListener() {} },
    escapeHtml: v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`),
  };
  const names = Object.keys(ctx);
  const api = new Function(...names, src + '; return { onForensicsBlueprintChange, startForensicsCollection, resetForensicsRunSettings };')
    (...names.map(n => ctx[n]));
  return { els, sent, alerts, confirms, api };
}

(async () => {
  // 1. choosing a blueprint shows its defaults as placeholders and leaves the fields empty
  {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    const ids = ['forensics-bp-expiry', 'forensics-bp-timeout', 'forensics-bp-cpu'];
    assert.deepStrictEqual(ids.map(i => p.els[i].value), ['', '', '']);
    assert.deepStrictEqual(ids.map(i => p.els[i].placeholder), ['default 720', 'default 3600', 'default 50']);
  }
  // 2. Collection sends the edited timeout + CPU, and no expiry
  {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    p.els['forensics-bp-timeout'].value = '1800'; p.els['forensics-bp-cpu'].value = '25';
    await p.api.startForensicsCollection('ai');
    assert.strictEqual(p.sent[0].url, '/api/agentic/run');
    assert.strictEqual(p.sent[0].body.timeout_seconds, 1800);
    assert.strictEqual(p.sent[0].body.cpu_limit, 25);
    assert.ok(!('expire_minutes' in p.sent[0].body), 'a collection has no expiry');
  }
  // 3. Hunt sends all three edited values
  {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    p.els['forensics-bp-expiry'].value = '90'; p.els['forensics-bp-timeout'].value = '600'; p.els['forensics-bp-cpu'].value = '10';
    await p.api.startForensicsCollection('raw');
    assert.strictEqual(p.sent[0].url, '/api/velociraptor/bestpractice');
    assert.deepStrictEqual([p.sent[0].body.expire_minutes, p.sent[0].body.timeout_seconds, p.sent[0].body.cpu_limit], [90, 600, 10]);
  }
  // 4. untouched fields send the blueprint defaults
  {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    await p.api.startForensicsCollection('raw');
    assert.deepStrictEqual([p.sent[0].body.expire_minutes, p.sent[0].body.timeout_seconds, p.sent[0].body.cpu_limit], [720, 3600, 50]);
  }
  // 5. an invalid value is refused on the page, nothing is sent
  for (const [id, bad] of [['forensics-bp-cpu', '150'], ['forensics-bp-timeout', '10'], ['forensics-bp-cpu', '2.5'], ['forensics-bp-timeout', 'abc']]) {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    p.els[id].value = bad;
    await p.api.startForensicsCollection('ai');
    assert.strictEqual(p.sent.length, 0, `${id}=${bad} must not be sent`);
    assert.ok(p.alerts.length === 1 && /between/.test(p.alerts[0]), `${id}=${bad} explains the range`);
  }
  // 6. reset restores the blueprint defaults; a new blueprint replaces them
  {
    const p = page();
    await p.api.onForensicsBlueprintChange('bp1');
    p.els['forensics-bp-cpu'].value = '5';
    p.api.resetForensicsRunSettings();
    assert.strictEqual(p.els['forensics-bp-cpu'].value, '');
    assert.strictEqual(p.els['forensics-bp-cpu'].placeholder, 'default 50');
  }
  // 7. a hunt on the entire fleet asks first, Cancel sends nothing,
  //    and the hunt carries the blueprint id (so its flow caps apply)
  {
    const p = page(false);
    await p.api.onForensicsBlueprintChange('bp1');
    await p.api.startForensicsCollection('raw');
    assert.strictEqual(p.confirms.length, 1);
    assert.ok(/ENTIRE FLEET/.test(p.confirms[0]), p.confirms[0]);
    assert.strictEqual(p.sent.length, 0, 'cancelled hunt must not be sent');
    const q = page(true);
    await q.api.onForensicsBlueprintChange('bp1');
    await q.api.startForensicsCollection('raw');
    assert.strictEqual(q.sent[0].body.blueprint_id, 'bp1');
    assert.deepStrictEqual(q.sent[0].body.include_labels, []);
  }
  // 7b. no scope, or "By label" without a label, never starts and never means the fleet
  for (const scope of ['', 'label']) {
    const p = page(true, scope);
    await p.api.onForensicsBlueprintChange('bp1');
    await p.api.startForensicsCollection('raw');
    assert.deepStrictEqual([p.sent.length, p.confirms.length, p.alerts.length], [0, 0, 1], `scope "${scope}"`);
  }
  // 8. a collection does not ask (it confirms by client count), an empty Collection
  //    Time means 30 and a bad one is refused
  {
    const p = page(false);
    await p.api.onForensicsBlueprintChange('bp1');
    p.els['forensics-collection-time'].value = '';
    await p.api.startForensicsCollection('ai');
    assert.strictEqual(p.confirms.length, 0);
    assert.strictEqual(p.sent[0].body.collection_minutes, 30);
    const q = page();
    await q.api.onForensicsBlueprintChange('bp1');
    q.els['forensics-collection-time'].value = '0';
    await q.api.startForensicsCollection('ai');
    assert.strictEqual(q.sent.length, 0);
    assert.ok(/Collection time/.test(q.alerts[0]));
  }
  console.log('forensics run settings: all checks pass');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
