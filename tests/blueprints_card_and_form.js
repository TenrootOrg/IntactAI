// Runs the REAL blueprints.js against a tiny fake page. `node <file> <root>`
//  - a blueprint card escapes every settings value, like the name (GUI audit D-019:
//    markup in kape_target ran in an Admin's session)
//  - + New Blueprint puts EVERY field back to its markup default (D-015: Max Rows=1
//    and the Timesketch target leaked from the previous blueprint)
//  - Save refuses a number outside the input's min/max instead of parseInt||default (D-014)
const fs = require('fs'), path = require('path'), assert = require('assert');
const src = fs.readFileSync(path.join(process.argv[2], 'modules/nginx/html/js/blueprints.js'), 'utf8');

function input(id, def, extra = {}) {
  return Object.assign({ id, tagName: 'INPUT', type: 'number', value: String(def), defaultValue: String(def),
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, closest: () => null,
    checkValidity() { const n = Number(this.value); return !(extra.min !== undefined && n < extra.min) && !(extra.max !== undefined && n > extra.max); },
    validationMessage: 'out of range' }, extra);
}
function select(id, values, def) {
  const options = values.map(v => ({ value: v, defaultSelected: v === def, remove() { const i = options.indexOf(this); if (i >= 0) options.splice(i, 1); } }));
  const el = { id, tagName: 'SELECT', options, classList: { add() {}, remove() {}, toggle() {} },
    get value() { return options[this.selectedIndex]?.value ?? ''; },
    set value(v) { this.selectedIndex = options.findIndex(o => o.value === v); },
    selectedIndex: Math.max(0, values.indexOf(def)),
    querySelectorAll: () => options.filter(o => o.dataset && o.dataset.added),
    appendChild(o) { o.remove = function () { const i = options.indexOf(this); if (i >= 0) options.splice(i, 1); }; options.push(o); } };
  return el;
}

function page() {
  const els = {};
  const add = e => (els[e.id] = e);
  ['blueprint-name', 'blueprint-description', 'blueprint-edit-id', 'blueprint-artifact-search'].forEach(id =>
    add({ id, value: '', classList: { add() {}, remove() {}, toggle() {} } }));
  add({ id: 'blueprint-modal', dataset: {}, classList: { add() {}, remove() {}, contains: () => false } });
  add({ id: 'blueprint-modal-title', textContent: '' });
  add({ id: 'blueprint-artifacts-list', innerHTML: '', querySelectorAll: () => [], querySelector: () => null, appendChild() {} });
  add(input('blueprint-flow-max-rows', 10000000, { min: 1000 }));
  add(input('blueprint-cpu', 50, { min: 10, max: 100 }));
  add(input('blueprint-ts-workers', 2, { min: 1, max: 8 }));
  add(select('blueprint-ts-kape', ['_KapeTriage', 'EventLogs'], '_KapeTriage'));
  add(select('blueprint-type', ['velociraptor', 'timesketch', 'memory'], 'velociraptor'));
  const fields = () => Object.values(els).filter(e => e.tagName);
  const alerts = [], sent = [];
  const ctx = {
    window: { addEventListener() {} }, console, uiFieldError: (f, m) => alerts.push(m), uiClearErrors() {},
    document: {
      getElementById: id => els[id] || null,
      querySelectorAll: sel => sel.includes('input[type="number"]') && !sel.includes('select') ? fields().filter(e => e.tagName === 'INPUT')
        : sel.includes('#blueprint-modal') ? fields() : [],
      querySelector: () => null, addEventListener() {}, createElement: () => ({ dataset: {} }),
    },
    escapeHtml: v => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
    fetch: async (url, opt) => { sent.push({ url, opt }); return { ok: true, json: async () => ({}) }; },
  };
  const names = Object.keys(ctx);
  const api = new Function(...names, src +
    '; return { renderBlueprintCard, showNewBlueprintModal, saveBlueprintFromModal, setBlueprintSelect };')(...names.map(n => ctx[n]));
  return { els, api, alerts, sent, ctx };
}

(async () => {
  const p = page();
  // 1. D-019: every value on the card is escaped, and no settings value gets in raw
  const evil = '<img src=x onerror="window.__x=1">';
  for (const bp of [
    { id: 't', name: 'n', _type: 'timesketch', settings: { kape_target: evil, plaso_parser: evil } },
    { id: 'm', name: evil, _type: 'memory', updated_by: evil, settings: { cpu_limit: evil } },
    { id: 'v', name: 'n', description: evil, _type: 'velociraptor', artifacts: [], settings: { hunt_expiry: evil, timeout: evil, cpu_limit: evil } },
  ]) {
    const html = p.api.renderBlueprintCard(bp);
    assert.ok(!html.includes('<img'), `${bp._type} card must not carry raw markup`);
    assert.ok(html.includes('&lt;img'), `${bp._type} card shows the value escaped`);
  }
  // 2. D-015: a new form forgets the previous blueprint's values
  p.els['blueprint-flow-max-rows'].value = '1';
  p.els['blueprint-ts-workers'].value = '7';
  p.els['blueprint-ts-kape'].value = 'EventLogs';
  p.api.setBlueprintSelect('blueprint-ts-kape', 'Custom_Target', '_KapeTriage');
  assert.strictEqual(p.els['blueprint-ts-kape'].value, 'Custom_Target', 'D-026: an unknown stored target is kept');
  p.api.showNewBlueprintModal();
  assert.strictEqual(p.els['blueprint-flow-max-rows'].value, '10000000');
  assert.strictEqual(p.els['blueprint-ts-workers'].value, '2');
  assert.strictEqual(p.els['blueprint-ts-kape'].value, '_KapeTriage');
  assert.ok(!p.els['blueprint-ts-kape'].options.some(o => o.value === 'Custom_Target'), 'the added option is gone');
  // 3. D-014: an out-of-range number is refused on the page, nothing is sent
  p.els['blueprint-name'].value = 'X';
  p.els['blueprint-cpu'].value = '500';
  p.ctx.window.currentBlueprintEditType = 'velociraptor';
  await p.api.saveBlueprintFromModal();
  assert.strictEqual(p.sent.filter(r => r.url.startsWith('/api/blueprints/')).length, 0, 'CPU 500 must not be sent');
  assert.ok(p.alerts.length === 1, 'the operator is told');
  console.log('blueprints card and form: all checks pass');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
