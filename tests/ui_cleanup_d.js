// Dashboard, Workflows, Blueprints, Scheduler and sign-in pages: the logic of the
// UI cleanup of 2026-12-29. Runs the REAL page files with small stubs, no live box.
//   node tests/ui_cleanup_d.js [repo-root]
const fs = require('fs'), path = require('path'), vm = require('vm'), assert = require('assert');
const HTML = path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html');
const read = p => fs.readFileSync(path.join(HTML, p), 'utf8');
const tick = () => new Promise(r => setImmediate(r));

// A page file in its own context. An element exists as soon as something asks for it.
function page(file, replies = {}, extra = {}) {
  const els = {}, stores = {}, sent = [], asked = [], errors = [], inits = [];
  const el = id => els[id] || (els[id] = {
    id, value: '', checked: false, dataset: {}, style: {}, options: [], step: '', min: '', max: '', hidden: false,
    classList: { add(c) { if (c === 'hidden') els[id].hidden = true; }, remove(c) { if (c === 'hidden') els[id].hidden = false; },
                 toggle() {}, contains: c => c === 'hidden' && els[id].hidden },
    querySelectorAll: () => [], querySelector: () => null, appendChild(o) { this.options.push(o); }, addEventListener() {} });
  el('blueprint-type-selector').parentElement = el('schedule-blueprint-select').parentElement = el('x');
  const ctx = Object.assign({ console: { log() {}, error() {}, warn() {} }, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {}, els, sent, asked, errors, stores,
    addEventListener() {}, getSelection: () => '', location: { hash: '' }, history: { replaceState: (a, b, h) => { ctx.location.hash = h; } },
    document: { getElementById: el, addEventListener: (t, f) => { if (t === 'alpine:init') inits.push(f); }, querySelector: () => null,
                querySelectorAll: s => (s === '.blueprint-artifact-cb:checked' ? [{ value: 'A' }] : []), createElement: () => ({ dataset: {} }) },
    Alpine: { store: (n, o) => (o ? (stores[n] = o) : stores[n]) },
    escapeHtml: s => String(s ?? ''), initForensicsTab() {}, ActiveCase: { get: () => '', listCases: async () => [] },
    ClientManager: class { constructor() { this.totalClients = 1; } setSelected(ids) { this.ids = ids; } getSelected() { return this.ids || []; }
                           confirmMany() { return true; } load() {} },
    answer: true, uiAsk: async q => { asked.push(q); await tick(); return ctx.answer; },
    uiNotice: t => errors.push(t), uiFieldError: (f, t) => errors.push(t), uiFormError: (r, t) => errors.push(t), uiClearErrors() {},
    fetch: async (url, o = {}) => {
      if (o.method && o.method !== 'GET') sent.push({ url, body: o.body && JSON.parse(o.body) });
      return { ok: true, status: 200, json: async () => replies[url] || { blueprints: [], jobs: [], runs: [], success: true } };
    } }, extra);
  ctx.window = ctx; vm.createContext(ctx); vm.runInContext(read(file), ctx); inits.forEach(f => f());
  return ctx;
}

async function workflows() {
  const p = page('js/stores/workflows.js'), w = p.stores.workflows;
  p.stores.app = { hash: '', sub() { return this.hash; }, setSub(page, name) { assert.strictEqual(page, 'workflows'); this.hash = name; } };
  assert.strictEqual(w.typeName('azure_scan'), 'Microsoft 365 Scan');
  assert.strictEqual(w.typeName('agentic'), 'Velociraptor Collection', 'one name for one type');
  assert.strictEqual(w.typeName('new_kind_of_run'), 'New kind of run', 'an unknown type stays readable');
  assert.strictEqual(w.runState({ status: 'running', progress: 40 }), 'Running, 40%');
  assert.strictEqual(w.runState({ status: 'cancelled', progress: 40 }), 'Stopped');
  assert.ok(/red/.test(w.statusText('failed')) && !/red|green|blue/.test(w.statusText('completed')));
  // The filter in the address, there and back.
  w.typeFilter = 'memory'; w.applyFilter(); assert.strictEqual(p.stores.app.hash, 'memory');
  w.typeFilter = ''; w.searchText = 'H.1/x'; w.applyFilter(); assert.strictEqual(p.stores.app.hash, 'all/H.1/x');
  p.stores.app.hash = 'timesketch/a/b'; await w.enter();
  assert.deepStrictEqual([w.typeFilter, w.searchText, w.limit], ['timesketch', 'a/b', w.PAGE_SIZE]);
  p.stores.app.hash = 'constructor'; await w.enter();
  assert.deepStrictEqual([w.typeFilter, p.stores.app.hash], ['timesketch', 'timesketch/a/b'], 'an unknown name is ignored');
  // A click on a button in the row, or a text selection, does not open the log.
  const opened = []; w.viewLogs = id => opened.push(id);
  const click = hit => w.rowClick({ id: 'r1' }, { target: { closest: () => hit } });
  click({}); assert.deepStrictEqual(opened, []); click(null); assert.deepStrictEqual(opened, ['r1']);
  p.getSelection = () => 'text'; click(null); assert.strictEqual(opened.length, 1);
}

function dashboard() {
  const s = page('js/stores/services.js').stores.services;
  Object.assign(s, { onlineClientCount: 3, clientCount: 12 }); assert.strictEqual(s.fleetText(), '3 of 12 machines are online');
  Object.assign(s, { onlineClientCount: 1, clientCount: 1 }); assert.strictEqual(s.fleetText(), '1 machine is online');
  s.statuses = { velociraptor: 'online', kibana: 'stopped', iris: 'stopped', volweb: 'not_installed', plaso: 'stopped' }; s.updateStats();
  assert.strictEqual(s.stoppedModules, 'Kibana, IRIS', 'only installed modules with a console');
}

async function blueprints() {
  const settings = { plaso_hasher: 'none', flow_max_logs: 7777, kape_max_file_size: 10000000001, kape_max_hash_size: 1234567 };
  const p = page('js/blueprints.js', {
    '/api/blueprints/timesketch/t': { id: 't', name: 'T', settings },
    '/api/blueprints/memory/m': { id: 'm', name: 'M', settings: { max_bytes: 3221225473 } },
    '/api/blueprints/velociraptor/v': { id: 'v', name: 'V', artifacts: ['A'], settings: { flow_max_logs: 4242 } } });
  const save = async (id, type) => { p.sent.length = 0; await p.editBlueprint(id, type); await p.saveBlueprintFromModal(); return p.sent[0].body.settings; };
  // GB and MB in the form, the same bytes to the server, and the limit without a field is kept.
  let s = await save('t', 'timesketch');
  assert.deepStrictEqual([s.kape_max_file_size, s.kape_max_hash_size, s.flow_max_logs], [10000000001, 1234567, 7777]);
  assert.strictEqual((await save('m', 'memory')).max_bytes, 3221225473);
  assert.strictEqual((await save('v', 'velociraptor')).flow_max_logs, 4242);
  await p.editBlueprint('m', 'memory'); p.els['blueprint-memory-max-bytes'].value = '1.5'; p.sent.length = 0;
  await p.saveBlueprintFromModal(); assert.strictEqual(p.sent[0].body.settings.max_bytes, 1610612736);

  // The question comes only after an edit by the user.
  const modal = p.els['blueprint-modal'], from = (type, inside) => ({ type, currentTarget: modal, target: { closest: sel => (sel === inside ? {} : null) } });
  await p.editBlueprint('v', 'velociraptor');
  p.markFormChanged(from('input', '[data-view-only]')); p.markFormChanged(from('click')); p.asked.length = 0;
  await p.cancelBlueprintModal(); assert.ok(modal.hidden && !p.asked.length, 'a search is not a change');
  await p.editBlueprint('v', 'velociraptor'); p.markFormChanged(from('input')); p.answer = false;
  await Promise.all([p.cancelBlueprintModal(), p.cancelBlueprintModal()]);
  assert.ok(!modal.hidden && p.asked.length === 1, 'one question, and the form stays');
  p.answer = true; await p.cancelBlueprintModal(); assert.ok(modal.hidden);
  await p.editBlueprint('v', 'velociraptor'); assert.ok(!modal.dataset.changed, 'the mark is from the last time');
  p.markFormChanged(from('click', '[data-act]')); assert.ok(modal.dataset.changed, '"Clear selection" is a change');
}

async function scheduler() {
  const job = { id: 'j', name: 'N', blueprint_type: 'memory', blueprint_id: 'bp', client_ids: '["C.1"]', interval_value: 2, interval_unit: 'days',
                run_time: '03:15', start_at: '2020-01-05T03:15:00', version: 3, options: JSON.stringify({ include_yara: false, case_name: 'inv' }) };
  const p = page('js/scheduler.js', { '/api/scheduler/jobs/j': job });
  await p.editSchedule('j'); p.els['schedule-blueprint-select'].value = 'bp';
  p.els['schedule-start-date'].value = '2020-01-06'; p.els['schedule-edit-id'].value = '';
  // A new schedule with a past date asks. A second click while the question is open does nothing.
  await Promise.all([p.saveScheduleFromModal(), p.saveScheduleFromModal()]);
  assert.strictEqual(p.asked.length, 1); assert.ok(/2020-01-06 is in the past/.test(p.asked[0]));
  assert.deepStrictEqual(p.sent.map(r => r.url), ['/api/scheduler/jobs'], 'one click, one schedule');
  assert.strictEqual(p.sent[0].body.options.include_yara, false); assert.strictEqual(p.sent[0].body.options.case_name, 'inv');
}

function address() {
  const src = read('login.html'), i = src.indexOf('function nextHash()');
  const next = q => new Function('location', src.slice(i, src.indexOf('\n  }', i) + 4) + '; return nextHash();')({ search: '?next=' + encodeURIComponent(q) });
  assert.strictEqual(next('#settings/actions'), '#settings/actions');
  assert.strictEqual(next('#workflows/all%2Fa%20b'), '#workflows/all%2Fa%20b');
  for (const bad of ['//evil.example', '#a"onload=', 'https://evil.example/#a', '#a/<b>']) assert.strictEqual(next(bad), '', bad);
  // Each Automation page is one click away.
  const nav = read('index.html');
  for (const t of ['modules-forensics', 'modules-timesketch', 'modules-memory', 'cloud-azure', 'cloud-aws'])
    assert.ok(nav.includes(`@click.stop="$store.app.switchTab('${t}')"`), t);
}

(async () => {
  for (const f of [workflows, dashboard, blueprints, scheduler, address]) { await f(); console.log('ok', f.name); }
})().catch(e => { console.error(e); process.exit(1); });
