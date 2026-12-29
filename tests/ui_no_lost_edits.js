// The pages must not lose an edit or tell the user something that is not correct
// (UI review 2026-12-29). Runs the REAL functions out of the page files, no live box.
//   node tests/ui_no_lost_edits.js [repo-root]
const fs = require('fs'), path = require('path'), assert = require('assert');
const HTML = path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html');
const read = p => fs.readFileSync(path.join(HTML, p), 'utf8');
function grab(src, name) {
  const i = src.search(new RegExp('(async )?function ' + name + '\\('));
  assert.ok(i >= 0, 'not found: ' + name);
  let d = 0, on = false;
  for (let j = src.indexOf(') {', i) >= 0 && src.indexOf(') {', i) < src.indexOf('\n', i) ? src.indexOf(') {', i) : src.indexOf('){', i); j < src.length; j++) {
    if (src[j] === '{') { d++; on = true; } else if (src[j] === '}' && on && --d === 0) return src.slice(i, j + 1);
  }
  throw new Error('unbalanced: ' + name);
}
const res = (body, status = 200) => Promise.resolve({ ok: status < 400, status, json: async () => body });
const flush = () => new Promise(r => setTimeout(r, 5));
const cases = read('cases.html');

async function caseForm() {
  // One Save: the details, then the access list; a failed part keeps the form open.
  const run = async (dirty, accessReply) => {
    const calls = [], toasts = [];
    const val = { 'cdf-status': 'open', 'cdf-owner': 'o', 'cdf-desc': '', 'cdf-collect': '2026-01-02', 'cdf-mode': 'ir', 'cdf-aibudget': '' };
    const ctx = new Function('document', 'fetch', 'toast', 'uiAsk', 'uiFormError', `
      const uiClearErrors=()=>{};
      let _cdEdit='c1', _cdDraft={}, _cdBase=4, curInfo=null, drawn=0, _cdAccess={case_id:'c1',restricted:true,allowed_users:['rita'],dirty:${dirty}};
      const loadCases=()=>{}, refreshSelector=()=>{}, orgLabel=s=>s, drawCaseAccess=()=>{drawn++;};
      ${grab(cases, 'saveCaseAccess')} ${grab(cases, 'saveCaseDetails')} ${grab(cases, 'cdDraft')}
      return { save: saveCaseDetails, draft: () => { cdDraft(); return _cdDraft; }, st: () => ({ edit: _cdEdit, base: _cdBase, access: _cdAccess, drawn }) };`)
      ({ querySelector: () => null, getElementById: k => k in val ? { value: val[k], dataset: {} } : null },
       (u, o) => { calls.push([o.method, u, JSON.parse(o.body)]); return u.endsWith('/access') ? accessReply() : res({ version: 5 }); },
       m => toasts.push(m), async () => true, (row, m) => toasts.push(m));
    if (!dirty) assert.strictEqual(ctx.draft()['cdf-collect'], '2026-01-02', 'a list redraw loses the "Collect from" date');
    ctx.save('c1'); await flush();
    return { calls, toasts, ...ctx.st() };
  };
  let r = await run(true, () => res({ restricted: true, allowed_users: ['rita'] }));
  assert.deepStrictEqual(r.calls.map(c => c[0] + ' ' + c[1]), ['PATCH /api/cases/c1', 'PUT /api/cases/c1/access'], 'Save drops the access changes');
  assert.deepStrictEqual(r.calls[1][2], { restricted: true, allowed_users: ['rita'] });
  assert.strictEqual(r.edit, null); assert.ok(/Restricted to rita/.test(r.toasts[0]));
  r = await run(true, () => res({ error: 'refused' }, 400));
  assert.strictEqual(r.edit, 'c1', 'a refused access list must keep the form open');
  assert.ok(/not the access list: refused/.test(r.access.err) && r.drawn && r.access.dirty);
  assert.strictEqual(r.base, 5, 'the second Save must send the version of the first');
  r = await run(false, () => { throw new Error('no access request without a change'); });
  assert.strictEqual(r.calls.length, 1); assert.strictEqual(r.edit, null);
}

function configTab() {
  const bar = { style: {} };
  const ctx = new Function('document', '$', `
    let tab='config', _cfgDirty=true, curInfo={case_id:'c1'}, drawn=[];
    const window={}, jsa=s=>s, drawTab=()=>drawn.push(tab), _routeWrite=()=>{}, refreshLlmReachability=()=>({then(){}});
    ${grab(cases, 'skipConfigRedraw')} ${grab(cases, '_cfgLeaveAsk')} ${grab(cases, 'setTab')}
    return { setTab, clean: () => { _cfgDirty=false; }, st: () => ({ tab, drawn }) };`)
    ({ getElementById: () => bar, querySelectorAll: () => [] }, () => ({}));
  ctx.setTab('timeline');
  assert.strictEqual(ctx.st().tab, 'config', 'edits lost on a tab change');
  assert.ok(/not saved/.test(bar.innerHTML) && /doRefusion\('c1'\)/.test(bar.innerHTML) && /setTab\('timeline'\)/.test(bar.innerHTML));
  assert.strictEqual(bar.style.display, 'flex');
  ctx.clean(); ctx.setTab('timeline');
  assert.deepStrictEqual(ctx.st(), { tab: 'timeline', drawn: ['timeline'] });
}

async function blueprints() {
  const src = read('js/blueprints.js');
  const run = async (list, selected, type = 'velociraptor') => {
    const els = { 'blueprint-artifacts-list': { innerHTML: '' }, 'blueprint-save-btn': { disabled: false } };
    await new Function('document', 'window', 'list', 'selected', `
      let _blueprintArtifactsReady=true, _blueprintArtifactsSeq=0; const escapeHtml=s=>s, updateBlueprintArtifactCount=()=>{}, loadAvailableArtifacts=async()=>list;
      ${grab(src, 'blueprintArtifactsReady')} ${grab(src, 'populateModalArtifacts')} return populateModalArtifacts(selected);`)
      ({ getElementById: k => els[k] || null }, { currentBlueprintEditType: type }, list, selected);
    return { html: els['blueprint-artifacts-list'].innerHTML, off: els['blueprint-save-btn'].disabled };
  };
  let r = await run(null, ['A', 'B']);
  assert.ok(r.off && /could not get the artifact list/.test(r.html), 'a save without the list empties the blueprint');
  assert.strictEqual((await run(null, [], 'memory')).off, false, 'a memory blueprint has no artifact list');
  r = await run(['A', 'C'], ['A', 'Custom.Gone']);
  assert.ok(!r.off && /value="Custom.Gone" checked/.test(r.html) && /value="C" >?/.test(r.html));
  // a failed list request is not "No blueprints found."
  const box = { innerHTML: '' };
  const page = reply => new Function('document', 'fetch', 'console', `
    let allBlueprintsCache=[]; const setBlueprintCache=()=>{}, isAgenticBlueprint=()=>false, renderBlueprintCard=()=>'';
    const blueprintLoadFailed={}; ${grab(src, 'loadBlueprints')} ${grab(src, 'filterBlueprints')}
    return loadBlueprints('memory').then(filterBlueprints);`)
    ({ getElementById: k => k === 'blueprints-list' ? box : null }, reply, { error() {} });
  await page(() => Promise.reject(new Error('down'))); assert.ok(/could not get/.test(box.innerHTML) && !/No blueprints/.test(box.innerHTML));
  await page(() => res({ blueprints: [] })); assert.ok(/No blueprints found/.test(box.innerHTML));
}

function scheduler() {
  const f = new Function(grab(read('js/scheduler.js'), 'scheduleTargetText') + '; return scheduleTargetText;')();
  const j = JSON.stringify;
  assert.strictEqual(f({ blueprint_type: 'velociraptor', client_ids: '[]', options: '{}' }), 'Entire fleet');
  assert.strictEqual(f({ blueprint_type: 'velociraptor', options: j({ include_labels: ['servers', 'dmz'] }) }), 'By label: servers, dmz');
  assert.strictEqual(f({ blueprint_type: 'aws', options: j({ regions: ['us-east-1'] }) }), 'us-east-1');
  assert.strictEqual(f({ blueprint_type: 'agentic', client_ids: j(['C.1']) }), '1 machine');
  assert.strictEqual(f({ blueprint_type: 'memory', client_ids: j(['C.1', 'C.2']), options: 'broken' }), '2 machines');
}

function store(file, name, extra) {
  const stores = {}; let init;
  const Alpine = { store: (n, v) => v ? (stores[n] = v) : stores[n] };
  const g = Object.assign({ Alpine, window: { addEventListener() {} }, console: { error() {}, log() {} }, TabReset: { arm() {} },
    document: { addEventListener: (e, fn) => { if (e === 'alpine:init') init = fn; }, querySelector: () => null } }, extra);
  new Function(...Object.keys(g), read(file))(...Object.values(g)); init();
  return stores[name];
}

async function workflows() {
  let reply = () => Promise.reject(new Error('down')), asked = [], yes = false, posts = [];
  const s = store('js/stores/workflows.js', 'workflows', {
    fetch: (u, o) => { if (o && o.method === 'POST') posts.push(u); return reply(u, o); },
    uiAsk: async m => { asked.push(m); return yes; }, uiNotice: m => { throw new Error('notice: ' + m); } });
  s.reattachToActiveRun = () => {};
  await s.load(); assert.ok(s.loadError && !s.loading, 'a failed request must not read as an empty list');
  const p = s.load(); assert.strictEqual(s.loading, false, 'the page changes between two texts every 5 s'); await p;
  reply = () => res({ runs: [] }); await s.load(); assert.strictEqual(s.loadError, false);
  reply = u => res(/rerun-spec/.test(u) ? { supported: true, endpoint: '/api/x', payload: {} } : { runs: [] });
  await s.rerun('r1'); assert.deepStrictEqual([asked.length, posts.length, s.rerunning], [1, 0, null], 'one click starts work on the machines');
  yes = true; await s.rerun('r1'); assert.deepStrictEqual(posts, ['/api/x']);
}

async function memory() {
  const sent = [];
  const s = store('js/memory.js', 'memory', {
    fetch: (u, o) => { sent.push(JSON.parse(o.body)); return res({ run_id: 'm1' }); }, confirmOtherModule: async () => true,
    ClientManager: class {}, setTimeout, alert() {} });
  Object.assign(s, { selectedDump: '/d/x.raw', blueprintId: 'b', pluginTimeoutS: 7200, yarascanTimeoutS: null });
  await s.startReuse();
  assert.strictEqual(sent[0].plugin_timeout_s, 7200, 'the timeout of a kept image is ignored');
  assert.ok(!('yarascan_timeout_s' in sent[0]) && !('acquire_flow_timeout_s' in sent[0]));
  s.pluginTimeoutS = 5; await s.startReuse(); assert.strictEqual(sent.length, 1); assert.ok(/between 60 and 86400/.test(s.reuseStatus));
}

async function security() {
  const w = {}, calls = [];
  new Function('window', 'fetch', read('js/components/security-panel.js'))(w, u => {
    calls.push(u); return res(/alerts/.test(u) ? { alerts: [{ id: 1 }] } : { config: { enabled: true, protocol: 'udp', host: 'siem.example', port: 514 }, status: null }); });
  const p = w.securityPanel(); await p.load(); assert.strictEqual(p.cfg.host, 'siem.example');
  p.cfg.host = 'typed.example'; await p.load(); assert.strictEqual(p.cfg.host, 'typed.example', 'a load deletes the typed text');
  calls.length = 0; await p.loadAlerts(); assert.deepStrictEqual(calls, ['/api/security/alerts?unacked=1']);     // acknowledged alerts only on request
}

(async () => {
  for (const f of [caseForm, configTab, blueprints, scheduler, workflows, memory, security]) { await f(); console.log('ok', f.name); }
})().catch(e => { console.error(e); process.exit(1); });
