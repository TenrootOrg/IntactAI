// Settings (clean-up of 2026-12-29) with the REAL partial, stores, components and Alpine,
// in jsdom with a fake server.   node tests/ui_cleanup_b.js [repo-root]; exit 77 = no jsdom.
const fs = require('fs'), path = require('path'), assert = require('assert');
let JSDOM, VirtualConsole;
try { ({ JSDOM, VirtualConsole } = require('jsdom')); } catch (e) { process.exit(77); }
const HTML = path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html');
const read = f => fs.readFileSync(path.join(HTML, f), 'utf8');
const wait = (ms = 60) => new Promise(r => setTimeout(r, ms));
const app = read('js/stores/app.js');
const subs = app.slice(app.indexOf('sub(page) {'), app.indexOf('switchTab(tab) {'));   // the real sub()/setSub()

async function page(hash, can, missing = [], replies = {}) {
  const errors = [], calls = [], vc = new VirtualConsole();
  vc.on('jsdomError', e => errors.push(e.message)); vc.on('error', e => errors.push(String(e && e.message || e)));
  vc.on('warn', (...a) => { if (/Alpine Expression Error/.test(a[0])) errors.push(a.join(' ').slice(0, 300)); });
  replies = { '/api/nextron/status': { success: true, online: true, config: { custom: false }, sysmon: { state: 'ready', ready: true }, trial: {} }, ...replies };
  const w = new JSDOM(`<!doctype html><head></head><body>${read('partials/settings.html')}</body>`,
    { url: 'https://intact.local/' + hash, runScripts: 'outside-only', pretendToBeVisual: true, virtualConsole: vc }).window;
  w.fetch = async (u, o = {}) => {
    calls.push([(o.method || 'GET') + ' ' + u, o.body && JSON.parse(o.body)]);
    const k = Object.keys(replies).find(x => String(u).startsWith(x));
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => k ? replies[k] : {}, text: async () => '' };
  };
  w.setInterval = () => 0;
  w.IntactAccess = { status: { user: 'root', can }, ready: Promise.resolve({ user: 'root', can }) };
  w.asked = []; w.confirm = t => { w.asked.push(t); return true; };
  w.eval(read('js/components/dialogs.js'));
  for (const f of ['security-panel', 'users-card', 'api-tokens', 'velo-tools']) w.eval(read(`js/components/${f}.js`));
  w.document.addEventListener('alpine:init', () => {
    w.eval(`Alpine.store('app', { currentTab: 'settings', ${subs} });
            Alpine.store('services', { has: m => !${JSON.stringify(missing)}.includes(m), modules: {} });`);
  });
  w.eval(read('js/stores/settings.js'));
  w.eval(read('js/alpine.min.js'));
  await wait(300);
  const st = w.Alpine.store('settings');
  const tab = () => w.Alpine.$data(w.document.querySelector('[x-data*="settingsTab"]')).settingsTab;
  const go = async h => { w.location.hash = h; await wait(); };
  return { w, st, calls, errors, tab, go };
}
const ALL = { write: true, settings: true, users: true, host: true, tools: [] };

async function address() {
  let p = await page('#settings/actions', ALL);
  assert.strictEqual(p.tab(), 'actions', 'the tab of the address opens');
  assert.ok(p.calls.some(c => /\/api\/system-actions|actions|workflows/.test(c[0])), 'and it loads its data');
  await p.go('#settings/users'); assert.strictEqual(p.tab(), 'users', 'back/forward');
  await p.go('#settings/nonsense');
  assert.strictEqual(p.tab(), 'users'); assert.strictEqual(p.w.location.hash, '#settings/users', 'an unknown name is ignored');
  p.w.Alpine.$data(p.w.document.querySelector('[x-data*="settingsTab"]')).settingsTab = 'cloud'; await wait();
  assert.strictEqual(p.w.location.hash, '#settings/cloud', 'a click writes the address');
  p.w.Alpine.store('app').currentTab = 'dashboard'; await p.go('#dashboard');
  assert.strictEqual(p.tab(), 'cloud', 'the address of a different page changes nothing');
  assert.deepStrictEqual([...new Set(p.errors.map(e => e.split('\n')[0]))], []);
  p = await page('#settings/logs', { ...ALL, host: false }, ['velociraptor']);
  assert.strictEqual(p.tab(), 'agentic', 'an Admin does not get the Super-admin tabs');
  await p.go('#settings/general'); assert.strictEqual(p.tab(), 'agentic');
  await p.go('#settings/velociraptor'); assert.strictEqual(p.tab(), 'agentic', 'a module that is not installed');
  assert.deepStrictEqual([...new Set(p.errors.map(e => e.split('\n')[0]))], []);
}

async function purge() {
  const p = await page('#settings/general', ALL), { st, w } = p, d = w.document;
  st.purgeSections = [{ id: 'cases', label: 'Case data', size_label: '3 GB', size_bytes: 3e9 }, { id: 'hunts', label: 'Hunt data', size_label: '1 GB', size_bytes: 1e9 }];
  st.purgeSelected = { cases: true, hunts: false }; st.purgeModalOpen = true; await wait(150);
  const btn = () => [...d.querySelectorAll('button')].find(b => /purgeClick/.test(b.getAttribute('@click') || ''));
  const posts = () => p.calls.filter(c => /^POST .*purge/.test(c[0]));
  btn().click(); await wait(150);
  assert.strictEqual(posts().length, 0, 'the first click only asks');
  assert.strictEqual(st.purgeAsk, true);
  const list = [...d.querySelectorAll('ul')].find(u => u.getAttribute('x-show') === '$store.settings.purgeAsk');
  assert.ok(/Case data/.test(list.textContent) && !/Hunt data/.test(list.textContent), 'only the selected sections');
  assert.strictEqual(d.activeElement.id, 'purge-back', 'Enter goes back');
  btn().click(); await wait(150); assert.strictEqual(posts().length, 0, 'a double click does not answer the question');
  st._purgeAskAt -= 2000; btn().click(); await wait(150);
  assert.strictEqual(posts().length, 1); assert.deepStrictEqual(Object.values(posts()[0][1])[0], ['cases']);
  assert.deepStrictEqual(w.asked, [], 'no second window');
}

async function store() {
  const { st, w } = await page('#settings/agentic', ALL), d = w.document;
  // 121: the check boxes are behind a button, and none of them loses its value.
  const dm = st.config.agentic.decision_model, before = JSON.stringify(dm.uses);
  dm.enabled = true; await wait();
  const boxes = [...d.querySelectorAll('input[type=checkbox]')].map(b => (/decision_model\.uses\.(\w+)/.exec(b.getAttribute('x-model')) || [])[1]).filter(Boolean);
  assert.deepStrictEqual(boxes.sort(), [...st.DECISION_USES].sort());
  assert.ok(boxes.every(b => b in dm.uses), 'each box has a setting');
  assert.strictEqual(JSON.stringify(dm.uses), before);
  for (const u of st.DECISION_USES) dm.uses[u] = true;
  assert.strictEqual(st.decisionUsesText(), 'all 8 functions');
  dm.uses.report = false; assert.strictEqual(st.decisionUsesText(), '7 of 8 functions');
  for (const u of st.DECISION_USES) dm.uses[u] = false;
  assert.strictEqual(st.decisionUsesText(), 'no functions');
  // 103: an error stays on the page, a success goes away.
  st.showMessage('Intact could not save it.', 'error');
  assert.ok(d.querySelector('.ui-notice.error'), 'an error is in the message box');
  // 125
  assert.strictEqual(st.actionType('system_purge'), 'Purge'); assert.strictEqual(st.actionType('new_kind_of_work'), 'New kind of work');
  assert.strictEqual(st.actionStatus('running'), 'In progress'); assert.strictEqual(st.actionStatus('cancelled'), 'Stopped');
  // 122
  assert.strictEqual(st.modelSize({ context_length: 1000000, max_output_tokens: 128000 }), '1M context, 128K output');
  assert.strictEqual(st.modelSize({}), '');
  // 115: without a token the limit is in the tooltip
  st.githubQuota = { success: true, remaining: 55, limit: 60, reset_hm: '10:15', authed: false };
  assert.ok(/55 of 60 .*10:15.*60 calls/.test(st.quotaTip()));
}

async function security() {
  const alerts = Array.from({ length: 14 }, (_, i) => ({ id: i, text: 'alert-' + i, severity: 'high', ts: '2026-01-01T00:00:00Z' }));
  const p = await page('#settings/security', ALL, [], { '/api/security/alerts': { success: true, alerts } });
  await wait(200);
  const asked = p.calls.map(c => c[0]).filter(c => /\/alerts/.test(c));
  assert.ok(asked.length && asked.every(c => /unacked=1/.test(c)), 'acknowledged alerts are hidden at first: ' + asked);
  const shown = () => p.w.document.querySelectorAll('[data-alert]').length;
  assert.strictEqual(shown(), 10);
  [...p.w.document.querySelectorAll('button')].find(b => /^Show more \(4\)$/.test(b.textContent.trim())).click(); await wait();
  assert.strictEqual(shown(), 14);
  assert.ok(p.calls.some(c => /audit.*limit=25/.test(c[0])), 'the audit log starts with 25 rows');
}

async function people() {
  const p = await page('#settings/users', ALL, [], { '/api/tokens': { success: true, tokens: [{ id: 7, name: 'nightly <b>', scope: 'read', status: 'active' }] } });
  const { w } = p, d = w.document, c = w.usersCard();
  assert.strictEqual(c.lockState({ locked_seconds: 600 }), 'Locked, 10 min left');
  assert.strictEqual(c.lockState({ slowed: true }), 'One try each 30 s');
  assert.strictEqual(c.lockState({}), 'Not locked');
  // 127: the question is in the open window, and names the token.
  w.IntactApiTokens.open(); await wait();
  const btn = t => [...d.querySelectorAll('td button')].find(b => b.textContent === t);
  const deletes = () => p.calls.filter(x => /^DELETE/.test(x[0])).map(x => x[0]);
  btn('Revoke').click();
  assert.ok(/Revoke the token "nightly <b>"\?/.test(d.body.textContent)); assert.deepStrictEqual(deletes(), []);
  btn('Cancel').click(); await wait();
  assert.deepStrictEqual(deletes(), []);
  btn('Revoke').click(); btn('Revoke').click(); await wait();
  assert.deepStrictEqual(deletes(), ['DELETE /api/tokens/7']); assert.deepStrictEqual(w.asked, []);
}

(async () => {
  for (const f of [address, purge, store, security, people]) { await f(); console.log('ok ' + f.name); }
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
