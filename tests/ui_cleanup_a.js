// Case Analysis and Case Management after the 2026-12-29 clean-up, on the real page in jsdom:
// what a click on a case does, lists of 100 rows that still search all rows, the tab and the
// Timeline filters in the address of the dashboard, and failures that stay on the screen.
//   node tests/ui_cleanup_a.js [repo-root]      (exit 77: jsdom is not installed)
const fs = require('fs'), path = require('path'), assert = require('assert/strict');
let JSDOM; try { ({ JSDOM } = require('jsdom')); } catch (e) { console.log('jsdom is not installed'); process.exit(77); }
const HTML = path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html');
const read = p => fs.readFileSync(path.join(HTML, p), 'utf8');
const html = read('cases.html'), script = html.split('<script>\n').at(-1).split('</script>')[0];
const wait = ms => new Promise(r => setTimeout(r, ms));

const info = { case_id: 'c0', name: 'Sample', counts: { findings: 1234, hosts: 69 }, case_files: [], case_mode: 'threat_hunting', ai_budget_usd: 5 };
const cases = Array.from({ length: 150 }, (_, i) => ({ case_id: 'c' + i, name: i === 140 ? 'needle' : 'Case ' + i, case_description: i === 120 ? 'phishing mail' : '' }));
const timeline = [{ finding_id: 'f1', ts: '2026-01-01T00:00:00Z', host: 'H1', title: 'X', severity: 'high', artifacts: ['A'] }];

// app: the dashboard's Alpine store around the frame, or null for the page alone.
async function page(view, app) {
  const dom = new JSDOM(html, { url: 'https://example.test/cases.html?view=' + view, pretendToBeVisual: true, runScripts: 'outside-only' });
  const w = dom.window, sent = [];
  w.HTMLElement.prototype.scrollIntoView = () => {};
  w.ActiveCase = { get: () => 'c0', set() { w.wasSet = true; }, ensureActiveCase: async () => 'c0', renderCaseSelector: async () => {} };
  w.fetch = async (u, o) => {
    if (o && o.method && o.method !== 'GET') sent.push([o.method, u, o.body]);
    const d = u === '/api/cases' ? { cases } : /\/timeline$/.test(u) ? { timeline } : /\/api\/cases\/c0$/.test(u) ? info : {};
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => JSON.parse(JSON.stringify(d)), text: async () => '' };
  };
  w.eval(read('js/components/dialogs.js'));
  // jsdom cannot put a different window in window.top, so the store is given to the page here.
  w.testStore = app;
  w.eval(read('js/pilot.js') + '\n' + script.replace(/function _appStore\(\)\{[^\n]*/, 'function _appStore(){ return window.testStore; }') + `
    window.t={ setTab, toast, rowClick, listPage, logHtml, tabCounts, railCfg:_railCfg, tab:()=>tab, sel:()=>sel, pilot:Pilot, tlSet, toParams:_tlToParams, fromParams:_tlFromParams,
      find:q=>{ $('#casefind').value=q; _listShown.cases=0; filterCases(); }, more:()=>{ _listShown.cases=200; filterCases(); } };`);
  await wait(80);
  return { w, t: w.t, sent, $: s => w.document.querySelector(s), $$: s => [...w.document.querySelectorAll(s)] };
}
const store = sub => ({ s: sub, sub(p) { return p === 'case-analysis' ? this.s : ''; }, setSub(p, n) { this.s = n; } });

async function caseList() {
  const { w, t, sent, $, $$ } = await page('manage', null);
  const names = () => $$('#caselist .nm').map(n => n.textContent.trim());
  assert.equal(names().length, 100); assert.ok(/100 of 150 shown/.test($('#caselist').textContent), 'the rest can be reached');
  t.more(); assert.equal(names().length, 150);
  t.find('needle'); assert.deepEqual(names(), ['needle'], 'the filter searches the cases that are not drawn');
  t.find('phishing'); assert.deepEqual(names(), ['Case 120'], 'the description is not on the card, but the filter finds it');
  t.find('no such'); assert.ok(/No case matches/.test($('#caselist').textContent));
  t.find('');
  // the form of a case far down the list stays in the list
  w.cdEdit('c140'); await wait(40);
  assert.ok($('#cdf-row') && names().includes('needle'), 'the open form is cut off');
  // a click on a card changes nothing; only the button sets the active case
  w.eval($$('#caselist .caseitem')[5].getAttribute('onclick')); await wait(20);
  assert.ok(!w.wasSet && !sent.length && t.sel() !== 'c5', 'a click on the card changed the active case');
  const card = $$('#caselist .caseitem')[0], other = $$('#caselist .caseitem')[5], b = c => [...c.querySelectorAll('button')].find(x => /Set as active case/.test(x.textContent));
  assert.ok(!b(card) && /Active/.test(card.textContent), 'the active case has the badge, not the button'); assert.ok(b(other));
  w.close();
}

async function address() {
  const app = store('timeline?status=pending&host=H1&q=power%20shell');
  let p = await page('analysis', app);
  assert.equal(p.t.tab(), 'timeline', 'the tab in the address opens'); await wait(30);
  assert.equal(p.w._tlf.host, 'H1'); assert.equal(p.w._tlf.q, 'power shell'); assert.equal(p.w._tlf.status.known, 0);
  assert.ok(p.$$('#tabc select').some(s => s.value === 'H1'), 'the host list shows the filter');
  p.t.setTab('evidence'); assert.equal(app.s, 'evidence');
  p.t.setTab('timeline'); assert.equal(p.t.fromParams(app.s.split('?')[1]).host, 'H1', 'the filters come back with the tab');
  await wait(40); p.t.tlSet('host', ''); await wait(350); assert.ok(!/host=/.test(app.s), 'a filter change goes to the address');
  // the dashboard address changed (a link, Back): the frame follows on entry
  app.s = 'risk'; await p.w.refreshOnEntry(); assert.equal(p.t.tab(), 'risk');
  app.s = 'no-such-tab'; await p.w.refreshOnEntry(); assert.equal(p.t.tab(), 'risk'); assert.equal(app.s, 'risk', 'an unknown name is replaced');
  p.w.close();
  const f = { status: { pending: 1, true_positive: 0, false_positive: 0, known: 1 }, artifact: 'A&b=c', host: 'h,1', sev: 'high', order: 'severity', q: '100% "x"' };
  assert.deepEqual({ ...p.t.fromParams(p.t.toParams(f)), status: { ...p.t.fromParams(p.t.toParams(f)).status } }, f, 'all filters survive the address');
  assert.equal(p.t.fromParams('sev=evil&order=x').sev, 'informational');
  p = await page('analysis', null); assert.equal(p.t.tab(), 'report', 'the page alone, without a dashboard'); p.w.close();
}

async function texts() {
  const { w, t, $, $$ } = await page('analysis', store(''));
  // a failure stays until the user closes it; a success is the small message that goes away
  t.toast('Intact could not save.', 'error'); assert.ok(/could not save/.test($('#ui-notices .error').textContent)); assert.notEqual($('#toast').textContent, 'Intact could not save.');
  t.toast('Saved.'); assert.equal($('#toast').textContent, 'Saved.');
  assert.ok($$('.tabs .tab').some(x => /^Timeline\s*\(1,234\)$/.test(x.textContent.trim())), 'the counts are in the tab names');
  // Mode and AI budget: shown on Configuration, changed only in the Edit form
  t.setTab('config'); await wait(30);
  assert.ok(/Mode: Threat Hunting/.test($('#tabc').textContent) && /AI budget: \$5\.00/.test($('#tabc').textContent));
  const cfg = await t.railCfg(); assert.ok(cfg.min_severity && !('case_mode' in cfg) && !('ai_budget_usd' in cfg), 'a Refusion must not set them back');
  // the log: a heading for each day, the newest 100 rows, the rest behind the button
  const rows = Array.from({ length: 250 }, (_, i) => ({ ts: `2026-01-0${1 + Math.floor(i / 50)}T10:00:00Z`, action: 'Did ' + i }));
  const box = w.document.createElement('div'); box.innerHTML = t.logHtml(rows);
  assert.ok(/newest 100 of 250/.test(box.textContent) && /Did 249/.test(box.textContent) && !/Did 149/.test(box.textContent));
  assert.equal((box.textContent.match(/2026-01-0\d/g) || []).join(), '2026-01-04,2026-01-05');
  // the machines that the answers mark as compromised come first
  const lines = t.pilot.importLines({ answered: 2, rows: 3, compromised_hosts: ['WS1', 'WS2'], kept_yours: 1 });
  assert.equal(lines[0], 'Intact marks these machines as compromised: WS1, WS2'); assert.equal(lines.length, 4);
  w.close();
}

(async () => {
  for (const f of [caseList, address, texts]) { await f(); console.log('ok', f.name); }
  process.exit(0);                     // the page's timers would keep node running
})().catch(e => { console.error(e); process.exit(1); });
