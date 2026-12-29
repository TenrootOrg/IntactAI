// Ids and file names from an imported case or an upload are text, also inside a click handler
// and a link: the real page and the real store in jsdom, with values that try to be code.
//   node tests/untrusted_values.js [repo-root]      (exit 77: jsdom is not installed)
const fs = require('fs'), path = require('path'), assert = require('assert/strict');
let JSDOM; try { ({ JSDOM } = require('jsdom')); } catch (e) { console.log('jsdom is not installed'); process.exit(77); }
const HTML = path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html');
const read = p => fs.readFileSync(path.join(HTML, p), 'utf8');
const html = read('cases.html'), script = html.split('<script>\n').at(-1).split('</script>')[0];
const wait = ms => new Promise(r => setTimeout(r, ms));
// One per way out of the string: a quote, an encoded quote, a backslash, a tag. The last two are ordinary ids.
const IDS = [`a');window.hit=1;//`, `b&#39;);window.hit=1;//`, `c&quot;]);window.hit=1;//`, `d\\');window.hit=1;//`,
             `e"><img src=x onerror=window.hit=1>`, `LAB\\nofl:sigma:1`, 'finding:42'];
const row = (id, x) => ({ finding_id: id, ts: '2026-01-01T00:00:00Z', host: 'H1', title: 'T', severity: 'high', artifacts: ['A'], ...x });

async function timeline() {
  const dom = new JSDOM(html, { url: 'https://example.test/cases.html?view=analysis', pretendToBeVisual: true, runScripts: 'dangerously',
    beforeParse(w) { w.ActiveCase = { get: () => 'c0', set() {}, ensureActiveCase: async () => 'c0', renderCaseSelector: async () => {} }; w.fetch = async () => ({ ok: false, status: 503, headers: { get: () => null }, json: async () => ({}), text: async () => '' }); } });
  const w = dom.window; w.HTMLElement.prototype.scrollIntoView = () => {};
  w.eval(read('js/components/dialogs.js')); w.eval(read('js/pilot.js'));
  await wait(60);
  const calls = [];
  w.record = (...a) => calls.push(a);
  w.eval(['tlValidate', 'tlValidateMany', 'openFindingDetail', 'tlToggleParts', 'tlDelete', 'evShowFor', 'evGoEvent', 'evDel']
    .map(n => `window.${n}=${n}=(...a)=>record('${n}',...a);`).join(''));
  let n = 0;
  for (const id of IDS) for (const r of [row(id), row(id, { manual: true, evidence: 2 }), row(id, { parts: [row(id), row(id + '2')] })]) {
    const box = w.document.createElement('div'); w.document.body.append(box); box.innerHTML = w.eval('_tlRow')(r);
    for (const b of box.querySelectorAll('[onclick]')) {
      calls.length = 0; b.dispatchEvent(new w.MouseEvent('click', { bubbles: false }));
      assert.equal(w.hit, undefined, 'the id ran as code: ' + b.getAttribute('onclick'));
      for (const [f, a] of calls) if (/^(tl|open|ev)/.test(f)) { n++; assert.ok(Array.isArray(a) ? a[0] === id && a[1] === id + '2' : a === id, f + ' got ' + JSON.stringify(a) + ' for ' + id); }
    }
    box.remove();
  }
  assert.ok(n >= IDS.length * 8, 'too few buttons called their function: ' + n);
  const b = w.document.createElement('div'); b.innerHTML = w.eval('_evEventLink')({ finding_id: IDS[1], finding_title: 'x' });
  w.document.body.append(b); calls.length = 0; b.querySelector('button').click();
  assert.deepEqual(calls, [['evGoEvent', IDS[1]]]); assert.equal(w.hit, undefined);
  w.close();
}

async function workflowLog() {
  const w = new JSDOM('<body></body>', { url: 'https://example.test/', runScripts: 'outside-only' }).window; let s;
  w.Alpine = { store: (n, o) => { if (o) s = o; return s || {}; } };
  w.document.addEventListener = ((add) => function (e, f, ...r) { return e === 'alpine:init' ? f() : add.call(this, e, f, ...r); })(w.document.addEventListener);
  w.eval(read('js/stores/workflows.js'));
  const f = m => { const d = w.document.createElement('div'); d.innerHTML = s.formatLogMessage(m); return d; };
  const U = '/api/velociraptor/offline/download/';
  for (const bad of [`x"onmouseover="window.hit=1`, `x'onmouseover='window.hit=1`, `x"><img/src=x/onerror=1>`, `$'"onfocus="1`]) {
    const d = f('Uploading ' + U + bad + ' now'), a = d.querySelector('a');
    assert.deepEqual([...a.attributes].map(x => x.name).sort(), ['class', 'download', 'href'], bad);
    assert.equal(a.getAttribute('href'), U + bad); assert.equal(d.querySelectorAll('*').length, 1);
    assert.equal(d.textContent, 'Uploading Download collector now');
  }
  const ok = f(`Ready: ${U}offline_1?a=1&b=2 "done" <b>`);
  assert.equal(ok.querySelector('a').getAttribute('href'), U + 'offline_1?a=1&b=2');
  assert.equal(ok.textContent, 'Ready: Download collector "done" <b>');
  assert.equal(f(`it's "plain" <i>&`).textContent, `it's "plain" <i>&`);
}
(async () => { await timeline(); await workflowLog(); console.log('ok'); process.exit(0); })().catch(e => { console.error(e.stack || e); process.exit(1); });
