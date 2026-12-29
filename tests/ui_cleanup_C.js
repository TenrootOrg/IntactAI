// The five automation pages and Downloads after the UI cleanup of 2026-12-29: the real
// partials, page code and Alpine in jsdom, with a server that only records.
//   NODE_PATH=<dir with jsdom>/node_modules node tests/ui_cleanup_C.js <repo root>
const fs = require('fs'), path = require('path'), assert = require('assert');
const { JSDOM, VirtualConsole } = require('jsdom');
const { fakeClientsApi } = require('./fake_clients_api.js');
const HTML = path.join(process.argv[2], 'modules/nginx/html');
const read = f => fs.readFileSync(path.join(HTML, f), 'utf8');
const PAGES = ['velociraptor', 'timesketch', 'memory', 'aws', 'azure', 'downloads'];
const sleep = ms => new Promise(r => setTimeout(r, ms * 2));
// The tab transitions are timers: on a busy computer they take longer than a fixed wait.
const until = async f => { for (let i = 0; i < 150 && !f(); i++) await sleep(20); return f(); };
const plain = v => JSON.parse(JSON.stringify(v));

const BP = { items: [], blueprints: ['bp1', 'aws_quick_triage', 'azure_account_investigation'].map(id => (
  { id, name: 'Quick', description: 'd', artifacts: ['A.One'], is_default: true, blueprint_type: 'agentic', min_severity: 'low',
    settings: { timeout: 3600, cpu_limit: 50, hunt_expiry: 120, kape_target: '_KapeTriage', plaso_parser: 'win7', max_events_per_region: 500, plugin_set: ['*'] } })) };
const CLIENTS = fakeClientsApi([
  { client_id: 'C.1', hostname: 'PC-1', os: 'windows', labels: ['lab'], last_seen_at: Date.now() * 1000 },
  { client_id: 'C.2', hostname: 'PC-2', os: 'linux', labels: [], last_seen_at: 1 }]).fetch;

async function open(hash, opts = {}) {
  const errors = [], sent = [];
  const vc = new VirtualConsole();
  vc.on('jsdomError', e => errors.push('jsdom: ' + (e.detail && e.detail.message || e.message)));
  vc.on('warn', (...a) => { if (/Alpine/.test(String(a[0]))) errors.push(a.map(String).join(' ')); });
  const dom = new JSDOM(`<!doctype html><body x-data>${PAGES.map(p => read(`partials/${p}.html`)).join('')}</body>`,
    { runScripts: 'dangerously', pretendToBeVisual: true, virtualConsole: vc, url: 'https://intact.local/' + hash });
  const w = dom.window;
  const asked = [];
  w.confirm = q => { asked.push(q); return opts.answer !== false; };          // uiAsk falls back to it: jsdom has no showModal
  w.alert = m => errors.push('alert: ' + m);
  w.DataTransfer = undefined;
  w.fetch = async (p, o) => {
    const method = (o && o.method) || 'GET', url = String(p);
    if (method !== 'GET') {
      const b = o.body;
      sent.push({ url, body: typeof b === 'string' ? JSON.parse(b) : b ? [...b.entries()].map(([k, v]) => [k, v.name || v]) : null });
      const r = (opts.reply || {})[url] || { status: 200, body: { run_id: 'r1', success: true } };
      return { ok: r.status < 400, status: r.status, json: async () => r.body, text: async () => JSON.stringify(r.body) };
    }
    if (/^\/api\/clients/.test(url)) return CLIENTS(url);
    const body = /blueprints/.test(url) ? BP
      : url === '/api/aws/status' ? opts.aws || { status: 'ready', sigma_rules: { available: true }, aws_credentials: { configured: true, regions: ['eu-west-1'], time_window: { hours: 168 } } }
      : url === '/api/velociraptor/labels' ? { labels: ['lab'] }
      : url === '/api/azure/status' ? { status: 'ready', sigma_rules: { available: true }, azure_credentials: { configured: true } }
      : url === '/api/memory/dumps' ? { dumps: [{ name: '<b>x</b>.raw', size_bytes: 2147483648, added_at: '2026-12-01_101112', source: 'upload', also_arrived: 1, origin: { client_name: 'PC-9' } }] }
      : url === '/api/memory/symbols' ? { packs: [{ name: 'windows.zip', tables: 1200, dated: '2019-10-16', size: 881000000, added: '2026-12-01' }], kernels: 12, index: {} }
      : {};
    return { ok: true, status: 200, json: async () => plain(body), text: async () => JSON.stringify(body) };
  };
  w.eval(`window.tus = {}; window.VeloOrg = { list: async () => [{ id: 'root' }], get: () => 'root' };
          window.ActiveCase = { get: () => 'c1', listCases: async () => [{ case_id: 'c1', id: 'c1', name: 'Case one' }] };`);
  const scripts = ['js/stores/app.js', 'js/stores/services.js', 'js/velociraptor.js', 'js/blueprints.js', 'js/utils/client-manager.js',
    'js/blueprints-forensics.js', 'js/upload.js', 'js/timesketch.js', 'js/components/dialogs.js', 'js/components/tab-reset.js',
    'js/memory.js', 'js/components/downloads.js', 'vendor/flatpickr/flatpickr.min.js', 'js/components/cloud-datepickers.js'];
  // One eval: top-level let/const are then shared, as between the script tags of a page.
  w.eval(scripts.map(read).join('\n;\n') + `
    ;TusUploader = class { constructor(o) { this.o = o; (window.tusSent = window.tusSent || []).push(this); } upload(f) { this.file = f.name; } };
    window._load = () => { forensicsClientManager.load(); };`);
  w.document.addEventListener('alpine:init', () => w.Alpine.store('workflows', { runs: [], load() {}, enter() {} }));
  w.eval(read('js/alpine.min.js'));
  const $ = s => w.document.querySelector(s);
  const visible = e => { for (let n = e; n && n.style; n = n.parentElement) if (n.style.display === 'none' || n.classList.contains('hidden')) return false; return true; };
  const tab = (page, name) => [...w.document.querySelectorAll(`[data-automation-tab="${page}"] button`)].find(b => b.textContent.trim().startsWith(name));
  const drop = (zone, files) => {
    const input = $(zone + ' input[type=file]');
    Object.defineProperty(input, 'files', { configurable: true, writable: true, value: [] });
    const e = new w.Event('drop', { bubbles: true, cancelable: true });
    e.dataTransfer = { files: files.map(n => new w.File(['x'], n)) };
    $(zone).dispatchEvent(e);
  };
  await until(() => { const e = w.document.querySelector(`[data-automation-tab="${w.location.hash.slice(1).split('/')[0]}"]`); return !e || visible(e); });
  await sleep(60);
  return { w, $, sent, errors, asked, visible, tab, drop, errs: () => [...w.document.querySelectorAll('.ui-error')].map(e => e.textContent) };
}

const T = {
  async 'each page starts without an error, and no browser alert is left'() {
    for (const h of ['#modules-forensics', '#modules-timesketch', '#modules-memory', '#cloud-aws', '#cloud-azure', '#downloads']) {
      const p = await open(h); assert.deepStrictEqual(p.errors, [], h);
    }
    const own = ['js/velociraptor.js', 'js/blueprints-forensics.js', 'js/timesketch.js', 'js/memory.js', 'js/utils/client-manager.js',
      'js/components/cloud-datepickers.js', 'js/components/downloads.js', 'js/components/tab-reset.js', ...PAGES.map(p => `partials/${p}.html`)];
    for (const f of own) assert.ok(!/[^\w.](alert|confirm)\(/.test(read(f)), f);
    for (const f of own) assert.ok(!/↻|⚠️|text-\[1[01]px\]|TimeSketch</.test(read(f)), f);
  },

  async 'each utility class of the pages is in the prebuilt stylesheet'() {
    const css = read('css/tailwind.css') + read('css/styles.css');
    const own = /^(js-|ts-case-sketch|velo-org-slot|tab-panel|dl-)/;
    for (const p of PAGES) {
      const names = new Set([...read(`partials/${p}.html`).matchAll(/ class="([^"]*)"/g)].flatMap(m => m[1].split(/\s+/)).filter(Boolean));
      const missing = [...names].filter(c => !own.test(c) && !css.includes('.' + c.replace(/[^\w-]/g, '\\$&')));
      assert.deepStrictEqual(missing, [], p);
    }
  },

  async 'the address opens the tab, and a click writes it'() {
    let p = await open('#modules-forensics/hunt');
    assert.ok(await until(() => p.visible(p.$('#forensics-hunt-scope'))), 'the Hunt tab is open');
    p.tab('modules-forensics', 'Import results').click(); await sleep(20);
    assert.strictEqual(p.w.location.hash, '#modules-forensics/import');
    assert.ok(await until(() => p.visible(p.$('#offline-dropzone')) && !p.visible(p.$('#forensics-start-btn'))));
    p = await open('#modules-forensics/nonsense');
    assert.strictEqual(p.w.location.hash, '#modules-forensics/collection', 'an unknown name opens the first tab');
    p = await open('#modules-timesketch/upload');
    assert.ok(await until(() => p.visible(p.$('#ts-upload-btn')) && !p.visible(p.$('#ts-start-btn'))));
    p.tab('modules-timesketch', 'Collect').click(); await sleep(20);
    assert.strictEqual(p.w.location.hash, '#modules-timesketch/automation');
    p = await open('#modules-memory/symbols');
    assert.ok(await until(() => p.visible(p.$('#memory-sym-dropzone'))));
    p.tab('modules-memory', 'Copy from').click(); await sleep(20);
    assert.strictEqual(p.w.location.hash, '#modules-memory/adopt');
    p = await open('#cloud-azure/offline');
    assert.ok(await until(() => p.visible(p.$('#azure-dropzone')) && !p.visible(p.$('#azure-start-btn'))));
    p.tab('cloud-azure', 'Online').click(); await sleep(20);
    assert.strictEqual(p.w.location.hash, '#cloud-azure/online');
  },

  async 'a hunt starts on the fleet only after a clear selection and a yes'() {
    const p = await open('#modules-forensics/hunt', { answer: true });
    p.w._load(); await sleep(60);
    p.$('#forensics-blueprint-select').innerHTML = '<option value="bp1">Quick</option>';
    p.$('#forensics-blueprint-select').value = 'bp1';
    const go = async () => { p.$('#forensics-start-btn').click(); await sleep(40); };
    await go();
    assert.deepStrictEqual([p.sent.length, p.asked.length], [0, 0], 'nothing selected: no start and no question');
    assert.match(p.errs().join(), /Select a scope/);
    p.$('input[name="forensics-hunt-scope"][value="label"]').click(); await go();
    assert.deepStrictEqual([p.sent.length, p.asked.length], [0, 0], '"By label" without a label does not start');
    assert.match(p.errs().join(), /at least one label/);
    p.$('#forensics-hunt-labels-btn').click();
    p.$('#forensics-hunt-labels-menu input').click(); await go();
    assert.deepStrictEqual(p.sent.map(s => s.body.include_labels), [['lab']], JSON.stringify(p.sent));
    // The label stays selected in the list, but "Entire fleet" is the scope now.
    p.$('input[name="forensics-hunt-scope"][value="fleet"]').click(); await go();
    assert.strictEqual(p.asked.length, 1); assert.match(p.asked[0], /ENTIRE FLEET \(2 machines\)/);
    assert.deepStrictEqual(p.sent[1].body.include_labels, []);
    const no = await open('#modules-forensics/hunt', { answer: false });
    no.$('#forensics-blueprint-select').innerHTML = '<option value="bp1">Quick</option>';
    no.$('input[name="forensics-hunt-scope"][value="fleet"]').click();
    no.$('#forensics-start-btn').click(); await sleep(40);
    assert.deepStrictEqual([no.asked.length, no.sent.length], [1, 0], 'Cancel does not start');
  },

  async 'the scope of a hunt is empty again when the user comes back'() {
    const p = await open('#modules-forensics/hunt');
    p.$('input[name="forensics-hunt-scope"][value="fleet"]').click();
    p.w.Alpine.store('app').switchTab('downloads'); await sleep(20);
    p.w.Alpine.store('app').switchTab('modules-forensics'); await sleep(60);
    assert.ok(![...p.w.document.querySelectorAll('input[name="forensics-hunt-scope"]')].some(r => r.checked));
  },

  async 'an error in "Advanced settings" opens the section'() {
    const p = await open('#modules-forensics/collection');
    p.w._load(); await sleep(60);
    p.$('#forensics-blueprint-select').innerHTML = '<option value="bp1">Quick</option>';
    p.$('#forensics-client-list input[type=checkbox][data-hostname="PC-1"], #forensics-client-list input[value="C.1"]').click();
    p.$('#forensics-bp-cpu').value = '500';
    p.$('#forensics-start-btn').click(); await sleep(40);
    assert.ok(p.$('#forensics-bp-cpu').closest('details').open); assert.match(p.errs().join(), /CPU/);
    assert.strictEqual(p.sent.length, 0);
  },

  async 'AWS and Azure send the same scan request'() {
    let p = await open('#cloud-aws'); await sleep(80);
    p.$('#aws-start-btn').click(); await sleep(40);
    let b = p.sent[0].body;
    assert.strictEqual(p.sent[0].url, '/api/aws/scan');
    assert.deepStrictEqual(Object.keys(b).sort(), ['blueprint', 'cloudtrail_mode', 'enable_llm', 'max_events_per_region', 'min_severity', 'regions',
      'scope_mode', 'target_principals', 'time_filter', 'time_window']);
    assert.deepStrictEqual([b.scope_mode, b.regions, b.min_severity, b.max_events_per_region, b.time_window, b.enable_llm],
      ['account_wide', ['eu-west-1'], 'low', 500, { hours: 168 }, false]);
    p = await open('#cloud-aws'); await sleep(80);
    p.$('input[name="aws-scope"][value="targeted"]').click();
    p.$('#aws-regions-dd button').click(); await sleep(20);
    p.$('#aws-start-btn').click(); await sleep(40);
    assert.strictEqual(p.sent.length, 0); assert.match(p.errs().join(), /at least one region/);

    p = await open('#cloud-azure'); await sleep(80);
    p.$('#azure-start-btn').click(); await sleep(40);
    assert.strictEqual(p.sent.length, 0); assert.match(p.errs().join(), /Enter a user or an IP/);
    p.$('input[name="azure-scope"][value="tenant_wide"]').click();
    p.$('#azure-start-btn').click(); await sleep(40);
    b = p.sent[0].body;
    assert.deepStrictEqual(Object.keys(b).sort(), ['blueprint', 'enable_llm', 'min_severity', 'pivot_mode', 'scope_mode', 'target_ips', 'target_users',
      'time_filter', 'ual_mode']);
    assert.deepStrictEqual([b.scope_mode, b.ual_mode, b.pivot_mode, b.target_users, b.min_severity], ['tenant_wide', 'full', false, [], 'low']);
  },

  async 'a refused scan stays on the page, with the reason above the button'() {
    const p = await open('#cloud-aws', { reply: { '/api/aws/scan': { status: 500, body: { error: 'no account.' } } } }); await sleep(80);
    p.$('#aws-start-btn').click(); await sleep(40);
    assert.deepStrictEqual(p.errs(), ['Intact could not start the scan. no account. Try again.']);
    assert.strictEqual(p.w.Alpine.store('app').currentTab, 'cloud-aws');
  },

  async 'the setup line shows only the step that is missing'() {
    const p = await open('#cloud-aws', { aws: { status: 'ready', sigma_rules: { available: true }, aws_credentials: { configured: false } } }); await sleep(80);
    const f = p.w.eval('cloudSetupNote');
    assert.strictEqual(f(null, 'AWS'), '');
    assert.strictEqual(f({ status: 'ready', sigma_rules: { available: true }, aws_credentials: { configured: true } }, 'AWS'), '');
    assert.match(f({ status: 'partial', sigma_rules: { available: false }, aws_credentials: { configured: true } }, 'AWS'), /SIGMA rules.*install\.sh/);
    assert.match(f({ status: 'disabled' }, 'Microsoft 365'), /not installed/);
    assert.match(f({ status: 'error', error: 'x.' }, 'AWS'), /could not read/);
    const line = [...p.w.document.querySelectorAll('[data-automation-tab="cloud-aws"] .text-yellow-200')].find(e => /configured/.test(e.textContent));
    assert.ok(await until(() => p.visible(line))); assert.match(line.textContent, /Settings → Cloud/);
    assert.ok(p.$('#aws-start-btn').disabled);
  },

  async 'each upload area sends the dropped file to the same address as before'() {
    for (const [page, id, up, an] of [['cloud-aws', 'aws', '/api/aws/upload', '/api/aws/analyze-offline'],
                                      ['cloud-azure', 'azure', '/api/azure/upload', '/api/azure/analyze-offline']]) {
      const p = await open(`#${page}/offline`); await sleep(60);
      const btn = p.tab(page, 'Upload and analyze');
      assert.ok(btn.disabled, 'no file: no start');
      p.drop(`#${id}-dropzone`, ['notes.txt']); await sleep(20);
      assert.ok(btn.disabled); assert.match(p.errs().join(), /notes\.txt/, 'a wrong file is refused');
      p.drop(`#${id}-dropzone`, ['a.json', 'b.zip']); await sleep(20);
      assert.deepStrictEqual(p.sent, [], 'a selection does not start the upload');
      assert.strictEqual(p.$(`#${id}-dropzone-text`).textContent, 'a.json, b.zip'); assert.deepStrictEqual(p.errs(), []);
      btn.click(); await sleep(40);
      assert.deepStrictEqual(p.sent.map(s => s.url), [up, an]);
      assert.deepStrictEqual(p.sent[0].body, [['files', 'a.json'], ['files', 'b.zip']]);
      assert.strictEqual(p.sent[1].body.run_id, 'r1');
    }
    const p = await open('#modules-memory/upload'); await sleep(60);
    p.drop('#memory-dropzone', ['pc.raw']); await sleep(20);
    p.tab('modules-memory', 'Upload and analyze').click(); await sleep(40);
    assert.deepStrictEqual([p.w.tusSent[0].o.purpose, p.w.tusSent[0].file], ['memory', 'pc.raw']);
    assert.deepStrictEqual(Object.keys(p.w.tusSent[0].o.metadata).sort(), ['blueprint_id', 'case_name', 'keep_dump', 'mode']);
    p.w.tusSent[0].o.onCancel();
    p.tab('modules-memory', 'Symbol tables').click(); await sleep(40);
    p.drop('#memory-sym-dropzone', ['nt.pdb']); await sleep(20);
    p.$('#memory-sym-dropzone').parentNode.querySelector('button').click(); await sleep(20);
    assert.deepStrictEqual([p.w.tusSent[1].o.purpose, p.w.tusSent[1].file], ['memory_symbols', 'nt.pdb']);
  },

  async 'kept images and symbol packs are tables, and a file name is only text'() {
    const p = await open('#modules-memory/reuse'); await sleep(60);
    const row = p.$('[data-automation-tab="modules-memory"] tbody tr');
    assert.deepStrictEqual([...row.children].slice(0, 4).map(c => c.textContent.trim()),
      ['<b>x</b>.raw', '2.0 GB', '2026-12-01 10:11:12 UTC', 'PC-9 (uploaded)']);
    assert.match(row.title, /uploaded 2 times/);
    row.click(); await sleep(20);
    p.tab('modules-memory', 'Analyze image').click(); await sleep(40);
    assert.strictEqual(p.sent[0].body.dump_path, '<b>x</b>.raw');
  },
};

(async () => {
  let bad = 0;
  for (const [name, f] of Object.entries(T)) {
    try { await f(); console.log('ok   ' + name); } catch (e) { bad++; console.log('FAIL ' + name + '\n' + (e.stack || e).toString().split('\n').slice(0, 14).join('\n')); }
  }
  process.exit(bad ? 1 : 0);
})();
