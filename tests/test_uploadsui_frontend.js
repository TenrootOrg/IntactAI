// Runs the REAL upload.js / blueprints-forensics.js / reset functions against
// fake pages and checks the busy flags and buttons come back after a System
// guard block, a Stop and a success. `node <file> <root>`
const fs = require('fs'), path = require('path'), assert = require('assert');
const root = process.argv[2];
const read = rel => fs.readFileSync(path.join(root, 'modules/nginx/html', rel), 'utf8');

// Pull one top-level `function name(...) {...}` out of a page script.
function fnSrc(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} not found`);
  const end = src.indexOf('\n}\n', start);
  return src.slice(start, end + 2);
}

function fakeEl(id) {
  const cls = new Set();
  return { id, disabled: false, value: 'x', textContent: '', style: { width: '40%' },
    classList: { add: (...c) => c.forEach(x => cls.add(x)), remove: (...c) => c.forEach(x => cls.delete(x)), has: c => cls.has(c) } };
}

function loadUploader(blockResult) {
  let last = null, lastXhr = null;
  // The one-request path (every page but the upgrade package): its XHR and the pre-check fetch.
  class FakeXHR {
    constructor() { this.upload = {}; this.headers = {}; this.sent = null; this.aborted = false; lastXhr = this; }
    open(method, url) { this.url = url; }
    setRequestHeader(k, v) { this.headers[k] = v; }
    send(body) { this.sent = body; }
    abort() { this.aborted = true; if (this.onabort) this.onabort(); }
  }
  const fetch = async () => ({ ok: true, status: 200, json: async () => ({}) });
  class FakeUpload {
    constructor(file, opts) { this.opts = opts; this.url = ''; this.aborted = null; last = this; }
    findPreviousUploads() { return Promise.resolve([]); }
    start() {}
    abort(del) { this.aborted = del; }
  }
  const win = { ActiveCase: { blockIfSystem: async () => blockResult, get: () => 'c1' } };
  const ctx = { tus: { Upload: FakeUpload }, window: win, document: { getElementById: () => null }, console: { log() {}, error() {} },
                location: {}, crypto: require('crypto').webcrypto,   // a browser always has it; node 18 has no global
                XMLHttpRequest: FakeXHR, fetch };
  const names = Object.keys(ctx);
  new Function(...names, read('js/upload.js'))(...names.map(n => ctx[n]));
  return { TusUploader: win.TusUploader, lastUpload: () => last, lastXhr: () => lastXhr };
}

const tick = () => new Promise(r => setTimeout(r, 0));

(async () => {
  // 1. System guard block calls onCancel (memory clears `uploading`)
  {
    const { TusUploader } = loadUploader(true);
    let cancelled = 0;
    new TusUploader({ purpose: 'memory', onCancel: () => cancelled++ }).upload({ name: 'a.raw' });
    await tick();
    assert.strictEqual(cancelled, 1, 'a blocked upload must fire onCancel');
  }
  // 2. tus (the upgrade package only): registered as soon as tusd gives the url; Stop aborts and fires onCancel
  {
    const { TusUploader, lastUpload } = loadUploader(false);
    let cancelled = 0;
    new TusUploader({ purpose: 'upgrade_package', onCancel: () => cancelled++ }).upload({ name: 'a.tar' });
    await tick();
    const up = lastUpload();
    up.url = 'https://x/api/uploads/abc123';
    up.opts.onUploadUrlAvailable();
    assert.ok(TusUploader._active.has('abc123'), 'registered before the first progress event');
    assert.ok(TusUploader.abortUpload('abc123'));
    assert.strictEqual(up.aborted, true);
    assert.strictEqual(cancelled, 1, 'Stop must fire onCancel');
    assert.ok(!TusUploader._active.has('abc123'));
  }
  // 2b. one request (every other page): registered before the first byte, the body sent only
  //     once the server said yes, and Stop aborts it and fires onCancel
  {
    const { TusUploader, lastXhr } = loadUploader(false);
    let cancelled = 0;
    new TusUploader({ purpose: 'memory', onCancel: () => cancelled++ }).upload({ name: 'a.raw', size: 10 });
    for (let i = 0; i < 5; i++) await tick();
    const x = lastXhr();
    assert.ok(x, 'a memory upload goes in one request');
    const id = x.headers['X-Upload-Id'];
    assert.ok(id && TusUploader._active.has(id), 'registered before the first byte');
    assert.strictEqual(x.url, '/api/upload-direct');
    assert.ok(x.sent, 'the body is sent once the server said yes');
    assert.ok(TusUploader.abortUpload(id));
    assert.strictEqual(x.aborted, true);
    assert.strictEqual(cancelled, 1, 'Stop must fire onCancel');
    assert.ok(!TusUploader._active.has(id));
  }
  // 3. memory store: its uploaders wire onCancel to the busy flags
  {
    const mem = read('js/memory.js');
    assert.match(mem, /onCancel: \(\) => \{ this\.symUploading = false;/);
    assert.match(mem, /onCancel: \(\) => \{ this\.uploading = false; \}/);
  }
  // 4. Timesketch reset re-enables the Upload button
  {
    const els = {};
    ['ts-upload-label', 'ts-dropzone-text', 'ts-kape-file', 'ts-upload-btn'].forEach(id => els[id] = fakeEl(id));
    els['ts-upload-btn'].disabled = true;
    els['ts-upload-btn'].classList.add('opacity-50', 'cursor-not-allowed');
    new Function('document', 'let tsSelectedFile = {};' + fnSrc(read('js/timesketch.js'), 'resetTimesketchUpload') + '; resetTimesketchUpload();')
      ({ getElementById: id => els[id] || null });
    const b = els['ts-upload-btn'];
    assert.strictEqual(b.disabled, false, 'Upload button re-enabled');
    assert.ok(!b.classList.has('opacity-50') && !b.classList.has('cursor-not-allowed'));
  }
  // 5. Velociraptor reset gives the button its text back, on ids the partial actually has
  {
    const part = read('partials/velociraptor.html');
    const ids = ['offline-import-label', 'offline-import-btn', 'offline-dropzone-text', 'offline-import-file'];
    ids.forEach(id => assert.ok(part.includes(`id="${id}"`), `partial has #${id}`));
    const els = {}; ids.forEach(id => els[id] = fakeEl(id));
    els['offline-import-btn'].disabled = true;
    new Function('document', 'let selectedImportFile = {};' + fnSrc(read('js/velociraptor.js'), 'resetOfflineImport') + '; resetOfflineImport();')
      ({ getElementById: id => els[id] || null });
    assert.strictEqual(els['offline-import-label'].textContent, 'Import results');
    assert.strictEqual(els['offline-import-btn'].disabled, false);
  }
  // 6. Forensics Start: mode comes from the argument, double-click sends one request
  {
    const els = {};
    const el = (id, extra = {}) => (els[id] = Object.assign({ id, value: '', textContent: '', innerHTML: '', className: '',
      disabled: false, classList: { add() {}, remove() {} }, checked: false }, extra));
    el('forensics-blueprint-select', { value: 'bp1' });
    // Tabs styled the "wrong" way round: the mode must not come from CSS.
    el('forensics-mode-ai', { className: 'border-blue-500' });
    el('forensics-mode-raw', { className: 'border-purple-500' });
    el('forensics-start-btn');
    ['forensics-bp-expiry', 'forensics-bp-timeout', 'forensics-bp-cpu', 'forensics-artifact-count', 'forensics-blueprint-info',
     'forensics-bp-description', 'forensics-status', 'forensics-per-artifact-toggle'].forEach(id => el(id));
    el('forensics-collection-time', { value: '30' });
    const sent = [];
    let release;
    const gate = new Promise(r => { release = r; });
    const blueprint = { id: 'bp1', name: 'Q', artifacts: ['A.B'], settings: { hunt_expiry: 720, timeout: 3600, cpu_limit: 50 } };
    const ctx = {
      document: { getElementById: id => els[id] || null, querySelectorAll: () => [], addEventListener() {},
                  querySelector: s => (/forensics-hunt-scope/.test(s) ? { value: 'fleet' } : null) },   // the user selected Entire fleet
      uiAsk: async () => true, uiNotice() {}, uiFieldError() {}, uiFormError() {}, uiSettingError() {}, uiClearErrors() {},
      ClientManager: class { getSelected() { return ['C.1']; } confirmMany() { return true; } load() { return Promise.resolve(); } },
      getBlueprintById: async () => blueprint, loadBlueprints: async () => [blueprint],
      fetch: async (url) => { sent.push(url); await gate; return { ok: true, json: async () => ({ run_id: 'r1' }) }; },
      setTimeout: () => 0, window: { addEventListener() {} }, Alpine: undefined, console,
      escapeHtml: s => String(s),   // the page's global from js/stores/app.js (loaded first by index.html)
    };
    const names = Object.keys(ctx);
    const api = new Function(...names, read('js/blueprints-forensics.js') + '; return { startForensicsCollection };')(...names.map(n => ctx[n]));
    const a = api.startForensicsCollection('ai');
    const b = api.startForensicsCollection('ai');
    assert.strictEqual(els['forensics-start-btn'].disabled, true, 'button disabled while starting');
    await tick(); await tick();
    release(); await a; await b;
    assert.deepStrictEqual(sent, ['/api/agentic/run'], 'one collection, from the argument not the CSS');
    assert.strictEqual(els['forensics-start-btn'].disabled, false, 'button back after the request');
    await api.startForensicsCollection('raw');
    assert.deepStrictEqual(sent, ['/api/agentic/run', '/api/velociraptor/bestpractice']);
    assert.match(read('partials/velociraptor.html'), /id="forensics-start-btn" @click="startForensicsCollection\(forensicsMode\)"/);
  }
  console.log('uploadsui frontend: all checks pass');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
