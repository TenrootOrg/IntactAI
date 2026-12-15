// Settings -> Agentic -> Offline: the Model field's list, driven with the real markup and
// Alpine (QA 2026-12-15): a second click did nothing, typing did not narrow the list, and
// there was no keyboard. Checks click / re-click, filtering, arrows, Tab and Enter.
//   NODE_PATH=<dir with jsdom>/node_modules node tests/offline_model_picker.js modules/nginx/html
const fs = require('fs'), path = require('path'), assert = require('assert');
const { JSDOM, VirtualConsole } = require('jsdom');
const HTML = process.argv[2];

const src = fs.readFileSync(path.join(HTML, 'partials', 'settings.html'), 'utf8');
const start = src.indexOf('<!-- QA 2026-12-15: a click opened');
const end = src.indexOf('<p x-show="$store.settings.offlineModelsLoading"', start);
assert(start > 0 && end > start, 'the Model field markup was not found');
const block = src.slice(start, end);

const errors = [];
const vc = new VirtualConsole();
vc.on('error', e => errors.push(String(e && e.message || e)));
vc.on('jsdomError', e => errors.push('jsdom: ' + e.message));
const dom = new JSDOM(`<!doctype html><body><div id="f">${block}</div><button id="other">x</button></body>`,
                      { runScripts: 'outside-only', pretendToBeVisual: true, virtualConsole: vc });
const w = dom.window;
// jsdom has no layout (every size is 0), and Alpine's @click.away skips elements of
// size 0 as hidden: give them a size, as a browser would.
for (const k of ['offsetWidth', 'offsetHeight'])
  Object.defineProperty(w.HTMLElement.prototype, k, { get() { return 100; } });
let loads = 0;
w.document.addEventListener('alpine:init', () => {
  w.Alpine.store('settings', {
    config: { agentic: { offline_llm: { provider: 'openai-compatible', model: 'llama3.3:70b' } } },
    offlineModels: [{ id: 'intact-test-model' }, { id: 'qwen-tiny' }],
    loadOfflineModels() { loads++; },
  });
});
w.eval(fs.readFileSync(path.join(HTML, 'js', 'alpine.min.js'), 'utf8'));

// x-show with x-transition hides/shows over a few animation frames.
const tick = () => new Promise(r => setTimeout(r, 200));
const input = () => w.document.querySelector('#f input');
const box = () => input().nextElementSibling;
const shown = () => box().style.display !== 'none';
const items = () => [...box().querySelectorAll('div[x-text]')].map(d => d.textContent);
const model = () => w.Alpine.store('settings').config.agentic.offline_llm.model;
const fire = (type, init = {}) => input().dispatchEvent(
  type === 'keydown' ? new w.KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...init })
                     : new w.Event(type, { bubbles: true }));
const type = async text => { input().value = text; fire('input'); await tick(); };
const away = async () => { w.document.getElementById('other').dispatchEvent(new w.MouseEvent('click', { bubbles: true })); await tick(); };

(async () => {
  await tick();
  // 1. A click opens the list, with every model (the field holds a name not on the server).
  fire('focus'); fire('click'); await tick();
  assert(shown(), 'the first click opens the list');
  assert.deepStrictEqual(items(), ['intact-test-model', 'qwen-tiny'], 'every model is offered');

  // 2. Picking with the mouse closes it; clicking the (still focused) field opens it again.
  box().querySelectorAll('div[x-text]')[1].dispatchEvent(new w.MouseEvent('mousedown', { bubbles: true, cancelable: true }));
  await tick();
  assert.strictEqual(model(), 'qwen-tiny'); assert(!shown(), 'a pick closes the list');
  fire('click'); await tick();
  assert(shown(), 'a second click on the same field opens the list again (the bug)');

  // 3. Typing narrows the list; Tab completes to the match.
  await type('qw');
  assert.deepStrictEqual(items(), ['qwen-tiny'], 'typing narrows the list');
  fire('keydown', { key: 'Tab' }); await tick();
  assert.strictEqual(model(), 'qwen-tiny', 'Tab completes to the match'); assert(!shown());

  // 4. Arrows move the highlight, Enter picks it.
  await type('');
  fire('keydown', { key: 'ArrowDown' }); await tick();
  fire('keydown', { key: 'Enter' }); await tick();
  assert.strictEqual(model(), 'qwen-tiny', 'Down then Enter picks the second model');
  await type('intact');
  fire('keydown', { key: 'Enter' }); await tick();
  assert.strictEqual(model(), 'intact-test-model', 'Enter picks the top match');

  // 5. A name the server does not have can still be typed; Tab then keeps it.
  await type('my-own-model');
  assert(!shown(), 'nothing matches: no list'); assert.deepStrictEqual(items(), []);
  fire('keydown', { key: 'Tab' }); await tick();
  assert.strictEqual(model(), 'my-own-model', 'a typed name is kept');

  // 6. Escape and a click elsewhere close it.
  await type(''); assert(shown());
  fire('keydown', { key: 'Escape' }); await tick(); assert(!shown(), 'Escape closes');
  fire('click'); await tick(); assert(shown());
  await away(); assert(!shown(), 'a click elsewhere closes');

  assert.deepStrictEqual(errors, [], 'no page errors');
  console.log('offline model picker: all checks passed');
  process.exit(0);
})().catch(e => { console.error(e.stack || e); process.exit(1); });
