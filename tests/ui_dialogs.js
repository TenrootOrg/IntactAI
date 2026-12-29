// The shared question window, message box and form errors (js/components/dialogs.js).
//   node tests/ui_dialogs.js [repo-root]
const fs = require('fs'), path = require('path'), assert = require('assert');
const { JSDOM } = require('jsdom');
const src = fs.readFileSync(path.join(process.argv[2] || path.join(__dirname, '..'), 'modules/nginx/html/js/components/dialogs.js'), 'utf8');
const dom = new JSDOM('<form><input id="n"><div id="row"><button>Save</button></div></form>', { runScripts: 'outside-only' }), w = dom.window, d = w.document;
if (w.HTMLDialogElement) w.HTMLDialogElement.prototype.showModal = undefined;
w.eval(src);
const tick = () => new Promise(r => setTimeout(r, 5));
(async () => {
  w.confirm = () => false; assert.strictEqual(await w.uiAsk('Delete?'), false, 'no <dialog>: the browser window decides');
  // jsdom has no showModal: give it one, then click the buttons.
  const D = w.HTMLDialogElement || (w.HTMLDialogElement = w.HTMLUnknownElement);
  D.prototype.showModal = function () { this.shown = true; }; D.prototype.close = function () { this.dispatchEvent(new w.Event('close')); };
  const ask = async (label, o) => { const p = w.uiAsk('Delete <b>x</b>?\n\nYou cannot get it back.', o); await tick(); const box = d.querySelector('.ui-ask'); assert.ok(box.shown); const t = box.querySelector('h2').textContent;
    [...box.querySelectorAll('button')].find(b => b.textContent === label).click(); assert.ok(!d.querySelector('.ui-ask')); return [await p, t]; };
  assert.deepStrictEqual(await ask('Delete', { ok: 'Delete', danger: true }), [true, 'Delete <b>x</b>?'], 'text is not HTML');
  assert.strictEqual((await ask('Cancel', { ok: 'Delete' }))[0], false);
  const p = w.uiAsk('Delete?', { ok: 'Delete', danger: true }); await tick(); assert.strictEqual(d.activeElement.textContent, 'Cancel', 'Enter must not delete'); d.querySelector('.ui-ask').close(); assert.strictEqual(await p, false, 'Escape = no');
  // Escape while the question is open does not reach the form below it, also when the focus is on the page.
  let below = 0; d.addEventListener('keydown', () => below++); const esc = () => d.body.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  const q = w.uiAsk('Close?'); await tick(); esc(); assert.strictEqual(below, 0); d.querySelector('.ui-ask').close(); await q; esc(); assert.strictEqual(below, 1);
  w.uiNotice('Failed.', 'error'); w.uiNotice('Failed.', 'error'); assert.strictEqual(d.querySelectorAll('.ui-notice').length, 1, 'the same error one time');
  w.dispatchEvent(new w.CustomEvent('show-toast', { detail: { type: 'warning', title: 'T', message: 'M' } })); assert.strictEqual(d.querySelectorAll('.ui-notice').length, 2);
  d.querySelector('.ui-notice.error button').click(); assert.ok(!d.querySelector('.ui-notice.error'));
  const n = d.getElementById('n'); w.uiFieldError(n, 'Enter a name.'); w.uiFieldError(n, 'Enter a name.');
  assert.strictEqual(d.querySelectorAll('.ui-error').length, 1); assert.strictEqual(d.activeElement, n); assert.strictEqual(n.getAttribute('aria-invalid'), 'true');
  n.dispatchEvent(new w.Event('input')); assert.ok(!d.querySelector('.ui-error') && !n.hasAttribute('aria-invalid'), 'typing removes the error');
  w.uiFormError(d.getElementById('row'), 'Not saved.'); assert.strictEqual(d.getElementById('row').previousElementSibling.textContent, 'Not saved.');
  w.uiClearErrors(d); assert.ok(!d.querySelector('.ui-error'));
  console.log('ok'); process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
