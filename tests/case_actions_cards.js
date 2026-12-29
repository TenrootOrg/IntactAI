// The chat's action cards (services/fusion/actions.py): a proposed change under its
// answer, Apply / Reject while it waits, Undo once applied (not for a collection or
// hunt), Apply all, the follow-up hosts as a question typed in, never sent.
//
// Evaluates the REAL function bodies out of cases.html (as case_chat_threads.js).
//   node tests/case_actions_cards.js [repo-root]
const fs = require('fs');
const path = require('path');
const ROOT = process.argv[2] || path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'modules/nginx/html/cases.html'), 'utf8');

function grab(name){
  let i = html.indexOf('async function ' + name + '(');
  i = i >= 0 ? i : html.indexOf('function ' + name + '(');
  if (i < 0) throw new Error('not found: ' + name);
  let d = 0, started = false;
  for (let j = i; j < html.length; j++){
    if (html[j] === '{'){ d++; started = true; }
    else if (html[j] === '}'){ d--; if (started && d === 0) return html.slice(i, j+1); }
  }
  throw new Error('unbalanced: ' + name);
}

// ---- page stubs ------------------------------------------------------------
let els = {};
const el = () => ({value:'', innerHTML:'', textContent:'', disabled:false, placeholder:'', style:{},
                   scrollTop:0, scrollHeight:100, clientHeight:100, focused:false, focus(){ this.focused = true; }});
const $ = (sel) => els[sel] || (els[sel] = el());
const escape = s => String(s||''), mdToHtml = s => String(s||'');
let toasts = []; const toast = m => toasts.push(m);
let chatHist = [], _chatCase = 'c1', _chatThreads = [], _chatMe = 'ana', _chatSel = 'ana';
const EARLIER_CHAT = '__earlier__';
let posts = [], replies = [];
globalThis.fetch = (url, o) => {
  posts.push({url, body: JSON.parse(o.body || '{}')});
  const r = replies.shift() || {ok: true, d: {}};
  return Promise.resolve({ok: r.ok, status: r.ok ? 200 : 409, json: () => Promise.resolve(r.d)});
};
let apiImpl = () => Promise.resolve({actions: []});
const api = (p) => apiImpl(p);
const uiAsk = () => Promise.resolve(true), ICON = {clip: ''};
let _acts = {}, _actsCase = null, _actFollow = {}, _actBusy = {};
for (const f of ['esc', 'jsa', '_hhmm', '_chatThread', 'drawMsgs', 'loadActs', '_actCanWrite', '_actState',
                 '_actCard', '_actCards', '_actPost', 'actDecide', 'actApplyAll', 'actAskAbout'])
  eval(grab(f));
eval(grab('actUndo').replace(/^(async )?/, 'async '));

let fail = 0;
const check = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log((ok ? '  PASS  ' : '  FAIL  ') + label);
  if (!ok){ fail++; console.log('        got : ' + JSON.stringify(got)); console.log('        want: ' + JSON.stringify(want)); }
};
const has = (s, sub) => String(s).indexOf(sub) >= 0;
const card = (id, over) => Object.assign({id, action: 'set_host_status', title: 'Mark host WS-12 compromised',
  status: 'pending', for_user: 'ana', args: {host: 'asset:endpoint:C.a', host_label: 'WS-12', status: 'compromised'},
  preview: [{label: 'Risk', before: 'high 64', after: 'critical 92'}], why: 'ransom note'}, over || {});
const mine = (canWrite) => { _chatThreads = [{user: 'ana', can_write: canWrite, messages: []}]; };

(async () => {
  mine(true);
  _acts = {a1: card('a1'), a2: card('a2', {action: 'run_hunt', title: 'Hunt <QuickWins> "fleet"'})};
  chatHist = [{role: 'user', content: 'ws-12 is compromised'}, {role: 'assistant', content: 'proposed', actions: ['a1', 'a2']}];
  drawMsgs();
  let m = $('#msgs').innerHTML;
  check('both cards under their answer, with Apply and Reject',
        [has(m, 'act-a1'), has(m, 'act-a2'), (m.match(/>Apply</g) || []).length, (m.match(/>Reject</g) || []).length], [true, true, 2, 2]);
  check('the preview and why are shown', [has(m, 'high 64 → critical 92'), has(m, 'Reason: ransom note')], [true, true]);
  check('a hunt is labelled Hunt, a change Change', [has(m, '>Hunt<'), has(m, '>Change<')], [true, true]);
  check('titles are escaped', [has(m, '&lt;QuickWins&gt;'), has(m, '<QuickWins>')], [true, false]);
  check('no Apply all when one of the two is a hunt (approved on its own)', has(m, 'Apply all'), false);
  _acts.a4 = card('a4', {title: 'Mark host FS-02 isolated'}); chatHist[1].actions.push('a4');
  drawMsgs(); m = $('#msgs').innerHTML;
  check('Apply all for two waiting changes, the hunt left out', has(m, 'Apply all (2)'), true);
  chatHist[1].actions.pop(); delete _acts.a4; drawMsgs(); m = $('#msgs').innerHTML;

  mine(false);                                       // a colleague's read-only tab
  drawMsgs(); m = $('#msgs').innerHTML;
  check('read-only: no buttons, it says it waits', [has(m, '>Apply<'), has(m, 'Waiting for the analyst'), has(m, 'Apply all')],
        [false, true, false]);
  mine(true);

  // Apply: the right URL and body, the card becomes Applied with Undo, follow-ups shown
  replies.push({ok: true, d: {action: card('a1', {status: 'applied', decided_by: 'ana',
                                                   follow_ups: [{host: 'asset:x', label: 'FS-02'}]})}});
  await actDecide('a1', 'apply');
  check('Apply posts to the action', [posts[0].url, posts[0].body], ['/api/cases/c1/actions/a1/decide', {decision: 'apply'}]);
  m = $('#msgs').innerHTML;
  check('applied, with Undo and the follow-up hosts', [has(m, 'Applied by ana'), has(m, '>Undo<'), has(m, 'FS-02'), has(m, 'Ask about them')],
        [true, true, true, true]);
  check('no Apply all once only one waits', has(m, 'Apply all'), false);

  actAskAbout('a1');
  check('Ask about them types the question in, not sent',
        [has($('#q').value, 'WS-12 is compromised'), has($('#q').value, 'FS-02'), $('#q').focused, posts.length], [true, true, true, 1]);

  // a collection or hunt has no Undo
  _acts.a2 = card('a2', {action: 'run_hunt', status: 'applied', decided_by: 'ana'});
  drawMsgs(); m = $('#msgs').innerHTML;
  check('an applied hunt has no Undo', (m.match(/>Undo</g) || []).length, 1);
  _acts.a2 = card('a2', {action: 'refusion', title: 'Refusion', status: 'applied', undoable: false, kind: 'change'});
  drawMsgs(); m = $('#msgs').innerHTML;
  check('a change the server marks not undoable has no Undo', (m.match(/>Undo</g) || []).length, 1);
  _acts.a2 = card('a2', {action: 'collect_artifact', status: 'pending', kind: 'collect'});
  drawMsgs();
  check('a collect_artifact card is labelled Collect', has($('#msgs').innerHTML, '>Collect<'), true);

  // a refused Apply: toast says why, the cards are reloaded from the server
  _acts.a3 = card('a3'); chatHist.push({role: 'assistant', content: 'x', actions: ['a3']});
  let reloaded = 0; apiImpl = () => { reloaded++; return Promise.resolve({actions: Object.values(_acts)}); };
  replies.push({ok: false, d: {error: 'this action is already applied'}});
  await actDecide('a3', 'apply');
  await new Promise(r => setTimeout(r, 0));
  check('a refused Apply says why and reloads the cards', [toasts[toasts.length - 1], reloaded],
        ['Intact could not apply the change: this action is already applied', 1]);

  // Undo
  replies.push({ok: true, d: {action: card('a1', {status: 'undone', undone_by: 'ana'})}});
  await actUndo('a1');
  check('Undo posts to undo and shows it', [posts[posts.length - 1].url, has($('#msgs').innerHTML, 'Undone by ana')],
        ['/api/cases/c1/actions/a1/undo', true]);

  // Apply all: only the waiting cards of that answer, one at a time
  _acts = {b1: card('b1'), b2: card('b2'), b3: card('b3', {status: 'rejected'}), c1: card('c1')};
  chatHist = [{role: 'assistant', content: 'a', actions: ['b1', 'b2', 'b3']}, {role: 'assistant', content: 'b', actions: ['c1']}];
  posts = [];
  replies.push({ok: true, d: {action: card('b1', {status: 'applied'})}}, {ok: true, d: {action: card('b2', {status: 'applied'})}});
  await actApplyAll('b2');
  check('Apply all applies that answer\'s waiting cards only', posts.map(p => p.url),
        ['/api/cases/c1/actions/b1/decide', '/api/cases/c1/actions/b2/decide']);

  // cards load for the case on screen only
  _chatCase = 'c2'; apiImpl = () => Promise.resolve({actions: [card('z9')]});
  const p = loadActs('c1'); await p;
  check('a slow load for another case draws nothing', _acts.z9, undefined);

  if (fail){ console.log(`\n${fail} FAILED`); process.exit(1); }
  console.log('\nok');
})().catch(e => { console.error(e); process.exit(1); });
