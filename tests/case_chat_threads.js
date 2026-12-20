// Several analysts on one case: the chat's tabs (one per analyst), read-only
// colleagues' tabs with "Copy question to my chat", "X is asking…", the live
// poll's redraw that never touches the input, and "Also here".
//
// Evaluates the REAL function bodies out of cases.html (as chat_inflight_turn.js).
//   node tests/case_chat_threads.js [repo-root]
const fs = require('fs');
const path = require('path');
const ROOT = process.argv[2] || path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'modules/nginx/html/cases.html'), 'utf8');

function grab(name){
  const i = html.indexOf('function ' + name + '(');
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
const el = () => ({value:'', innerHTML:'', textContent:'', disabled:false, placeholder:'',
                   style:{}, dataset:{}, scrollTop:0, scrollHeight:100, clientHeight:100,
                   focused:false, focus(){ this.focused = true; }, addEventListener(){}});
const $ = (sel) => els[sel] || (els[sel] = el());
const document = {getElementById: (id) => $('#' + id)};
const escape = s => String(s||''), mdToHtml = s => String(s||'');
let toasts = []; const toast = m => toasts.push(m);
let chatHist = [], _pendingQ = null, _asking = false, _askCase = null, _chatCase = 'c1';
let _chatThreads = [], _chatMe = '', _chatSel = null, _chatVer = '', _askThread = null, _chatPoll = null;
const EARLIER_CHAT = '__earlier__';
for (const f of ['esc', 'jsa', '_hhmm', '_fullTime', 'whoAt', '_hereSet', 'reattachPendingTurn',
                 '_chatThread', '_chatAdopt', '_chatDrawTabs', 'chatSelect', 'chatCopyQ', 'drawMsgs',
                 'caseVersionChange', 'conflictMsg', '_genByOther', 'genStatusHtml',
                 '_actCards', '_actCard', '_actState', '_actCanWrite'])
  eval(grab(f));
// the chat's action cards (case_actions_cards.js tests them)
let _acts = {}, _actsCase = null, _actFollow = {}, _actBusy = {};
const loadActs = () => Promise.resolve();

const payload = (over) => Object.assign({
  me: 'otto', version: 'v1', here: ['olga'],
  threads: [
    {user:'otto', label:'My chat', messages:[{role:'user', content:'my q', author:'otto', ts:'2026-11-29T10:05:00'},
                                            {role:'assistant', content:'my a'}], asking:false, asking_by:[], can_write:true, can_clear:true},
    {user:'olga', label:'olga', messages:[{role:'user', content:'olga q', author:'olga', ts:'2026-11-29T10:06:00'},
                                          {role:'assistant', content:'olga a'}], asking:true, asking_by:['olga'], can_write:false, can_clear:false},
    {user:EARLIER_CHAT, label:'Earlier chat', messages:[{role:'user', content:'old q'}], asking:false, asking_by:[], can_write:false, can_clear:false}]},
  over || {});

let fail = 0;
const check = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log((ok ? '  PASS  ' : '  FAIL  ') + label);
  if (!ok){ fail++; console.log('        got : ' + JSON.stringify(got)); console.log('        want: ' + JSON.stringify(want)); }
};

_chatAdopt(payload(), true);
check('My chat is on screen first', [_chatSel, chatHist.map(m => m.content)], ['otto', ['my q', 'my a']]);
const tabs = $('#chattabs').innerHTML;
check('a tab per analyst, then the earlier chat', ['My chat', 'olga …', 'Earlier chat'].map(t => tabs.indexOf(t) >= 0), [true, true, true]);
check('My chat is writable', [$('#q').disabled, $('#chatro').style.display], [false, 'none']);
check('who else has the case open', $('#case-here').textContent, 'Also here: olga');
check('my question shows who and when', /otto · \d\d:\d\d/.test($('#msgs').innerHTML), true);

$('#q').value = 'half typed';
chatSelect('olga');
check("a colleague's tab is read-only", [$('#q').disabled, /read-only/.test($('#chatro').innerHTML)], [true, true]);
check('…and keeps what I typed', $('#q').value, 'half typed');
check('"X is asking…" under their thread', $('#chatasking').textContent, 'olga is asking…');
check('each of their questions can be copied', /Copy question to my chat/.test($('#msgs').innerHTML), true);

chatCopyQ(0);
check('copy puts the question in My chat, not sent', [_chatSel, $('#q').value, $('#q').focused, toasts.length], ['otto', 'olga q', true, 0]);

// the live poll: an unchanged reply draws nothing; a changed one keeps the input
const before = $('#msgs').innerHTML;
$('#q').value = 'typing again'; $('#q').focused = false;
_chatAdopt({unchanged: true, version: 'v1', here: []}, false);
check('an unchanged poll redraws nothing', [$('#msgs').innerHTML === before, $('#case-here').textContent], [true, '']);
const p2 = payload({version: 'v2'});
p2.threads[0].messages.push({role:'user', content:'otto again', author:'otto', ts:'2026-11-29T10:09:00'});
_chatAdopt(p2, false);
check('a changed poll redraws the thread', chatHist.map(m => m.content), ['my q', 'my a', 'otto again']);
check('…never clearing or focusing the input', [$('#q').value, $('#q').focused], ['typing again', false]);

// the owner / an Admin may continue a colleague's thread
const p3 = payload({version: 'v3'}); p3.threads[1].can_write = true;
_chatAdopt(p3, false); chatSelect('olga');
check("the owner can write in a colleague's tab", [$('#q').disabled, /continuing/.test($('#chatro').innerHTML)], [false, true]);
chatSelect(EARLIER_CHAT);
check('the earlier chat is read-only for everyone', $('#q').disabled, true);

// an in-flight turn is put back only in the tab it was asked in
_asking = true; _askCase = 'c1'; _pendingQ = 'pending q'; _askThread = 'otto';
chatSelect('olga');
check('a pending turn does not appear in another tab', chatHist.some(m => m.pending), false);
chatSelect('otto');
check('…and is back in its own', chatHist.filter(m => m.pending).length, 1);

check('an unreadable time falls back to its own text', _hhmm('nonsense'), '');
check('whoAt is empty for an old record', whoAt(null, null), '');
check('whoAt names who', /by olga/.test(whoAt('olga', '2026-11-29T10:06:00')), true);

// the case poll: whose change is it?
let curInfo = {me: 'otto'};
check('no version change, nothing to do', caseVersionChange({case_version:{v:3}}, {case_version:{v:3}}, 'otto'), null);
check('my own save refreshes nothing', caseVersionChange({case_version:{v:3}}, {case_version:{v:4, by:'otto'}}, 'otto'), 'mine');
check("a colleague's change says who and when",
      caseVersionChange({case_version:{v:3}}, {case_version:{v:4, by:'olga', at:'2026-11-29T10:00:00'}}, 'otto'),
      {by:'olga', at:'2026-11-29T10:00:00'});
check('a case from before versions (none on either side) is no change', caseVersionChange({}, {}, 'otto'), null);
check('a conflict names who and keeps the input',
      [/^Changed by olga at \d\d?:\d\d.* — reload to see it/.test(conflictMsg({by:'olga', at:'2026-11-29T10:00:00'})),
       /still in the form/.test(conflictMsg({}))], [true, true]);
check('a report started by a colleague says so', _genByOther({report_generating_by:'olga', me:'otto'}), 'olga');
check('the generating banner names them', [/Report being generated by olga/.test(genStatusHtml(65, 'narrative', 10, 'c', 'olga')),
                                           /Generating the report with the AI model/.test(genStatusHtml(65, 'narrative', 10, 'c', ''))], [true, true]);
check('…not my own, not the automatic one', [_genByOther({report_generating_by:'otto', me:'otto'}),
                                            _genByOther({report_generating_by:'system', me:'otto'})], ['', '']);

if (fail) { console.log(`\n${fail} check(s) failed`); process.exit(1); }
process.exit(0);
