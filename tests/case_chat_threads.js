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
const EARLIER_CHAT = '__earlier__', ICON = {clip: ''};
for (const f of ['esc', 'jsa', '_hhmm', '_fullTime', 'whoAt', '_hereSet', 'reattachPendingTurn',
                 '_chatThread', '_chatAdopt', '_chatDrawTabs', 'drawMsgs',
                 'caseVersionChange', 'conflictMsg', '_genByOther', 'genStatusHtml',
                 '_actCards', '_actCard', '_actState', '_actCanWrite'])
  eval(grab(f));
// the chat's action cards (case_actions_cards.js tests them)
let _acts = {}, _actsCase = null, _actFollow = {}, _actBusy = {};
const loadActs = () => Promise.resolve();

const payload = (over) => Object.assign({
  me:'otto',version:'v1',here:['olga'],threads:[
    {user:'otto',label:'Case chat',messages:[{role:'user',content:'my q',author:'otto',ts:'2026-11-29T10:05:00'},
      {role:'assistant',content:'my a'},{role:'user',content:'olga q',author:'olga',ts:'2026-11-29T10:06:00'},
      {role:'assistant',content:'olga a'}],asking:true,asking_by:['olga'],can_write:true,can_clear:false}]},over||{});

let fail = 0;
const check = (label, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log((ok ? '  PASS  ' : '  FAIL  ') + label);
  if (!ok){ fail++; console.log('        got : ' + JSON.stringify(got)); console.log('        want: ' + JSON.stringify(want)); }
};

_chatAdopt(payload(), true);
check('all authors appear together',chatHist.map(m=>m.content),['my q','my a','olga q','olga a']);
check('authorship visible',/olga/.test($('#msgs').innerHTML),true);
check('no thread selectors',html.includes('id="chattabs"'),false);
check('a colleague asking is visible',/olga/.test($('#chatasking').textContent),true);
$('#q').value='typing again';
const before=$('#msgs').innerHTML;
_chatAdopt({unchanged:true,here:[]},false);
check('unchanged history preserves messages',$('#msgs').innerHTML,before);
const updated=payload({version:'v2'});
updated.threads[0].messages.push({role:'assistant',content:'new answer'});
_chatAdopt(updated,false);
check('colleague reply appears',chatHist.at(-1).content,'new answer');
check('draft survives poll',$('#q').value,'typing again');
updated.threads[0].can_write=false;
_chatAdopt(updated,false);
check('read-only cannot send',$('#askbtn').disabled,true);
_asking=true;_askCase='c1';_pendingQ='pending q';_askThread='otto';
_chatAdopt(payload(),false);
check('one pending turn after refresh',chatHist.filter(m=>m.pending).length,1);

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
check('the generating banner names them', [/Report generation in progress, started by olga/.test(genStatusHtml(65, 'narrative', 10, 'c', 'olga')),
                                           /Report generation with the AI model in progress/.test(genStatusHtml(65, 'narrative', 10, 'c', ''))], [true, true]);
check('…not my own, not the automatic one', [_genByOther({report_generating_by:'otto', me:'otto'}),
                                            _genByOther({report_generating_by:'system', me:'otto'})], ['', '']);

if (fail) { console.log(`\n${fail} check(s) failed`); process.exit(1); }
process.exit(0);
