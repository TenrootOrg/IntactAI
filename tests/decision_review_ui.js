// Run with jsdom and node: the review dialog's verdict card (2026-12-21). Autopilot proposes;
// the analyst sees the pictures, the rows and what speaks against it, and picks true positive, false
// positive, expected, or sends it to the organisation. All HTTP stays in this synthetic case.
const {JSDOM}=require('jsdom'), fs=require('fs'), assert=require('assert/strict');
const root=__dirname+'/../modules/nginx/html/';
const html=fs.readFileSync(root+'cases.html','utf8');
const dom=new JSDOM(html,{url:'https://example.test/cases.html?view=analysis',pretendToBeVisual:true,runScripts:'outside-only'});
const w=dom.window, $=s=>w.document.querySelector(s), $$=s=>[...w.document.querySelectorAll(s)];
const tick=()=>new Promise(r=>setTimeout(r,15));
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;};
w.confirm=()=>true;
w.ActiveCase={get:()=>'a'};
const actions=[
  {id:'v1',action:'set_verdict_many',origin:'autopilot',title:'Verdict true_positive on 1 finding(s)',status:'pending',can_decide:true,
   why:'Story 1, step 2 of 10: Mimikatz Execution via PowerShell on LT-018',args:{finding_ids:['f1'],status:'true_positive'}},
  {id:'v2',action:'set_verdict_many',origin:'autopilot',title:'Sent earlier',status:'asked',can_decide:true,
   asked_at:'2026-12-21T12:00:00Z',args:{finding_ids:['f9'],status:'true_positive'}}];
const evidence={pictures:[{src:'data:image/png;base64,AAAA',caption:'Mimikatz · LT-018 · Sysmon row 4'}],
  rows:[{detection:'Mimikatz Execution via PowerShell',time:'2027-04-07 02:40 UTC',host:'LT-018',decided:'not decided',
         fields:[['Command line','powershell -enc …']],source:'Windows.EventLogs.Sysmon · row 4'}],
  against:['“Mimikatz Execution via PowerShell” also fires on 54 computer(s)']};
const calls=[];
w.fetch=async (url,opt={})=>{
  calls.push([url,opt]);
  const data=url.endsWith('/autopilot')?{runs:[]}:url.endsWith('/actions?review=1')?{actions}:
    url.endsWith('/evidence')?evidence:url.includes('/decide')?{action:{status:'applied'}}:{};
  return {ok:true,json:async()=>data,text:async()=>''};
};
const script=html.split('<script>\n').at(-1).split('</script>')[0];
w.eval(fs.readFileSync(root+'js/components/dialogs.js','utf8')); w.uiAsk=async m=>w.confirm(m);
w.eval(fs.readFileSync(root+'js/pilot.js','utf8')+'\n'+script.split('(async function init(){')[0]+
  "\nwindow.p=Pilot;sel='a';tab='chat';render({case_id:'a',name:'Sample',counts:{}},'',{});");
(async()=>{
  await w.p.review(); await tick(); await tick();
  const lane=$('dialog section').firstElementChild;
  assert.ok(lane.textContent.includes('Decision 1 of 1'), 'the decision comes first, before the questionnaire');
  assert.ok(lane.textContent.includes('Autopilot: True positive'));
  assert.deepEqual($$('dialog section > div:first-child [data-do]').map(b=>b.textContent.trim()),
                   ['True positive','False positive','Expected activity','Ask the organisation']);
  assert.equal($('.evpics img').getAttribute('src'),'data:image/png;base64,AAAA');
  assert.ok($('.evrows').textContent.includes('Windows.EventLogs.Sysmon · row 4'));
  assert.ok($('.against').textContent.includes('fires on 54 computer(s)'));
  assert.ok(!lane.textContent.includes('Sent earlier'), 'a card sent to the organisation is not in the lane');
  assert.ok($('dialog section').textContent.includes('Waiting for the organisation (1)'));
  // the analyst's own call
  $('dialog section > div:first-child [data-verdict=false_positive]').click(); await tick();
  const sent=calls.find(([url])=>url.endsWith('/actions/v1/decide'));
  assert.deepEqual(JSON.parse(sent[1].body),{decision:'apply',verdict:'false_positive'});
  await w.p.review(); await tick();
  $('dialog section > div:first-child [data-do=ask]').click(); await tick();
  const asked=calls.filter(([url])=>url.endsWith('/actions/v1/decide')).at(-1);
  assert.deepEqual(JSON.parse(asked[1].body),{decision:'ask'});
  console.log('Decision review UI passed');
  process.exit(0);                     // the page's timers would keep node running
})().catch(e=>{console.error(e);process.exit(1);});
