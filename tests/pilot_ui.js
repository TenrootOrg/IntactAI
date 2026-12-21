// Run with jsdom and node. All HTTP calls stay inside this synthetic case.
const {JSDOM}=require('jsdom'), fs=require('fs'), assert=require('assert/strict');
const root=__dirname+'/../modules/nginx/html/';
const html=fs.readFileSync(root+'cases.html','utf8');
const dom=new JSDOM(html,{url:'https://example.test/cases.html?view=analysis',pretendToBeVisual:true,runScripts:'outside-only'});
const w=dom.window, $=s=>w.document.querySelector(s), tick=()=>new Promise(r=>setTimeout(r,15));
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;};
const state={case_id:'a',enabled:true,paused:['Usage limit'],runs:[],cards:[{}],questions:0};
const actions=[{id:'one',title:'<img src=x>',status:'pending',can_decide:true,kind:'collect'},
               {id:'two',title:'Private decision',status:'pending',can_decide:false}];
const calls=[];
let accept=false;
w.confirm=()=>accept;
w.ActiveCase={get:()=>'a'};
w.fetch=async (url,opt={})=>{
  calls.push([url,opt]);
  const data=url.endsWith('/autopilot')?state:url.endsWith('/actions?review=1')?{actions}:
    url.endsWith('/chat')?{me:'analyst',messages:[]}:url.endsWith('/intake')?{pending:true,questions:[{id:'noticed',text:'What happened?'},{id:'scope',text:'Where?'}]}:
    url.includes('org_questions')?{open:1,questions:1,requests:0}:url.includes('/import')?{answered:1,rows:2,kept_yours:0,changed_since:0}:{};
  return {ok:true,json:async()=>data,text:async()=>'<script type="application/json" id="intact-answers">'+
    JSON.stringify({questions:[{id:'q',question:'Expected?',kind:'yes_no',finding_ids:['f']}]})+'</script>'};
};
const script=html.split('<script>\n').at(-1).split('</script>')[0];
new Function(script);
w.eval(fs.readFileSync(root+'js/pilot.js','utf8')+'\n'+script.split('(async function init(){')[0]+
  "\nwindow.p=Pilot;window.swap=()=>{sel='b'};sel='a';render({case_id:'a',name:'Sample',counts:{}},'',{});");
(async()=>{
  await tick();
  assert.ok($('#chatwrap'));
  assert.equal(w.document.querySelectorAll('.page:not([hidden])').length,1);
  $('#iq0').value='Synthetic incident';
  $('#pilotNext').click();
  assert.ok($('#iq0').parentElement.hidden);
  $('#pilotBack').click();
  assert.equal($('#iq0').value,'Synthetic incident');
  $('#iq0').value='';
  assert.equal($('#pilotState').textContent,'AI paused');
  assert.equal($('#pilotRun').textContent,'Retry AI');
  w.p.mode(false);
  assert.ok(!w.document.body.classList.contains('guided'));
  w.p.mode(true);
  await w.p.review();
  assert.equal($('dialog img'),null);
  assert.equal(w.document.querySelectorAll('[data-do=apply]').length,1);
  $('[data-do=apply]').click();
  assert.ok(!calls.some(([url])=>url.includes('decide')));
  $('#pilotAnswer').click();await tick();
  $('#pilotPreview').click();
  assert.ok(!calls.some(([url])=>url.includes('/import')));
  $('input[value=unknown]').click(); $('#pilotPreview').click(); await tick();
  assert.ok(!calls.some(([url])=>url.includes('/import')));
  $('input[value=yes]').click();$('#pilotPreview').click();await tick();
  assert.ok(calls.at(-1)[0].endsWith('?dry=1'));
  accept=true;$('#pilotPreview').click();await tick();
  assert.ok(calls.some(([url,opt])=>url.endsWith('/import')&&opt.body.includes('"answer":"yes"')));
  await w.p.intake('a',true);
  assert.equal(calls.filter(([url,o])=>url.endsWith('/autopilot')&&o.method==='POST').length,1);
  w.swap();await w.p.start();
  assert.equal(calls.filter(([url,o])=>url.endsWith('/autopilot')&&o.method==='POST').length,1);
  console.log('Guided investigation UI passed');
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>w.close());
