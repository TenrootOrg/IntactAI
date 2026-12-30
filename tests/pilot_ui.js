// Run with jsdom and node. All HTTP calls stay inside this synthetic case.
const {JSDOM}=require('jsdom'), fs=require('fs'), assert=require('assert/strict');
const root=__dirname+'/../modules/nginx/html/';
const html=fs.readFileSync(root+'cases.html','utf8');
const dom=new JSDOM(html,{url:'https://example.test/cases.html?view=analysis',pretendToBeVisual:true,runScripts:'outside-only'});
const w=dom.window, $=s=>w.document.querySelector(s), tick=()=>new Promise(r=>setTimeout(r,15));
w.HTMLDialogElement.prototype.showModal=function(){this.open=true;};
w.HTMLDialogElement.prototype.close=function(){this.open=false;};
w.URL.createObjectURL=()=>'blob:local';
w.URL.revokeObjectURL=()=>{};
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
    url.endsWith('/chat/files')?{files:[{status:'added'}]}:
    url.endsWith('/chat')?{me:'analyst',messages:[],vision:'codex-subscription'}:url.endsWith('/intake')?{pending:true,questions:[{id:'noticed',text:'What happened?'},{id:'scope',text:'Where?'}]}:
    url.includes('org_questions')?{open:1,questions:1,requests:0}:url.includes('/import')?{answered:1,rows:2,kept_yours:0,changed_since:0}:{};
  return {ok:true,headers:{get:()=>null},json:async()=>data,text:async()=>url.includes('text=1')?'1. Expected?':'<script type="application/json" id="intact-answers">'+
    JSON.stringify({questions:[{id:'q',question:'Expected?',kind:'yes_no',finding_ids:['f']}]})+'</script>'};
};
const script=html.split('<script>\n').at(-1).split('</script>')[0];
new Function(script);
w.eval(fs.readFileSync(root+'js/components/dialogs.js','utf8')); w.uiAsk=async m=>w.confirm(m);
w.eval(fs.readFileSync(root+'js/pilot.js','utf8')+'\n'+script.split('(async function init(){')[0]+
  "\nwindow.p=Pilot;window.swap=()=>{sel='b'};sel='a';tab='chat';render({case_id:'a',name:'Sample',counts:{}},'',{});");
(async()=>{
  await tick();
  assert.ok($('#chatwrap'));
  assert.equal(w.document.querySelectorAll('.tab').length,9);        // the Overview went again (2026-12-21)
  assert.ok($('#msgs').textContent.includes('Tell me what happened'));
  assert.equal($('#chattabs'),null);
  const file=new w.File(['example'],'screenshot.png',{type:'image/png'});
  w.p.stage('a',[file]);
  assert.equal($('#draftFiles img').alt,'screenshot.png');
  assert.equal($('#reviewImage').checked,true);
  $('#draftFiles button').click();
  assert.equal($('#draftFiles img'),null);
  w.p.stage('a',[file]);
  assert.ok(!calls.some(([url])=>url.endsWith('/chat/files')));
  $('#q').value='Monday maintenance on WS-07';
  $('#reviewImage').click();
  w.p.stage('a',[]);                                                    // drawn again: a "no" stays a "no"
  assert.equal($('#reviewImage').checked,false);
  $('#reviewImage').click();
  assert.ok(w.p.send('a'));
  await tick();
  const sent=calls.filter(([url])=>url.endsWith('/chat/files'));
  assert.equal(sent.length,1);
  assert.equal(sent[0][1].body.get('note'),'Monday maintenance on WS-07');
  assert.equal(sent[0][1].body.get('vision'),'codex-subscription');
  assert.equal($('#draftFiles img'),null);
  // over 100 MB: sent in parts (the External data uploader), then by its upload id (2026-12-21)
  w.TusUploader=class{constructor(o){this.o=o;} upload(){this.o.onProgress({percentage:40});this.o.onSuccess({url:'/files/0123456789abcdef0123'});}};
  const bigf=new w.File(['x'],'export.json');
  Object.defineProperty(bigf,'size',{value:300*1024*1024});
  w.p.stage('a',[bigf]);
  assert.ok($('#draftFiles').textContent.includes('300 MB'));
  assert.ok(w.p.send('a'));
  await tick(); await tick();
  const bigSent=calls.filter(([url,o])=>url.endsWith('/chat/files') && o.body.get('upload_id'));
  assert.equal(bigSent.length,1);
  assert.equal(bigSent[0][1].body.get('upload_id'),'0123456789abcdef0123');
  assert.equal(bigSent[0][1].body.get('file_name'),'export.json');
  // the disk is too full: nothing is sent, and the file stays in the draft with its message
  const real=w.fetch, before=calls.length; let said='';
  w.uiNotice=m=>{said=m;};
  w.fetch=async(url,opt)=>url.endsWith('/files/identify')?{ok:true,json:async()=>({files:[{kind:'log',type:'log',needs:2**33}],disk:{total:2**36,used:2**36-2**32,free:2**32,waiting:0,keep:2**31,warn_pct:80}})}:real(url,opt);
  w.p.stage('a',[new w.File(['x'],'big.json')]); $('#q').value='from the firewall';
  assert.ok(w.p.send('a')); await tick();
  assert.ok(said.includes('not enough disk space')); assert.ok(!calls.slice(before).some(([url])=>url.endsWith('/chat/files')));
  assert.ok($('#draftFiles').textContent.includes('big.json')); assert.equal($('#q').value,'from the firewall'); assert.equal($('#q').readOnly,false);
  $('#draftFiles button').click(); $('#q').value=''; w.fetch=real;
  w.document.documentElement.classList.add('embed');
  await w.p.review();
  const close=$('dialog header button[aria-label="Close"]');
  assert.equal(close.textContent,'×');
  assert.equal(w.getComputedStyle(close.parentNode).display,'flex');
  assert.equal(w.getComputedStyle($('.casePageHeader')).display,'none');
  close.click();
  assert.equal($('dialog').open,false);
  await w.p.review();
  assert.equal($('dialog img'),null);
  assert.equal(w.document.querySelectorAll('[data-do=apply]').length,1);
  $('[data-do=apply]').click();
  assert.ok(!calls.some(([url])=>url.includes('decide')));
  // the window asks for the search of the files by itself, and offers no empty groups
  const asks=()=>calls.filter(([url,opt])=>url.includes('/timeline/questions?')&&opt.method==='POST').map(([url])=>url);
  assert.ok(asks().some(u=>u.includes('lang=en')&&!u.includes('quick')));
  assert.ok(!/\(0\)/.test($('dialog section').textContent));
  // one page: first Intact prepares the questions, then the buttons
  await tick();
  assert.ok(!$('.orgSend').hidden&&$('.orgWait').hidden);
  {
    const before=w.fetch, later=w.setTimeout; let ready=false;
    w.setTimeout=(fn,ms)=>later(fn,ms===3000?20:ms);
    w.fetch=async (url,opt)=>url.includes('/timeline/questions?')&&!url.includes('quick')&&!ready
      ?{ok:true,status:202,json:async()=>({job:'j1',stage:'Reading case data',seconds:16})}:before(url,opt);
    $('#orgLang').onchange(); await tick();
    assert.ok($('.orgSend').hidden&&/analyzes the full case.*0m 16s/s.test($('.orgWait').textContent)&&!/Reading case data/.test($('.orgWait').textContent));
    ready=true; await new Promise(r=>later(r,80));
    assert.ok(!$('.orgSend').hidden&&$('.orgWait').hidden);
    w.fetch=before; w.setTimeout=later;
  }
  let copied; w.ClipboardItem=class{constructor(o){this.o=o;}};
  Object.defineProperty(w.navigator,'clipboard',{value:{write:async([x])=>{copied=await (await x.o['text/plain']).text();}},configurable:true});
  w.Blob=Blob; w.toast=()=>{};
  $('#orgLang').value='he';$('#orgLang').onchange();
  $('#orgCopy').click();await tick();
  assert.equal(copied,'1. Expected?');
  assert.ok(asks().some(u=>u.includes('lang=he')&&u.includes('quick=1')&&u.includes('text=1')));
  $('#pilotAnswer').click();await tick();
  assert.ok(calls.some(([url,opt])=>url.includes('/timeline/questions?')&&url.includes('quick=1')&&opt.method==='POST'));
  $('#pilotPreview').click();
  assert.ok(!calls.some(([url])=>url.includes('/import')));
  $('input[value=unknown]').click(); $('#pilotPreview').click(); await tick();
  assert.ok(!calls.some(([url])=>url.includes('/import')));
  $('input[value=yes]').click();$('#pilotPreview').click();await tick();
  assert.ok(calls.at(-1)[0].endsWith('?dry=1'));
  accept=true;$('#pilotPreview').click();await tick();
  assert.ok(calls.some(([url,opt])=>url.endsWith('/import')&&opt.body.includes('"answer":"yes"')));
  await w.p.review();
  const prev=w.fetch, wait=w.setTimeout;
  let saved=0;
  w.HTMLAnchorElement.prototype.click=function(){saved++;};
  w.setTimeout=(fn,ms)=>wait(fn,ms===3000?35:ms);
  w.fetch=async (url,opt)=>{
    if(!url.includes('/timeline/questions')) return prev(url,opt);
    if(opt.method==='POST') return {ok:true,status:202,json:async()=>({job:'test',stage:'Reviewing group 2',seconds:45})};
    assert.ok(url.includes('job=test'));
    return {ok:true,status:200,headers:{get:()=>null},blob:async()=>new Blob(['<script id="intact-answers">'])};
  };
  w.qDownload(null,'/api/cases/a/timeline/questions?lang=en');
  await tick();
  assert.ok($('#pilotExport').textContent.includes('Reviewing group 2'));
  await new Promise(r=>setTimeout(r,60));
  assert.equal(saved,1);
  assert.ok($('#pilotExport button').textContent.includes('Download'));
  $('#pilotExport button').click();
  assert.equal(saved,2);
  w.swap();
  w.p.stage('a',[file]);
  assert.equal($('#draftFiles img'),null);
  console.log('Guided investigation UI passed');
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>w.close());
