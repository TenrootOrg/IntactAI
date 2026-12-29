// Run with jsdom and node: several files added to External data at once. ClickUp: "the
// system support upload only 1 file at a time". All HTTP stays in this synthetic case.
const {JSDOM}=require('jsdom'), fs=require('fs'), assert=require('assert/strict');
const root=__dirname+'/../modules/nginx/html/';
const html=fs.readFileSync(root+'cases.html','utf8');
const dom=new JSDOM(html,{url:'https://example.test/cases.html?view=analysis',pretendToBeVisual:true,runScripts:'outside-only'});
const w=dom.window, $=s=>w.document.querySelector(s);
const until=async(f,what)=>{ for(let i=0;i<200;i++){ if(f()) return; await new Promise(r=>setTimeout(r,5)); } assert.fail('timed out: '+what); };
const identified=[], posts=[], ups=[], stored=[], alerts=[], asks=[]; let insideAsked=0, insideAnswer=null, live=0, most=0, asked=0, disk=null, yes=true;
w.HTMLElement.prototype.scrollIntoView=()=>{};
w.confirm=m=>{ if(m.includes('% full')){ asks.push(m); return yes; } asked++; return true; };
w.alert=m=>alerts.push(m);
w.TextDecoder=TextDecoder;                                       // jsdom has none
w.ActiveCase={get:()=>'a'};
w.fetch=async(url,opt={})=>{
  let data={};
  if(url.endsWith('/files/identify')){
    const names=JSON.parse(opt.body.get('files')).map(f=>f.name); identified.push(...names);
    data={files:names.map(n=>n.endsWith('.cap')?{kind:'skip',type:'network capture',why:'network capture: Intact does not read captures'}
      :n.endsWith('.txt')?{kind:'skip',type:'text',why:'text or settings, not a log'}:{kind:n.endsWith('.zip')?'velociraptor':'log',type:'log',needs:5*2**30}),disk};
  } else if(opt.method==='POST' && url.endsWith('/files')){
    most=Math.max(most,++live); await new Promise(r=>setTimeout(r,10)); live--;
    const f=Object.fromEntries(opt.body.entries()); posts.push([url,f]);
    const name=f.file?f.file.name:f.file_name;
    data=name==='empty.csv'?{error:'the file is empty'}:{id:'x'+posts.length,name:f.name,data_type:'auto',file_name:name};
    if(!data.error) stored.push(data);
  } else if(url.endsWith('/inside')){ insideAsked++; data=insideAnswer;
  } else if(url.startsWith('/api/cases/a')) data={case_id:'a',case_files:[...stored]};
  return {ok:true,status:200,json:async()=>data,text:async()=>JSON.stringify(data)};
};
w.TusUploader=class{ constructor(o){this.o=o;} upload(f){ ups.push([this.o.purpose,f.name,this.o.metadata]);
  setTimeout(()=>f.name==='broken.csv'?this.o.onError(new Error('connection lost')):this.o.onSuccess({url:'/files/up1'}),5); } };
const script=html.split('<script>\n').at(-1).split('</script>')[0];
w.eval(fs.readFileSync(root+'js/components/dialogs.js','utf8')); w.uiAsk=async m=>w.confirm(m); w.uiNotice=m=>alerts.push(m);
w.eval(fs.readFileSync(root+'js/pilot.js','utf8')+'\n'+script.split('(async function init(){')[0]+
  "\nwindow.setCase=(id,model)=>{if(!$('#tabc'))document.body.insertAdjacentHTML('beforeend','<div id=tabc></div>');curInfo={case_id:id,name:'Sample',counts:{},case_files:[],model_window:{model}};sel=id;tab='data';renderData(curInfo);};"+
  "window.showFiles=L=>{curInfo.case_files=L;tab='data';renderData(curInfo);};"+
  "window.openForm=()=>{window._dtAdd=true;renderData(curInfo);};window.onToast=f=>{toast=f;};");
const file=(name,body='a,b\n1,2\n',size)=>{ const f=new w.File([body],name); if(size) Object.defineProperty(f,'size',{value:size});
  const real=f.slice.bind(f); f.slice=(a,b)=>Object.assign(real(a,b),{arrayBuffer:async()=>new TextEncoder().encode(body).buffer}); return f; };
const pick=(files,desc='export from the customer')=>{
  w.openForm();
  Object.defineProperty($('#dtn-file'),'files',{value:files,configurable:true}); w.dtPicked(); $('#dtn-desc').value=desc; };
const reset=()=>{ w._dtQ=undefined; posts.length=ups.length=stored.length=identified.length=0; most=asked=0; };
(async()=>{
  w.setCase('a',null);
  // three files: each its own item, named after its file, one at a time
  pick([file('fw.csv'),file('edr.ndjson'),file('idp.json.gz')]);
  assert.ok($('#dtn-name').disabled); assert.ok($('#dtn-picked').textContent.includes('3 files'));
  $('#dtn-dtype').value='firewall'; w.evSubmit('dtn','');
  w.evSubmit('dtn','');                                          // a double click
  await until(()=>w._dtQ,'the start'); assert.ok($('#tabc button').disabled, 'no second batch while one runs');
  await until(()=>!w._dtQ,'the batch');
  assert.deepEqual(posts.map(([u,f])=>[u,f.name,f.file.name,f.description,f.data_type]),
    ['fw.csv','edr.ndjson','idp.json.gz'].map(n=>['/api/cases/a/files',n,n,'export from the customer','firewall']));
  assert.equal(most,1,'one after the other'); assert.equal(w._dtFail,null);
  await until(()=>$('#tabc').textContent.includes('idp.json.gz'),'the list shows them');

  // no description: nothing is sent
  reset(); pick([file('a.csv'),file('b.csv')],' '); w.evSubmit('dtn',''); await new Promise(r=>setTimeout(r,20));
  assert.equal(posts.length,0);

  // one bad file does not stop the others, and is named with its reason
  reset(); w.setCase('a','m'); const big=200*1024*1024;
  pick([file('empty.csv'),file('broken.csv','x',big),file('big.csv','x',big),file('ok.csv'),file('host.zip','collection_context.json')]);
  w.evSubmit('dtn',''); await until(()=>w._dtQ===null,'the mixed batch');
  assert.deepEqual([...w._dtFail].map(b=>[b.name,b.why]),[['empty.csv','the file is empty'],['broken.csv','connection lost']]);
  assert.deepEqual(ups.map(u=>u.slice(0,2)),[['case_file','broken.csv'],['case_file','big.csv'],['velociraptor','host.zip']]);
  assert.equal(ups[2][2].ext_name,'host.zip'); assert.equal(asked,2,'asked about each big log only');
  assert.equal(posts.find(([,f])=>f.file_name==='big.csv')[1].upload_id,'up1');
  assert.ok($('#dt-upload').textContent.includes('connection lost'));

  // another case opened half-way: the rest never lands there
  reset(); w.setCase('a',null); pick([file('one.csv'),file('two.csv'),file('three.csv')]); w.evSubmit('dtn','');
  await until(()=>posts.length===1,'the first file'); w.setCase('b',null); await until(()=>w._dtQ===null,'the stop');
  assert.ok(posts.every(([u])=>u==='/api/cases/a/files')); assert.ok(posts.length<3);
  assert.ok(w._dtFail.at(-1).why.includes('different case'));

  // one file still needs its own name; a folder is refused with what to do
  reset(); w._dtFail=null; w.setCase('a',null); pick([file('one.csv')]); assert.ok(!$('#dtn-name').disabled);
  w.evSubmit('dtn',''); await new Promise(r=>setTimeout(r,20)); assert.equal(posts.length,0);
  $('#dtn-name').value='Firewall'; w.evSubmit('dtn',''); await until(()=>posts.length===1,'the single file');
  assert.equal(posts[0][1].name,'Firewall');
  // a dropped folder: every subfolder is read, 100 entries at a time; the server says what
  // each file is, and only what a reader knows is sent, named after its path
  reset(); w.openForm(); let said=''; w.onToast(m=>{said=m;});
  const leaf=(path,f)=>({isDirectory:false,fullPath:'/'+path,file:ok=>ok(f)});
  const dir=(path,parts)=>({isDirectory:true,fullPath:'/'+path,createReader:()=>({readEntries:ok=>ok(parts.shift()||[])})});
  const tree=()=>[{webkitGetAsEntry:()=>dir('case',[[leaf('case/a.csv',file('a.csv')),dir('case/sub',[[leaf('case/sub/a.csv',file('a.csv'))],[leaf('case/sub/x.cap',file('x.cap')),leaf('case/sub/h.zip',file('h.zip'))]])],[leaf('case/n.txt',file('n.txt'))]])}];
  w.dtDrop({preventDefault(){},dataTransfer:{items:tree(),files:[]}});
  await until(()=>w._dtDir&&!w._dtDir.busy,'the folder is examined');
  assert.deepEqual(identified,['case/a.csv','case/n.txt','case/sub/a.csv','case/sub/x.cap','case/sub/h.zip']);
  assert.ok($('#dtn-picked').textContent.includes('3 of 5 files')); assert.ok($('#dtn-picked').textContent.includes('network capture'));
  w.evSubmit('dtn',''); assert.equal(posts.length,0,'a description is necessary'); assert.equal($('.ui-error').textContent,'Enter a description.');
  $('#dtn-desc').value='the customer folder'; w.evSubmit('dtn',''); await until(()=>w._dtQ===null&&posts.length===2,'the folder is sent');
  assert.equal(asked,1); assert.deepEqual(posts.map(([,f])=>f.name),['case/a.csv','case/sub/a.csv']);
  assert.deepEqual(ups.map(u=>[u[0],u[2].ext_name]),[['velociraptor','case/sub/h.zip']]);
  assert.ok($('#dt-upload').textContent.includes('Not added: 2 file(s)'));
  // too many files: nothing is sent
  reset(); w._dtSkip=null; w.openForm(); await w.dtFolder(Array.from({length:501},(_,i)=>[file('f'+i+'.csv'),'big/f'+i+'.csv']));
  $('#dtn-desc').value='x'; w.evSubmit('dtn',''); assert.ok(said.includes('501')); assert.equal(posts.length,0);
  // the disk: enough says nothing, tight asks, too tight stops; the form stays as it is
  const GB=2**30, pause=()=>new Promise(r=>setTimeout(r,40)), space=(used,waiting=0)=>({total:100*GB,used:used*GB,free:(100-used)*GB,waiting:waiting*GB,keep:5*GB,warn_pct:80});
  w._dtDir=null; const two=()=>{ reset(); alerts.length=asks.length=0; w._dtFail=null; pick([file('one.csv'),file('two.csv')]); w.evSubmit('dtn',''); };
  disk=space(60); two(); await until(()=>posts.length===2,'enough space'); assert.equal(alerts.length+asks.length,0); await until(()=>w._dtQ===null,'its end');
  disk=space(75); two(); await until(()=>posts.length===2,'tight, and confirmed'); assert.ok(asks[0].includes('85% full')); assert.ok(asks[0].includes('10.0 GB')); await until(()=>w._dtQ===null,'its end');
  yes=false; two(); await pause(); assert.equal(posts.length,0,'tight, and cancelled'); assert.equal(asks.length,1); assert.ok($('#dtn-desc').value);
  yes=true; disk=space(88); two(); await pause(); assert.equal(posts.length,0,'too tight'); assert.equal(asks.length,0); assert.ok(alerts[0].includes('Make 3.0 GB'));
  disk=space(60,26); two(); await pause(); assert.equal(posts.length,0,'files that wait count'); assert.ok(alerts[0].includes('did not read yet need 26.0 GB'));
  // one file
  reset(); alerts.length=0; disk=space(94); pick([file('one.csv')]); $('#dtn-name').value='F'; w.evSubmit('dtn',''); await pause(); assert.equal(posts.length,0); assert.equal(alerts.length,1);
  // the chat: the same answer, and the files stay in the draft
  w.setCase('a',null); alerts.length=0; assert.equal(await w._diskAllows('a',[file('c.csv')]),false); assert.equal(alerts.length,1);
  disk=null; assert.equal(await w._diskAllows('a',[file('c.csv')]),true,'unknown disk: the server decides');
  // an archive is one line and its files open under it; a folder too, and both stay open when the list is drawn again
  const press=t=>w.eval(btn(t).getAttribute('onclick')), evil="it's <b>x", text=()=>$('#tabc').textContent, btn=t=>[...w.document.querySelectorAll('#tabc button[aria-expanded]')].find(b=>b.textContent.includes(t));
  const item=(id,name,file_name,log)=>({id,name,file_name,data_type:'auto',size:5,log});
  const files=[item('z1','mizan','logs.zip',{status:'running',inside_total:3,inside_read:1,percent:42}),
    item('f1',evil+'/a.log','a.log',{status:'completed',rows:5,alerts:2,via:'parser'}), item('f2',evil+'/sub/b.log','b.log',{status:'failed',error:'damaged file'}),
    item('s1','Call 1/2','call.txt',{status:'completed',rows:1,via:'parser'})];
  w.showFiles(files);
  assert.ok(text().includes('Intact reads file 2 of 3, 42% completed…')); assert.ok(!text().includes('inner.log')); assert.ok(!text().includes('sub/b.log'));
  assert.ok(text().includes('Call 1/2'),'a name with a slash is not a folder');
  insideAnswer={total:1500,files:[{file:'inner.log',state:'read',rows:1234,alerts:7},{file:'two.log',state:'reading'},{file:'three.log',state:'waiting'},{file:'<i>x</i>.bin',state:'not read',why:'it has a password'}]};
  press('3 file(s) inside'); await until(()=>text().includes('inner.log'),'the files inside');
  for(const t of ['1,234 row(s), 7 alert(s)','not read yet','not read: it has a password','<i>x</i>.bin','4 of 1,500 files']) assert.ok(text().includes(t),t);
  assert.equal(btn('3 file(s) inside').getAttribute('aria-expanded'),'true');
  assert.ok(text().replace(/\s+/g,' ').includes(evil+' Folder with 2 file(s), 1 not read, 2 alert(s), 5 row(s)'),'the folder line');
  press("it's"); assert.ok(text().includes('sub/b.log')&&text().includes('damaged file'));
  w.showFiles(files); assert.ok(text().includes('inner.log')&&text().includes('sub/b.log'),'both stay open');
  press("it's"); press('3 file(s) inside'); assert.ok(!text().includes('inner.log')&&!text().includes('sub/b.log'));
  await new Promise(r=>setTimeout(r,2100));                          // api() reuses an answer for a moment
  insideAnswer={error:'gone'}; press('3 file(s) inside'); await until(()=>text().includes('cannot get the list of files: gone'),'the error');
  console.log('many files: ok'); process.exit(0);
})().catch(e=>{console.error(e);process.exit(1);});
