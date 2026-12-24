// Run with jsdom and node: several files added to External data at once. ClickUp: "the
// system support upload only 1 file at a time". All HTTP stays in this synthetic case.
const {JSDOM}=require('jsdom'), fs=require('fs'), assert=require('assert/strict');
const root=__dirname+'/../modules/nginx/html/';
const html=fs.readFileSync(root+'cases.html','utf8');
const dom=new JSDOM(html,{url:'https://example.test/cases.html?view=analysis',pretendToBeVisual:true,runScripts:'outside-only'});
const w=dom.window, $=s=>w.document.querySelector(s);
const until=async(f,what)=>{ for(let i=0;i<200;i++){ if(f()) return; await new Promise(r=>setTimeout(r,5)); } assert.fail('timed out: '+what); };
const posts=[], ups=[], stored=[]; let live=0, most=0, asked=0;
w.HTMLElement.prototype.scrollIntoView=()=>{};
w.confirm=()=>{ asked++; return true; };
w.TextDecoder=TextDecoder;                                       // jsdom has none
w.ActiveCase={get:()=>'a'};
w.fetch=async(url,opt={})=>{
  let data={};
  if(opt.method==='POST' && url.endsWith('/files')){
    most=Math.max(most,++live); await new Promise(r=>setTimeout(r,10)); live--;
    const f=Object.fromEntries(opt.body.entries()); posts.push([url,f]);
    const name=f.file?f.file.name:f.file_name;
    data=name==='empty.csv'?{error:'the file is empty'}:{id:'x'+posts.length,name:f.name,data_type:'auto',file_name:name};
    if(!data.error) stored.push(data);
  } else if(url.startsWith('/api/cases/a')) data={case_id:'a',case_files:[...stored]};
  return {ok:true,status:200,json:async()=>data,text:async()=>JSON.stringify(data)};
};
w.TusUploader=class{ constructor(o){this.o=o;} upload(f){ ups.push([this.o.purpose,f.name,this.o.metadata]);
  setTimeout(()=>f.name==='broken.csv'?this.o.onError(new Error('connection lost')):this.o.onSuccess({url:'/files/up1'}),5); } };
const script=html.split('<script>\n').at(-1).split('</script>')[0];
w.eval(fs.readFileSync(root+'js/pilot.js','utf8')+'\n'+script.split('(async function init(){')[0]+
  "\nwindow.setCase=(id,model)=>{if(!$('#tabc'))document.body.insertAdjacentHTML('beforeend','<div id=tabc></div>');curInfo={case_id:id,name:'Sample',counts:{},case_files:[],model_window:{model}};sel=id;tab='data';renderData(curInfo);};"+
  "window.openForm=()=>{window._dtAdd=true;renderData(curInfo);};window.onToast=f=>{toast=f;};");
const file=(name,body='a,b\n1,2\n',size)=>{ const f=new w.File([body],name); if(size) Object.defineProperty(f,'size',{value:size});
  f.slice=()=>({arrayBuffer:async()=>new TextEncoder().encode(body).buffer}); return f; };
const pick=(files,desc='export from the customer')=>{
  w.openForm();
  Object.defineProperty($('#dtn-file'),'files',{value:files,configurable:true}); w.dtPicked(); $('#dtn-desc').value=desc; };
const reset=()=>{ posts.length=ups.length=stored.length=0; most=asked=0; };
(async()=>{
  w.setCase('a',null);
  // three files: each its own item, named after its file, one at a time
  pick([file('fw.csv'),file('edr.ndjson'),file('idp.json.gz')]);
  assert.ok($('#dtn-name').disabled); assert.ok($('#dtn-picked').textContent.includes('3 files'));
  $('#dtn-dtype').value='firewall'; w.evSubmit('dtn','');
  assert.ok($('#tabc button').disabled, 'no second batch while one runs');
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
  let said=''; w.onToast(m=>{said=m;});
  w.dtDrop({preventDefault(){},dataTransfer:{items:[{webkitGetAsEntry:()=>({isDirectory:true})}],files:[file('dir')]}});
  assert.ok(said.includes('folder'));
  console.log('many files: ok'); process.exit(0);
})().catch(e=>{console.error(e);process.exit(1);});
