// Draft files stay in memory until the analyst sends this message.
// The configured model's name for the picture checkbox.
function _modelName(p){
  return ({'claude-subscription':'Claude','codex-subscription':'Codex','claude':'Claude','openai':'OpenAI',
    'openrouter':'OpenRouter','ollama':'Ollama','ollama-cloud':'Ollama Cloud','gemini':'Gemini','azure-openai':'Azure OpenAI',
    'bedrock':'Amazon Bedrock','bedrock-openai':'Amazon Bedrock','vertex':'Vertex AI','openai-compatible':'the local model'})[p]||'the AI model';
}
const Pilot = (()=>{
  let modal, serial=0, timer, vision='', active='';
  const drafts=new Map();
  const path=id=>'/api/cases/'+encodeURIComponent(id);
  const here=id=>sel===id && curInfo?.case_id===id && tab==='chat' && _chatCase===id;
  const picture=f=>/\.(png|jpe?g|webp|gif|bmp|tiff?)$/i.test(f.name);
  const draft=id=>{
    if(!drafts.has(id)) drafts.set(id,{files:[],note:'',sending:false});
    return drafts.get(id);
  };
  function open(id){
    if(modal?.open && modal.dataset.case!==id) modal.close();
    resumeQuestionnaire(id);
    active=id; vision='';
    const q=$('#q');
    q.value=draft(id).note;
    q.addEventListener('input',()=>{draft(id).note=q.value;});
    paint(id);
    refresh(id);
  }
  function capability(id,name){
    if(!here(id)||active!==id) return;
    // any configured model may be offered a picture (2026-12-21), not only the subscriptions
    const next=typeof name==='string'?name:'';
    if(vision===next) return;
    vision=next;
    paint(id);
  }
  function stage(id,files){
    if(!here(id)||draft(id).sending) return;
    const d=draft(id);
    for(const f of files){
      d.files.push({file:f,url:picture(f)?URL.createObjectURL(f):null});
    }
    $('#chatfiles').value='';
    paint(id); $('#q').focus();
  }
  function paint(id){
    if(!here(id)||!$('#draftFiles')) return;
    const d=draft(id), box=$('#draftFiles');
    box.replaceChildren();
    if(d.files.length){
      const row=document.createElement('div');
      row.className='row';
      d.files.forEach(({file,url},i)=>{
        const item=document.createElement('div');
        item.className='draftItem';
        if(url){
          const img=new Image();
          img.src=url; img.alt=file.name;
          item.append(img);
        }
        const label=document.createElement('span');
        const big=file.size>100*1024*1024, pct=d.files[i].pct;
        label.textContent=file.name+(big?(pct!=null?`: upload ${pct}%`:` (${file.size>=1073741824?(file.size/1073741824).toFixed(1)+' GB':Math.round(file.size/1048576)+' MB'}, sent in parts)`):'');
        const rm=document.createElement('button');
        rm.type='button';rm.className='ghost';rm.textContent='Remove';
        rm.setAttribute('aria-label','Remove '+file.name);rm.disabled=d.sending;
        rm.onclick=()=>{if(url) URL.revokeObjectURL(url);d.files.splice(i,1);paint(id);};
        item.append(label,rm);row.append(item);
      });
      box.append(row);
      const pics=d.files.filter(x=>x.url);
      if(pics.length){
        const hint=document.createElement('label');
        if(vision && pics.every(x=>/\.(png|jpe?g|webp)$/i.test(x.file.name))){
          const check=document.createElement('input');
          check.id='reviewImage';check.type='checkbox';check.checked=d.look!==false;check.onchange=()=>{d.look=check.checked;};check.style.width='auto';check.disabled=d.sending;
          hint.append(check,` ${_modelName(vision)} looks at the image and answers open questions from it. The model gets all details that you can see in the image.`);
        }else{
          hint.textContent=curInfo.masking?.enabled?'The image stays local. Text masking cannot hide data in pictures.':
            'The image stays local. To let the AI look at it, use PNG, JPEG or WebP, set an AI model and turn masking off (masking does not work on pictures).';
        }
        box.append(hint);
      }
    }
    const q=$('#q'), send=$('#askbtn');
    q.readOnly=d.sending;
    if(d.files.length) q.placeholder='What does this show? If you know the host or event, include it…';
    else q.placeholder=chatHist.length?'Ask a question or add context…':'Describe the case in your own words…';
    if(!_asking) send.textContent=d.sending?'In progress…':'Send';
  }
  function send(id){
    if(!here(id)) return true;
    const d=draft(id);
    if(!d.files.length) return false;
    if(d.sending||!_actCanWrite()) return true;
    // Over 100 MB a file goes the External data way: in chunks (js/upload.js, purpose
    // case_file), then by its upload id -- the server reads it like any chat file (2026-12-21).
    const BIG=100*1024*1024;
    d.note=$('#q').value;
    const small=d.files.filter(x=>x.file.size<=BIG), big=d.files.filter(x=>x.file.size>BIG);
    const look=$('#reviewImage')?.checked && vision;      // read before the draft redraws
    d.sending=true;paint(id);
    const chunked=item=>new Promise((ok,fail)=>{
      new TusUploader({purpose:'case_file',metadata:{data_type:''},
        onProgress:p=>{item.pct=Math.round(p.percentage||0);paint(id);},
        onSuccess:up=>ok(String(up&&up.url||'').split('/').pop()),
        onError:e=>fail(e instanceof Error?e:Error(String(e)))}).upload(item.file);
    });
    (async()=>{
      if(!await _diskAllows(id,d.files.map(x=>x.file))) return;      // the files stay in the draft
      const failed=[];
      if(small.length){
        const fd=new FormData();
        fd.append('note',d.note);
        for(const item of small) fd.append('files',item.file,item.file.name);
        if(look) fd.append('vision',vision);
        try{
          const res=await request(path(id)+'/chat/files',{method:'POST',body:fd});
          small.forEach((item,i)=>{
            if(!res.files?.[i]||res.files[i].status==='failed') failed.push(item);
            else if(item.url) URL.revokeObjectURL(item.url);
          });
        }catch(e){ failed.push(...small); if(here(id)) toast('Intact did not confirm the upload. Before you try again, look for the files in Evidence. '+e.message,'error'); }
      }
      for(const item of big){
        try{
          if(here(id)) toast('Upload of '+item.file.name+' in parts is in progress. Keep this page open until it is completed.',5000);
          const uid=await chunked(item);
          const fd=new FormData();
          fd.append('upload_id',uid); fd.append('file_name',item.file.name);
          if(!small.length && item===big[0]) fd.append('note',d.note);
          const res=await request(path(id)+'/chat/files',{method:'POST',body:fd});
          if(!res.files?.[0]||res.files[0].status==='failed') failed.push(item);
        }catch(e){ failed.push(item); if(here(id)) toast('Intact could not send '+item.file.name+': '+e.message,'error'); }
        delete item.pct;
      }
      d.files=failed;
      if(!failed.length){d.note='';delete d.look;}
      if(!here(id)) return;
      $('#q').value=d.note;
      if(failed.length) toast('Files that were not sent stay in the draft. Click Send to try again.','error');
      try{
        const chat=await request(path(id)+'/chat');
        if(here(id)){_chatAdopt(chat,false);refresh(id);}
      }catch{toast('Intact received the files. The chat refreshes soon.');}
    })().finally(()=>{d.sending=false;paint(id);});
    return true;
  }
  async function capture(){
    const id=sel, fid=window._fdFid, target=$('#ev-attach');
    if(!fid||!target) return;
    let stream,video;
    try{
      stream=await navigator.mediaDevices.getDisplayMedia({video:{displaySurface:'browser'},audio:false,
        selfBrowserSurface:'exclude',surfaceSwitching:'exclude',monitorTypeSurfaces:'exclude'});
      const track=stream.getVideoTracks()[0];
      if(track.getSettings().displaySurface!=='browser') throw Error('Select a browser tab only.');
      video=document.createElement('video');
      video.muted=true;video.srcObject=stream;
      await video.play();
      const canvas=document.createElement('canvas');
      canvas.width=video.videoWidth;canvas.height=video.videoHeight;
      if(!canvas.width||!canvas.height||track.readyState!=='live') throw Error('No frame available.');
      canvas.getContext('2d').drawImage(video,0,0);
      stream.getTracks().forEach(t=>t.stop());
      const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/png'));
      if(!blob) throw Error('No image available.');
      if(sel===id && window._fdFid===fid && target===$('#ev-attach')){
        evPasteConfirm(fid,new File([blob],'tab-capture-'+Date.now()+'.png',{type:'image/png'}));   // local-clock-ok: a file name, not a duration
      }
    }catch(e){if(e.name!=='NotAllowedError') toast('Intact could not capture the tab. Select a tab or paste a screenshot.','error');}
    finally{stream?.getTracks().forEach(t=>t.stop());if(video) video.srcObject=null;}
  }
  async function refresh(id){
    if(!here(id)) return;
    const seq=++serial;
    clearTimeout(timer);
    const box=$('#caseQuestions');
    if(!box) return;
    function draw(d){
      if(!here(id)||serial!==seq||!box.isConnected) return;
      const card=d.cards?.[0], q=d.runs?.at(-1)?.questions?.[0];
      const prompt=card?.title||q||'';
      const html=`${prompt?`<div dir="auto">${esc(prompt)}</div>`:''}
        <button class="quiet" onclick="Pilot.review()">${card?'Review decision and questionnaire':'Questionnaire'}</button>`;
      if(box.dataset.content!==html||!box.childNodes.length){box.innerHTML=html;box.dataset.content=html;}
    }
    try{
      const d=await request(path(id)+'/autopilot');
      draw(d);
    }catch{if(here(id)&&serial===seq) box.textContent='Intact could not get the open questions. It tries again soon.';}
    finally{
      if(seq===serial&&here(id)) timer=setTimeout(function poll(){
        if(!here(id)) return;
        if(document.hidden||frameHidden()) timer=setTimeout(poll,15000);
        else refresh(id);
      },20000);
    }
  }

  async function request(url, options){
    const r=await fetch(url,options);
    const d=await r.json();
    if(!r.ok || d.error) throw Error(d.error||'HTTP '+r.status);
    return d;
  }
  const post=(url,data)=>request(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  function dialog(title){
    modal?.remove();
    const el=document.createElement('dialog');
    el.className='pilotDialog';
    el.dataset.case=sel;
    el.innerHTML=`<header><strong>${esc(title)}</strong><button type="button" class="ghost dialogClose" aria-label="Close" title="Close (Esc)">×</button></header><section>Intact gets the data…</section><footer role="status"></footer>`;
    el.querySelector('button').onclick=()=>el.close();
    (document.fullscreenElement||document.body).append(el);
    el.showModal();
    modal=el;
    return el;
  }
  async function review(){
    const id=sel, el=dialog('Investigation review'), box=el.querySelector('section');
    try{
      const [d,list]=await Promise.all([request(path(id)+'/autopilot'),request(path(id)+'/actions?review=1')]);

      if(!here(id)||!el.open) return;
      const last=d.runs?.at(-1), cards=list.actions.filter(a=>a.status==='pending');
      // the lead agent's written findings of the latest run that has them (autopilot no longer posts in the chat)
      const findings=(d.runs||[]).slice().reverse().find(r=>(r.answer||'').trim());
      const collect=a=>['hunt','collect'].includes(a.kind)||/^run_/.test(a.action);
      // A verdict card: the person's own call, or the organisation's (2026-12-21). Autopilot
      // proposes; the analyst picks true positive, false positive or expected activity, or sends it to them.
      const verdict=a=>['set_verdict_many','set_verdict'].includes(a.action);
      const WORD={true_positive:'True positive',false_positive:'False positive',known:'Expected activity'};
      function buttons(a,i){
        if(!a.can_decide) return 'An authorised analyst must decide';
        if(a.status==='applied') return `<button class="ghost" data-index="${i}" data-do="undo">Undo</button>`;
        if(verdict(a)) return `<button data-index="${i}" data-do="apply" data-verdict="true_positive">True positive</button>
            <button class="ghost" data-index="${i}" data-do="apply" data-verdict="false_positive">False positive</button>
            <button class="ghost" data-index="${i}" data-do="apply" data-verdict="known">Expected activity</button>
            ${a.status==='asked'?'':`<button class="ghost" data-index="${i}" data-do="ask">Ask the organisation</button>`}`;
        return `<button data-index="${i}" data-do="apply">${collect(a)?'Approve and start':'Apply change'}</button>
            <button class="ghost" data-index="${i}" data-do="reject">Reject</button>`;
      }
      function group(label,rows){
        return `<h2>${label} (${rows.length})</h2>`+rows.map(a=>{
          const i=list.actions.indexOf(a);
          const proposed=verdict(a)&&a.status!=='applied'&&WORD[a.args?.status]?`<p class="proposed">${a.origin==='autopilot'?'Autopilot':'Proposed'}: <b>${esc(WORD[a.args.status])}</b></p>`:'';
          return `<article class="${a.status==='asked'?'asked':''}"><strong>${esc(a.title)}</strong>${proposed}
            <p>${esc(a.why)}</p>${a.status==='asked'?`<p class="proposed">Sent to the organisation${a.asked_at?' on '+esc(String(a.asked_at).slice(0,16).replace('T',' '))+' UTC':''}. Their answer decides it.</p>`:''}
            ${a.status!=='applied'?`<div class="ev" data-ev="${esc(a.id)}"></div>`:''}
            ${(a.preview||[]).map(r=>`<div>${esc(r.label)}: ${r.before?esc(r.before)+' → ':''}${esc(r.after)}</div>`).join('')}
            <div class="row">${buttons(a,i)}</div></article>`;
        }).join('');
      }
      // What the card rests on, loaded when it is shown: rows in words, pictures of their
      // source records, and what speaks against it (decision_evidence.context).
      async function evidence(article){
        const slot=article.querySelector('.ev');
        if(!slot||slot.dataset.loaded) return;
        slot.dataset.loaded='1'; slot.textContent='Evidence search in progress…';
        try{
          const c=await request(path(id)+'/actions/'+encodeURIComponent(slot.dataset.ev)+'/evidence');
          if(!here(id)) return;
          slot.innerHTML=(c.pictures?.length?`<div class="evpics">${c.pictures.map(p=>`<figure><img src="${esc(p.src)}" alt="${esc(p.caption)}"><figcaption>${esc(p.caption)}</figcaption></figure>`).join('')}</div>`:'')
            +(c.rows?.length?`<ul class="evrows">${c.rows.map(r=>`<li><b>${esc(r.detection)}</b><div>Time: ${esc(r.time)}</div><div>Host: ${esc(r.host)}</div><div>Verdict: ${esc(r.decided)}</div>`
              +(r.fields?.length?r.fields.map(([k,v])=>`<div>${esc(k)}: ${esc(v)}</div>`).join(''):'')
              +(r.source?`<div class="evsrc">${esc(r.source)}</div>`:'')+`</li>`).join('')}${c.more_rows?`<li>and ${c.more_rows} more row(s)</li>`:''}</ul>`:'')
            +(c.against?.length?`<div class="against"><b>Against it</b><ul>${c.against.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>`:'');
        }catch(err){slot.textContent='Evidence is not available: '+err.message;}
      }
      const asked=list.actions.filter(a=>a.status==='asked');
      const changed=list.actions.filter(a=>a.origin==='autopilot'&&a.status==='applied'&&a.undoable!==false&&!collect(a)).slice(-20).reverse();
      const decide=cards.filter(a=>!collect(a)), gather=cards.filter(collect);
      el.querySelector('header strong').textContent=cards.length?'Decisions and questions':'Questions for the organisation';
      box.innerHTML=`<div class="orgSend">${cards.length?'<h2>Questions for the organisation</h2>':''}
        <p>1. Send the questions. The organisation answers them in a browser and saves the file.</p>
        <div class="row"><select id="orgLang" aria-label="Language"><option value="en">English</option><option value="he">עברית</option></select>
        <button id="orgDownload" data-needs="write">Download</button>
        <button class="ghost" id="orgCopy" data-needs="write" title="For an e-mail or a message">Copy as text</button></div>
        <p id="orgState" role="status"></p>
        <p>2. Get the answers. Import the saved file, or paste the reply in the chat. The chat also reads pictures and logs that show an answer. You approve each change.</p>
        <div class="row"><button class="ghost" id="pilotImport" data-needs="write">Import the answers</button>
        <button class="ghost" id="pilotAnswer" data-needs="write">Answer the questions here</button></div>
        <input hidden type="file" accept=".html,.htm" id="pilotFile"></div>
        ${findings?`<details open><summary>Latest AI findings${findings.finished_at?` (${esc(findings.finished_at)})`:''}</summary><article dir="auto" class="md">${typeof mdToHtml==='function'?mdToHtml(findings.answer):esc(findings.answer)}</article></details>`:''}
        ${decide.length?group('Decisions',decide):''}
        ${asked.length?`<details><summary>Waiting for the organisation (${asked.length})</summary>${group('Sent to the organisation',asked)}</details>`:''}
        ${gather.length?group('Evidence requests',gather):''}
        ${last?.questions?.length?`<details><summary>Open leads for the analyst (${last.questions.length})</summary>${last.questions.map(q=>`<article>${esc(q)}</article>`).join('')}</details>`:''}
        ${changed.length?`<details><summary>Recent automatic changes (${changed.length})</summary>${group('Changes that you can undo',changed)}</details>`:''}
        `;
      {
        // Present just one decision. Defer never calls the decision endpoint.
        const items=Array.from(box.querySelectorAll('article')).filter(a=>a.querySelector('[data-do="apply"]')&&!a.classList.contains('asked'));
        if(items.length){
          const lane=document.createElement('div');
          const more=document.createElement('details');
          more.innerHTML='<summary>More</summary>';
          const controls=box.firstElementChild; while(controls.nextSibling) more.append(controls.nextSibling);
          // the decision first, the questionnaire under it: its text sat above the card (2026-12-21)
          box.prepend(lane); box.append(more);
          let index=0;
          function show(){
            const item=items[index];
            lane.innerHTML=`<div class="step">Decision ${index+1} of ${items.length}</div>`;
            lane.appendChild(item);
            evidence(item);
            if(items.length>1&&!item.querySelector('.defer')){
              const later=document.createElement('button');
              later.className='quiet defer';
              later.textContent='Decide later';
              later.onclick=()=>{index=(index+1)%items.length;show();};
              item.querySelector('.row').append(later);
            }
          }
          items.forEach(a=>a.remove());
          more.querySelectorAll('h2').forEach(t=>{if(t.textContent.startsWith('Decisions')||t.textContent.startsWith('Evidence requests')) t.remove();});
          if(more.children.length===1) more.remove();
          show();
        }
      }
      orgSend(id,el);
      $('#pilotAnswer').onclick=()=>answers(id);
      $('#pilotImport').onclick=()=>$('#pilotFile').click();
      $('#pilotFile').onchange=async e=>{
        const file=e.target.files[0];
        if(file && file.size<=5000000) await submit(id,el,await file.text());
        else if(file) el.querySelector('footer').textContent='The file is larger than 5 MB.';
      };
      box.onclick=async e=>{
        const btn=e.target.closest('[data-do]');
        if(!btn||!here(id)) return;
        const a=list.actions[Number(btn.dataset.index)], decision=btn.dataset.do, chosen=btn.dataset.verdict;
        if((decision==='undo'||(decision==='apply'&&collect(a)))&&!await uiAsk(btn.textContent.trim()+': '+a.title+'?',{ok:btn.textContent.trim()})) return;
        if(!here(id)||!el.open) return;
        const row=btn.closest('article');
        row.querySelectorAll('button').forEach(b=>b.disabled=true);
        try{
          const result=await post(path(id)+'/actions/'+encodeURIComponent(a.id)+(decision==='undo'?'/undo':'/decide'),chosen?{decision,verdict:chosen}:{decision});
          if(!here(id)) return;
          if(result.action?.status==='pending') throw Error(result.action.error||'Still pending');
          if(tab==='chat'&&_chatCase===id&&result.action){ _acts[a.id]=result.action; drawMsgs(true); }
          refresh(id);
          if(el.open){const pos=box.scrollTop; await review(); modal.querySelector('section').scrollTop=pos;}
        }catch(err){el.querySelector('footer').textContent=err.message;row.querySelectorAll('button').forEach(b=>b.disabled=false);}
      };
    }catch(e){box.textContent='The review is not available. '+e.message;}
  }
  // What an import changes, one fact on each line; the machines that become compromised are first.
  function importLines(p){
    return [
      p.compromised_hosts?.length&&'Intact marks these machines as compromised: '+p.compromised_hosts.join(', '),
      `${p.answered} answer(s)`,
      `${p.rows} Timeline event(s) get a new verdict`+(p.true_positive_rows?`, ${p.true_positive_rows} of them True positive`:''),
      p.kept_yours&&`${p.kept_yours} earlier verdict(s) stay as they are`,
      p.changed_since&&`${p.changed_since} event(s) changed after the export`,
      p.checking&&`${p.checking} question(s) stay open, because the organisation examines them again`   // "I'll check"
    ].filter(Boolean);
  }
  async function submit(id,el,page){
    if(!here(id)||!el.open||el.dataset.busy) return;
    if(new Blob([page]).size>5000000){el.querySelector('footer').textContent='The file is larger than the 5 MB import limit.';return;}
    const note=el.querySelector('footer');
    el.dataset.busy='1';
    try{
      const url=path(id)+'/timeline/questions/import';
      note.textContent='Intact examines the answers…';
      const plan=await request(url+'?dry=1',{method:'POST',body:page});
      const lines=importLines(plan);
      note.textContent=lines.join('. ')+'.';
      if(!here(id)||!el.open||!await uiAsk('Save these answers to this case?\n\n'+lines.join('\n'),{ok:'Save the answers'})) return;
      if(!here(id)||!el.open) return;
      const result=await request(url,{method:'POST',body:page});
      el.close();
      if(here(id)){toast(result.rows?`Answers saved. ${result.rows} Timeline event(s) have a new verdict.`:'Answers saved as case notes.');refresh(id);}
    }catch(e){note.textContent=e.message;}
    finally{delete el.dataset.busy;}
  }
  const orgUrl=(id,lang,more)=>path(id)+'/timeline/questions?lang='+lang+(more||'');
  // The window first shows that Intact prepares the questions, and then the page. The server keeps the result until
  // the case changes, so an unchanged case has nothing to wait for.
  function orgSend(id,el){
    const lang=el.querySelector('#orgLang'), state=el.querySelector('#orgState');
    if(curInfo?.language==='he') lang.value='he';
    const tell=(l,text)=>{if(el.open&&lang.value===l) state.textContent=text;};
    const block=el.querySelector('.orgSend'), wait=document.createElement('div');
    wait.className='orgWait'; wait.setAttribute('role','status');
    block.before(wait);
    const page=[]; for(let x=block;x;x=x.nextElementSibling) page.push(x);
    const show=ready=>{wait.hidden=ready; if(!ready) wait.textContent=''; page.forEach(x=>{x.hidden=!ready;});};
    const got=async more=>{
      const r=await questionnaireResponse(orgUrl(id,lang.value,'&quick=1'+(more||'')),()=>{});
      return {text:await r.text(),name:/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition')||'')?.[1]||'organisation-questions.html'};
    };
    async function search(){
      const l=lang.value;
      show(false); tell(l,'');
      try{
        await questionnaireResponse(orgUrl(id,l),msg=>{
          if(lang.value===l) wait.innerHTML=`<h2>Intact prepares the questions…</h2><p>Intact analyzes the full case to find the most accurate questions${esc(/ \(\d+m \d+s\)/.exec(msg)?.[0]||'')}.</p><p>You can close this window. Intact does this again only after the case changes.</p>`;
        });
        tell(l,'Intact removed the questions that the files answer: see the case log.');
      }catch(e){tell(l,'The questions come from the rules only. The search of the files failed: '+e.message);}
      if(lang.value===l) show(true);
    }
    lang.onchange=search;
    if(_actCanWrite()) search();
    el.querySelector('#orgDownload').onclick=async()=>{
      try{
        const page=await got(), a=document.createElement('a');
        a.href=URL.createObjectURL(new Blob([page.text],{type:'text/html'}));a.download=page.name;
        document.body.append(a);a.click();a.remove();
        setTimeout(()=>URL.revokeObjectURL(a.href),4000);
      }catch(e){el.querySelector('footer').textContent='Questionnaire not available. '+e.message;}
    };
    el.querySelector('#orgCopy').onclick=async()=>{
      try{
        // The browser permits a copy only close to the click, so it gets the promise and not the text.
        const text=got('&text=1').then(p=>new Blob([p.text],{type:'text/plain'}));
        await navigator.clipboard.write([new ClipboardItem({'text/plain':text})]);
        toast('Intact copied the questions as text.');
      }catch(e){el.querySelector('footer').textContent='The copy failed: '+e.message;}
    };
  }
  async function answers(id){
    if(!here(id)) return;
    const el=dialog('Answer organisation questions'), box=el.querySelector('section');
    try{
      // The export records allowed findings and watermarks. Read only its JSON.
      const r=await questionnaireResponse(orgUrl(id,curInfo?.language==='he'?'he':'en','&quick=1'),msg=>{box.textContent=msg;});
      const text=await r.text(), open='<script type="application/json" id="intact-answers">';
      const i=text.indexOf(open)+open.length, j=text.indexOf('</script>',i);
      const meta=JSON.parse(text.slice(i,j));
      if(!here(id)||!el.open) return;
      let index=0;
      const qs=meta.questions.filter(q=>q.kind!=='file');
      const files=meta.questions.filter(q=>q.kind==='file');
      if(files.length&&!qs.length){
        box.innerHTML='<h2>Evidence to request</h2>'+files.map(q=>`<article>${esc(q.question)}</article>`).join('');
        return;
      }
      if(!qs.length) throw Error('No open questions.');
      box.innerHTML=(files.length?`<details><summary>Evidence to request (${files.length})</summary>${files.map(q=>`<p>${esc(q.question)}</p>`).join('')}</details>`:'')+qs.map((q,k)=>`<article class="orgPage" hidden>
        <span class="step">Question ${k+1} of ${qs.length}, for: ${esc(q.who||'Organisation')}</span>
        <div class="prompt" dir="auto">${esc(q.question||q.title)}</div>
        ${q.host?`<p dir="auto">Host: ${esc(q.host)}</p>`:''}${q.when?`<p dir="auto">Time: ${esc(q.when)}</p>`:''}
        ${q.table?.length?`<details><summary>Show the machines (${q.table.length})</summary>${q.table.map(r=>`<div dir="ltr">${esc(r[0])}: ${esc(r[1])}</div>`).join('')}</details>`:''}
        ${q.times?.length>1?`<details><summary>Show recorded times (${q.times.length})</summary><div dir="ltr" style="max-height:180px;overflow:auto">${q.times.map(t=>`<div>${esc(t)}</div>`).join('')}</div></details>`:''}
        ${q.why_it_matters?`<details><summary>Why this matters</summary>${esc(q.why_it_matters)}</details>`:''}
        ${['yes_no','fleet'].includes(q.kind)?['yes','no','unknown'].map((a,i)=>`<label class="choice">
          <input name="org${k}" type="radio" value="${a}">${['Yes',q.kind==='fleet'?'Not all of it':'No','I do not know'][i]}
          ${q.finding_ids?.length?['(expected activity)','(true positive)','(stays open)'][i]:''}</label>`).join(''):''}
        <input id="note${k}" dir="auto" maxlength="2000" placeholder="${q.kind==='yes_no'?'Optional context':'Your answer'}" aria-label="Context">
        </article>`).join('')+`<div class="row">
        <button class="quiet" id="orgBack">Back</button><button id="orgNext">Next</button>
        <button class="quiet" id="pilotPreview">Review answers</button></div>`;
      const pages=Array.from(box.querySelectorAll('.orgPage'));
      const selected=k=>box.querySelector(`input[name="org${k}"]:checked`)?.value||'';
      const answered=k=>['yes','no'].includes(selected(k))||$('#note'+k).value.trim();
      function step(){
        pages.forEach((page,k)=>page.hidden=k!==index);
        $('#orgBack').hidden=index===0;
        $('#orgNext').hidden=index===pages.length-1;
        $('#orgNext').textContent=selected(index)||answered(index)?'Next':'Skip question';
        $('#pilotPreview').className=index===pages.length-1?'':'quiet';
        const count=qs.filter((q,k)=>answered(k)).length;
        $('#pilotPreview').textContent=`Review answers (${count})`;
        el.querySelector('footer').textContent='Unanswered questions stay open.';
      }
      $('#orgBack').onclick=()=>{if(index) index--;step();box.scrollTop=0;};
      $('#orgNext').onclick=()=>{if(index<pages.length-1) index++;step();box.scrollTop=0;};
      box.oninput=step;
      step();
      $('#pilotPreview').onclick=()=>{
        meta.answers={};
        qs.forEach((q,k)=>{
          const answer=selected(k)==='unknown'?'':selected(k),note=$('#note'+k).value.trim();
          if(answer||note) meta.answers[q.id]={answer,note};
        });
        if(!Object.keys(meta.answers).length){el.querySelector('footer').textContent='No answers selected. All questions stay open.';return;}
        meta.answered_by=_chatMe||'Analyst';
        meta.answered_at=new Date().toISOString();
        submit(id,el,text.slice(0,i)+JSON.stringify(meta).replace(/</g,'\\u003c')+text.slice(j));
      };
    }catch(e){box.textContent=e.message;}
  }
  function clearNote(id){draft(id).note='';}
  return {importLines,open,stage,send,refresh,answers,review,capture,capability,clearNote};
})();
