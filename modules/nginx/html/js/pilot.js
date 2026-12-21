// Guided investigation. The case remains authoritative, including after a tab switch.
const Pilot = (() => {
  let simple=true, status=null, timer, serial=0, modal, saving=false;
  try { simple=localStorage.getItem('intact.advanced')!=='1'; } catch {}
  const path=id=>'/api/cases/'+encodeURIComponent(id);
  const here=id=>sel===id && curInfo?.case_id===id;
  async function request(url, options){
    const r=await fetch(url,options);
    const d=await r.json();
    if(!r.ok || d.error) throw Error(d.error||'HTTP '+r.status);
    return d;
  }
  const post=(url,data)=>request(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  function mode(value){
    simple=value;
    document.body.classList.toggle('guided',simple);
    if($('#pilotMode')) $('#pilotMode').textContent=simple?'Advanced view':'Simple view';
    try { localStorage.setItem('intact.advanced',simple?'0':'1'); } catch {}
    focus();
    if(simple && !['chat','report','evidence'].includes(tab)) setTab('chat');
  }
  let orgSummary=null;
  function organisation(id,d){
    if(!here(id)) return;
    orgSummary=d;
    focus();
  }
  function focus(){
    const box=$('#pilotFocus');
    if(!box) return;
    if(!simple || !status || !here(status.case_id) || chatHist.length || $('#intakebox .interview')){
      box.replaceChildren();return;
    }
    const card=status.cards?.[0], questions=status.runs?.at(-1)?.questions||[];
    const pending=status.cards?.length||0;
    const org=orgSummary?.open||0;
    const paused=status.paused?.length;
    const title=card?.title||questions[0]||(org?'What can your organisation confirm?':
      paused?'AI analysis is paused':status.running?'Reviewing the evidence':_caseHasData(curInfo)?'What would you like to investigate?':'What happened?');
    const reason=card?.why||(questions.length?'Check the organisation’s answers or review the evidence before deciding.':
      org?'Answer what you know, or send a questionnaire to your team.':paused?'Review existing findings while AI is unavailable.':
      'Ask a question below or attach a file to add context.');
    const label=pending?'Review decision':questions.length||org?'Review questions':'Review case';
    const html=`<small>${pending?`Decision 1 of ${pending}`:questions.length?`Lead 1 of ${questions.length}`:'Investigation'}</small>
      <strong dir="auto">${esc(title)}</strong><p dir="auto">${esc(reason)}</p>
      <button onclick="Pilot.review()">${label}</button>
      ${org?`<button class="quiet" data-needs="write" onclick="Pilot.answers(sel)">Answer questions</button>`:''}${paused&&status.enabled&&!status.running&&!status.closed?
      '<button class="quiet" data-needs="write" onclick="Pilot.start()">Retry AI</button>':''}`;
    if(box.innerHTML!==html) box.innerHTML=html;
  }
  function mount(id){
    orgSummary=null;
    if(modal?.open && modal.dataset.case!==id) modal.close();
    status=null;
    mode(simple);
    if(tab!=='chat') refresh(id);
  }
  function paint(d){
    const last=d.runs?.at(-1), n=d.cards?.length||0, q=d.questions||0;
    const paused=d.paused?.length>0;
    const label=d.closed?'Case closed':d.running?'Investigating':!d.enabled?'Autopilot off':
      d.paused?.some(x=>/AI budget/i.test(x))?'Case budget limit':paused?'AI paused':n?'Decisions needed':q?'Questions to review':last?'Pass complete':'Waiting for analysis';
    const time=last?.finished_at ? new Date(last.finished_at).toLocaleString() : '';
    const key='intact.lastPass.'+d.case_id;
    let changes='';
    try {
      const box=$('#pilotState');
      if(!box.dataset.visit) box.dataset.visit=sessionStorage.getItem(key)||'first';
      const since=box.dataset.visit;
      if(time && since!=='first' && since<last.finished_at){
        const runs=d.runs.filter(r=>r.finished_at>since);
        changes=` · Since last visit: ${runs.length} passes, ${runs.reduce((n,r)=>n+r.applied.length,0)} automatic changes`;
      }
      if(time) sessionStorage.setItem(key,last.finished_at);
    } catch {}
    $('#pilotState').textContent=label;
    $('#pilotState').style.color=paused||n?'#f4bf63':'#85c8ff';
    $('#pilotNote').textContent=(paused?d.paused.join(' · '):time?`Last pass ${time} · ${last.applied.length} automatic changes`:
      n?'Review the proposed changes before they take effect.':q?'Check the open leads.':'Add evidence or describe what happened to start.')+changes;
    $('#pilotReview').textContent=n?`Review ${n} decision${n===1?'':'s'}`:q?'Review questions':'Review case';
    $('#pilotRun').classList.toggle('retry',paused);
    $('#pilotRun').hidden=d.closed||!d.enabled||d.running;
    $('#pilotRun').textContent=paused?'Retry AI':'Run now';
    $('#pilotRun').disabled=saving;
    _apOn=!!d.enabled;
    if($('#apbtn')) { $('#apbtn').disabled=saving||d.closed; $('#apbtn').textContent='Autopilot: '+(_apOn?'on':'off'); }
    focus();
    if($('#apwait')) $('#apwait').textContent='';
  }
  async function refresh(id){
    const seq=++serial;
    clearTimeout(timer);
    try{
      const d=await request(path(id)+'/autopilot');
      if(seq!==serial||!here(id)) return;
      status=d;
      paint(d);
    }catch{
      if(seq===serial&&here(id)){
        status=null;
        $('#pilotState').textContent='Status unavailable';
        $('#pilotNote').textContent='Checking again shortly.';
        $('#pilotRun').hidden=true;
        if($('#apbtn')) $('#apbtn').disabled=true;
      }
    }finally{
      if(seq===serial && here(id)) timer=setTimeout(function poll(){
        if(!here(id)) return;
        if(document.hidden||frameHidden()) timer=setTimeout(poll,12000);
        else refresh(id);
      },status?.running?4000:20000);
    }
  }
  async function start(toggle=false){
    const id=sel;
    if(saving||!here(id)||status?.case_id!==id) return;
    const on=toggle?!status.enabled:status.enabled;
    if(toggle && on && !confirm('Enable automatic evidence-backed changes? They are logged and can be undone. Collections and report edits still need approval.')) return;
    saving=true;
    paint(status);
    try {
      await post(path(id)+'/autopilot',toggle?{enabled:on,run:on}:{run:true});
      if(here(id)) toast(on?'Investigation requested. Follow progress here.':'Autopilot off.');
    } catch(e){ if(here(id)) toast('Request failed. '+e.message); }
    finally { saving=false; if(here(id)) refresh(id); }
  }
  function dialog(title){
    modal?.remove();
    const el=document.createElement('dialog');
    el.className='pilotDialog';
    el.dataset.case=sel;
    el.innerHTML=`<header><strong>${esc(title)}</strong><button class="ghost">Close</button></header><section>Loading…</section><footer role="status"></footer>`;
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
      const org=orgSummary;
      if(!here(id)||!el.open) return;
      const last=d.runs?.at(-1), cards=list.actions.filter(a=>a.status==='pending');
      const collect=a=>['hunt','collect'].includes(a.kind)||/^run_/.test(a.action);
      function group(label,rows){
        return `<h2>${label} · ${rows.length}</h2>`+rows.map(a=>{
          const i=list.actions.indexOf(a);
          return `<article><strong>${esc(a.title)}</strong>
            <p>${esc(a.why)}</p>${(a.preview||[]).map(r=>`<div>${esc(r.label)} · ${r.before?esc(r.before)+' → ':''}${esc(r.after)}</div>`).join('')}
            <div class="row">${!a.can_decide?'Awaiting an authorised analyst':a.status==='applied'?
            `<button class="ghost" data-index="${i}" data-do="undo">Undo</button>`:
            `<button data-index="${i}" data-do="apply">${collect(a)?'Approve and start':'Apply change'}</button>
            <button class="ghost" data-index="${i}" data-do="reject">Reject</button>`}</div></article>`;
        }).join('');
      }
      box.innerHTML=`<div class="row"><b>Organisation</b> ${org?`${org.questions} question${org.questions===1?"":"s"} · ${org.requests} log request${org.requests===1?"":"s"}`:'Count unavailable'}
        <button id="pilotAnswer" data-needs="write">Answer here</button>
        <details><summary>Share or import</summary>
        <button class="ghost" id="pilotImport" data-needs="write">Import answers</button>
        <input hidden type="file" accept=".html,.htm" id="pilotFile">
        ${['en','he'].map((l,i)=>`<a class="dlbtn" href="${path(id)}/timeline/questions?refine=0&lang=${l}" onclick="return qDownload(event,this.href)">${i?'עברית':'Export English'}</a>`).join('')}</details></div>
        ${group('Decisions',cards.filter(a=>!collect(a)))}
        ${group('Evidence requests',cards.filter(collect))}
        <details><summary>Open leads (${last?.questions?.length||0})</summary>${(last?.questions||[]).map(q=>`<article>${esc(q)}</article>`).join('')||'None recorded'}</details>
        <h2>Report review</h2>
        <p>${window._md?.trim()?'Report available':'No report yet'} · ${cards.length} pending decisions · ${org?org.open:'Unknown'} organisation item${org?.open===1?"":"s"}.
        ${d.running?'Investigation in progress.':''} ${esc((d.paused||[]).join(' '))} Review unresolved evidence before export.</p>
        <button id="pilotReport">Open report</button>
        <details><summary>Recent automatic changes</summary>${group('Reversible changes',list.actions.filter(a=>a.origin==='autopilot'&&a.status==='applied'&&a.undoable!==false&&!collect(a)).slice(-20).reverse())}</details>
        <details><summary>Investigation history</summary>${(d.runs||[]).slice().reverse().map(r=>`<article>${esc(r.finished_at)}<div style="white-space:pre-wrap">${esc(r.summary)}</div></article>`).join('')}</details>`;
      if(simple){
        // Present just one decision. Defer never calls the decision endpoint.
        const items=Array.from(box.querySelectorAll('article')).filter(a=>a.querySelector('[data-do="apply"]'));
        if(items.length){
          const lane=document.createElement('div');
          const more=document.createElement('details');
          more.innerHTML='<summary>Other questions, report and history</summary>';
          while(box.firstChild) more.append(box.firstChild);
          box.append(lane,more);
          let index=0;
          function show(){
            const item=items[index];
            lane.innerHTML=`<div class="step">Decision ${index+1} of ${items.length}</div>`;
            lane.appendChild(item);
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
          show();
        }
      }
      $('#pilotReport').onclick=()=>{el.close();setTab('report');};
      if(org && !org.open) $('#pilotAnswer').hidden=true;
      $('#pilotAnswer').onclick=()=>answers(id);
      $('#pilotImport').onclick=()=>$('#pilotFile').click();
      $('#pilotFile').onchange=async e=>{
        const file=e.target.files[0];
        if(file && file.size<=5000000) await submit(id,el,await file.text());
        else if(file) el.querySelector('footer').textContent='File exceeds 5 MB.';
      };
      box.onclick=async e=>{
        const btn=e.target.closest('[data-do]');
        if(!btn||!here(id)) return;
        const a=list.actions[Number(btn.dataset.index)], decision=btn.dataset.do;
        if((decision==='undo'||(decision==='apply'&&collect(a)))&&!confirm(btn.textContent+' — '+a.title+'?')) return;
        const row=btn.closest('article');
        row.querySelectorAll('button').forEach(b=>b.disabled=true);
        try{
          const result=await post(path(id)+'/actions/'+encodeURIComponent(a.id)+(decision==='undo'?'/undo':'/decide'),{decision});
          if(!here(id)) return;
          if(result.action?.status==='pending') throw Error(result.action.error||'Still pending');
          if(tab==='chat'&&_chatCase===id&&result.action){ _acts[a.id]=result.action; drawMsgs(true); }
          refresh(id);
          if(el.open){const pos=box.scrollTop; await review(); modal.querySelector('section').scrollTop=pos;}
        }catch(err){el.querySelector('footer').textContent=err.message;row.querySelectorAll('button').forEach(b=>b.disabled=false);}
      };
    }catch(e){box.textContent='Review unavailable. '+e.message;}
  }
  async function submit(id,el,page){
    if(!here(id)||!el.open||el.dataset.busy) return;
    if(new Blob([page]).size>5000000){el.querySelector('footer').textContent='File exceeds the 5 MB import limit.';return;}
    const note=el.querySelector('footer');
    el.dataset.busy='1';
    try{
      const url=path(id)+'/timeline/questions/import';
      note.textContent='Checking answers…';
      const plan=await request(url+'?dry=1',{method:'POST',body:page});
      note.textContent=`${plan.answered} answered · ${plan.rows} timeline updates · ${plan.kept_yours} prior decisions kept · ${plan.changed_since} changed since export`;
      if(plan.true_positive_rows) note.textContent+=` · ${plan.true_positive_rows} marked true positive`;
      if(plan.compromised_hosts?.length) note.textContent+=' · Will mark compromised: '+plan.compromised_hosts.join(', ');
      if(!here(id)||!el.open||!confirm(note.textContent+'\nSave these answers to this case?')) return;
      const result=await request(url,{method:'POST',body:page});
      el.close();
      if(here(id)){toast(`Saved answers · ${result.rows} timeline updates`);refresh(id);if(tab==='chat') apLoad(id);}
    }catch(e){note.textContent=e.message;}
    finally{delete el.dataset.busy;}
  }
  async function answers(id){
    if(!here(id)) return;
    const el=dialog('Answer organisation questions'), box=el.querySelector('section');
    try{
      // The export records allowed findings and watermarks. Read only its JSON.
      const r=await fetch(path(id)+'/timeline/questions?refine=0');
      if(!r.ok) throw Error((await r.json()).error);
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
        <span class="step">Question ${k+1} of ${qs.length} · ${esc(q.who||'Organisation')}</span>
        <div class="prompt" dir="auto">${esc(q.question||q.title)}</div>
        <p dir="auto">${esc([q.host,q.when].filter(Boolean).join(' · '))}</p>
        ${q.why_it_matters?`<details><summary>Why this matters</summary>${esc(q.why_it_matters)}</details>`:''}
        ${q.kind==='yes_no'?['yes','no','unknown'].map((a,i)=>`<label class="choice">
          <input name="org${k}" type="radio" value="${a}">${['Yes','No','I don’t know'][i]}
          ${q.finding_ids?.length?[' · mark known',' · mark true positive',' · leave open'][i]:''}</label>`).join(''):''}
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
        if(!Object.keys(meta.answers).length){el.querySelector('footer').textContent='No answers selected. All questions remain open.';return;}
        meta.answered_by=_chatMe||'Analyst';
        meta.answered_at=new Date().toISOString();
        submit(id,el,text.slice(0,i)+JSON.stringify(meta).replace(/</g,'\\u003c')+text.slice(j));
      };
    }catch(e){box.textContent=e.message;}
  }
  async function intake(id,skip){
    const area=$('#intakebox');
    if(!area||area.dataset.busy||!here(id)) return;
    const answers={};
    area.querySelectorAll('textarea').forEach(t=>{if(t.value.trim()) answers[t.dataset.q]=t.value.trim();});
    if(!skip&&!Object.keys(answers).length){toast('Add context or continue without notes.');return;}
    if(skip&&Object.keys(answers).length&&!confirm('Discard these intake notes?')) return;
    const he=!!area.querySelector('[dir="rtl"]');
    area.dataset.busy='1';
    let saved=false;
    try{
      const d=await request(path(id)+'/autopilot');
      if(!here(id)||!area.isConnected) return;
      if(d.closed) throw Error('Case closed');
      await post(path(id)+'/intake',skip?{skip:true}:{answers});
      saved=true;
      area.innerHTML='';focus();
      if(!here(id)||!area.isConnected) return;
      if(d.enabled){
        if(!d.running) await post(path(id)+'/autopilot',{run:true});
        if(here(id)){toast(d.running?'Investigation already running.':'Investigation requested. Follow progress here.');refresh(id);}
      }else if(!skip){
        const q=$('#q');
        if(!q||q.value.trim()||_asking){toast('Context saved. Ask for an investigation in chat when ready.');return;}
        q.value=he?'חקור את התיק לפי המידע שסיפקתי.':'Investigate this case using my notes. Identify affected hosts, accounts and questions for the organisation.';
        deepAsk(id);
      }else toast('Autopilot is off. Add evidence or ask a question to begin.');
    }catch(e){if(here(id)) toast((saved?'Intake saved. Could not start. ':'Intake not confirmed. ')+e.message);}
    finally{delete area.dataset.busy;}
  }
  async function inbox(){
    const el=dialog('Cases needing attention'),box=el.querySelector('section');
    try{
      const d=await request('/api/cases/inbox');
      box.innerHTML=d.cases.map((c,i)=>`<article class="row"><strong>${esc(c.name||c.case_id)}</strong>
        ${Number(c.count)} review items ${c.paused?' · paused':''}
        <button class="ghost" data-i="${i}">Set active case</button></article>`).join('')||'No pending decisions, leads or pauses.';
      box.onclick=e=>{if(e.target.hasAttribute('data-i')){el.close();rowClick(d.cases[e.target.dataset.i].case_id);}};
    }catch(e){box.textContent=e.message;}
  }
  function interview(id,d,area){
    const he=d.language==='he', qs=d.questions||[];
    if(!qs.length) return;
    let step=0;
    area.innerHTML=`<section class="interview" data-needs="write" dir="${he?'rtl':'ltr'}">
      <div class="step" aria-live="polite"></div>
      ${qs.map((q,k)=>`<div class="page"><label class="iq" style="color:inherit" for="iq${k}">${esc(q.text)}</label>
        <textarea dir="auto" id="iq${k}" data-q="${esc(q.id)}" placeholder="${he?'כתבו רק מה שידוע לכם':'Share what you know. A short answer is fine.'}"></textarea></div>`).join('')}
      <div class="row"><button class="quiet" id="pilotBack">${he?'חזרה':'Back'}</button>
        <button id="pilotNext"></button><button class="quiet" id="pilotBegin"></button></div></section>`;
    const pages=Array.from(area.querySelectorAll('.page'));
    const fields=Array.from(area.querySelectorAll('textarea'));
    const back=$('#pilotBack'), next=$('#pilotNext'), begin=$('#pilotBegin');
    const finish=()=>intake(id,!fields.some(t=>t.value.trim()));
    function draw(){
      const end=step===qs.length-1;
      pages.forEach((page,k)=>page.hidden=k!==step);
      area.querySelector('.step').textContent=he?`שאלה ${step+1} מתוך ${qs.length} · לא חובה`:`Question ${step+1} of ${qs.length} · Optional`;
      back.hidden=step===0;
      next.textContent=end?(he?'התחלת חקירה':'Start investigation'):fields[step].value.trim()?(he?'הבא':'Next'):(he?'דילוג':'Skip question');
      begin.hidden=end;
      begin.textContent=he?'התחלה עם המידע הקיים':'Start with what I have';
    }
    next.onclick=()=>{if(step===qs.length-1) return finish();step++;draw();fields[step].focus();};
    back.onclick=()=>{if(step) step--;draw();fields[step].focus();};
    begin.onclick=finish;
    focus();
    area.oninput=draw;
    draw();
  }
  return {answers,focus,organisation,interview,mode,mount,refresh,start,review,intake,inbox,get simple(){return simple;}};
})();
