/* ===== API client =====
   Talks to the FastAPI backend when it is reachable, otherwise falls back to the local demo engine. */
const API={mode:'demo',base:'',caps:{},
 async detect(){
  const base=CG_CONFIG.API_BASE;
  try{const c=new AbortController();const t=setTimeout(()=>c.abort(),1500);
   const r=await fetch(base+'/api/health',{signal:c.signal});clearTimeout(t);
   if(!r.ok)throw new Error('health');const j=await r.json();
   if(j.status!=='ok')throw new Error('health');
   this.mode='backend';this.base=base;this.caps=j.capabilities||{};
  }catch(e){this.mode='demo';this.caps={}}
  badge();
 },
 fallback(){this.mode='demo';badge()},
 async post(path,body){
  const r=await fetch(this.base+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok)throw new Error(path+' -> HTTP '+r.status);return r.json();
 },
 async analyze(text,type){
  if(this.mode==='backend'){try{return await this.post('/api/analyze',{text,type})}catch(e){console.warn(e);this.fallback()}}
  await delay(700);return Engine.analyze(text);
 },
 async chat(text){
  if(this.mode==='backend'){try{return (await this.post('/api/chat',{message:text})).reply}catch(e){console.warn(e);this.fallback()}}
  await delay(500);return Engine.chat(text);
 },
 async incident(text){
  if(this.mode==='backend'){
   try{const r=await this.post('/api/incident',{text});
    const m=x=>x?{inc:INC.find(i=>i.id===x.id),n:x.n,conf:x.conf,hits:x.hits}:null;
    return{top:m(r.top),others:(r.others||[]).map(m).filter(Boolean),ai_summary:r.ai_summary||null};
   }catch(e){console.warn(e);this.fallback()}}
  await delay(600);return incAnalyze(text);
 }};
function badge(){
 const b=$('#modebadge');if(!b)return;
 const llm=API.caps&&API.caps.llm&&API.caps.llm.enabled;
 b.className='badge '+(API.mode==='backend'?'ok':'demo');
 b.textContent=API.mode==='backend'?('Backend connected'+(llm?' + LLM':'')):'Demo mode (offline)';
 b.title=API.mode==='backend'?'Using the FastAPI backend':'Backend not reachable: using the in-browser demo engine';
 const er=$('#emailrow');if(er)er.style.display=(API.caps&&API.caps.hibp)?'block':'none';
}
