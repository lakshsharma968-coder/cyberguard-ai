/* ===== App: state, routing, dashboard, analyzer, assistant, simulator, profile, hub, intel ===== */
/* ===== state ===== */
let S={cats:{},done:0,threats:0,high:0,sc:{}};
const score=()=>Math.round(Object.values(S.cats).reduce((a,b)=>a+b,0)/CATS.length);
/* ===== ui: routing ===== */
const PAGES=[['home','Dashboard'],['analyzer','Threat Analyzer'],['assistant','AI Assistant'],['incident','Incident Analyst'],['cve','CVE Database'],['sim','Scam Simulator'],['profile','Risk Profile'],['hub','Knowledge Hub'],['intel','Threat Intelligence'],['about','About']];
PAGES.forEach(p=>{const a=document.createElement('a');a.textContent=p[1];a.dataset.p=p[0];a.onclick=()=>go(p[0]);$('#nav').append(a)});
const th=document.createElement('a');th.textContent='◐';th.onclick=()=>{const r=document.documentElement;r.dataset.theme=r.dataset.theme==='light'?'dark':'light'};$('#nav').append(th);const mb=document.createElement('span');mb.id='modebadge';mb.className='badge demo';mb.textContent='Connecting…';document.body.append(mb);
function go(p){document.querySelectorAll('.sec').forEach(s=>s.classList.toggle('on',s.id===p));document.querySelectorAll('nav a[data-p]').forEach(a=>a.classList.toggle('on',a.dataset.p===p));({home:dash,profile:prof,sim:simList,cve:cveInit,intel:intelInit})[p]?.();scrollTo(0,0)}
document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>go(b.dataset.go));
function bars(el){el.innerHTML=CATS.map(c=>`<div style="margin:8px 0"><div style="display:flex;justify-content:space-between;font-size:13px"><span>${c}</span><span class=mu>${S.cats[c]}</span></div><div class=bar><b style="width:${S.cats[c]}%"></b></div></div>`).join('')}
function dash(){const s=score();$('#stats').innerHTML=[['Cyber Safety Score',s+'/100'],['Threats Analyzed',S.threats],['High-Risk Threats',S.high],['Scenarios Completed',S.done],['Protection Level',s>=75?'Strong':s>=55?'Moderate':'Building'],['CVE Records Loaded',CVE_DATA.length]].map(x=>`<div class=card><div class=mu>${x[0]}</div><div class=big>${x[1]}</div></div>`).join('');bars($('#dashbars'))}
/* analyzer */
let tab='Message';$('#atabs').innerHTML=['Message','URL','Email','Scenario'].map(t=>`<span class="tab ${t==tab?'on':''}">${t}</span>`).join('');
$('#atabs').onclick=e=>{if(!e.target.classList.contains('tab'))return;tab=e.target.textContent;document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t===e.target));$('#ain').placeholder=tab==='URL'?'Paste a suspicious URL…':'Paste suspicious content here…'};
$('#abtn').onclick=async()=>{const t=$('#ain').value;const o=$('#aout');if(!t.trim()){o.innerHTML='<div class="card" style="border-color:var(--r)">Please paste some content first.</div>';return}
 o.innerHTML='<div class=card><span class=spin></span> Building Threat DNA…</div>';
 try{const r=await API.analyze(t,tab);S.threats++;if(r.score>=55)S.high++;
 const li=a=>'<ul>'+a.map(x=>`<li>${x}</li>`).join('')+'</ul>';
 o.innerHTML=`<div class=card><div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap"><div class=big style="color:${LC[r.level]}">${r.score}/100</div><span class=pill style="background:${LC[r.level]};color:#000">${r.level} RISK</span><b>${r.type}</b></div>
 <div class=bar style="margin:12px 0"><b style="width:${r.score}%;background:${LC[r.level]}"></b></div>
 <h3>Cyber Threat DNA</h3><div class=dna>${Object.entries(r.dna).map(([k,v])=>`<div><span class=mu>${k}</span><b>${v}</b></div>`).join('')}</div>
 ${cveBlock(t)}${extraBlocks(r)}<h3 style="margin-top:12px">Indicators Detected</h3>${r.hits.length?li(r.hits.map(h=>'✓ '+h)):'<p class=mu>None found. Still stay cautious.</p>'}
 <p><b>Attack technique:</b> ${r.technique}</p>
 <div class=grid><div><h3 style="color:var(--r)">Do NOT</h3>${li(r.dont)}</div><div><h3 style="color:var(--g)">Do immediately</h3>${li(r.does)}</div></div>
 <h3>Next steps</h3>${li(r.next)}<h3>Prevention</h3>${li(r.tips)}
 <div class=card style="margin-top:8px"><b>Why should I care?</b><p>${r.care}</p><button class="btn ghost" id="ex">Explain Simply</button><p id="exo" class=mu></p></div></div>`;
 $('#ex').onclick=()=>$('#exo').textContent=r.simple}catch(e){o.innerHTML='<div class=card style="border-color:var(--r)">Analysis failed. Please try again.</div>'}};
/* chat */
function add(t,w){const d=document.createElement('div');d.className='m '+w;d.textContent=t;$('#chat').append(d);$('#chat').scrollTop=1e9;return d}
add("Hi, I'm your CyberGuard co-pilot. Describe a suspicious message or what happened, and I'll give you steps.",'b');
['Is this message a scam?','Analyze this URL','I clicked a suspicious link','Someone is asking for my OTP','Is this internship offer genuine?','My social media account was hacked','How can I secure my laptop?'].forEach(q=>{const c=document.createElement('span');c.className='chip';c.textContent=q;c.onclick=()=>send(q);$('#chips').append(c)});
async function send(t){t=t||$('#cin').value.trim();if(!t)return;$('#cin').value='';add(t,'u');const l=add('Analyzing…','b');try{l.textContent=await API.chat(t)}catch(e){l.textContent='Something went wrong. Please retry.'}}
$('#csend').onclick=()=>send();$('#cin').addEventListener('keydown',e=>{if(e.key==='Enter')send()});
/* simulator */
function simList(){$('#simbody').innerHTML='<div class=grid>'+SC.map((s,i)=>`<div class=card><h3>${s.n}</h3><p class=mu>${S.sc[i]===undefined?'Not attempted':S.sc[i]?'✓ Passed':'✗ Retry'}</p><button class=btn data-i=${i}>Start</button></div>`).join('')+'</div>';document.querySelectorAll('[data-i]').forEach(b=>b.onclick=()=>play(+b.dataset.i))}
function play(i){const s=SC[i];$('#simbody').innerHTML=`<div class=card><h3>${s.n}</h3><p>${s.s}</p><b>What would you do?</b>${s.o.map((o,k)=>`<button class=opt data-k=${k}>${o}</button>`).join('')}<div id=res></div></div>`;
 document.querySelectorAll('.opt').forEach(b=>b.onclick=()=>{const ok=+b.dataset.k===s.c;document.querySelectorAll('.opt').forEach(x=>x.disabled=true);
 S.cats[s.cat]=Math.max(0,Math.min(100,S.cats[s.cat]+(ok?10:-5)));S.cats['Online Behavior']=Math.min(100,S.cats['Online Behavior']+(ok?2:0));if(S.sc[i]===undefined)S.done++;S.sc[i]=ok;
 $('#res').innerHTML=`<h3 style="color:${ok?'var(--g)':'var(--r)'}">${ok?'Correct':'Incorrect'}</h3><p><b>Why:</b> ${s.w}</p><p><b>Attacker's goal:</b> ${s.a}</p><p><b>Safe response:</b> ${s.o[s.c]}</p><p><b>Lesson:</b> ${s.l}</p><button class=btn id=back>Back to scenarios</button>`;$('#back').onclick=simList})}
/* profile */
function prof(){const e=Object.entries(S.cats).sort((a,b)=>b[1]-a[1]);const best=e[0],worst=e[e.length-1];
 $('#pbody').innerHTML=`<div class=card><div class=mu>Cyber Safety Score</div><div class=big>${score()}/100</div><div id=pb></div></div><div class=grid style="margin-top:12px"><div class=card><div class=mu>Strongest area</div><h3>${best[0]}</h3></div><div class=card><div class=mu>Needs improvement</div><h3>${worst[0]}</h3></div></div>
 <div class=card style="margin-top:12px"><h3>Recommendations</h3><ul><li>Complete scenarios tied to ${worst[0]} to raise it.</li><li>Enable MFA on email, banking and social accounts.</li><li>Use a password manager and unique passwords.</li></ul><p class=note>Scores are session-only in this demo; persist them via your backend later.</p></div>`;bars($('#pb'))}
/* hub */
function renderHub(){$('#hubgrid').innerHTML=Object.keys(KH).map(k=>`<div class=card style="cursor:pointer" data-k="${k}"><h3>${k}</h3><span class=mu>Tap to learn</span></div>`).join('')}
$('#hubgrid').onclick=e=>{const c=e.target.closest('[data-k]');if(!c)return;const d=KH[c.dataset.k],L=['Beginner explanation','Real-world example','Warning signs','Prevention','If attacked'];$('#hubdet').innerHTML=`<div class=card style="margin-top:12px"><h3>${c.dataset.k}</h3>${d.map((x,i)=>`<p><b>${L[i]}:</b> ${x}</p>`).join('')}</div>`;$('#hubdet').scrollIntoView({behavior:'smooth'})};
/* intel */
$('#intelgrid').innerHTML=['Latest Threats','Emerging Scam Patterns','New Vulnerabilities','AI-Powered Attacks','Cybersecurity Alerts'].map(t=>t==='New Vulnerabilities'?`<div class=card id=cvintel style="grid-column:1/-1"><h3>Vulnerability Reference (CVE)</h3></div>`:`<div class=card><h3>${t}</h3><p class=mu>No live data. Connect a threat-intelligence API to populate this panel.</p></div>`).join('');

/* extra result blocks returned by the backend (AI summary, URL reputation) */
const URLSTAT={clean:['No flag','var(--g)'],flagged:['FLAGGED','var(--r)'],unknown:['Not seen before','var(--y)'],not_configured:['Not configured','var(--mu)'],error:['Check failed','var(--o)']};
function extraBlocks(r){let o='';
 if(r.ai_summary)o+=`<div class=blk><b>AI summary</b> <span class=mu>(generated from the analysis; verify before acting)</span><p>${esc(r.ai_summary)}</p></div>`;
 if(r.url_checks&&r.url_checks.length)o+='<div class=blk><b>URL reputation</b><p class=mu>Only an external provider flag counts as evidence. "No flag" does not prove a link is safe.</p>'+r.url_checks.map(u=>{const row=(n,x)=>{const s=URLSTAT[x.status]||URLSTAT.error;return`<div style="display:flex;justify-content:space-between;gap:8px;font-size:13px"><span>${n}</span><b style="color:${s[1]}">${s[0]}</b></div>${x.detail?`<div class=mu style="font-size:12px">${esc(x.detail)}</div>`:''}`};return`<div style="margin:8px 0"><code style="word-break:break-all">${esc(u.url)}</code>${row('Google Safe Browsing',u.safe_browsing)}${row('VirusTotal',u.virustotal)}</div>`}).join('')+'</div>';
 return o}
/* breach check (Have I Been Pwned, k-anonymity) */
async function sha1hex(s){const b=await crypto.subtle.digest('SHA-1',new TextEncoder().encode(s));return[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('').toUpperCase()}
$('#pwbtn').onclick=async()=>{const pw=$('#pwin').value,o=$('#pwout');if(!pw){o.textContent='Enter a password first.';return}
 o.textContent='Checking…';
 try{const h=await sha1hex(pw),pre=h.slice(0,5),suf=h.slice(5);
  const url=API.mode==='backend'?API.base+'/api/breach/password-range/'+pre:'https://api.pwnedpasswords.com/range/'+pre;
  const r=await fetch(url);if(!r.ok)throw new Error('HTTP '+r.status);
  const line=(await r.text()).split(/\r?\n/).find(l=>l.toUpperCase().startsWith(suf));const n=line?parseInt(line.split(':')[1],10):0;
  o.textContent=n>0?`Found in known breaches ${n.toLocaleString()} times. Do not use this password anywhere.`:'Not found in the Pwned Passwords data. That does not prove it is strong: use a long, unique password and MFA.';
 }catch(e){o.textContent='Could not run the check ('+(window.isSecureContext?'network or service problem':'browser needs https or localhost for hashing')+').'}
 $('#pwin').value=''};
$('#embtn').onclick=async()=>{const em=$('#emin').value.trim(),o=$('#emout');if(!/^\S+@\S+\.\S+$/.test(em)){o.textContent='Enter a valid email.';return}
 o.textContent='Checking…';try{const r=await API.post('/api/breach/email',{email:em});
  o.textContent=r.status==='found'?`Appears in ${r.breaches.length} known breach(es): ${r.breaches.join(', ')}.`:r.status==='clean'?'Not found in known breaches.':r.detail||'Lookup unavailable.'}catch(e){o.textContent='Lookup failed.'}};
/* ===== boot ===== */
function fatal(msg){document.body.insertAdjacentHTML('afterbegin',`<div class="fatal"><h3>Could not start CYBERGUARD AI</h3><p>${esc(msg)}</p><p class="mu">Serve the project over http (browsers block file:// data loading). From the repo root run <code>python -m http.server 8080</code> and open <code>http://localhost:8080/frontend/</code>, or run the FastAPI backend (see docs/SETUP.md).</p></div>`)}
async function boot(){
 try{await loadData()}catch(e){console.error(e);fatal(String(e.message||e));return}
 S.cats=Object.fromEntries(CATS.map(c=>[c,50]));
 renderHub();
 await API.detect();
 go('home');
}
boot();
