/* ===== Incident Analyst page (NIST SP 800-61 style report) ===== */
function incAnalyze(t){const sc=INC.map(inc=>{const hits=inc.re.filter(r=>r[1].test(t));return{inc,n:hits.length,hits:hits.map(h=>h[0])}}).filter(x=>x.n>0).sort((a,b)=>b.n-a.n);
 sc.forEach(x=>x.conf=x.n>=3?'High':x.n===2?'Medium':'Low');return{top:sc[0]||null,others:sc.slice(1)}}
const PTPL=`You are a defensive cybersecurity analyst.
Use ONLY the supplied context: the incident description, CVE dataset excerpts and NIST SP 800-61 excerpts.

Rules
1. Never invent CVE IDs, incident names, statistics or attacker names. If something is not in the context, say "not in the provided data".
2. State a confidence (Low / Medium / High) and list the evidence behind the conclusion.
3. Structure the answer by NIST SP 800-61 phases: Preparation, Detection & Analysis, Containment, Eradication, Recovery, Post-incident activity.
4. Defensive guidance only: no exploit code, malware, phishing or evasion instructions.
5. Recommend human verification before any irreversible action.
6. Cite the source of each claim (document and section, or dataset ID).
7. If the symptoms fit a non-malicious cause (for example a driver fault), say so.`;
$('#ptpl').textContent=PTPL;
['A computer is locked and a screen asks for payment in cryptocurrency to release it','A web server is unresponsive and its network traffic is very high; resources seem depleted','My computer shows a blue screen and keeps rebooting','I clicked a link and entered my password on a fake login page'].forEach(q=>{const c=document.createElement('span');c.className='chip';c.textContent=q.length>55?q.slice(0,52)+'…':q;c.title=q;c.onclick=()=>{$('#iin').value=q;$('#ibtn').click()};$('#ichips').append(c)});
function incText(r){const i=r.top.inc;return[`INCIDENT REPORT (CyberGuard AI, demo)`,`Type: ${i.name} | Confidence: ${r.top.conf}`,`Evidence: ${r.top.hits.join('; ')}`,'',i.summary,'',...PH.flatMap(([k,l])=>[l.toUpperCase(),...i.nist[k].map(x=>'- '+x)]),'','PREVENTION',...i.prevent.map(x=>'- '+x),'','Reference: NIST SP 800-61. Pattern-based guidance; confirm with logs or a professional.'].join('\n')}
$('#ibtn').onclick=async()=>{const t=$('#iin').value,o=$('#iout');if(!t.trim()){o.innerHTML='<div class="card" style="border-color:var(--r)">Please describe the incident first.</div>';return}
 o.innerHTML='<div class=card><span class=spin></span> Analyzing incident…</div>';
 try{const r=await API.incident(t);const li=a=>'<ul>'+a.map(x=>`<li>${esc(x)}</li>`).join('')+'</ul>';
 if(!r.top){o.innerHTML=`<div class=card><h3>Not enough information to classify this</h3><p class=mu>No known incident pattern matched, and the analyst will not guess. Add details such as:</p>${li(['What exactly do you see on screen or in logs?','Which device, account or service is affected?','When did it start and what changed just before?','Are there messages, files or network symptoms?'])}</div>`;return}
 const i=r.top.inc,cs={High:'var(--r)',Medium:'var(--o)',Low:'var(--y)'}[r.top.conf];
 const ex=i.cve?CVE_DATA.filter(x=>x.cats.includes(i.cve)).slice(0,3):[];
 o.innerHTML=`<div class=card><div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap"><h3 style="margin:0">${esc(i.name)}</h3><span class=pill style="background:${cs};color:#000">${r.top.conf.toUpperCase()} CONFIDENCE</span></div>
 <p>${esc(i.summary)}</p>${r.ai_summary?`<div class=blk><b>AI summary</b> <span class=mu>(generated from the analysis above; verify before acting)</span><p>${esc(r.ai_summary)}</p></div>`:''}<h3>Evidence matched</h3>${li(r.top.hits.map(h=>'✓ '+h))}
 ${r.others.length?`<p class=mu>Also consider: ${r.others.map(x=>esc(x.inc.name)).join(', ')}</p>`:''}
 <h3>Questions to narrow it down</h3>${li(i.ask)}
 <h3>Possible attack scenario</h3><p class=mu>Possible, not confirmed, entry routes:</p>${li(i.vec)}
 <h3>Attacker profile</h3><p>${esc(i.att)}</p>
 <h3>Response by lifecycle phase</h3>${PH.map(([k,l],n)=>`<details ${n===2?'open':''}><summary>${n+1}. ${l}</summary>${li(i.nist[k])}</details>`).join('')}
 <h3>Prevention</h3>${li(i.prevent)}
 <h3>Related vulnerabilities</h3><p class=mu>${esc(i.cveNote)}</p>${ex.map(x=>`<div class=cvrow data-id="${x.id}"><span class=cvid>${x.id}</span><div>${esc(x.text)}</div></div>`).join('')}
 <h3>References</h3><ul>${i.refs.map(k=>`<li><a style="color:var(--ac)" href="${REF[k][1]}" target="_blank" rel="noopener">${REF[k][0]}</a></li>`).join('')}</ul>
 <div class=card style="margin-top:8px"><b>Plain-language version</b><p id=isim class=mu style="display:none">${esc(i.simple)}</p><button class="btn ghost" id=isb>Explain Simply</button> <button class="btn ghost" id=icp>Copy report</button> <span id=icm class=mu></span></div>
 <p class=note>This is pattern-based guidance, not a forensic finding. Confirm with logs or a professional before irreversible actions.</p></div>`;
 $('#isb').onclick=()=>{$('#isim').style.display='block'};
 $('#icp').onclick=async()=>{try{await navigator.clipboard.writeText(incText(r));$('#icm').textContent='Copied.'}catch(e){$('#icm').textContent='Copy blocked by the browser; select the text manually.'}};
 o.querySelectorAll('.cvrow').forEach(e=>e.onclick=()=>{go('cve');cveInit();cveDetail(e.dataset.id)})}catch(e){o.innerHTML='<div class=card style="border-color:var(--r)">Incident analysis failed. Please try again.</div>'}};
