/* Loads the shared knowledge base (../data/*.json) and converts it to the shapes the UI uses.
   The same JSON files are read by the FastAPI backend, so there is one source of truth. */
let RULES=[],SC=[],CATS=[],KH={},INC=[],REF={},PH=[],CVE_CATS=[],CVE_DATA=[],CVEIDX=new Map();
const rx=p=>new RegExp(p.pattern,p.flags||'i');
async function getJSON(name){if(window.CG_INLINE&&window.CG_INLINE[name])return window.CG_INLINE[name]; /* set by tools/build_standalone.py */
  const r=await fetch(CG_CONFIG.DATA_BASE+name);if(!r.ok)throw new Error(name+' -> HTTP '+r.status);return r.json()}
async function loadData(){
  const [rules,sc,kn,cc,inc,cve]=await Promise.all(['rules.json','scenarios.json','knowledge.json','cve_categories.json','incidents.json','real_cve_data.json'].map(getJSON));
  RULES=rules.rules.map(r=>[r.label,rx(r),r.weight,r.key]);
  CATS=sc.categories;
  SC=sc.scenarios.map(s=>({n:s.name,s:s.situation,o:s.options,c:s.correct,w:s.why,a:s.attacker_goal,l:s.lesson,cat:s.category}));
  KH=kn.topics;
  CVE_CATS=cc.categories.map(c=>[c.name,rx(c),c.explain]);
  PH=inc.phases;
  REF=Object.fromEntries(Object.entries(inc.refs).map(([k,v])=>[k,[v.title,v.url]]));
  INC=inc.incidents.map(i=>({id:i.id,name:i.name,re:i.patterns.map(p=>[p.label,rx(p)]),summary:i.summary,simple:i.simple,ask:i.ask,vec:i.vectors,att:i.attacker,prevent:i.prevent,nist:i.nist,cve:i.cve_category,cveNote:i.cve_note,refs:i.refs}));
  setCVE(cve);
}
function setCVE(arr){
  CVE_DATA=arr.map(x=>({...x}));
  CVEIDX=new Map(CVE_DATA.map(x=>[x.id.toUpperCase(),x]));
  CVE_DATA.forEach(x=>{x.cats=CVE_CATS.filter(c=>c[1].test(x.text)).map(c=>c[0]);x.yr=x.id.split('-')[1]});
}
