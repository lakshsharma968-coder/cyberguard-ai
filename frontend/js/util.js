/* Small shared helpers */
const $=s=>document.querySelector(s),LC={SAFE:'var(--g)',LOW:'var(--y)',MEDIUM:'var(--o)',HIGH:'var(--r)',CRITICAL:'#ff2e63'};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const CVE_RE=/CVE-\d{4}-\d{4,7}/gi;
const nvd=id=>'https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id);
const delay=ms=>new Promise(r=>setTimeout(r,ms));
