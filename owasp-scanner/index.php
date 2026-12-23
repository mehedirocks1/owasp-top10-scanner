<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Free OWASP Top 10 Scanner — One-Click Website Security Report | Infrizo Tools</title>
<meta name="description" content="Free one-click OWASP Top 10 (2021) website scanner: exposed .env/.git, HTTPS, security headers, cookies, outdated jQuery, reflected XSS signal and more — score, grade and fixes in seconds.">
<link rel="canonical" href="https://tools.infrizo.com/owasp-scanner/">
<meta property="og:title" content="Free OWASP Top 10 Scanner | Infrizo Tools">
<meta property="og:description" content="One click: OWASP Top 10 score, grade and fix list for your website. Safe checks, no sign-up.">
<meta property="og:type" content="website"><meta property="og:url" content="https://tools.infrizo.com/owasp-scanner/">
<link rel="icon" href="/assets/logo.svg"><link rel="stylesheet" href="/assets/style.css">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebApplication","name":"OWASP Top 10 Scanner by Infrizo","url":"https://tools.infrizo.com/owasp-scanner/","applicationCategory":"SecurityApplication","operatingSystem":"Web","offers":{"@type":"Offer","price":"0","priceCurrency":"USD"},"author":{"@type":"Organization","name":"Infrizo IT Solutions","url":"https://infrizo.com"}}</script>
<style>
.scanform{max-width:760px;margin:34px auto 0;text-align:left}
.scanbox{display:flex;gap:10px;background:#0b1738;border:1px solid #24407e;padding:10px;border-radius:999px;flex-wrap:wrap}
.scanbox input{flex:1;background:transparent;border:0;color:#fff;font-size:17px;padding:10px 18px;outline:none;min-width:200px}
.auth{display:flex;gap:10px;align-items:flex-start;justify-content:center;margin-top:16px;color:#a9bce6;font-size:14px;cursor:pointer}
.auth input{margin-top:3px;width:17px;height:17px;accent-color:#00c2e8}
.catgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:26px 0;text-align:left}
.catcard{background:#0b1738;border:1px solid #1e3166;border-radius:16px;padding:16px}
.catcard b{font-size:15px}.catcard small{display:block;color:#8fa3d4;margin-top:4px}
.pill{display:inline-block;padding:2px 11px;border-radius:999px;font-size:12px;font-weight:800;margin-bottom:9px}
.pill.pass{background:#0a2e22;color:#2ee6a8}.pill.warn{background:#33270a;color:#ffc857}
.pill.fail{background:#3a1020;color:#ff6b81}.pill.not_verified{background:#1b2a52;color:#a9bce6}
.sev{font-size:11px;font-weight:800;letter-spacing:.06em;text-transform:uppercase}
.sev.critical,.sev.high{color:#ff6b81}.sev.medium{color:#ffc857}.sev.low{color:#8fa3d4}
.actions{display:flex;gap:12px;justify-content:center;flex-wrap:wrap;margin-top:22px}
.btn.ghost{background:transparent;border:1px solid #24407e;color:#38d6f5!important}
.faq{max-width:860px;margin:0 auto 70px;text-align:left}.faq h2{text-align:center;margin-bottom:18px}
.faq details{background:#0b1738;border:1px solid #1e3166;border-radius:14px;padding:16px 20px;margin-bottom:12px}
.faq summary{cursor:pointer;font-weight:700}.faq p{color:#a9bce6;margin-top:8px}
@media(max-width:640px){.scanbox{border-radius:20px}}
@media print{header,footer,.scanform,.actions,.faq{display:none}body{background:#fff;color:#111}.scorecard{border:0;background:#fff}}
</style></head><body>
<header><div class="wrap nav"><a class="brand" href="/"><img src="/assets/logo.svg" alt="Infrizo">Infrizo<small>TOOLS</small></a>
<nav><a href="/">All Tools</a><a href="/dns-checker/">DNS Checker</a><a href="/adsense-approval-checker/">AdSense Checker</a><a href="https://infrizo.com">Infrizo IT Solutions</a><a class="btn" href="mailto:info@infrizo.com">Fix My Site</a></nav></div></header>
<section class="hero wrap"><div class="eyebrow">OWASP TOP 10 · ONE-CLICK SCAN</div>
<h1>Scan your website.<br><span class="grad">Get the fix list.</span></h1>
<p class="sub">Safe black-box checks mapped to the OWASP Top 10 (2021) — exposed secrets, HTTPS, headers, cookies, outdated components and more. Score, grade and exactly what to fix, in seconds.</p>
<form class="scanform" id="f">
<div class="scanbox"><input id="url" placeholder="https://yourwebsite.com" required autocomplete="off" spellcheck="false" inputmode="url">
<button class="btn" type="submit" id="go">Scan Now</button></div>
<label class="auth"><input type="checkbox" id="auth" required><span>I own this website or have permission to scan it. Safe checks only — no brute force or exploitation.</span></label>
</form>
<div class="steps"><span>✓ Free</span><span>✓ No sign-up</span><span>✓ OWASP Top 10 (2021)</span><span>✓ Honest NOT VERIFIED</span></div>
</section>
<div class="spin" id="spin">⏳ Scanning — checking all 10 OWASP categories…</div>
<main id="result" class="wrap"></main>
<section class="faq wrap"><h2>Questions</h2>
<details><summary>What does this scanner actually check?</summary><p>Exposed .env/.git files (status only — contents are never read or stored), WordPress user enumeration, open redirects, HTTPS and certificate validity, HSTS, mixed content, cookie flags, a benign reflected-XSS probe, security.txt, verbose errors, CSP and other security headers, version disclosure, outdated jQuery, and Subresource Integrity — each mapped to its OWASP Top 10 category.</p></details>
<details><summary>What does NOT VERIFIED mean?</summary><p>Some risks — SQL injection, rate limiting, MFA, logging, SSRF — cannot be proven safely from outside in one click. We mark them NOT VERIFIED and exclude them from the score instead of pretending they are safe. A full authorized audit covers them.</p></details>
<details><summary>Is it safe to run on my live site?</summary><p>Yes. It makes a handful of normal page requests, sends no injection or destructive payloads, never tries passwords, and blocks private/reserved addresses. Only scan sites you own or have permission to test.</p></details>
<details><summary>My score is low. What next?</summary><p>Fix critical and high findings first — the report orders them for you. Want it done for you? Email <a href="mailto:info@infrizo.com">info@infrizo.com</a> for a full audit and remediation by Infrizo IT Solutions.</p></details>
</section>
<footer><div class="wrap">Safe checks only · Authorized use only · A one-click scan cannot prove a site is secure.<br>© <?=date('Y')?> Infrizo IT Solutions · <a href="https://infrizo.com">infrizo.com</a> · <a href="mailto:info@infrizo.com">info@infrizo.com</a></div></footer>
<script>
const f=document.getElementById('f'),spin=document.getElementById('spin'),out=document.getElementById('result'),go=document.getElementById('go');
const esc=s=>String(s??'').replace(/[&<>\"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ICON={pass:'✓ PASS',warn:'⚠ REVIEW',fail:'✗ FAIL',not_verified:'? NOT VERIFIED'};
const CLS={pass:'pass',warn:'warn',fail:'fail',not_verified:'warn'};
let last=null;
f.addEventListener('submit',async e=>{e.preventDefault();
 const url=document.getElementById('url').value.trim();
 if(!document.getElementById('auth').checked){out.innerHTML='<div class="err">Please confirm you own this site or have permission to scan it.</div>';return;}
 spin.classList.add('on');out.innerHTML='';go.disabled=true;go.textContent='Scanning…';
 try{
  const r=await fetch('/api/owasp.php',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({url:url,authorized:true})});
  const d=await r.json();spin.classList.remove('on');go.disabled=false;go.textContent='Scan Now';
  if(d.error){out.innerHTML='<div class="err">'+esc(d.error)+'</div>';return;}
  last=d;
  const cats=d.categories.map(c=>'<div class="catcard"><span class="pill '+c.status+'">'+ICON[c.status]+'</span><br><b>'+esc(c.code)+' — '+esc(c.name)+'</b><small>'+c.checks+' check(s)</small></div>').join('');
  const order={fail:0,warn:1,not_verified:2,pass:3};
  const sevOrder={critical:0,high:1,medium:2,low:3};
  const rows=[...d.findings].sort((a,b)=>(order[a.status]-order[b.status])||(sevOrder[a.severity]-sevOrder[b.severity]))
   .map(x=>'<div class="check"><span class="'+CLS[x.status]+'" style="font-weight:800;min-width:118px">'+ICON[x.status]+'</span><b>'+esc(x.owasp)+' · '+esc(x.title)+' <span class="sev '+esc(x.severity)+'">'+esc(x.severity)+'</span><small>'+esc(x.evidence)+'</small><small><strong>Fix:</strong> '+esc(x.fix)+'</small></b></div>').join('');
  out.innerHTML='<div class="scorecard"><div class="ring" style="--p:'+d.score+'"><div>'+d.score+'</div></div>'
   +'<h2 style="margin-top:16px">Grade '+esc(d.grade)+' — '+esc(d.verdict)+'</h2>'
   +'<p style="color:#a9bce6">'+esc(d.final_url)+' · HTTP '+d.status+' · '+(d.meta.elapsed_ms/1000).toFixed(1)+'s · '+d.meta.requests+' requests</p>'
   +'<p style="margin-top:8px"><span class="pass">'+d.counts.pass+' passed</span> · <span class="warn">'+d.counts.warn+' review</span> · <span class="fail">'+d.counts.fail+' failed</span> · '+d.counts.not_verified+' not verified</p>'
   +'<div class="catgrid">'+cats+'</div>'+rows
   +'<p style="color:#8fa3d4;font-size:14px;margin-top:18px;text-align:left">'+esc(d.meta.method)+' '+esc(d.meta.disclaimer)+'</p>'
   +'<div class="actions"><button class="btn" id="dl">Download JSON report</button><button class="btn ghost" onclick="window.print()">Print / Save PDF</button><a class="btn ghost" href="mailto:info@infrizo.com?subject=OWASP%20scan%20fix%20help">Get it fixed by Infrizo</a></div></div>';
  document.getElementById('dl').onclick=()=>{
   const blob=new Blob([JSON.stringify(last,null,2)],{type:'application/json'});
   const a=document.createElement('a');a.href=URL.createObjectURL(blob);
   a.download='owasp-report-'+new URL(last.final_url).hostname+'.json';a.click();URL.revokeObjectURL(a.href);};
  out.scrollIntoView({behavior:'smooth'});
 }catch(_){spin.classList.remove('on');go.disabled=false;go.textContent='Scan Now';
  out.innerHTML='<div class="err">Scan failed — please try again.</div>';}});
</script></body></html>
