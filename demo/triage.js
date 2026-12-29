// Pure triage logic for the browser demo. No network, no storage.
// Mirrors the Python package: duplicate similarity, exact CVSS 3.1,
// lab checklist, remediation mapping, ticket preview.
(function (root) {
  "use strict";
  const SAMPLE_EXISTING = [
    {id:"SYNTH-000",title:"Stored XSS in profile display name (lab)",asset:"lab.example.test",vuln_type:"Stored XSS",description:"Earlier synthetic report of markup rendering in the profile display name."},
    {id:"SYNTH-099",title:"Open redirect on synthetic lab logout page",asset:"lab.example.test",vuln_type:"Open Redirect",description:"Unrelated synthetic report."}
  ];
  const SAMPLE_REPORT = {title:"Stored XSS in synthetic lab profile display name",asset:"https://lab.example.test/profile",vuln_type:"Stored XSS",reporter:"synthetic-researcher",description:"Synthetic lab only: a display name containing markup is rendered without encoding on the profile page.",steps:"1. Sign in to the synthetic lab with a test account.\n2. Set the display name to a harmless markup marker.\n3. Reload the profile page and observe the marker rendered as markup.",evidence:"Redacted lab screenshot and request/response capture, tokens removed.",expected:"Display name is shown as plain text.",actual:"Display name markup is rendered in the page.",environment:"Synthetic lab build 0.1.0, test account role: standard user",cvss31:"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"};

  function norm(s){return String(s||"").toLowerCase().replace(/[^a-z0-9 ]+/g," ").replace(/\s+/g," ").trim();}
  function tokens(s){return new Set(norm(s).split(" ").filter(Boolean));}
  function jaccard(a,b){const A=tokens(a),B=tokens(b);if(!A.size||!B.size)return 0;let i=0;A.forEach(x=>{if(B.has(x))i++;});return i/(A.size+B.size-i);}
  function assetHost(a){try{return new URL(a).hostname.toLowerCase();}catch(e){return norm(a).replace(/ /g,"");}}

  function parseReport(text){
    text=String(text||"").trim(); if(!text) throw new Error("Paste a report first.");
    if(text.startsWith("{")){const r=JSON.parse(text); if(!r.title||!r.asset) throw new Error("Report needs title and asset."); return r;}
    const r={}; const lines=text.split(/\r?\n/); let section="";
    for(const line of lines){
      const h=line.match(/^#\s+(.+)/); if(h&&!r.title){r.title=h[1].trim();continue;}
      const s=line.match(/^##\s+(.+)/); if(s){section=norm(s[1]);continue;}
      const kv=line.match(/^(Asset|Vulnerability Type|Reporter|CVSS 3\.1):\s*(.+)/i);
      if(kv){const k=norm(kv[1]); r[k==="asset"?"asset":k==="vulnerability type"?"vuln_type":k==="reporter"?"reporter":"cvss31"]=kv[2].trim();continue;}
      if(section){const key={"description":"description","steps to reproduce":"steps","evidence":"evidence","expected result":"expected","actual result":"actual","environment":"environment"}[section]; if(key) r[key]=((r[key]||"")+"\n"+line).trim();}
    }
    if(!r.title||!r.asset) throw new Error("Markdown report needs a # title and an Asset: line.");
    return r;
  }

  function duplicateCheck(report, existing){
    const matches=(existing||SAMPLE_EXISTING).map(e=>{
      const title=jaccard(report.title,e.title);
      const asset=assetHost(report.asset)===assetHost(e.asset)?1:0;
      const type=norm(report.vuln_type)===norm(e.vuln_type)?1:0;
      const desc=jaccard(report.description||"",e.description||"");
      const score=Math.round((0.5*title+0.2*asset+0.2*type+0.1*desc)*10000)/10000;
      return {id:e.id||"",title:e.title,similarity:score};
    }).sort((a,b)=>b.similarity-a.similarity);
    const best=matches[0]?matches[0].similarity:0;
    const verdict=best>=0.85?"duplicate":best>=0.65?"possible_duplicate":"unique";
    return {verdict,best_similarity:best,matches};
  }

  function roundup(v){const i=Math.round(v*100000);return i%10000===0?i/100000:(Math.floor(i/10000)+1)/10;}
  function severity(s){return s<=0?"None":s<4?"Low":s<7?"Medium":s<9?"High":"Critical";}
  function cvss31(vector){
    const m={}; const parts=String(vector||"").trim().split("/");
    if(parts[0]!=="CVSS:3.1") throw new Error("Vector must start with CVSS:3.1/");
    parts.slice(1).forEach(p=>{const[k,v]=p.split(":");m[k]=v;});
    const allowed={AV:"NALP",AC:"LH",PR:"NLH",UI:"NR",S:"UC",C:"NLH",I:"NLH",A:"NLH"};
    for(const k in allowed){if(!m[k]||!allowed[k].includes(m[k])) throw new Error("Invalid or missing CVSS metric: "+k);}
    const av={N:.85,A:.62,L:.55,P:.2}[m.AV],ac={L:.77,H:.44}[m.AC];
    const pr=(m.S==="U"?{N:.85,L:.62,H:.27}:{N:.85,L:.68,H:.5})[m.PR];
    const ui={N:.85,R:.62}[m.UI], iv={N:0,L:.22,H:.56};
    const isc=1-(1-iv[m.C])*(1-iv[m.I])*(1-iv[m.A]);
    const impact=m.S==="U"?6.42*isc:7.52*(isc-0.029)-3.25*Math.pow(isc-0.02,15);
    const exploit=8.22*av*ac*pr*ui;
    let score=impact<=0?0:roundup(Math.min(m.S==="U"?impact+exploit:1.08*(impact+exploit),10));
    score=Math.round(score*10)/10;
    return {version:"3.1",vector:String(vector).trim(),score,severity:severity(score)};
  }

  const REMEDIATION={
    "xss":["Contextually output-encode user input","Add a strict Content-Security-Policy","Validate input server-side; add regression test"],
    "sql":["Use parameterized queries everywhere","Apply least-privilege database account","Add regression tests for injection payloads"],
    "idor":["Enforce server-side authorization on every object access","Use unguessable identifiers as defence in depth","Add cross-account access tests"],
    "ssrf":["Allowlist outbound destinations","Block private/metadata address ranges","Validate redirects and DNS resolution"],
    "open redirect":["Allowlist redirect destinations","Use relative paths only","Add regression tests"],
    "csrf":["Require anti-CSRF tokens on state-changing requests","Set SameSite cookies","Verify Origin/Referer as defence in depth"]
  };
  function remediation(vulnType){
    const t=norm(vulnType);
    for(const k in REMEDIATION) if(t.includes(k)) return REMEDIATION[k];
    return ["Confirm root cause with owning team","Fix at the trust boundary, not only in the UI","Add a regression test and retest in the lab"];
  }
  function checklist(report){
    const fields=["title","asset","vuln_type","description","steps","evidence","expected","actual","environment"];
    const present=fields.filter(f=>String(report[f]||"").trim()).length;
    return {completeness:Math.round(present/fields.length*100),items:[
      "Confirm authorization and scope before any retest",
      "Reproduce only in an isolated lab with synthetic accounts and data — never production",
      "Capture redacted evidence (tokens/secrets removed) and hash it (SHA-256)",
      "Run a negative control: patched/benign input must not trigger the issue",
      "Record environment, role, and exact steps; clean up lab data",
      "Analyst confirms duplicate verdict before closing any report"]};
  }
  function triage(report, existing){
    const dup=duplicateCheck(report,existing);
    let score=null,error=null;
    try{ if(report.cvss31) score=cvss31(report.cvss31); }catch(e){ error=e.message; }
    const check=checklist(report), fix=remediation(report.vuln_type);
    const disposition=dup.verdict==="duplicate"?"Likely duplicate — analyst confirmation required":dup.verdict==="possible_duplicate"?"Possible duplicate — analyst review":"Unique — proceed to lab reproduction";
    const ticket=["# Bug Bounty Triage Ticket","", "**Title:** "+report.title,"**Affected asset:** "+report.asset,
      "**Vulnerability type:** "+(report.vuln_type||"unspecified"),"**Reporter:** "+(report.reporter||"unspecified"),
      "**Disposition:** "+disposition,"**Best duplicate similarity:** "+dup.best_similarity,
      "**CVSS 3.1:** "+(score?score.score+" ("+score.severity+") — "+score.vector:"not scored"),
      "**Report completeness:** "+check.completeness+"%","","## Evidence",report.evidence||"Not provided.",
      "","## Lab reproduction checklist",...check.items.map(i=>"- [ ] "+i),
      "","## Remediation steps",...fix.map(i=>"- "+i),
      "","_Synthetic/lab triage only. No target was contacted._"].join("\n");
    return {duplicate:dup,cvss31:score,cvss_error:error,checklist:check,remediation:fix,disposition,ticket};
  }
  const api={SAMPLE_EXISTING,SAMPLE_REPORT,parseReport,duplicateCheck,cvss31,checklist,remediation,triage};
  if(typeof module!=="undefined"&&module.exports) module.exports=api;
  root.BBTriage=api;
})(typeof window!=="undefined"?window:globalThis);
