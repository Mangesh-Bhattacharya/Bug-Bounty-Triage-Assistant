const assert=require("assert");
const T=require("../demo/triage.js");
// CVSS known vectors
assert.strictEqual(T.cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").score,9.8);
assert.strictEqual(T.cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").score,6.1);
assert.strictEqual(T.cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").score,0);
// sample duplicate + ticket
const r=T.triage(T.SAMPLE_REPORT);
assert.ok(["duplicate","possible_duplicate"].includes(r.duplicate.verdict),r.duplicate.verdict);
assert.ok(r.ticket.includes("Affected asset"));
assert.ok(r.checklist.completeness===100);
assert.ok(r.remediation.join(" ").toLowerCase().includes("encode"));
// markdown parse
const md=T.parseReport("# Stored XSS in lab\nAsset: https://lab.example.test/x\nVulnerability Type: Stored XSS\nCVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N\n## Description\nMarkup rendered.");
assert.strictEqual(md.asset,"https://lab.example.test/x");
assert.strictEqual(T.triage(md).cvss31.score,6.1);
// unique report
const u=T.duplicateCheck({title:"Race condition in lab coupon redemption",asset:"https://other.example.test",vuln_type:"Race Condition",description:"double spend"});
assert.strictEqual(u.verdict,"unique");
// invalid fails closed
assert.throws(()=>T.parseReport("{}"));
assert.throws(()=>T.cvss31("CVSS:3.1/AV:X"));
console.log("JS tests passed: 6 groups");
