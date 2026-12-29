/* Static demo scenarios.
 *
 * Like the PRISM dashboard demo, this page needs no backend: every report
 * below is synthetic (lab.example.test) and is triaged by the real browser
 * logic in triage.js, which mirrors the Python package. Nothing is
 * uploaded, stored, or sent anywhere, and no target is contacted.
 */

const base = {
  reporter: 'synthetic-researcher',
  evidence: 'Redacted lab screenshot and request/response capture, tokens removed.',
  environment: 'Synthetic lab build 0.1.0, test account role: standard user',
};

export const SCENARIOS = [
  {
    ...base,
    title: 'Stored XSS in synthetic lab profile display name',
    asset: 'https://lab.example.test/profile',
    vuln_type: 'Stored XSS',
    description: 'Synthetic lab only: a display name containing markup is rendered without encoding on the profile page.',
    steps: '1. Sign in to the synthetic lab with a test account.\n2. Set the display name to a harmless markup marker.\n3. Reload the profile page and observe the marker rendered as markup.',
    expected: 'Display name is shown as plain text.',
    actual: 'Display name markup is rendered in the page.',
    cvss31: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',
  },
  {
    ...base,
    title: 'IDOR allows viewing another synthetic lab invoice',
    asset: 'https://lab.example.test/invoices/1002',
    vuln_type: 'IDOR',
    description: 'Changing the invoice id in the synthetic lab returns another test account invoice without an ownership check.',
    steps: '1. Sign in as synthetic user A.\n2. Open invoice 1001.\n3. Change the id to 1002 and observe user B invoice.',
    expected: 'Access denied for invoices owned by other accounts.',
    actual: 'Other account invoice is returned.',
    cvss31: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
  },
  {
    ...base,
    title: 'SQL injection in synthetic lab search parameter',
    asset: 'https://lab.example.test/search',
    vuln_type: 'SQL Injection',
    description: 'Synthetic lab search parameter reflects database errors for a quote character, suggesting unsanitized query building.',
    steps: '1. Open synthetic lab search.\n2. Submit a single quote.\n3. Observe a database error in the response.',
    expected: 'Input is treated as data and no database error is shown.',
    actual: 'Database error is returned.',
    cvss31: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  },
  {
    ...base,
    title: 'Open redirect on synthetic lab logout page',
    asset: 'https://lab.example.test/logout?next=https://example.test',
    vuln_type: 'Open Redirect',
    description: 'The synthetic lab logout next parameter redirects to an external site without an allowlist.',
    steps: '1. Visit the synthetic lab logout link with an external next value.\n2. Observe the external redirect.',
    expected: 'Only relative or allowlisted destinations are honoured.',
    actual: 'External destination is honoured.',
    cvss31: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
  },
  {
    ...base,
    title: 'Race condition in synthetic lab coupon redemption',
    asset: 'https://lab.example.test/coupons/redeem',
    vuln_type: 'Race Condition',
    description: 'Parallel redemption requests in the synthetic lab apply one coupon more than once.',
    steps: '1. Sign in to the synthetic lab.\n2. Send parallel redeem requests for one coupon.\n3. Observe multiple credits.',
    expected: 'Coupon is redeemed exactly once.',
    actual: 'Coupon credit is applied multiple times.',
    cvss31: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N',
  },
];

export const DUPLICATE_REPORT = { ...SCENARIOS[0] };
export const UNIQUE_REPORT = { ...SCENARIOS[4] };
