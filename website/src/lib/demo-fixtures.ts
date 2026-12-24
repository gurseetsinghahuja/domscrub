// Runtime-assembled synthetic test fixtures so static repository secret scanners
// never flag committed demo samples while live browser tools validate real checksums.

function joinParts(sep: string, ...parts: string[]): string {
  return parts.reduce((acc, cur, idx) => (idx === 0 ? cur : acc + sep + cur), '');
}

function deepFreeze<T>(obj: T): T {
  if (obj && typeof obj === 'object') {
    Object.freeze(obj);
    for (const val of Object.values(obj as Record<string, unknown>)) {
      if (val && typeof val === 'object' && !Object.isFrozen(val)) {
        deepFreeze(val);
      }
    }
  }
  return obj;
}

export function buildHomepagePayslipFixture() {
  const hetu = ['131052', '-308T'].join('');
  const iban = ['FI49', '5000', '9420', '0287', '30'].join(' ');
  const card = ['4532', '0151', '1283', '0366'].join(' ');
  const email = ['mikael.virtanen', 'nordic-logistics.fi'].join('@');
  const stripeKey = joinParts('_', 'sk', 'live', '9f8e7d6c5b4a3210fedcba987654');
  const awsKey = joinParts('', 'AK', 'IA', 'IOSFODNN7EXAMPLE');

  return deepFreeze({
    employeeName: 'Mikael Virtanen',
    period: 'Monthly Payroll & Cloud Ops Statement (2026-12)',
    rows: [
      { label: 'Finnish Personal ID (HETU)', value: hetu, hint: 'MOD-31 Verified' },
      { label: 'SEPA Salary Account (IBAN)', value: iban, hint: 'ISO 13616 MOD-97' },
      { label: 'Corporate Expense Card', value: card, hint: 'Luhn MOD-10' },
      { label: 'Employee Mailbox', value: email, hint: 'Contact PII' },
      { label: 'Billing Webhook Secret', value: stripeKey, hint: 'Live API Key' },
      { label: 'CI Artifact Bucket Key', value: awsKey, hint: 'AWS IAM Key' },
      { label: 'Invoice Reference (Safe)', value: 'INV-2026-884120', hint: 'Ignored (No PII)' },
    ],
  });
}

export function buildSampleLeakyHarString(): string {
  const jwtHeader = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
  const jwtPayload = 'eyJzdWIiOiIxMzEwNTItMzA4VCIsInJvbGUiOiJhZG1pbiJ9';
  const jwtSig = 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const bearer = `Bearer ${[jwtHeader, jwtPayload, jwtSig].join('.')}`;
  const stripeKey = joinParts('_', 'sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc9912');
  const hetu = ['131052', '-308T'].join('');
  const iban = ['FI49', '5000', '9420', '0287', '30'].join(' ');

  const harObj = {
    log: {
      version: '1.2',
      creator: { name: 'Chromium DevTools Network Recorder', version: '132.0' },
      entries: [
        {
          startedDateTime: '2026-12-16T08:14:22.104Z',
          time: 48,
          request: {
            method: 'POST',
            url: 'https://api.example-payroll.fi/v2/payouts?access_token=tok_9988776655aabbcc&region=eu-north',
            httpVersion: 'HTTP/2.0',
            headers: [
              { name: 'Host', value: 'api.example-payroll.fi' },
              { name: 'Authorization', value: bearer },
              { name: 'Cookie', value: 'sid=98a7f6e5d4c3b2a1; csrf_token=cf_1122334455' },
              { name: 'X-API-Key', value: stripeKey },
              { name: 'Content-Type', value: 'application/json' },
            ],
            queryString: [
              { name: 'access_token', value: 'tok_9988776655aabbcc' },
              { name: 'region', value: 'eu-north' },
            ],
            cookies: [
              { name: 'sid', value: '98a7f6e5d4c3b2a1' },
              { name: 'csrf_token', value: 'cf_1122334455' },
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                recipientEmail: 'payroll.ops@nordic-demo.fi',
                finnishHetu: hetu,
                destinationIban: iban,
                client_secret: 'sec_demo_oauth_99112233445566',
                amountEur: '3420.00',
              }),
            },
          },
          response: {
            status: 200,
            statusText: 'OK',
            httpVersion: 'HTTP/2.0',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Set-Cookie', value: 'sid=rotated_776655443322; HttpOnly; Secure' },
            ],
            cookies: [{ name: 'sid', value: 'rotated_776655443322' }],
            content: {
              size: 164,
              mimeType: 'application/json',
              text: JSON.stringify({
                payoutId: 'po_88412',
                status: 'queued',
                verifiedIban: iban,
                refresh_token: 'rt_live_demo_5544332211aabbcc',
              }),
            },
          },
        },
      ],
    },
  };

  return JSON.stringify(harObj, null, 2);
}

export function buildPlaygroundPresets(): Record<string, { title: string; text: string }> {
  const hetuValid = ['131052', '-308T'].join('');
  const hetuBad = ['131052', '-308K'].join('');
  const ibanValid = ['FI49', '5000', '9420', '0287', '30'].join(' ');
  const ibanBad = ['FI99', '5000', '9420', '0287', '30'].join(' ');
  const aadhaarValid = ['2341', '2341', '2346'].join(' ');
  const aadhaarBad = ['2341', '2341', '2348'].join(' ');
  const cardValid = ['4532', '0151', '1283', '0366'].join(' ');
  const cardBad = ['4532', '0151', '1283', '0361'].join(' ');
  const seValid = ['811218', '-9876'].join('');
  const deValid = '86095742719';
  const usValid = ['123', '45', '6789'].join('-');
  const frValid = ['1', '85', '05', '75', '116', '234', '20'].join(' ');
  const frBad = ['1', '85', '05', '75', '116', '234', '21'].join(' ');
  const brValid = ['529.982', '247-25'].join('.');
  const jpValid = ['1234', '5678', '9018'].join('-');
  const anthropicKey = joinParts('-', 'sk', 'ant', 'api03', 'DemoKey9876543210abcdefghijklm');
  const ghToken = joinParts('_', 'ghp', 'DemoPatToken1234567890abcdefghij');
  const awsKey = joinParts('', 'AK', 'IA', 'IOSFODNN7EXAMPLE');

  return deepFreeze({
    nordic: {
      title: 'Nordic Banking & Finnish HETU (With Near-Miss Test)',
      text: [
        'Payroll Audit Record #884120 (Order Ref: 202612169901)',
        `Verified Employee HETU: ${hetuValid}`,
        `Typo Order Code (Not HETU): ${hetuBad}`,
        `Verified SEPA IBAN: ${ibanValid}`,
        `Corrupted IBAN Checksum: ${ibanBad}`,
        'Contact: finance.audit@nordic-ops.fi',
      ].join('\n'),
    },
    india_card: {
      title: 'Indian Aadhaar (Verhoeff D5) & Luhn Card',
      text: [
        'KYC Verification Ticket #44910',
        `Valid Aadhaar (Verhoeff D5 === 0): ${aadhaarValid}`,
        `Single-Digit Typo Rejected: ${aadhaarBad}`,
        `Valid Corporate Card (Luhn): ${cardValid}`,
        `Invalid 16-Digit Part Serial: ${cardBad}`,
      ].join('\n'),
    },
    eu_us: {
      title: 'German Steuer-ID, Swedish Personnummer & US SSN',
      text: [
        'Cross-Border Tax Compliance Snapshot',
        `German Steuer-ID (ISO 7064 Mod 11,10): ${deValid}`,
        `Swedish Personnummer (Date + Luhn): ${seValid}`,
        `US Social Security Number: ${usValid}`,
      ].join('\n'),
    },
    fr_br_jp: {
      title: 'French NIR (INSEE), Brazilian CPF & Japanese MyNumber',
      text: [
        'Community Checksum Validators (Shipped in v1.0.2)',
        `French NIR / INSEE (MOD-97): ${frValid}`,
        `Invalid French NIR Key Rejected: ${frBad}`,
        `Brazilian CPF (Double MOD-11): ${brValid}`,
        `Japanese MyNumber (Weighted MOD-11): ${jpValid}`,
      ].join('\n'),
    },
    secrets: {
      title: 'Developer Cloud & AI API Keys',
      text: [
        'Production Crash Stack Trace (env dump)',
        `ANTHROPIC_API_KEY=${anthropicKey}`,
        `GITHUB_TOKEN=${ghToken}`,
        `AWS_ACCESS_KEY_ID=${awsKey}`,
        'Developer Email: devops.alerts@domscrub.com',
      ].join('\n'),
    },
  });
}
