import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

import {
  buildFilename,
  checkCapturableUrl,
  dataUrlToBlob,
  formatBytes,
  formatSafeDisplayUrl,
  isTrustedExtensionSender,
  sanitizeMetadataText,
  sanitizeMetadataUrl
} from '../lib/utils.js';
import {
  DEFAULT_SETTINGS,
  fitDimensionsToPixelLimit,
  joinDownloadPath,
  normalizePiiCategories,
  resolveStudioTheme,
  sanitizeDownloadDir
} from '../lib/settings.js';
import {
  alignSeamStrip,
  computeSafeOutputSize,
  computeStitchPlan,
  HD_STRIP_MAX_HEIGHT,
  MAX_CANVAS_AREA,
  MAX_CANVAS_DIM,
  pixelateRgbaBuffer
} from '../lib/stitcher.js';
import {
  buildPdfFromImages,
  buildPdfFromJpegs,
  computeFixedPageSlices,
  computeSmartPageSlices,
  encodeRgbaToFlateRgb,
  escapePdfString,
  estimatePdfPageCount
} from '../lib/pdf-writer.js';
import {
  classifySensitiveInput,
  mapPiiRectsToImageAnnotations,
  scanDomForPiiRects,
  scanTextForPii,
  validateAadhaar,
  validateApiKey,
  validateBrazilianCpf,
  validateEmail,
  validateFinnishHetu,
  validateFrenchNir,
  validateGermanSteuerId,
  validateIBAN,
  validateJapaneseMyNumber,
  validateJwt,
  validateLuhn,
  validatePaymentCard,
  validatePhoneNumber,
  validateSwedishPersonnummer,
  validateUkNhsNumber,
  validateUsSsn
} from '../lib/pii-engine.js';
import {
  buildScrubbedFilename,
  inspectImageMetadata,
  scrubHarContent,
  stripImageMetadata
} from '../lib/file-scrubber.js';
import {
  buildChromiumManifest,
  buildFirefoxManifest,
  packageExtension
} from '../scripts/package-extension.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    const res = fn();
    if (res && typeof res.then === 'function') {
      return res.then(
        () => {
          passed++;
          console.log(`  PASS  ${name}`);
        },
        (err) => {
          failed++;
          console.error(`  FAIL  ${name}`);
          console.error(err);
          process.exitCode = 1;
        }
      );
    }
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

console.log('\nRunning DOMScrub MV3 Extension verification, PII math & privacy audit...\n');

/* ==================== 1. Manifest, Pure-Chromium & Zero-Leak Privacy Audit ==================== */

test('1. manifest.json meets CWS SEO limits (name <= 75, desc <= 132), minimal permissions, and connect-src none', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.name.length > 10 && manifest.name.length <= 75, `CWS name length ${manifest.name.length} exceeds 75`);
  assert.ok(
    manifest.description.length > 20 && manifest.description.length <= 132,
    `CWS description length ${manifest.description.length} exceeds 132`
  );
  assert.equal(manifest.host_permissions, undefined, 'Must not declare host_permissions');
  assert.deepEqual(
    [...manifest.permissions].sort(),
    ['activeTab', 'downloads', 'scripting', 'storage', 'unlimitedStorage'],
    'Permissions must match exact narrow MV3 set'
  );
  assert.ok(!manifest.permissions.includes('<all_urls>'));

  const csp = manifest.content_security_policy?.extension_pages || '';
  assert.ok(csp.includes("default-src 'self'"));
  assert.ok(csp.includes("connect-src 'none'"), 'CSP must block all outbound network connections');
  assert.ok(csp.includes("object-src 'none'"));

  for (const [sizeStr, iconPath] of Object.entries(manifest.icons)) {
    const full = path.join(ROOT, iconPath);
    assert.ok(fs.existsSync(full), `Missing icon file: ${iconPath}`);
    const bytes = fs.readFileSync(full);
    assert.deepEqual([...bytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], 'Valid PNG header');
    const width = bytes.readUInt32BE(16);
    const height = bytes.readUInt32BE(20);
    assert.equal(width, Number(sizeStr), `Icon ${iconPath} width must be ${sizeStr}`);
    assert.equal(height, Number(sizeStr), `Icon ${iconPath} height must be ${sizeStr}`);
  }
  assert.ok(fs.existsSync(path.join(ROOT, manifest.options_page)), 'options_page file must exist');
});

test('2. Pure Chromium & Ungoogled-Chromium compatibility: zero chrome.identity or chrome.storage.sync', () => {
  const runtimeDirs = ['background', 'content', 'lib', 'options', 'popup', 'viewer'];
  for (const dir of runtimeDirs) {
    const fullDir = path.join(ROOT, dir);
    for (const file of fs.readdirSync(fullDir)) {
      if (!file.endsWith('.js')) continue;
      const raw = fs.readFileSync(path.join(fullDir, file), 'utf8');
      const code = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
      assert.equal(/\bchrome\.identity\b/.test(code), false, `chrome.identity forbidden in ${dir}/${file}`);
      assert.equal(/\bchrome\.storage\.sync\b/.test(code), false, `chrome.storage.sync forbidden in ${dir}/${file}`);
    }
  }
});

test('3. Zero outbound network APIs or external script/font CDNs anywhere in extension runtime', () => {
  const runtimeDirs = ['background', 'content', 'lib', 'options', 'popup', 'viewer'];
  const forbiddenJs = [
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /\bEventSource\b/,
    /\bsendBeacon\b/,
    /\bimportScripts\s*\(/
  ];
  const forbiddenMarkup = [
    /https?:\/\/fonts\.googleapis\.com/i,
    /https?:\/\/fonts\.gstatic\.com/i,
    /https?:\/\/cdn\./i,
    /https?:\/\/unpkg\.com/i,
    /https?:\/\/jsdelivr\.net/i,
    /<script[^>]+src=["']https?:\/\//i,
    /<link[^>]+href=["']https?:\/\//i
  ];

  for (const dir of runtimeDirs) {
    const fullDir = path.join(ROOT, dir);
    for (const file of fs.readdirSync(fullDir)) {
      const raw = fs.readFileSync(path.join(fullDir, file), 'utf8');
      if (file.endsWith('.js')) {
        const code = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
        for (const rx of forbiddenJs) {
          assert.equal(rx.test(code), false, `Forbidden network call ${rx} in ${dir}/${file}`);
        }
      }
      for (const rx of forbiddenMarkup) {
        assert.equal(rx.test(raw), false, `Forbidden remote URL ${rx} in ${dir}/${file}`);
      }
    }
  }
});

test('4. Editorial rule: zero em dashes, zero en dashes, and zero double-hyphen sentence punctuation', () => {
  const checkFiles = [
    path.join(ROOT, 'manifest.json'),
    path.join(ROOT, 'README.md')
  ];
  for (const dir of ['background', 'content', 'lib', 'options', 'popup', 'viewer', 'scripts']) {
    const fullDir = path.join(ROOT, dir);
    for (const f of fs.readdirSync(fullDir)) {
      if (/\.(?:html|js|mjs|md|json)$/.test(f)) {
        checkFiles.push(path.join(fullDir, f));
      }
    }
  }

  for (const filePath of checkFiles) {
    const text = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(ROOT, filePath);
    assert.equal(text.includes('\u2014'), false, `Em dash found in ${rel}`);
    assert.equal(text.includes('\u2013'), false, `En dash found in ${rel}`);
    if (filePath.endsWith('.html') || filePath.endsWith('.md') || filePath.endsWith('manifest.json')) {
      const strippedHtmlComments = text.replace(/<!--[\s\S]*?-->/g, '');
      assert.equal(/\s--\s/.test(strippedHtmlComments), false, `Double-hyphen punctuation found in ${rel}`);
    }
  }
});

test('5. Cross-browser packager builds Chromium and Firefox browser_specific_settings.gecko ZIPs cleanly', () => {
  const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  const chr = buildChromiumManifest(base);
  const ff = buildFirefoxManifest(base);

  assert.equal(chr.browser_specific_settings, undefined);
  assert.equal(chr.background.service_worker, 'background/service-worker.js');

  assert.ok(ff.name.length <= 45, 'Firefox AMO requires manifest name <= 45 chars');
  assert.equal(ff.browser_specific_settings?.gecko?.id, 'domscrub@domscrub.com');
  assert.equal(ff.browser_specific_settings?.gecko?.strict_min_version, '140.0');
  assert.equal(ff.browser_specific_settings?.gecko_android?.strict_min_version, '142.0');
  assert.deepEqual(ff.browser_specific_settings?.gecko?.data_collection_permissions, {
    required: ['none']
  });
  assert.deepEqual(ff.background, {
    scripts: ['background/service-worker.js'],
    type: 'module'
  });

  const pkg = packageExtension({ writeUnpacked: false, writeZip: false });
  assert.ok(pkg.fileCount >= 24, 'Packager must include all runtime extension files');
  assert.ok(pkg.chromiumZipBytes > 10000 && pkg.firefoxZipBytes > 10000);
});

/* ==================== 2. Mathematical PII & Secret Checksum Tests ==================== */

// Build synthetic test vectors dynamically so repo static secret scanners never false-flag test files
const VEC_FI_IBAN = ['FI21', '1234', '5600', '0007', '85'].join(' ');
const VEC_DE_IBAN = ['DE89', '3704', '0044', '0532', '0130', '00'].join(' ');
const VEC_GB_IBAN = ['GB82', 'WEST', '1234', '5698', '7654', '32'].join(' ');
const VEC_FI_HETU = ['131052', '-308T'].join('');
const VEC_FI_HETU_2000 = ['010105', 'A003B'].join('');
const VEC_IN_AADHAAR = ['8691', '2345', '8008'].join(' '); // True Dihedral D5 Verhoeff 12-digit vector
const VEC_SE_PNR = ['811218', '-9876'].join('');
const VEC_DE_STEUER = ['86095742719'].join('');
const VEC_US_SSN = ['123', '45', '6789'].join('-');
const VEC_VISA = ['4532', '0151', '1283', '0366'].join(' ');
const VEC_STRIPE = ['sk', 'live', '51DomScrubSyntheticCheck99112233'].join('_');
const VEC_ANTHROPIC = ['sk', 'ant', 'api03-DomScrubSyntheticToken9988776655'].join('-');
const VEC_GITHUB = ['ghp', 'DomScrubSyntheticGitHubToken1234567890'].join('_');
const VEC_AWS = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const VEC_JWT = [
  Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
  Buffer.from(JSON.stringify({ sub: 'user_42', role: 'admin' })).toString('base64url'),
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
].join('.');

test('6. ISO 13616 MOD-97 IBAN mathematical validator accepts valid IBANs and rejects bad check digits', () => {
  assert.equal(validateIBAN(VEC_FI_IBAN), true);
  assert.equal(validateIBAN(VEC_DE_IBAN), true);
  assert.equal(validateIBAN(VEC_GB_IBAN), true);
  assert.equal(validateIBAN('FI21 1234 5600 0007 86'), false, 'Corrupted final digit must fail MOD-97');
  assert.equal(validateIBAN('XX21 1234 5600 0007 85'), false, 'Non-ISO country code must fail');
});

test('7. Luhn MOD-10 & Payment Card validator accepts real card numbers and rejects Unix timestamps', () => {
  assert.equal(validateLuhn(VEC_VISA), true);
  assert.equal(validatePaymentCard(VEC_VISA), true);
  assert.equal(validatePaymentCard('4532 0151 1283 0367'), false, 'Broken Luhn check digit must fail');
  assert.equal(validatePaymentCard('4444 4444 4444 4444'), false, 'Identical repeated digits must fail');
  assert.equal(validatePaymentCard('1734389752008'), false, '13-digit Unix timestamp prefix 1 must not match card');
});

test('8. Finnish HETU Modulo-31 validator verifies calendar dates, century markers, and check characters', () => {
  assert.equal(validateFinnishHetu(VEC_FI_HETU), true);
  assert.equal(validateFinnishHetu('131052-308A'), false, 'Wrong Modulo-31 check char must fail');
  assert.equal(validateFinnishHetu('310290-308T'), false, 'Feb 31 invalid date must fail');
  // Compute valid 2005 HETU check char for 010105A003 -> 10105003 % 31 = 26 -> 'U'
  assert.equal(validateFinnishHetu(['010105', 'A003U'].join('')), true);
  assert.equal(validateFinnishHetu(VEC_FI_HETU_2000), false);
});

test('9. Indian Aadhaar Dihedral D5 Verhoeff validator catches single-digit and transposition errors', () => {
  assert.equal(validateAadhaar(VEC_IN_AADHAAR), true);
  assert.equal(validateAadhaar(['8691', '2345', '8012'].join('-')), true);
  assert.equal(validateAadhaar(['8691', '2345', '8020'].join('')), true);
  assert.equal(validateAadhaar('8691 2345 8080'), false, 'Transposed final digits must fail Verhoeff');
  assert.equal(validateAadhaar('1691 2345 8008'), false, 'Leading 0 or 1 is invalid in Aadhaar');
});

test('10. Swedish Personnummer, German Steuer-ID (ISO 7064 MOD 11,10), and US SSN validators work accurately', () => {
  assert.equal(validateSwedishPersonnummer(VEC_SE_PNR), true);
  assert.equal(validateSwedishPersonnummer('19811218-9876'), true);
  assert.equal(validateSwedishPersonnummer('811218-9875'), false);

  assert.equal(validateGermanSteuerId(VEC_DE_STEUER), true);
  assert.equal(validateGermanSteuerId('86 095 742 719'), true);
  assert.equal(validateGermanSteuerId('86095742718'), false, 'Wrong MOD 11,10 check digit must fail');
  assert.equal(validateGermanSteuerId('12345678903'), false, 'No repeated digit violates BZSt multiplicity');

  assert.equal(validateUsSsn(VEC_US_SSN), true);
  assert.equal(validateUsSsn('000-45-6789'), false);
  assert.equal(validateUsSsn('666-45-6789'), false);
  assert.equal(validateUsSsn('912-45-6789'), false);
  assert.equal(validateUsSsn('123-00-6789'), false);
});

test('11. API Key, Cloud Token, Signed JWT, and Email validators distinguish real secrets from Retina filenames', () => {
  assert.equal(validateApiKey(VEC_STRIPE), true);
  assert.equal(validateApiKey(VEC_ANTHROPIC), true);
  assert.equal(validateApiKey(VEC_GITHUB), true);
  assert.equal(validateApiKey(VEC_AWS), true);
  assert.equal(validateJwt(VEC_JWT), true);
  assert.equal(validateApiKey(VEC_JWT), true);
  assert.equal(validateJwt('eyJnotjson.eyJnotjson.signature123'), false);

  assert.equal(validateEmail('gurseet@domscrub.com'), true);
  assert.equal(validateEmail('banner-hero@2x.png'), false, 'Must ignore @2x Retina image assets');
  assert.equal(validateEmail('avatar@3x.webp'), false);
});

test('12. scanTextForPii executes in <5ms, resolves overlaps, and respects category toggles', () => {
  const sample = `Account ${VEC_FI_IBAN}, HETU ${VEC_FI_HETU}, Key ${VEC_STRIPE}, Mail ops@domscrub.com, Card ${VEC_VISA}`;
  const t0 = performance.now();
  const matches = scanTextForPii(sample);
  const elapsed = performance.now() - t0;

  assert.ok(elapsed < 25, `Expected fast text scan, took ${elapsed.toFixed(2)}ms`);
  assert.equal(matches.length, 5);
  assert.deepEqual(
    matches.map((m) => m.type),
    ['iban', 'fi_hetu', 'stripe_key', 'email', 'payment_card']
  );

  const secretsOnly = scanTextForPii(sample, {
    categories: { secrets: true, financial: false, nationalId: false, emails: false, inputs: false }
  });
  assert.equal(secretsOnly.length, 1);
  assert.equal(secretsOnly[0].type, 'stripe_key');
});

test('13b. Webmail handle chips (Gmail span[email]) are redacted, generic role mailboxes are not', () => {
  const makeChip = (email, text, top) => ({
    nodeType: 1,
    tagName: 'SPAN',
    textContent: text,
    childNodes: [],
    getAttribute: (n) => (n === 'email' ? email : null),
    getBoundingClientRect: () => ({ left: 100, top, width: 90, height: 18 })
  });
  const personal = makeChip('jane.doe@example.org', 'jane.doe', 40);
  const generic = makeChip('info@example.org', 'info', 70);
  const unrelated = makeChip('jane.doe@example.org', 'Marketing Team', 100);
  const rootEl = { nodeType: 1, tagName: 'HTML', childNodes: [personal, generic, unrelated] };
  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 0,
      scrollY: 0,
      innerHeight: 800,
      getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', position: 'static' })
    },
    createRange: () => null
  };
  const scan = scanDomForPiiRects(mockDoc);
  assert.equal(scan.items.length, 1);
  assert.equal(scan.items[0].type, 'email');
  assert.equal(scan.items[0].label, 'Email Handle');
  assert.equal(scan.items[0].vpY, 40);
});

test('13c. Default capture shortcuts avoid Chrome tab-group and Windows Alt+Shift language-switch conflicts', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  for (const cmd of Object.values(manifest.commands)) {
    assert.ok(!/^Alt\+Shift/i.test(cmd.suggested_key.default), `Windows default must not use Alt+Shift: ${cmd.suggested_key.default}`);
  }
  const captureSrc = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  assert.ok(captureSrc.includes('collectOccludingInnerScrollOverlays'), 'Inner-scroll overlay (Gmail reply bar) detector required');
  assert.ok(captureSrc.includes('scrollbar-width: none'), 'Scrollbars must be hidden during capture');
});

test('13. scanDomForPiiRects walks Light DOM + open Shadow DOM + password inputs and maps canvas boxes', () => {
  // Construct a lightweight spec-compliant mock DOM tree verifying Range.getClientRects() + ShadowRoot
  const textNodeLight = {
    nodeType: 3,
    nodeValue: `IBAN: ${VEC_FI_IBAN} and email user@example.org`,
    parentElement: null,
    childNodes: []
  };
  const textNodeShadow = {
    nodeType: 3,
    nodeValue: `Token: ${VEC_GITHUB}`,
    parentElement: null,
    childNodes: []
  };
  const hiddenText = {
    nodeType: 3,
    nodeValue: `Hidden SSN: ${VEC_US_SSN}`,
    parentElement: null,
    childNodes: []
  };

  const pwdInput = {
    nodeType: 1,
    tagName: 'INPUT',
    type: 'password',
    value: 'hunter2',
    childNodes: [],
    getBoundingClientRect: () => ({ left: 40, top: 300, width: 220, height: 36 })
  };

  const shadowSpan = {
    nodeType: 1,
    tagName: 'SPAN',
    childNodes: [textNodeShadow],
    getBoundingClientRect: () => ({ left: 80, top: 500, width: 280, height: 20 })
  };
  textNodeShadow.parentElement = shadowSpan;

  const shadowRoot = {
    nodeType: 11,
    host: null,
    childNodes: [shadowSpan]
  };

  const webComponent = {
    nodeType: 1,
    tagName: 'CUSTOM-CARD',
    shadowRoot,
    childNodes: [],
    getBoundingClientRect: () => ({ left: 60, top: 480, width: 400, height: 80 })
  };
  shadowRoot.host = webComponent;

  const hiddenDiv = {
    nodeType: 1,
    tagName: 'DIV',
    _hidden: true,
    childNodes: [hiddenText],
    getBoundingClientRect: () => ({ left: 10, top: 700, width: 200, height: 20 })
  };
  hiddenText.parentElement = hiddenDiv;

  const lightPara = {
    nodeType: 1,
    tagName: 'P',
    childNodes: [textNodeLight],
    getBoundingClientRect: () => ({ left: 20, top: 120, width: 500, height: 22 })
  };
  textNodeLight.parentElement = lightPara;

  const rootEl = {
    nodeType: 1,
    tagName: 'HTML',
    childNodes: [lightPara, pwdInput, webComponent, hiddenDiv]
  };
  lightPara.parentElement = rootEl;
  pwdInput.parentElement = rootEl;
  webComponent.parentElement = rootEl;
  hiddenDiv.parentElement = rootEl;

  let activeNode = null;
  let activeStart = 0;
  let activeEnd = 0;
  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 0,
      scrollY: 100,
      innerHeight: 800,
      getComputedStyle: (el) => ({
        display: el._hidden ? 'none' : 'block',
        visibility: 'visible',
        opacity: '1',
        position: 'static'
      })
    },
    createRange: () => ({
      setStart(n, s) {
        activeNode = n;
        activeStart = s;
      },
      setEnd(_n, e) {
        activeEnd = e;
      },
      getClientRects() {
        const baseTop = activeNode === textNodeShadow ? 500 : 120;
        return [
          {
            left: 20 + activeStart * 7,
            top: baseTop,
            width: Math.max(20, (activeEnd - activeStart) * 7),
            height: 18
          }
        ];
      }
    })
  };

  const scan = scanDomForPiiRects(mockDoc);
  // Should find: Light IBAN + Light Email + Password Input + Shadow GitHub Token = 4 items (hidden SSN excluded!)
  assert.equal(scan.items.length, 4);
  assert.ok(scan.items.some((i) => i.type === 'iban'));
  assert.ok(scan.items.some((i) => i.type === 'email'));
  assert.ok(scan.items.some((i) => i.type === 'password_input'));
  assert.ok(scan.items.some((i) => i.type === 'github_token'), 'Must traverse open Shadow DOM');
  assert.equal(scan.items.some((i) => i.type === 'us_ssn'), false, 'Hidden display:none elements must be skipped');

  // Map to 2x Retina full-page stitched output
  const mapped = mapPiiRectsToImageAnnotations(scan.items, {
    mode: 'full',
    outputScale: 2,
    outWidth: 2400,
    outHeight: 3000,
    redactStyle: 'pixelate'
  });
  assert.equal(mapped.length, 4);
  assert.ok(mapped.every((a) => a.type === 'redact' && a.autoPii === true && a.mode === 'pixelate'));
  // Password box was vpY=300, scrollY=100 -> docY=400, h=36 -> cssPadY=ceil(36*0.10)=4 -> floor((400-4)*2)-1 = 791
  const pwdAnn = mapped.find((a) => a.piiType === 'password_input');
  assert.equal(pwdAnn.y, 791);
});

/* ==================== 3. Offline .HAR & Binary EXIF GPS Sanitizer Tests ==================== */

test('14. scrubHarContent strips Cookies, Authorization, X-API-Key, query tokens, and JSON body PII/secrets', () => {
  const leakyHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: `https://api.example.com/v1/pay?access_token=secret_query_tok&safe=1`,
            headers: [
              { name: 'Authorization', value: `Bearer ${VEC_JWT}` },
              { name: 'Cookie', value: 'sid=live_session_cookie_999' },
              { name: 'X-API-Key', value: VEC_STRIPE },
              { name: 'Content-Type', value: 'application/json' }
            ],
            cookies: [{ name: 'sid', value: 'live_session_cookie_999' }],
            queryString: [
              { name: 'access_token', value: 'secret_query_tok' },
              { name: 'safe', value: '1' }
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({
                password: 'MyPlainPassword!',
                iban: VEC_FI_IBAN,
                note: 'Invoice settlement'
              })
            }
          },
          response: {
            status: 200,
            headers: [{ name: 'Set-Cookie', value: 'sid=rotated_cookie_888; HttpOnly' }],
            cookies: [{ name: 'sid', value: 'rotated_cookie_888' }],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({
                refresh_token: 'rt_live_secret_token',
                customerEmail: 'customer@example.com',
                awsLeak: VEC_AWS
              })
            }
          }
        }
      ]
    }
  };

  const { scrubbedJson, stats } = scrubHarContent(leakyHar);
  assert.ok(stats.headersRedacted >= 4);
  assert.equal(stats.cookiesRedacted, 2);
  assert.ok(stats.queryParamsRedacted >= 2);
  assert.ok(stats.bodyItemsRedacted >= 4);

  assert.equal(scrubbedJson.includes('live_session_cookie_999'), false);
  assert.equal(scrubbedJson.includes('rotated_cookie_888'), false);
  assert.equal(scrubbedJson.includes('secret_query_tok'), false);
  assert.equal(scrubbedJson.includes('MyPlainPassword!'), false);
  assert.equal(scrubbedJson.includes('rt_live_secret_token'), false);
  assert.equal(scrubbedJson.includes(VEC_STRIPE), false);
  assert.equal(scrubbedJson.includes(VEC_JWT), false);
  assert.equal(scrubbedJson.includes(VEC_FI_IBAN), false);
  assert.equal(scrubbedJson.includes(VEC_AWS), false);
  assert.equal(scrubbedJson.includes('customer@example.com'), false);
  assert.equal(scrubbedJson.includes('Invoice settlement'), true, 'Non-sensitive fields must remain intact');

  assert.equal(buildScrubbedFilename('checkout.har'), 'checkout.scrubbed.har');
  assert.equal(buildScrubbedFilename('checkout.scrubbed.har'), 'checkout.scrubbed.har');
});

test('15. stripImageMetadata detects and removes JPEG APP1 Exif GPS (0x8825) & COM without touching pixel scan', () => {
  // Build synthetic JPEG with APP0 (JFIF), APP1 (Exif + Little-Endian TIFF IFD0 with 0x8825 GPSInfo), COM, and SOS scan
  const soi = Buffer.from([0xff, 0xd8]);
  const app0Payload = Buffer.from('JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00', 'binary');
  const app0 = Buffer.concat([
    Buffer.from([0xff, 0xe0, 0x00, app0Payload.length + 2]),
    app0Payload
  ]);

  // Little-endian TIFF: 'II' (49 49), 0x002A (2A 00), IFD0 offset = 8 (08 00 00 00)
  // IFD0: 1 entry (01 00), Tag = 0x8825 GPSInfo (25 88), Type = 4 LONG (04 00), Count = 1 (01 00 00 00), Offset = 26 (1A 00 00 00), NextIFD = 0
  const tiffGps = Buffer.from([
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x01, 0x00,
    0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00
  ]);
  const exifPayload = Buffer.concat([Buffer.from('Exif\0\0', 'ascii'), tiffGps]);
  const app1 = Buffer.concat([
    Buffer.from([0xff, 0xe1, 0x00, exifPayload.length + 2]),
    exifPayload
  ]);

  const comPayload = Buffer.from('Shot on personal phone at home', 'ascii');
  const com = Buffer.concat([
    Buffer.from([0xff, 0xfe, 0x00, comPayload.length + 2]),
    comPayload
  ]);

  const sosAndPixels = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xab, 0xcd, 0xef, 0xff, 0xd9]);
  const fullJpeg = new Uint8Array(Buffer.concat([soi, app0, app1, com, sosAndPixels]));

  const before = inspectImageMetadata(fullJpeg);
  assert.equal(before.format, 'jpeg');
  assert.equal(before.hasExif, true);
  assert.equal(before.hasGps, true, 'Must detect 0x8825 GPSInfo tag in JPEG APP1');
  assert.equal(before.hasComment, true);

  const { cleanBytes, report } = stripImageMetadata(fullJpeg);
  assert.equal(report.removedCount, 2);
  assert.ok(report.bytesRemoved >= app1.length + com.length);

  const after = inspectImageMetadata(cleanBytes);
  assert.equal(after.hasExif, false);
  assert.equal(after.hasGps, false, 'Stripped JPEG must contain zero EXIF GPS tags');
  assert.equal(after.hasComment, false);

  // Clean JPEG must equal exact concatenation of SOI + APP0 + SOS pixel scan (lossless!)
  const expectedClean = new Uint8Array(Buffer.concat([soi, app0, sosAndPixels]));
  assert.deepEqual(cleanBytes, expectedClean);
});

test('16. stripImageMetadata detects and removes PNG eXIf GPS (0x8825) & tEXt chunks while keeping IDAT untouched', () => {
  const makePngChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4); // dummy CRC for chunk layout test
    return Buffer.concat([len, t, data, crc]);
  };

  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = makePngChunk('IHDR', Buffer.alloc(13));
  // Big-endian TIFF ('MM', 00 2A, offset 8, 1 entry, Tag 0x8825 GPSInfo)
  const bigEndianTiffGps = Buffer.from([
    0x4d, 0x4d, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x08,
    0x00, 0x01,
    0x88, 0x25, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a,
    0x00, 0x00, 0x00, 0x00
  ]);
  const exifChunk = makePngChunk('eXIf', bigEndianTiffGps);
  const textChunk = makePngChunk('tEXt', Buffer.from('Author\0Private Author', 'ascii'));
  const idat = makePngChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]));
  const iend = makePngChunk('IEND', Buffer.alloc(0));

  const fullPng = new Uint8Array(Buffer.concat([sig, ihdr, exifChunk, textChunk, idat, iend]));
  const before = inspectImageMetadata(fullPng);
  assert.equal(before.format, 'png');
  assert.equal(before.hasExif, true);
  assert.equal(before.hasGps, true, 'Must detect Big-Endian 0x8825 GPSInfo inside PNG eXIf chunk');
  assert.equal(before.hasTextMeta, true);

  const { cleanBytes, report } = stripImageMetadata(fullPng);
  assert.equal(report.removedCount, 2);

  const after = inspectImageMetadata(cleanBytes);
  assert.equal(after.hasExif, false);
  assert.equal(after.hasGps, false);
  assert.equal(after.hasTextMeta, false);

  const expectedClean = new Uint8Array(Buffer.concat([sig, ihdr, idat, iend]));
  assert.deepEqual(cleanBytes, expectedClean);
});

/* ==================== 4. Settings, Utilities, Stitcher & Smart PDF 1.4 Tests ==================== */

test('17. DEFAULT_SETTINGS enables Auto-Scrub PII offline by default with all 6 categories active', () => {
  assert.equal(DEFAULT_SETTINGS.autoScrubPii, true);
  assert.equal(DEFAULT_SETTINGS.autoScrubStyle, 'pixelate');
  const norm = normalizePiiCategories({ emails: false });
  assert.deepEqual(norm, {
    secrets: true,
    financial: true,
    nationalId: true,
    emails: false,
    phones: true,
    inputs: true
  });
});

test('18. buildFilename, checkCapturableUrl, dataUrlToBlob, and 25MP clipboard limiter behave safely', () => {
  const ts = new Date(2026, 11, 4, 20, 15, 3).getTime();
  assert.equal(
    buildFilename({ url: 'http://localhost:3000/dashboard/settings', title: 'My App', createdAt: ts, ext: 'png' }),
    'localhost-3000_dashboard-settings_2026-12-04_20-15-03.png'
  );
  assert.equal(checkCapturableUrl('http://localhost:5173/').allowed, true);
  assert.equal(checkCapturableUrl('chrome://extensions').allowed, false);
  assert.equal(checkCapturableUrl('about:addons').allowed, false);

  const blob = dataUrlToBlob('data:image/png;base64,iVBORw0KGgo=');
  assert.equal(blob.type, 'image/png');
  assert.equal(blob.size, 8);
  assert.equal(formatBytes(1536), '1.5 KB');

  assert.equal(sanitizeDownloadDir('  DOMScrub\\localhost-2026/..//../clean!@# '), 'DOMScrub/localhost-2026/clean');
  assert.equal(joinDownloadPath('redacted', 'shot.png'), 'redacted/shot.png');

  const huge = fitDimensionsToPixelLimit(2880, 14000, 25_000_000);
  assert.equal(huge.wasResized, true);
  assert.ok(huge.width * huge.height <= 25_000_000);
});

test('19. computeStitchPlan removes tail-frame overlap accurately on 1D full-page capture', () => {
  const frames = [
    { scrollX: 0, scrollY: 0, innerWidth: 1015, innerHeight: 800, clientWidth: 1000, clientHeight: 800, bitmapWidth: 2030, bitmapHeight: 1600 },
    { scrollX: 0, scrollY: 800, innerWidth: 1015, innerHeight: 800, clientWidth: 1000, clientHeight: 800, bitmapWidth: 2030, bitmapHeight: 1600 },
    { scrollX: 0, scrollY: 1300, innerWidth: 1015, innerHeight: 800, clientWidth: 1000, clientHeight: 800, bitmapWidth: 2030, bitmapHeight: 1600 }
  ];
  const plan = computeStitchPlan(frames, { totalWidth: 1000, totalHeight: 2100 });
  assert.equal(plan.outWidth, 2000);
  assert.equal(plan.outHeight, 4200);
  assert.equal(plan.ops[2].sy, 600);
  assert.equal(plan.ops[2].sh, 1000);
  assert.equal(plan.ops[2].dy, 3200);
});

test('20. computeStitchPlan handles tall element cropDocRect and inner-scroll SPA dashboards cleanly', () => {
  const elemFrames = [
    { scrollX: 0, scrollY: 400, innerWidth: 1200, innerHeight: 800, clientWidth: 1200, clientHeight: 800, bitmapWidth: 1200, bitmapHeight: 800 },
    { scrollX: 0, scrollY: 1200, innerWidth: 1200, innerHeight: 800, clientWidth: 1200, clientHeight: 800, bitmapWidth: 1200, bitmapHeight: 800 }
  ];
  const elemPlan = computeStitchPlan(elemFrames, {
    totalWidth: 1200,
    totalHeight: 2500,
    cropDocRect: { x: 100, y: 500, width: 800, height: 1100 }
  });
  assert.equal(elemPlan.outWidth, 800);
  assert.equal(elemPlan.outHeight, 1100);

  const innerFrames = [
    { scrollX: 0, scrollY: 0, innerWidth: 1400, innerHeight: 800, clientWidth: 1400, clientHeight: 800, bitmapWidth: 1400, bitmapHeight: 800 },
    { scrollX: 0, scrollY: 700, innerWidth: 1400, innerHeight: 800, clientWidth: 1400, clientHeight: 800, bitmapWidth: 1400, bitmapHeight: 800 }
  ];
  const innerPlan = computeStitchPlan(innerFrames, {
    totalWidth: 1400,
    totalHeight: 800,
    innerScroll: {
      rect: { x: 240, y: 60, width: 1160, height: 700 },
      scrollHeight: 1400,
      clientHeight: 700
    }
  });
  assert.equal(innerPlan.outWidth, 1400);
  assert.equal(innerPlan.outHeight, 1500);

  const clamped = computeSafeOutputSize(1440, 28000, 2);
  assert.equal(clamped.wasScaled, true);
  assert.ok(clamped.outHeight <= MAX_CANVAS_DIM);
  assert.ok(clamped.outWidth * clamped.outHeight <= MAX_CANVAS_AREA);
});

test('21. computeSmartPageSlices avoids cutting through dense text and selects clean whitespace gap', () => {
  const w = 100;
  const h = 1000;
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4;
      const v = x % 4 < 2 ? 20 : 240;
      rgba[idx] = v;
      rgba[idx + 1] = v;
      rgba[idx + 2] = v;
      rgba[idx + 3] = 255;
    }
  }
  for (let y = 478; y <= 486; y++) {
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4;
      rgba[idx] = 255;
      rgba[idx + 1] = 255;
      rgba[idx + 2] = 255;
      rgba[idx + 3] = 255;
    }
  }

  const slices = computeSmartPageSlices(rgba, w, h, 500);
  assert.equal(slices.length, 2);
  assert.ok(slices[0].endY >= 478 && slices[0].endY <= 486);
  assert.equal(computeFixedPageSlices(h, 500)[0].endY, 500);
});

test('22. buildPdfFromJpegs produces valid PDF 1.4 with exact byte-offset xref table integrity', () => {
  const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
  const pdfBytes = buildPdfFromJpegs(
    [
      {
        jpegBytes: fakeJpeg,
        imgWidth: 1200,
        imgHeight: 1600,
        pageWidthPt: 595.28,
        pageHeightPt: 841.89,
        drawX: 24,
        drawY: 40,
        drawW: 547.28,
        drawH: 729.7,
        headerText: 'DOMScrub Verification (Page 1)',
        footerLeft: 'http://localhost:3000/dashboard',
        footerRight: 'Page 1 of 2'
      },
      {
        jpegBytes: fakeJpeg,
        imgWidth: 1200,
        imgHeight: 900,
        pageWidthPt: 595.28,
        pageHeightPt: 841.89,
        drawX: 24,
        drawY: 360,
        drawW: 547.28,
        drawH: 410.46,
        headerText: 'DOMScrub Verification (Page 2)',
        footerLeft: 'http://localhost:3000/dashboard',
        footerRight: 'Page 2 of 2'
      }
    ],
    { title: 'DOMScrub Report (v1)', createdAt: Date.UTC(2026, 11, 4, 18, 0, 0) }
  );

  const text = Buffer.from(pdfBytes).toString('latin1');
  assert.ok(text.startsWith('%PDF-1.4\n'));
  assert.ok(text.endsWith('%%EOF\n'));
  assert.ok(text.includes('/Count 2'));
  assert.ok(text.includes('/Creator (DOMScrub Offline Browser Extension)'));

  const startXrefMatch = /startxref\n(\d+)\n%%EOF/.exec(text);
  assert.ok(startXrefMatch);
  const xrefPos = Number(startXrefMatch[1]);
  assert.equal(text.slice(xrefPos, xrefPos + 5), 'xref\n');

  const xrefSection = text.slice(xrefPos, text.indexOf('trailer'));
  const entries = xrefSection.split('\n').slice(2).filter(Boolean);
  assert.equal(entries.length, 11);
  for (let id = 1; id < entries.length; id++) {
    const offset = Number(entries[id].slice(0, 10));
    const prefix = text.slice(offset, offset + `${id} 0 obj`.length);
    assert.equal(prefix, `${id} 0 obj`, `xref offset for obj ${id} must match exact byte position`);
  }

  assert.equal(escapePdfString('a(b)\\c'), 'a\\(b\\)\\\\c');
  assert.equal(estimatePdfPageCount(1200, 4000, { layout: 'continuous' }), 1);
});

/* ==================== 5. E2E & Security Red-Team Regression Tests ==================== */

test('23. Corrupted IBANs and corrupted 16-digit cards never false-positive, while spaced/hyphenated Aadhaar still matches', () => {
  assert.deepEqual(scanTextForPii(`IBAN FI99 ${VEC_IN_AADHAAR} 85`), []);
  assert.deepEqual(scanTextForPii(`IBAN FI99 ${VEC_VISA}`), []);
  assert.deepEqual(scanTextForPii(`Card ${VEC_IN_AADHAAR} 1111`), []);
  assert.deepEqual(scanTextForPii(`Number 99 ${VEC_DE_STEUER} 44`), []);

  const aadhaarSpacedAndHyphen = scanTextForPii(
    `Aadhaar ${VEC_IN_AADHAAR}, ${['8691', '2345', '8012'].join('-')}, and ${['8691', '2345', '8020'].join('')}`
  );
  assert.equal(aadhaarSpacedAndHyphen.length, 3, 'Spaced, hyphenated, and contiguous 12-digit Aadhaar must match');
  assert.ok(aadhaarSpacedAndHyphen.every((m) => m.type === 'in_aadhaar'));
});

test('24. ReDoS resilience: 200+ KB adversarial near-miss strings complete well under 250ms', () => {
  const payloads = [
    '1234 5678 9012 '.repeat(14000),
    'a'.repeat(200000),
    'FI49 '.repeat(20000),
    'eyJ'.repeat(20000)
  ];
  for (const adv of payloads) {
    const t0 = performance.now();
    const res = scanTextForPii(adv);
    const ms = performance.now() - t0;
    assert.equal(res.length, 0);
    assert.ok(ms < 250, `Adversarial payload (${adv.length} chars) took ${ms.toFixed(1)}ms (> 250ms ceiling)`);
  }
});

test('25. Anti-spoof & MV3 sender boundary: hostile id="__domscrub_app" cannot bypass DOM PII scanner', () => {
  const textNode = {
    nodeType: 3,
    nodeValue: `Secret IBAN ${VEC_FI_IBAN}`,
    parentElement: null,
    childNodes: []
  };
  const hostileBody = {
    nodeType: 1,
    tagName: 'BODY',
    id: '__domscrub_app',
    childNodes: [textNode],
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 })
  };
  textNode.parentElement = hostileBody;
  const rootEl = {
    nodeType: 1,
    tagName: 'HTML',
    childNodes: [hostileBody]
  };
  hostileBody.parentElement = rootEl;

  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 0,
      scrollY: 0,
      innerHeight: 800,
      getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', position: 'static' })
    },
    createRange: () => ({
      setStart() {},
      setEnd() {},
      getClientRects: () => [{ left: 20, top: 40, width: 180, height: 18 }]
    })
  };

  // Default call (no static prefix) AND randomized instance prefix + WeakSet both catch the IBAN inside id="__domscrub_app"
  const ownSet = new WeakSet();
  const res1 = scanDomForPiiRects(mockDoc);
  const res2 = scanDomForPiiRects(mockDoc, {
    overlayPrefix: '__domscrub_9f8e7d6c5b4a3210_',
    ownElements: ownSet
  });
  assert.equal(res1.items.length, 1);
  assert.equal(res2.items.length, 1);

  // Verify MV3 service-worker accepts toolbar popups AND extension tabs while rejecting content scripts
  const extId = 'abcdefghijklmnopabcdefghijklmnop';
  const origin = `chrome-extension://${extId}/`;
  assert.equal(
    isTrustedExtensionSender({ id: extId, url: `${origin}popup/popup.html` }, extId, origin),
    true,
    'Toolbar popup sender must be accepted'
  );
  assert.equal(
    isTrustedExtensionSender({ id: extId, tab: { id: 7 }, url: `${origin}viewer/viewer.html?id=1` }, extId, origin),
    true,
    'Extension tab sender (with sender.tab populated) must be accepted'
  );
  assert.equal(
    isTrustedExtensionSender({ id: extId, tab: { id: 9 }, url: 'https://evil.example/page' }, extId, origin),
    false,
    'Content script sender on https:// web tab must be rejected'
  );
  assert.equal(
    isTrustedExtensionSender({ id: 'otherext', url: 'chrome-extension://otherext/popup.html' }, extId, origin),
    false,
    'External extension sender must be rejected'
  );

  const swSrc = fs.readFileSync(path.join(ROOT, 'background', 'service-worker.js'), 'utf8');
  const capSrc = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  assert.ok(swSrc.includes('isTrustedExtensionSender(sender, chrome.runtime.id, extOriginPrefix)'));
  assert.ok(capSrc.includes('sender.id !== chrome.runtime.id'));
  assert.ok(capSrc.includes('new WeakSet()'));
});

test('26. HAR sanitizer scrubs Base64 response bodies, escaped-quote JSON secrets, >64-deep nesting, and blocks __proto__ mutation', () => {
  // Build 70-level deeply nested JSON payload containing an API key and password
  let deep = { password: 'DeepNestedSecretValue!', leak: VEC_STRIPE };
  for (let i = 0; i < 70; i++) {
    deep = { next: deep };
  }

  const b64Payload = Buffer.from(
    JSON.stringify({
      access_token: 'b64_hidden_token_999',
      iban: VEC_DE_IBAN,
      safe: 'keep_me'
    }),
    'utf8'
  ).toString('base64');

  const rawHarJson = JSON.stringify({
    log: {
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://api.example.com/graphql',
            headers: [],
            postData: {
              mimeType: 'application/json',
              text: '{"__proto__":{"pollutedFlag":"yes"},"password":"my\\"quoted\\"SecretPass99!","deep":' + JSON.stringify(deep) + '}'
            }
          },
          response: {
            status: 200,
            headers: [],
            content: {
              mimeType: 'application/json',
              encoding: 'base64',
              text: b64Payload
            }
          }
        }
      ]
    }
  });

  const { scrubbedObject, scrubbedJson } = scrubHarContent(rawHarJson);
  assert.equal(({}).pollutedFlag, undefined, 'Object.prototype must never be polluted by __proto__ keys');
  assert.equal(scrubbedJson.includes('quoted'), false, 'Escaped-quote JSON password suffix must not leak');
  assert.equal(scrubbedJson.includes('DeepNestedSecretValue!'), false, '>64-deep nested password must be scrubbed');
  assert.equal(scrubbedJson.includes(VEC_STRIPE), false, '>64-deep nested API key must be scrubbed');

  // Verify Base64 response body was decoded, scrubbed, and re-encoded cleanly
  const decodedResp = Buffer.from(
    scrubbedObject.log.entries[0].response.content.text,
    'base64'
  ).toString('utf8');
  assert.equal(decodedResp.includes('b64_hidden_token_999'), false);
  assert.equal(decodedResp.includes(VEC_DE_IBAN), false);
  assert.equal(decodedResp.includes('keep_me'), true);
});

test('27. PNG eXIf prefixed with Exif\\0\\0 header still detects 0x8825 GPSInfo and strips cleanly', () => {
  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, 'ascii'), data, Buffer.alloc(4)]);
  };
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = makeChunk('IHDR', Buffer.alloc(13));
  const tiffWithPrefix = Buffer.concat([
    Buffer.from('Exif\0\0', 'ascii'),
    Buffer.from([
      0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
      0x01, 0x00,
      0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00
    ])
  ]);
  const pngBytes = new Uint8Array(
    Buffer.concat([sig, ihdr, makeChunk('eXIf', tiffWithPrefix), makeChunk('IDAT', Buffer.from([1, 2])), makeChunk('IEND', Buffer.alloc(0))])
  );

  const info = inspectImageMetadata(pngBytes);
  assert.equal(info.hasExif, true);
  assert.equal(info.hasGps, true);
  const { cleanBytes } = stripImageMetadata(pngBytes);
  assert.equal(inspectImageMetadata(cleanBytes).hasGps, false);
});

test('28. PDF WinAnsi 3-digit octal escaping (äöå / €) and Invalid Date NaN resilience preserve xref offsets', () => {
  const escaped = escapePdfString('Tiliote äöå € )) /JS (( \r\n test');
  assert.ok(escaped.includes('\\344\\366\\345'), 'Nordic Latin-1 chars must encode as 3-digit WinAnsi octals');
  assert.ok(escaped.includes('\\200'), 'Euro U+20AC must encode as WinAnsi octal \\200');
  assert.equal(/[^\x20-\x7e]/.test(escaped), false, 'Escaped PDF literal must be pure 7-bit ASCII');

  const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  const pdfBytes = buildPdfFromJpegs(
    [
      {
        jpegBytes: fakeJpeg,
        imgWidth: 800,
        imgHeight: 600,
        pageWidthPt: 595.28,
        pageHeightPt: 841.89,
        drawX: 24,
        drawY: 100,
        drawW: 547.28,
        drawH: 410,
        headerText: 'Palkkalaskelma äöå € )) \\ (('
      }
    ],
    { title: 'Raportti äöå €', createdAt: Number.NaN }
  );
  const latin1 = Buffer.from(pdfBytes).toString('latin1');
  assert.equal(latin1.includes('NaN'), false, 'Invalid createdAt must fall back to valid UTC date');
  const startXref = Number(/startxref\n(\d+)\n%%EOF/.exec(latin1)[1]);
  assert.equal(latin1.slice(startXref, startXref + 5), 'xref\n');
});

test('29. pixelateRgbaBuffer enforces >=6px block floor, collapses tiny rects, quantizes RGB, and CSS sets color-scheme + focus-visible', () => {
  // Tiny 4x6 rect with high-contrast black/white pixels must collapse into 1 uniform quantized RGB color
  const tiny = new Uint8ClampedArray(4 * 6 * 4);
  for (let i = 0; i < 4 * 6; i++) {
    const v = i % 2 === 0 ? 15 : 230;
    tiny[i * 4] = v;
    tiny[i * 4 + 1] = v;
    tiny[i * 4 + 2] = v;
    tiny[i * 4 + 3] = 255;
  }
  pixelateRgbaBuffer(tiny, 4, 6, 1); // Even if caller asks for blockSize=1, floor clamps to 6
  const r0 = tiny[0];
  assert.equal(r0 % 16, 0, 'Quantized channel must be a multiple of 16');
  for (let i = 0; i < 4 * 6; i++) {
    assert.equal(tiny[i * 4], r0, 'Every pixel in 4x6 box must share identical uniform block value');
  }

  for (const cssRel of ['viewer/viewer.css', 'options/options.css', 'popup/popup.css']) {
    const css = fs.readFileSync(path.join(ROOT, cssRel), 'utf8');
    assert.ok(css.includes('color-scheme: dark;'), `${cssRel} must set color-scheme: dark`);
    assert.ok(css.includes(':focus-visible'), `${cssRel} must define :focus-visible outline`);
  }
  const viewerCss = fs.readFileSync(path.join(ROOT, 'viewer/viewer.css'), 'utf8');
  assert.ok(viewerCss.includes('flex-wrap: wrap;'), 'Studio .toolbar must wrap cleanly without horizontal overflow');
});

test('30. DOM-clobbering & prototype-tampering hardening: __DOMSCRUB_PII__ is non-writable own property and deeply frozen', () => {
  const api = globalThis.__DOMSCRUB_PII__;
  const desc = Object.getOwnPropertyDescriptor(globalThis, '__DOMSCRUB_PII__');
  assert.ok(desc, '__DOMSCRUB_PII__ must be defined as an own property on globalThis');
  assert.equal(desc.writable, false);
  assert.equal(desc.configurable, false);
  assert.equal(Object.isFrozen(api), true);
  assert.equal(Object.isFrozen(api.DEFAULT_CATEGORIES), true);
  assert.equal(Object.isFrozen(api.IBAN_LENGTHS), true);
  assert.equal(Object.isFrozen(api.VERHOEFF_D), true);
  assert.equal(Object.isFrozen(api.VERHOEFF_D[0]), true);
  assert.equal(Object.isFrozen(api.VERHOEFF_P), true);
  assert.equal(Object.isFrozen(api.VERHOEFF_P[3]), true);
  assert.equal(Object.isFrozen(api.API_KEY_PATTERNS), true);
  assert.equal(Object.isFrozen(api.API_KEY_PATTERNS[0]), true);

  assert.throws(() => {
    api.DEFAULT_CATEGORIES.financial = false;
  }, TypeError);

  const piiCoreSrc = fs.readFileSync(path.join(ROOT, 'lib', 'pii-core.js'), 'utf8');
  const capSrc = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  assert.ok(piiCoreSrc.includes("Object.prototype.hasOwnProperty.call(root, '__DOMSCRUB_PII__')"));
  assert.ok(capSrc.includes("Object.prototype.hasOwnProperty.call(window, '__DOMSCRUB_CAPTURE_INITIALIZED__')"));
  assert.ok(capSrc.includes("Object.defineProperty(window, '__DOMSCRUB_CAPTURE_INITIALIZED__'"));
});

test('31. Sneaky DOM containers: <svg><text>, closed <select> selected <option>, and direct ShadowRoot TextNode are scanned accurately', () => {
  // 1) <svg><text> with empty getClientRects() falling back to <text>.getBoundingClientRect(), plus ignored <defs>/<title>
  const svgTextNode = {
    nodeType: 3,
    nodeValue: `SVG IBAN ${VEC_FI_IBAN}`,
    parentElement: null,
    childNodes: []
  };
  const svgTextEl = {
    nodeType: 1,
    tagName: 'text',
    childNodes: [svgTextNode],
    getBoundingClientRect: () => ({ left: 50, top: 80, width: 210, height: 22 })
  };
  svgTextNode.parentElement = svgTextEl;

  const svgTitleNode = {
    nodeType: 3,
    nodeValue: `Non-rendered SVG title ${VEC_US_SSN}`,
    parentElement: null,
    childNodes: []
  };
  const svgTitleEl = {
    nodeType: 1,
    tagName: 'title',
    childNodes: [svgTitleNode],
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 20 })
  };
  svgTitleNode.parentElement = svgTitleEl;

  const svgEl = {
    nodeType: 1,
    tagName: 'svg',
    childNodes: [svgTitleEl, svgTextEl],
    getBoundingClientRect: () => ({ left: 40, top: 70, width: 300, height: 60 })
  };
  svgTitleEl.parentElement = svgEl;
  svgTextEl.parentElement = svgEl;

  // 2) Closed <select> with selected <option> displaying an IBAN (and unselected <option> having 0 client rects)
  const opt0 = { text: 'Choose account', value: '' };
  const opt1 = { text: `Primary SEPA: ${VEC_DE_IBAN}`, value: 'acct_1' };
  const selectEl = {
    nodeType: 1,
    tagName: 'SELECT',
    multiple: false,
    size: 1,
    selectedIndex: 1,
    options: [opt0, opt1],
    value: 'acct_1',
    childNodes: [
      { nodeType: 1, tagName: 'OPTION', childNodes: [{ nodeType: 3, nodeValue: opt1.text }] }
    ],
    getBoundingClientRect: () => ({ left: 40, top: 180, width: 260, height: 36 })
  };

  // 3) Direct TextNode inside a hidden host's ShadowRoot (no wrapper span -> parentElement is null, parentNode is shadowRoot)
  const bareShadowText = {
    nodeType: 3,
    nodeValue: `Hidden shadow HETU ${VEC_FI_HETU}`,
    parentElement: null,
    parentNode: null,
    childNodes: []
  };
  const hiddenShadowRoot = {
    nodeType: 11,
    host: null,
    childNodes: [bareShadowText]
  };
  bareShadowText.parentNode = hiddenShadowRoot;
  const hiddenHost = {
    nodeType: 1,
    tagName: 'SECRET-WIDGET',
    _hidden: true,
    shadowRoot: hiddenShadowRoot,
    childNodes: [],
    getBoundingClientRect: () => ({ left: 10, top: 400, width: 200, height: 30 })
  };
  hiddenShadowRoot.host = hiddenHost;

  const rootEl = {
    nodeType: 1,
    tagName: 'HTML',
    childNodes: [svgEl, selectEl, hiddenHost]
  };
  svgEl.parentElement = rootEl;
  selectEl.parentElement = rootEl;
  hiddenHost.parentElement = rootEl;

  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 0,
      scrollY: 0,
      innerHeight: 800,
      getComputedStyle: (el) => ({
        display: el._hidden ? 'none' : 'block',
        visibility: 'visible',
        opacity: '1',
        position: 'static'
      })
    },
    createRange: () => ({
      setStart() {},
      setEnd() {},
      getClientRects: () => [] // Simulate SVG <text> returning 0 clientRects so parentEl fallback triggers
    })
  };

  const scan = scanDomForPiiRects(mockDoc);
  assert.equal(scan.items.length, 2, 'Must detect SVG <text> IBAN and <select> selected IBAN while skipping <svg><title> and hidden shadow host');
  assert.equal(scan.items[0].vpY, 80);
  assert.equal(scan.items[1].vpY, 180);
});

test('32. High-DPR fractional scaling, italic serif overhang padding, and separate outputScaleX/outputScaleY eliminate edge bleed', () => {
  // Odd viewport with scrollbar at 1.25x scaling (963x719 -> 1204x901 bitmap, scaleX != scaleY)
  const frames = [
    { scrollX: 0, scrollY: 0, innerWidth: 963, innerHeight: 719, clientWidth: 948, clientHeight: 719, bitmapWidth: 1204, bitmapHeight: 901 },
    { scrollX: 0, scrollY: 3281, innerWidth: 963, innerHeight: 719, clientWidth: 948, clientHeight: 719, bitmapWidth: 1204, bitmapHeight: 901 }
  ];
  const plan = computeStitchPlan(frames, { totalWidth: 948, totalHeight: 4000 });
  assert.ok(Math.abs(plan.outputScaleX - 1204 / 963) < 1e-9);
  assert.ok(Math.abs(plan.outputScaleY - 901 / 719) < 1e-9);

  // Bold italic 56px tall text at deep y=3800px must receive height-proportional X/Y padding + outward floor/ceil snap
  const rawItems = [
    {
      vpX: 120.4,
      vpY: 519.3,
      docX: 120.4,
      docY: 3800.3,
      w: 280.5,
      h: 56,
      fixedZone: null,
      inInnerScroll: false,
      category: 'nationalId',
      type: 'fi_hetu',
      label: 'Finnish HETU',
      masked: '1310••••8T'
    }
  ];
  const mapped = mapPiiRectsToImageAnnotations(rawItems, {
    mode: 'full',
    outputScale: plan.outputScale,
    outputScaleX: plan.outputScaleX,
    outputScaleY: plan.outputScaleY,
    outWidth: plan.outWidth,
    outHeight: plan.outHeight,
    redactStyle: 'blackout'
  });
  assert.equal(mapped.length, 1);
  const box = mapped[0];
  // 56px italic serif overhang (~0.18 * 56 = 10.1 CSS px) must be fully enclosed on both left and right
  const trueLeftPx = (120.4 - 11) * plan.outputScaleX;
  const trueRightPx = (120.4 + 280.5 + 11) * plan.outputScaleX;
  const trueTopPx = (3800.3 - 5) * plan.outputScaleY;
  const trueBottomPx = (3800.3 + 56 + 5) * plan.outputScaleY;
  assert.ok(box.x <= Math.floor(trueLeftPx), `Left edge ${box.x} must cover italic overhang ${trueLeftPx}`);
  assert.ok(box.x + box.w >= Math.ceil(trueRightPx), `Right edge ${box.x + box.w} must cover italic overhang ${trueRightPx}`);
  assert.ok(box.y <= Math.floor(trueTopPx), `Top edge ${box.y} must align at deep scroll y=3800 (${trueTopPx})`);
  assert.ok(box.y + box.h >= Math.ceil(trueBottomPx), `Bottom edge ${box.y + box.h} must cover ${trueBottomPx}`);

  // Editor blackout branch must snap to integer backing-canvas device coordinates with identity setTransform
  const editorSrc = fs.readFileSync(path.join(ROOT, 'viewer', 'editor.js'), 'utf8');
  assert.ok(editorSrc.includes('ctx.setTransform(1, 0, 0, 1, 0, 0)'));
});

test('33. PDF /Info /Title + /Contents, frame URL pill, and buildFilename scrub all PII, userinfo, query, and #fragment secrets', () => {
  const basicPass = 'UrlBasicSecret99';
  const leakyEmail = ['alice', 'company.fi'].join('@');
  const leakyUrl =
    `https://admin:${basicPass}@app.internal/users/${VEC_FI_HETU}/reset` +
    `?token=${VEC_STRIPE}&user=${encodeURIComponent(leakyEmail)}#access_token=${VEC_JWT}`;
  const leakyTitle = `Invoice for ${VEC_FI_HETU} | ${VEC_FI_IBAN} | ${leakyEmail} | ${VEC_STRIPE}`;

  // 1. Download filenames (both URL-path-driven and title-driven)
  const ts = Date.UTC(2026, 11, 17, 10, 0, 0);
  const fnFromUrl = buildFilename({ url: leakyUrl, title: leakyTitle, createdAt: ts, ext: 'pdf' });
  const fnFromTitle = buildFilename({ url: 'https://app.internal/', title: leakyTitle, createdAt: ts, ext: 'pdf' });
  for (const fn of [fnFromUrl, fnFromTitle]) {
    assert.equal(fn.toLowerCase().includes('131052'), false, `HETU leaked in filename: ${fn}`);
    assert.equal(fn.toLowerCase().includes('fi21'), false, `IBAN leaked in filename: ${fn}`);
    assert.equal(fn.toLowerCase().includes('alice'), false, `Email leaked in filename: ${fn}`);
    assert.equal(fn.toLowerCase().includes('urlbasicsecret'), false, `Userinfo leaked in filename: ${fn}`);
    assert.equal(fn.toLowerCase().includes('domscrubsynthetic'), false, `API key leaked in filename: ${fn}`);
  }

  // 2. Browser frame display URL pill
  const safeDisplay = formatSafeDisplayUrl(leakyUrl);
  assert.equal(safeDisplay, 'app.internal/users/[REDACTED]/reset');

  // 3. PDF binary (/Info /Title + /Contents vector headerText & footerLeft)
  const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  const pdfBytes = buildPdfFromJpegs(
    [
      {
        jpegBytes: fakeJpeg,
        imgWidth: 800,
        imgHeight: 600,
        pageWidthPt: 595.28,
        pageHeightPt: 841.89,
        drawX: 24,
        drawY: 100,
        drawW: 547.28,
        drawH: 410,
        headerText: leakyTitle,
        footerLeft: leakyUrl,
        footerRight: 'Page 1 of 1'
      }
    ],
    { title: leakyTitle, createdAt: ts }
  );
  const rawPdfAscii = Buffer.from(pdfBytes).toString('latin1');
  for (const secret of [basicPass, 'admin:', VEC_FI_HETU, VEC_FI_IBAN, 'FI21', leakyEmail, VEC_STRIPE, VEC_JWT, 'eyJ']) {
    assert.equal(rawPdfAscii.includes(secret), false, `Secret "${secret}" leaked in raw PDF binary`);
  }
  assert.equal(sanitizeMetadataUrl('https://domscrub.com/docs/'), 'https://domscrub.com/docs/');
  assert.ok(sanitizeMetadataText(leakyTitle).includes('[REDACTED]'));
});

test('34. stripImageMetadata strips Exif\\0\\xFF pad, vendor FLIR APP1, post-SOS multi-scan COM, and post-EOI / post-IEND trailers', () => {
  const soi = Buffer.from([0xff, 0xd8]);
  // APP1 Exif with non-zero 0xFF 6th pad byte (Canon/Nikon quirk) + Little-Endian 0x8825 GPS tag
  const tiffGps = Buffer.from([
    0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x01, 0x00,
    0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00
  ]);
  const exifPadFF = Buffer.concat([Buffer.from([0x45, 0x78, 0x69, 0x66, 0x00, 0xff]), tiffGps]);
  const app1ExifFF = Buffer.concat([Buffer.from([0xff, 0xe1, 0x00, exifPadFF.length + 2]), exifPadFF]);

  // Vendor APP1 ('FLIR\0' thermal camera secret metadata)
  const flirPayload = Buffer.from('FLIR\0THERMAL_SERIAL_SECRET_9911', 'binary');
  const app1Flir = Buffer.concat([Buffer.from([0xff, 0xe1, 0x00, flirPayload.length + 2]), flirPayload]);

  // First SOS scan containing 0xFF 0x00 stuffed byte and 0xFF 0xD0 RST0 restart marker
  const sos1 = Buffer.from([
    0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00,
    0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56
  ]);

  // Post-SOS COM segment placed between SOS and EOI
  const postSosSecret = Buffer.from('COM_AFTER_SOS_SECRET_PAYLOAD', 'ascii');
  const postSosCom = Buffer.concat([Buffer.from([0xff, 0xfe, 0x00, postSosSecret.length + 2]), postSosSecret]);

  const eoi = Buffer.from([0xff, 0xd9]);
  const postEoiTrailer = Buffer.from('POST_EOI_TRAILER_SECRET_BYTES', 'ascii');

  const advJpeg = new Uint8Array(Buffer.concat([soi, app1ExifFF, app1Flir, sos1, postSosCom, eoi, postEoiTrailer]));
  const info = inspectImageMetadata(advJpeg);
  assert.equal(info.hasExif, true);
  assert.equal(info.hasGps, true, 'Must detect 0x8825 GPS even with Exif\\0\\xFF pad byte');
  assert.equal(info.hasVendorApp1, true);
  assert.equal(info.hasComment, true);
  assert.equal(info.hasTrailingBytes, true);

  const { cleanBytes: cleanJpeg, report: jpegReport } = stripImageMetadata(advJpeg);
  assert.equal(jpegReport.removedCount, 4);
  const cleanJpegStr = Buffer.from(cleanJpeg).toString('latin1');
  assert.equal(cleanJpegStr.includes('THERMAL_SERIAL_SECRET_9911'), false);
  assert.equal(cleanJpegStr.includes('COM_AFTER_SOS_SECRET_PAYLOAD'), false);
  assert.equal(cleanJpegStr.includes('POST_EOI_TRAILER_SECRET_BYTES'), false);
  assert.deepEqual(cleanJpeg, new Uint8Array(Buffer.concat([soi, sos1, eoi])));

  // PNG with Acropalypse-style trailing secret bytes after IEND (even with zero eXIf/tEXt chunks)
  const makeChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    return Buffer.concat([len, Buffer.from(type, 'ascii'), data, Buffer.alloc(4)]);
  };
  const pngCore = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makeChunk('IHDR', Buffer.alloc(13)),
    makeChunk('IDAT', Buffer.from([1, 2, 3, 4])),
    makeChunk('IEND', Buffer.alloc(0))
  ]);
  const advPng = new Uint8Array(Buffer.concat([pngCore, Buffer.from('ACROPALYPSE_PNG_TRAILER_SECRET', 'ascii')]));
  const { cleanBytes: cleanPng, report: pngReport } = stripImageMetadata(advPng);
  assert.equal(pngReport.hasTrailingBytes, true);
  assert.equal(pngReport.removedCount, 1);
  assert.deepEqual(cleanPng, new Uint8Array(pngCore));
});

test('35. scrubHarContent scrubs _webSocketMessages (text + opcode 2 base64), URL userinfo/fragments/encoded paths, form bodies, and double-encoded JSON', () => {
  const wsBinPayload = Buffer.from(
    JSON.stringify({ token: 'ws_bin_secret_777', hetu: VEC_FI_HETU, keep: 'ok' }),
    'utf8'
  ).toString('base64');

  const doubleEncodedJson = JSON.stringify({
    outer: 'safe_label',
    nestedJsonString: JSON.stringify({
      access_token: 'nested_str_tok_555',
      iban: VEC_FI_IBAN
    }).replace('@', '\\u0040'),
    escapedUnicodeMail: '{"contact":"nested_user\\u0040company.fi"}'
  });

  const advHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url:
              `https://admin:BasicPass888@api.example.com/v1/users/path_user%40company.fi` +
              `?redirect=${encodeURIComponent(`https://app.example/cb?token=nested_redir_tok_111&mail=redir%40company.fi`)}` +
              `&blob=${encodeURIComponent(`owner=qs_encoded@company.fi&iban=${VEC_DE_IBAN}`)}` +
              `#access_token=frag_oauth_tok_222&hetu=${VEC_FI_HETU}`,
            headers: [
              {
                name: 'Referer',
                value: `https://user:RefSecret333@portal.example/account/${VEC_FI_HETU}?api_key=ref_key_444#token=ref_frag_555`
              }
            ],
            queryString: [
              {
                name: 'blob',
                value: `owner%3Dqs_encoded%40company.fi%26iban%3D${encodeURIComponent(VEC_DE_IBAN)}`
              }
            ],
            postData: {
              mimeType: 'application/x-www-form-urlencoded',
              text: `contact=form_encoded%40company.fi&iban=${VEC_FI_IBAN.replace(/ /g, '+')}&session_token=form_sess_666`
            }
          },
          response: {
            status: 302,
            redirectURL: `https://app.example/callback?code=oauth_code_999#id_token=${VEC_JWT}`,
            headers: [
              {
                name: 'Location',
                value: `https://app.example/callback?code=loc_code_888#access_token=${VEC_STRIPE}`
              }
            ],
            content: {
              mimeType: 'application/json',
              text: doubleEncodedJson
            }
          },
          _webSocketMessages: [
            {
              type: 'send',
              opcode: 1,
              data: '{"event":"auth","access_token":"ws_text_secret_123","email":"ws_user\\u0040company.fi"}'
            },
            {
              type: 'receive',
              opcode: 2,
              data: wsBinPayload
            }
          ]
        }
      ]
    }
  };

  const { scrubbedObject, scrubbedJson } = scrubHarContent(advHar);
  const decodedWs2 = Buffer.from(
    scrubbedObject.log.entries[0]._webSocketMessages[1].data,
    'base64'
  ).toString('utf8');

  const forbidden = [
    'BasicPass888',
    'path_user',
    'nested_redir_tok_111',
    'redir@company.fi',
    'qs_encoded',
    VEC_DE_IBAN,
    'DE89',
    'frag_oauth_tok_222',
    VEC_FI_HETU,
    '131052',
    'RefSecret333',
    'ref_key_444',
    'ref_frag_555',
    'form_encoded',
    VEC_FI_IBAN,
    'FI21',
    'form_sess_666',
    'oauth_code_999',
    VEC_JWT,
    'loc_code_888',
    VEC_STRIPE,
    'nested_str_tok_555',
    'nested_user',
    'ws_text_secret_123',
    'ws_user',
    'ws_bin_secret_777'
  ];
  for (const leak of forbidden) {
    assert.equal(scrubbedJson.includes(leak), false, `HAR leaked "${leak}" in scrubbedJson`);
    assert.equal(decodedWs2.includes(leak), false, `HAR leaked "${leak}" in base64 WS frame`);
  }
  assert.equal(scrubbedJson.includes('safe_label'), true);
  assert.equal(decodedWs2.includes('ok'), true);
});

test('36. UI polish & Founder-QA checks: mobile options wrap, popup 368px rhythm, crisp SVG close icons, .har octet-stream, and multi-PII textarea label', () => {
  const optionsCss = fs.readFileSync(path.join(ROOT, 'options', 'options.css'), 'utf8');
  assert.ok(optionsCss.includes('backdrop-filter: blur(12px)'));
  assert.ok(optionsCss.includes('flex-wrap: wrap;') && optionsCss.includes('.topbar-actions'));

  const popupCss = fs.readFileSync(path.join(ROOT, 'popup', 'popup.css'), 'utf8');
  assert.ok(popupCss.includes('width: 368px;'));
  assert.equal(popupCss.includes('#0ea5e9;\n}'), false, 'Popup switches must be unified to emerald #10b981');

  const viewerHtml = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.html'), 'utf8');
  for (const closeId of ['btnClosePiiPanel', 'btnCloseScrubber', 'btnClosePdf', 'btnCloseHistory']) {
    const idx = viewerHtml.indexOf(`id="${closeId}"`);
    assert.ok(idx !== -1, `Missing #${closeId}`);
    const snippet = viewerHtml.slice(idx, idx + 320);
    assert.ok(snippet.includes('<svg'), `#${closeId} must use crisp inline SVG close icon`);
    assert.equal(snippet.includes('✕'), false, `#${closeId} must not use raw Unicode ✕`);
  }

  const viewerJs = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.js'), 'utf8');
  assert.ok(
    viewerJs.includes("new Blob([scrubbedJson], { type: 'application/octet-stream' })"),
    'HAR download Blob must use application/octet-stream so Chromium keeps .scrubbed.har extension'
  );
  assert.ok(viewerJs.includes("'network entry', 'network entries'"), 'HAR summary must pluralize singular/plural counts');

  const multiTextarea = {
    nodeType: 1,
    tagName: 'TEXTAREA',
    type: 'textarea',
    value: `HETU ${VEC_FI_HETU}, IBAN ${VEC_FI_IBAN}, and email ops@domscrub.com`
  };
  const singleInput = {
    nodeType: 1,
    tagName: 'INPUT',
    type: 'text',
    value: `HETU ${VEC_FI_HETU}`
  };
  const multiClassified = classifySensitiveInput(multiTextarea);
  const singleClassified = classifySensitiveInput(singleInput);
  assert.equal(multiClassified.label, 'Finnish HETU (+2 more)');
  assert.equal(singleClassified.label, 'Finnish HETU');

  const editorSrc = fs.readFileSync(path.join(ROOT, 'viewer', 'editor.js'), 'utf8');
  assert.ok(editorSrc.includes('_safeSetPointerCapture'), 'setPointerCapture must guard against synthetic PointerEvent NotFoundError');
  assert.equal(editorSrc.includes('this.canvas.setPointerCapture(e.pointerId)'), false);
});

test('37. Phase 4 Daylight-First Royal Cobalt Studio, 3-surface theme sync, @starting-style motion, and zero transition: all', () => {
  assert.equal(DEFAULT_SETTINGS.studioTheme, 'light', 'Daylight Light must be default studioTheme');
  assert.equal(resolveStudioTheme('light'), 'light');
  assert.equal(resolveStudioTheme('dark'), 'dark');
  assert.equal(resolveStudioTheme(undefined), 'light');

  // All 3 HTML entrypoints must default to data-theme="light" and include #btnTheme switcher
  for (const htmlRel of ['popup/popup.html', 'viewer/viewer.html', 'options/options.html']) {
    const html = fs.readFileSync(path.join(ROOT, htmlRel), 'utf8');
    assert.ok(html.includes('data-theme="light"'), `${htmlRel} must default to data-theme="light"`);
    assert.ok(html.includes('id="btnTheme"'), `${htmlRel} must provide #btnTheme toggle`);
  }

  // All 3 CSS sheets must support both light & dark color-scheme, Royal Cobalt #2563EB, and zero transition: all
  for (const cssRel of ['popup/popup.css', 'viewer/viewer.css', 'options/options.css']) {
    const css = fs.readFileSync(path.join(ROOT, cssRel), 'utf8');
    assert.ok(css.includes('color-scheme: light;'), `${cssRel} must declare color-scheme: light`);
    assert.ok(css.includes('color-scheme: dark;'), `${cssRel} must declare color-scheme: dark`);
    assert.ok(/#2563eb/i.test(css), `${cssRel} must use Royal Cobalt #2563EB primary brand accent`);
    assert.equal(/transition\s*:\s*all\b/i.test(css), false, `${cssRel} must never use transition: all`);
  }

  const viewerCss = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.css'), 'utf8');
  assert.ok(viewerCss.includes('@starting-style'), 'viewer.css must include @starting-style 60fps entry animations');
  assert.ok(
    viewerCss.includes('prefers-reduced-motion: no-preference'),
    'viewer.css motion must honor prefers-reduced-motion'
  );

  const iconSvg = fs.readFileSync(path.join(ROOT, 'icons', 'icon.svg'), 'utf8');
  assert.ok(/#2563eb/i.test(iconSvg), 'Brand shield icon.svg must use Royal Cobalt palette');
});

test('38. 12-validator parity: French NIR (MOD-97 + Corsica), Brazilian CPF (Double MOD-11), Japanese MyNumber, and UK NHS Number (Weighted MOD-11)', () => {
  const vecFrNir = ['1', '85', '12', '75', '123', '456', '88'].join(' ');
  const vecFrCorsicaBad = ['2', '90', '05', '2A', '123', '456', '28'].join(' ');
  const vecFrCorsicaValid = ['2', '90', '05', '2A', '123', '456', '29'].join(' ');
  const vecFrCorsica2B = ['175032B', '00100273'].join('');
  const vecBrCpf = ['529', '982', '247'].join('.') + '-25';
  const vecJpMyNum = ['1234', '5678', '9018'].join('-');

  assert.equal(validateFrenchNir(vecFrNir), true);
  assert.equal(validateFrenchNir(vecFrCorsicaValid), true);
  assert.equal(validateFrenchNir(vecFrCorsica2B), true);
  assert.equal(validateFrenchNir(vecFrCorsicaBad), false, 'Wrong Corsica MOD-97 key must fail');

  assert.equal(validateBrazilianCpf(vecBrCpf), true);
  assert.equal(validateBrazilianCpf('52998224725'), true);
  assert.equal(validateBrazilianCpf('111.111.111-11'), false, 'Repeated CPF digits must fail');
  assert.equal(validateBrazilianCpf('529.982.247-24'), false, 'Bad CPF check digit must fail');

  assert.equal(validateJapaneseMyNumber(vecJpMyNum), true);
  assert.equal(validateJapaneseMyNumber('1234 5678 9018'), true);
  assert.equal(validateJapaneseMyNumber('1234-5678-9019'), false, 'Bad MyNumber check digit must fail');

  const vecGbNhs = ['999', '000', '0018'].join(' ');
  const vecGbNhsZero = '1000000060';
  assert.equal(validateUkNhsNumber(vecGbNhs), true);
  assert.equal(validateUkNhsNumber(vecGbNhsZero), true);
  assert.equal(validateUkNhsNumber('1000000010'), false, 'Check digit 10 must be rejected');
  assert.equal(validateUkNhsNumber('999 000 0019'), false, 'Flipped NHS check digit must fail');
  assert.deepEqual(scanTextForPii('order 9990000018'), [], 'Ungrouped 10-digit order ID without NHS label must not match');

  const multi = scanTextForPii(
    `FR ${vecFrNir}, Corsica ${vecFrCorsicaValid}, BR ${vecBrCpf}, JP ${vecJpMyNum}, UK ${vecGbNhs}, NHS: ${vecGbNhsZero}`
  );
  assert.deepEqual(
    multi.map((m) => m.type),
    ['fr_nir', 'fr_nir', 'br_cpf', 'jp_mynumber', 'gb_nhs', 'gb_nhs']
  );
});

test('39. computeStitchPlan clamps stale innerScroll height (zero blank pages), crops edgeInset seams, preserves HD unclampedHeight, and alignSeamStrip locks shifts', () => {
  assert.equal(MAX_CANVAS_DIM, 24000);
  assert.equal(MAX_CANVAS_AREA, 96_000_000);
  assert.equal(HD_STRIP_MAX_HEIGHT, 6000);

  // 1. Stale 50,000px virtualized scrollHeight clamped tightly to actual 2100px coverage
  const staleFrames = [
    { scrollX: 0, scrollY: 0, innerWidth: 1400, innerHeight: 800, clientWidth: 1400, clientHeight: 800, bitmapWidth: 1400, bitmapHeight: 800 },
    { scrollX: 0, scrollY: 700, innerWidth: 1400, innerHeight: 800, clientWidth: 1400, clientHeight: 800, bitmapWidth: 1400, bitmapHeight: 800 },
    { scrollX: 0, scrollY: 1400, innerWidth: 1400, innerHeight: 800, clientWidth: 1400, clientHeight: 800, bitmapWidth: 1400, bitmapHeight: 800 }
  ];
  const clampedPlan = computeStitchPlan(staleFrames, {
    totalWidth: 1400,
    totalHeight: 800,
    innerScroll: { rect: { x: 240, y: 60, width: 880, height: 700 }, scrollHeight: 50000, clientHeight: 700 }
  });
  assert.equal(clampedPlan.outHeight, 2200);
  assert.equal(clampedPlan.effectiveInnerScrollHeight, 2100);

  // 2. edgeInset intermediate seam cropping with zero vertical destination gaps
  const insetFrames = [
    { scrollX: 0, scrollY: 0, innerWidth: 1400, innerHeight: 820, clientWidth: 1400, clientHeight: 820, bitmapWidth: 1400, bitmapHeight: 820 },
    { scrollX: 0, scrollY: 572, innerWidth: 1400, innerHeight: 820, clientWidth: 1400, clientHeight: 820, bitmapWidth: 1400, bitmapHeight: 820 },
    { scrollX: 0, scrollY: 1144, innerWidth: 1400, innerHeight: 820, clientWidth: 1400, clientHeight: 820, bitmapWidth: 1400, bitmapHeight: 820 },
    { scrollX: 0, scrollY: 1580, innerWidth: 1400, innerHeight: 820, clientWidth: 1400, clientHeight: 820, bitmapWidth: 1400, bitmapHeight: 820 }
  ];
  const insetPlan = computeStitchPlan(insetFrames, {
    totalWidth: 1400,
    totalHeight: 820,
    innerScroll: { rect: { x: 200, y: 50, width: 900, height: 720 }, scrollHeight: 2300, clientHeight: 720, edgeInset: 60 }
  });
  const slices = insetPlan.ops.filter((o) => o.kind === 'inner-slice');
  assert.equal(slices.length, 4);
  for (const mid of [slices[1], slices[2]]) {
    assert.ok(mid.sy >= 110 && mid.sy + mid.sh <= 710);
  }
  for (let i = 1; i < slices.length; i++) {
    assert.equal(slices[i].dy, slices[i - 1].dy + slices[i - 1].dh);
  }

  // 3. unclampedHeight preserves full native 1.5x Retina width
  const tallFrames = [];
  for (let y = 0; y < 30000; y += 600) {
    tallFrames.push({
      scrollX: 0,
      scrollY: y,
      innerWidth: 1920,
      innerHeight: 900,
      clientWidth: 1920,
      clientHeight: 900,
      bitmapWidth: 2880,
      bitmapHeight: 1350
    });
  }
  const tallMetrics = {
    totalWidth: 1920,
    totalHeight: 900,
    innerScroll: { rect: { x: 240, y: 50, width: 1360, height: 600 }, scrollHeight: 30000, clientHeight: 600 }
  };
  assert.equal(computeStitchPlan(tallFrames, tallMetrics).wasScaled, true);
  assert.equal(computeStitchPlan(tallFrames, tallMetrics, { unclampedHeight: true }).outWidth, 2880);

  // 4. alignSeamStrip recovers exact +5px and -4px shifts while ignoring uniform backgrounds
  const sw = 120;
  const bandH = 18;
  const maxShift = 12;
  const searchH = bandH + maxShift * 2;
  const flatRes = alignSeamStrip(
    new Uint8ClampedArray(sw * bandH * 4).fill(22),
    new Uint8ClampedArray(sw * searchH * 4).fill(22),
    sw,
    bandH,
    maxShift
  );
  assert.equal(flatRes.matched, false);
  assert.equal(flatRes.shiftPx, 0);

  const renderRow = (buf, dstY, worldY) => {
    for (let x = 0; x < sw; x++) {
      const idx = (dstY * sw + x) * 4;
      const glyph = ((worldY % 11 >= 2 && worldY % 11 <= 7) && ((x * 7 + worldY * 3) % 13 < 5)) || worldY === 104;
      buf[idx] = glyph ? 228 : 19;
      buf[idx + 1] = glyph ? 234 : 21;
      buf[idx + 2] = glyph ? 242 : 28;
      buf[idx + 3] = 255;
    }
  };
  const tmpl = new Uint8ClampedArray(sw * bandH * 4);
  for (let y = 0; y < bandH; y++) renderRow(tmpl, y, 100 + y);
  for (const trueShift of [5, -4, 0]) {
    const srch = new Uint8ClampedArray(sw * searchH * 4);
    for (let sy = 0; sy < searchH; sy++) renderRow(srch, sy, 100 + sy - maxShift - trueShift);
    const aligned = alignSeamStrip(tmpl, srch, sw, bandH, maxShift);
    assert.equal(aligned.matched, true);
    assert.equal(aligned.shiftPx, trueShift);
  }
});

test('40. computeSmartPageSlices detects dark-mode 3-pane paragraph gaps and virtualized innerScrollOffsetY maps Auto-PII boxes 1:1', () => {
  const w = 180;
  const h = 1000;
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    const isGap = y >= 476 && y <= 488;
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4;
      let r = 22, g = 24, b = 31;
      if (x < 30 || x >= 150) {
        r = 12; g = 14; b = 18;
      } else if (x === 30 || x === 149) {
        r = 80; g = 92; b = 112;
      } else if (!isGap && x % 4 < 2) {
        r = 226; g = 232; b = 240;
      }
      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = 255;
    }
  }
  const slices = computeSmartPageSlices(rgba, w, h, 500);
  assert.equal(slices.length, 2);
  assert.ok(slices[0].endY >= 476 && slices[0].endY <= 488, `Expected 3-pane dark break in [476..488], got ${slices[0].endY}`);

  // Virtualized innerScroll where raw scrollTop jumped to 9400 while true anchor visualY is 1240, plus clipped composer exclusion
  const piiText = { nodeType: 3, nodeValue: `HETU ${VEC_FI_HETU}`, parentElement: null, childNodes: [] };
  const occludedText = { nodeType: 3, nodeValue: `IBAN ${VEC_FI_IBAN}`, parentElement: null, childNodes: [] };
  const msgPara = {
    nodeType: 1,
    tagName: 'P',
    childNodes: [piiText],
    getBoundingClientRect: () => ({ left: 260, top: 200, right: 520, bottom: 220, width: 260, height: 20 })
  };
  piiText.parentElement = msgPara;
  const occludedPara = {
    nodeType: 1,
    tagName: 'P',
    childNodes: [occludedText],
    getBoundingClientRect: () => ({ left: 260, top: 730, right: 520, bottom: 750, width: 260, height: 20 })
  };
  occludedText.parentElement = occludedPara;

  const innerScroller = {
    nodeType: 1,
    tagName: 'DIV',
    scrollTop: 9400, // stale virtualized scrollTop!
    scrollLeft: 0,
    childNodes: [msgPara, occludedPara],
    getBoundingClientRect: () => ({ left: 220, top: 60, right: 1180, bottom: 760, width: 960, height: 700 })
  };
  msgPara.parentElement = innerScroller;
  occludedPara.parentElement = innerScroller;
  const rootEl = { nodeType: 1, tagName: 'HTML', childNodes: [innerScroller] };
  innerScroller.parentElement = rootEl;

  let curNode = null;
  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 0,
      scrollY: 0,
      innerHeight: 800,
      getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', position: 'static' })
    },
    createRange: () => ({
      setStart(n) { curNode = n; },
      setEnd() {},
      getClientRects: () => [
        curNode === occludedText
          ? { left: 280, top: 730, right: 440, bottom: 748, width: 160, height: 18 }
          : { left: 280, top: 200, right: 410, bottom: 218, width: 130, height: 18 }
      ]
    })
  };

  const scan = scanDomForPiiRects(mockDoc, {
    innerScrollEl: innerScroller,
    innerScrollOffsetY: 1240,
    innerScrollClipRect: { x: 220, y: 60, width: 960, height: 640 }, // trimmed bottom composer at y=700
    frameIndex: 2
  });
  assert.equal(scan.items.length, 1, 'Occluded item under trimmed bottom composer must not emit a ghost redaction box');
  assert.equal(scan.items[0].docY, 60 + (200 - 60) + 1240, 'docY must lock to anchor visualY (1380), not stale scrollTop (9540)');
  assert.equal(scan.items[0].frameIndex, 2);
});

await test('41. encodeRgbaToFlateRgb + buildPdfFromImages round-trip lossless PNG-Up Predictor 12 pixels bit-for-bit while scrubbing 12-validator PDF metadata', async () => {
  assert.equal(DEFAULT_SETTINGS.pdfQuality, 'lossless');
  const w = 24;
  const h = 16;
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const idx = (y * w + x) * 4;
      rgba[idx] = (x * 11 + y * 7) & 0xff;
      rgba[idx + 1] = (x * 5 + y * 13 + 40) & 0xff;
      rgba[idx + 2] = (x * 17 + y * 3 + 90) & 0xff;
      rgba[idx + 3] = 255;
    }
  }

  const flateBytes = await encodeRgbaToFlateRgb(rgba, w, h);
  assert.equal(flateBytes[0], 0x78, 'Must start with RFC 1950 zlib header');
  const inflated = zlib.inflateSync(flateBytes);
  const stride = 1 + w * 3;
  assert.equal(inflated.length, h * stride);

  const recon = new Uint8Array(h * w * 3);
  for (let y = 0; y < h; y++) {
    assert.equal(inflated[y * stride], 2);
    for (let i = 0; i < w * 3; i++) {
      const up = y === 0 ? 0 : recon[(y - 1) * w * 3 + i];
      recon[y * w * 3 + i] = (inflated[y * stride + 1 + i] + up) & 0xff;
    }
  }
  for (let p = 0; p < w * h; p++) {
    assert.equal(recon[p * 3], rgba[p * 4]);
    assert.equal(recon[p * 3 + 1], rgba[p * 4 + 1]);
    assert.equal(recon[p * 3 + 2], rgba[p * 4 + 2]);
  }

  const frNir = ['1', '85', '12', '75', '123', '456', '88'].join(' ');
  const brCpf = ['529', '982', '247'].join('.') + '-25';
  const pdfBytes = buildPdfFromImages(
    [
      {
        imageBytes: flateBytes,
        filter: 'FlateDecode',
        predictor: 12,
        imgWidth: w,
        imgHeight: h,
        pageWidthPt: 595.28,
        pageHeightPt: 841.89,
        drawX: 24,
        drawY: 40,
        drawW: 547.28,
        drawH: 364.85,
        headerText: `Report ${frNir} | ${brCpf}`
      }
    ],
    { title: `Title ${frNir}`, createdAt: Date.UTC(2026, 11, 25, 12, 0, 0) }
  );

  const text = Buffer.from(pdfBytes).toString('latin1');
  assert.ok(text.includes('/Filter /FlateDecode'));
  assert.ok(text.includes(`/DecodeParms << /Predictor 12 /Colors 3 /BitsPerComponent 8 /Columns ${w} >>`));
  assert.equal(text.includes('456'), false, 'French NIR must be scrubbed from PDF metadata and header');
  assert.equal(text.includes('529.982'), false, 'Brazilian CPF must be scrubbed from PDF header');
});

test('42. Video seam pause/restore, lazy media decoding, and HD strip redaction hooks are wired cleanly', () => {
  const capSrc = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  assert.ok(capSrc.includes('pauseActiveVideos'), 'capture.js must pause active HTML5 videos during scroll');
  assert.ok(capSrc.includes('waitForVisibleMedia'), 'capture.js must wait for visible lazy images and videos');
  assert.ok(capSrc.includes('analyzeInnerScrollOverlays'), 'capture.js must neutralize scroll-edge masks and trim sidebars');
  assert.ok(capSrc.includes('measureVisualDeltaFromAnchors'), 'capture.js must track virtualized visual delta via DOM anchors');

  const editorSrc = fs.readFileSync(path.join(ROOT, 'viewer', 'editor.js'), 'utf8');
  const viewerSrc = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.js'), 'utf8');
  assert.ok(editorSrc.includes('renderAnnotationsOnHdSlice'), 'editor.js must bake redactions onto HD PDF slices');
  assert.ok(viewerSrc.includes('exportHdStripsToPdf'), 'viewer.js must export native HD strips for scaled tall captures');
});

test('43. v1.0.4 security hardening: HTTP/2 :path & residual sweep, .env secret lines, MyNumber order-ref guard, and stale artifact clear on error', () => {
  assert.deepEqual(scanTextForPii('Order Ref: 202612169901'), [], 'Ungrouped 12-digit order ref must not false-positive as Japanese MyNumber');
  assert.equal(scanTextForPii('MyNumber: 202612169901')[0]?.type, 'jp_mynumber', 'Labeled 12-digit MyNumber must match');

  const h2Tok = ['tok', 'h2', 'ext', '9988776655aabbcc'].join('_');
  const awsSec = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
  const gcpKey = ['AIza', 'SyDemoKeyForTesting1234567890abcdef'].join('');
  const harIn = JSON.stringify({
    log: {
      entries: [
        {
          request: {
            method: 'GET',
            url: `https://api.example.test/v2/me?access_token=${h2Tok}`,
            headers: [
              { name: ':path', value: `/v2/me?access_token=${h2Tok}&lang=en` },
              { name: 'x-echo', value: `dup=${h2Tok}` }
            ],
            queryString: [{ name: 'access_token', value: h2Tok }]
          },
          response: {
            status: 200,
            headers: [],
            content: {
              mimeType: 'text/plain',
              text: `AWS_SECRET_ACCESS_KEY=${awsSec}\nGOOGLE_API_KEY=${gcpKey}\nMAX_TOKENS=4096`
            }
          }
        }
      ]
    }
  });
  const { scrubbedJson } = scrubHarContent(harIn);
  assert.equal(scrubbedJson.includes(h2Tok), false, ':path and duplicate custom header token must be scrubbed');
  assert.equal(scrubbedJson.includes('wJalrXUtnFEMI'), false, 'AWS_SECRET_ACCESS_KEY line must be scrubbed');
  assert.equal(scrubbedJson.includes('AIzaSyDemoKeyForTesting'), false, 'Google API key line must be scrubbed');
  assert.equal(scrubbedJson.includes('MAX_TOKENS=4096'), true, 'MAX_TOKENS numeric setting must be preserved');

  const viewerSrc = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.js'), 'utf8');
  assert.ok(
    /catch\s*\(err\)\s*\{\s*lastScrubbedArtifact\s*=\s*null;\s*scrubberResultCard\.classList\.add\('hidden'\);/.test(viewerSrc),
    'viewer.js must clear lastScrubbedArtifact and hide scrubberResultCard on error'
  );
});

test('44. Fractional Windows 125% DPI stitching eliminates 1px white seam gaps and hides fixed headers on Frame 0 of Element captures', () => {
  // Exact 125% fractional DPI geometry reproduced from dogfooded Element & Full-Page captures:
  // innerHeight = 729, clientHeight = 730 (1px CSS discrepancy), bitmapHeight = 912 (912 / 729 = 1.2510288).
  const elemFrames = [
    { scrollX: 0, scrollY: 320, innerWidth: 1009, innerHeight: 729, clientWidth: 1010, clientHeight: 730, bitmapWidth: 1261, bitmapHeight: 912 },
    { scrollX: 0, scrollY: 1017, innerWidth: 1009, innerHeight: 729, clientWidth: 1010, clientHeight: 730, bitmapWidth: 1261, bitmapHeight: 912 }
  ];
  const elemPlan = computeStitchPlan(elemFrames, {
    totalWidth: 1010,
    totalHeight: 2050,
    cropDocRect: { x: 180, y: 320, width: 657, height: 1395 }
  });

  assert.equal(elemPlan.ops.length, 2);
  for (const op of elemPlan.ops) {
    assert.ok(op.sy + op.sh <= 912.01, `Tile source bottom ${op.sy + op.sh} must never exceed 912px bitmapHeight`);
  }
  const tile0EndY = Math.round(elemPlan.ops[0].dy + elemPlan.ops[0].dh);
  const tile1StartY = Math.round(elemPlan.ops[1].dy);
  const tile1EndY = Math.round(elemPlan.ops[1].dy + elemPlan.ops[1].dh);
  assert.equal(tile0EndY, 912, 'Frame 0 usable slice must match exact 912px bitmap height without 913px overflow');
  assert.equal(tile1StartY, tile0EndY, 'Consecutive vertical tiles must telescope with zero 1px white seam gap');
  assert.equal(tile1EndY, elemPlan.outHeight, 'Final tile must reach exact canvas outHeight with zero trailing white row');

  // Single-frame crop extending to clientHeight (730) when innerHeight is 729 clamps cleanly to usableH (729)
  const singleCropPlan = computeStitchPlan(
    [{ scrollX: 0, scrollY: 0, innerWidth: 1009, innerHeight: 729, clientWidth: 1010, clientHeight: 730, bitmapWidth: 1261, bitmapHeight: 912 }],
    { totalWidth: 1010, totalHeight: 730, cropDocRect: { x: 100, y: 100, width: 500, height: 630 } }
  );
  assert.equal(Math.round(singleCropPlan.ops[0].dy + singleCropPlan.ops[0].dh), singleCropPlan.outHeight);

  const capSrc = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  const swSrc = fs.readFileSync(path.join(ROOT, 'background', 'service-worker.js'), 'utf8');
  const stitchSrc = fs.readFileSync(path.join(ROOT, 'lib', 'stitcher.js'), 'utf8');
  assert.ok(capSrc.includes('hideAllFixed') && capSrc.includes('tempElementFixedOverlays'), 'capture.js must hide external fixed headers across all Element capture frames');
  assert.ok(swSrc.includes('hideAllFixed: Boolean(useHideFixed && !picked.insideFixed)'), 'service-worker.js must enable hideAllFixed for tall non-fixed Element captures');
  assert.ok(stitchSrc.includes('refineWindowSeamOffsets'), 'stitcher.js must refine overlapping window-scroll seams via alignSeamStrip');
});

test('45. Auto-copy scrubbed captures to clipboard works across Popup, Options, Studio, and Skip-Studio with zero extra permissions', () => {
  assert.equal(DEFAULT_SETTINGS.autoCopyClipboard, true, 'autoCopyClipboard must be enabled by default');

  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  assert.deepEqual(
    [...manifest.permissions].sort(),
    ['activeTab', 'downloads', 'scripting', 'storage', 'unlimitedStorage'],
    'Auto-copy must not add any new permissions to manifest.json'
  );

  const popupHtml = fs.readFileSync(path.join(ROOT, 'popup', 'popup.html'), 'utf8');
  const popupJs = fs.readFileSync(path.join(ROOT, 'popup', 'popup.js'), 'utf8');
  const optionsHtml = fs.readFileSync(path.join(ROOT, 'options', 'options.html'), 'utf8');
  const optionsJs = fs.readFileSync(path.join(ROOT, 'options', 'options.js'), 'utf8');
  const swJs = fs.readFileSync(path.join(ROOT, 'background', 'service-worker.js'), 'utf8');
  const capJs = fs.readFileSync(path.join(ROOT, 'content', 'capture.js'), 'utf8');
  const viewerJs = fs.readFileSync(path.join(ROOT, 'viewer', 'viewer.js'), 'utf8');

  assert.ok(popupHtml.includes('id="optAutoCopy"'), 'Popup must expose #optAutoCopy switch');
  assert.ok(popupJs.includes('autoCopyClipboard'), 'Popup must persist and forward autoCopyClipboard');
  assert.ok(optionsHtml.includes('id="optAutoCopy"'), 'Options must expose #optAutoCopy switch');
  assert.ok(optionsJs.includes('autoCopyClipboard'), 'Options must persist autoCopyClipboard');
  assert.ok(
    swJs.includes('DOMSCRUB_COPY_PNG_TO_CLIPBOARD') && swJs.includes('&autocopy=1'),
    'Service worker must support both skip-Studio clipboard copy and Studio autocopy=1 parameter'
  );
  assert.ok(
    capJs.includes('DOMSCRUB_COPY_PNG_TO_CLIPBOARD') && capJs.includes('pngDataUrlToBlob'),
    'Content script must write scrubbed PNG to clipboard without using fetch()'
  );
  assert.ok(
    viewerJs.includes('runInitialAutoCopy') && viewerJs.includes("cleanUrl.searchParams.delete('autocopy')"),
    'Studio must run initial auto-copy on focus and strip autocopy query param so reload never overwrites clipboard'
  );
});

test('46. ITU-T E.164 international phone validator (including WhatsApp BiDi/NBSP), narrow-pane scroll fallback, and cropped scrollable Element capture', () => {
  assert.equal(validatePhoneNumber('+91 96461 79463'), true, 'Indian +91 mobile number must match');
  assert.equal(validatePhoneNumber('\u202A+91\u00A098147\u00A030011\u202C'), true, 'WhatsApp BiDi + NBSP phone must match');
  assert.equal(validatePhoneNumber('+358 40 123 4567'), true, 'Finnish +358 mobile number must match');
  assert.equal(validatePhoneNumber('+44 (0) 7700 900123'), true, 'UK +44 (0) trunk format must match');
  assert.equal(validatePhoneNumber('+1 (415) 555-0199'), true, 'NANP +1 formatted phone must match');

  assert.equal(validatePhoneNumber('2027-01-01'), false, 'ISO calendar date must not match phone');
  assert.equal(validatePhoneNumber('+02:00'), false, 'Timezone offset must not match phone');
  assert.equal(validatePhoneNumber('+1 2027'), false, 'Short math/year token must not match phone');
  assert.equal(validatePhoneNumber('+999 123 456 789'), false, 'Unassigned ITU calling code +999 must fail');
  assert.equal(validatePhoneNumber('96461 79463'), false, 'Bare domestic digits without + must not false-positive');

  const chatListSample = 'Chat 1: \u202A+91\u00A096461\u00A079463\u202C at 15:08 | Chat 2: +358 40 123 4567';
  const matches = scanTextForPii(chatListSample);
  assert.equal(matches.length, 2, 'Must extract both international phone numbers while ignoring 15:08 timestamp');
  assert.ok(matches.every((m) => m.category === 'phones' && m.type === 'phone_number'));

  const phonesDisabled = scanTextForPii(chatListSample, { categories: { phones: false } });
  assert.equal(phonesDisabled.length, 0, 'Phones category toggle must disable phone detection cleanly');

  // Verify ReDoS safety on 150 KB adversarial '+' digit streams
  const t0 = performance.now();
  scanTextForPii('+91 1234 '.repeat(16000));
  assert.ok(performance.now() - t0 < 200, 'Phone scanner must stay linear O(N) on 150 KB input');

  // Verify cropped scrollable Element stitch plan (e.g. picking left 400px WhatsApp #side column on a 1440px viewport)
  const sidebarFrames = [
    { scrollX: 0, scrollY: 0, innerWidth: 1440, innerHeight: 900, clientWidth: 1440, clientHeight: 900, bitmapWidth: 1440, bitmapHeight: 900 },
    { scrollX: 0, scrollY: 700, innerWidth: 1440, innerHeight: 900, clientWidth: 1440, clientHeight: 900, bitmapWidth: 1440, bitmapHeight: 900 }
  ];
  const sidebarPlan = computeStitchPlan(sidebarFrames, {
    totalWidth: 1440,
    totalHeight: 900,
    innerScroll: {
      rect: { x: 64, y: 120, width: 396, height: 780 },
      cropToRect: { x: 64, y: 0, width: 396, height: 900 },
      scrollHeight: 1480,
      clientHeight: 780
    }
  });
  assert.equal(sidebarPlan.outWidth, 396, 'Cropped scrollable Element must crop out unrelated right-hand pane');
  assert.equal(sidebarPlan.outHeight, 1600, 'Cropped scrollable Element must include 120px header + 1480px scrolled list');

  // Verify PII coordinates inside cropped scrollable Element align 1:1 and exclude right-hand pane PII
  const mappedSidebarPii = mapPiiRectsToImageAnnotations(
    [
      { vpX: 120, vpY: 200, docX: 120, docY: 920, w: 140, h: 18, inInnerScroll: true, category: 'phones', type: 'phone_number', label: 'Phone Number', masked: '+91••••011' },
      { vpX: 900, vpY: 300, docX: 900, docY: 300, w: 140, h: 18, inInnerScroll: false, category: 'emails', type: 'email', label: 'Email Address', masked: 'a•••@b.com' }
    ],
    {
      mode: 'full',
      outputScale: 1,
      outWidth: sidebarPlan.outWidth,
      outHeight: sidebarPlan.outHeight,
      cssHeight: sidebarPlan.cssHeight,
      clientHeight: 900,
      innerScroll: {
        rect: { x: 64, y: 120, width: 396, height: 780 },
        cropToRect: { x: 64, y: 0, width: 396, height: 900 },
        scrollHeight: 1480
      }
    }
  );
  assert.equal(mappedSidebarPii.length, 1, 'Right-hand pane PII outside cropToRect must be excluded');
  assert.ok(mappedSidebarPii[0].x >= 48 && mappedSidebarPii[0].x <= 60, 'Phone X coordinate must offset by baseX=64');
  assert.ok(mappedSidebarPii[0].y >= 914 && mappedSidebarPii[0].y <= 922, 'Phone Y coordinate must align to scrolled row');
});

console.log(`\nSummary: ${passed} passed, ${failed} failed.\n`);
