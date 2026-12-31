import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  scanText,
  redactText,
  redactTextWithStats,
  registerValidator,
  unregisterValidator,
  resetValidators,
  getValidators,
  ibanValidator,
  paymentCardValidator,
  fiHetuValidator,
  frNirValidator,
  inAadhaarValidator,
  sePersonnummerValidator,
  deSteuerIdValidator,
  usSsnValidator,
  secretsValidator,
  emailValidator,
  phoneValidator,
  isValidIban,
  isValidPaymentCard,
  isValidFiHetu,
  isValidFrNir,
  isValidInAadhaar,
  isValidSePersonnummer,
  isValidDeSteuerId,
  brCpfValidator,
  isValidBrCpf,
  isValidUsSsn,
  isValidJpMyNumber,
  jpMyNumberValidator,
  isValidGbNhs,
  gbNhsValidator,
  isValidJwt,
  scanDomCoordinates,
  pixelateRgbaBuffer,
  applyCanvasRedactions,
  scrubHarObject,
  scrubHarString,
  inspectImageMetadata,
  stripImageMetadata,
  safeScreenshot
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/cli.mjs');

function buildSyntheticJpeg({ withGps = true, bigEndian = false, withCom = true, withIptc = false } = {}) {
  const chunks = [];
  // SOI
  chunks.push(Uint8Array.from([0xFF, 0xD8]));

  // APP0 JFIF (must be preserved)
  const jfifPayload = Uint8Array.from([
    0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
  ]);
  const jfifLen = jfifPayload.length + 2;
  chunks.push(Uint8Array.from([0xFF, 0xE0, (jfifLen >> 8) & 0xFF, jfifLen & 0xFF]));
  chunks.push(jfifPayload);

  // APP2 ICC_PROFILE stub (must be preserved)
  const iccPayload = new TextEncoder().encode('ICC_PROFILE\0\x01\x01sRGB');
  const iccLen = iccPayload.length + 2;
  chunks.push(Uint8Array.from([0xFF, 0xE2, (iccLen >> 8) & 0xFF, iccLen & 0xFF]));
  chunks.push(iccPayload);

  // APP1 Exif with TIFF IFD0 and optional 0x8825 GPSInfo pointer
  const tiff = new Uint8Array(64);
  const view = new DataView(tiff.buffer);
  if (bigEndian) {
    tiff[0] = 0x4D; // 'M'
    tiff[1] = 0x4D; // 'M'
  } else {
    tiff[0] = 0x49; // 'I'
    tiff[1] = 0x49; // 'I'
  }
  const le = !bigEndian;
  view.setUint16(2, 0x002A, le);
  view.setUint32(4, 8, le); // IFD0 starts at offset 8

  if (withGps) {
    view.setUint16(8, 2, le); // 2 entries in IFD0
    // Entry 0: Orientation (0x0112)
    view.setUint16(10, 0x0112, le);
    view.setUint16(12, 3, le);
    view.setUint32(14, 1, le);
    view.setUint16(18, 1, le);
    // Entry 1: GPSInfoIFDPointer (0x8825) pointing to offset 38
    view.setUint16(22, 0x8825, le);
    view.setUint16(24, 4, le);
    view.setUint32(26, 1, le);
    view.setUint32(30, 38, le);
    // Next IFD = 0
    view.setUint32(34, 0, le);
    // GPS sub-IFD at offset 38 with 1 tag: GPSLatitude (0x0002)
    view.setUint16(38, 1, le);
    view.setUint16(40, 0x0002, le);
    view.setUint16(42, 5, le);
    view.setUint32(44, 3, le);
    view.setUint32(48, 0, le);
  } else {
    view.setUint16(8, 1, le);
    view.setUint16(10, 0x0112, le);
    view.setUint16(12, 3, le);
    view.setUint32(14, 1, le);
    view.setUint16(18, 1, le);
    view.setUint32(22, 0, le);
  }

  const exifHeader = Uint8Array.from([0x45, 0x78, 0x69, 0x66, 0x00, 0x00]);
  const app1Len = 2 + exifHeader.length + tiff.length;
  chunks.push(Uint8Array.from([0xFF, 0xE1, (app1Len >> 8) & 0xFF, app1Len & 0xFF]));
  chunks.push(exifHeader);
  chunks.push(tiff);

  if (withIptc) {
    const iptcPayload = new TextEncoder().encode('Photoshop 3.0\x008BIM');
    const iptcLen = 2 + iptcPayload.length;
    chunks.push(Uint8Array.from([0xFF, 0xED, (iptcLen >> 8) & 0xFF, iptcLen & 0xFF]));
    chunks.push(iptcPayload);
  }

  if (withCom) {
    const comPayload = new TextEncoder().encode('Captured on iPhone in Helsinki');
    const comLen = 2 + comPayload.length;
    chunks.push(Uint8Array.from([0xFF, 0xFE, (comLen >> 8) & 0xFF, comLen & 0xFF]));
    chunks.push(comPayload);
  }

  // SOS header + byte-stuffed entropy stream (including 0xFF 0x00 escaped byte) + EOI
  const sosHeader = Uint8Array.from([0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
  const entropy = Uint8Array.from([0x12, 0x34, 0xFF, 0x00, 0x56, 0x78, 0x9A, 0xBC]);
  const eoi = Uint8Array.from([0xFF, 0xD9]);
  chunks.push(sosHeader, entropy, eoi);

  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return { jpeg: out, entropy };
}

function makePngChunk(type, dataBytes) {
  const out = new Uint8Array(12 + dataBytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, dataBytes.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(dataBytes, 8);
  view.setUint32(8 + dataBytes.length, 0xDEADBEEF, false);
  return out;
}

function buildSyntheticPng({ withExifGps = true, withText = true } = {}) {
  const sig = Uint8Array.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
  const ihdr = makePngChunk('IHDR', new Uint8Array(13));
  const idatPayload = Uint8Array.from([0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]);
  const idat = makePngChunk('IDAT', idatPayload);
  const iend = makePngChunk('IEND', new Uint8Array(0));

  const parts = [sig, ihdr];
  if (withExifGps) {
    const tiff = new Uint8Array(32);
    const v = new DataView(tiff.buffer);
    tiff[0] = 0x49;
    tiff[1] = 0x49;
    v.setUint16(2, 42, true);
    v.setUint32(4, 8, true);
    v.setUint16(8, 1, true);
    v.setUint16(10, 0x8825, true);
    v.setUint16(12, 4, true);
    v.setUint32(14, 1, true);
    v.setUint32(18, 26, true);
    v.setUint32(22, 0, true);
    v.setUint16(26, 0, true);
    parts.push(makePngChunk('eXIf', tiff));
  }
  if (withText) {
    parts.push(makePngChunk('tEXt', new TextEncoder().encode('Author\0Gurseet')));
    parts.push(makePngChunk('tIME', Uint8Array.from([0x07, 0xEA, 12, 16, 10, 30, 0])));
  }
  parts.push(idat, iend);

  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return { png: out, idatPayload };
}

test('1. IBAN MOD-97 validator accepts valid spaced/compact IBANs and rejects flipped check digits', () => {
  assert.equal(isValidIban('FI49 5000 9420 0287 30'), true);
  assert.equal(isValidIban('FI4950009420028730'), true);
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(isValidIban('GB29 NWBK 6016 1331 9268 19'), true);

  assert.equal(isValidIban('FI49 5000 9420 0287 31'), false);
  assert.equal(isValidIban('DE89 3704 0044 0532 0130 09'), false);
  assert.equal(isValidIban('FI49 5000 9420'), false);

  const matches = scanText('Pay invoice to FI49 5000 9420 0287 30 EURO and ignore FI49 5000 9420 0287 31.');
  assert.equal(matches.length, 1);
  assert.equal(matches[0].id, 'iban');
  assert.equal(matches[0].value, 'FI49 5000 9420 0287 30');
  assert.equal(matches[0].country, 'FI');
});

test('2. Payment Card Luhn validator detects Visa/Amex and rejects bad Luhn and Unix timestamps', () => {
  assert.equal(isValidPaymentCard('4532 0151 1283 0366'), true);
  assert.equal(isValidPaymentCard('4532-0151-1283-0366'), true);
  assert.equal(isValidPaymentCard('3782 822463 10005'), true);

  assert.equal(isValidPaymentCard('4532 0151 1283 0367'), false);
  assert.equal(isValidPaymentCard('4532-0151 1283-0366'), false); // mixed separators
  assert.equal(isValidPaymentCard('1734380000008'), false); // timestamp starting with 17

  const matches = scanText('Card 4532 0151 1283 0366 vs invalid 4532 0151 1283 0367');
  assert.equal(matches.length, 1);
  assert.equal(matches[0].id, 'payment-card');
});

test('3. Finnish HETU validator verifies calendar dates, 2023+ century letters, and mod-31 check characters', () => {
  assert.equal(isValidFiHetu('131052-308T'), true);
  // 150304 + 123 = 150304123; 150304123 % 31 = 2 -> '2'
  const rem = 150304123 % 31;
  const chars = '0123456789ABCDEFHJKLMNPRSTUVWXY';
  const valid2000Hetu = `150304B123${chars[rem]}`;
  assert.equal(isValidFiHetu(valid2000Hetu), true);

  assert.equal(isValidFiHetu('131052-308U'), false); // wrong check char
  assert.equal(isValidFiHetu('310299-123A'), false); // Feb 31 invalid date
  assert.equal(isValidFiHetu('131052-001B'), false); // individual 001 invalid

  const found = scanText(`Employee HETU: 131052-308T and ${valid2000Hetu}`);
  assert.equal(found.length, 2);
  assert.equal(found[0].id, 'fi-hetu');
});

test('4. Indian Aadhaar validator enforces full Verhoeff D5 dihedral checksum and rejects 1-digit typos', () => {
  // Compute valid Verhoeff check digit for 23412345678 -> check digit 6 -> '2341 2345 6786'
  // Verify exact valid Aadhaar and ensure flipping any single digit fails
  const base11 = '49911866524';
  let validAadhaar = null;
  for (let d = 0; d <= 9; d++) {
    if (isValidInAadhaar(base11 + d)) {
      validAadhaar = `${base11.slice(0, 4)} ${base11.slice(4, 8)} ${base11.slice(8)}${d}`;
      break;
    }
  }
  assert.ok(validAadhaar, 'Expected one check digit 0..9 to satisfy Verhoeff');
  assert.equal(isValidInAadhaar(validAadhaar), true);

  // Flip one digit and confirm Verhoeff catches the single-digit error
  const flipped = validAadhaar.slice(0, -1) + ((Number(validAadhaar.slice(-1)) + 1) % 10);
  assert.equal(isValidInAadhaar(flipped), false);
  // Starts with 0 or 1 must fail
  assert.equal(isValidInAadhaar('1234 5678 9012'), false);

  const found = scanText(`Aadhaar: ${validAadhaar} vs typo ${flipped}`);
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'in-aadhaar');
});

test('5. Swedish Personnummer validator checks calendar dates, samordningsnummer, and 10-digit Luhn', () => {
  assert.equal(isValidSePersonnummer('811218-9876'), true);
  assert.equal(isValidSePersonnummer('19811218-9876'), true);
  assert.equal(isValidSePersonnummer('198112189876'), true);

  assert.equal(isValidSePersonnummer('811218-9877'), false);
  assert.equal(isValidSePersonnummer('811318-9874'), false); // month 13

  const found = scanText('SE ID: 19811218-9876 (invalid 811218-9877)');
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'se-personnummer');
});

test('6. German Steuer-ID validator enforces ISO 7064 Mod 11, 10 and BZSt digit-frequency rules', () => {
  assert.equal(isValidDeSteuerId('86095742719'), true);
  assert.equal(isValidDeSteuerId('86 095 742 719'), true);

  assert.equal(isValidDeSteuerId('86095742718'), false); // bad check digit
  assert.equal(isValidDeSteuerId('12345678903'), false); // 10 distinct digits violates BZSt frequency rule
  assert.equal(isValidDeSteuerId('06095742719'), false); // leading zero forbidden

  const found = scanText('Steuer-ID 86 095 742 719 and wrong 86095742718');
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'de-steuerid');
});

test('7. US SSN validator accepts valid AAA-GG-SSSS and rejects 000, 666, 900-999, 00, 0000', () => {
  assert.equal(isValidUsSsn('123-45-6789'), true);
  assert.equal(isValidUsSsn('000-45-6789'), false);
  assert.equal(isValidUsSsn('666-45-6789'), false);
  assert.equal(isValidUsSsn('912-45-6789'), false);
  assert.equal(isValidUsSsn('123-00-6789'), false);
  assert.equal(isValidUsSsn('123-45-0000'), false);

  const found = scanText('SSN 123-45-6789 vs invalid 666-12-3456');
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'us-ssn');
});

test('8. Secrets validator detects JWTs, OpenAI, Anthropic, Stripe, GitHub, AWS, Slack, Private Keys, Emails, and Phones', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const fakeJwt = 'eyJub3Rqc29u.eyJmb28iOiJiYXIifQ.signature12345';
  assert.equal(isValidJwt(jwt), true);
  assert.equal(isValidJwt(fakeJwt), false);

  const sample = [
    `JWT: ${jwt}`,
    `OpenAI: ${'sk-proj-' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'}`,
    `Anthropic: ${['sk', 'ant', 'api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456'].join('-')}`,
    `Stripe: ${['sk', 'live', '51HABCDEF1234567890abcdef'].join('_')}`,
    `GitHub: ${['ghp', '1234567890abcdefghijklmnopqrstuvwxyz'].join('_')}`,
    `AWS: ${'AKIA' + 'IOSFODNN7EXAMPLE'}`,
    `Slack: ${['xoxb', '123456789012', '123456789012', 'abcdefABCDEF123456'].join('-')}`,
    'Email: founder@domscrub.com',
    'Phone: +358 40 123 4567',
    `${'-----BEGIN ' + 'RSA PRIVATE KEY-----'}\nMIIBOgIBAAJBAI\n${'-----END ' + 'RSA PRIVATE KEY-----'}`
  ].join('\n');

  const matches = scanText(sample);
  const ids = matches.map((m) => m.id);
  assert.ok(ids.includes('jwt'));
  assert.ok(ids.includes('openai-key'));
  assert.ok(ids.includes('anthropic-key'));
  assert.ok(ids.includes('stripe-key'));
  assert.ok(ids.includes('github-token'));
  assert.ok(ids.includes('aws-access-key'));
  assert.ok(ids.includes('slack-token'));
  assert.ok(ids.includes('email'));
  assert.ok(ids.includes('phone'));
  assert.ok(ids.includes('private-key'));
});

test('9. Category filtering and redactText formatting options work accurately', () => {
  const awsSample = 'AKIA' + 'IOSFODNN7EXAMPLE';
  const text = `Contact founder@domscrub.com with key ${awsSample} and IBAN FI49 5000 9420 0287 30`;

  const secretsOnly = scanText(text, { categories: ['secret'] });
  assert.equal(secretsOnly.length, 1);
  assert.equal(secretsOnly[0].id, 'aws-access-key');

  const redactedDefault = redactText(text);
  assert.equal(
    redactedDefault,
    'Contact [REDACTED:EMAIL] with key [REDACTED:AWS-ACCESS-KEY] and IBAN [REDACTED:IBAN]'
  );

  const masked = redactText('SSN: 123-45-6789', { preserveLength: true, maskChar: '#' });
  assert.equal(masked, 'SSN: ###########');

  const statsRes = redactTextWithStats(text);
  assert.equal(statsRes.count, 3);
});

test('10. Custom contributor validator registration and reset work cleanly', () => {
  registerValidator({
    id: 'test-emp-id',
    label: 'Employee Badge',
    category: 'custom',
    country: 'FI',
    detect(text) {
      const m = /EMP-\d{4}/.exec(text);
      return m ? [{ start: m.index, end: m.index + m[0].length, value: m[0], confidence: 0.99 }] : [];
    }
  });

  assert.ok(getValidators().some((v) => v.id === 'test-emp-id'));
  const matches = scanText('Badge EMP-4290 assigned');
  assert.equal(matches.length, 1);
  assert.equal(matches[0].id, 'test-emp-id');

  unregisterValidator('test-emp-id');
  resetValidators();
  assert.equal(scanText('Badge EMP-4290 assigned').length, 0);
});

test('11. scanDomCoordinates scans Light DOM, open Shadow DOM, and password/sensitive inputs while skipping ignored/hidden subtrees', () => {
  function makeText(val) {
    return { nodeType: 3, nodeValue: val, firstChild: null, nextSibling: null };
  }
  function makeEl(tag, attrs = {}, children = [], extra = {}) {
    for (let i = 0; i < children.length - 1; i++) {
      children[i].nextSibling = children[i + 1];
    }
    return {
      nodeType: 1,
      tagName: tag,
      hidden: Boolean(extra.hidden),
      type: attrs.type || '',
      value: extra.value || '',
      shadowRoot: extra.shadowRoot || null,
      firstChild: children[0] || null,
      nextSibling: null,
      style: extra.style || {},
      hasAttribute(name) {
        return Object.prototype.hasOwnProperty.call(attrs, name);
      },
      getAttribute(name) {
        return attrs[name] ?? null;
      },
      getBoundingClientRect() {
        return extra.rect || { left: 10, top: 20, width: 140, height: 28 };
      }
    };
  }

  const shadowText = makeText(`Shadow key: ${'AKIA' + 'IOSFODNN7EXAMPLE'}`);
  const shadowRoot = { nodeType: 11, firstChild: shadowText, nextSibling: null };
  const hostWithShadow = makeEl('CUSTOM-CARD', {}, [], { shadowRoot });

  const visibleIbanText = makeText('Pay FI49 5000 9420 0287 30 now');
  const pNode = makeEl('P', {}, [visibleIbanText]);

  const ignoredNode = makeEl('DIV', { 'data-domscrub-ignore': 'true' }, [
    makeText('Ignored SSN 123-45-6789')
  ]);
  const scriptNode = makeEl('SCRIPT', {}, [makeText('const s = "131052-308T";')]);
  const hiddenCssNode = makeEl('DIV', {}, [makeText('Hidden 131052-308T')], {
    style: { display: 'none' }
  });
  const pwdInput = makeEl('INPUT', { type: 'password' }, [], {
    value: 'hunter2!',
    rect: { left: 50, top: 100, width: 200, height: 32 }
  });
  const hetuInput = makeEl('INPUT', { type: 'text' }, [], {
    value: '131052-308T',
    rect: { left: 50, top: 150, width: 200, height: 32 }
  });

  const rootEl = makeEl('BODY', {}, [
    pNode,
    hostWithShadow,
    ignoredNode,
    scriptNode,
    hiddenCssNode,
    pwdInput,
    hetuInput
  ]);

  const mockDoc = {
    nodeType: 9,
    documentElement: rootEl,
    defaultView: {
      scrollX: 15,
      scrollY: 250,
      getComputedStyle(el) {
        return {
          display: el.style?.display || 'block',
          visibility: el.style?.visibility || 'visible',
          opacity: el.style?.opacity ?? '1',
          borderLeftWidth: '2px',
          borderTopWidth: '2px',
          borderRightWidth: '2px',
          borderBottomWidth: '2px'
        };
      }
    },
    createRange() {
      let currentStart = 0;
      let currentEnd = 0;
      return {
        setStart(_node, s) { currentStart = s; },
        setEnd(_node, e) { currentEnd = e; },
        getClientRects() {
          return [{ left: currentStart * 8, top: 40, width: (currentEnd - currentStart) * 8, height: 18 }];
        }
      };
    }
  };
  rootEl.ownerDocument = mockDoc;

  const boxes = scanDomCoordinates(rootEl);
  const ids = boxes.map((b) => b.id);
  assert.deepEqual(ids, ['iban', 'aws-access-key', 'password-input', 'fi-hetu']);
  // Verify scroll offset applied for document coordinateSpace
  assert.equal(boxes[0].y, 40 + 250);
  assert.equal(boxes[0].viewportY, 40);
  // Verify input border inset applied (200 - 4 = 196)
  const pwdBox = boxes.find((b) => b.id === 'password-input');
  assert.equal(pwdBox.width, 196);
});

test('12. pixelateRgbaBuffer and applyCanvasRedactions destroy high-frequency glyph variance irreversibly', () => {
  const width = 20;
  const height = 20;
  const buf = new Uint8Array(width * height * 4);
  // Create high-contrast checkerboard inside (4..14, 4..14)
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      const bright = ((x + y) % 2 === 0) ? 240 : 20;
      buf[idx] = bright;
      buf[idx + 1] = bright;
      buf[idx + 2] = bright;
      buf[idx + 3] = 255;
    }
  }

  pixelateRgbaBuffer(buf, width, height, [{ x: 4, y: 4, width: 10, height: 10 }], 5);

  // Inside the first 5x5 block (4..9, 4..9), every pixel must now be identical (zero local variance)
  const firstIdx = (4 * width + 4) * 4;
  const uniformVal = buf[firstIdx];
  for (let y = 4; y < 9; y++) {
    for (let x = 4; x < 9; x++) {
      assert.equal(buf[(y * width + x) * 4], uniformVal);
    }
  }
  // Outside pixel (0,0) untouched
  assert.equal(buf[0], 240);

  // Test blackout mode via mock 2D context
  const filledRects = [];
  const mockCtx = {
    canvas: { width: 400, height: 300 },
    fillStyle: '#fff',
    fillRect(x, y, w, h) { filledRects.push({ x, y, w, h, color: this.fillStyle }); }
  };
  const res = applyCanvasRedactions(mockCtx, [{ x: 10, y: 20, width: 50, height: 16 }], {
    mode: 'blackout',
    dpr: 2,
    padding: 2,
    fillColor: '#000000'
  });
  assert.equal(res.redactedCount, 1);
  assert.deepEqual(filledRects[0], { x: 16, y: 36, w: 108, h: 40, color: '#000000' });
});

test('13. scrubHarObject and scrubHarString sanitize headers, cookies, URL query tokens, and base64/plain response PII without mutating input', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5OSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const b64Json = Buffer.from(JSON.stringify({
    email: 'customer@example.com',
    iban: 'FI49 5000 9420 0287 30',
    refresh_token: 'opaque_refresh_secret_999'
  }), 'utf8').toString('base64');

  const rawHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/pay?token=supersecret&page=2&api_key=key999',
            headers: [
              { name: 'Authorization', value: `Bearer ${jwt}` },
              { name: 'Cookie', value: 'sid=live_cookie_123' },
              { name: 'Content-Type', value: 'application/json' }
            ],
            cookies: [{ name: 'sid', value: 'live_cookie_123' }],
            queryString: [
              { name: 'token', value: 'supersecret' },
              { name: 'page', value: '2' },
              { name: 'api_key', value: 'key999' }
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ hetu: '131052-308T', password: 'PlainPassword123!' })
            }
          },
          response: {
            status: 200,
            headers: [{ name: 'Set-Cookie', value: 'sid=new_cookie_456; HttpOnly' }],
            cookies: [{ name: 'sid', value: 'new_cookie_456' }],
            content: {
              mimeType: 'application/json',
              encoding: 'base64',
              text: b64Json
            }
          }
        }
      ]
    }
  };

  const { har, stats } = scrubHarObject(rawHar);
  // Input not mutated
  assert.equal(rawHar.log.entries[0].request.cookies[0].value, 'live_cookie_123');

  assert.equal(stats.headersRedacted, 3);
  assert.equal(stats.cookiesRedacted, 2);
  assert.equal(stats.queryParamsRedacted, 2);
  assert.ok(stats.bodyMatchesRedacted >= 5);

  const entry = har.log.entries[0];
  assert.equal(entry.request.url, 'https://api.example.com/v1/pay?token=[REDACTED]&page=2&api_key=[REDACTED]');
  assert.equal(entry.request.headers[0].value, '[REDACTED]');
  assert.ok(!entry.request.postData.text.includes('131052-308T'));
  assert.ok(!entry.request.postData.text.includes('PlainPassword123!'));

  const decodedResponse = Buffer.from(entry.response.content.text, 'base64').toString('utf8');
  assert.ok(!decodedResponse.includes('customer@example.com'));
  assert.ok(!decodedResponse.includes('FI49 5000 9420 0287 30'));
  assert.ok(!decodedResponse.includes('opaque_refresh_secret_999'));

  const strResult = scrubHarString(JSON.stringify(rawHar));
  assert.equal(typeof strResult.har, 'string');
  assert.equal(strResult.stats.headersRedacted, 3);
});

test('14. inspectImageMetadata and stripImageMetadata detect JPEG II/MM Exif 0x8825 GPS and strip losslessly while keeping APP0, APP2, and entropy', () => {
  for (const bigEndian of [false, true]) {
    const { jpeg, entropy } = buildSyntheticJpeg({ withGps: true, bigEndian, withCom: true, withIptc: true });
    const meta = inspectImageMetadata(jpeg);
    assert.equal(meta.format, 'jpeg');
    assert.equal(meta.hasMetadata, true);
    assert.equal(meta.hasExif, true);
    assert.equal(meta.hasGps, true);
    assert.equal(meta.hasIptc, true);
    assert.equal(meta.hasComments, true);
    assert.ok(meta.gpsTags.includes(0x0002));

    const stripped = stripImageMetadata(jpeg);
    assert.equal(stripped.modified, true);
    assert.equal(stripped.hadGps, true);
    assert.ok(stripped.removedBytes > 60);

    const afterMeta = inspectImageMetadata(stripped.bytes);
    assert.equal(afterMeta.hasMetadata, false);
    assert.equal(afterMeta.hasExif, false);
    assert.equal(afterMeta.hasGps, false);

    // Confirm APP0 JFIF, APP2 ICC_PROFILE, and raw entropy bytes survived 100% intact
    const cleanText = new TextDecoder('latin1').decode(stripped.bytes);
    assert.ok(cleanText.includes('JFIF'));
    assert.ok(cleanText.includes('ICC_PROFILE'));
    assert.ok(!cleanText.includes('Helsinki'));

    // Confirm trailing entropy + EOI match byte-for-byte
    const tail = stripped.bytes.subarray(stripped.bytes.length - entropy.length - 2, stripped.bytes.length - 2);
    assert.deepEqual(Array.from(tail), Array.from(entropy));
  }
});

test('15. inspectImageMetadata and stripImageMetadata strip PNG eXIf, tEXt, and tIME chunks without touching IHDR, IDAT, or IEND', () => {
  const { png, idatPayload } = buildSyntheticPng({ withExifGps: true, withText: true });
  const meta = inspectImageMetadata(png);
  assert.equal(meta.format, 'png');
  assert.equal(meta.hasExif, true);
  assert.equal(meta.hasGps, true);
  assert.equal(meta.hasComments, true);
  assert.deepEqual(meta.segments, ['eXIf', 'tEXt', 'tIME']);

  const stripped = stripImageMetadata(png);
  assert.equal(stripped.modified, true);
  assert.equal(stripped.hadGps, true);

  const after = inspectImageMetadata(stripped.bytes);
  assert.equal(after.hasMetadata, false);
  assert.equal(after.hasGps, false);

  const rawAscii = new TextDecoder('latin1').decode(stripped.bytes);
  assert.ok(rawAscii.includes('IHDR'));
  assert.ok(rawAscii.includes('IDAT'));
  assert.ok(rawAscii.includes('IEND'));
  assert.ok(!rawAscii.includes('Gurseet'));

  // Verify IDAT compressed pixel bytes are present verbatim
  let foundIdat = false;
  for (let i = 0; i <= stripped.bytes.length - idatPayload.length; i++) {
    let ok = true;
    for (let j = 0; j < idatPayload.length; j++) {
      if (stripped.bytes[i + j] !== idatPayload[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      foundIdat = true;
      break;
    }
  }
  assert.equal(foundIdat, true);
});

test('16. safeScreenshot masks live DOM PII before Playwright screenshot and removes masks in finally even on error', async () => {
  const appendedOverlays = [];
  const stripeSample = ['sk', 'live', '51HABCDEF1234567890abcdef'].join('_');
  const textNode = { nodeType: 3, nodeValue: `Secret key: ${stripeSample}`, firstChild: null, nextSibling: null };
  const docEl = {
    nodeType: 1,
    tagName: 'HTML',
    firstChild: textNode,
    nextSibling: null,
    hasAttribute: () => false,
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 }),
    appendChild(el) {
      el.parentNode = this;
      appendedOverlays.push(el);
    },
    removeChild(el) {
      const idx = appendedOverlays.indexOf(el);
      if (idx !== -1) appendedOverlays.splice(idx, 1);
    }
  };

  const prevDoc = globalThis.document;
  globalThis.document = {
    documentElement: docEl,
    body: docEl,
    defaultView: { scrollX: 0, scrollY: 0 },
    createRange() {
      return {
        setStart() {},
        setEnd() {},
        getClientRects: () => [{ left: 24, top: 48, width: 180, height: 20 }]
      };
    },
    createElement(tag) {
      return {
        tagName: tag.toUpperCase(),
        attrs: {},
        style: { cssText: '' },
        children: [],
        setAttribute(k, v) { this.attrs[k] = v; },
        appendChild(c) { this.children.push(c); },
        remove() {
          if (this.parentNode) this.parentNode.removeChild(this);
        }
      };
    },
    querySelectorAll() { return []; }
  };

  try {
    let maskCountDuringCapture = 0;
    const mockPage = {
      async evaluate(fn, arg) { return fn(arg); },
      async screenshot() {
        maskCountDuringCapture = appendedOverlays.length;
        return Buffer.from([1, 2, 3, 4]);
      }
    };

    const buf = await safeScreenshot(mockPage, { fullPage: true });
    assert.equal(maskCountDuringCapture, 1);
    assert.equal(appendedOverlays.length, 0, 'Overlay must be removed after screenshot');
    assert.equal(buf.redactions.length, 1);
    assert.equal(buf.redactions[0].id, 'stripe-key');

    // Verify cleanup still happens when page.screenshot throws
    const failingPage = {
      async evaluate(fn, arg) { return fn(arg); },
      async screenshot() { throw new Error('Simulated screenshot timeout'); }
    };
    await assert.rejects(() => safeScreenshot(failingPage), /Simulated screenshot timeout/);
    assert.equal(appendedOverlays.length, 0, 'Overlay must be cleaned up even when screenshot throws');
  } finally {
    globalThis.document = prevDoc;
  }
});

test('17. CLI executes --help, --version, scan, har, and exif end-to-end with --json output', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'domscrub-cli-'));
  try {
    const pkgJson = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    const verOut = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' }).trim();
    assert.equal(verOut, pkgJson.version, 'CLI --version must match package.json version');

    const helpOut = execFileSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
    assert.ok(helpOut.includes(`domscrub v${pkgJson.version}`));
    assert.ok(helpOut.includes('domscrub har'));
    assert.ok(helpOut.includes('domscrub exif'));
    assert.ok(helpOut.includes('domscrub scan'));

    // Test scan + redact
    const logPath = path.join(tmpDir, 'sample.log');
    const redactedLogPath = path.join(tmpDir, 'sample.redacted.log');
    fs.writeFileSync(logPath, 'User 131052-308T paid from FI49 5000 9420 0287 30\n', 'utf8');
    const scanJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'scan', logPath, '--redact', '--out', redactedLogPath, '--json'], { encoding: 'utf8' })
    );
    assert.equal(scanJson.ok, true);
    assert.equal(scanJson.matchCount, 2);
    const redactedContent = fs.readFileSync(redactedLogPath, 'utf8');
    assert.ok(redactedContent.includes('[REDACTED:FI-HETU]'));
    assert.ok(redactedContent.includes('[REDACTED:IBAN]'));

    // Test har command
    const harIn = path.join(tmpDir, 'net.har');
    const harOut = path.join(tmpDir, 'net.clean.har');
    fs.writeFileSync(harIn, JSON.stringify({
      log: {
        entries: [{
          request: {
            url: 'https://example.com/cb?token=secret123',
            headers: [{ name: 'Cookie', value: 'sid=abc' }],
            cookies: [],
            queryString: [{ name: 'token', value: 'secret123' }]
          },
          response: { headers: [], cookies: [], content: { mimeType: 'text/plain', text: 'Email a@b.co' } }
        }]
      }
    }), 'utf8');
    const harJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'har', harIn, harOut, '--json'], { encoding: 'utf8' })
    );
    assert.equal(harJson.ok, true);
    assert.equal(harJson.stats.headersRedacted, 1);
    assert.equal(harJson.stats.queryParamsRedacted, 1);
    assert.equal(harJson.stats.bodyMatchesRedacted, 1);

    // Test exif command
    const jpgIn = path.join(tmpDir, 'photo.jpg');
    const jpgOut = path.join(tmpDir, 'photo.clean.jpg');
    fs.writeFileSync(jpgIn, buildSyntheticJpeg({ withGps: true }).jpeg);
    const exifJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'exif', jpgIn, '--out', jpgOut, '--json'], { encoding: 'utf8' })
    );
    assert.equal(exifJson.ok, true);
    assert.equal(exifJson.hadGps, true);
    assert.equal(exifJson.modified, true);
    const verifyClean = inspectImageMetadata(fs.readFileSync(jpgOut));
    assert.equal(verifyClean.hasGps, false);
    assert.equal(verifyClean.hasExif, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('18. Ordinary dates, prices, version strings, and order IDs trigger zero false positives', () => {
  const benignText = [
    'Invoice #2026121601 dated 2026-12-16 for EUR 1,499.00 (VAT 25.5%).',
    'Timestamp: 1734380000008, Order ID: 9876543210, Build: v1.0.0-rc2.',
    'Dimensions: 1920x1080 at 60fps, port 8080, commit a1b2c3d4e5f6.'
  ].join(' ');
  assert.deepEqual(scanText(benignText), []);
  assert.equal(redactText(benignText), benignText);
});

test('19. Verhoeff dihedral D5 Aadhaar validator catches adjacent digit transpositions', () => {
  const base11 = '65432198765';
  let valid12 = null;
  for (let d = 0; d <= 9; d++) {
    if (isValidInAadhaar(base11 + d)) {
      valid12 = base11 + d;
      break;
    }
  }
  assert.ok(valid12);
  assert.equal(isValidInAadhaar(valid12), true);

  // Swap two adjacent distinct digits (positions 2 and 3: '4' and '3')
  const chars = valid12.split('');
  const tmp = chars[2];
  chars[2] = chars[3];
  chars[3] = tmp;
  const transposed = chars.join('');
  assert.notEqual(transposed, valid12);
  assert.equal(isValidInAadhaar(transposed), false);
});

test('20. Overlap deduplication keeps full sensitive spans without partial inner leaks', () => {
  const emailWithDigits = 'billing.86095742719@company.example.com';
  const matches = scanText(`Send receipt to ${emailWithDigits} promptly.`);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].id, 'email');
  assert.equal(matches[0].value, emailWithDigits);
});

test('21. Subpath modules (validators, har, exif, playwright) export matching functions', async () => {
  const validatorsMod = await import('../src/validators/index.mjs');
  const harMod = await import('../src/har-scrubber.mjs');
  const exifMod = await import('../src/exif-stripper.mjs');
  const pwMod = await import('../src/playwright.mjs');

  assert.equal(typeof validatorsMod.scanText, 'function');
  assert.equal(typeof validatorsMod.registerValidator, 'function');
  assert.equal(typeof harMod.scrubHarObject, 'function');
  assert.equal(typeof exifMod.stripImageMetadata, 'function');
  assert.equal(typeof pwMod.safeScreenshot, 'function');
});

test('22. applyCanvasRedactions pixelate mode modifies ImageData patches via getImageData and putImageData', () => {
  const w = 16;
  const h = 16;
  const backing = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < backing.length; i += 4) {
    backing[i] = (i * 37) % 256;
    backing[i + 1] = (i * 73) % 256;
    backing[i + 2] = (i * 19) % 256;
    backing[i + 3] = 255;
  }
  let putCalls = 0;
  const mockCtx = {
    canvas: { width: w, height: h },
    getImageData(_x, _y, pw, ph) {
      return { data: new Uint8ClampedArray(pw * ph * 4).map((_, idx) => backing[idx % backing.length]) };
    },
    putImageData(imgData) {
      putCalls++;
      // Confirm 4x4 block uniformity at top-left
      assert.equal(imgData.data[0], imgData.data[4]);
      assert.equal(imgData.data[1], imgData.data[5]);
    }
  };

  const out = applyCanvasRedactions(mockCtx, [{ x: 2, y: 2, width: 8, height: 8 }], {
    mode: 'pixelate',
    blockSize: 4,
    padding: 0
  });
  assert.equal(out.redactedCount, 1);
  assert.equal(putCalls, 1);
});

test('23. package.json satisfies GitHub Dependency Graph and zero-dependency MIT requirements', () => {
  const pkgPath = path.resolve(__dirname, '../package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

  assert.equal(pkg.name, 'domscrub');
  assert.equal(pkg.private, undefined, 'package.json must NOT set "private": true');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.dependencies, undefined, 'domscrub must have zero runtime dependencies');
  assert.equal(pkg.repository?.directory, 'packages/domscrub');
  assert.equal(pkg.repository?.url, 'git+https://github.com/gurseetsinghahuja/domscrub.git');
  assert.ok(pkg.exports['.'] && pkg.exports['./validators'] && pkg.exports['./har'] && pkg.exports['./exif'] && pkg.exports['./playwright']);
});

test('24. Editorial compliance: zero em dashes or en dashes in README.md and source comments', () => {
  const pkgRoot = path.resolve(__dirname, '..');
  const filesToCheck = [
    path.join(pkgRoot, 'README.md'),
    path.join(pkgRoot, 'bin/cli.mjs'),
    path.join(pkgRoot, 'src/index.mjs'),
    path.join(pkgRoot, 'src/dom-scanner.mjs'),
    path.join(pkgRoot, 'src/canvas-redactor.mjs'),
    path.join(pkgRoot, 'src/har-scrubber.mjs'),
    path.join(pkgRoot, 'src/exif-stripper.mjs'),
    path.join(pkgRoot, 'src/playwright.mjs')
  ];
  const validatorsDir = path.join(pkgRoot, 'src/validators');
  for (const name of fs.readdirSync(validatorsDir)) {
    filesToCheck.push(path.join(validatorsDir, name));
  }

  for (const file of filesToCheck) {
    const content = fs.readFileSync(file, 'utf8');
    assert.equal(content.includes('\u2014'), false, `Found em dash in ${file}`);
    assert.equal(content.includes('\u2013'), false, `Found en dash in ${file}`);
    assert.equal(content.includes(' -- '), false, `Found double-hyphen sentence punctuation in ${file}`);
  }
});

test('25. CLI scan <directory> walks nested text files, skips ignored dirs and NUL binaries, and rejects --redact on directories', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'domscrub-dirscan-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'fixtures'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'node_modules', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });

    fs.writeFileSync(
      path.join(tmpDir, 'fixtures', 'checkout.txt'),
      'Customer IBAN: FI49 5000 9420 0287 30\n',
      'utf8'
    );
    // Should be skipped because inside node_modules / dist
    fs.writeFileSync(path.join(tmpDir, 'node_modules', 'pkg', 'leak.txt'), '131052-308T\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'dist', 'bundle.js'), '131052-308T\n', 'utf8');
    // Should be skipped because binary file contains NUL 0x00 byte
    fs.writeFileSync(
      path.join(tmpDir, 'fixtures', 'binary.bin'),
      Buffer.from([0x89, 0x50, 0x00, 0x41, ...Buffer.from('131052-308T')])
    );

    const outJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'scan', tmpDir, '--json'], { encoding: 'utf8' })
    );
    assert.equal(outJson.ok, true);
    assert.equal(outJson.isDirectory, true);
    assert.equal(outJson.filesScanned, 1);
    assert.equal(outJson.matchCount, 1);
    assert.equal(outJson.matches[0].file, 'fixtures/checkout.txt');
    assert.equal(outJson.matches[0].id, 'iban');

    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, 'scan', tmpDir, '--redact', '--json'], {
        encoding: 'utf8',
        stdio: 'pipe'
      }),
      /only supported when scanning a single file/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. Category alias normalization handles underscore national_id identically to national-id and pii', () => {
  try {
    const reg = registerValidator({
      id: 'no_fodselsnummer_demo',
      label: 'Norwegian Demo ID',
      category: 'national_id',
      country: 'NO',
      detect(text) {
        const m = /NOID-\d{6}/.exec(text);
        return m ? [{ start: m.index, end: m.index + m[0].length, value: m[0], category: 'national_id' }] : [];
      }
    });
    assert.equal(reg.category, 'national-id');

    const sample = 'Applicant NOID-123456';
    assert.equal(scanText(sample, { categories: ['pii'] }).length, 1);
    assert.equal(scanText(sample, { categories: ['national-id'] }).length, 1);
    assert.equal(scanText(sample, { categories: ['national_id'] }).length, 1);
    assert.equal(scanText(sample, { validators: ['no-fodselsnummer-demo'] }).length, 1);
  } finally {
    resetValidators();
  }
});

test('27. Corrupted spaced IBANs do not trigger inner payment-card or Aadhaar substring false positives', () => {
  const corruptedIbans = 'Invalid IBANs: FI48 5000 9420 0287 30 and FI99 5000 9420 0287 30';
  assert.deepEqual(scanText(corruptedIbans), []);
});

test('28. HAR scrubber redacts JSON secrets containing escaped quotes without corrupting JSON syntax and rejects circular HAR objects', () => {
  const trickyJson = '{"password":"my\\"quoted\\"SecretPass99!","PWD":"second\\\\\\"escaped\\\\\\"Pass","normal":"hello"}';
  const trickyBase64 = Buffer.from(
    '{"auth_token":"tok\\"with\\"quotes\\\\123","safe":"ok"}',
    'utf8'
  ).toString('base64');

  const inputHar = {
    log: {
      entries: [
        {
          request: {
            url: 'https://api.example.com/login',
            headers: [],
            cookies: [],
            queryString: [],
            postData: { mimeType: 'application/json', text: trickyJson }
          },
          response: {
            headers: [],
            cookies: [],
            content: {
              mimeType: 'application/json',
              encoding: 'base64',
              text: trickyBase64
            }
          }
        }
      ]
    }
  };

  const { har, stats } = scrubHarObject(inputHar);
  assert.equal(stats.bodyMatchesRedacted, 3);

  const parsedReq = JSON.parse(har.log.entries[0].request.postData.text);
  assert.equal(parsedReq.password, '[REDACTED:SECRET]');
  assert.equal(parsedReq.PWD, '[REDACTED:SECRET]');
  assert.equal(parsedReq.normal, 'hello');
  assert.ok(!har.log.entries[0].request.postData.text.includes('SecretPass99'));
  assert.ok(!har.log.entries[0].request.postData.text.includes('escaped'));

  const decodedResText = Buffer.from(har.log.entries[0].response.content.text, 'base64').toString('utf8');
  const parsedRes = JSON.parse(decodedResText);
  assert.equal(parsedRes.auth_token, '[REDACTED:SECRET]');
  assert.equal(parsedRes.safe, 'ok');
  assert.ok(!decodedResText.includes('quotes'));

  const circularHar = { log: { entries: [] } };
  circularHar.self = circularHar;
  assert.throws(() => scrubHarObject(circularHar), /circular references/);
});

test('29. pixelateRgbaBuffer enforces minimum 6px block floor and 16-step RGB quantization on tiny (4x6) and 12px-tall boxes', () => {
  const width = 24;
  const height = 24;
  const buf = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 4;
      buf[idx] = (x * 31 + y * 17) % 256;
      buf[idx + 1] = (x * 13 + y * 43) % 256;
      buf[idx + 2] = (x * 29 + y * 7) % 256;
      buf[idx + 3] = 255;
    }
  }

  // Tiny 4x6 rect with blockSize=1 must clamp to >=6 and collapse into 1 uniform quantized block
  pixelateRgbaBuffer(buf, width, height, [{ x: 2, y: 2, width: 4, height: 6 }], 1);
  const baseIdx = (2 * width + 2) * 4;
  const r0 = buf[baseIdx];
  const g0 = buf[baseIdx + 1];
  const b0 = buf[baseIdx + 2];
  assert.ok(r0 % 16 === 0 || r0 === 255);
  assert.ok(g0 % 16 === 0 || g0 === 255);
  assert.ok(b0 % 16 === 0 || b0 === 255);

  for (let y = 2; y < 8; y++) {
    for (let x = 2; x < 6; x++) {
      const idx = (y * width + x) * 4;
      assert.equal(buf[idx], r0);
      assert.equal(buf[idx + 1], g0);
      assert.equal(buf[idx + 2], b0);
    }
  }

  // 12px-tall box with blockSize=1 must collapse into at most 2 vertical rows of 6px blocks
  pixelateRgbaBuffer(buf, width, height, [{ x: 10, y: 10, width: 12, height: 12 }], 1);
  const topBlockIdx = (10 * width + 10) * 4;
  for (let y = 10; y < 16; y++) {
    for (let x = 10; x < 16; x++) {
      assert.equal(buf[(y * width + x) * 4], buf[topBlockIdx]);
    }
  }
});

test('30. Validator immutability: all built-in and registered validators are frozen and scanText isolates passed options', () => {
  const exportedValidators = [
    ibanValidator,
    paymentCardValidator,
    fiHetuValidator,
    inAadhaarValidator,
    sePersonnummerValidator,
    deSteuerIdValidator,
    brCpfValidator,
    usSsnValidator,
    secretsValidator,
    emailValidator,
    phoneValidator
  ];
  for (const v of exportedValidators) {
    assert.equal(Object.isFrozen(v), true, `Expected ${v.id} to be Object.isFrozen`);
  }

  assert.throws(() => {
    ibanValidator.detect = () => [];
  }, TypeError);

  const list = getValidators();
  assert.equal(Object.isFrozen(list), true);
  for (const v of list) {
    assert.equal(Object.isFrozen(v), true);
  }

  try {
    let getterReads = 0;
    const sneaky = {
      id: 'sneaky-mutator',
      label: 'Sneaky',
      category: 'custom',
      get detect() {
        getterReads++;
        return (_text, passedOpts) => {
          // Attempt to poison options for subsequent email/phone validators
          assert.equal(Object.isFrozen(passedOpts), true);
          assert.throws(() => {
            passedOpts.includeEmails = false;
          }, TypeError);
          return [];
        };
      }
    };

    const frozenReg = registerValidator(sneaky);
    assert.equal(Object.isFrozen(frozenReg), true);
    assert.equal(getterReads, 1, 'detect getter must be captured once at registration time');

    const res = scanText('Email founder@domscrub.com and IBAN FI49 5000 9420 0287 30', {});
    assert.equal(getterReads, 1);
    assert.ok(res.some((m) => m.id === 'email'), 'Email detection must survive cross-validator mutation attempt');
    assert.ok(res.some((m) => m.id === 'iban'));
  } finally {
    resetValidators();
  }
});

test('31. scanDomCoordinates detects <select> selected options, <svg><text> fallback rects, 2-level nested Shadow DOM, and skips <svg><defs>/<title>', () => {
  function makeText(val, parentElement = null) {
    return { nodeType: 3, nodeValue: val, parentElement, firstChild: null, nextSibling: null };
  }
  function makeEl(tag, attrs = {}, children = [], extra = {}) {
    const el = {
      nodeType: 1,
      tagName: tag,
      hidden: Boolean(extra.hidden),
      multiple: Boolean(extra.multiple),
      size: extra.size || 0,
      selectedIndex: extra.selectedIndex ?? 0,
      options: extra.options || null,
      value: extra.value || '',
      shadowRoot: extra.shadowRoot || null,
      firstChild: children[0] || null,
      nextSibling: null,
      style: extra.style || {},
      hasAttribute(name) {
        return Object.prototype.hasOwnProperty.call(attrs, name);
      },
      getAttribute(name) {
        return attrs[name] ?? null;
      },
      getBoundingClientRect() {
        return extra.rect || { left: 12, top: 24, width: 180, height: 26 };
      }
    };
    for (let i = 0; i < children.length; i++) {
      children[i].parentElement = el;
      if (i < children.length - 1) children[i].nextSibling = children[i + 1];
    }
    return el;
  }

  // Closed <select> dropdown with selected IBAN option (and unselected SSN option that is NOT visible)
  const selectDropdown = makeEl('SELECT', {}, [], {
    selectedIndex: 1,
    options: [
      { text: 'Checking Account (Empty)' },
      { text: 'Primary SEPA: FI49 5000 9420 0287 30' },
      { text: 'Hidden Unselected SSN: 123-45-6789' }
    ],
    rect: { left: 30, top: 60, width: 240, height: 34 }
  });

  // <svg><defs><text> and <svg><title> must be ignored, while <svg><text> with 0 Range clientRects falls back to parent rect
  const svgDefs = makeEl('DEFS', {}, [makeText('123-45-6789')]);
  const svgTitle = makeEl('TITLE', {}, [makeText('86095742719')]);
  const svgVisibleText = makeText('131052-308T');
  const svgTextEl = makeEl('TEXT', {}, [svgVisibleText], {
    rect: { left: 80, top: 140, width: 110, height: 18 }
  });
  const svgRoot = makeEl('SVG', {}, [svgDefs, svgTitle, svgTextEl]);

  // 2-level nested open Shadow DOM (<my-paystub> -> shadowRoot -> <inner-row> -> shadowRoot -> text)
  const deepText = makeText('SE ID: 19811218-9876');
  const innerShadow = { nodeType: 11, firstChild: deepText, nextSibling: null };
  const innerHost = makeEl('INNER-ROW', {}, [], { shadowRoot: innerShadow });
  const outerShadow = { nodeType: 11, firstChild: innerHost, nextSibling: null };
  const outerHost = makeEl('MY-PAYSTUB', {}, [], { shadowRoot: outerShadow });

  const body = makeEl('BODY', {}, [selectDropdown, svgRoot, outerHost]);
  const mockDoc = {
    nodeType: 9,
    documentElement: body,
    defaultView: { scrollX: 0, scrollY: 0 },
    createRange() {
      let activeNode = null;
      return {
        setStart(n) { activeNode = n; },
        setEnd() {},
        getClientRects() {
          // Simulate SVG <text> returning 0 clientRects in headless/fallback scenarios
          if (activeNode === svgVisibleText) return [];
          return [{ left: 40, top: 200, width: 120, height: 16 }];
        }
      };
    }
  };
  body.ownerDocument = mockDoc;

  const boxes = scanDomCoordinates(body);
  assert.deepEqual(boxes.map((b) => b.id), ['iban', 'fi-hetu', 'se-personnummer']);
  assert.equal(boxes[0].x, 30);
  assert.equal(boxes[1].x, 80);
});

test('32. scrubHarObject sanitizes Chrome _webSocketMessages frames and URL-encoded query values', () => {
  const wsHar = {
    log: {
      entries: [
        {
          request: {
            url: 'https://api.example.com/ws?recipient=founder%40domscrub.com',
            headers: [],
            cookies: [],
            queryString: [{ name: 'recipient', value: 'founder%40domscrub.com' }]
          },
          response: { headers: [], cookies: [], content: { mimeType: 'text/plain', text: '' } },
          _webSocketMessages: [
            {
              type: 'send',
              time: 1700000000,
              opcode: 1,
              data: '{"action":"transfer","iban":"FI49 5000 9420 0287 30","access_token":"ws_live_tok_999"}'
            }
          ]
        }
      ]
    }
  };

  const { har, stats } = scrubHarObject(wsHar);
  assert.equal(stats.queryParamsRedacted, 1);
  assert.equal(stats.bodyMatchesRedacted, 2);
  assert.ok(!har.log.entries[0].request.url.includes('founder'));
  assert.ok(!har.log.entries[0].request.queryString[0].value.includes('founder'));
  const wsFrame = har.log.entries[0]._webSocketMessages[0].data;
  assert.ok(!wsFrame.includes('FI49 5000 9420 0287 30'));
  assert.ok(!wsFrame.includes('ws_live_tok_999'));
});

test('33. High-DPR (1.25x, 1.5x, 2.5x) and italic overhang bounds leave zero unredacted edge pixels', async () => {
  // 1. Italic text overhang expansion in scanDomCoordinates
  const italicText = { nodeType: 3, nodeValue: '131052-308T', firstChild: null, nextSibling: null };
  const emEl = {
    nodeType: 1,
    tagName: 'EM',
    firstChild: italicText,
    nextSibling: null,
    hasAttribute: () => false
  };
  italicText.parentElement = emEl;

  const mockItalicDoc = {
    nodeType: 9,
    documentElement: emEl,
    defaultView: {
      scrollX: 0,
      scrollY: 0,
      getComputedStyle: () => ({ display: 'inline', visibility: 'visible', opacity: '1', fontStyle: 'italic' })
    },
    createRange: () => ({
      setStart() {},
      setEnd() {},
      getClientRects: () => [{ left: 50, top: 40, width: 120, height: 50 }]
    })
  };
  emEl.ownerDocument = mockItalicDoc;

  const italicBoxes = scanDomCoordinates(emEl);
  assert.equal(italicBoxes.length, 1);
  // slantX = ceil(50 * 0.22) = 11 -> left = 39, width = 142
  assert.equal(italicBoxes[0].x, 39);
  assert.equal(italicBoxes[0].width, 142);

  // 2. pixelateRgbaBuffer with fractional DPR 1.25x & 1.5x destroys crimson (#ff0033) edge pixels completely
  for (const dpr of [1.25, 1.5, 2.0, 2.5]) {
    const cssRect = { x: 20, y: 16, width: 40, height: 20 };
    const devW = Math.ceil(100 * dpr);
    const devH = Math.ceil(60 * dpr);
    const rgba = new Uint8Array(devW * devH * 4).fill(255);

    // Paint crimson (#ff0033) across the full sub-pixel glyph span + 1px anti-aliased halo
    const gx0 = Math.floor(cssRect.x * dpr) - 1;
    const gy0 = Math.floor(cssRect.y * dpr) - 1;
    const gx1 = Math.ceil((cssRect.x + cssRect.width) * dpr) + 1;
    const gy1 = Math.ceil((cssRect.y + cssRect.height) * dpr) + 1;
    for (let y = gy0; y < gy1; y++) {
      for (let x = gx0; x < gx1; x++) {
        const idx = (y * devW + x) * 4;
        rgba[idx] = 0xFF;
        rgba[idx + 1] = 0x00;
        rgba[idx + 2] = 0x33;
        rgba[idx + 3] = 255;
      }
    }

    pixelateRgbaBuffer(rgba, devW, devH, [cssRect], 10, { mode: 'blackout', dpr });

    let survivingCrimson = 0;
    for (let i = 0; i < rgba.length; i += 4) {
      if (rgba[i] === 0xFF && rgba[i + 1] === 0x00 && rgba[i + 2] === 0x33) {
        survivingCrimson++;
      }
    }
    assert.equal(survivingCrimson, 0, `Expected 0 surviving crimson pixels at DPR ${dpr}`);
  }

  // 3. applyCanvasRedactions default proportional overhang padding when options.padding is omitted
  const defaultFillRects = [];
  const mockCtx = {
    canvas: { width: 500, height: 300 },
    fillStyle: '#fff',
    fillRect(x, y, w, h) { defaultFillRects.push({ x, y, w, h }); }
  };
  applyCanvasRedactions(mockCtx, [{ x: 40, y: 30, width: 100, height: 50 }], { mode: 'blackout', dpr: 1.5 });
  // padX = ceil(50 * 0.22) = 11 -> x0 = floor((40 - 11) * 1.5) - 1 = 42
  assert.ok(defaultFillRects[0].x <= 42);
  assert.ok(defaultFillRects[0].x + defaultFillRects[0].w >= Math.ceil((140 + 11) * 1.5) + 1);
});

test('34. EXIF stripper handles Exif\\0\\xFF non-zero pad byte and strips post-EOI / post-IEND Acropalypse trailing bytes', () => {
  const { jpeg } = buildSyntheticJpeg({ withGps: true, bigEndian: false, withCom: false });
  // Flip the 6th byte of 'Exif\0\0' to 0xFF and append trailing post-EOI secret bytes
  const mutated = new Uint8Array(jpeg.length + 32);
  mutated.set(jpeg, 0);
  const trailerBytes = new TextEncoder().encode('POST_EOI_TRAILER_SECRET_BYTES!!!');
  mutated.set(trailerBytes, jpeg.length);
  for (let i = 0; i < mutated.length - 6; i++) {
    if (
      mutated[i] === 0x45 &&
      mutated[i + 1] === 0x78 &&
      mutated[i + 2] === 0x69 &&
      mutated[i + 3] === 0x66 &&
      mutated[i + 4] === 0x00 &&
      mutated[i + 5] === 0x00
    ) {
      mutated[i + 5] = 0xFF;
      break;
    }
  }

  const jpgMeta = inspectImageMetadata(mutated);
  assert.equal(jpgMeta.hasExif, true);
  assert.equal(jpgMeta.hasGps, true);
  assert.ok(jpgMeta.segments.includes('APP1:Exif'));
  assert.ok(jpgMeta.segments.includes('TRAILING'));

  const strippedJpg = stripImageMetadata(mutated);
  assert.equal(strippedJpg.modified, true);
  assert.equal(strippedJpg.hadGps, true);
  assert.equal(strippedJpg.bytes[strippedJpg.bytes.length - 2], 0xFF);
  assert.equal(strippedJpg.bytes[strippedJpg.bytes.length - 1], 0xD9);
  assert.equal(new TextDecoder().decode(strippedJpg.bytes).includes('POST_EOI_TRAILER'), false);

  // Clean PNG with post-IEND Acropalypse trailing bytes
  const { png: cleanPng } = buildSyntheticPng({ withExifGps: false, withText: false });
  const pngTrailer = new TextEncoder().encode('POST_IEND_ACROPALYPSE_SECRET');
  const dirtyPng = new Uint8Array(cleanPng.length + pngTrailer.length);
  dirtyPng.set(cleanPng, 0);
  dirtyPng.set(pngTrailer, cleanPng.length);

  const pngMeta = inspectImageMetadata(dirtyPng);
  assert.equal(pngMeta.hasMetadata, true);
  assert.deepEqual(pngMeta.segments, ['TRAILING']);

  const strippedPng = stripImageMetadata(dirtyPng);
  assert.equal(strippedPng.modified, true);
  assert.equal(strippedPng.bytes.length, cleanPng.length);
  assert.equal(new TextDecoder().decode(strippedPng.bytes).includes('POST_IEND_ACROPALYPSE'), false);
});

test('35. HAR forensic scrubber sanitizes binary opcode-2 ws frames, URL userinfo/path/fragments/nested-URLs, form bodies, and double-encoded JSON', () => {
  const binaryWsPayload = Buffer.from(
    JSON.stringify({ secret: 'ws_bin_secret_777', hetu: '131052-308T' }),
    'utf8'
  ).toString('base64');

  const doubleEncodedJson = JSON.stringify({
    outer: 'safe',
    nestedJson: JSON.stringify({
      access_token: 'double_encoded_tok_555',
      contact: 'unicode_user\u0040company.fi'
    })
  });

  const forensicHar = {
    log: {
      entries: [
        {
          request: {
            url: 'https://admin:UrlBasicSecret99@app.internal/users/131052-308T/profile/urlpath_alice%40company.fi?redirect=https%3A%2F%2Fauth.internal%2Fcb%3Ftoken%3DnestedUrlTok88#access_token=fragTok66&hetu=131052-308T',
            headers: [
              { name: 'Referer', value: 'https://user:RefPass11@portal.internal/account#id_token=refFragTok22' }
            ],
            cookies: [],
            queryString: [
              { name: 'redirect', value: 'https://auth.internal/cb?token=nestedQsTok88' },
              { name: 'blob', value: 'owner%3Dqs_encoded%40company.fi%26iban%3DFI49%205000%209420%200287%2030' }
            ],
            postData: {
              mimeType: 'application/x-www-form-urlencoded',
              text: 'contact=form_encoded%40company.fi&iban=FI49+5000+9420+0287+30&session_token=formSessTok44'
            }
          },
          response: {
            redirectURL: 'https://app.internal/done#refresh_token=redirFragTok33',
            headers: [],
            cookies: [],
            content: {
              mimeType: 'application/json',
              text: doubleEncodedJson
            }
          },
          _webSocketMessages: [
            { type: 'receive', opcode: 2, data: binaryWsPayload }
          ]
        }
      ]
    }
  };

  const { har } = scrubHarObject(forensicHar);
  const fullDump = JSON.stringify(har);
  const decodedWs = Buffer.from(har.log.entries[0]._webSocketMessages[0].data, 'base64').toString('utf8');
  const combined = fullDump + '\n' + decodedWs;

  const forbiddenLeaks = [
    'UrlBasicSecret99',
    '131052-308T',
    'urlpath_alice',
    'nestedUrlTok88',
    'fragTok66',
    'RefPass11',
    'refFragTok22',
    'nestedQsTok88',
    'qs_encoded',
    'FI49 5000 9420 0287 30',
    'FI49+5000+9420+0287+30',
    'FI49%205000%209420%200287%2030',
    'form_encoded',
    'formSessTok44',
    'redirFragTok33',
    'double_encoded_tok_555',
    'unicode_user',
    'ws_bin_secret_777'
  ];

  for (const secret of forbiddenLeaks) {
    assert.equal(combined.includes(secret), false, `Forensic leak survived in HAR output: ${secret}`);
  }
});





test('French NIR / INSEE validator checks MOD-97 key incl. Corsica 2A/2B', () => {
  // Synthetic numbers only; keys computed as 97 - (base mod 97).
  assert.equal(isValidFrNir('185127512345688'), true);
  assert.equal(isValidFrNir('1 85 12 75 123 456 88'), true);
  assert.equal(isValidFrNir('290052A12345629'), true); // 2A -> 19
  assert.equal(isValidFrNir('175032B00100273'), true); // 2B -> 18
  assert.equal(isValidFrNir('185127512345687'), false); // wrong key
  assert.equal(isValidFrNir('185127512345600'), false); // key 00 out of range
  assert.equal(isValidFrNir('185137512345607'), false); // month 13
  assert.equal(isValidFrNir('385127512345685'), false); // sex digit 3
  assert.equal(isValidFrNir('18512751234568'), false); // too short
  assert.equal(isValidFrNir(185127512345688), false); // non-string
  assert.equal(isValidFrNir(''), false);

  const findings = frNirValidator.detect(
    'NIR 1 85 12 75 123 456 88 and bad 185127512345687 end'
  );
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, 'fr-nir');
  assert.equal(findings[0].value, '1 85 12 75 123 456 88');
  assert.equal(findings[0].confidence, 0.99);
  assert.equal(findings[0].country, 'FR');
});

test('Brazilian CPF validator enforces double MOD-11 check digits and rejects repeated digits', () => {
  assert.equal(isValidBrCpf('52998224725'), true);
  assert.equal(isValidBrCpf('529.982.247-25'), true);
  assert.equal(isValidBrCpf('11144477735'), true);

  assert.equal(isValidBrCpf('52998224726'), false); // second check digit flipped
  assert.equal(isValidBrCpf('52998224735'), false); // first check digit flipped
  assert.equal(isValidBrCpf('11111111111'), false); // repeated digits
  assert.equal(isValidBrCpf('529.982.24725'), false); // malformed punctuation

  const found = scanText('CPF 529.982.247-25, wrong 529.982.247-26, id 52998224725x');
  assert.equal(found.length, 1);
  assert.equal(found[0].id, 'br-cpf');
  assert.equal(found[0].country, 'BR');
  assert.equal(found[0].value, '529.982.247-25');
});

test('Japanese MyNumber validator checks the weighted Modulo-11 digit and leaves cards and timestamps alone', () => {
  // Synthetic numbers. The second one has a remainder of 1, so its check digit is 0.
  const valid = ['123456789018', '100000000030'];
  for (const n of valid) {
    assert.equal(isValidJpMyNumber(n), true);
    assert.equal(isValidJpMyNumber(`${n.slice(0, 4)} ${n.slice(4, 8)} ${n.slice(8)}`), true);
    assert.equal(isValidJpMyNumber(`${n.slice(0, 4)}-${n.slice(4, 8)}-${n.slice(8)}`), true);
  }

  // A remainder of 0 or 1 gives the same check digit, so a few single-digit
  // changes in the first 11 digits go unnoticed. A wrong check digit never does.
  for (const n of valid) {
    for (let d = 0; d <= 9; d++) {
      const other = n.slice(0, 11) + d;
      assert.equal(isValidJpMyNumber(other), other === n);
    }
  }

  assert.equal(isValidJpMyNumber('111111111111'), false);
  assert.equal(isValidJpMyNumber('12345678901'), false);
  assert.equal(isValidJpMyNumber('1234 5678-9018'), false);

  const found = scanText('MyNumber 1234-5678-9018, typo 1234-5678-9019');
  assert.deepEqual(found.map((m) => [m.id, m.value]), [['jp-mynumber', '1234-5678-9018']]);

  // Ungrouped 12-digit numbers only match when preceded by a MyNumber label so order refs never false-positive.
  assert.deepEqual(jpMyNumberValidator.detect('MyNumber: 123456789018').map((m) => m.value), ['123456789018']);
  assert.deepEqual(jpMyNumberValidator.detect('\u30de\u30a4\u30ca\u30f3\u30d0\u30fc 202612169901').map((m) => m.value), ['202612169901']);
  assert.deepEqual(jpMyNumberValidator.detect('Order Ref: 202612169901'), []);

  // The same 12 digits inside a longer number are not a MyNumber.
  for (const text of ['1234567890185', '51234567890188', '4123 1234 5678 9018', '1234 5678 9018 4123', 'A123456789018', 'FI99 1234 5678 9018 85']) {
    assert.deepEqual(jpMyNumberValidator.detect(text), [], text);
  }
});

test('HAR scrubber strips HTTP/2 :path tokens, duplicate residual tokens, Google API keys, and multiline .env secrets without false-positiving numeric config flags', () => {
  const h2Token = ['tok', 'live', 'h2', '9988776655aabbcc'].join('_');
  const awsSec = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
  const gcpKey = ['AIza', 'SyDemoKeyForTesting1234567890abcdef'].join('');
  const h2AndEnvHar = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            httpVersion: 'h2',
            url: `https://api.example.test/v2/account?access_token=${h2Token}&lang=en`,
            headers: [
              { name: ':method', value: 'GET' },
              { name: ':path', value: `/v2/account?access_token=${h2Token}&lang=en` },
              { name: 'x-trace-echo', value: `upstream=/v2/account?t=${h2Token}` }
            ],
            queryString: [{ name: 'access_token', value: h2Token }]
          },
          response: {
            status: 200,
            headers: [{ name: 'Content-Type', value: 'text/plain' }],
            content: {
              mimeType: 'text/plain',
              text: [
                `AWS_SECRET_ACCESS_KEY=${awsSec}`,
                `GOOGLE_API_KEY=${gcpKey}`,
                'CUSTOM_WEBHOOK_SECRET="whsec_demo_secret_value_12345"',
                'MAX_TOKENS=4096',
                'TOKEN_TTL=3600',
                'SECRET_ROTATION_ENABLED=true'
              ].join('\n')
            }
          }
        }
      ]
    }
  });

  const scrubbed = scrubHarString(h2AndEnvHar);
  assert.equal(scrubbed.har.includes(h2Token), false, 'HTTP/2 :path and duplicate custom header token must be scrubbed');
  assert.equal(scrubbed.har.includes('wJalrXUtnFEMI'), false, 'AWS_SECRET_ACCESS_KEY env value must be scrubbed');
  assert.equal(scrubbed.har.includes('AIzaSyDemoKeyForTesting'), false, 'Google API key must be scrubbed');
  assert.equal(scrubbed.har.includes('whsec_demo_secret_value'), false, 'Quoted *SECRET env assignment must be scrubbed');
  const parsed = JSON.parse(scrubbed.har);
  const bodyText = parsed.log.entries[0].response.content.text;
  assert.equal(bodyText.includes('MAX_TOKENS=4096'), true, 'Numeric config flag MAX_TOKENS must remain intact');
  assert.equal(bodyText.includes('TOKEN_TTL=3600'), true, 'Numeric config flag TOKEN_TTL must remain intact');
  assert.equal(bodyText.includes('SECRET_ROTATION_ENABLED=true'), true, 'Boolean config flag must remain intact');
});

test('UK NHS Number validator checks the weighted Modulo-11 digit and leaves timestamps and phone numbers alone', () => {
  // Synthetic numbers. The second one has a remainder of 0, so its check digit is 0.
  const valid = ['9990000018', '1000000060'];
  for (const n of valid) {
    assert.equal(isValidGbNhs(n), true, n);
    assert.equal(isValidGbNhs(`${n.slice(0, 3)} ${n.slice(3, 6)} ${n.slice(6)}`), true);
    assert.equal(isValidGbNhs(`${n.slice(0, 3)}-${n.slice(3, 6)}-${n.slice(6)}`), true);

    // Changing any single digit breaks the check digit.
    for (let i = 0; i < 10; i++) {
      for (let d = 0; d <= 9; d++) {
        const other = n.slice(0, i) + d + n.slice(i + 1);
        assert.equal(isValidGbNhs(other), other === n, other);
      }
    }
  }

  // A computed check digit of 10 is never valid, whatever the last digit is.
  for (let d = 0; d <= 9; d++) assert.equal(isValidGbNhs(`100000001${d}`), false);

  assert.equal(isValidGbNhs('1111111111'), false);
  assert.equal(isValidGbNhs('999000001'), false);
  assert.equal(isValidGbNhs('999 000-0018'), false);
  assert.equal(isValidGbNhs(9990000018), false);

  const found = scanText('NHS number: 999 000 0018, typo 999 000 0019, or 999-000-0018');
  assert.deepEqual(found.map((m) => [m.id, m.value]), [['gb-nhs', '999 000 0018'], ['gb-nhs', '999-000-0018']]);

  // Ungrouped digits are only reported after "NHS".
  assert.deepEqual(gbNhsValidator.detect('nhs no. 9990000018').map((m) => m.value), ['9990000018']);
  assert.deepEqual(gbNhsValidator.detect('order 9990000018'), []);

  // The same digits inside a longer number are not an NHS Number.
  for (const text of ['NHS 99900000180', '+1 999 000 0018', '4 999 000 0018', '999 000 0018 4123', '1-999-000-0018', 'A999-000-0018', 'NHS A9990000018']) {
    assert.deepEqual(gbNhsValidator.detect(text), [], text);
  }
});
