import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  inspectHarContent,
  inspectImageExifGps,
  inspectTextContent,
  isValidFinnishHetu,
  isValidMod97Iban,
  runLeakGuard
} from './index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function buildTiffHeader({ littleEndian = true, includeGps = false }) {
  // Layout:
  // 0..7: TIFF header ('II' or 'MM', 0x002A, offset to IFD0 = 8)
  // 8..9: IFD0 entryCount (2 entries: Orientation 0x0112 + optional GPSInfo 0x8825 or Make 0x010F)
  // 10..21: Entry 0 (12 bytes)
  // 22..33: Entry 1 (12 bytes)
  // 34..37: Next IFD offset = 0
  // 38..67: GPS Sub-IFD (2 bytes count=2 + 2 * 12 bytes entries + 4 bytes next=0 = 30 bytes)
  const buf = Buffer.alloc(68, 0);
  if (littleEndian) {
    buf[0] = 0x49;
    buf[1] = 0x49;
  } else {
    buf[0] = 0x4d;
    buf[1] = 0x4d;
  }

  const writeU16 = (off, val) => (littleEndian ? buf.writeUInt16LE(val, off) : buf.writeUInt16BE(val, off));
  const writeU32 = (off, val) => (littleEndian ? buf.writeUInt32LE(val, off) : buf.writeUInt32BE(val, off));

  writeU16(2, 0x002a);
  writeU32(4, 8);

  // IFD0: 2 entries
  writeU16(8, 2);

  // Entry 0: Orientation (0x0112), SHORT (3), count 1, value 1
  writeU16(10, 0x0112);
  writeU16(12, 3);
  writeU32(14, 1);
  writeU32(18, 1);

  if (includeGps) {
    // Entry 1: GPSInfo (0x8825), LONG (4), count 1, offset 38
    writeU16(22, 0x8825);
    writeU16(24, 4);
    writeU32(26, 1);
    writeU32(30, 38);

    // GPS Sub-IFD at offset 38: 2 entries (GPSLatitude 0x0002, GPSLongitude 0x0004)
    writeU16(38, 2);
    writeU16(40, 0x0002);
    writeU16(42, 5);
    writeU32(44, 3);
    writeU32(48, 0);

    writeU16(52, 0x0004);
    writeU16(54, 5);
    writeU32(56, 3);
    writeU32(60, 0);
  } else {
    // Entry 1: Software (0x0131), ASCII (2), count 4, inline 'DOM\0'
    writeU16(22, 0x0131);
    writeU16(24, 2);
    writeU32(26, 4);
    writeU32(30, 0x444f4d00);
  }

  writeU32(34, 0);
  return buf;
}

function buildSyntheticJpeg({ withApp1 = false, littleEndian = true, includeGps = false } = {}) {
  const soi = Buffer.from([0xff, 0xd8]);
  // Minimal APP0 JFIF segment
  const app0Payload = Buffer.from('JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00', 'binary');
  const app0Header = Buffer.alloc(4);
  app0Header[0] = 0xff;
  app0Header[1] = 0xe0;
  app0Header.writeUInt16BE(app0Payload.length + 2, 2);

  const chunks = [soi, app0Header, app0Payload];

  if (withApp1) {
    const exifPrefix = Buffer.from('Exif\0\0', 'ascii');
    const tiff = buildTiffHeader({ littleEndian, includeGps });
    const app1Payload = Buffer.concat([exifPrefix, tiff]);
    const app1Header = Buffer.alloc(4);
    app1Header[0] = 0xff;
    app1Header[1] = 0xe1;
    app1Header.writeUInt16BE(app1Payload.length + 2, 2);
    chunks.push(app1Header, app1Payload);
  }

  // SOS + 2 dummy entropy bytes + EOI
  chunks.push(Buffer.from([0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9]));
  return Buffer.concat(chunks);
}

function makePngChunk(type, data) {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcDummy = Buffer.alloc(4, 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcDummy]);
}

function buildSyntheticPng({ withExif = false, littleEndian = false, includeGps = false, prefixExifHeader = false } = {}) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrData = Buffer.alloc(13, 0);
  ihdrData.writeUInt32BE(1, 0);
  ihdrData.writeUInt32BE(1, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 2;

  const chunks = [sig, makePngChunk('IHDR', ihdrData)];
  if (withExif) {
    const tiff = buildTiffHeader({ littleEndian, includeGps });
    const payload = prefixExifHeader ? Buffer.concat([Buffer.from('Exif\0\0', 'ascii'), tiff]) : tiff;
    chunks.push(makePngChunk('eXIf', payload));
  }
  chunks.push(makePngChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(chunks);
}

test('HAR scanner flags live cookies, auth headers, query tokens, and body JWTs', () => {
  const fakeJwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
  const leakyHar = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://api.example.com/v1/profile?access_token=live_url_tok_999',
            headers: [
              { name: 'Cookie', value: 'session_id=live_cookie_abc123; Path=/; HttpOnly' },
              { name: 'Authorization', value: `Bearer ${fakeJwt}` },
              { name: 'X-API-Key', value: 'live-header-key-987654' }
            ],
            cookies: [{ name: 'session_id', value: 'live_cookie_abc123' }],
            queryString: [{ name: 'access_token', value: 'live_url_tok_999' }],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ jwt: fakeJwt })
            }
          },
          response: {
            status: 200,
            headers: [{ name: 'Set-Cookie', value: 'refresh_tok=secret_xyz; Secure; HttpOnly' }],
            cookies: [],
            content: {
              mimeType: 'application/json',
              text: JSON.stringify({ stripe: ['sk', 'live', '9f8e7d6c5b4a3f2e1d0c9b8a'].join('_') })
            }
          }
        }
      ]
    }
  });

  const findings = inspectHarContent(leakyHar, 'fixtures/leaky.har');
  assert.ok(findings.length >= 6, `Expected at least 6 HAR findings, got ${findings.length}`);
  const rules = new Set(findings.map((f) => f.ruleId));
  assert.ok(rules.has('har-live-cookie-header'));
  assert.ok(rules.has('har-live-auth-header'));
  assert.ok(rules.has('har-cookie-object'));
  assert.ok(rules.has('har-query-token'));
  assert.ok(rules.has('har-body-jwt'));
  assert.ok(rules.has('har-body-stripe-live-key'));
});

test('HAR scanner passes properly scrubbed HAR archives without false positives', () => {
  const cleanHar = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.example.com/v1/profile?access_token=[REDACTED]&page=2',
            headers: [
              { name: 'Accept', value: 'application/json' },
              { name: 'Cookie', value: 'session_id=[REDACTED]; Path=/; Secure; HttpOnly' },
              { name: 'Authorization', value: '[REDACTED]' },
              { name: 'X-API-Key', value: 'REDACTED' }
            ],
            cookies: [{ name: 'session_id', value: '[REDACTED]' }],
            queryString: [
              { name: 'access_token', value: '[REDACTED]' },
              { name: 'page', value: '2' }
            ]
          },
          response: {
            status: 200,
            headers: [{ name: 'Set-Cookie', value: 'sid=[REDACTED]; SameSite=Lax; HttpOnly' }],
            cookies: [{ name: 'sid', value: '[REDACTED]' }],
            content: { mimeType: 'application/json', text: '{"ok":true}' }
          }
        }
      ]
    }
  });

  const findings = inspectHarContent(cleanHar, 'fixtures/clean.scrubbed.har');
  assert.equal(findings.length, 0);
});

test('HAR scanner decodes Base64 textual/JSON response bodies for secrets, JWTs, and PII without crashing on malformed Base64', () => {
  const fakeJwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiI5OTk5OTk5OTk5In0', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
  const stripeLive = ['sk', 'live', '9f8e7d6c5b4a3f2e1d0c9b8a'].join('_');
  const b64JsonPayload = Buffer.from(
    JSON.stringify({
      token: fakeJwt,
      apiKey: stripeLive,
      hetu: '131052-308t',
      iban: 'FI49 5000 9420 0287 30'
    }),
    'utf8'
  ).toString('base64');

  const base64Har = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: { method: 'GET', url: 'https://api.example.com/v1/account', headers: [], cookies: [] },
          response: {
            status: 200,
            headers: [],
            cookies: [],
            content: {
              mimeType: 'application/json; charset=utf-8',
              encoding: 'base64',
              text: b64JsonPayload
            }
          }
        },
        {
          request: { method: 'GET', url: 'https://api.example.com/v1/corrupt', headers: [], cookies: [] },
          response: {
            status: 200,
            headers: [],
            cookies: [],
            content: {
              mimeType: '',
              encoding: 'base64',
              text: '%%%not-valid-base64$$$'
            }
          }
        },
        {
          request: { method: 'GET', url: 'https://api.example.com/v1/avatar.png', headers: [], cookies: [] },
          response: {
            status: 200,
            headers: [],
            cookies: [],
            content: {
              mimeType: 'image/png',
              encoding: 'base64',
              text: Buffer.from(stripeLive, 'utf8').toString('base64')
            }
          }
        }
      ]
    }
  });

  const defaultFindings = inspectHarContent(base64Har, 'fixtures/base64.har');
  assert.deepEqual(
    defaultFindings.map((f) => f.ruleId).sort(),
    ['har-body-jwt', 'har-body-stripe-live-key']
  );

  const piiFindings = inspectHarContent(base64Har, 'fixtures/base64.har', { checkPii: true });
  assert.deepEqual(
    piiFindings.map((f) => f.ruleId).sort(),
    ['har-body-fi-hetu', 'har-body-iso-iban-mod97', 'har-body-jwt', 'har-body-stripe-live-key']
  );
  assert.ok(piiFindings.every((f) => f.message.includes('[base64]')));
});

test('HAR scanner detects _webSocketMessages (text & base64), URL Basic Auth userinfo, #fragment tokens, and percent-encoded URL PII', () => {
  const fakeJwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiI3Nzc3Nzc3Nzc3In0', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
  const stripeLive = ['sk', 'live', '9f8e7d6c5b4a3f2e1d0c9b8a'].join('_');
  const wsBinaryBase64 = Buffer.from(
    JSON.stringify({ key: stripeLive, iban: 'FI49 5000 9420 0287 30' }),
    'utf8'
  ).toString('base64');

  const wsAndUrlHar = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://admin:SuperSecretBasic99@api.example.com/v1/sepa/FI49%205000%209420%200287%2030#access_token=live_frag_tok_123',
            headers: [],
            cookies: []
          },
          response: {
            status: 302,
            redirectURL: 'https://app.example.com/callback/131052-308T#id_token=frag_id_999',
            headers: [],
            cookies: [],
            content: { mimeType: 'text/plain', text: '' }
          },
          _webSocketMessages: [
            {
              type: 'send',
              opcode: 1,
              data: JSON.stringify({ access_token: 'ws_live_tok_888', jwt: fakeJwt, hetu: '131052-308t' })
            },
            {
              type: 'receive',
              opcode: 2,
              data: wsBinaryBase64
            }
          ]
        }
      ]
    }
  });

  const findings = inspectHarContent(wsAndUrlHar, 'fixtures/ws-forensic.har', { checkPii: true });
  const ruleSet = new Set(findings.map((f) => f.ruleId));

  assert.ok(ruleSet.has('har-url-userinfo'), 'Expected Basic Auth URL userinfo finding');
  assert.ok(ruleSet.has('har-url-fragment-token'), 'Expected OAuth #fragment token finding');
  assert.ok(ruleSet.has('har-url-iso-iban-mod97'), 'Expected percent-encoded URL IBAN finding');
  assert.ok(ruleSet.has('har-url-fi-hetu'), 'Expected redirectURL HETU finding');
  assert.ok(ruleSet.has('har-ws-sensitive-field'), 'Expected _webSocketMessages sensitive field finding');
  assert.ok(ruleSet.has('har-body-jwt'), 'Expected _webSocketMessages opcode 1 JWT finding');
  assert.ok(ruleSet.has('har-body-fi-hetu'), 'Expected _webSocketMessages opcode 1 HETU finding');
  assert.ok(ruleSet.has('har-body-stripe-live-key'), 'Expected _webSocketMessages opcode 2 Base64 Stripe key finding');
  assert.ok(ruleSet.has('har-body-iso-iban-mod97'), 'Expected _webSocketMessages opcode 2 Base64 IBAN finding');
});

test('EXIF binary scanner catches Exif\\0\\xFF vendor pad bytes and post-SOS multi-scan APP1 GPSInfo 0x8825', () => {
  const soi = Buffer.from([0xff, 0xd8]);
  const sosWithEntropy = Buffer.from([
    0xff, 0xda, 0x00, 0x04, 0x01, 0x00,
    // Entropy bytes containing byte-stuffed 0xFF00 and restart marker 0xFFD0
    0x12, 0x34, 0xff, 0x00, 0x56, 0xff, 0xd0, 0x78
  ]);
  const exifPadFF = Buffer.from([0x45, 0x78, 0x69, 0x66, 0x00, 0xff]);
  const tiffGps = buildTiffHeader({ littleEndian: true, includeGps: true });
  const app1Payload = Buffer.concat([exifPadFF, tiffGps]);
  const app1Header = Buffer.alloc(4);
  app1Header[0] = 0xff;
  app1Header[1] = 0xe1;
  app1Header.writeUInt16BE(app1Payload.length + 2, 2);
  const eoi = Buffer.from([0xff, 0xd9]);

  const multiScanGpsJpeg = Buffer.concat([soi, sosWithEntropy, app1Header, app1Payload, eoi]);
  const findings = inspectImageExifGps(multiScanGpsJpeg, 'post-sos-padff.jpg');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'jpeg-exif-gps-0x8825');
});

test('EXIF binary scanner distinguishes clean JPEGs from JPEGs containing GPSInfo 0x8825 (II and MM)', () => {
  const noExifJpeg = buildSyntheticJpeg({ withApp1: false });
  assert.equal(inspectImageExifGps(noExifJpeg, 'no-exif.jpg').length, 0);

  const nonGpsExifJpeg = buildSyntheticJpeg({ withApp1: true, littleEndian: true, includeGps: false });
  assert.equal(inspectImageExifGps(nonGpsExifJpeg, 'camera-no-gps.jpg').length, 0);

  const gpsJpegLE = buildSyntheticJpeg({ withApp1: true, littleEndian: true, includeGps: true });
  const leFindings = inspectImageExifGps(gpsJpegLE, 'photo-le.jpg');
  assert.equal(leFindings.length, 1);
  assert.equal(leFindings[0].ruleId, 'jpeg-exif-gps-0x8825');
  assert.match(leFindings[0].message, /GPSLatitude/);

  const gpsJpegBE = buildSyntheticJpeg({ withApp1: true, littleEndian: false, includeGps: true });
  const beFindings = inspectImageExifGps(gpsJpegBE, 'photo-be.jpeg');
  assert.equal(beFindings.length, 1);
  assert.equal(beFindings[0].ruleId, 'jpeg-exif-gps-0x8825');
});

test('EXIF binary scanner distinguishes clean PNGs from PNGs containing eXIf GPSInfo 0x8825', () => {
  const cleanPng = buildSyntheticPng({ withExif: false });
  assert.equal(inspectImageExifGps(cleanPng, 'clean.png').length, 0);

  const nonGpsPng = buildSyntheticPng({ withExif: true, littleEndian: false, includeGps: false });
  assert.equal(inspectImageExifGps(nonGpsPng, 'exif-no-gps.png').length, 0);

  const gpsPngRawTiff = buildSyntheticPng({ withExif: true, littleEndian: false, includeGps: true, prefixExifHeader: false });
  const pngFindings1 = inspectImageExifGps(gpsPngRawTiff, 'shot-gps.png');
  assert.equal(pngFindings1.length, 1);
  assert.equal(pngFindings1[0].ruleId, 'png-exif-gps-0x8825');

  const gpsPngPrefixed = buildSyntheticPng({ withExif: true, littleEndian: true, includeGps: true, prefixExifHeader: true });
  const pngFindings2 = inspectImageExifGps(gpsPngPrefixed, 'shot-gps-prefixed.png');
  assert.equal(pngFindings2.length, 1);
  assert.equal(pngFindings2[0].ruleId, 'png-exif-gps-0x8825');
});

test('Secret and mathematical PII scanners detect real checksums and mask leaked secrets', () => {
  const stripeLive = ['sk', 'live', '9f8e7d6c5b4a3f2e1d0c9b8a'].join('_');
  const anthropicKey = ['sk', 'ant', 'api03', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345'].join('-');
  const ghPat = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
  const ghFinePat = 'github_pat_' + '11ABCDEFG0123456789abcdefg_XYZ987654321';
  const awsLive = 'AKIA' + '9F8E7D6C5B4A3F2E';
  const awsDocExample = 'AKIA' + 'IOSFODNN7EXAMPLE';

  const sampleLog = [
    `STRIPE=${stripeLive}`,
    `ANTHROPIC=${anthropicKey}`,
    `GH1=${ghPat}`,
    `GH2=${ghFinePat}`,
    `AWS_REAL=${awsLive}`,
    `AWS_DOC=${awsDocExample}`,
    `IGNORED=${stripeLive} # domscrub-ignore`,
    'CUSTOMER_HETU=131052-308T',
    'LOWER_HETU=131052-308t',
    'BAD_HETU=131052-308a',
    'SEPA_IBAN=FI49 5000 9420 0287 30',
    'BAD_IBAN=FI49 5000 9420 0287 31'
  ].join('\n');

  const findings = inspectTextContent(sampleLog, 'logs/app.log', { checkSecrets: true, checkPii: true });
  const ruleIds = findings.map((f) => f.ruleId);

  assert.deepEqual(ruleIds.sort(), [
    'anthropic-api-key',
    'aws-access-key',
    'fi-hetu',
    'fi-hetu',
    'github-fine-grained-pat',
    'github-pat',
    'iso-iban-mod97',
    'stripe-live-key'
  ]);

  // Ensure full secret value is never echoed in finding messages
  for (const f of findings) {
    assert.ok(!f.message.includes(stripeLive), 'Full Stripe secret must be masked in messages');
    assert.ok(!f.message.includes(ghPat), 'Full GitHub PAT must be masked in messages');
  }

  assert.equal(isValidFinnishHetu('131052-308T'), true);
  assert.equal(isValidFinnishHetu('131052-308t'), true);
  assert.equal(isValidFinnishHetu('131052-308a'), false);
  assert.equal(isValidMod97Iban('FI49 5000 9420 0287 30'), true);
  assert.equal(isValidMod97Iban('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(isValidMod97Iban('FI49 5000 9420 0287 31'), false);
});

test('End-to-end runLeakGuard writes annotations, step summary, outputs, and accurate exit codes', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'domscrub-action-test-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'fixtures'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'node_modules', 'ignored-pkg'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });

    // Ignored directories should never trigger findings
    const ignoredKey = ['sk', 'live', '111122223333444455556666'].join('_');
    fs.writeFileSync(path.join(tmpDir, 'node_modules', 'ignored-pkg', 'leak.txt'), ignoredKey);
    fs.writeFileSync(path.join(tmpDir, 'dist', 'bundle.js'), ignoredKey);

    // Clean workspace first
    fs.writeFileSync(path.join(tmpDir, 'fixtures', 'readme.txt'), 'All clean synthetic documentation.');
    fs.writeFileSync(path.join(tmpDir, 'fixtures', 'clean.png'), buildSyntheticPng({ withExif: false }));

    const summaryFile = path.join(tmpDir, 'step-summary.md');
    const outputFile = path.join(tmpDir, 'github-output.txt');
    const cleanLogs = [];

    const cleanResult = runLeakGuard({
      rootDir: tmpDir,
      stepSummaryPath: summaryFile,
      githubOutputPath: outputFile,
      logger: (line) => cleanLogs.push(line)
    });

    assert.equal(cleanResult.exitCode, 0);
    assert.equal(cleanResult.counts.total, 0);
    assert.equal(cleanResult.filesScanned, 2);
    assert.match(fs.readFileSync(summaryFile, 'utf8'), /PASSED \(0 leaks found\)/);
    assert.match(fs.readFileSync(outputFile, 'utf8'), /leaks_found=0/);

    // Now introduce 3 leaks: HAR cookie, JPEG EXIF GPS, and CLI process execution
    fs.writeFileSync(
      path.join(tmpDir, 'fixtures', 'trace.har'),
      JSON.stringify({
        log: {
          entries: [
            {
              request: {
                url: 'https://example.com',
                headers: [{ name: 'Cookie', value: 'auth_sess=live_val_777' }],
                cookies: []
              },
              response: { headers: [], cookies: [] }
            }
          ]
        }
      })
    );
    fs.writeFileSync(
      path.join(tmpDir, 'fixtures', 'geotagged.jpg'),
      buildSyntheticJpeg({ withApp1: true, littleEndian: true, includeGps: true })
    );
    fs.writeFileSync(
      path.join(tmpDir, 'fixtures', 'ci.log'),
      `token=${['sk', 'live', 'abcdef0123456789abcdef01'].join('_')}\n`
    );

    const leakLogs = [];
    const leakSummaryFile = path.join(tmpDir, 'leak-summary.md');
    const leakResult = runLeakGuard({
      rootDir: tmpDir,
      paths: 'fixtures',
      stepSummaryPath: leakSummaryFile,
      logger: (line) => leakLogs.push(line)
    });

    assert.equal(leakResult.exitCode, 1);
    assert.equal(leakResult.counts.har, 1);
    assert.equal(leakResult.counts.exif, 1);
    assert.equal(leakResult.counts.secrets, 1);
    assert.equal(leakResult.counts.total, 3);
    assert.ok(leakLogs.some((l) => l.startsWith('::error file=fixtures/trace.har')));
    assert.ok(leakLogs.some((l) => l.startsWith('::error file=fixtures/geotagged.jpg')));
    assert.ok(leakLogs.some((l) => l.startsWith('::error file=fixtures/ci.log')));

    // Verify fail_on_leak=false returns exitCode 0 even when leaks exist
    const warnOnlyResult = runLeakGuard({
      rootDir: tmpDir,
      paths: 'fixtures',
      failOnLeak: false,
      logger: () => {}
    });
    assert.equal(warnOnlyResult.exitCode, 0);
    assert.equal(warnOnlyResult.counts.total, 3);

    // Verify real CLI child_process exit code = 1
    const cliProc = spawnSync(process.execPath, [path.join(REPO_ROOT, 'action', 'index.mjs')], {
      cwd: tmpDir,
      env: {
        ...process.env,
        GITHUB_WORKSPACE: tmpDir,
        INPUT_PATHS: 'fixtures',
        INPUT_FAIL_ON_LEAK: 'true'
      },
      encoding: 'utf8'
    });
    assert.equal(cliProc.status, 1);
    assert.match(cliProc.stdout, /::error file=fixtures\/geotagged\.jpg/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Root monorepo governance files exist and enforce editorial punctuation rules', () => {
  const requiredRootFiles = [
    'package.json',
    '.gitignore',
    'LICENSE',
    'TRADEMARK.md',
    'NOTICE',
    'CODE_OF_CONDUCT.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'README.md',
    'action.yml',
    '.github/CODEOWNERS',
    '.github/workflows/ci.yml',
    '.github/workflows/scorecard.yml',
    '.github/PULL_REQUEST_TEMPLATE.md',
    '.github/ISSUE_TEMPLATE/country-validator.yml',
    '.github/ISSUE_TEMPLATE/bug-report.yml'
  ];

  for (const rel of requiredRootFiles) {
    const fullPath = path.join(REPO_ROOT, rel);
    assert.ok(fs.existsSync(fullPath), `Expected root governance file to exist: ${rel}`);
    const content = fs.readFileSync(fullPath, 'utf8');
    assert.ok(!content.includes('\u2014'), `Found forbidden em dash in ${rel}`);
    assert.ok(!content.includes('\u2013'), `Found forbidden en dash in ${rel}`);
  }

  // Verify .gitignore protects local AI instruction files from accidental git commits
  const gitignore = fs.readFileSync(path.join(REPO_ROOT, '.gitignore'), 'utf8');
  for (const entry of ['GEMINI.md', '.gemini/', 'CLAUDE.md', '.claude/', 'AGENTS.md', '.cursor*']) {
    assert.ok(gitignore.includes(entry), `Expected .gitignore to ignore ${entry}`);
  }

  // Verify CONTRIBUTING.md uses canonical 'national-id' category and neutral OSS wording
  const contributing = fs.readFileSync(path.join(REPO_ROOT, 'CONTRIBUTING.md'), 'utf8');
  assert.ok(contributing.includes("category: 'national-id'"));
  assert.ok(contributing.includes("id: 'no-fodselsnummer'"));
  assert.ok(!/Codex|Claude OSS/i.test(contributing));

  // Verify OpenSSF Scorecard 40-char SHA pinning across all GitHub workflows
  for (const wf of ['.github/workflows/ci.yml', '.github/workflows/scorecard.yml']) {
    const wfText = fs.readFileSync(path.join(REPO_ROOT, wf), 'utf8');
    const usesMatches = [...wfText.matchAll(/^\s*-?\s*uses:\s*([^\s#]+)/gm)];
    assert.ok(usesMatches.length >= 2, `Expected uses: lines in ${wf}`);
    for (const m of usesMatches) {
      assert.match(m[1], /^[^@]+@[0-9a-f]{40}$/, `Expected 40-char commit SHA pin in ${wf}, found ${m[1]}`);
    }
  }
});

test('CI HAR & secret scanner flags HTTP/2 :path query tokens and Google API keys', () => {
  const gcpKey = ['AIza', 'SyDemoKeyForTesting1234567890abcdef'].join('');
  const h2Har = JSON.stringify({
    log: {
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.example.com/v2/account?access_token=REDACTED',
            headers: [{ name: ':path', value: '/v2/account?access_token=live_h2_secret_token_99' }]
          },
          response: {
            status: 200,
            headers: [],
            content: { mimeType: 'text/plain', text: `GOOGLE_API_KEY=${gcpKey}` }
          }
        }
      ]
    }
  });
  const findings = inspectHarContent(h2Har, 'fixtures/h2.har');
  const rules = new Set(findings.map((f) => f.ruleId));
  assert.ok(rules.has('har-url-token'), 'Expected HTTP/2 :path header query token finding');
  assert.ok(rules.has('har-body-google-api-key'), 'Expected Google API key finding in HAR response');
});
