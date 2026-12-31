#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  '.astro',
  '.next',
  'coverage',
  '.cache',
  '.tmp'
]);

const BINARY_SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.bmp', '.tiff',
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.crx', '.pem.enc',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.wasm', '.mp4', '.webm', '.mp3'
]);

const SENSITIVE_HAR_HEADERS = new Set([
  'cookie',
  'set-cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-amz-security-token'
]);

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'key',
  'secret',
  'client_secret',
  'password',
  'passwd',
  'jwt',
  'sig',
  'signature',
  'auth'
]);

const IBAN_COUNTRY_LENGTHS = {
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
  BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28,
  EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
  GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
  LV: 21, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30, NL: 18,
  NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, SA: 24,
  SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23,
  TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20
};

const HETU_CHECK_CHARS = '0123456789ABCDEFHJKLMNPRSTUVWXY';

const SECRET_RULES = [
  {
    id: 'stripe-live-key',
    label: 'Stripe Live API Key',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g
  },
  {
    id: 'anthropic-api-key',
    label: 'Anthropic API Key',
    regex: /\bsk-ant-(?:api\d{2}-)?[0-9A-Za-z_-]{20,}\b/g
  },
  {
    id: 'github-pat',
    label: 'GitHub Personal Access Token',
    regex: /\bghp_[0-9A-Za-z]{36}\b/g
  },
  {
    id: 'github-fine-grained-pat',
    label: 'GitHub Fine-Grained Personal Access Token',
    regex: /\bgithub_pat_[0-9A-Za-z_]{22,}\b/g
  },
  {
    id: 'aws-access-key',
    label: 'AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    filter: (val) => !val.endsWith('EXAMPLE')
  },
  {
    id: 'google-api-key',
    label: 'Google API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g
  },
  {
    id: 'slack-token',
    label: 'Slack Live Token',
    regex: /\bxox[baprs]-[0-9]{10,}-[0-9A-Za-z-]{16,}\b/g
  },
  {
    id: 'private-key-pem',
    label: 'PEM Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g
  }
];

const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/;

export function parseBool(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'boolean') return value;
  const normalized = String(value).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
  if (['false', '0', 'no', 'off'].includes(normalized)) return false;
  return fallback;
}

export function maskSecret(raw) {
  const s = String(raw || '');
  if (s.length <= 10) return '[REDACTED]';
  return `${s.slice(0, 7)}...${s.slice(-4)}`;
}

export function isRedactedPlaceholder(value) {
  if (value === undefined || value === null) return true;
  const trimmed = String(value).trim();
  if (trimmed.length === 0) return true;
  if (/^(?:\[?REDACTED[^\]]*\]?|<redacted>|REDACTED|SCRUBBED|\[SCRUBBED\]|\*{3,}|x{4,}|null|undefined|none|dummy|placeholder)$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function isCookieHeaderSanitized(headerValue) {
  if (isRedactedPlaceholder(headerValue)) return true;
  const segments = String(headerValue)
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
  if (segments.length === 0) return true;

  const cookieAttrNames = new Set([
    'path', 'domain', 'expires', 'max-age', 'samesite', 'secure', 'httponly', 'priority', 'partitioned'
  ]);

  let sawPair = false;
  for (const seg of segments) {
    const eqIdx = seg.indexOf('=');
    if (eqIdx === -1) {
      if (cookieAttrNames.has(seg.toLowerCase())) continue;
      if (!isRedactedPlaceholder(seg)) return false;
      continue;
    }
    const key = seg.slice(0, eqIdx).trim().toLowerCase();
    const val = seg.slice(eqIdx + 1).trim();
    if (cookieAttrNames.has(key)) continue;
    sawPair = true;
    if (!isRedactedPlaceholder(val)) return false;
  }
  return sawPair;
}

export function isValidFinnishHetu(candidate) {
  const normalized = String(candidate || '').trim().toUpperCase();
  const m = /^(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9ABCDEFHJKLMNPRSTUVWXY])$/.exec(normalized);
  if (!m) return false;
  const day = Number(m[1]);
  const month = Number(m[2]);
  const yy = Number(m[3]);
  const centuryChar = m[4];
  const individualNum = Number(m[5]);
  const checkChar = m[6];

  if (individualNum < 2) return false;

  let century = 1900;
  if (centuryChar === '+') century = 1800;
  else if ('ABCDEF'.includes(centuryChar)) century = 2000;

  const year = century + yy;
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return false;
  }

  const numericBase = Number(`${m[1]}${m[2]}${m[3]}${m[5]}`);
  const expectedChar = HETU_CHECK_CHARS[numericBase % 31];
  return checkChar === expectedChar;
}

export function isValidMod97Iban(rawCandidate) {
  const compact = String(rawCandidate).replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const country = compact.slice(0, 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[country];
  if (!expectedLen || compact.length !== expectedLen) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

function findLineNumber(text, charIndex) {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function decodeUriSafe(raw) {
  const s = String(raw || '');
  try {
    return decodeURIComponent(s);
  } catch {
    return s.replace(/%([0-9A-Fa-f]{2})/g, (_, hex) => {
      try {
        return decodeURIComponent(`%${hex}`);
      } catch {
        return `%${hex}`;
      }
    });
  }
}

const WS_SENSITIVE_JSON_KEY_REGEX =
  /"(token|access_token|refresh_token|id_token|auth_token|api_key|apiKey|secret|client_secret|password|passwd|session_token)"\s*:\s*"((?:\\.|[^"\\])+)"/gi;

export function inspectHarContent(rawText, relPath = 'archive.har', { checkPii = false } = {}) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    const textFindings = inspectTextContent(rawText, relPath, { checkSecrets: true, checkPii });
    return textFindings.map((f) => ({ ...f, surface: 'har' }));
  }

  const entries = Array.isArray(parsed?.log?.entries) ? parsed.log.entries : [];
  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx];
    const phases = [
      { label: 'request', obj: entry?.request },
      { label: 'response', obj: entry?.response }
    ];

    for (const { label, obj } of phases) {
      if (!obj || typeof obj !== 'object') continue;

      if (Array.isArray(obj.headers)) {
        for (const h of obj.headers) {
          const name = String(h?.name || '').trim();
          const lower = name.toLowerCase();
          const value = String(h?.value ?? '');
          if (!name) continue;

          if (lower === 'cookie' || lower === 'set-cookie') {
            if (!isCookieHeaderSanitized(value)) {
              findings.push({
                file: relPath,
                line: 1,
                surface: 'har',
                ruleId: 'har-live-cookie-header',
                message: `Unsanitized ${name} header in HAR entry #${idx + 1} (${label}). Run "npx domscrub har" before committing.`
              });
            }
          } else if (SENSITIVE_HAR_HEADERS.has(lower)) {
            if (!isRedactedPlaceholder(value)) {
              findings.push({
                file: relPath,
                line: 1,
                surface: 'har',
                ruleId: 'har-live-auth-header',
                message: `Unsanitized ${name} header (${maskSecret(value)}) in HAR entry #${idx + 1} (${label}).`
              });
            }
          } else if (JWT_REGEX.test(value)) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-header-jwt',
              message: `Unredacted Bearer or JWT token inside header ${name} in HAR entry #${idx + 1} (${label}).`
            });
          }
        }
      }

      if (Array.isArray(obj.cookies)) {
        for (const c of obj.cookies) {
          const cName = String(c?.name || 'cookie');
          const cVal = c?.value;
          if (!isRedactedPlaceholder(cVal)) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-cookie-object',
              message: `Unsanitized cookie "${cName}" in HAR entry #${idx + 1} (${label}.cookies).`
            });
          }
        }
      }
    }

    const req = entry?.request;
    if (req && typeof req === 'object') {
      if (Array.isArray(req.queryString)) {
        for (const q of req.queryString) {
          const qName = String(q?.name || '');
          if (SENSITIVE_QUERY_KEYS.has(qName.toLowerCase()) && !isRedactedPlaceholder(q?.value)) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-query-token',
              message: `Unsanitized sensitive query parameter "${qName}" in HAR entry #${idx + 1}.`
            });
          }
        }
      }
    }

    const hetuBodyRegex = /\b(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9ABCDEFHJKLMNPRSTUVWXY])\b/gi;
    const ibanBodyRegex = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/gi;

    const urlTargets = [
      { rawUrl: entry?.request?.url, label: 'request.url' },
      { rawUrl: entry?.response?.redirectURL, label: 'response.redirectURL' }
    ];

    const urlHeaderNames = new Set([
      ':path',
      'location',
      'content-location',
      'referer',
      'referrer',
      'x-original-url',
      'x-rewrite-url',
      'x-forwarded-uri',
      'x-original-uri'
    ]);
    for (const { label, obj } of phases) {
      if (Array.isArray(obj?.headers)) {
        for (const h of obj.headers) {
          const hName = String(h?.name || '').trim();
          if (urlHeaderNames.has(hName.toLowerCase()) && typeof h?.value === 'string' && h.value) {
            urlTargets.push({ rawUrl: h.value, label: `${label}.headers[${hName}]` });
          }
        }
      }
    }

    for (const { rawUrl, label: urlLabel } of urlTargets) {
      if (typeof rawUrl !== 'string' || rawUrl.length === 0) continue;

      try {
        const u = new URL(rawUrl, 'https://placeholder.local');

        const decodedPass = decodeUriSafe(u.password);
        const decodedUser = decodeUriSafe(u.username);
        if (
          (u.password && !isRedactedPlaceholder(decodedPass)) ||
          (u.username && !u.password && !isRedactedPlaceholder(decodedUser))
        ) {
          findings.push({
            file: relPath,
            line: 1,
            surface: 'har',
            ruleId: 'har-url-userinfo',
            message: `Unsanitized Basic Auth credentials in HAR entry #${idx + 1} ${urlLabel}.`
          });
        }

        for (const [k, v] of u.searchParams.entries()) {
          if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) && !isRedactedPlaceholder(v)) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-url-token',
              message: `Unsanitized URL query token "${k}" in HAR entry #${idx + 1} ${urlLabel}.`
            });
          }
        }

        if (u.hash && u.hash.length > 1) {
          const hashBody = u.hash.slice(1);
          const fragParams = new URLSearchParams(hashBody);
          for (const [fk, fv] of fragParams.entries()) {
            if (SENSITIVE_QUERY_KEYS.has(fk.toLowerCase()) && !isRedactedPlaceholder(fv)) {
              findings.push({
                file: relPath,
                line: 1,
                surface: 'har',
                ruleId: 'har-url-fragment-token',
                message: `Unsanitized URL fragment token "${fk}" in HAR entry #${idx + 1} ${urlLabel}.`
              });
            }
          }
          if (JWT_REGEX.test(hashBody)) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-url-fragment-jwt',
              message: `Unredacted JWT token in HAR entry #${idx + 1} ${urlLabel} fragment.`
            });
          }
        }
      } catch {
        // Ignore malformed URLs in synthetic HAR fixtures
      }

      if (checkPii) {
        const decodedUrlText = decodeUriSafe(rawUrl);
        hetuBodyRegex.lastIndex = 0;
        for (const m of decodedUrlText.matchAll(hetuBodyRegex)) {
          if (isValidFinnishHetu(m[0])) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-url-fi-hetu',
              message: `Unredacted Finnish HETU (${maskSecret(m[0])}) in HAR entry #${idx + 1} ${urlLabel}.`
            });
            break;
          }
        }
        ibanBodyRegex.lastIndex = 0;
        for (const m of decodedUrlText.matchAll(ibanBodyRegex)) {
          if (isValidMod97Iban(m[0])) {
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: 'har-url-iso-iban-mod97',
              message: `Unredacted MOD-97 IBAN (${maskSecret(m[0])}) in HAR entry #${idx + 1} ${urlLabel}.`
            });
            break;
          }
        }
      }
    }

    const bodyCandidates = [
      {
        where: 'request.postData.text',
        text: entry?.request?.postData?.text,
        encoding: entry?.request?.postData?.encoding,
        mimeType: entry?.request?.postData?.mimeType,
        isWsFrame: false
      },
      {
        where: 'response.content.text',
        text: entry?.response?.content?.text,
        encoding: entry?.response?.content?.encoding,
        mimeType: entry?.response?.content?.mimeType,
        isWsFrame: false
      }
    ];

    if (Array.isArray(entry?._webSocketMessages)) {
      for (let wIdx = 0; wIdx < entry._webSocketMessages.length; wIdx++) {
        const wsMsg = entry._webSocketMessages[wIdx];
        bodyCandidates.push({
          where: `_webSocketMessages[${wIdx}].data`,
          text: wsMsg?.data,
          encoding: wsMsg?.opcode === 2 ? 'base64' : undefined,
          mimeType: 'application/json',
          isWsFrame: true
        });
      }
    }

    for (const candidate of bodyCandidates) {
      if (typeof candidate.text !== 'string' || candidate.text.length === 0) continue;

      const textsToScan = [];
      const isBase64 = String(candidate.encoding || '').trim().toLowerCase() === 'base64';
      const mime = String(candidate.mimeType || '').trim().toLowerCase();
      const isBinaryMedia = /^(?:image|audio|video|font)\//i.test(mime);

      if (isBase64 && !isBinaryMedia) {
        try {
          const decoded = Buffer.from(candidate.text, 'base64').toString('utf8');
          if (decoded.length > 0) {
            textsToScan.push({ content: decoded, label: `${candidate.where} [base64]` });
          }
        } catch {
          // Ignore malformed Base64 and fall back to raw text inspection
        }
      }
      textsToScan.push({ content: candidate.text, label: candidate.where });

      const emittedRules = new Set();
      for (const variant of textsToScan) {
        if (!emittedRules.has('har-body-jwt') && JWT_REGEX.test(variant.content)) {
          emittedRules.add('har-body-jwt');
          findings.push({
            file: relPath,
            line: 1,
            surface: 'har',
            ruleId: 'har-body-jwt',
            message: `Unredacted JWT token in HAR entry #${idx + 1} (${variant.label}).`
          });
        }
        for (const rule of SECRET_RULES) {
          const harRuleId = `har-body-${rule.id}`;
          if (emittedRules.has(harRuleId)) continue;
          rule.regex.lastIndex = 0;
          const m = rule.regex.exec(variant.content);
          if (m && (!rule.filter || rule.filter(m[0]))) {
            emittedRules.add(harRuleId);
            findings.push({
              file: relPath,
              line: 1,
              surface: 'har',
              ruleId: harRuleId,
              message: `Unredacted ${rule.label} (${maskSecret(m[0])}) in HAR entry #${idx + 1} (${variant.label}).`
            });
          }
        }
        if (candidate.isWsFrame && !emittedRules.has('har-ws-sensitive-field')) {
          WS_SENSITIVE_JSON_KEY_REGEX.lastIndex = 0;
          for (const km of variant.content.matchAll(WS_SENSITIVE_JSON_KEY_REGEX)) {
            const fieldKey = km[1];
            const fieldVal = km[2];
            if (!isRedactedPlaceholder(fieldVal)) {
              emittedRules.add('har-ws-sensitive-field');
              findings.push({
                file: relPath,
                line: 1,
                surface: 'har',
                ruleId: 'har-ws-sensitive-field',
                message: `Unredacted sensitive field "${fieldKey}" in HAR entry #${idx + 1} (${variant.label}).`
              });
              break;
            }
          }
        }
        if (checkPii) {
          if (!emittedRules.has('har-body-fi-hetu')) {
            hetuBodyRegex.lastIndex = 0;
            for (const m of variant.content.matchAll(hetuBodyRegex)) {
              if (isValidFinnishHetu(m[0])) {
                emittedRules.add('har-body-fi-hetu');
                findings.push({
                  file: relPath,
                  line: 1,
                  surface: 'har',
                  ruleId: 'har-body-fi-hetu',
                  message: `Unredacted Finnish HETU (${maskSecret(m[0])}) in HAR entry #${idx + 1} (${variant.label}).`
                });
                break;
              }
            }
          }
          if (!emittedRules.has('har-body-iso-iban-mod97')) {
            ibanBodyRegex.lastIndex = 0;
            for (const m of variant.content.matchAll(ibanBodyRegex)) {
              if (isValidMod97Iban(m[0])) {
                emittedRules.add('har-body-iso-iban-mod97');
                findings.push({
                  file: relPath,
                  line: 1,
                  surface: 'har',
                  ruleId: 'har-body-iso-iban-mod97',
                  message: `Unredacted MOD-97 IBAN (${maskSecret(m[0])}) in HAR entry #${idx + 1} (${variant.label}).`
                });
                break;
              }
            }
          }
        }
      }
    }
  }

  return findings;
}

const GPS_SUBTAG_NAMES = {
  0x0000: 'GPSVersionID',
  0x0001: 'GPSLatitudeRef',
  0x0002: 'GPSLatitude',
  0x0003: 'GPSLongitudeRef',
  0x0004: 'GPSLongitude',
  0x0005: 'GPSAltitudeRef',
  0x0006: 'GPSAltitude',
  0x0012: 'GPSMapDatum',
  0x001D: 'GPSDateStamp'
};

export function parseTiffForGps(buf, tiffStart, tiffEnd) {
  if (tiffStart < 0 || tiffEnd > buf.length || tiffEnd - tiffStart < 8) {
    return { hasExif: false, hasGps: false, gpsTags: [] };
  }

  const b0 = buf[tiffStart];
  const b1 = buf[tiffStart + 1];
  const littleEndian = b0 === 0x49 && b1 === 0x49;
  const bigEndian = b0 === 0x4d && b1 === 0x4d;
  if (!littleEndian && !bigEndian) {
    return { hasExif: false, hasGps: false, gpsTags: [] };
  }

  const readU16 = (off) => (littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const readU32 = (off) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));

  if (readU16(tiffStart + 2) !== 0x002a) {
    return { hasExif: false, hasGps: false, gpsTags: [] };
  }

  const ifdQueue = [readU32(tiffStart + 4)];
  const visited = new Set();
  let hasGps = false;
  const gpsTags = [];

  while (ifdQueue.length > 0 && visited.size < 12) {
    const relOffset = ifdQueue.shift();
    if (!relOffset || visited.has(relOffset)) continue;
    visited.add(relOffset);

    const ifdAbs = tiffStart + relOffset;
    if (ifdAbs < tiffStart || ifdAbs + 2 > tiffEnd) continue;

    const entryCount = readU16(ifdAbs);
    if (entryCount > 512 || ifdAbs + 2 + entryCount * 12 > tiffEnd) continue;

    for (let i = 0; i < entryCount; i++) {
      const entryPos = ifdAbs + 2 + i * 12;
      const tag = readU16(entryPos);
      const valueOrOffset = readU32(entryPos + 8);

      if (tag === 0x8769 && valueOrOffset > 0) {
        ifdQueue.push(valueOrOffset);
      }

      if (tag === 0x8825) {
        hasGps = true;
        const gpsAbs = tiffStart + valueOrOffset;
        if (valueOrOffset > 0 && gpsAbs >= tiffStart && gpsAbs + 2 <= tiffEnd) {
          const gpsCount = readU16(gpsAbs);
          if (gpsCount <= 128 && gpsAbs + 2 + gpsCount * 12 <= tiffEnd) {
            for (let g = 0; g < gpsCount; g++) {
              const gTag = readU16(gpsAbs + 2 + g * 12);
              const gName = GPS_SUBTAG_NAMES[gTag] || `0x${gTag.toString(16).padStart(4, '0')}`;
              if (!gpsTags.includes(gName)) gpsTags.push(gName);
            }
          }
        }
      }
    }

    const nextIfdPos = ifdAbs + 2 + entryCount * 12;
    if (nextIfdPos + 4 <= tiffEnd) {
      const nextRel = readU32(nextIfdPos);
      if (nextRel > 0 && !visited.has(nextRel)) {
        ifdQueue.push(nextRel);
      }
    }
  }

  return {
    hasExif: true,
    endianness: littleEndian ? 'II' : 'MM',
    hasGps,
    gpsTags
  };
}

export function inspectImageExifGps(buffer, relPath = 'image') {
  const findings = [];
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return findings;

  // JPEG container: 0xFF 0xD8 SOI
  if (buffer[0] === 0xff && buffer[1] === 0xd8) {
    let pos = 2;
    while (pos + 1 < buffer.length) {
      if (buffer[pos] !== 0xff) break;
      while (pos < buffer.length && buffer[pos] === 0xff) pos++;
      if (pos >= buffer.length) break;

      const marker = buffer[pos];
      pos++;

      // Standalone markers without length
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        continue;
      }
      // Stop at EOI (End of Image)
      if (marker === 0xd9) {
        break;
      }

      if (pos + 2 > buffer.length) break;
      const segLength = buffer.readUInt16BE(pos);
      if (segLength < 2 || pos + segLength > buffer.length) break;

      // SOS (Start of Scan): skip SOS header + entropy-coded data (0xFF00 stuffed bytes and 0xFFD0..0xFFD7 restart markers)
      if (marker === 0xda) {
        let cur = pos + segLength;
        let foundNextMarker = false;
        while (cur < buffer.length) {
          if (buffer[cur] !== 0xff) {
            cur++;
            continue;
          }
          const markerStart = cur;
          while (cur < buffer.length && buffer[cur] === 0xff) cur++;
          if (cur >= buffer.length) break;
          const nextByte = buffer[cur];
          if (nextByte === 0x00 || (nextByte >= 0xd0 && nextByte <= 0xd7)) {
            cur++;
            continue;
          }
          pos = markerStart;
          foundNextMarker = true;
          break;
        }
        if (!foundNextMarker) break;
        continue;
      }

      const payloadStart = pos + 2;
      const payloadEnd = pos + segLength;

      // APP1 (0xFFE1) starting with 5-byte "Exif\0" + 1 pad byte (0x00 or vendor 0xFF)
      if (
        marker === 0xe1 &&
        payloadEnd - payloadStart >= 14 &&
        buffer[payloadStart] === 0x45 &&
        buffer[payloadStart + 1] === 0x78 &&
        buffer[payloadStart + 2] === 0x69 &&
        buffer[payloadStart + 3] === 0x66 &&
        buffer[payloadStart + 4] === 0x00
      ) {
        const result = parseTiffForGps(buffer, payloadStart + 6, payloadEnd);
        if (result.hasGps && !findings.some((f) => f.ruleId === 'jpeg-exif-gps-0x8825')) {
          const detail = result.gpsTags.length > 0 ? ` (${result.gpsTags.join(', ')})` : '';
          findings.push({
            file: relPath,
            line: 1,
            surface: 'exif',
            ruleId: 'jpeg-exif-gps-0x8825',
            message: `JPEG contains binary EXIF GPSInfo IFD tag 0x8825 in APP1 segment${detail}. Run "npx domscrub exif" to strip metadata losslessly.`
          });
        }
      }

      pos += segLength;
    }
    return findings;
  }

  // PNG container: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    let pos = 8;
    while (pos + 12 <= buffer.length) {
      const chunkLen = buffer.readUInt32BE(pos);
      const chunkType = buffer.toString('ascii', pos + 4, pos + 8);
      const dataStart = pos + 8;
      const dataEnd = dataStart + chunkLen;
      if (dataEnd + 4 > buffer.length) break;

      if (chunkType === 'eXIf' && chunkLen >= 8) {
        let tiffStart = dataStart;
        if (
          chunkLen >= 14 &&
          buffer[dataStart] === 0x45 &&
          buffer[dataStart + 1] === 0x78 &&
          buffer[dataStart + 2] === 0x69 &&
          buffer[dataStart + 3] === 0x66 &&
          buffer[dataStart + 4] === 0x00
        ) {
          tiffStart = dataStart + 6;
        }
        const result = parseTiffForGps(buffer, tiffStart, dataEnd);
        if (result.hasGps) {
          const detail = result.gpsTags.length > 0 ? ` (${result.gpsTags.join(', ')})` : '';
          findings.push({
            file: relPath,
            line: 1,
            surface: 'exif',
            ruleId: 'png-exif-gps-0x8825',
            message: `PNG contains binary EXIF GPSInfo IFD tag 0x8825 in eXIf chunk${detail}. Run "npx domscrub exif" to strip metadata losslessly.`
          });
        }
      }

      if (chunkType === 'IEND') break;
      pos = dataEnd + 4;
    }
  }

  return findings;
}

export function inspectTextContent(text, relPath, { checkSecrets = true, checkPii = false } = {}) {
  const findings = [];
  const lines = text.split(/\r?\n/);

  if (checkSecrets) {
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      for (const match of text.matchAll(rule.regex)) {
        const value = match[0];
        if (rule.filter && !rule.filter(value)) continue;
        const lineNum = findLineNumber(text, match.index ?? 0);
        const lineContent = lines[lineNum - 1] || '';
        if (lineContent.includes('domscrub-ignore')) continue;

        findings.push({
          file: relPath,
          line: lineNum,
          surface: 'secret',
          ruleId: rule.id,
          message: `Detected ${rule.label} (${maskSecret(value)}) on line ${lineNum}.`
        });
      }
    }
  }

  if (checkPii) {
    const hetuRegex = /\b(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9ABCDEFHJKLMNPRSTUVWXY])\b/gi;
    for (const match of text.matchAll(hetuRegex)) {
      const value = match[0];
      if (!isValidFinnishHetu(value)) continue;
      const lineNum = findLineNumber(text, match.index ?? 0);
      const lineContent = lines[lineNum - 1] || '';
      if (lineContent.includes('domscrub-ignore')) continue;

      findings.push({
        file: relPath,
        line: lineNum,
        surface: 'pii',
        ruleId: 'fi-hetu',
        message: `Detected mathematically valid Finnish HETU (${maskSecret(value)}) on line ${lineNum}.`
      });
    }

    const ibanRegex = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/gi;
    for (const match of text.matchAll(ibanRegex)) {
      const value = match[0];
      if (!isValidMod97Iban(value)) continue;
      const lineNum = findLineNumber(text, match.index ?? 0);
      const lineContent = lines[lineNum - 1] || '';
      if (lineContent.includes('domscrub-ignore')) continue;

      findings.push({
        file: relPath,
        line: lineNum,
        surface: 'pii',
        ruleId: 'iso-iban-mod97',
        message: `Detected mathematically valid MOD-97 IBAN (${maskSecret(value)}) on line ${lineNum}.`
      });
    }
  }

  return findings;
}

function shouldIgnoreRelativePath(relPosix, customIgnorePrefixes) {
  if (!relPosix || relPosix === '.') return false;
  const segments = relPosix.split('/');
  for (const seg of segments) {
    if (DEFAULT_IGNORED_DIRS.has(seg)) return true;
  }
  for (const prefix of customIgnorePrefixes) {
    if (relPosix === prefix || relPosix.startsWith(`${prefix}/`) || segments.includes(prefix)) {
      return true;
    }
  }
  return false;
}

function collectFiles(rootDir, targetPaths, customIgnorePrefixes) {
  const discovered = [];
  const seen = new Set();

  function walk(absTarget) {
    let stat;
    try {
      stat = fs.lstatSync(absTarget);
    } catch {
      return;
    }
    if (stat.isSymbolicLink()) return;

    const rel = path.relative(rootDir, absTarget).split(path.sep).join('/');
    if (shouldIgnoreRelativePath(rel, customIgnorePrefixes)) return;

    if (stat.isFile()) {
      if (!seen.has(absTarget)) {
        seen.add(absTarget);
        discovered.push({ absPath: absTarget, relPath: rel || path.basename(absTarget), size: stat.size });
      }
      return;
    }

    if (stat.isDirectory()) {
      const entries = fs.readdirSync(absTarget, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (DEFAULT_IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(absTarget, entry.name));
      }
    }
  }

  for (const rawTarget of targetPaths) {
    const resolved = path.resolve(rootDir, rawTarget);
    walk(resolved);
  }

  return discovered;
}

function escapeAnnotationData(value) {
  return String(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeAnnotationProp(value) {
  return escapeAnnotationData(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

function escapeMarkdownCell(value) {
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function buildStepSummaryMarkdown({ filesScanned, findings, checkHar, checkExif, checkSecrets, checkPii }) {
  const activeChecks = [
    checkHar ? 'HAR Cookies & Tokens' : null,
    checkExif ? 'EXIF GPS (0x8825)' : null,
    checkSecrets ? 'Live API Keys & PATs' : null,
    checkPii ? 'Mathematical PII (HETU & IBAN)' : null
  ].filter(Boolean);

  const lines = [
    '## DOMScrub Privacy & Leak Guard Report',
    '',
    `- **Status**: ${findings.length === 0 ? 'PASSED (0 leaks found)' : `FAILED (${findings.length} leak${findings.length === 1 ? '' : 's'} detected)`}`,
    `- **Files Scanned**: ${filesScanned}`,
    `- **Enabled Checks**: ${activeChecks.join(', ') || 'None'}`,
    ''
  ];

  if (findings.length > 0) {
    lines.push('| File | Line | Surface | Rule | Details |');
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    for (const f of findings) {
      lines.push(
        `| \`${escapeMarkdownCell(f.file)}\` | ${f.line || 1} | ${escapeMarkdownCell(f.surface.toUpperCase())} | \`${escapeMarkdownCell(f.ruleId)}\` | ${escapeMarkdownCell(f.message)} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function runLeakGuard(options = {}) {
  const env = options.env || process.env;
  const rootDir = path.resolve(options.rootDir || env.GITHUB_WORKSPACE || process.cwd());

  const rawPaths = options.paths ?? env.INPUT_PATHS ?? '.';
  const targetPaths = (Array.isArray(rawPaths) ? rawPaths : String(rawPaths).split(/[,\r\n]+/))
    .map((p) => p.trim())
    .filter(Boolean);

  const rawIgnore = options.ignorePaths ?? env.INPUT_IGNORE_PATHS ?? env['INPUT_IGNORE-PATHS'] ?? '';
  const ignorePrefixes = (Array.isArray(rawIgnore) ? rawIgnore : String(rawIgnore).split(/[,\r\n]+/))
    .map((p) => p.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean);

  const failOnLeak = parseBool(options.failOnLeak ?? env.INPUT_FAIL_ON_LEAK ?? env['INPUT_FAIL-ON-LEAK'], true);
  const checkHar = parseBool(options.checkHar ?? env.INPUT_CHECK_HAR ?? env['INPUT_CHECK-HAR'], true);
  const checkExif = parseBool(options.checkExif ?? env.INPUT_CHECK_EXIF ?? env['INPUT_CHECK-EXIF'], true);
  const checkSecrets = parseBool(options.checkSecrets ?? env.INPUT_CHECK_SECRETS ?? env['INPUT_CHECK-SECRETS'], true);
  const checkPii = parseBool(options.checkPii ?? env.INPUT_CHECK_PII ?? env['INPUT_CHECK-PII'], false);

  const log = options.logger || ((line) => process.stdout.write(`${line}\n`));

  const files = collectFiles(rootDir, targetPaths.length > 0 ? targetPaths : ['.'], ignorePrefixes);
  const findings = [];

  for (const fileInfo of files) {
    const ext = path.extname(fileInfo.relPath).toLowerCase();

    if (ext === '.har' && checkHar) {
      if (fileInfo.size <= 25 * 1024 * 1024) {
        const rawHar = fs.readFileSync(fileInfo.absPath, 'utf8');
        findings.push(...inspectHarContent(rawHar, fileInfo.relPath, { checkPii }));
      }
      continue;
    }

    if ((ext === '.jpg' || ext === '.jpeg' || ext === '.png') && checkExif) {
      if (fileInfo.size <= 30 * 1024 * 1024) {
        const buf = fs.readFileSync(fileInfo.absPath);
        findings.push(...inspectImageExifGps(buf, fileInfo.relPath));
      }
      continue;
    }

    if ((checkSecrets || checkPii) && !BINARY_SKIP_EXTENSIONS.has(ext) && fileInfo.size <= 10 * 1024 * 1024) {
      const buf = fs.readFileSync(fileInfo.absPath);
      const sampleLen = Math.min(buf.length, 4096);
      let isBinary = false;
      for (let i = 0; i < sampleLen; i++) {
        if (buf[i] === 0x00) {
          isBinary = true;
          break;
        }
      }
      if (!isBinary) {
        const text = buf.toString('utf8');
        findings.push(...inspectTextContent(text, fileInfo.relPath, { checkSecrets, checkPii }));
      }
    }
  }

  for (const finding of findings) {
    log(
      `::error file=${escapeAnnotationProp(finding.file)},line=${finding.line || 1},title=DOMScrub Leak Guard (${escapeAnnotationProp(finding.ruleId)})::${escapeAnnotationData(finding.message)}`
    );
  }

  const harLeaks = findings.filter((f) => f.surface === 'har').length;
  const exifLeaks = findings.filter((f) => f.surface === 'exif').length;
  const secretLeaks = findings.filter((f) => f.surface === 'secret' || f.surface === 'pii').length;

  const summaryMarkdown = buildStepSummaryMarkdown({
    filesScanned: files.length,
    findings,
    checkHar,
    checkExif,
    checkSecrets,
    checkPii
  });

  const stepSummaryPath = options.stepSummaryPath ?? env.GITHUB_STEP_SUMMARY;
  if (stepSummaryPath) {
    fs.appendFileSync(stepSummaryPath, `${summaryMarkdown}\n`, 'utf8');
  }

  const githubOutputPath = options.githubOutputPath ?? env.GITHUB_OUTPUT;
  if (githubOutputPath) {
    const outLines = [
      `leaks_found=${findings.length}`,
      `files_scanned=${files.length}`,
      `har_leaks=${harLeaks}`,
      `exif_leaks=${exifLeaks}`,
      `secret_leaks=${secretLeaks}`
    ];
    fs.appendFileSync(githubOutputPath, `${outLines.join('\n')}\n`, 'utf8');
  }

  log(
    `[DOMScrub Leak Guard] Scanned ${files.length} file(s): ${findings.length} leak(s) detected (HAR: ${harLeaks}, EXIF GPS: ${exifLeaks}, Secrets/PII: ${secretLeaks}).`
  );

  const exitCode = findings.length > 0 && failOnLeak ? 1 : 0;
  return {
    exitCode,
    filesScanned: files.length,
    findings,
    counts: {
      total: findings.length,
      har: harLeaks,
      exif: exifLeaks,
      secrets: secretLeaks
    },
    summaryMarkdown
  };
}

const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  const result = runLeakGuard();
  process.exitCode = result.exitCode;
}
