/**
 * DOMScrub Offline File Sanitizer (.har Network Captures + JPEG/PNG Binary EXIF & GPS Stripper).
 * Zero dependencies, zero network calls, lossless pixel preservation (no re-encoding).
 * Works identically inside extension pages and Node.js unit tests.
 */

import { scanTextForPii } from './pii-engine.js';

const REDACTED_TOKEN = '[REDACTED_BY_DOMSCRUB]';

const SENSITIVE_HEADERS = new Set([
  'cookie',
  'set-cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'apikey',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-amz-security-token',
  'x-session-id',
  'x-session-token',
  'www-authenticate'
]);

const SENSITIVE_PARAM_RX =
  /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|session(?:id|_id)?|api[_-]?key|apikey|client[_-]?secret|private[_-]?key|secret|pass(?:word|wd|code)?|pwd|jwt|bearer|sig|signature|auth|code|cvv|cvc|pin|ssn|hetu|aadhaar|personnummer|steuer[_-]?id|iban)$/i;

const URL_HEADERS = new Set([
  ':path',
  'location',
  'referer',
  'referrer',
  'content-location',
  'x-original-url',
  'x-rewrite-url',
  'x-forwarded-uri',
  'x-original-uri',
  'x-invoke-path',
  'x-invoke-query'
]);

const ENV_NON_SECRET_PREFIX_RX =
  /^(?:max|min|num|count|total|enable|enabled|disable|disabled|use|allow|allowed|is|has|require|requires|enforce|validate|verify|check|log|show|hide|default)[_.-]/i;
const ENV_NON_SECRET_SUFFIX_RX =
  /(?:[_.-](?:count|counts|limit|limits|max|min|len|length|size|ttl|exp|expiry|expires|expires_in|age|timeout|interval|delay|enabled|disabled|required|optional|flag|bool|port|retries|retry|version|ver|alg|algorithm|type|mode|format|encoding|header|headers|field|param|name|names|label|url|uri|endpoint|host|domain|path|dir|directory|file|filename|status|state|scope|scopes|role|roles|hint))$/i;
const ENV_SENSITIVE_SEGMENT_RX =
  /(?:^|_)(?:secret|secrets|token|tokens|apikey|api_key|private_key|access_key|secret_key|signing_key|encryption_key|master_key|auth_key|service_role_key|service_key|client_secret|webhook_secret|jwt_secret|app_secret|session_secret|session_id|sid|password|passwd|pwd|passphrase|credential|credentials)(?:$|_)/;

function isSensitiveEnvAssignmentKey(rawKey) {
  if (typeof rawKey !== 'string' || !rawKey) return false;
  const trimmed = rawKey.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{1,96}$/.test(trimmed)) return false;
  if (ENV_NON_SECRET_PREFIX_RX.test(trimmed) || ENV_NON_SECRET_SUFFIX_RX.test(trimmed)) return false;
  const normalized = trimmed
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[.-]+/g, '_');
  return ENV_SENSITIVE_SEGMENT_RX.test(normalized);
}

function recordKnownSecret(counter, rawVal) {
  const bag = counter && counter._knownSecrets;
  if (!bag || typeof rawVal !== 'string') return;
  const clean = rawVal.trim();
  if (clean.length < 8 || clean.length > 4096 || /\[REDACTED/i.test(clean)) return;
  if (/^(?:true|false|null|undefined|REDACTED|SCRUBBED|https?:\/\/[^/?#@]+$)$/i.test(clean)) return;
  bag.add(clean);
  const enc = encodeURIComponent(clean);
  if (enc !== clean && enc.length >= 8) bag.add(enc);
}

function scrubEnvLines(text, counter, countField) {
  if (!text || (!text.includes('=') && !text.includes(':'))) return text;
  const lines = text.split(/(\r?\n)/);
  let changed = false;
  for (let i = 0; i < lines.length; i += 2) {
    const line = lines[i];
    if (!line || line.length > 8192) continue;
    const eqMatch = /^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,96})\s*=\s*)(.+?)\s*$/.exec(line);
    const yamlMatch =
      !eqMatch && !/^\s*["'{[]/.test(line)
        ? /^(\s*(?:-\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,96})\s*:\s+)(.+?)\s*$/.exec(line)
        : null;
    const m = eqMatch || yamlMatch;
    if (!m || !isSensitiveEnvAssignmentKey(m[2])) continue;

    let rhs = m[3];
    let commentSuffix = '';
    const commentMatch = /^((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s#"']+))(\s+#.*)$/.exec(rhs);
    if (commentMatch) {
      rhs = commentMatch[1];
      commentSuffix = commentMatch[2];
    }

    let quote = '';
    let inner = rhs.trim();
    if (
      (inner.startsWith('"') && inner.endsWith('"') && inner.length >= 2) ||
      (inner.startsWith("'") && inner.endsWith("'") && inner.length >= 2)
    ) {
      quote = inner[0];
      inner = inner.slice(1, -1);
    }
    const trimmedInner = inner.trim();
    if (
      trimmedInner.length < 6 ||
      /\[REDACTED/i.test(trimmedInner) ||
      /^(?:true|false|null|nil|none|undefined|yes|no|on|off|changeme|todo)$/i.test(trimmedInner) ||
      /^[+-]?\d+(?:\.\d+)?$/.test(trimmedInner) ||
      /^https?:\/\/[^/?#@\s]+\/?$/i.test(trimmedInner)
    ) {
      continue;
    }

    recordKnownSecret(counter, trimmedInner);
    counter[countField]++;
    lines[i] = `${m[1]}${quote}${REDACTED_TOKEN}${quote}${commentSuffix}`;
    changed = true;
  }
  return changed ? lines.join('') : text;
}

const BEARER_RX = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/-]+=*/gi;

/**
 * Generate a clean `.scrubbed.<ext>` output filename without duplicating `.scrubbed`.
 * @param {string} filename
 * @returns {string}
 */
export function buildScrubbedFilename(filename) {
  const raw = String(filename || 'file').trim();
  if (/\.scrubbed\.[^.]+$/i.test(raw)) return raw;
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return `${raw}.scrubbed`;
  return `${raw.slice(0, dot)}.scrubbed${raw.slice(dot)}`;
}

/* ======================== 1. Offline .HAR Sanitizer ======================== */

function safeDecodePercent(str) {
  if (!str || typeof str !== 'string' || !str.includes('%')) return str || '';
  try {
    return decodeURIComponent(str);
  } catch {
    return str.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

function scrubFreeText(text, categories, counter, countField = 'bodyItemsRedacted') {
  if (!text || typeof text !== 'string') return text;
  let out = text;

  // Strip embedded URL Basic Auth userinfo (https://user:pass@host)
  out = out.replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s?#@]+@)/gi, (_full, scheme) => {
    counter[countField]++;
    return scheme;
  });

  // Replace Authorization scheme tokens in free text (Bearer / Basic / Token)
  out = out.replace(BEARER_RX, (full, scheme) => {
    const parts = full.trim().split(/\s+/);
    if (parts.length > 1) recordKnownSecret(counter, parts.slice(1).join(' '));
    counter[countField]++;
    return `${scheme} ${REDACTED_TOKEN}`;
  });

  const matches = scanTextForPii(out, { categories });
  if (matches.length > 0) {
    let cursor = out;
    for (let i = matches.length - 1; i >= 0; i--) {
      const m = matches[i];
      if (m.category === 'secrets') recordKnownSecret(counter, m.value);
      const tag = `[REDACTED_${m.type.toUpperCase()}]`;
      cursor = cursor.slice(0, m.start) + tag + cursor.slice(m.end);
      counter[countField]++;
    }
    out = cursor;
  }

  return scrubEnvLines(out, counter, countField);
}

const JSON_SENSITIVE_KEY_RX =
  /("(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|session(?:id|_id)?|api[_-]?key|apikey|client[_-]?secret|private[_-]?key|secret|pass(?:word|wd|code)?|pwd|jwt|bearer|sig|signature|auth|code|cvv|cvc|pin|ssn|hetu|aadhaar|personnummer|steuer[_-]?id|iban)"\s*:\s*")((?:\\.|[^"\\])+)(")/gi;

const ESCAPED_JSON_SENSITIVE_KEY_RX =
  /(\\"(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|session(?:id|_id)?|api[_-]?key|apikey|client[_-]?secret|private[_-]?key|secret|pass(?:word|wd|code)?|pwd|jwt|bearer|sig|signature|auth|code|cvv|cvc|pin|ssn|hetu|aadhaar|personnummer|steuer[_-]?id|iban)\\"\s*:\s*\\")((?:\\\\|\\(?!["])|[^"\\])+)(\\")/gi;

function decodeBase64Utf8(b64) {
  try {
    const clean = String(b64 || '').replace(/\s+/g, '');
    if (!clean || clean.length % 4 === 1 || /[^A-Za-z0-9+/=]/.test(clean)) return null;
    let bytes;
    if (typeof Buffer !== 'undefined') {
      bytes = new Uint8Array(Buffer.from(clean, 'base64'));
    } else if (typeof atob === 'function') {
      const bin = atob(clean);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    } else {
      return null;
    }
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 0) return null; // Binary payload, not UTF-8 text
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function scrubSerializedJsonText(rawJson, categories, counter, countField = 'bodyItemsRedacted') {
  let keyScrubbed = rawJson.replace(JSON_SENSITIVE_KEY_RX, (full, p1, p2, p3) => {
    if (!p2 || p2 === REDACTED_TOKEN) return full;
    counter[countField]++;
    return `${p1}${REDACTED_TOKEN}${p3}`;
  });
  keyScrubbed = keyScrubbed.replace(ESCAPED_JSON_SENSITIVE_KEY_RX, (full, p1, p2, p3) => {
    if (!p2 || p2 === REDACTED_TOKEN) return full;
    counter[countField]++;
    return `${p1}${REDACTED_TOKEN}${p3}`;
  });
  // Decode printable ASCII \u00XX escapes (such as \u0040 -> '@' or \u002d -> '-') so escaped PII cannot evade scanning
  const decodedAsciiEscapes = keyScrubbed.replace(/\\u00([2-7][0-9a-fA-F])/g, (seq, hex) => {
    const code = parseInt(hex, 16);
    if (code === 0x22 || code === 0x5c) return seq;
    return String.fromCharCode(code);
  });
  return scrubFreeText(decodedAsciiEscapes, categories, counter, countField);
}

function looksLikeFormUrlEncoded(str) {
  if (!str || str.includes('\n') || str.includes('\r')) return false;
  if (/^[A-Za-z0-9_.\-[\]]+=[^&\s]*(&[A-Za-z0-9_.\-[\]]+=[^&\s]*)+$/.test(str)) {
    return true;
  }
  if (/^[A-Za-z0-9_.\-[\]]+=[^&\s]+$/.test(str)) {
    const eq = str.indexOf('=');
    const k = str.slice(0, eq);
    return SENSITIVE_PARAM_RX.test(k) || /%[0-9A-Fa-f]{2}|\+/.test(str);
  }
  return false;
}

function scrubFormParamsString(rawParams, categories, counter, countField = 'bodyItemsRedacted', depth = 0) {
  if (!rawParams || depth > 6) return { text: rawParams, changed: false };
  const params = new URLSearchParams(rawParams);
  const pairs = [];
  let changed = false;

  for (const [k, v] of params.entries()) {
    if (!v || v === REDACTED_TOKEN) {
      pairs.push([k, v]);
      continue;
    }
    if (SENSITIVE_PARAM_RX.test(k)) {
      recordKnownSecret(counter, v);
      pairs.push([k, REDACTED_TOKEN]);
      counter[countField]++;
      changed = true;
    } else {
      const before = counter[countField];
      const nextVal = scrubStructuredString(v, categories, counter, countField, depth + 1);
      if (nextVal !== v || counter[countField] > before) {
        changed = true;
      }
      pairs.push([k, nextVal]);
    }
  }

  if (!changed) return { text: rawParams, changed: false };
  const encoded = pairs
    .map(([k, v]) => {
      const ek = encodeURIComponent(k);
      const ev = encodeURIComponent(v).replace(/%5B/gi, '[').replace(/%5D/gi, ']');
      return `${ek}=${ev}`;
    })
    .join('&');
  return { text: encoded, changed: true };
}

function scrubStructuredString(rawVal, categories, counter, countField = 'bodyItemsRedacted', depth = 0) {
  if (!rawVal || typeof rawVal !== 'string') return rawVal;
  if (depth > 6) return scrubFreeText(rawVal, categories, counter, countField);

  const trimmed = rawVal.trim();

  // 1. Direct URL (http/https/ws/wss)
  if (/^(?:https?|wss?):\/\/\S+$/i.test(trimmed)) {
    return scrubUrlQueryParams(trimmed, categories, counter, depth + 1);
  }

  // 2. Inner stringified JSON object or array (decodes \u0040 / nested keys recursively)
  if (
    ((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))) &&
    trimmed.length < 2_000_000
  ) {
    try {
      const innerParsed = JSON.parse(trimmed);
      if (innerParsed && typeof innerParsed === 'object') {
        const beforeB = counter.bodyItemsRedacted;
        const beforeQ = counter.queryParamsRedacted;
        const scrubbedInner = scrubJsonValue(innerParsed, categories, counter, depth + 1);
        if (counter.bodyItemsRedacted > beforeB || counter.queryParamsRedacted > beforeQ) {
          return JSON.stringify(scrubbedInner);
        }
        return rawVal;
      }
    } catch {
      return scrubSerializedJsonText(rawVal, categories, counter, countField);
    }
  }

  // 3. Form-urlencoded key=value pairs (decodes '+' and '%XX')
  if (looksLikeFormUrlEncoded(trimmed)) {
    const fRes = scrubFormParamsString(trimmed, categories, counter, countField, depth + 1);
    if (fRes.changed) return fRes.text;
  }

  // 4. Percent-encoded nested URL, query pairs, or PII
  if (/%[0-9A-Fa-f]{2}/.test(rawVal)) {
    const decoded = safeDecodePercent(rawVal);
    if (decoded !== rawVal) {
      const beforeB = counter.bodyItemsRedacted;
      const beforeQ = counter.queryParamsRedacted;
      const scrubbedDecoded = scrubStructuredString(decoded, categories, counter, countField, depth + 1);
      if (
        scrubbedDecoded !== decoded ||
        counter.bodyItemsRedacted > beforeB ||
        counter.queryParamsRedacted > beforeQ
      ) {
        return scrubbedDecoded;
      }
    }
  }

  return scrubFreeText(rawVal, categories, counter, countField);
}

function scrubJsonValue(val, categories, counter, depth = 0) {
  if (val == null) return val;
  if (depth > 64) {
    try {
      const serialized = JSON.stringify(val);
      return JSON.parse(scrubSerializedJsonText(serialized, categories, counter));
    } catch {
      return val;
    }
  }

  if (typeof val === 'string') {
    return scrubStructuredString(val, categories, counter, 'bodyItemsRedacted', depth);
  }

  if (Array.isArray(val)) {
    return val.map((item) => scrubJsonValue(item, categories, counter, depth + 1));
  }

  if (typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      const nextVal =
        SENSITIVE_PARAM_RX.test(k) && v != null && v !== ''
          ? (typeof v === 'string' && recordKnownSecret(counter, v), counter.bodyItemsRedacted++, REDACTED_TOKEN)
          : scrubJsonValue(v, categories, counter, depth + 1);
      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        configurable: true,
        writable: true
      });
    }
    return out;
  }

  return val;
}

function scrubUrlQueryParams(urlStr, categories, counter, depth = 0) {
  if (!urlStr || typeof urlStr !== 'string') return urlStr;
  if (depth > 6) return scrubFreeText(urlStr, categories, counter, 'queryParamsRedacted');
  try {
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(urlStr);
    const parsed = new URL(urlStr, hasScheme ? undefined : 'https://domscrub.invalid');
    let touched = false;

    // 1. Strip URL Basic Auth userinfo (username:password@)
    if (parsed.username || parsed.password) {
      if (parsed.password) recordKnownSecret(counter, safeDecodePercent(parsed.password));
      parsed.username = '';
      parsed.password = '';
      counter.queryParamsRedacted++;
      touched = true;
    }

    // 2. Percent-decode and scrub URL pathname segments
    const leadingSlash = parsed.pathname.startsWith('/');
    const trailingSlash = parsed.pathname.length > 1 && parsed.pathname.endsWith('/');
    const rawSegs = parsed.pathname.split('/').filter(Boolean);
    const cleanSegs = [];
    let pathTouched = false;
    for (const seg of rawSegs) {
      const decoded = safeDecodePercent(seg);
      const beforeQ = counter.queryParamsRedacted;
      const beforeB = counter.bodyItemsRedacted;
      const scrubbed = scrubStructuredString(decoded, categories, counter, 'queryParamsRedacted', depth + 1);
      if (scrubbed !== decoded || counter.queryParamsRedacted > beforeQ || counter.bodyItemsRedacted > beforeB) {
        pathTouched = true;
        touched = true;
        cleanSegs.push(encodeURIComponent(scrubbed).replace(/%5B/gi, '[').replace(/%5D/gi, ']'));
      } else {
        cleanSegs.push(seg);
      }
    }
    let cleanPath = parsed.pathname;
    if (pathTouched) {
      cleanPath =
        (leadingSlash ? '/' : '') +
        cleanSegs.join('/') +
        (trailingSlash && cleanSegs.length > 0 ? '/' : '');
      if (!cleanPath && leadingSlash) cleanPath = '/';
    }

    // 3. Scrub query parameters (including nested URLs and percent-encoded key=value pairs)
    let cleanSearch = parsed.search;
    if (parsed.search && parsed.search.length > 1) {
      const qRes = scrubFormParamsString(
        parsed.search.slice(1),
        categories,
        counter,
        'queryParamsRedacted',
        depth + 1
      );
      if (qRes.changed) {
        cleanSearch = qRes.text ? `?${qRes.text}` : '';
        touched = true;
      }
    }

    // 4. Scrub URL #fragment tokens and PII (#access_token=...&hetu=...)
    let cleanHash = parsed.hash;
    if (parsed.hash && parsed.hash.length > 1) {
      const rawFrag = parsed.hash.slice(1);
      if (rawFrag.includes('=')) {
        const fRes = scrubFormParamsString(
          rawFrag,
          categories,
          counter,
          'queryParamsRedacted',
          depth + 1
        );
        if (fRes.changed) {
          cleanHash = fRes.text ? `#${fRes.text}` : '';
          touched = true;
        }
      } else {
        const decodedFrag = safeDecodePercent(rawFrag);
        const beforeQ = counter.queryParamsRedacted;
        const scrubbedFrag = scrubStructuredString(
          decodedFrag,
          categories,
          counter,
          'queryParamsRedacted',
          depth + 1
        );
        if (scrubbedFrag !== decodedFrag || counter.queryParamsRedacted > beforeQ) {
          cleanHash = scrubbedFrag
            ? `#${encodeURIComponent(scrubbedFrag).replace(/%5B/gi, '[').replace(/%5D/gi, ']')}`
            : '';
          touched = true;
        }
      }
    }

    if (!touched) return urlStr;
    if (!hasScheme) {
      return `${cleanPath}${cleanSearch}${cleanHash}`;
    }
    if (parsed.protocol === 'file:') {
      return `file://${cleanPath}`;
    }
    return `${parsed.protocol}//${parsed.host}${cleanPath}${cleanSearch}${cleanHash}`;
  } catch {
    return scrubFreeText(urlStr, categories, counter, 'queryParamsRedacted');
  }
}

function scrubBodyText(text, mimeType, encoding, categories, counter) {
  if (!text || typeof text !== 'string') return text;
  const mime = String(mimeType || '').toLowerCase();
  if (encoding === 'base64') {
    if (/^(?:image|audio|video|font)\//.test(mime)) {
      return text;
    }
    const decoded = decodeBase64Utf8(text);
    if (decoded == null) return text;
    const beforeTotal = counter.bodyItemsRedacted + counter.queryParamsRedacted;
    const scrubbedDecoded = scrubBodyText(decoded, mimeType, null, categories, counter);
    if (scrubbedDecoded === decoded && counter.bodyItemsRedacted + counter.queryParamsRedacted === beforeTotal) {
      return text;
    }
    return encodeBase64Utf8(scrubbedDecoded);
  }

  const trimmed = text.trim();
  if (
    (mime.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) &&
    trimmed.length < 5_000_000
  ) {
    try {
      const parsed = JSON.parse(text);
      const scrubbed = scrubJsonValue(parsed, categories, counter);
      return JSON.stringify(scrubbed);
    } catch {
      return scrubSerializedJsonText(text, categories, counter);
    }
  }

  if ((mime.includes('x-www-form-urlencoded') || looksLikeFormUrlEncoded(trimmed)) && !trimmed.includes('\n')) {
    try {
      const fRes = scrubFormParamsString(trimmed, categories, counter, 'bodyItemsRedacted', 0);
      if (fRes.changed) return fRes.text;
    } catch {
      // Fall through
    }
  }

  return scrubStructuredString(text, categories, counter, 'bodyItemsRedacted', 0);
}

/**
 * Sanitize an HTTP Archive (.har) string or object 100% offline.
 * Strips Cookies, Set-Cookie, Authorization, X-API-Key, sensitive query params,
 * sensitive form fields, Bearer tokens, live API keys/JWTs, and mathematical PII.
 *
 * @param {string | object} rawHar
 * @param {{ scrubPii?: boolean }} [opts]
 */
export function scrubHarContent(rawHar, opts = {}) {
  const har = typeof rawHar === 'string' ? JSON.parse(rawHar) : structuredClone(rawHar);
  if (!har || typeof har !== 'object' || !har.log || !Array.isArray(har.log.entries)) {
    throw new Error('Invalid HAR file: expected top-level "log.entries" array.');
  }

  const scrubPii = opts.scrubPii !== false;
  const categories = {
    secrets: true,
    financial: scrubPii,
    nationalId: scrubPii,
    emails: scrubPii,
    inputs: true
  };

  const knownSecrets = new Set();
  const stats = {
    entriesScanned: har.log.entries.length,
    headersRedacted: 0,
    cookiesRedacted: 0,
    queryParamsRedacted: 0,
    bodyItemsRedacted: 0,
    totalRedactions: 0
  };
  Object.defineProperty(stats, '_knownSecrets', {
    value: knownSecrets,
    enumerable: false
  });

  const scrubHeaders = (headers) => {
    if (!Array.isArray(headers)) return;
    for (const h of headers) {
      if (!h || typeof h.name !== 'string') continue;
      const lower = h.name.trim().toLowerCase();
      const val = String(h.value ?? '');
      if (!val || val === REDACTED_TOKEN) continue;

      if (SENSITIVE_HEADERS.has(lower)) {
        if (lower === 'authorization' || lower === 'proxy-authorization') {
          const authParts = val.trim().split(/\s+/);
          recordKnownSecret(stats, authParts.length > 1 ? authParts.slice(1).join(' ') : val);
        } else if (lower === 'cookie' || lower === 'set-cookie') {
          for (const seg of val.split(';')) {
            const eq = seg.indexOf('=');
            if (eq > 0) {
              const ckKey = seg.slice(0, eq).trim().toLowerCase();
              const ckVal = seg.slice(eq + 1).trim();
              if (!['path', 'domain', 'expires', 'max-age', 'samesite'].includes(ckKey)) {
                recordKnownSecret(stats, ckVal);
              }
            }
          }
        } else {
          recordKnownSecret(stats, val);
        }
        h.value = REDACTED_TOKEN;
        stats.headersRedacted++;
        continue;
      }
      if (URL_HEADERS.has(lower)) {
        const beforeQ = stats.queryParamsRedacted;
        const beforeB = stats.bodyItemsRedacted;
        const nextUrl = scrubUrlQueryParams(val, categories, stats);
        if (nextUrl !== val || stats.queryParamsRedacted > beforeQ || stats.bodyItemsRedacted > beforeB) {
          h.value = nextUrl;
          stats.headersRedacted++;
        }
        continue;
      }
      if (BEARER_RX.test(val)) {
        BEARER_RX.lastIndex = 0;
        const authParts = val.trim().split(/\s+/);
        if (authParts.length > 1) recordKnownSecret(stats, authParts.slice(1).join(' '));
        h.value = REDACTED_TOKEN;
        stats.headersRedacted++;
        continue;
      }
      const tempCount = { bodyItemsRedacted: 0, queryParamsRedacted: 0, _knownSecrets: knownSecrets };
      const scrubbedHeaderVal = scrubStructuredString(val, categories, tempCount, 'bodyItemsRedacted', 0);
      if (scrubbedHeaderVal !== val || tempCount.bodyItemsRedacted > 0 || tempCount.queryParamsRedacted > 0) {
        h.value = scrubbedHeaderVal;
        stats.headersRedacted++;
      }
    }
  };

  const scrubCookies = (cookies) => {
    if (!Array.isArray(cookies)) return;
    for (const c of cookies) {
      if (c && typeof c === 'object' && c.value && c.value !== REDACTED_TOKEN) {
        recordKnownSecret(stats, String(c.value));
        c.value = REDACTED_TOKEN;
        stats.cookiesRedacted++;
      }
    }
  };

  for (const entry of har.log.entries) {
    if (!entry || typeof entry !== 'object') continue;

    if (entry.request) {
      const req = entry.request;
      scrubHeaders(req.headers);
      scrubCookies(req.cookies);

      if (req.url) {
        req.url = scrubUrlQueryParams(req.url, categories, stats);
      }

      if (Array.isArray(req.queryString)) {
        for (const q of req.queryString) {
          if (!q || !q.value || q.value === REDACTED_TOKEN) continue;
          const rawQVal = String(q.value);
          if (SENSITIVE_PARAM_RX.test(q.name || '')) {
            recordKnownSecret(stats, rawQVal);
            q.value = REDACTED_TOKEN;
            stats.queryParamsRedacted++;
          } else {
            const beforeQ = stats.queryParamsRedacted;
            const beforeB = stats.bodyItemsRedacted;
            const nextQVal = scrubStructuredString(rawQVal, categories, stats, 'queryParamsRedacted', 0);
            if (nextQVal !== rawQVal && stats.queryParamsRedacted === beforeQ && stats.bodyItemsRedacted === beforeB) {
              stats.queryParamsRedacted++;
            }
            q.value = nextQVal;
          }
        }
      }

      if (req.postData) {
        if (Array.isArray(req.postData.params)) {
          for (const p of req.postData.params) {
            if (!p || !p.value || p.value === REDACTED_TOKEN) continue;
            const rawPVal = String(p.value);
            if (SENSITIVE_PARAM_RX.test(p.name || '') || isSensitiveEnvAssignmentKey(p.name || '')) {
              recordKnownSecret(stats, rawPVal);
              p.value = REDACTED_TOKEN;
              stats.bodyItemsRedacted++;
            } else {
              const beforeB = stats.bodyItemsRedacted;
              const nextPVal = scrubStructuredString(rawPVal, categories, stats, 'bodyItemsRedacted', 0);
              if (nextPVal !== rawPVal && stats.bodyItemsRedacted === beforeB) {
                stats.bodyItemsRedacted++;
              }
              p.value = nextPVal;
            }
          }
        }
        if (typeof req.postData.text === 'string' && req.postData.text.length > 0) {
          req.postData.text = scrubBodyText(
            req.postData.text,
            req.postData.mimeType,
            null,
            categories,
            stats
          );
        }
      }
    }

    if (entry.response) {
      const res = entry.response;
      scrubHeaders(res.headers);
      scrubCookies(res.cookies);

      if (res.redirectURL) {
        res.redirectURL = scrubUrlQueryParams(res.redirectURL, categories, stats);
      }

      if (res.content && typeof res.content.text === 'string' && res.content.text.length > 0) {
        res.content.text = scrubBodyText(
          res.content.text,
          res.content.mimeType,
          res.content.encoding,
          categories,
          stats
        );
      }
    }

    // Scrub Chromium / DevTools WS frame captures (text frames + opcode 2 base64 binary frames)
    if (Array.isArray(entry._webSocketMessages)) {
      for (const msg of entry._webSocketMessages) {
        if (!msg || typeof msg !== 'object' || typeof msg.data !== 'string' || msg.data.length === 0) {
          continue;
        }
        msg.data = scrubBodyText(
          msg.data,
          '',
          msg.opcode === 2 ? 'base64' : null,
          categories,
          stats
        );
      }
    }
  }

  if (knownSecrets.size > 0) {
    const secretList = Array.from(knownSecrets).sort((a, b) => b.length - a.length);
    const sweepNode = (node, inHeaders, depth) => {
      if (!node || typeof node !== 'object' || depth > 48) return;
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) sweepNode(node[i], inHeaders, depth + 1);
        return;
      }
      for (const key of Object.keys(node)) {
        const val = node[key];
        const nextInHeaders = inHeaders || key === 'headers';
        if (typeof val === 'string' && val.length >= 8 && val !== REDACTED_TOKEN && !val.startsWith('[REDACTED')) {
          let nextStr = val;
          let hit = false;
          for (const sec of secretList) {
            if (nextStr.includes(sec)) {
              nextStr = nextStr.split(sec).join(REDACTED_TOKEN);
              hit = true;
            }
          }
          if (hit) {
            node[key] = nextStr;
            if (nextInHeaders) stats.headersRedacted++;
            else stats.bodyItemsRedacted++;
          }
        } else if (val && typeof val === 'object') {
          sweepNode(val, nextInHeaders, depth + 1);
        }
      }
    };
    sweepNode(har, false, 0);
  }

  stats.totalRedactions =
    stats.headersRedacted +
    stats.cookiesRedacted +
    stats.queryParamsRedacted +
    stats.bodyItemsRedacted;

  return {
    scrubbedObject: har,
    scrubbedJson: JSON.stringify(har, null, 2),
    stats
  };
}

/* ======================== 2. Binary EXIF & GPS (0x8825) Inspector & Stripper ======================== */

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

function readAscii(bytes, start, length) {
  const end = Math.min(bytes.length, start + length);
  let s = '';
  for (let i = start; i < end; i++) {
    s += String.fromCharCode(bytes[i]);
  }
  return s;
}

function readU32BE(bytes, off) {
  return (
    ((bytes[off] << 24) >>> 0) +
    ((bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3])
  );
}

/**
 * Parse a raw TIFF header block (inside JPEG APP1 Exif or PNG eXIf) to detect
 * GPSInfo IFD tag (0x8825), ExifIFD tag (0x8769), and camera/author tags.
 */
export function parseTiffMetadata(rawBytes) {
  const result = {
    validTiff: false,
    hasGps: false,
    hasExifIfd: false,
    tagCount: 0
  };
  if (!rawBytes || rawBytes.length < 8) return result;

  // Strip optional 6-byte 'Exif\0<pad>' prefix (handles non-zero 6th pad byte such as Exif\0\xFF)
  const tiffBytes =
    rawBytes.length >= 14 && readAscii(rawBytes, 0, 5) === 'Exif\0'
      ? rawBytes.subarray(6)
      : rawBytes;
  if (tiffBytes.length < 8) return result;

  let little = false;
  if (tiffBytes[0] === 0x49 && tiffBytes[1] === 0x49) {
    little = true;
  } else if (tiffBytes[0] === 0x4d && tiffBytes[1] === 0x4d) {
    little = false;
  } else {
    return result;
  }

  const u16 = (off) => {
    if (off < 0 || off + 2 > tiffBytes.length) return -1;
    return little
      ? tiffBytes[off] | (tiffBytes[off + 1] << 8)
      : (tiffBytes[off] << 8) | tiffBytes[off + 1];
  };

  const u32 = (off) => {
    if (off < 0 || off + 4 > tiffBytes.length) return -1;
    return little
      ? (tiffBytes[off] |
          (tiffBytes[off + 1] << 8) |
          (tiffBytes[off + 2] << 16) |
          ((tiffBytes[off + 3] << 24) >>> 0)) >>> 0
      : (((tiffBytes[off] << 24) >>> 0) +
          ((tiffBytes[off + 1] << 16) | (tiffBytes[off + 2] << 8) | tiffBytes[off + 3])) >>> 0;
  };

  if (u16(2) !== 0x002a) return result;
  result.validTiff = true;

  const visited = new Set();
  const queue = [u32(4)];

  while (queue.length > 0) {
    const ifdOff = queue.shift();
    if (ifdOff <= 0 || ifdOff + 2 > tiffBytes.length || visited.has(ifdOff)) continue;
    visited.add(ifdOff);

    const count = u16(ifdOff);
    if (count < 0 || count > 512) continue;

    for (let i = 0; i < count; i++) {
      const entryOff = ifdOff + 2 + i * 12;
      if (entryOff + 12 > tiffBytes.length) break;
      const tag = u16(entryOff);
      result.tagCount++;

      if (tag === 0x8825) {
        result.hasGps = true;
      } else if (tag === 0x8769) {
        result.hasExifIfd = true;
        const subOff = u32(entryOff + 8);
        if (subOff > 0 && subOff < tiffBytes.length) queue.push(subOff);
      }
    }

    const nextIfdPtr = ifdOff + 2 + count * 12;
    if (nextIfdPtr + 4 <= tiffBytes.length) {
      const nextIfd = u32(nextIfdPtr);
      if (nextIfd > 0 && nextIfd < tiffBytes.length) queue.push(nextIfd);
    }
  }

  return result;
}

function isPng(bytes) {
  if (!bytes || bytes.length < 8) return false;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) return false;
  }
  return true;
}

function isJpeg(bytes) {
  return Boolean(bytes && bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8);
}

/**
 * Advance past JPEG SOS (0xFFDA) entropy-coded compressed scan data until the next real JPEG marker.
 * Skips 0xFF00 byte-stuffed literals, repeated 0xFF fill bytes, and 0xFFD0..0xFFD7 RSTn restart markers.
 */
function scanPastJpegSosEntropy(bytes, startPos) {
  const len = bytes.length;
  let cur = startPos;
  while (cur < len) {
    if (bytes[cur] !== 0xff) {
      cur++;
      continue;
    }
    let ffEnd = cur + 1;
    while (ffEnd < len && bytes[ffEnd] === 0xff) ffEnd++;
    if (ffEnd >= len) {
      return len;
    }
    const nextMarker = bytes[ffEnd];
    if (nextMarker === 0x00 || (nextMarker >= 0xd0 && nextMarker <= 0xd7)) {
      cur = ffEnd + 1;
      continue;
    }
    return cur;
  }
  return len;
}

/**
 * Inspect a JPEG or PNG Uint8Array for EXIF, GPS (0x8825), XMP, IPTC, vendor APP1, post-SOS, and trailing data.
 * @param {Uint8Array} inputBytes
 */
export function inspectImageMetadata(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);

  if (isJpeg(bytes)) {
    const info = {
      format: 'jpeg',
      hasExif: false,
      hasGps: false,
      hasXmp: false,
      hasIptc: false,
      hasComment: false,
      hasVendorApp1: false,
      hasTrailingBytes: false,
      metadataBytes: 0,
      segmentsFound: []
    };

    let pos = 2;
    const len = bytes.length;
    while (pos < len) {
      if (bytes[pos] !== 0xff) break;
      let mPos = pos + 1;
      while (mPos < len && bytes[mPos] === 0xff) mPos++;
      if (mPos >= len) break;

      const marker = bytes[mPos];
      if (marker === 0xd9) {
        if (mPos + 1 < len) {
          info.hasTrailingBytes = true;
          info.metadataBytes += len - (mPos + 1);
          info.segmentsFound.push('Trailing Data');
        }
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        pos = mPos + 1;
        continue;
      }
      if (mPos + 2 >= len) break;

      const segLen = (bytes[mPos + 1] << 8) | bytes[mPos + 2];
      if (segLen < 2 || mPos + 1 + segLen > len) break;

      if (marker === 0xda) {
        pos = scanPastJpegSosEntropy(bytes, mPos + 1 + segLen);
        continue;
      }

      const payloadStart = mPos + 3;
      const payloadEnd = mPos + 1 + segLen;
      const payloadLen = payloadEnd - payloadStart;
      const totalSegBytes = payloadEnd - pos;

      if (marker === 0xe1) {
        const head5 = readAscii(bytes, payloadStart, 5);
        const head29 = readAscii(bytes, payloadStart, 29);
        if (payloadLen >= 6 && head5 === 'Exif\0') {
          info.hasExif = true;
          info.metadataBytes += totalSegBytes;
          const tiff = parseTiffMetadata(bytes.subarray(payloadStart + 6, payloadEnd));
          if (tiff.hasGps) info.hasGps = true;
          info.segmentsFound.push(tiff.hasGps ? 'APP1 Exif (GPS 0x8825)' : 'APP1 Exif');
        } else if (head29.startsWith('http://ns.adobe.com/xap/') || head29.startsWith('http://ns.adobe.com/xmp/')) {
          info.hasXmp = true;
          info.metadataBytes += totalSegBytes;
          info.segmentsFound.push('APP1 XMP');
        } else {
          info.hasVendorApp1 = true;
          info.metadataBytes += totalSegBytes;
          info.segmentsFound.push('APP1 Vendor');
        }
      } else if (marker === 0xed) {
        info.hasIptc = true;
        info.metadataBytes += totalSegBytes;
        info.segmentsFound.push('APP13 IPTC');
      } else if (marker === 0xec) {
        info.metadataBytes += totalSegBytes;
        info.segmentsFound.push('APP12 PictureInfo');
      } else if (marker === 0xfe) {
        info.hasComment = true;
        info.metadataBytes += totalSegBytes;
        info.segmentsFound.push('COM Comment');
      }

      pos = payloadEnd;
    }

    return info;
  }

  if (isPng(bytes)) {
    const info = {
      format: 'png',
      hasExif: false,
      hasGps: false,
      hasXmp: false,
      hasTextMeta: false,
      hasTrailingBytes: false,
      metadataBytes: 0,
      segmentsFound: []
    };

    let pos = 8;
    const len = bytes.length;
    while (pos + 12 <= len) {
      const dataLen = readU32BE(bytes, pos);
      const chunkEnd = pos + 12 + dataLen;
      if (chunkEnd > len) break;

      const type = readAscii(bytes, pos + 4, 4);
      const payload = bytes.subarray(pos + 8, pos + 8 + dataLen);

      if (type === 'eXIf') {
        info.hasExif = true;
        info.metadataBytes += 12 + dataLen;
        const tiff = parseTiffMetadata(payload);
        if (tiff.hasGps) info.hasGps = true;
        info.segmentsFound.push(tiff.hasGps ? 'eXIf (GPS 0x8825)' : 'eXIf');
      } else if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') {
        info.hasTextMeta = true;
        info.metadataBytes += 12 + dataLen;
        const sample = readAscii(payload, 0, Math.min(64, payload.length));
        if (sample.includes('com.adobe.xmp')) info.hasXmp = true;
        info.segmentsFound.push(type);
      } else if (type === 'tIME') {
        info.metadataBytes += 12 + dataLen;
        info.segmentsFound.push('tIME');
      }

      if (type === 'IEND') {
        if (chunkEnd < len) {
          info.hasTrailingBytes = true;
          info.metadataBytes += len - chunkEnd;
          info.segmentsFound.push('Trailing Data');
        }
        break;
      }
      pos = chunkEnd;
    }

    return info;
  }

  throw new Error('Unsupported image format: drop a valid JPEG (.jpg/.jpeg) or PNG (.png) file.');
}

/**
 * Strip binary EXIF, GPS (0x8825), XMP, vendor APP1, IPTC, comments, text chunks, post-SOS metadata,
 * and post-EOI / post-IEND trailing data from JPEG or PNG without re-encoding image pixels.
 *
 * @param {Uint8Array} inputBytes
 * @returns {{ cleanBytes: Uint8Array, mimeType: string, report: object }}
 */
export function stripImageMetadata(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const before = inspectImageMetadata(bytes);

  if (before.format === 'jpeg') {
    const kept = [bytes.subarray(0, 2)];
    let pos = 2;
    const len = bytes.length;
    let removedCount = 0;

    while (pos < len) {
      if (bytes[pos] !== 0xff) {
        kept.push(bytes.subarray(pos));
        break;
      }
      let mPos = pos + 1;
      while (mPos < len && bytes[mPos] === 0xff) mPos++;
      if (mPos >= len) {
        kept.push(bytes.subarray(pos));
        break;
      }

      const marker = bytes[mPos];
      // EOI (0xD9): keep EOI marker and drop any Acropalypse-style trailing bytes after EOI
      if (marker === 0xd9) {
        kept.push(bytes.subarray(pos, mPos + 1));
        if (mPos + 1 < len) {
          removedCount++;
        }
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        kept.push(bytes.subarray(pos, mPos + 1));
        pos = mPos + 1;
        continue;
      }
      if (mPos + 2 >= len) {
        kept.push(bytes.subarray(pos));
        break;
      }

      const segLen = (bytes[mPos + 1] << 8) | bytes[mPos + 2];
      if (segLen < 2 || mPos + 1 + segLen > len) {
        kept.push(bytes.subarray(pos));
        break;
      }

      // SOS (0xDA): keep SOS header + entropy-coded pixel stream, then continue scanning post-SOS markers
      if (marker === 0xda) {
        const nextMarkerPos = scanPastJpegSosEntropy(bytes, mPos + 1 + segLen);
        kept.push(bytes.subarray(pos, nextMarkerPos));
        pos = nextMarkerPos;
        continue;
      }

      const payloadEnd = mPos + 1 + segLen;
      // Strip all APP1 (Exif/XMP/Vendor), APP12, APP13 (IPTC), and COM segments across the entire JPEG stream
      const shouldStrip = marker === 0xe1 || marker === 0xec || marker === 0xed || marker === 0xfe;

      if (shouldStrip) {
        removedCount++;
      } else {
        kept.push(bytes.subarray(pos, payloadEnd));
      }
      pos = payloadEnd;
    }

    const totalLen = kept.reduce((acc, chunk) => acc + chunk.length, 0);
    const cleanBytes = new Uint8Array(totalLen);
    let offset = 0;
    for (const chunk of kept) {
      cleanBytes.set(chunk, offset);
      offset += chunk.length;
    }

    return {
      cleanBytes,
      mimeType: 'image/jpeg',
      report: {
        ...before,
        removedCount,
        bytesRemoved: Math.max(0, bytes.length - cleanBytes.length)
      }
    };
  }

  // PNG binary chunk stripper (also truncating trailing bytes after IEND)
  const STRIP_PNG_CHUNKS = new Set(['eXIf', 'tEXt', 'zTXt', 'iTXt', 'tIME']);
  const kept = [bytes.subarray(0, 8)];
  let pos = 8;
  const len = bytes.length;
  let removedCount = 0;

  while (pos + 12 <= len) {
    const dataLen = readU32BE(bytes, pos);
    const chunkEnd = pos + 12 + dataLen;
    if (chunkEnd > len) {
      kept.push(bytes.subarray(pos));
      break;
    }

    const type = readAscii(bytes, pos + 4, 4);
    if (STRIP_PNG_CHUNKS.has(type)) {
      removedCount++;
    } else {
      kept.push(bytes.subarray(pos, chunkEnd));
    }

    if (type === 'IEND') {
      if (chunkEnd < len) {
        removedCount++;
      }
      break;
    }
    pos = chunkEnd;
  }

  const totalLen = kept.reduce((acc, chunk) => acc + chunk.length, 0);
  const cleanBytes = new Uint8Array(totalLen);
  let offset = 0;
  for (const chunk of kept) {
    cleanBytes.set(chunk, offset);
    offset += chunk.length;
  }

  return {
    cleanBytes,
    mimeType: 'image/png',
    report: {
      ...before,
      removedCount,
      bytesRemoved: Math.max(0, bytes.length - cleanBytes.length)
    }
  };
}
