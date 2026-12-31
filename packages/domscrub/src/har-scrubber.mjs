import { redactTextWithStats } from './validators/index.mjs';

const SENSITIVE_HEADERS = new Set([
  'cookie',
  'set-cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'x-access-token',
  'x-session-token',
  'x-amz-security-token',
  'api-key'
]);

const SENSITIVE_PARAM_EXACT = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'csrf_token',
  'session_token',
  'key',
  'apikey',
  'api_key',
  'private_key',
  'secret',
  'api_secret',
  'client_secret',
  'code',
  'auth_code',
  'password',
  'passwd',
  'pwd',
  'sig',
  'signature',
  'jwt',
  'session',
  'session_id',
  'sid',
  'hetu',
  'iban',
  'ssn',
  'aadhaar',
  'personnummer',
  'steuerid'
]);

const SENSITIVE_JSON_EXACT = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'csrf_token',
  'session_token',
  'apikey',
  'api_key',
  'private_key',
  'secret',
  'api_secret',
  'client_secret',
  'auth_code',
  'password',
  'passwd',
  'pwd',
  'signature',
  'jwt',
  'session_id',
  'sid'
]);

const SENSITIVE_PARAM_SUFFIX_RE = /(?:^|[_.-])(token|key|secret|password|passwd|pwd|sig|signature|jwt|auth)$/i;
const SENSITIVE_JSON_SUFFIX_RE = /(?:^|[_.-])(token|apikey|api_key|private_key|secret|password|passwd|pwd|signature|jwt)$/i;
const JSON_SECRET_FIELD_RE = /(\\*")(password|passwd|pwd|client_secret|access_token|refresh_token|id_token|api_key|apiKey|secret|session_token|auth_token)(\\*"\s*:\s*\\*")((?:\\.|[^"\\])+)(\\*")/gi;
const FORM_PAIR_KEY_RE = /^[A-Za-z0-9_.\-[\]]{1,128}$/;

const URL_HEADERS = new Set([
  ':path',
  'location',
  'content-location',
  'referer',
  'referrer',
  'x-original-url',
  'x-rewrite-url',
  'x-forwarded-uri',
  'x-original-uri',
  'x-invoke-path',
  'x-invoke-query'
]);

const ENV_NON_SECRET_PREFIX_RE =
  /^(?:max|min|num|count|total|enable|enabled|disable|disabled|use|allow|allowed|is|has|require|requires|enforce|validate|verify|check|log|show|hide|default)[_.-]/i;
const ENV_NON_SECRET_SUFFIX_RE =
  /(?:[_.-](?:count|counts|limit|limits|max|min|len|length|size|ttl|exp|expiry|expires|expires_in|age|timeout|interval|delay|enabled|disabled|required|optional|flag|bool|port|retries|retry|version|ver|alg|algorithm|type|mode|format|encoding|header|headers|field|param|name|names|label|url|uri|endpoint|host|domain|path|dir|directory|file|filename|status|state|scope|scopes|role|roles|hint))$/i;
const ENV_SENSITIVE_SEGMENT_RE =
  /(?:^|_)(?:secret|secrets|token|tokens|apikey|api_key|private_key|access_key|secret_key|signing_key|encryption_key|master_key|auth_key|service_role_key|service_key|client_secret|webhook_secret|jwt_secret|app_secret|session_secret|session_id|sid|password|passwd|pwd|passphrase|credential|credentials)(?:$|_)/;

function isSensitiveEnvKey(rawKey, extraParamSet) {
  if (typeof rawKey !== 'string' || !rawKey) return false;
  const trimmed = rawKey.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{1,96}$/.test(trimmed)) return false;
  if (ENV_NON_SECRET_PREFIX_RE.test(trimmed) || ENV_NON_SECRET_SUFFIX_RE.test(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  if (extraParamSet && extraParamSet.has(lower)) return true;
  const normalized = trimmed
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[.-]+/g, '_');
  return ENV_SENSITIVE_SEGMENT_RE.test(normalized);
}

function isRedactedTokenLike(val) {
  return (
    typeof val === 'string' &&
    (/\[REDACTED/i.test(val) || /^(?:REDACTED|SCRUBBED|\*{3,}|x{4,})$/i.test(val.trim()))
  );
}

function recordKnownSecret(knownSecrets, rawVal) {
  if (!knownSecrets || typeof rawVal !== 'string') return;
  const clean = rawVal.trim();
  if (clean.length < 8 || clean.length > 4096 || isRedactedTokenLike(clean)) return;
  if (/^(?:true|false|null|undefined|application\/|text\/|https?:\/\/[^/?#@]+$)/i.test(clean)) return;
  knownSecrets.add(clean);
  const enc = encodeURIComponent(clean);
  if (enc !== clean && enc.length >= 8) knownSecrets.add(enc);
}

function scrubEnvAndConfigLines(rawText, extraParamSet, knownSecrets) {
  if (typeof rawText !== 'string' || (!rawText.includes('=') && !rawText.includes(':'))) {
    return { text: rawText, count: 0 };
  }
  let count = 0;
  const lines = rawText.split(/(\r?\n)/);
  for (let i = 0; i < lines.length; i += 2) {
    const line = lines[i];
    if (!line || line.length > 8192) continue;
    const eqMatch = /^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,96})\s*=\s*)(.+?)\s*$/.exec(line);
    const yamlMatch =
      !eqMatch && !/^\s*["'{[]/.test(line)
        ? /^(\s*(?:-\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,96})\s*:\s+)(.+?)\s*$/.exec(line)
        : null;
    const m = eqMatch || yamlMatch;
    if (!m) continue;

    const prefix = m[1];
    const keyName = m[2];
    if (!isSensitiveEnvKey(keyName, extraParamSet)) continue;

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
      isRedactedTokenLike(trimmedInner) ||
      /^(?:true|false|null|nil|none|undefined|yes|no|on|off|changeme|todo)$/i.test(trimmedInner) ||
      /^[+-]?\d+(?:\.\d+)?$/.test(trimmedInner) ||
      /^https?:\/\/[^/?#@\s]+\/?$/i.test(trimmedInner)
    ) {
      continue;
    }

    recordKnownSecret(knownSecrets, trimmedInner);
    count++;
    lines[i] = `${prefix}${quote}[REDACTED:SECRET]${quote}${commentSuffix}`;
  }
  if (count === 0) return { text: rawText, count: 0 };
  return { text: lines.join(''), count };
}

function cloneDeep(obj) {
  try {
    return JSON.parse(JSON.stringify(obj));
  } catch {
    throw new TypeError('HAR object must not contain circular references.');
  }
}

function isAlreadyRedacted(val) {
  return typeof val === 'string' && /^\[REDACTED(?::[A-Z0-9_-]+)?\]$/.test(val);
}

function isSensitiveParamName(name, extraSet) {
  if (typeof name !== 'string' || !name) return false;
  const lower = name.toLowerCase().trim();
  if (SENSITIVE_PARAM_EXACT.has(lower)) return true;
  if (extraSet && extraSet.has(lower)) return true;
  return SENSITIVE_PARAM_SUFFIX_RE.test(lower);
}

function isSensitiveJsonKey(name, extraSet) {
  if (typeof name !== 'string' || !name) return false;
  const lower = name.toLowerCase().trim();
  if (SENSITIVE_JSON_EXACT.has(lower)) return true;
  if (extraSet && extraSet.has(lower)) return true;
  return SENSITIVE_JSON_SUFFIX_RE.test(lower);
}

function safeDecodeComponent(raw, plusAsSpace = false) {
  if (typeof raw !== 'string' || !raw) return raw;
  const prep = plusAsSpace ? raw.replace(/\+/g, ' ') : raw;
  if (!prep.includes('%')) return prep;
  try {
    return decodeURIComponent(prep);
  } catch {
    return prep;
  }
}

function looksLikeFormUrlEncoded(str) {
  if (typeof str !== 'string' || !str.includes('=') || str.length < 3) return false;
  if (/[\r\n<>]/.test(str) || /^\s*[{[]/.test(str) || /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(str)) {
    return false;
  }
  const segments = str.split('&');
  let validPairs = 0;
  for (const seg of segments) {
    if (!seg) continue;
    const eq = seg.indexOf('=');
    if (eq <= 0) return false;
    const rawKey = safeDecodeComponent(seg.slice(0, eq), true);
    if (!FORM_PAIR_KEY_RE.test(rawKey)) return false;
    validPairs++;
  }
  return validPairs > 0 && (segments.length > 1 || isSensitiveParamName(safeDecodeComponent(str.slice(0, str.indexOf('=')), true), null));
}

function scrubQueryOrFormSegments(queryStr, options, extraParamSet, depth) {
  if (!queryStr) return { text: queryStr, count: 0 };
  let count = 0;
  const parts = queryStr.split('&');
  const nextParts = parts.map((segment) => {
    if (!segment) return segment;
    const eq = segment.indexOf('=');
    if (eq === -1) {
      const decodedBare = safeDecodeComponent(segment, true);
      if (!decodedBare || isAlreadyRedacted(decodedBare)) return segment;
      const bareRes = scrubStructuredOrText(decodedBare, options, extraParamSet, depth + 1);
      if (bareRes.count > 0) {
        count += bareRes.count;
        return isAlreadyRedacted(bareRes.text) ? bareRes.text : encodeURIComponent(bareRes.text);
      }
      return segment;
    }

    const rawKey = segment.slice(0, eq);
    const rawVal = segment.slice(eq + 1);
    if (!rawVal) return segment;

    const decodedKey = safeDecodeComponent(rawKey, true);
    const decodedVal = safeDecodeComponent(rawVal, true);
    if (isAlreadyRedacted(decodedVal)) return segment;

    if (isSensitiveParamName(decodedKey, extraParamSet)) {
      recordKnownSecret(options._knownSecrets, decodedVal);
      count++;
      return `${rawKey}=[REDACTED]`;
    }

    const valRes = scrubStructuredOrText(decodedVal, options, extraParamSet, depth + 1);
    if (valRes.count > 0) {
      count += valRes.count;
      return `${rawKey}=${encodeURIComponent(valRes.text)}`;
    }
    return segment;
  });

  if (count === 0) return { text: queryStr, count: 0 };
  return { text: nextParts.join('&'), count };
}

export function scrubRawUrl(urlStr, options = {}, extraParamSet = null, depth = 0) {
  if (typeof urlStr !== 'string' || urlStr.length === 0 || depth > 8) {
    return { url: urlStr, redactedCount: 0 };
  }

  let redactedCount = 0;
  let working = urlStr;

  const hashIdx = working.indexOf('#');
  let hashSuffix = '';
  if (hashIdx !== -1) {
    const rawHash = working.slice(hashIdx + 1);
    working = working.slice(0, hashIdx);
    if (rawHash) {
      if (rawHash.includes('=')) {
        const hashRes = scrubQueryOrFormSegments(rawHash, options, extraParamSet, depth);
        if (hashRes.count > 0) {
          redactedCount += hashRes.count;
          hashSuffix = `#${hashRes.text}`;
        } else {
          hashSuffix = `#${rawHash}`;
        }
      } else {
        const decodedHash = safeDecodeComponent(rawHash, false);
        const bareHash = scrubStructuredOrText(decodedHash, options, extraParamSet, depth + 1);
        if (bareHash.count > 0) {
          redactedCount += bareHash.count;
          hashSuffix = `#${isAlreadyRedacted(bareHash.text) ? bareHash.text : encodeURIComponent(bareHash.text)}`;
        } else {
          hashSuffix = `#${rawHash}`;
        }
      }
    } else {
      hashSuffix = '#';
    }
  }

  const qIdx = working.indexOf('?');
  let querySuffix = '';
  let originAndPath = working;
  if (qIdx !== -1) {
    const rawQuery = working.slice(qIdx + 1);
    originAndPath = working.slice(0, qIdx);
    if (rawQuery) {
      const qRes = scrubQueryOrFormSegments(rawQuery, options, extraParamSet, depth);
      if (qRes.count > 0) {
        redactedCount += qRes.count;
        querySuffix = `?${qRes.text}`;
      } else {
        querySuffix = `?${rawQuery}`;
      }
    } else {
      querySuffix = '?';
    }
  }

  let prefix = '';
  let pathPart = originAndPath;
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/]*)(.*)$/.exec(originAndPath);
  if (schemeMatch) {
    const scheme = schemeMatch[1];
    let authority = schemeMatch[2];
    pathPart = schemeMatch[3] || '';
    const atIdx = authority.lastIndexOf('@');
    if (atIdx !== -1) {
      const userinfo = authority.slice(0, atIdx);
      const hostPart = authority.slice(atIdx + 1);
      if (userinfo && !isAlreadyRedacted(userinfo)) {
        const colonIdx = userinfo.indexOf(':');
        recordKnownSecret(options._knownSecrets, colonIdx !== -1 ? userinfo.slice(colonIdx + 1) : userinfo);
        authority = `[REDACTED]@${hostPart}`;
        redactedCount++;
      }
    }
    prefix = scheme + authority;
  }

  if (pathPart && pathPart.includes('/')) {
    const segs = pathPart.split('/');
    let pathModified = false;
    const nextSegs = segs.map((seg) => {
      if (!seg || seg.length < 4) return seg;
      const decodedSeg = safeDecodeComponent(seg, false);
      if (isAlreadyRedacted(decodedSeg)) return seg;
      const segScan = redactTextWithStats(decodedSeg, options);
      if (segScan.count > 0) {
        redactedCount += segScan.count;
        pathModified = true;
        return segScan.text.replace(/ /g, '%20');
      }
      return seg;
    });
    if (pathModified) {
      pathPart = nextSegs.join('/');
    }
  }

  if (redactedCount === 0) {
    return { url: urlStr, redactedCount: 0 };
  }
  return {
    url: `${prefix}${pathPart}${querySuffix}${hashSuffix}`,
    redactedCount
  };
}

function scrubParsedJsonValue(node, options, extraParamSet, depth) {
  if (node === null || node === undefined || depth > 64) {
    if (depth > 64 && node && typeof node === 'object') {
      try {
        const serialized = JSON.stringify(node);
        const fallback = scrubRegexAndText(serialized, options);
        return { value: fallback.count > 0 ? JSON.parse(fallback.text) : node, count: fallback.count };
      } catch {
        return { value: node, count: 0 };
      }
    }
    return { value: node, count: 0 };
  }

  if (typeof node === 'string') {
    if (!node || isAlreadyRedacted(node)) return { value: node, count: 0 };
    const res = scrubStructuredOrText(node, options, extraParamSet, depth + 1);
    return { value: res.text, count: res.count };
  }

  if (Array.isArray(node)) {
    let count = 0;
    const arr = new Array(node.length);
    for (let i = 0; i < node.length; i++) {
      const sub = scrubParsedJsonValue(node[i], options, extraParamSet, depth + 1);
      arr[i] = sub.value;
      count += sub.count;
    }
    return { value: arr, count };
  }

  if (typeof node === 'object') {
    let count = 0;
    const out = {};
    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const v = node[k];
      let nextVal = v;

      if (options.scrubJsonFields !== false && isSensitiveJsonKey(k, extraParamSet) && typeof v === 'string' && v.length > 0) {
        if (!isAlreadyRedacted(v) && !v.includes('[REDACTED')) {
          recordKnownSecret(options._knownSecrets, v);
          nextVal = '[REDACTED:SECRET]';
          count++;
        }
      } else {
        const sub = scrubParsedJsonValue(v, options, extraParamSet, depth + 1);
        nextVal = sub.value;
        count += sub.count;
      }

      Object.defineProperty(out, k, {
        value: nextVal,
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return { value: out, count };
  }

  return { value: node, count: 0 };
}

function scrubRegexAndText(rawText, options, extraParamSet = null) {
  const primary = redactTextWithStats(rawText, options);
  if (Array.isArray(primary.matches)) {
    for (const m of primary.matches) {
      if (m && m.category === 'secret') recordKnownSecret(options?._knownSecrets, m.value);
    }
  }
  let text = primary.text;
  let count = primary.count;

  if (options.scrubJsonFields !== false && text.includes('"')) {
    JSON_SECRET_FIELD_RE.lastIndex = 0;
    text = text.replace(JSON_SECRET_FIELD_RE, (full, q1, keyName, colonQuote, secretVal, qEnd) => {
      if (!secretVal || isAlreadyRedacted(secretVal) || secretVal.includes('[REDACTED')) {
        return full;
      }
      recordKnownSecret(options?._knownSecrets, secretVal);
      count++;
      return `${q1}${keyName}${colonQuote}[REDACTED:SECRET]${qEnd}`;
    });
  }

  if (options.scrubJsonFields !== false && (text.includes('=') || text.includes(':'))) {
    const envRes = scrubEnvAndConfigLines(text, extraParamSet, options?._knownSecrets);
    if (envRes.count > 0) {
      text = envRes.text;
      count += envRes.count;
    }
  }

  return { text, count };
}

function scrubStructuredOrText(rawText, options, extraParamSet, depth = 0) {
  if (typeof rawText !== 'string' || rawText.length === 0 || isAlreadyRedacted(rawText)) {
    return { text: rawText, count: 0 };
  }
  if (depth > 10) {
    return scrubRegexAndText(rawText, options);
  }

  const trimmed = rawText.trim();

  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        const res = scrubParsedJsonValue(parsed, options, extraParamSet, depth + 1);
        if (res.count > 0) {
          return { text: JSON.stringify(res.value), count: res.count };
        }
        return { text: rawText, count: 0 };
      }
    } catch {
      // Fall through to form/URL/regex scrubbing when JSON is partial or malformed
    }
  }

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/\s/.test(trimmed)) {
    const urlRes = scrubRawUrl(trimmed, options, extraParamSet, depth + 1);
    if (urlRes.redactedCount > 0) {
      return { text: urlRes.url, count: urlRes.redactedCount };
    }
  }

  if (looksLikeFormUrlEncoded(trimmed)) {
    const formRes = scrubQueryOrFormSegments(trimmed, options, extraParamSet, depth + 1);
    if (formRes.count > 0) {
      return { text: formRes.text, count: formRes.count };
    }
  }

  const direct = scrubRegexAndText(rawText, options, extraParamSet);
  if (direct.count > 0) {
    return direct;
  }

  if (rawText.includes('%')) {
    const decoded = safeDecodeComponent(rawText, rawText.includes('='));
    if (decoded !== rawText) {
      const decRes = scrubStructuredOrText(decoded, options, extraParamSet, depth + 1);
      if (decRes.count > 0) {
        return { text: encodeURIComponent(decRes.text), count: decRes.count };
      }
    }
  }

  return { text: rawText, count: 0 };
}

function isTextualMime(mimeType) {
  if (typeof mimeType !== 'string' || !mimeType) return true;
  const lower = mimeType.toLowerCase();
  if (/^(?:image|audio|video|font)\//.test(lower) && !lower.includes('svg')) {
    return false;
  }
  return true;
}

function decodeBase64Text(b64) {
  try {
    if (typeof Buffer !== 'undefined') {
      return Buffer.from(b64, 'base64').toString('utf8');
    }
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function encodeBase64Text(str) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(str, 'utf8').toString('base64');
  }
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function scrubBodyString(rawText, options, extraParamSet, mimeType) {
  if (typeof rawText !== 'string' || rawText.length === 0) {
    return { text: rawText, count: 0 };
  }
  if (typeof mimeType === 'string' && mimeType.toLowerCase().includes('x-www-form-urlencoded')) {
    const formRes = scrubQueryOrFormSegments(rawText, options, extraParamSet, 0);
    if (formRes.count > 0) return formRes;
  }
  return scrubStructuredOrText(rawText, options, extraParamSet, 0);
}

export function scrubHarObject(harJson, options = {}) {
  if (!harJson || typeof harJson !== 'object') {
    throw new TypeError('harJson must be a valid HAR object.');
  }

  const har = cloneDeep(harJson);
  const stats = {
    headersRedacted: 0,
    cookiesRedacted: 0,
    queryParamsRedacted: 0,
    bodyMatchesRedacted: 0
  };

  const extraHeaderSet = Array.isArray(options.sensitiveHeaders)
    ? new Set(options.sensitiveHeaders.map((h) => String(h).toLowerCase().trim()))
    : null;
  const extraParamSet = Array.isArray(options.sensitiveParams)
    ? new Set(options.sensitiveParams.map((p) => String(p).toLowerCase().trim()))
    : null;

  const knownSecrets = new Set();
  const internalOptions = { ...options, _knownSecrets: knownSecrets };

  const entries = Array.isArray(har?.log?.entries) ? har.log.entries : [];

  function scrubHeaders(headers) {
    if (!Array.isArray(headers)) return;
    for (const h of headers) {
      if (!h || typeof h.name !== 'string') continue;
      const lower = h.name.toLowerCase().trim();
      const val = typeof h.value === 'string' ? h.value : '';
      if (!val || isAlreadyRedacted(val)) continue;

      if (SENSITIVE_HEADERS.has(lower) || (extraHeaderSet && extraHeaderSet.has(lower))) {
        if (lower === 'authorization' || lower === 'proxy-authorization') {
          const authParts = val.trim().split(/\s+/);
          recordKnownSecret(knownSecrets, authParts.length > 1 ? authParts.slice(1).join(' ') : val);
        } else if (lower === 'cookie' || lower === 'set-cookie') {
          for (const seg of val.split(';')) {
            const eq = seg.indexOf('=');
            if (eq > 0) {
              const ckKey = seg.slice(0, eq).trim().toLowerCase();
              const ckVal = seg.slice(eq + 1).trim();
              if (!['path', 'domain', 'expires', 'max-age', 'samesite'].includes(ckKey)) {
                recordKnownSecret(knownSecrets, ckVal);
              }
            }
          }
        } else {
          recordKnownSecret(knownSecrets, val);
        }
        h.value = '[REDACTED]';
        stats.headersRedacted++;
        continue;
      }

      if (URL_HEADERS.has(lower)) {
        const urlRes = scrubRawUrl(val, internalOptions, extraParamSet);
        if (urlRes.redactedCount > 0) {
          h.value = urlRes.url;
          stats.headersRedacted++;
          continue;
        }
      }

      const inlineScan = scrubStructuredOrText(val, internalOptions, extraParamSet, 0);
      if (inlineScan.count > 0) {
        h.value = inlineScan.text;
        stats.headersRedacted++;
      }
    }
  }

  function scrubCookies(cookies) {
    if (!Array.isArray(cookies)) return;
    for (const c of cookies) {
      if (!c || typeof c !== 'object') continue;
      if (typeof c.value === 'string' && c.value.length > 0 && !isAlreadyRedacted(c.value)) {
        recordKnownSecret(knownSecrets, c.value);
        c.value = '[REDACTED]';
        stats.cookiesRedacted++;
      }
    }
  }

  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;

    const req = entry.request;
    if (req && typeof req === 'object') {
      scrubHeaders(req.headers);
      scrubCookies(req.cookies);

      let urlParamCount = 0;
      if (typeof req.url === 'string') {
        const scrubbedUrl = scrubRawUrl(req.url, internalOptions, extraParamSet);
        req.url = scrubbedUrl.url;
        urlParamCount = scrubbedUrl.redactedCount;
      }

      let qsParamCount = 0;
      if (Array.isArray(req.queryString)) {
        for (const q of req.queryString) {
          if (!q || typeof q.name !== 'string') continue;
          const qVal = typeof q.value === 'string' ? q.value : '';
          if (!qVal || isAlreadyRedacted(qVal)) continue;

          if (isSensitiveParamName(q.name, extraParamSet)) {
            recordKnownSecret(knownSecrets, qVal);
            q.value = '[REDACTED]';
            qsParamCount++;
          } else {
            const qScan = scrubStructuredOrText(qVal, internalOptions, extraParamSet, 1);
            if (qScan.count > 0) {
              q.value = qScan.text;
              qsParamCount += qScan.count;
            }
          }
        }
      }

      stats.queryParamsRedacted += Math.max(urlParamCount, qsParamCount);

      if (req.postData && typeof req.postData === 'object') {
        if (typeof req.postData.text === 'string' && req.postData.text.length > 0) {
          const scrubbedPost = scrubBodyString(req.postData.text, internalOptions, extraParamSet, req.postData.mimeType);
          req.postData.text = scrubbedPost.text;
          stats.bodyMatchesRedacted += scrubbedPost.count;
        }

        if (Array.isArray(req.postData.params)) {
          for (const p of req.postData.params) {
            if (!p || typeof p !== 'object') continue;
            const pVal = typeof p.value === 'string' ? p.value : '';
            if (!pVal || isAlreadyRedacted(pVal)) continue;

            if (typeof p.name === 'string' && isSensitiveParamName(p.name, extraParamSet)) {
              recordKnownSecret(knownSecrets, pVal);
              p.value = '[REDACTED]';
              stats.bodyMatchesRedacted++;
            } else {
              const pScan = scrubBodyString(pVal, internalOptions, extraParamSet, req.postData.mimeType);
              if (pScan.count > 0) {
                p.value = pScan.text;
                stats.bodyMatchesRedacted += pScan.count;
              }
            }
          }
        }
      }
    }

    const res = entry.response;
    if (res && typeof res === 'object') {
      scrubHeaders(res.headers);
      scrubCookies(res.cookies);

      if (typeof res.redirectURL === 'string' && res.redirectURL.length > 0) {
        const scrubbedRedirect = scrubRawUrl(res.redirectURL, internalOptions, extraParamSet);
        res.redirectURL = scrubbedRedirect.url;
        stats.queryParamsRedacted += scrubbedRedirect.redactedCount;
      }

      if (res.content && typeof res.content === 'object' && typeof res.content.text === 'string' && res.content.text.length > 0) {
        if (res.content.encoding === 'base64') {
          if (isTextualMime(res.content.mimeType)) {
            const decoded = decodeBase64Text(res.content.text);
            if (decoded !== null) {
              const scrubbedRes = scrubBodyString(decoded, internalOptions, extraParamSet, res.content.mimeType);
              if (scrubbedRes.count > 0) {
                res.content.text = encodeBase64Text(scrubbedRes.text);
                stats.bodyMatchesRedacted += scrubbedRes.count;
              }
            }
          }
        } else if (isTextualMime(res.content.mimeType)) {
          const scrubbedRes = scrubBodyString(res.content.text, internalOptions, extraParamSet, res.content.mimeType);
          res.content.text = scrubbedRes.text;
          stats.bodyMatchesRedacted += scrubbedRes.count;
        }
      }
    }

    if (Array.isArray(entry._webSocketMessages)) {
      for (const wsMsg of entry._webSocketMessages) {
        if (!wsMsg || typeof wsMsg !== 'object' || typeof wsMsg.data !== 'string' || wsMsg.data.length === 0) {
          continue;
        }
        if (wsMsg.opcode === 2) {
          const decodedFrame = decodeBase64Text(wsMsg.data);
          if (decodedFrame !== null) {
            const scrubbedFrame = scrubBodyString(decodedFrame, internalOptions, extraParamSet, 'application/json');
            if (scrubbedFrame.count > 0) {
              wsMsg.data = encodeBase64Text(scrubbedFrame.text);
              stats.bodyMatchesRedacted += scrubbedFrame.count;
            }
          }
        } else {
          const scrubbedWs = scrubBodyString(wsMsg.data, internalOptions, extraParamSet, 'application/json');
          if (scrubbedWs.count > 0) {
            wsMsg.data = scrubbedWs.text;
            stats.bodyMatchesRedacted += scrubbedWs.count;
          }
        }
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
        if (typeof val === 'string' && val.length >= 8 && !isAlreadyRedacted(val)) {
          let nextStr = val;
          let hit = false;
          for (const sec of secretList) {
            if (nextStr.includes(sec)) {
              nextStr = nextStr.split(sec).join('[REDACTED]');
              hit = true;
            }
          }
          if (hit) {
            node[key] = nextStr;
            if (nextInHeaders) stats.headersRedacted++;
            else stats.bodyMatchesRedacted++;
          }
        } else if (val && typeof val === 'object') {
          sweepNode(val, nextInHeaders, depth + 1);
        }
      }
    };
    sweepNode(har, false, 0);
  }

  return { har, stats };
}

export function scrubHarString(rawJson, options = {}) {
  if (typeof rawJson !== 'string') {
    throw new TypeError('rawJson must be a JSON string.');
  }
  const parsed = JSON.parse(rawJson);
  const { har: scrubbedObject, stats } = scrubHarObject(parsed, options);
  const indent = typeof options.indent === 'number' ? options.indent : 2;
  return {
    har: JSON.stringify(scrubbedObject, null, indent),
    harObject: scrubbedObject,
    stats
  };
}

export default scrubHarObject;
