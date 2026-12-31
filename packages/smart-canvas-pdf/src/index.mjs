/**
 * smart-canvas-pdf
 * Standalone, zero-dependency binary PDF 1.4 generator with pixel-row variance
 * whitespace pagination for HTMLCanvasElement, OffscreenCanvas, and Node.js / Playwright.
 *
 * MIT License. Copyright (c) 2026 Gurseet Singh.
 */

/**
 * Maximum PDF 1.4 / Acrobat user-space page dimension in points (14,000 pt, safely inside 14,400 pt spec ceiling).
 */
export const MAX_PDF_PAGE_PT = 14000;

/**
 * Standard PDF paper presets in PostScript points (1 inch = 72 pt),
 * including portrait, landscape, and continuous single-page geometry.
 */
export const PAPER_SIZES = Object.freeze({
  a4: Object.freeze({
    width: 595.28,
    height: 841.89,
    portrait: Object.freeze({ width: 595.28, height: 841.89 }),
    landscape: Object.freeze({ width: 841.89, height: 595.28 }),
    continuous: false
  }),
  letter: Object.freeze({
    width: 612,
    height: 792,
    portrait: Object.freeze({ width: 612, height: 792 }),
    landscape: Object.freeze({ width: 792, height: 612 }),
    continuous: false
  }),
  legal: Object.freeze({
    width: 612,
    height: 1008,
    portrait: Object.freeze({ width: 612, height: 1008 }),
    landscape: Object.freeze({ width: 1008, height: 612 }),
    continuous: false
  }),
  single: Object.freeze({
    width: 595.28,
    height: MAX_PDF_PAGE_PT,
    maxHeight: MAX_PDF_PAGE_PT,
    portrait: Object.freeze({ width: 595.28, height: MAX_PDF_PAGE_PT }),
    landscape: Object.freeze({ width: 841.89, height: MAX_PDF_PAGE_PT }),
    continuous: true
  })
});

/**
 * Windows-1252 (WinAnsiEncoding) code point map for Unicode characters in U+0080..U+FFFF
 * that map to 0x80..0x9F in PDF Type1 WinAnsiEncoding.
 */
const WIN_ANSI_EXTRA = new Map([
  [0x20ac, 0x80], // Euro sign
  [0x201a, 0x82], // Single low-9 quotation mark
  [0x0192, 0x83], // Latin small letter f with hook
  [0x201e, 0x84], // Double low-9 quotation mark
  [0x2026, 0x85], // Horizontal ellipsis
  [0x2020, 0x86], // Dagger
  [0x2021, 0x87], // Double dagger
  [0x02c6, 0x88], // Modifier letter circumflex accent
  [0x2030, 0x89], // Per mille sign
  [0x0160, 0x8a], // Latin capital letter S with caron
  [0x2039, 0x8b], // Single left-pointing angle quotation mark
  [0x0152, 0x8c], // Latin capital ligature OE
  [0x017d, 0x8e], // Latin capital letter Z with caron
  [0x2018, 0x91], // Left single quotation mark
  [0x2019, 0x92], // Right single quotation mark
  [0x201c, 0x93], // Left double quotation mark
  [0x201d, 0x94], // Right double quotation mark
  [0x2022, 0x95], // Bullet
  [0x2013, 0x96], // En dash code point
  [0x2014, 0x97], // Em dash code point
  [0x02dc, 0x98], // Small tilde
  [0x2122, 0x99], // Trade mark sign
  [0x0161, 0x9a], // Latin small letter s with caron
  [0x203a, 0x9b], // Single right-pointing angle quotation mark
  [0x0153, 0x9c], // Latin small ligature oe
  [0x017e, 0x9e], // Latin small letter z with caron
  [0x0178, 0x9f]  // Latin capital letter Y with diaeresis
]);

/**
 * Resolve paper dimensions in PostScript points for portrait, landscape, or single continuous page mode.
 *
 * @param {'a4' | 'letter' | 'legal' | 'single' | 'continuous'} [paper='a4']
 * @param {'portrait' | 'landscape'} [orientation='portrait']
 * @returns {{ paper: 'a4' | 'letter' | 'legal' | 'single', orientation: 'portrait' | 'landscape', widthPt: number, heightPt: number, continuous: boolean }}
 */
export function resolvePaperSize(paper = 'a4', orientation = 'portrait') {
  const normalizedPaper = paper === 'continuous' ? 'single' : String(paper || 'a4').toLowerCase();
  const normalizedOrientation = String(orientation || 'portrait').toLowerCase();

  if (!Object.prototype.hasOwnProperty.call(PAPER_SIZES, normalizedPaper)) {
    throw new RangeError(
      `Unsupported paper size "${paper}". Expected one of: a4, letter, legal, single.`
    );
  }
  if (normalizedOrientation !== 'portrait' && normalizedOrientation !== 'landscape') {
    throw new RangeError(
      `Unsupported orientation "${orientation}". Expected "portrait" or "landscape".`
    );
  }

  const preset = PAPER_SIZES[normalizedPaper];
  const box = normalizedOrientation === 'landscape' ? preset.landscape : preset.portrait;
  return {
    paper: /** @type {'a4' | 'letter' | 'legal' | 'single'} */ (normalizedPaper),
    orientation: /** @type {'portrait' | 'landscape'} */ (normalizedOrientation),
    widthPt: box.width,
    heightPt: box.height,
    continuous: preset.continuous
  };
}

/**
 * Safely encode and escape a string into a 7-bit ASCII PDF literal string payload
 * compatible with built-in Type1 Helvetica (/WinAnsiEncoding).
 *
 * Printable ASCII is preserved with \, (, and ) escaped; Latin-1 and Windows-1252
 * characters are encoded as 3-digit PDF octal escapes (\ddd) so byte offsets never drift;
 * unrepresentable Unicode code points are replaced with '?'.
 *
 * @param {string} text
 * @returns {string}
 */
export function escapePdfString(text) {
  const normalized = String(text ?? '').replace(/[\r\n\t]+/g, ' ');
  let out = '';

  for (const ch of normalized) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;

    if (cp < 0x20 || cp === 0x7f) {
      continue;
    }

    if (cp === 0x5c) {
      out += '\\\\';
    } else if (cp === 0x28) {
      out += '\\(';
    } else if (cp === 0x29) {
      out += '\\)';
    } else if (cp >= 0x20 && cp <= 0x7e) {
      out += ch;
    } else if (cp >= 0xa0 && cp <= 0xff) {
      out += '\\' + cp.toString(8).padStart(3, '0');
    } else if (WIN_ANSI_EXTRA.has(cp)) {
      const winByte = WIN_ANSI_EXTRA.get(cp);
      out += '\\' + winByte.toString(8).padStart(3, '0');
    } else {
      out += '?';
    }
  }

  return out;
}

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BR: 29,
  BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29,
  ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23, GL: 18, GR: 27, GT: 28,
  HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30, KZ: 20,
  LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22,
  MK: 19, MR: 27, MT: 31, MU: 30, NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25,
  QA: 29, RO: 24, RS: 22, SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27,
  ST: 25, SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20
});

const VERHOEFF_D = Object.freeze([
  Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
  Object.freeze([1, 2, 3, 4, 0, 6, 7, 8, 9, 5]),
  Object.freeze([2, 3, 4, 0, 1, 7, 8, 9, 5, 6]),
  Object.freeze([3, 4, 0, 1, 2, 8, 9, 5, 6, 7]),
  Object.freeze([4, 0, 1, 2, 3, 9, 5, 6, 7, 8]),
  Object.freeze([5, 9, 8, 7, 6, 0, 4, 3, 2, 1]),
  Object.freeze([6, 5, 9, 8, 7, 1, 0, 4, 3, 2]),
  Object.freeze([7, 6, 5, 9, 8, 2, 1, 0, 4, 3]),
  Object.freeze([8, 7, 6, 5, 9, 3, 2, 1, 0, 4]),
  Object.freeze([9, 8, 7, 6, 5, 4, 3, 2, 1, 0])
]);

const VERHOEFF_P = Object.freeze([
  Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
  Object.freeze([1, 5, 7, 6, 2, 8, 3, 0, 9, 4]),
  Object.freeze([5, 8, 0, 3, 7, 9, 6, 1, 4, 2]),
  Object.freeze([8, 9, 1, 6, 0, 4, 3, 5, 2, 7]),
  Object.freeze([9, 4, 5, 3, 1, 2, 6, 8, 7, 0]),
  Object.freeze([4, 2, 8, 6, 5, 7, 3, 9, 0, 1]),
  Object.freeze([2, 7, 9, 3, 8, 0, 6, 4, 1, 5]),
  Object.freeze([7, 0, 4, 6, 9, 1, 3, 2, 5, 8])
]);

const HETU_CHECK_CHARS = '0123456789ABCDEFHJKLMNPRSTUVWXY';

const SENSITIVE_URL_PARAM_KEYS = Object.freeze(
  new Set([
    'token',
    'access_token',
    'refresh_token',
    'id_token',
    'auth_token',
    'session_token',
    'csrf_token',
    'api_key',
    'apikey',
    'key',
    'secret',
    'client_secret',
    'private_key',
    'password',
    'passwd',
    'pwd',
    'jwt',
    'bearer',
    'code',
    'sig',
    'signature',
    'session',
    'session_id',
    'sessionid',
    'auth',
    'credential',
    'credentials',
    'hetu',
    'iban',
    'ssn',
    'aadhaar',
    'nir',
    'insee',
    'cpf',
    'mynumber',
    'nhs',
    'nhs_number'
  ])
);

function isValidCalendarDate(year, month, day) {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

function passesLuhnChecksum(digits) {
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum > 0 && sum % 10 === 0;
}

function isValidMod97Iban(raw) {
  const compact = raw.replace(/\s+/g, '').toUpperCase();
  if (compact.length < 15 || compact.length > 34) return false;
  const cc = compact.slice(0, 2);
  const expectedLen = IBAN_LENGTHS[cc];
  if (!expectedLen || compact.length !== expectedLen) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      rem = (rem * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      rem = (rem * 100 + (code - 55)) % 97;
    } else {
      return false;
    }
  }
  return rem === 1;
}

function isValidFinnishHetuParts(dd, mm, yy, centuryChar, zzz, checkChar) {
  const c = centuryChar.toUpperCase();
  let century = 0;
  if (c === '+') {
    century = 1800;
  } else if (c === '-' || c === 'U' || c === 'V' || c === 'W' || c === 'X' || c === 'Y') {
    century = 1900;
  } else if (c >= 'A' && c <= 'F') {
    century = 2000;
  } else {
    return false;
  }

  if (!isValidCalendarDate(century + Number(yy), Number(mm), Number(dd))) {
    return false;
  }
  const indiv = Number(zzz);
  if (indiv < 2 || indiv > 999) return false;
  const mod = Number(dd + mm + yy + zzz) % 31;
  return HETU_CHECK_CHARS[mod] === checkChar.toUpperCase();
}

function isValidVerhoeffAadhaar(digits) {
  if (digits.length !== 12) return false;
  const first = digits.charCodeAt(0) - 48;
  if (first < 2 || first > 9) return false;
  let c = 0;
  for (let pos = 0; pos < 12; pos += 1) {
    const d = digits.charCodeAt(11 - pos) - 48;
    if (d < 0 || d > 9) return false;
    c = VERHOEFF_D[c][VERHOEFF_P[pos % 8][d]];
  }
  return c === 0;
}

function isValidSwedishPersonnummer(centuryOpt, yy, mm, dd, xxxx) {
  const month = Number(mm);
  const rawDay = Number(dd);
  const day = rawDay > 60 ? rawDay - 60 : rawDay;
  if (centuryOpt) {
    const fullYear = Number(centuryOpt + yy);
    if (centuryOpt !== '19' && centuryOpt !== '20') return false;
    if (!isValidCalendarDate(fullYear, month, day)) return false;
  } else {
    const yNum = Number(yy);
    if (!isValidCalendarDate(1900 + yNum, month, day) && !isValidCalendarDate(2000 + yNum, month, day)) {
      return false;
    }
  }
  return passesLuhnChecksum(yy + mm + dd + xxxx);
}

function isValidGermanSteuerId(digits) {
  if (digits.length !== 11 || digits.charCodeAt(0) === 48) return false;
  const freq = new Int32Array(10);
  for (let i = 0; i < 10; i += 1) {
    const d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    freq[d] += 1;
    if (
      i >= 2 &&
      digits.charCodeAt(i) === digits.charCodeAt(i - 1) &&
      digits.charCodeAt(i) === digits.charCodeAt(i - 2)
    ) {
      return false;
    }
  }

  let zeros = 0;
  let twos = 0;
  let threes = 0;
  for (let d = 0; d < 10; d += 1) {
    if (freq[d] === 0) zeros += 1;
    else if (freq[d] === 2) twos += 1;
    else if (freq[d] === 3) threes += 1;
    else if (freq[d] > 3) return false;
  }

  const validMultiplicity =
    (zeros === 1 && twos === 1 && threes === 0) ||
    (zeros === 2 && twos === 0 && threes === 1);
  if (!validMultiplicity) return false;

  let product = 10;
  for (let i = 0; i < 10; i += 1) {
    let sum = (digits.charCodeAt(i) - 48 + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  return check === digits.charCodeAt(10) - 48;
}

function isValidFrenchNir(raw) {
  const nir = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}$/.test(nir)) return false;
  const key = Number(nir.slice(13));
  if (key < 1 || key > 97) return false;
  const base = nir.slice(0, 13).replace('2A', '19').replace('2B', '18');
  return 97 - (Number(base) % 97) === key;
}

function isValidBrazilianCpf(raw) {
  const digits = raw.replace(/[.-]/g, '');
  if (digits.length !== 11 || /^(\d)\1{10}$/.test(digits)) return false;
  const calc = (len) => {
    let sum = 0;
    for (let i = 0; i < len; i += 1) {
      sum += (digits.charCodeAt(i) - 48) * (len + 1 - i);
    }
    const rem = (sum * 10) % 11;
    return rem === 10 ? 0 : rem;
  };
  return (
    calc(9) === digits.charCodeAt(9) - 48 &&
    calc(10) === digits.charCodeAt(10) - 48
  );
}

const JP_MYNUMBER_WEIGHTS = Object.freeze([6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]);

function isValidJapaneseMyNumber(raw) {
  const digits = raw.replace(/[\s-]+/g, '');
  if (digits.length !== 12 || /^(\d)\1{11}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 11; i += 1) {
    sum += (digits.charCodeAt(i) - 48) * JP_MYNUMBER_WEIGHTS[i];
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  return digits.charCodeAt(11) - 48 === expected;
}

function isValidUkNhsNumber(raw) {
  const digits = raw.replace(/[\s-]+/g, '');
  if (digits.length !== 10 || /^(\d)\1{9}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i += 1) {
    sum += (digits.charCodeAt(i) - 48) * (10 - i);
  }
  const check = 11 - (sum % 11);
  if (check === 10) return false;
  return digits.charCodeAt(9) - 48 === (check === 11 ? 0 : check);
}

function safePercentDecode(input) {
  const str = String(input ?? '');
  if (!str.includes('%')) return str;
  try {
    return decodeURIComponent(str);
  } catch {
    return str.replace(/%[0-9A-Fa-f]{2}/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

/**
 * Redact live API keys, JWTs, auth credentials, email addresses, and mathematically valid
 * national IDs / financial numbers (ISO 13616 MOD-97 IBAN, Luhn cards, Finnish MOD-31 HETU,
 * Verhoeff Aadhaar, Swedish Personnummer, German Steuer-ID, US SSN) from PDF metadata
 * and vector header/footer text before truncation or embedding.
 *
 * @param {string} text
 * @returns {string}
 */
export function sanitizePdfMetadataText(text) {
  const src = String(text ?? '');
  if (!src) return '';

  /** @type {Array<{ start: number, end: number }>} */
  const spans = [];
  /** @type {Array<{ start: number, end: number }>} */
  const claimedNumericSpans = [];

  const overlapsClaimed = (start, end) => {
    for (let i = 0; i < claimedNumericSpans.length; i += 1) {
      const c = claimedNumericSpans[i];
      if (start < c.end && end > c.start) return true;
    }
    return false;
  };

  // 1. Live secret tokens, JWTs, and Bearer/Basic/Token credentials
  const secretRegexes = [
    /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}\b/g,
    /\bsk-ant-[A-Za-z0-9_-]{12,}\b/g,
    /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b/g,
    /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z_-]{35}\b/g,
    /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]{4,})?/g,
    /\b(?:Bearer|Basic|Token)[ \t]+[A-Za-z0-9._~+/=-]{8,}/gi
  ];

  for (let r = 0; r < secretRegexes.length; r += 1) {
    const rx = secretRegexes[r];
    let m;
    while ((m = rx.exec(src)) !== null) {
      spans.push({ start: m.index, end: m.index + m[0].length });
    }
  }

  // 2. Email addresses (anchored, zero nested quantifiers, skips @2x/@3x Retina asset filenames)
  const emailRx =
    /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;
  let em;
  while ((em = emailRx.exec(src)) !== null) {
    const candidate = em[0];
    const atPos = candidate.indexOf('@');
    const domain = candidate.slice(atPos + 1);
    if (
      !domain.startsWith('-') &&
      !domain.startsWith('.') &&
      !domain.includes('..') &&
      !/^[1-4]x\.(?:png|jpe?g|webp|gif|svg|avif)$/i.test(domain)
    ) {
      spans.push({ start: em.index, end: em.index + candidate.length });
    }
  }

  // 3. ISO 13616 MOD-97 IBANs (spaced or compact; claim all IBAN-shaped spans to block inner-digit false positives)
  const ibanRx =
    /(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?: [A-Za-z0-9]{4}){2,7}(?: [A-Za-z0-9]{1,4})?(?![A-Za-z0-9])|(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])/g;
  let im;
  while ((im = ibanRx.exec(src)) !== null) {
    const start = im.index;
    const end = start + im[0].length;
    claimedNumericSpans.push({ start, end });
    if (isValidMod97Iban(im[0])) {
      spans.push({ start, end });
    }
  }

  // 4. Luhn Payment Cards (13..19 digits, major network prefixes 2..6)
  const cardRx =
    /(?<![0-9A-Za-z-])(?:\d{4}(?: \d{4}){3}(?: \d{1,3})?|\d{4}(?: \d{4}){2} \d{1,3}|\d{4}(?:-\d{4}){3}(?:-\d{1,3})?|\d{4}(?:-\d{4}){2}-\d{1,3}|\d{4}[ -]\d{6}[ -]\d{4,5}|\d{13,19})(?![0-9A-Za-z-])/g;
  let cm;
  while ((cm = cardRx.exec(src)) !== null) {
    const start = cm.index;
    const end = start + cm[0].length;
    if (overlapsClaimed(start, end)) continue;
    const digits = cm[0].replace(/[\s-]+/g, '');
    if (digits.length < 13 || digits.length > 19) continue;
    claimedNumericSpans.push({ start, end });
    const firstDigit = digits.charCodeAt(0) - 48;
    if (firstDigit >= 2 && firstDigit <= 6 && passesLuhnChecksum(digits)) {
      spans.push({ start, end });
    }
  }

  // 5. Finnish Personal Identity Code (HETU, Modulo-31)
  const hetuRx =
    /(?<![0-9A-Za-z])(\d{2})(\d{2})(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9A-Za-z])(?![0-9A-Za-z])/gi;
  let hm;
  while ((hm = hetuRx.exec(src)) !== null) {
    if (isValidFinnishHetuParts(hm[1], hm[2], hm[3], hm[4], hm[5], hm[6])) {
      spans.push({ start: hm.index, end: hm.index + hm[0].length });
    }
  }

  // 6. Indian 12-Digit Aadhaar (Verhoeff Dihedral D5)
  const aadhaarRx =
    /(?<![0-9A-Za-z-])([2-9]\d{3})(?: \d{4} \d{4}|-\d{4}-\d{4}|\d{8})(?![0-9A-Za-z-])/g;
  let am;
  while ((am = aadhaarRx.exec(src)) !== null) {
    const start = am.index;
    const end = start + am[0].length;
    if (overlapsClaimed(start, end)) continue;
    const digits = am[0].replace(/[\s-]+/g, '');
    if (isValidVerhoeffAadhaar(digits)) {
      spans.push({ start, end });
    }
  }

  // 7. Swedish Personnummer (YYMMDD-XXXX / YYYYMMDD-XXXX, Luhn)
  const seRx = /(?<![0-9A-Za-z])(\d{2})?(\d{2})(\d{2})(\d{2})[-+](\d{4})(?![0-9A-Za-z])/g;
  let sm;
  while ((sm = seRx.exec(src)) !== null) {
    const start = sm.index;
    const end = start + sm[0].length;
    if (overlapsClaimed(start, end)) continue;
    if (isValidSwedishPersonnummer(sm[1] || '', sm[2], sm[3], sm[4], sm[5])) {
      spans.push({ start, end });
    }
  }

  // 8. German 11-Digit Steuer-ID (ISO 7064 Mod 11, 10)
  const deRx = /(?<![0-9A-Za-z-])([1-9]\d{10}|[1-9]\d \d{3} \d{3} \d{3})(?![0-9A-Za-z-])/g;
  let dm;
  while ((dm = deRx.exec(src)) !== null) {
    const start = dm.index;
    const end = start + dm[0].length;
    if (overlapsClaimed(start, end)) continue;
    const digits = dm[0].replace(/\s+/g, '');
    if (isValidGermanSteuerId(digits)) {
      spans.push({ start, end });
    }
  }

  // 9. US Social Security Number (AAA-GG-SSSS)
  const ssnRx = /(?<![0-9A-Za-z-])(\d{3})-(\d{2})-(\d{4})(?![0-9A-Za-z-])/g;
  let um;
  while ((um = ssnRx.exec(src)) !== null) {
    const area = Number(um[1]);
    const group = Number(um[2]);
    const serial = Number(um[3]);
    if (area > 0 && area !== 666 && area < 900 && group > 0 && serial > 0) {
      spans.push({ start: um.index, end: um.index + um[0].length });
    }
  }

  // 10. French NIR / INSEE (15 chars, MOD-97 including Corsica 2A/2B)
  const frNirRx =
    /(?<![A-Za-z0-9])(?:[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}|[12] \d{2} (?:0[1-9]|1[0-2]) (?:\d{2}|2[AB]) \d{3} \d{3} \d{2})(?![A-Za-z0-9])/gi;
  let fnm;
  while ((fnm = frNirRx.exec(src)) !== null) {
    const start = fnm.index;
    const end = start + fnm[0].length;
    if (overlapsClaimed(start, end)) continue;
    if (isValidFrenchNir(fnm[0])) {
      spans.push({ start, end });
    }
  }

  // 11. Brazilian CPF (11 digits, Double MOD-11)
  const cpfRx = /(?<![A-Za-z0-9.\-/]|\d[ -])(\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?![A-Za-z0-9]|[.\-/ ]\d)/g;
  let bpm;
  while ((bpm = cpfRx.exec(src)) !== null) {
    const start = bpm.index;
    const end = start + bpm[0].length;
    if (overlapsClaimed(start, end)) continue;
    if (isValidBrazilianCpf(bpm[1])) {
      spans.push({ start, end });
    }
  }

  // 12. Japanese MyNumber (12 digits, Weighted MOD-11; ungrouped requires nearby MyNumber label)
  const jpRx =
    /(?<![A-Za-z]{2}\d{2}[ -])(?<!\d[ -])(?<![A-Za-z0-9-])(\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}|(?<=(?:\bMy[ _-]?Number\b|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7)[^\d\n]{0,24})\d{12})(?![A-Za-z0-9-])(?![ -]\d)/gi;
  let jpm;
  while ((jpm = jpRx.exec(src)) !== null) {
    const start = jpm.index;
    const end = start + jpm[0].length;
    if (overlapsClaimed(start, end)) continue;
    if (isValidJapaneseMyNumber(jpm[1])) {
      spans.push({ start, end });
    }
  }

  // 13. UK NHS Number (10 digits, Weights 10..2 MOD-11; ungrouped requires NHS label)
  const gbNhsRx =
    /(?<![A-Za-z0-9+-])(?<!\d[ -])(\d{3} \d{3} \d{4}|\d{3}-\d{3}-\d{4}|(?<=\bNHS\b[^\d\n]{0,20})\d{10})(?![A-Za-z0-9-])(?![ -]\d)/gi;
  let gbm;
  while ((gbm = gbNhsRx.exec(src)) !== null) {
    const start = gbm.index;
    const end = start + gbm[0].length;
    if (overlapsClaimed(start, end)) continue;
    if (isValidUkNhsNumber(gbm[1])) {
      spans.push({ start, end });
    }
  }

  if (spans.length === 0) return src;

  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged = [spans[0]];
  for (let i = 1; i < spans.length; i += 1) {
    const prev = merged[merged.length - 1];
    const cur = spans[i];
    if (cur.start < prev.end) {
      if (cur.end > prev.end) prev.end = cur.end;
    } else {
      merged.push(cur);
    }
  }

  let out = '';
  let cursor = 0;
  for (let i = 0; i < merged.length; i += 1) {
    const s = merged[i];
    out += src.slice(cursor, s.start) + '[REDACTED]';
    cursor = s.end;
  }
  out += src.slice(cursor);
  return out;
}

function isSensitiveUrlParamName(rawKey) {
  const decoded = safePercentDecode(rawKey).trim().toLowerCase();
  if (!decoded) return false;
  if (SENSITIVE_URL_PARAM_KEYS.has(decoded)) return true;
  const normalized = decoded.replace(/\[[^\]]*\]$/g, '');
  if (SENSITIVE_URL_PARAM_KEYS.has(normalized)) return true;
  const bracketMatch = /\[([^\]]+)\]$/.exec(decoded);
  if (bracketMatch && SENSITIVE_URL_PARAM_KEYS.has(bracketMatch[1])) return true;
  return false;
}

function sanitizeQueryLikePairs(rawPairs, depth = 0) {
  if (!rawPairs) return rawPairs;
  const parts = rawPairs.split('&');
  const scrubbedParts = [];

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      const decoded = safePercentDecode(part);
      const scrubbed = sanitizePdfMetadataText(decoded);
      scrubbedParts.push(scrubbed !== decoded ? scrubbed : part);
      continue;
    }

    const rawKey = part.slice(0, eqIdx);
    const rawVal = part.slice(eqIdx + 1);
    if (isSensitiveUrlParamName(rawKey)) {
      scrubbedParts.push(rawVal.length > 0 ? `${rawKey}=[REDACTED]` : part);
      continue;
    }

    if (!rawVal) {
      scrubbedParts.push(part);
      continue;
    }

    const decodedOnce = safePercentDecode(rawVal.replace(/\+/g, ' '));
    const decodedVal = depth < 2 ? safePercentDecode(decodedOnce) : decodedOnce;
    let scrubbedVal;
    if (depth < 2 && /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(decodedVal)) {
      scrubbedVal = sanitizeSingleUrlToken(decodedVal, depth + 1);
    } else {
      scrubbedVal = sanitizePdfMetadataText(decodedVal);
    }

    scrubbedParts.push(scrubbedVal !== decodedVal ? `${rawKey}=${scrubbedVal}` : part);
  }

  return scrubbedParts.join('&');
}

function sanitizeSingleUrlToken(urlToken, depth = 0) {
  const hashIdx = urlToken.indexOf('#');
  const beforeHash = hashIdx === -1 ? urlToken : urlToken.slice(0, hashIdx);
  const rawFragment = hashIdx === -1 ? '' : urlToken.slice(hashIdx + 1);

  const queryIdx = beforeHash.indexOf('?');
  const beforeQuery = queryIdx === -1 ? beforeHash : beforeHash.slice(0, queryIdx);
  const rawQuery = queryIdx === -1 ? '' : beforeHash.slice(queryIdx + 1);

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/]*)(.*)$/.exec(beforeQuery);
  let rebuiltBase = beforeQuery;

  if (schemeMatch) {
    const scheme = schemeMatch[1];
    let authority = schemeMatch[2];
    const rawPath = schemeMatch[3];

    // Strip username:password@ Basic/userinfo credentials from URL authority
    const atIdx = authority.lastIndexOf('@');
    if (atIdx !== -1) {
      authority = authority.slice(atIdx + 1);
    }

    let rebuiltPath = rawPath;
    if (rawPath) {
      const segs = rawPath.split('/');
      for (let i = 0; i < segs.length; i += 1) {
        if (!segs[i]) continue;
        const decodedSeg = safePercentDecode(segs[i]);
        const scrubbedSeg = sanitizePdfMetadataText(decodedSeg);
        if (scrubbedSeg !== decodedSeg) {
          segs[i] = scrubbedSeg;
        }
      }
      rebuiltPath = segs.join('/');
    }

    rebuiltBase = scheme + authority + rebuiltPath;
  } else {
    const segs = beforeQuery.split('/');
    for (let i = 0; i < segs.length; i += 1) {
      if (!segs[i]) continue;
      const decodedSeg = safePercentDecode(segs[i]);
      const scrubbedSeg = sanitizePdfMetadataText(decodedSeg);
      if (scrubbedSeg !== decodedSeg) {
        segs[i] = scrubbedSeg;
      }
    }
    rebuiltBase = segs.join('/');
  }

  const rebuiltQuery = queryIdx === -1 ? '' : '?' + sanitizeQueryLikePairs(rawQuery, depth);

  let rebuiltFragment = '';
  if (hashIdx !== -1) {
    if (rawFragment.includes('=')) {
      rebuiltFragment = '#' + sanitizeQueryLikePairs(rawFragment, depth);
    } else {
      const decodedFrag = safePercentDecode(rawFragment);
      const scrubbedFrag = sanitizePdfMetadataText(decodedFrag);
      rebuiltFragment = '#' + (scrubbedFrag !== decodedFrag ? scrubbedFrag : rawFragment);
    }
  }

  return rebuiltBase + rebuiltQuery + rebuiltFragment;
}

/**
 * Sanitize a URL (or footer text containing URLs) for safe embedding in PDF headers/footers:
 * strips `username:password@` userinfo, redacts sensitive query and `#fragment` token parameters,
 * and scrubs percent-decoded PII and live API keys in path segments, query values, and fragments
 * while leaving clean URLs such as `https://domscrub.com/docs/` completely unchanged.
 *
 * @param {string} rawUrl
 * @returns {string}
 */
export function sanitizePdfUrl(rawUrl) {
  const src = String(rawUrl ?? '');
  if (!src) return '';

  const trimmed = src.trim();
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/\s/.test(trimmed)) {
    return sanitizeSingleUrlToken(trimmed, 0);
  }

  // Handle mixed strings containing embedded URLs alongside free text
  const withSanitizedUrls = src.replace(
    /[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s"'<>]+/g,
    (match) => sanitizeSingleUrlToken(match, 0)
  );
  return sanitizePdfMetadataText(withSanitizedUrls);
}


/**
 * Convert an ArrayBuffer or Uint8Array view into a Uint8Array without copying when possible.
 *
 * @param {Uint8Array | ArrayBuffer} input
 * @returns {Uint8Array}
 */
function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected image byte data as a Uint8Array or ArrayBuffer.');
}

/**
 * Compress an RGBA pixel buffer into a lossless PDF 1.4 /FlateDecode RGB stream
 * using PNG Up scanline prediction (/Predictor 12, /Colors 3, /BitsPerComponent 8).
 * Uses the built-in Web Streams CompressionStream('deflate') API (zero dependencies,
 * runs identically in modern browsers and Node.js 20+).
 *
 * @param {Uint8Array | Uint8ClampedArray} rgba
 * @param {number} width
 * @param {number} height
 * @returns {Promise<Uint8Array>}
 */
export async function encodeRgbaToFlateRgb(rgba, width, height) {
  const w = Math.floor(Number(width));
  const h = Math.floor(Number(height));
  if (!Number.isFinite(w) || w <= 0 || !Number.isFinite(h) || h <= 0) {
    throw new RangeError('encodeRgbaToFlateRgb requires positive integer width and height.');
  }
  if (!rgba || rgba.length < w * h * 4) {
    throw new RangeError(`encodeRgbaToFlateRgb expected at least ${w * h * 4} RGBA bytes.`);
  }
  if (typeof CompressionStream !== 'function') {
    throw new Error('CompressionStream("deflate") is required for lossless FlateDecode encoding.');
  }

  const rowRgbBytes = w * 3;
  const stride = rowRgbBytes + 1;
  const raw = new Uint8Array(h * stride);
  let prevRgbRow = null;

  for (let y = 0; y < h; y += 1) {
    const outRow = y * stride;
    raw[outRow] = 2; // PNG Up predictor (Predictor 12)
    const rgbaRow = y * w * 4;
    const curRgbRow = new Uint8Array(rowRgbBytes);

    for (let x = 0, src = rgbaRow, dst = 0; x < w; x += 1, src += 4, dst += 3) {
      const a = rgba[src + 3];
      if (a === 255) {
        curRgbRow[dst] = rgba[src];
        curRgbRow[dst + 1] = rgba[src + 1];
        curRgbRow[dst + 2] = rgba[src + 2];
      } else if (a === 0) {
        curRgbRow[dst] = 255;
        curRgbRow[dst + 1] = 255;
        curRgbRow[dst + 2] = 255;
      } else {
        const inv = 255 - a;
        curRgbRow[dst] = Math.round((rgba[src] * a + 255 * inv) / 255);
        curRgbRow[dst + 1] = Math.round((rgba[src + 1] * a + 255 * inv) / 255);
        curRgbRow[dst + 2] = Math.round((rgba[src + 2] * a + 255 * inv) / 255);
      }
    }

    if (prevRgbRow === null) {
      raw.set(curRgbRow, outRow + 1);
    } else {
      for (let i = 0; i < rowRgbBytes; i += 1) {
        raw[outRow + 1 + i] = (curRgbRow[i] - prevRgbRow[i]) & 0xff;
      }
    }
    prevRgbRow = curRgbRow;
  }

  const cs = new CompressionStream('deflate');
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  const readAll = (async () => {
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    const out = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) {
      out.set(c, pos);
      pos += c.length;
    }
    return out;
  })();

  const writeAll = (async () => {
    const CHUNK = 1024 * 1024;
    for (let off = 0; off < raw.length; off += CHUNK) {
      await writer.write(raw.subarray(off, Math.min(raw.length, off + CHUNK)));
    }
    await writer.close();
  })();

  const [compressed] = await Promise.all([readAll, writeAll]);
  return compressed;
}

/**
 * Pure binary JPEG SOF marker parser validating JPEG SOI header, frame dimensions,
 * bit precision, and color component count without requiring Canvas or DOM APIs.
 *
 * Supports baseline DCT (SOF0, 0xFFC0), extended sequential DCT (SOF1, 0xFFC1),
 * and progressive DCT (SOF2, 0xFFC2) streams compatible with PDF /DCTDecode.
 *
 * @param {Uint8Array | ArrayBuffer} jpegBytes
 * @returns {{
 *   width: number,
 *   height: number,
 *   components: 1 | 3 | 4,
 *   bitsPerComponent: number,
 *   colorSpace: 'DeviceGray' | 'DeviceRGB' | 'DeviceCMYK',
 *   progressive: boolean,
 *   sofMarker: number
 * }}
 */
export function parseJpegDimensions(jpegBytes) {
  const bytes = toUint8Array(jpegBytes);
  const len = bytes.length;

  if (len < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw new Error('Invalid JPEG: missing SOI (0xFFD8) marker at byte 0.');
  }

  let offset = 2;
  while (offset < len) {
    if (bytes[offset] !== 0xff) {
      throw new Error(`Invalid JPEG: expected 0xFF marker prefix at byte ${offset}.`);
    }

    while (offset < len && bytes[offset] === 0xff) {
      offset += 1;
    }

    if (offset >= len) {
      throw new Error('Invalid JPEG: unexpected end of stream while reading marker.');
    }

    const marker = bytes[offset];
    offset += 1;

    // Stuffed zero byte inside header region is invalid outside entropy data
    if (marker === 0x00) {
      throw new Error(`Invalid JPEG: unexpected 0xFF00 byte sequence outside scan data at byte ${offset - 2}.`);
    }

    // End of Image or Start of Scan reached before any SOF frame header
    if (marker === 0xd9) {
      throw new Error('Invalid JPEG: reached EOI (0xFFD9) without an SOF frame header.');
    }
    if (marker === 0xda) {
      throw new Error('Invalid JPEG: reached SOS (0xFFDA) before an SOF frame header.');
    }

    // Standalone markers without a 2-byte length field: SOI (0xD8), TEM (0x01), RST0..RST7 (0xD0..0xD7)
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }

    if (offset + 2 > len) {
      throw new Error('Invalid JPEG: truncated segment length field.');
    }

    const segLength = (bytes[offset] << 8) | bytes[offset + 1];
    if (segLength < 2 || offset + segLength > len) {
      throw new Error(`Invalid JPEG: segment length ${segLength} at marker 0xFF${marker.toString(16).toUpperCase()} exceeds buffer bounds.`);
    }

    // Check Start Of Frame markers:
    // 0xC0 = SOF0 (Baseline DCT), 0xC1 = SOF1 (Extended Sequential DCT), 0xC2 = SOF2 (Progressive DCT)
    // Note: 0xC4 is DHT (Huffman table), 0xC8 is JPG reserved, 0xCC is DAC (Arithmetic coding).
    const isDctSof = marker === 0xc0 || marker === 0xc1 || marker === 0xc2;
    const isOtherSof =
      marker === 0xc3 ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);

    if (isOtherSof) {
      throw new Error(
        `Unsupported JPEG encoding (SOF marker 0xFF${marker.toString(16).toUpperCase()}): PDF 1.4 /DCTDecode requires baseline or progressive DCT (SOF0/SOF1/SOF2).`
      );
    }

    if (isDctSof) {
      if (segLength < 8) {
        throw new Error('Invalid JPEG: SOF segment too short to contain dimensions.');
      }

      const bitsPerComponent = bytes[offset + 2];
      const height = (bytes[offset + 3] << 8) | bytes[offset + 4];
      const width = (bytes[offset + 5] << 8) | bytes[offset + 6];
      const components = bytes[offset + 7];

      if (width <= 0 || height <= 0) {
        throw new Error(`Invalid JPEG: non-positive dimensions (${width}x${height}) in SOF header.`);
      }
      if (bitsPerComponent !== 8 && bitsPerComponent !== 12 && bitsPerComponent !== 16) {
        throw new Error(`Invalid JPEG: unsupported bit precision ${bitsPerComponent} in SOF header.`);
      }
      if (components !== 1 && components !== 3 && components !== 4) {
        throw new Error(`Invalid JPEG: unsupported color component count ${components} (expected 1, 3, or 4).`);
      }
      if (segLength < 8 + components * 3) {
        throw new Error('Invalid JPEG: SOF segment truncated before component descriptors.');
      }

      const colorSpace =
        components === 1 ? 'DeviceGray' : components === 3 ? 'DeviceRGB' : 'DeviceCMYK';

      return {
        width,
        height,
        components: /** @type {1 | 3 | 4} */ (components),
        bitsPerComponent,
        colorSpace,
        progressive: marker === 0xc2,
        sofMarker: marker
      };
    }

    offset += segLength;
  }

  throw new Error('Invalid JPEG: stream ended without an SOF0/SOF2 frame header.');
}

/**
 * Compute uniform fixed-height slices (with optional orphan-tail absorption).
 *
 * @param {number} height
 * @param {number} targetSliceHeight
 * @param {number} [orphanThresholdRatio=0.04]
 * @returns {Array<{ index: number, startY: number, endY: number, height: number }>}
 */
export function computeFixedPageSlices(height, targetSliceHeight, orphanThresholdRatio = 0.04) {
  const totalHeight = Math.floor(Number(height));
  const nominal = Math.floor(Number(targetSliceHeight));
  if (!Number.isFinite(totalHeight) || totalHeight <= 0) {
    throw new RangeError('computeFixedPageSlices requires a positive image height.');
  }
  if (!Number.isFinite(nominal) || nominal <= 0) {
    throw new RangeError('computeFixedPageSlices requires a positive targetSliceHeight.');
  }

  const rawOrphan = Number(orphanThresholdRatio ?? 0.04);
  const orphanRatio = Math.max(0, Number.isFinite(rawOrphan) ? rawOrphan : 0.04);
  const maxAbsorbHeight = Math.round(nominal * (1 + orphanRatio));
  const slices = [];
  let cursorY = 0;

  while (cursorY < totalHeight) {
    if (totalHeight - cursorY <= maxAbsorbHeight) {
      slices.push({
        index: slices.length,
        startY: cursorY,
        endY: totalHeight,
        height: totalHeight - cursorY
      });
      break;
    }
    const endY = Math.min(totalHeight, cursorY + nominal);
    slices.push({
      index: slices.length,
      startY: cursorY,
      endY,
      height: endY - cursorY
    });
    cursorY = endY;
  }

  return slices;
}

/**
 * Scan horizontal pixel-row luminance variance around candidate page breaks,
 * combining row uniformity, vertical neighbor margin stability, distance penalty,
 * and <= 4% orphan-tail absorption so multi-page screenshots and canvases never
 * slice lines of text or table rows horizontally.
 *
 * Accepts an options object `{ width, height, targetSliceHeight, searchWindowRatio, getRgbaRow, orphanThresholdRatio }`
 * (or `{ rgba, ... }` if passing a contiguous RGBA buffer directly).
 *
 * @param {{
 *   width: number,
 *   height: number,
 *   targetSliceHeight: number,
 *   searchWindowRatio?: number,
 *   getRgbaRow?: (y: number) => Uint8Array | Uint8ClampedArray | number[],
 *   rgba?: Uint8Array | Uint8ClampedArray,
 *   orphanThresholdRatio?: number,
 *   varianceThreshold?: number,
 *   sampleColumns?: number
 * } | Uint8Array | Uint8ClampedArray} optionsOrRgba
 * @param {number} [legacyWidth]
 * @param {number} [legacyHeight]
 * @param {number} [legacyTargetSliceHeight]
 * @param {{ searchWindowRatio?: number, searchBandRatio?: number, orphanThresholdRatio?: number, varianceThreshold?: number }} [legacyOpts]
 * @returns {Array<{ index: number, startY: number, endY: number, height: number }>}
 */
export function computeSmartPageSlices(
  optionsOrRgba,
  legacyWidth,
  legacyHeight,
  legacyTargetSliceHeight,
  legacyOpts
) {
  /** @type {any} */
  const opts = ArrayBuffer.isView(optionsOrRgba)
    ? {
        rgba: optionsOrRgba,
        width: legacyWidth,
        height: legacyHeight,
        targetSliceHeight: legacyTargetSliceHeight,
        ...(legacyOpts || {})
      }
    : optionsOrRgba || {};

  const width = Math.floor(Number(opts.width));
  const height = Math.floor(Number(opts.height));
  const nominal = Math.floor(Number(opts.targetSliceHeight));

  if (!Number.isFinite(width) || width <= 0) {
    throw new RangeError('computeSmartPageSlices requires a positive integer width.');
  }
  if (!Number.isFinite(height) || height <= 0) {
    throw new RangeError('computeSmartPageSlices requires a positive integer height.');
  }
  if (!Number.isFinite(nominal) || nominal <= 0) {
    throw new RangeError('computeSmartPageSlices requires a positive targetSliceHeight.');
  }

  const getRgbaRow =
    typeof opts.getRgbaRow === 'function'
      ? opts.getRgbaRow
      : opts.rgba
        ? (y) => {
            const start = y * width * 4;
            return opts.rgba.subarray(start, start + width * 4);
          }
        : null;

  if (!getRgbaRow) {
    throw new TypeError('computeSmartPageSlices requires either a getRgbaRow(y) callback or an rgba buffer.');
  }

  const rawSearchWindow = Number(opts.searchWindowRatio ?? opts.searchBandRatio ?? 0.14);
  const searchWindowRatio = Math.max(
    0.01,
    Math.min(0.45, Number.isFinite(rawSearchWindow) ? rawSearchWindow : 0.14)
  );
  const rawOrphan = Number(opts.orphanThresholdRatio ?? 0.04);
  const orphanThresholdRatio = Math.max(0, Number.isFinite(rawOrphan) ? rawOrphan : 0.04);
  const rawVariance = Number(opts.varianceThreshold ?? 12);
  const varianceThreshold = Math.max(0.5, Number.isFinite(rawVariance) ? rawVariance : 12);
  const rawCols = Number(opts.sampleColumns ?? 320);
  const sampleColumns = Math.max(32, Math.floor(Number.isFinite(rawCols) ? rawCols : 320));
  const stepX = width <= sampleColumns ? 1 : Math.max(1, Math.floor(width / sampleColumns));

  const orphanExtraMax = Math.round(nominal * orphanThresholdRatio);
  const maxFinalSlice = nominal + orphanExtraMax;

  if (height <= maxFinalSlice) {
    return [{ index: 0, startY: 0, endY: height, height }];
  }

  // Lazy per-row metrics cache so neighbor lookups never evaluate getRgbaRow(y) twice
  const rowMetricsCache = new Map();

  /**
   * Compute horizontal luminance standard deviation, color deviation, and mean luminance for row y.
   * @param {number} y
   * @returns {{ noise: number, meanL: number }}
   */
  const getRowMetrics = (y) => {
    const clampedY = Math.max(0, Math.min(height - 1, y));
    const cached = rowMetricsCache.get(clampedY);
    if (cached !== undefined) {
      return cached;
    }

    const row = getRgbaRow(clampedY);
    if (!row || row.length < width * 4) {
      throw new RangeError(`getRgbaRow(${clampedY}) must return at least ${width * 4} RGBA bytes.`);
    }

    let sumR = 0;
    let sumG = 0;
    let sumB = 0;
    let sumL = 0;
    let count = 0;
    const neighborDiffs = [];
    let prevR = 0;
    let prevG = 0;
    let prevB = 0;

    for (let x = 0; x < width; x += stepX) {
      const idx = x * 4;
      const alpha = row[idx + 3] / 255;
      const inv = 255 * (1 - alpha);
      const r = row[idx] * alpha + inv;
      const g = row[idx + 1] * alpha + inv;
      const b = row[idx + 2] * alpha + inv;
      const lum = 0.299 * r + 0.587 * g + 0.114 * b;

      if (count > 0) {
        neighborDiffs.push((Math.abs(r - prevR) + Math.abs(g - prevG) + Math.abs(b - prevB)) / 3);
      }
      prevR = r;
      prevG = g;
      prevB = b;

      sumR += r;
      sumG += g;
      sumB += b;
      sumL += lum;
      count += 1;
    }

    const meanR = sumR / count;
    const meanG = sumG / count;
    const meanB = sumB / count;
    const meanL = sumL / count;

    let sqLumSum = 0;
    let absColorSum = 0;

    for (let x = 0; x < width; x += stepX) {
      const idx = x * 4;
      const alpha = row[idx + 3] / 255;
      const inv = 255 * (1 - alpha);
      const r = row[idx] * alpha + inv;
      const g = row[idx + 1] * alpha + inv;
      const b = row[idx + 2] * alpha + inv;
      const lum = 0.299 * r + 0.587 * g + 0.114 * b;
      const dl = lum - meanL;

      sqLumSum += dl * dl;
      absColorSum += Math.abs(r - meanR) + Math.abs(g - meanG) + Math.abs(b - meanB);
    }

    const stdLum = Math.sqrt(sqLumSum / count);
    const madRgb = absColorSum / (count * 3);
    const globalNoise = Math.max(stdLum, madRgb);

    // Trimmed horizontal neighbor-delta RMS: drops up to 6 sharp vertical sidebar/pane border
    // transitions so 2-pane and 3-pane dark/light layouts find clean paragraph gaps while still
    // rejecting even short 1-word code or text lines.
    let trimmedNeighborRms = globalNoise;
    if (neighborDiffs.length > 0) {
      const dropCount = neighborDiffs.length > 48 ? 6 : neighborDiffs.length > 16 ? 4 : 0;
      if (dropCount > 0) {
        neighborDiffs.sort((a, b) => a - b);
      }
      const usable = Math.max(1, neighborDiffs.length - dropCount);
      let sqNeighborSum = 0;
      for (let i = 0; i < usable; i += 1) {
        const d = neighborDiffs[i];
        sqNeighborSum += d * d;
      }
      trimmedNeighborRms = Math.sqrt(sqNeighborSum / usable);
    }

    const metrics = {
      noise: Math.min(globalNoise, trimmedNeighborRms),
      meanL
    };

    rowMetricsCache.set(clampedY, metrics);
    return metrics;
  };

  const minSlicePx = Math.max(4, Math.floor(nominal * 0.35));
  const slices = [];
  let cursorY = 0;

  while (cursorY < height) {
    const remaining = height - cursorY;
    if (remaining <= maxFinalSlice) {
      slices.push({
        index: slices.length,
        startY: cursorY,
        endY: height,
        height: remaining
      });
      break;
    }

    const nominalEnd = cursorY + nominal;
    const searchSpan = Math.max(2, Math.min(Math.floor(nominal * searchWindowRatio), nominal - minSlicePx));
    const minSearchY = Math.max(cursorY + minSlicePx, nominalEnd - searchSpan);

    let bestY = nominalEnd;
    let bestScore = Infinity;
    let foundCleanRow = false;

    const maxDownwardY = Math.min(height - 1, nominalEnd + Math.max(2, Math.floor(searchSpan * 0.4)));
    const scanLow = Math.max(0, minSearchY - 12);
    const scanHigh = Math.min(height - 1, maxDownwardY + 12);

    // Classify uniform gap rows across the local search neighborhood (excluding 1px horizontal divider rules)
    const cleanFlags = new Uint8Array(scanHigh - scanLow + 1);
    for (let y = scanLow; y <= scanHigh; y += 1) {
      const cur = getRowMetrics(y);
      if (cur.noise <= varianceThreshold) {
        const prevDiff = y > 0 ? Math.abs(cur.meanL - getRowMetrics(y - 1).meanL) : 0;
        const nextDiff = y + 1 < height ? Math.abs(cur.meanL - getRowMetrics(y + 1).meanL) : 0;
        const isolatedHorizontalRule =
          prevDiff > varianceThreshold * 2 && nextDiff > varianceThreshold * 2;
        if (!isolatedHorizontalRule) {
          cleanFlags[y - scanLow] = 1;
        }
      }
    }

    // Precompute contiguous clean gap [runStart, runEnd] for each clean row in the neighborhood
    const gapHeightAt = new Int32Array(scanHigh - scanLow + 1);
    const edgeClearanceAt = new Int32Array(scanHigh - scanLow + 1);
    let idx = 0;
    while (idx < cleanFlags.length) {
      if (cleanFlags[idx] === 0) {
        idx += 1;
        continue;
      }
      let endIdx = idx;
      while (endIdx + 1 < cleanFlags.length && cleanFlags[endIdx + 1] === 1) {
        endIdx += 1;
      }
      const runLen = endIdx - idx + 1;
      for (let k = idx; k <= endIdx; k += 1) {
        gapHeightAt[k] = runLen;
        edgeClearanceAt[k] = Math.min(k - idx, endIdx - k);
      }
      idx = endIdx + 1;
    }

    const evaluateCandidate = (y) => {
      const cur = getRowMetrics(y);
      const prev = getRowMetrics(y - 1);
      const next = getRowMetrics(y + 1);
      const localIdx = y - scanLow;
      const isClean = cleanFlags[localIdx] === 1;
      const gapH = gapHeightAt[localIdx];
      const clearance = edgeClearanceAt[localIdx];

      // Penalize rows touching text ascenders/descenders, sitting on 1px divider borders, or cramped < 6px cracks
      const neighborNoise = 0.25 * (prev.noise + next.noise);
      const verticalEdge = 0.15 * (Math.abs(cur.meanL - prev.meanL) + Math.abs(cur.meanL - next.meanL));
      const crampedPenalty = isClean && gapH < 6 ? (6 - gapH) * 1.4 : 0;
      const edgePenalty = isClean && gapH >= 3 && clearance === 0 ? 2.0 : 0;
      const distanceRatio = Math.abs(nominalEnd - y) / Math.max(1, searchSpan);
      const distancePenalty = distanceRatio * 3.0;
      const totalScore =
        cur.noise + neighborNoise + verticalEdge + crampedPenalty + edgePenalty + distancePenalty;

      return { isClean, totalScore };
    };

    // Primary pass: scan upward from nominalEnd so pages maintain uniform width and scale
    for (let y = nominalEnd; y >= minSearchY; y -= 1) {
      const { isClean, totalScore } = evaluateCandidate(y);

      if (isClean) {
        if (!foundCleanRow || totalScore < bestScore) {
          foundCleanRow = true;
          bestScore = totalScore;
          bestY = y;
        }
      } else if (!foundCleanRow && totalScore < bestScore) {
        bestScore = totalScore;
        bestY = y;
      }
    }

    // Fallback pass: if a tall unbreakable block covers the entire upward window, check a small window just below nominalEnd
    if (!foundCleanRow) {
      for (let y = nominalEnd + 1; y <= maxDownwardY; y += 1) {
        const { isClean, totalScore } = evaluateCandidate(y);
        if (isClean) {
          if (!foundCleanRow || totalScore < bestScore) {
            foundCleanRow = true;
            bestScore = totalScore;
            bestY = y;
          }
        }
      }
    }

    // Absorb tiny <= orphanThresholdRatio leftover sliver if bestY landed within 4% of document bottom
    if (height - bestY <= orphanExtraMax) {
      slices.push({
        index: slices.length,
        startY: cursorY,
        endY: height,
        height: height - cursorY
      });
      break;
    }

    slices.push({
      index: slices.length,
      startY: cursorY,
      endY: bestY,
      height: bestY - cursorY
    });
    cursorY = bestY;
  }

  return slices;
}

/**
 * Resolve a Date or timestamp input into a guaranteed valid Date instance,
 * falling back to the current UTC clock when NaN or an invalid Date is supplied.
 *
 * @param {unknown} [value]
 * @returns {Date}
 */
function resolveValidDate(value) {
  if (value === undefined || value === null) {
    return new Date();
  }
  try {
    const d = value instanceof Date ? value : new Date(/** @type {any} */ (value));
    return Number.isFinite(d.getTime()) ? d : new Date();
  } catch {
    return new Date();
  }
}

/**
 * Validate and resolve page margin in PostScript points.
 *
 * @param {unknown} rawMargin
 * @param {number} defaultPt
 * @returns {number}
 */
function resolveMarginPt(rawMargin, defaultPt) {
  if (rawMargin === undefined || rawMargin === null) {
    return defaultPt;
  }
  const marginPt = Number(rawMargin);
  if (!Number.isFinite(marginPt) || marginPt < 0) {
    throw new RangeError('marginPt must be a finite non-negative number.');
  }
  return marginPt;
}

/**
 * Format a UTC timestamp or Date object into a concise human-readable UTC label for page footers.
 *
 * @param {number | Date} [value]
 * @returns {string}
 */
function formatUtcFooterDate(value) {
  const d = resolveValidDate(value);
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`
  );
}

/**
 * Format a UTC timestamp or Date object as a PDF 1.4 date string (D:YYYYMMDDHHmmSSZ).
 *
 * @param {number | Date} [value]
 * @returns {string}
 */
function formatPdfCreationDate(value) {
  const d = resolveValidDate(value);
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  );
}

/**
 * Truncate long header or footer strings cleanly to prevent horizontal overflow.
 *
 * @param {string} text
 * @param {number} maxChars
 * @returns {string}
 */
function truncateLabel(text, maxChars) {
  const clean = String(text || '').trim();
  if (clean.length <= maxChars) return clean;
  return clean.slice(0, Math.max(1, maxChars - 3)) + '...';
}

/**
 * Estimate how many PDF pages an image or canvas of (width x height) will produce
 * for the selected paper size, orientation, and margin options.
 *
 * @param {number} imgWidth
 * @param {number} imgHeight
 * @param {{
 *   paper?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   layout?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   orientation?: 'portrait' | 'landscape',
 *   marginPt?: number,
 *   headerFooter?: boolean,
 *   includeHeaderFooter?: boolean,
 *   orphanThresholdRatio?: number
 * }} [options]
 * @returns {number}
 */
export function estimatePdfPageCount(imgWidth, imgHeight, options = {}) {
  const width = Number(imgWidth);
  const height = Number(imgHeight);
  if (!Number.isFinite(width) || width <= 0 || !Number.isFinite(height) || height <= 0) {
    throw new RangeError('estimatePdfPageCount requires positive imgWidth and imgHeight.');
  }

  const resolved = resolvePaperSize(
    options.paper || options.layout || 'a4',
    options.orientation || 'portrait'
  );
  if (resolved.continuous) {
    return 1;
  }

  const marginPt = resolveMarginPt(options.marginPt, 24);
  const showHF = Boolean(
    options.headerFooter ?? options.includeHeaderFooter ?? Boolean(options.url)
  );
  const topPad = Math.max(marginPt, showHF ? 26 : 0);
  const bottomPad = Math.max(marginPt, showHF ? 24 : 0);

  const contentW = Math.max(40, resolved.widthPt - marginPt * 2);
  const contentH = Math.max(40, resolved.heightPt - topPad - bottomPad);
  const pxPerPt = width / contentW;
  const targetSliceHeight = Math.max(8, Math.floor(contentH * pxPerPt));
  const rawOrphan = Number(options.orphanThresholdRatio ?? 0.04);
  const orphanRatio = Math.max(0, Number.isFinite(rawOrphan) ? rawOrphan : 0.04);

  return computeFixedPageSlices(height, targetSliceHeight, orphanRatio).length;
}

/**
 * Normalize a page input entry (either a raw JPEG Uint8Array or a page descriptor object)
 * into a fully resolved PDF page geometry and image specification.
 *
 * @param {Uint8Array | ArrayBuffer | {
 *   jpegBytes: Uint8Array | ArrayBuffer,
 *   imgWidth?: number,
 *   imgHeight?: number,
 *   pageWidthPt?: number,
 *   pageHeightPt?: number,
 *   drawX?: number,
 *   drawY?: number,
 *   drawW?: number,
 *   drawH?: number,
 *   headerText?: string,
 *   footerLeft?: string,
 *   footerRight?: string
 * }} entry
 * @param {number} pageIndex
 * @param {number} pageCount
 * @param {{
 *   paper?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   layout?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   orientation?: 'portrait' | 'landscape',
 *   marginPt?: number,
 *   headerFooter?: boolean,
 *   includeHeaderFooter?: boolean,
 *   title?: string,
 *   url?: string,
 *   createdAt?: number | Date
 * }} options
 */
function normalizePageSpec(entry, pageIndex, pageCount, options) {
  const isRawBuffer = entry instanceof Uint8Array || entry instanceof ArrayBuffer || ArrayBuffer.isView(entry);
  /** @type {any} */
  const item = isRawBuffer ? { jpegBytes: entry } : entry;

  if (!item || (!item.jpegBytes && !item.imageBytes)) {
    throw new TypeError(`Page ${pageIndex + 1} is missing imageBytes or jpegBytes.`);
  }

  const isFlate =
    item.filter === 'FlateDecode' ||
    (Boolean(item.imageBytes) && !item.jpegBytes && item.filter !== 'DCTDecode');

  let imageBytes;
  let filter;
  let predictor = 0;
  let imgWidth;
  let imgHeight;
  let colorSpace;
  let bitsPerComponent;

  if (isFlate) {
    imageBytes = toUint8Array(item.imageBytes);
    filter = 'FlateDecode';
    predictor = item.predictor !== undefined ? Math.floor(Number(item.predictor) || 0) : 0;
    imgWidth = Math.round(Number(item.imgWidth));
    imgHeight = Math.round(Number(item.imgHeight));
    if (!Number.isFinite(imgWidth) || imgWidth <= 0 || !Number.isFinite(imgHeight) || imgHeight <= 0) {
      throw new RangeError(
        `Page ${pageIndex + 1} with FlateDecode requires positive imgWidth and imgHeight.`
      );
    }
    colorSpace = item.colorSpace || 'DeviceRGB';
    bitsPerComponent = Math.round(Number(item.bitsPerComponent ?? 8));
  } else {
    imageBytes = toUint8Array(item.jpegBytes || item.imageBytes);
    const parsed = parseJpegDimensions(imageBytes);
    filter = 'DCTDecode';
    imgWidth = Math.round(Number(item.imgWidth ?? parsed.width));
    imgHeight = Math.round(Number(item.imgHeight ?? parsed.height));
    if (!Number.isFinite(imgWidth) || imgWidth <= 0 || !Number.isFinite(imgHeight) || imgHeight <= 0) {
      throw new RangeError(`Page ${pageIndex + 1} has invalid image dimensions.`);
    }
    colorSpace = parsed.colorSpace;
    bitsPerComponent = parsed.bitsPerComponent;
  }

  const showHF = Boolean(
    options.headerFooter ?? options.includeHeaderFooter ?? Boolean(options.url)
  );
  const shouldSanitize = options.sanitizeMetadata !== false;
  const footerDate = formatUtcFooterDate(options.createdAt);

  const safeOptionTitle =
    options.title !== undefined
      ? shouldSanitize
        ? sanitizePdfMetadataText(options.title)
        : String(options.title)
      : '';
  const safeOptionUrl =
    options.url !== undefined
      ? shouldSanitize
        ? sanitizePdfUrl(options.url)
        : String(options.url)
      : '';

  const headerText =
    item.headerText !== undefined
      ? shouldSanitize
        ? sanitizePdfMetadataText(String(item.headerText || ''))
        : String(item.headerText || '')
      : showHF && safeOptionTitle
        ? truncateLabel(safeOptionTitle, 84)
        : '';

  const footerLeft =
    item.footerLeft !== undefined
      ? shouldSanitize
        ? sanitizePdfUrl(String(item.footerLeft || ''))
        : String(item.footerLeft || '')
      : showHF
        ? truncateLabel(safeOptionUrl || footerDate, 72)
        : '';

  const footerRight =
    item.footerRight !== undefined
      ? shouldSanitize
        ? sanitizePdfMetadataText(String(item.footerRight || ''))
        : String(item.footerRight || '')
      : showHF
        ? pageCount > 1
          ? `Page ${pageIndex + 1} of ${pageCount}  |  ${footerDate}`
          : footerDate
        : '';

  const hasAnyExplicitGeometry =
    item.pageWidthPt !== undefined ||
    item.pageHeightPt !== undefined ||
    item.drawW !== undefined ||
    item.drawH !== undefined ||
    item.drawX !== undefined ||
    item.drawY !== undefined;

  if (hasAnyExplicitGeometry) {
    const rawPageW = Number(item.pageWidthPt);
    const rawPageH = Number(item.pageHeightPt);
    const rawDrawX = Number(item.drawX ?? 0);
    const rawDrawY = Number(item.drawY ?? 0);
    const rawDrawW = Number(item.drawW);
    const rawDrawH = Number(item.drawH);

    if (!Number.isFinite(rawPageW) || rawPageW <= 0 || !Number.isFinite(rawPageH) || rawPageH <= 0) {
      throw new RangeError(
        `Page ${pageIndex + 1} explicit pageWidthPt and pageHeightPt must be finite positive numbers.`
      );
    }
    if (!Number.isFinite(rawDrawW) || rawDrawW <= 0 || !Number.isFinite(rawDrawH) || rawDrawH <= 0) {
      throw new RangeError(
        `Page ${pageIndex + 1} explicit drawW and drawH must be finite positive numbers.`
      );
    }
    if (!Number.isFinite(rawDrawX) || !Number.isFinite(rawDrawY)) {
      throw new RangeError(
        `Page ${pageIndex + 1} explicit drawX and drawY must be finite numbers.`
      );
    }

    const pageWidthPt = Math.min(MAX_PDF_PAGE_PT, Math.max(18, rawPageW));
    const pageHeightPt = Math.min(MAX_PDF_PAGE_PT, Math.max(18, rawPageH));
    return {
      imageBytes,
      filter,
      predictor,
      imgWidth,
      imgHeight,
      colorSpace,
      bitsPerComponent,
      pageWidthPt,
      pageHeightPt,
      drawX: rawDrawX,
      drawY: rawDrawY,
      drawW: rawDrawW,
      drawH: rawDrawH,
      headerText,
      footerLeft,
      footerRight
    };
  }

  const resolved = resolvePaperSize(
    options.paper || options.layout || 'a4',
    options.orientation || 'portrait'
  );

  if (resolved.continuous) {
    const marginPt = resolveMarginPt(options.marginPt, 0);
    const topPad = Math.max(marginPt, showHF || headerText ? 24 : 0);
    const bottomPad = Math.max(marginPt, showHF || footerLeft || footerRight ? 22 : 0);

    let drawW = Math.max(40, resolved.widthPt - marginPt * 2);
    let drawH = (imgHeight / imgWidth) * drawW;

    const maxDrawH = MAX_PDF_PAGE_PT - topPad - bottomPad;
    if (drawH > maxDrawH) {
      const shrink = maxDrawH / drawH;
      drawH = maxDrawH;
      drawW *= shrink;
    }

    const pageWidthPt = Math.min(MAX_PDF_PAGE_PT, drawW + marginPt * 2);
    const pageHeightPt = Math.min(MAX_PDF_PAGE_PT, drawH + topPad + bottomPad);

    return {
      imageBytes,
      filter,
      predictor,
      imgWidth,
      imgHeight,
      colorSpace,
      bitsPerComponent,
      pageWidthPt,
      pageHeightPt,
      drawX: marginPt,
      drawY: bottomPad,
      drawW,
      drawH,
      headerText,
      footerLeft,
      footerRight
    };
  }

  const marginPt = resolveMarginPt(options.marginPt, 24);
  const topPad = Math.max(marginPt, showHF || headerText ? 26 : 0);
  const bottomPad = Math.max(marginPt, showHF || footerLeft || footerRight ? 24 : 0);
  const contentW = Math.max(40, resolved.widthPt - marginPt * 2);
  const contentH = Math.max(40, resolved.heightPt - topPad - bottomPad);

  const rawDrawH = (imgHeight / imgWidth) * contentW;
  const fitScale = rawDrawH > contentH ? contentH / rawDrawH : 1;
  const drawW = contentW * fitScale;
  const drawH = rawDrawH * fitScale;
  const drawX = marginPt + (contentW - drawW) / 2;
  const drawY = resolved.heightPt - topPad - drawH;

  return {
    imageBytes,
    filter,
    predictor,
    imgWidth,
    imgHeight,
    colorSpace,
    bitsPerComponent,
    pageWidthPt: resolved.widthPt,
    pageHeightPt: resolved.heightPt,
    drawX,
    drawY,
    drawW,
    drawH,
    headerText,
    footerLeft,
    footerRight
  };
}

/**
 * Build a spec-compliant binary PDF 1.4 document from one or more JPEG-encoded page images.
 * Runs identically in modern browsers, Web Workers, Deno, Bun, and Node.js 20+.
 *
 * Features:
 * - Binary %PDF-1.4 header + high-bit binary comment marker
 * - Direct /DCTDecode JPEG Image XObjects (zero pixel re-compression inside PDF)
 * - Vector Type1 Helvetica (/WinAnsiEncoding) header and footer text blocks
 * - Exact byte-offset 20-byte xref table entries and trailer
 *
 * @param {Array<Uint8Array | ArrayBuffer | {
 *   jpegBytes: Uint8Array | ArrayBuffer,
 *   imgWidth?: number,
 *   imgHeight?: number,
 *   pageWidthPt?: number,
 *   pageHeightPt?: number,
 *   drawX?: number,
 *   drawY?: number,
 *   drawW?: number,
 *   drawH?: number,
 *   headerText?: string,
 *   footerLeft?: string,
 *   footerRight?: string
 * }>} pages
 * @param {{
 *   paper?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   layout?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   orientation?: 'portrait' | 'landscape',
 *   marginPt?: number,
 *   headerFooter?: boolean,
 *   includeHeaderFooter?: boolean,
 *   title?: string,
 *   url?: string,
 *   creator?: string,
 *   producer?: string,
 *   createdAt?: number | Date
 * }} [options]
 * @returns {Uint8Array}
 */
export function buildPdfFromImages(pages, options = {}) {
  if (!Array.isArray(pages) || pages.length === 0) {
    throw new Error('Cannot build PDF: pages must be a non-empty array of image slices.');
  }

  const normalizedPages = pages.map((entry, idx) =>
    normalizePageSpec(entry, idx, pages.length, options)
  );

  /** @type {Uint8Array[]} */
  const chunks = [];
  let byteOffset = 0;

  /**
   * Append raw bytes and advance exact byte offset counter.
   * @param {Uint8Array} bytes
   */
  const pushBytes = (bytes) => {
    chunks.push(bytes);
    byteOffset += bytes.length;
  };

  /**
   * Append 1-byte ASCII/Latin-1 PDF syntax string with exact 1:1 byte accounting.
   * @param {string} str
   */
  const pushAscii = (str) => {
    const buf = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i += 1) {
      buf[i] = str.charCodeAt(i) & 0xff;
    }
    pushBytes(buf);
  };

  // PDF 1.4 file header + 4-byte high-bit binary comment recommended by PDF 1.4 spec Section 3.4.1
  pushAscii('%PDF-1.4\n');
  pushBytes(new Uint8Array([0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  // Deterministic PDF indirect object numbering:
  // 1: Catalog
  // 2: Pages root
  // 3: Font (Helvetica, WinAnsiEncoding)
  // 4: Document Info dictionary
  // Per page i (0 .. N-1):
  //   5 + i * 3: Image XObject (/DCTDecode)
  //   6 + i * 3: Page Content Stream
  //   7 + i * 3: Page Dictionary
  const totalObjects = 4 + normalizedPages.length * 3;
  const offsets = new Array(totalObjects + 1).fill(0);

  const startObj = (id) => {
    offsets[id] = byteOffset;
    pushAscii(`${id} 0 obj\n`);
  };

  const endObj = () => {
    pushAscii('endobj\n');
  };

  // Object 1: Document Catalog
  startObj(1);
  pushAscii('<< /Type /Catalog /Pages 2 0 R >>\n');
  endObj();

  // Object 2: Page Tree Root
  const pageObjIds = normalizedPages.map((_, i) => 7 + i * 3);
  startObj(2);
  pushAscii(
    `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${normalizedPages.length} >>\n`
  );
  endObj();

  // Object 3: Built-in Type1 Helvetica Font
  startObj(3);
  pushAscii(
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\n'
  );
  endObj();

  // Object 4: Document Metadata Dictionary
  const shouldSanitizeMeta = options.sanitizeMetadata !== false;
  const pdfDate = formatPdfCreationDate(options.createdAt);
  const rawTitle = options.title || 'Smart Canvas PDF Document';
  const rawCreator = options.creator || 'smart-canvas-pdf';
  const rawProducer = options.producer || 'smart-canvas-pdf (PDF 1.4)';
  const titleStr = escapePdfString(
    shouldSanitizeMeta ? sanitizePdfMetadataText(rawTitle) : rawTitle
  );
  const creatorStr = escapePdfString(
    shouldSanitizeMeta ? sanitizePdfMetadataText(rawCreator) : rawCreator
  );
  const producerStr = escapePdfString(
    shouldSanitizeMeta ? sanitizePdfMetadataText(rawProducer) : rawProducer
  );

  startObj(4);
  pushAscii(
    `<< /Title (${titleStr}) /Creator (${creatorStr}) /Producer (${producerStr}) /CreationDate (${pdfDate}) >>\n`
  );
  endObj();

  // Per-page objects
  for (let i = 0; i < normalizedPages.length; i += 1) {
    const p = normalizedPages[i];
    const imgObjId = 5 + i * 3;
    const contentObjId = imgObjId + 1;
    const pageObjId = imgObjId + 2;

    // Image XObject
    const colors = p.colorSpace === 'DeviceGray' ? 1 : p.colorSpace === 'DeviceCMYK' ? 4 : 3;
    const decodeParms =
      p.filter === 'FlateDecode' && p.predictor > 1
        ? ` /DecodeParms << /Predictor ${p.predictor} /Colors ${colors} /BitsPerComponent ${p.bitsPerComponent} /Columns ${p.imgWidth} >>`
        : '';
    startObj(imgObjId);
    pushAscii(
      `<< /Type /XObject /Subtype /Image /Width ${p.imgWidth} /Height ${p.imgHeight} ` +
        `/ColorSpace /${p.colorSpace} /BitsPerComponent ${p.bitsPerComponent} ` +
        `/Filter /${p.filter}${decodeParms} /Length ${p.imageBytes.length} >>\nstream\n`
    );
    pushBytes(p.imageBytes);
    pushAscii('\nendstream\n');
    endObj();

    // Content Stream: draw raster image slice + optional vector header and footer
    const commands = [
      'q',
      `${p.drawW.toFixed(2)} 0 0 ${p.drawH.toFixed(2)} ${p.drawX.toFixed(2)} ${p.drawY.toFixed(2)} cm`,
      '/Im0 Do',
      'Q'
    ];

    const textMarginX = Math.max(16, p.drawX);

    if (p.headerText) {
      const yTop = Math.max(12, p.pageHeightPt - 15);
      commands.push(
        'BT',
        '/F1 8 Tf',
        '0.42 0.45 0.50 rg',
        `1 0 0 1 ${textMarginX.toFixed(2)} ${yTop.toFixed(2)} Tm`,
        `(${escapePdfString(p.headerText)}) Tj`,
        'ET'
      );
    }

    if (p.footerLeft) {
      commands.push(
        'BT',
        '/F1 8 Tf',
        '0.42 0.45 0.50 rg',
        `1 0 0 1 ${textMarginX.toFixed(2)} 10.00 Tm`,
        `(${escapePdfString(p.footerLeft)}) Tj`,
        'ET'
      );
    }

    if (p.footerRight) {
      const approxWidthPt = p.footerRight.length * 4.35;
      const rightX = Math.max(textMarginX, p.pageWidthPt - textMarginX - approxWidthPt);
      commands.push(
        'BT',
        '/F1 8 Tf',
        '0.42 0.45 0.50 rg',
        `1 0 0 1 ${rightX.toFixed(2)} 10.00 Tm`,
        `(${escapePdfString(p.footerRight)}) Tj`,
        'ET'
      );
    }

    // Because escapePdfString emits pure 7-bit ASCII (with octal escapes for > 0x7E),
    // string length matches byte length 1:1 with zero UTF-8 drift.
    const streamText = commands.join('\n') + '\n';
    startObj(contentObjId);
    pushAscii(`<< /Length ${streamText.length} >>\nstream\n`);
    pushAscii(streamText);
    pushAscii('endstream\n');
    endObj();

    // Page Object
    startObj(pageObjId);
    pushAscii(
      `<< /Type /Page /Parent 2 0 R ` +
        `/MediaBox [0 0 ${p.pageWidthPt.toFixed(2)} ${p.pageHeightPt.toFixed(2)}] ` +
        `/Resources << /XObject << /Im0 ${imgObjId} 0 R >> /Font << /F1 3 0 R >> >> ` +
        `/Contents ${contentObjId} 0 R >>\n`
    );
    endObj();
  }

  // Exact 20-byte-per-entry Cross-Reference Table
  const xrefOffset = byteOffset;
  pushAscii(`xref\n0 ${totalObjects + 1}\n`);
  pushAscii('0000000000 65535 f \n');
  for (let id = 1; id <= totalObjects; id += 1) {
    const padded = String(offsets[id]).padStart(10, '0');
    pushAscii(`${padded} 00000 n \n`);
  }

  pushAscii(
    `trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R /Info 4 0 R >>\n` +
      `startxref\n${xrefOffset}\n%%EOF\n`
  );

  const output = new Uint8Array(byteOffset);
  let cursor = 0;
  for (const chunk of chunks) {
    output.set(chunk, cursor);
    cursor += chunk.length;
  }

  return output;
}

/**
 * Backward-compatible alias for buildPdfFromImages.
 */
export const buildPdfFromJpegs = buildPdfFromImages;

/**
 * Decode a data:image/jpeg;base64 URL into a Uint8Array without network requests.
 *
 * @param {string} dataUrl
 * @returns {Uint8Array}
 */
function dataUrlToUint8Array(dataUrl) {
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx === -1) {
    throw new Error('Failed to encode canvas slice: invalid JPEG data URL.');
  }
  const base64 = dataUrl.slice(commaIdx + 1);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(base64, 'base64'));
  }
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Create a temporary scratch canvas matching the runtime environment
 * (OffscreenCanvas in workers/modern browsers, HTMLCanvasElement in DOM, or custom factory).
 *
 * @param {number} width
 * @param {number} height
 * @param {any} sourceCanvas
 * @param {((width: number, height: number) => any) | undefined} createCanvas
 */
function createScratchCanvas(width, height, sourceCanvas, createCanvas) {
  if (typeof createCanvas === 'function') {
    return createCanvas(width, height);
  }
  if (typeof OffscreenCanvas !== 'undefined') {
    return new OffscreenCanvas(width, height);
  }
  if (sourceCanvas && sourceCanvas.ownerDocument && typeof sourceCanvas.ownerDocument.createElement === 'function') {
    const el = sourceCanvas.ownerDocument.createElement('canvas');
    el.width = width;
    el.height = height;
    return el;
  }
  if (typeof document !== 'undefined' && typeof document.createElement === 'function') {
    const el = document.createElement('canvas');
    el.width = width;
    el.height = height;
    return el;
  }
  throw new Error(
    'No OffscreenCanvas or document.createElement("canvas") available; provide options.createCanvas or options.encodeSliceJpeg in non-browser environments.'
  );
}

/**
 * Encode a scratch canvas to JPEG Uint8Array across OffscreenCanvas and HTMLCanvasElement runtimes.
 *
 * @param {any} scratchCanvas
 * @param {number} jpegQuality
 * @returns {Promise<Uint8Array>}
 */
async function encodeCanvasToJpegBytes(scratchCanvas, jpegQuality) {
  if (typeof scratchCanvas.convertToBlob === 'function') {
    const blob = await scratchCanvas.convertToBlob({
      type: 'image/jpeg',
      quality: jpegQuality
    });
    return new Uint8Array(await blob.arrayBuffer());
  }

  if (typeof scratchCanvas.toBlob === 'function') {
    const blob = await new Promise((resolve, reject) => {
      scratchCanvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error('Canvas toBlob("image/jpeg") returned null.'))),
        'image/jpeg',
        jpegQuality
      );
    });
    return new Uint8Array(await blob.arrayBuffer());
  }

  if (typeof scratchCanvas.toDataURL === 'function') {
    return dataUrlToUint8Array(scratchCanvas.toDataURL('image/jpeg', jpegQuality));
  }

  throw new Error('Scratch canvas does not implement convertToBlob, toBlob, or toDataURL.');
}

/**
 * Convert an HTMLCanvasElement or OffscreenCanvas into a smartly paginated binary PDF 1.4 Uint8Array.
 *
 * Reads horizontal RGBA pixel strips on demand via `getContext('2d').getImageData` around candidate
 * page breaks, places page cuts cleanly inside whitespace gaps between text or table rows, encodes
 * high-quality JPEG slices, and returns the resulting `Uint8Array` PDF.
 *
 * @param {HTMLCanvasElement | OffscreenCanvas | {
 *   width: number,
 *   height: number,
 *   getContext: (contextId: '2d', options?: any) => any
 * }} canvas
 * @param {{
 *   paper?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   layout?: 'a4' | 'letter' | 'legal' | 'single' | 'continuous',
 *   orientation?: 'portrait' | 'landscape',
 *   marginPt?: number,
 *   smartBreaks?: boolean,
 *   searchWindowRatio?: number,
 *   orphanThresholdRatio?: number,
 *   varianceThreshold?: number,
 *   jpegQuality?: number,
 *   backgroundColor?: string,
 *   headerFooter?: boolean,
 *   includeHeaderFooter?: boolean,
 *   title?: string,
 *   url?: string,
 *   creator?: string,
 *   producer?: string,
 *   createdAt?: number | Date,
 *   createCanvas?: (width: number, height: number) => any,
 *   encodeSliceJpeg?: (slice: { canvas: any, startY: number, endY: number, width: number, height: number, quality: number }) => Promise<Uint8Array> | Uint8Array
 * }} [options]
 * @returns {Promise<Uint8Array>}
 */
export async function canvasToSmartPdf(canvas, options = {}) {
  if (!canvas || typeof canvas.getContext !== 'function') {
    throw new TypeError('canvasToSmartPdf expects an HTMLCanvasElement or OffscreenCanvas with getContext("2d").');
  }

  const imgW = Math.floor(Number(canvas.width));
  const imgH = Math.floor(Number(canvas.height));
  if (!Number.isFinite(imgW) || imgW <= 0 || !Number.isFinite(imgH) || imgH <= 0) {
    throw new RangeError('canvasToSmartPdf requires a canvas with positive width and height.');
  }

  const resolved = resolvePaperSize(
    options.paper || options.layout || 'a4',
    options.orientation || 'portrait'
  );
  const showHF = Boolean(
    options.headerFooter ?? options.includeHeaderFooter ?? Boolean(options.url)
  );
  const rawQuality = Number(options.jpegQuality ?? 0.92);
  const jpegQuality = Math.max(0.1, Math.min(1, Number.isFinite(rawQuality) ? rawQuality : 0.92));
  const useLossless =
    options.compression === 'lossless' ||
    options.quality === 'lossless';
  const backgroundColor = options.backgroundColor || '#ffffff';
  const smartBreaks = options.smartBreaks !== false;

  /**
   * Render vertical canvas region [startY .. startY + sliceH) into either a lossless
   * FlateDecode page spec or a JPEG /DCTDecode page spec.
   * @param {number} startY
   * @param {number} sliceH
   * @returns {Promise<{ imageBytes?: Uint8Array, filter?: 'FlateDecode', predictor?: number, jpegBytes?: Uint8Array }>}
   */
  const encodeSlice = async (startY, sliceH) => {
    if (!useLossless && typeof options.encodeSliceJpeg === 'function') {
      const jpegBytes = toUint8Array(
        await options.encodeSliceJpeg({
          canvas,
          startY,
          endY: startY + sliceH,
          width: imgW,
          height: sliceH,
          quality: jpegQuality
        })
      );
      return { jpegBytes };
    }

    const scratch = createScratchCanvas(imgW, sliceH, canvas, options.createCanvas);
    const sctx = scratch.getContext('2d', { alpha: false, willReadFrequently: useLossless });
    if (!sctx) {
      throw new Error('Unable to acquire 2D rendering context on scratch slice canvas.');
    }
    sctx.fillStyle = backgroundColor;
    sctx.fillRect(0, 0, imgW, sliceH);
    sctx.drawImage(canvas, 0, startY, imgW, sliceH, 0, 0, imgW, sliceH);

    if (
      useLossless &&
      typeof CompressionStream === 'function' &&
      typeof sctx.getImageData === 'function' &&
      imgW * sliceH <= 20_000_000
    ) {
      const { data } = sctx.getImageData(0, 0, imgW, sliceH);
      const imageBytes = await encodeRgbaToFlateRgb(data, imgW, sliceH);
      return { imageBytes, filter: 'FlateDecode', predictor: 12 };
    }

    const jpegBytes = await encodeCanvasToJpegBytes(scratch, jpegQuality);
    return { jpegBytes };
  };

  // Single continuous tall page mode (clamped safely to 14,000 pt PDF 1.4 ceiling)
  if (resolved.continuous) {
    const encoded = await encodeSlice(0, imgH);
    return buildPdfFromImages(
      [
        {
          ...encoded,
          imgWidth: imgW,
          imgHeight: imgH
        }
      ],
      {
        ...options,
        paper: 'single',
        orientation: resolved.orientation,
        headerFooter: showHF
      }
    );
  }

  // Paginated mode (A4, Letter, Legal in Portrait or Landscape)
  const marginPt = resolveMarginPt(options.marginPt, 24);
  const topPad = Math.max(marginPt, showHF ? 26 : 0);
  const bottomPad = Math.max(marginPt, showHF ? 24 : 0);
  const contentW = Math.max(40, resolved.widthPt - marginPt * 2);
  const contentH = Math.max(40, resolved.heightPt - topPad - bottomPad);

  const pxPerPt = imgW / contentW;
  const targetSliceHeight = Math.max(8, Math.floor(contentH * pxPerPt));
  const rawOrphan = Number(options.orphanThresholdRatio ?? 0.04);
  const orphanThresholdRatio = Math.max(0, Number.isFinite(rawOrphan) ? rawOrphan : 0.04);

  let slices;
  if (smartBreaks && imgH > Math.round(targetSliceHeight * (1 + orphanThresholdRatio))) {
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx || typeof ctx.getImageData !== 'function') {
      throw new Error('Source canvas 2D context must support getImageData() for smart page breaks.');
    }

    // Strip-cached getImageData reader: reads 64-row bands only inside candidate page-break windows
    // rather than allocating hundreds of megabytes for full-page retina canvases.
    const STRIP_ROWS = 64;
    const stripCache = new Map();

    const getRgbaRow = (y) => {
      const stripIndex = Math.floor(y / STRIP_ROWS);
      let strip = stripCache.get(stripIndex);
      if (!strip) {
        const stripY = stripIndex * STRIP_ROWS;
        const stripH = Math.min(STRIP_ROWS, imgH - stripY);
        const imageData = ctx.getImageData(0, stripY, imgW, stripH);
        strip = { stripY, data: imageData.data };
        stripCache.set(stripIndex, strip);
      }
      const localRow = y - strip.stripY;
      const offset = localRow * imgW * 4;
      return strip.data.subarray(offset, offset + imgW * 4);
    };

    slices = computeSmartPageSlices({
      width: imgW,
      height: imgH,
      targetSliceHeight,
      searchWindowRatio: options.searchWindowRatio,
      orphanThresholdRatio,
      varianceThreshold: options.varianceThreshold,
      getRgbaRow
    });
  } else {
    slices = computeFixedPageSlices(imgH, targetSliceHeight, orphanThresholdRatio);
  }

  const pageSpecs = [];
  for (let i = 0; i < slices.length; i += 1) {
    const { startY, endY } = slices[i];
    const sliceH = Math.max(1, endY - startY);
    const encoded = await encodeSlice(startY, sliceH);

    const rawDrawH = sliceH / pxPerPt;
    const fitScale = rawDrawH > contentH ? contentH / rawDrawH : 1;
    const drawW = contentW * fitScale;
    const drawH = rawDrawH * fitScale;
    const drawX = marginPt + (contentW - drawW) / 2;
    const drawY = resolved.heightPt - topPad - drawH;

    pageSpecs.push({
      ...encoded,
      imgWidth: imgW,
      imgHeight: sliceH,
      pageWidthPt: resolved.widthPt,
      pageHeightPt: resolved.heightPt,
      drawX,
      drawY,
      drawW,
      drawH
    });
  }

  return buildPdfFromImages(pageSpecs, {
    ...options,
    paper: resolved.paper,
    orientation: resolved.orientation,
    marginPt,
    headerFooter: showHF
  });
}
