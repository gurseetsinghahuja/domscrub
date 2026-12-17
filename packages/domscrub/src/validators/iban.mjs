const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
  BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28,
  EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
  GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
  IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
  LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30,
  NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22,
  SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28,
  TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20
});

export function isValidIban(candidate) {
  if (typeof candidate !== 'string') return false;
  const compact = candidate.replace(/ /g, '');
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
  const expectedLength = IBAN_LENGTHS[compact.slice(0, 2)];
  if (!expectedLength || compact.length !== expectedLength) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else {
      const value = code - 55;
      remainder = (remainder * 100 + value) % 97;
    }
  }
  return remainder === 1;
}

const IBAN_HEAD_RE = /(?<![A-Za-z0-9])([A-Z]{2}\d{2})/g;

export const ibanValidator = Object.freeze({
  id: 'iban',
  label: 'IBAN',
  category: 'financial',
  country: 'INTL',
  detect(text) {
    const results = [];
    IBAN_HEAD_RE.lastIndex = 0;
    let head;
    while ((head = IBAN_HEAD_RE.exec(text)) !== null) {
      const start = head.index;
      const country = head[1].slice(0, 2);
      const targetLen = IBAN_LENGTHS[country];
      if (!targetLen) continue;

      let cursor = start;
      let alnumCount = 0;
      let prevWasSpace = false;
      while (cursor < text.length && alnumCount < targetLen) {
        const code = text.charCodeAt(cursor);
        const isDigit = code >= 48 && code <= 57;
        const isUpper = code >= 65 && code <= 90;
        if (isDigit || isUpper) {
          alnumCount++;
          prevWasSpace = false;
          cursor++;
        } else if (code === 32 && !prevWasSpace && alnumCount >= 4 && alnumCount % 4 === 0) {
          prevWasSpace = true;
          cursor++;
        } else {
          break;
        }
      }

      if (alnumCount !== targetLen || prevWasSpace) continue;
      if (cursor < text.length && /[A-Za-z0-9]/.test(text[cursor])) continue;

      const value = text.slice(start, cursor);
      if (isValidIban(value)) {
        results.push({
          start,
          end: cursor,
          value,
          id: 'iban',
          label: 'IBAN',
          category: 'financial',
          country,
          confidence: 0.99
        });
        IBAN_HEAD_RE.lastIndex = cursor;
      }
    }
    return results;
  }
});

export default ibanValidator;
