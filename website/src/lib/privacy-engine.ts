export type PiiCategory = 'national-id' | 'financial' | 'secret' | 'contact';

export interface PiiMatch {
  start: number;
  end: number;
  value: string;
  id: string;
  label: string;
  category: PiiCategory;
  country: string;
  checksumFormula: string;
}

export interface NearMiss {
  value: string;
  id: string;
  label: string;
  reason: string;
}

export interface ScanOptions {
  categories?: PiiCategory[];
  enabledIds?: string[];
}

export interface ScanResult {
  matches: PiiMatch[];
  nearMisses: NearMiss[];
}

const HETU_CHARS = '0123456789ABCDEFHJKLMNPRSTUVWXY';

export const VERHOEFF_D: readonly (readonly number[])[] = Object.freeze([
  Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
  Object.freeze([1, 2, 3, 4, 0, 6, 7, 8, 9, 5]),
  Object.freeze([2, 3, 4, 0, 1, 7, 8, 9, 5, 6]),
  Object.freeze([3, 4, 0, 1, 2, 8, 9, 5, 6, 7]),
  Object.freeze([4, 0, 1, 2, 3, 9, 5, 6, 7, 8]),
  Object.freeze([5, 9, 8, 7, 6, 0, 4, 3, 2, 1]),
  Object.freeze([6, 5, 9, 8, 7, 1, 0, 4, 3, 2]),
  Object.freeze([7, 6, 5, 9, 8, 2, 1, 0, 4, 3]),
  Object.freeze([8, 7, 6, 5, 9, 3, 2, 1, 0, 4]),
  Object.freeze([9, 8, 7, 6, 5, 4, 3, 2, 1, 0]),
]);

export const VERHOEFF_P: readonly (readonly number[])[] = Object.freeze([
  Object.freeze([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
  Object.freeze([1, 5, 7, 6, 2, 8, 3, 0, 9, 4]),
  Object.freeze([5, 8, 0, 3, 7, 9, 6, 1, 4, 2]),
  Object.freeze([8, 9, 1, 6, 0, 4, 3, 5, 2, 7]),
  Object.freeze([9, 4, 5, 3, 1, 2, 6, 8, 7, 0]),
  Object.freeze([4, 2, 8, 6, 5, 7, 3, 9, 0, 1]),
  Object.freeze([2, 7, 9, 3, 8, 0, 6, 4, 1, 5]),
  Object.freeze([7, 0, 4, 6, 9, 1, 3, 2, 5, 8]),
]);

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const monthLengths = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  if (isLeap) monthLengths[1] = 29;
  return day <= monthLengths[month - 1];
}

export function verifyFiHetu(raw: string): { valid: boolean; expected?: string } {
  const m = /^(\d{2})(\d{2})(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9A-Z])$/i.exec(raw.trim());
  if (!m) return { valid: false };
  const day = Number(m[1]);
  const month = Number(m[2]);
  const yy = Number(m[3]);
  const centuryChar = m[4].toUpperCase();
  const individual = Number(m[5]);
  const checkChar = m[6].toUpperCase();

  let century = 1900;
  if (centuryChar === '+') century = 1800;
  else if ('ABCDEF'.includes(centuryChar)) century = 2000;

  if (!isValidCalendarDate(century + yy, month, day)) return { valid: false };
  if (individual < 2) return { valid: false };

  const num = Number(`${m[1]}${m[2]}${m[3]}${m[5]}`);
  const expected = HETU_CHARS[num % 31];
  return { valid: checkChar === expected, expected };
}

export function verifyIbanMod97(raw: string): { valid: boolean; remainder?: number } {
  const compact = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(compact)) return { valid: false };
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
      return { valid: false };
    }
  }
  return { valid: remainder === 1, remainder };
}

export function verifyLuhn(digits: string): boolean {
  if (!/^\d{10,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (doubleDigit) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

export function verifyVerhoeffAadhaar(raw: string): boolean {
  const digits = raw.replace(/\s+/g, '');
  if (!/^[2-9]\d{11}$/.test(digits)) return false;
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
  }
  return c === 0;
}

export function verifySePersonnummer(raw: string): boolean {
  const m = /^(19|20)?(\d{2})(\d{2})(\d{2})[-+](\d{4})$/.exec(raw.trim());
  if (!m) return false;
  const century = m[1] ? Number(m[1]) * 100 : 1900;
  const yy = Number(m[2]);
  const mm = Number(m[3]);
  const ddRaw = Number(m[4]);
  const dd = ddRaw > 60 ? ddRaw - 60 : ddRaw;
  if (!isValidCalendarDate(century + yy, mm, dd)) return false;
  const tenDigits = `${m[2]}${m[3]}${m[4]}${m[5]}`;
  return verifyLuhn(tenDigits);
}

export function verifyDeSteuerId(raw: string): boolean {
  const digits = raw.replace(/\s+/g, '');
  if (!/^[1-9]\d{10}$/.test(digits)) return false;
  const counts = new Array<number>(10).fill(0);
  for (let i = 0; i < 10; i++) {
    counts[digits.charCodeAt(i) - 48]++;
  }
  let multiCount = 0;
  let maxFreq = 0;
  for (let d = 0; d < 10; d++) {
    if (counts[d] > 1) multiCount++;
    if (counts[d] > maxFreq) maxFreq = counts[d];
  }
  if (multiCount !== 1 || (maxFreq !== 2 && maxFreq !== 3)) return false;

  let product = 10;
  for (let i = 0; i < 10; i++) {
    let sum = (digits.charCodeAt(i) - 48 + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  const expected = (11 - product) % 10;
  return expected === digits.charCodeAt(10) - 48;
}

export function verifyUsSsn(raw: string): boolean {
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw.trim());
  if (!m) return false;
  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export function verifyFrNir(raw: string): boolean {
  const nir = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{6}\d{2}$/.test(nir)) return false;
  const key = Number(nir.slice(13));
  if (key < 1 || key > 97) return false;
  const base = nir.slice(0, 13).replace('2A', '19').replace('2B', '18');
  return 97 - (Number(base) % 97) === key;
}

export function verifyBrCpf(raw: string): boolean {
  if (!/^(?:\d{11}|\d{3}\.\d{3}\.\d{3}-\d{2})$/.test(raw.trim())) return false;
  const digits = raw.trim().replace(/[.-]/g, '');
  if (/^(\d)\1{10}$/.test(digits)) return false;
  const calc = (len: number): number => {
    let sum = 0;
    for (let i = 0; i < len; i++) {
      sum += (digits.charCodeAt(i) - 48) * (len + 1 - i);
    }
    const rem = (sum * 10) % 11;
    return rem === 10 ? 0 : rem;
  };
  return calc(9) === digits.charCodeAt(9) - 48 && calc(10) === digits.charCodeAt(10) - 48;
}

const JP_MYNUMBER_WEIGHTS: readonly number[] = Object.freeze([6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]);

export function verifyJpMyNumber(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^(?:\d{12}|\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4})$/.test(trimmed)) return false;
  const digits = trimmed.replace(/[ -]/g, '');
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 11; i++) {
    sum += (digits.charCodeAt(i) - 48) * JP_MYNUMBER_WEIGHTS[i];
  }
  const rem = sum % 11;
  const expected = rem <= 1 ? 0 : 11 - rem;
  return digits.charCodeAt(11) - 48 === expected;
}

export function verifyGbNhs(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^(?:\d{10}|\d{3} \d{3} \d{4}|\d{3}-\d{3}-\d{4})$/.test(trimmed)) return false;
  const digits = trimmed.replace(/[ -]/g, '');
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    sum += (digits.charCodeAt(i) - 48) * (10 - i);
  }
  const check = 11 - (sum % 11);
  if (check === 10) return false;
  return digits.charCodeAt(9) - 48 === (check === 11 ? 0 : check);
}

export function scanTextWithNearMisses(text: string, options: ScanOptions = {}): ScanResult {
  const rawMatches: PiiMatch[] = [];
  const nearMisses: NearMiss[] = [];
  const claimedSpans: Array<{ start: number; end: number }> = [];

  const overlapsClaimed = (start: number, end: number): boolean =>
    claimedSpans.some((s) => start < s.end && end > s.start);

  const claimSpan = (start: number, end: number): void => {
    claimedSpans.push({ start, end });
  };

  const allow = (cat: PiiCategory, id: string): boolean => {
    if (options.categories && !options.categories.includes(cat)) return false;
    if (options.enabledIds && !options.enabledIds.includes(id)) return false;
    return true;
  };

  // Always scan IBAN structural spans first so corrupted IBANs never leak inner digits to Card/Aadhaar
  {
    const ibanRe = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g;
    let m: RegExpExecArray | null;
    while ((m = ibanRe.exec(text)) !== null) {
      const compact = m[0].replace(/\s+/g, '');
      if (compact.length < 15 || compact.length > 34) continue;
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      claimSpan(spanStart, spanEnd);
      if (!allow('financial', 'iban')) continue;

      const check = verifyIbanMod97(m[0]);
      if (check.valid) {
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'iban',
          label: 'IBAN Bank Account',
          category: 'financial',
          country: compact.slice(0, 2),
          checksumFormula: 'ISO 13616 MOD-97 === 1',
        });
      } else if (typeof check.remainder === 'number') {
        nearMisses.push({
          value: m[0],
          id: 'iban',
          label: 'IBAN Candidate',
          reason: `Failed ISO 13616 MOD-97 arithmetic (remainder ${check.remainder}, expected 1)`,
        });
      }
    }
  }

  if (allow('national-id', 'fi-hetu')) {
    const hetuRe = /\b\d{6}[+\-UVWXYABCDEF]\d{3}[0-9A-Z]\b/gi;
    let m: RegExpExecArray | null;
    while ((m = hetuRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      const check = verifyFiHetu(m[0]);
      if (check.valid) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'fi-hetu',
          label: 'Finnish HETU',
          category: 'national-id',
          country: 'FI',
          checksumFormula: 'MOD-31 check character',
        });
      } else if (check.expected) {
        claimSpan(spanStart, spanEnd);
        nearMisses.push({
          value: m[0],
          id: 'fi-hetu',
          label: 'Finnish HETU',
          reason: `Failed MOD-31 checksum (expected trailing '${check.expected}')`,
        });
      }
    }
  }

  if (allow('national-id', 'se-personnummer')) {
    const seRe = /\b(?:19|20)?\d{6}[-+]\d{4}\b/g;
    let m: RegExpExecArray | null;
    while ((m = seRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      claimSpan(spanStart, spanEnd);
      if (verifySePersonnummer(m[0])) {
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'se-personnummer',
          label: 'Swedish Personnummer',
          category: 'national-id',
          country: 'SE',
          checksumFormula: 'Calendar date + 10-digit Luhn',
        });
      } else {
        nearMisses.push({
          value: m[0],
          id: 'se-personnummer',
          label: 'Swedish Personnummer',
          reason: 'Failed date or 10-digit Luhn check digit',
        });
      }
    }
  }

  if (allow('national-id', 'us-ssn')) {
    const ssnRe = /\b\d{3}-\d{2}-\d{4}\b/g;
    let m: RegExpExecArray | null;
    while ((m = ssnRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      if (verifyUsSsn(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'us-ssn',
          label: 'US Social Security Number',
          category: 'national-id',
          country: 'US',
          checksumFormula: 'SSA area/group/serial bounds',
        });
      }
    }
  }

  if (allow('national-id', 'fr-nir')) {
    const nirRe =
      /(?<![A-Za-z0-9])(?:[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}|[12] \d{2} (?:0[1-9]|1[0-2]) (?:\d{2}|2[AB]) \d{3} \d{3} \d{2})(?![A-Za-z0-9])/gi;
    let m: RegExpExecArray | null;
    while ((m = nirRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      if (verifyFrNir(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'fr-nir',
          label: 'French NIR / INSEE',
          category: 'national-id',
          country: 'FR',
          checksumFormula: 'INSEE MOD-97 key (97 - N mod 97)',
        });
      } else if (m[0].includes(' ')) {
        claimSpan(spanStart, spanEnd);
        nearMisses.push({
          value: m[0],
          id: 'fr-nir',
          label: 'French NIR Candidate',
          reason: 'Failed INSEE MOD-97 key verification',
        });
      }
    }
  }

  if (allow('national-id', 'br-cpf')) {
    const cpfFormattedRe = /(?<![A-Za-z0-9.\-/])\d{3}\.\d{3}\.\d{3}-\d{2}(?![A-Za-z0-9]|[.\-/]\d)/g;
    let m: RegExpExecArray | null;
    while ((m = cpfFormattedRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      claimSpan(spanStart, spanEnd);
      if (verifyBrCpf(m[0])) {
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'br-cpf',
          label: 'Brazilian CPF',
          category: 'national-id',
          country: 'BR',
          checksumFormula: 'Double MOD-11 check digits',
        });
      } else {
        nearMisses.push({
          value: m[0],
          id: 'br-cpf',
          label: 'Brazilian CPF Candidate',
          reason: 'Failed Brazilian CPF double MOD-11 check digits',
        });
      }
    }
  }

  // Scan Payment Card spans (13 to 19 digits, ReDoS-safe grouped pattern) before 12-digit Aadhaar / 11-digit Steuer-ID
  {
    const cardRe =
      /(?<![0-9A-Za-z-])(?:\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![0-9A-Za-z-])(?![ -]\d)/g;
    let m: RegExpExecArray | null;
    while ((m = cardRe.exec(text)) !== null) {
      const trimmed = m[0].trim();
      const spanStart = m.index;
      const spanEnd = m.index + trimmed.length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      const prefixSlice = text.slice(Math.max(0, spanStart - 6), spanStart);
      if (/[A-Z]{2}\d{2}\s+$/i.test(prefixSlice) || /\d[ -]$/.test(prefixSlice)) continue;

      const digits = trimmed.replace(/[ -]/g, '');
      if (digits.length < 13 || digits.length > 19) continue;
      claimSpan(spanStart, spanEnd);
      if (!allow('financial', 'payment-card')) continue;

      if (verifyLuhn(digits)) {
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: trimmed,
          id: 'payment-card',
          label: 'Payment Card',
          category: 'financial',
          country: 'GLOBAL',
          checksumFormula: 'Luhn MOD-10 check digit',
        });
      } else if (digits.length === 16) {
        nearMisses.push({
          value: trimmed,
          id: 'payment-card',
          label: '16-Digit Number',
          reason: 'Failed Luhn MOD-10 checksum (not a valid payment card)',
        });
      }
    }
  }

  if (allow('national-id', 'in-aadhaar') || allow('national-id', 'jp-mynumber')) {
    const twelveDigitRe =
      /(?<![A-Za-z]{2}\d{2}[ -])(?<![0-9A-Za-z-])(?<!\d[ -])\d{4}(?: \d{4} \d{4}|-\d{4}-\d{4}|\d{8})(?![0-9A-Za-z-])(?![ -]\d)/g;
    let m: RegExpExecArray | null;
    while ((m = twelveDigitRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      const startsTwoToNine = /^[2-9]/.test(m[0]);
      const isGroupedFourFourFour = /[ -]/.test(m[0]);
      const hasMyNumberContext =
        isGroupedFourFourFour ||
        /(?:\bMy[ _-]?Number\b|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7)[^\d\n]{0,24}$/i.test(
          text.slice(Math.max(0, spanStart - 40), spanStart)
        );
      if (startsTwoToNine && allow('national-id', 'in-aadhaar') && verifyVerhoeffAadhaar(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'in-aadhaar',
          label: 'Indian Aadhaar',
          category: 'national-id',
          country: 'IN',
          checksumFormula: 'Verhoeff dihedral D5 checksum',
        });
      } else if (allow('national-id', 'jp-mynumber') && hasMyNumberContext && verifyJpMyNumber(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'jp-mynumber',
          label: 'Japanese MyNumber',
          category: 'national-id',
          country: 'JP',
          checksumFormula: 'Cabinet Office weighted MOD-11',
        });
      } else if (startsTwoToNine && allow('national-id', 'in-aadhaar')) {
        claimSpan(spanStart, spanEnd);
        nearMisses.push({
          value: m[0],
          id: 'in-aadhaar',
          label: '12-Digit Candidate',
          reason: isGroupedFourFourFour
            ? 'Failed Verhoeff dihedral D5 & weighted MOD-11 checksums'
            : 'Failed Verhoeff dihedral D5 checksum (not an Indian Aadhaar)',
        });
      } else if (!startsTwoToNine && allow('national-id', 'jp-mynumber') && isGroupedFourFourFour) {
        claimSpan(spanStart, spanEnd);
        nearMisses.push({
          value: m[0],
          id: 'jp-mynumber',
          label: 'Japanese MyNumber Candidate',
          reason: 'Failed Cabinet Office weighted MOD-11 check digit',
        });
      }
    }
  }

  if (allow('national-id', 'de-steuerid') || allow('national-id', 'br-cpf')) {
    const elevenRe = /(?<![0-9A-Za-z.\-/])(?<!\d[ -])\d{11}(?![0-9A-Za-z.\-/])(?![ -]\d)/g;
    let m: RegExpExecArray | null;
    while ((m = elevenRe.exec(text)) !== null) {
      const spanStart = m.index;
      const spanEnd = m.index + m[0].length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      if (m[0].charCodeAt(0) !== 48 && allow('national-id', 'de-steuerid') && verifyDeSteuerId(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'de-steuerid',
          label: 'German Steuer-ID',
          category: 'national-id',
          country: 'DE',
          checksumFormula: 'ISO 7064 Mod 11, 10 + frequency rule',
        });
      } else if (allow('national-id', 'br-cpf') && verifyBrCpf(m[0])) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: m[0],
          id: 'br-cpf',
          label: 'Brazilian CPF',
          category: 'national-id',
          country: 'BR',
          checksumFormula: 'Double MOD-11 check digits',
        });
      } else if (m[0].charCodeAt(0) !== 48 && allow('national-id', 'de-steuerid')) {
        nearMisses.push({
          value: m[0],
          id: 'de-steuerid',
          label: '11-Digit Candidate',
          reason: 'Failed ISO 7064 Mod 11, 10 or digit-frequency rule',
        });
      }
    }
  }

  if (allow('national-id', 'gb-nhs')) {
    const nhsRe =
      /(?<![A-Za-z0-9+-])(?<!\d[ -])(\d{3} \d{3} \d{4}|\d{3}-\d{3}-\d{4}|(?<=\bNHS\b[^\d\n]{0,20})\d{10})(?![A-Za-z0-9-])(?![ -]\d)/gi;
    let m: RegExpExecArray | null;
    while ((m = nhsRe.exec(text)) !== null) {
      const candidate = m[1];
      const spanStart = m.index;
      const spanEnd = m.index + candidate.length;
      if (overlapsClaimed(spanStart, spanEnd)) continue;
      if (verifyGbNhs(candidate)) {
        claimSpan(spanStart, spanEnd);
        rawMatches.push({
          start: spanStart,
          end: spanEnd,
          value: candidate,
          id: 'gb-nhs',
          label: 'UK NHS Number',
          category: 'national-id',
          country: 'GB',
          checksumFormula: 'NHS Digital weights 10..2 MOD-11',
        });
      } else if (candidate.includes(' ')) {
        claimSpan(spanStart, spanEnd);
        nearMisses.push({
          value: candidate,
          id: 'gb-nhs',
          label: 'UK NHS Candidate',
          reason: 'Failed NHS Digital weights 10..2 MOD-11 check digit',
        });
      }
    }
  }

  if (allow('secret', 'secret-token')) {
    const secretPatterns: Array<{ re: RegExp; id: string; label: string; formula: string }> = [
      {
        re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
        id: 'jwt',
        label: 'Bearer JWT Token',
        formula: '3-segment Base64URL JSON header.payload.sig',
      },
      {
        re: /\bsk-ant-[A-Za-z0-9_-]{16,120}\b/g,
        id: 'anthropic-key',
        label: 'Anthropic API Key',
        formula: 'Anthropic key prefix + entropy length',
      },
      {
        re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,96}\b/g,
        id: 'stripe-key',
        label: 'Stripe Secret Key',
        formula: 'Stripe secret/restricted key prefix',
      },
      {
        re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,140}\b/g,
        id: 'openai-key',
        label: 'OpenAI API Key',
        formula: 'OpenAI project/secret key prefix',
      },
      {
        re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,80}\b/g,
        id: 'github-pat',
        label: 'GitHub Token',
        formula: 'GitHub token prefix + length',
      },
      {
        re: /\bgithub_pat_[A-Za-z0-9_]{24,120}\b/g,
        id: 'github-fine-pat',
        label: 'GitHub Fine-Grained PAT',
        formula: 'GitHub fine-grained PAT structure',
      },
      {
        re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
        id: 'aws-access-key',
        label: 'AWS Access Key ID',
        formula: 'AWS 20-char IAM key identifier',
      },
      {
        re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
        id: 'google-api-key',
        label: 'Google API Key',
        formula: 'Google Cloud / Firebase 39-char API key prefix',
      },
      {
        re: /\bxox[baprs]-[0-9A-Za-z-]{16,96}\b/g,
        id: 'slack-token',
        label: 'Slack API Token',
        formula: 'Slack token prefix structure',
      },
    ];

    for (const pat of secretPatterns) {
      let m: RegExpExecArray | null;
      while ((m = pat.re.exec(text)) !== null) {
        rawMatches.push({
          start: m.index,
          end: m.index + m[0].length,
          value: m[0],
          id: pat.id,
          label: pat.label,
          category: 'secret',
          country: 'CLOUD',
          checksumFormula: pat.formula,
        });
      }
    }
  }

  if (allow('contact', 'email')) {
    const emailRe = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12}\b/g;
    let m: RegExpExecArray | null;
    while ((m = emailRe.exec(text)) !== null) {
      if (overlapsClaimed(m.index, m.index + m[0].length)) continue;
      rawMatches.push({
        start: m.index,
        end: m.index + m[0].length,
        value: m[0],
        id: 'email',
        label: 'Email Address',
        category: 'contact',
        country: 'GLOBAL',
        checksumFormula: 'RFC 5322 mailbox pattern',
      });
    }
  }

  rawMatches.sort((a, b) => a.start - b.start || b.end - a.end);
  const deduped: PiiMatch[] = [];
  let cursor = -1;
  for (const item of rawMatches) {
    if (item.start >= cursor) {
      deduped.push(item);
      cursor = item.end;
    }
  }

  return { matches: deduped, nearMisses };
}

export function redactText(text: string, options: ScanOptions = {}): { redacted: string; matches: PiiMatch[] } {
  const { matches } = scanTextWithNearMisses(text, options);
  if (matches.length === 0) return { redacted: text, matches: [] };
  let out = '';
  let last = 0;
  for (const m of matches) {
    out += text.slice(last, m.start);
    out += `[REDACTED_${m.id.toUpperCase().replace(/-/g, '_')}]`;
    last = m.end;
  }
  out += text.slice(last);
  return { redacted: out, matches };
}

/* ---------------- Offline HAR Sanitizer ---------------- */

export interface HarScrubStats {
  entriesScanned: number;
  headersRedacted: number;
  cookiesRedacted: number;
  queryParamsRedacted: number;
  bodyMatchesRedacted: number;
  findings: Array<{ location: string; detail: string }>;
}

const SENSITIVE_HEADERS = new Set([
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
  'x-amz-security-token',
]);

const SENSITIVE_PARAMS = new Set([
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'api_key',
  'apikey',
  'key',
  'secret',
  'client_secret',
  'code',
  'password',
  'passwd',
  'pwd',
  'sig',
  'signature',
  'jwt',
  'session',
  'session_id',
  'session_token',
  'client_token',
  'private_key',
  'api_secret',
  'apikey',
  'auth',
  'hetu',
  'iban',
  'ssn',
  'aadhaar',
]);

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
  'x-invoke-query',
]);

const ENV_NON_SECRET_PREFIX_RE =
  /^(?:max|min|num|count|total|enable|enabled|disable|disabled|use|allow|allowed|is|has|require|requires|enforce|validate|verify|check|log|show|hide|default)[_.-]/i;
const ENV_NON_SECRET_SUFFIX_RE =
  /(?:[_.-](?:count|counts|limit|limits|max|min|len|length|size|ttl|exp|expiry|expires|expires_in|age|timeout|interval|delay|enabled|disabled|required|optional|flag|bool|port|retries|retry|version|ver|alg|algorithm|type|mode|format|encoding|header|headers|field|param|name|names|label|url|uri|endpoint|host|domain|path|dir|directory|file|filename|status|state|scope|scopes|role|roles|hint))$/i;
const ENV_SENSITIVE_SEGMENT_RE =
  /(?:^|_)(?:secret|secrets|token|tokens|apikey|api_key|private_key|access_key|secret_key|signing_key|encryption_key|master_key|auth_key|service_role_key|service_key|client_secret|webhook_secret|jwt_secret|app_secret|session_secret|session_id|sid|password|passwd|pwd|passphrase|credential|credentials)(?:$|_)/;

function isSensitiveEnvAssignmentKey(rawKey: string): boolean {
  if (!rawKey) return false;
  const trimmed = rawKey.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{1,96}$/.test(trimmed)) return false;
  if (ENV_NON_SECRET_PREFIX_RE.test(trimmed) || ENV_NON_SECRET_SUFFIX_RE.test(trimmed)) return false;
  const normalized = trimmed
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[.-]+/g, '_');
  return ENV_SENSITIVE_SEGMENT_RE.test(normalized);
}

function safeDecodeUri(str: string): string {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

function tryDecodeUtf8Base64(b64: string): string | null {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (!clean || clean.length % 4 === 1 || /[^A-Za-z0-9+/=]/.test(clean)) return null;
    const bin = atob(clean);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function encodeUtf8Base64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function scrubHarJsonString(
  rawJson: string,
  options: { scrubHeaders?: boolean; scrubCookies?: boolean; scrubQuery?: boolean; scrubBodies?: boolean } = {}
): { cleanJson: string; stats: HarScrubStats } {
  const cfg = {
    scrubHeaders: options.scrubHeaders !== false,
    scrubCookies: options.scrubCookies !== false,
    scrubQuery: options.scrubQuery !== false,
    scrubBodies: options.scrubBodies !== false,
  };

  const parsed = JSON.parse(rawJson);
  const clone = JSON.parse(JSON.stringify(parsed));
  const entries: any[] = Array.isArray(clone?.log?.entries) ? clone.log.entries : [];

  const stats: HarScrubStats = {
    entriesScanned: entries.length,
    headersRedacted: 0,
    cookiesRedacted: 0,
    queryParamsRedacted: 0,
    bodyMatchesRedacted: 0,
    findings: [],
  };

  const knownSecrets = new Set<string>();
  const recordKnownSecret = (rawVal: unknown) => {
    if (typeof rawVal !== 'string') return;
    const clean = rawVal.trim();
    if (clean.length < 8 || clean.length > 4096 || /\[REDACTED/i.test(clean)) return;
    if (/^(?:true|false|null|undefined|REDACTED|SCRUBBED|https?:\/\/[^/?#@]+$)$/i.test(clean)) return;
    knownSecrets.add(clean);
    const enc = encodeURIComponent(clean);
    if (enc !== clean && enc.length >= 8) knownSecrets.add(enc);
  };

  const pushFinding = (location: string, detail: string) => {
    if (stats.findings.length < 60) {
      stats.findings.push({ location, detail });
    }
  };

  const scrubHeadersList = (headers: any[] | undefined, prefix: string) => {
    if (!cfg.scrubHeaders || !Array.isArray(headers)) return;
    for (const h of headers) {
      if (!h || typeof h.name !== 'string') continue;
      const lower = h.name.toLowerCase();
      if (SENSITIVE_HEADERS.has(lower)) {
        if (typeof h.value === 'string' && h.value.trim()) {
          if (lower === 'authorization' || lower === 'proxy-authorization') {
            const parts = h.value.trim().split(/\s+/);
            recordKnownSecret(parts.length > 1 ? parts.slice(1).join(' ') : h.value);
          } else if (lower === 'cookie' || lower === 'set-cookie') {
            for (const seg of h.value.split(';')) {
              const eq = seg.indexOf('=');
              if (eq > 0) {
                const ckKey = seg.slice(0, eq).trim().toLowerCase();
                const ckVal = seg.slice(eq + 1).trim();
                if (!['path', 'domain', 'expires', 'max-age', 'samesite'].includes(ckKey)) {
                  recordKnownSecret(ckVal);
                }
              }
            }
          } else {
            recordKnownSecret(h.value);
          }
        }
        h.value = `[REDACTED_${lower.toUpperCase().replace(/[^A-Z0-9]/g, '_')}]`;
        stats.headersRedacted++;
        pushFinding(prefix, `Header '${h.name}' scrubbed`);
      } else if (typeof h.value === 'string') {
        if (URL_HEADERS.has(lower)) {
          const nextUrl = scrubUrlString(h.value, `${prefix} Header '${h.name}'`, true);
          if (nextUrl !== h.value) {
            h.value = nextUrl;
            stats.headersRedacted++;
          }
        } else {
          const res = redactText(h.value);
          if (res.matches.length > 0) {
            for (const m of res.matches) {
              if (m.category === 'secret') recordKnownSecret(m.value);
            }
            h.value = res.redacted;
            stats.headersRedacted += res.matches.length;
            pushFinding(prefix, `Header '${h.name}' contained ${res.matches[0].label}`);
          }
        }
      }
    }
  };

  const scrubCookiesList = (cookies: any[] | undefined, prefix: string) => {
    if (!cfg.scrubCookies || !Array.isArray(cookies)) return;
    for (const c of cookies) {
      if (c && typeof c.value === 'string' && c.value.length > 0) {
        recordKnownSecret(c.value);
        c.value = '[REDACTED_COOKIE]';
        stats.cookiesRedacted++;
        pushFinding(prefix, `Cookie '${c.name || 'unnamed'}' cleared`);
      }
    }
  };

  const scrubEnvAndConfigLines = (text: string, prefix: string): string => {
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

      recordKnownSecret(trimmedInner);
      stats.bodyMatchesRedacted++;
      pushFinding(prefix, `Secret assignment '${m[2]}' scrubbed`);
      lines[i] = `${m[1]}${quote}[REDACTED_SECRET_FIELD]${quote}${commentSuffix}`;
      changed = true;
    }
    return changed ? lines.join('') : text;
  };

  const scrubJsonFields = (text: string, prefix: string): string => {
    let working = text;
    const jsonSecretKeyRe =
      /("(?:access_token|refresh_token|id_token|auth_token|client_secret|password|passwd|pwd|secret|session_token|apiKey|api_key)"\s*:\s*)"((?:\\.|[^"\\])+)"/gi;
    working = working.replace(jsonSecretKeyRe, (_full, keyPart, secretVal) => {
      recordKnownSecret(secretVal);
      stats.bodyMatchesRedacted++;
      pushFinding(prefix, 'JSON credential field scrubbed');
      return `${keyPart}"[REDACTED_SECRET_FIELD]"`;
    });
    const res = redactText(working);
    if (res.matches.length > 0) {
      stats.bodyMatchesRedacted += res.matches.length;
      for (const m of res.matches) {
        if (m.category === 'secret') recordKnownSecret(m.value);
        pushFinding(prefix, `${m.label} (${m.checksumFormula})`);
      }
    }
    return scrubEnvAndConfigLines(res.redacted, prefix);
  };

  const scrubFormEncodedText = (
    formStr: string,
    prefix: string,
    countAsQuery: boolean
  ): { text: string; changed: boolean } => {
    const params = new URLSearchParams(formStr);
    const entriesList = Array.from(params.entries());
    if (entriesList.length === 0) return { text: formStr, changed: false };
    let changed = false;
    const outParams = new URLSearchParams();
    for (const [k, v] of entriesList) {
      if (SENSITIVE_PARAMS.has(k.toLowerCase()) || isSensitiveEnvAssignmentKey(k)) {
        recordKnownSecret(v);
        outParams.append(k, '[REDACTED_SECRET_FIELD]');
        changed = true;
        if (countAsQuery) stats.queryParamsRedacted++;
        else stats.bodyMatchesRedacted++;
        pushFinding(prefix, `Field '${k}' scrubbed`);
      } else {
        const sub = scrubValueRecursive(v, prefix, countAsQuery, 1);
        outParams.append(k, sub.value);
        if (sub.changed) changed = true;
      }
    }
    return { text: changed ? outParams.toString() : formStr, changed };
  };

  const scrubValueRecursive = (
    rawVal: string,
    prefix: string,
    countAsQuery: boolean,
    depth: number
  ): { value: string; changed: boolean } => {
    if (!rawVal || depth > 5) return { value: rawVal, changed: false };
    const decoded = safeDecodeUri(rawVal.includes('+') ? rawVal.replace(/\+/g, ' ') : rawVal);
    const trimmed = decoded.trim();

    if (/^https?:\/\//i.test(trimmed)) {
      const nextU = scrubUrlString(trimmed, prefix, true);
      if (nextU !== trimmed) return { value: nextU, changed: true };
    }

    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      const nextJson = scrubBodyPayload(trimmed, prefix, 'application/json');
      if (nextJson !== trimmed) return { value: nextJson, changed: true };
    }

    if (
      trimmed.includes('=') &&
      !trimmed.includes('\n') &&
      !trimmed.includes('\r') &&
      !trimmed.startsWith('<') &&
      /^[A-Za-z0-9_.-]+=/.test(trimmed)
    ) {
      const formRes = scrubFormEncodedText(trimmed, prefix, countAsQuery);
      if (formRes.changed) return { value: formRes.text, changed: true };
    }

    const r = redactText(decoded);
    if (r.matches.length > 0) {
      if (countAsQuery) stats.queryParamsRedacted += r.matches.length;
      else stats.bodyMatchesRedacted += r.matches.length;
      for (const m of r.matches) {
        pushFinding(prefix, `${m.label} (${m.checksumFormula})`);
      }
      return { value: r.redacted, changed: true };
    }

    return { value: rawVal, changed: false };
  };

  const scrubBodyPayload = (text: string, prefix: string, mimeType = ''): string => {
    if (!text) return text;
    const trimmed = text.trim();

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsedJson = JSON.parse(trimmed);
        let treeModified = false;

        const walkJson = (node: any, depth: number): any => {
          if (depth > 64 || node === null || node === undefined) return node;
          if (Array.isArray(node)) {
            return node.map((item) => walkJson(item, depth + 1));
          }
          if (typeof node === 'object') {
            const outObj: Record<string, any> = {};
            for (const [k, v] of Object.entries(node)) {
              const lowerK = k.toLowerCase();
              const snakeK = k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
              let nextV: any;
              if (
                (SENSITIVE_PARAMS.has(lowerK) || SENSITIVE_PARAMS.has(snakeK) || isSensitiveEnvAssignmentKey(k)) &&
                typeof v === 'string' &&
                v.length > 0 &&
                !v.startsWith('[REDACTED')
              ) {
                recordKnownSecret(v);
                nextV = '[REDACTED_SECRET_FIELD]';
                treeModified = true;
                stats.bodyMatchesRedacted++;
                pushFinding(prefix, `JSON key '${k}' scrubbed`);
              } else if (typeof v === 'string') {
                const sub = scrubValueRecursive(v, prefix, false, 0);
                nextV = sub.value;
                if (sub.changed) treeModified = true;
              } else {
                nextV = walkJson(v, depth + 1);
              }
              Object.defineProperty(outObj, k, {
                value: nextV,
                enumerable: true,
                configurable: true,
                writable: true,
              });
            }
            return outObj;
          }
          return node;
        };

        const cleanTree = walkJson(parsedJson, 0);
        if (treeModified) {
          return JSON.stringify(cleanTree);
        }
      } catch {
        // Fall through to regex and free-text scrubber on partial/malformed JSON
      }
    }

    if (
      !trimmed.includes('\n') &&
      !trimmed.includes('\r') &&
      (/urlencoded/i.test(mimeType) ||
        (!trimmed.startsWith('{') &&
          !trimmed.startsWith('[') &&
          !trimmed.startsWith('<') &&
          /^[A-Za-z0-9_.-]+=[^&\s]*(&[A-Za-z0-9_.-]+=[^&\s]*)*$/.test(trimmed)))
    ) {
      const formRes = scrubFormEncodedText(text, prefix, false);
      if (formRes.changed) return formRes.text;
    }

    return scrubJsonFields(text, prefix);
  };

  const scrubUrlString = (rawUrl: string, prefix: string, countFindings: boolean): string => {
    const scrubParamPair = (key: string, val: string): { nextVal: string; redacted: boolean } => {
      const snakeKey = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
      if (SENSITIVE_PARAMS.has(key.toLowerCase()) || SENSITIVE_PARAMS.has(snakeKey) || isSensitiveEnvAssignmentKey(key)) {
        recordKnownSecret(val);
        if (countFindings) {
          stats.queryParamsRedacted++;
          pushFinding(prefix, `Parameter '${key}' stripped`);
        }
        return { nextVal: 'REDACTED', redacted: true };
      }
      const sub = scrubValueRecursive(val, prefix, countFindings, 1);
      if (sub.changed) {
        return { nextVal: sub.value, redacted: true };
      }
      return { nextVal: val, redacted: false };
    };

    try {
      const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawUrl);
      const u = new URL(rawUrl, hasScheme ? undefined : 'https://domscrub.invalid');
      let changed = false;

      if (u.username || u.password) {
        if (u.username) u.username = 'REDACTED';
        if (u.password) u.password = 'REDACTED';
        changed = true;
        stats.queryParamsRedacted++;
        pushFinding(prefix, 'URL userinfo credentials stripped');
      }

      if (u.pathname && u.pathname !== '/') {
        const nextSegments = u.pathname.split('/').map((seg) => {
          if (!seg) return seg;
          const dec = safeDecodeUri(seg);
          const r = redactText(dec);
          if (r.matches.length > 0) {
            changed = true;
            stats.queryParamsRedacted += r.matches.length;
            pushFinding(prefix, `URL path segment contained ${r.matches[0].label}`);
            return encodeURIComponent(r.redacted);
          }
          return seg;
        });
        if (changed) u.pathname = nextSegments.join('/');
      }

      for (const [key, val] of Array.from(u.searchParams.entries())) {
        const res = scrubParamPair(key, val);
        if (res.redacted) {
          u.searchParams.set(key, res.nextVal);
          changed = true;
        }
      }

      if (u.hash && u.hash.length > 1) {
        const rawFrag = u.hash.slice(1);
        if (rawFrag.includes('=')) {
          const fragParams = new URLSearchParams(rawFrag);
          let fragChanged = false;
          for (const [fk, fv] of Array.from(fragParams.entries())) {
            const fres = scrubParamPair(fk, fv);
            if (fres.redacted) {
              fragParams.set(fk, fres.nextVal);
              fragChanged = true;
            }
          }
          if (fragChanged) {
            u.hash = `#${fragParams.toString()}`;
            changed = true;
          }
        } else {
          const decFrag = safeDecodeUri(rawFrag);
          const rFrag = redactText(decFrag);
          if (rFrag.matches.length > 0) {
            u.hash = `#${encodeURIComponent(rFrag.redacted)}`;
            stats.queryParamsRedacted += rFrag.matches.length;
            pushFinding(prefix, `URL fragment contained ${rFrag.matches[0].label}`);
            changed = true;
          }
        }
      }

      if (!changed) return rawUrl;
      return hasScheme ? u.toString() : `${u.pathname}${u.search}${u.hash}`;
    } catch {
      return redactText(safeDecodeUri(rawUrl)).redacted;
    }
  };

  entries.forEach((entry, idx) => {
    const label = `Entry #${idx + 1}`;
    const req = entry?.request;
    const res = entry?.response;

    if (req) {
      scrubHeadersList(req.headers, `${label} Request`);
      scrubCookiesList(req.cookies, `${label} Request`);

      if (cfg.scrubQuery) {
        const hadQueryArray = Array.isArray(req.queryString) && req.queryString.length > 0;
        if (Array.isArray(req.queryString)) {
          for (const q of req.queryString) {
            if (!q || typeof q.name !== 'string') continue;
            const snakeQ = q.name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
            if (SENSITIVE_PARAMS.has(q.name.toLowerCase()) || SENSITIVE_PARAMS.has(snakeQ) || isSensitiveEnvAssignmentKey(q.name)) {
              recordKnownSecret(q.value);
              q.value = '[REDACTED_QUERY_TOKEN]';
              stats.queryParamsRedacted++;
              pushFinding(`${label} Query`, `Parameter '${q.name}' stripped`);
            } else if (typeof q.value === 'string') {
              const sub = scrubValueRecursive(q.value, `${label} Query`, true, 1);
              if (sub.changed) {
                q.value = sub.value;
              }
            }
          }
        }
        if (typeof req.url === 'string') {
          req.url = scrubUrlString(req.url, `${label} URL`, !hadQueryArray);
        }
      }

      if (cfg.scrubBodies && req.postData) {
        if (typeof req.postData.text === 'string') {
          req.postData.text = scrubBodyPayload(
            req.postData.text,
            `${label} Request Body`,
            String(req.postData.mimeType || '')
          );
        }
        if (Array.isArray(req.postData.params)) {
          for (const p of req.postData.params) {
            if (!p || typeof p.name !== 'string') continue;
            const snakeP = p.name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
            if (SENSITIVE_PARAMS.has(p.name.toLowerCase()) || SENSITIVE_PARAMS.has(snakeP) || isSensitiveEnvAssignmentKey(p.name)) {
              recordKnownSecret(p.value);
              p.value = '[REDACTED_FORM_FIELD]';
              stats.bodyMatchesRedacted++;
              pushFinding(`${label} Form Data`, `Field '${p.name}' scrubbed`);
            } else if (typeof p.value === 'string') {
              const sub = scrubValueRecursive(p.value, `${label} Form Data`, false, 0);
              p.value = sub.value;
            }
          }
        }
      }
    }

    if (res) {
      scrubHeadersList(res.headers, `${label} Response`);
      scrubCookiesList(res.cookies, `${label} Response`);
      if (cfg.scrubQuery && typeof res.redirectURL === 'string' && res.redirectURL.length > 0) {
        res.redirectURL = scrubUrlString(res.redirectURL, `${label} Redirect URL`, true);
      }
      if (cfg.scrubBodies && res.content && typeof res.content.text === 'string') {
        const isBase64 = String(res.content.encoding || '').toLowerCase() === 'base64';
        const mime = String(res.content.mimeType || '').trim();
        const isBinaryMedia = /^(?:image|audio|video|font)\//i.test(mime);
        if (isBase64 && !isBinaryMedia) {
          const decoded = tryDecodeUtf8Base64(res.content.text);
          if (decoded !== null) {
            const scrubbedDecoded = scrubBodyPayload(
              decoded,
              `${label} Response Body (Base64)`,
              mime
            );
            if (scrubbedDecoded !== decoded) {
              res.content.text = encodeUtf8Base64(scrubbedDecoded);
            }
          }
        } else if (!isBase64) {
          res.content.text = scrubBodyPayload(res.content.text, `${label} Response Body`, mime);
        }
      }
    }

    if (cfg.scrubBodies && Array.isArray(entry?._webSocketMessages)) {
      for (const wsMsg of entry._webSocketMessages) {
        if (wsMsg && typeof wsMsg.data === 'string' && wsMsg.data.length > 0) {
          if (wsMsg.opcode === 2) {
            const dec = tryDecodeUtf8Base64(wsMsg.data);
            if (dec !== null) {
              const sc = scrubBodyPayload(dec, `${label} Stream Binary Frame`, 'application/json');
              if (sc !== dec) wsMsg.data = encodeUtf8Base64(sc);
            }
          } else {
            wsMsg.data = scrubBodyPayload(wsMsg.data, `${label} Stream Frame`, 'application/json');
          }
        }
      }
    }
  });

  if (knownSecrets.size > 0) {
    const secretList = Array.from(knownSecrets).sort((a, b) => b.length - a.length);
    const sweepNode = (node: any, inHeaders: boolean, depth: number): void => {
      if (!node || typeof node !== 'object' || depth > 48) return;
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) sweepNode(node[i], inHeaders, depth + 1);
        return;
      }
      for (const key of Object.keys(node)) {
        const val = node[key];
        const nextInHeaders = inHeaders || key === 'headers';
        if (typeof val === 'string' && val.length >= 8 && !val.startsWith('[REDACTED')) {
          let nextStr = val;
          let hit = false;
          for (const sec of secretList) {
            if (nextStr.includes(sec)) {
              nextStr = nextStr.split(sec).join('[REDACTED_DUPLICATE_SECRET]');
              hit = true;
            }
          }
          if (hit) {
            node[key] = nextStr;
            if (nextInHeaders) {
              stats.headersRedacted++;
              pushFinding('Residual Header Sweep', `Duplicate secret removed from '${key}'`);
            } else {
              stats.bodyMatchesRedacted++;
              pushFinding('Residual Payload Sweep', `Duplicate secret removed from '${key}'`);
            }
          }
        } else if (val && typeof val === 'object') {
          sweepNode(val, nextInHeaders, depth + 1);
        }
      }
    };
    sweepNode(clone, false, 0);
  }

  return {
    cleanJson: JSON.stringify(clone, null, 2),
    stats,
  };
}

/* ---------------- Lossless Binary EXIF & GPS Stripper ---------------- */

export interface ImageMetadataReport {
  format: 'jpeg' | 'png' | 'unknown';
  width: number;
  height: number;
  originalBytes: number;
  hasExif: boolean;
  hasGps: boolean;
  gpsTagCount: number;
  segmentsFound: Array<{ name: string; bytes: number; action: 'strip' | 'keep'; detail: string }>;
  extractedTags: Array<{ tag: string; value: string }>;
}

function readU16(buf: Uint8Array, offset: number, littleEndian: boolean): number {
  if (offset + 2 > buf.length) return 0;
  return littleEndian
    ? buf[offset] | (buf[offset + 1] << 8)
    : (buf[offset] << 8) | buf[offset + 1];
}

function readU32(buf: Uint8Array, offset: number, littleEndian: boolean): number {
  if (offset + 4 > buf.length) return 0;
  return littleEndian
    ? (buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0
    : ((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>> 0;
}

function readAscii(buf: Uint8Array, start: number, len: number): string {
  const end = Math.min(buf.length, start + len);
  let s = '';
  for (let i = start; i < end; i++) {
    const c = buf[i];
    if (c === 0) break;
    if (c >= 32 && c <= 126) s += String.fromCharCode(c);
  }
  return s.trim();
}

function inspectTiffBlock(rawTiff: Uint8Array): {
  validTiff: boolean;
  hasGps: boolean;
  gpsTagCount: number;
  tags: Array<{ tag: string; value: string }>;
} {
  const hasExifPrefix =
    rawTiff.length >= 14 &&
    rawTiff[0] === 0x45 &&
    rawTiff[1] === 0x78 &&
    rawTiff[2] === 0x69 &&
    rawTiff[3] === 0x66 &&
    rawTiff[4] === 0x00;
  const tiff = hasExifPrefix ? rawTiff.subarray(6) : rawTiff;

  if (tiff.length < 8) return { validTiff: false, hasGps: false, gpsTagCount: 0, tags: [] };
  const endian = (tiff[0] << 8) | tiff[1];
  const little = endian === 0x4949;
  const big = endian === 0x4d4d;
  if (!little && !big) return { validTiff: false, hasGps: false, gpsTagCount: 0, tags: [] };

  const magic = readU16(tiff, 2, little);
  if (magic !== 42) return { validTiff: false, hasGps: false, gpsTagCount: 0, tags: [] };

  const ifd0Offset = readU32(tiff, 4, little);
  if (ifd0Offset + 2 > tiff.length) return { validTiff: true, hasGps: false, gpsTagCount: 0, tags: [] };

  const tags: Array<{ tag: string; value: string }> = [];
  let hasGps = false;
  let gpsTagCount = 0;

  const tagNames: Record<number, string> = {
    0x010f: 'Camera Make',
    0x0110: 'Camera Model',
    0x0131: 'Software',
    0x0132: 'Timestamp',
    0x013b: 'Author / Artist',
  };

  const queue: number[] = [ifd0Offset];
  const visited = new Set<number>();

  while (queue.length > 0 && visited.size < 12) {
    const ifdOffset = queue.shift()!;
    if (visited.has(ifdOffset) || ifdOffset < 8 || ifdOffset + 2 > tiff.length) continue;
    visited.add(ifdOffset);

    const entryCount = Math.min(512, readU16(tiff, ifdOffset, little));
    for (let i = 0; i < entryCount; i++) {
      const entryPos = ifdOffset + 2 + i * 12;
      if (entryPos + 12 > tiff.length) break;
      const tagId = readU16(tiff, entryPos, little);
      const fieldType = readU16(tiff, entryPos + 2, little);
      const count = readU32(tiff, entryPos + 4, little);
      const valOffset = readU32(tiff, entryPos + 8, little);

      if (tagId === 0x8825 && !hasGps) {
        hasGps = true;
        if (valOffset + 2 <= tiff.length) {
          gpsTagCount = Math.min(64, readU16(tiff, valOffset, little));
        } else {
          gpsTagCount = 1;
        }
        tags.push({
          tag: 'GPSInfo IFD (0x8825)',
          value: `${gpsTagCount} GPS coordinate ${gpsTagCount === 1 ? 'tag' : 'tags'} present`,
        });
      } else if (tagId === 0x8769) {
        tags.push({ tag: 'Exif SubIFD (0x8769)', value: 'Shutter, lens, and capture metadata' });
        if (valOffset >= 8 && valOffset + 2 <= tiff.length && !visited.has(valOffset)) {
          queue.push(valOffset);
        }
      } else if (tagNames[tagId] && fieldType === 2 && count > 0) {
        const strPos = count <= 4 ? entryPos + 8 : valOffset;
        if (strPos + count <= tiff.length) {
          const text = readAscii(tiff, strPos, Math.min(count, 64));
          if (text) tags.push({ tag: tagNames[tagId], value: text });
        }
      }
    }

    const nextPtrPos = ifdOffset + 2 + entryCount * 12;
    if (nextPtrPos + 4 <= tiff.length) {
      const nextIfd = readU32(tiff, nextPtrPos, little);
      if (nextIfd >= 8 && nextIfd + 2 <= tiff.length && !visited.has(nextIfd)) {
        queue.push(nextIfd);
      }
    }
  }

  return { validTiff: true, hasGps, gpsTagCount, tags };
}

export function inspectAndStripImage(bytes: Uint8Array): {
  report: ImageMetadataReport;
  cleanBytes: Uint8Array;
} {
  // Check JPEG SOI 0xFFD8
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    const segmentsFound: ImageMetadataReport['segmentsFound'] = [];
    const extractedTags: ImageMetadataReport['extractedTags'] = [];
    const keptChunks: Uint8Array[] = [bytes.subarray(0, 2)];

    let width = 0;
    let height = 0;
    let hasExif = false;
    let hasGps = false;
    let gpsTagCount = 0;
    let offset = 2;

    while (offset < bytes.length) {
      if (bytes[offset] !== 0xff) {
        keptChunks.push(bytes.subarray(offset));
        break;
      }
      let markerPos = offset + 1;
      while (markerPos < bytes.length && bytes[markerPos] === 0xff) markerPos++;
      if (markerPos >= bytes.length) break;

      const marker = bytes[markerPos];
      if (marker === 0xd9) {
        keptChunks.push(bytes.subarray(offset, markerPos + 1));
        if (markerPos + 1 < bytes.length) {
          hasExif = true;
          segmentsFound.push({
            name: 'Post-EOI Trailing Data',
            bytes: bytes.length - (markerPos + 1),
            action: 'strip',
            detail: 'Trailing post-EOI bytes removed',
          });
        }
        break;
      }

      if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
        keptChunks.push(bytes.subarray(offset, markerPos + 1));
        offset = markerPos + 1;
        continue;
      }

      if (markerPos + 2 >= bytes.length) {
        keptChunks.push(bytes.subarray(offset));
        break;
      }

      const segLen = (bytes[markerPos + 1] << 8) | bytes[markerPos + 2];
      if (segLen < 2 || markerPos + 1 + segLen > bytes.length) {
        keptChunks.push(bytes.subarray(offset));
        break;
      }
      const segEnd = markerPos + 1 + segLen;

      if (marker === 0xda) {
        let cur = segEnd;
        while (cur < bytes.length) {
          if (bytes[cur] !== 0xff) {
            cur++;
            continue;
          }
          let nextPos = cur + 1;
          while (nextPos < bytes.length && bytes[nextPos] === 0xff) nextPos++;
          if (nextPos >= bytes.length) {
            cur = bytes.length;
            break;
          }
          const nextMarker = bytes[nextPos];
          if (nextMarker === 0x00 || (nextMarker >= 0xd0 && nextMarker <= 0xd7)) {
            cur = nextPos + 1;
            continue;
          }
          break;
        }
        const sosChunk = bytes.subarray(offset, cur);
        keptChunks.push(sosChunk);
        segmentsFound.push({
          name: 'SOS Image Stream',
          bytes: sosChunk.length,
          action: 'keep',
          detail: 'Lossless compressed image pixels preserved untouched',
        });
        offset = cur;
        continue;
      }

      const payload = bytes.subarray(markerPos + 3, segEnd);
      const fullSeg = bytes.subarray(offset, segEnd);

      if ((marker === 0xc0 || marker === 0xc2) && payload.length >= 5) {
        height = (payload[1] << 8) | payload[2];
        width = (payload[3] << 8) | payload[4];
      }

      const isExifMagic =
        payload.length >= 6 &&
        payload[0] === 0x45 &&
        payload[1] === 0x78 &&
        payload[2] === 0x69 &&
        payload[3] === 0x66 &&
        payload[4] === 0x00;

      if (marker === 0xe1) {
        const header28 = readAscii(payload, 0, 29);
        if (isExifMagic) {
          hasExif = true;
          const tiffInfo = inspectTiffBlock(payload.subarray(6));
          if (tiffInfo.hasGps) {
            hasGps = true;
            gpsTagCount += tiffInfo.gpsTagCount;
          }
          extractedTags.push(...tiffInfo.tags);
          segmentsFound.push({
            name: 'APP1 Exif Metadata',
            bytes: fullSeg.length,
            action: 'strip',
            detail: tiffInfo.hasGps
              ? `Contains TIFF IFD0 + GPSInfo (0x8825)`
              : 'Camera & timestamp EXIF block',
          });
        } else if (header28.includes('ns.adobe.com/xap')) {
          hasExif = true;
          segmentsFound.push({
            name: 'APP1 XMP Packet',
            bytes: fullSeg.length,
            action: 'strip',
            detail: 'Adobe XMP XML creator & edit history metadata',
          });
        } else {
          hasExif = true;
          segmentsFound.push({
            name: 'APP1 Auxiliary Metadata',
            bytes: fullSeg.length,
            action: 'strip',
            detail: 'Application metadata segment removed',
          });
        }
      } else if (marker === 0xec) {
        hasExif = true;
        segmentsFound.push({
          name: 'APP12 PictureInfo / Ducky',
          bytes: fullSeg.length,
          action: 'strip',
          detail: 'APP12 metadata segment removed',
        });
      } else if (marker === 0xed) {
        hasExif = true;
        segmentsFound.push({
          name: 'APP13 IPTC / Photoshop',
          bytes: fullSeg.length,
          action: 'strip',
          detail: 'IPTC author, location, and editorial metadata',
        });
      } else if (marker === 0xfe) {
        hasExif = true;
        const comment = readAscii(payload, 0, 48);
        if (comment) extractedTags.push({ tag: 'JPEG Comment', value: comment });
        segmentsFound.push({
          name: 'COM Comment Segment',
          bytes: fullSeg.length,
          action: 'strip',
          detail: 'Embedded text comment stripped',
        });
      } else {
        keptChunks.push(fullSeg);
        if (marker === 0xe0) {
          segmentsFound.push({
            name: 'APP0 JFIF Header',
            bytes: fullSeg.length,
            action: 'keep',
            detail: 'Standard pixel aspect & density header kept',
          });
        } else if (marker === 0xe2) {
          segmentsFound.push({
            name: 'APP2 ICC Color Profile',
            bytes: fullSeg.length,
            action: 'keep',
            detail: 'Display color accuracy profile preserved',
          });
        }
      }

      offset = segEnd;
    }

    const totalLen = keptChunks.reduce((acc, c) => acc + c.length, 0);
    const cleanBytes = new Uint8Array(totalLen);
    let pos = 0;
    for (const chunk of keptChunks) {
      cleanBytes.set(chunk, pos);
      pos += chunk.length;
    }

    return {
      report: {
        format: 'jpeg',
        width,
        height,
        originalBytes: bytes.length,
        hasExif,
        hasGps,
        gpsTagCount,
        segmentsFound,
        extractedTags,
      },
      cleanBytes,
    };
  }

  // Check PNG signature 89 50 4E 47 0D 0A 1A 0A
  if (
    bytes.length >= 24 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    const segmentsFound: ImageMetadataReport['segmentsFound'] = [];
    const extractedTags: ImageMetadataReport['extractedTags'] = [];
    const keptChunks: Uint8Array[] = [bytes.subarray(0, 8)];

    let width = 0;
    let height = 0;
    let hasExif = false;
    let hasGps = false;
    let gpsTagCount = 0;
    let offset = 8;

    const stripTypes = new Set(['eXIf', 'tEXt', 'iTXt', 'zTXt', 'tIME']);

    while (offset + 12 <= bytes.length) {
      const dataLen = readU32(bytes, offset, false);
      if (dataLen > bytes.length - offset - 12) {
        keptChunks.push(bytes.subarray(offset));
        break;
      }
      const type = String.fromCharCode(
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7]
      );
      const chunkEnd = offset + 12 + dataLen;
      const data = bytes.subarray(offset + 8, offset + 8 + dataLen);
      const fullChunk = bytes.subarray(offset, chunkEnd);

      if (type === 'IHDR' && data.length >= 8) {
        width = readU32(data, 0, false);
        height = readU32(data, 4, false);
      }

      if (stripTypes.has(type)) {
        hasExif = true;
        if (type === 'eXIf') {
          const tiffInfo = inspectTiffBlock(data);
          if (tiffInfo.hasGps) {
            hasGps = true;
            gpsTagCount += tiffInfo.gpsTagCount;
          }
          extractedTags.push(...tiffInfo.tags);
          segmentsFound.push({
            name: 'PNG eXIf Chunk',
            bytes: fullChunk.length,
            action: 'strip',
            detail: tiffInfo.hasGps ? 'Embedded TIFF + GPSInfo (0x8825)' : 'Embedded EXIF block',
          });
        } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
          const keyword = readAscii(data, 0, 40) || 'Text metadata';
          extractedTags.push({ tag: `PNG ${type}`, value: keyword });
          segmentsFound.push({
            name: `PNG ${type} Chunk`,
            bytes: fullChunk.length,
            action: 'strip',
            detail: `Keyword '${keyword}' removed`,
          });
        } else {
          segmentsFound.push({
            name: 'PNG tIME Chunk',
            bytes: fullChunk.length,
            action: 'strip',
            detail: 'Last-modification timestamp removed',
          });
        }
      } else {
        keptChunks.push(fullChunk);
        if (type === 'IHDR' || type === 'IDAT') {
          const existing = segmentsFound.find((s) => s.name === `PNG ${type}`);
          if (existing) {
            existing.bytes += fullChunk.length;
          } else {
            segmentsFound.push({
              name: `PNG ${type}`,
              bytes: fullChunk.length,
              action: 'keep',
              detail: type === 'IDAT' ? 'Lossless pixel data preserved' : 'Image geometry header',
            });
          }
        }
      }

      offset = chunkEnd;
      if (type === 'IEND') {
        if (offset < bytes.length) {
          hasExif = true;
          segmentsFound.push({
            name: 'Post-IEND Trailing Data',
            bytes: bytes.length - offset,
            action: 'strip',
            detail: 'Trailing post-IEND bytes removed',
          });
        }
        break;
      }
    }

    const totalLen = keptChunks.reduce((acc, c) => acc + c.length, 0);
    const cleanBytes = new Uint8Array(totalLen);
    let pos = 0;
    for (const chunk of keptChunks) {
      cleanBytes.set(chunk, pos);
      pos += chunk.length;
    }

    return {
      report: {
        format: 'png',
        width,
        height,
        originalBytes: bytes.length,
        hasExif,
        hasGps,
        gpsTagCount,
        segmentsFound,
        extractedTags,
      },
      cleanBytes,
    };
  }

  return {
    report: {
      format: 'unknown',
      width: 0,
      height: 0,
      originalBytes: bytes.length,
      hasExif: false,
      hasGps: false,
      gpsTagCount: 0,
      segmentsFound: [],
      extractedTags: [],
    },
    cleanBytes: bytes,
  };
}

export function injectSyntheticExifGpsIntoJpeg(jpegBytes: Uint8Array): Uint8Array {
  // Build a spec-compliant APP1 Exif segment (big-endian MM TIFF with IFD0 Make, Software, and 0x8825 GPSInfo IFD)
  const makeStr = 'DOMScrub Demo Phone\0';
  const softStr = 'DOMScrub Synthetic GPS Fixture\0';

  // TIFF layout (offsets relative to TIFF start at 0):
  // 0..7: 'MM' (0x4D4D), 0x002A, IFD0 offset = 0x00000008
  // 8..9: IFD0 count = 3
  // 10..21: Entry 0: Make (0x010F), ASCII (2), count=20, offset=50
  // 22..33: Entry 1: Software (0x0131), ASCII (2), count=31, offset=70
  // 34..45: Entry 2: GPSInfo (0x8825), LONG (4), count=1, offset=102
  // 46..49: Next IFD = 0
  // 50..69: makeStr (20 bytes)
  // 70..100: softStr (31 bytes) + 1 pad byte -> 102
  // 102..103: GPS IFD count = 3
  // 104..115: GPS Entry 0: GPSVersionID (0x0000), BYTE(1), count=4, val=0x02030000
  // 116..127: GPS Entry 1: GPSLatitudeRef (0x0001), ASCII(2), count=2, val='N\0\0\0'
  // 128..139: GPS Entry 2: GPSLongitudeRef (0x0003), ASCII(2), count=2, val='E\0\0\0'
  // 140..143: GPS Next IFD = 0
  const tiff = new Uint8Array(144);
  const view = new DataView(tiff.buffer);
  view.setUint16(0, 0x4d4d, false);
  view.setUint16(2, 0x002a, false);
  view.setUint32(4, 8, false);

  view.setUint16(8, 3, false);
  // Make
  view.setUint16(10, 0x010f, false);
  view.setUint16(12, 2, false);
  view.setUint32(14, makeStr.length, false);
  view.setUint32(18, 50, false);
  // Software
  view.setUint16(22, 0x0131, false);
  view.setUint16(24, 2, false);
  view.setUint32(26, softStr.length, false);
  view.setUint32(30, 70, false);
  // GPSInfo 0x8825
  view.setUint16(34, 0x8825, false);
  view.setUint16(36, 4, false);
  view.setUint32(38, 1, false);
  view.setUint32(42, 102, false);
  view.setUint32(46, 0, false);

  for (let i = 0; i < makeStr.length; i++) tiff[50 + i] = makeStr.charCodeAt(i);
  for (let i = 0; i < softStr.length; i++) tiff[70 + i] = softStr.charCodeAt(i);

  view.setUint16(102, 3, false);
  // GPSVersionID
  view.setUint16(104, 0x0000, false);
  view.setUint16(106, 1, false);
  view.setUint32(108, 4, false);
  tiff[112] = 2;
  tiff[113] = 3;
  // GPSLatitudeRef = 'N\0'
  view.setUint16(116, 0x0001, false);
  view.setUint16(118, 2, false);
  view.setUint32(120, 2, false);
  tiff[124] = 78; // 'N'
  // GPSLongitudeRef = 'E\0'
  view.setUint16(128, 0x0003, false);
  view.setUint16(130, 2, false);
  view.setUint32(132, 2, false);
  tiff[136] = 69; // 'E'
  view.setUint32(140, 0, false);

  const payloadLen = 6 + tiff.length;
  const segLen = 2 + payloadLen;
  const app1 = new Uint8Array(2 + segLen);
  app1[0] = 0xff;
  app1[1] = 0xe1;
  app1[2] = (segLen >> 8) & 0xff;
  app1[3] = segLen & 0xff;
  app1[4] = 0x45; // E
  app1[5] = 0x78; // x
  app1[6] = 0x69; // i
  app1[7] = 0x66; // f
  app1[8] = 0x00;
  app1[9] = 0x00;
  app1.set(tiff, 10);

  const out = new Uint8Array(jpegBytes.length + app1.length);
  out.set(jpegBytes.subarray(0, 2), 0);
  out.set(app1, 2);
  out.set(jpegBytes.subarray(2), 2 + app1.length);
  return out;
}

/* ---------------- Smart-PDF Row-Variance Pagination ---------------- */

export interface SmartPaginationAnalysis {
  naiveBreaks: number[];
  smartBreaks: number[];
  rowEnergies: number[];
}

export function analyzeCanvasPagination(
  imageData: ImageData,
  targetSliceHeight: number,
  searchWindowRatio = 0.16
): SmartPaginationAnalysis {
  const { width, height, data } = imageData;
  const rowEnergies = new Array<number>(height).fill(0);

  for (let y = 0; y < height; y++) {
    let sum = 0;
    let sumSq = 0;
    const rowStart = y * width * 4;
    for (let x = 0; x < width; x++) {
      const idx = rowStart + x * 4;
      const lum = 0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2];
      sum += lum;
      sumSq += lum * lum;
    }
    const mean = sum / width;
    const variance = Math.max(0, sumSq / width - mean * mean);
    rowEnergies[y] = Math.sqrt(variance);
  }

  const naiveBreaks: number[] = [];
  for (let y = targetSliceHeight; y < height; y += targetSliceHeight) {
    if (height - y > targetSliceHeight * 0.04) {
      naiveBreaks.push(Math.round(y));
    }
  }

  const smartBreaks: number[] = [];
  let cursor = 0;
  const windowPx = Math.max(12, Math.round(targetSliceHeight * searchWindowRatio));

  while (cursor + targetSliceHeight < height) {
    const remaining = height - (cursor + targetSliceHeight);
    if (remaining <= targetSliceHeight * 0.04) break;

    const idealY = cursor + targetSliceHeight;
    const minY = Math.max(cursor + Math.round(targetSliceHeight * 0.55), idealY - windowPx);
    const maxY = Math.min(height - 16, idealY + Math.round(windowPx * 0.35));

    let bestY = idealY;
    let bestScore = Number.POSITIVE_INFINITY;

    for (let y = minY; y <= maxY; y++) {
      let localEnergy = 0;
      for (let dy = -2; dy <= 2; dy++) {
        const sy = Math.min(height - 1, Math.max(0, y + dy));
        localEnergy += rowEnergies[sy];
      }
      localEnergy /= 5;
      const distPenalty = (Math.abs(y - idealY) / windowPx) * 4.5;
      const score = localEnergy + distPenalty;
      if (score < bestScore) {
        bestScore = score;
        bestY = y;
      }
    }

    smartBreaks.push(bestY);
    cursor = bestY;
  }

  return { naiveBreaks, smartBreaks, rowEnergies };
}

export function pixelateCanvasRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  mode: 'pixelate' | 'blackout',
  blockSize = 7
): void {
  const rx = Math.max(0, Math.floor(x));
  const ry = Math.max(0, Math.floor(y));
  const rw = Math.min(ctx.canvas.width - rx, Math.ceil(w));
  const rh = Math.min(ctx.canvas.height - ry, Math.ceil(h));
  if (rw <= 0 || rh <= 0) return;

  if (mode === 'blackout') {
    ctx.save();
    ctx.fillStyle = '#0b1220';
    ctx.fillRect(rx, ry, rw, rh);
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 1;
    ctx.strokeRect(rx + 0.5, ry + 0.5, rw - 1, rh - 1);
    ctx.restore();
    return;
  }

  const img = ctx.getImageData(rx, ry, rw, rh);
  const d = img.data;
  const step = Math.max(6, Math.round(blockSize || 7));

  for (let by = 0; by < rh; by += step) {
    for (let bx = 0; bx < rw; bx += step) {
      let r = 0;
      let g = 0;
      let b = 0;
      let count = 0;
      const maxY = Math.min(rh, by + step);
      const maxX = Math.min(rw, bx + step);
      for (let py = by; py < maxY; py++) {
        for (let px = bx; px < maxX; px++) {
          const i = (py * rw + px) * 4;
          r += d[i];
          g += d[i + 1];
          b += d[i + 2];
          count++;
        }
      }
      r = Math.min(255, Math.round(r / count / 16) * 16);
      g = Math.min(255, Math.round(g / count / 16) * 16);
      b = Math.min(255, Math.round(b / count / 16) * 16);
      for (let py = by; py < maxY; py++) {
        for (let px = bx; px < maxX; px++) {
          const i = (py * rw + px) * 4;
          d[i] = r;
          d[i + 1] = g;
          d[i + 2] = b;
          d[i + 3] = 255;
        }
      }
    }
  }
  ctx.putImageData(img, rx, ry);
}
