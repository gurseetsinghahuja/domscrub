const HETU_CHECK_CHARS = '0123456789ABCDEFHJKLMNPRSTUVWXY';

const CENTURY_BASES = Object.freeze({
  '+': 1800,
  '-': 1900, U: 1900, V: 1900, W: 1900, X: 1900, Y: 1900,
  A: 2000, B: 2000, C: 2000, D: 2000, E: 2000, F: 2000
});

function isValidCalendarDate(year, month, day) {
  if (month < 1 || month > 12 || day < 1) return false;
  const monthDays = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if ((year % 4 === 0 && year % 100 !== 0) || year % 400 === 0) {
    monthDays[1] = 29;
  }
  return day <= monthDays[month - 1];
}

export function isValidFiHetu(candidate) {
  if (typeof candidate !== 'string' || candidate.length !== 11) return false;
  const upper = candidate.toUpperCase();
  const m = /^([0-3]\d)([01]\d)(\d{2})([+\-UVWXYABCDEF])(\d{3})([0-9ABCDEFHJKLMNPRSTUVWXY])$/.exec(upper);
  if (!m) return false;

  const day = Number(m[1]);
  const month = Number(m[2]);
  const year = CENTURY_BASES[m[4]] + Number(m[3]);
  const individual = Number(m[5]);
  if (individual < 2) return false;
  if (!isValidCalendarDate(year, month, day)) return false;

  const numericPart = Number(m[1] + m[2] + m[3] + m[5]);
  const expectedCheck = HETU_CHECK_CHARS[numericPart % 31];
  return m[6] === expectedCheck;
}

const HETU_RE = /(?<![A-Za-z0-9])([0-3]\d[01]\d\d{2}[+\-UVWXYABCDEF]\d{3}[0-9ABCDEFHJKLMNPRSTUVWXY])(?![A-Za-z0-9])/gi;

export const fiHetuValidator = Object.freeze({
  id: 'fi-hetu',
  label: 'Finnish HETU',
  category: 'national-id',
  country: 'FI',
  detect(text) {
    const results = [];
    HETU_RE.lastIndex = 0;
    let match;
    while ((match = HETU_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidFiHetu(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'fi-hetu',
          label: 'Finnish HETU',
          category: 'national-id',
          country: 'FI',
          confidence: 0.99
        });
      }
    }
    return results;
  }
});

export default fiHetuValidator;
