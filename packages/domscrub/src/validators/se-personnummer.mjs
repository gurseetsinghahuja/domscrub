function isValidSwedishDate(year, month, rawDay, hasExplicitCentury) {
  if (month < 1 || month > 12) return false;
  const day = rawDay > 60 ? rawDay - 60 : rawDay;
  if (day < 1 || day > 31) return false;
  const monthDays = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const isLeap = hasExplicitCentury
    ? ((year % 4 === 0 && year % 100 !== 0) || year % 400 === 0)
    : (year % 4 === 0);
  if (isLeap) monthDays[1] = 29;
  return day <= monthDays[month - 1];
}

export function isValidSePersonnummer(candidate) {
  if (typeof candidate !== 'string') return false;
  const m = /^(?:(19|20)(\d{2})(\d{2})(\d{2})[-+]?(\d{4})|(\d{2})(\d{2})(\d{2})[-+](\d{4}))$/.exec(candidate);
  if (!m) return false;

  const hasCentury = Boolean(m[1]);
  const yy = hasCentury ? m[2] : m[6];
  const mm = hasCentury ? m[3] : m[7];
  const dd = hasCentury ? m[4] : m[8];
  const serial = hasCentury ? m[5] : m[9];
  const fullYear = hasCentury ? Number(m[1] + yy) : Number(yy);

  if (!isValidSwedishDate(fullYear, Number(mm), Number(dd), hasCentury)) {
    return false;
  }

  const tenDigits = yy + mm + dd + serial;
  let sum = 0;
  for (let i = 0; i < 10; i++) {
    let v = (tenDigits.charCodeAt(i) - 48) * (i % 2 === 0 ? 2 : 1);
    if (v > 9) v -= 9;
    sum += v;
  }
  return sum % 10 === 0;
}

const PERSONNUMMER_RE = /(?<![A-Za-z0-9])((?:19|20)\d{6}[-+]?\d{4}|\d{6}[-+]\d{4})(?![A-Za-z0-9])/g;

export const sePersonnummerValidator = Object.freeze({
  id: 'se-personnummer',
  label: 'Swedish Personnummer',
  category: 'national-id',
  country: 'SE',
  detect(text) {
    const results = [];
    PERSONNUMMER_RE.lastIndex = 0;
    let match;
    while ((match = PERSONNUMMER_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidSePersonnummer(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'se-personnummer',
          label: 'Swedish Personnummer',
          category: 'national-id',
          country: 'SE',
          confidence: 0.98
        });
      }
    }
    return results;
  }
});

export default sePersonnummerValidator;
