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

export function isValidInAadhaar(candidate) {
  if (typeof candidate !== 'string') return false;
  if (!/^(?:[2-9]\d{11}|[2-9]\d{3} \d{4} \d{4}|[2-9]\d{3}-\d{4}-\d{4})$/.test(candidate)) {
    return false;
  }
  const digits = candidate.replace(/[ -]/g, '');
  if (/^(\d)\1+$/.test(digits)) return false;

  let c = 0;
  for (let i = 0; i < 12; i++) {
    const digit = digits.charCodeAt(11 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
  }
  return c === 0;
}

const AADHAAR_RE = /(?<![A-Za-z]{2}\d{2}[ -])(?<!\d[ -])(?<![A-Za-z0-9-])([2-9]\d{3}(?: \d{4} \d{4}|-\d{4}-\d{4}|\d{8}))(?![A-Za-z0-9-])(?![ -]\d)/g;

export const inAadhaarValidator = Object.freeze({
  id: 'in-aadhaar',
  label: 'Indian Aadhaar',
  category: 'national-id',
  country: 'IN',
  detect(text) {
    const results = [];
    AADHAAR_RE.lastIndex = 0;
    let match;
    while ((match = AADHAAR_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidInAadhaar(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'in-aadhaar',
          label: 'Indian Aadhaar',
          category: 'national-id',
          country: 'IN',
          confidence: 0.97
        });
      }
    }
    return results;
  }
});

export default inAadhaarValidator;
