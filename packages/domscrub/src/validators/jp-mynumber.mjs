// Weights for the first 11 digits, left to right. Counted from the right they
// are 2..7 for positions 1-6 and 2..6 for positions 7-11.
const WEIGHTS = Object.freeze([6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]);

export function isValidJpMyNumber(candidate) {
  if (typeof candidate !== 'string') return false;
  if (!/^(?:\d{12}|\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4})$/.test(candidate)) return false;

  const digits = candidate.replace(/[ -]/g, '');
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  for (let i = 0; i < 11; i++) sum += (digits.charCodeAt(i) - 48) * WEIGHTS[i];
  const rem = sum % 11;
  return digits.charCodeAt(11) - 48 === (rem <= 1 ? 0 : 11 - rem);
}

// One in eleven 12-digit numbers passes the weighted MOD-11 check digit, and
// order references or millisecond prefixes are often 12 ungrouped digits.
// Ungrouped 12-digit strings therefore require a nearby MyNumber label, while
// standard 4-4-4 grouped forms match directly. Boundaries prevent matching
// inside a 13 to 19 digit card, a millisecond timestamp, or an IBAN.
const MY_NUMBER_RE = /(?<![A-Za-z]{2}\d{2}[ -])(?<!\d[ -])(?<![A-Za-z0-9-])(\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}|(?<=(?:\bMy[ _-]?Number\b|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7)[^\d\n]{0,24})\d{12})(?![A-Za-z0-9-])(?![ -]\d)/gi;

export const jpMyNumberValidator = Object.freeze({
  id: 'jp-mynumber',
  label: 'Japanese MyNumber',
  category: 'national-id',
  country: 'JP',
  detect(text) {
    const results = [];
    for (const match of String(text || '').matchAll(MY_NUMBER_RE)) {
      const value = match[1];
      if (!isValidJpMyNumber(value)) continue;
      results.push({
        start: match.index,
        end: match.index + value.length,
        value,
        id: 'jp-mynumber',
        label: 'Japanese MyNumber',
        category: 'national-id',
        country: 'JP',
        // Below Aadhaar, whose Verhoeff digit is the stronger evidence when a
        // 12-digit number satisfies both.
        confidence: 0.9
      });
    }
    return results;
  }
});

export default jpMyNumberValidator;
