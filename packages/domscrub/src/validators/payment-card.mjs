function hasKnownCardPrefix(digits) {
  const d1 = digits.charCodeAt(0) - 48;
  if (d1 === 4 || d1 === 5 || d1 === 6) return true;
  const p2 = Number(digits.slice(0, 2));
  if (p2 === 34 || p2 === 35 || p2 === 36 || p2 === 37 || p2 === 38 || p2 === 30) return true;
  if (p2 === 81 || p2 === 82) return true;
  const p4 = Number(digits.slice(0, 4));
  return p4 >= 2221 && p4 <= 2720;
}

export function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum > 0 && sum % 10 === 0;
}

export function isValidPaymentCard(candidate) {
  if (typeof candidate !== 'string') return false;
  const hasSpaces = candidate.includes(' ');
  const hasHyphens = candidate.includes('-');
  if (hasSpaces && hasHyphens) return false;
  const digits = candidate.replace(/[ -]/g, '');
  return hasKnownCardPrefix(digits) && isValidLuhn(digits);
}

const CARD_RE = /(?<![A-Za-z]{2}\d{2}[ -])(?<!\d[ -])(?<![A-Za-z0-9_-])(\d{4}(?: \d{4}){2,3}(?: \d{1,3})?|\d{4}(?:-\d{4}){2,3}(?:-\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{4,5}|\d{13,19})(?![A-Za-z0-9_-])(?![ -]\d)/g;

export const paymentCardValidator = Object.freeze({
  id: 'payment-card',
  label: 'Payment Card',
  category: 'financial',
  country: 'INTL',
  detect(text) {
    const results = [];
    CARD_RE.lastIndex = 0;
    let match;
    while ((match = CARD_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidPaymentCard(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'payment-card',
          label: 'Payment Card',
          category: 'financial',
          country: 'INTL',
          confidence: 0.95
        });
      }
    }
    return results;
  }
});

export default paymentCardValidator;
