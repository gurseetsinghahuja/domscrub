const CPF_FORMAT_RE = /^(?:\d{11}|\d{3}\.\d{3}\.\d{3}-\d{2})$/;

function checkDigit(digits, length) {
  let sum = 0;
  for (let i = 0; i < length; i++) {
    sum += (digits.charCodeAt(i) - 48) * (length + 1 - i);
  }
  const remainder = (sum * 10) % 11;
  return remainder === 10 ? 0 : remainder;
}

export function isValidBrCpf(candidate) {
  if (typeof candidate !== 'string') return false;
  if (!CPF_FORMAT_RE.test(candidate)) return false;

  const digits = candidate.replace(/[.-]/g, '');
  if (/^(\d)\1{10}$/.test(digits)) return false;

  return checkDigit(digits, 9) === digits.charCodeAt(9) - 48 &&
    checkDigit(digits, 10) === digits.charCodeAt(10) - 48;
}

const CPF_RE = /(?<![A-Za-z0-9.\-/])(\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?![A-Za-z0-9]|[.\-/]\d)/g;

export const brCpfValidator = Object.freeze({
  id: 'br-cpf',
  label: 'Brazilian CPF',
  category: 'national-id',
  country: 'BR',
  detect(text) {
    const results = [];
    CPF_RE.lastIndex = 0;
    let match;
    while ((match = CPF_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidBrCpf(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'br-cpf',
          label: 'Brazilian CPF',
          category: 'national-id',
          country: 'BR',
          confidence: 0.95
        });
      }
    }
    return results;
  }
});

export default brCpfValidator;
