export function isValidDeSteuerId(candidate) {
  if (typeof candidate !== 'string') return false;
  if (!/^(?:[1-9]\d{10}|[1-9]\d \d{3} \d{3} \d{3})$/.test(candidate)) return false;

  const digits = candidate.replace(/ /g, '');
  const counts = new Uint8Array(10);
  for (let i = 0; i < 10; i++) {
    const d = digits.charCodeAt(i) - 48;
    counts[d]++;
    if (i >= 2 && digits[i] === digits[i - 1] && digits[i - 1] === digits[i - 2]) {
      return false;
    }
  }

  let zeros = 0;
  let ones = 0;
  let twos = 0;
  let threes = 0;
  for (let d = 0; d < 10; d++) {
    if (counts[d] === 0) zeros++;
    else if (counts[d] === 1) ones++;
    else if (counts[d] === 2) twos++;
    else if (counts[d] === 3) threes++;
    else return false;
  }

  const validFrequency = (zeros === 1 && twos === 1 && ones === 8) ||
    (zeros === 2 && threes === 1 && ones === 7);
  if (!validFrequency) return false;

  let product = 10;
  for (let i = 0; i < 10; i++) {
    let sum = ((digits.charCodeAt(i) - 48) + product) % 10;
    if (sum === 0) sum = 10;
    product = (2 * sum) % 11;
  }
  const expectedCheck = (11 - product) % 10;
  return (digits.charCodeAt(10) - 48) === expectedCheck;
}

const STEUER_ID_RE = /(?<![A-Za-z]{2}\d{2}[ -])(?<!\d[ -])(?<![A-Za-z0-9-])([1-9]\d(?: \d{3} \d{3} \d{3}|\d{9}))(?![A-Za-z0-9-])(?![ -]\d)/g;

export const deSteuerIdValidator = Object.freeze({
  id: 'de-steuerid',
  label: 'German Steuer-ID',
  category: 'national-id',
  country: 'DE',
  detect(text) {
    const results = [];
    STEUER_ID_RE.lastIndex = 0;
    let match;
    while ((match = STEUER_ID_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidDeSteuerId(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'de-steuerid',
          label: 'German Steuer-ID',
          category: 'national-id',
          country: 'DE',
          confidence: 0.96
        });
      }
    }
    return results;
  }
});

export default deSteuerIdValidator;
