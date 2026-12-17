export function isValidUsSsn(candidate) {
  if (typeof candidate !== 'string') return false;
  const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(candidate);
  if (!m) return false;

  const area = Number(m[1]);
  const group = Number(m[2]);
  const serial = Number(m[3]);

  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

const SSN_RE = /(?<![A-Za-z0-9-])(\d{3}-\d{2}-\d{4})(?![A-Za-z0-9-])/g;

export const usSsnValidator = Object.freeze({
  id: 'us-ssn',
  label: 'US SSN',
  category: 'national-id',
  country: 'US',
  detect(text) {
    const results = [];
    SSN_RE.lastIndex = 0;
    let match;
    while ((match = SSN_RE.exec(text)) !== null) {
      const value = match[1];
      if (isValidUsSsn(value)) {
        results.push({
          start: match.index,
          end: match.index + value.length,
          value,
          id: 'us-ssn',
          label: 'US SSN',
          category: 'national-id',
          country: 'US',
          confidence: 0.95
        });
      }
    }
    return results;
  }
});

export default usSsnValidator;
