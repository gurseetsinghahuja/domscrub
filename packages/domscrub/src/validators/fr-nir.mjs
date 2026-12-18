// French NIR / INSEE social security number (numéro de sécurité sociale).
//
// Format: S YY MM DD CCC OOO KK — sex (1/2), birth year, birth month,
// department, commune, order number, then a two-digit MOD-97 key.
// The key is 97 - (first 13 digits mod 97), so it always falls in 01-97.
// Corsica is the special case: departments 2A and 2B are replaced by 19
// and 18 respectively before computing the key.
//
// The 15-digit shape alone is weak evidence, so detect() only reports
// candidates whose MOD-97 key checks out, at high confidence.

const NIR_RE = /^[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{6}\d{2}$/;
const CANDIDATE_RE =
  /\b(?:[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}|[12] \d{2} (?:0[1-9]|1[0-2]) (?:\d{2}|2[AB]) \d{3} \d{3} \d{2})\b/gi;

export function isValidFrNir(value) {
  if (typeof value !== 'string') return false;
  const nir = value.replace(/\s/g, '').toUpperCase();
  if (!NIR_RE.test(nir)) return false;
  const key = Number(nir.slice(13));
  if (key < 1 || key > 97) return false;
  const base = nir.slice(0, 13).replace('2A', '19').replace('2B', '18');
  return 97 - (Number(base) % 97) === key;
}

export const frNirValidator = {
  id: 'fr-nir',
  label: 'French NIR / INSEE',
  category: 'national-id',
  country: 'FR',
  detect(text) {
    const findings = [];
    for (const match of text.matchAll(CANDIDATE_RE)) {
      const value = match[0];
      if (!isValidFrNir(value)) continue;
      findings.push({
        type: 'fr-nir',
        value,
        start: match.index,
        end: match.index + value.length,
        confidence: 0.99,
        category: 'national-id',
        country: 'FR',
      });
    }
    return findings;
  },
};
