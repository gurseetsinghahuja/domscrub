# Contributing to DOMScrub

Thank you for helping protect everyday people and developers from leaking personal IDs, banking details, session cookies, and GPS coordinates. Our goal is to support **30+ country National ID and tax checksum validators** with zero false positives and zero runtime dependencies.

## Add a Country Validator in ~25 Lines

Every country validator lives in `packages/domscrub/src/validators/<country-code>-<id>.mjs`, freezes its exported definition with `Object.freeze`, and uses a real mathematical check-digit algorithm so ordinary numbers are never misclassified:

```js
// Example: packages/domscrub/src/validators/no-fodselsnummer.mjs
const W1 = Object.freeze([3, 7, 6, 1, 8, 9, 4, 5, 2]);
const W2 = Object.freeze([5, 4, 3, 2, 7, 6, 5, 4, 3, 2]);
const mod11 = (digits, w) => { const r = 11 - (w.reduce((s, k, i) => s + digits[i] * k, 0) % 11); return r === 11 ? 0 : r; };

export const noFodselsnummerValidator = Object.freeze({
  id: 'no-fodselsnummer',
  label: 'Norwegian Fodselsnummer',
  category: 'national-id',
  country: 'NO',
  detect(text) {
    const out = [];
    for (const m of String(text || '').matchAll(/\b(\d{6})[- ]?(\d{5})\b/g)) {
      const dd = Number(m[1].slice(0, 2));
      const mm = Number(m[1].slice(2, 4));
      if (!((dd >= 1 && dd <= 31) || (dd >= 41 && dd <= 71)) || mm < 1 || mm > 12) continue;
      const d = (m[1] + m[2]).split('').map(Number);
      if (mod11(d, W1) === d[9] && mod11(d, W2) === d[10]) {
        out.push({ start: m.index, end: m.index + m[0].length, value: m[0], id: 'no-fodselsnummer', label: 'Norwegian Fodselsnummer', category: 'national-id', country: 'NO', confidence: 0.98 });
      }
    }
    return out;
  }
});
```

### 3 Steps to Ship Your PR

1. **Create the validator module**: Add `packages/domscrub/src/validators/<iso2>-<name>.mjs` using pure ES module JavaScript (`Object.freeze` on exports, zero npm dependencies, linear-time regex without nested unbounded quantifiers) and register it in `packages/domscrub/src/validators/index.mjs`.
2. **Add synthetic valid and invalid unit tests**: In `packages/domscrub/tests/domscrub.test.mjs`, test at least two **mathematically valid synthetic IDs** and two **single-digit-flipped or impossible-date invalid IDs** to prove false-positive rejection. Never commit real citizen numbers.
3. **Run the local verification suite**:
   ```bash
   npm test
   # Or run individual zero-dependency suites directly:
   node --test action/supply-chain-guard.test.mjs
   node --test action/action.test.mjs
   node --test packages/domscrub/tests/domscrub.test.mjs
   node --test packages/smart-canvas-pdf/tests/pdf.test.mjs
   node extension/tests/run-tests.mjs
   ```

## Automated CI, Supply-Chain Guard & Security PR Review

Every pull request opened against `main` runs through our automated verification pipeline:

* **Supply-Chain & Trojan-Source PR Guard (`action/supply-chain-guard.test.mjs`)**: Runs first in CI before any package manager step to block npm lifecycle hooks (`postinstall`, `preinstall`, `prepare`), outbound network or execution primitives, Trojan-Source BiDi and invisible Unicode characters, unfrozen validators, and 50 KB ReDoS regressions (`< 50ms` budget per validator).
* **Multi-Version Node Matrix (`.github/workflows/ci.yml`)**: Runs unit tests across Node.js 20 and Node.js 22 for the GitHub Action, `domscrub`, `smart-canvas-pdf`, the Manifest V3 browser extension privacy audit, and the static `domscrub.tech` Astro build audit.
* **Self-Dogfooded Leak Guard**: Runs `action/index.mjs` against the pull request workspace to block unsanitized `.har` files, accidental EXIF GPS `0x8825` tags in documentation screenshots, or live credentials.
* **OpenSSF Scorecard (`.github/workflows/scorecard.yml`)**: Continuously verifies least-privilege workflow token permissions, 40-character SHA-pinned GitHub Actions, and zero binary bloat.
* **Automated Static & Maintainer Security Review**: Pull requests undergo automated static analysis and AI-assisted security checks focusing on regular-expression linear time complexity, mathematical check-digit accuracy against official government specifications, strict `connect-src 'none'` preservation in `extension/`, and zero third-party runtime dependencies.

## License & Attribution

By contributing to DOMScrub, you agree that your contributions will be licensed under the [MIT License](./LICENSE).
