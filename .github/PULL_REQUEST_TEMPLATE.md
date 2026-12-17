## Summary

Describe what this pull request adds or fixes and which DOMScrub surface it touches (`packages/domscrub`, `packages/smart-canvas-pdf`, `action/`, `extension/`, or `website/`).

## Verification Checklist

- [ ] **Zero Runtime Dependencies**: No third-party runtime packages were added to `domscrub`, `smart-canvas-pdf`, `action/`, or `extension/`.
- [ ] **Mathematical Precision & Synthetic Tests**: Any new or modified validator verifies official check-digit math and tests both valid synthetic vectors and flipped-digit invalid vectors (zero real PII committed).
- [ ] **Strict Offline Privacy Bar**: If touching `extension/`, `connect-src 'none'` is preserved with zero `<all_urls>`, zero `chrome.identity`, zero `chrome.storage.sync`, and zero external network requests.
- [ ] **All Local Test Suites Pass (`npm test`)**:
  - `node --test action/supply-chain-guard.test.mjs`
  - `node --test action/action.test.mjs`
  - `node --test packages/smart-canvas-pdf/tests/pdf.test.mjs`
  - `node --test packages/domscrub/tests/domscrub.test.mjs`
  - `node extension/tests/run-tests.mjs`
