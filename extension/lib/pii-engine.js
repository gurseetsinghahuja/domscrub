/**
 * ES Module entry point for DOMScrub's Mathematical PII & Secret Scanner.
 * Re-exports all validators, text scanners, DOM coordinate scanners, and canvas mappers
 * from `pii-core.js` so the exact same implementation powers content scripts, service workers,
 * Studio UI, and Node.js verification tests.
 */

import './pii-core.js';

const engine = globalThis.__DOMSCRUB_PII__;

export const {
  DEFAULT_CATEGORIES,
  validateLuhn,
  validatePaymentCard,
  validateIBAN,
  validateFinnishHetu,
  validateAadhaar,
  validateSwedishPersonnummer,
  validateGermanSteuerId,
  validateUsSsn,
  validateFrenchNir,
  validateBrazilianCpf,
  validateJapaneseMyNumber,
  validateUkNhsNumber,
  validateJwt,
  validateApiKey,
  validateEmail,
  validatePhoneNumber,
  maskDetectedValue,
  scanTextForPii,
  sanitizeMetadataText,
  sanitizeMetadataUrl,
  formatSafeDisplayUrl,
  classifySensitiveInput,
  scanDomForPiiRects,
  mapPiiRectsToImageAnnotations
} = engine;

export default engine;
