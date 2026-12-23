import { ibanValidator, isValidIban } from './iban.mjs';
import { paymentCardValidator, isValidLuhn, isValidPaymentCard } from './payment-card.mjs';
import { fiHetuValidator, isValidFiHetu } from './fi-hetu.mjs';
import { frNirValidator, isValidFrNir } from './fr-nir.mjs';
import { inAadhaarValidator, isValidInAadhaar } from './in-aadhaar.mjs';
import { sePersonnummerValidator, isValidSePersonnummer } from './se-personnummer.mjs';
import { deSteuerIdValidator, isValidDeSteuerId } from './de-steuerid.mjs';
import { brCpfValidator, isValidBrCpf } from './br-cpf.mjs';
import { usSsnValidator, isValidUsSsn } from './us-ssn.mjs';
import { jpMyNumberValidator, isValidJpMyNumber } from './jp-mynumber.mjs';
import {
  secretsValidator,
  emailValidator,
  phoneValidator,
  isValidJwt
} from './secrets.mjs';

const DEFAULT_VALIDATORS = Object.freeze([
  ibanValidator,
  paymentCardValidator,
  fiHetuValidator,
  frNirValidator,
  inAadhaarValidator,
  sePersonnummerValidator,
  deSteuerIdValidator,
  brCpfValidator,
  usSsnValidator,
  jpMyNumberValidator,
  secretsValidator,
  emailValidator,
  phoneValidator
]);

const registry = new Map();

export function resetValidators() {
  registry.clear();
  for (const v of DEFAULT_VALIDATORS) {
    registry.set(v.id, v);
  }
}

resetValidators();

function normalizeCategoryKey(value) {
  return String(value || 'custom').toLowerCase().trim().replace(/_/g, '-');
}

export function registerValidator(validator) {
  if (!validator || typeof validator.id !== 'string' || !validator.id.trim()) {
    throw new TypeError('Validator must define a non-empty string "id".');
  }
  const detectFn = validator.detect;
  if (typeof detectFn !== 'function') {
    throw new TypeError(`Validator "${validator.id}" must provide a detect(text) function.`);
  }
  const normalized = Object.freeze({
    id: validator.id.trim(),
    label: validator.label || validator.id.trim(),
    category: normalizeCategoryKey(validator.category || 'custom'),
    country: validator.country || 'INTL',
    detect(text, opts) {
      return detectFn.call(normalized, text, opts);
    }
  });
  registry.set(normalized.id, normalized);
  return normalized;
}

export function unregisterValidator(id) {
  return registry.delete(id);
}

export function getValidators() {
  return Object.freeze(Array.from(registry.values()));
}

function expandCategorySet(items) {
  const set = new Set();
  for (const raw of items) {
    if (!raw) continue;
    const rawLower = String(raw).toLowerCase().trim();
    const key = normalizeCategoryKey(rawLower);
    if (key === 'pii') {
      set.add('financial');
      set.add('national-id');
      set.add('contact');
    } else if (key === 'secrets') {
      set.add('secret');
    } else if (key === 'emails') {
      set.add('email');
    } else if (key === 'phones') {
      set.add('phone');
    } else {
      set.add(key);
      set.add(rawLower);
    }
  }
  return set;
}

function resolveNonOverlapping(candidates) {
  if (candidates.length <= 1) return candidates;
  const ranked = candidates.slice().sort((a, b) => {
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    const confDiff = (b.confidence || 0) - (a.confidence || 0);
    if (confDiff !== 0) return confDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const candidate of ranked) {
    let overlaps = false;
    for (let i = 0; i < accepted.length; i++) {
      const other = accepted[i];
      if (candidate.start < other.end && other.start < candidate.end) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) accepted.push(candidate);
  }

  return accepted.sort((a, b) => a.start - b.start);
}

export function scanText(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) return [];

  const includeEmails = options.includeEmails !== false;
  const includePhones = options.includePhones !== false;

  const allowCategories = Array.isArray(options.categories) && options.categories.length > 0
    ? expandCategorySet(options.categories)
    : null;
  const denyCategories = Array.isArray(options.excludeCategories) && options.excludeCategories.length > 0
    ? expandCategorySet(options.excludeCategories)
    : null;
  const allowValidators = Array.isArray(options.validators) && options.validators.length > 0
    ? new Set(options.validators.map((v) => String(v).toLowerCase()))
    : null;
  const allowCountries = Array.isArray(options.countries) && options.countries.length > 0
    ? new Set(options.countries.map((c) => String(c).toUpperCase()))
    : null;

  const activeList = Array.isArray(options.customValidators) && options.customValidators.length > 0
    ? [...registry.values(), ...options.customValidators]
    : Array.from(registry.values());

  const safeOptions = Object.freeze({ ...options });

  const rawMatches = [];
  for (const validator of activeList) {
    if (!includeEmails && validator.id === 'email') continue;
    if (!includePhones && validator.id === 'phone') continue;

    const detected = validator.detect(text, safeOptions);
    if (!Array.isArray(detected) || detected.length === 0) continue;

    for (const item of detected) {
      if (!item || typeof item.start !== 'number' || typeof item.end !== 'number' || item.end <= item.start) {
        continue;
      }
      const matchId = (item.id || validator.id).toLowerCase();
      const matchIdNormalized = normalizeCategoryKey(matchId);
      const matchCategory = normalizeCategoryKey(item.category || validator.category || 'custom');
      const matchCountry = (item.country || validator.country || 'INTL').toUpperCase();

      if (!includeEmails && matchIdNormalized === 'email') continue;
      if (!includePhones && matchIdNormalized === 'phone') continue;

      if (
        allowCategories &&
        !allowCategories.has(matchCategory) &&
        !allowCategories.has(matchId) &&
        !allowCategories.has(matchIdNormalized)
      ) {
        continue;
      }
      if (
        denyCategories &&
        (denyCategories.has(matchCategory) || denyCategories.has(matchId) || denyCategories.has(matchIdNormalized))
      ) {
        continue;
      }
      if (
        allowValidators &&
        !allowValidators.has(matchId) &&
        !allowValidators.has(matchIdNormalized) &&
        !allowValidators.has(validator.id.toLowerCase())
      ) {
        continue;
      }
      if (allowCountries && !allowCountries.has(matchCountry)) {
        continue;
      }

      rawMatches.push({
        start: item.start,
        end: item.end,
        value: item.value ?? text.slice(item.start, item.end),
        id: item.id || validator.id,
        label: item.label || validator.label || validator.id,
        category: matchCategory,
        country: matchCountry,
        confidence: typeof item.confidence === 'number' ? item.confidence : 0.9
      });
    }
  }

  return resolveNonOverlapping(rawMatches);
}

export function redactTextWithStats(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    return { text: typeof text === 'string' ? text : '', matches: [], count: 0 };
  }
  const matches = scanText(text, options);
  if (matches.length === 0) {
    return { text, matches: [], count: 0 };
  }

  const maskChar = typeof options.maskChar === 'string' && options.maskChar.length > 0
    ? options.maskChar[0]
    : '*';

  let out = '';
  let cursor = 0;
  for (const match of matches) {
    out += text.slice(cursor, match.start);
    if (typeof options.replacement === 'function') {
      out += String(options.replacement(match));
    } else if (typeof options.replacement === 'string') {
      out += options.replacement;
    } else if (options.preserveLength) {
      out += maskChar.repeat(match.end - match.start);
    } else {
      out += `[REDACTED:${match.id.toUpperCase()}]`;
    }
    cursor = match.end;
  }
  out += text.slice(cursor);

  return { text: out, matches, count: matches.length };
}

export function redactText(text, options = {}) {
  return redactTextWithStats(text, options).text;
}

export {
  ibanValidator,
  isValidIban,
  paymentCardValidator,
  isValidLuhn,
  isValidPaymentCard,
  fiHetuValidator,
  isValidFiHetu,
  frNirValidator,
  isValidFrNir,
  inAadhaarValidator,
  isValidInAadhaar,
  sePersonnummerValidator,
  isValidSePersonnummer,
  deSteuerIdValidator,
  isValidDeSteuerId,
  brCpfValidator,
  isValidBrCpf,
  usSsnValidator,
  isValidUsSsn,
  jpMyNumberValidator,
  isValidJpMyNumber,
  secretsValidator,
  emailValidator,
  phoneValidator,
  isValidJwt
};
