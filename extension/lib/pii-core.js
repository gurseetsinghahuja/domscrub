/**
 * DOMScrub Pre-Capture Mathematical PII & Secret Engine (Universal Core).
 * Zero dependencies, zero network calls, <5ms execution on typical web pages.
 * Runs identically in classic content scripts (via chrome.scripting.executeScript),
 * MV3 ES module contexts, and Node.js unit test suites.
 */

((root) => {
  if (
    Object.prototype.hasOwnProperty.call(root, '__DOMSCRUB_PII__') &&
    root.__DOMSCRUB_PII__ &&
    typeof root.__DOMSCRUB_PII__.scanDomForPiiRects === 'function'
  ) {
    return;
  }

  /* ======================== 1. Mathematical Lookup Tables (Deep-Frozen) ======================== */

  // Official ISO 13616 country IBAN exact lengths
  const IBAN_LENGTHS = Object.freeze({
    AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29,
    BG: 22, CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, EE: 20, FO: 18,
    FI: 18, FR: 27, GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28,
    IS: 26, IQ: 23, IE: 22, IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30,
    LV: 21, LB: 28, LI: 21, LT: 20, LU: 20, MT: 31, MR: 27, MU: 30, MC: 27,
    MD: 24, ME: 22, NL: 18, MK: 19, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25,
    QA: 29, RO: 24, LC: 32, SM: 27, ST: 25, SA: 24, RS: 22, SC: 31, SK: 24,
    SI: 19, ES: 24, SE: 24, CH: 21, TL: 23, TN: 24, TR: 26, UA: 29, AE: 23,
    GB: 22, VA: 22, VG: 24
  });

  // Finnish DVV HETU Modulo-31 check characters
  const HETU_CHECK_CHARS = '0123456789ABCDEFHJKLMNPRSTUVWXY';

  // Dihedral D5 Verhoeff multiplication & permutation tables (Indian Aadhaar)
  const VERHOEFF_D = Object.freeze(
    [
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
      [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
      [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
      [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
      [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
      [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
      [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
    ].map((row) => Object.freeze(row))
  );

  const VERHOEFF_P = Object.freeze(
    [
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
      [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
      [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
      [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
      [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
      [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
    ].map((row) => Object.freeze(row))
  );

  const DEFAULT_CATEGORIES = Object.freeze({
    secrets: true,
    financial: true,
    nationalId: true,
    emails: true,
    phones: true,
    inputs: true
  });

  // Official ITU-T E.164 assigned country calling codes (prefix-free 1, 2, and 3 digit table)
  const ITU_CALLING_CODES = Object.freeze(
    new Set([
      '1', '7',
      '20', '27', '30', '31', '32', '33', '34', '36', '39',
      '40', '41', '43', '44', '45', '46', '47', '48', '49',
      '51', '52', '53', '54', '55', '56', '57', '58',
      '60', '61', '62', '63', '64', '65', '66',
      '81', '82', '84', '86',
      '90', '91', '92', '93', '94', '95', '98',
      '211', '212', '213', '216', '218',
      '220', '221', '222', '223', '224', '225', '226', '227', '228', '229',
      '230', '231', '232', '233', '234', '235', '236', '237', '238', '239',
      '240', '241', '242', '243', '244', '245', '246', '247', '248', '249',
      '250', '251', '252', '253', '254', '255', '256', '257', '258',
      '260', '261', '262', '263', '264', '265', '266', '267', '268', '269',
      '290', '291', '297', '298', '299',
      '350', '351', '352', '353', '354', '355', '356', '357', '358', '359',
      '370', '371', '372', '373', '374', '375', '376', '377', '378', '380', '381', '382', '383', '385', '386', '387', '389',
      '420', '421', '423',
      '500', '501', '502', '503', '504', '505', '506', '507', '508', '509',
      '590', '591', '592', '593', '594', '595', '596', '597', '598', '599',
      '670', '672', '673', '674', '675', '676', '677', '678', '679',
      '680', '681', '682', '683', '685', '686', '687', '688', '689', '690', '691', '692',
      '850', '852', '853', '855', '856', '880', '886',
      '960', '961', '962', '963', '964', '965', '966', '967', '968',
      '970', '971', '972', '973', '974', '975', '976', '977',
      '992', '993', '994', '995', '996', '998'
    ])
  );

  /* ======================== 2. Calendar & Checksum Helpers ======================== */

  function isValidCalendarDate(year, month, day) {
    if (month < 1 || month > 12 || day < 1 || day > 31) return false;
    const monthLengths = [
      31,
      (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28,
      31,
      30,
      31,
      30,
      31,
      31,
      30,
      31,
      30,
      31
    ];
    return day <= monthLengths[month - 1];
  }

  function hasAllIdenticalChars(str) {
    if (!str || str.length < 2) return false;
    const first = str[0];
    for (let i = 1; i < str.length; i++) {
      if (str[i] !== first) return false;
    }
    return true;
  }

  /**
   * Pure Luhn (MOD 10) checksum validator on digit strings.
   */
  function validateLuhn(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const digits = raw.replace(/[\s-]+/g, '');
    if (!/^\d{2,24}$/.test(digits) || hasAllIdenticalChars(digits)) return false;

    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  /**
   * Payment card validator (13 to 19 digits, valid IIN network prefix + Luhn MOD-10).
   */
  function validatePaymentCard(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const digits = raw.replace(/[\s-]+/g, '');
    if (!/^\d{13,19}$/.test(digits) || hasAllIdenticalChars(digits)) return false;

    // Require recognized major card network prefix (Visa 4, MC 51-55 / 2221-2720, Amex 34/37, Discover/UnionPay 6, JCB/Diners 3)
    const first = digits[0];
    if (first === '4') {
      if (digits.length !== 13 && digits.length !== 16 && digits.length !== 19) return false;
    } else if (first === '5') {
      const p2 = Number(digits.slice(0, 2));
      if (p2 < 50 || p2 > 59 || digits.length < 16) return false;
    } else if (first === '2') {
      const p4 = Number(digits.slice(0, 4));
      if (p4 < 2221 || p4 > 2720 || digits.length !== 16) return false;
    } else if (first === '3') {
      const p2 = Number(digits.slice(0, 2));
      const valid3 = (p2 === 34 || p2 === 37) ? digits.length === 15 : (p2 === 30 || p2 === 35 || p2 === 36 || p2 === 38);
      if (!valid3) return false;
    } else if (first === '6') {
      if (digits.length < 16 || digits.length > 19) return false;
    } else {
      return false;
    }

    return validateLuhn(digits);
  }

  /**
   * ISO 13616 MOD-97 IBAN validator.
   */
  function validateIBAN(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const clean = raw.replace(/[\s-]+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;

    const country = clean.slice(0, 2);
    const expectedLen = IBAN_LENGTHS[country];
    if (!expectedLen || clean.length !== expectedLen) return false;

    const rearranged = clean.slice(4) + clean.slice(0, 4);
    let rem = 0;
    for (let i = 0; i < rearranged.length; i++) {
      const code = rearranged.charCodeAt(i);
      if (code >= 48 && code <= 57) {
        rem = (rem * 10 + (code - 48)) % 97;
      } else if (code >= 65 && code <= 90) {
        const val = code - 55; // A=10 .. Z=35
        rem = (rem * 100 + val) % 97;
      } else {
        return false;
      }
    }
    return rem === 1;
  }

  /**
   * Finnish Personal Identity Code (HETU / henkilotunnus) Modulo-31 validator.
   */
  function validateFinnishHetu(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim().toUpperCase();
    const m = /^(\d{2})(\d{2})(\d{2})([+\-ABCDEFUVWXY])(\d{3})([0-9A-FHJ-NPR-Y])$/.exec(trimmed);
    if (!m) return false;

    const day = Number(m[1]);
    const month = Number(m[2]);
    const yy = Number(m[3]);
    const sep = m[4];
    const indiv = Number(m[5]);
    const check = m[6];

    let century = 1900;
    if (sep === '+') century = 1800;
    else if ('ABCDEF'.includes(sep)) century = 2000;

    if (!isValidCalendarDate(century + yy, month, day)) return false;
    if (indiv < 2 || indiv > 999) return false;

    const nineDigit = Number(`${m[1]}${m[2]}${m[3]}${m[5]}`);
    const expected = HETU_CHECK_CHARS[nineDigit % 31];
    return check === expected;
  }

  /**
   * Indian Aadhaar 12-digit Dihedral D5 Verhoeff checksum validator.
   */
  function validateAadhaar(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const digits = raw.replace(/[\s-]+/g, '');
    if (!/^[2-9]\d{11}$/.test(digits) || hasAllIdenticalChars(digits)) return false;

    let c = 0;
    for (let i = 0; i < 12; i++) {
      const d = digits.charCodeAt(11 - i) - 48;
      c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
    }
    return c === 0;
  }

  /**
   * Swedish Personnummer (and Samordningsnummer) 10/12-digit Luhn validator.
   */
  function validateSwedishPersonnummer(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    const m = /^(?:(19|20))?(\d{2})(\d{2})(\d{2})([-+])(\d{3})(\d)$/.exec(trimmed);
    if (!m) return false;

    const century = m[1] ? Number(m[1]) * 100 : 1900;
    const yy = Number(m[2]);
    const month = Number(m[3]);
    const rawDay = Number(m[4]);
    const realDay = rawDay > 60 ? rawDay - 60 : rawDay;

    if (!isValidCalendarDate(century + yy, month, realDay)) return false;

    const tenDigits = `${m[2]}${m[3]}${m[4]}${m[6]}${m[7]}`;
    return validateLuhn(tenDigits);
  }

  /**
   * German Tax Identification Number (Steuer-ID / IdNr) ISO 7064 MOD 11,10 validator.
   */
  function validateGermanSteuerId(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const digits = raw.replace(/\s+/g, '');
    if (!/^[1-9]\d{10}$/.test(digits)) return false;

    const freq = new Array(10).fill(0);
    let consecutive = 1;
    for (let i = 0; i < 10; i++) {
      const d = digits.charCodeAt(i) - 48;
      freq[d]++;
      if (i > 0) {
        if (digits[i] === digits[i - 1]) {
          consecutive++;
          if (consecutive > 2) return false;
        } else {
          consecutive = 1;
        }
      }
    }

    let zeros = 0;
    let twos = 0;
    let threes = 0;
    for (let d = 0; d < 10; d++) {
      if (freq[d] === 0) zeros++;
      else if (freq[d] === 2) twos++;
      else if (freq[d] === 3) threes++;
      else if (freq[d] > 3) return false;
    }
    const validMultiplicity = (zeros === 1 && twos === 1 && threes === 0) || (zeros === 2 && threes === 1 && twos === 0);
    if (!validMultiplicity) return false;

    let product = 10;
    for (let i = 0; i < 10; i++) {
      let sum = ((digits.charCodeAt(i) - 48) + product) % 10;
      if (sum === 0) sum = 10;
      product = (sum * 2) % 11;
    }
    let check = 11 - product;
    if (check === 10) check = 0;
    return check === (digits.charCodeAt(10) - 48);
  }

  /**
   * US Social Security Number (AAA-GG-SSSS) SSA range validator.
   */
  function validateUsSsn(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw.trim());
    if (!m) return false;
    const [, area, group, serial] = m;
    if (area === '000' || area === '666' || area[0] === '9') return false;
    if (group === '00' || serial === '0000') return false;
    return true;
  }

  /**
   * French NIR / INSEE Social Security Number (15 chars, MOD-97 including Corsica 2A/2B).
   */
  function validateFrenchNir(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const nir = raw.replace(/\s+/g, '').toUpperCase();
    if (!/^[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}$/.test(nir)) return false;
    const key = Number(nir.slice(13));
    if (key < 1 || key > 97) return false;
    const base = nir.slice(0, 13).replace('2A', '19').replace('2B', '18');
    return 97 - (Number(base) % 97) === key;
  }

  /**
   * Brazilian CPF 11-digit Double MOD-11 validator.
   */
  function validateBrazilianCpf(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!/^(?:\d{11}|\d{3}\.\d{3}\.\d{3}-\d{2})$/.test(trimmed)) return false;
    const digits = trimmed.replace(/[.-]/g, '');
    if (hasAllIdenticalChars(digits)) return false;
    const calcCheck = (len) => {
      let sum = 0;
      for (let i = 0; i < len; i++) {
        sum += (digits.charCodeAt(i) - 48) * (len + 1 - i);
      }
      const rem = (sum * 10) % 11;
      return rem === 10 ? 0 : rem;
    };
    return (
      calcCheck(9) === digits.charCodeAt(9) - 48 &&
      calcCheck(10) === digits.charCodeAt(10) - 48
    );
  }

  const JP_MYNUMBER_WEIGHTS = Object.freeze([6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]);

  /**
   * Japanese MyNumber 12-digit Cabinet Office Weighted MOD-11 validator.
   */
  function validateJapaneseMyNumber(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!/^(?:\d{12}|\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4})$/.test(trimmed)) return false;
    const digits = trimmed.replace(/[\s-]+/g, '');
    if (hasAllIdenticalChars(digits)) return false;
    let sum = 0;
    for (let i = 0; i < 11; i++) {
      sum += (digits.charCodeAt(i) - 48) * JP_MYNUMBER_WEIGHTS[i];
    }
    const rem = sum % 11;
    const expected = rem <= 1 ? 0 : 11 - rem;
    return digits.charCodeAt(11) - 48 === expected;
  }

  /**
   * UK NHS Number 10-digit NHS Digital Weighted (10..2) MOD-11 validator.
   */
  function validateUkNhsNumber(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!/^(?:\d{10}|\d{3} \d{3} \d{4}|\d{3}-\d{3}-\d{4})$/.test(trimmed)) return false;
    const digits = trimmed.replace(/[\s-]+/g, '');
    if (hasAllIdenticalChars(digits)) return false;
    let sum = 0;
    for (let i = 0; i < 9; i++) {
      sum += (digits.charCodeAt(i) - 48) * (10 - i);
    }
    const check = 11 - (sum % 11);
    if (check === 10) return false;
    return digits.charCodeAt(9) - 48 === (check === 11 ? 0 : check);
  }

  /**
   * JSON Web Token (JWT) structural + base64url JSON header validator.
   */
  function validateJwt(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const parts = raw.trim().split('.');
    if (parts.length !== 3) return false;
    if (!/^eyJ[A-Za-z0-9_-]{6,}$/.test(parts[0]) || !/^eyJ[A-Za-z0-9_-]{6,}$/.test(parts[1])) {
      return false;
    }
    if (!/^[A-Za-z0-9_-]{6,}$/.test(parts[2])) return false;

    try {
      const b64 = parts[0].replace(/-/g, '+').replace(/_/g, '/');
      const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
      let jsonStr = '';
      if (typeof atob === 'function') {
        jsonStr = atob(padded);
      } else if (typeof Buffer !== 'undefined') {
        jsonStr = Buffer.from(padded, 'base64').toString('utf8');
      }
      const header = JSON.parse(jsonStr);
      return Boolean(header && typeof header === 'object' && (header.alg || header.typ || header.kid));
    } catch {
      return false;
    }
  }

  const API_KEY_PATTERNS = Object.freeze(
    [
      { type: 'stripe_key', label: 'Stripe Key', source: '\\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,99}\\b' },
      { type: 'anthropic_key', label: 'Anthropic Key', source: '\\bsk-ant-[a-zA-Z0-9_-]{20,140}\\b' },
      { type: 'openai_key', label: 'API Secret Key', source: '\\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,160}\\b' },
      { type: 'github_token', label: 'GitHub Token', source: '\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,120}\\b' },
      { type: 'github_pat', label: 'GitHub PAT', source: '\\bgithub_pat_[A-Za-z0-9_]{30,140}\\b' },
      { type: 'aws_key', label: 'AWS Access Key', source: '\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b' },
      { type: 'gcp_key', label: 'Google API Key', source: '\\bAIza[0-9A-Za-z_-]{35}\\b' },
      { type: 'slack_token', label: 'Slack Token', source: '\\bxox[baprs]-[0-9A-Za-z-]{18,120}\\b' }
    ].map((rule) => Object.freeze(rule))
  );

  function validateApiKey(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (validateJwt(trimmed)) return true;
    for (const pat of API_KEY_PATTERNS) {
      const single = new RegExp(`^${pat.source.replace(/^\\b|\\b$/g, '')}$`);
      if (single.test(trimmed)) return true;
    }
    return false;
  }

  function validateEmail(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!/^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/.test(trimmed)) {
      return false;
    }
    if (/@[1-4]x\.(?:png|jpe?g|webp|gif|svg|avif)$/i.test(trimmed)) {
      return false;
    }
    return true;
  }

  /**
   * ITU-T E.164 international phone number validator (+CountryCode + subscriber digits).
   * Supports Unicode BiDi wrappers and NBSP separators used by WhatsApp Web, Telegram, and CRMs,
   * while requiring an explicit '+' and official ITU country calling code to prevent false positives
   * on dates, order IDs, timestamps, or prices.
   */
  function validatePhoneNumber(raw) {
    if (!raw || typeof raw !== 'string') return false;
    const cleaned = raw.replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '').trim();
    if (!cleaned.startsWith('+')) return false;
    if (!/^\+[0-9\s\u00A0\u202F.()-]+$/.test(cleaned)) return false;
    if (cleaned.includes('--') || cleaned.includes('..')) return false;

    let openCount = 0;
    for (let i = 0; i < cleaned.length; i++) {
      if (cleaned[i] === '(') openCount++;
      else if (cleaned[i] === ')') {
        openCount--;
        if (openCount < 0) return false;
      }
    }
    if (openCount !== 0) return false;

    // Normalize optional European trunk prefix '(0)' immediately after the country code
    const withoutTrunkZero = cleaned.replace(/^(\+\d{1,3}[\s\u00A0\u202F.-]*)\(0\)/, '$1');
    const digits = withoutTrunkZero.replace(/\D+/g, '');
    if (digits.length < 9 || digits.length > 15) return false;

    let cc = null;
    for (const len of [1, 2, 3]) {
      const prefix = digits.slice(0, len);
      if (ITU_CALLING_CODES.has(prefix)) {
        cc = prefix;
        break;
      }
    }
    if (!cc) return false;

    const subscriber = digits.slice(cc.length);
    if (subscriber.length < 7 || subscriber.length > 13 || hasAllIdenticalChars(subscriber)) {
      return false;
    }

    // Strict country length rules for high-volume prefixes
    if (cc === '1') {
      if (subscriber.length !== 10 || subscriber[0] < '2' || subscriber[3] < '2') return false;
    } else if (cc === '91') {
      if (subscriber.length !== 10 || subscriber[0] === '0') return false;
    }

    return true;
  }

  /* ======================== 3. Safe Preview Masking ======================== */

  function maskDetectedValue(val, category) {
    const s = String(val || '').replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '').trim();
    if (s.length <= 6) return '••••••';
    if (category === 'emails') {
      const atIdx = s.indexOf('@');
      if (atIdx > 0) {
        return `${s[0]}•••${s.slice(atIdx)}`;
      }
    }
    if (category === 'phones') {
      return `${s.slice(0, 4)}•••••${s.slice(-3)}`;
    }
    return `${s.slice(0, 4)}••••${s.slice(-2)}`;
  }

  /* ======================== 4. Fast Pre-Capture Text Span Scanner ======================== */

  /**
   * Scan a text string for mathematically valid PII and secrets, returning exact character offsets.
   * @param {string} text
   * @param {{ categories?: Partial<typeof DEFAULT_CATEGORIES> }} [opts]
   * @returns {Array<{ start: number, end: number, value: string, masked: string, category: string, type: string, label: string, priority: number }>}
   */
  function scanTextForPii(text, opts = {}) {
    if (!text || typeof text !== 'string' || text.length < 5) return [];

    const cats = { ...DEFAULT_CATEGORIES, ...(opts.categories || {}) };
    const candidates = [];

    const pushCandidate = (start, end, value, category, type, label, priority) => {
      candidates.push({
        start,
        end,
        value,
        masked: maskDetectedValue(value, category),
        category,
        type,
        label,
        priority
      });
    };

    // 1. Secrets & API Keys / JWTs
    if (cats.secrets) {
      for (const pat of API_KEY_PATTERNS) {
        const rx = new RegExp(pat.source, 'g');
        let m;
        while ((m = rx.exec(text)) !== null) {
          pushCandidate(m.index, m.index + m[0].length, m[0], 'secrets', pat.type, pat.label, 100);
        }
      }
      const jwtRx = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
      let jm;
      while ((jm = jwtRx.exec(text)) !== null) {
        if (validateJwt(jm[0])) {
          pushCandidate(jm.index, jm.index + jm[0].length, jm[0], 'secrets', 'jwt', 'JWT Bearer Token', 100);
        }
      }
    }

    // Track IBAN-shaped and 13..19-digit card-shaped spans (including checksum-rejected near-misses)
    // so corrupted IBANs or corrupted 16-digit cards never leak inner slices into 11/12/16-digit matchers.
    const claimedNumericSpans = [];
    const overlapsClaimedSpan = (s, e) => {
      for (let i = 0; i < claimedNumericSpans.length; i++) {
        const sp = claimedNumericSpans[i];
        if (s < sp.end && e > sp.start) return true;
      }
      return false;
    };

    const ibanRx = /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,6})?\b/gi;
    let im;
    while ((im = ibanRx.exec(text)) !== null) {
      const spanStart = im.index;
      const spanEnd = im.index + im[0].length;
      const country = im[0].slice(0, 2).toUpperCase();
      if (IBAN_LENGTHS[country]) {
        claimedNumericSpans.push({ start: spanStart, end: spanEnd });
      }
      if (cats.financial && validateIBAN(im[0])) {
        pushCandidate(spanStart, spanEnd, im[0], 'financial', 'iban', 'IBAN', 95);
      }
    }

    const cardRx =
      /(?<![0-9A-Za-z-]|\d[ -])(?:\d{4}(?: \d{4}){3}(?: \d{1,3})?|\d{4}(?: \d{4}){2} \d{1,3}|\d{4}(?:-\d{4}){3}(?:-\d{1,3})?|\d{4}(?:-\d{4}){2}-\d{1,3}|\d{4}[ -]\d{6}[ -]\d{3,5}|\d{13,19})(?![0-9A-Za-z-]|[ -]\d)/g;
    let cm;
    while ((cm = cardRx.exec(text)) !== null) {
      const spanStart = cm.index;
      const spanEnd = cm.index + cm[0].length;
      const digitCount = cm[0].replace(/[\s-]+/g, '').length;
      if (digitCount < 13 || digitCount > 19) continue;
      if (overlapsClaimedSpan(spanStart, spanEnd)) continue;
      claimedNumericSpans.push({ start: spanStart, end: spanEnd });
      if (cats.financial && validatePaymentCard(cm[0])) {
        pushCandidate(spanStart, spanEnd, cm[0], 'financial', 'payment_card', 'Payment Card', 85);
      }
    }

    // 3. National & Tax IDs (Finnish HETU, Indian Aadhaar, Swedish Personnummer, German Steuer-ID, US SSN)
    if (cats.nationalId) {
      // Finnish HETU
      const hetuRx = /(?<![0-9A-Za-z])\d{6}[+\-ABCDEFUVWXY]\d{3}[0-9A-FHJ-NPR-Y](?![0-9A-Za-z])/gi;
      let hm;
      while ((hm = hetuRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(hm.index, hm.index + hm[0].length)) continue;
        if (validateFinnishHetu(hm[0])) {
          pushCandidate(hm.index, hm.index + hm[0].length, hm[0], 'nationalId', 'fi_hetu', 'Finnish HETU', 92);
        }
      }

      // Swedish Personnummer
      const seRx = /(?<![0-9A-Za-z])(?:19|20)?\d{6}[-+]\d{4}(?![0-9A-Za-z])/g;
      let sm;
      while ((sm = seRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(sm.index, sm.index + sm[0].length)) continue;
        if (validateSwedishPersonnummer(sm[0])) {
          pushCandidate(sm.index, sm.index + sm[0].length, sm[0], 'nationalId', 'se_personnummer', 'Swedish Personnummer', 90);
        }
      }

      // US SSN
      const ssnRx = /(?<![0-9A-Za-z-])\d{3}-\d{2}-\d{4}(?![0-9A-Za-z-])/g;
      let um;
      while ((um = ssnRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(um.index, um.index + um[0].length)) continue;
        if (validateUsSsn(um[0])) {
          pushCandidate(um.index, um.index + um[0].length, um[0], 'nationalId', 'us_ssn', 'US SSN', 90);
        }
      }

      // Indian Aadhaar (Verhoeff 12-digit: XXXX XXXX XXXX, XXXX-XXXX-XXXX, or 12 digits)
      const aadhaarRx = /(?<![0-9A-Za-z]|\d[ -])[2-9]\d{3}(?:[ -]?\d{4}){2}(?![0-9A-Za-z]|[ -]\d)/g;
      let am;
      while ((am = aadhaarRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(am.index, am.index + am[0].length)) continue;
        if (validateAadhaar(am[0])) {
          pushCandidate(am.index, am.index + am[0].length, am[0], 'nationalId', 'in_aadhaar', 'Indian Aadhaar', 88);
        }
      }

      // German Steuer-ID (11 digits, optionally grouped XX XXX XXX XXX)
      const deRx = /(?<![0-9A-Za-z]|\d[ -])[1-9]\d(?:\s?\d{3}){3}(?![0-9A-Za-z]|[ -]\d)/g;
      let dm;
      while ((dm = deRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(dm.index, dm.index + dm[0].length)) continue;
        if (validateGermanSteuerId(dm[0])) {
          pushCandidate(dm.index, dm.index + dm[0].length, dm[0], 'nationalId', 'de_steuer_id', 'German Steuer-ID', 86);
        }
      }

      // French NIR / INSEE (15 chars, MOD-97 including Corsica 2A/2B)
      const frNirRx =
        /(?<![0-9A-Za-z]|\d[ -])(?:[12]\d{2}(?:0[1-9]|1[0-2])(?:\d{2}|2[AB])\d{8}|[12] \d{2} (?:0[1-9]|1[0-2]) (?:\d{2}|2[AB]) \d{3} \d{3} \d{2})(?![0-9A-Za-z]|[ -]\d)/gi;
      let fnm;
      while ((fnm = frNirRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(fnm.index, fnm.index + fnm[0].length)) continue;
        if (validateFrenchNir(fnm[0])) {
          pushCandidate(fnm.index, fnm.index + fnm[0].length, fnm[0], 'nationalId', 'fr_nir', 'French NIR', 91);
        }
      }

      // Brazilian CPF (11 digits: XXX.XXX.XXX-XX or contiguous 11 digits, Double MOD-11)
      const cpfRx =
        /(?<![0-9A-Za-z.\-/]|\d[ -])(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?![0-9A-Za-z]|[.\-/ ]\d)/g;
      let bpm;
      while ((bpm = cpfRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(bpm.index, bpm.index + bpm[0].length)) continue;
        if (validateBrazilianCpf(bpm[0])) {
          pushCandidate(bpm.index, bpm.index + bpm[0].length, bpm[0], 'nationalId', 'br_cpf', 'Brazilian CPF', 85);
        }
      }

      // Japanese MyNumber (12 digits: 4-4-4 grouped, or contiguous 12 digits with nearby MyNumber label; ranked below Verhoeff Aadhaar)
      const jpRx =
        /(?<![0-9A-Za-z-]|\d[ -])(?:\d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}|(?<=(?:\bMy[ _-]?Number\b|\u30de\u30a4\u30ca\u30f3\u30d0\u30fc|\u500b\u4eba\u756a\u53f7)[^\d\n]{0,24})\d{12})(?![0-9A-Za-z-]|[ -]\d)/gi;
      let jpm;
      while ((jpm = jpRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(jpm.index, jpm.index + jpm[0].length)) continue;
        if (validateJapaneseMyNumber(jpm[0])) {
          pushCandidate(jpm.index, jpm.index + jpm[0].length, jpm[0], 'nationalId', 'jp_mynumber', 'Japanese MyNumber', 84);
        }
      }

      // UK NHS Number (10 digits: NNN NNN NNNN, NNN-NNN-NNNN, or NHS-prefixed 10 digits so Unix timestamps never false-positive)
      const gbNhsRx =
        /(?<![A-Za-z0-9+-])(?<!\d[ -])(\d{3} \d{3} \d{4}|\d{3}-\d{3}-\d{4}|(?<=\bNHS\b[^\d\n]{0,20})\d{10})(?![A-Za-z0-9-])(?![ -]\d)/gi;
      let gbm;
      while ((gbm = gbNhsRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(gbm.index, gbm.index + gbm[0].length)) continue;
        if (validateUkNhsNumber(gbm[1])) {
          pushCandidate(gbm.index, gbm.index + gbm[0].length, gbm[1], 'nationalId', 'gb_nhs', 'UK NHS Number', 87);
        }
      }
    }

    // 4. Email addresses (anchored for O(N) linear scan without backtracking)
    if (cats.emails) {
      const emailRx = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])/g;
      let em;
      while ((em = emailRx.exec(text)) !== null) {
        if (validateEmail(em[0])) {
          pushCandidate(em.index, em.index + em[0].length, em[0], 'emails', 'email', 'Email Address', 80);
        }
      }
    }

    // 5. International ITU-T E.164 Phone Numbers (+CountryCode + subscriber digits, linear O(N) scan)
    if (cats.phones) {
      const phoneRx =
        /(?<![0-9A-Za-z+\-.])\+[1-9]\d{0,3}(?:(?:[\s\u00A0\u202F.-]?\(\d{1,5}\)|[\s\u00A0\u202F.-]\d{1,12}){1,5}|\d{6,14})(?![0-9A-Za-z:])/g;
      let pm;
      while ((pm = phoneRx.exec(text)) !== null) {
        if (overlapsClaimedSpan(pm.index, pm.index + pm[0].length)) continue;
        if (validatePhoneNumber(pm[0])) {
          pushCandidate(pm.index, pm.index + pm[0].length, pm[0], 'phones', 'phone_number', 'Phone Number', 78);
        }
      }
    }

    if (candidates.length <= 1) return candidates;

    // Deduplicate overlapping matches: prefer higher priority or longer span
    candidates.sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      if (b.priority !== a.priority) return b.priority - a.priority;
      return (b.end - b.start) - (a.end - a.start);
    });

    const resolved = [];
    for (const c of candidates) {
      let overlaps = false;
      for (let i = 0; i < resolved.length; i++) {
        const r = resolved[i];
        if (c.start < r.end && c.end > r.start) {
          const cLen = c.end - c.start;
          const rLen = r.end - r.start;
          if (c.priority > r.priority || (c.priority === r.priority && cLen > rLen)) {
            resolved[i] = c;
          }
          overlaps = true;
          break;
        }
      }
      if (!overlaps) resolved.push(c);
    }

    return resolved.sort((a, b) => a.start - b.start);
  }

  /* ======================== 5. Sensitive Form Input Classifier ======================== */

  const SENSITIVE_AUTOCOMPLETE = new Set([
    'current-password',
    'new-password',
    'one-time-code',
    'cc-number',
    'cc-csc',
    'cc-exp'
  ]);

  const SENSITIVE_FIELD_RX = /\b(?:pass(?:word|wd|code)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|ssn|hetu|aadhaar|personnummer|steuer[_-]?id|nir|insee|cpf|my[_-]?number|nhs(?:[_-]?number)?|iban|cvv|cvc|card[_-]?number)\b/i;

  function classifySensitiveInput(el, categories = DEFAULT_CATEGORIES) {
    if (!el || !el.tagName) return null;
    const tag = String(el.tagName).toUpperCase();
    if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return null;

    if (tag === 'SELECT') {
      const candidateTexts = [];
      const isListbox = Boolean(el.multiple) || Number(el.size) > 1;
      const opts = el.options || el.children || [];
      if (!isListbox) {
        const idx = typeof el.selectedIndex === 'number' && el.selectedIndex >= 0 ? el.selectedIndex : 0;
        const selOpt = opts[idx];
        if (selOpt) {
          if (selOpt.text || selOpt.textContent) candidateTexts.push(String(selOpt.text || selOpt.textContent));
          if (selOpt.value) candidateTexts.push(String(selOpt.value));
        }
        if (typeof el.value === 'string' && el.value) candidateTexts.push(el.value);
      } else {
        for (let i = 0; i < opts.length; i++) {
          const o = opts[i];
          if (!o) continue;
          if (o.text || o.textContent) candidateTexts.push(String(o.text || o.textContent));
          if (o.value) candidateTexts.push(String(o.value));
        }
      }
      const joined = candidateTexts.join(' | ').trim();
      if (!joined) return null;

      if (categories.inputs !== false) {
        const ac = String(el.getAttribute?.('autocomplete') || el.autocomplete || '').toLowerCase().trim();
        if (ac && SENSITIVE_AUTOCOMPLETE.has(ac)) {
          return { category: 'inputs', type: 'sensitive_input', label: 'Sensitive Select', masked: '••••••••' };
        }
      }

      if (joined.length >= 5) {
        const matches = scanTextForPii(joined, { categories });
        if (matches.length > 0) {
          return {
            category: matches[0].category,
            type: matches[0].type,
            label: matches.length > 1 ? `${matches[0].label} (+${matches.length - 1} more)` : matches[0].label,
            masked: matches[0].masked
          };
        }
      }
      return null;
    }

    const inputType = String(el.type || 'text').toLowerCase();
    if (inputType === 'hidden' || inputType === 'submit' || inputType === 'button' || inputType === 'checkbox' || inputType === 'radio' || inputType === 'file') {
      return null;
    }

    const val = typeof el.value === 'string' ? el.value.trim() : '';

    if (categories.inputs !== false) {
      if (inputType === 'password') {
        return {
          category: 'inputs',
          type: 'password_input',
          label: 'Password Field',
          masked: '••••••••'
        };
      }
      const ac = String(el.getAttribute?.('autocomplete') || el.autocomplete || '').toLowerCase().trim();
      if (ac && SENSITIVE_AUTOCOMPLETE.has(ac) && val.length > 0) {
        return {
          category: 'inputs',
          type: 'sensitive_input',
          label: 'Sensitive Input',
          masked: '••••••••'
        };
      }
      const hint = `${el.name || ''} ${el.id || ''} ${el.getAttribute?.('aria-label') || ''} ${el.placeholder || ''}`;
      if (val.length > 0 && SENSITIVE_FIELD_RX.test(hint)) {
        return {
          category: 'inputs',
          type: 'sensitive_input',
          label: 'Sensitive Input',
          masked: '••••••••'
        };
      }
    }

    if (categories.phones !== false && val.length >= 6) {
      const ac = String(el.getAttribute?.('autocomplete') || el.autocomplete || '').toLowerCase().trim();
      if ((inputType === 'tel' || ac === 'tel' || ac.startsWith('tel-')) && /\d{5,}/.test(val.replace(/\D+/g, ''))) {
        return {
          category: 'phones',
          type: 'phone_input',
          label: 'Phone Field',
          masked: maskDetectedValue(val, 'phones')
        };
      }
    }

    if (val.length >= 5) {
      const matches = scanTextForPii(val, { categories });
      if (matches.length > 0) {
        return {
          category: matches[0].category,
          type: matches[0].type,
          label: matches.length > 1 ? `${matches[0].label} (+${matches.length - 1} more)` : matches[0].label,
          masked: matches[0].masked
        };
      }
    }

    return null;
  }

  /* ======================== 6. Live Light + Shadow DOM Coordinate Scanner ======================== */

  // Generic role mailbox prefixes excluded from handle-only attribute chip redaction
  const GENERIC_MAILBOX_LOCALS = new Set([
    'me', 'info', 'help', 'support', 'contact', 'sales', 'admin', 'hello',
    'team', 'office', 'press', 'media', 'legal', 'privacy', 'security',
    'billing', 'careers', 'jobs', 'noreply', 'no-reply', 'newsletter', 'news'
  ]);

  // Allow visible <svg><text>/<tspan> while skipping non-visual scripts, styles, and SVG definition/metadata nodes
  const SKIP_TAGS = new Set([
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD', 'META', 'LINK',
    'DEFS', 'CLIPPATH', 'MASK', 'PATTERN', 'SYMBOL', 'MARKER',
    'LINEARGRADIENT', 'RADIALGRADIENT', 'STOP', 'TITLE', 'DESC', 'METADATA'
  ]);

  /**
   * Walk Light DOM + open Shadow DOM trees using Range.getClientRects() and input bounds
   * to locate every visible PII / secret bounding box in <5ms.
   *
   * @param {Document | Element} [rootDoc]
   * @param {{
   *   categories?: Partial<typeof DEFAULT_CATEGORIES>,
   *   overlayPrefix?: string,
   *   innerScrollEl?: Element | null
   * }} [opts]
   */
  function scanDomForPiiRects(rootDoc, opts = {}) {
    const doc = rootDoc && rootDoc.nodeType === 9 ? rootDoc : (typeof document !== 'undefined' ? document : null);
    const rootEl = rootDoc && rootDoc.nodeType === 1 ? rootDoc : doc?.documentElement;
    if (!doc || !rootEl) return { items: [], elapsedMs: 0 };

    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const win = doc.defaultView || (typeof window !== 'undefined' ? window : null);
    const scrollX = win ? (win.scrollX || 0) : 0;
    const scrollY = win ? (win.scrollY || 0) : 0;
    const vh = win ? (win.innerHeight || 800) : 800;
    const categories = { ...DEFAULT_CATEGORIES, ...(opts.categories || {}) };
    const overlayPrefix = typeof opts.overlayPrefix === 'string' && opts.overlayPrefix ? opts.overlayPrefix : null;
    const ownElements = opts.ownElements || null;
    const innerScrollEl = opts.innerScrollEl || null;
    const innerScrollOffsetY =
      typeof opts.innerScrollOffsetY === 'number' && Number.isFinite(opts.innerScrollOffsetY)
        ? opts.innerScrollOffsetY
        : null;
    const innerScrollClipRect =
      opts.innerScrollClipRect && typeof opts.innerScrollClipRect === 'object'
        ? opts.innerScrollClipRect
        : null;
    const frameIndex = typeof opts.frameIndex === 'number' && Number.isFinite(opts.frameIndex) ? opts.frameIndex : 0;

    const range = typeof doc.createRange === 'function' ? doc.createRange() : null;
    const rawRects = [];

    const isOwnOverlay = (el) => {
      let cur = el;
      while (cur && cur.nodeType === 1) {
        if (ownElements && typeof ownElements.has === 'function' && ownElements.has(cur)) return true;
        if (overlayPrefix && typeof cur.id === 'string' && cur.id.startsWith(overlayPrefix)) return true;
        cur = cur.parentElement;
      }
      return false;
    };

    const getPositionContext = (el) => {
      if (!win || typeof win.getComputedStyle !== 'function') {
        return { hidden: false, fixedZone: null, inInnerScroll: false };
      }
      let cur = el;
      let fixedZone = null;
      let inInnerScroll = false;

      while (cur && cur.nodeType === 1) {
        if (innerScrollEl && cur === innerScrollEl) {
          inInnerScroll = true;
        }
        const st = win.getComputedStyle(cur);
        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) {
          return { hidden: true, fixedZone: null, inInnerScroll: false };
        }
        if (!fixedZone && st.position === 'fixed') {
          const r = cur.getBoundingClientRect();
          fixedZone = (r.bottom > vh * 0.58 && r.height < vh * 0.45 && r.top >= vh * 0.42) ? 'bottom' : 'top';
        }
        cur = cur.parentElement || (cur.getRootNode && cur.getRootNode().host) || null;
      }
      return { hidden: false, fixedZone, inInnerScroll };
    };

    const pushBox = (rect, meta, posCtx) => {
      if (!rect || rect.width < 2 || rect.height < 2) return;
      let docX = rect.left + scrollX;
      let docY = rect.top + scrollY;

      if (posCtx.inInnerScroll && innerScrollEl) {
        if (innerScrollClipRect) {
          const clipRight = innerScrollClipRect.x + innerScrollClipRect.width;
          const clipBottom = innerScrollClipRect.y + innerScrollClipRect.height;
          if (
            rect.bottom <= innerScrollClipRect.y + 2 ||
            rect.top >= clipBottom - 2 ||
            rect.right <= innerScrollClipRect.x + 2 ||
            rect.left >= clipRight - 2
          ) {
            return;
          }
        }
        const ir = innerScrollEl.getBoundingClientRect();
        const effectiveInnerY = innerScrollOffsetY !== null ? innerScrollOffsetY : (innerScrollEl.scrollTop || 0);
        docX = ir.left + (rect.left - ir.left) + (innerScrollEl.scrollLeft || 0);
        docY = ir.top + (rect.top - ir.top) + effectiveInnerY;
      }

      rawRects.push({
        vpX: rect.left,
        vpY: rect.top,
        docX,
        docY,
        w: rect.width,
        h: rect.height,
        fixedZone: posCtx.fixedZone,
        inInnerScroll: posCtx.inInnerScroll,
        frameIndex,
        category: meta.category,
        type: meta.type,
        label: meta.label,
        masked: meta.masked
      });
    };

    // Iterative stack traversal across Light DOM + open Shadow DOM
    const stack = [rootEl];
    let visited = 0;
    const MAX_NODES = 30000;

    while (stack.length > 0 && visited < MAX_NODES) {
      const node = stack.pop();
      if (!node) continue;

      if (node.nodeType === 1) {
        const tag = String(node.tagName || '').toUpperCase();
        if (SKIP_TAGS.has(tag) || isOwnOverlay(node)) continue;
        visited++;

        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
          const inputMatch = classifySensitiveInput(node, categories);
          if (inputMatch) {
            const posCtx = getPositionContext(node);
            if (!posCtx.hidden) {
              pushBox(node.getBoundingClientRect(), inputMatch, posCtx);
            }
          }
          if (tag === 'SELECT') {
            // Closed <option> children have 0 client rects in Blink; <select> itself was already inspected
            continue;
          }
        }

        // Detect webmail recipient/sender handle chips (e.g. Gmail <span email="user.name@gmail.com">user.name</span>)
        if (categories.emails !== false && typeof node.getAttribute === 'function') {
          const attrEmail = (
            node.getAttribute('email') ||
            node.getAttribute('data-hovercard-id') ||
            node.getAttribute('data-email') ||
            ''
          ).trim();
          if (attrEmail && attrEmail.includes('@') && validateEmail(attrEmail)) {
            const localPart = attrEmail.slice(0, attrEmail.indexOf('@')).toLowerCase();
            if (localPart.length >= 3 && !GENERIC_MAILBOX_LOCALS.has(localPart)) {
              const rawChipText = typeof node.textContent === 'string' ? node.textContent.trim() : '';
              if (rawChipText.length >= 3 && rawChipText.length <= 80 && !rawChipText.includes('@')) {
                const cleanChip = rawChipText
                  .replace(/^[<\s"'(\[]+|[>\s"')\],;:\u25be\u25bc\u25b4\u25b2]+$/g, '')
                  .toLowerCase();
                if (cleanChip === localPart || cleanChip === `@${localPart}`) {
                  const posCtx = getPositionContext(node);
                  if (!posCtx.hidden && typeof node.getBoundingClientRect === 'function') {
                    pushBox(
                      node.getBoundingClientRect(),
                      {
                        category: 'emails',
                        type: 'email',
                        label: 'Email Handle',
                        masked: maskDetectedValue(attrEmail, 'emails')
                      },
                      posCtx
                    );
                  }
                }
              }
            }
          }
        }

        // Detect clickable tel: links (even when visible text omits '+' country prefix)
        if (tag === 'A' && categories.phones !== false && typeof node.getAttribute === 'function') {
          const href = String(node.getAttribute('href') || '').trim();
          if (/^tel:/i.test(href)) {
            const telDigits = href.slice(4).replace(/\D+/g, '');
            const visDigits = String(node.textContent || '').replace(/\D+/g, '');
            if (telDigits.length >= 6 && visDigits.length >= 5) {
              const posCtx = getPositionContext(node);
              if (!posCtx.hidden && typeof node.getBoundingClientRect === 'function') {
                pushBox(
                  node.getBoundingClientRect(),
                  {
                    category: 'phones',
                    type: 'phone_number',
                    label: 'Phone Link',
                    masked: maskDetectedValue(node.textContent || href.slice(4), 'phones')
                  },
                  posCtx
                );
              }
            }
          }
        }

        if (node.shadowRoot) {
          stack.push(node.shadowRoot);
        }
      } else if (node.nodeType === 3 && range) {
        const text = node.nodeValue;
        if (text && text.length >= 5 && /\S/.test(text)) {
          const matches = scanTextForPii(text, { categories });
          if (matches.length > 0) {
            const parentEl =
              node.parentElement || (node.parentNode && node.parentNode.host) || null;
            const posCtx = parentEl
              ? getPositionContext(parentEl)
              : { hidden: false, fixedZone: null, inInnerScroll: false };
            if (!posCtx.hidden) {
              for (const m of matches) {
                try {
                  range.setStart(node, m.start);
                  range.setEnd(node, m.end);
                  const clientRects = range.getClientRects();
                  let pushedCount = 0;
                  for (let i = 0; i < clientRects.length; i++) {
                    const r = clientRects[i];
                    if (r && r.width >= 2 && r.height >= 2) {
                      pushBox(r, m, posCtx);
                      pushedCount++;
                    }
                  }
                  // Fallback for <svg><text> / <tspan> nodes if range.getClientRects() returns empty
                  if (pushedCount === 0 && parentEl && typeof parentEl.getBoundingClientRect === 'function') {
                    pushBox(parentEl.getBoundingClientRect(), m, posCtx);
                  }
                } catch {
                  // Ignore detached text nodes
                }
              }
            }
          }
        }
        continue;
      }

      const childNodes = node.childNodes;
      if (childNodes && childNodes.length) {
        for (let i = childNodes.length - 1; i >= 0; i--) {
          stack.push(childNodes[i]);
        }
      }
    }

    const elapsedMs = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0;
    return { items: rawRects, elapsedMs };
  }

  /* ======================== 7. Metadata, URL & Filename PII Sanitizers ======================== */

  const SENSITIVE_URL_KEY_RX =
    /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|session(?:id|_id)?|api[_-]?key|apikey|key|client[_-]?secret|private[_-]?key|secret|pass(?:word|wd|code)?|pwd|jwt|bearer|sig|signature|auth|code|cvv|cvc|pin|ssn|hetu|aadhaar|nir|insee|cpf|my[_-]?number|nhs(?:[_-]?number)?|iban)$/i;

  const AUTH_SCHEME_TEXT_RX = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/-]+=*/gi;

  function safeDecodePercent(str) {
    if (!str || typeof str !== 'string' || !str.includes('%')) return str || '';
    try {
      return decodeURIComponent(str);
    } catch {
      return str.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
    }
  }

  /**
   * Scrub secrets, auth schemes, URL userinfo, and mathematical PII from metadata strings
   * (PDF /Info /Title, PDF vector headers, titles, and download filenames).
   * @param {string} text
   * @param {{ replacement?: string, categories?: Partial<typeof DEFAULT_CATEGORIES>, decodePercent?: boolean }} [opts]
   * @returns {string}
   */
  function sanitizeMetadataText(text, opts = {}) {
    if (!text || typeof text !== 'string') return '';
    const replacement = opts.replacement !== undefined ? String(opts.replacement) : '[REDACTED]';
    const categories = opts.categories || DEFAULT_CATEGORIES;

    let out = text.replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s?#@]+@)/gi, (_m, scheme) => scheme);
    out = out.replace(AUTH_SCHEME_TEXT_RX, (_m, scheme) => (replacement ? `${scheme} ${replacement}` : ''));

    if (opts.decodePercent !== false && /%[0-9A-Fa-f]{2}/.test(out)) {
      out = safeDecodePercent(out);
    }

    const matches = scanTextForPii(out, { categories });
    if (matches.length === 0) return out;

    for (let i = matches.length - 1; i >= 0; i--) {
      const m = matches[i];
      out = out.slice(0, m.start) + replacement + out.slice(m.end);
    }
    return out;
  }

  function scrubUrlParamsString(rawParams, opts = {}, depth = 0) {
    if (!rawParams || depth > 4) return { text: rawParams, changed: false };
    const replacement = opts.replacement !== undefined ? String(opts.replacement) : '[REDACTED]';
    const categories = opts.categories || DEFAULT_CATEGORIES;
    const params = new URLSearchParams(rawParams);
    const pairs = [];
    let changed = false;

    for (const [k, v] of params.entries()) {
      if (SENSITIVE_URL_KEY_RX.test(k) && v) {
        pairs.push([k, replacement]);
        changed = true;
      } else if (v) {
        let nextVal = v;
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) {
          nextVal = sanitizeMetadataUrl(v, opts, depth + 1);
        } else {
          nextVal = sanitizeMetadataText(v, { replacement, categories, decodePercent: true });
        }
        if (nextVal !== v) changed = true;
        pairs.push([k, nextVal]);
      } else {
        pairs.push([k, v]);
      }
    }

    if (!changed) return { text: rawParams, changed: false };
    const encoded = pairs
      .map(([k, v]) => {
        const ek = encodeURIComponent(k);
        const ev = encodeURIComponent(v).replace(/%5B/gi, '[').replace(/%5D/gi, ']');
        return `${ek}=${ev}`;
      })
      .join('&');
    return { text: encoded, changed: true };
  }

  /**
   * Sanitize a URL for PDF footers, metadata, and export artifacts:
   * strips Basic Auth userinfo, scrubs decoded pathname PII segments, redacts sensitive query
   * parameters and PII values, and scrubs OAuth/token `#fragment` values.
   * Clean URLs without secrets or PII are returned untouched.
   * @param {string} rawUrl
   * @param {{ replacement?: string, categories?: Partial<typeof DEFAULT_CATEGORIES> }} [opts]
   * @returns {string}
   */
  function sanitizeMetadataUrl(rawUrl, opts = {}, depth = 0) {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    if (depth > 4) return sanitizeMetadataText(rawUrl, opts);
    const replacement = opts.replacement !== undefined ? String(opts.replacement) : '[REDACTED]';
    const categories = opts.categories || DEFAULT_CATEGORIES;

    try {
      const u = new URL(rawUrl);
      let touched = false;

      if (u.username || u.password) {
        u.username = '';
        u.password = '';
        touched = true;
      }

      const leadingSlash = u.pathname.startsWith('/');
      const trailingSlash = u.pathname.length > 1 && u.pathname.endsWith('/');
      const rawSegs = u.pathname.split('/').filter(Boolean);
      const cleanSegs = [];
      for (const seg of rawSegs) {
        const decoded = safeDecodePercent(seg);
        const scrubbed = sanitizeMetadataText(decoded, { replacement, categories, decodePercent: true });
        if (scrubbed !== decoded) {
          touched = true;
          if (scrubbed.trim()) {
            cleanSegs.push(encodeURIComponent(scrubbed).replace(/%5B/gi, '[').replace(/%5D/gi, ']'));
          }
        } else {
          cleanSegs.push(seg);
        }
      }

      let cleanPath = u.pathname;
      if (touched) {
        cleanPath =
          (leadingSlash ? '/' : '') +
          cleanSegs.join('/') +
          (trailingSlash && cleanSegs.length > 0 ? '/' : '');
        if (!cleanPath && leadingSlash) cleanPath = '/';
      }

      let cleanSearch = u.search;
      if (u.search && u.search.length > 1) {
        const qRes = scrubUrlParamsString(u.search.slice(1), opts, depth + 1);
        if (qRes.changed) {
          cleanSearch = qRes.text ? `?${qRes.text}` : '';
          touched = true;
        }
      }

      let cleanHash = u.hash;
      if (u.hash && u.hash.length > 1) {
        const frag = u.hash.slice(1);
        if (frag.includes('=')) {
          const fRes = scrubUrlParamsString(frag, opts, depth + 1);
          if (fRes.changed) {
            cleanHash = fRes.text ? `#${fRes.text}` : '';
            touched = true;
          }
        } else {
          const decodedFrag = safeDecodePercent(frag);
          const scrubbedFrag = sanitizeMetadataText(decodedFrag, {
            replacement,
            categories,
            decodePercent: true
          });
          if (scrubbedFrag !== decodedFrag) {
            cleanHash = scrubbedFrag ? `#${encodeURIComponent(scrubbedFrag).replace(/%5B/gi, '[').replace(/%5D/gi, ']')}` : '';
            touched = true;
          }
        }
      }

      if (!touched) return rawUrl;
      if (u.protocol === 'file:') {
        return `file://${cleanPath}`;
      }
      return `${u.protocol}//${u.host}${cleanPath}${cleanSearch}${cleanHash}`;
    } catch {
      return sanitizeMetadataText(rawUrl, { replacement, categories, decodePercent: true });
    }
  }

  /**
   * Format a compact, PII-scrubbed host + path label for browser-window frame pills and history subtitles.
   * Strips userinfo, query params, and hashes, and redacts any PII inside decoded path segments.
   * @param {string} rawUrl
   * @returns {string}
   */
  function formatSafeDisplayUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return '';
    try {
      const u = new URL(rawUrl);
      const segs = u.pathname.split('/').filter(Boolean);
      const cleanSegs = segs.map((seg) => {
        const decoded = safeDecodePercent(seg);
        const scrubbed = sanitizeMetadataText(decoded, { replacement: '[REDACTED]', decodePercent: true });
        return scrubbed !== decoded ? scrubbed : seg;
      });
      const host = u.protocol === 'file:' ? 'local-file' : u.host;
      const pathStr = cleanSegs.length > 0 ? `/${cleanSegs.join('/')}` : '';
      return `${host}${pathStr}`;
    } catch {
      return sanitizeMetadataText(rawUrl, { replacement: '[REDACTED]', decodePercent: true });
    }
  }

  /* ======================== 8. Map DOM Coordinates to Stitched Canvas Pixels ======================== */

  /**
   * Transform scanned DOM rects into exact stitched output image pixel coordinates
   * across Full-Page, Inner-Scroll Dashboard, Visible Viewport, Custom Area, and DOM Element modes.
   *
   * @param {Array<object>} rawItems
   * @param {{
   *   mode: 'full' | 'visible' | 'area' | 'element',
   *   outputScale: number,
   *   outputScaleX?: number,
   *   outputScaleY?: number,
   *   outWidth: number,
   *   outHeight: number,
   *   cssHeight?: number,
   *   clientHeight?: number,
   *   viewportCrop?: { x: number, y: number, width: number, height: number } | null,
   *   docCrop?: { x: number, y: number, width: number, height: number } | null,
   *   innerScroll?: { rect: { x: number, y: number, width: number, height: number }, scrollHeight: number } | null,
   *   redactStyle?: 'pixelate' | 'blackout'
   * }} ctx
   */
  function mapPiiRectsToImageAnnotations(rawItems, ctx) {
    if (!Array.isArray(rawItems) || rawItems.length === 0) return [];

    const scale = ctx.outputScale || 1;
    const scaleX = ctx.outputScaleX || scale;
    const scaleY = ctx.outputScaleY || scale;
    const outW = ctx.outWidth || 1;
    const outH = ctx.outHeight || 1;
    const modeStyle = ctx.redactStyle === 'blackout' ? 'blackout' : 'pixelate';
    const mapped = [];

    for (let idx = 0; idx < rawItems.length; idx++) {
      const it = rawItems[idx];
      let cssX = 0;
      let cssY = 0;

      if (ctx.mode === 'visible') {
        cssX = it.vpX;
        cssY = it.vpY;
      } else if (ctx.mode === 'area' && ctx.viewportCrop) {
        cssX = it.vpX - ctx.viewportCrop.x;
        cssY = it.vpY - ctx.viewportCrop.y;
      } else if (ctx.mode === 'element' && ctx.viewportCrop) {
        cssX = it.vpX - ctx.viewportCrop.x;
        cssY = it.vpY - ctx.viewportCrop.y;
      } else {
        // Full-page or tall-element document scroll
        cssX = it.docX;
        cssY = it.docY;

        if (it.fixedZone === 'bottom' && ctx.cssHeight && ctx.clientHeight) {
          cssY = (ctx.cssHeight - ctx.clientHeight) + it.vpY;
        } else if (ctx.innerScroll && ctx.innerScroll.rect && !it.inInnerScroll) {
          const bottomShellStart = ctx.innerScroll.rect.y + ctx.innerScroll.rect.height;
          const extraH = Math.max(0, ctx.innerScroll.scrollHeight - ctx.innerScroll.rect.height);
          if (it.vpY >= bottomShellStart) {
            cssY = it.vpY + extraH;
          } else {
            cssY = it.vpY;
          }
        }

        if (ctx.innerScroll && ctx.innerScroll.cropToRect && ctx.innerScroll.rect) {
          const cb = ctx.innerScroll.cropToRect;
          const ir = ctx.innerScroll.rect;
          const baseX = Math.max(0, Math.min(ir.x, Math.floor(cb.x)));
          const baseY = Math.max(0, Math.min(ir.y, Math.floor(cb.y)));
          const rightLimit = Math.max(ir.x + ir.width, Math.ceil(cb.x + cb.width));
          const bottomLimit = Math.max(ir.y + ir.height, Math.ceil(cb.y + cb.height));
          if (!it.inInnerScroll) {
            if (
              it.vpX + it.w <= baseX + 2 ||
              it.vpX >= rightLimit - 2 ||
              it.vpY + it.h <= baseY + 2 ||
              it.vpY >= bottomLimit - 2
            ) {
              continue;
            }
          }
          cssX -= baseX;
          cssY -= baseY;
        } else if (ctx.docCrop) {
          cssX -= ctx.docCrop.x;
          cssY -= ctx.docCrop.y;
        }
      }

      // Height-proportional glyph ink padding (covers bold italic serif overhang + fractional DPR edges)
      const cssPadX = Math.max(4, Math.ceil((it.h || 16) * 0.22));
      const cssPadY = Math.max(3, Math.ceil((it.h || 16) * 0.10));

      const x1 = Math.max(0, Math.floor((cssX - cssPadX) * scaleX) - 1);
      const y1 = Math.max(0, Math.floor((cssY - cssPadY) * scaleY) - 1);
      const x2 = Math.min(outW, Math.ceil((cssX + it.w + cssPadX) * scaleX) + 1);
      const y2 = Math.min(outH, Math.ceil((cssY + it.h + cssPadY) * scaleY) + 1);

      if (x2 - x1 < 4 || y2 - y1 < 4) continue;

      mapped.push({
        id: `autopii_${idx + 1}_${Math.round(x1)}_${Math.round(y1)}`,
        type: 'redact',
        x: x1,
        y: y1,
        w: x2 - x1,
        h: y2 - y1,
        mode: modeStyle,
        autoPii: true,
        piiCategory: it.category,
        piiType: it.type,
        piiLabel: it.label,
        piiMasked: it.masked
      });
    }

    // Deduplicate identical or near-identical overlapping boxes
    const deduped = [];
    for (const box of mapped) {
      const dup = deduped.find(
        (d) =>
          d.piiType === box.piiType &&
          Math.abs(d.x - box.x) <= 4 &&
          Math.abs(d.y - box.y) <= 4 &&
          Math.abs(d.w - box.w) <= 6 &&
          Math.abs(d.h - box.h) <= 6
      );
      if (!dup) deduped.push(box);
    }

    return deduped;
  }

  const frozenApi = Object.freeze({
    DEFAULT_CATEGORIES,
    IBAN_LENGTHS,
    VERHOEFF_D,
    VERHOEFF_P,
    API_KEY_PATTERNS,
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
  });

  Object.defineProperty(root, '__DOMSCRUB_PII__', {
    value: frozenApi,
    writable: false,
    enumerable: false,
    configurable: false
  });
})(typeof globalThis !== 'undefined' ? globalThis : window);
