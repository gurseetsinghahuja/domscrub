function decodeBase64UrlUtf8(b64url) {
  try {
    const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64url.length + 3) % 4);
    if (typeof atob === 'function') {
      return atob(padded);
    }
    return Buffer.from(padded, 'base64').toString('utf8');
  } catch {
    return '';
  }
}

export function isValidJwt(token) {
  if (typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0].length < 8 || parts[1].length < 4) return false;
  const headerRaw = decodeBase64UrlUtf8(parts[0]);
  if (!headerRaw || headerRaw[0] !== '{') return false;
  try {
    const header = JSON.parse(headerRaw);
    return Boolean(header && typeof header === 'object' && (header.alg || header.typ || header.enc || header.kid));
  } catch {
    return false;
  }
}

const SECRET_RULES = Object.freeze([
  Object.freeze({
    id: 'private-key',
    label: 'Private Key',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:[\s\S]{0,8192}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)?/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'jwt',
    label: 'JSON Web Token',
    re: /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g,
    check: isValidJwt,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'anthropic-key',
    label: 'Anthropic API Key',
    re: /(?<![A-Za-z0-9_-])(sk-ant-[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'openai-key',
    label: 'OpenAI API Key',
    re: /(?<![A-Za-z0-9_-])(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g,
    confidence: 0.98
  }),
  Object.freeze({
    id: 'stripe-key',
    label: 'Stripe API Key',
    re: /(?<![A-Za-z0-9_-])((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})(?![A-Za-z0-9_-])/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'github-token',
    label: 'GitHub Token',
    re: /(?<![A-Za-z0-9_-])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})(?![A-Za-z0-9_-])/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'aws-access-key',
    label: 'AWS Access Key',
    re: /(?<![A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'google-api-key',
    label: 'Google API Key',
    re: /(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g,
    confidence: 0.99
  }),
  Object.freeze({
    id: 'slack-token',
    label: 'Slack Token',
    re: /(?<![A-Za-z0-9_-])(xox[baprs]-[0-9A-Za-z-]{16,})(?![A-Za-z0-9_-])/g,
    confidence: 0.99
  })
]);

const EMAIL_RE = /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?![A-Za-z0-9_-])/g;
const PHONE_RE = /(?<![A-Za-z0-9+])(\+\d{1,3}[ -](?:\(\d{1,4}\)[ -]?)?\d{1,4}(?:[ -]\d{2,4}){1,4}|\+\d{8,15}|\(\d{3}\)[ ]?\d{3}-\d{4})(?![A-Za-z0-9])/g;

export const secretsValidator = Object.freeze({
  id: 'secrets',
  label: 'API Secret / Token',
  category: 'secret',
  country: 'INTL',
  detect(text) {
    const results = [];
    for (const rule of SECRET_RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(text)) !== null) {
        const value = m[1] || m[0];
        if (rule.check && !rule.check(value)) continue;
        results.push({
          start: m.index,
          end: m.index + value.length,
          value,
          id: rule.id,
          label: rule.label,
          category: 'secret',
          country: 'INTL',
          confidence: rule.confidence
        });
      }
    }
    return results;
  }
});

export const emailValidator = Object.freeze({
  id: 'email',
  label: 'Email Address',
  category: 'contact',
  country: 'INTL',
  detect(text) {
    const results = [];
    EMAIL_RE.lastIndex = 0;
    let m;
    while ((m = EMAIL_RE.exec(text)) !== null) {
      const value = m[1];
      if (value.includes('..') || value.includes('@-') || value.includes('-.')) continue;
      results.push({
        start: m.index,
        end: m.index + value.length,
        value,
        id: 'email',
        label: 'Email Address',
        category: 'contact',
        country: 'INTL',
        confidence: 0.94
      });
    }
    return results;
  }
});

export const phoneValidator = Object.freeze({
  id: 'phone',
  label: 'Phone Number',
  category: 'contact',
  country: 'INTL',
  detect(text) {
    const results = [];
    PHONE_RE.lastIndex = 0;
    let m;
    while ((m = PHONE_RE.exec(text)) !== null) {
      const value = m[1];
      const digitCount = value.replace(/\D/g, '').length;
      if (digitCount < 8 || digitCount > 15) continue;
      results.push({
        start: m.index,
        end: m.index + value.length,
        value,
        id: 'phone',
        label: 'Phone Number',
        category: 'contact',
        country: 'INTL',
        confidence: 0.88
      });
    }
    return results;
  }
});

export default secretsValidator;
