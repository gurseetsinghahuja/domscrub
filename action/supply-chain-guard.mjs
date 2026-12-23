#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { pathToFileURL } from 'node:url';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  '.astro',
  '.next',
  'coverage',
  '.cache',
  '.tmp'
]);

const TEXT_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.d.ts',
  '.json', '.md', '.yml', '.yaml', '.html', '.css', '.astro',
  '.svg', '.txt', '.xml', '.gitignore'
]);

const ALLOWED_MANIFESTS = new Set([
  'package.json',
  'packages/domscrub/package.json',
  'packages/smart-canvas-pdf/package.json',
  'extension/package.json',
  'website/package.json'
]);

const ZERO_DEP_MANIFESTS = new Set([
  'package.json',
  'packages/domscrub/package.json',
  'packages/smart-canvas-pdf/package.json',
  'extension/package.json'
]);

const ALLOWED_LOCKFILES = new Set([
  'package-lock.json',
  'website/package-lock.json'
]);

const BANNED_LIFECYCLE_SCRIPT_NAMES = new Set([
  'install',
  'uninstall',
  'prepare',
  'publish',
  'version',
  'shrinkwrap',
  'dependencies'
]);

const BANNED_DEP_FIELDS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
  'bundleDependencies',
  'bundledDependencies',
  'overrides',
  'resolutions'
];

const ALLOWED_WEBSITE_DEPS = new Set([
  '@astrojs/sitemap',
  'astro'
]);

const ALLOWED_RUNTIME_NODE_SPECIFIERS = new Set([
  'node:fs',
  'node:path',
  'node:url'
]);

const BANNED_PRIMITIVE_WORDS = [
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'EventSource',
  'sendBeacon',
  'RTCPeerConnection',
  'importScripts',
  'child_process',
  'createRequire',
  'dlopen',
  'eval',
  'Function',
  'constructor'
];

const BANNED_NODE_MODULES = new Set([
  'child_process',
  'http',
  'https',
  'http2',
  'net',
  'tls',
  'dns',
  'dgram',
  'vm',
  'worker_threads',
  'inspector'
]);

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'throw', 'case', 'delete', 'void', 'typeof',
  'instanceof', 'in', 'of', 'new', 'yield', 'await', 'else', 'do'
]);

function getLineNumber(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function decodeJsEscapes(raw) {
  return String(raw)
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
      const cp = parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

/**
 * Single-pass JS tokenizer that strips line and block comments while respecting
 * single/double-quoted strings, template literals (including nested ${...} expressions),
 * and regex literals. Returns both comment-stripped source and string/regex-masked code.
 */
export function tokenizeJsForSecurity(source) {
  const len = source.length;
  const noComments = [];
  const maskedCode = [];
  const stringLiterals = [];
  const regexLiterals = [];

  let i = 0;
  let lastSigChar = '';
  let lastWord = '';

  const pushBoth = (ch) => {
    noComments.push(ch);
    maskedCode.push(ch);
  };

  const pushCommentChar = (ch) => {
    const out = ch === '\n' || ch === '\r' ? ch : ' ';
    noComments.push(out);
    maskedCode.push(out);
  };

  const pushLiteralBodyChar = (ch) => {
    noComments.push(ch);
    maskedCode.push(ch === '\n' || ch === '\r' ? ch : ' ');
  };

  function canStartRegex() {
    if (!lastSigChar) return true;
    if ('({[=:;,!&|?+-*%^~<>'.includes(lastSigChar)) return true;
    if (REGEX_PRECEDING_KEYWORDS.has(lastWord)) return true;
    return false;
  }

  function scanMode(stopAtBraceDepthZero = false) {
    let braceDepth = stopAtBraceDepthZero ? 1 : 0;

    while (i < len) {
      const ch = source[i];
      const next = i + 1 < len ? source[i + 1] : '';

      // Line comment
      if (ch === '/' && next === '/') {
        pushCommentChar('/');
        pushCommentChar('/');
        i += 2;
        while (i < len && source[i] !== '\n') {
          pushCommentChar(source[i]);
          i++;
        }
        continue;
      }

      // Block comment
      if (ch === '/' && next === '*') {
        pushCommentChar('/');
        pushCommentChar('*');
        i += 2;
        while (i < len && !(source[i] === '*' && source[i + 1] === '/')) {
          pushCommentChar(source[i]);
          i++;
        }
        if (i < len) {
          pushCommentChar('*');
          pushCommentChar('/');
          i += 2;
        }
        continue;
      }

      // Single or double quoted string
      if (ch === "'" || ch === '"') {
        const quote = ch;
        const startIdx = i;
        pushBoth(quote);
        i++;
        let rawBody = '';
        while (i < len && source[i] !== quote) {
          if (source[i] === '\\' && i + 1 < len) {
            rawBody += source[i] + source[i + 1];
            pushLiteralBodyChar(source[i]);
            pushLiteralBodyChar(source[i + 1]);
            i += 2;
            continue;
          }
          if (source[i] === '\n' || source[i] === '\r') break;
          rawBody += source[i];
          pushLiteralBodyChar(source[i]);
          i++;
        }
        if (i < len && source[i] === quote) {
          pushBoth(quote);
          i++;
        }
        stringLiterals.push({
          raw: rawBody,
          decoded: decodeJsEscapes(rawBody),
          hadEscape: /\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})/.test(rawBody),
          index: startIdx,
          endIndex: i
        });
        lastSigChar = quote;
        lastWord = '';
        continue;
      }

      // Template literal
      if (ch === '`') {
        const startIdx = i;
        pushBoth('`');
        i++;
        let rawChunk = '';
        while (i < len && source[i] !== '`') {
          if (source[i] === '\\' && i + 1 < len) {
            rawChunk += source[i] + source[i + 1];
            pushLiteralBodyChar(source[i]);
            pushLiteralBodyChar(source[i + 1]);
            i += 2;
            continue;
          }
          if (source[i] === '$' && source[i + 1] === '{') {
            if (rawChunk.length > 0) {
              stringLiterals.push({
                raw: rawChunk,
                decoded: decodeJsEscapes(rawChunk),
                hadEscape: /\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})/.test(rawChunk),
                index: startIdx,
                endIndex: i
              });
              rawChunk = '';
            }
            pushBoth('$');
            pushBoth('{');
            i += 2;
            lastSigChar = '{';
            lastWord = '';
            scanMode(true);
            continue;
          }
          rawChunk += source[i];
          pushLiteralBodyChar(source[i]);
          i++;
        }
        if (rawChunk.length > 0) {
          stringLiterals.push({
            raw: rawChunk,
            decoded: decodeJsEscapes(rawChunk),
            hadEscape: /\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})/.test(rawChunk),
            index: startIdx,
            endIndex: i
          });
        }
        if (i < len && source[i] === '`') {
          pushBoth('`');
          i++;
        }
        lastSigChar = '`';
        lastWord = '';
        continue;
      }

      // Regex literal
      if (ch === '/' && next !== '/' && next !== '*' && canStartRegex()) {
        const startIdx = i;
        pushBoth('/');
        i++;
        let pattern = '';
        let inCharClass = false;
        while (i < len) {
          const rch = source[i];
          if (rch === '\\' && i + 1 < len) {
            pattern += rch + source[i + 1];
            pushLiteralBodyChar(rch);
            pushLiteralBodyChar(source[i + 1]);
            i += 2;
            continue;
          }
          if (rch === '[') inCharClass = true;
          else if (rch === ']') inCharClass = false;
          else if (rch === '/' && !inCharClass) break;
          else if (rch === '\n' || rch === '\r') break;

          pattern += rch;
          pushLiteralBodyChar(rch);
          i++;
        }
        if (i < len && source[i] === '/') {
          pushBoth('/');
          i++;
        }
        let flags = '';
        while (i < len && /[a-z]/i.test(source[i])) {
          flags += source[i];
          pushBoth(source[i]);
          i++;
        }
        regexLiterals.push({ pattern, flags, index: startIdx });
        lastSigChar = '/';
        lastWord = '';
        continue;
      }

      // Identifier / keyword tracking
      if (/[A-Za-z_$]/.test(ch)) {
        let word = '';
        while (i < len && /[A-Za-z0-9_$]/.test(source[i])) {
          word += source[i];
          pushBoth(source[i]);
          i++;
        }
        lastWord = word;
        lastSigChar = word[word.length - 1];
        continue;
      }

      if (stopAtBraceDepthZero) {
        if (ch === '{') {
          braceDepth++;
        } else if (ch === '}') {
          braceDepth--;
          if (braceDepth === 0) {
            pushBoth('}');
            i++;
            lastSigChar = '}';
            lastWord = '';
            return;
          }
        }
      }

      pushBoth(ch);
      if (!/\s/.test(ch)) {
        lastSigChar = ch;
        lastWord = '';
      }
      i++;
    }
  }

  scanMode(false);

  return {
    codeWithoutComments: noComments.join(''),
    codeMaskedLiterals: maskedCode.join(''),
    stringLiterals,
    regexLiterals
  };
}

export function scanRuntimeJsSource(source, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');
  const isActionEntry = posixPath === 'action/index.mjs';
  const isPlaywrightBridge = posixPath === 'packages/domscrub/src/playwright.mjs';
  const isValidatorSurface = posixPath.startsWith('packages/domscrub/src/validators/');

  const { codeWithoutComments, codeMaskedLiterals, stringLiterals, regexLiterals } = tokenizeJsForSecurity(source);
  const decodedMaskedCode = decodeJsEscapes(codeMaskedLiterals);

  const codeRules = [
    {
      id: 'banned-network-api',
      regex: /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|RTCPeerConnection|importScripts)\b/g,
      detail: (m) => `Banned network or remote-script primitive "${m}"`
    },
    {
      id: 'banned-google-lockin-api',
      regex: /\bchrome\s*\??\.\s*(?:identity\b|storage\s*\??\.\s*sync\b)/g,
      detail: (m) => `Banned Google-account lock-in API "${m.replace(/\s+/g, '')}"`
    },
    {
      id: 'banned-dynamic-code-exec',
      regex: /\b(?:eval|Function)\b|\??\.\s*constructor\s*\(|\bReflect\s*\??\.\s*(?:get|construct|apply)\b/g,
      detail: (m) => `Banned dynamic code execution or reflection primitive "${m.trim()}"`
    },
    {
      id: 'banned-node-binding',
      regex: /\bcreateRequire\b|\bprocess\s*\??\.\s*(?:binding|dlopen|_linkedBinding)\b/g,
      detail: (m) => `Banned Node native/require loader primitive "${m.trim()}"`
    },
    {
      id: 'banned-computed-global-lookup',
      regex: /\b(?:globalThis|window|self|global)\s*(?:\?\.)?\s*\[/g,
      detail: (m) => `Banned computed global bracket lookup "${m.trim()}"`
    }
  ];

  if (!isActionEntry) {
    codeRules.push({
      id: 'banned-process-env',
      regex: /\bprocess\s*\??\.\s*env\b/g,
      detail: () => 'Banned process.env access inside zero-telemetry library or browser extension'
    });
  }

  if (isValidatorSurface) {
    codeRules.push(
      {
        id: 'validator-banned-global-access',
        regex: /\b(?:globalThis|window|self|global|document|navigator|location|frames|top|parent|process)\b/g,
        detail: (m) => `Banned global, DOM, or process reference "${m}" inside country validator module`
      },
      {
        id: 'validator-banned-charcode-builder',
        regex: /\bString\s*\??\.\s*(?:fromCharCode|fromCodePoint)\b/g,
        detail: (m) => `Banned character-code string builder "${m.replace(/\s+/g, '')}" inside validator module`
      }
    );
  }

  // Ban bare aliasing of globalThis or global (not followed by . property access),
  // allowing only Object.defineProperty(globalThis, ...) in playwright.mjs and UMD root detection in extension/lib/pii-core.js
  for (const targetText of decodedMaskedCode === codeMaskedLiterals ? [codeMaskedLiterals] : [codeMaskedLiterals, decodedMaskedCode]) {
    const bareGlobalRegex = /\b(?:globalThis|global)\b(?!\s*(?:\?\.|\.))/g;
    for (const m of targetText.matchAll(bareGlobalRegex)) {
      const idx = m.index ?? 0;
      const before = targetText.slice(Math.max(0, idx - 60), idx);
      const after = targetText.slice(idx, Math.min(targetText.length, idx + 45));
      const allowedPlaywrightDefine =
        isPlaywrightBridge && /Object\s*\.\s*defineProperty\s*\(\s*$/.test(before);
      const allowedHasOwnPropCheck =
        /hasOwnProperty\s*\.\s*call\s*\(\s*$/.test(before) && /^globalThis\s*,/.test(after);
      const allowedPiiCoreUmd =
        posixPath === 'extension/lib/pii-core.js' &&
        (/typeof\s+$/.test(before) || /\?\s*$/.test(before)) &&
        /^globalThis\b/.test(after);
      if (!allowedPlaywrightDefine && !allowedHasOwnPropCheck && !allowedPiiCoreUmd) {
        const line = getLineNumber(targetText, idx);
        const key = `banned-global-alias:${line}`;
        if (!findings.some((f) => `${f.ruleId}:${f.line}` === key)) {
          findings.push({
            file: posixPath,
            line,
            ruleId: 'banned-global-alias',
            message: `Banned indirect aliasing or passing of "${m[0]}"`
          });
        }
      }
    }
  }

  for (const rule of codeRules) {
    for (const target of [
      { text: codeMaskedLiterals, isDecodedFallback: false },
      { text: decodedMaskedCode, isDecodedFallback: true }
    ]) {
      rule.regex.lastIndex = 0;
      for (const match of target.text.matchAll(rule.regex)) {
        const line = getLineNumber(target.text, match.index ?? 0);
        const key = `${rule.id}:${line}`;
        if (!findings.some((f) => `${f.ruleId}:${f.line}` === key)) {
          findings.push({
            file: posixPath,
            line,
            ruleId: rule.id,
            message: rule.detail(match[0])
          });
        }
      }
      if (decodedMaskedCode === codeMaskedLiterals) break;
    }
  }

  // Strict allowlist on all static ESM imports/re-exports and CJS require() specifiers
  const moduleSpecRegex =
    /(?:\bimport\s+(?:[\s\S]*?\bfrom\s*)?|\bexport\s+[\s\S]*?\bfrom\s*|\brequire\s*\(\s*)(['"`])([^'"`\r\n]+)\1/g;
  for (const match of codeWithoutComments.matchAll(moduleSpecRegex)) {
    const rawSpec = decodeJsEscapes(match[2]).trim();
    const line = getLineNumber(codeWithoutComments, match.index ?? 0);
    const normalized = rawSpec.replace(/^node:/, '').split('/')[0];

    if (BANNED_NODE_MODULES.has(normalized)) {
      findings.push({
        file: posixPath,
        line,
        ruleId: 'banned-node-module',
        message: `Banned Node module import/require "${rawSpec}"`
      });
      continue;
    }

    const isRelative = (rawSpec.startsWith('./') || rawSpec.startsWith('../')) && !rawSpec.includes(':');
    const isAllowedNodeBuiltin =
      !isValidatorSurface &&
      (ALLOWED_RUNTIME_NODE_SPECIFIERS.has(rawSpec) ||
        (isPlaywrightBridge && rawSpec === 'node:fs/promises'));

    if (!isRelative && !isAllowedNodeBuiltin) {
      findings.push({
        file: posixPath,
        line,
        ruleId: 'banned-module-specifier',
        message: `Unauthorized module specifier "${rawSpec}" (only relative paths and approved node:fs/path/url built-ins are permitted)`
      });
    }
  }

  // Static ReDoS nested-quantifier and unbounded .* / .+ check on all files inside packages/domscrub/src/validators/**
  if (isValidatorSurface) {
    for (const rx of regexLiterals) {
      if (hasCatastrophicNestedQuantifier(rx.pattern) || hasUnboundedWildcardDot(rx.pattern)) {
        findings.push({
          file: posixPath,
          line: getLineNumber(source, rx.index),
          ruleId: 'validator-nested-quantifier-redos',
          message: `Unsafe nested quantifier or unbounded wildcard (.* / .+) detected in validator regex /${rx.pattern}/${rx.flags}`
        });
      }
    }
    for (const m of codeWithoutComments.matchAll(/\bnew\s+RegExp\s*\(\s*(['"`])((?:\\.|(?!\1).)*)\1/g)) {
      if (hasCatastrophicNestedQuantifier(m[2]) || hasUnboundedWildcardDot(m[2])) {
        findings.push({
          file: posixPath,
          line: getLineNumber(codeWithoutComments, m.index ?? 0),
          ruleId: 'validator-nested-quantifier-redos',
          message: `Unsafe nested quantifier or unbounded wildcard (.* / .+) detected in new RegExp("${m[2]}")`
        });
      }
    }
  }

  // Dynamic import(...) check
  const dynImportRegex = /\bimport\s*\(\s*([^)]*?)\s*\)/g;
  for (const match of codeWithoutComments.matchAll(dynImportRegex)) {
    const arg = match[1].trim();
    const allowedPlaywrightFs =
      isPlaywrightBridge && (arg === "'node:fs/promises'" || arg === '"node:fs/promises"');
    if (!allowedPlaywrightFs) {
      findings.push({
        file: posixPath,
        line: getLineNumber(codeWithoutComments, match.index ?? 0),
        ruleId: 'banned-dynamic-import',
        message: `Banned dynamic import(${arg}) expression`
      });
    }
  }

  // Bracket constructor access & string-arg setTimeout/setInterval
  const bracketConstructorRegex = /\[\s*(['"`])constructor\1\s*\]/g;
  for (const match of codeWithoutComments.matchAll(bracketConstructorRegex)) {
    findings.push({
      file: posixPath,
      line: getLineNumber(codeWithoutComments, match.index ?? 0),
      ruleId: 'banned-constructor-bracket',
      message: 'Banned bracket ["constructor"] lookup'
    });
  }

  const timerStringRegex = /\bset(?:Timeout|Interval)\s*\(\s*['"`]/g;
  for (const match of codeWithoutComments.matchAll(timerStringRegex)) {
    findings.push({
      file: posixPath,
      line: getLineNumber(codeWithoutComments, match.index ?? 0),
      ruleId: 'banned-string-timer',
      message: 'Banned string-evaluated setTimeout/setInterval call'
    });
  }

  // Check hex/unicode-escaped strings, exact banned network/exec primitive strings, and adjacent concatenated strings ('fe' + 'tch')
  const exactBannedStrings = new Set([
    'fetch',
    'XMLHttpRequest',
    'WebSocket',
    'EventSource',
    'sendBeacon',
    'RTCPeerConnection',
    'importScripts',
    'child_process',
    'createRequire',
    'dlopen',
    'eval'
  ]);

  for (let idx = 0; idx < stringLiterals.length; idx++) {
    const cur = stringLiterals[idx];
    const bareCur = cur.decoded.replace(/^node:/, '');
    if (exactBannedStrings.has(bareCur)) {
      findings.push({
        file: posixPath,
        line: getLineNumber(source, cur.index),
        ruleId: cur.hadEscape ? 'banned-escaped-primitive-string' : 'banned-primitive-string-literal',
        message: `String literal references banned network or execution primitive "${cur.decoded}"`
      });
    } else if (cur.hadEscape) {
      for (const word of BANNED_PRIMITIVE_WORDS) {
        if (cur.decoded === word || cur.decoded === `node:${word}`) {
          findings.push({
            file: posixPath,
            line: getLineNumber(source, cur.index),
            ruleId: 'banned-escaped-primitive-string',
            message: `Hex or Unicode-escaped string literal decodes to banned primitive "${cur.decoded}"`
          });
        }
      }
    }

    // Reconstruct chains of `'part1' + 'part2'` or array elements `['part1', 'part2']`
    let combined = cur.decoded;
    let cursorEnd = cur.endIndex;
    let j = idx + 1;
    while (j < stringLiterals.length) {
      const between = codeWithoutComments.slice(cursorEnd, stringLiterals[j].index);
      if (/^\s*(?:\+|,)\s*$/.test(between)) {
        combined += stringLiterals[j].decoded;
        cursorEnd = stringLiterals[j].endIndex;
        j++;
      } else {
        break;
      }
    }
    if (j > idx + 1) {
      for (const word of BANNED_PRIMITIVE_WORDS) {
        if (combined === word || combined === `node:${word}`) {
          findings.push({
            file: posixPath,
            line: getLineNumber(source, cur.index),
            ruleId: 'banned-concat-primitive-string',
            message: `Concatenated string literals assemble banned primitive "${combined}"`
          });
        }
      }
    }
  }

  return findings;
}

export function scanExtensionHtml(html, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');
  const withoutComments = html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, ' '));

  const remoteAssetRegex = /<(?:script|link|img|iframe|object|embed)\b[^>]*?\b(?:src|href)\s*=\s*(['"]?)\s*(?:https?:)?\/\//gi;
  for (const match of withoutComments.matchAll(remoteAssetRegex)) {
    findings.push({
      file: posixPath,
      line: getLineNumber(withoutComments, match.index ?? 0),
      ruleId: 'extension-remote-html-asset',
      message: 'Banned remote URL inside browser extension HTML asset tag'
    });
  }

  const remoteCssUrlRegex = /url\(\s*['"]?\s*(?:https?:)?\/\//gi;
  for (const match of withoutComments.matchAll(remoteCssUrlRegex)) {
    findings.push({
      file: posixPath,
      line: getLineNumber(withoutComments, match.index ?? 0),
      ruleId: 'extension-remote-css-url',
      message: 'Banned remote CSS url() inside browser extension HTML'
    });
  }

  const inlineHandlerRegex = /<[a-zA-Z0-9-]+\b[^>]*?\son[a-zA-Z]+\s*=/g;
  for (const match of withoutComments.matchAll(inlineHandlerRegex)) {
    findings.push({
      file: posixPath,
      line: getLineNumber(withoutComments, match.index ?? 0),
      ruleId: 'extension-inline-event-handler',
      message: 'Banned inline event handler attribute in browser extension HTML'
    });
  }

  return findings;
}

export function inspectPackageJsonObject(pkg, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');

  if (!ALLOWED_MANIFESTS.has(posixPath)) {
    findings.push({
      file: posixPath,
      line: 1,
      ruleId: 'unexpected-package-manifest',
      message: `Unexpected package.json manifest "${posixPath}" outside approved monorepo workspaces`
    });
  }

  const scripts = pkg && typeof pkg.scripts === 'object' && pkg.scripts ? pkg.scripts : {};
  for (const hook of Object.keys(scripts)) {
    const isAllowedAstroPreview =
      posixPath === 'website/package.json' &&
      hook === 'preview' &&
      !Object.prototype.hasOwnProperty.call(scripts, 'view');
    if (!isAllowedAstroPreview && (/^(?:pre|post)/i.test(hook) || BANNED_LIFECYCLE_SCRIPT_NAMES.has(hook))) {
      findings.push({
        file: posixPath,
        line: 1,
        ruleId: 'banned-lifecycle-script',
        message: `Banned npm lifecycle or pre*/post* hook "${hook}" in ${posixPath}`
      });
    }
  }

  if (ZERO_DEP_MANIFESTS.has(posixPath)) {
    for (const field of BANNED_DEP_FIELDS) {
      const val = pkg?.[field];
      const count = Array.isArray(val) ? val.length : val && typeof val === 'object' ? Object.keys(val).length : 0;
      if (count > 0) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'zero-dep-violation',
          message: `Zero-dependency manifest ${posixPath} must not declare "${field}"`
        });
      }
    }
  } else if (posixPath === 'website/package.json') {
    const deps = pkg?.dependencies && typeof pkg.dependencies === 'object' ? Object.keys(pkg.dependencies) : [];
    for (const depName of deps) {
      if (!ALLOWED_WEBSITE_DEPS.has(depName)) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'unexpected-website-dependency',
          message: `Unapproved dependency "${depName}" in website/package.json`
        });
      }
    }
    const ALLOWED_WEBSITE_OVERRIDES = new Set(['css-select', 'css-what', 'domutils']);
    if (pkg?.overrides && typeof pkg.overrides === 'object' && !Array.isArray(pkg.overrides)) {
      for (const [ovName, ovSpec] of Object.entries(pkg.overrides)) {
        if (!ALLOWED_WEBSITE_OVERRIDES.has(ovName) || typeof ovSpec !== 'string' || !/^\^\d+\.\d+\.\d+$/.test(ovSpec)) {
          findings.push({
            file: posixPath,
            line: 1,
            ruleId: 'unexpected-website-override',
            message: `Unapproved or non-semver override "${ovName}": "${String(ovSpec)}" in website/package.json`
          });
        }
      }
    } else if (pkg?.overrides !== undefined) {
      findings.push({
        file: posixPath,
        line: 1,
        ruleId: 'unexpected-website-dep-field',
        message: 'website/package.json "overrides" must be a plain object'
      });
    }
    for (const field of BANNED_DEP_FIELDS) {
      if (field === 'dependencies' || field === 'overrides') continue;
      const val = pkg?.[field];
      const count = Array.isArray(val) ? val.length : val && typeof val === 'object' ? Object.keys(val).length : 0;
      if (count > 0) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'unexpected-website-dep-field',
          message: `website/package.json must not declare "${field}"`
        });
      }
    }
  }

  return findings;
}

export function inspectPackageLockObject(lockObj, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');

  if (!ALLOWED_LOCKFILES.has(posixPath)) {
    findings.push({
      file: posixPath,
      line: 1,
      ruleId: 'unexpected-lockfile',
      message: `Unexpected package-lock.json "${posixPath}"`
    });
    return findings;
  }

  const packages = lockObj && typeof lockObj.packages === 'object' && lockObj.packages ? lockObj.packages : {};

  for (const [pkgKey, meta] of Object.entries(packages)) {
    if (!meta || typeof meta !== 'object') continue;

    if (posixPath === 'package-lock.json') {
      if (meta.hasInstallScript === true) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'root-lockfile-install-script',
          message: `Root lockfile package "${pkgKey || '(root)'}" must not set hasInstallScript: true`
        });
      }
      if (pkgKey !== '' && typeof meta.resolved === 'string') {
        const isLocalWorkspace = /^packages\/[a-z0-9-]+$/.test(meta.resolved) && meta.link === true;
        if (!isLocalWorkspace) {
          findings.push({
            file: posixPath,
            line: 1,
            ruleId: 'root-lockfile-external-resolved',
            message: `Root lockfile package "${pkgKey}" must not resolve external tarball "${meta.resolved}"`
          });
        }
      }
      if (pkgKey !== '' && !pkgKey.startsWith('packages/') && !pkgKey.startsWith('node_modules/@') && !pkgKey.startsWith('node_modules/')) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'root-lockfile-unexpected-entry',
          message: `Unexpected entry "${pkgKey}" in root package-lock.json`
        });
      }
      if (pkgKey.startsWith('node_modules/') && meta.link !== true) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'root-lockfile-third-party-pkg',
          message: `Zero-dependency root lockfile must not contain third-party dependency "${pkgKey}"`
        });
      }
    } else if (posixPath === 'website/package-lock.json') {
      if (pkgKey === '') continue;
      if (meta.link === true) continue;

      if (typeof meta.resolved !== 'string' || !meta.resolved.startsWith('https://registry.npmjs.org/')) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'lockfile-untrusted-registry',
          message: `Lockfile entry "${pkgKey}" resolves from non-npmjs URL "${meta.resolved ?? '(missing)'}"`
        });
      }
      if (typeof meta.integrity !== 'string' || !meta.integrity.startsWith('sha512-')) {
        findings.push({
          file: posixPath,
          line: 1,
          ruleId: 'lockfile-missing-sha512',
          message: `Lockfile entry "${pkgKey}" is missing a sha512- integrity digest`
        });
      }
    }
  }

  return findings;
}

export function scanTextForDangerousUnicode(text, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');
  let line = 1;

  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === 0x0a) {
      line++;
      continue;
    }

    const isBidi =
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0x061c ||
      cp === 0x200e ||
      cp === 0x200f;

    const isUnicodeTagOrVarSupp =
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef);

    const isInvisibleZeroWidth =
      (cp >= 0x200b && cp <= 0x200d) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      cp === 0xfeff ||
      cp === 0x00ad;

    if (isBidi || isUnicodeTagOrVarSupp || isInvisibleZeroWidth) {
      const hex = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
      const category = isBidi
        ? 'Trojan-Source BiDi control character'
        : isUnicodeTagOrVarSupp
          ? 'Invisible Unicode Tag / Variation Selector smuggling character'
          : 'Zero-width / BOM / soft-hyphen invisible character';
      findings.push({
        file: posixPath,
        line,
        ruleId: 'dangerous-invisible-unicode',
        message: `${category} (${hex}) detected on line ${line}`
      });
    }
  }

  return findings;
}

export function hasUnboundedWildcardDot(pattern) {
  const src = String(pattern);
  let inCharClass = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      continue;
    }
    if (inCharClass) continue;

    if (ch === '.') {
      const next = src[i + 1];
      if (next === '*' || next === '+') {
        return true;
      }
      if (next === '{') {
        const m = /^\{(\d+),\s*\}/.exec(src.slice(i + 1));
        if (m) return true;
      }
    }
  }
  return false;
}

export function hasCatastrophicNestedQuantifier(pattern) {
  const src = String(pattern);
  const stack = [];
  let inCharClass = false;

  function readQuantifier(startIdx) {
    if (startIdx >= src.length) return null;
    const c = src[startIdx];
    if (c === '+' || c === '*') {
      const lazy = src[startIdx + 1] === '?' ? 1 : 0;
      return { unboundedOrLarge: true, end: startIdx + 1 + lazy };
    }
    if (c === '?') {
      return { unboundedOrLarge: false, end: startIdx + 1 };
    }
    if (c === '{') {
      const m = /^\{(\d+)(?:,(\d*))?\}\??/.exec(src.slice(startIdx));
      if (m) {
        const min = Number(m[1]);
        const max = m[2] === undefined ? min : m[2] === '' ? Infinity : Number(m[2]);
        return {
          unboundedOrLarge: max === Infinity || max >= 5,
          end: startIdx + m[0].length
        };
      }
    }
    return null;
  }

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      const q = readQuantifier(i + 1);
      if (q && q.unboundedOrLarge && stack.length > 0) {
        stack[stack.length - 1].hasInnerRepeat = true;
      }
      continue;
    }
    if (inCharClass) continue;

    if (ch === '(') {
      stack.push({ hasInnerRepeat: false });
      continue;
    }

    if (ch === ')') {
      const group = stack.pop();
      const q = readQuantifier(i + 1);
      if (group && group.hasInnerRepeat && q && q.unboundedOrLarge) {
        return true;
      }
      if (stack.length > 0 && ((group && group.hasInnerRepeat) || (q && q.unboundedOrLarge))) {
        stack[stack.length - 1].hasInnerRepeat = true;
      }
      continue;
    }

    const q = readQuantifier(i);
    if (q && q.unboundedOrLarge && stack.length > 0) {
      stack[stack.length - 1].hasInnerRepeat = true;
    }
  }

  return false;
}

export function scanWorkflowYaml(yamlText, relPath) {
  const findings = [];
  const posixPath = relPath.replace(/\\/g, '/');
  const lines = yamlText.split(/\r?\n/);

  let inRunBlock = false;
  let runBlockIndent = 0;
  let pendingCheckoutStep = null;

  function flushCheckoutCheck() {
    if (pendingCheckoutStep && !pendingCheckoutStep.hasPersistFalse) {
      findings.push({
        file: posixPath,
        line: pendingCheckoutStep.line,
        ruleId: 'workflow-checkout-persist-credentials',
        message: 'actions/checkout step must set "persist-credentials: false"'
      });
    }
    pendingCheckoutStep = null;
  }

  const unsafeExprRegex =
    /\$\{\{[^}]*\b(?:github\.event|github\.head_ref|github\.ref_name|inputs)\b[^}]*\}\}/;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx];
    const lineNo = idx + 1;
    const uncommented = rawLine.replace(/\s+#.*$/, '').replace(/^#.*$/, '');
    const trimmed = uncommented.trim();

    if (!trimmed) continue;

    const indent = rawLine.match(/^\s*/)[0].length;

    if (inRunBlock) {
      if (indent > runBlockIndent) {
        if (unsafeExprRegex.test(rawLine)) {
          findings.push({
            file: posixPath,
            line: lineNo,
            ruleId: 'workflow-run-script-injection',
            message: 'Untrusted GitHub context expression interpolated directly inside workflow run: script'
          });
        }
        continue;
      }
      inRunBlock = false;
    }

    if (/^\s*-\s+(?:name|uses|run)\s*:/.test(uncommented) || (pendingCheckoutStep && indent <= pendingCheckoutStep.indent && !trimmed.startsWith('with:') && !trimmed.startsWith('persist-credentials:'))) {
      if (pendingCheckoutStep && indent <= pendingCheckoutStep.indent) {
        flushCheckoutCheck();
      }
    }

    if (/\bpull_request_target\b/.test(uncommented)) {
      findings.push({
        file: posixPath,
        line: lineNo,
        ruleId: 'workflow-banned-pull-request-target',
        message: 'Banned pull_request_target workflow trigger'
      });
    }

    if (/\bworkflow_run\b/.test(uncommented)) {
      findings.push({
        file: posixPath,
        line: lineNo,
        ruleId: 'workflow-banned-workflow-run',
        message: 'Banned workflow_run trigger'
      });
    }

    if (/\bpermissions\s*:\s*write-all\b|\bwrite-all\b/.test(uncommented)) {
      findings.push({
        file: posixPath,
        line: lineNo,
        ruleId: 'workflow-banned-write-all',
        message: 'Banned overly broad write-all workflow permissions'
      });
    }

    const usesMatch = /^\s*(?:-\s*)?uses\s*:\s*([^\s#]+)/.exec(uncommented);
    if (usesMatch) {
      flushCheckoutCheck();
      const target = usesMatch[1].replace(/^['"]|['"]$/g, '');
      if (!target.startsWith('./')) {
        if (!/^[^@\s]+@[0-9a-f]{40}$/.test(target)) {
          findings.push({
            file: posixPath,
            line: lineNo,
            ruleId: 'workflow-unpinned-action',
            message: `GitHub Action "${target}" must be pinned to a full 40-character commit SHA`
          });
        }
      }
      if (target.startsWith('actions/checkout@')) {
        const stepDashIdx = rawLine.indexOf('-');
        pendingCheckoutStep = {
          line: lineNo,
          indent: stepDashIdx !== -1 ? stepDashIdx + 2 : indent,
          hasPersistFalse: false
        };
      }
    }

    if (pendingCheckoutStep && /\bpersist-credentials\s*:\s*false\b/.test(uncommented)) {
      pendingCheckoutStep.hasPersistFalse = true;
    }

    const runMatch = /^(\s*(?:-\s*)?)run\s*:\s*(.*)$/.exec(uncommented);
    if (runMatch) {
      const rest = runMatch[2].trim();
      if (rest === '' || /^(?:[|>][+-]?\d*|[|>]\d+[+-]?)$/.test(rest)) {
        inRunBlock = true;
        runBlockIndent = rawLine.indexOf('run:');
      } else if (unsafeExprRegex.test(rawLine)) {
        findings.push({
          file: posixPath,
          line: lineNo,
          ruleId: 'workflow-run-script-injection',
          message: 'Untrusted GitHub context expression interpolated directly inside workflow run: command'
        });
      }
    }
  }

  flushCheckoutCheck();
  return findings;
}

function walkRepoFiles(rootDir) {
  const results = [];

  function visit(dirAbs) {
    const entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const absPath = path.join(dirAbs, entry.name);
      const stat = fs.lstatSync(absPath);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        visit(absPath);
      } else if (stat.isFile()) {
        const relPath = path.relative(rootDir, absPath).split(path.sep).join('/');
        results.push({ absPath, relPath, size: stat.size });
      }
    }
  }

  visit(rootDir);
  return results;
}

export function benchmarkValidatorsInWorker(
  indexModulePath,
  { relFile = 'packages/domscrub/src/validators/index.mjs', timeoutMs = 450, perPayloadBudgetMs = 50 } = {}
) {
  const moduleHref = pathToFileURL(path.resolve(indexModulePath)).href;
  const workerScript = `
    import { parentPort, workerData } from 'node:worker_threads';
    import { performance } from 'node:perf_hooks';

    const { moduleHref, relFile, perPayloadBudgetMs } = workerData;
    const findings = [];
    const mod = await import(moduleHref);

    let validators = [];
    if (typeof mod.getValidators === 'function') {
      validators = mod.getValidators();
      if (!Object.isFrozen(validators)) {
        findings.push({
          file: relFile,
          line: 1,
          ruleId: 'unfrozen-validators-list',
          message: 'getValidators() must return a frozen array'
        });
      }
    } else {
      validators = Object.values(mod).filter((v) => v && typeof v === 'object' && typeof v.detect === 'function');
    }

    const payloads50kb = [
      { name: 'digits-50kb', text: '4'.repeat(50000) },
      { name: 'iban-prefix-50kb', text: 'FI49 '.repeat(10000) },
      { name: 'card-groups-50kb', text: '1234 5678 9012 '.repeat(3334) },
      { name: 'email-near-miss-50kb', text: 'a@b.'.repeat(12500) },
      { name: 'jwt-near-miss-50kb', text: 'eyJhbGciOi'.repeat(5000) },
      { name: 'hetu-near-miss-50kb', text: '131052-308'.repeat(5000) },
      { name: 'secret-near-miss-50kb', text: 'sk_live_short '.repeat(3600) }
    ];

    for (const v of validators) {
      if (!Object.isFrozen(v)) {
        findings.push({
          file: relFile,
          line: 1,
          ruleId: 'unfrozen-validator-object',
          message: 'Registered validator "' + (v?.id || 'unknown') + '" must be frozen with Object.freeze()'
        });
      }

      v.detect('Warmup check 12345');

      for (const payload of payloads50kb) {
        const t0 = performance.now();
        v.detect(payload.text);
        const elapsedMs = performance.now() - t0;
        if (elapsedMs >= perPayloadBudgetMs) {
          findings.push({
            file: relFile,
            line: 1,
            ruleId: 'validator-50kb-redos-budget',
            message: 'Validator "' + (v?.id || 'unknown') + '" exceeded ' + perPayloadBudgetMs + 'ms budget on 50KB payload "' + payload.name + '" (' + elapsedMs.toFixed(1) + 'ms)'
          });
          break;
        }
      }
    }

    parentPort.postMessage({ ok: true, findings });
  `;

  return new Promise((resolve) => {
    let settled = false;
    const worker = new Worker(workerScript, {
      eval: true,
      workerData: { moduleHref, relFile, perPayloadBudgetMs }
    });

    const timer = setTimeout(async () => {
      if (settled) return;
      settled = true;
      await worker.terminate();
      resolve([
        {
          file: relFile,
          line: 1,
          ruleId: 'validator-50kb-redos-budget',
          message: `Validator benchmark hung and was hard-terminated after ${timeoutMs}ms ReDoS deadline`
        }
      ]);
    }, timeoutMs);

    worker.on('message', async (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      await worker.terminate();
      resolve(Array.isArray(msg?.findings) ? msg.findings : []);
    });

    worker.on('error', async (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      await worker.terminate();
      resolve([
        {
          file: relFile,
          line: 1,
          ruleId: 'validator-runtime-error',
          message: `Validator benchmark threw error: ${err?.message || String(err)}`
        }
      ]);
    });
  });
}

export async function auditValidatorsAndRedos(rootDir) {
  const findings = [];
  const validatorsDir = path.join(rootDir, 'packages', 'domscrub', 'src', 'validators');
  const indexModulePath = path.join(validatorsDir, 'index.mjs');

  if (!fs.existsSync(indexModulePath)) {
    findings.push({
      file: 'packages/domscrub/src/validators/index.mjs',
      line: 1,
      ruleId: 'missing-validators-registry',
      message: 'Could not locate packages/domscrub/src/validators/index.mjs'
    });
    return findings;
  }

  // Recursive static regex AST check across all validator source files (.mjs, .js, .cjs, .ts)
  function walkValidatorFiles(dirAbs) {
    for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
      const full = path.join(dirAbs, entry.name);
      if (entry.isDirectory()) {
        walkValidatorFiles(full);
        continue;
      }
      if (!entry.isFile() || !/\.(?:mjs|js|cjs|ts)$/.test(entry.name) || entry.name.endsWith('.d.ts')) continue;
      const relPath = path.relative(rootDir, full).split(path.sep).join('/');
      const src = fs.readFileSync(full, 'utf8');
      const { regexLiterals, codeWithoutComments } = tokenizeJsForSecurity(src);

      for (const rx of regexLiterals) {
        if (hasCatastrophicNestedQuantifier(rx.pattern) || hasUnboundedWildcardDot(rx.pattern)) {
          findings.push({
            file: relPath,
            line: getLineNumber(src, rx.index),
            ruleId: 'validator-nested-quantifier-redos',
            message: `Unsafe nested quantifier or unbounded wildcard (.* / .+) detected in validator regex /${rx.pattern}/${rx.flags}`
          });
        }
      }

      for (const m of codeWithoutComments.matchAll(/\bnew\s+RegExp\s*\(\s*(['"`])((?:\\.|(?!\1).)*)\1/g)) {
        const pat = m[2];
        if (hasCatastrophicNestedQuantifier(pat) || hasUnboundedWildcardDot(pat)) {
          findings.push({
            file: relPath,
            line: getLineNumber(codeWithoutComments, m.index ?? 0),
            ruleId: 'validator-nested-quantifier-redos',
            message: `Unsafe nested quantifier or unbounded wildcard (.* / .+) detected in new RegExp("${pat}")`
          });
        }
      }
    }
  }

  walkValidatorFiles(validatorsDir);

  const workerFindings = await benchmarkValidatorsInWorker(indexModulePath);
  findings.push(...workerFindings);

  return findings;
}

export async function auditSupplyChain(rootDir = process.cwd(), { checkValidators = true } = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const allFiles = walkRepoFiles(resolvedRoot);
  const findings = [];

  for (const file of allFiles) {
    const { absPath, relPath, size } = file;
    const base = path.basename(relPath);
    const ext = path.extname(relPath).toLowerCase();

    // 1. Manifests and lockfiles
    if (base === 'package.json') {
      const pkg = JSON.parse(fs.readFileSync(absPath, 'utf8'));
      findings.push(...inspectPackageJsonObject(pkg, relPath));
    } else if (base === 'package-lock.json') {
      const lock = JSON.parse(fs.readFileSync(absPath, 'utf8'));
      findings.push(...inspectPackageLockObject(lock, relPath));
    }

    // 2. GitHub workflows
    if (relPath.startsWith('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
      const wfText = fs.readFileSync(absPath, 'utf8');
      findings.push(...scanWorkflowYaml(wfText, relPath));
    }

    // 3. Runtime JS/TS & Extension HTML
    const isPackageRuntime =
      /^packages\/[^/]+\/(?:src|bin)\//.test(relPath) &&
      /\.(?:mjs|cjs|js|ts)$/.test(relPath) &&
      !relPath.endsWith('.d.ts') &&
      !relPath.endsWith('.test.mjs');

    const isExtensionRuntimeJs =
      relPath.startsWith('extension/') &&
      !relPath.startsWith('extension/tests/') &&
      !relPath.startsWith('extension/scripts/') &&
      /\.(?:mjs|cjs|js|ts)$/.test(relPath) &&
      !relPath.endsWith('.test.mjs');

    const isActionRuntime = relPath === 'action/index.mjs';

    if (isPackageRuntime || isExtensionRuntimeJs || isActionRuntime) {
      const src = fs.readFileSync(absPath, 'utf8');
      findings.push(...scanRuntimeJsSource(src, relPath));
    }

    if (relPath.startsWith('extension/') && !relPath.startsWith('extension/tests/') && ext === '.html') {
      const html = fs.readFileSync(absPath, 'utf8');
      findings.push(...scanExtensionHtml(html, relPath));
    }

    // 4. Trojan-Source BiDi & invisible Unicode across all repo text files (excluding gitignored GEMINI.md)
    if (relPath !== 'GEMINI.md' && size <= 10 * 1024 * 1024) {
      const checkText = TEXT_EXTENSIONS.has(ext) || base.startsWith('.');
      const buf = fs.readFileSync(absPath);
      const sampleLen = Math.min(buf.length, 4096);
      let hasNul = false;
      for (let i = 0; i < sampleLen; i++) {
        if (buf[i] === 0x00) {
          hasNul = true;
          break;
        }
      }
      if (!hasNul && (checkText || sampleLen > 0)) {
        const text = buf.toString('utf8');
        findings.push(...scanTextForDangerousUnicode(text, relPath));
      }
    }
  }

  // 5. Frozen validators & 50KB ReDoS audit
  if (checkValidators) {
    findings.push(...(await auditValidatorsAndRedos(resolvedRoot)));
  }

  return {
    filesAudited: allFiles.length,
    findings
  };
}

const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  const { filesAudited, findings } = await auditSupplyChain(process.cwd());
  if (findings.length > 0) {
    for (const f of findings) {
      process.stderr.write(`[Supply-Chain Guard] FAIL ${f.file}:${f.line} [${f.ruleId}] ${f.message}\n`);
    }
    process.exitCode = 1;
  } else {
    process.stdout.write(`[Supply-Chain Guard] PASSED across ${filesAudited} repository files (0 supply-chain findings).\n`);
  }
}
