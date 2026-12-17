import { scanText } from './validators/index.mjs';

const IGNORED_TAGS = new Set([
  'HEAD', 'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE',
  'DEFS', 'CLIPPATH', 'MASK', 'PATTERN', 'SYMBOL', 'MARKER',
  'LINEARGRADIENT', 'RADIALGRADIENT', 'STOP', 'TITLE', 'DESC', 'METADATA'
]);
const NON_TEXT_INPUT_TYPES = new Set([
  'hidden', 'submit', 'button', 'reset', 'checkbox',
  'radio', 'range', 'color', 'file', 'image'
]);
const SENSITIVE_AUTOCOMPLETE = new Set([
  'current-password', 'new-password', 'one-time-code', 'cc-number', 'cc-csc'
]);

const TEXT_NODE = 3; // NodeFilter.SHOW_TEXT target nodeType
const ELEMENT_NODE = 1;
const DOCUMENT_NODE = 9;
const FRAGMENT_NODE = 11;

function extractNodePlainText(node) {
  if (!node) return '';
  if (typeof node.text === 'string' && node.text.length > 0) return node.text;
  if (typeof node.textContent === 'string') return node.textContent;
  if (node.nodeType === TEXT_NODE) return node.nodeValue || '';
  let acc = '';
  let c = node.firstChild;
  while (c) {
    acc += extractNodePlainText(c);
    c = c.nextSibling;
  }
  return acc;
}

function getDisplayedSelectText(selectEl) {
  const isListbox = Boolean(selectEl.multiple) || Number(selectEl.size) > 1;
  const opts = selectEl.options;

  if (opts && typeof opts.length === 'number' && opts.length > 0) {
    if (isListbox) {
      const parts = [];
      for (let i = 0; i < opts.length; i++) {
        const t = extractNodePlainText(opts[i]);
        if (t) parts.push(t);
      }
      return parts.join('\n');
    }
    const idx = typeof selectEl.selectedIndex === 'number' ? selectEl.selectedIndex : 0;
    const chosen = idx >= 0 && idx < opts.length ? opts[idx] : opts[0];
    return extractNodePlainText(chosen) || (typeof selectEl.value === 'string' ? selectEl.value : '');
  }

  // Fallback for lightweight DOM trees without a live HTMLOptionsCollection
  const optionNodes = [];
  function collectOptions(parent) {
    let c = parent.firstChild;
    while (c) {
      if (c.nodeType === ELEMENT_NODE) {
        const t = (c.tagName || '').toUpperCase();
        if (t === 'OPTION') optionNodes.push(c);
        else if (t === 'OPTGROUP') collectOptions(c);
      }
      c = c.nextSibling;
    }
  }
  collectOptions(selectEl);

  if (optionNodes.length === 0) {
    return typeof selectEl.value === 'string' ? selectEl.value : '';
  }
  if (isListbox) {
    return optionNodes.map(extractNodePlainText).filter(Boolean).join('\n');
  }
  const selectedOpt = optionNodes.find(
    (o) => o.selected === true || (typeof o.hasAttribute === 'function' && o.hasAttribute('selected'))
  ) || optionNodes[0];
  return extractNodePlainText(selectedOpt);
}
function parsePx(value) {
  const n = parseFloat(value);
  return Number.isFinite(n) ? n : 0;
}

function getInputContentRect(el, win) {
  if (typeof el.getBoundingClientRect !== 'function') return null;
  const rect = el.getBoundingClientRect();
  if (!rect || rect.width <= 0 || rect.height <= 0) return null;

  if (win && typeof win.getComputedStyle === 'function') {
    const style = win.getComputedStyle(el);
    const bl = parsePx(style.borderLeftWidth);
    const bt = parsePx(style.borderTopWidth);
    const br = parsePx(style.borderRightWidth);
    const bb = parsePx(style.borderBottomWidth);
    const innerWidth = rect.width - bl - br;
    const innerHeight = rect.height - bt - bb;
    if (innerWidth > 2 && innerHeight > 2) {
      return {
        left: rect.left + bl,
        top: rect.top + bt,
        width: innerWidth,
        height: innerHeight
      };
    }
  }

  return {
    left: rect.left,
    top: rect.top,
    width: rect.width,
    height: rect.height
  };
}

function makeBox(rect, meta, scrollX, scrollY, useViewport) {
  const viewportX = rect.left;
  const viewportY = rect.top;
  const pageX = rect.left + scrollX;
  const pageY = rect.top + scrollY;
  return {
    x: useViewport ? viewportX : pageX,
    y: useViewport ? viewportY : pageY,
    width: rect.width,
    height: rect.height,
    viewportX,
    viewportY,
    pageX,
    pageY,
    id: meta.id,
    label: meta.label,
    category: meta.category,
    country: meta.country || 'INTL',
    confidence: meta.confidence ?? 0.95
  };
}

export function scanDomCoordinates(root, options = {}) {
  const targetRoot = root || (typeof globalThis.document !== 'undefined' ? globalThis.document : null);
  if (!targetRoot) return [];

  const doc = targetRoot.nodeType === DOCUMENT_NODE
    ? targetRoot
    : (targetRoot.ownerDocument || (typeof globalThis.document !== 'undefined' ? globalThis.document : null));
  if (!doc || typeof doc.createRange !== 'function') return [];

  const win = doc.defaultView || (typeof globalThis.window !== 'undefined' ? globalThis.window : null);
  const scrollX = typeof options.scrollX === 'number'
    ? options.scrollX
    : (win?.scrollX ?? win?.pageXOffset ?? 0);
  const scrollY = typeof options.scrollY === 'number'
    ? options.scrollY
    : (win?.scrollY ?? win?.pageYOffset ?? 0);
  const useViewport = options.coordinateSpace === 'viewport';

  const boxes = [];
  const sharedRange = doc.createRange();

  const secretsExcluded = Array.isArray(options.excludeCategories) &&
    options.excludeCategories.some((c) => c === 'secret' || c === 'secrets');
  const secretsAllowed = !Array.isArray(options.categories) ||
    options.categories.length === 0 ||
    options.categories.some((c) => c === 'secret' || c === 'secrets' || c === 'password-input');

  function inspectFormControl(el) {
    const tag = (el.tagName || '').toUpperCase();
    if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return;

    if (tag === 'SELECT') {
      const autocomplete = typeof el.getAttribute === 'function'
        ? String(el.getAttribute('autocomplete') || '').toLowerCase().trim()
        : '';
      const displayedText = getDisplayedSelectText(el);
      if (displayedText.trim().length > 0 && SENSITIVE_AUTOCOMPLETE.has(autocomplete) && !secretsExcluded && secretsAllowed) {
        const rect = getInputContentRect(el, win);
        if (rect) {
          boxes.push(makeBox(rect, {
            id: 'sensitive-input',
            label: 'Sensitive Form Input',
            category: 'secret',
            country: 'INTL',
            confidence: 0.97
          }, scrollX, scrollY, useViewport));
        }
        return;
      }
      if (displayedText.length < 4 || !/\S/.test(displayedText)) return;
      const matches = scanText(displayedText, options);
      if (matches.length === 0) return;
      const rect = getInputContentRect(el, win);
      if (rect) {
        boxes.push(makeBox(rect, matches[0], scrollX, scrollY, useViewport));
      }
      return;
    }

    const inputType = tag === 'INPUT' ? String(el.type || 'text').toLowerCase() : 'textarea';
    if (NON_TEXT_INPUT_TYPES.has(inputType)) return;

    const val = typeof el.value === 'string' ? el.value : '';

    if (inputType === 'password') {
      if (!secretsExcluded && secretsAllowed && (val.length > 0 || options.redactEmptyPasswords)) {
        const rect = getInputContentRect(el, win);
        if (rect) {
          boxes.push(makeBox(rect, {
            id: 'password-input',
            label: 'Password Input',
            category: 'secret',
            country: 'INTL',
            confidence: 0.99
          }, scrollX, scrollY, useViewport));
        }
      }
      return;
    }

    const autocomplete = typeof el.getAttribute === 'function'
      ? String(el.getAttribute('autocomplete') || '').toLowerCase().trim()
      : '';
    if (val.trim().length > 0 && SENSITIVE_AUTOCOMPLETE.has(autocomplete) && !secretsExcluded && secretsAllowed) {
      const rect = getInputContentRect(el, win);
      if (rect) {
        boxes.push(makeBox(rect, {
          id: 'sensitive-input',
          label: 'Sensitive Form Input',
          category: 'secret',
          country: 'INTL',
          confidence: 0.97
        }, scrollX, scrollY, useViewport));
      }
      return;
    }

    if (val.length < 4 || !/\S/.test(val)) return;
    const matches = scanText(val, options);
    if (matches.length === 0) return;

    const rect = getInputContentRect(el, win);
    if (rect) {
      const primary = matches[0];
      boxes.push(makeBox(rect, primary, scrollX, scrollY, useViewport));
    }
  }

  function inspectTextNode(node, parentHiddenVisibility) {
    if (parentHiddenVisibility) return;
    const text = node.nodeValue;
    if (!text || text.length < 4 || !/\S/.test(text)) return;

    const matches = scanText(text, options);
    if (matches.length === 0) return;

    let isSlanted = false;
    if (win && typeof win.getComputedStyle === 'function' && node.parentElement) {
      const fontStyle = String(win.getComputedStyle(node.parentElement)?.fontStyle || '').toLowerCase();
      if (fontStyle.startsWith('italic') || fontStyle.startsWith('oblique')) {
        isSlanted = true;
      }
    }

    for (let i = 0; i < matches.length; i++) {
      const match = matches[i];
      try {
        sharedRange.setStart(node, match.start);
        sharedRange.setEnd(node, match.end);
      } catch {
        continue;
      }

      const rectList = typeof sharedRange.getClientRects === 'function'
        ? sharedRange.getClientRects()
        : (typeof sharedRange.getBoundingClientRect === 'function' ? [sharedRange.getBoundingClientRect()] : []);

      let emitted = 0;
      for (let rIdx = 0; rIdx < rectList.length; rIdx++) {
        const r = rectList[rIdx];
        if (!r || r.width <= 0 || r.height <= 0) continue;
        if (isSlanted) {
          const slantX = Math.ceil(r.height * 0.22);
          const slantY = Math.ceil(r.height * 0.08);
          boxes.push(makeBox({
            left: r.left - slantX,
            top: r.top - slantY,
            width: r.width + slantX * 2,
            height: r.height + slantY * 2
          }, match, scrollX, scrollY, useViewport));
        } else {
          boxes.push(makeBox(r, match, scrollX, scrollY, useViewport));
        }
        emitted++;
      }

      if (emitted === 0) {
        const parentOrHost = node.parentElement || (node.parentNode && node.parentNode.host) || null;
        if (parentOrHost && typeof parentOrHost.getBoundingClientRect === 'function') {
          const fallbackRect = parentOrHost.getBoundingClientRect();
          if (fallbackRect && fallbackRect.width > 0 && fallbackRect.height > 0) {
            boxes.push(makeBox(fallbackRect, match, scrollX, scrollY, useViewport));
          }
        }
      }
    }
  }

  function walkNode(node, inheritedVisibilityHidden) {
    if (!node) return;
    const type = node.nodeType;

    if (type === TEXT_NODE) {
      inspectTextNode(node, inheritedVisibilityHidden);
      return;
    }

    if (type === DOCUMENT_NODE) {
      if (node.documentElement) walkNode(node.documentElement, false);
      return;
    }

    if (type === FRAGMENT_NODE) {
      let child = node.firstChild;
      while (child) {
        walkNode(child, inheritedVisibilityHidden);
        child = child.nextSibling;
      }
      return;
    }

    if (type !== ELEMENT_NODE) return;

    const tag = (node.tagName || '').toUpperCase();
    if (IGNORED_TAGS.has(tag)) return;
    if (node.hidden === true) return;
    if (typeof node.hasAttribute === 'function') {
      if (node.hasAttribute('hidden') || node.hasAttribute('data-domscrub-ignore')) {
        return;
      }
    }

    let visibilityHidden = inheritedVisibilityHidden;
    if (win && typeof win.getComputedStyle === 'function') {
      const style = win.getComputedStyle(node);
      if (style) {
        if (style.display === 'none') return;
        if (style.opacity !== '' && style.opacity !== undefined && Number(style.opacity) === 0) return;
        if (style.visibility === 'hidden' || style.visibility === 'collapse') {
          visibilityHidden = true;
        } else if (style.visibility === 'visible') {
          visibilityHidden = false;
        }
      }
    }

    if (!visibilityHidden) {
      inspectFormControl(node);
    }

    if (tag === 'SELECT') return;

    if (node.shadowRoot) {
      walkNode(node.shadowRoot, visibilityHidden);
    }

    let child = node.firstChild;
    while (child) {
      walkNode(child, visibilityHidden);
      child = child.nextSibling;
    }
  }

  walkNode(targetRoot, false);
  return boxes;
}

export default scanDomCoordinates;
