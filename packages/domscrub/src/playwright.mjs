import { scanText } from './validators/index.mjs';
import { stripImageMetadata } from './exif-stripper.mjs';

function inPageCollectCandidates(payload) {
  const { token, redactEmptyPasswords } = payload;
  const doc = globalThis.document;
  if (!doc || !doc.documentElement) {
    return { texts: [], sensitiveInputs: [], valueInputs: [], scrollX: 0, scrollY: 0 };
  }

  const win = doc.defaultView || globalThis.window || {};
  const scrollX = win.scrollX ?? win.pageXOffset ?? 0;
  const scrollY = win.scrollY ?? win.pageYOffset ?? 0;

  if (!globalThis.__domscrubSessions) {
    Object.defineProperty(globalThis, '__domscrubSessions', {
      value: Object.create(null),
      configurable: true
    });
  }

  const textNodes = [];
  const inputNodes = [];
  const texts = [];
  const sensitiveInputs = [];
  const valueInputs = [];

  const ignoredTags = {
    HEAD: 1, SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1,
    DEFS: 1, CLIPPATH: 1, MASK: 1, PATTERN: 1, SYMBOL: 1, MARKER: 1,
    LINEARGRADIENT: 1, RADIALGRADIENT: 1, STOP: 1, TITLE: 1, DESC: 1, METADATA: 1
  };
  const nonTextInputs = {
    hidden: 1, submit: 1, button: 1, reset: 1, checkbox: 1,
    radio: 1, range: 1, color: 1, file: 1, image: 1
  };
  const sensitiveAutocomplete = {
    'current-password': 1,
    'new-password': 1,
    'one-time-code': 1,
    'cc-number': 1,
    'cc-csc': 1
  };

  function getInnerRect(el) {
    if (typeof el.getBoundingClientRect !== 'function') return null;
    const r = el.getBoundingClientRect();
    if (!r || r.width <= 0 || r.height <= 0) return null;
    if (typeof win.getComputedStyle === 'function') {
      const st = win.getComputedStyle(el);
      const bl = parseFloat(st.borderLeftWidth) || 0;
      const bt = parseFloat(st.borderTopWidth) || 0;
      const br = parseFloat(st.borderRightWidth) || 0;
      const bb = parseFloat(st.borderBottomWidth) || 0;
      const w = r.width - bl - br;
      const h = r.height - bt - bb;
      if (w > 2 && h > 2) {
        return { left: r.left + bl, top: r.top + bt, width: w, height: h };
      }
    }
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  }

  function walk(node, hiddenVis) {
    if (!node) return;
    const nt = node.nodeType;
    if (nt === 3) {
      if (hiddenVis) return;
      const val = node.nodeValue;
      if (!val || val.length < 4 || !/\S/.test(val)) return;
      const idx = textNodes.length;
      textNodes.push(node);
      texts.push({ idx, text: val });
      return;
    }

    if (nt === 11) {
      let c = node.firstChild;
      while (c) {
        walk(c, hiddenVis);
        c = c.nextSibling;
      }
      return;
    }

    if (nt !== 1) return;
    const tag = (node.tagName || '').toUpperCase();
    if (ignoredTags[tag]) return;
    if (node.hidden === true) return;
    if (typeof node.hasAttribute === 'function') {
      if (node.hasAttribute('hidden') || node.hasAttribute('data-domscrub-ignore')) return;
    }

    let nextHiddenVis = hiddenVis;
    if (typeof win.getComputedStyle === 'function') {
      const st = win.getComputedStyle(node);
      if (st) {
        if (st.display === 'none') return;
        if (st.opacity !== '' && st.opacity !== undefined && Number(st.opacity) === 0) return;
        if (st.visibility === 'hidden' || st.visibility === 'collapse') nextHiddenVis = true;
        else if (st.visibility === 'visible') nextHiddenVis = false;
      }
    }

    if (!nextHiddenVis && tag === 'SELECT') {
      const isListbox = Boolean(node.multiple) || Number(node.size) > 1;
      const opts = node.options;
      let selText = '';
      if (opts && opts.length > 0) {
        if (isListbox) {
          const parts = [];
          for (let i = 0; i < opts.length; i++) {
            if (opts[i].text) parts.push(opts[i].text);
          }
          selText = parts.join('\n');
        } else {
          const idx = typeof node.selectedIndex === 'number' && node.selectedIndex >= 0 ? node.selectedIndex : 0;
          selText = (opts[idx] && (opts[idx].text || opts[idx].textContent)) || node.value || '';
        }
      } else {
        selText = typeof node.value === 'string' ? node.value : '';
      }
      if (selText.length >= 4 && /\S/.test(selText)) {
        const inputIdx = inputNodes.length;
        inputNodes.push(node);
        valueInputs.push({ inputIdx, value: selText });
      }
      return;
    }

    if (!nextHiddenVis && (tag === 'INPUT' || tag === 'TEXTAREA')) {
      const type = tag === 'INPUT' ? String(node.type || 'text').toLowerCase() : 'textarea';
      if (!nonTextInputs[type]) {
        const val = typeof node.value === 'string' ? node.value : '';
        if (type === 'password') {
          if (val.length > 0 || redactEmptyPasswords) {
            const rect = getInnerRect(node);
            if (rect) {
              sensitiveInputs.push({
                rect,
                id: 'password-input',
                label: 'Password Input',
                category: 'secret',
                country: 'INTL',
                confidence: 0.99
              });
            }
          }
        } else {
          const ac = typeof node.getAttribute === 'function'
            ? String(node.getAttribute('autocomplete') || '').toLowerCase().trim()
            : '';
          if (val.trim().length > 0 && sensitiveAutocomplete[ac]) {
            const rect = getInnerRect(node);
            if (rect) {
              sensitiveInputs.push({
                rect,
                id: 'sensitive-input',
                label: 'Sensitive Form Input',
                category: 'secret',
                country: 'INTL',
                confidence: 0.97
              });
            }
          } else if (val.length >= 4 && /\S/.test(val)) {
            const inputIdx = inputNodes.length;
            inputNodes.push(node);
            valueInputs.push({ inputIdx, value: val });
          }
        }
      }
    }

    if (node.shadowRoot) {
      walk(node.shadowRoot, nextHiddenVis);
    }

    let child = node.firstChild;
    while (child) {
      walk(child, nextHiddenVis);
      child = child.nextSibling;
    }
  }

  walk(doc.documentElement, false);
  globalThis.__domscrubSessions[token] = { textNodes, inputNodes, getInnerRect };
  return { texts, sensitiveInputs, valueInputs, scrollX, scrollY };
}

function inPageInstallMasks(payload) {
  const { token, textMatches, inputMatches, sensitiveInputs, maskColor, padding, scrollX, scrollY } = payload;
  const doc = globalThis.document;
  const session = globalThis.__domscrubSessions && globalThis.__domscrubSessions[token];
  if (!doc || !doc.documentElement || !session) return [];

  const docRect = typeof doc.documentElement.getBoundingClientRect === 'function'
    ? doc.documentElement.getBoundingClientRect()
    : { left: -scrollX, top: -scrollY };

  const rects = [];

  for (let i = 0; i < sensitiveInputs.length; i++) {
    const item = sensitiveInputs[i];
    rects.push({
      x: item.rect.left + scrollX,
      y: item.rect.top + scrollY,
      width: item.rect.width,
      height: item.rect.height,
      viewportX: item.rect.left,
      viewportY: item.rect.top,
      pageX: item.rect.left + scrollX,
      pageY: item.rect.top + scrollY,
      maskLeft: item.rect.left - docRect.left,
      maskTop: item.rect.top - docRect.top,
      id: item.id,
      label: item.label,
      category: item.category,
      country: item.country,
      confidence: item.confidence
    });
  }

  for (let i = 0; i < inputMatches.length; i++) {
    const im = inputMatches[i];
    const el = session.inputNodes[im.inputIdx];
    if (!el) continue;
    const r = session.getInnerRect(el);
    if (!r) continue;
    rects.push({
      x: r.left + scrollX,
      y: r.top + scrollY,
      width: r.width,
      height: r.height,
      viewportX: r.left,
      viewportY: r.top,
      pageX: r.left + scrollX,
      pageY: r.top + scrollY,
      maskLeft: r.left - docRect.left,
      maskTop: r.top - docRect.top,
      id: im.id,
      label: im.label,
      category: im.category,
      country: im.country,
      confidence: im.confidence
    });
  }

  if (textMatches.length > 0 && typeof doc.createRange === 'function') {
    const win = doc.defaultView || globalThis.window || null;
    const range = doc.createRange();
    for (let i = 0; i < textMatches.length; i++) {
      const tm = textMatches[i];
      const textNode = session.textNodes[tm.idx];
      if (!textNode) continue;
      try {
        range.setStart(textNode, tm.start);
        range.setEnd(textNode, tm.end);
      } catch {
        continue;
      }
      let isSlanted = false;
      if (win && typeof win.getComputedStyle === 'function' && textNode.parentElement) {
        const fs = String(win.getComputedStyle(textNode.parentElement)?.fontStyle || '').toLowerCase();
        if (fs.startsWith('italic') || fs.startsWith('oblique')) {
          isSlanted = true;
        }
      }
      const clientRects = typeof range.getClientRects === 'function'
        ? range.getClientRects()
        : [range.getBoundingClientRect()];
      let emitted = 0;
      for (let j = 0; j < clientRects.length; j++) {
        const rawR = clientRects[j];
        if (!rawR || rawR.width <= 0 || rawR.height <= 0) continue;
        const slantX = isSlanted ? Math.ceil(rawR.height * 0.22) : 0;
        const slantY = isSlanted ? Math.ceil(rawR.height * 0.08) : 0;
        const r = isSlanted
          ? {
              left: rawR.left - slantX,
              top: rawR.top - slantY,
              width: rawR.width + slantX * 2,
              height: rawR.height + slantY * 2
            }
          : rawR;
        rects.push({
          x: r.left + scrollX,
          y: r.top + scrollY,
          width: r.width,
          height: r.height,
          viewportX: r.left,
          viewportY: r.top,
          pageX: r.left + scrollX,
          pageY: r.top + scrollY,
          maskLeft: r.left - docRect.left,
          maskTop: r.top - docRect.top,
          id: tm.id,
          label: tm.label,
          category: tm.category,
          country: tm.country,
          confidence: tm.confidence
        });
        emitted++;
      }
      if (emitted === 0) {
        const parentOrHost = textNode.parentElement || (textNode.parentNode && textNode.parentNode.host) || null;
        if (parentOrHost && typeof parentOrHost.getBoundingClientRect === 'function') {
          const fb = parentOrHost.getBoundingClientRect();
          if (fb && fb.width > 0 && fb.height > 0) {
            rects.push({
              x: fb.left + scrollX,
              y: fb.top + scrollY,
              width: fb.width,
              height: fb.height,
              viewportX: fb.left,
              viewportY: fb.top,
              pageX: fb.left + scrollX,
              pageY: fb.top + scrollY,
              maskLeft: fb.left - docRect.left,
              maskTop: fb.top - docRect.top,
              id: tm.id,
              label: tm.label,
              category: tm.category,
              country: tm.country,
              confidence: tm.confidence
            });
          }
        }
      }
    }
  }

  if (rects.length > 0 && typeof doc.createElement === 'function') {
    const container = doc.createElement('div');
    container.setAttribute('data-domscrub-overlay', token);
    container.setAttribute('data-domscrub-ignore', 'true');
    container.style.cssText = [
      'position:absolute !important',
      'left:0 !important',
      'top:0 !important',
      'width:0 !important',
      'height:0 !important',
      'overflow:visible !important',
      'pointer-events:none !important',
      'z-index:2147483647 !important',
      'margin:0 !important',
      'padding:0 !important',
      'border:0 !important'
    ].join(';');

    for (let i = 0; i < rects.length; i++) {
      const box = rects[i];
      const mask = doc.createElement('div');
      mask.setAttribute('data-domscrub-mask', box.id);
      const left = Math.max(0, Math.floor(box.maskLeft - padding - 1));
      const top = Math.max(0, Math.floor(box.maskTop - padding - 1));
      const right = Math.ceil(box.maskLeft + box.width + padding + 1);
      const bottom = Math.ceil(box.maskTop + box.height + padding + 1);
      const width = Math.max(1, right - left);
      const height = Math.max(1, bottom - top);
      mask.style.cssText = [
        'position:absolute !important',
        `left:${left}px !important`,
        `top:${top}px !important`,
        `width:${width}px !important`,
        `height:${height}px !important`,
        `background:${maskColor} !important`,
        'opacity:1 !important',
        'border-radius:0 !important',
        'pointer-events:none !important',
        'box-shadow:none !important'
      ].join(';');
      container.appendChild(mask);
    }

    (doc.body || doc.documentElement).appendChild(container);
    session.container = container;
  }

  return rects.map(({ maskLeft, maskTop, ...publicBox }) => publicBox);
}

function inPageCleanupSession(token) {
  const sessions = globalThis.__domscrubSessions;
  if (sessions && sessions[token]) {
    const container = sessions[token].container;
    if (container && typeof container.remove === 'function') {
      container.remove();
    } else if (container && container.parentNode) {
      container.parentNode.removeChild(container);
    }
    delete sessions[token];
  }
  const doc = globalThis.document;
  if (doc && typeof doc.querySelectorAll === 'function') {
    const leftovers = doc.querySelectorAll(`[data-domscrub-overlay="${token}"]`);
    for (let i = 0; i < leftovers.length; i++) {
      if (typeof leftovers[i].remove === 'function') leftovers[i].remove();
      else if (leftovers[i].parentNode) leftovers[i].parentNode.removeChild(leftovers[i]);
    }
  }
}

const PLAYWRIGHT_SCREENSHOT_KEYS = [
  'animations', 'caret', 'clip', 'fullPage', 'mask', 'maskColor',
  'omitBackground', 'path', 'quality', 'scale', 'style', 'timeout', 'type'
];

export async function safeScreenshot(page, options = {}) {
  if (!page || typeof page.evaluate !== 'function' || typeof page.screenshot !== 'function') {
    throw new TypeError('page must be a Playwright Page instance supporting evaluate() and screenshot().');
  }

  const token = `ds_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
  const padding = typeof options.padding === 'number' ? options.padding : 2;
  const maskColor = typeof options.redactionColor === 'string' ? options.redactionColor : '#000000';

  const secretsExcluded = Array.isArray(options.excludeCategories) &&
    options.excludeCategories.some((c) => c === 'secret' || c === 'secrets');
  const secretsAllowed = !Array.isArray(options.categories) ||
    options.categories.length === 0 ||
    options.categories.some((c) => c === 'secret' || c === 'secrets' || c === 'password-input');

  let rects = [];
  try {
    const collected = await page.evaluate(inPageCollectCandidates, {
      token,
      redactEmptyPasswords: Boolean(options.redactEmptyPasswords)
    });

    const textMatches = [];
    for (const item of collected.texts || []) {
      const found = scanText(item.text, options);
      for (const m of found) {
        textMatches.push({
          idx: item.idx,
          start: m.start,
          end: m.end,
          id: m.id,
          label: m.label,
          category: m.category,
          country: m.country,
          confidence: m.confidence
        });
      }
    }

    const inputMatches = [];
    for (const item of collected.valueInputs || []) {
      const found = scanText(item.value, options);
      if (found.length > 0) {
        const first = found[0];
        inputMatches.push({
          inputIdx: item.inputIdx,
          id: first.id,
          label: first.label,
          category: first.category,
          country: first.country,
          confidence: first.confidence
        });
      }
    }

    const filteredSensitiveInputs = (!secretsExcluded && secretsAllowed)
      ? (collected.sensitiveInputs || [])
      : [];

    rects = await page.evaluate(inPageInstallMasks, {
      token,
      textMatches,
      inputMatches,
      sensitiveInputs: filteredSensitiveInputs,
      maskColor,
      padding,
      scrollX: collected.scrollX || 0,
      scrollY: collected.scrollY || 0
    });

    const screenshotOptions = {};
    for (const key of PLAYWRIGHT_SCREENSHOT_KEYS) {
      if (options[key] !== undefined) {
        screenshotOptions[key] = options[key];
      }
    }

    let rawBuffer = await page.screenshot(screenshotOptions);

    if (options.stripExif !== false && rawBuffer instanceof Uint8Array && rawBuffer.length > 8) {
      const stripped = stripImageMetadata(rawBuffer);
      if (stripped.modified) {
        rawBuffer = typeof Buffer !== 'undefined' ? Buffer.from(stripped.bytes) : stripped.bytes;
        if (typeof screenshotOptions.path === 'string') {
          const fs = await import('node:fs/promises');
          await fs.writeFile(screenshotOptions.path, rawBuffer);
        }
      }
    }

    if (rawBuffer && typeof rawBuffer === 'object') {
      Object.defineProperty(rawBuffer, 'redactions', {
        value: rects,
        enumerable: false,
        configurable: true
      });
    }

    if (options.returnReport === true) {
      return { buffer: rawBuffer, redactions: rects };
    }
    return rawBuffer;
  } finally {
    try {
      await page.evaluate(inPageCleanupSession, token);
    } catch {
      // Ignore cleanup errors if the page closed mid-screenshot
    }
  }
}

export default safeScreenshot;
