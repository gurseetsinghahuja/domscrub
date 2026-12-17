/**
 * DOMScrub on-demand content script.
 * Injected only when the user explicitly triggers a capture on the active tab.
 * Handles:
 *  - Pre-capture <5ms Light + open Shadow DOM PII & secret coordinate scanning
 *  - Countdown timer overlay (3s / 5s)
 *  - Interactive Area drag picker
 *  - Interactive DOM Element hover picker (with parent-walk support)
 *  - Smart fixed/sticky header & floating footer handling
 *  - Inner scrollable container detection (dashboards / SPAs)
 *  - Progress pill (always hidden before each screenshot frame)
 *  - Guaranteed DOM restoration on completion, cancel, or error
 */

(() => {
  if (
    Object.prototype.hasOwnProperty.call(window, '__DOMSCRUB_CAPTURE_INITIALIZED__') &&
    window.__DOMSCRUB_CAPTURE_INITIALIZED__ === true
  ) {
    return;
  }
  Object.defineProperty(window, '__DOMSCRUB_CAPTURE_INITIALIZED__', {
    value: true,
    writable: false,
    enumerable: false,
    configurable: false
  });

  const INSTANCE_NONCE =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().replace(/-/g, '').slice(0, 16)
      : `${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
  const OVERLAY_PREFIX = `__domscrub_${INSTANCE_NONCE}_`;
  const STYLE_ID = `${OVERLAY_PREFIX}capture_style`;
  const PROGRESS_ID = `${OVERLAY_PREFIX}progress_pill`;
  const ownElements = new WeakSet();

  function markOwnElement(el) {
    if (el) ownElements.add(el);
    return el;
  }

  /** @type {object | null} */
  let session = null;

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const waitFrames = (count = 2) =>
    new Promise((resolve) => {
      let left = count;
      const step = () => {
        if (--left <= 0) resolve();
        else requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    });

  function isOwnElement(el) {
    if (!el || el.nodeType !== 1) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (ownElements.has(cur)) return true;
      if (typeof cur.id === 'string' && cur.id.startsWith(OVERLAY_PREFIX)) {
        return true;
      }
      cur = cur.parentElement;
    }
    return false;
  }

  function runPiiScan(categories, innerScrollEl = null) {
    const engine = Object.prototype.hasOwnProperty.call(globalThis, '__DOMSCRUB_PII__')
      ? globalThis.__DOMSCRUB_PII__
      : null;
    if (!engine || typeof engine.scanDomForPiiRects !== 'function') {
      return { items: [], elapsedMs: 0 };
    }
    try {
      return engine.scanDomForPiiRects(document, {
        categories,
        overlayPrefix: OVERLAY_PREFIX,
        ownElements,
        innerScrollEl
      });
    } catch {
      return { items: [], elapsedMs: 0 };
    }
  }

  /**
   * Traverse every Element in the document and recursively inside open Shadow DOM trees.
   */
  function walkAllElements(root, visitor) {
    if (!root) return;
    const stack = [root];
    let visited = 0;
    const MAX_NODES = 25000;

    while (stack.length > 0 && visited < MAX_NODES) {
      const node = stack.pop();
      if (!node) continue;

      if (node.nodeType === 1) {
        if (isOwnElement(node)) continue;
        visited++;
        visitor(node);
        if (node.shadowRoot) {
          stack.push(node.shadowRoot);
        }
      }

      const children = node.children;
      if (children && children.length) {
        for (let i = children.length - 1; i >= 0; i--) {
          stack.push(children[i]);
        }
      }
    }
  }

  function getDocDimensions() {
    const docEl = document.documentElement;
    const body = document.body;
    const totalWidth = Math.max(
      docEl ? docEl.scrollWidth : 0,
      docEl ? docEl.offsetWidth : 0,
      docEl ? docEl.clientWidth : 0,
      body ? body.scrollWidth : 0,
      body ? body.offsetWidth : 0,
      window.innerWidth
    );
    const totalHeight = Math.max(
      docEl ? docEl.scrollHeight : 0,
      docEl ? docEl.offsetHeight : 0,
      docEl ? docEl.clientHeight : 0,
      body ? body.scrollHeight : 0,
      body ? body.offsetHeight : 0,
      window.innerHeight
    );
    return {
      totalWidth,
      totalHeight,
      innerWidth: window.innerWidth,
      innerHeight: window.innerHeight,
      clientWidth: docEl ? docEl.clientWidth : window.innerWidth,
      clientHeight: docEl ? docEl.clientHeight : window.innerHeight,
      dpr: window.devicePixelRatio || 1
    };
  }

  /**
   * Detect a dominant inner scrollable pane when the main window itself does not scroll
   * (common in React/Next.js dashboards and full-height admin apps).
   */
  function detectInnerScrollContainer() {
    const dims = getDocDimensions();
    if (dims.totalHeight > dims.innerHeight + 24) {
      return null;
    }

    const vw = dims.clientWidth;
    const vh = dims.clientHeight;
    let bestEl = null;
    let bestArea = 0;

    const all = document.querySelectorAll('*');
    for (let i = 0; i < all.length; i++) {
      const el = all[i];
      if (el === document.documentElement || el === document.body || isOwnElement(el)) continue;
      if (el.scrollHeight <= el.clientHeight + 48) continue;

      const style = window.getComputedStyle(el);
      const ovY = style.overflowY;
      if (ovY !== 'auto' && ovY !== 'scroll' && ovY !== 'overlay') continue;
      if (style.display === 'none' || style.visibility === 'hidden') continue;

      const rect = el.getBoundingClientRect();
      if (rect.width < vw * 0.38 || rect.height < vh * 0.35) continue;
      if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= vw || rect.top >= vh) continue;

      const area = rect.width * rect.height;
      if (area > bestArea) {
        bestArea = area;
        bestEl = el;
      }
    }

    if (!bestEl) return null;
    const rect = bestEl.getBoundingClientRect();
    return {
      element: bestEl,
      origScrollTop: bestEl.scrollTop,
      origScrollLeft: bestEl.scrollLeft,
      meta: {
        rect: {
          x: Math.max(0, Math.round(rect.left)),
          y: Math.max(0, Math.round(rect.top)),
          width: Math.round(Math.min(rect.width, vw - Math.max(0, rect.left))),
          height: Math.round(Math.min(rect.height, vh - Math.max(0, rect.top)))
        },
        scrollHeight: bestEl.scrollHeight,
        clientHeight: bestEl.clientHeight
      }
    };
  }

  function collectFixedAndStickyElements() {
    const vh = window.innerHeight;
    const vw = window.innerWidth;
    const items = [];

    walkAllElements(document.documentElement, (el) => {
      if (el === document.documentElement || el === document.body) return;
      const style = window.getComputedStyle(el);
      const pos = style.position;
      if (pos !== 'fixed' && pos !== 'sticky') return;
      if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
        return;
      }

      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      if (rect.width >= vw * 0.96 && rect.height >= vh * 0.94) return;

      let kind = 'fixed';
      let zone = 'other';

      if (pos === 'sticky') {
        kind = 'sticky';
        zone = 'sticky';
      } else {
        if (rect.top < vh * 0.42 && rect.height < vh * 0.48) {
          zone = 'top';
        } else if (rect.bottom > vh * 0.58 && rect.height < vh * 0.45 && rect.top >= vh * 0.42) {
          zone = 'bottom';
        } else if (rect.height >= vh * 0.48 && rect.width < vw * 0.48) {
          zone = 'side';
        } else {
          zone = 'top';
        }
      }

      items.push({
        el,
        pos,
        kind,
        zone,
        origPosition: el.style.getPropertyValue('position'),
        origPositionPrio: el.style.getPropertyPriority('position'),
        origTop: el.style.getPropertyValue('top'),
        origTopPrio: el.style.getPropertyPriority('top'),
        origRight: el.style.getPropertyValue('right'),
        origRightPrio: el.style.getPropertyPriority('right'),
        origBottom: el.style.getPropertyValue('bottom'),
        origBottomPrio: el.style.getPropertyPriority('bottom'),
        origLeft: el.style.getPropertyValue('left'),
        origLeftPrio: el.style.getPropertyPriority('left'),
        origVisibility: el.style.getPropertyValue('visibility'),
        origVisibilityPrio: el.style.getPropertyPriority('visibility'),
        origTransition: el.style.getPropertyValue('transition'),
        origTransitionPrio: el.style.getPropertyPriority('transition'),
        modified: false
      });
    });

    return items;
  }

  function neutralizeStickyItems(items, hideFixedAfterFirst) {
    if (!hideFixedAfterFirst || !items || items.length === 0) return;
    for (const item of items) {
      if (item.kind === 'sticky' && !item.modified) {
        item.el.style.setProperty('transition', 'none', 'important');
        item.el.style.setProperty('position', 'relative', 'important');
        item.el.style.setProperty('top', 'auto', 'important');
        item.el.style.setProperty('right', 'auto', 'important');
        item.el.style.setProperty('bottom', 'auto', 'important');
        item.el.style.setProperty('left', 'auto', 'important');
        item.modified = true;
      }
    }
  }

  function applyFixedVisibility(items, { isFirst, isLast, hideFixedAfterFirst }) {
    if (!hideFixedAfterFirst || !items || items.length === 0) return;

    for (const item of items) {
      if (item.kind === 'sticky') {
        if (!item.modified) {
          item.el.style.setProperty('transition', 'none', 'important');
          item.el.style.setProperty('position', 'relative', 'important');
          item.el.style.setProperty('top', 'auto', 'important');
          item.el.style.setProperty('right', 'auto', 'important');
          item.el.style.setProperty('bottom', 'auto', 'important');
          item.el.style.setProperty('left', 'auto', 'important');
          item.modified = true;
        }
        continue;
      }

      let shouldHide = false;
      if (item.zone === 'top' || item.zone === 'side') {
        shouldHide = !isFirst;
      } else if (item.zone === 'bottom') {
        shouldHide = !isLast;
      } else {
        shouldHide = !isFirst;
      }

      if (shouldHide && !item.modified) {
        item.el.style.setProperty('transition', 'none', 'important');
        item.el.style.setProperty('visibility', 'hidden', 'important');
        item.modified = true;
      } else if (!shouldHide && item.modified) {
        restoreItemStyle(item);
        item.modified = false;
      }
    }
  }

  function restoreProp(el, name, val, prio) {
    if (val) el.style.setProperty(name, val, prio);
    else el.style.removeProperty(name);
  }

  function restoreItemStyle(item) {
    restoreProp(item.el, 'position', item.origPosition, item.origPositionPrio);
    restoreProp(item.el, 'top', item.origTop, item.origTopPrio);
    restoreProp(item.el, 'right', item.origRight, item.origRightPrio);
    restoreProp(item.el, 'bottom', item.origBottom, item.origBottomPrio);
    restoreProp(item.el, 'left', item.origLeft, item.origLeftPrio);
    restoreProp(item.el, 'visibility', item.origVisibility, item.origVisibilityPrio);
    restoreProp(item.el, 'transition', item.origTransition, item.origTransitionPrio);
  }

  async function waitForVisibleImages(maxWaitMs = 260) {
    const vh = window.innerHeight;
    const vw = window.innerWidth;
    const pending = [];

    walkAllElements(document.documentElement, (el) => {
      if (el.tagName !== 'IMG') return;
      if (el.complete && el.naturalWidth > 0) return;
      if (!el.currentSrc && !el.src) return;
      const r = el.getBoundingClientRect();
      if (r.bottom < -50 || r.top > vh + 50 || r.right < -50 || r.left > vw + 50) return;

      pending.push(
        new Promise((resolve) => {
          const done = () => {
            el.removeEventListener('load', done);
            el.removeEventListener('error', done);
            resolve();
          };
          el.addEventListener('load', done, { once: true });
          el.addEventListener('error', done, { once: true });
        })
      );
    });

    if (pending.length === 0) return;
    await Promise.race([Promise.all(pending), sleep(maxWaitMs)]);
  }

  /* ======================== Progress Pill UI ======================== */

  function createProgressPill(onCancel) {
    removeProgressPill();
    const pill = markOwnElement(document.createElement('div'));
    pill.id = PROGRESS_ID;
    pill.style.cssText = [
      'position: fixed',
      'right: 18px',
      'bottom: 18px',
      'z-index: 2147483647',
      'display: flex',
      'align-items: center',
      'gap: 12px',
      'padding: 10px 14px',
      'border-radius: 12px',
      'background: rgba(15, 23, 42, 0.94)',
      'color: #f8fafc',
      'font: 500 13px/1.3 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      'box-shadow: 0 12px 30px rgba(2, 6, 23, 0.45), 0 0 0 1px rgba(16, 185, 129, 0.3)',
      'backdrop-filter: blur(8px)',
      'user-select: none',
      'pointer-events: auto'
    ].join(';');

    const dot = document.createElement('span');
    dot.style.cssText =
      'width: 9px; height: 9px; border-radius: 50%; background: #3b82f6; box-shadow: 0 0 8px #3b82f6; flex-shrink: 0;';

    const textWrap = document.createElement('div');
    textWrap.style.cssText = 'display: flex; flex-direction: column; gap: 5px; min-width: 150px;';

    const label = document.createElement('div');
    label.id = `${OVERLAY_PREFIX}progress_label`;
    label.textContent = 'Scanning & capturing...';

    const track = document.createElement('div');
    track.style.cssText =
      'width: 100%; height: 4px; border-radius: 99px; background: rgba(148, 163, 184, 0.25); overflow: hidden;';

    const fill = document.createElement('div');
    fill.id = `${OVERLAY_PREFIX}progress_fill`;
    fill.style.cssText =
      'width: 8%; height: 100%; border-radius: 99px; background: linear-gradient(90deg, #2563eb, #6366f1); transition: width 160ms ease;';

    track.appendChild(fill);
    textWrap.appendChild(label);
    textWrap.appendChild(track);

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.style.cssText = [
      'margin-left: 4px',
      'padding: 4px 9px',
      'border: 1px solid rgba(148, 163, 184, 0.35)',
      'border-radius: 7px',
      'background: rgba(30, 41, 59, 0.85)',
      'color: #e2e8f0',
      'font: 500 11.5px/1.2 system-ui, -apple-system, sans-serif',
      'cursor: pointer'
    ].join(';');
    cancelBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      onCancel();
    });

    pill.appendChild(dot);
    pill.appendChild(textWrap);
    pill.appendChild(cancelBtn);
    document.documentElement.appendChild(pill);
    return pill;
  }

  function updateProgressPill(text, pct, visible) {
    const pill = document.getElementById(PROGRESS_ID);
    if (!pill) return;
    if (text != null) {
      const lbl = document.getElementById(`${OVERLAY_PREFIX}progress_label`);
      if (lbl) lbl.textContent = text;
    }
    if (pct != null) {
      const fill = document.getElementById(`${OVERLAY_PREFIX}progress_fill`);
      if (fill) fill.style.width = `${Math.max(4, Math.min(100, pct))}%`;
    }
    pill.style.display = visible ? 'flex' : 'none';
  }

  function removeProgressPill() {
    const pill = document.getElementById(PROGRESS_ID);
    if (pill) pill.remove();
  }

  /* ======================== Countdown Overlay ======================== */

  async function runCountdown(seconds) {
    if (!seconds || seconds <= 0) return { ok: true };

    let cancelled = false;
    const pill = markOwnElement(document.createElement('div'));
    pill.id = `${OVERLAY_PREFIX}countdown_pill`;
    pill.style.cssText = [
      'position: fixed',
      'right: 20px',
      'bottom: 20px',
      'z-index: 2147483647',
      'display: flex',
      'align-items: center',
      'gap: 12px',
      'padding: 12px 16px',
      'border-radius: 14px',
      'background: rgba(15, 23, 42, 0.94)',
      'color: #f8fafc',
      'font: 600 14px/1.2 system-ui, -apple-system, sans-serif',
      'box-shadow: 0 14px 36px rgba(2, 6, 23, 0.5), 0 0 0 1px rgba(59, 130, 246, 0.38)',
      'pointer-events: none',
      'user-select: none'
    ].join(';');

    const badge = document.createElement('span');
    badge.style.cssText = [
      'display: inline-flex',
      'align-items: center',
      'justify-content: center',
      'width: 28px',
      'height: 28px',
      'border-radius: 50%',
      'background: linear-gradient(135deg, #2563eb, #4f46e5)',
      'color: #ffffff',
      'font-size: 14px',
      'font-weight: 700'
    ].join(';');

    const text = document.createElement('span');
    text.textContent = 'Capturing soon (Esc to cancel)';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.style.cssText = [
      'pointer-events: auto',
      'padding: 5px 10px',
      'border: 1px solid rgba(148, 163, 184, 0.35)',
      'border-radius: 8px',
      'background: rgba(30, 41, 59, 0.9)',
      'color: #e2e8f0',
      'font: 500 12px/1.2 system-ui, sans-serif',
      'cursor: pointer'
    ].join(';');

    const onKey = (e) => {
      if (e.key === 'Escape') {
        cancelled = true;
      }
    };
    cancelBtn.addEventListener('click', () => {
      cancelled = true;
    });
    window.addEventListener('keydown', onKey, true);

    pill.appendChild(badge);
    pill.appendChild(text);
    pill.appendChild(cancelBtn);
    document.documentElement.appendChild(pill);

    try {
      for (let remaining = seconds; remaining > 0; remaining--) {
        if (cancelled) return { cancelled: true };
        badge.textContent = String(remaining);
        text.textContent = `Capturing in ${remaining}s...`;
        const started = Date.now();
        while (Date.now() - started < 1000) {
          if (cancelled) return { cancelled: true };
          await sleep(60);
        }
      }
      return { ok: true };
    } finally {
      window.removeEventListener('keydown', onKey, true);
      pill.remove();
      await waitFrames(2);
    }
  }

  /* ======================== Area Selection Picker ======================== */

  function pickArea(piiCategories) {
    return new Promise((resolve) => {
      const overlay = markOwnElement(document.createElement('div'));
      overlay.id = `${OVERLAY_PREFIX}area_overlay`;
      overlay.style.cssText = [
        'position: fixed',
        'inset: 0',
        'z-index: 2147483647',
        'cursor: crosshair',
        'background: rgba(15, 23, 42, 0.32)',
        'user-select: none'
      ].join(';');

      const box = document.createElement('div');
      box.id = `${OVERLAY_PREFIX}area_box`;
      box.style.cssText = [
        'position: fixed',
        'display: none',
        'border: 2px solid #2563eb',
        'background: rgba(37, 99, 235, 0.12)',
        'box-shadow: 0 0 0 99999px rgba(15, 23, 42, 0.45)',
        'pointer-events: none'
      ].join(';');

      const dimBadge = document.createElement('div');
      dimBadge.id = `${OVERLAY_PREFIX}area_dim`;
      dimBadge.style.cssText = [
        'position: fixed',
        'display: none',
        'padding: 4px 8px',
        'border-radius: 6px',
        'background: rgba(15, 23, 42, 0.92)',
        'color: #f8fafc',
        'font: 600 11.5px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace',
        'pointer-events: none'
      ].join(';');

      const hint = document.createElement('div');
      hint.id = `${OVERLAY_PREFIX}area_hint`;
      hint.textContent = 'Drag to select an area to capture and auto-redact  |  Press Esc to cancel';
      hint.style.cssText = [
        'position: fixed',
        'top: 16px',
        'left: 50%',
        'transform: translateX(-50%)',
        'padding: 8px 14px',
        'border-radius: 99px',
        'background: rgba(15, 23, 42, 0.94)',
        'color: #f8fafc',
        'font: 500 12.5px/1.2 system-ui, -apple-system, sans-serif',
        'box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35), 0 0 0 1px rgba(148, 163, 184, 0.3)',
        'pointer-events: none'
      ].join(';');

      overlay.appendChild(box);
      overlay.appendChild(dimBadge);
      overlay.appendChild(hint);
      document.documentElement.appendChild(overlay);

      let dragging = false;
      let startX = 0;
      let startY = 0;
      let curRect = null;

      const cleanup = () => {
        window.removeEventListener('keydown', onKey, true);
        window.removeEventListener('mousemove', onMove, true);
        window.removeEventListener('mouseup', onUp, true);
        overlay.remove();
      };

      const finish = async (result) => {
        cleanup();
        await waitFrames(2);
        if (result && result.ok) {
          const scan = runPiiScan(piiCategories);
          result.piiItems = scan.items;
          result.piiElapsedMs = scan.elapsedMs;
        }
        resolve(result);
      };

      const onKey = (e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          finish({ cancelled: true });
        }
      };

      const onDown = (e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        dragging = true;
        startX = e.clientX;
        startY = e.clientY;
        overlay.style.background = 'transparent';
        box.style.display = 'block';
        dimBadge.style.display = 'block';
      };

      const onMove = (e) => {
        if (!dragging) return;
        const x = Math.min(startX, e.clientX);
        const y = Math.min(startY, e.clientY);
        const w = Math.abs(e.clientX - startX);
        const h = Math.abs(e.clientY - startY);
        curRect = { x, y, width: w, height: h };

        box.style.left = `${x}px`;
        box.style.top = `${y}px`;
        box.style.width = `${w}px`;
        box.style.height = `${h}px`;

        dimBadge.textContent = `${Math.round(w)} x ${Math.round(h)} px`;
        dimBadge.style.left = `${Math.min(window.innerWidth - 110, Math.max(8, x))}px`;
        dimBadge.style.top = `${y > 32 ? y - 28 : y + h + 8}px`;
      };

      const onUp = (e) => {
        if (!dragging) return;
        e.preventDefault();
        dragging = false;
        if (!curRect || curRect.width < 8 || curRect.height < 8) {
          finish({ cancelled: true });
          return;
        }
        const dims = getDocDimensions();
        finish({
          ok: true,
          rect: curRect,
          scrollX: window.scrollX,
          scrollY: window.scrollY,
          ...dims
        });
      };

      overlay.addEventListener('mousedown', onDown);
      window.addEventListener('mousemove', onMove, true);
      window.addEventListener('mouseup', onUp, true);
      window.addEventListener('keydown', onKey, true);
    });
  }

  /* ======================== DOM Element Picker ======================== */

  function pickElement(piiCategories) {
    return new Promise((resolve) => {
      const highlight = markOwnElement(document.createElement('div'));
      highlight.id = `${OVERLAY_PREFIX}elem_highlight`;
      highlight.style.cssText = [
        'position: fixed',
        'z-index: 2147483646',
        'pointer-events: none',
        'border: 2px solid #2563eb',
        'border-radius: 4px',
        'background: rgba(37, 99, 235, 0.14)',
        'box-shadow: 0 0 0 1px rgba(15, 23, 42, 0.6)',
        'transition: left 45ms ease-out, top 45ms ease-out, width 45ms ease-out, height 45ms ease-out',
        'display: none'
      ].join(';');

      const label = markOwnElement(document.createElement('div'));
      label.id = `${OVERLAY_PREFIX}elem_label`;
      label.style.cssText = [
        'position: fixed',
        'z-index: 2147483647',
        'pointer-events: none',
        'display: none',
        'padding: 4px 8px',
        'border-radius: 6px',
        'background: rgba(15, 23, 42, 0.94)',
        'color: #f8fafc',
        'font: 600 11.5px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace',
        'box-shadow: 0 4px 14px rgba(0, 0, 0, 0.35)'
      ].join(';');

      const hint = markOwnElement(document.createElement('div'));
      hint.id = `${OVERLAY_PREFIX}elem_hint`;
      hint.textContent = 'Click any element to capture  |  ArrowUp: parent  |  Esc: cancel';
      hint.style.cssText = [
        'position: fixed',
        'top: 16px',
        'left: 50%',
        'transform: translateX(-50%)',
        'z-index: 2147483647',
        'padding: 8px 14px',
        'border-radius: 99px',
        'background: rgba(15, 23, 42, 0.94)',
        'color: #f8fafc',
        'font: 500 12.5px/1.2 system-ui, -apple-system, sans-serif',
        'box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35), 0 0 0 1px rgba(148, 163, 184, 0.3)',
        'pointer-events: none'
      ].join(';');

      document.documentElement.appendChild(highlight);
      document.documentElement.appendChild(label);
      document.documentElement.appendChild(hint);

      /** @type {Element | null} */
      let currentEl = null;

      const describeEl = (el) => {
        const tag = el.tagName.toLowerCase();
        const id = el.id ? `#${el.id}` : '';
        const cls =
          typeof el.className === 'string' && el.className.trim()
            ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.')
            : '';
        return `${tag}${id || cls}`.slice(0, 44);
      };

      const renderHighlight = (el) => {
        if (!el) return;
        const r = el.getBoundingClientRect();
        if (r.width < 2 || r.height < 2) return;
        highlight.style.display = 'block';
        highlight.style.left = `${Math.max(0, r.left)}px`;
        highlight.style.top = `${Math.max(0, r.top)}px`;
        highlight.style.width = `${Math.min(window.innerWidth, r.width)}px`;
        highlight.style.height = `${Math.min(window.innerHeight, r.height)}px`;

        label.style.display = 'block';
        label.textContent = `${describeEl(el)}  ${Math.round(r.width)} x ${Math.round(r.height)}`;
        label.style.left = `${Math.min(window.innerWidth - 180, Math.max(8, r.left))}px`;
        label.style.top = `${r.top > 30 ? r.top - 26 : Math.min(window.innerHeight - 28, r.bottom + 6)}px`;
      };

      const cleanup = () => {
        window.removeEventListener('mousemove', onMove, true);
        window.removeEventListener('click', onClick, true);
        window.removeEventListener('keydown', onKey, true);
        highlight.remove();
        label.remove();
        hint.remove();
      };

      const finish = async (result) => {
        cleanup();
        await waitFrames(2);
        if (result && result.ok && result.fitsInViewport) {
          const scan = runPiiScan(piiCategories);
          result.piiItems = scan.items;
          result.piiElapsedMs = scan.elapsedMs;
        }
        resolve(result);
      };

      const onMove = (e) => {
        const stack = document.elementsFromPoint(e.clientX, e.clientY);
        const target = stack.find((el) => !isOwnElement(el) && el !== document.documentElement);
        if (target && target !== currentEl) {
          currentEl = target;
          renderHighlight(currentEl);
        }
      };

      const onKey = (e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          finish({ cancelled: true });
        } else if (
          e.key === 'ArrowUp' &&
          currentEl &&
          currentEl.parentElement &&
          currentEl.parentElement !== document.documentElement
        ) {
          e.preventDefault();
          e.stopPropagation();
          currentEl = currentEl.parentElement;
          renderHighlight(currentEl);
        }
      };

      const onClick = (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!currentEl) {
          finish({ cancelled: true });
          return;
        }
        const r = currentEl.getBoundingClientRect();
        const dims = getDocDimensions();
        const docRect = {
          x: Math.max(0, Math.round(r.left + window.scrollX)),
          y: Math.max(0, Math.round(r.top + window.scrollY)),
          width: Math.max(1, Math.round(r.width)),
          height: Math.max(1, Math.round(r.height))
        };
        const fitsInViewport =
          r.left >= -1 &&
          r.top >= -1 &&
          r.right <= dims.clientWidth + 1 &&
          r.bottom <= dims.clientHeight + 1;

        finish({
          ok: true,
          docRect,
          viewportRect: {
            x: Math.max(0, Math.round(r.left)),
            y: Math.max(0, Math.round(r.top)),
            width: Math.max(1, Math.round(r.width)),
            height: Math.max(1, Math.round(r.height))
          },
          fitsInViewport,
          scrollX: window.scrollX,
          scrollY: window.scrollY,
          ...dims
        });
      };

      window.addEventListener('mousemove', onMove, true);
      window.addEventListener('click', onClick, true);
      window.addEventListener('keydown', onKey, true);
    });
  }

  /* ======================== Full-Page Capture Session ======================== */

  function cleanupSession() {
    if (!session) {
      removeProgressPill();
      const leftover = document.getElementById(STYLE_ID);
      if (leftover) leftover.remove();
      return;
    }

    const s = session;
    session = null;

    if (s.onEscKey) {
      window.removeEventListener('keydown', s.onEscKey, true);
    }
    if (s.blockScroll) {
      window.removeEventListener('wheel', s.blockScroll, true);
      window.removeEventListener('touchmove', s.blockScroll, true);
    }

    if (s.fixedItems) {
      for (const item of s.fixedItems) {
        if (item.modified) {
          restoreItemStyle(item);
        }
      }
    }

    const styleEl = document.getElementById(STYLE_ID);
    if (styleEl) styleEl.remove();

    removeProgressPill();

    if (s.innerScroll && s.innerScroll.element) {
      s.innerScroll.element.scrollTop = s.innerScroll.origScrollTop;
      s.innerScroll.element.scrollLeft = s.innerScroll.origScrollLeft;
    }
    window.scrollTo({ left: s.origScrollX, top: s.origScrollY, behavior: 'instant' });
  }

  async function prepareCapture({
    hideFixedAfterFirst = true,
    allowInnerScroll = true,
    piiCategories = null
  }) {
    cleanupSession();

    const styleEl = markOwnElement(document.createElement('style'));
    styleEl.id = STYLE_ID;
    styleEl.textContent = `
      *, *::before, *::after {
        scroll-behavior: auto !important;
        scroll-snap-type: none !important;
        overflow-anchor: none !important;
      }
    `;
    document.documentElement.appendChild(styleEl);

    const origScrollX = window.scrollX;
    const origScrollY = window.scrollY;
    const innerScroll = allowInnerScroll ? detectInnerScrollContainer() : null;

    if (innerScroll) {
      innerScroll.element.scrollTo({ left: 0, top: 0, behavior: 'instant' });
    } else {
      window.scrollTo({ left: 0, top: 0, behavior: 'instant' });
    }
    await waitFrames(3);

    const fixedItems = innerScroll ? [] : collectFixedAndStickyElements();
    neutralizeStickyItems(fixedItems, hideFixedAfterFirst);

    // Run <5ms pre-raster DOM PII & secret coordinate scan while page is settled at (0, 0)
    const piiScan = runPiiScan(piiCategories, innerScroll ? innerScroll.element : null);
    const dims = getDocDimensions();

    const blockScroll = (e) => {
      e.preventDefault();
    };

    session = {
      origScrollX,
      origScrollY,
      hideFixedAfterFirst,
      fixedItems,
      innerScroll,
      cancelled: false,
      onEscKey: null,
      blockScroll
    };

    const cancelNow = () => {
      if (session) session.cancelled = true;
      updateProgressPill('Cancelling...', null, true);
    };

    session.onEscKey = (e) => {
      if (e.key === 'Escape') {
        cancelNow();
      }
    };
    window.addEventListener('keydown', session.onEscKey, true);
    window.addEventListener('wheel', blockScroll, { passive: false, capture: true });
    window.addEventListener('touchmove', blockScroll, { passive: false, capture: true });
    createProgressPill(cancelNow);

    return {
      ok: true,
      ...dims,
      innerScroll: innerScroll ? innerScroll.meta : null,
      piiItems: piiScan.items,
      piiElapsedMs: piiScan.elapsedMs
    };
  }

  async function scrollToFrame({
    targetX = 0,
    targetY = 0,
    isFirst = false,
    isLast = false,
    current = 1,
    total = 1
  }) {
    if (!session) {
      return { ok: false, error: 'Capture session is not active' };
    }
    if (session.cancelled) {
      return { cancelled: true };
    }

    const pct = Math.round((current / Math.max(1, total)) * 100);
    updateProgressPill(`Capturing ${current} of ${total}...`, pct, true);

    applyFixedVisibility(session.fixedItems, {
      isFirst,
      isLast,
      hideFixedAfterFirst: session.hideFixedAfterFirst
    });

    const doScroll = () => {
      if (session.innerScroll && session.innerScroll.element) {
        session.innerScroll.element.scrollTo({ left: targetX, top: targetY, behavior: 'instant' });
      } else {
        window.scrollTo({ left: targetX, top: targetY, behavior: 'instant' });
      }
    };

    const readScroll = () => {
      if (session.innerScroll && session.innerScroll.element) {
        return {
          x: session.innerScroll.element.scrollLeft,
          y: session.innerScroll.element.scrollTop
        };
      }
      return { x: window.scrollX, y: window.scrollY };
    };

    doScroll();
    await sleep(90);
    await waitForVisibleImages(240);

    const pos1 = readScroll();
    if (Math.abs(pos1.y - targetY) > 4 && !isLast) {
      doScroll();
      await waitFrames(2);
    }

    if (session.cancelled) {
      return { cancelled: true };
    }

    updateProgressPill(null, null, false);
    await waitFrames(2);

    const finalPos = readScroll();
    const dims = getDocDimensions();
    return {
      ok: true,
      scrollX: finalPos.x,
      scrollY: finalPos.y,
      ...dims,
      innerScrollHeight:
        session.innerScroll && session.innerScroll.element
          ? session.innerScroll.element.scrollHeight
          : null
    };
  }

  function readLiveScrollState() {
    if (session?.innerScroll?.element) {
      return {
        scrollX: session.innerScroll.element.scrollLeft,
        scrollY: session.innerScroll.element.scrollTop
      };
    }
    return { scrollX: window.scrollX, scrollY: window.scrollY };
  }

  /* ======================== Message Router ======================== */

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg.type !== 'string') return false;
    if ((sender?.id && sender.id !== chrome.runtime.id) || sender?.tab) {
      return false;
    }

    switch (msg.type) {
      case 'DOMSCRUB_PING':
        sendResponse({
          ok: true,
          hasPiiEngine: Boolean(
            Object.prototype.hasOwnProperty.call(globalThis, '__DOMSCRUB_PII__') &&
              typeof globalThis.__DOMSCRUB_PII__?.scanDomForPiiRects === 'function'
          )
        });
        return false;

      case 'DOMSCRUB_GET_METRICS': {
        const scan = runPiiScan(msg.piiCategories);
        sendResponse({
          ok: true,
          scrollX: window.scrollX,
          scrollY: window.scrollY,
          ...getDocDimensions(),
          piiItems: scan.items,
          piiElapsedMs: scan.elapsedMs
        });
        return false;
      }

      case 'DOMSCRUB_COUNTDOWN':
        runCountdown(msg.seconds).then(sendResponse);
        return true;

      case 'DOMSCRUB_PICK_AREA':
        pickArea(msg.piiCategories).then(sendResponse);
        return true;

      case 'DOMSCRUB_PICK_ELEMENT':
        pickElement(msg.piiCategories).then(sendResponse);
        return true;

      case 'DOMSCRUB_PREPARE_CAPTURE':
        prepareCapture(msg.options || {}).then(sendResponse);
        return true;

      case 'DOMSCRUB_SCROLL_FRAME':
        scrollToFrame(msg).then(sendResponse);
        return true;

      case 'DOMSCRUB_READ_SCROLL':
        sendResponse({ ok: true, ...readLiveScrollState() });
        return false;

      case 'DOMSCRUB_SHOW_PROGRESS':
        if (session && !session.cancelled) {
          const pct = Math.round(((msg.current || 1) / Math.max(1, msg.total || 1)) * 100);
          updateProgressPill(msg.text || `Capturing ${msg.current} of ${msg.total}...`, pct, true);
        }
        sendResponse({ ok: true });
        return false;

      case 'DOMSCRUB_CANCEL':
        if (session) session.cancelled = true;
        cleanupSession();
        sendResponse({ ok: true });
        return false;

      case 'DOMSCRUB_CLEANUP':
        cleanupSession();
        sendResponse({ ok: true });
        return false;

      default:
        return false;
    }
  });
})();
