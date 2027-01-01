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
  /** @type {Array<object>} */
  let tempElementFixedOverlays = [];
  /** @type {{ scrollEl: Element, cropToRect: { x: number, y: number, width: number, height: number } } | null} */
  let pickedInnerScrollTarget = null;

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

  function runPiiScan(categories, innerScrollEl = null, extraOpts = {}) {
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
        innerScrollEl,
        ...extraOpts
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

  function rectsIntersect(a, b, minOverlap = 4) {
    const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
    const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
    return ox >= minOverlap && oy >= minOverlap;
  }

  function isTransparentColor(colorStr) {
    if (!colorStr) return true;
    const c = colorStr.trim().toLowerCase();
    return c === 'transparent' || c === 'rgba(0, 0, 0, 0)' || c === 'rgba(0,0,0,0)';
  }

  function measureInnerScrollMeta(el) {
    const dims = getDocDimensions();
    const vw = dims.clientWidth;
    const vh = dims.clientHeight;
    const rect = el.getBoundingClientRect();
    const x = Math.max(0, Math.round(rect.left));
    const y = Math.max(0, Math.round(rect.top));
    const right = Math.min(vw, Math.round(rect.right));
    const bottom = Math.min(vh, Math.round(rect.bottom));
    return {
      rect: {
        x,
        y,
        width: Math.max(1, right - x),
        height: Math.max(1, bottom - y)
      },
      scrollHeight: el.scrollHeight,
      clientHeight: el.clientHeight
    };
  }

  function buildInnerScrollState(bestEl, vh, cropToRect = null) {
    const origRect = bestEl.getBoundingClientRect();
    let clampedOverhang = false;
    const origMaxHeight = bestEl.style.getPropertyValue('max-height');
    const origMaxHeightPrio = bestEl.style.getPropertyPriority('max-height');
    const origBoxSizing = bestEl.style.getPropertyValue('box-sizing');
    const origBoxSizingPrio = bestEl.style.getPropertyPriority('box-sizing');

    if (origRect.bottom > vh + 4 && origRect.top >= 0 && origRect.top < vh * 0.5) {
      const fitH = Math.max(120, Math.floor(vh - Math.max(0, origRect.top)));
      bestEl.style.setProperty('max-height', `${fitH}px`, 'important');
      bestEl.style.setProperty('box-sizing', 'border-box', 'important');
      clampedOverhang = true;
    }

    const meta = measureInnerScrollMeta(bestEl);
    if (cropToRect) {
      meta.cropToRect = cropToRect;
    }

    return {
      element: bestEl,
      origScrollTop: bestEl.scrollTop,
      origScrollLeft: bestEl.scrollLeft,
      clampedOverhang,
      origMaxHeight,
      origMaxHeightPrio,
      origBoxSizing,
      origBoxSizingPrio,
      meta
    };
  }

  /**
   * Detect a dominant inner scrollable pane when the main window itself does not scroll
   * (common in Gmail, Outlook Web, WhatsApp Web, Slack, Notion, Linear, and React/Next.js dashboards).
   * Prefers wide main content panes (>= 35% width) first so nav sidebars never hijack docs or open chats,
   * and falls back to a tall primary list pane (>= 18% width / >= 200px) when no wide pane scrolls.
   */
  function detectInnerScrollContainer() {
    const dims = getDocDimensions();
    if (dims.totalHeight > dims.innerHeight + 24) {
      return null;
    }

    const vw = dims.clientWidth;
    const vh = dims.clientHeight;

    const collectCandidates = (minRectW, minRectH, minVisW, minVisH) => {
      const list = [];
      walkAllElements(document.documentElement, (el) => {
        if (el === document.documentElement || el === document.body) return;
        const scrollDelta = el.scrollHeight - el.clientHeight;
        if (scrollDelta <= 48) return;

        const style = window.getComputedStyle(el);
        const ovY = style.overflowY;
        if (ovY !== 'auto' && ovY !== 'scroll' && ovY !== 'overlay') return;
        if (style.display === 'none' || style.visibility === 'hidden') return;

        const rect = el.getBoundingClientRect();
        if (rect.width < minRectW || rect.height < minRectH) return;
        if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= vw || rect.top >= vh) return;

        const visW = Math.min(vw, rect.right) - Math.max(0, rect.left);
        const visH = Math.min(vh, rect.bottom) - Math.max(0, rect.top);
        if (visW < minVisW || visH < minVisH) return;

        const area = visW * visH;
        const depthWeight = Math.min(8, Math.log2(2 + scrollDelta / Math.max(100, visH)));
        list.push({ el, rect, area, scrollDelta, score: area * depthWeight });
      });
      return list;
    };

    // Pass 1: Wide main panes (>= 35% viewport width)
    let candidates = collectCandidates(vw * 0.35, vh * 0.30, vw * 0.32, vh * 0.28);

    // Pass 2: Narrow primary chat/feed list fallback (e.g. WhatsApp Web left chat list when no chat is open)
    if (candidates.length === 0) {
      const minNarrowW = Math.min(200, vw * 0.18);
      candidates = collectCandidates(minNarrowW, vh * 0.45, minNarrowW, vh * 0.42);
    }

    if (candidates.length === 0) return null;

    // Prefer a specific inner scrolling feed over an outer layout wrapper that also wraps sidebars
    const filtered = candidates.filter(
      (outer) =>
        !candidates.some(
          (inner) =>
            inner.el !== outer.el &&
            outer.el.contains(inner.el) &&
            inner.rect.width >= outer.rect.width * 0.4 &&
            inner.rect.height >= outer.rect.height * 0.6 &&
            inner.scrollDelta >= outer.scrollDelta * 0.8
        )
    );
    const pool = filtered.length > 0 ? filtered : candidates;
    pool.sort((a, b) => b.score - a.score);
    let chosen = pool[0];

    for (let i = 1; i < pool.length; i++) {
      const c = pool[i];
      if (
        chosen.el.contains(c.el) &&
        c.area >= chosen.area * 0.55 &&
        c.scrollDelta > chosen.scrollDelta * 1.4
      ) {
        chosen = c;
      }
    }

    return buildInnerScrollState(chosen.el, vh, null);
  }

  function snapshotItemStyle(el, kind, zone, pos = '') {
    return {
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
      origOpacity: el.style.getPropertyValue('opacity'),
      origOpacityPrio: el.style.getPropertyPriority('opacity'),
      origTransition: el.style.getPropertyValue('transition'),
      origTransitionPrio: el.style.getPropertyPriority('transition'),
      modified: false
    };
  }

  function pushFixedRecord(items, seenSet, el, kind, zone, pos) {
    if (!el || seenSet.has(el)) return;
    seenSet.add(el);
    items.push(snapshotItemStyle(el, kind, zone, pos));
  }

  /**
   * Neutralize scroll-edge CSS masks, trim stationary sidebars and composers overlapping innerScroll.rect,
   * and collect floating jump buttons and gradient overlays so text stays crisp at every frame seam.
   */
  async function analyzeInnerScrollOverlays(innerScroll, hideFixedAfterFirst) {
    const scrollEl = innerScroll.element;
    const rect = innerScroll.meta.rect;
    const containerBox = {
      left: rect.x,
      top: rect.y,
      right: rect.x + rect.width,
      bottom: rect.y + rect.height
    };

    const maskItems = [];
    const pseudoHiddenEls = [];
    let trimmedBottomH = 0;

    const clearElementMasks = (el) => {
      const st = window.getComputedStyle(el);
      const maskImg = st.maskImage || '';
      const webkitMaskImg = st.webkitMaskImage || '';
      if ((maskImg && maskImg !== 'none') || (webkitMaskImg && webkitMaskImg !== 'none')) {
        maskItems.push({
          el,
          origMaskShort: el.style.getPropertyValue('mask'),
          origMaskShortPrio: el.style.getPropertyPriority('mask'),
          origWebkitMaskShort: el.style.getPropertyValue('-webkit-mask'),
          origWebkitMaskShortPrio: el.style.getPropertyPriority('-webkit-mask'),
          origMask: el.style.getPropertyValue('mask-image'),
          origMaskPrio: el.style.getPropertyPriority('mask-image'),
          origWebkitMask: el.style.getPropertyValue('-webkit-mask-image'),
          origWebkitMaskPrio: el.style.getPropertyPriority('-webkit-mask-image')
        });
        el.style.setProperty('mask', 'none', 'important');
        el.style.setProperty('-webkit-mask', 'none', 'important');
        el.style.setProperty('mask-image', 'none', 'important');
        el.style.setProperty('-webkit-mask-image', 'none', 'important');
      }
    };

    const checkPseudoEdgeFades = (el) => {
      const hideFlags = [];
      for (const pseudo of ['before', 'after']) {
        const pst = window.getComputedStyle(el, `::${pseudo}`);
        if (!pst || pst.content === 'none' || pst.content === '') continue;
        const pPos = pst.position;
        if (pPos !== 'absolute' && pPos !== 'fixed' && pPos !== 'sticky') continue;
        const pBg = pst.backgroundImage || '';
        const pHeight = parseFloat(pst.height) || 0;
        if (pBg.includes('gradient') || (pst.pointerEvents === 'none' && pHeight > 0 && pHeight <= 240)) {
          hideFlags.push(pseudo);
        }
      }
      if (hideFlags.length > 0 && !el.hasAttribute('data-domscrub-hide-pseudo')) {
        el.setAttribute('data-domscrub-hide-pseudo', hideFlags.join(' '));
        pseudoHiddenEls.push(el);
      }
    };

    if (hideFixedAfterFirst) {
      const checkedMaskEls = new Set();
      let cur = scrollEl;
      let depth = 0;
      while (cur && cur.nodeType === 1 && cur !== document.documentElement && depth < 12) {
        checkedMaskEls.add(cur);
        clearElementMasks(cur);
        if (depth <= 6) checkPseudoEdgeFades(cur);
        cur = cur.parentElement;
        depth++;
      }

      walkAllElements(scrollEl.parentElement || scrollEl, (el) => {
        if (checkedMaskEls.has(el)) return;
        const r = el.getBoundingClientRect();
        if (r.width >= rect.width * 0.5 && r.height >= rect.height * 0.5 && rectsIntersect(r, containerBox, 16)) {
          checkedMaskEls.add(el);
          clearElementMasks(el);
          checkPseudoEdgeFades(el);
        }
      });
    }

    const candidateSet = new Set();
    const isAncestorOrSelf = (el) => el === scrollEl || el.contains(scrollEl);

    const addCandidate = (el) => {
      if (!el || el.nodeType !== 1) return;
      if (el === document.documentElement || el === document.body || isOwnElement(el)) return;
      if (isAncestorOrSelf(el)) return;
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
      const r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) return;
      if (!rectsIntersect(r, containerBox, 4)) return;
      candidateSet.add(el);
    };

    walkAllElements(document.documentElement, (el) => {
      if (el === document.documentElement || el === document.body || isAncestorOrSelf(el)) return;
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
      const pos = st.position;
      const inside = scrollEl.contains(el);
      const isOverlayPos = pos === 'fixed' || pos === 'sticky' || pos === 'absolute';
      const isFadeMask = st.pointerEvents === 'none' && (st.backgroundImage || '').includes('gradient');
      if (!isOverlayPos && inside && !isFadeMask) return;

      const r = el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) return;
      if (!rectsIntersect(r, containerBox, 4)) return;
      candidateSet.add(el);
    });

    const probeXs = [
      rect.x + 12,
      rect.x + 48,
      rect.x + Math.round(rect.width * 0.5),
      rect.x + rect.width - 12,
      rect.x + rect.width - 48,
      rect.x + rect.width - 120
    ].filter((x) => x > rect.x + 1 && x < rect.x + rect.width - 1);

    const probeYs = [
      rect.y + 16,
      rect.y + 42,
      rect.y + Math.round(rect.height * 0.25),
      rect.y + Math.round(rect.height * 0.5),
      rect.y + Math.round(rect.height * 0.75),
      rect.y + rect.height - 42,
      rect.y + rect.height - 16
    ].filter((y) => y > rect.y + 1 && y < rect.y + rect.height - 1);

    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const collectHitProbes = () => {
      if (typeof document.elementsFromPoint !== 'function') return;
      for (const px of probeXs) {
        for (const py of probeYs) {
          let hits;
          try {
            hits = document.elementsFromPoint(px, py);
          } catch {
            continue;
          }
          if (!Array.isArray(hits)) continue;
          for (const hit of hits) {
            if (hit === scrollEl) break;
            if (isOwnElement(hit) || isAncestorOrSelf(hit)) continue;
            let topEl = hit;
            while (
              topEl.parentElement &&
              topEl.parentElement !== document.body &&
              topEl.parentElement !== document.documentElement &&
              !isAncestorOrSelf(topEl.parentElement)
            ) {
              const pr = topEl.parentElement.getBoundingClientRect();
              if (pr.width >= vw * 0.92 && pr.height >= vh * 0.92) break;
              if (!rectsIntersect(pr, containerBox, 4)) break;
              if (scrollEl.contains(topEl)) {
                const pst = window.getComputedStyle(topEl.parentElement);
                if (
                  pst.position !== 'fixed' &&
                  pst.position !== 'sticky' &&
                  pst.position !== 'absolute' &&
                  !(pst.pointerEvents === 'none' && (pst.backgroundImage || '').includes('gradient'))
                ) {
                  break;
                }
              }
              topEl = topEl.parentElement;
            }
            addCandidate(topEl);
          }
        }
      }
    };

    collectHitProbes();

    const maxScroll = Math.max(0, scrollEl.scrollHeight - scrollEl.clientHeight);
    const probe1 = Math.min(360, Math.floor(maxScroll * 0.5));
    const probe2 = Math.min(probe1 + 64, maxScroll);

    let stationary = [];
    if (maxScroll >= 24) {
      if (probe1 >= 16) {
        scrollEl.scrollTop = probe1;
        await waitFrames(2);
        walkAllElements(document.documentElement, (el) => {
          if (el === document.documentElement || el === document.body || isAncestorOrSelf(el)) return;
          const st = window.getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
          const pos = st.position;
          const isOverlayPos = pos === 'fixed' || pos === 'sticky' || pos === 'absolute';
          const isFadeMask = st.pointerEvents === 'none' && (st.backgroundImage || '').includes('gradient');
          if (!isOverlayPos && scrollEl.contains(el) && !isFadeMask) return;
          const r = el.getBoundingClientRect();
          if (r.width >= 4 && r.height >= 4 && rectsIntersect(r, containerBox, 4)) {
            candidateSet.add(el);
          }
        });
        collectHitProbes();
      }

      const posA = scrollEl.scrollTop;
      const beforeMap = new Map();
      for (const el of candidateSet) {
        const r = el.getBoundingClientRect();
        if (r.width >= 4 && r.height >= 4 && rectsIntersect(r, containerBox, 4)) {
          beforeMap.set(el, { top: r.top, rect: r });
        }
      }

      const targetB = probe2 - posA >= 16 ? probe2 : Math.max(0, posA - 64);
      scrollEl.scrollTop = targetB;
      const actualDelta = Math.abs(scrollEl.scrollTop - posA);
      if (actualDelta >= 10) {
        for (const [el, snap] of beforeMap.entries()) {
          const topAfter = el.getBoundingClientRect().top;
          if (Math.abs(topAfter - snap.top) < actualDelta * 0.35) {
            stationary.push({ el, topBefore: snap.top, rectBefore: snap.rect });
          }
        }
      } else {
        for (const [el, snap] of beforeMap.entries()) {
          const pos = window.getComputedStyle(el).position;
          if (pos === 'fixed' || pos === 'sticky' || !scrollEl.contains(el)) {
            stationary.push({ el, topBefore: snap.top, rectBefore: snap.rect });
          }
        }
      }

      scrollEl.scrollTop = 0;
      await waitFrames(2);
    } else {
      for (const el of candidateSet) {
        const pos = window.getComputedStyle(el).position;
        if (pos === 'fixed' || pos === 'sticky' || !scrollEl.contains(el)) {
          const r = el.getBoundingClientRect();
          stationary.push({ el, topBefore: r.top, rectBefore: r });
        }
      }
    }

    const trimmedChromeEls = new Set();
    for (const c of stationary) {
      const st = window.getComputedStyle(c.el);
      const r = c.rectBefore;
      const isTransparentPointerNone =
        st.pointerEvents === 'none' &&
        isTransparentColor(st.backgroundColor) &&
        !(st.backgroundImage || '').includes('gradient');
      if (isTransparentPointerNone) continue;

      const isTallPanel = r.height >= rect.height * 0.45;
      const isPanelWidth = r.width >= 60 && r.width <= rect.width * 0.48;
      if (!isTallPanel || !isPanelWidth) continue;

      if (r.right >= rect.x + rect.width - 40 && r.left > rect.x + rect.width * 0.45) {
        const trimmedW = Math.floor(r.left - rect.x);
        if (trimmedW >= 180 && trimmedW < rect.width) {
          rect.width = trimmedW;
          trimmedChromeEls.add(c.el);
        }
      } else if (r.left <= rect.x + 40 && r.right < rect.x + rect.width * 0.55) {
        const newLeft = Math.ceil(r.right);
        const trimmedW = rect.x + rect.width - newLeft;
        if (trimmedW >= 180 && newLeft > rect.x) {
          rect.x = newLeft;
          rect.width = trimmedW;
          trimmedChromeEls.add(c.el);
        }
      }
    }

    for (const c of stationary) {
      if (trimmedChromeEls.has(c.el)) continue;
      let insideTrimmed = false;
      for (const tc of trimmedChromeEls) {
        if (tc.contains(c.el)) {
          insideTrimmed = true;
          break;
        }
      }
      if (insideTrimmed) continue;

      const st = window.getComputedStyle(c.el);
      const r = c.rectBefore;
      const hasInteractiveChild = Boolean(
        c.el.querySelector && c.el.querySelector('textarea, input, button, [contenteditable="true"], a[href]')
      );
      const isSolidOrInteractive =
        hasInteractiveChild ||
        (st.pointerEvents !== 'none' && !isTransparentColor(st.backgroundColor));
      if (!isSolidOrInteractive) continue;

      if (r.width < Math.max(220, rect.width * 0.45)) continue;
      if (r.height < 28 || r.height > rect.height * 0.34) continue;
      if (st.position === 'sticky' && scrollEl.contains(c.el)) continue;

      if (r.bottom >= rect.y + rect.height - 36 && r.top > rect.y + rect.height * 0.6) {
        const newHeight = Math.floor(r.top - rect.y);
        if (newHeight >= 220 && newHeight < rect.height) {
          trimmedBottomH += rect.height - newHeight;
          rect.height = newHeight;
          trimmedChromeEls.add(c.el);
        }
      } else if (r.top <= rect.y + 28 && r.bottom < rect.y + rect.height * 0.36) {
        const newTop = Math.ceil(r.bottom);
        const newHeight = rect.y + rect.height - newTop;
        if (newHeight >= 220 && newTop > rect.y) {
          rect.y = newTop;
          rect.height = newHeight;
          trimmedChromeEls.add(c.el);
        }
      }
    }

    const fixedItems = [];
    if (hideFixedAfterFirst) {
      const trimmedBox = {
        left: rect.x,
        top: rect.y,
        right: rect.x + rect.width,
        bottom: rect.y + rect.height
      };

      const actionable = [];
      for (const c of stationary) {
        if (trimmedChromeEls.has(c.el)) continue;
        let insideTrimmed = false;
        for (const sb of trimmedChromeEls) {
          if (sb.contains(c.el)) {
            insideTrimmed = true;
            break;
          }
        }
        if (insideTrimmed) continue;

        const r = c.el.getBoundingClientRect();
        if (!rectsIntersect(r, trimmedBox, 4)) continue;

        const st = window.getComputedStyle(c.el);
        const coversAlmostWholePane = r.width >= rect.width * 0.85 && r.height >= rect.height * 0.85;
        const hasGradient = (st.backgroundImage || '').includes('gradient');
        if (coversAlmostWholePane && !hasGradient) continue;

        actionable.push({ el: c.el, rect: r, style: st });
      }

      const actionableSet = new Set(actionable.map((a) => a.el));
      for (const entry of actionable) {
        let coveredByAncestor = false;
        let p = entry.el.parentElement;
        while (p && p !== document.body) {
          if (actionableSet.has(p)) {
            coveredByAncestor = true;
            break;
          }
          p = p.parentElement;
        }
        if (coveredByAncestor) continue;

        const { el, rect: r, style: st } = entry;
        const pos = st.position;
        const hasGradient = (st.backgroundImage || '').includes('gradient');
        const hasBackdrop =
          Boolean(st.backdropFilter && st.backdropFilter !== 'none') ||
          Boolean(st.webkitBackdropFilter && st.webkitBackdropFilter !== 'none');
        const isGradientFade =
          (hasGradient && r.height <= 240) ||
          (st.pointerEvents === 'none' && r.height <= 240) ||
          (hasBackdrop && isTransparentColor(st.backgroundColor) && r.height <= 180);
        const isFloatingControl = r.width <= 260 && r.height <= 140;
        const isInnerSticky = pos === 'sticky' && scrollEl.contains(el);

        if (isInnerSticky && !isGradientFade) {
          fixedItems.push(snapshotItemStyle(el, 'sticky', 'sticky', pos));
        } else if (isGradientFade || isFloatingControl) {
          fixedItems.push(snapshotItemStyle(el, 'always-hide', 'overlay', pos));
        } else if (r.height <= rect.height * 0.38) {
          const nearTop = r.top <= rect.y + 36 && r.bottom < rect.y + rect.height * 0.4;
          if (nearTop) {
            fixedItems.push(snapshotItemStyle(el, 'fixed', 'top', pos));
          } else {
            fixedItems.push(snapshotItemStyle(el, 'always-hide', 'overlay', pos));
          }
        }
      }

      // Also catch any remaining non-scrolling CSS Grid / Flexbox docked bars (e.g. Gmail Quick Reply bar)
      collectOccludingInnerScrollOverlays(scrollEl, fixedItems, trimmedBox, trimmedChromeEls);
    }

    return { fixedItems, maskItems, pseudoHiddenEls, trimmedBottomH };
  }

  function collectFixedAndStickyElements(innerScrollEl = null) {
    const vh = window.innerHeight;
    const vw = window.innerWidth;
    const items = [];
    const seen = new Set();
    const ir = innerScrollEl ? innerScrollEl.getBoundingClientRect() : null;

    walkAllElements(document.documentElement, (el) => {
      if (el === document.documentElement || el === document.body) return;
      if (innerScrollEl && (el === innerScrollEl || el.contains(innerScrollEl))) return;

      const style = window.getComputedStyle(el);
      const pos = style.position;
      if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
        return;
      }

      if (pos === 'sticky') {
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        if (!innerScrollEl || innerScrollEl.contains(el)) {
          pushFixedRecord(items, seen, el, 'sticky', 'sticky', pos);
        }
        return;
      }

      if (!innerScrollEl) {
        if (pos !== 'fixed') return;
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        if (rect.width >= vw * 0.96 && rect.height >= vh * 0.94) return;

        let zone = 'top';
        if (rect.top < vh * 0.42 && rect.height < vh * 0.48) {
          zone = 'top';
        } else if (rect.bottom > vh * 0.58 && rect.height < vh * 0.45 && rect.top >= vh * 0.42) {
          zone = 'bottom';
        } else if (rect.height >= vh * 0.48 && rect.width < vw * 0.48) {
          zone = 'side';
        }
        pushFixedRecord(items, seen, el, 'fixed', zone, pos);
        return;
      }

      // Inner-scroll mode: catch fixed or absolute overlays positioned outside innerScrollEl that occlude ir
      if ((pos === 'fixed' || pos === 'absolute') && !innerScrollEl.contains(el) && ir) {
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        const overlapW = Math.min(rect.right, ir.right) - Math.max(rect.left, ir.left);
        const overlapH = Math.min(rect.bottom, ir.bottom) - Math.max(rect.top, ir.top);
        if (overlapW <= 8 || overlapH <= 8) return;
        if (rect.width >= ir.width * 0.95 && rect.height >= ir.height * 0.90) return;
        if (rect.height >= ir.height * 0.52) return;

        const centerY = (rect.top + rect.bottom) / 2;
        const zone = centerY >= ir.top + ir.height * 0.5 ? 'bottom' : 'top';
        pushFixedRecord(items, seen, el, 'fixed', zone, pos);
      }
    });

    return items;
  }

  /**
   * Detect non-scrolling CSS Grid / Flexbox overlays (such as Gmail's docked Quick Reply bar)
   * painted in front of innerScrollEl's top or bottom edge even when their CSS position is relative/static.
   */
  function collectOccludingInnerScrollOverlays(innerScrollEl, items, customBox = null, excludedSet = null) {
    if (!innerScrollEl || typeof document.elementsFromPoint !== 'function') return;
    const rawIr = innerScrollEl.getBoundingClientRect();
    const ir = customBox
      ? {
          left: customBox.left,
          top: customBox.top,
          right: customBox.right,
          bottom: customBox.bottom,
          width: customBox.right - customBox.left,
          height: customBox.bottom - customBox.top
        }
      : rawIr;
    if (ir.width < 80 || ir.height < 120) return;

    const seen = new Set(items.map((it) => it.el));
    const isInsideExcluded = (el) => {
      if (!excludedSet) return false;
      for (const ex of excludedSet) {
        if (ex === el || ex.contains(el)) return true;
      }
      return false;
    };
    const sampleXs = [
      Math.round(ir.left + ir.width * 0.25),
      Math.round(ir.left + ir.width * 0.5),
      Math.round(ir.left + ir.width * 0.75)
    ];
    const sampleYs = [
      Math.round(ir.top + 12),
      Math.round(ir.top + 30),
      Math.round(ir.bottom - 14),
      Math.round(ir.bottom - 34)
    ];

    for (const y of sampleYs) {
      if (y <= ir.top + 2 || y >= ir.bottom - 2 || y < 0 || y >= window.innerHeight) continue;
      for (const x of sampleXs) {
        if (x <= ir.left + 2 || x >= ir.right - 2 || x < 0 || x >= window.innerWidth) continue;
        let stack;
        try {
          stack = document.elementsFromPoint(x, y);
        } catch {
          continue;
        }
        if (!Array.isArray(stack) || stack.length < 2) continue;

        const scrollerIdx = stack.findIndex((el) => el === innerScrollEl || innerScrollEl.contains(el));
        if (scrollerIdx <= 0) continue;

        for (let k = 0; k < scrollerIdx; k++) {
          const hit = stack[k];
          if (!hit || hit.nodeType !== 1 || isOwnElement(hit)) continue;
          if (innerScrollEl.contains(hit) || hit.contains(innerScrollEl) || isInsideExcluded(hit)) continue;

          let rootOv = hit;
          while (
            rootOv.parentElement &&
            rootOv.parentElement !== document.body &&
            rootOv.parentElement !== document.documentElement &&
            !rootOv.parentElement.contains(innerScrollEl) &&
            !innerScrollEl.contains(rootOv.parentElement) &&
            !isInsideExcluded(rootOv.parentElement)
          ) {
            const pr = rootOv.parentElement.getBoundingClientRect();
            if (pr.height >= ir.height * 0.48 || pr.height <= 0) break;
            rootOv = rootOv.parentElement;
          }

          const ovRect = rootOv.getBoundingClientRect();
          if (ovRect.height <= 0 || ovRect.height >= ir.height * 0.48) continue;
          const centerY = (ovRect.top + ovRect.bottom) / 2;
          const zone = centerY >= ir.top + ir.height * 0.5 ? 'bottom' : 'top';
          const pos = window.getComputedStyle(rootOv).position;
          pushFixedRecord(items, seen, rootOv, zone === 'bottom' ? 'always-hide' : 'fixed', zone, pos);
        }
      }
    }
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

  function applyFixedVisibility(items, { isFirst, isLast, hideFixedAfterFirst, hideAllFixed = false }) {
    if (!hideFixedAfterFirst || !items || items.length === 0) return;

    for (const item of items) {
      if (item.kind === 'always-hide') {
        if (!item.modified) {
          item.el.style.setProperty('transition', 'none', 'important');
          item.el.style.setProperty('visibility', 'hidden', 'important');
          item.el.style.setProperty('opacity', '0', 'important');
          item.modified = true;
        }
        continue;
      }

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
      if (hideAllFixed) {
        shouldHide = true;
      } else if (item.zone === 'top' || item.zone === 'side') {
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
    restoreProp(item.el, 'opacity', item.origOpacity, item.origOpacityPrio);
    restoreProp(item.el, 'transition', item.origTransition, item.origTransitionPrio);
  }

  /**
   * Pause any actively playing HTML5 <video> elements so overlapping scroll seams never tear
   * across moving frames; restored automatically in cleanupSession().
   */
  function pauseActiveVideos() {
    const paused = [];
    walkAllElements(document.documentElement, (el) => {
      if (el.tagName !== 'VIDEO') return;
      try {
        if (!el.paused && !el.ended) {
          el.pause();
          paused.push(el);
        }
      } catch {
        // Ignore restricted media elements
      }
    });
    return paused;
  }

  /**
   * Wait briefly for visible lazy-loaded images and HTML5 <video> frames/posters entering the viewport.
   */
  async function waitForVisibleMedia(maxWaitMs = 260) {
    const vh = window.innerHeight;
    const vw = window.innerWidth;
    const pending = [];

    walkAllElements(document.documentElement, (el) => {
      const tag = el.tagName;
      if (tag !== 'IMG' && tag !== 'VIDEO') return;
      const r = el.getBoundingClientRect();
      if (r.bottom < -100 || r.top > vh + 100 || r.right < -60 || r.left > vw + 60) return;

      if (tag === 'IMG') {
        if (el.loading === 'lazy') {
          try {
            el.loading = 'eager';
          } catch {
            // Ignore read-only property environments
          }
        }
        if (el.complete && el.naturalWidth > 0) return;
        if (!el.currentSrc && !el.src && !el.srcset) return;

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
        return;
      }

      if (tag === 'VIDEO') {
        if (el.readyState >= 2) return;
        const hasSrc = Boolean(el.currentSrc || el.src || (el.querySelector && el.querySelector('source[src]')));
        if (!hasSrc) return;
        if (el.preload === 'none') {
          try {
            el.preload = 'metadata';
          } catch {
            // Ignore read-only preload
          }
        }
        pending.push(
          new Promise((resolve) => {
            const done = () => {
              el.removeEventListener('loadeddata', done);
              el.removeEventListener('canplay', done);
              el.removeEventListener('error', done);
              resolve();
            };
            el.addEventListener('loadeddata', done, { once: true });
            el.addEventListener('canplay', done, { once: true });
            el.addEventListener('error', done, { once: true });
          })
        );
      }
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

  function hasFixedOrStickyAncestor(el) {
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {
      const pos = window.getComputedStyle(cur).position;
      if (pos === 'fixed' || pos === 'sticky') return true;
      cur = cur.parentElement;
    }
    return false;
  }

  function restoreTempElementOverlays() {
    if (tempElementFixedOverlays.length === 0) return;
    for (const item of tempElementFixedOverlays) {
      if (item.modified) restoreItemStyle(item);
    }
    tempElementFixedOverlays = [];
  }

  function findScrollableForPickedElement(targetEl) {
    if (!targetEl || targetEl.nodeType !== 1) return null;
    if (targetEl === document.documentElement || targetEl === document.body) return null;

    const isScrollableNode = (node) => {
      if (!node || node.nodeType !== 1) return false;
      if (node === document.documentElement || node === document.body) return false;
      if (node.scrollHeight - node.clientHeight <= 32) return false;
      const st = window.getComputedStyle(node);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      const ovY = st.overflowY;
      return ovY === 'auto' || ovY === 'scroll' || ovY === 'overlay';
    };

    if (isScrollableNode(targetEl)) return targetEl;

    const outerRect = targetEl.getBoundingClientRect();
    if (outerRect.width < 80 || outerRect.height < 80) return null;

    let bestChild = null;
    let bestScore = 0;
    walkAllElements(targetEl, (child) => {
      if (child === targetEl || !isScrollableNode(child)) return;
      const cr = child.getBoundingClientRect();
      if (cr.width < outerRect.width * 0.72) return;
      if (cr.height < Math.min(160, outerRect.height * 0.45)) return;
      const score = cr.width * cr.height * Math.log2(2 + (child.scrollHeight - child.clientHeight));
      if (score > bestScore) {
        bestScore = score;
        bestChild = child;
      }
    });
    return bestChild;
  }

  function pickElement(piiCategories, hideFixed = true) {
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
        const scrollChild = findScrollableForPickedElement(el);
        const scrollSuffix = scrollChild ? ` [scrolls ${Math.round(scrollChild.scrollHeight)}px]` : '';
        label.textContent = `${describeEl(el)}  ${Math.round(r.width)} x ${Math.round(r.height)}${scrollSuffix}`;
        label.style.left = `${Math.min(window.innerWidth - 220, Math.max(8, r.left))}px`;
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

      const finish = async (result, pickedEl = null) => {
        cleanup();
        restoreTempElementOverlays();
        if (result && result.ok && result.fitsInViewport && hideFixed && !result.insideFixed && pickedEl) {
          const targetBox = pickedEl.getBoundingClientRect();
          const fixedCandidates = collectFixedAndStickyElements(null);
          for (const item of fixedCandidates) {
            if (!item.el || item.el === pickedEl || item.el.contains(pickedEl) || pickedEl.contains(item.el)) {
              continue;
            }
            const fr = item.el.getBoundingClientRect();
            if (rectsIntersect(fr, targetBox, 1)) {
              item.el.style.setProperty('transition', 'none', 'important');
              item.el.style.setProperty('visibility', 'hidden', 'important');
              item.modified = true;
              tempElementFixedOverlays.push(item);
            }
          }
        }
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
        const usableW = Math.max(1, Math.min(dims.clientWidth, dims.innerWidth || dims.clientWidth));
        const usableH = Math.max(1, Math.min(dims.clientHeight, dims.innerHeight || dims.clientHeight));
        const insideFixed = hasFixedOrStickyAncestor(currentEl);
        const docRect = {
          x: Math.max(0, r.left + window.scrollX),
          y: Math.max(0, r.top + window.scrollY),
          width: Math.max(1, r.width),
          height: Math.max(1, r.height)
        };
        const scrollTargetEl = findScrollableForPickedElement(currentEl);
        const clampedVpX = Math.max(0, Math.round(r.left));
        const clampedVpY = Math.max(0, Math.round(r.top));
        const viewportRect = {
          x: clampedVpX,
          y: clampedVpY,
          width: Math.max(1, Math.min(usableW - clampedVpX, Math.round(r.width))),
          height: Math.max(1, Math.min(usableH - clampedVpY, Math.round(r.height)))
        };

        if (scrollTargetEl) {
          pickedInnerScrollTarget = {
            scrollEl: scrollTargetEl,
            cropToRect: viewportRect
          };
          finish(
            {
              ok: true,
              docRect,
              viewportRect,
              fitsInViewport: false,
              isInnerScrollElement: true,
              insideFixed,
              scrollX: window.scrollX,
              scrollY: window.scrollY,
              ...dims
            },
            currentEl
          );
          return;
        }

        pickedInnerScrollTarget = null;
        const fitsInViewport =
          r.left >= -1 &&
          r.top >= -1 &&
          r.right <= usableW + 1 &&
          r.bottom <= usableH + 1;

        finish(
          {
            ok: true,
            docRect,
            viewportRect: {
              x: Math.max(0, r.left),
              y: Math.max(0, r.top),
              width: Math.max(1, r.width),
              height: Math.max(1, r.height)
            },
            fitsInViewport,
            isInnerScrollElement: false,
            insideFixed,
            scrollX: window.scrollX,
            scrollY: window.scrollY,
            ...dims
          },
          currentEl
        );
      };

      window.addEventListener('mousemove', onMove, true);
      window.addEventListener('click', onClick, true);
      window.addEventListener('keydown', onKey, true);
    });
  }

  /* ======================== Full-Page Capture Session ======================== */

  const ANCHOR_PREF_TAGS = new Set([
    'P', 'LI', 'PRE', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
    'CODE', 'BLOCKQUOTE', 'TR', 'TD', 'SPAN', 'IMG', 'VIDEO'
  ]);

  function collectScrollAnchors(scrollEl, rect, fixedItems) {
    const excludedRoots = (fixedItems || []).map((it) => it.el).filter(Boolean);
    const isExcluded = (el) => {
      for (const root of excludedRoots) {
        if (el === root || root.contains(el)) return true;
      }
      return false;
    };

    const bandCount = 8;
    const bands = Array.from({ length: bandCount }, () => []);
    const maxAnchorH = Math.max(240, rect.height * 0.55);

    walkAllElements(scrollEl, (el) => {
      if (el === scrollEl || isExcluded(el)) return;
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
      if (st.position === 'fixed' || st.position === 'sticky') return;

      const r = el.getBoundingClientRect();
      if (r.width < 20 || r.height < 8 || r.height > maxAnchorH) return;
      if (r.bottom <= rect.y + 6 || r.top >= rect.y + rect.height - 6) return;

      const isCompact = el.children.length <= 8 || ANCHOR_PREF_TAGS.has(el.tagName);
      if (!isCompact) return;

      const centerRatio = ((r.top + r.bottom) * 0.5 - rect.y) / Math.max(1, rect.height);
      const bIdx = Math.max(0, Math.min(bandCount - 1, Math.floor(centerRatio * bandCount)));
      if (bands[bIdx].length < 5) {
        bands[bIdx].push({
          el,
          top: r.top,
          height: r.height,
          allowResizeFallback: false
        });
      }
    });

    const anchors = bands.flat();
    if (anchors.length === 0 && scrollEl.firstElementChild) {
      const firstChild = scrollEl.firstElementChild;
      const r = firstChild.getBoundingClientRect();
      if (r.width >= 8 && r.height >= 8) {
        anchors.push({
          el: firstChild,
          top: r.top,
          height: r.height,
          allowResizeFallback: true
        });
      }
    }
    return anchors;
  }

  function measureVisualDeltaFromAnchors(anchors, rect) {
    if (!anchors || anchors.length === 0) {
      return { matched: 0, movingCount: 0, deltaY: 0 };
    }

    const deltas = [];
    for (const a of anchors) {
      if (!a.el || !a.el.isConnected) continue;
      const r = a.el.getBoundingClientRect();
      if (r.width < 4 || r.height < 4) continue;
      if (!a.allowResizeFallback && Math.abs(r.height - a.height) > 3.5) continue;
      if (r.bottom < rect.y - rect.height * 1.5 || r.top > rect.y + rect.height * 2.5) continue;
      deltas.push(a.top - r.top);
    }

    if (deltas.length === 0) {
      return { matched: 0, movingCount: 0, deltaY: 0 };
    }

    const moving = deltas.filter((d) => Math.abs(d) >= 1.5);
    const pool = moving.length >= 2 ? moving : deltas;
    pool.sort((a, b) => a - b);

    let bestCluster = [pool[Math.floor(pool.length / 2)]];
    for (let i = 0; i < pool.length; i++) {
      const center = pool[i];
      const cluster = pool.filter((v) => Math.abs(v - center) <= 4);
      if (cluster.length > bestCluster.length) {
        bestCluster = cluster;
      }
    }
    const mid = Math.floor(bestCluster.length / 2);
    const median =
      bestCluster.length % 2 === 1
        ? bestCluster[mid]
        : (bestCluster[mid - 1] + bestCluster[mid]) * 0.5;

    return {
      matched: deltas.length,
      movingCount: moving.length,
      deltaY: median
    };
  }

  function isInnerAtTrueBottom(scrollEl) {
    return scrollEl.scrollTop + scrollEl.clientHeight >= scrollEl.scrollHeight - 2;
  }

  async function waitForInnerScrollSettle(scrollEl) {
    let prevTop = scrollEl.scrollTop;
    let prevH = scrollEl.scrollHeight;
    await sleep(90);
    await waitFrames(2);

    for (let i = 0; i < 4; i++) {
      const curTop = scrollEl.scrollTop;
      const curH = scrollEl.scrollHeight;
      if (Math.abs(curTop - prevTop) <= 1 && Math.abs(curH - prevH) <= 1) {
        break;
      }
      prevTop = curTop;
      prevH = curH;
      await sleep(45);
      await waitFrames(1);
    }

    await waitForVisibleMedia(220);
  }

  function ensureTailComposerClearance(s) {
    if (!s?.innerScroll?.element || !s.trimmedBottomH || s.bottomPadModified) {
      return false;
    }
    const scrollEl = s.innerScroll.element;
    const rect = s.innerScroll.meta.rect;
    const visibleBottomLimit = rect.y + rect.height;
    const excludedRoots = (s.fixedItems || []).map((it) => it.el).filter(Boolean);

    let maxContentBottom = visibleBottomLimit;
    walkAllElements(scrollEl, (el) => {
      if (el === scrollEl) return;
      for (const root of excludedRoots) {
        if (el === root || root.contains(el)) return;
      }
      const st = window.getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
      if (st.position === 'fixed' || st.position === 'sticky') return;
      if (el.children.length > 4 && !ANCHOR_PREF_TAGS.has(el.tagName)) return;
      const r = el.getBoundingClientRect();
      if (r.width >= 12 && r.height >= 6 && r.bottom <= window.innerHeight + 40) {
        if (r.bottom > maxContentBottom) {
          maxContentBottom = r.bottom;
        }
      }
    });

    if (maxContentBottom <= visibleBottomLimit + 3) {
      return false;
    }

    const curPad = parseFloat(window.getComputedStyle(scrollEl).paddingBottom) || 0;
    const extraPad = Math.min(
      s.trimmedBottomH + 40,
      Math.ceil(maxContentBottom - visibleBottomLimit + 20)
    );
    scrollEl.style.setProperty('padding-bottom', `${curPad + extraPad}px`, 'important');
    s.bottomPadModified = true;
    return true;
  }

  function cleanupSession() {
    restoreTempElementOverlays();
    pickedInnerScrollTarget = null;
    document.documentElement?.removeAttribute('data-domscrub-capturing');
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

    if (s.maskItems) {
      for (const m of s.maskItems) {
        restoreProp(m.el, 'mask', m.origMaskShort, m.origMaskShortPrio);
        restoreProp(m.el, '-webkit-mask', m.origWebkitMaskShort, m.origWebkitMaskShortPrio);
        restoreProp(m.el, 'mask-image', m.origMask, m.origMaskPrio);
        restoreProp(m.el, '-webkit-mask-image', m.origWebkitMask, m.origWebkitMaskPrio);
      }
    }

    if (s.innerScroll?.element && s.bottomPadModified) {
      restoreProp(
        s.innerScroll.element,
        'padding-bottom',
        s.origInnerPadBottom,
        s.origInnerPadBottomPrio
      );
    }

    if (s.pseudoHiddenEls) {
      for (const el of s.pseudoHiddenEls) {
        el.removeAttribute('data-domscrub-hide-pseudo');
      }
    }

    if (s.innerScroll && s.innerScroll.element && s.innerScroll.clampedOverhang) {
      restoreProp(
        s.innerScroll.element,
        'max-height',
        s.innerScroll.origMaxHeight,
        s.innerScroll.origMaxHeightPrio
      );
      restoreProp(
        s.innerScroll.element,
        'box-sizing',
        s.innerScroll.origBoxSizing,
        s.innerScroll.origBoxSizingPrio
      );
    }

    if (s.pausedVideos) {
      for (const v of s.pausedVideos) {
        try {
          const p = v.play();
          if (p && typeof p.catch === 'function') p.catch(() => {});
        } catch {
          // Ignore autoplay restriction on resume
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
    hideAllFixed = false,
    allowInnerScroll = true,
    usePickedInnerScroll = false,
    piiCategories = null
  }) {
    const pickedTarget =
      usePickedInnerScroll && pickedInnerScrollTarget?.scrollEl?.isConnected
        ? pickedInnerScrollTarget
        : null;
    cleanupSession();

    const origScrollX = window.scrollX;
    const origScrollY = window.scrollY;
    const innerScroll = pickedTarget
      ? buildInnerScrollState(
          pickedTarget.scrollEl,
          getDocDimensions().clientHeight,
          pickedTarget.cropToRect
        )
      : allowInnerScroll
        ? detectInnerScrollContainer()
        : null;
    const pausedVideos = pauseActiveVideos();

    const styleEl = markOwnElement(document.createElement('style'));
    styleEl.id = STYLE_ID;
    // Keep native CSS scroll anchoring active on innerScroll containers so virtualized off-screen
    // message mounts/unmounts never jump the visible viewport.
    styleEl.textContent = `
      html[data-domscrub-capturing],
      html[data-domscrub-capturing] *,
      html[data-domscrub-capturing] *::before,
      html[data-domscrub-capturing] *::after {
        scroll-behavior: auto !important;
        scroll-snap-type: none !important;
        ${innerScroll ? '' : 'overflow-anchor: none !important;'}
        scrollbar-width: none !important;
      }
      html[data-domscrub-capturing]::-webkit-scrollbar,
      html[data-domscrub-capturing] *::-webkit-scrollbar {
        display: none !important;
        width: 0 !important;
        height: 0 !important;
      }
      [data-domscrub-hide-pseudo~="before"]::before,
      [data-domscrub-hide-pseudo~="after"]::after {
        display: none !important;
        opacity: 0 !important;
        visibility: hidden !important;
      }
    `;
    document.documentElement.setAttribute('data-domscrub-capturing', '1');
    document.documentElement.appendChild(styleEl);

    if (innerScroll) {
      for (let t = 0; t < 3; t++) {
        innerScroll.element.scrollTo({ left: 0, top: 0, behavior: 'instant' });
        innerScroll.element.scrollTop = 0;
        await waitFrames(2);
        await sleep(45);
        if (innerScroll.element.scrollTop <= 1) break;
      }
      innerScroll.meta = measureInnerScrollMeta(innerScroll.element);
      if (pickedTarget?.cropToRect) {
        innerScroll.meta.cropToRect = pickedTarget.cropToRect;
      }
    } else {
      window.scrollTo({ left: 0, top: 0, behavior: 'instant' });
      await waitFrames(3);
    }

    await waitForVisibleMedia(220);

    let fixedItems = [];
    let maskItems = [];
    let pseudoHiddenEls = [];
    let trimmedBottomH = 0;

    if (innerScroll) {
      const overlayInfo = await analyzeInnerScrollOverlays(innerScroll, hideFixedAfterFirst);
      fixedItems = overlayInfo.fixedItems;
      maskItems = overlayInfo.maskItems;
      pseudoHiddenEls = overlayInfo.pseudoHiddenEls;
      trimmedBottomH = overlayInfo.trimmedBottomH || 0;
      neutralizeStickyItems(fixedItems, hideFixedAfterFirst);
      await waitFrames(2);
      innerScroll.meta.scrollHeight = innerScroll.element.scrollHeight;
      innerScroll.meta.clientHeight = innerScroll.element.clientHeight;
    } else {
      fixedItems = collectFixedAndStickyElements(null);
      neutralizeStickyItems(fixedItems, hideFixedAfterFirst);
      if (hideAllFixed) {
        applyFixedVisibility(fixedItems, {
          isFirst: true,
          isLast: false,
          hideFixedAfterFirst,
          hideAllFixed: true
        });
      }
      await waitFrames(2);
    }

    // Run <5ms pre-raster DOM PII & secret coordinate scan after sticky bars, masks, & scrollbars settle at (0, 0)
    const piiScan = runPiiScan(
      piiCategories,
      innerScroll ? innerScroll.element : null,
      innerScroll
        ? {
            innerScrollOffsetY: 0,
            innerScrollClipRect: innerScroll.meta.rect,
            frameIndex: 0
          }
        : { frameIndex: 0 }
    );
    const dims = getDocDimensions();

    const blockScroll = (e) => {
      e.preventDefault();
    };

    session = {
      origScrollX,
      origScrollY,
      hideFixedAfterFirst,
      hideAllFixed: Boolean(hideAllFixed),
      piiCategories,
      fixedItems,
      maskItems,
      pseudoHiddenEls,
      pausedVideos,
      innerScroll,
      trimmedBottomH,
      origInnerPadBottom: innerScroll ? innerScroll.element.style.getPropertyValue('padding-bottom') : '',
      origInnerPadBottomPrio: innerScroll ? innerScroll.element.style.getPropertyPriority('padding-bottom') : '',
      bottomPadModified: false,
      committedVisualScrollY: 0,
      lastRawScrollTop: 0,
      prevFrameAnchors: [],
      capturedAnyInnerFrame: false,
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
    stepByY = 0,
    maxStepY = 0,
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

    // Dedicated inner-scroll path with DOM-anchor visual delta tracking for virtualized SPAs
    if (session.innerScroll && session.innerScroll.element) {
      const scrollEl = session.innerScroll.element;
      const rect = session.innerScroll.meta.rect;

      applyFixedVisibility(session.fixedItems, {
        isFirst,
        isLast,
        hideFixedAfterFirst: session.hideFixedAfterFirst
      });

      if (isFirst) {
        for (let t = 0; t < 2; t++) {
          scrollEl.scrollTo({ left: targetX, top: 0, behavior: 'instant' });
          scrollEl.scrollTop = 0;
          await waitForInnerScrollSettle(scrollEl);
          if (scrollEl.scrollTop <= 1) break;
        }
        let frame0Pii = null;
        if (isInnerAtTrueBottom(scrollEl) && ensureTailComposerClearance(session)) {
          await waitFrames(2);
          frame0Pii = runPiiScan(session.piiCategories, scrollEl, {
            innerScrollOffsetY: 0,
            innerScrollClipRect: rect,
            frameIndex: 0
          }).items;
        }
        updateProgressPill(null, null, false);
        await waitFrames(2);

        const dims = getDocDimensions();
        return {
          ok: true,
          scrollX: scrollEl.scrollLeft,
          scrollY: 0,
          rawScrollY: scrollEl.scrollTop,
          visualDeltaY: 0,
          atBottom: isInnerAtTrueBottom(scrollEl),
          ...dims,
          piiItems: frame0Pii,
          innerScrollHeight: scrollEl.scrollHeight,
          innerClientHeight: scrollEl.clientHeight
        };
      }

      if (session.prevFrameAnchors.length === 0) {
        session.prevFrameAnchors = collectScrollAnchors(scrollEl, rect, session.fixedItems);
      }

      const desiredStep = stepByY > 0 ? stepByY : Math.max(80, targetY - session.lastRawScrollTop);
      const prevRaw = scrollEl.scrollTop;
      scrollEl.scrollTop = prevRaw + desiredStep;
      await waitForInnerScrollSettle(scrollEl);

      if (session.cancelled) {
        return { cancelled: true };
      }

      let m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
      let curDelta = m.matched > 0 ? m.deltaY : scrollEl.scrollTop - prevRaw;

      // 1. Undershoot recovery when off-screen content expanded above viewport
      let nudges = 0;
      while (curDelta < 12 && !isInnerAtTrueBottom(scrollEl) && nudges < 3) {
        nudges++;
        scrollEl.scrollTop += desiredStep;
        await waitForInnerScrollSettle(scrollEl);
        m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
        curDelta = m.matched > 0 ? m.deltaY : scrollEl.scrollTop - prevRaw;
      }

      // 2. Virtualizer jump recovery when 0 anchors survived
      if (m.matched === 0 && session.prevFrameAnchors.length >= 3) {
        scrollEl.scrollTop = Math.max(0, prevRaw + Math.round(desiredStep * 0.35));
        await waitForInnerScrollSettle(scrollEl);
        m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
        if (m.matched > 0 && m.deltaY < desiredStep - 24) {
          scrollEl.scrollTop += Math.round(desiredStep - m.deltaY);
          await waitForInnerScrollSettle(scrollEl);
          m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
        }
      }

      // 3. Overshoot recovery so 0px of conversation text is ever skipped
      if (maxStepY > 0 && m.matched > 0 && m.deltaY > maxStepY - 6) {
        const pullBack = Math.round(m.deltaY - desiredStep);
        if (pullBack > 4) {
          scrollEl.scrollTop = Math.max(0, scrollEl.scrollTop - pullBack);
          await waitForInnerScrollSettle(scrollEl);
          m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
        }
      }

      // 4. Hide newly mounted floating jump arrows or edge fade overlays after Frame 0 scroll
      if (session.hideFixedAfterFirst && !session.dynamicOverlayChecked) {
        session.dynamicOverlayChecked = true;
        const box = {
          left: rect.x,
          top: rect.y,
          right: rect.x + rect.width,
          bottom: rect.y + rect.height
        };
        const existingEls = new Set(session.fixedItems.map((it) => it.el));
        const newCandidates = [];
        walkAllElements(document.documentElement, (el) => {
          if (existingEls.has(el) || el === scrollEl || el.contains(scrollEl)) return;
          const st = window.getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return;
          const pos = st.position;
          const isOverlay = pos === 'fixed' || pos === 'sticky' || pos === 'absolute';
          const isFade = st.pointerEvents === 'none' && (st.backgroundImage || '').includes('gradient');
          if (!isOverlay && !isFade) return;
          const r = el.getBoundingClientRect();
          if (!rectsIntersect(r, box, 4)) return;
          const isSmallControl = r.width <= 260 && r.height <= 140;
          const isEdgeFade = (isFade || (st.backgroundImage || '').includes('gradient')) && r.height <= 240;
          if (isSmallControl || isEdgeFade) {
            newCandidates.push({ el, pos, topBefore: r.top });
          }
        });

        if (newCandidates.length > 0) {
          const curY = scrollEl.scrollTop;
          const nudge = curY >= 32 ? -24 : 24;
          scrollEl.scrollTop = Math.max(0, curY + nudge);
          const delta = Math.abs(scrollEl.scrollTop - curY);
          const added = [];
          for (const nc of newCandidates) {
            const topAfter = nc.el.getBoundingClientRect().top;
            if (delta < 8 || Math.abs(topAfter - nc.topBefore) < delta * 0.35) {
              const item = snapshotItemStyle(nc.el, 'always-hide', 'overlay', nc.pos);
              session.fixedItems.push(item);
              added.push(item);
            }
          }
          scrollEl.scrollTop = curY;
          if (added.length > 0) {
            applyFixedVisibility(added, {
              isFirst: false,
              isLast: false,
              hideFixedAfterFirst: true
            });
            await waitFrames(1);
          }
        }
      }

      // 5. True-bottom verification & tail composer clearance
      let atBottom = isInnerAtTrueBottom(scrollEl);
      if (atBottom) {
        const hBeforeTailWait = scrollEl.scrollHeight;
        await sleep(110);
        await waitFrames(2);
        if (scrollEl.scrollHeight > hBeforeTailWait + 2) {
          atBottom = isInnerAtTrueBottom(scrollEl);
        }
        if (atBottom && ensureTailComposerClearance(session)) {
          await waitFrames(2);
          atBottom = isInnerAtTrueBottom(scrollEl);
        }
      }

      m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
      const visualDeltaY =
        m.matched > 0
          ? Math.max(0, m.deltaY)
          : Math.max(0, scrollEl.scrollTop - session.lastRawScrollTop);
      const previewVisualY = session.committedVisualScrollY + visualDeltaY;

      applyFixedVisibility(session.fixedItems, {
        isFirst: false,
        isLast: atBottom,
        hideFixedAfterFirst: session.hideFixedAfterFirst
      });

      const incScan = runPiiScan(session.piiCategories, scrollEl, {
        innerScrollOffsetY: previewVisualY,
        innerScrollClipRect: rect,
        frameIndex: Math.max(0, current - 1)
      });

      updateProgressPill(null, null, false);
      await waitFrames(2);

      const dims = getDocDimensions();
      return {
        ok: true,
        scrollX: scrollEl.scrollLeft,
        scrollY: previewVisualY,
        rawScrollY: scrollEl.scrollTop,
        visualDeltaY,
        atBottom: isInnerAtTrueBottom(scrollEl),
        ...dims,
        piiItems: incScan.items,
        innerScrollHeight: scrollEl.scrollHeight,
        innerClientHeight: scrollEl.clientHeight
      };
    }

    // Standard document window scroll path
    window.scrollTo({ left: targetX, top: targetY, behavior: 'instant' });
    await sleep(90);
    await waitForVisibleMedia(240);

    const pos1 = { x: window.scrollX, y: window.scrollY };
    if (Math.abs(pos1.y - targetY) > 4 && !isLast) {
      window.scrollTo({ left: targetX, top: targetY, behavior: 'instant' });
      await sleep(40);
      await waitFrames(2);
    }

    if (session.cancelled) {
      return { cancelled: true };
    }

    let actualIsLast = Boolean(isLast);
    const curDims = getDocDimensions();
    const maxWinScroll = Math.max(0, curDims.totalHeight - curDims.clientHeight);
    if (window.scrollY >= maxWinScroll - 2) {
      actualIsLast = true;
    } else if (actualIsLast && window.scrollY + curDims.clientHeight < curDims.totalHeight - 4) {
      actualIsLast = false;
    }

    applyFixedVisibility(session.fixedItems, {
      isFirst,
      isLast: actualIsLast,
      hideFixedAfterFirst: session.hideFixedAfterFirst,
      hideAllFixed: session.hideAllFixed
    });

    let framePiiItems = null;
    if (!isFirst || session.hideAllFixed) {
      const incScan = runPiiScan(session.piiCategories, null, {
        frameIndex: Math.max(0, current - 1)
      });
      framePiiItems = incScan.items;
    }

    updateProgressPill(null, null, false);
    await waitFrames(2);

    const dims = getDocDimensions();
    return {
      ok: true,
      scrollX: window.scrollX,
      scrollY: window.scrollY,
      ...dims,
      piiItems: framePiiItems,
      innerScrollHeight: null,
      innerClientHeight: null
    };
  }

  function readLiveScrollState() {
    if (session?.innerScroll?.element) {
      const scrollEl = session.innerScroll.element;
      const rect = session.innerScroll.meta.rect;
      if (!session.capturedAnyInnerFrame) {
        session.capturedAnyInnerFrame = true;
        session.committedVisualScrollY = 0;
      } else {
        const m = measureVisualDeltaFromAnchors(session.prevFrameAnchors, rect);
        const exactDelta =
          m.matched > 0
            ? Math.max(0, m.deltaY)
            : Math.max(0, scrollEl.scrollTop - session.lastRawScrollTop);
        session.committedVisualScrollY += exactDelta;
      }
      session.lastRawScrollTop = scrollEl.scrollTop;
      session.prevFrameAnchors = collectScrollAnchors(scrollEl, rect, session.fixedItems);

      return {
        scrollX: scrollEl.scrollLeft,
        scrollY: session.committedVisualScrollY,
        rawScrollY: scrollEl.scrollTop,
        atBottom: isInnerAtTrueBottom(scrollEl),
        innerScrollHeight: scrollEl.scrollHeight,
        innerClientHeight: scrollEl.clientHeight
      };
    }
    return { scrollX: window.scrollX, scrollY: window.scrollY };
  }

  /* ======================== Skip-Studio Clipboard Writer & Toast ======================== */

  function pngDataUrlToBlob(dataUrl) {
    const commaIdx = typeof dataUrl === 'string' ? dataUrl.indexOf(',') : -1;
    if (commaIdx < 0) throw new Error('Invalid PNG data URL');
    const binary = atob(dataUrl.slice(commaIdx + 1));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new Blob([bytes], { type: 'image/png' });
  }

  function showClipboardToast(piiCount = 0) {
    const existing = document.getElementById('__domscrub_copy_toast__');
    if (existing) existing.remove();
    const toast = markOwnElement(document.createElement('div'));
    toast.id = '__domscrub_copy_toast__';
    toast.style.cssText = [
      'position: fixed',
      'right: 18px',
      'bottom: 18px',
      'z-index: 2147483647',
      'padding: 10px 14px',
      'border-radius: 10px',
      'background: rgba(15, 23, 42, 0.95)',
      'color: #f8fafc',
      'font: 600 13px/1.35 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      'box-shadow: 0 10px 26px rgba(2, 6, 23, 0.42), 0 0 0 1px rgba(16, 185, 129, 0.38)',
      'pointer-events: none',
      'user-select: none'
    ].join(';');
    toast.textContent =
      piiCount > 0
        ? `DOMScrub: Auto-scrubbed ${piiCount} PII item${piiCount === 1 ? '' : 's'} & copied PNG to clipboard`
        : 'DOMScrub: Copied screenshot PNG to clipboard';
    (document.body || document.documentElement).appendChild(toast);
    setTimeout(() => toast.remove(), 2200);
  }

  async function writePngDataUrlToClipboard(dataUrl, piiCount = 0) {
    if (!navigator.clipboard?.write || typeof ClipboardItem === 'undefined') {
      return { ok: false, error: 'Clipboard image API unavailable in this tab' };
    }
    const blob = pngDataUrlToBlob(dataUrl);
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
    showClipboardToast(piiCount);
    return { ok: true };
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
              typeof globalThis.__DOMSCRUB_PII__?.scanDomForPiiRects === 'function' &&
              typeof globalThis.__DOMSCRUB_PII__?.validatePhoneNumber === 'function'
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
        pickElement(msg.piiCategories, msg.hideFixed !== false).then(sendResponse);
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

      case 'DOMSCRUB_COPY_PNG_TO_CLIPBOARD':
        writePngDataUrlToClipboard(msg.dataUrl, msg.piiCount || 0)
          .then(sendResponse)
          .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
        return true;

      default:
        return false;
    }
  });
})();
