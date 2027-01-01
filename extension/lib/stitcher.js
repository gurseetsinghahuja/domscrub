/**
 * High-precision full-page, inner-scroll, and area/element canvas stitcher.
 * Works inside both MV3 Service Worker (OffscreenCanvas) and extension pages.
 * Pure geometry logic is exported separately for deterministic unit testing.
 */

export const MAX_CANVAS_DIM = 24000;
export const MAX_CANVAS_AREA = 96_000_000;
export const HD_STRIP_MAX_HEIGHT = 6000;

/**
 * Compute pixel-accurate stitch coordinates and safe output dimensions.
 * Pure function (no DOM/OffscreenCanvas required).
 */
export function computeStitchPlan(framesMeta, metrics, options = {}) {
  if (!framesMeta || framesMeta.length === 0) {
    throw new Error('No captured frames to stitch');
  }

  const unclampedHeight = Boolean(options.unclampedHeight);
  const first = framesMeta[0];
  const scaleX = first.bitmapWidth / Math.max(1, first.innerWidth);
  const scaleY = first.bitmapHeight / Math.max(1, first.innerHeight);
  const nativeScale = (scaleX + scaleY) / 2;

  const sizeFor = (cssW, cssH) => {
    if (unclampedHeight) {
      let factor = 1;
      let wasScaled = false;
      if (cssW * scaleX > MAX_CANVAS_DIM) {
        factor = MAX_CANVAS_DIM / (cssW * scaleX);
        wasScaled = true;
      }
      const outputScaleX = scaleX * factor;
      const outputScaleY = scaleY * factor;
      const outputScale = (outputScaleX + outputScaleY) / 2;
      return {
        outputScale,
        outputScaleX,
        outputScaleY,
        outWidth: Math.max(1, Math.round(cssW * outputScaleX)),
        outHeight: Math.max(1, Math.round(cssH * outputScaleY)),
        wasScaled
      };
    }
    return computeSafeOutputSize(cssW, cssH, scaleX, scaleY);
  };

  if (metrics.innerScroll && metrics.innerScroll.rect) {
    const { rect } = metrics.innerScroll;
    const reportedScrollHeight = Math.max(rect.height, metrics.innerScroll.scrollHeight || rect.height);
    const rawEdgeInset = Math.max(0, Number(metrics.innerScroll.edgeInset) || 0);
    const edgeInset =
      framesMeta.length > 1 ? Math.min(rawEdgeInset, Math.floor(rect.height * 0.25)) : 0;

    // 1. Compute exact slice coverage across captured frames FIRST so virtualized scrollers never
    //    allocate blank trailing pages and intermediate seams discard top/bottom edge-fade zones.
    const rawSlices = [];
    let coveredInnerY = 0;
    const maxObservedBottom = framesMeta.reduce(
      (maxY, f) => Math.max(maxY, f.scrollY + rect.height),
      rect.height
    );
    const sliceLimitY = Math.max(reportedScrollHeight, maxObservedBottom);

    for (let i = 0; i < framesMeta.length; i++) {
      const f = framesMeta[i];
      const fScaleX = f.bitmapWidth / Math.max(1, f.innerWidth);
      const fScaleY = f.bitmapHeight / Math.max(1, f.innerHeight);
      const isFirstFrame = i === 0;
      const isLastFrame = i === framesMeta.length - 1;
      const topCrop = isFirstFrame ? 0 : edgeInset;
      const bottomCrop = isLastFrame ? 0 : edgeInset;

      const minSafeStart = isFirstFrame
        ? f.scrollY
        : Math.min(f.scrollY + topCrop, Math.max(f.scrollY, coveredInnerY));
      const sliceStart = Math.max(minSafeStart, coveredInnerY);
      const sliceEnd = Math.min(f.scrollY + rect.height - bottomCrop, sliceLimitY);
      if (sliceEnd <= sliceStart) continue;

      rawSlices.push({
        frameIndex: i,
        fScaleX,
        fScaleY,
        offsetInContainer: sliceStart - f.scrollY,
        sliceStart,
        sliceH: sliceEnd - sliceStart
      });
      coveredInnerY = Math.max(coveredInnerY, sliceEnd);
    }

    const effectiveScrollHeight = Math.max(rect.height, coveredInnerY || rect.height);
    const extraH = Math.max(0, effectiveScrollHeight - rect.height);
    const cropBox = metrics.innerScroll.cropToRect || null;
    const baseX = cropBox ? Math.max(0, Math.min(rect.x, Math.floor(cropBox.x))) : 0;
    const baseY = cropBox ? Math.max(0, Math.min(rect.y, Math.floor(cropBox.y))) : 0;
    const rightLimit = cropBox
      ? Math.min(first.clientWidth, Math.max(rect.x + rect.width, Math.ceil(cropBox.x + cropBox.width)))
      : first.clientWidth;
    const bottomLimit = cropBox
      ? Math.min(first.clientHeight, Math.max(rect.y + rect.height, Math.ceil(cropBox.y + cropBox.height)))
      : first.clientHeight;
    const baseShellH = Math.max(1, bottomLimit - baseY);
    const cssWidth = Math.max(1, rightLimit - baseX);
    const cssHeight = Math.max(1, baseShellH + extraH);
    const { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled } = sizeFor(
      cssWidth,
      cssHeight
    );

    const ops = [];
    ops.push({
      kind: 'inner-base',
      frameIndex: 0,
      sx: baseX * scaleX,
      sy: baseY * scaleY,
      sw: cssWidth * scaleX,
      sh: baseShellH * scaleY,
      dx: 0,
      dy: 0,
      dw: cssWidth * outputScaleX,
      dh: baseShellH * outputScaleY
    });

    if (extraH > 0) {
      const sampleRowCssY = Math.max(0, Math.min(first.clientHeight - 2, rect.y + rect.height - 2));
      const leftW = rect.x - baseX;
      if (leftW > 0) {
        ops.push({
          kind: 'inner-side-left',
          frameIndex: 0,
          sx: baseX * scaleX,
          sy: sampleRowCssY * scaleY,
          sw: leftW * scaleX,
          sh: Math.max(1, scaleY),
          dx: 0,
          dy: (rect.y - baseY + rect.height) * outputScaleY,
          dw: leftW * outputScaleX,
          dh: extraH * outputScaleY,
          sampleMinSy: rect.y * scaleY,
          sampleMaxSy: (rect.y + rect.height - 1) * scaleY
        });
      }
      const rightStart = rect.x + rect.width;
      const rightW = rightLimit - rightStart;
      if (rightW > 0) {
        ops.push({
          kind: 'inner-side-right',
          frameIndex: 0,
          sx: rightStart * scaleX,
          sy: sampleRowCssY * scaleY,
          sw: rightW * scaleX,
          sh: Math.max(1, scaleY),
          dx: (rightStart - baseX) * outputScaleX,
          dy: (rect.y - baseY + rect.height) * outputScaleY,
          dw: rightW * outputScaleX,
          dh: extraH * outputScaleY,
          sampleMinSy: rect.y * scaleY,
          sampleMaxSy: (rect.y + rect.height - 1) * scaleY
        });
      }
    }

    for (const s of rawSlices) {
      ops.push({
        kind: 'inner-slice',
        frameIndex: s.frameIndex,
        sx: rect.x * s.fScaleX,
        sy: (rect.y + s.offsetInContainer) * s.fScaleY,
        sw: rect.width * s.fScaleX,
        sh: s.sliceH * s.fScaleY,
        dx: (rect.x - baseX) * outputScaleX,
        dy: (rect.y - baseY + s.sliceStart) * outputScaleY,
        dw: rect.width * outputScaleX,
        dh: s.sliceH * outputScaleY
      });
    }

    const bottomChromeStart = rect.y + rect.height;
    const bottomChromeH = bottomLimit - bottomChromeStart;
    if (bottomChromeH > 0) {
      const lastIdx = framesMeta.length - 1;
      const last = framesMeta[lastIdx];
      const lScaleX = last.bitmapWidth / Math.max(1, last.innerWidth);
      const lScaleY = last.bitmapHeight / Math.max(1, last.innerHeight);
      ops.push({
        kind: 'inner-bottom',
        frameIndex: lastIdx,
        sx: baseX * lScaleX,
        sy: bottomChromeStart * lScaleY,
        sw: cssWidth * lScaleX,
        sh: bottomChromeH * lScaleY,
        dx: 0,
        dy: (rect.y - baseY + effectiveScrollHeight) * outputScaleY,
        dw: cssWidth * outputScaleX,
        dh: bottomChromeH * outputScaleY
      });
    }

    return {
      outWidth,
      outHeight,
      cssWidth,
      cssHeight,
      regionX: baseX,
      regionY: baseY,
      outputScale,
      outputScaleX,
      outputScaleY,
      nativeScale,
      wasScaled,
      effectiveInnerScrollHeight: effectiveScrollHeight,
      ops
    };
  }

  const crop = metrics.cropDocRect || null;
  const firstUsableW = Math.max(1, Math.min(first.clientWidth, first.innerWidth || first.clientWidth));
  const firstUsableH = Math.max(1, Math.min(first.clientHeight, first.innerHeight || first.clientHeight));
  const maxCoveredFrameRight = framesMeta.reduce(
    (maxX, f) =>
      Math.max(maxX, f.scrollX + Math.max(1, Math.min(f.clientWidth, f.innerWidth || f.clientWidth))),
    firstUsableW
  );
  const maxCoveredFrameBottom = framesMeta.reduce(
    (maxY, f) =>
      Math.max(maxY, f.scrollY + Math.max(1, Math.min(f.clientHeight, f.innerHeight || f.clientHeight))),
    firstUsableH
  );
  const rawCssWidth =
    metrics.totalWidth <= first.innerWidth + 2
      ? firstUsableW
      : Math.max(firstUsableW, Math.min(Math.max(metrics.totalWidth, firstUsableW), maxCoveredFrameRight));
  const rawCssHeight = Math.max(
    firstUsableH,
    Math.min(Math.max(metrics.totalHeight, firstUsableH), maxCoveredFrameBottom)
  );

  const regionX = crop ? Math.max(0, crop.x) : 0;
  const regionY = crop ? Math.max(0, crop.y) : 0;
  const cssWidth = crop
    ? Math.max(1, Math.min(crop.width, rawCssWidth - regionX))
    : rawCssWidth;
  const cssHeight = crop
    ? Math.max(1, Math.min(crop.height, rawCssHeight - regionY))
    : rawCssHeight;

  const { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled } = sizeFor(
    cssWidth,
    cssHeight
  );

  const colValues = [...new Set(framesMeta.map((f) => f.scrollX))].sort((a, b) => a - b);
  const ops = [];
  let coveredRightX = regionX;

  for (const colX of colValues) {
    const colFrames = framesMeta
      .map((f, idx) => ({ f, idx }))
      .filter(({ f }) => f.scrollX === colX)
      .sort((a, b) => a.f.scrollY - b.f.scrollY);

    let coveredBottomY = regionY;
    let colMaxRightX = coveredRightX;

    for (const { f, idx } of colFrames) {
      const fScaleX = f.bitmapWidth / Math.max(1, f.innerWidth);
      const fScaleY = f.bitmapHeight / Math.max(1, f.innerHeight);
      const usableW = Math.max(1, Math.min(f.clientWidth, f.innerWidth || f.clientWidth));
      const usableH = Math.max(1, Math.min(f.clientHeight, f.innerHeight || f.clientHeight));

      const frameLeft = f.scrollX;
      const frameRight = f.scrollX + usableW;
      const frameTop = f.scrollY;
      const frameBottom = f.scrollY + usableH;

      const sliceLeft = Math.max(frameLeft, coveredRightX, regionX);
      const sliceRight = Math.min(frameRight, regionX + cssWidth);
      const sliceTop = Math.max(frameTop, coveredBottomY, regionY);
      const sliceBottom = Math.min(frameBottom, regionY + cssHeight);

      if (sliceRight <= sliceLeft || sliceBottom <= sliceTop) {
        continue;
      }

      const sliceW = sliceRight - sliceLeft;
      const sliceH = sliceBottom - sliceTop;

      ops.push({
        kind: 'tile',
        frameIndex: idx,
        sx: (sliceLeft - frameLeft) * fScaleX,
        sy: (sliceTop - frameTop) * fScaleY,
        sw: sliceW * fScaleX,
        sh: sliceH * fScaleY,
        dx: (sliceLeft - regionX) * outputScaleX,
        dy: (sliceTop - regionY) * outputScaleY,
        dw: sliceW * outputScaleX,
        dh: sliceH * outputScaleY
      });

      coveredBottomY = Math.max(coveredBottomY, sliceBottom);
      colMaxRightX = Math.max(colMaxRightX, sliceRight);
    }

    coveredRightX = Math.max(coveredRightX, colMaxRightX);
  }

  return {
    outWidth,
    outHeight,
    cssWidth,
    cssHeight,
    regionX,
    regionY,
    outputScale,
    outputScaleX,
    outputScaleY,
    nativeScale,
    wasScaled,
    ops
  };
}

/**
 * Clamp output canvas dimensions safely below Chromium GPU/canvas hard limits
 * while preserving exact horizontal and vertical pixel aspect scales when unscaled.
 */
export function computeSafeOutputSize(cssWidth, cssHeight, scaleX, scaleY = scaleX) {
  let factor = 1;
  let wasScaled = false;

  if (cssWidth * scaleX * factor > MAX_CANVAS_DIM) {
    factor = Math.min(factor, MAX_CANVAS_DIM / (cssWidth * scaleX));
    wasScaled = true;
  }
  if (cssHeight * scaleY * factor > MAX_CANVAS_DIM) {
    factor = Math.min(factor, MAX_CANVAS_DIM / (cssHeight * scaleY));
    wasScaled = true;
  }
  const area = (cssWidth * scaleX * factor) * (cssHeight * scaleY * factor);
  if (area > MAX_CANVAS_AREA) {
    factor *= Math.sqrt(MAX_CANVAS_AREA / area);
    wasScaled = true;
  }

  const outputScaleX = scaleX * factor;
  const outputScaleY = scaleY * factor;
  const outputScale = (outputScaleX + outputScaleY) / 2;
  const outWidth = Math.max(1, Math.round(cssWidth * outputScaleX));
  const outHeight = Math.max(1, Math.round(cssHeight * outputScaleY));
  return { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled };
}

/**
 * Inspect the bottom band of a sidebar strip in frame 0 to find either a clean text-free row
 * (so stretching it preserves subtle borders without barcode-streaking text) or a clean fallback
 * background fill color.
 */
function resolveSidebarFill(bmp, op) {
  const sx = Math.max(0, Math.floor(op.sx));
  const sw = Math.max(1, Math.min(bmp.width - sx, Math.round(op.sw)));
  const maxY = Math.max(0, Math.min(bmp.height - 1, Math.floor(op.sampleMaxSy ?? op.sy)));
  const minY = Math.max(0, Math.min(maxY, Math.floor(op.sampleMinSy ?? maxY - 60)));
  const bandH = Math.max(1, Math.min(64, maxY - minY + 1));
  const startY = maxY - bandH + 1;

  try {
    const scratch = new OffscreenCanvas(sw, bandH);
    const sctx = scratch.getContext('2d', { willReadFrequently: true });
    sctx.drawImage(bmp, sx, startY, sw, bandH, 0, 0, sw, bandH);
    const data = sctx.getImageData(0, 0, sw, bandH).data;

    let bestRow = -1;
    let bestScore = Infinity;
    const stepX = Math.max(1, Math.floor(sw / 64));

    for (let y = bandH - 1; y >= 0; y--) {
      const rowOff = y * sw * 4;
      let diffSum = 0;
      let samples = 0;
      const xStart = Math.min(sw - 1, 4);
      const xEnd = Math.max(xStart + 1, sw - 4);
      for (let x = xStart + stepX; x < xEnd; x += stepX) {
        const i1 = rowOff + x * 4;
        const i0 = rowOff + (x - stepX) * 4;
        diffSum +=
          Math.abs(data[i1] - data[i0]) +
          Math.abs(data[i1 + 1] - data[i0 + 1]) +
          Math.abs(data[i1 + 2] - data[i0 + 2]);
        samples++;
      }
      const avgDiff = samples > 0 ? diffSum / (samples * 3) : 0;
      if (avgDiff < bestScore) {
        bestScore = avgDiff;
        bestRow = y;
        if (avgDiff < 1.2) break;
      }
    }

    if (bestRow !== -1 && bestScore < 4.5) {
      return { mode: 'row', sy: startY + bestRow };
    }

    const edgeX = op.kind === 'inner-side-right' ? Math.max(0, sw - 6) : Math.min(sw - 1, 6);
    const idx = ((bandH - 1) * sw + edgeX) * 4;
    return {
      mode: 'fill',
      color: `rgb(${data[idx]}, ${data[idx + 1]}, ${data[idx + 2]})`
    };
  } catch {
    return { mode: 'row', sy: op.sy };
  }
}

/**
 * Pure 1D vertical pixel-correlation matcher across an overlap strip between two consecutive frames.
 * Snaps fractional-DPR rounding or late sub-pixel virtualizer shifts to 0px seam error so text lines
 * are never sliced horizontally in half.
 */
export function alignSeamStrip(templateRgba, searchRgba, width, bandH, maxShiftPx) {
  if (width < 4 || bandH < 4 || maxShiftPx < 1) {
    return { shiftPx: 0, matched: false, contrast: 0 };
  }

  const stepX = Math.max(1, Math.floor(width / 96));
  let vDiffSum = 0;
  let vSamples = 0;
  for (let y = 1; y < bandH; y++) {
    const rowCur = y * width * 4;
    const rowPrev = (y - 1) * width * 4;
    for (let x = 0; x < width; x += stepX) {
      const c = rowCur + x * 4;
      const p = rowPrev + x * 4;
      vDiffSum +=
        Math.abs(templateRgba[c] - templateRgba[p]) +
        Math.abs(templateRgba[c + 1] - templateRgba[p + 1]) +
        Math.abs(templateRgba[c + 2] - templateRgba[p + 2]);
      vSamples++;
    }
  }
  const verticalContrast = vSamples > 0 ? vDiffSum / (vSamples * 3) : 0;
  if (verticalContrast < 1.8) {
    return { shiftPx: 0, matched: false, contrast: verticalContrast };
  }

  let bestShift = 0;
  let bestScore = Infinity;
  let bestMad = Infinity;
  let madZero = Infinity;

  for (let s = -maxShiftPx; s <= maxShiftPx; s++) {
    let diffSum = 0;
    let samples = 0;
    for (let y = 0; y < bandH; y++) {
      const tRow = y * width * 4;
      const sRow = (maxShiftPx + s + y) * width * 4;
      for (let x = 0; x < width; x += stepX) {
        const ti = tRow + x * 4;
        const si = sRow + x * 4;
        diffSum +=
          Math.abs(templateRgba[ti] - searchRgba[si]) +
          Math.abs(templateRgba[ti + 1] - searchRgba[si + 1]) +
          Math.abs(templateRgba[ti + 2] - searchRgba[si + 2]);
        samples++;
      }
    }
    const mad = samples > 0 ? diffSum / (samples * 3) : Infinity;
    if (s === 0) madZero = mad;
    const score = mad + Math.abs(s) * 0.035;
    if (score < bestScore) {
      bestScore = score;
      bestMad = mad;
      bestShift = s;
    }
  }

  const confident =
    bestMad < 16 &&
    (bestShift === 0 || (bestMad <= madZero * 0.88 && madZero - bestMad >= 0.5));

  return {
    shiftPx: confident ? bestShift : 0,
    matched: confident,
    mad: bestMad,
    madZero,
    contrast: verticalContrast
  };
}

/**
 * Refine inner-scroll scrollY coordinates across consecutive captured bitmaps using alignSeamStrip,
 * returning both refined framesMeta and per-frame CSS Y shifts so incremental Auto-PII boxes stay locked 1:1.
 */
function refineInnerSeamOffsets(bitmaps, framesMeta, metrics) {
  const frameYShiftsCss = new Array(framesMeta.length).fill(0);
  if (!metrics.innerScroll?.rect || framesMeta.length < 2) {
    return { framesMeta, frameYShiftsCss };
  }

  const { rect } = metrics.innerScroll;
  const rawEdgeInset = Math.max(0, Number(metrics.innerScroll.edgeInset) || 0);
  const edgeInset = Math.min(rawEdgeInset, Math.floor(rect.height * 0.25));
  const refined = framesMeta.map((f) => ({ ...f }));
  let cumShiftCss = 0;

  for (let i = 1; i < refined.length; i++) {
    refined[i].scrollY += cumShiftCss;
    frameYShiftsCss[i] = cumShiftCss;
    const prev = refined[i - 1];
    const curr = refined[i];
    const prevBmp = bitmaps[i - 1];
    const currBmp = bitmaps[i];

    const pScaleX = prevBmp.width / Math.max(1, prev.innerWidth);
    const pScaleY = prevBmp.height / Math.max(1, prev.innerHeight);
    const cScaleY = currBmp.height / Math.max(1, curr.innerHeight);
    if (Math.abs(pScaleY - cScaleY) > 0.05) continue;

    const prevBotCss = rect.height - edgeInset;
    const deltaCss = curr.scrollY - prev.scrollY;
    const expectedInCurrCss = prevBotCss - deltaCss;

    const bandCssH = 18;
    if (expectedInCurrCss - bandCssH < 4 || expectedInCurrCss > rect.height - 4) {
      continue;
    }

    const sx = Math.max(0, Math.round((rect.x + rect.width * 0.1) * pScaleX));
    const sw = Math.max(16, Math.min(prevBmp.width - sx, Math.round(rect.width * 0.8 * pScaleX)));
    const bandH = Math.max(8, Math.round(bandCssH * pScaleY));
    const maxShiftPx = Math.max(6, Math.round(16 * cScaleY));

    const prevSy = Math.round((rect.y + prevBotCss) * pScaleY) - bandH;
    const currExpectedSy = Math.round((rect.y + expectedInCurrCss) * cScaleY) - bandH;
    const searchSy = currExpectedSy - maxShiftPx;
    const searchH = bandH + maxShiftPx * 2;

    const minBmpY = Math.max(0, Math.round(rect.y * cScaleY) + 2);
    const maxBmpY = Math.min(currBmp.height, Math.round((rect.y + rect.height) * cScaleY) - 2);
    if (prevSy < minBmpY || prevSy + bandH > maxBmpY) continue;
    if (searchSy < minBmpY || searchSy + searchH > maxBmpY) continue;

    try {
      const tCanvas = new OffscreenCanvas(sw, bandH);
      const tCtx = tCanvas.getContext('2d', { willReadFrequently: true });
      tCtx.drawImage(prevBmp, sx, prevSy, sw, bandH, 0, 0, sw, bandH);
      const tData = tCtx.getImageData(0, 0, sw, bandH).data;

      const sCanvas = new OffscreenCanvas(sw, searchH);
      const sCtx = sCanvas.getContext('2d', { willReadFrequently: true });
      sCtx.drawImage(currBmp, sx, searchSy, sw, searchH, 0, 0, sw, searchH);
      const sData = sCtx.getImageData(0, 0, sw, searchH).data;

      const res = alignSeamStrip(tData, sData, sw, bandH, maxShiftPx);
      if (res.matched && res.shiftPx !== 0) {
        const corrCss = -res.shiftPx / cScaleY;
        refined[i].scrollY += corrCss;
        cumShiftCss += corrCss;
        frameYShiftsCss[i] = cumShiftCss;
      }
    } catch {
      // Keep anchor-measured scrollY if OffscreenCanvas readback fails
    }
  }

  return { framesMeta: refined, frameYShiftsCss };
}

/**
 * Refine standard window-scroll (Full Page and tall Element) scrollY coordinates across overlapping
 * vertical frames using alignSeamStrip so fractional Windows DPI scaling (125% / 150%) never pinches
 * or shifts text lines at frame boundaries.
 */
function refineWindowSeamOffsets(bitmaps, framesMeta, metrics) {
  const frameYShiftsCss = new Array(framesMeta.length).fill(0);
  if (metrics.innerScroll?.rect || framesMeta.length < 2) {
    return { framesMeta, frameYShiftsCss };
  }

  const crop = metrics.cropDocRect || null;
  const refined = framesMeta.map((f) => ({ ...f }));
  let cumShiftCss = 0;

  for (let i = 1; i < refined.length; i++) {
    const prev = refined[i - 1];
    const curr = refined[i];
    if (curr.scrollX !== prev.scrollX) {
      cumShiftCss = 0;
      continue;
    }

    curr.scrollY += cumShiftCss;
    frameYShiftsCss[i] = cumShiftCss;

    const prevBmp = bitmaps[i - 1];
    const currBmp = bitmaps[i];
    const pScaleX = prevBmp.width / Math.max(1, prev.innerWidth);
    const pScaleY = prevBmp.height / Math.max(1, prev.innerHeight);
    const cScaleY = currBmp.height / Math.max(1, curr.innerHeight);
    if (Math.abs(pScaleY - cScaleY) > 0.05) continue;

    const prevUsableW = Math.max(1, Math.min(prev.clientWidth, prev.innerWidth || prev.clientWidth));
    const prevUsableH = Math.max(1, Math.min(prev.clientHeight, prev.innerHeight || prev.clientHeight));
    const currUsableH = Math.max(1, Math.min(curr.clientHeight, curr.innerHeight || curr.clientHeight));

    const deltaCss = curr.scrollY - prev.scrollY;
    const overlapCss = prevUsableH - deltaCss;
    const bandCssH = 16;
    if (overlapCss < bandCssH + 4 || overlapCss > currUsableH - 8) continue;

    const xLeftCss = crop
      ? Math.max(0, crop.x - prev.scrollX + crop.width * 0.08)
      : prevUsableW * 0.1;
    const xWidthCss = crop
      ? Math.min(prevUsableW - xLeftCss, crop.width * 0.84)
      : prevUsableW * 0.8;
    if (xWidthCss < 24) continue;

    const sx = Math.max(0, Math.round(xLeftCss * pScaleX));
    const sw = Math.max(16, Math.min(prevBmp.width - sx, Math.round(xWidthCss * pScaleX)));
    const bandH = Math.max(8, Math.round(bandCssH * pScaleY));
    const maxShiftPx = Math.max(4, Math.round(12 * cScaleY));

    const prevBotDeviceY = Math.min(prevBmp.height - 2, Math.round(prevUsableH * pScaleY) - 2);
    const prevSy = prevBotDeviceY - bandH;
    const prevSampleBottomCss = prevBotDeviceY / pScaleY;
    const currExpectedBottomCss = prevSampleBottomCss - deltaCss;
    const currExpectedSy = Math.round(currExpectedBottomCss * cScaleY) - bandH;
    const searchSy = currExpectedSy - maxShiftPx;
    const searchH = bandH + maxShiftPx * 2;

    if (prevSy < 2 || prevSy + bandH > prevBmp.height - 1) continue;
    if (searchSy < 2 || searchSy + searchH > currBmp.height - 1) continue;

    try {
      const tCanvas = new OffscreenCanvas(sw, bandH);
      const tCtx = tCanvas.getContext('2d', { willReadFrequently: true });
      tCtx.drawImage(prevBmp, sx, prevSy, sw, bandH, 0, 0, sw, bandH);
      const tData = tCtx.getImageData(0, 0, sw, bandH).data;

      const sCanvas = new OffscreenCanvas(sw, searchH);
      const sCtx = sCanvas.getContext('2d', { willReadFrequently: true });
      sCtx.drawImage(currBmp, sx, searchSy, sw, searchH, 0, 0, sw, searchH);
      const sData = sCtx.getImageData(0, 0, sw, searchH).data;

      const res = alignSeamStrip(tData, sData, sw, bandH, maxShiftPx);
      if (res.matched && res.shiftPx !== 0) {
        const corrCss = -res.shiftPx / cScaleY;
        curr.scrollY += corrCss;
        cumShiftCss += corrCss;
        frameYShiftsCss[i] = cumShiftCss;
      }
    } catch {
      // Keep reported scrollY if OffscreenCanvas readback fails
    }
  }

  return { framesMeta: refined, frameYShiftsCss };
}

function drawPlanOps(ctx, bitmaps, ops, sidebarCache, offsetY = 0, bandHeight = Infinity) {
  const bandTop = offsetY;
  const bandBottom = offsetY + bandHeight;

  for (const op of ops) {
    const opTop = op.dy;
    const opBottom = op.dy + op.dh;
    if (opBottom <= bandTop || opTop >= bandBottom) continue;

    const bmp = bitmaps[op.frameIndex];
    if (op.kind === 'inner-side-left' || op.kind === 'inner-side-right') {
      let info = sidebarCache.get(op.kind);
      if (!info) {
        info = resolveSidebarFill(bmp, op);
        sidebarCache.set(op.kind, info);
      }
      const clipTop = Math.max(opTop, bandTop);
      const clipBottom = Math.min(opBottom, bandBottom);
      const drawY = Math.round(clipTop - bandTop);
      const drawH = Math.max(1, Math.round(clipBottom - bandTop) - drawY);
      const drawX = Math.round(op.dx);
      const drawW = Math.max(1, Math.round(op.dx + op.dw) - drawX);
      if (info.mode === 'fill') {
        ctx.fillStyle = info.color;
        ctx.fillRect(drawX, drawY, drawW, drawH);
      } else {
        ctx.drawImage(
          bmp,
          Math.round(op.sx),
          info.sy,
          Math.max(1, Math.round(op.sw)),
          1,
          drawX,
          drawY,
          drawW,
          drawH
        );
      }
      continue;
    }

    const destX = Math.round(op.dx);
    const destW = Math.max(1, Math.round(op.dx + op.dw) - destX);
    const destY = Math.round(op.dy - bandTop);
    const destH = Math.max(1, Math.round(op.dy + op.dh - bandTop) - destY);

    if (Math.abs(op.sw - destW) <= 1.5 && Math.abs(op.sh - destH) <= 1.5) {
      const sx = Math.max(0, Math.min(bmp.width - 1, Math.round(op.sx)));
      const sy = Math.max(0, Math.min(bmp.height - 1, Math.round(op.sy)));
      const sw = Math.max(1, Math.min(bmp.width - sx, destW));
      const sh = Math.max(1, Math.min(bmp.height - sy, destH));
      ctx.drawImage(bmp, sx, sy, sw, sh, destX, destY, destW, destH);
    } else {
      const safeSx = Math.max(0, Math.min(bmp.width - 1, op.sx));
      const safeSy = Math.max(0, Math.min(bmp.height - 1, op.sy));
      const safeSw = Math.max(1, Math.min(bmp.width - safeSx, op.sw));
      const safeSh = Math.max(1, Math.min(bmp.height - safeSy, op.sh));
      ctx.drawImage(bmp, safeSx, safeSy, safeSw, safeSh, destX, destY, destW, destH);
    }
  }
}

/**
 * Stitch captured Blob frames into a single full-resolution PNG Blob + thumbnail Blob,
 * plus full-resolution lossless HD PNG strips whenever an ultra-tall page exceeded single-canvas limits.
 */
export async function stitchFrames(frames, metrics) {
  const bitmaps = [];
  try {
    for (const frame of frames) {
      const bmp = await createImageBitmap(frame.blob);
      bitmaps.push(bmp);
    }

    const rawFramesMeta = frames.map((f, i) => ({
      scrollX: f.scrollX,
      scrollY: f.scrollY,
      innerWidth: f.innerWidth,
      innerHeight: f.innerHeight,
      clientWidth: f.clientWidth,
      clientHeight: f.clientHeight,
      bitmapWidth: bitmaps[i].width,
      bitmapHeight: bitmaps[i].height
    }));

    const { framesMeta, frameYShiftsCss } = metrics.innerScroll?.rect
      ? refineInnerSeamOffsets(bitmaps, rawFramesMeta, metrics)
      : refineWindowSeamOffsets(bitmaps, rawFramesMeta, metrics);
    const plan = computeStitchPlan(framesMeta, metrics);
    const sidebarCache = new Map();

    const canvas = new OffscreenCanvas(plan.outWidth, plan.outHeight);
    const ctx = canvas.getContext('2d', { alpha: false });
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, plan.outWidth, plan.outHeight);

    drawPlanOps(ctx, bitmaps, plan.ops, sidebarCache, 0, plan.outHeight);

    const blob = await canvas.convertToBlob({ type: 'image/png' });
    const thumbnailBlob = await generateThumbnail(canvas);

    let hdStrips = null;
    let nativeWidth = plan.outWidth;
    let nativeHeight = plan.outHeight;

    if (plan.wasScaled) {
      const nativePlan = computeStitchPlan(framesMeta, metrics, { unclampedHeight: true });
      if (nativePlan.outWidth > plan.outWidth + 24 || nativePlan.outHeight > plan.outHeight + 24) {
        nativeWidth = nativePlan.outWidth;
        nativeHeight = nativePlan.outHeight;
        hdStrips = [];

        for (let stripY = 0; stripY < nativeHeight; stripY += HD_STRIP_MAX_HEIGHT) {
          const stripH = Math.min(HD_STRIP_MAX_HEIGHT, nativeHeight - stripY);
          const stripCanvas = new OffscreenCanvas(nativeWidth, stripH);
          const sctx = stripCanvas.getContext('2d', { alpha: false });
          sctx.imageSmoothingEnabled = true;
          sctx.imageSmoothingQuality = 'high';
          sctx.fillStyle = '#ffffff';
          sctx.fillRect(0, 0, nativeWidth, stripH);

          drawPlanOps(sctx, bitmaps, nativePlan.ops, sidebarCache, stripY, stripH);
          const stripBlob = await stripCanvas.convertToBlob({ type: 'image/png' });
          hdStrips.push({
            y: stripY,
            height: stripH,
            width: nativeWidth,
            blob: stripBlob
          });
        }
      }
    }

    return {
      blob,
      thumbnailBlob,
      hdStrips,
      width: plan.outWidth,
      height: plan.outHeight,
      nativeWidth,
      nativeHeight,
      nativeScale: plan.nativeScale,
      cssWidth: Math.round(plan.cssWidth),
      cssHeight: Math.round(plan.cssHeight),
      regionX: plan.regionX,
      regionY: plan.regionY,
      outputScale: plan.outputScale,
      outputScaleX: plan.outputScaleX,
      outputScaleY: plan.outputScaleY,
      wasScaled: plan.wasScaled,
      effectiveInnerScrollHeight: plan.effectiveInnerScrollHeight ?? null,
      frameYShiftsCss
    };
  } finally {
    for (const bmp of bitmaps) {
      if (bmp && typeof bmp.close === 'function') {
        bmp.close();
      }
    }
  }
}

/**
 * Irreversibly pixelate an RGBA Uint8ClampedArray / Uint8Array buffer in place using
 * full-pixel block averaging (min 6px floor so small boxes collapse to uniform blocks)
 * and 16-level RGB channel quantization against linear Depix lookup attacks.
 *
 * @param {Uint8ClampedArray | Uint8Array} rgba
 * @param {number} width
 * @param {number} height
 * @param {number} [requestedBlockSize]
 * @returns {Uint8ClampedArray | Uint8Array}
 */
export function pixelateRgbaBuffer(rgba, width, height, requestedBlockSize) {
  if (!rgba || width <= 0 || height <= 0) return rgba;
  const autoSize = Math.round(Math.min(width, height) / 3);
  const rawStep = requestedBlockSize != null ? Math.round(Number(requestedBlockSize) || 6) : autoSize;
  const maxAllowed = requestedBlockSize != null ? 64 : 22;
  const step = Math.max(6, Math.min(maxAllowed, rawStep));

  for (let by = 0; by < height; by += step) {
    const endY = Math.min(height, by + step);
    for (let bx = 0; bx < width; bx += step) {
      const endX = Math.min(width, bx + step);
      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let count = 0;

      for (let y = by; y < endY; y++) {
        const rowOff = y * width * 4;
        for (let x = bx; x < endX; x++) {
          const idx = rowOff + x * 4;
          const a = rgba[idx + 3] / 255;
          // Composite against white so translucent pixels never bleed dark halos
          sumR += rgba[idx] * a + 255 * (1 - a);
          sumG += rgba[idx + 1] * a + 255 * (1 - a);
          sumB += rgba[idx + 2] * a + 255 * (1 - a);
          count++;
        }
      }

      if (count === 0) continue;
      const qR = Math.min(255, Math.round(sumR / count / 16) * 16);
      const qG = Math.min(255, Math.round(sumG / count / 16) * 16);
      const qB = Math.min(255, Math.round(sumB / count / 16) * 16);

      for (let y = by; y < endY; y++) {
        const rowOff = y * width * 4;
        for (let x = bx; x < endX; x++) {
          const idx = rowOff + x * 4;
          rgba[idx] = qR;
          rgba[idx + 1] = qG;
          rgba[idx + 2] = qB;
          rgba[idx + 3] = 255;
        }
      }
    }
  }
  return rgba;
}

/**
 * Bake irreversible pixelate/blackout redactions directly onto a PNG blob inside a Service Worker
 * (used when Auto-Download + Auto-Scrub PII are both enabled so unredacted files never hit disk).
 */
export async function bakeRedactionsIntoBlob(pngBlob, annotations) {
  if (!annotations || annotations.length === 0) return pngBlob;
  const bmp = await createImageBitmap(pngBlob);
  try {
    const w = bmp.width;
    const h = bmp.height;
    const canvas = new OffscreenCanvas(w, h);
    const ctx = canvas.getContext('2d', { alpha: false, willReadFrequently: true });
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bmp, 0, 0);

    for (const item of annotations) {
      if (item.type !== 'redact') continue;
      const rx = Math.max(0, Math.min(w - 1, Math.floor(item.x)));
      const ry = Math.max(0, Math.min(h - 1, Math.floor(item.y)));
      const rx2 = Math.max(rx + 1, Math.min(w, Math.ceil(item.x + item.w)));
      const ry2 = Math.max(ry + 1, Math.min(h, Math.ceil(item.y + item.h)));
      const rw = rx2 - rx;
      const rh = ry2 - ry;
      if (rw < 2 || rh < 2) continue;

      if (item.mode === 'blackout') {
        ctx.fillStyle = '#090d16';
        ctx.fillRect(rx, ry, rw, rh);
      } else {
        const imgData = ctx.getImageData(rx, ry, rw, rh);
        pixelateRgbaBuffer(imgData.data, rw, rh);
        ctx.putImageData(imgData, rx, ry);
      }
    }
    return await canvas.convertToBlob({ type: 'image/png' });
  } finally {
    bmp.close();
  }
}

async function generateThumbnail(sourceCanvas) {
  const maxW = 320;
  const maxH = 220;
  const scale = Math.min(1, maxW / sourceCanvas.width);
  const thumbW = Math.max(1, Math.round(sourceCanvas.width * scale));
  const fullScaledH = Math.max(1, Math.round(sourceCanvas.height * scale));
  const thumbH = Math.min(maxH, fullScaledH);
  const srcH = Math.min(sourceCanvas.height, Math.round(thumbH / scale));

  const thumb = new OffscreenCanvas(thumbW, thumbH);
  const tctx = thumb.getContext('2d', { alpha: false });
  tctx.imageSmoothingEnabled = true;
  tctx.imageSmoothingQuality = 'high';
  tctx.fillStyle = '#ffffff';
  tctx.fillRect(0, 0, thumbW, thumbH);
  tctx.drawImage(sourceCanvas, 0, 0, sourceCanvas.width, srcH, 0, 0, thumbW, thumbH);

  try {
    return await thumb.convertToBlob({ type: 'image/webp', quality: 0.78 });
  } catch {
    return await thumb.convertToBlob({ type: 'image/jpeg', quality: 0.78 });
  }
}
