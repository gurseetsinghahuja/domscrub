/**
 * TypeScript declarations for smart-canvas-pdf.
 * Zero-dependency binary PDF 1.4 generator with pixel-row variance whitespace pagination.
 *
 * MIT License. Copyright (c) 2026 Gurseet Singh.
 */

export type PaperName = 'a4' | 'letter' | 'legal' | 'single';
export type PaperOption = PaperName | 'continuous';
export type PageOrientation = 'portrait' | 'landscape';
export type PdfColorSpace = 'DeviceGray' | 'DeviceRGB' | 'DeviceCMYK';

export interface PaperBox {
  readonly width: number;
  readonly height: number;
}

export interface PaperPreset extends PaperBox {
  readonly portrait: PaperBox;
  readonly landscape: PaperBox;
  readonly continuous: boolean;
  readonly maxHeight?: number;
}

export interface PaperSizesMap {
  readonly a4: PaperPreset;
  readonly letter: PaperPreset;
  readonly legal: PaperPreset;
  readonly single: PaperPreset;
}

/**
 * Maximum PDF 1.4 user-space coordinate dimension in PostScript points (14,000 pt).
 */
export declare const MAX_PDF_PAGE_PT: 14000;

/**
 * Built-in paper size presets in PostScript points (72 pt = 1 inch).
 */
export declare const PAPER_SIZES: PaperSizesMap;

export interface ResolvedPaperSize {
  paper: PaperName;
  orientation: PageOrientation;
  widthPt: number;
  heightPt: number;
  continuous: boolean;
}

/**
 * Resolve paper dimensions in PostScript points for portrait, landscape, or single continuous mode.
 */
export declare function resolvePaperSize(
  paper?: PaperOption,
  orientation?: PageOrientation
): ResolvedPaperSize;

/**
 * Escape and encode text into a 7-bit WinAnsi-safe PDF literal string payload.
 */
export declare function escapePdfString(text: string): string;

/**
 * Redact live API keys, JWTs, auth credentials, email addresses, and mathematically valid
 * national IDs / financial numbers (IBAN MOD-97, Luhn cards, Finnish HETU, Verhoeff Aadhaar,
 * Swedish Personnummer, German Steuer-ID, US SSN) from PDF metadata and header/footer text.
 */
export declare function sanitizePdfMetadataText(text: string): string;

/**
 * Strip URL userinfo credentials, redact sensitive query and fragment parameters, and scrub
 * percent-decoded PII and secret tokens from URLs before PDF footer embedding.
 */
export declare function sanitizePdfUrl(rawUrl: string): string;

export interface JpegDimensions {
  width: number;
  height: number;
  components: 1 | 3 | 4;
  bitsPerComponent: number;
  colorSpace: PdfColorSpace;
  progressive: boolean;
  sofMarker: number;
}

/**
 * Pure binary SOF0/SOF1/SOF2 JPEG header parser validating dimensions and color components
 * without Canvas or DOM dependencies.
 */
export declare function parseJpegDimensions(jpegBytes: Uint8Array | ArrayBuffer): JpegDimensions;

export interface PageSlice {
  index: number;
  startY: number;
  endY: number;
  height: number;
}

export interface SmartPageSliceOptions {
  /** Image or canvas width in pixels. */
  width: number;
  /** Image or canvas total height in pixels. */
  height: number;
  /** Nominal target page slice height in pixels before whitespace adjustment. */
  targetSliceHeight: number;
  /** Fraction of targetSliceHeight scanned around candidate breaks (default: 0.14). */
  searchWindowRatio?: number;
  /** Callback returning RGBA bytes (length >= width * 4) for pixel row y (0 <= y < height). */
  getRgbaRow?: (y: number) => Uint8Array | Uint8ClampedArray | number[];
  /** Optional contiguous RGBA buffer (width * height * 4) when not using getRgbaRow. */
  rgba?: Uint8Array | Uint8ClampedArray;
  /** Maximum trailing remainder ratio absorbed into the final page to prevent tiny orphan pages (default: 0.04). */
  orphanThresholdRatio?: number;
  /** Maximum horizontal row luminance/channel deviation classified as clean background (default: 12). */
  varianceThreshold?: number;
  /** Horizontal sampling density across each row (default: 320). */
  sampleColumns?: number;
}

/**
 * Compute smart vertical page slices by scanning horizontal pixel-row luminance variance
 * around candidate page breaks with distance penalty and <= 4% orphan-tail absorption.
 */
export declare function computeSmartPageSlices(options: SmartPageSliceOptions): PageSlice[];
export declare function computeSmartPageSlices(
  rgba: Uint8Array | Uint8ClampedArray,
  width: number,
  height: number,
  targetSliceHeight: number,
  opts?: {
    searchWindowRatio?: number;
    searchBandRatio?: number;
    orphanThresholdRatio?: number;
    varianceThreshold?: number;
  }
): PageSlice[];

/**
 * Compute fixed-height vertical page slices with optional orphan-tail absorption.
 */
export declare function computeFixedPageSlices(
  height: number,
  targetSliceHeight: number,
  orphanThresholdRatio?: number
): PageSlice[];

export interface PdfLayoutOptions {
  /** Paper preset: 'a4', 'letter', 'legal', or 'single' continuous tall page (default: 'a4'). */
  paper?: PaperOption;
  /** Alias for `paper`. */
  layout?: PaperOption;
  /** Page orientation (default: 'portrait'). */
  orientation?: PageOrientation;
  /** Page margin in PostScript points (default: 24 for paginated, 0 for single). */
  marginPt?: number;
  /** Render crisp vector Helvetica header (title) and footer (URL, date, page X of N). */
  headerFooter?: boolean;
  /** Alias for `headerFooter`. */
  includeHeaderFooter?: boolean;
  /** Document title written to PDF Info dictionary and optional page header. */
  title?: string;
  /** Source URL rendered in optional page footer. */
  url?: string;
  /** PDF Info /Creator string (default: 'smart-canvas-pdf'). */
  creator?: string;
  /** PDF Info /Producer string (default: 'smart-canvas-pdf (PDF 1.4)'). */
  producer?: string;
  /** Creation timestamp (ms epoch or Date) for deterministic builds and tests. */
  createdAt?: number | Date;
  /** Automatically scrub PII, live API keys, and URL credentials/tokens from PDF metadata and headers/footers (default: true). */
  sanitizeMetadata?: boolean;
}

export interface PdfJpegPageSpec {
  jpegBytes: Uint8Array | ArrayBuffer;
  imgWidth?: number;
  imgHeight?: number;
  pageWidthPt?: number;
  pageHeightPt?: number;
  drawX?: number;
  drawY?: number;
  drawW?: number;
  drawH?: number;
  headerText?: string;
  footerLeft?: string;
  footerRight?: string;
}

/**
 * Build a spec-compliant binary PDF 1.4 Uint8Array from JPEG page buffers or explicit page descriptors.
 */
export declare function buildPdfFromJpegs(
  pages: Array<Uint8Array | ArrayBuffer | PdfJpegPageSpec>,
  options?: PdfLayoutOptions
): Uint8Array;

/**
 * Estimate how many PDF pages an image or canvas of (imgWidth x imgHeight) will produce.
 */
export declare function estimatePdfPageCount(
  imgWidth: number,
  imgHeight: number,
  options?: PdfLayoutOptions & { orphanThresholdRatio?: number }
): number;

export interface CanvasLike {
  readonly width: number;
  readonly height: number;
  getContext(contextId: '2d', options?: Record<string, unknown>): unknown;
}

export interface CanvasToSmartPdfOptions extends PdfLayoutOptions {
  /** Enable pixel-row variance smart whitespace pagination (default: true). */
  smartBreaks?: boolean;
  /** Search window ratio around candidate breaks (default: 0.14). */
  searchWindowRatio?: number;
  /** Trailing orphan absorption threshold ratio (default: 0.04). */
  orphanThresholdRatio?: number;
  /** Maximum row noise threshold classified as clean whitespace (default: 12). */
  varianceThreshold?: number;
  /** JPEG slice encoding quality in 0..1 (default: 0.92). */
  jpegQuality?: number;
  /** Background fill color behind transparent canvas pixels (default: '#ffffff'). */
  backgroundColor?: string;
  /** Optional custom scratch canvas factory for headless/Node canvas implementations. */
  createCanvas?: (width: number, height: number) => unknown;
  /** Optional custom JPEG encoder hook for headless/Node testing without OffscreenCanvas. */
  encodeSliceJpeg?: (slice: {
    canvas: CanvasLike;
    startY: number;
    endY: number;
    width: number;
    height: number;
    quality: number;
  }) => Promise<Uint8Array> | Uint8Array;
}

/**
 * Paginate an HTMLCanvasElement or OffscreenCanvas using smart RGBA row-variance whitespace breaks
 * and encode directly into a binary PDF 1.4 Uint8Array.
 */
export declare function canvasToSmartPdf(
  canvas: HTMLCanvasElement | OffscreenCanvas | CanvasLike,
  options?: CanvasToSmartPdfOptions
): Promise<Uint8Array>;
