import type { ScanOptions } from './validators/index.d.ts';
import type { DomRedactionBox } from './playwright.d.ts';

export * from './validators/index.d.ts';
export * from './har-scrubber.d.ts';
export * from './exif-stripper.d.ts';
export * from './playwright.d.ts';

export interface DomCoordinateScanOptions extends ScanOptions {
  coordinateSpace?: 'document' | 'viewport';
  scrollX?: number;
  scrollY?: number;
  redactEmptyPasswords?: boolean;
}

export interface RedactionRectInput {
  x: number;
  y: number;
  width?: number;
  height?: number;
  w?: number;
  h?: number;
}

export interface CanvasRedactionOptions {
  mode?: 'pixelate' | 'blackout';
  blockSize?: number;
  dpr?: number;
  padding?: number;
  fillColor?: string | [number, number, number] | [number, number, number, number];
  fillStyle?: string;
}

export declare function scanDomCoordinates(
  root?: unknown,
  options?: DomCoordinateScanOptions
): DomRedactionBox[];

export declare function pixelateRgbaBuffer<T extends Uint8Array | Uint8ClampedArray>(
  rgbaUint8: T,
  width: number,
  height: number,
  rects: RedactionRectInput[],
  blockSize?: number,
  options?: Pick<CanvasRedactionOptions, 'mode' | 'padding' | 'fillColor' | 'dpr'>
): T;

export declare function applyCanvasRedactions(
  ctxOrCanvas: unknown,
  rects: RedactionRectInput[],
  options?: CanvasRedactionOptions
): { redactedCount: number };
