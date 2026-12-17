import type { ScanOptions, PiiCategory } from './validators/index.d.ts';

export interface DomRedactionBox {
  x: number;
  y: number;
  width: number;
  height: number;
  viewportX: number;
  viewportY: number;
  pageX: number;
  pageY: number;
  id: string;
  label: string;
  category: PiiCategory;
  country: string;
  confidence: number;
}

export interface PlaywrightLikePage {
  evaluate<R, A>(pageFunction: (arg: A) => R | Promise<R>, arg: A): Promise<R>;
  screenshot(options?: Record<string, unknown>): Promise<Uint8Array>;
}

export interface SafeScreenshotOptions extends ScanOptions {
  path?: string;
  fullPage?: boolean;
  type?: 'png' | 'jpeg';
  quality?: number;
  omitBackground?: boolean;
  animations?: 'disabled' | 'allow';
  caret?: 'hide' | 'initial';
  scale?: 'css' | 'device';
  timeout?: number;
  clip?: { x: number; y: number; width: number; height: number };
  padding?: number;
  redactionColor?: string;
  redactEmptyPasswords?: boolean;
  stripExif?: boolean;
  returnReport?: boolean;
}

export interface SafeScreenshotReport {
  buffer: Uint8Array;
  redactions: DomRedactionBox[];
}

export declare function safeScreenshot(
  page: PlaywrightLikePage,
  options: SafeScreenshotOptions & { returnReport: true }
): Promise<SafeScreenshotReport>;

export declare function safeScreenshot(
  page: PlaywrightLikePage,
  options?: SafeScreenshotOptions
): Promise<Uint8Array & { redactions?: DomRedactionBox[] }>;

export default safeScreenshot;
