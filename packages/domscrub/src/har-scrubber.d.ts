import type { RedactOptions } from './validators/index.d.ts';

export interface HarScrubStats {
  headersRedacted: number;
  cookiesRedacted: number;
  queryParamsRedacted: number;
  bodyMatchesRedacted: number;
}

export interface HarScrubOptions extends RedactOptions {
  sensitiveHeaders?: string[];
  sensitiveParams?: string[];
  scrubJsonFields?: boolean;
  indent?: number;
}

export interface HarObjectScrubResult<T = Record<string, unknown>> {
  har: T;
  stats: HarScrubStats;
}

export interface HarStringScrubResult<T = Record<string, unknown>> {
  har: string;
  harObject: T;
  stats: HarScrubStats;
}

export declare function scrubHarObject<T extends Record<string, unknown>>(
  harJson: T,
  options?: HarScrubOptions
): HarObjectScrubResult<T>;

export declare function scrubHarString<T = Record<string, unknown>>(
  rawJson: string,
  options?: HarScrubOptions
): HarStringScrubResult<T>;

export default scrubHarObject;
