export type PiiCategory = 'financial' | 'national-id' | 'secret' | 'contact' | 'custom' | (string & {});

export interface ScanMatch {
  start: number;
  end: number;
  value: string;
  id: string;
  label: string;
  category: PiiCategory;
  country: string;
  confidence: number;
}

export interface Validator {
  id: string;
  label: string;
  category: PiiCategory;
  country?: string;
  detect(text: string, options?: ScanOptions): Array<Partial<ScanMatch> & { start: number; end: number }>;
}

export interface ScanOptions {
  categories?: string[];
  excludeCategories?: string[];
  validators?: string[];
  countries?: string[];
  includeEmails?: boolean;
  includePhones?: boolean;
  customValidators?: Validator[];
}

export interface RedactOptions extends ScanOptions {
  replacement?: string | ((match: ScanMatch) => string);
  preserveLength?: boolean;
  maskChar?: string;
}

export interface RedactResult {
  text: string;
  matches: ScanMatch[];
  count: number;
}

export declare function registerValidator(validator: Validator): Validator;
export declare function unregisterValidator(id: string): boolean;
export declare function resetValidators(): void;
export declare function getValidators(): Validator[];
export declare function scanText(text: string, options?: ScanOptions): ScanMatch[];
export declare function redactText(text: string, options?: RedactOptions): string;
export declare function redactTextWithStats(text: string, options?: RedactOptions): RedactResult;

export declare const ibanValidator: Validator;
export declare function isValidIban(candidate: string): boolean;

export declare const paymentCardValidator: Validator;
export declare function isValidLuhn(digits: string): boolean;
export declare function isValidPaymentCard(candidate: string): boolean;

export declare const fiHetuValidator: Validator;
export declare function isValidFiHetu(candidate: string): boolean;
export declare const frNirValidator: Validator;
export declare function isValidFrNir(candidate: string): boolean;

export declare const inAadhaarValidator: Validator;
export declare function isValidInAadhaar(candidate: string): boolean;

export declare const sePersonnummerValidator: Validator;
export declare function isValidSePersonnummer(candidate: string): boolean;

export declare const deSteuerIdValidator: Validator;
export declare function isValidDeSteuerId(candidate: string): boolean;
export declare const brCpfValidator: Validator;
export declare function isValidBrCpf(candidate: string): boolean;

export declare const usSsnValidator: Validator;
export declare function isValidUsSsn(candidate: string): boolean;

export declare const jpMyNumberValidator: Validator;
export declare function isValidJpMyNumber(candidate: string): boolean;

export declare const secretsValidator: Validator;
export declare const emailValidator: Validator;
export declare const phoneValidator: Validator;
export declare function isValidJwt(token: string): boolean;
