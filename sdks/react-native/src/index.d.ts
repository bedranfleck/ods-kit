export declare const CharClass: {
  readonly ALPHA: 0;
  readonly DIGIT: 1;
  readonly SYMBOL: 2;
  readonly BACKSPACE: 3;
  readonly ENTER: 4;
  readonly OTHER: 5;
};

export declare const InputProvenance: {
  readonly TYPED: 0;
  readonly PASTE: 1;
  readonly AUTOFILL: 2;
  readonly PROGRAMMATIC: 3;
};

export interface ODSReactNativeConfig {
  appId: string;
  keyId: string;
  serverPublicKeyHex: string;
}

export interface AttestSignerBridge {
  signHeaders(req: {
    method: string;
    host: string;
    rawPathAndQuery: string;
    contentType?: string;
    rawBody?: string;
    authorization?: string;
  }): Promise<{ headers: Record<string, string>; usedKeyId?: string; provider?: string }>;
}

export declare function classifyKeyInput(key: string): number;
export declare function inferInputProvenance(opts: {
  deltaLength: number;
  elapsedMs: number;
  clipboardMatched?: boolean;
  isAutofill?: boolean;
}): number;

export declare class ODSKitClient {
  constructor(config: ODSReactNativeConfig, deps?: { jsiFactory?: Function; attestSigner?: AttestSignerBridge });
  recordTouch(ev: {
    pointerId?: number;
    phase: 0 | 1 | 2 | 3;
    x: number;
    y: number;
    pressure?: number;
    majorAxis?: number;
    minorAxis?: number;
    timestampUs: number;
  }): void;
  recordAppStateChange(nextState: 'active' | 'background' | 'inactive'): void;
  createFieldHandlers(opts?: { sensitive?: boolean; nowMs?: () => number }): {
    onKeyPress: (event: { nativeEvent?: { key?: string } }) => void;
    onChangeText: (text: string, meta?: { clipboardMatched?: boolean; isAutofill?: boolean }) => void;
  };
  collectAndSeal(action: string, binding?: { attestProvider?: string; attestKeyId?: string }): string;
  buildProtectedHeaders(req: {
    action: string;
    method: string;
    url: string;
    contentType?: string;
    body?: string;
    authorization?: string;
  }): Promise<Record<string, string>>;
}
