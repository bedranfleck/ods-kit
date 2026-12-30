export const CharClass = Object.freeze({
  ALPHA: 0,
  DIGIT: 1,
  SYMBOL: 2,
  BACKSPACE: 3,
  ENTER: 4,
  OTHER: 5,
});

export const InputProvenance = Object.freeze({
  TYPED: 0,
  PASTE: 1,
  AUTOFILL: 2,
  PROGRAMMATIC: 3,
});

/**
 * Classifies a key/character into a coarse zero-PII biometric character class.
 * Raw characters are never stored or transmitted.
 */
export function classifyKeyInput(key) {
  if (!key || key === 'Backspace' || key === '\b' || key === '\x7f') {
    return CharClass.BACKSPACE;
  }
  if (key === 'Enter' || key === '\n' || key === '\r') {
    return CharClass.ENTER;
  }
  if (key.length > 1) {
    return CharClass.OTHER;
  }
  if (/^[A-Za-z\u00C0-\u024F]$/.test(key)) {
    return CharClass.ALPHA;
  }
  if (/^[0-9]$/.test(key)) {
    return CharClass.DIGIT;
  }
  if (/^\s$/.test(key)) {
    return CharClass.OTHER;
  }
  return CharClass.SYMBOL;
}

export function inferInputProvenance({ deltaLength, elapsedMs, clipboardMatched = false, isAutofill = false }) {
  if (isAutofill) return InputProvenance.AUTOFILL;
  if (clipboardMatched) return InputProvenance.PASTE;
  if (deltaLength > 1 && elapsedMs < 8) return InputProvenance.PROGRAMMATIC;
  return InputProvenance.TYPED;
}

/**
 * Unified React Native ODS-Kit client bridging the C++20 JSI HostObject (__odskitCreate)
 * and composing seamlessly with AttestKit's Mode A / Mode B signing bridges.
 */
export class ODSKitClient {
  #native;
  #attestSigner;
  #lastAppState = 'active';

  constructor(config, { jsiFactory = globalThis.__odskitCreate, attestSigner = null } = {}) {
    if (!config || !config.appId || !config.keyId || !/^[0-9a-fA-F]{64}$/.test(config.serverPublicKeyHex || '')) {
      throw new Error('ODSKitClient requires appId, keyId, and 64-char serverPublicKeyHex');
    }
    if (typeof jsiFactory !== 'function') {
      throw new Error('ODSKit C++20 JSI bindings (__odskitCreate) are not installed');
    }
    this.#native = jsiFactory(config.appId, config.keyId, config.serverPublicKeyHex);
    this.#attestSigner = attestSigner;
  }

  recordTouch({ pointerId = 0, phase, x, y, pressure = 0.5, majorAxis = 10, minorAxis = 10, timestampUs }) {
    this.#native.pushTouch(pointerId, phase, x, y, pressure, majorAxis, minorAxis, timestampUs);
  }

  recordAppStateChange(nextState) {
    if (this.#lastAppState === 'active' && (nextState === 'background' || nextState === 'inactive')) {
      this.#native.recordAppSwitch();
    }
    this.#lastAppState = nextState;
  }

  /**
   * Returns React Native <TextInput> event handlers that capture zero-PII typing cadence
   * and clipboard paste / programmatic injection provenance without retaining text values.
   */
  createFieldHandlers({ sensitive = false, nowMs = () => performance.now() } = {}) {
    let prevLength = 0;
    let lastKeyTimeMs = nowMs();
    let pendingCharClass = CharClass.OTHER;

    return {
      onKeyPress: (event) => {
        const key = event?.nativeEvent?.key ?? '';
        pendingCharClass = classifyKeyInput(key);
      },
      onChangeText: (text, meta = {}) => {
        const currentLen = typeof text === 'string' ? text.length : 0;
        const delta = currentLen - prevLength;
        const tNow = nowMs();
        const elapsedMs = Math.max(0, tNow - lastKeyTimeMs);

        if (delta < 0) {
          const tsUs = Math.round(tNow * 1000);
          this.#native.pushKey(CharClass.BACKSPACE, InputProvenance.TYPED, sensitive, tsUs, tsUs + 45000);
        } else if (delta > 0) {
          const prov = inferInputProvenance({
            deltaLength: delta,
            elapsedMs,
            clipboardMatched: Boolean(meta.clipboardMatched),
            isAutofill: Boolean(meta.isAutofill),
          });
          const cc = delta === 1 ? pendingCharClass : classifyKeyInput(text[currentLen - 1] || '');
          const downUs = Math.round(tNow * 1000);
          this.#native.pushKey(cc, prov, sensitive, downUs, downUs + 65000);
        }

        prevLength = currentLen;
        lastKeyTimeMs = tNow;
      },
    };
  }

  collectAndSeal(action, { attestProvider = '', attestKeyId = '' } = {}) {
    if (!action || typeof action !== 'string') {
      throw new Error('action string is required');
    }
    return this.#native.collectAndSeal(action, attestProvider, attestKeyId);
  }

  /**
   * Signs an outbound HTTP request with AttestKit (Mode A or Mode B) when configured,
   * and binds the active hardware key_id directly into the HPKE `X-ODS-Telemetry` header.
   */
  async buildProtectedHeaders({ action, method, url, contentType = 'application/json', body = '', authorization = '' }) {
    let attestHeaders = {};
    let provider = '';
    let keyId = '';

    if (this.#attestSigner) {
      const parsed = new URL(url);
      const rawPathAndQuery = parsed.pathname + parsed.search;
      const signed = await this.#attestSigner.signHeaders({
        method,
        host: parsed.host,
        rawPathAndQuery,
        contentType,
        rawBody: body,
        authorization,
      });
      attestHeaders = signed.headers || {};
      provider = attestHeaders['X-Attest-Provider'] || signed.provider || '';
      keyId = signed.usedKeyId || attestHeaders['X-Attest-Key-Id'] || '';
    }

    const telemetry = this.collectAndSeal(action, { attestProvider: provider, attestKeyId: keyId });
    return {
      ...attestHeaders,
      'X-ODS-Telemetry': telemetry,
    };
  }
}
