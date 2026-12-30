import assert from 'node:assert/strict';
import test from 'node:test';

import {
  CharClass,
  InputProvenance,
  ODSKitClient,
  classifyKeyInput,
  inferInputProvenance,
} from '../src/index.mjs';

test('zero-PII key classification and input provenance inference', () => {
  assert.equal(classifyKeyInput('a'), CharClass.ALPHA);
  assert.equal(classifyKeyInput('É'), CharClass.ALPHA);
  assert.equal(classifyKeyInput('7'), CharClass.DIGIT);
  assert.equal(classifyKeyInput('@'), CharClass.SYMBOL);
  assert.equal(classifyKeyInput('Backspace'), CharClass.BACKSPACE);
  assert.equal(classifyKeyInput(''), CharClass.BACKSPACE);
  assert.equal(classifyKeyInput('Enter'), CharClass.ENTER);
  assert.equal(classifyKeyInput(' '), CharClass.OTHER);
  assert.equal(classifyKeyInput('ArrowLeft'), CharClass.OTHER);

  assert.equal(inferInputProvenance({ deltaLength: 1, elapsedMs: 85 }), InputProvenance.TYPED);
  assert.equal(inferInputProvenance({ deltaLength: 22, elapsedMs: 2, clipboardMatched: true }), InputProvenance.PASTE);
  assert.equal(inferInputProvenance({ deltaLength: 12, elapsedMs: 1, isAutofill: true }), InputProvenance.AUTOFILL);
  assert.equal(inferInputProvenance({ deltaLength: 15, elapsedMs: 2 }), InputProvenance.PROGRAMMATIC);
});

test('ODSKitClient JSI bridge, field hooks, app switches, and AttestKit header binding', async () => {
  const calls = { touches: [], keys: [], switches: 0, seals: [] };
  const fakeJsiFactory = (appId, keyId, pkHex) => ({
    appId,
    keyId,
    pkHex,
    pushTouch: (...args) => calls.touches.push(args),
    pushKey: (...args) => calls.keys.push(args),
    recordAppSwitch: () => { calls.switches += 1; },
    collectAndSeal: (action, provider, attestKeyId) => {
      calls.seals.push({ action, provider, attestKeyId });
      return `sealed_${action}_${provider}_${attestKeyId}`;
    },
  });

  // Validation error branches
  assert.throws(() => new ODSKitClient(null));
  assert.throws(() => new ODSKitClient({
    appId: 'com.acme.shop',
    keyId: 'k1',
    serverPublicKeyHex: '01'.repeat(32),
  }, { jsiFactory: null }));

  const fakeAttest = {
    signHeaders: async (req) => ({
      usedKeyId: 'hw_enclave_99',
      headers: {
        'X-Attest-Version': '1',
        'X-Attest-Mode': 'proof',
        'X-Attest-Provider': 'ios_app_attest',
        'X-Attest-Key-Id': 'hw_enclave_99',
        'X-Attest-Target': `${req.method} ${req.host}${req.rawPathAndQuery}`,
      },
    }),
  };

  const client = new ODSKitClient(
    {
      appId: 'TEAM.com.acme.shop',
      keyId: 'k1',
      serverPublicKeyHex: 'aa'.repeat(32),
    },
    { jsiFactory: fakeJsiFactory, attestSigner: fakeAttest }
  );

  client.recordTouch({ phase: 0, x: 120, y: 340, timestampUs: 100000 });
  assert.equal(calls.touches.length, 1);

  client.recordAppStateChange('background');
  client.recordAppStateChange('active');
  client.recordAppStateChange('inactive');
  assert.equal(calls.switches, 2);

  let fakeClock = 1000;
  const field = client.createFieldHandlers({ sensitive: true, nowMs: () => fakeClock });

  // Single character typed
  field.onKeyPress({ nativeEvent: { key: 'B' } });
  fakeClock += 75;
  field.onChangeText('B');

  // Clipboard paste of IBAN into sensitive field
  fakeClock += 120;
  field.onChangeText('BR180000000014145512394', { clipboardMatched: true });

  // Programmatic rapid multi-char injection (< 8ms)
  fakeClock += 2;
  field.onChangeText('BR1800000000141455123949999');

  // Backspace deletion
  fakeClock += 90;
  field.onChangeText('BR180000000014145512394999');

  // No-op delta == 0
  field.onChangeText('BR180000000014145512394999');

  assert.equal(calls.keys.length, 4);
  assert.equal(calls.keys[0][0], CharClass.ALPHA);
  assert.equal(calls.keys[0][1], InputProvenance.TYPED);
  assert.equal(calls.keys[1][1], InputProvenance.PASTE);
  assert.equal(calls.keys[2][1], InputProvenance.PROGRAMMATIC);
  assert.equal(calls.keys[3][0], CharClass.BACKSPACE);

  assert.throws(() => client.collectAndSeal(''));

  const headers = await client.buildProtectedHeaders({
    action: 'wire_transfer_submit',
    method: 'POST',
    url: 'https://api.acme.com/v1/transfers?currency=BRL',
    body: '{"amount":500}',
  });

  assert.equal(headers['X-Attest-Key-Id'], 'hw_enclave_99');
  assert.equal(headers['X-ODS-Telemetry'], 'sealed_wire_transfer_submit_ios_app_attest_hw_enclave_99');

  // Standalone client without AttestKit signer
  const standalone = new ODSKitClient(
    { appId: 'com.acme.shop', keyId: 'k1', serverPublicKeyHex: 'bb'.repeat(32) },
    { jsiFactory: fakeJsiFactory }
  );
  const standaloneHeaders = await standalone.buildProtectedHeaders({
    action: 'guest_checkout',
    method: 'POST',
    url: 'https://api.acme.com/v1/checkout',
  });
  assert.equal(standaloneHeaders['X-ODS-Telemetry'], 'sealed_guest_checkout__');
});
