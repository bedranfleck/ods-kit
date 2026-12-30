import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:odskit_flutter/odskit.dart';

void main() {
  test('zero-PII character class and provenance classification', () {
    expect(ODSCharClass.classify('Z'), ODSCharClass.alpha);
    expect(ODSCharClass.classify('4'), ODSCharClass.digit);
    expect(ODSCharClass.classify('#'), ODSCharClass.symbol);
    expect(ODSCharClass.classify('\b'), ODSCharClass.backspace);
    expect(ODSCharClass.classify('\n'), ODSCharClass.enter);
    expect(ODSCharClass.classify(' '), ODSCharClass.other);

    expect(ODSInputProvenance.infer(deltaLength: 1, elapsedMs: 80), ODSInputProvenance.typed);
    expect(ODSInputProvenance.infer(deltaLength: 20, elapsedMs: 1, clipboardMatched: true), ODSInputProvenance.paste);
    expect(ODSInputProvenance.infer(deltaLength: 12, elapsedMs: 1, isAutofill: true), ODSInputProvenance.autofill);
    expect(ODSInputProvenance.infer(deltaLength: 14, elapsedMs: 2), ODSInputProvenance.programmatic);
  });

  test('FFI lifecycle against compiled libodskit_ffi.so when present', () {
    final soFile = File('../../core/build/libodskit_ffi.so');
    if (!soFile.existsSync()) return;

    final sdk = ODSKit(
      appId: 'com.acme.flutterapp',
      keyId: 'k1',
      serverPublicKey: Uint8List.fromList(List<int>.filled(32, 0x42)),
      libraryOverride: ffi.DynamicLibrary.open(soFile.path),
    );
    sdk.recordTouch(
      pointerId: 1,
      phase: 0,
      x: 100,
      y: 200,
      pressure: 0.6,
      majorAxis: 12,
      minorAxis: 10,
      timestampUs: 100000,
    );
    sdk.recordImu(0.0, 0.0, 9.8, 0.2, 0.01, 0.01, 110000);
    sdk.recordKey(
      charClass: ODSCharClass.digit,
      provenance: ODSInputProvenance.paste,
      sensitiveField: true,
      downTimestampUs: 120000,
      upTimestampUs: 125000,
    );
    final sealed = sdk.collectAndSeal(
      action: 'checkout',
      attestProvider: 'android_key_attestation',
      attestKeyId: 'flutter_hw_k1',
    );
    expect(sealed.length, greaterThan(100));
    sdk.dispose();
  });
}
