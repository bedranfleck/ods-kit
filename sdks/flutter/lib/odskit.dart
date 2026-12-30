library odskit_flutter;

import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:flutter/widgets.dart';

// --- Pure C99 FFI Structs & Signatures matching core/include/odskit/odskit_c.h ---

final class _ODSKitEngineOpaque extends ffi.Opaque {}

final class _ODSKitConfigC extends ffi.Struct {
  external ffi.Pointer<Utf8> appId;
  external ffi.Pointer<Utf8> keyId;
  external ffi.Pointer<ffi.Uint8> serverPublicKey;
  external ffi.Pointer<Utf8> sdkVersion;
}

enum ODSCharClass {
  alpha(0),
  digit(1),
  symbol(2),
  backspace(3),
  enter(4),
  other(5);

  final int code;
  const ODSCharClass(this.code);

  static ODSCharClass classify(String ch) {
    if (ch.isEmpty || ch == '\b' || ch == '\x7f') return ODSCharClass.backspace;
    if (ch == '\n' || ch == '\r') return ODSCharClass.enter;
    final r = ch.runes.first;
    if ((r >= 65 && r <= 90) || (r >= 97 && r <= 122) || r >= 192) return ODSCharClass.alpha;
    if (r >= 48 && r <= 57) return ODSCharClass.digit;
    if (ch.trim().isEmpty) return ODSCharClass.other;
    return ODSCharClass.symbol;
  }
}

enum ODSInputProvenance {
  typed(0),
  paste(1),
  autofill(2),
  programmatic(3);

  final int code;
  const ODSInputProvenance(this.code);

  static ODSInputProvenance infer({
    required int deltaLength,
    required int elapsedMs,
    bool clipboardMatched = false,
    bool isAutofill = false,
  }) {
    if (isAutofill) return ODSInputProvenance.autofill;
    if (clipboardMatched) return ODSInputProvenance.paste;
    if (deltaLength > 1 && elapsedMs < 8) return ODSInputProvenance.programmatic;
    return ODSInputProvenance.typed;
  }
}

/// Direct `dart:ffi` wrapper around `libodskit_ffi` (`odskit_c.h`).
class ODSKit {
  final ffi.DynamicLibrary _lib;
  late final ffi.Pointer<_ODSKitEngineOpaque> _handle;
  bool _disposed = false;

  late final _createFn = _lib.lookupFunction<
      ffi.Pointer<_ODSKitEngineOpaque> Function(ffi.Pointer<_ODSKitConfigC>),
      ffi.Pointer<_ODSKitEngineOpaque> Function(ffi.Pointer<_ODSKitConfigC>)>('odskit_engine_create');

  late final _destroyFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<_ODSKitEngineOpaque>),
      void Function(ffi.Pointer<_ODSKitEngineOpaque>)>('odskit_engine_destroy');

  late final _pushTouchFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<_ODSKitEngineOpaque>, ffi.Int32, ffi.Uint8, ffi.Float, ffi.Float, ffi.Float, ffi.Float, ffi.Float, ffi.Uint64),
      void Function(ffi.Pointer<_ODSKitEngineOpaque>, int, int, double, double, double, double, double, int)>('odskit_engine_push_touch');

  late final _pushImuFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<_ODSKitEngineOpaque>, ffi.Float, ffi.Float, ffi.Float, ffi.Float, ffi.Float, ffi.Float, ffi.Uint64),
      void Function(ffi.Pointer<_ODSKitEngineOpaque>, double, double, double, double, double, double, int)>('odskit_engine_push_imu');

  late final _pushKeyFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<_ODSKitEngineOpaque>, ffi.Uint8, ffi.Uint8, ffi.Bool, ffi.Uint64, ffi.Uint64),
      void Function(ffi.Pointer<_ODSKitEngineOpaque>, int, int, bool, int, int)>('odskit_engine_push_key');

  late final _recordSwitchFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<_ODSKitEngineOpaque>),
      void Function(ffi.Pointer<_ODSKitEngineOpaque>)>('odskit_engine_record_app_switch');

  late final _collectAndSealFn = _lib.lookupFunction<
      ffi.Pointer<Utf8> Function(ffi.Pointer<_ODSKitEngineOpaque>, ffi.Pointer<Utf8>, ffi.Pointer<Utf8>, ffi.Pointer<Utf8>, ffi.Uint64),
      ffi.Pointer<Utf8> Function(ffi.Pointer<_ODSKitEngineOpaque>, ffi.Pointer<Utf8>, ffi.Pointer<Utf8>, ffi.Pointer<Utf8>, int)>('odskit_engine_collect_and_seal');

  late final _freeStrFn = _lib.lookupFunction<
      ffi.Void Function(ffi.Pointer<Utf8>),
      void Function(ffi.Pointer<Utf8>)>('odskit_string_free');

  ODSKit({
    required String appId,
    required String keyId,
    required Uint8List serverPublicKey,
    ffi.DynamicLibrary? libraryOverride,
  }) : _lib = libraryOverride ?? _openDefaultLibrary() {
    if (serverPublicKey.length != 32) {
      throw ArgumentError('serverPublicKey must be 32 bytes');
    }
    using((arena) {
      final pkPtr = arena<ffi.Uint8>(32);
      for (var i = 0; i < 32; i++) {
        pkPtr[i] = serverPublicKey[i];
      }
      final cfg = arena<_ODSKitConfigC>();
      cfg.ref.appId = appId.toNativeUtf8(allocator: arena);
      cfg.ref.keyId = keyId.toNativeUtf8(allocator: arena);
      cfg.ref.serverPublicKey = pkPtr;
      cfg.ref.sdkVersion = '0.1.0'.toNativeUtf8(allocator: arena);

      _handle = _createFn(cfg);
      if (_handle == ffi.nullptr) {
        throw StateError('Failed to create native ODSKit C++20 engine');
      }
    });
  }

  static ffi.DynamicLibrary _openDefaultLibrary() {
    if (Platform.isIOS || Platform.isMacOS) return ffi.DynamicLibrary.process();
    if (Platform.isAndroid || Platform.isLinux) return ffi.DynamicLibrary.open('libodskit_ffi.so');
    throw UnsupportedError('Unsupported platform');
  }

  void recordTouch({
    required int pointerId,
    required int phase,
    required double x,
    required double y,
    required double pressure,
    required double majorAxis,
    required double minorAxis,
    required int timestampUs,
  }) {
    if (_disposed) return;
    _pushTouchFn(_handle, pointerId, phase, x, y, pressure, majorAxis, minorAxis, timestampUs);
  }

  void recordImu(double ax, double ay, double az, double gx, double gy, double gz, int timestampUs) {
    if (_disposed) return;
    _pushImuFn(_handle, ax, ay, az, gx, gy, gz, timestampUs);
  }

  void recordKey({
    required ODSCharClass charClass,
    required ODSInputProvenance provenance,
    required bool sensitiveField,
    required int downTimestampUs,
    required int upTimestampUs,
  }) {
    if (_disposed) return;
    _pushKeyFn(_handle, charClass.code, provenance.code, sensitiveField, downTimestampUs, upTimestampUs);
  }

  void recordAppBackgroundSwitch() {
    if (_disposed) return;
    _recordSwitchFn(_handle);
  }

  String collectAndSeal({
    required String action,
    String attestProvider = '',
    String attestKeyId = '',
    int nowUnixMs = 0,
  }) {
    if (_disposed) throw StateError('ODSKit instance is disposed');
    return using((arena) {
      final ptr = _collectAndSealFn(
        _handle,
        action.toNativeUtf8(allocator: arena),
        attestProvider.toNativeUtf8(allocator: arena),
        attestKeyId.toNativeUtf8(allocator: arena),
        nowUnixMs,
      );
      if (ptr == ffi.nullptr) {
        throw StateError('Native collectAndSeal failed');
      }
      try {
        return ptr.toDartString();
      } finally {
        _freeStrFn(ptr);
      }
    });
  }

  void dispose() {
    if (!_disposed) {
      _destroyFn(_handle);
      _disposed = true;
    }
  }
}

/// Top-level Flutter pointer interceptor capturing Impeller/Skia touch kinematics
/// without modifying child widget trees.
class ODSBehavioralListener extends StatelessWidget {
  final ODSKit sdk;
  final Widget child;

  const ODSBehavioralListener({super.key, required this.sdk, required this.child});

  void _forward(PointerEvent e, int phase) {
    sdk.recordTouch(
      pointerId: e.pointer,
      phase: phase,
      x: e.position.dx,
      y: e.position.dy,
      pressure: e.pressure,
      majorAxis: e.radiusMajor > 0 ? e.radiusMajor * 2.0 : 10.0,
      minorAxis: e.radiusMinor > 0 ? e.radiusMinor * 2.0 : 10.0,
      timestampUs: e.timeStamp.inMicroseconds,
    );
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (e) => _forward(e, 0),
      onPointerMove: (e) => _forward(e, 1),
      onPointerUp: (e) => _forward(e, 2),
      onPointerCancel: (e) => _forward(e, 3),
      child: child,
    );
  }
}
