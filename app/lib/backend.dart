// How the app reaches its tunnel.
//
// Android: the tunnel is this app's own VpnService (method channel). Windows and Linux:
// the tunnel engine (spv-engine, shipped next to the app) runs with the rights a tunnel
// needs, started through the system's own prompt (UAC, pkexec), and the app talks to it
// on its loopback control API with the pairing code. The Continuum vortice uses the
// same API with the same code.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import 'vpn_copy.dart';

const int kControlPort = 47830;

abstract class VpnBackend {
  Future<void> start(String pairingCode, String pairingFile);
  Future<VpnStatus> status();
  Future<VpnStatus> connect({required bool killSwitch});
  Future<VpnStatus> disconnect();
  Future<void> quit();
}

VpnBackend platformBackend() {
  if (Platform.isAndroid) return AndroidBackend();
  if (Platform.isWindows || Platform.isLinux) return DesktopBackend();
  return UnsupportedBackend();
}

/// The loopback control API (docs/PROTOCOL.md).
class ControlClient {
  ControlClient(this.code, {this.port = kControlPort});
  final String code;
  final int port;
  final HttpClient _http = HttpClient()..connectionTimeout = const Duration(seconds: 3);

  Uri _u(String path) => Uri(scheme: 'http', host: '127.0.0.1', port: port, path: path);

  Future<Map<String, Object?>> _send(String method, String path, [Map<String, Object?>? body]) async {
    final req = await _http.openUrl(method, _u(path)).timeout(const Duration(seconds: 4));
    req.followRedirects = false;
    req.headers.set(HttpHeaders.authorizationHeader, 'Bearer $code');
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(body));
    }
    final res = await req.close().timeout(const Duration(seconds: 15));
    final text = await res.transform(utf8.decoder).join().timeout(const Duration(seconds: 5));
    if (res.statusCode == 401) throw const ControlRefused('pairing');
    if (res.statusCode != 200) throw ControlRefused('http_${res.statusCode}');
    final j = jsonDecode(text);
    if (j is! Map<String, Object?>) throw const ControlRefused('answer');
    return j;
  }

  Future<bool> hello() async {
    try {
      final req = await _http.getUrl(_u('/v1/hello')).timeout(const Duration(seconds: 2));
      final res = await req.close().timeout(const Duration(seconds: 2));
      final j = jsonDecode(await res.transform(utf8.decoder).join());
      return j is Map && j['app'] == 'shear-privacy-vpn';
    } catch (_) {
      return false;
    }
  }

  Future<VpnStatus> status() async => VpnStatus.fromJson(await _send('GET', '/v1/status'));
  Future<VpnStatus> connect({required bool killSwitch}) async =>
      VpnStatus.fromJson(await _send('POST', '/v1/connect', {'country': 'FI', 'killSwitch': killSwitch}));
  Future<VpnStatus> disconnect() async => VpnStatus.fromJson(await _send('POST', '/v1/disconnect', {}));
  Future<void> quit() async {
    await _send('POST', '/v1/quit', {});
  }

  void close() => _http.close(force: true);
}

class ControlRefused implements Exception {
  const ControlRefused(this.reason);
  final String reason;
  @override
  String toString() => 'ControlRefused($reason)';
}

class DesktopBackend implements VpnBackend {
  ControlClient? _c;

  ControlClient get _client => _c ?? (throw StateError('not started'));

  static String engineExecutable() {
    final dir = File(Platform.resolvedExecutable).parent.path;
    return '$dir${Platform.pathSeparator}${Platform.isWindows ? 'spv-engine.exe' : 'spv-engine'}';
  }

  @override
  Future<void> start(String pairingCode, String pairingFile) async {
    final c = _c = ControlClient(pairingCode);
    if (await c.hello()) {
      try {
        await c.status();
        return; // our engine is already up
      } on ControlRefused {
        throw StateError('Another tunnel engine is running on this device. Quit it first.');
      }
    }
    final exe = engineExecutable();
    if (!File(exe).existsSync()) throw StateError('The tunnel engine is missing from this install.');
    if (Platform.isWindows) {
      // The UAC prompt asks the user; nothing runs elevated without that answer.
      String q(String s) => "'${s.replaceAll("'", "''")}'";
      await Process.run('powershell', [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Start-Process -FilePath ${q(exe)} -ArgumentList ${q('serve')},${q('--pairing-file')},${q('"$pairingFile"')} -Verb RunAs -WindowStyle Hidden',
      ]);
    } else {
      unawaited(Process.start('pkexec', [exe, 'serve', '--pairing-file', pairingFile], mode: ProcessStartMode.detached));
    }
    for (var i = 0; i < 120; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 500));
      if (await c.hello()) return;
    }
    throw StateError('The tunnel engine did not start. Allow it when your system asks.');
  }

  @override
  Future<VpnStatus> status() => _client.status();
  @override
  Future<VpnStatus> connect({required bool killSwitch}) => _client.connect(killSwitch: killSwitch);
  @override
  Future<VpnStatus> disconnect() => _client.disconnect();
  @override
  Future<void> quit() async {
    try {
      await _client.quit();
    } catch (_) {}
    _c?.close();
  }
}

class AndroidBackend implements VpnBackend {
  static const _ch = MethodChannel('shear_privacy_vpn/vpn');

  VpnStatus _of(Object? m) => m is Map ? VpnStatus.fromJson(m.cast<Object?, Object?>()) : const VpnStatus(state: 'error');

  @override
  Future<void> start(String pairingCode, String pairingFile) async {
    await _ch.invokeMethod<bool>('startControl', {'code': pairingCode});
  }

  @override
  Future<VpnStatus> status() async => _of(await _ch.invokeMethod<Object?>('status'));

  @override
  Future<VpnStatus> connect({required bool killSwitch}) async {
    final ok = await _ch.invokeMethod<bool>('prepare') ?? false;
    if (!ok) return const VpnStatus(state: 'error', error: 'Allow the VPN when Android asks, then Connect again.');
    return _of(await _ch.invokeMethod<Object?>('connect', {'killSwitch': killSwitch}));
  }

  @override
  Future<VpnStatus> disconnect() async => _of(await _ch.invokeMethod<Object?>('disconnect'));

  @override
  Future<void> quit() async {
    await disconnect();
    await SystemNavigator.pop();
  }
}

class UnsupportedBackend implements VpnBackend {
  static const _s = VpnStatus(state: 'error', error: 'This build of Shear Privacy VPN has no tunnel for this device yet.');
  @override
  Future<void> start(String pairingCode, String pairingFile) async {}
  @override
  Future<VpnStatus> status() async => _s;
  @override
  Future<VpnStatus> connect({required bool killSwitch}) async => _s;
  @override
  Future<VpnStatus> disconnect() async => _s;
  @override
  Future<void> quit() async => exit(0);
}
