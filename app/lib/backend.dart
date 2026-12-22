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

import 'control_auth.dart';
import 'vpn_copy.dart';

const int kControlPort = 47830;

abstract class VpnBackend {
  /// Starts the engine, or finds it running, holding [pairingCode] (the app's file), and returns
  /// that code. An engine found holding one of [previous] (the app ended mid-renew) is never
  /// handed the new code: it is asked to quit with the old one, and a fresh engine reads the
  /// file.
  Future<String> start(String pairingCode, String pairingFile, {List<String> previous = const []});
  Future<VpnStatus> status();
  Future<VpnStatus> connect({required bool killSwitch});
  Future<VpnStatus> disconnect();
  Future<void> quit();

  /// The user made a new pairing code, already kept in the app's pairing file: from now on
  /// only it opens the engine. The tunnel is left as it is. True only when the engine proved
  /// it holds the new code; false when it still holds the old one, which then keeps working,
  /// or when that could not be told (no answer: the next start then tries both).
  Future<bool> renew(String pairingCode);
}

VpnBackend platformBackend() {
  if (Platform.isAndroid) return AndroidBackend();
  if (Platform.isWindows || Platform.isLinux) return DesktopBackend();
  return UnsupportedBackend();
}

/// The loopback control API, api 2 (docs/PROTOCOL.md): every call signed with the pairing
/// code, and no answer taken unless it proves the engine holds the code too.
class ControlClient {
  ControlClient(String code, {this.port = kControlPort}) : _key = controlKey(code);
  List<int> _key;
  final int port;
  final HttpClient _http = HttpClient()..connectionTimeout = const Duration(seconds: 3);

  Uri _u(String path) => Uri(scheme: 'http', host: '127.0.0.1', port: port, path: path);

  /// The longest answer taken: the engine's are a few hundred bytes.
  static const answerCap = 64 * 1024;

  /// A whole answer, at most [answerCap] bytes, within [limit] (not only between its bytes).
  static Future<List<int>> readCapped(Stream<List<int>> body, Duration limit) async {
    final got = <int>[];
    await body.takeWhile((chunk) {
      got.addAll(chunk);
      return got.length <= answerCap;
    }).drain<void>().timeout(limit);
    if (got.length > answerCap) throw const ControlRefused('too_long');
    return got;
  }

  Future<Map<String, Object?>> _send(String method, String path,
      [Map<String, Object?>? body, Duration limit = const Duration(seconds: 20), Map<String, Object?> Function(List<int> key, String n)? sealedBody]) async {
    final key = _key; // one key for the whole call: a renew meanwhile never splits it
    final n = newNonce();
    if (sealedBody != null) body = sealedBody(key, hex(n));
    final raw = body == null ? <int>[] : utf8.encode(jsonEncode(body));
    final t = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final req = await _http.openUrl(method, _u(path)).timeout(const Duration(seconds: 4));
    req.followRedirects = false;
    req.headers.set('X-Spv-Auth', authHeader(key, method, path, t, n, raw));
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.contentLength = raw.length;
      req.add(raw);
    }
    final res = await req.close().timeout(limit);
    final got = await readCapped(res, limit);
    if (res.statusCode == 401) throw const ControlRefused('pairing');
    final proof = res.headers.value('X-Spv-Proof');
    if (proof == null || !sameText(proof, responseProof(key, hex(n), res.statusCode, got))) {
      throw const ControlRefused('proof'); // not our engine: something else took the port
    }
    if (res.statusCode != 200) throw ControlRefused('http_${res.statusCode}');
    final j = jsonDecode(utf8.decode(got));
    if (j is! Map<String, Object?>) throw const ControlRefused('answer');
    return j;
  }

  Future<bool> hello() async {
    try {
      final req = await _http.getUrl(_u('/v1/hello')).timeout(const Duration(seconds: 2));
      req.followRedirects = false; // a program on the port sends the app nowhere else
      final res = await req.close().timeout(const Duration(seconds: 2));
      final j = jsonDecode(utf8.decode(await readCapped(res, const Duration(seconds: 2))));
      return j is Map && j['app'] == 'shear-privacy-vpn' && j['api'] == 2;
    } catch (_) {
      return false;
    }
  }

  Future<VpnStatus> status() async => VpnStatus.fromJson(await _send('GET', '/v1/status'));
  Future<VpnStatus> connect({required bool killSwitch}) async =>
      VpnStatus.fromJson(await _send('POST', '/v1/connect', {'country': 'FI', 'killSwitch': killSwitch}));
  // The engine answers a disconnect, or a quit, once the network is put back: up to 45 s.
  Future<VpnStatus> disconnect() async => VpnStatus.fromJson(await _send('POST', '/v1/disconnect', {}, const Duration(seconds: 60)));
  Future<void> quit() async {
    await _send('POST', '/v1/quit', {}, const Duration(seconds: 60));
  }

  /// Hands the engine a new pairing code, sealed with the current one; from its answer on,
  /// the new one signs every call.
  Future<void> renew(String newCode) async {
    final next = normaliseCode(newCode);
    await _send('POST', '/v1/code', null, const Duration(seconds: 20),
        (key, n) => {'code': seal(key, 'code', n, ascii.encode(next))});
    _key = controlKey(next);
  }

  /// From now on [code] signs every call (the engine was found to hold it).
  void use(String code) => _key = controlKey(normaliseCode(code));

  /// Whether the engine on the port answers, proved, to [code].
  Future<bool> answersWith(String code) async {
    final c = ControlClient(code, port: port);
    try {
      await c.status();
      return true;
    } catch (_) {
      return false;
    } finally {
      c.close();
    }
  }

  /// Waits until nothing answers hello on the port any more (the engine has gone), up to [limit].
  Future<bool> gone({Duration limit = const Duration(seconds: 60)}) async {
    final end = DateTime.now().add(limit);
    while (DateTime.now().isBefore(end)) {
      if (!await hello()) return true;
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    return false;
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
  DesktopBackend({
    this.port = kControlPort,
    this.every = const Duration(milliseconds: 500),
    this.renewLimit = const Duration(seconds: 20),
    this.quitLimit = const Duration(seconds: 60),
    Future<void> Function(String pairingFile)? launch,
  }) : _launch = launch ?? _launchElevated;

  final int port;

  /// How often, and for how long, a renew whose answer was not seen asks which code the
  /// engine holds (an engine whose slots are full answers nothing for a while).
  final Duration every;
  final Duration renewLimit;

  /// How long an engine asked to quit has to go.
  final Duration quitLimit;

  /// Starts the engine with the rights a tunnel needs; it reads its code from [pairingFile].
  final Future<void> Function(String pairingFile) _launch;

  ControlClient? _c;
  String? _code; // the code the engine was last proved to hold

  /// Said in the app's log after a start that had to restart the engine to give it this app's
  /// code (the tunnel, if one was up, went down with the old engine).
  String? startNote;

  ControlClient get _client => _c ?? (throw StateError('not started'));

  static String engineExecutable() {
    final dir = File(Platform.resolvedExecutable).parent.path;
    return '$dir${Platform.pathSeparator}${Platform.isWindows ? 'spv-engine.exe' : 'spv-engine'}';
  }

  @override
  Future<String> start(String pairingCode, String pairingFile, {List<String> previous = const []}) async {
    startNote = null;
    _c?.close();
    final c = _c = ControlClient(pairingCode, port: port);
    _code = pairingCode;
    if (await c.hello()) {
      try {
        await c.status();
        return pairingCode; // our engine is already up
      } on ControlRefused {
        // It may hold the code before: the app ended, or a renew's answer was lost, between
        // keeping the new code and knowing whether the engine took it. The new code is never
        // handed to it (whatever proves the old code may be what it leaked to): it is asked to
        // quit with the old one, and a fresh engine reads the file.
        String? held;
        for (final p in previous) {
          if (p != pairingCode && await c.answersWith(p)) {
            held = p;
            break;
          }
        }
        if (held == null) throw StateError(kAnotherOnPort);
        final old = ControlClient(held, port: port);
        try {
          try {
            await old.quit();
          } catch (_) {}
          if (!await old.gone(limit: quitLimit)) throw StateError(kAnotherOnPort);
        } finally {
          old.close();
        }
        startNote = kEngineRestartedForCode; // its tunnel, if one was up, went with it
      }
    }
    await _launch(pairingFile);
    await awaitEngine(c);
    return pairingCode; // a new engine reads the file's code
  }

  static Future<void> _launchElevated(String pairingFile) async {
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
  }

  /// Waits for the engine just started to answer with proof of the code. Anyone can answer
  /// hello, so a program on the port is told apart from our engine by its status's proof.
  static Future<void> awaitEngine(ControlClient c, {int tries = 120, Duration every = const Duration(milliseconds: 500)}) async {
    for (var i = 0; i < tries; i++) {
      await Future<void>.delayed(every);
      if (!await c.hello()) continue;
      try {
        await c.status();
        return;
      } on ControlRefused {
        throw StateError(kAnotherOnPort);
      } catch (_) {
        continue; // up, but not answering yet
      }
    }
    throw StateError(kEngineDidNotStart);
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
    // A start right after must find the port free, not the old engine.
    await _c?.gone();
    _c?.close();
  }

  @override
  Future<bool> renew(String pairingCode) async {
    final c = _client;
    final old = _code;
    try {
      await c.renew(pairingCode);
      _code = pairingCode;
      return true;
    } on ControlRefused catch (e) {
      // Answered and proved with the old code: the engine refused, and holds it still.
      if (e.reason.startsWith('http_')) return false;
    } catch (_) {}
    // The answer was not seen (lost, or the engine too busy to answer): it is asked, proved,
    // which code it holds, for a while. Nothing else is taken for an answer: not a failed
    // hello, not a refused connection (a full accept queue refuses too).
    final end = DateTime.now().add(renewLimit);
    while (DateTime.now().isBefore(end)) {
      if (await c.answersWith(pairingCode)) {
        c.use(pairingCode);
        _code = pairingCode;
        return true;
      }
      if (old != null && await c.answersWith(old)) return false;
      await Future<void>.delayed(every);
    }
    return false; // not told: the next start tries both codes
  }

  void close() => _c?.close();
}

class AndroidBackend implements VpnBackend {
  static const _ch = MethodChannel('shear_privacy_vpn/vpn');

  VpnStatus _of(Object? m) => m is Map ? VpnStatus.fromJson(m.cast<Object?, Object?>()) : const VpnStatus(state: 'error');

  /// Said in the app's log when the wallet link could not listen (its port was taken); it is
  /// tried again every few seconds. The tunnel itself does not need it.
  String? linkNote;

  @override
  Future<String> start(String pairingCode, String pairingFile, {List<String> previous = const []}) async {
    final ok = await _ch.invokeMethod<bool>('startControl', {'code': pairingCode});
    linkNote = ok == true ? null : kLinkPortTaken;
    return pairingCode; // the tunnel is this app's own: it takes the code it is given
  }

  /// startControl swaps the code of a running API at once, and a retry binds with the newest.
  @override
  Future<bool> renew(String pairingCode) async {
    await start(pairingCode, '');
    return true;
  }

  /// Whether the wallet link listens now (after its port was taken at start).
  Future<bool> linkListening() async => await _ch.invokeMethod<bool>('controlListening') ?? false;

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
  Future<String> start(String pairingCode, String pairingFile, {List<String> previous = const []}) async => pairingCode;
  @override
  Future<VpnStatus> status() async => _s;
  @override
  Future<VpnStatus> connect({required bool killSwitch}) async => _s;
  @override
  Future<VpnStatus> disconnect() async => _s;
  @override
  Future<void> quit() async => exit(0);
  @override
  Future<bool> renew(String pairingCode) async => true;
}
