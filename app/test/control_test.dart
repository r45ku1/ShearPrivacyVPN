import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:shear_privacy_vpn/backend.dart';
import 'package:shear_privacy_vpn/control_auth.dart';
import 'package:shear_privacy_vpn/vpn_copy.dart';

/// A stand-in engine on a free loopback port: signs its answers when it holds the code.
Future<HttpServer> fakeEngine(String? code, {Map<String, Object?> status = const {'state': 'off'}, List<String>? seen}) async {
  final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  srv.listen((req) async {
    final body = await utf8.decoder.bind(req).join();
    seen?.add('${req.method} ${req.uri.path} ${req.headers.value('x-spv-auth')} $body');
    if (req.uri.path == '/v1/hello') {
      req.response.write(jsonEncode({'app': 'shear-privacy-vpn', 'api': 2}));
      await req.response.close();
      return;
    }
    final raw = utf8.encode(jsonEncode(status));
    if (code != null) {
      final key = controlKey(code);
      final n = req.headers.value('x-spv-auth')!.split('.')[1];
      req.response.headers.set('X-Spv-Proof', responseProof(key, n, 200, raw));
    }
    req.response.add(raw);
    await req.response.close();
  });
  return srv;
}

/// A stand-in engine whose code, and whether it is too busy to answer, the test sets: busy,
/// a connection is closed unanswered (as the engine does when its slots are full).
class LiveEngine {
  LiveEngine._(this.srv, this.holds);
  final HttpServer srv;
  String holds;
  int busy = 0; // the next this many requests are closed unanswered
  String? next; // the code a /v1/code call moves the engine to (the test knows it)
  int refuseCode = 0; // a /v1/code answered with this status, proved, instead
  bool ignoresQuit = false; // a program that proves the code but never goes
  final paths = <String>[];
  int get port => srv.port;

  static Future<LiveEngine> start(String holds, {int port = 0}) async {
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, port);
    final e = LiveEngine._(srv, holds);
    srv.listen((req) async {
      await utf8.decoder.bind(req).join();
      e.paths.add(req.uri.path);
      if (e.busy > 0) {
        e.busy--;
        (await req.response.detachSocket(writeHeaders: false)).destroy();
        return;
      }
      if (req.uri.path == '/v1/hello') {
        req.response.write(jsonEncode({'app': 'shear-privacy-vpn', 'api': 2}));
        await req.response.close();
        return;
      }
      final key = controlKey(e.holds);
      final n = req.headers.value('x-spv-auth')!.split('.')[1];
      var code = 200;
      Map<String, Object?> out = {'state': 'off'};
      if (req.uri.path == '/v1/code') {
        if (e.refuseCode != 0) {
          code = e.refuseCode;
          out = {'error': 'code_file'};
        } else {
          out = {'ok': true};
        }
      }
      final raw = utf8.encode(jsonEncode(out));
      req.response.statusCode = code;
      req.response.headers.set('X-Spv-Proof', responseProof(key, n, code, raw));
      req.response.add(raw);
      if (req.uri.path == '/v1/code' && code == 200 && e.next != null) e.holds = e.next!; // before the app can see the answer
      await req.response.close();
      if (req.uri.path == '/v1/quit' && !e.ignoresQuit) await srv.close(force: true);
    });
    return e;
  }
}

void main() {
  final v = jsonDecode(File('../tests/vectors/control.json').readAsStringSync()) as Map<String, Object?>;

  test('the control vectors hold in Dart', () {
    final key = controlKey(v['code'] as String);
    expect(hex(key), v['key']);
    expect(authHeader(key, v['method'] as String, v['path'] as String, v['t'] as int, unhex(v['n'] as String), utf8.encode(v['body'] as String)), v['auth']);
    expect(responseProof(key, v['n'] as String, v['status'] as int, utf8.encode(v['answer'] as String)), v['proof']);
    expect(seal(key, 'credit', v['n'] as String, unhex(v['credit'] as String)), v['sealedCredit']);
    expect(seal(key, 'rho', v['n'] as String, unhex(v['rho'] as String)), v['sealedRho']);
    expect(seal(key, 'r', v['n'] as String, unhex(v['r'] as String)), v['sealedR']);
    expect(seal(key, 'code', v['n'] as String, ascii.encode(v['newCode'] as String)), v['sealedCode']);
    expect(authHeader(key, 'GET', v['getPath'] as String, v['t'] as int, unhex(v['n'] as String), const []), v['getAuth']);
  });

  test('the app signs its calls and the code never crosses the socket', () async {
    const code = 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ';
    final seen = <String>[];
    final srv = await fakeEngine(code, seen: seen);
    final c = ControlClient(code, port: srv.port);
    expect((await c.status()).state, 'off');
    expect(seen.single, startsWith('GET /v1/status '));
    expect(seen.single, isNot(contains(normaliseCode(code))));
    expect(RegExp(r'^GET /v1/status \d+\.[0-9a-f]{32}\.[0-9a-f]{64} $').hasMatch(seen.single), isTrue, reason: seen.single);
    c.close();
    await srv.close(force: true);
  });

  test('an answer without the proof of the code is not taken', () async {
    final srv = await fakeEngine(null, status: const {'state': 'on'});
    final c = ControlClient('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', port: srv.port);
    await expectLater(c.status(), throwsA(isA<ControlRefused>().having((e) => e.reason, 'reason', 'proof')));
    c.close();
    await srv.close(force: true);
    final other = await fakeEngine('WXYZ-STUV-NPQR-JKLM-EFGH-ABCD', status: const {'state': 'on'});
    final d = ControlClient('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', port: other.port);
    await expectLater(d.status(), throwsA(isA<ControlRefused>().having((e) => e.reason, 'reason', 'proof')));
    d.close();
    await other.close(force: true);
  });

  test('only an api 2 engine is taken for ours', () async {
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    srv.listen((req) async {
      req.response.write(jsonEncode({'app': 'shear-privacy-vpn', 'api': 1}));
      await req.response.close();
    });
    final c = ControlClient('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', port: srv.port);
    expect(await c.hello(), isFalse);
    c.close();
    await srv.close(force: true);
  });

  test('a huge or dripping answer on the port is never waited for or held', () async {
    final srv = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(srv.close);
    var drip = false;
    srv.listen((s) {
      s.done.then((_) {}, onError: (_) {});
      s.listen((_) {}, onError: (_) {});
      s.write('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n');
      if (!drip) {
        s.add(List.filled(ControlClient.answerCap + 10, 0x20));
        s.close().catchError((_) {});
        return;
      }
      final t = Timer.periodic(const Duration(milliseconds: 100), (_) => s.add([0x20]));
      s.done.whenComplete(t.cancel).catchError((_) {}); // the app aborting is the point
    });
    final c = ControlClient('ABCDEFGHJKLMNPQRSTUVWXYZ', port: srv.port);
    addTearDown(c.close);
    expect(await c.hello(), isFalse, reason: 'too long');
    drip = true;
    final clock = Stopwatch()..start();
    expect(await c.hello(), isFalse, reason: 'dripping');
    expect(clock.elapsed, lessThan(const Duration(seconds: 5)));
  });

  test('which code the engine holds is asked, proved', () async {
    const code = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    final srv = await fakeEngine(code, status: const {'state': 'off'});
    addTearDown(srv.close);
    final c = ControlClient('BCDEFGHJKLMNPQRSTUVWXYZ2', port: srv.port);
    addTearDown(c.close);
    expect(await c.answersWith(code), isTrue);
    expect(await c.answersWith('CDEFGHJKLMNPQRSTUVWXYZ23'), isFalse);
    c.use(code);
    expect((await c.status()).state, 'off');
  });

  test('a new code is sealed with the old one and signs every call after it', () async {
    const oldCode = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const newCode = 'BCDEFGHJKLMNPQRSTUVWXYZ2';
    final seen = <String>[];
    final srv = await fakeEngine(oldCode, status: const {'ok': true}, seen: seen);
    addTearDown(srv.close);
    final c = ControlClient(oldCode, port: srv.port);
    addTearDown(c.close);
    await c.renew(newCode);
    final renewCall = seen.single;
    expect(renewCall, startsWith('POST /v1/code '));
    final parts = renewCall.split(' ');
    final n = parts[2].split('.')[1];
    final body = jsonDecode(parts.sublist(3).join(' ')) as Map;
    expect(body['code'], seal(controlKey(oldCode), 'code', n, ascii.encode(newCode)));
    expect(body.toString(), isNot(contains(newCode)), reason: 'the new code never crosses in the clear');
    try {
      await c.status(); // the fake proves with the old code: refused, but the call is signed anew
    } on ControlRefused catch (_) {}
    final auth = seen.last.split(' ')[2].split('.');
    expect(authHeader(controlKey(newCode), 'GET', '/v1/status', int.parse(auth[0]), unhex(auth[1]), []), seen.last.split(' ')[2]);
  });

  test('a program that answers hello but cannot prove the code is not taken for the engine', () async {
    final srv = await fakeEngine(null);
    addTearDown(srv.close);
    final c = ControlClient('ABCDEFGHJKLMNPQRSTUVWXYZ', port: srv.port);
    addTearDown(c.close);
    expect(() => DesktopBackend.awaitEngine(c, tries: 3, every: const Duration(milliseconds: 10)),
        throwsA(isA<StateError>().having((e) => e.message, 'message', kAnotherOnPort)));
  });

  test('hello follows no redirect', () async {
    final elsewhere = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(elsewhere.close);
    var reached = false;
    elsewhere.listen((r) async {
      reached = true;
      r.response.write(jsonEncode({'app': 'shear-privacy-vpn', 'api': 2}));
      await r.response.close();
    });
    final srv = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(srv.close);
    srv.listen((r) async {
      r.response.statusCode = 302;
      r.response.headers.set('Location', 'http://127.0.0.1:${elsewhere.port}/v1/hello');
      await r.response.close();
    });
    final c = ControlClient('ABCDEFGHJKLMNPQRSTUVWXYZ', port: srv.port);
    addTearDown(c.close);
    expect(await c.hello(), isFalse);
    expect(reached, isFalse);
  });

  group('a new code on the desktop', () {
    const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const b = 'BCDEFGHJKLMNPQRSTUVWXYZ2';
    late Directory dir;
    late File file;
    setUp(() {
      dir = Directory.systemTemp.createTempSync('spv-renew');
      file = File('${dir.path}${Platform.pathSeparator}pairing-code')..writeAsStringSync('$a\n');
    });
    tearDown(() => dir.deleteSync(recursive: true));

    Future<(LiveEngine, DesktopBackend)> up() async {
      final e = await LiveEngine.start(a);
      addTearDown(() => e.srv.close(force: true));
      final d = DesktopBackend(port: e.port, every: const Duration(milliseconds: 20));
      addTearDown(d.close);
      expect(await d.start(a, file.path), a);
      return (e, d);
    }

    test('an engine too busy to answer is never said to have taken it', () async {
      final (e, d) = await up();
      e.busy = 4; // the renew, and every look after it for a while, closed unanswered
      expect(await d.renew(b), isFalse, reason: 'the engine still holds the old code');
      expect((await d.status()).state, 'off', reason: 'and the old code still signs');
    });

    test('an engine that took it, though its answer was lost, is said to have', () async {
      final (e, d) = await up();
      e.holds = b; // as if the call landed and only its answer was lost
      e.busy = 1;
      expect(await d.renew(b), isTrue);
      expect((await d.status()).state, 'off', reason: 'the new code signs from now on');
    });

    test('a proved refusal is not taken, at once', () async {
      final (e, d) = await up();
      e.refuseCode = 409;
      expect(await d.renew(b), isFalse);
      expect((await d.status()).state, 'off');
    });

    test('an engine that cannot be reached is never said to have taken it', () async {
      // A refused connection is no proof that no engine runs: on Windows a full accept queue
      // refuses too. The next start tries both codes.
      final (e, d) = await up();
      await e.srv.close(force: true);
      expect(await d.renew(b), isFalse);
    });

    test('a start that finds the code before never hands the new one over: it quits that engine and starts one that reads the file', () async {
      final e = await LiveEngine.start(a);
      addTearDown(() => e.srv.close(force: true));
      file.writeAsStringSync('$b\n'); // the app ended between keeping b and putting a back
      final port = e.port; // the old engine's server is gone once it quits
      LiveEngine? fresh;
      final d = DesktopBackend(
        port: port,
        every: const Duration(milliseconds: 20),
        quitLimit: const Duration(seconds: 5),
        launch: (pairingFile) async {
          expect(pairingFile, file.path);
          fresh = await LiveEngine.start(file.readAsStringSync().trim(), port: port); // as the engine reads it
        },
      );
      addTearDown(d.close);
      addTearDown(() => fresh?.srv.close(force: true));
      expect(await d.start(b, file.path, previous: ['CDEFGHJKLMNPQRSTUVWXYZ23', a]), b, reason: 'each code kept before is tried');
      expect(d.startNote, kEngineRestartedForCode, reason: 'the restart and the dropped tunnel are said');
      expect(e.paths, isNot(contains('/v1/code')), reason: 'the new code is never sent to what proves the old one');
      expect(e.paths, contains('/v1/quit'));
      expect(fresh, isNotNull);
      expect((await d.status()).state, 'off');
    });

    test('a listener that proves the code before but does not go is another program', () async {
      final e = await LiveEngine.start(a);
      addTearDown(() => e.srv.close(force: true));
      e.ignoresQuit = true;
      var launched = false;
      final d = DesktopBackend(
        port: e.port,
        every: const Duration(milliseconds: 20),
        quitLimit: const Duration(milliseconds: 600),
        launch: (_) async => launched = true,
      );
      addTearDown(d.close);
      await expectLater(d.start(b, file.path, previous: [a]), throwsA(isA<StateError>().having((x) => x.message, 'message', kAnotherOnPort)));
      expect(e.paths, isNot(contains('/v1/code')));
      expect(launched, isFalse);
    });

    test('a start with neither code proved is another program', () async {
      final e = await LiveEngine.start('CDEFGHJKLMNPQRSTUVWXYZ23');
      addTearDown(() => e.srv.close(force: true));
      final d = DesktopBackend(port: e.port, every: const Duration(milliseconds: 20));
      addTearDown(d.close);
      await expectLater(d.start(b, file.path, previous: [a]), throwsA(isA<StateError>().having((x) => x.message, 'message', kAnotherOnPort)));
    });
  });
}
