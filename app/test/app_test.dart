import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shear_privacy_vpn/backend.dart';
import 'package:shear_privacy_vpn/main.dart';
import 'package:shear_privacy_vpn/store.dart';
import 'package:shear_privacy_vpn/vpn_copy.dart';

class FakeBackend implements VpnBackend {
  FakeBackend({this.startDelay = Duration.zero});

  /// How long the engine takes to start (a loaded machine is slow).
  final Duration startDelay;
  VpnStatus now = const VpnStatus();
  String? code;
  bool? lastKill;
  int quits = 0;
  int statusCalls = 0;

  List<String>? startPrevious;

  @override
  Future<String> start(String pairingCode, String pairingFile, {List<String> previous = const []}) async {
    await Future<void>.delayed(startDelay);
    startPrevious = previous;
    return code = pairingCode;
  }

  @override
  Future<VpnStatus> status() async {
    statusCalls++;
    return now;
  }
  bool billNext = false;

  @override
  Future<VpnStatus> connect({required bool killSwitch}) async {
    lastKill = killSwitch;
    return now = VpnStatus(
      state: 'on',
      dns: 'tunnel only',
      ipv6: 'blocked',
      connectedFor: 5,
      bill: billNext ? const VpnBill(rate: 1000000000, state: 'ok', bytesLeft: 10200547328, credit: true, rateChanged: false) : null,
    );
  }

  @override
  Future<VpnStatus> disconnect() async => now = const VpnStatus();
  @override
  Future<void> quit() async => quits++;
  final renewed = <String>[];
  bool takeRenew = true;
  Duration renewDelay = Duration.zero;
  @override
  Future<bool> renew(String pairingCode) async {
    renewed.add(pairingCode);
    await Future<void>.delayed(renewDelay);
    if (!takeRenew) return false;
    code = pairingCode;
    return true;
  }
}

/// Waits, in real time, until [done] holds (a loaded machine is slow), up to 10 s.
Future<void> until(bool Function() done) async {
  final end = DateTime.now().add(const Duration(seconds: 10));
  while (!done() && DateTime.now().isBefore(end)) {
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
}

void main() {
  group('copy', () {
    test('status from the engine, unknown states refused', () {
      final s = VpnStatus.fromJson({'state': 'on', 'dns': 'tunnel only', 'ipv6': 'blocked', 'connectedFor': 70});
      expect(s.connected, isTrue);
      expect(statusLine(s), 'Exit: ShearVPN · connected 1m');
      expect(leakPosture(s).headline, 'Leak risk: Minimal (this session)');
      expect(VpnStatus.fromJson({'state': 'pwned'}).state, 'error');
    });

    test('a lost link is never shown as connected or as off', () {
      const lost = VpnStatus(state: 'lost', killSwitch: true);
      expect(lost.wanted, isTrue);
      expect(connectButtonLabel(lost), 'Disconnect');
      expect(statusCardTitle(lost), contains('blocked'));
      expect(leakPosture(lost).capture, isFalse);
    });

    test('partial posture when DNS is not confirmed', () {
      expect(leakPosture(const VpnStatus(state: 'on', ipv6: 'blocked')).headline, 'Leak risk: Partial');
    });

    test('log lines follow state changes only', () {
      expect(logLineFor(const VpnStatus(), const VpnStatus()), isNull);
      expect(logLineFor(const VpnStatus(), const VpnStatus(state: 'on')), contains('ShearVPN'));
      expect(logLineFor(VpnStatus.unknown, const VpnStatus()), isNull);
    });
  });

  group('pairing code', () {
    test('24 characters from the alphabet, in groups of four', () {
      final c = newPairingCode(Random(1));
      expect(RegExp(r'^([A-HJ-NP-Z2-9]{4}-){5}[A-HJ-NP-Z2-9]{4}$').hasMatch(c), isTrue);
      expect(pairingCodeValid(c), isTrue);
      expect(pairingCodeValid('ABCD'), isFalse);
      expect(pairingCodeValid('${c.substring(0, 28)}0'), isFalse);
    });

    test('through a renew and its putting back, the two files never hold fewer than both codes', () async {
      final dir = await Directory.systemTemp.createTemp('spv-store-');
      addTearDown(() => dir.delete(recursive: true));
      final store = AppStore(dir);
      final old = await store.pairingCode();
      final c = newPairingCode();
      final states = <Set<String>>[];
      Set<String> held() => {
            store.pairingFile.readAsStringSync().trim(),
            if (store.previousFile.existsSync()) ...store.previousFile.readAsStringSync().split('\n').map((l) => l.trim()).where((l) => l.isNotEmpty),
          };
      store.debugAfterWrite = () => states.add(held());
      await store.beginRenew(old, c);
      await store.putBack(old, c); // not taken, or not told
      final since = states.indexWhere((st) => st.contains(c)); // from when the engine may take c
      expect(since, greaterThanOrEqualTo(0));
      expect(states.first, {old}, reason: 'the old code is kept before the new one is written');
      for (final st in states.skip(since)) {
        expect(st.containsAll({old, c}), isTrue, reason: 'a crash at any write leaves both codes on disk: $st');
      }
      expect(store.pairingFile.readAsStringSync().trim(), old);
      expect(await store.previousCodes(), [c]);
      expect(store.pairingFile.parent.listSync().where((f) => f.path.endsWith('.new')), isEmpty, reason: 'written atomically');
    });

    test('two renews in a row that the engine never confirmed keep every code on disk', () async {
      final dir = await Directory.systemTemp.createTemp('spv-store-');
      addTearDown(() => dir.delete(recursive: true));
      final store = AppStore(dir);
      final old = await store.pairingCode();
      final c1 = newPairingCode();
      final c2 = newPairingCode();
      final states = <Set<String>>[];
      Set<String> held() => {
            store.pairingFile.readAsStringSync().trim(),
            if (store.previousFile.existsSync()) ...store.previousFile.readAsStringSync().split('\n').map((l) => l.trim()).where((l) => l.isNotEmpty),
          };
      await store.beginRenew(old, c1);
      await store.putBack(old, c1); // not told: the engine may hold c1
      store.debugAfterWrite = () => states.add(held());
      // "Try again": refused while c1 is unproved, so no list of kept codes ever grows
      await expectLater(store.beginRenew(old, c2), throwsA(isA<StateError>()));
      expect(states, isEmpty, reason: 'nothing written');
      expect(store.pairingFile.readAsStringSync().trim(), old);
      expect(await store.previousCodes(), [c1]);
    });

    test('kept once, renewed on request', () async {
      final dir = await Directory.systemTemp.createTemp('spv-store-');
      addTearDown(() => dir.delete(recursive: true));
      final store = AppStore(dir);
      final a = await store.pairingCode();
      expect(await store.pairingCode(), a);
      final b = await store.pairingCode(renew: true);
      expect(b, isNot(a));
      expect(await store.pairingCode(), b);
      await store.saveSettings(const AppSettings(killSwitch: true, dark: false));
      final s = await store.loadSettings();
      expect((s.killSwitch, s.dark), (true, false));
    });
  });

  group('pay per use', () {
    test('the bill is read from the status, and a status without one has none', () {
      final s = VpnStatus.fromJson({
        'state': 'on',
        'billing': {'rate': 1000000000, 'payCode': 'she1x', 'minConf': 9, 'grace': 1, 'state': 'ok', 'bytesLeft': 10200547328, 'credit': true, 'rateChanged': false},
      });
      expect(s.bill!.rate, 1000000000);
      expect(VpnStatus.fromJson({'state': 'on'}).bill, isNull);
      expect(VpnStatus.fromJson({'state': 'on', 'billing': {'rate': -1}}).bill, isNull);
    });

    test('the card says the rate, the GiB left, and what to do in Continuum', () {
      const ok = VpnBill(rate: 1000000000, state: 'ok', bytesLeft: 10200547328, credit: true, rateChanged: false);
      expect(billRate(ok), 'Rate: 0.01 SHE per GiB, set by the ShearVPN node');
      expect(billLeft(ok), 'Credit left: 9.5 GiB');
      expect(billNote(ok), isNull);
      expect(billNote(const VpnBill(rate: 1000000000, state: 'none', bytesLeft: 0, credit: false, rateChanged: false)), kBillNoCredit);
      expect(billNote(const VpnBill(rate: 1000000000, state: 'empty', bytesLeft: 0, credit: true, rateChanged: false)), kBillEmpty);
      expect(billNote(const VpnBill(rate: 2000000000, state: 'ok', bytesLeft: 5, credit: true, rateChanged: true)), kBillRateRose);
    });

    test('a credit near the top of the int range is shown, not wrapped round', () {
      const big = VpnBill(rate: 1000000000, state: 'ok', bytesLeft: 0x7fffffffffffffff, credit: true, rateChanged: false);
      expect(billLeft(big), 'Credit left: 8589934591.9 GiB');
    });

    test('until the node has answered for the credit, the bill says so and nothing else', () {
      final b = VpnBill.fromJson({'rate': 1000000000, 'state': 'none', 'bytesLeft': 0, 'credit': true, 'known': false, 'rateChanged': false})!;
      expect(billLeft(b), kBillChecking);
      expect(billNote(b), isNull, reason: 'not "no credit yet": it may well have some');
      final k = VpnBill.fromJson({'rate': 1000000000, 'state': 'ok', 'bytesLeft': 1 << 30, 'credit': true, 'known': true, 'rateChanged': false})!;
      expect(billLeft(k), 'Credit left: 1.0 GiB');
      final s = VpnStatus.fromJson({
        'state': 'on',
        'billing': {'rate': 1000000000, 'payCode': 'she1x', 'minConf': 9, 'grace': 1, 'state': 'ok', 'bytesLeft': 1.8446744073709552e19, 'credit': true, 'rateChanged': false},
      });
      expect(s.bill!.bytesLeft, 0x7fffffffffffffff);
    });
  });

  group('screen', () {
    late Directory dir;
    setUp(() async => dir = await Directory.systemTemp.createTemp('spv-ui-'));
    tearDown(() => dir.delete(recursive: true));

    Future<FakeBackend> pump(WidgetTester t, {Duration startDelay = Duration.zero}) async {
      final b = FakeBackend(startDelay: startDelay);
      await t.runAsync(() async {
        await t.pumpWidget(ShearPrivacyVpnApp(backend: b, store: AppStore(dir)));
        // Ready when the engine has its pairing code and the first status is read: a
        // wait for that, not for a fixed time (a loaded machine is slower than 300 ms).
        final end = DateTime.now().add(const Duration(seconds: 10));
        while ((b.code == null || b.statusCalls == 0) && DateTime.now().isBefore(end)) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      });
      await t.pump();
      return b;
    }

    testWidgets('while connected the card shows the rate and the GiB left; the app never pays', (t) async {
      final b = await pump(t);
      expect(find.byKey(const Key('billing_card')), findsNothing); // no bill while off
      b.billNext = true;
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('connect_button')));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await t.pump();
      expect(find.byKey(const Key('billing_card')), findsOneWidget);
      expect(find.text('Rate: 0.01 SHE per GiB, set by the ShearVPN node'), findsOneWidget);
      expect(find.text('Credit left: 9.5 GiB'), findsOneWidget);
      // Only Continuum pays: the card has no button.
      expect(find.descendant(of: find.byKey(const Key('billing_card')), matching: find.byType(ButtonStyleButton)), findsNothing);
    });

    testWidgets('a renew asked before the start has proved the code is not made', (t) async {
      final b = FakeBackend(startDelay: const Duration(seconds: 2));
      final store = AppStore(dir);
      await t.runAsync(() async {
        await t.pumpWidget(ShearPrivacyVpnApp(backend: b, store: store));
        await until(() => store.pairingFile.existsSync()); // the code is read; the start runs
        await Future<void>.delayed(const Duration(milliseconds: 50));
      });
      await t.pump();
      await t.tap(find.byKey(const Key('main_settings_button')));
      for (var i = 0; i < 10; i++) {
        await t.pump(const Duration(milliseconds: 100)); // the sheet slides up
      }
      await t.ensureVisible(find.byKey(const Key('settings_pairing_show')));
      await t.pump();
      await t.tap(find.byKey(const Key('settings_pairing_show')));
      await t.pump();
      await t.ensureVisible(find.byKey(const Key('settings_pairing_renew')));
      await t.pump();
      final before = store.pairingFile.readAsStringSync().trim();
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('settings_pairing_renew')));
        await Future<void>.delayed(const Duration(milliseconds: 200));
      });
      expect(b.renewed, isEmpty);
      expect(store.pairingFile.readAsStringSync().trim(), before);
      expect(store.previousFile.existsSync(), isFalse, reason: 'nothing for the start to forget mid-renew');
      await t.runAsync(() async => until(() => b.code != null));
    });

    testWidgets('a slow engine start still comes up ready', (t) async {
      final b = await pump(t, startDelay: const Duration(milliseconds: 800));
      expect(b.code, isNotNull);
      expect(find.text('Disconnected'), findsOneWidget);
    });

    testWidgets('connect and disconnect, ShearVPN only, no logs badge', (t) async {
      final b = await pump(t);
      expect(b.code, isNotNull);
      expect(find.text('Disconnected'), findsOneWidget);
      expect(find.text('No logs'), findsOneWidget);
      expect(find.byKey(const Key('country_select')), findsOneWidget);
      expect(find.descendant(of: find.byKey(const Key('country_select')), matching: find.text('ShearVPN')), findsOneWidget);
      expect(find.text('Exit'), findsOneWidget);
      expect(find.text('Country'), findsNothing); // country selection comes with more nodes
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('connect_button')));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await t.pump();
      expect(b.lastKill, isFalse);
      expect(find.text('Connected — VPN active; IPv6 ISP path blocked'), findsOneWidget);
      expect(find.byKey(const Key('home_leak_posture_headline')), findsOneWidget);
      expect(find.text('Disconnect'), findsOneWidget);
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('connect_button')));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await t.pump();
      expect(find.text('Disconnected'), findsOneWidget);
    });

    testWidgets('the pairing code is hidden until shown', (t) async {
      final b = await pump(t);
      await t.tap(find.byKey(const Key('main_settings_button')));
      await t.pumpAndSettle();
      final codeText = find.byKey(const Key('settings_pairing_code'));
      expect(t.widget<SelectableText>(codeText).data, isNot(b.code));
      await t.tap(find.byKey(const Key('settings_pairing_show')));
      await t.pump();
      expect(t.widget<SelectableText>(codeText).data, b.code);
      await t.tap(find.byKey(const Key('settings_pairing_show')));
      await t.pump();
      expect(t.widget<SelectableText>(codeText).data, isNot(b.code));
    });

    testWidgets('a start is told the codes kept beside the file, and forgets them once the file\'s code is proved', (t) async {
      const fileCode = 'BCDEFGHJKLMNPQRSTUVWXYZ2';
      const prev = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
      final store = AppStore(dir);
      store.pairingFile.writeAsStringSync('$fileCode\n'); // the app ended mid-renew
      store.previousFile.writeAsStringSync('$prev\n');
      final b = await pump(t);
      await t.runAsync(() async {
        await until(() => !store.previousFile.existsSync());
        await Future<void>.delayed(const Duration(milliseconds: 150)); // the write's handle is closed
      });
      expect(b.startPrevious, [prev], reason: 'the start is told the code before');
      expect(store.pairingFile.readAsStringSync().trim(), fileCode, reason: 'the file\'s code is the one the engine proved');
      expect(store.previousFile.existsSync(), isFalse, reason: 'forgotten once proved');
    });

    testWidgets('a new pairing code goes to the running engine and leaves the tunnel up', (t) async {
      final b = await pump(t);
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('connect_button')));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await t.pump();
      final before = b.code;
      await t.tap(find.byKey(const Key('main_settings_button')));
      await t.pumpAndSettle();
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('settings_pairing_renew')));
        await t.tap(find.byKey(const Key('settings_pairing_renew'))); // a double tap: one new code
        await until(() => b.code != before);
      });
      await t.pump();
      expect(b.renewed, hasLength(1));
      expect(b.renewed.single, isNot(before));
      expect(b.quits, 0, reason: 'the engine is not stopped');
      expect(b.now.state, 'on', reason: 'the tunnel is not touched');
      expect(AppStore(dir).pairingFile.readAsStringSync().trim(), b.code, reason: 'the file holds the code the engine took');
      await t.runAsync(() async => until(() => !AppStore(dir).previousFile.existsSync()));
      expect(AppStore(dir).previousFile.existsSync(), isFalse, reason: 'the old code is forgotten once the new one is proved');
    });

    testWidgets('a new code the engine does not take leaves the old one working, and restarts nothing', (t) async {
      final b = await pump(t);
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('connect_button')));
        await Future<void>.delayed(const Duration(milliseconds: 100));
      });
      await t.pump();
      final before = b.code!;
      b.takeRenew = false;
      await t.tap(find.byKey(const Key('main_settings_button')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('settings_pairing_show')));
      await t.pump();
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('settings_pairing_renew')));
        await until(() => b.renewed.isNotEmpty);
        await Future<void>.delayed(const Duration(milliseconds: 50));
        final file = AppStore(dir).pairingFile;
        final prev = AppStore(dir).previousFile;
        String read(File f) {
          try {
            return f.readAsStringSync().trim();
          } catch (_) {
            return ''; // being renamed over (Windows sharing): look again
          }
        }

        // putBack's last write leaves only the new code beside the file
        await until(() => read(file) == before && read(prev) == b.renewed.single);
        await Future<void>.delayed(const Duration(milliseconds: 150)); // the write's handle is closed
      });
      expect(kRenewNotTaken, contains('Restart the app'), reason: 'a second renew waits for a restart, so the copy says so');
      await t.pump();
      expect(t.widget<SelectableText>(find.byKey(const Key('settings_pairing_code'))).data, before);
      expect(AppStore(dir).pairingFile.readAsStringSync().trim(), before, reason: 'the file is put back');
      expect(AppStore(dir).previousFile.readAsStringSync().trim(), b.renewed.single, reason: 'the next start tries the new one too');
      expect(b.quits, 0, reason: 'no restart, no prompt');
      expect(b.now.state, 'on');
      // A second renew while the first is unproved is refused, and says how to go on.
      await t.runAsync(() async {
        await t.tap(find.byKey(const Key('settings_pairing_renew')));
        await Future<void>.delayed(const Duration(milliseconds: 200));
      });
      await t.pump();
      expect(b.renewed, hasLength(1), reason: 'the engine is never sent a third code');
      expect(AppStore(dir).previousFile.readAsStringSync().trim(), b.renewed.single);
      expect(t.widget<SelectableText>(find.byKey(const Key('settings_pairing_code'))).data, before);
    });

        testWidgets('the kill switch asks first', (t) async {
      await pump(t);
      await t.tap(find.byKey(const Key('main_settings_button')));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('settings_kill_switch')));
      await t.pumpAndSettle();
      expect(find.text('Turn on the kill switch?'), findsOneWidget);
      await t.tap(find.text('Cancel'));
      await t.pumpAndSettle();
      expect(t.widget<SwitchListTile>(find.byKey(const Key('settings_kill_switch'))).value, isFalse);
    });
  });
}
