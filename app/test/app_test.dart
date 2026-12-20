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

  @override
  Future<void> start(String pairingCode, String pairingFile) async {
    await Future<void>.delayed(startDelay);
    code = pairingCode;
  }

  @override
  Future<VpnStatus> status() async {
    statusCalls++;
    return now;
  }
  @override
  Future<VpnStatus> connect({required bool killSwitch}) async {
    lastKill = killSwitch;
    return now = const VpnStatus(state: 'on', dns: 'tunnel only', ipv6: 'blocked', connectedFor: 5);
  }

  @override
  Future<VpnStatus> disconnect() async => now = const VpnStatus();
  @override
  Future<void> quit() async => quits++;
}

void main() {
  group('copy', () {
    test('status from the engine, unknown states refused', () {
      final s = VpnStatus.fromJson({'state': 'on', 'dns': 'tunnel only', 'ipv6': 'blocked', 'connectedFor': 70});
      expect(s.connected, isTrue);
      expect(statusLine(s), 'Exit: Finland · connected 1m');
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
      expect(logLineFor(const VpnStatus(), const VpnStatus(state: 'on')), contains('Finland'));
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

    testWidgets('a slow engine start still comes up ready', (t) async {
      final b = await pump(t, startDelay: const Duration(milliseconds: 800));
      expect(b.code, isNotNull);
      expect(find.text('Disconnected'), findsOneWidget);
    });

    testWidgets('connect and disconnect, Finland only, no logs badge', (t) async {
      final b = await pump(t);
      expect(b.code, isNotNull);
      expect(find.text('Disconnected'), findsOneWidget);
      expect(find.text('No logs'), findsOneWidget);
      expect(find.byKey(const Key('country_select')), findsOneWidget);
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
