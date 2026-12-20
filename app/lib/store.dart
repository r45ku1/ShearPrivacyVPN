// The only things this app keeps: its settings and the pairing code.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:path_provider/path_provider.dart';

const String kCodeAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/// 24 characters (about 120 bits), shown in groups of four.
String newPairingCode([Random? rng]) {
  final r = rng ?? Random.secure();
  final raw = List.generate(24, (_) => kCodeAlphabet[r.nextInt(kCodeAlphabet.length)]).join();
  return [for (var i = 0; i < 24; i += 4) raw.substring(i, i + 4)].join('-');
}

bool pairingCodeValid(String code) {
  final n = code.toUpperCase().split('').where(kCodeAlphabet.contains).length;
  return n == 24 && code.replaceAll('-', '').length == 24;
}

class AppSettings {
  const AppSettings({this.killSwitch = false, this.dark = true});
  final bool killSwitch;
  final bool dark;

  AppSettings copyWith({bool? killSwitch, bool? dark}) =>
      AppSettings(killSwitch: killSwitch ?? this.killSwitch, dark: dark ?? this.dark);

  Map<String, Object?> toJson() => {'killSwitch': killSwitch, 'dark': dark};

  factory AppSettings.fromJson(Map<String, Object?> j) =>
      AppSettings(killSwitch: j['killSwitch'] == true, dark: j['dark'] != false);
}

class AppStore {
  AppStore(this.dir);
  final Directory dir;

  static Future<AppStore> open() async {
    final base = await getApplicationSupportDirectory();
    final dir = Directory('${base.path}${Platform.pathSeparator}shear-privacy-vpn');
    await dir.create(recursive: true);
    return AppStore(dir);
  }

  File get _settings => File('${dir.path}${Platform.pathSeparator}settings.json');
  File get pairingFile => File('${dir.path}${Platform.pathSeparator}pairing-code');

  Future<AppSettings> loadSettings() async {
    try {
      final j = jsonDecode(await _settings.readAsString());
      if (j is Map<String, Object?>) return AppSettings.fromJson(j);
    } catch (_) {}
    return const AppSettings();
  }

  Future<void> saveSettings(AppSettings s) => _settings.writeAsString(jsonEncode(s.toJson()));

  /// The pairing code, made once on this device. [renew] makes a new one (the vortice
  /// then needs the new code).
  Future<String> pairingCode({bool renew = false}) async {
    final f = pairingFile;
    if (!renew && await f.exists()) {
      final c = (await f.readAsString()).trim();
      if (pairingCodeValid(c)) return c;
    }
    final c = newPairingCode();
    await f.writeAsString('$c\n', flush: true);
    if (!Platform.isWindows) {
      await Process.run('chmod', ['600', f.path]);
    }
    return c;
  }
}
