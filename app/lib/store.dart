// The only things this app keeps: its settings and the pairing code.
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:path_provider/path_provider.dart';

import 'vpn_copy.dart';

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
    if (!Platform.isWindows) {
      // This user's only: no other account opens a code file, even while it is being written.
      await Process.run('chmod', ['700', dir.path]);
    }
    return AppStore(dir);
  }

  File get _settings => File('${dir.path}${Platform.pathSeparator}settings.json');
  File get pairingFile => File('${dir.path}${Platform.pathSeparator}pairing-code');

  /// The other codes while a new one is not yet proved taken (one per line): the engine may
  /// hold any of them, so the next start tries them too. Gone once the engine proves the
  /// file's code. The file and this one together never hold fewer than both codes of a renew.
  File get previousFile => File('${dir.path}${Platform.pathSeparator}pairing-code.prev');

  /// Tests only: runs after every write of the two code files.
  void Function()? debugAfterWrite;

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
    await keepPairingCode(c);
    return c;
  }

  /// Keeps [c] as this device's pairing code. The engine takes a new code only when this
  /// file holds it, so the app always knows which code its engine holds.
  Future<void> keepPairingCode(String c) => _keep(pairingFile, '$c\n');

  Future<void> keepPreviousCodes(List<String> codes) => _keep(previousFile, codes.map((c) => '$c\n').join());

  Future<List<String>> previousCodes() async {
    try {
      return [
        for (final l in (await previousFile.readAsString()).split('\n'))
          if (pairingCodeValid(l.trim())) l.trim(),
      ];
    } catch (_) {
      return const [];
    }
  }

  /// Before a renew: the old code is kept beside the file, then the file takes the new one.
  /// Refused while a code from a renew before is still unproved (kept beside the file, or the
  /// file cannot be read): the engine may hold that one, and a start proves which it holds. So
  /// at most two codes are ever on disk.
  Future<void> beginRenew(String old, String c) async {
    if (await previousFile.exists()) throw StateError(kRenewRestartFirst);
    await keepPreviousCodes([old]);
    await keepPairingCode(c);
  }

  /// A renew not taken, or not told: the file holds the old code again, and the new one is
  /// kept beside it for the next start. Both codes are on disk after every write.
  Future<void> putBack(String old, String c) async {
    await keepPreviousCodes([c, old]);
    await keepPairingCode(old);
    await keepPreviousCodes([c]);
  }

  Future<void> forgetPreviousCode() async {
    try {
      await previousFile.delete();
    } on PathNotFoundException catch (_) {}
  }

  /// Written whole or not at all: a new file beside it, then renamed over it.
  Future<void> _keep(File f, String content) async {
    final tmp = File('${f.path}.new');
    if (!Platform.isWindows) {
      // Made for this user only before the code is in it.
      await tmp.writeAsString('');
      await Process.run('chmod', ['600', tmp.path]);
    }
    await tmp.writeAsString(content, flush: true);
    await tmp.rename(f.path);
    debugAfterWrite?.call();
  }
}
