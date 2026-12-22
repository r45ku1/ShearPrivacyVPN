// Control API v2 (docs/PROTOCOL.md): what the app computes from the pairing code. The code
// never crosses the socket: each call is signed with a key made from it, each answer must
// carry a proof made with the same key, and bearer fields are sealed with it.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

const String kCodeAlphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

String normaliseCode(String code) => code.toUpperCase().split('').where(kCodeAlphabet.contains).join();

String hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List unhex(String s) {
  if (!RegExp(r'^(?:[0-9a-f]{2})*$').hasMatch(s)) throw const FormatException('hex');
  return Uint8List.fromList([for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);
}

Uint8List controlKey(String code) =>
    Uint8List.fromList(Hmac(sha256, ascii.encode(normaliseCode(code))).convert(ascii.encode('spv control v2')).bytes);

List<int> _mac(List<int> key, List<List<int>> parts) {
  final out = <int>[];
  for (var i = 0; i < parts.length; i++) {
    if (i > 0) out.add(10);
    out.addAll(parts[i]);
  }
  return Hmac(sha256, key).convert(out).bytes;
}

String authHeader(List<int> key, String method, String path, int t, List<int> n, List<int> body) {
  final ts = '$t', ns = hex(n);
  final m = _mac(key, [ascii.encode('req'), ascii.encode(method), ascii.encode(path), ascii.encode(ts), ascii.encode(ns), body]);
  return '$ts.$ns.${hex(m)}';
}

String responseProof(List<int> key, String n, int status, List<int> body) =>
    hex(_mac(key, [ascii.encode('res'), ascii.encode(n), ascii.encode('$status'), body]));

List<int> _stream(List<int> key, String label, String n, int len) {
  final out = <int>[];
  for (var i = 0; out.length < len; i++) {
    out.addAll(_mac(key, [ascii.encode('seal'), ascii.encode(label), ascii.encode(n), ascii.encode('$i')]));
  }
  return out.sublist(0, len);
}

String seal(List<int> key, String label, String n, List<int> field) {
  final s = _stream(key, label, n, field.length);
  return hex([for (var i = 0; i < field.length; i++) field[i] ^ s[i]]);
}

/// Equal in time that does not depend on where they differ.
bool sameText(String a, String b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return d == 0;
}

Uint8List newNonce() {
  final r = Random.secure();
  return Uint8List.fromList(List<int>.generate(16, (_) => r.nextInt(256)));
}
