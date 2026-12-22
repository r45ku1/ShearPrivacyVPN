// Shear Privacy VPN: the Restore Privacy app's screen, one exit (ShearVPN), nothing kept.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'backend.dart';
import 'store.dart';
import 'theme.dart';
import 'vpn_copy.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(ShearPrivacyVpnApp(backend: platformBackend()));
}

class ShearPrivacyVpnApp extends StatefulWidget {
  const ShearPrivacyVpnApp({super.key, required this.backend, this.store});
  final VpnBackend backend;
  final AppStore? store;

  @override
  State<ShearPrivacyVpnApp> createState() => _ShearPrivacyVpnAppState();
}

class _ShearPrivacyVpnAppState extends State<ShearPrivacyVpnApp> {
  bool _dark = true;

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: kAppTitle,
        debugShowCheckedModeBanner: false,
        theme: buildTheme(dark: false),
        darkTheme: buildTheme(dark: true),
        themeMode: _dark ? ThemeMode.dark : ThemeMode.light,
        home: TunnelHome(
          backend: widget.backend,
          store: widget.store,
          onAppearance: (dark) => setState(() => _dark = dark),
        ),
      );
}

class TunnelHome extends StatefulWidget {
  const TunnelHome({super.key, required this.backend, this.store, required this.onAppearance});
  final VpnBackend backend;
  final AppStore? store;
  final ValueChanged<bool> onAppearance;

  @override
  State<TunnelHome> createState() => _TunnelHomeState();
}

class _TunnelHomeState extends State<TunnelHome> {
  VpnStatus _status = VpnStatus.unknown;
  AppSettings _settings = const AppSettings();
  AppStore? _store;
  String? _code;
  bool _busy = false;
  bool _renewing = false;
  bool _ready = false;
  String? _startError;
  Timer? _poll;
  final List<String> _log = []; // memory only, gone when the app closes
  final _logScroll = ScrollController();

  @override
  void initState() {
    super.initState();
    unawaited(_boot());
  }

  @override
  void dispose() {
    _poll?.cancel();
    _logScroll.dispose();
    super.dispose();
  }

  void _append(String line) {
    if (!mounted) return; // a call that ends after the screen closed says nothing
    final t = TimeOfDay.now();
    setState(() {
      _log.add('${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}  $line');
      if (_log.length > 200) _log.removeAt(0);
    });
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_logScroll.hasClients) _logScroll.jumpTo(_logScroll.position.maxScrollExtent);
    });
  }

  Future<void> _boot() async {
    try {
      final store = _store = widget.store ?? await AppStore.open();
      _settings = await store.loadSettings();
      widget.onAppearance(_settings.dark);
      _code = await store.pairingCode();
      await widget.backend.start(_code!, store.pairingFile.path, previous: await store.previousCodes());
      await store.forgetPreviousCode(); // the engine proved the file's code
      _ready = true;
      _append('Ready. $kPrivacyMessage');
      final b = widget.backend;
      if (b is AndroidBackend && b.linkNote != null) _append(b.linkNote!);
      if (b is DesktopBackend && b.startNote != null) _append(b.startNote!);
      await _refresh();
      _poll = Timer.periodic(const Duration(seconds: 1), (_) => unawaited(_refresh()));
    } catch (e) {
      if (!mounted) return;
      setState(() => _startError = e is StateError ? e.message : 'The tunnel engine could not start.');
    }
  }

  Future<void> _refresh() async {
    VpnStatus next;
    try {
      next = await widget.backend.status();
    } catch (_) {
      return;
    }
    if (!mounted) return;
    final line = logLineFor(_status, next);
    setState(() => _status = next);
    if (line != null) _append(line);
    final b = widget.backend;
    if (b is AndroidBackend && b.linkNote != null) {
      // The wallet link's port was taken at start: say so once it listens after all.
      try {
        if (await b.linkListening()) {
          b.linkNote = null;
          _append(kLinkListening);
        }
      } catch (_) {}
    }
  }

  Future<void> _onToggle() async {
    if (_busy || !_ready) return;
    setState(() => _busy = true);
    try {
      final next = _status.wanted
          ? await widget.backend.disconnect()
          : await widget.backend.connect(killSwitch: _settings.killSwitch);
      final line = logLineFor(_status, next);
      setState(() => _status = next);
      if (line != null) _append(line);
    } catch (_) {
      _append('The tunnel engine did not answer.');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _onQuit() async {
    setState(() => _busy = true);
    _poll?.cancel();
    await widget.backend.quit();
    await SystemNavigator.pop();
  }

  Future<void> _openSettings() async {
    final store = _store;
    if (store == null) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      builder: (_) => SettingsSheet(
        settings: _settings,
        code: _code ?? '',
        onChanged: (s) async {
          setState(() => _settings = s);
          widget.onAppearance(s.dark);
          await store.saveSettings(s);
        },
        onRenewCode: () async {
          final old = _code ?? '';
          // One new code at a time, and only once the start has proved the file's code (it
          // forgets the codes kept beside the file as it does).
          if (_renewing || old.isEmpty || !_ready) return old;
          _renewing = true;
          try {
            if (await store.previousFile.exists()) {
              _append(kRenewRestartFirst); // a code from the renew before is still unproved
              return old;
            }
            final c = newPairingCode();
            // Kept first: the engine takes a new code only when the app's file holds it. The old
            // one is kept too until the engine proves which it holds.
            await store.beginRenew(old, c);
            bool took;
            try {
              took = await widget.backend.renew(c); // the tunnel stays as it is
            } catch (_) {
              took = false;
            }
            if (!took) {
              // The engine kept the old code (or could not be told: the next start tries the new
              // one too): the old one still works, and nothing is restarted.
              await store.putBack(old, c);
              _append(kRenewNotTaken);
              return old;
            }
            await store.forgetPreviousCode();
            if (mounted) setState(() => _code = c);
            _append(kRenewed);
            return c;
          } catch (_) {
            _append(kRenewNotTaken);
            return _code ?? old;
          } finally {
            _renewing = false;
          }
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final s = _status;
    final btnColor = s.wanted ? secondaryOf(context) : primaryOf(context);
    final titleColor = s.connected
        ? secondaryOf(context)
        : (s.state == 'error' || s.state == 'lost')
            ? kStatusError
            : textOf(context);
    final posture = leakPosture(s);
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 8),
          child: LayoutBuilder(builder: (context, box) {
            final tight = box.maxHeight < 560;
            return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Expanded(
                child: SingleChildScrollView(
                  child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                    Row(children: [
                      ClipRRect(
                        borderRadius: BorderRadius.circular(12),
                        child: Image.asset('assets/logo.png', width: tight ? 36 : 48, height: tight ? 36 : 48,
                            errorBuilder: (_, _, _) => SizedBox(width: tight ? 36 : 48, height: tight ? 36 : 48)),
                      ),
                      const SizedBox(width: 12),
                      Expanded(
                        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                          Text(kAppTitle, style: TextStyle(color: primaryOf(context), fontWeight: FontWeight.bold, fontSize: 18)),
                          Text(kBannerTitle, style: TextStyle(color: mutedOf(context), fontSize: 12)),
                          const SizedBox(height: 2),
                          Text(kTagline, style: TextStyle(color: primaryOf(context), fontSize: 11, fontWeight: FontWeight.w600)),
                        ]),
                      ),
                      IconButton(
                        key: const Key('main_settings_button'),
                        tooltip: 'Settings',
                        onPressed: () => unawaited(_openSettings()),
                        icon: Icon(Icons.settings, color: primaryOf(context)),
                      ),
                    ]),
                    SizedBox(height: tight ? 8 : 14),
                    _panel(context, Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Row(children: [
                        Expanded(child: Text('VPN status', style: TextStyle(color: mutedOf(context), fontSize: 11))),
                        _chip(context, 'No logs'),
                      ]),
                      const SizedBox(height: 8),
                      Text(_startError == null ? statusCardTitle(s) : 'Not ready',
                          key: const Key('vpn_status_card_title'),
                          style: TextStyle(color: _startError == null ? titleColor : kStatusError, fontWeight: FontWeight.w700, fontSize: 17)),
                      const SizedBox(height: 4),
                      Text(_startError ?? statusLine(s),
                          key: const Key('vpn_status_line'), style: TextStyle(color: mutedOf(context), fontSize: 12)),
                    ])),
                    if (s.connected) ...[
                      SizedBox(height: tight ? 6 : 10),
                      _panel(
                        context,
                        Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                          Text(kLeakPostureTitle, style: TextStyle(color: mutedOf(context), fontSize: 11)),
                          const SizedBox(height: 4),
                          Text(posture.headline,
                              key: const Key('home_leak_posture_headline'),
                              style: TextStyle(color: textOf(context), fontWeight: FontWeight.w700, fontSize: 13)),
                          const SizedBox(height: 4),
                          Text(posture.detail, style: TextStyle(color: mutedOf(context), fontSize: 11)),
                          const SizedBox(height: 4),
                          Text(
                            'Capture: ${posture.capture ? "active" : "off"} · '
                            'IPv6: ${posture.ipv6Blocked ? "blocked" : "not confirmed"} · '
                            'DNS: ${posture.dnsTunnelOnly ? "tunnel only" : "not tunnel-only"}',
                            style: TextStyle(color: mutedOf(context), fontSize: 10),
                          ),
                        ]),
                      ),
                    ],
                    if (s.bill != null) ...[
                      SizedBox(height: tight ? 6 : 10),
                      _panel(
                        context,
                        Column(key: const Key('billing_card'), crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                          Text('Pay per use', style: TextStyle(color: mutedOf(context), fontSize: 11)),
                          const SizedBox(height: 4),
                          Text(billRate(s.bill!),
                              key: const Key('billing_rate'),
                              style: TextStyle(color: textOf(context), fontWeight: FontWeight.w700, fontSize: 13)),
                          Text(billLeft(s.bill!), key: const Key('billing_left'), style: TextStyle(color: textOf(context), fontSize: 12)),
                          if (billNote(s.bill!) != null) ...[
                            const SizedBox(height: 4),
                            Text(billNote(s.bill!)!, key: const Key('billing_note'), style: TextStyle(color: mutedOf(context), fontSize: 11)),
                          ],
                        ]),
                      ),
                    ],
                    SizedBox(height: tight ? 6 : 12),
                    Container(
                      height: tight ? 96 : 140,
                      decoration: _box(context),
                      padding: const EdgeInsets.all(10),
                      child: ListView.builder(
                        controller: _logScroll,
                        itemCount: _log.length,
                        itemBuilder: (_, i) =>
                            Text(_log[i], style: TextStyle(color: textOf(context), fontSize: 13, height: 1.35)),
                      ),
                    ),
                    SizedBox(height: tight ? 8 : 14),
                    Text('Exit', style: TextStyle(color: mutedOf(context), fontSize: 11, fontWeight: FontWeight.w600)),
                    const SizedBox(height: 4),
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 12),
                      decoration: _box(context),
                      child: DropdownButtonHideUnderline(
                        child: DropdownButton<String>(
                          key: const Key('country_select'),
                          isExpanded: true,
                          value: 'FI',
                          items: const [DropdownMenuItem(value: 'FI', child: Text(kExitLabel, style: TextStyle(fontSize: 15)))],
                          onChanged: (_) {},
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                  ]),
                ),
              ),
              SizedBox(
                height: tight ? 44 : 52,
                child: ElevatedButton(
                  key: const Key('connect_button'),
                  onPressed: _busy || !_ready ? null : () => unawaited(_onToggle()),
                  style: ElevatedButton.styleFrom(
                    backgroundColor: btnColor,
                    foregroundColor: Colors.white,
                    disabledBackgroundColor: btnColor.withValues(alpha: 0.5),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(kCornerRadius)),
                    textStyle: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                  ),
                  child: Text(_busy ? 'Please wait…' : connectButtonLabel(s)),
                ),
              ),
              const SizedBox(height: 8),
              Text(
                _settings.killSwitch
                    ? 'Kill switch is ON: if the tunnel drops, nothing leaves until it is back.'
                    : 'Manual Connect. Minimize keeps the VPN up; Quit disconnects and exits.',
                style: TextStyle(color: mutedOf(context), fontSize: 11),
              ),
              const SizedBox(height: 8),
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  key: const Key('main_quit_button'),
                  onPressed: _busy ? null : () => unawaited(_onQuit()),
                  icon: Icon(Icons.power_settings_new, size: 18, color: mutedOf(context)),
                  label: Text(kQuitLabel, style: TextStyle(fontSize: 14, fontWeight: FontWeight.w600, color: mutedOf(context))),
                ),
              ),
            ]);
          }),
        ),
      ),
    );
  }

  BoxDecoration _box(BuildContext c) => BoxDecoration(
      color: panelOf(c), borderRadius: BorderRadius.circular(kCornerRadius), border: Border.all(color: borderOf(c)));

  Widget _panel(BuildContext c, Widget child) =>
      Container(decoration: _box(c), padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14), child: child);

  Widget _chip(BuildContext c, String text) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(color: isDark(c) ? const Color(0xFF2A2650) : const Color(0xFFE8E6FF), borderRadius: BorderRadius.circular(8)),
        child: Text(text, style: TextStyle(color: primaryOf(c), fontSize: 11, fontWeight: FontWeight.w700)),
      );
}

class SettingsSheet extends StatefulWidget {
  const SettingsSheet({super.key, required this.settings, required this.code, required this.onChanged, required this.onRenewCode});
  final AppSettings settings;
  final String code;
  final Future<void> Function(AppSettings) onChanged;
  final Future<String> Function() onRenewCode;

  @override
  State<SettingsSheet> createState() => _SettingsSheetState();
}

class _SettingsSheetState extends State<SettingsSheet> {
  late AppSettings _s = widget.settings;
  late String _code = widget.code;
  bool _showCode = false;

  Future<void> _set(AppSettings s) async {
    setState(() => _s = s);
    await widget.onChanged(s);
  }

  Future<bool> _confirmKillSwitch() async =>
      await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: const Text('Turn on the kill switch?'),
          content: const Text(
              'If the tunnel drops, nothing leaves this device until it is back or you choose Disconnect. It takes effect at the next Connect.'),
          actions: [
            TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
            FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Turn on')),
          ],
        ),
      ) ??
      false;

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      child: Padding(
        padding: EdgeInsets.fromLTRB(16, 16, 16, 16 + MediaQuery.of(context).viewInsets.bottom),
        child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text('Settings', style: TextStyle(color: primaryOf(context), fontWeight: FontWeight.bold, fontSize: 18)),
          SwitchListTile(
            key: const Key('settings_kill_switch'),
            title: const Text('Kill switch'),
            subtitle: const Text('Off by default. Blocks all traffic if the tunnel drops.'),
            value: _s.killSwitch,
            onChanged: (v) async {
              if (v && !await _confirmKillSwitch()) return;
              await _set(_s.copyWith(killSwitch: v));
            },
          ),
          SwitchListTile(
            key: const Key('settings_dark'),
            title: const Text('Dark appearance'),
            value: _s.dark,
            onChanged: (v) => unawaited(_set(_s.copyWith(dark: v))),
          ),
          const Divider(),
          Text('Pairing code for Continuum', style: TextStyle(color: mutedOf(context), fontSize: 12, fontWeight: FontWeight.w600)),
          const SizedBox(height: 4),
          Text('Paste it into the Privacy VPN vortice so Continuum can show and control this tunnel. It works only on this device.',
              style: TextStyle(color: mutedOf(context), fontSize: 11)),
          const SizedBox(height: 6),
          Row(children: [
            Expanded(
              child: SelectableText(
                _showCode ? _code : '••••-••••-••••-••••-••••-••••',
                key: const Key('settings_pairing_code'),
                style: const TextStyle(fontFamily: 'monospace', fontSize: 15),
              ),
            ),
            IconButton(
              key: const Key('settings_pairing_show'),
              tooltip: _showCode ? 'Hide' : 'Show',
              icon: Icon(_showCode ? Icons.visibility_off : Icons.visibility),
              onPressed: () => setState(() => _showCode = !_showCode),
            ),
            IconButton(
              key: const Key('settings_pairing_copy'),
              tooltip: 'Copy',
              icon: const Icon(Icons.copy),
              onPressed: () => unawaited(Clipboard.setData(ClipboardData(text: _code))),
            ),
          ]),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              key: const Key('settings_pairing_renew'),
              onPressed: () async {
                final c = await widget.onRenewCode();
                if (mounted) setState(() => _code = c);
              },
              child: const Text('Make a new code'),
            ),
          ),
          const SizedBox(height: 8),
          Text(kPrivacyMessage, style: TextStyle(color: mutedOf(context), fontSize: 11)),
        ]),
      ),
    );
  }
}
