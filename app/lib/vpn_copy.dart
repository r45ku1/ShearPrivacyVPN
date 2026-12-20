// What the app says, and the status it is built from. Copy and layout follow the
// Restore Privacy app (Raskul), with one country: Finland.

const String kAppTitle = 'Shear Privacy VPN';
const String kBannerTitle = 'Shear Privacy VPN — Virtual Private Network';
const String kTagline = 'Private VPN · one tap Connect · nothing kept';
const String kPrivacyMessage =
    'No account, no login, no logs. The node keeps nothing about you, and this app keeps only its settings and pairing code.';
const String kQuitLabel = 'Quit';
const String kLeakPostureTitle = 'Leak posture';
const String kCountryFinland = 'Finland';

/// The engine's status (docs/PROTOCOL.md, control API).
class VpnStatus {
  const VpnStatus({
    this.state = 'off',
    this.country = 'FI',
    this.label = kCountryFinland,
    this.killSwitch = false,
    this.connectedFor = 0,
    this.error,
    this.dns = 'off',
    this.ipv6 = 'off',
  });

  final String state; // off, connecting, on, lost, error
  final String country;
  final String label;
  final bool killSwitch;
  final int connectedFor;
  final String? error;
  final String dns;
  final String ipv6;

  static const unknown = VpnStatus(state: 'unknown');

  bool get connected => state == 'on';
  bool get busy => state == 'connecting';
  bool get wanted => state == 'on' || state == 'connecting' || state == 'lost';

  factory VpnStatus.fromJson(Map<Object?, Object?> j) {
    String s(Object? v, String d) => v is String ? v : d;
    const states = {'off', 'connecting', 'on', 'lost', 'error'};
    final state = s(j['state'], 'error');
    return VpnStatus(
      state: states.contains(state) ? state : 'error',
      country: s(j['country'], 'FI'),
      label: s(j['label'], kCountryFinland),
      killSwitch: j['killSwitch'] == true,
      connectedFor: j['connectedFor'] is int ? j['connectedFor'] as int : 0,
      error: j['error'] is String ? j['error'] as String : null,
      dns: s(j['dns'], 'off'),
      ipv6: s(j['ipv6'], 'off'),
    );
  }
}

String connectButtonLabel(VpnStatus s) => s.wanted ? 'Disconnect' : 'Connect';

String statusCardTitle(VpnStatus s) {
  switch (s.state) {
    case 'on':
      return 'Connected — VPN active; IPv6 ISP path blocked';
    case 'connecting':
      return 'Connecting…';
    case 'lost':
      return s.killSwitch
          ? 'Reconnecting — traffic is blocked until the tunnel is back'
          : 'Reconnecting — traffic waits for the tunnel';
    case 'error':
      return 'Not connected';
    case 'unknown':
      return 'Starting…';
  }
  return 'Disconnected';
}

String statusLine(VpnStatus s) {
  switch (s.state) {
    case 'on':
      return 'Exit: ${s.label} · connected ${_duration(s.connectedFor)}';
    case 'connecting':
      return 'Reaching the ${s.label} node…';
    case 'lost':
      return 'The link to ${s.label} went quiet. Trying again.';
    case 'error':
      return s.error ?? 'Could not connect. Nothing was changed.';
    case 'unknown':
      return 'Starting the tunnel engine…';
  }
  return 'Choose Connect to send your traffic through ${s.label}.';
}

String _duration(int seconds) {
  if (seconds < 60) return '${seconds}s';
  final m = seconds ~/ 60;
  if (m < 60) return '${m}m';
  return '${m ~/ 60}h ${m % 60}m';
}

class LeakPosture {
  const LeakPosture(this.headline, this.detail, {required this.capture, required this.dnsTunnelOnly, required this.ipv6Blocked});
  final String headline;
  final String detail;
  final bool capture;
  final bool dnsTunnelOnly;
  final bool ipv6Blocked;
}

LeakPosture leakPosture(VpnStatus s) {
  final dns = s.dns == 'tunnel only';
  final v6 = s.ipv6 == 'blocked';
  if (!s.connected) {
    return LeakPosture('Leak risk: Unprotected', 'The tunnel is not up: your traffic uses your own connection.',
        capture: false, dnsTunnelOnly: dns, ipv6Blocked: v6);
  }
  if (dns && v6) {
    return LeakPosture('Leak risk: Minimal (this session)',
        'All IPv4 goes through the tunnel, DNS goes only to the node, and IPv6 cannot leave.',
        capture: true, dnsTunnelOnly: true, ipv6Blocked: true);
  }
  return LeakPosture('Leak risk: Partial', 'The tunnel is up, but DNS or IPv6 is not confirmed blocked.',
      capture: true, dnsTunnelOnly: dns, ipv6Blocked: v6);
}

/// One line for the session log shown on screen. The log lives in memory only.
String? logLineFor(VpnStatus before, VpnStatus after) {
  if (before.state == after.state) return null;
  switch (after.state) {
    case 'connecting':
      return 'Connecting to ${after.label}…';
    case 'on':
      return 'Connected through ${after.label}. DNS: tunnel only. IPv6: blocked.';
    case 'lost':
      return 'Link lost. Retrying; nothing leaves outside the tunnel.';
    case 'off':
      return before.state == 'unknown' ? null : 'Disconnected. Your network is as it was.';
    case 'error':
      return after.error ?? 'Could not connect.';
  }
  return null;
}
