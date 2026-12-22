// What the app says, and the status it is built from. Copy and layout follow the
// Restore Privacy app (Raskul), with one exit: ShearVPN.

const String kAppTitle = 'Shear Privacy VPN';
const String kBannerTitle = 'Shear Privacy VPN — Virtual Private Network';
const String kTagline = 'Private VPN · one tap Connect · nothing kept';
const String kPrivacyMessage =
    'No account, no login, no logs. The node keeps nothing about you, and this app keeps only its settings and pairing code.';
const String kQuitLabel = 'Quit';
const String kLeakPostureTitle = 'Leak posture';
const String kExitLabel = 'ShearVPN';

/// The engine's status (docs/PROTOCOL.md, control API).
class VpnStatus {
  const VpnStatus({
    this.state = 'off',
    this.country = 'FI',
    this.label = kExitLabel,
    this.killSwitch = false,
    this.connectedFor = 0,
    this.error,
    this.dns = 'off',
    this.ipv6 = 'off',
    this.bill,
  });

  final String state; // off, connecting, on, lost, error
  final String country;
  final String label;
  final bool killSwitch;
  final int connectedFor;
  final String? error;
  final String dns;
  final String ipv6;

  /// The node's bill; null for a node that does not bill.
  final VpnBill? bill;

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
      label: s(j['label'], kExitLabel),
      killSwitch: j['killSwitch'] == true,
      connectedFor: j['connectedFor'] is int ? j['connectedFor'] as int : 0,
      error: j['error'] is String ? j['error'] as String : null,
      dns: s(j['dns'], 'off'),
      ipv6: s(j['ipv6'], 'off'),
      bill: VpnBill.fromJson(j['billing']),
    );
  }
}

/// What the node bills, as the engine reports it. The app shows it and never pays: the
/// Privacy VPN vortice in Continuum pays from Spendable, within the user's cap.
class VpnBill {
  const VpnBill({required this.rate, required this.state, required this.bytesLeft, required this.credit, required this.rateChanged, this.known = true});

  final int rate; // rho per GiB
  final String state; // none, ok, empty (pending only answers a receipt)
  final int bytesLeft;
  final bool credit;
  final bool rateChanged;
  final bool known; // this session's node has answered for the credit: until then state and bytesLeft say nothing

  static VpnBill? fromJson(Object? j) {
    if (j is! Map) return null;
    final rate = j['rate'];
    final raw = j['bytesLeft'];
    // A count past the int range comes as a double: shown at the top, never wrapped round.
    final left = raw is double && raw >= 9.2e18 ? 0x7fffffffffffffff : raw;
    if (rate is! int || rate <= 0 || left is! int || left < 0) return null;
    final st = j['state'];
    return VpnBill(
      rate: rate,
      state: st is String && const {'none', 'ok', 'empty', 'pending', 'rejected'}.contains(st) ? st : 'none',
      bytesLeft: left,
      credit: j['credit'] == true,
      rateChanged: j['rateChanged'] == true,
      known: j['known'] == true,
    );
  }
}

const int kRhoPerShe = 100000000000;
const String kBillNoCredit = 'No credit yet. Add the Privacy VPN vortice in Continuum, agree to the rate, and it tops up from Spendable.';
const String kBillEmpty = 'The credit ran out: traffic waits for the next top-up from Continuum.';
const String kBillRateRose = 'The ShearVPN node\'s rate went up. Continuum pays again once you agree to the new rate there.';

String sheText(int rho) {
  var frac = (rho % kRhoPerShe).toString().padLeft(11, '0');
  while (frac.length > 2 && frac.endsWith('0')) {
    frac = frac.substring(0, frac.length - 1);
  }
  return '${rho ~/ kRhoPerShe}.$frac SHE';
}

String billRate(VpnBill b) => 'Rate: ${sheText(b.rate)} per GiB, set by the ShearVPN node';

const String kBillChecking = 'Credit left: asking the ShearVPN node';

String billLeft(VpnBill b) {
  if (b.credit && !b.known) return kBillChecking;
  const gib = 1 << 30;
  final whole = b.bytesLeft ~/ gib; // no b.bytesLeft * 10: that wraps round near the top
  final tenth = (b.bytesLeft % gib) * 10 ~/ gib;
  return 'Credit left: $whole.$tenth GiB';
}

String? billNote(VpnBill b) {
  if (b.rateChanged) return kBillRateRose;
  if (b.credit && !b.known) return null; // the node has not answered yet: nothing to say
  if (b.state == 'empty') return kBillEmpty;
  if (!b.credit || b.state == 'none') return kBillNoCredit;
  return null;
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

/// The wallet link's port was taken when the app started (Android); it is tried again.
const String kLinkPortTaken =
    'Another program, or this app\'s last run, holds the port Continuum uses to reach this app, so the wallet '
    'cannot see the tunnel yet. The app tries again every few seconds. The tunnel itself works without it.';

/// The wallet link listens after all.
const String kLinkListening = 'Continuum can reach this app now.';

const String kAnotherOnPort = 'Another program is answering on the tunnel engine\'s port. Quit it first.';
const String kEngineDidNotStart =
    'The tunnel engine did not start. Allow it when your system asks; if you did, another program may hold its port.';
const String kRenewed = 'New pairing code made: paste it into Continuum. The old one no longer works.';
const String kEngineRestartedForCode = 'The tunnel engine was restarted to take this app\'s pairing code, so the tunnel is off. Connect again.';
const String kRenewRestartFirst = 'The tunnel engine has not yet confirmed the last new code. Restart the app, then renew again.';
const String kRenewNotTaken = 'The tunnel engine did not confirm the new code, so the app keeps the old one. Restart the app, then make a new code again.';
