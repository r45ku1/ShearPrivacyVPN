package digital.shear.shear_privacy_vpn.engine

import digital.shear.shear_privacy_vpn.rpt.HandshakeException
import digital.shear.shear_privacy_vpn.rpt.NodeEntry
import digital.shear.shear_privacy_vpn.rpt.Nodes
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * What the user sees, and nothing more. Keys and order are docs/PROTOCOL.md's status JSON.
 * [since] is a monotonic clock reading in milliseconds, never shown.
 */
internal data class Status(
    val state: String = "off",
    val country: String = "FI",
    val label: String = "ShearVPN",
    val killSwitch: Boolean = false,
    val since: Long? = null,
    val error: String? = null,
    val dns: String = "off",
    val ipv6: String = "off",
) {
    fun asMap(nowMs: Long): LinkedHashMap<String, Any?> = linkedMapOf(
        "state" to state,
        "country" to country,
        "label" to label,
        "killSwitch" to killSwitch,
        "connectedFor" to (if (since != null && state == "on") ((nowMs - since) / 1000).toInt() else 0),
        "error" to error,
        "dns" to dns,
        "ipv6" to ipv6,
    )
}

/** The IPv4 tunnel device the platform gives the engine. */
internal interface Tun {
    /** Bytes read into [buf], 0 when nothing came within [timeoutMs], -1 when the device is gone. */
    fun read(buf: ByteArray, timeoutMs: Int): Int

    /** Writes one packet. Throws IOException when the device is gone. */
    fun write(buf: ByteArray, off: Int, len: Int)

    fun close()
}

/** The Android side of a running tunnel (ShearVpnService). */
internal interface TunnelPlatform {
    /** Keeps the socket's traffic out of the tunnel. */
    fun protect(socket: DatagramSocket): Boolean

    /** Brings the tunnel device up, or null when Android refused it. */
    fun establish(params: digital.shear.shear_privacy_vpn.rpt.TunnelParams, killSwitch: Boolean): Tun?

    /** The state changed (the platform updates its notification). */
    fun changed(status: Status)

    /** The worker has ended; the tunnel is down. */
    fun finished()
}

/** What the engine needs from the app to begin a connection. */
internal interface EngineHost {
    /** The user has allowed this app's VPN (VpnService.prepare returns null). */
    fun hasConsent(): Boolean

    /** Starts the tunnel service, which then calls [Engine.attach]. False when Android refused. */
    fun startTunnelService(): Boolean

    /** Whether Android's "Block connections without VPN" is on: null when it cannot be told. */
    fun lockdown(): Boolean? = null
}

internal class Timing(
    val helloTries: Int = 3,
    val helloTimeoutMs: Int = 5_000,
    val pingEveryMs: Long = 10_000,
    val deadAfterMs: Long = 35_000,
    val retryAfterMs: Long = 3_000,
    val resendEveryMs: Long = 1_000,
    val busyMaxMs: Long = 10_000,
    val receiptWaitMs: Long = 4_000,
)

internal class StopFlag {
    private val latch = CountDownLatch(1)
    val isSet get() = latch.count == 0L
    fun set() = latch.countDown()

    /** Waits up to [ms]; true when stopped. */
    fun await(ms: Long): Boolean = latch.await(ms, TimeUnit.MILLISECONDS)
}

/**
 * The tunnel engine: one session at a time to the ShearVPN node (spv_engine/core.py).
 *
 * States: off, connecting, on, lost (the link went quiet; the engine keeps trying and
 * keeps traffic in the tunnel, where it goes nowhere), error (a connect failed; nothing
 * is left changed). It writes nothing to disk and logs nothing.
 */
internal class Engine(
    private val host: EngineHost,
    private val catalog: List<NodeEntry> = Nodes.CATALOG,
    private val resolve: (String) -> InetAddress = ::resolve4,
    private val timing: Timing = Timing(),
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    @Volatile
    var status = Status()
        private set

    private val lock = Any()
    private var want = false
    private var stop = StopFlag()
    private var worker: Thread? = null
    private var pendingNode: NodeEntry? = null
    private var pendingKill = false
    private var endError: String? = null

    @Volatile
    private var platform: TunnelPlatform? = null

    @Volatile
    private var link: RptLink? = null

    /** The bill the node advertises, and the credit Continuum handed over (memory only). */
    val billing = ClientBilling()
    private val receipts = Any()

    fun snapshot(): Map<String, Any?> = status.asMap(clock()).also { it["billing"] = billing.asMap() }

    /** The credit Continuum holds, shown to the node at once if connected. */
    fun setCredit(secret: ByteArray, consentedRate: Long?): Map<String, Any?>? {
        // The same credit, answered already, is not sent again (the node answers 16 a session).
        if (billing.setCredit(secret, consentedRate)) link?.sendSealed(digital.shear.shear_privacy_vpn.rpt.Wire.CREDIT_USE, billing.creditUse())
        return billing.asMap()
    }

    /** Passes a payment's opening to the node and returns its answer. */
    fun receipt(creditId: ByteArray, value: Long, rho: ByteArray, r: ByteArray): Map<String, Any?> {
        val tag = digital.shear.shear_privacy_vpn.rpt.Crypto.randomBytes(digital.shear.shear_privacy_vpn.rpt.Billing.TAG_LEN)
        val payload = digital.shear.shear_privacy_vpn.rpt.Billing.packReceipt(creditId, value, rho, r, tag)
        val l = link ?: return linkedMapOf("state" to "pending", "bytesLeft" to billing.left(), "reason" to "offline")
        // One at a time, and its answer matched by its tag.
        val got = synchronized(receipts) {
            billing.expectAnswer(tag)
            l.sendSealed(digital.shear.shear_privacy_vpn.rpt.Wire.RECEIPT, payload)
            billing.waitAnswer(timing.receiptWaitMs)
        } ?: return linkedMapOf("state" to "pending", "bytesLeft" to billing.left(), "reason" to "no answer")
        billing.paidInto(creditId, got)
        return linkedMapOf("state" to got.state, "bytesLeft" to got.bytesLeft, "reason" to got.reason)
    }

    // ---- API (the app's channel and the loopback control API)

    fun connect(country: String = "FI", killSwitch: Boolean = false): Map<String, Any?> =
        begin(country, killSwitch, startService = true)

    /** Android started the service itself (always-on VPN): connect with the kill switch on. */
    fun connectFromSystem(): Map<String, Any?> = begin("FI", killSwitch = true, startService = false)

    private fun begin(country: String, killSwitch: Boolean, startService: Boolean): Map<String, Any?> {
        val node = Nodes.forCountry(country, catalog)
        synchronized(lock) {
            if (want) return snapshot() // a running session is not disturbed
            if (worker != null) {
                // The last run is still closing: its ending would turn this request off. One
                // run at a time, as on the desktop.
                return snapshot() + mapOf("error" to STILL_STOPPING)
            }
            if (node == null) {
                status = Status(state = "error", error = ONLY_SHEARVPN)
                return snapshot()
            }
            if (!host.hasConsent()) {
                status = Status(state = "error", country = node.country, label = node.label, error = NO_CONSENT)
                return snapshot()
            }
            want = true
            stop = StopFlag()
            endError = null
            pendingNode = node
            pendingKill = killSwitch
            status = Status(state = "connecting", country = node.country, label = node.label, killSwitch = killSwitch)
        }
        if (node != null && startService && !safeStart()) {
            synchronized(lock) {
                if (worker == null) {
                    want = false
                    status = Status(state = "error", country = node.country, label = node.label, error = NOT_STARTED)
                }
            }
        }
        return snapshot()
    }

    private fun safeStart(): Boolean = try {
        host.startTunnelService()
    } catch (_: RuntimeException) {
        false
    }

    enum class Attach { STARTED, RUNNING, NOT_WANTED }

    /** The tunnel service is up: run the connection on it. */
    fun attach(p: TunnelPlatform): Attach {
        synchronized(lock) {
            if (worker != null) return Attach.RUNNING
            val node = pendingNode
            if (!want || node == null) return Attach.NOT_WANTED
            platform = p
            val kill = pendingKill
            val flag = stop
            val t = Thread({ run(node, kill, p, flag) }, "spv-tunnel")
            t.isDaemon = true
            worker = t
            t.start()
            p.changed(status)
            return Attach.STARTED
        }
    }

    fun disconnect(waitMs: Long = 10_000): Map<String, Any?> {
        val w: Thread?
        synchronized(lock) {
            want = false
            stop.set()
            w = worker
            if (w == null && status.state == "connecting") {
                status = Status(state = "off", country = status.country, label = status.label)
            }
        }
        if (w != null && w !== Thread.currentThread()) {
            try {
                w.join(waitMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        return snapshot()
    }

    /** A connection is wanted or still running. */
    fun isActive(): Boolean = synchronized(lock) { want || worker != null }

    /**
     * Android took the VPN away (the user, or another VPN app), or the service ended.
     * Given [by], only the service the running connection is on can end it.
     */
    fun revoked(by: TunnelPlatform? = null) {
        synchronized(lock) {
            if (by != null && platform !== by) return
            if (want) endError = REVOKED
            want = false
            stop.set()
        }
    }

    /** Null when the system kill switch is on, else the text the user should read. */
    fun killSwitchNote(): String? = if (host.lockdown() == true) null else SYSTEM_KILL_SWITCH

    // ---- worker

    private fun set(s: Status, p: TunnelPlatform) {
        status = s
        p.changed(s)
    }

    private fun run(node: NodeEntry, kill: Boolean, p: TunnelPlatform, stop: StopFlag) {
        var tun: Tun? = null
        var tunParams: digital.shear.shear_privacy_vpn.rpt.TunnelParams? = null
        var guarded = false
        var first = true
        val base = Status(state = "connecting", country = node.country, label = node.label, killSwitch = kill)
        try {
            val ip = try {
                // Resolved once: after that, no name lookup leaves outside the tunnel.
                resolve(node.host)
            } catch (_: Exception) {
                if (!stop.isSet) set(base.copy(state = "error", killSwitch = kill, error = NO_RESOLVE), p)
                return
            }
            while (!stop.isSet) {
                val link = try {
                    RptLink.open(node, ip, stop, timing, p::protect, billing)
                } catch (e: Exception) {
                    if (stop.isSet) break
                    if (first && !guarded) {
                        set(base.copy(state = "error", error = plain(e)), p)
                        return
                    }
                    set(status.copy(state = "lost"), p)
                    stop.await(timing.retryAfterMs)
                    continue
                }
                first = false
                var bye = false
                try {
                    if (tun == null || tunParams != link.params) {
                        val fresh = p.establish(link.params, kill)
                        if (fresh == null) {
                            bye = true
                            set(base.copy(state = "error", error = NO_TUNNEL), p)
                            return
                        }
                        tun?.close()
                        tun = fresh
                        tunParams = link.params
                    }
                    // Again after establish: some Android versions only honour it once the VPN is up.
                    p.protect(link.socket)
                    guarded = true
                    set(base.copy(state = "on", since = clock(), dns = "tunnel only", ipv6 = "blocked"), p)
                    billing.newSession()
                    this.link = link
                    link.pump(tun!!, clock)
                } finally {
                    this.link = null
                    billing.sessionGone()
                    link.close(sayBye = bye || stop.isSet)
                }
                if (!stop.isSet) {
                    // The link went quiet. The tunnel stays up: nothing leaks while we retry.
                    set(status.copy(state = "lost"), p)
                    stop.await(timing.retryAfterMs)
                }
            }
        } catch (e: Exception) {
            // Never let a surprise kill the app; the tunnel comes down below.
            if (!stop.isSet) status = base.copy(state = "error", error = plain(e))
        } finally {
            tun?.close()
            val end = endError
            synchronized(lock) {
                want = false
                worker = null
                platform = null
                pendingNode = null
            }
            if (end != null) {
                status = Status(state = "error", country = node.country, label = node.label, error = end)
            } else if (status.state != "error") {
                status = Status(state = "off", country = node.country, label = node.label)
            }
            p.changed(status)
            p.finished()
        }
    }

    companion object {
        const val ONLY_SHEARVPN = "Only ShearVPN is offered."
        const val NO_CONSENT = "Open Shear Privacy VPN and allow the VPN once."
        const val NOT_STARTED = "Open Shear Privacy VPN to connect."
        const val STILL_STOPPING = "The last connection is still being closed. Try again in a moment."
        const val NO_RESOLVE = "The ShearVPN node's name did not resolve. Check the internet connection."
        const val NOT_PROVEN = "The node did not prove it is the ShearVPN node. Nothing was changed."
        const val NO_ANSWER = "The ShearVPN node did not answer."
        const val NO_REACH = "Could not reach the ShearVPN node. Nothing was changed."
        const val NO_TUNNEL = "Android did not allow the VPN. Open Shear Privacy VPN and allow the VPN once."
        const val REVOKED = "Android turned the VPN off. Another VPN app may have taken over."
        const val SYSTEM_KILL_SWITCH =
            "The full kill switch is Android's own: Settings, Network, VPN, Shear Privacy VPN, " +
                "turn on Always-on VPN and Block connections without VPN."

        /** Only texts this engine wrote reach the user: system messages may carry addresses. */
        fun plain(e: Exception): String = when (e) {
            is HandshakeException -> NOT_PROVEN
            is UnknownHostException -> NO_RESOLVE
            is LinkException -> e.message ?: NO_REACH
            else -> NO_REACH
        }

        fun resolve4(host: String): InetAddress =
            InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }
                ?: throw UnknownHostException()
    }
}

/** A failure whose text is fit to show the user. */
internal class LinkException(message: String) : IOException(message)
