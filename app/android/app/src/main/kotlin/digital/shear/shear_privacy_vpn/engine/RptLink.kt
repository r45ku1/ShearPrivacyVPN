package digital.shear.shear_privacy_vpn.engine

import digital.shear.shear_privacy_vpn.rpt.Handshake
import digital.shear.shear_privacy_vpn.rpt.HandshakeException
import digital.shear.shear_privacy_vpn.rpt.NodeEntry
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.TunnelParams
import digital.shear.shear_privacy_vpn.rpt.Wire
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

/** One RPT v3 session to the node over one UDP socket (spv_engine/core.py _Session). */
internal class RptLink private constructor(
    val socket: DatagramSocket,
    private val crypto: SessionCrypto,
    val params: TunnelParams,
    private val stop: StopFlag,
    private val timing: Timing,
    private val billing: ClientBilling,
) {
    @Volatile
    private var dead = false

    @Volatile
    private var lastHeard = 0L

    companion object {
        private const val MAX_DATAGRAM = 65535
        private const val CREDIT_USE_TRIES = 12 // per session: sent with the pings until the node answered it (it answers 16)

        fun open(
            node: NodeEntry,
            ip: InetAddress,
            stop: StopFlag,
            timing: Timing,
            protect: (DatagramSocket) -> Boolean,
            billing: ClientBilling = ClientBilling(),
        ): RptLink {
            val sock = DatagramSocket()
            try {
                if (!protect(sock)) throw LinkException(Engine.NO_REACH)
                sock.connect(InetSocketAddress(ip, node.port))
                var forged = false
                repeat(timing.helloTries) {
                    if (stop.isSet) throw IOException("stopped")
                    val pending = Handshake.buildClientHello(node.public)
                    // The node answers a bare hello with a cookie only; the same hello goes back
                    // with it, and only then does the node do the work. Each is sent again after
                    // a short wait without an answer (a lost datagram costs that, not the whole
                    // timeout), a node that says BUSY is waited for as long as it says (within
                    // bounds), and a reply that does not check out (a stray or forged datagram, a
                    // late answer to an earlier try) is passed over rather than ending the try.
                    val cookie = exchange(sock, { pending.frame }, setOf(Wire.COOKIE), stop, timing, { null }) { f, _ ->
                        Wire.parseCookie(f)
                    } ?: return@repeat
                    val current: ByteArray = cookie as ByteArray
                    // A second COOKIE is never taken: a cookie stays good longer than this
                    // exchange, and one sent by somebody else must not replace ours.
                    val done = exchange(sock, { Wire.packHelloCookie(current, pending.frame) }, setOf(Wire.SERVER_HELLO), stop, timing, { current }) { f, _ ->
                        try {
                            Handshake.clientFinishHello(pending, f)
                        } catch (_: HandshakeException) {
                            forged = true
                            null
                        }
                    } ?: return@repeat
                    @Suppress("UNCHECKED_CAST")
                    val (crypto, params) = done as Pair<SessionCrypto, TunnelParams>
                    sock.soTimeout = minOf(1000L, timing.pingEveryMs).toInt()
                    return RptLink(sock, crypto, params, stop, timing, billing)
                }
                if (forged) throw HandshakeException("no answer the node's key checks")
                throw LinkException(Engine.NO_ANSWER)
            } catch (e: Throwable) {
                sock.close()
                throw e
            }
        }


        /**
         * Sends a hello frame until [accept] takes a reply of a type in [want], or the hello
         * timeout ends. A reply [accept] refuses (null) is passed over and the wait goes on.
         * A BUSY that echoes our cookie is waited out and does
         * not count against the timeout, but all BUSY waits of one exchange stay within busyMax.
         */
        private fun exchange(
            sock: DatagramSocket,
            frame: () -> ByteArray,
            want: Set<Int>,
            stop: StopFlag,
            timing: Timing,
            cookie: () -> ByteArray?,
            accept: (ByteArray, Int) -> Any?,
        ): Any? {
            val buf = ByteArray(MAX_DATAGRAM)
            var end = System.nanoTime() / 1_000_000 + timing.helloTimeoutMs
            var waited = 0L
            while (!stop.isSet) {
                val now = System.nanoTime() / 1_000_000
                if (now >= end) return null
                val f = frame()
                sock.send(DatagramPacket(f, f.size))
                val resend = minOf(end, now + timing.resendEveryMs)
                while (true) {
                    val left = resend - System.nanoTime() / 1_000_000
                    if (left <= 0) break
                    sock.soTimeout = left.toInt().coerceAtLeast(1)
                    val pkt = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(pkt)
                    } catch (_: SocketTimeoutException) {
                        break
                    } catch (_: java.net.PortUnreachableException) {
                        continue // an ICMP unreachable is passed over like any stray datagram
                    }
                    val kind = Wire.peekType(buf, pkt.length)
                    if (kind in want) {
                        val got = accept(buf.copyOf(pkt.length), kind)
                        if (got != null) return got
                        continue
                    }
                    val ours = cookie()
                    if (kind == Wire.BUSY && ours != null) {
                        val (said, waitMs) = Wire.parseBusy(buf, pkt.length) ?: continue
                        if (!said.contentEquals(ours)) continue
                        val wait = minOf(waitMs.toLong(), timing.busyMaxMs - waited)
                        if (wait <= 0) return null
                        waited += wait
                        if (stop.await(wait)) return null
                        end += wait
                        break
                    }
                    // anything else (a sealed frame of the node's that came first) is passed over
                }
            }
            return null
        }
    }

    /** Moves packets until the user stops or the link goes quiet. */
    fun pump(tun: Tun, clock: () -> Long) {
        lastHeard = clock()
        val up = Thread({ uplink(tun) }, "spv-uplink")
        up.isDaemon = true
        up.start()
        val buf = ByteArray(MAX_DATAGRAM)
        var lastPing = Long.MIN_VALUE / 2
        var asks = 0
        try {
            while (!stop.isSet && !dead) {
                val now = clock()
                if (now - lastPing >= timing.pingEveryMs) {
                    send(Wire.PING, ByteArray(0))
                    if (asks < CREDIT_USE_TRIES && billing.needsUse()) {
                        // Sent again until the node answers it (a lost datagram must not leave
                        // the session on grace while a paid credit waits); its answer is the
                        // credit's state, and the bill if this session lacks it.
                        send(Wire.CREDIT_USE, billing.creditUse())
                        asks += 1
                    }
                    lastPing = now
                }
                if (now - lastHeard > timing.deadAfterMs) break
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(pkt)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: java.net.PortUnreachableException) {
                    continue // an ICMP unreachable (a node restarting, or forged): not the end
                } catch (_: IOException) {
                    break
                }
                val opened = crypto.open(buf.copyOf(pkt.length)) ?: continue
                lastHeard = clock()
                if (opened.kind == Wire.DATA && isIpv4(opened.payload, opened.payload.size)) {
                    try {
                        tun.write(opened.payload, 0, opened.payload.size)
                    } catch (_: IOException) {
                        break
                    }
                } else if (opened.kind == Wire.PING) {
                    // The node asks a new address of ours to prove itself (roaming): echo it.
                    send(Wire.PONG, opened.payload)
                } else if (opened.kind == Wire.BILL_INFO || opened.kind == Wire.CREDIT) {
                    billing.onFrame(opened.kind, opened.payload)
                }
            }
        } finally {
            dead = true
            try {
                up.join(2000)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun uplink(tun: Tun) {
        val buf = ByteArray(MAX_DATAGRAM)
        try {
            while (!stop.isSet && !dead) {
                val n = tun.read(buf, 500)
                if (n < 0) break
                // IPv4 only: IPv6 is routed into the tunnel so it cannot leave, and dropped here.
                if (n > 0 && isIpv4(buf, n)) send(Wire.DATA, buf.copyOf(n))
            }
        } catch (_: Exception) {
            // the device is gone
        } finally {
            dead = true
        }
    }

    /** Sends one sealed frame (the engine's credit and receipts). */
    fun sendSealed(kind: Int, payload: ByteArray) = send(kind, payload)

    private fun send(kind: Int, payload: ByteArray) {
        try {
            val frame = crypto.seal(kind, payload)
            socket.send(DatagramPacket(frame, frame.size))
        } catch (_: IOException) {
            // a lost datagram; the ping clock notices a dead link
        }
    }

    fun close(sayBye: Boolean) {
        dead = true
        if (sayBye) repeat(2) { send(Wire.BYE, ByteArray(0)) }
        socket.close()
    }

    private fun isIpv4(b: ByteArray, n: Int) = n >= 20 && (b[0].toInt() and 0xf0) == 0x40
}
