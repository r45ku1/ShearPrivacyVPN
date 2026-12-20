package digital.shear.shear_privacy_vpn.engine

import digital.shear.shear_privacy_vpn.rpt.Handshake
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
) {
    @Volatile
    private var dead = false

    @Volatile
    private var lastHeard = 0L

    companion object {
        private const val MAX_DATAGRAM = 65535

        fun open(
            node: NodeEntry,
            ip: InetAddress,
            stop: StopFlag,
            timing: Timing,
            protect: (DatagramSocket) -> Boolean,
        ): RptLink {
            val sock = DatagramSocket()
            try {
                if (!protect(sock)) throw LinkException(Engine.NO_REACH)
                sock.connect(InetSocketAddress(ip, node.port))
                sock.soTimeout = timing.helloTimeoutMs
                val buf = ByteArray(MAX_DATAGRAM)
                repeat(timing.helloTries) {
                    if (stop.isSet) throw IOException("stopped")
                    val pending = Handshake.buildClientHello(node.public)
                    sock.send(DatagramPacket(pending.frame, pending.frame.size))
                    var pkt = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(pkt)
                    } catch (_: SocketTimeoutException) {
                        return@repeat
                    }
                    // The node answers a bare hello with a cookie only; the same hello goes
                    // back with it, and only then does the node do the work.
                    val cookie = Wire.parseCookie(buf, pkt.length)
                    if (cookie != null) {
                        val again = Wire.packHelloCookie(cookie, pending.frame)
                        sock.send(DatagramPacket(again, again.size))
                        pkt = DatagramPacket(buf, buf.size)
                        try {
                            sock.receive(pkt)
                        } catch (_: SocketTimeoutException) {
                            return@repeat
                        }
                    }
                    if (Wire.peekType(buf, pkt.length) != Wire.SERVER_HELLO) return@repeat
                    val (crypto, params) = Handshake.clientFinishHello(pending, buf.copyOf(pkt.length))
                    sock.soTimeout = minOf(1000L, timing.pingEveryMs).toInt()
                    return RptLink(sock, crypto, params, stop, timing)
                }
                throw LinkException(Engine.NO_ANSWER)
            } catch (e: Throwable) {
                sock.close()
                throw e
            }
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
        try {
            while (!stop.isSet && !dead) {
                val now = clock()
                if (now - lastPing >= timing.pingEveryMs) {
                    send(Wire.PING, ByteArray(0))
                    lastPing = now
                }
                if (now - lastHeard > timing.deadAfterMs) break
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(pkt)
                } catch (_: SocketTimeoutException) {
                    continue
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
