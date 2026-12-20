package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.engine.Engine
import digital.shear.shear_privacy_vpn.engine.EngineHost
import digital.shear.shear_privacy_vpn.engine.Status
import digital.shear.shear_privacy_vpn.engine.Timing
import digital.shear.shear_privacy_vpn.engine.Tun
import digital.shear.shear_privacy_vpn.engine.TunnelPlatform
import digital.shear.shear_privacy_vpn.rpt.Crypto
import digital.shear.shear_privacy_vpn.rpt.NodeEntry
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.TunnelParams
import digital.shear.shear_privacy_vpn.rpt.Wire
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** The engine against a simulated node on loopback UDP (spv_engine/core.py behaviour). */
class EngineTest {
    private val loopback: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val fast = Timing(helloTries = 2, helloTimeoutMs = 400, pingEveryMs = 200, deadAfterMs = 700, retryAfterMs = 100)

    @Test
    fun theClientAnswersTheCookieWithTheSameHello() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on")
        e.disconnect()
        assertEquals(listOf(Wire.CLIENT_HELLO, Wire.HELLO_COOKIE), node.kinds.take(2))
    }

    /** Answers hellos, PINGs and DATA (echoed back) like spv_node, from the vector-free NodeSim. */
    private class FakeNode(val sim: NodeSim, val impostor: Boolean = false) : Thread("fake-node") {
        val sock = DatagramSocket(0, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
        @Volatile var crypto: SessionCrypto? = null
        @Volatile var silent = false
        val hellos = AtomicInteger()
        val kinds: MutableList<Int> = Collections.synchronizedList(mutableListOf())
        private val cookieKey = Crypto.randomBytes(32)

        /** As spv_node: a MAC of the sender's address (the time window is left out here). */
        private fun cookieFor(a: java.net.SocketAddress): ByteArray =
            Crypto.sha256(cookieKey, a.toString().toByteArray()).copyOf(Wire.COOKIE_LEN)
        val byes = AtomicInteger()
        val data: MutableList<ByteArray> = Collections.synchronizedList(mutableListOf())

        init {
            isDaemon = true
            sock.soTimeout = 100
        }

        override fun run() {
            val buf = ByteArray(65535)
            while (!sock.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(p)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: SocketException) {
                    return
                }
                if (silent) continue
                val frame = buf.copyOf(p.length)
                kinds += Wire.peekType(frame)
                val reply: ByteArray? = when (Wire.peekType(frame)) {
                    // No work for a bare hello: only a cookie.
                    Wire.CLIENT_HELLO -> Wire.packCookie(cookieFor(p.socketAddress))
                    Wire.HELLO_COOKIE -> {
                        val got = frame.copyOfRange(Wire.HEADER_LEN, Wire.HEADER_LEN + Wire.COOKIE_LEN)
                        val hello = frame.copyOfRange(Wire.HEADER_LEN + Wire.COOKIE_LEN, frame.size)
                        if (!got.contentEquals(cookieFor(p.socketAddress))) continue
                        hellos.incrementAndGet()
                        if (impostor) {
                            Wire.packServerHello(Crypto.randomBytes(256), Crypto.randomBytes(8), Crypto.randomBytes(12), Crypto.randomBytes(400))
                        } else {
                            try {
                                val (r, c) = sim.complete(hello, Crypto.randomBytes(8), ip("10.77.0.2"), ip("10.77.0.1"), 1380)
                                crypto = c
                                r
                            } catch (_: Exception) {
                                null // not for this node's key: no answer, as the real node
                            }
                        }
                    }
                    else -> {
                        val c = crypto
                        val o = c?.open(frame)
                        if (c == null || o == null) null else when (o.kind) {
                            Wire.PING -> c.seal(Wire.PONG, ByteArray(0))
                            Wire.DATA -> {
                                data += o.payload
                                c.seal(Wire.DATA, o.payload)
                            }
                            Wire.BYE -> {
                                byes.incrementAndGet()
                                null
                            }
                            else -> null
                        }
                    }
                }
                if (reply != null) sock.send(DatagramPacket(reply, reply.size, p.socketAddress))
            }
        }

        fun close() = sock.close()
    }

    private class FakeTun : Tun {
        val toNode = LinkedBlockingQueue<ByteArray>()
        val fromNode = LinkedBlockingQueue<ByteArray>()
        @Volatile var closed = false

        override fun read(buf: ByteArray, timeoutMs: Int): Int {
            if (closed) return -1
            val p = toNode.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS) ?: return 0
            System.arraycopy(p, 0, buf, 0, p.size)
            return p.size
        }

        override fun write(buf: ByteArray, off: Int, len: Int) {
            fromNode.add(buf.copyOfRange(off, off + len))
        }

        override fun close() {
            closed = true
        }
    }

    private class FakePlatform : TunnelPlatform {
        val tuns = mutableListOf<FakeTun>()
        val params = mutableListOf<TunnelParams>()
        val kills = mutableListOf<Boolean>()
        val states: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val done = CountDownLatch(1)
        var refuse = false

        override fun protect(socket: DatagramSocket) = true

        override fun establish(params: TunnelParams, killSwitch: Boolean): Tun? {
            if (refuse) return null
            this.params += params
            kills += killSwitch
            return FakeTun().also { tuns += it }
        }

        override fun changed(status: Status) {
            states += status.state
        }

        override fun finished() = done.countDown()
    }

    private val nodes = mutableListOf<FakeNode>()

    @After
    fun down() = nodes.forEach { it.close() }

    private fun start(node: FakeNode): FakeNode = node.also { nodes += it; it.start() }

    private fun engineFor(node: FakeNode, pinned: NodeSim, platform: FakePlatform, consent: Boolean = true): Engine {
        val entry = NodeEntry("FI", "Finland", "node.test.invalid", node.sock.localPort, pinned.publicHex)
        lateinit var engine: Engine
        val host = object : EngineHost {
            override fun hasConsent() = consent
            override fun startTunnelService(): Boolean {
                // As Android would: the service starts and attaches a moment later.
                Thread { engine.attach(platform) }.start()
                return true
            }
        }
        engine = Engine(host, listOf(entry), resolve = { loopback }, timing = fast)
        return engine
    }

    private fun waitFor(engine: Engine, state: String, ms: Long = 10_000) {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) {
            if (engine.status.state == state) return
            Thread.sleep(20)
        }
        throw AssertionError("state ${engine.status.state}, wanted $state (error ${engine.status.error})")
    }

    private fun ipv4(n: Int) = ByteArray(n).also { it[0] = 0x45 }

    @Test
    fun connectCarriesIpv4DropsIpv6AndSaysByeTwice() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val platform = FakePlatform()
        val engine = engineFor(node, sim, platform)

        val first = engine.connect("FI", killSwitch = true)
        assertEquals(listOf("state", "country", "label", "killSwitch", "connectedFor", "error", "dns", "ipv6"), first.keys.toList())
        assertEquals("connecting", first["state"])
        waitFor(engine, "on")
        val on = engine.snapshot()
        assertEquals(true, on["killSwitch"])
        assertEquals("tunnel only", on["dns"])
        assertEquals("blocked", on["ipv6"])
        assertEquals(null, on["error"])
        assertEquals("10.77.0.2", platform.params[0].vpnIpText)
        assertEquals("10.77.0.1", platform.params[0].gatewayIpText)
        assertEquals(1380, platform.params[0].mtu)
        assertEquals(listOf(true), platform.kills)
        // A second connect while on changes nothing.
        assertEquals("on", engine.connect("FI")["state"])

        val tun = platform.tuns[0]
        tun.toNode.add(ByteArray(40).also { it[0] = 0x60 }) // IPv6: dropped
        tun.toNode.add(ipv4(28))
        val back = tun.fromNode.poll(5, TimeUnit.SECONDS)
        assertEquals(28, back!!.size)
        assertEquals(1, node.data.size)
        assertEquals(0x45, node.data[0][0].toInt())

        val off = engine.disconnect()
        assertEquals("off", off["state"])
        assertEquals(false, off["killSwitch"])
        assertTrue(platform.done.await(5, TimeUnit.SECONDS))
        assertTrue(tun.closed)
        Thread.sleep(300)
        assertEquals(2, node.byes.get())
        assertEquals(1, node.hellos.get())
    }

    @Test
    fun aQuietLinkIsLostThenComesBackInTheSameTunnel() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val platform = FakePlatform()
        val engine = engineFor(node, sim, platform)
        engine.connect("FI", killSwitch = false)
        waitFor(engine, "on")
        node.silent = true
        waitFor(engine, "lost")
        // While lost, the tunnel stays up: traffic goes nowhere, nothing leaks.
        assertFalse(platform.tuns[0].closed)
        node.silent = false
        waitFor(engine, "on")
        assertEquals(1, platform.tuns.size) // same address, same tunnel
        assertTrue(node.hellos.get() >= 2)
        engine.disconnect()
        assertEquals("off", engine.status.state)
    }

    @Test
    fun aNodeWithoutThePinnedKeyGetsNoSession() {
        val pinned = NodeSim.generate()
        val node = start(FakeNode(NodeSim.generate())) // holds another key: cannot open the hello
        val platform = FakePlatform()
        val engine = engineFor(node, pinned, platform)
        engine.connect("FI")
        waitFor(engine, "error")
        assertEquals(Engine.NO_ANSWER, engine.status.error)
        assertTrue(platform.tuns.isEmpty()) // nothing was changed
        assertTrue(platform.done.await(5, TimeUnit.SECONDS))
    }

    @Test
    fun anImpostorReplyIsNotTheNode() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, impostor = true))
        val platform = FakePlatform()
        val engine = engineFor(node, sim, platform)
        engine.connect("FI")
        waitFor(engine, "error")
        assertEquals(Engine.NOT_PROVEN, engine.status.error)
        assertTrue(platform.tuns.isEmpty())
    }

    @Test
    fun androidRefusingTheTunnelIsAnError() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val platform = FakePlatform().also { it.refuse = true }
        val engine = engineFor(node, sim, platform)
        engine.connect("FI")
        waitFor(engine, "error")
        assertEquals(Engine.NO_TUNNEL, engine.status.error)
        Thread.sleep(300)
        assertEquals(2, node.byes.get()) // the node forgets the session at once
    }

    @Test
    fun consentAndCountryAreChecked() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val noConsent = engineFor(node, sim, FakePlatform(), consent = false)
        val r = noConsent.connect("FI")
        assertEquals("error", r["state"])
        assertEquals("Open Shear Privacy VPN and allow the VPN once.", r["error"])
        val e = engineFor(node, sim, FakePlatform())
        assertEquals("Only Finland is offered.", e.connect("SE")["error"])
    }

    @Test
    fun revokedWhileOnEndsInAnError() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val platform = FakePlatform()
        val engine = engineFor(node, sim, platform)
        engine.connect("FI")
        waitFor(engine, "on")
        engine.revoked()
        waitFor(engine, "error")
        assertEquals(Engine.REVOKED, engine.status.error)
        assertTrue(platform.tuns[0].closed)
    }
}
