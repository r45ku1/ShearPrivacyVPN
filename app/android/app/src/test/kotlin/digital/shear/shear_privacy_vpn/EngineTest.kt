package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.control.MiniJson
import digital.shear.shear_privacy_vpn.engine.ClientBilling
import digital.shear.shear_privacy_vpn.engine.Engine
import digital.shear.shear_privacy_vpn.engine.EngineHost
import digital.shear.shear_privacy_vpn.engine.LinkException
import digital.shear.shear_privacy_vpn.engine.RptLink
import digital.shear.shear_privacy_vpn.engine.Status
import digital.shear.shear_privacy_vpn.engine.StopFlag
import digital.shear.shear_privacy_vpn.engine.Timing
import digital.shear.shear_privacy_vpn.engine.Tun
import digital.shear.shear_privacy_vpn.engine.TunnelPlatform
import digital.shear.shear_privacy_vpn.rpt.Billing
import digital.shear.shear_privacy_vpn.rpt.Crypto
import digital.shear.shear_privacy_vpn.rpt.NodeEntry
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.TunnelParams
import digital.shear.shear_privacy_vpn.rpt.Wire
import digital.shear.shear_privacy_vpn.rpt.toHex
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
    private val fast = Timing(helloTries = 2, helloTimeoutMs = 400, pingEveryMs = 200, deadAfterMs = 700, retryAfterMs = 100, resendEveryMs = 100)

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
    private class FakeNode(
        val sim: NodeSim,
        val impostor: Boolean = false,
        val bill: List<ByteArray>? = null,
        @Volatile var dropHelloCookies: Int = 0,
        @Volatile var busyMs: Int = 0,
        @Volatile var dropCreditUses: Int = 0,
        @Volatile var strays: Boolean = false,
        @Volatile var busyAlwaysMs: Int = 0,
        @Volatile var cookieAfterHello: Boolean = false,
    ) : Thread("fake-node") {
        /** Bytes left the meter reports with each PONG while a credit is attached (null: no meter). */
        @Volatile var meterLeft: Long? = null
        @Volatile var lastCredit: String? = null // the credit id hex of the last CREDIT_USE
        @Volatile var client: java.net.SocketAddress? = null
        val pongs: MutableList<String> = Collections.synchronizedList(mutableListOf())

        /** The node's roaming challenge: a PING with a payload the client must echo. */
        fun challenge(payload: ByteArray) {
            val c = crypto ?: return
            val f = c.seal(Wire.PING, payload)
            sock.send(DatagramPacket(f, f.size, client))
        }

        /** [answer] with the credit id the CREDIT_USE named, as the node writes it. */
        @Suppress("UNCHECKED_CAST")
        private fun named(answer: String, use: String): String {
            val o = java.util.TreeMap(MiniJson.parse(answer) as Map<String, Any?>)
            val secret = (MiniJson.parse(use) as Map<*, *>)["credit"] as String?
            val cid = secret?.let { s -> Billing.creditId(ByteArray(32) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }).toHex() }
            lastCredit = cid
            if (cid != null) o["creditId"] = cid
            return MiniJson.write(o)
        }
        val creditUses: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val receipts: MutableList<String> = Collections.synchronizedList(mutableListOf())
        @Volatile var creditAnswer = "{\"bytesLeft\":0,\"re\":\"use\",\"state\":\"none\",\"v\":1}"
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
                client = p.socketAddress
                kinds += Wire.peekType(frame)
                if (strays) {
                    // a stray or forged datagram ahead of each real answer
                    val junk = when (Wire.peekType(frame)) {
                        Wire.CLIENT_HELLO -> Wire.MAGIC + byteArrayOf(Wire.COOKIE.toByte(), 1, 2, 3)
                        Wire.HELLO_COOKIE -> Wire.packServerHello(Crypto.randomBytes(256), Crypto.randomBytes(8), Crypto.randomBytes(12), Crypto.randomBytes(400))
                        else -> null
                    }
                    if (junk != null) sock.send(DatagramPacket(junk, junk.size, p.socketAddress))
                }
                val reply: ByteArray? = when (Wire.peekType(frame)) {
                    // No work for a bare hello: only a cookie.
                    Wire.CLIENT_HELLO -> Wire.packCookie(cookieFor(p.socketAddress))
                    Wire.HELLO_COOKIE -> {
                        val got = frame.copyOfRange(Wire.HEADER_LEN, Wire.HEADER_LEN + Wire.COOKIE_LEN)
                        val hello = frame.copyOfRange(Wire.HEADER_LEN + Wire.COOKIE_LEN, frame.size)
                        if (!got.contentEquals(cookieFor(p.socketAddress))) continue
                        if (dropHelloCookies > 0) {
                            dropHelloCookies -= 1
                            continue // lost on the way
                        }
                        if (busyAlwaysMs > 0) {
                            val b = Wire.packBusy(got, busyAlwaysMs)
                            sock.send(DatagramPacket(b, b.size, p.socketAddress))
                            continue
                        }
                        if (busyMs > 0) {
                            val b = Wire.packBusy(got, busyMs)
                            busyMs = 0
                            sock.send(DatagramPacket(b, b.size, p.socketAddress))
                            continue
                        }
                        hellos.incrementAndGet()
                        if (cookieAfterHello) {
                            // a forged COOKIE ahead of the real answer: must not replace ours
                            val f = Wire.packCookie(Crypto.randomBytes(Wire.COOKIE_LEN))
                            sock.send(DatagramPacket(f, f.size, p.socketAddress))
                        }
                        if (impostor) {
                            Wire.packServerHello(Crypto.randomBytes(256), Crypto.randomBytes(8), Crypto.randomBytes(12), Crypto.randomBytes(400))
                        } else {
                            try {
                                val (r, c) = sim.complete(hello, Crypto.randomBytes(8), ip("10.77.0.2"), ip("10.77.0.1"), 1380)
                                crypto = c
                                sock.send(DatagramPacket(r, r.size, p.socketAddress))
                                for (part in bill.orEmpty()) {
                                    val f = c.seal(Wire.BILL_INFO, part)
                                    sock.send(DatagramPacket(f, f.size, p.socketAddress))
                                }
                                null
                            } catch (_: Exception) {
                                null // not for this node's key: no answer, as the real node
                            }
                        }
                    }
                    else -> {
                        val c = crypto
                        val o = c?.open(frame)
                        if (c == null || o == null) null else when (o.kind) {
                            Wire.PING -> {
                                val m = meterLeft
                                val cid = lastCredit
                                if (m != null && cid != null) {
                                    val meter = MiniJson.write(java.util.TreeMap(mapOf("v" to 1L, "state" to if (m > 0) "ok" else "empty", "bytesLeft" to m, "re" to "meter", "creditId" to cid)))
                                    val f = c.seal(Wire.CREDIT, meter.toByteArray())
                                    sock.send(DatagramPacket(f, f.size, p.socketAddress))
                                }
                                c.seal(Wire.PONG, ByteArray(0))
                            }
                            Wire.PONG -> {
                                pongs += o.payload.toHex()
                                null
                            }
                            Wire.DATA -> {
                                data += o.payload
                                c.seal(Wire.DATA, o.payload)
                            }
                            Wire.BYE -> {
                                byes.incrementAndGet()
                                null
                            }
                            Wire.CREDIT_USE -> {
                                if (dropCreditUses > 0) {
                                    dropCreditUses -= 1
                                    continue // lost on the way
                                }
                                creditUses += String(o.payload, Charsets.UTF_8)
                                if (bill == null) null else {
                                    for (part in bill) {
                                        val f = c.seal(Wire.BILL_INFO, part)
                                        sock.send(DatagramPacket(f, f.size, p.socketAddress))
                                    }
                                    c.seal(Wire.CREDIT, named(creditAnswer, String(o.payload, Charsets.UTF_8)).toByteArray())
                                }
                            }
                            Wire.RECEIPT -> {
                                val got = String(o.payload, Charsets.UTF_8)
                                receipts += got
                                val tag = (MiniJson.parse(got) as Map<*, *>)["tag"] as String?
                                val answer = java.util.TreeMap<String, Any?>(mapOf("v" to 1L, "state" to "ok", "bytesLeft" to 10737418240L, "re" to "receipt"))
                                if (tag != null) answer["tag"] = tag
                                c.seal(Wire.CREDIT, MiniJson.write(answer).toByteArray())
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
        val entry = NodeEntry("FI", "ShearVPN", "node.test.invalid", node.sock.localPort, pinned.publicHex)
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
        assertEquals(listOf("state", "country", "label", "killSwitch", "connectedFor", "error", "dns", "ipv6", "billing"), first.keys.toList())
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
        assertEquals("Only ShearVPN is offered.", e.connect("SE")["error"])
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

    // ---- billing, and the 21.7 s hello stall

    private val frames = Repo.json("tests/vectors/billing_frames.json")

    @Suppress("UNCHECKED_CAST")
    private val billParts = (frames["billInfoParts"] as List<String>).map { it.toByteArray(Charsets.UTF_8) }

    @Suppress("UNCHECKED_CAST")
    private fun billing(e: Engine, ms: Long = 5_000, ok: (Map<String, Any?>) -> Boolean): Map<String, Any?> {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) {
            val b = e.snapshot()["billing"] as Map<String, Any?>?
            if (b != null && ok(b)) return b
            Thread.sleep(20)
        }
        throw AssertionError("billing ${e.snapshot()["billing"]}")
    }

    @Test
    fun theStatusShowsTheNodesBill() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        val b = billing(e) { true }
        assertEquals(1_000_000_000L, b["rate"])
        assertEquals(frames["payCode"], b["payCode"])
        assertEquals(9, b["minConf"])
        assertEquals("none", b["state"])
        assertEquals(false, b["rateChanged"])
        e.disconnect()
    }

    @Test
    fun aCreditHandedOverReachesTheNodeAndItsStateIsShown() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        node.creditAnswer = "{\"bytesLeft\":5368709120,\"re\":\"use\",\"state\":\"ok\",\"v\":1}"
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on")
        val secret = ByteArray(32) { it.toByte() }
        e.setCredit(secret, null)
        val b = billing(e) { it["state"] == "ok" }
        assertEquals(5_368_709_120L, b["bytesLeft"])
        assertTrue(node.creditUses.any { it.contains(secret.joinToString("") { x -> "%02x".format(x) }) })
        assertFalse(MiniJson.write(e.snapshot()).contains("000102030405"))
        e.disconnect()
    }

    @Test
    fun aReceiptIsAnsweredByTheNodeAndOfflineItWaits() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        val e = engineFor(node, sim, FakePlatform())
        val cid = ByteArray(48) { 1 }
        val off = e.receipt(cid, 10_000_000_000L, ByteArray(48) { 2 }, ByteArray(32) { 3 })
        assertEquals("pending", off["state"])
        assertEquals("offline", off["reason"])
        e.connect("FI", false)
        waitFor(e, "on")
        val got = e.receipt(cid, 10_000_000_000L, ByteArray(48) { 2 }, ByteArray(32) { 3 })
        assertEquals("ok", got["state"])
        assertEquals(10_737_418_240L, got["bytesLeft"])
        assertEquals(1, node.receipts.size)
        e.disconnect()
    }

    @Test
    fun aRateAboveTheConsentedOneIsFlagged() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        val e = engineFor(node, sim, FakePlatform())
        e.setCredit(ByteArray(32), 999_999_999L)
        e.connect("FI", false)
        assertEquals(true, billing(e) { true }["rateChanged"])
        e.setCredit(ByteArray(32), 1_000_000_000L)
        assertEquals(false, billing(e) { true }["rateChanged"])
        e.disconnect()
    }

    @Test
    fun aNodeThatDoesNotBillShowsNoBill() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on")
        Thread.sleep(300)
        assertEquals(null, e.snapshot()["billing"])
        e.disconnect()
    }

    @Test
    fun aLostHelloIsSentAgainSoonNotAfterTheWholeTimeout() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, dropHelloCookies = 1))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on")
        e.disconnect()
        assertEquals(listOf(Wire.CLIENT_HELLO, Wire.HELLO_COOKIE, Wire.HELLO_COOKIE), node.kinds.take(3))
        assertEquals(1, node.hellos.get())
    }

    @Test
    fun aBusyNodeIsWaitedForAsLongAsItSays() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, busyMs = 600)) // longer than the whole hello timeout here
        val e = engineFor(node, sim, FakePlatform())
        val t0 = System.currentTimeMillis()
        e.connect("FI", false)
        waitFor(e, "on")
        val took = System.currentTimeMillis() - t0
        e.disconnect()
        assertTrue("took $took ms", took >= 550)
        assertEquals(listOf(Wire.CLIENT_HELLO, Wire.HELLO_COOKIE, Wire.HELLO_COOKIE), node.kinds.take(3))
    }

    // ---- billing: resends and answers

    @Test
    fun aLostCreditUseIsSentAgainUntilTheNodeAnswersIt() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts, dropCreditUses = 1))
        node.creditAnswer = "{\"bytesLeft\":3221225472,\"re\":\"use\",\"state\":\"ok\",\"v\":1}"
        val e = engineFor(node, sim, FakePlatform())
        e.setCredit(ByteArray(32) { 7 }, null)
        e.connect("FI", false)
        assertEquals(3_221_225_472L, billing(e) { it["state"] == "ok" }["bytesLeft"])
        e.disconnect()
    }

    @Test
    fun strayHelloRepliesArePassedOver() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, strays = true))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on", 3_000)
        e.disconnect()
        assertEquals(1, node.hellos.get())
    }

    @Test
    fun busyWaitsAreBoundedInAll() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, busyAlwaysMs = 150))
        val t = Timing(helloTries = 1, helloTimeoutMs = 300, pingEveryMs = 200, deadAfterMs = 700, retryAfterMs = 5_000, resendEveryMs = 100, busyMaxMs = 400)
        val entry = NodeEntry("FI", "ShearVPN", "node.test.invalid", node.sock.localPort, sim.publicHex)
        val stop = StopFlag()
        val t0 = System.currentTimeMillis()
        try {
            RptLink.open(entry, loopback, stop, t, { true })
            throw AssertionError("a node that is always busy is not a session")
        } catch (_: LinkException) {
        }
        val took = System.currentTimeMillis() - t0
        assertTrue("took $took ms", took < 300 + 400 + 500)
    }

    @Test
    fun thereIsNoBillWithoutASession() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        billing(e) { true }
        e.disconnect()
        assertEquals(null, e.snapshot()["billing"])
    }

    private fun credit(state: String, left: Long, re: String, cid: ByteArray? = null, tag: ByteArray? = null): ByteArray {
        val o = java.util.TreeMap<String, Any?>(mapOf("v" to 1L, "state" to state, "bytesLeft" to left, "re" to re))
        if (cid != null) o["creditId"] = cid.toHex()
        if (tag != null) o["tag"] = tag.toHex()
        return MiniJson.write(o).toByteArray()
    }

    @Test
    fun onlyTheAwaitedReceiptAnswerIsTakenAndAReceiptNeverSetsTheStatus() {
        val c = ClientBilling()
        c.setCredit(ByteArray(32) { 9 }, null)
        val mine = ByteArray(8) { 1 }
        c.onFrame(Wire.CREDIT, credit("ok", 9, "receipt", tag = mine)) // late, nobody waits
        c.expectAnswer(mine)
        assertEquals(null, c.waitAnswer(50))
        c.expectAnswer(mine)
        c.onFrame(Wire.CREDIT, credit("ok", 7, "receipt", tag = ByteArray(8) { 2 })) // another receipt's
        c.onFrame(Wire.CREDIT, credit("ok", 50, "receipt", tag = mine))
        assertEquals(50L, c.waitAnswer(50)?.bytesLeft)
        assertEquals("only use and meter answers set the status", 0L, c.left())
    }

    @Test
    fun aNewSessionShowsNoBillUntilItsOwnHasCome() {
        val c = ClientBilling()
        c.newSession()
        for (part in billParts) c.onFrame(Wire.BILL_INFO, part)
        assertTrue(c.asMap() != null)
        c.newSession()
        assertEquals(null, c.asMap())
    }

    @Test
    fun anAnswerAboutAnotherCreditChangesNothing() {
        val c = ClientBilling()
        c.newSession()
        val secret = ByteArray(32) { 4 }
        c.setCredit(secret, null)
        c.onFrame(Wire.CREDIT, credit("ok", 9L shl 30, "use", Billing.creditId(ByteArray(32) { 5 })))
        assertEquals(0L, c.left())
        assertTrue(c.needsUse())
        c.onFrame(Wire.CREDIT, credit("ok", 3L shl 30, "meter", Billing.creditId(secret)))
        assertEquals(3L shl 30, c.left())
    }

    @Test
    fun anAnswerNamingAnotherCreditMakesThisOneBeShownAgain() {
        val c = ClientBilling()
        c.newSession()
        for (part in billParts) c.onFrame(Wire.BILL_INFO, part)
        val secret = ByteArray(32) { 4 }
        c.setCredit(secret, null)
        c.onFrame(Wire.CREDIT, credit("ok", 3L shl 30, "use", Billing.creditId(secret)))
        assertFalse(c.needsUse())
        c.onFrame(Wire.CREDIT, credit("ok", 9L shl 30, "meter", Billing.creditId(ByteArray(32) { 5 })))
        assertTrue("the node bills another credit now: ours is shown again", c.needsUse())
        assertEquals(false, c.asMap()?.get("known"))
    }

    @Test
    fun theStatusNamesItsCreditAndTheMeterKeepsItCurrent() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        node.creditAnswer = "{\"bytesLeft\":8589934592,\"re\":\"use\",\"state\":\"ok\",\"v\":1}"
        val e = engineFor(node, sim, FakePlatform())
        val secret = ByteArray(32) { 6 }
        e.setCredit(secret, null)
        e.connect("FI", false)
        val b = billing(e) { it["known"] == true }
        assertEquals(Billing.creditId(secret).toHex(), b["creditId"])
        assertEquals(8_589_934_592L, b["bytesLeft"])
        node.meterLeft = 3L shl 30 // used meanwhile
        assertEquals(3L shl 30, billing(e) { it["bytesLeft"] == 3L shl 30 }["bytesLeft"])
        e.disconnect()
    }

    @Test
    fun theSameCreditHandedOverAgainIsNotSentAgain() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        node.creditAnswer = "{\"bytesLeft\":1073741824,\"re\":\"use\",\"state\":\"ok\",\"v\":1}"
        val e = engineFor(node, sim, FakePlatform())
        val secret = ByteArray(32) { 7 }
        e.setCredit(secret, null)
        e.connect("FI", false)
        billing(e) { it["known"] == true }
        val n = node.creditUses.size
        repeat(5) { e.setCredit(secret, null) }
        Thread.sleep(200)
        assertEquals(n, node.creditUses.size)
        e.disconnect()
    }

    @Test
    fun theEngineAnswersTheNodesRoamingChallenge() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on")
        node.challenge(ByteArray(8) { 0x5a })
        val end = System.currentTimeMillis() + 3000
        while (System.currentTimeMillis() < end && node.pongs.none { it.isNotEmpty() }) Thread.sleep(20)
        assertEquals(listOf("5a".repeat(8)), node.pongs.filter { it.isNotEmpty() })
        e.disconnect()
    }

    @Test
    fun aSecondCookieDuringTheHelloDoesNotReplaceTheFirst() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, cookieAfterHello = true))
        val e = engineFor(node, sim, FakePlatform())
        e.connect("FI", false)
        waitFor(e, "on", 3_000)
        e.disconnect()
        assertEquals(1, node.hellos.get())
    }

    @Test
    fun aReceiptCarriesATagAndItsAnswerShowsForTheOwnCredit() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim, bill = billParts))
        node.creditAnswer = "{\"bytesLeft\":0,\"re\":\"use\",\"state\":\"none\",\"v\":1}"
        val e = engineFor(node, sim, FakePlatform())
        val secret = ByteArray(32) { 8 }
        e.setCredit(secret, null)
        e.connect("FI", false)
        billing(e) { it["known"] == true }
        val got = e.receipt(Billing.creditId(secret), 10_000_000_000L, ByteArray(48) { 2 }, ByteArray(32) { 3 })
        assertEquals("ok", got["state"])
        assertTrue(node.receipts.single().contains("\"tag\":\""))
        assertEquals(10_737_418_240L, billing(e) { it["state"] == "ok" }["bytesLeft"])
        e.disconnect()
    }

    @Test
    fun aCreditAnswerPastTheLongRangeIsShownAtTheTop() {
        val c = ClientBilling()
        c.onFrame(Wire.CREDIT, "{\"bytesLeft\":18446744073709551615,\"re\":\"use\",\"state\":\"ok\",\"v\":1}".toByteArray())
        assertEquals(Long.MAX_VALUE, c.left())
    }

    @Test
    fun aConnectWhileTheLastRunIsStillClosingIsRefusedNotLost() {
        val sim = NodeSim.generate()
        val node = start(FakeNode(sim))
        val platform = FakePlatform()
        val entry = NodeEntry("FI", "ShearVPN", "node.test.invalid", node.sock.localPort, sim.publicHex)
        val release = CountDownLatch(1)
        lateinit var engine: Engine
        val host = object : EngineHost {
            override fun hasConsent() = true
            override fun startTunnelService(): Boolean {
                Thread { engine.attach(platform) }.start()
                return true
            }
        }
        // A name that takes long to resolve (DNS hanging), whatever the stop flag says.
        engine = Engine(host, listOf(entry), resolve = { release.await(10, TimeUnit.SECONDS); loopback }, timing = fast)
        engine.connect("FI")
        Thread.sleep(200)
        engine.disconnect(waitMs = 100) // gives up waiting: the run is still in its resolve
        val again = engine.connect("FI")
        assertEquals(Engine.STILL_STOPPING, again["error"])
        release.countDown()
        assertTrue(platform.done.await(5, TimeUnit.SECONDS))
        val end = System.currentTimeMillis() + 5_000
        while (engine.isActive() && System.currentTimeMillis() < end) Thread.sleep(20)
        assertEquals("off", engine.status.state)
    }

    @Test
    fun creditAndBillParsingAgreesWithPython() {
        val u64 = "18446744073709551615"
        assertEquals(Long.MAX_VALUE, Billing.parseCredit("""{"v":1,"state":"ok","bytesLeft":$u64}""".toByteArray())?.bytesLeft)
        assertEquals(null, Billing.parseCredit("""{"v":1,"state":"ok","bytesLeft":18446744073709551616}""".toByteArray()))
        val reason = "\uD83D\uDE00".repeat(20) // 20 characters, 40 UTF-16 units
        assertTrue(Billing.parseCredit("""{"v":1,"state":"ok","bytesLeft":1,"reason":"$reason"}""".toByteArray()) != null)
        for (bad in listOf("\\u+041", "\\u-041")) {
            assertEquals(null, Billing.parseCredit("""{"v":1,"state":"ok","bytesLeft":1,"reason":"$bad"}""".toByteArray()))
        }
    }
}
