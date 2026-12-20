package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.rpt.ElGamal
import digital.shear.shear_privacy_vpn.rpt.Handshake
import digital.shear.shear_privacy_vpn.rpt.HandshakeException
import digital.shear.shear_privacy_vpn.rpt.Pedersen
import digital.shear.shear_privacy_vpn.rpt.ReplayWindow
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.Wire
import digital.shear.shear_privacy_vpn.rpt.cat
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The protocol rules of spv/ (tests/test_protocol.py), on the Kotlin port. */
class ProtocolTest {
    companion object {
        private val NODE = NodeSim.generate()
        private val OTHER = NodeSim.generate()
    }

    private fun pair(): Triple<SessionCrypto, SessionCrypto, Handshake.Pending> {
        val p = Handshake.buildClientHello(NODE.publicKey)
        val (reply, node) = NODE.complete(p.frame, ByteArray(8) { it.toByte() }, ip("10.77.0.2"), ip("10.77.0.1"), 1380)
        val (client, params) = Handshake.clientFinishHello(p, reply)
        assertEquals("10.77.0.2", params.vpnIpText)
        assertEquals("10.77.0.1", params.gatewayIpText)
        assertEquals(1380, params.mtu)
        return Triple(client, node, p)
    }

    @Test
    fun aKotlinHelloCompletesBothWays() {
        val (c, n, _) = pair()
        assertArrayEquals(c.keyOut, n.keyIn)
        assertArrayEquals(c.keyIn, n.keyOut)
        val up = n.open(c.seal(Wire.DATA, byteArrayOf(0x45, 1, 2)))!!
        assertEquals(Wire.DATA, up.kind)
        assertArrayEquals(byteArrayOf(0x45, 1, 2), up.payload)
        assertEquals(Wire.PONG, c.open(n.seal(Wire.PONG, ByteArray(0)))!!.kind)
    }

    @Test
    fun everyHelloUsesFreshKeys() {
        val a = Handshake.buildClientHello(NODE.publicKey)
        val b = Handshake.buildClientHello(NODE.publicKey)
        assertFalse(a.clientPub.contentEquals(b.clientPub))
        assertFalse(a.clientNonce.contentEquals(b.clientNonce))
        assertFalse(a.eph.generatePublicKey().encoded.contentEquals(b.eph.generatePublicKey().encoded))
    }

    @Test
    fun onlyThePinnedNodeCanOpenTheHello() {
        val p = Handshake.buildClientHello(NODE.publicKey)
        try {
            OTHER.complete(p.frame, ByteArray(8), ip("10.77.0.2"), ip("10.77.0.1"), 1380)
            fail("another key opened the hello")
        } catch (_: HandshakeException) {
        } catch (_: IllegalArgumentException) {
        } catch (_: ArithmeticException) {
        }
    }

    @Test
    fun aHelloWithTrailingBytesOrABadSignatureIsRefused() {
        val p = Handshake.buildClientHello(NODE.publicKey)
        try {
            NODE.openHello(cat(p.frame, byteArrayOf(0)))
            fail("trailing byte accepted")
        } catch (_: HandshakeException) {
        }
        val f = p.frame.copyOf()
        f[f.size - 1] = (f[f.size - 1].toInt() xor 1).toByte()
        try {
            NODE.openHello(f)
            fail("bad signature accepted")
        } catch (_: HandshakeException) {
        }
    }

    @Test(expected = HandshakeException::class)
    fun aBadMtuIsRefused() {
        val p = Handshake.buildClientHello(NODE.publicKey)
        val (reply, _) = NODE.complete(p.frame, ByteArray(8), ip("10.77.0.2"), ip("10.77.0.1"), 9000)
        Handshake.clientFinishHello(p, reply)
    }

    @Test
    fun replayReflectionAndTypeAreRefused() {
        val (c, n, _) = pair()
        val f = c.seal(Wire.DATA, byteArrayOf(0x45))
        assertNotNull(n.open(f))
        assertNull(n.open(f))
        assertNull(c.open(c.seal(Wire.DATA, byteArrayOf(0x45))))
        val ping = c.seal(Wire.PING, ByteArray(0))
        ping[4] = Wire.BYE.toByte()
        assertNull(n.open(ping))
    }

    @Test
    fun unsealedOrShortFramesAreRefused() {
        val (_, n, _) = pair()
        val bare = Wire.packSession(Wire.BYE, n.sessionId, 1, ByteArray(12), ByteArray(16))
        assertNull(n.open(bare))
        assertNull(n.open(bare.copyOf(Wire.SESSION_HEAD + 15)))
        assertNull(n.open(ByteArray(0)))
    }

    @Test
    fun replayWindowAsTheReference() {
        // tests/test_protocol.py Window.test_window, line for line.
        val w = ReplayWindow(size = 8)
        for (c in longArrayOf(1, 3, 2, 10)) {
            assertTrue(w.check(c))
            w.record(c)
        }
        assertFalse(w.check(3))
        assertFalse(w.check(2)) // 10 - 2 = 8: outside the window
        assertTrue(w.check(5))
        assertFalse(w.check(0))
        w.record(100)
        assertFalse(w.check(10))
        assertTrue(w.check(99))
    }

    @Test
    fun replayWindowEdges() {
        val w = ReplayWindow() // 2048, as on the wire
        assertFalse(w.check(-1))
        for (c in 1L..3000L) {
            assertTrue(w.check(c))
            w.record(c)
            assertFalse(w.check(c))
        }
        assertFalse(w.check(3000 - 2048)) // just outside
        assertFalse(w.check(3000 - 2047)) // inside, already seen
        w.record(4000) // a jump inside the window keeps what it still covers
        assertFalse(w.check(4000 - 1000))
        assertTrue(w.check(3001))
        w.record(7000) // a jump wider than the window forgets all but the top
        assertTrue(w.check(7000 - 2047))
        assertFalse(w.check(7000 - 2048))
        assertFalse(w.check(7000))
        // A gap inside the window: the skipped counters stay open, once each.
        w.record(7010)
        for (c in 7001L..7009L) {
            assertTrue(w.check(c))
            w.record(c)
            assertFalse(w.check(c))
        }
    }

    @Test
    fun elGamalAndPedersenAgree() {
        val key = ByteArray(32) { (it * 7).toByte() }
        assertArrayEquals(key, ElGamal.decrypt(NODE.x, ElGamal.encrypt(NODE.publicKey, key)))
        val c = Pedersen.commitBytes(byteArrayOf(1, 2, 3))
        assertTrue(Pedersen.opensTo(c.commit, c.opening.export(), byteArrayOf(1, 2, 3)))
        assertFalse(Pedersen.opensTo(c.commit, c.opening.export(), byteArrayOf(1, 2, 4)))
        assertEquals(256, c.commit.size)
        assertEquals(288, c.opening.export().size)
    }

    @Test
    fun theCookieFramesAreThePythonOnes() {
        val cookie = ByteArray(16) { it.toByte() }
        val c = Wire.packCookie(cookie)
        assertEquals(Wire.COOKIE, Wire.peekType(c, c.size))
        assertArrayEquals("RPT3".toByteArray() + byteArrayOf(7) + cookie, c)
        assertArrayEquals(cookie, Wire.parseCookie(c))
        assertNull(Wire.parseCookie(c + byteArrayOf(0)))
        val hello = Handshake.buildClientHello(NODE.publicKey).frame
        val hc = Wire.packHelloCookie(cookie, hello)
        assertArrayEquals("RPT3".toByteArray() + byteArrayOf(8) + cookie + hello, hc)
    }

    @Test
    fun theTunnelNeverLetsAppsBypassIt() {
        // With the kill switch off too, no app may route around the tunnel.
        val src = java.io.File("src/main/kotlin/digital/shear/shear_privacy_vpn/ShearVpnService.kt").readText()
        assertFalse(src.contains("allowBypass("))
    }
}
