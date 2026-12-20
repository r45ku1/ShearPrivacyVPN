package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.rpt.Handshake
import digital.shear.shear_privacy_vpn.rpt.HandshakeException
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.Wire
import digital.shear.shear_privacy_vpn.rpt.toHex
import digital.shear.shear_privacy_vpn.rpt.toInt
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/** tests/vectors/rpt3.json: one exchange recorded by the Python reference (tests/test_vectors.py). */
class VectorTest {
    private val v = Repo::v

    private fun pending() = Handshake.Pending(
        v("client_hello"), v("client_nonce"), v("client_pub"),
        X25519PrivateKeyParameters(v("client_eph_private"), 0),
    )

    private fun node() = SessionCrypto(v("session_id"), keyOut = v("key_n2c"), keyIn = v("key_c2n"))
    private fun client() = SessionCrypto(v("session_id"), keyOut = v("key_c2n"), keyIn = v("key_n2c"))

    @Test
    fun nodeOpensTheRecordedHello() {
        val node = NodeSim(toInt(v("node_private")))
        assertEquals(Repo.vector["node_public"], node.publicHex)
        val hybrid = Wire.parseClientHello(v("client_hello")).hybrid
        assertArrayEquals(v("client_nonce"), node.openHybrid(hybrid).copyOfRange(0, 32))
        // The whole node check: signature, hybrid, commitment of the nonce.
        val opened = node.openHello(v("client_hello"))
        assertArrayEquals(v("client_nonce"), opened.clientNonce)
        assertArrayEquals(v("client_pub"), opened.clientPub)
    }

    @Test
    fun clientFinishesToTheRecordedKeys() {
        val (c, params) = Handshake.clientFinishHello(pending(), v("server_hello"))
        assertEquals(Repo.vector["key_c2n"], c.keyOut.toHex())
        assertEquals(Repo.vector["key_n2c"], c.keyIn.toHex())
        assertArrayEquals(v("session_id"), c.sessionId)
        assertEquals(Repo.vector["vpn_ip"], params.vpnIpText)
        assertEquals(Repo.vector["gateway_ip"], params.gatewayIpText)
        assertEquals((Repo.vector["mtu"] as Long).toInt(), params.mtu)
    }

    @Test(expected = HandshakeException::class)
    fun anAlteredServerHelloIsRefused() {
        val reply = v("server_hello")
        reply[reply.size - 1] = (reply[reply.size - 1].toInt() xor 1).toByte()
        Handshake.clientFinishHello(pending(), reply)
    }

    @Test(expected = HandshakeException::class)
    fun aServerHelloForAnotherHelloIsRefused() {
        val p = pending()
        val other = Handshake.Pending(p.frame, ByteArray(32) { 7 }, p.clientPub, p.eph)
        Handshake.clientFinishHello(other, v("server_hello"))
    }

    @Test
    fun recordedFramesOpen() {
        val node = node()
        val client = client()
        node.open(v("data_c2n"))!!.let {
            assertEquals(Wire.DATA, it.kind)
            assertArrayEquals(v("data_c2n_payload"), it.payload)
        }
        node.open(v("ping_c2n"))!!.let {
            assertEquals(Wire.PING, it.kind)
            assertEquals(0, it.payload.size)
        }
        client.open(v("pong_n2c"))!!.let {
            assertEquals(Wire.PONG, it.kind)
            assertEquals(0, it.payload.size)
        }
        client.open(v("data_n2c"))!!.let {
            assertEquals(Wire.DATA, it.kind)
            assertArrayEquals(v("data_n2c_payload"), it.payload)
        }
    }

    @Test
    fun aReplayedFrameIsRefused() {
        val node = node()
        assertNotNull(node.open(v("data_c2n")))
        assertNull(node.open(v("data_c2n")))
        assertNotNull(node.open(v("ping_c2n")))
        assertNull(node.open(v("ping_c2n")))
    }

    @Test
    fun aFrameReflectedAtItsSenderIsRefused() {
        // The client's own frames bounced back at it: one key per direction, so they do not open.
        val client = client()
        assertNull(client.open(v("data_c2n")))
        assertNull(client.open(v("ping_c2n")))
        val node = node()
        assertNull(node.open(v("pong_n2c")))
        assertNull(node.open(v("data_n2c")))
    }

    @Test
    fun aFrameForAnotherSessionOrWithAlteredHeaderIsRefused() {
        val other = SessionCrypto(ByteArray(8) { 9 }, keyOut = v("key_n2c"), keyIn = v("key_c2n"))
        assertNull(other.open(v("data_c2n")))
        val f = v("ping_c2n")
        f[4] = Wire.BYE.toByte() // type is bound by the AEAD
        assertNull(node().open(f))
        val g = v("data_c2n")
        g[19] = (g[19].toInt() xor 1).toByte() // counter (bytes 13..20) is bound too: 1 becomes 257
        assertNull(node().open(g))
    }
}
