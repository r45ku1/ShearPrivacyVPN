package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.control.MiniJson
import digital.shear.shear_privacy_vpn.rpt.Crypto
import digital.shear.shear_privacy_vpn.rpt.ElGamal
import digital.shear.shear_privacy_vpn.rpt.Handshake
import digital.shear.shear_privacy_vpn.rpt.HandshakeException
import digital.shear.shear_privacy_vpn.rpt.Pedersen
import digital.shear.shear_privacy_vpn.rpt.SessionCrypto
import digital.shear.shear_privacy_vpn.rpt.Wire
import digital.shear.shear_privacy_vpn.rpt.cat
import digital.shear.shear_privacy_vpn.rpt.hex
import digital.shear.shear_privacy_vpn.rpt.sessionKeys
import digital.shear.shear_privacy_vpn.rpt.toFixed
import digital.shear.shear_privacy_vpn.rpt.toInt
import digital.shear.shear_privacy_vpn.rpt.u16
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.math.BigInteger

internal object Repo {
    val root: File = File(
        System.getProperty("spv.repo") ?: error("spv.repo is not set (run the tests through Gradle)"),
    )

    @Suppress("UNCHECKED_CAST")
    fun json(path: String): Map<String, Any?> =
        MiniJson.parse(File(root, path).readText(Charsets.UTF_8)) as Map<String, Any?>

    val vector: Map<String, Any?> by lazy { json("tests/vectors/rpt3.json") }

    fun v(key: String): ByteArray = hex(vector[key] as String)
}

/**
 * The node's half of the handshake, ported from spv/handshake.py node_complete_hello,
 * so the tests can check what the Kotlin client sends, not only what it accepts.
 */
internal class NodeSim(val x: BigInteger) {
    val publicKey: BigInteger = ElGamal.G.modPow(x, ElGamal.P)
    val publicHex: String get() = toFixed(publicKey, 256).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    class Opened(val clientNonce: ByteArray, val clientPub: ByteArray, val clientEph: ByteArray)

    fun openHybrid(blob: ByteArray): ByteArray {
        if (blob.size < Wire.HYBRID_MIN) throw HandshakeException("hybrid blob too short")
        val c1 = toInt(blob.copyOfRange(0, 256))
        val c2 = toInt(blob.copyOfRange(256, 512))
        if (!(c1 > BigInteger.ONE && c1 < ElGamal.P && c2.signum() > 0 && c2 < ElGamal.P)) {
            throw HandshakeException("ciphertext out of range")
        }
        val key = ElGamal.decrypt(x, blob.copyOfRange(0, 512))
        if (key.size != 32) throw HandshakeException("bad wrapped key")
        return Crypto.open(key, blob.copyOfRange(512, 524), blob.copyOfRange(524, blob.size), Handshake.HYBRID_AAD)
            ?: throw HandshakeException("hybrid open failed")
    }

    fun openHello(frame: ByteArray): Opened {
        val h = try {
            Wire.parseClientHello(frame)
        } catch (e: IllegalArgumentException) {
            throw HandshakeException("bad hello")
        }
        val v = Ed25519Signer()
        v.init(false, Ed25519PublicKeyParameters(h.clientPub, 0))
        val t = Handshake.clientTranscript(h.clientPub, h.commit, h.hybrid)
        v.update(t, 0, t.size)
        if (!v.verifySignature(h.sig)) throw HandshakeException("bad signature")
        val opened = openHybrid(h.hybrid)
        if (opened.size != Handshake.HELLO_PAYLOAD_LEN) throw HandshakeException("bad hello payload")
        val nonce = opened.copyOfRange(0, 32)
        if (!Pedersen.opensTo(h.commit, opened.copyOfRange(32, 320), nonce)) {
            throw HandshakeException("commitment does not open")
        }
        return Opened(nonce, h.clientPub, opened.copyOfRange(320, 352))
    }

    /** The SERVER_HELLO and the node's session crypto (key out = node to client). */
    fun complete(frame: ByteArray, sid: ByteArray, vpnIp: ByteArray, gateway: ByteArray, mtu: Int): Pair<ByteArray, SessionCrypto> {
        val o = openHello(frame)
        val eph = X25519PrivateKeyParameters(Crypto.random)
        val ephShared = Handshake.x25519(eph, o.clientEph)
        val serverNonce = Crypto.randomBytes(32)
        val c = Pedersen.commitBytes(serverNonce)
        val plain = cat(serverNonce, c.opening.export(), vpnIp, gateway, u16(mtu), eph.generatePublicKey().encoded)
        val nonce = Crypto.randomBytes(12)
        val sealed = Crypto.seal(
            Handshake.helloKey(o.clientNonce, o.clientPub), nonce, plain, Handshake.serverHelloAad(sid, c.commit),
        )
        val reply = Wire.packServerHello(c.commit, sid, nonce, sealed)
        val shared = Handshake.sessionShared(frame, c.commit, o.clientNonce, serverNonce, sid, ephShared)
        val (c2n, n2c) = sessionKeys(shared, o.clientNonce)
        return Pair(reply, SessionCrypto(sid, keyOut = n2c, keyIn = c2n))
    }

    companion object {
        fun generate() = NodeSim(ElGamal.randExponent())
    }
}

internal fun ip(s: String): ByteArray = s.split(".").map { it.toInt().toByte() }.toByteArray()
