package digital.shear.shear_privacy_vpn.rpt

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.math.BigInteger

/** A hello that did not prove the pinned node, or a reply that is not well formed. */
internal class HandshakeException(message: String) : Exception(message)

internal class TunnelParams(val vpnIp: ByteArray, val gatewayIp: ByteArray, val mtu: Int) {
    val vpnIpText get() = ipText(vpnIp)
    val gatewayIpText get() = ipText(gatewayIp)

    override fun equals(other: Any?) = other is TunnelParams && other.vpnIp.contentEquals(vpnIp) &&
        other.gatewayIp.contentEquals(gatewayIp) && other.mtu == mtu

    override fun hashCode() = vpnIp.contentHashCode() * 31 + mtu

    companion object {
        fun ipText(b: ByteArray) = b.joinToString(".") { (it.toInt() and 0xff).toString() }
    }
}

/**
 * The client half of the RPT v3 handshake (docs/PROTOCOL.md, spv/handshake.py).
 *
 * Every connection makes a fresh Ed25519 key and a fresh X25519 key and keeps them in
 * memory only, so nothing the client sends is the same on two connections.
 */
internal object Handshake {
    val HYBRID_AAD = ascii("RPT3-HYBRID")
    private val CLIENT_HELLO_TAG = ascii("RPT3-CLIENT-HELLO|")
    private val SERVER_HELLO_TAG = ascii("RPT3-SERVER-HELLO")
    private val SESSION_TAG = ascii("RPT3-SESSION|")
    const val HELLO_PAYLOAD_LEN = 32 + 288 + 32
    const val SERVER_PLAIN_LEN = 32 + 288 + 4 + 4 + 2 + 32

    class Pending(
        val frame: ByteArray,
        val clientNonce: ByteArray,
        val clientPub: ByteArray,
        val eph: X25519PrivateKeyParameters,
    )

    fun clientTranscript(clientPub: ByteArray, commit: ByteArray, hybrid: ByteArray) =
        cat(CLIENT_HELLO_TAG, clientPub, commit, hybrid)

    fun packHybrid(nodePub: BigInteger, plain: ByteArray): ByteArray {
        val key = Crypto.randomBytes(32)
        val ct = ElGamal.encrypt(nodePub, key)
        val nonce = Crypto.randomBytes(12)
        return cat(ct, nonce, Crypto.seal(key, nonce, plain, HYBRID_AAD))
    }

    fun buildClientHello(nodePub: BigInteger): Pending {
        val device = Ed25519PrivateKeyParameters(Crypto.random) // this connection only
        val clientPub = device.generatePublicKey().encoded
        val clientNonce = Crypto.randomBytes(32)
        val committed = Pedersen.commitBytes(clientNonce)
        val eph = X25519PrivateKeyParameters(Crypto.random)
        val payload = cat(clientNonce, committed.opening.export(), eph.generatePublicKey().encoded)
        val hybrid = packHybrid(nodePub, payload)
        val signer = Ed25519Signer()
        signer.init(true, device)
        val transcript = clientTranscript(clientPub, committed.commit, hybrid)
        signer.update(transcript, 0, transcript.size)
        val sig = signer.generateSignature()
        return Pending(Wire.packClientHello(clientPub, committed.commit, hybrid, sig), clientNonce, clientPub, eph)
    }

    fun helloKey(clientNonce: ByteArray, clientPub: ByteArray): ByteArray = Crypto.hkdf(
        Crypto.sha256(clientNonce, clientPub, ascii("|hello")),
        clientNonce.copyOfRange(0, 16),
        ascii("rpt-v3 hello"),
    )

    fun serverHelloAad(sid: ByteArray, serverCommit: ByteArray) = cat(SERVER_HELLO_TAG, sid, serverCommit)

    fun sessionShared(
        clientHello: ByteArray,
        serverCommit: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        sid: ByteArray,
        ephShared: ByteArray,
    ): ByteArray = Crypto.sha256(
        SESSION_TAG,
        Crypto.sha256(clientHello),
        Crypto.sha256(serverCommit),
        clientNonce,
        serverNonce,
        sid,
        ephShared,
    )

    fun x25519(priv: X25519PrivateKeyParameters, peerPub: ByteArray): ByteArray {
        if (peerPub.size != 32) throw HandshakeException("ephemeral exchange failed")
        return try {
            val a = X25519Agreement()
            a.init(priv)
            val out = ByteArray(a.agreementSize)
            a.calculateAgreement(X25519PublicKeyParameters(peerPub, 0), out, 0)
            out
        } catch (e: RuntimeException) {
            // An all-zero shared secret (a low-order point) is refused.
            throw HandshakeException("ephemeral exchange failed")
        }
    }

    /** Session crypto (key out = client to node) and the tunnel the node gave. */
    fun clientFinishHello(p: Pending, reply: ByteArray): Pair<SessionCrypto, TunnelParams> {
        val sh = try {
            Wire.parseServerHello(reply)
        } catch (_: IllegalArgumentException) {
            throw HandshakeException("server hello did not open: not the pinned node")
        }
        val plain = Crypto.open(helloKey(p.clientNonce, p.clientPub), sh.nonce, sh.sealed, serverHelloAad(sh.sid, sh.commit))
            ?: throw HandshakeException("server hello did not open: not the pinned node")
        if (plain.size != SERVER_PLAIN_LEN) throw HandshakeException("bad server hello")
        val serverNonce = plain.copyOfRange(0, 32)
        if (!Pedersen.opensTo(sh.commit, plain.copyOfRange(32, 320), serverNonce)) {
            throw HandshakeException("server commitment does not open")
        }
        val vpnIp = plain.copyOfRange(320, 324)
        val gateway = plain.copyOfRange(324, 328)
        val mtu = readU16(plain, 328)
        if (mtu < 576 || mtu > 1500) throw HandshakeException("bad mtu")
        val ephShared = x25519(p.eph, plain.copyOfRange(330, 362))
        val shared = sessionShared(p.frame, sh.commit, p.clientNonce, serverNonce, sh.sid, ephShared)
        val (c2n, n2c) = sessionKeys(shared, p.clientNonce)
        return Pair(SessionCrypto(sh.sid, keyOut = c2n, keyIn = n2c), TunnelParams(vpnIp, gateway, mtu))
    }

    private fun ascii(s: String) = s.toByteArray(Charsets.US_ASCII)
}
