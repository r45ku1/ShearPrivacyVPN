package digital.shear.shear_privacy_vpn.rpt

import java.math.BigInteger

/** ElGamal over the RFC 3526 2048-bit MODP group (from Restore Privacy RPT, by Raskul). */
internal object ElGamal {
    val P = BigInteger(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
        16,
    )
    val G: BigInteger = BigInteger.valueOf(2)
    val Q: BigInteger = P.subtract(BigInteger.ONE).shiftRight(1)

    /** Random exponent in [1, Q). */
    fun randExponent(): BigInteger {
        while (true) {
            val r = toInt(Crypto.randomBytes(256)).mod(Q)
            if (r.signum() > 0) return r
        }
    }

    fun encodeMessage(plain: ByteArray): BigInteger {
        require(plain.size <= 240) { "plaintext too long for ElGamal message encoding" }
        val m = toInt(cat(byteArrayOf(plain.size.toByte()), plain, Crypto.randomBytes(16)))
        require(m < P) { "encoded message out of range" }
        return m
    }

    fun decodeMessage(m: BigInteger): ByteArray {
        var compact = minimalBytes(m)
        var len = compact[0].toInt() and 0xff
        if (len > 240 || compact.size < 1 + len) {
            compact = stripZeros(toFixed(m, 256))
            if (compact.isEmpty()) throw IllegalArgumentException("empty message")
            len = compact[0].toInt() and 0xff
            if (compact.size < 1 + len) throw IllegalArgumentException("truncated message")
        }
        return compact.copyOfRange(1, 1 + len)
    }

    /** Public key bytes (256) to y, refused unless 1 < y < P. */
    fun importPublic(data: ByteArray): BigInteger {
        require(data.size == 256) { "ElGamal public key must be 256 bytes" }
        val y = toInt(data)
        require(y > BigInteger.ONE && y < P) { "invalid public key" }
        return y
    }

    /** c1(256) || c2(256). */
    fun encrypt(y: BigInteger, plain: ByteArray): ByteArray {
        val m = encodeMessage(plain)
        val e = randExponent()
        val c1 = G.modPow(e, P)
        val c2 = m.multiply(y.modPow(e, P)).mod(P)
        return cat(toFixed(c1, 256), toFixed(c2, 256))
    }

    /** Node side (used by the tests): x is the private exponent. */
    fun decrypt(x: BigInteger, ct: ByteArray): ByteArray {
        require(ct.size == 512) { "ciphertext must be 512 bytes" }
        val c1 = toInt(ct.copyOfRange(0, 256))
        val c2 = toInt(ct.copyOfRange(256, 512))
        val s = c1.modPow(x, P)
        val m = c2.multiply(s.modInverse(P)).mod(P)
        return decodeMessage(m)
    }

    private fun minimalBytes(m: BigInteger): ByteArray {
        if (m.signum() == 0) return byteArrayOf(0)
        val raw = m.toByteArray()
        return if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    }

    private fun stripZeros(b: ByteArray): ByteArray {
        var i = 0
        while (i < b.size && b[i] == 0.toByte()) i++
        return b.copyOfRange(i, b.size)
    }
}
