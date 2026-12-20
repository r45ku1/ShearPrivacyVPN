package digital.shear.shear_privacy_vpn.rpt

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/** The primitives RPT v3 uses (docs/PROTOCOL.md). Nothing here keeps state or writes anywhere. */
internal object Crypto {
    val random = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    /** HKDF-SHA256 (RFC 5869). */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(length)
        gen.generateBytes(out, 0, length)
        return out
    }

    /** ChaCha20-Poly1305 (RFC 8439): ciphertext || 16-byte tag. */
    fun seal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val c = ChaCha20Poly1305()
        c.init(true, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(c.getOutputSize(plain.size))
        var n = c.processBytes(plain, 0, plain.size, out, 0)
        n += c.doFinal(out, n)
        return if (n == out.size) out else out.copyOf(n)
    }

    /** The plaintext, or null when the tag does not match (forged or altered). */
    fun open(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray? {
        if (key.size != 32 || nonce.size != 12 || sealed.size < 16) return null
        return try {
            val c = ChaCha20Poly1305()
            c.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
            val out = ByteArray(c.getOutputSize(sealed.size))
            var n = c.processBytes(sealed, 0, sealed.size, out, 0)
            n += c.doFinal(out, n)
            if (n == out.size) out else out.copyOf(n)
        } catch (_: InvalidCipherTextException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: IllegalStateException) {
            null
        }
    }
}

internal fun cat(vararg parts: ByteArray): ByteArray {
    var n = 0
    for (p in parts) n += p.size
    val out = ByteArray(n)
    var o = 0
    for (p in parts) {
        System.arraycopy(p, 0, out, o, p.size)
        o += p.size
    }
    return out
}

internal fun u16(v: Int): ByteArray = byteArrayOf((v ushr 8).toByte(), v.toByte())

internal fun u32(v: Int): ByteArray =
    byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

internal fun u64(v: Long): ByteArray = ByteArray(8) { i -> (v ushr (56 - 8 * i)).toByte() }

internal fun readU16(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)

internal fun readU32(b: ByteArray, off: Int): Long {
    var v = 0L
    for (i in 0 until 4) v = (v shl 8) or (b[off + i].toLong() and 0xff)
    return v
}

internal fun readU64(b: ByteArray, off: Int): Long {
    var v = 0L
    for (i in 0 until 8) v = (v shl 8) or (b[off + i].toLong() and 0xff)
    return v
}

/** Unsigned big-endian integer. */
internal fun toInt(b: ByteArray): BigInteger = BigInteger(1, b)

/** Big-endian, left-padded to exactly [len] bytes. */
internal fun toFixed(v: BigInteger, len: Int): ByteArray {
    require(v.signum() >= 0) { "negative" }
    val raw = v.toByteArray()
    val start = if (raw.size > 1 && raw[0] == 0.toByte()) 1 else 0
    val n = raw.size - start
    require(n <= len) { "value does not fit" }
    val out = ByteArray(len)
    System.arraycopy(raw, start, out, len - n, n)
    return out
}

