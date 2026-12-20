package digital.shear.shear_privacy_vpn.rpt

import java.math.BigInteger

/** Pedersen commitments over the ElGamal group (from Restore Privacy RPT, by Raskul). */
internal object Pedersen {
    private val P = ElGamal.P
    private val Q = ElGamal.Q
    private val G = ElGamal.G
    private val TWO: BigInteger = BigInteger.valueOf(2)

    /** Second generator, derived from G so nobody knows log_G(H). */
    val H: BigInteger = run {
        var acc = Crypto.sha256("rpt-pedersen-h-v1".toByteArray(Charsets.US_ASCII), toFixed(G, 256))
        while (acc.size < 256) acc = cat(acc, Crypto.sha256(acc))
        var t = toInt(acc.copyOfRange(0, 256)).mod(P)
        if (t <= BigInteger.ONE) t = BigInteger.valueOf(3)
        var h = t.modPow(TWO, P)
        if (h <= BigInteger.ONE) h = t.add(TWO).modPow(TWO, P)
        h
    }

    class Opening(val message: BigInteger, val blinding: BigInteger) {
        /** m as 32 bytes || r as 256 bytes. */
        fun export(): ByteArray = cat(toFixed(message.mod(Q), 32), toFixed(blinding, 256))
    }

    class Committed(val commit: ByteArray, val opening: Opening)

    /** Commit to SHA256(bytes) mod Q. */
    fun commitBytes(payload: ByteArray): Committed {
        val m = messageOf(payload)
        val r = ElGamal.randExponent()
        val c = G.modPow(m, P).multiply(H.modPow(r, P)).mod(P)
        return Committed(toFixed(c, 256), Opening(m, r))
    }

    fun messageOf(payload: ByteArray): BigInteger = toInt(Crypto.sha256(payload)).mod(Q)

    /** Commitment bytes to C, refused unless 0 < C < P. */
    fun importCommit(data: ByteArray): BigInteger {
        require(data.size == 256) { "commitment must be 256 bytes" }
        val c = toInt(data)
        require(c.signum() > 0 && c < P) { "invalid commitment" }
        return c
    }

    fun importOpening(data: ByteArray): Opening {
        require(data.size == 32 + 256) { "opening must be 288 bytes" }
        return Opening(toInt(data.copyOfRange(0, 32)).mod(Q), toInt(data.copyOfRange(32, 288)))
    }

    fun verify(c: BigInteger, o: Opening): Boolean {
        val expected = G.modPow(o.message.mod(Q), P).multiply(H.modPow(o.blinding.mod(Q), P)).mod(P)
        return expected == c
    }

    /** The opening opens the commitment, and it is a commitment to SHA256(payload). */
    fun opensTo(commit: ByteArray, opening: ByteArray, payload: ByteArray): Boolean = try {
        val c = importCommit(commit)
        val o = importOpening(opening)
        verify(c, o) && o.message.mod(Q) == messageOf(payload)
    } catch (_: IllegalArgumentException) {
        false
    }
}
