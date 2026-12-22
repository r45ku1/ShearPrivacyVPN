package digital.shear.shear_privacy_vpn.rpt

import digital.shear.shear_privacy_vpn.control.MiniJson
import java.security.MessageDigest
import java.util.TreeMap

/** What the node bills (spv/billing.py BillInfo). */
internal data class BillInfo(val rate: Long, val grace: Long, val minConf: Int, val payCode: String)

/**
 * Billing payloads (docs/BILLING.md), byte for byte as spv/billing.py writes them: canonical
 * JSON, sorted keys, no spaces. The app never pays: it shows the bill, shows the node the
 * credit Continuum hands it, and passes a payment's opening on.
 */
internal object Billing {
    const val MAX_PAYLOAD = 1200
    private const val PART_CHARS = 1000
    private const val PAY_CODE_BYTES = 1 + 48 + 48 + 32 + 2241
    private val STATES = setOf("none", "pending", "ok", "empty", "rejected")
    private val RES = setOf("use", "receipt", "meter")
    const val TAG_LEN = 8

    fun creditId(secret: ByteArray): ByteArray {
        require(secret.size == 32) { "a credit secret is 32 bytes" }
        return MessageDigest.getInstance("SHA-384").digest(secret)
    }

    private fun dump(fields: Map<String, Any?>): ByteArray {
        val raw = MiniJson.write(TreeMap(fields)).toByteArray(Charsets.UTF_8)
        require(raw.size <= MAX_PAYLOAD) { "payload too long" }
        return raw
    }

    fun packCreditUse(secret: ByteArray?): ByteArray {
        require(secret == null || secret.size == 32) { "a credit secret is 32 bytes" }
        return dump(mapOf("v" to 1L, "credit" to secret?.toHex()))
    }

    /** [tag]: the receipt's own, echoed in the node's answer so the answer is matched to it. */
    fun packReceipt(creditId: ByteArray, value: Long, rho: ByteArray, r: ByteArray, tag: ByteArray? = null): ByteArray {
        require(creditId.size == 48 && rho.size == 48 && r.size == 32 && value >= 0 && (tag == null || tag.size == TAG_LEN)) { "bad receipt" }
        val o = linkedMapOf<String, Any?>("v" to 1L, "creditId" to creditId.toHex(), "value" to value, "rho" to rho.toHex(), "r" to r.toHex())
        if (tag != null) o["tag"] = tag.toHex()
        return dump(o)
    }

    /** creditId: the credit a use or meter answer is about; tag: the receipt an answer is to. */
    class Credit(val state: String, val bytesLeft: Long, val reason: String?, val re: String?, val creditId: ByteArray? = null, val tag: ByteArray? = null)

    private fun hexField(o: Map<*, *>, key: String, n: Int): Pair<Boolean, ByteArray?> {
        val v = o[key] ?: return Pair(true, null)
        if (v !is String || v.length != 2 * n || !v.all { it in '0'..'9' || it in 'a'..'f' }) return Pair(false, null)
        return Pair(true, ByteArray(n) { v.substring(2 * it, 2 * it + 2).toInt(16).toByte() })
    }

    /** A CREDIT payload, or null when it is not one. */
    fun parseCredit(raw: ByteArray): Credit? {
        val o = obj(raw, setOf("state", "bytesLeft", "reason", "re", "creditId", "tag")) ?: return null
        val (cidOk, cid) = hexField(o, "creditId", 48)
        val (tagOk, tag) = hexField(o, "tag", TAG_LEN)
        if (!cidOk || !tagOk) return null
        val state = o["state"] as? String ?: return null
        val left = when (val b = o["bytesLeft"]) {
            is Long -> b
            // Past the Long range but a u64: the top, as Python clamps it; past a u64: refused, as in Python.
            is java.math.BigInteger -> if (b.signum() > 0 && b.bitLength() <= 64) Long.MAX_VALUE else return null
            else -> return null
        }
        val reason = o["reason"]
        val re = o["re"]
        if (state !in STATES || left < 0) return null
        // Counted in characters (code points), as Python counts them, not UTF-16 units.
        if (reason != null && (reason !is String || reason.codePointCount(0, reason.length) > 32)) return null
        return Credit(state, left, reason as String?, if (re is String && re in RES) re else null, cid, tag)
    }

    internal fun obj(raw: ByteArray, keys: Set<String>): Map<*, *>? {
        if (raw.size > MAX_PAYLOAD) return null
        val o = try {
            MiniJson.parse(String(raw, Charsets.UTF_8)) as? Map<*, *>
        } catch (_: Exception) {
            null
        } ?: return null
        if (o["v"] != 1L || !(keys + "v").containsAll(o.keys.map { it.toString() })) return null
        return o
    }

    // ---- pay codes: bech32m, Shear's long form (crypto/qr/bech32m.js)

    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val BECH32M = 0x2bc830a3
    private val GEN = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)

    private fun polymod(values: IntArray): Int {
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) if ((top ushr i) and 1 == 1) chk = chk xor GEN[i]
        }
        return chk
    }

    /** Whether the text is a she1 pay code: checksum, length and version. */
    fun payCodeOk(text: String): Boolean {
        val t = text.trim()
        if (t != t.lowercase() && t != t.uppercase()) return false
        val s = t.lowercase()
        val one = s.lastIndexOf('1')
        if (one < 1 || s.substring(0, one) != "she") return false
        val words = s.substring(one + 1).map { CHARSET.indexOf(it) }
        if (words.size < 6 || words.any { it < 0 }) return false
        val hrp = "she"
        val expand = hrp.map { it.code ushr 5 } + 0 + hrp.map { it.code and 31 }
        if (polymod((expand + words).toIntArray()) != BECH32M) return false
        var acc = 0
        var bits = 0
        val out = java.io.ByteArrayOutputStream()
        for (w in words.dropLast(6)) {
            acc = (acc shl 5) or w
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.write((acc ushr bits) and 0xff)
            }
            acc = acc and ((1 shl bits) - 1)
        }
        if (bits >= 5 || acc != 0) return false
        val bytes = out.toByteArray()
        return bytes.size == PAY_CODE_BYTES && bytes[0].toInt() == 1
    }
}

/** Puts BILL_INFO parts back together (spv/billing.py BillInfoAssembler). */
internal class BillInfoAssembler {
    private var head: List<Long>? = null
    private val parts = HashMap<Int, String>()

    fun add(raw: ByteArray): BillInfo? {
        val o = Billing.obj(raw, setOf("rate", "grace", "minConf", "part", "parts", "code")) ?: return null
        val rate = o["rate"] as? Long ?: return null
        val grace = o["grace"] as? Long ?: return null
        val minConf = o["minConf"] as? Long ?: return null
        val n = o["parts"] as? Long ?: return null
        val part = o["part"] as? Long ?: return null
        val code = o["code"] as? String ?: return null
        if (rate <= 0 || grace < 0 || minConf !in 0..1000 || n !in 1..16 || part !in 0 until n || code.length > 1000) return null
        val h = listOf(rate, grace, minConf, n)
        val lower = code.lowercase(java.util.Locale.ROOT)
        val had = parts[part.toInt()]
        if (h != head || (had != null && had != lower)) {
            // another bill (a new rate, or a part that disagrees with the one held): start over
            head = h
            parts.clear()
        }
        parts[part.toInt()] = lower
        if (parts.size.toLong() != n) return null
        val text = (0 until n.toInt()).joinToString("") { parts[it]!! }
        return if (Billing.payCodeOk(text)) BillInfo(rate, grace, minConf.toInt(), text) else null
    }
}
