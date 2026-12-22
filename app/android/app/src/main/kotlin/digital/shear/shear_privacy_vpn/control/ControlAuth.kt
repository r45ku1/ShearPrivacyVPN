package digital.shear.shear_privacy_vpn.control

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Control API v2 (docs/PROTOCOL.md), byte for byte as spv/control_auth.py: the pairing code
 * never crosses the socket. Calls are signed with a key made from it, answers carry a proof
 * made with it, and bearer fields are sealed with it.
 */
internal object ControlAuth {
    const val CLOCK_WINDOW = 60L
    const val NONCE_KEEP = 120L
    const val NONCE_MAX = 4096
    private val AUTH = Regex("([0-9]{1,12})\\.([0-9a-f]{32})\\.([0-9a-f]{64})")
    private val random = SecureRandom()

    fun key(code: String): ByteArray =
        mac(ControlServer.normalise(code).toByteArray(Charsets.US_ASCII), listOf("spv control v2".toByteArray()), join = false)

    private fun mac(key: ByteArray, parts: List<ByteArray>, join: Boolean = true): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        parts.forEachIndexed { i, p ->
            if (join && i > 0) m.update(10)
            m.update(p)
        }
        return m.doFinal()
    }

    private fun a(s: String) = s.toByteArray(Charsets.US_ASCII)

    fun requestMac(key: ByteArray, method: String, path: String, t: String, n: String, body: ByteArray): String =
        hex(mac(key, listOf(a("req"), a(method), a(path), a(t), a(n), body)))

    fun authHeader(key: ByteArray, method: String, path: String, t: Long, n: ByteArray, body: ByteArray): String {
        val ns = hex(n)
        return "$t.$ns.${requestMac(key, method, path, t.toString(), ns, body)}"
    }

    /** (t, n) when [value] is well formed and its mac checks; null otherwise. */
    fun check(key: ByteArray, method: String, path: String, value: String, body: ByteArray): Pair<Long, String>? {
        val m = AUTH.matchEntire(value) ?: return null
        val t = m.groupValues[1].toLong()
        val n = m.groupValues[2]
        val want = requestMac(key, method, path, t.toString(), n, body)
        if (!MessageDigest.isEqual(want.toByteArray(), m.groupValues[3].toByteArray())) return null
        return Pair(t, n)
    }

    fun proof(key: ByteArray, n: String, status: Int, body: ByteArray): String =
        hex(mac(key, listOf(a("res"), a(n), a(status.toString()), body)))

    private fun stream(key: ByteArray, label: String, n: String, len: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (out.size() < len) out.write(mac(key, listOf(a("seal"), a(label), a(n), a((i++).toString()))))
        return out.toByteArray().copyOf(len)
    }

    fun seal(key: ByteArray, label: String, n: String, field: ByteArray): String {
        val s = stream(key, label, n, field.size)
        return hex(ByteArray(field.size) { (field[it].toInt() xor s[it].toInt()).toByte() })
    }

    /** The field, or null when [sealed] is not lower-case hex of [len] bytes. */
    fun unseal(key: ByteArray, label: String, n: String, sealed: Any?, len: Int): ByteArray? {
        if (sealed !is String || sealed.length != 2 * len || !sealed.all { it in '0'..'9' || it in 'a'..'f' }) return null
        val raw = unhex(sealed)
        val s = stream(key, label, n, len)
        return ByteArray(len) { (raw[it].toInt() xor s[it].toInt()).toByte() }
    }

    fun nonce(): ByteArray = ByteArray(16).also { random.nextBytes(it) }

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
