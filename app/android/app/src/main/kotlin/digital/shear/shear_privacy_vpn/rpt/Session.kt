package digital.shear.shear_privacy_vpn.rpt

import java.util.concurrent.atomic.AtomicLong

internal const val REPLAY_WINDOW = 2048

/**
 * Accepts each counter once. Counters older than the window are refused.
 * Same rule as spv/session.py ReplayWindow: with top the highest counter recorded,
 * a counter is new when it is above top, or within (top - size, top] and not yet seen.
 * Counters are u64 on the wire; one at or above 2^63 reads as negative here and is
 * refused (no sender gets near it: a counter starts at 1 for every session).
 */
internal class ReplayWindow(val size: Int = REPLAY_WINDOW) {
    private var top = 0L
    private val seen = LongArray((size + 63) / 64) // bit (counter mod size)

    init {
        require(size > 0)
    }

    /** True when the counter is new (does not record it). */
    @Synchronized
    fun check(counter: Long): Boolean {
        if (counter <= 0) return false
        if (counter > top) return true
        val back = top - counter
        if (back >= size) return false
        return !bit(counter)
    }

    @Synchronized
    fun record(counter: Long) {
        if (counter <= 0) return
        if (counter > top) {
            val shift = counter - top
            if (shift >= size) {
                seen.fill(0)
            } else {
                var c = top + 1
                while (c < counter) {
                    clear(c)
                    c++
                }
            }
            top = counter
            set(counter)
        } else if (top - counter < size) {
            set(counter)
        }
    }

    private fun slot(c: Long): Int = (c % size).toInt()
    private fun bit(c: Long): Boolean = slot(c).let { (seen[it ushr 6] ushr (it and 63)) and 1L == 1L }
    private fun set(c: Long) = slot(c).let { seen[it ushr 6] = seen[it ushr 6] or (1L shl (it and 63)) }
    private fun clear(c: Long) = slot(c).let { seen[it ushr 6] = seen[it ushr 6] and (1L shl (it and 63)).inv() }
}

/** One direction's key out, the other's in. Counters are thread-safe. */
internal class SessionCrypto(val sessionId: ByteArray, internal val keyOut: ByteArray, internal val keyIn: ByteArray) {
    private val counter = AtomicLong(0)
    private val replay = ReplayWindow()

    class Opened(val kind: Int, val payload: ByteArray)

    fun seal(kind: Int, payload: ByteArray): ByteArray {
        val c = counter.incrementAndGet()
        val nonce = Crypto.randomBytes(Wire.NONCE_LEN)
        val sealed = Crypto.seal(keyOut, nonce, payload, Wire.sessionAad(kind, sessionId, c))
        return Wire.packSession(kind, sessionId, c, nonce, sealed)
    }

    /** The frame's type and payload, or null when it is forged, altered, reflected or replayed. */
    fun open(frame: ByteArray): Opened? {
        val f = Wire.parseSession(frame) ?: return null
        if (!f.sid.contentEquals(sessionId)) return null
        if (!replay.check(f.counter)) return null
        val payload = Crypto.open(keyIn, f.nonce, f.sealed, Wire.sessionAad(f.kind, f.sid, f.counter)) ?: return null
        synchronized(replay) {
            // Checked again: two threads may have opened the same counter at once.
            if (!replay.check(f.counter)) return null
            replay.record(f.counter)
        }
        return Opened(f.kind, payload)
    }
}

internal fun sessionKeys(shared: ByteArray, clientNonce: ByteArray): Pair<ByteArray, ByteArray> {
    val salt = clientNonce.copyOfRange(0, 16)
    return Pair(
        Crypto.hkdf(shared, salt, "rpt-v3 client to node".toByteArray(Charsets.US_ASCII)),
        Crypto.hkdf(shared, salt, "rpt-v3 node to client".toByteArray(Charsets.US_ASCII)),
    )
}
