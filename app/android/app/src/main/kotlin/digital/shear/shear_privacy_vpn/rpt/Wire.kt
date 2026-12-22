package digital.shear.shear_privacy_vpn.rpt

/**
 * RPT v3 wire frames (docs/PROTOCOL.md). Every frame starts "RPT3" || type.
 *
 *   CLIENT_HELLO  client_pub[32] commit[256] u32 hybrid_len hybrid[...] sig[64]
 *   SERVER_HELLO  commit[256] session_id[8] nonce[12] sealed[...]
 *   DATA / PING / PONG / BYE   session_id[8] counter[u64] nonce[12] sealed[...]
 */
internal object Wire {
    val MAGIC = byteArrayOf('R'.code.toByte(), 'P'.code.toByte(), 'T'.code.toByte(), '3'.code.toByte())
    const val HEADER_LEN = 5
    const val SID_LEN = 8
    const val NONCE_LEN = 12
    const val TAG_LEN = 16
    const val SESSION_HEAD = HEADER_LEN + SID_LEN + 8 + NONCE_LEN // 33
    const val HYBRID_MIN = 512 + NONCE_LEN + TAG_LEN

    const val CLIENT_HELLO = 0x01
    const val SERVER_HELLO = 0x02
    const val DATA = 0x03
    const val PING = 0x04
    const val PONG = 0x05
    const val BYE = 0x06
    /** Node to client: a 16-byte cookie, all a bare CLIENT_HELLO gets. */
    const val COOKIE = 0x07
    /** Client to node: the cookie, then the same CLIENT_HELLO frame. */
    const val HELLO_COOKIE = 0x08
    const val COOKIE_LEN = 16
    /** Billing (docs/BILLING.md), sealed like DATA. */
    const val BILL_INFO = 0x09
    const val CREDIT_USE = 0x0a
    const val RECEIPT = 0x0b
    const val CREDIT = 0x0c
    /** Node to client: cookie[16] wait_ms[u16]; a good hello it cannot take now. */
    const val BUSY = 0x0d

    fun isSessionType(t: Int) = t == DATA || t == PING || t == PONG || t == BYE ||
        t == BILL_INFO || t == CREDIT_USE || t == RECEIPT || t == CREDIT

    /** The frame type, or -1 when it is not an RPT3 frame of a known type. */
    fun peekType(data: ByteArray, len: Int = data.size): Int {
        if (len < HEADER_LEN) return -1
        for (i in 0 until 4) if (data[i] != MAGIC[i]) return -1
        val t = data[4].toInt() and 0xff
        return if (t in CLIENT_HELLO..BUSY) t else -1
    }

    fun packCookie(cookie: ByteArray): ByteArray {
        require(cookie.size == COOKIE_LEN) { "bad cookie" }
        return cat(MAGIC, byteArrayOf(COOKIE.toByte()), cookie)
    }

    /** The cookie, or null when the frame is not exactly a COOKIE. */
    fun parseCookie(data: ByteArray, len: Int = data.size): ByteArray? {
        if (peekType(data, len) != COOKIE || len != HEADER_LEN + COOKIE_LEN) return null
        return data.copyOfRange(HEADER_LEN, len)
    }

    fun packBusy(cookie: ByteArray, waitMs: Int): ByteArray {
        require(cookie.size == COOKIE_LEN && waitMs in 1..0xffff) { "bad BUSY" }
        return cat(MAGIC, byteArrayOf(BUSY.toByte()), cookie, u16(waitMs))
    }

    /** The cookie it echoes and how long to wait, or null when the frame is not exactly a BUSY. */
    fun parseBusy(data: ByteArray, len: Int = data.size): Pair<ByteArray, Int>? {
        if (peekType(data, len) != BUSY || len != HEADER_LEN + COOKIE_LEN + 2) return null
        return Pair(data.copyOfRange(HEADER_LEN, HEADER_LEN + COOKIE_LEN), readU16(data, HEADER_LEN + COOKIE_LEN))
    }

    fun packHelloCookie(cookie: ByteArray, clientHello: ByteArray): ByteArray {
        require(cookie.size == COOKIE_LEN && peekType(clientHello) == CLIENT_HELLO) { "bad HELLO_COOKIE fields" }
        return cat(MAGIC, byteArrayOf(HELLO_COOKIE.toByte()), cookie, clientHello)
    }

    fun packClientHello(clientPub: ByteArray, commit: ByteArray, hybrid: ByteArray, sig: ByteArray): ByteArray {
        require(clientPub.size == 32 && commit.size == 256 && sig.size == 64 && hybrid.size >= HYBRID_MIN) {
            "bad CLIENT_HELLO fields"
        }
        return cat(MAGIC, byteArrayOf(CLIENT_HELLO.toByte()), clientPub, commit, u32(hybrid.size), hybrid, sig)
    }

    class ClientHello(val clientPub: ByteArray, val commit: ByteArray, val hybrid: ByteArray, val sig: ByteArray)

    /** Node-side parse (the tests use it). The frame is exactly its fields: nothing trails. */
    fun parseClientHello(data: ByteArray): ClientHello {
        require(peekType(data) == CLIENT_HELLO && data.size >= HEADER_LEN + 32 + 256 + 4 + 64) { "bad CLIENT_HELLO" }
        val b = HEADER_LEN
        val hlen = readU32(data, b + 288)
        require(hlen >= HYBRID_MIN && data.size.toLong() - b == 292 + hlen + 64) { "bad CLIENT_HELLO length" }
        val h = hlen.toInt()
        return ClientHello(
            data.copyOfRange(b, b + 32),
            data.copyOfRange(b + 32, b + 288),
            data.copyOfRange(b + 292, b + 292 + h),
            data.copyOfRange(b + 292 + h, data.size),
        )
    }

    fun packServerHello(commit: ByteArray, sid: ByteArray, nonce: ByteArray, sealed: ByteArray): ByteArray {
        require(commit.size == 256 && sid.size == SID_LEN && nonce.size == NONCE_LEN && sealed.size >= TAG_LEN) {
            "bad SERVER_HELLO fields"
        }
        return cat(MAGIC, byteArrayOf(SERVER_HELLO.toByte()), commit, sid, nonce, sealed)
    }

    class ServerHello(val commit: ByteArray, val sid: ByteArray, val nonce: ByteArray, val sealed: ByteArray)

    fun parseServerHello(data: ByteArray): ServerHello {
        require(peekType(data) == SERVER_HELLO && data.size >= HEADER_LEN + 256 + SID_LEN + NONCE_LEN + TAG_LEN) {
            "bad SERVER_HELLO"
        }
        val b = HEADER_LEN
        return ServerHello(
            data.copyOfRange(b, b + 256),
            data.copyOfRange(b + 256, b + 264),
            data.copyOfRange(b + 264, b + 276),
            data.copyOfRange(b + 276, data.size),
        )
    }

    fun packSession(kind: Int, sid: ByteArray, counter: Long, nonce: ByteArray, sealed: ByteArray): ByteArray {
        require(isSessionType(kind) && sid.size == SID_LEN && nonce.size == NONCE_LEN) { "bad session frame fields" }
        require(counter > 0) { "bad counter" }
        return cat(MAGIC, byteArrayOf(kind.toByte()), sid, u64(counter), nonce, sealed)
    }

    class Session(val kind: Int, val sid: ByteArray, val counter: Long, val nonce: ByteArray, val sealed: ByteArray)

    /** Null when it is not a well-formed session frame. */
    fun parseSession(data: ByteArray): Session? {
        val kind = peekType(data)
        if (!isSessionType(kind) || data.size < SESSION_HEAD + TAG_LEN) return null
        return Session(
            kind,
            data.copyOfRange(HEADER_LEN, HEADER_LEN + SID_LEN),
            readU64(data, HEADER_LEN + SID_LEN),
            data.copyOfRange(HEADER_LEN + SID_LEN + 8, SESSION_HEAD),
            data.copyOfRange(SESSION_HEAD, data.size),
        )
    }

    /** What a session frame's AEAD binds: its type, session and counter. */
    fun sessionAad(kind: Int, sid: ByteArray, counter: Long): ByteArray =
        cat(MAGIC, byteArrayOf(kind.toByte()), sid, u64(counter))
}
