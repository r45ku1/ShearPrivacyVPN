package digital.shear.shear_privacy_vpn.control

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Locale
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** What the control API drives (the engine). */
internal interface ControlTarget {
    fun status(): Map<String, Any?>
    fun connect(country: String, killSwitch: Boolean): Map<String, Any?>
    fun disconnect(): Map<String, Any?>

    /** The bearer credit Continuum holds; memory only, never in a status. */
    fun setCredit(secret: ByteArray, consentedRate: Long?): Map<String, Any?>? = null

    /** A payment's opening, passed to the node; its answer. */
    fun receipt(creditId: ByteArray, value: Long, rho: ByteArray, r: ByteArray): Map<String, Any?> =
        linkedMapOf("state" to "pending", "bytesLeft" to 0L, "reason" to "offline")
}

/**
 * The app's control API (api 2): loopback only, for the Continuum vortice, as
 * spv_engine/control.py (docs/PROTOCOL.md).
 *
 *   GET  /v1/hello        {"app":"shear-privacy-vpn","api":2}   (no pairing code needed)
 *   GET  /v1/status       the status
 *   POST /v1/connect      {"country":"FI","killSwitch":false}
 *   POST /v1/disconnect   {}
 *   POST /v1/credit       {"credit": <sealed>, "consentedRate": <rho per GiB>?}
 *   POST /v1/receipt      {"creditId", "value", "rho": <sealed>, "r": <sealed>}
 *
 * The pairing code never crosses the socket: every call but hello is signed with a key made
 * from it (X-Spv-Auth), every answer to a signed call carries a proof made with it
 * (X-Spv-Proof), and the credit and a payment's opening are sealed with it. So an app that
 * took the port first can neither take the credit nor tell the wallet what to pay.
 *
 * What else keeps other apps and web pages out:
 *  - it listens on 127.0.0.1 only, and drops a peer that is not loopback;
 *  - the Host header must be the loopback address and port (no DNS rebinding), exactly
 *    one, and at most one of every other header it reads;
 *  - a request with an Origin header (one a browser made) is refused;
 *  - no CORS and no preflight; any method but GET and POST gets 405;
 *  - POST bodies must be application/json in UTF-8, at most 4096 bytes;
 *  - a request is good once (its nonce is remembered) and only within 60 s of the clock;
 *  - a connection is cut 5 s after accept unless its request is in, and 2 s after its
 *    answer; at most 4 are served at once (a fifth is closed at once).
 * Nothing is logged and nothing is written.
 */
internal class ControlServer(
    private val target: ControlTarget,
    pairingCode: String,
    private val port: Int = DEFAULT_PORT,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    @Volatile
    private var key: ByteArray = ControlAuth.key(checked(pairingCode))

    /** A call signed before this server started was not made to it (one a program kept while
     *  the app was down is never taken). */
    @Volatile
    internal var started: Long = clock()

    /** How many nonces are remembered at most (tests lower it). */
    @Volatile
    internal var nonceMax = ControlAuth.NONCE_MAX
    private val nonces = HashMap<String, Long>() // nonce -> when it may be forgotten

    private var server: ServerSocket? = null
    private var acceptor: Thread? = null
    private val cutter = java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "spv-control-cut").also { it.isDaemon = true }
    }
    private val pool = ThreadPoolExecutor(1, MAX_CLIENTS, 30, TimeUnit.SECONDS, SynchronousQueue()) { r ->
        Thread(r, "spv-control").also { it.isDaemon = true }
    }

    /** The port it listens on (the real one when [port] was 0, for tests). */
    val boundPort: Int get() = server?.localPort ?: port

    val isRunning: Boolean get() = server?.isClosed == false

    /** The address it listens on (tests check it is 127.0.0.1). */
    internal val boundAddress: InetAddress? get() = server?.inetAddress

    /** Binds 127.0.0.1:[port]. Throws IOException when the port is taken. */
    @Synchronized
    fun start() {
        if (isRunning) return
        val s = ServerSocket()
        try {
            // Android (Linux): no second listener can share the port either way, and without it
            // a restart could not bind while the last run's closed connections wait out
            // TIME_WAIT. On a Windows JVM (tests) the JDK binds exclusively without it.
            s.reuseAddress = !System.getProperty("os.name", "").startsWith("Windows")
            s.bind(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 16)
        } catch (e: IOException) {
            s.close()
            throw e
        }
        server = s
        val t = Thread({ acceptLoop(s) }, "spv-control-accept")
        t.isDaemon = true
        acceptor = t
        t.start()
    }

    /** A new pairing code takes effect for the next request. */
    fun setCode(pairingCode: String) {
        key = ControlAuth.key(checked(pairingCode))
    }

    /** 200 when (t, n) may be taken now (n is then remembered), else 401 or 503. */
    private fun fresh(t: Long, n: String): Int {
        val now = clock()
        if (kotlin.math.abs(now - t) > ControlAuth.CLOCK_WINDOW || t < started) return 401
        synchronized(nonces) {
            nonces.entries.removeIf { it.value <= now }
            if (nonces.containsKey(n)) return 401
            if (nonces.size >= nonceMax) return 503 // never forget one early: it could be replayed
            nonces[n] = now + ControlAuth.NONCE_KEEP
        }
        return 200
    }

    @Synchronized
    fun stop() {
        try {
            server?.close()
        } catch (_: IOException) {
        }
        server = null
    }

    private fun acceptLoop(s: ServerSocket) {
        while (!s.isClosed) {
            val c = try {
                s.accept()
            } catch (_: IOException) {
                if (s.isClosed) return else continue
            }
            if (!c.inetAddress.isLoopbackAddress) {
                quietClose(c)
                continue
            }
            try {
                pool.execute { serve(c) }
            } catch (_: RejectedExecutionException) {
                quietClose(c) // too many at once
            }
        }
    }

    private fun serve(c: Socket) {
        // A deadline from accept, not only an idle timeout: a client that sends a byte now and
        // then is cut off too, so four of them cannot hold every slot.
        val cut = cutter.schedule({ quietClose(c) }, TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
        try {
            c.soTimeout = TIMEOUT_MS
            c.tcpNoDelay = true
            val req = readRequest(c.getInputStream())
            cut.cancel(false) // read in time: what it asks (a disconnect) may take longer
            val answer = if (req == null) Answer(400, mapOf("error" to "request")) else handle(req)
            val status = answer.status
            val raw = MiniJson.write(answer.body).toByteArray(Charsets.UTF_8)
            val proof = answer.nonce?.let { "X-Spv-Proof: ${ControlAuth.proof(answer.key ?: key, it, status, raw)}\r\n" } ?: ""
            val head = "HTTP/1.1 $status ${reason(status)}\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: ${raw.size}\r\n" +
                "Cache-Control: no-store\r\n" +
                proof +
                "Connection: close\r\n\r\n"
            val out = c.getOutputStream()
            out.write(head.toByteArray(Charsets.US_ASCII))
            out.write(raw)
            out.flush()
            // Half-close, then drain what the peer still sends (a refused body), so the
            // reply is not lost to a reset when the socket closes with bytes unread; for 2 s
            // at most, however slowly it sends, so a slot is never held longer.
            c.shutdownOutput()
            cutter.schedule({ quietClose(c) }, DRAIN_MS, TimeUnit.MILLISECONDS)
            c.soTimeout = 1000
            val sink = ByteArray(4096)
            val input = c.getInputStream()
            var left = 65536
            while (left > 0) {
                val k = input.read(sink)
                if (k < 0) break
                left -= k
            }
        } catch (_: Exception) {
            // a peer that went away or sent garbage
        } finally {
            cut.cancel(false)
            quietClose(c)
        }
    }

    internal class Request(val method: String, val path: String, val headers: Map<String, List<String>>, val body: ByteArray?, val bodyError: Int)

    /** [key] is the key the call was checked with: its proof and seals use the same one, even
     *  when a new pairing code arrives meanwhile. */
    internal class Answer(val status: Int, val body: Map<String, Any?>, val nonce: String? = null, val key: ByteArray? = null)

    /** Same checks in the same order as control.py. */
    internal fun handle(r: Request): Answer {
        val k = key // read once: the check, the seals and the proof all use this one
        val a = handleWith(r, k)
        return Answer(a.status, a.body, a.nonce, k)
    }

    private fun handleWith(r: Request, k: ByteArray): Answer {
        if (r.method != "GET" && r.method != "POST") return Answer(405, mapOf("error" to "method"))
        if (!hostOk(r)) return Answer(403, mapOf("error" to "host"))
        if (ONE_EACH.any { (r.headers[it]?.size ?: 0) > 1 }) return Answer(400, mapOf("error" to "headers"))
        if (r.method == "GET") {
            if (r.path == "/v1/hello") return Answer(200, linkedMapOf("app" to "shear-privacy-vpn", "api" to API))
            val (st, n) = signed(r, ByteArray(0), k)
            if (n == null) return refused(st)
            if (r.path == "/v1/status") return Answer(200, target.status(), n)
            return Answer(404, mapOf("error" to "path"), n)
        }
        if (r.headers.containsKey("transfer-encoding")) return Answer(400, mapOf("error" to "headers"))
        val type = (header(r, "content-type") ?: "").split(";").map { it.trim().lowercase(Locale.ROOT) }
        if (type[0] != "application/json" || type.drop(1).any { it != "" && it != "charset=utf-8" }) {
            return Answer(415, mapOf("error" to "type"))
        }
        if (r.bodyError == 413 || r.body == null) return Answer(413, mapOf("error" to "size"))
        val (st, n) = signed(r, r.body, k)
        if (n == null) return refused(st)
        val body = try {
            val text = if (r.body.isEmpty()) "{}" else strictUtf8(r.body)
            MiniJson.parse(text) as? Map<*, *> ?: throw MiniJson.JsonException("not an object")
        } catch (_: Exception) {
            return Answer(400, mapOf("error" to "json"), n)
        }
        return when (r.path) {
            "/v1/connect" -> {
                val country = when (val v = body["country"]) {
                    null -> if (body.containsKey("country")) "None" else "FI"
                    is String -> v
                    else -> v.toString()
                }
                Answer(200, target.connect(country, body["killSwitch"] == true), n)
            }
            "/v1/disconnect" -> Answer(200, target.disconnect(), n)
            "/v1/credit" -> {
                val secret = ControlAuth.unseal(k, "credit", n, body["credit"], 32)
                val rate = body["consentedRate"]
                if (secret == null || !(rate == null || (rate is Long && rate > 0))) return Answer(400, mapOf("error" to "credit"), n)
                Answer(200, linkedMapOf("billing" to target.setCredit(secret, rate as Long?)), n)
            }
            "/v1/receipt" -> {
                val cid = hexOrNull(body["creditId"], 48)
                val rho = ControlAuth.unseal(k, "rho", n, body["rho"], 48)
                val rr = ControlAuth.unseal(k, "r", n, body["r"], 32)
                val value = body["value"]
                if (cid == null || rho == null || rr == null || value !is Long || value < 0) return Answer(400, mapOf("error" to "receipt"), n)
                Answer(200, target.receipt(cid, value, rho, rr), n)
            }
            else -> Answer(404, mapOf("error" to "path"), n)
        }
    }

    private fun refused(st: Int) = Answer(st, mapOf("error" to if (st == 503) "busy" else "pairing"))

    /** (200, nonce) when the call is signed with the code, fresh and new; (401 or 503, null) else. */
    private fun signed(r: Request, body: ByteArray, k: ByteArray): Pair<Int, String?> {
        val value = r.headers[AUTH_HEADER]?.singleOrNull() ?: return Pair(401, null)
        val (t, n) = ControlAuth.check(k, r.method, r.path, value, body) ?: return Pair(401, null)
        val st = fresh(t, n)
        return Pair(st, if (st == 200) n else null)
    }

    private fun strictUtf8(b: ByteArray): String =
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(b)).toString()

    private fun header(r: Request, name: String): String? = r.headers[name]?.firstOrNull()

    private fun hexOrNull(v: Any?, n: Int): ByteArray? {
        if (v !is String || v.length != 2 * n || !v.all { it in '0'..'9' || it in 'a'..'f' }) return null // lower case, as control.py
        return ByteArray(n) { v.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    private fun hostOk(r: Request): Boolean {
        val hosts = r.headers["host"] ?: return false
        if (hosts.size != 1 || r.headers.containsKey("origin")) return false
        val p = boundPort
        return hosts[0] == "127.0.0.1:$p" || hosts[0] == "localhost:$p"
    }

    /** Request line, headers (8 KiB at most) and a Content-Length body; null when malformed. */
    private fun readRequest(input: InputStream): Request? {
        val limit = LimitedReader(input, MAX_HEAD)
        val line = limit.line() ?: return null
        val parts = line.split(" ")
        if (parts.size != 3 || !parts[2].startsWith("HTTP/1.")) return null
        val headers = HashMap<String, MutableList<String>>()
        while (true) {
            val h = limit.line() ?: return null
            if (h.isEmpty()) break
            val colon = h.indexOf(':')
            if (colon <= 0) return null
            headers.getOrPut(h.substring(0, colon).trim().lowercase(Locale.ROOT)) { ArrayList() }
                .add(h.substring(colon + 1).trim())
        }
        var body: ByteArray? = ByteArray(0)
        var bodyError = 0
        if (parts[0] == "POST") {
            if (headers.containsKey("transfer-encoding")) {
                bodyError = 400
                body = null
            } else {
                val n = headers["content-length"]?.singleOrNull()?.toIntOrNull() ?: if (headers.containsKey("content-length")) -1 else 0
                if (n < 0 || n > MAX_BODY) {
                    bodyError = 413
                    body = null
                } else {
                    body = readExactly(input, n) ?: return null
                }
            }
        }
        return Request(parts[0], parts[1], headers, body, bodyError)
    }

    private fun readExactly(input: InputStream, n: Int): ByteArray? {
        val out = ByteArray(n)
        var got = 0
        while (got < n) {
            val k = input.read(out, got, n - got)
            if (k < 0) return null
            got += k
        }
        return out
    }

    /** Reads CRLF (or LF) lines, with a cap on the whole header block. */
    private class LimitedReader(private val input: InputStream, private var left: Int) {
        fun line(): String? {
            val b = ByteArrayOutputStream()
            while (true) {
                if (left-- <= 0) return null
                val c = input.read()
                if (c < 0) return null
                if (c == '\n'.code) break
                b.write(c)
            }
            val raw = b.toByteArray()
            val n = if (raw.isNotEmpty() && raw.last() == '\r'.code.toByte()) raw.size - 1 else raw.size
            return String(raw, 0, n, Charsets.ISO_8859_1)
        }
    }

    companion object {
        const val API = 2
        const val DRAIN_MS = 2000L
        private const val AUTH_HEADER = "x-spv-auth"
        private val ONE_EACH = listOf("content-type", "content-length", AUTH_HEADER, "transfer-encoding")
        const val DEFAULT_PORT = 47830
        const val MAX_BODY = 4096
        const val MAX_HEAD = 8192
        const val MAX_CLIENTS = 4
        const val TIMEOUT_MS = 5000
        const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

        /** Dashes, spaces and case are ignored. */
        fun normalise(code: String): String =
            code.uppercase(Locale.ROOT).filter { it in CODE_ALPHABET }

        private fun checked(code: String): String {
            val n = normalise(code)
            require(n.length == 24) { "pairing code must be 24 characters" }
            return n
        }

        fun reason(code: Int) = when (code) {
            200 -> "OK"
            400 -> "Bad Request"
            401 -> "Unauthorized"
            403 -> "Forbidden"
            404 -> "Not Found"
            405 -> "Method Not Allowed"
            413 -> "Payload Too Large"
            415 -> "Unsupported Media Type"
            503 -> "Service Unavailable"
            else -> "Error"
        }

        private fun quietClose(c: Socket) {
            try {
                c.close()
            } catch (_: IOException) {
            }
        }
    }
}
