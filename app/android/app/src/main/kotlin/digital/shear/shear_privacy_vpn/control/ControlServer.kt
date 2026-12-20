package digital.shear.shear_privacy_vpn.control

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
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
}

/**
 * The app's control API: loopback only, for the Continuum vortice (spv_engine/control.py).
 *
 *   GET  /v1/hello        {"app":"shear-privacy-vpn","api":1}   (no pairing code needed)
 *   GET  /v1/status       the status (pairing code needed)
 *   POST /v1/connect      {"country":"FI","killSwitch":false}
 *   POST /v1/disconnect   {}
 *
 * What keeps other apps and web pages out:
 *  - it listens on 127.0.0.1 only, and drops a peer that is not loopback;
 *  - the Host header must be the loopback address and port (no DNS rebinding), and
 *    there must be exactly one;
 *  - a request with an Origin header (one a browser made) is refused;
 *  - a browser page cannot add the Authorization header across origins without a
 *    preflight, and the API answers no preflight (no CORS, OPTIONS is refused);
 *  - POST bodies must be application/json, at most 4096 bytes;
 *  - the pairing code is compared in constant time;
 *  - a connection that says nothing is closed after 5 s, and at most 4 are served at
 *    once (a fifth is closed at once).
 * Nothing is logged and nothing is written.
 */
internal class ControlServer(private val target: ControlTarget, pairingCode: String, private val port: Int = DEFAULT_PORT) {
    @Volatile
    private var code: ByteArray = checked(pairingCode)

    private var server: ServerSocket? = null
    private var acceptor: Thread? = null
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
            s.reuseAddress = true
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
        code = checked(pairingCode)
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
        try {
            c.soTimeout = TIMEOUT_MS
            c.tcpNoDelay = true
            val req = readRequest(c.getInputStream())
            val (status, body) = if (req == null) Pair(400, mapOf("error" to "request")) else handle(req)
            val raw = MiniJson.write(body).toByteArray(Charsets.UTF_8)
            val head = "HTTP/1.1 $status ${reason(status)}\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: ${raw.size}\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n"
            val out = c.getOutputStream()
            out.write(head.toByteArray(Charsets.US_ASCII))
            out.write(raw)
            out.flush()
            // Half-close, then drain what the peer still sends (a refused body), so the
            // reply is not lost to a reset when the socket closes with bytes unread.
            c.shutdownOutput()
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
            quietClose(c)
        }
    }

    internal class Request(val method: String, val path: String, val headers: Map<String, List<String>>, val body: ByteArray?, val bodyError: Int)

    /** Same checks in the same order as control.py. */
    internal fun handle(r: Request): Pair<Int, Map<String, Any?>> {
        if (r.method != "GET" && r.method != "POST") return Pair(405, mapOf("error" to "method"))
        if (!hostOk(r)) return Pair(403, mapOf("error" to "host"))
        if (r.method == "GET") {
            if (r.path == "/v1/hello") return Pair(200, linkedMapOf("app" to "shear-privacy-vpn", "api" to API))
            if (!authed(r)) return Pair(401, mapOf("error" to "pairing"))
            if (r.path == "/v1/status") return Pair(200, target.status())
            return Pair(404, mapOf("error" to "path"))
        }
        if (!authed(r)) return Pair(401, mapOf("error" to "pairing"))
        val type = header(r, "content-type") ?: ""
        if (type.split(";")[0].trim() != "application/json") return Pair(415, mapOf("error" to "type"))
        if (r.bodyError == 413 || r.body == null && r.bodyError != 400) return Pair(413, mapOf("error" to "size"))
        if (r.bodyError == 400 || r.body == null) return Pair(400, mapOf("error" to "json"))
        val body = try {
            val text = if (r.body.isEmpty()) "{}" else String(r.body, Charsets.UTF_8)
            MiniJson.parse(text) as? Map<*, *> ?: throw MiniJson.JsonException("not an object")
        } catch (_: Exception) {
            return Pair(400, mapOf("error" to "json"))
        }
        return when (r.path) {
            "/v1/connect" -> {
                val country = when (val v = body["country"]) {
                    null -> if (body.containsKey("country")) "None" else "FI"
                    is String -> v
                    else -> v.toString()
                }
                Pair(200, target.connect(country, body["killSwitch"] == true))
            }
            "/v1/disconnect" -> Pair(200, target.disconnect())
            else -> Pair(404, mapOf("error" to "path"))
        }
    }

    private fun header(r: Request, name: String): String? = r.headers[name]?.firstOrNull()

    private fun hostOk(r: Request): Boolean {
        val hosts = r.headers["host"] ?: return false
        if (hosts.size != 1 || r.headers.containsKey("origin")) return false
        val p = boundPort
        return hosts[0] == "127.0.0.1:$p" || hosts[0] == "localhost:$p"
    }

    private fun authed(r: Request): Boolean {
        val got = r.headers["authorization"]?.singleOrNull() ?: return false
        if (!got.startsWith("Bearer ")) return false
        return MessageDigest.isEqual(normalise(got.substring(7)).toByteArray(Charsets.US_ASCII), code)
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
        const val API = 1
        const val DEFAULT_PORT = 47830
        const val MAX_BODY = 4096
        const val MAX_HEAD = 8192
        const val MAX_CLIENTS = 4
        const val TIMEOUT_MS = 5000
        const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

        /** Dashes, spaces and case are ignored. */
        fun normalise(code: String): String =
            code.uppercase(Locale.ROOT).filter { it in CODE_ALPHABET }

        private fun checked(code: String): ByteArray {
            val n = normalise(code)
            require(n.length == 24) { "pairing code must be 24 characters" }
            return n.toByteArray(Charsets.US_ASCII)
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
