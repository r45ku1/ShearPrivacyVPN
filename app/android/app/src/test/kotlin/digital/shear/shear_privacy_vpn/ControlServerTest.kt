package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.control.ControlServer
import digital.shear.shear_privacy_vpn.control.ControlTarget
import digital.shear.shear_privacy_vpn.control.MiniJson
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket

/** The loopback control API, as spv_engine/control.py. */
class ControlServerTest {
    private val code = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
    private val calls = mutableListOf<String>()
    private val fixed = linkedMapOf<String, Any?>(
        "state" to "off", "country" to "FI", "label" to "Finland", "killSwitch" to false,
        "connectedFor" to 0, "error" to null, "dns" to "off", "ipv6" to "off",
    )
    private val target = object : ControlTarget {
        override fun status() = fixed
        override fun connect(country: String, killSwitch: Boolean): Map<String, Any?> {
            calls += "connect $country $killSwitch"
            return fixed
        }
        override fun disconnect(): Map<String, Any?> {
            calls += "disconnect"
            return fixed
        }
    }
    private lateinit var server: ControlServer
    private val port get() = server.boundPort

    @Before
    fun up() {
        server = ControlServer(target, code, port = 0)
        server.start()
    }

    @After
    fun down() = server.stop()

    private class Reply(val status: Int, val head: String, val body: Any?)

    private fun raw(request: String): Reply {
        Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port).use { s ->
            s.soTimeout = 5000
            s.getOutputStream().write(request.toByteArray(Charsets.ISO_8859_1))
            s.getOutputStream().flush()
            val out = ByteArrayOutputStream()
            s.getInputStream().copyTo(out)
            val text = out.toString("UTF-8")
            val split = text.indexOf("\r\n\r\n")
            val head = text.substring(0, split)
            val status = head.substring(9, 12).toInt()
            return Reply(status, head, MiniJson.parse(text.substring(split + 4)))
        }
    }

    private fun call(
        method: String,
        path: String,
        host: String? = "127.0.0.1:$port",
        auth: String? = "Bearer $code",
        type: String? = "application/json",
        body: String? = null,
        extra: String = "",
    ): Reply {
        val sb = StringBuilder("$method $path HTTP/1.1\r\n")
        if (host != null) sb.append("Host: $host\r\n")
        if (auth != null) sb.append("Authorization: $auth\r\n")
        if (body != null) {
            if (type != null) sb.append("Content-Type: $type\r\n")
            sb.append("Content-Length: ${body.toByteArray().size}\r\n")
        }
        sb.append(extra)
        sb.append("\r\n")
        if (body != null) sb.append(body)
        return raw(sb.toString())
    }

    @Test
    fun listensOnLoopbackOnly() {
        val a = server.boundAddress!!
        assertTrue(a is Inet4Address)
        assertEquals("127.0.0.1", a.hostAddress)
    }

    @Test
    fun helloNeedsNoCode() {
        val r = call("GET", "/v1/hello", auth = null)
        assertEquals(200, r.status)
        assertEquals(mapOf("app" to "shear-privacy-vpn", "api" to 1L), r.body)
        assertTrue(r.head.contains("Content-Type: application/json"))
        assertTrue(r.head.contains("Cache-Control: no-store"))
        assertTrue(!r.head.contains("Access-Control"))
    }

    @Test
    fun wrongHostIsRefused() {
        assertEquals(403, call("GET", "/v1/hello", host = "evil.example:$port").status)
        assertEquals(403, call("GET", "/v1/status", host = "127.0.0.1").status)
        assertEquals(403, call("GET", "/v1/status", host = null).status)
        assertEquals(403, call("POST", "/v1/connect", host = "127.0.0.1:1", body = "{}").status)
        // Two Host headers are one too many.
        assertEquals(403, call("GET", "/v1/hello", extra = "Host: evil.example\r\n").status)
        assertEquals(200, call("GET", "/v1/status", host = "localhost:$port").status)
    }

    @Test
    fun aRequestFromAWebPageIsRefused() {
        // A browser adds Origin; the vortice and the app never do.
        assertEquals(403, call("GET", "/v1/status", extra = "Origin: https://evil.example\r\n").status)
        assertEquals(403, call("POST", "/v1/connect", extra = "Origin: null\r\n", body = "{}").status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun anIdleConnectionIsClosedAndAtMostFourAreServed() {
        val lo = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val idle = (1..ControlServer.MAX_CLIENTS).map { Socket(lo, port).also { it.soTimeout = 10_000 } }
        try {
            Thread.sleep(300)
            // A fifth is closed at once, unanswered.
            Socket(lo, port).use { s ->
                s.soTimeout = 3000
                assertEquals(-1, s.getInputStream().read())
            }
            // The silent four are dropped after the timeout.
            val t = System.currentTimeMillis()
            assertEquals(-1, idle[0].getInputStream().read())
            assertTrue(System.currentTimeMillis() - t < ControlServer.TIMEOUT_MS + 3000)
        } finally {
            idle.forEach { it.close() }
        }
        Thread.sleep(300)
        assertEquals(200, call("GET", "/v1/hello", auth = null).status)
    }

    @Test
    fun theCodeIsNeeded() {
        assertEquals(401, call("GET", "/v1/status", auth = null).status)
        assertEquals(401, call("GET", "/v1/status", auth = "Bearer ABCD-EFGH-JKLM-NPQR-STUV-WXYA").status)
        assertEquals(401, call("GET", "/v1/status", auth = "bearer $code").status)
        assertEquals(401, call("GET", "/v1/status", auth = "Basic $code").status)
        assertEquals(401, call("POST", "/v1/connect", auth = null, body = "{}").status)
        assertTrue(calls.isEmpty())
        // Dashes and case are ignored.
        val r = call("GET", "/v1/status", auth = "Bearer abcdefghjklmnpqrstuvwxyz")
        assertEquals(200, r.status)
        assertEquals(fixed.keys.toList(), (r.body as Map<*, *>).keys.toList())
    }

    @Test
    fun aNewCodeReplacesTheOld() {
        server.setCode("2345-6789-ABCD-EFGH-JKLM-NPQR")
        assertEquals(401, call("GET", "/v1/status").status)
        assertEquals(200, call("GET", "/v1/status", auth = "Bearer 23456789ABCDEFGHJKLMNPQR").status)
    }

    @Test
    fun noPreflightAndNoOtherMethods() {
        assertEquals(405, call("OPTIONS", "/v1/connect", auth = null).status)
        assertEquals(405, call("PUT", "/v1/connect", body = "{}").status)
        assertEquals(405, call("DELETE", "/v1/status").status)
    }

    @Test
    fun postBodiesAreChecked() {
        assertEquals(415, call("POST", "/v1/connect", type = "text/plain", body = "{}").status)
        assertEquals(415, call("POST", "/v1/connect", type = null, body = "{}").status)
        assertEquals(200, call("POST", "/v1/disconnect", type = "application/json; charset=utf-8", body = "{}").status)
        assertEquals(413, call("POST", "/v1/connect", body = "{\"a\":\"" + "x".repeat(4100) + "\"}").status)
        assertEquals(413, call("POST", "/v1/connect", extra = "Content-Type: application/json\r\nContent-Length: nope\r\n").status)
        assertEquals(400, call("POST", "/v1/connect", body = "{nope").status)
        assertEquals(400, call("POST", "/v1/connect", body = "[]").status)
        assertEquals(400, call("POST", "/v1/connect", body = "null").status)
        assertEquals(404, call("POST", "/v1/elsewhere", body = "{}").status)
        assertEquals(listOf("disconnect"), calls)
    }

    @Test
    fun connectAndDisconnect() {
        assertEquals(200, call("POST", "/v1/connect", body = "{\"country\":\"FI\",\"killSwitch\":true}").status)
        assertEquals(200, call("POST", "/v1/connect", body = "{\"killSwitch\":1}").status)
        // No body at all reads as {}.
        assertEquals(200, call("POST", "/v1/connect", extra = "Content-Type: application/json\r\n").status)
        assertEquals(200, call("POST", "/v1/connect", body = "{\"country\":\"SE\"}").status)
        assertEquals(200, call("POST", "/v1/disconnect", body = "{}").status)
        assertEquals(
            listOf("connect FI true", "connect FI false", "connect FI false", "connect SE false", "disconnect"),
            calls,
        )
    }

    @Test
    fun pathsAreExact() {
        assertEquals(404, call("GET", "/v1/status?x=1").status)
        assertEquals(404, call("GET", "/v1/").status)
        assertEquals(400, raw("garbage\r\n\r\n").status)
    }

    @Test
    fun aBadCodeIsRefusedAtStart() {
        try {
            ControlServer(target, "SHORT", port = 0)
            throw AssertionError("a short code was accepted")
        } catch (_: IllegalArgumentException) {
        }
        assertNull(MiniJson.parse("null"))
    }
}
