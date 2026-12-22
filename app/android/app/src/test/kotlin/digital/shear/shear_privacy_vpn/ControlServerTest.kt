package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.control.ControlAuth
import digital.shear.shear_privacy_vpn.control.ControlKeeper
import digital.shear.shear_privacy_vpn.control.ControlServer
import digital.shear.shear_privacy_vpn.control.ControlTarget
import digital.shear.shear_privacy_vpn.control.MiniJson
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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
        "state" to "off", "country" to "FI", "label" to "ShearVPN", "killSwitch" to false,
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
        override fun setCredit(secret: ByteArray, consentedRate: Long?): Map<String, Any?>? {
            calls += "credit ${ControlAuth.hex(secret)} $consentedRate"
            return null
        }
        override fun receipt(creditId: ByteArray, value: Long, rho: ByteArray, r: ByteArray): Map<String, Any?> {
            calls += "receipt ${creditId.size} $value ${ControlAuth.hex(rho)} ${ControlAuth.hex(r)}"
            return linkedMapOf("state" to "pending", "bytesLeft" to 0L, "reason" to "unseen")
        }
    }
    private lateinit var server: ControlServer
    private val port get() = server.boundPort

    @Before
    fun up() {
        server = ControlServer(target, code, port = 0, clock = { nowSec })
        server.start()
    }

    @After
    fun down() = server.stop()

    private class Reply(val status: Int, val head: String, val body: Any?, val text: String = "")

    private var nowSec = 1_767_225_600L
    private val key get() = ControlAuth.key(code)

    /** The proof header of an answer, or null. */
    private fun proofOf(r: Reply): String? =
        r.head.split("\r\n").firstOrNull { it.startsWith("X-Spv-Proof: ") }?.substring(13)

    private fun proven(r: Reply, n: String, k: ByteArray = key): Boolean =
        proofOf(r) == ControlAuth.proof(k, n, r.status, r.text.toByteArray(Charsets.UTF_8))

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
            return Reply(status, head, MiniJson.parse(text.substring(split + 4)), text.substring(split + 4))
        }
    }

    private fun call(
        method: String,
        path: String,
        host: String? = "127.0.0.1:$port",
        signWith: String? = code,
        type: String? = "application/json",
        body: String? = null,
        extra: String = "",
        nonce: ByteArray = ControlAuth.nonce(),
        t: Long = nowSec,
    ): Reply {
        val sb = StringBuilder("$method $path HTTP/1.1\r\n")
        if (host != null) sb.append("Host: $host\r\n")
        if (signWith != null) {
            val auth = ControlAuth.authHeader(ControlAuth.key(signWith), method, path, t, nonce, (body ?: "").toByteArray(Charsets.UTF_8))
            sb.append("X-Spv-Auth: $auth\r\n")
        }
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
        val r = call("GET", "/v1/hello", signWith = null)
        assertEquals(200, r.status)
        assertEquals(mapOf("app" to "shear-privacy-vpn", "api" to 2L), r.body)
        assertNull("hello proves nothing", proofOf(r))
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
        assertEquals(200, call("GET", "/v1/hello", signWith = null).status)
    }

    @Test
    fun theCodeIsNeededAndNeverCrossesTheSocket() {
        assertEquals(401, call("GET", "/v1/status", signWith = null).status)
        assertEquals(401, call("GET", "/v1/status", signWith = "ABCD-EFGH-JKLM-NPQR-STUV-WXYA").status)
        assertEquals(401, call("GET", "/v1/status", signWith = null, extra = "Authorization: Bearer $code\r\n").status)
        assertEquals(401, call("POST", "/v1/connect", signWith = null, body = "{}").status)
        assertTrue(calls.isEmpty())
        // Dashes and case are ignored.
        val n = ControlAuth.nonce()
        val r = call("GET", "/v1/status", signWith = "abcdefghjklmnpqrstuvwxyz", nonce = n)
        assertEquals(200, r.status)
        assertTrue("the answer proves the code", proven(r, ControlAuth.hex(n)))
        assertEquals(fixed.keys.toList(), (r.body as Map<*, *>).keys.toList())
    }

    @Test
    fun aRequestIsGoodOnceAndOnlyNearNow() {
        val n = ControlAuth.nonce()
        assertEquals(200, call("GET", "/v1/status", nonce = n).status)
        assertEquals(401, call("GET", "/v1/status", nonce = n).status)
        assertEquals(401, call("GET", "/v1/status", t = nowSec - 61).status)
        assertEquals(401, call("GET", "/v1/status", t = nowSec + 61).status)
        assertEquals(200, call("GET", "/v1/status", t = nowSec + 60).status)
    }

    @Test
    fun theSignatureCoversMethodPathAndBody() {
        val n = ControlAuth.nonce()
        val auth = ControlAuth.authHeader(key, "POST", "/v1/connect", nowSec, n, "{\"country\":\"FI\"}".toByteArray())
        val tampered = "{\"country\":\"SE\"}"
        assertEquals(401, raw("POST /v1/connect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nX-Spv-Auth: $auth\r\nContent-Length: ${tampered.length}\r\n\r\n$tampered").status)
        assertEquals(401, raw("POST /v1/disconnect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nX-Spv-Auth: $auth\r\nContent-Length: 15\r\n\r\n{\"country\":\"FI\"}").status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun aFullNonceTableSaysBusyRatherThanForgetting() {
        server.nonceMax = 3
        repeat(3) { assertEquals(200, call("GET", "/v1/status").status) }
        assertEquals(503, call("GET", "/v1/status").status)
        nowSec += 121 // they age out
        assertEquals(200, call("GET", "/v1/status").status)
    }

    @Test
    fun oneOfEachHeaderAndUtf8Only() {
        val n = ControlAuth.nonce()
        val body = "{}"
        val auth = ControlAuth.authHeader(key, "POST", "/v1/connect", nowSec, n, body.toByteArray())
        assertEquals(400, raw("POST /v1/connect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nX-Spv-Auth: $auth\r\nX-Spv-Auth: $auth\r\nContent-Length: 2\r\n\r\n{}").status)
        assertEquals(400, raw("POST /v1/connect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nX-Spv-Auth: $auth\r\nContent-Length: 2\r\n\r\n{}").status)
        assertEquals(415, call("POST", "/v1/connect", type = "application/json; charset=utf-16", body = "{}").status)
        // Bytes that are not UTF-8 (0xff), signed as they are sent.
        val bad = "{\"country\":\"\u00ff\"}"
        val badAuth = ControlAuth.authHeader(key, "POST", "/v1/connect", nowSec, ControlAuth.nonce(), bad.toByteArray(Charsets.ISO_8859_1))
        assertEquals(400, raw("POST /v1/connect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nX-Spv-Auth: $badAuth\r\nContent-Length: ${bad.length}\r\n\r\n$bad").status)
        assertTrue(calls.isEmpty())
    }

    @Test
    fun theVectorsHold() {
        val v = Repo.json("tests/vectors/control.json")
        val k = ControlAuth.key(v["code"] as String)
        assertEquals(v["key"], ControlAuth.hex(k))
        assertEquals(v["auth"], ControlAuth.authHeader(k, v["method"] as String, v["path"] as String, v["t"] as Long, ControlAuth.unhex(v["n"] as String), (v["body"] as String).toByteArray()))
        assertEquals(v["proof"], ControlAuth.proof(k, v["n"] as String, (v["status"] as Long).toInt(), (v["answer"] as String).toByteArray()))
        assertEquals(v["sealedCredit"], ControlAuth.seal(k, "credit", v["n"] as String, ControlAuth.unhex(v["credit"] as String)))
        assertEquals(v["sealedRho"], ControlAuth.seal(k, "rho", v["n"] as String, ControlAuth.unhex(v["rho"] as String)))
        assertEquals(v["sealedR"], ControlAuth.seal(k, "r", v["n"] as String, ControlAuth.unhex(v["r"] as String)))
        assertEquals(v["getAuth"], ControlAuth.authHeader(k, "GET", v["getPath"] as String, v["t"] as Long, ControlAuth.unhex(v["n"] as String), ByteArray(0)))
    }

    @Test
    fun aNewCodeReplacesTheOld() {
        server.setCode("2345-6789-ABCD-EFGH-JKLM-NPQR")
        assertEquals(401, call("GET", "/v1/status").status)
        assertEquals(200, call("GET", "/v1/status", signWith = "23456789ABCDEFGHJKLMNPQR").status)
    }

    @Test
    fun noPreflightAndNoOtherMethods() {
        assertEquals(405, call("OPTIONS", "/v1/connect", signWith = null).status)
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

    // ---- Continuum hands the app the credit and a payment's opening

    /** A signed POST whose fields named in [sealed] are sealed with the call's nonce. */
    private fun post(path: String, fields: Map<String, Any?>, sealed: Map<String, ByteArray> = emptyMap(), withCode: Boolean = true): Reply {
        val n = ControlAuth.nonce()
        val all = LinkedHashMap(fields)
        for ((label, f) in sealed) all[label] = ControlAuth.seal(key, label, ControlAuth.hex(n), f)
        return call("POST", path, body = MiniJson.write(all), signWith = if (withCode) code else null, nonce = n)
    }

    @Test
    fun creditNeedsTheCodeAndASealed32ByteSecret() {
        val secret = ByteArray(32) { it.toByte() }
        assertEquals(401, post("/v1/credit", emptyMap(), mapOf("credit" to secret), withCode = false).status)
        for (bad in listOf(mapOf("credit" to "zz"), mapOf("credit" to "00".repeat(31)), emptyMap(), mapOf("credit" to "AB".repeat(32)))) {
            assertEquals(bad.toString(), 400, post("/v1/credit", bad).status)
        }
        for (bad in listOf(mapOf("consentedRate" to -1L), mapOf("consentedRate" to true))) {
            assertEquals(bad.toString(), 400, post("/v1/credit", bad, mapOf("credit" to secret)).status)
        }
        assertEquals(200, post("/v1/credit", mapOf("consentedRate" to 1000000000L), mapOf("credit" to secret)).status)
        assertEquals("credit ${ControlAuth.hex(secret)} 1000000000", calls.last())
    }

    @Test
    fun aReceiptIsCheckedThenPassedOn() {
        val plain = mapOf("creditId" to "01".repeat(48), "value" to 10000000000L)
        val sealed = mapOf("rho" to ByteArray(48) { 2 }, "r" to ByteArray(32) { 3 })
        assertEquals(401, post("/v1/receipt", plain, sealed, withCode = false).status)
        assertEquals(400, post("/v1/receipt", plain + ("value" to -1L), sealed).status)
        assertEquals(400, post("/v1/receipt", plain + mapOf("rho" to "02".repeat(48), "r" to "03")).status)
        val r = post("/v1/receipt", plain, sealed)
        assertEquals(200, r.status)
        assertEquals("receipt 48 10000000000 ${ControlAuth.hex(ByteArray(48) { 2 })} ${ControlAuth.hex(ByteArray(32) { 3 })}", calls.last())
    }

    @Test
    fun aPeerThatTricklesAfterTheAnswerIsCutWithinTwoSeconds() {
        val lo = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        Socket(lo, port).use { s ->
            s.soTimeout = 15_000
            val body = "{\"a\":\"" + "x".repeat(5000) + "\"}"
            val out = s.getOutputStream()
            // Refused for its size; then it keeps sending a byte now and then.
            out.write("POST /v1/connect HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n".toByteArray())
            out.flush()
            val t = System.currentTimeMillis()
            try {
                while (System.currentTimeMillis() - t < 10_000) {
                    out.write("x".toByteArray())
                    out.flush()
                    Thread.sleep(300)
                }
            } catch (_: java.io.IOException) {
            }
            assertTrue("held ${System.currentTimeMillis() - t} ms", System.currentTimeMillis() - t < 4000)
        }
    }

    @Test
    fun aClientThatTricklesItsRequestIsCutOffAtTheDeadline() {
        val lo = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        Socket(lo, port).use { s ->
            val t = System.currentTimeMillis()
            val out = s.getOutputStream()
            out.write("GET /v1/status HTTP/1.1\r\n".toByteArray())
            try {
                while (System.currentTimeMillis() - t < ControlServer.TIMEOUT_MS + 4000) {
                    out.write("X".toByteArray()) // a byte now and then: never idle, never done
                    out.flush()
                    Thread.sleep(500)
                }
            } catch (_: java.io.IOException) {
            }
            assertTrue("took ${System.currentTimeMillis() - t} ms", System.currentTimeMillis() - t < ControlServer.TIMEOUT_MS + 2000)
        }
    }

    @Test
    fun aCreditInUpperCaseHexIsRefusedAsInPython() {
        assertEquals(400, post("/v1/credit", mapOf("credit" to "AB".repeat(32))).status)
    }

    @Test
    fun aCallSignedBeforeTheServerStartedIsRefused() {
        server.started = nowSec
        assertEquals(401, call("GET", "/v1/status", t = nowSec - 5).status)
        assertEquals(200, call("GET", "/v1/status", t = nowSec).status)
    }

    @Test
    fun noOtherSocketCanBindThePortBesideIt() {
        val s = java.net.ServerSocket()
        try {
            s.reuseAddress = true
            assertThrows(java.io.IOException::class.java) {
                s.bind(java.net.InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port))
            }
        } finally {
            s.close()
        }
    }

    @Test
    fun aNewCodeDuringACallNeverMixesTwoKeys() {
        // The answer is proved with the key the call was checked with, read once.
        val n = ControlAuth.nonce()
        val r = call("GET", "/v1/status", nonce = n)
        assertTrue(proven(r, ControlAuth.hex(n)))
        val a = server.handle(ControlServer.Request("GET", "/v1/status", mapOf("host" to listOf("127.0.0.1:$port"),
            "x-spv-auth" to listOf(ControlAuth.authHeader(key, "GET", "/v1/status", nowSec, ControlAuth.nonce(), ByteArray(0)))), ByteArray(0), 0))
        assertTrue(a.key != null && a.key!!.contentEquals(key))
    }

    private fun freePort(): Int = java.net.ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { it.localPort }

    @Test
    fun theServerBindsAgainAtOnceAfterServingACall() {
        val p = freePort()
        val first = ControlServer(target, code, port = p, clock = { nowSec })
        first.start()
        server.stop()
        server = first
        assertEquals(200, call("GET", "/v1/status").status)
        first.stop()
        val second = ControlServer(target, code, port = p, clock = { nowSec })
        second.start() // the closed connection's TIME_WAIT does not keep the port
        server = second
        assertEquals(200, call("GET", "/v1/status").status)
    }

    @Test
    fun aPortFreedLaterIsBoundWithTheNewestCodeNotTheFirst() {
        val p = freePort()
        val squat = java.net.ServerSocket()
        squat.bind(java.net.InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), p), 1)
        val keeper = ControlKeeper({ c -> ControlServer(target, c, port = p, clock = { nowSec }) }, retryMs = 50)
        val a = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
        val b = "BCDE-FGHJ-KLMN-PQRS-TUVW-XYZ2"
        try {
            assertEquals(false, keeper.start(a))
            assertEquals(false, keeper.start(b)) // the user made a new code while the port was taken
            squat.close()
            val end = System.currentTimeMillis() + 5_000
            while (!keeper.listening && System.currentTimeMillis() < end) Thread.sleep(20)
            assertTrue(keeper.listening)
            server.stop()
            server = keeper.current!!
            assertEquals(200, call("GET", "/v1/status", signWith = b).status)
            assertEquals(401, call("GET", "/v1/status", signWith = a).status)
        } finally {
            squat.close()
            keeper.stop()
        }
    }
}
