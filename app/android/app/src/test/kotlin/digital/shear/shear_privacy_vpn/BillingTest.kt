package digital.shear.shear_privacy_vpn

import digital.shear.shear_privacy_vpn.rpt.BillInfo
import digital.shear.shear_privacy_vpn.rpt.BillInfoAssembler
import digital.shear.shear_privacy_vpn.rpt.Billing
import digital.shear.shear_privacy_vpn.rpt.Wire
import digital.shear.shear_privacy_vpn.rpt.hex
import digital.shear.shear_privacy_vpn.rpt.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Billing frames, byte for byte as the Python side makes them (tests/vectors/billing_frames.json). */
class BillingTest {
    private val v = Repo.json("tests/vectors/billing_frames.json")

    @Suppress("UNCHECKED_CAST")
    private fun parts(key: String) = (v[key] as List<String>).map { it.toByteArray(Charsets.UTF_8) }

    @Test
    fun billingFramesAreSessionFramesAndBusyIsNot() {
        for (t in listOf(Wire.BILL_INFO, Wire.CREDIT_USE, Wire.RECEIPT, Wire.CREDIT)) assertTrue(Wire.isSessionType(t))
        assertFalse(Wire.isSessionType(Wire.BUSY))
        assertEquals(0x09, Wire.BILL_INFO)
        assertEquals(0x0d, Wire.BUSY)
    }

    @Test
    fun busyIsReadAsPythonWritesIt() {
        @Suppress("UNCHECKED_CAST")
        val b = v["busy"] as Map<String, Any?>
        val frame = hex(b["frame"] as String)
        assertEquals(Wire.BUSY, Wire.peekType(frame))
        val (cookie, waitMs) = Wire.parseBusy(frame, frame.size)!!
        assertEquals(b["cookie"], cookie.toHex())
        assertEquals((b["waitMs"] as Long).toInt(), waitMs)
        assertArrayEquals(frame, Wire.packBusy(cookie, waitMs))
        assertNull(Wire.parseBusy(frame.copyOf(frame.size - 1), frame.size - 1))
    }

    @Test
    fun theBillComesBackWholeFromItsPartsInAnyOrder() {
        val a = BillInfoAssembler()
        var got: BillInfo? = null
        for (p in parts("billInfoParts").reversed()) got = a.add(p)
        assertEquals(BillInfo(1_000_000_000L, 32L shl 20, 9, v["payCode"] as String), got)
    }

    @Test
    fun aBillWithABrokenPayCodeIsNotTaken() {
        val a = BillInfoAssembler()
        var got: BillInfo? = null
        for (p in parts("brokenBillInfoParts")) got = a.add(p)
        assertNull(got)
        assertTrue(Billing.payCodeOk(v["payCode"] as String))
        assertTrue(Billing.payCodeOk((v["payCode"] as String).uppercase()))
        assertFalse(Billing.payCodeOk("she1qqqqqq"))
    }

    @Test
    fun creditUseAndReceiptAreWrittenAsPythonWritesThem() {
        val secret = hex(v["creditSecret"] as String)
        assertEquals(v["creditUse"], String(Billing.packCreditUse(secret), Charsets.UTF_8))
        assertEquals(v["creditUseNone"], String(Billing.packCreditUse(null), Charsets.UTF_8))
        assertEquals(v["creditId"], Billing.creditId(secret).toHex())
        @Suppress("UNCHECKED_CAST")
        val r = v["receipt"] as Map<String, Any?>
        val made = Billing.packReceipt(Billing.creditId(secret), r["value"] as Long, hex(r["rho"] as String), hex(r["r"] as String))
        assertEquals(r["payload"], String(made, Charsets.UTF_8))
        val tagged = Billing.packReceipt(Billing.creditId(secret), r["value"] as Long, hex(r["rho"] as String), hex(r["r"] as String), hex(v["tag"] as String))
        assertEquals(v["receiptTagged"], String(tagged, Charsets.UTF_8))
    }

    @Test
    fun creditAnswersAreReadAsPythonWritesThem() {
        @Suppress("UNCHECKED_CAST")
        for (c in v["credits"] as List<Map<String, Any?>>) {
            val got = Billing.parseCredit((c["payload"] as String).toByteArray(Charsets.UTF_8))!!
            assertEquals(c["state"], got.state)
            assertEquals(c["bytesLeft"], got.bytesLeft)
            assertEquals(c["reason"], got.reason)
            assertEquals(c["re"], got.re)
            assertEquals(c["creditId"], got.creditId?.toHex())
            assertEquals(c["tag"], got.tag?.toHex())
        }
        // A credit id or tag that is not exact lower-case hex makes the answer no answer.
        for (junk in listOf("{\"creditId\":\"AB\",\"bytesLeft\":1,\"state\":\"ok\",\"v\":1}", "{\"bytesLeft\":1,\"state\":\"ok\",\"tag\":\"0001\",\"v\":1}")) {
            assertNull(junk, Billing.parseCredit(junk.toByteArray()))
        }
        for (junk in listOf("", "{", "[]", "{\"v\":2}", "{\"v\":1,\"state\":\"free\",\"bytesLeft\":1}", "{\"v\":1,\"state\":\"ok\",\"bytesLeft\":-1}")) {
            assertNull(junk, Billing.parseCredit(junk.toByteArray()))
        }
    }

    @Test
    fun numbersAreStrictJson() {
        for (junk in listOf("{\"v\":+1,\"state\":\"ok\",\"bytesLeft\":1}", "{\"v\":01,\"state\":\"ok\",\"bytesLeft\":1}",
            "{\"v\":1,\"state\":\"ok\",\"bytesLeft\":1-2}", "{\"v\":1,\"state\":\"ok\",\"bytesLeft\":1.}")) {
            assertNull(junk, Billing.parseCredit(junk.toByteArray()))
        }
    }

    @Test
    fun aPartThatDisagreesStartsTheBillOverAndTheCodeIsKeptInLowerCase() {
        val code = v["payCode"] as String
        val parts = code.chunked(1000)
        fun part(i: Int, text: String) =
            "{\"code\":\"$text\",\"grace\":33554432,\"minConf\":9,\"part\":$i,\"parts\":${parts.size},\"rate\":1000000000,\"v\":1}".toByteArray()
        val a = BillInfoAssembler()
        assertNull(a.add(part(0, "q".repeat(parts[0].length))))
        for (i in parts.indices) a.add(part(i, parts[i].uppercase()))?.let { assertEquals(code, it.payCode) }
        val b = BillInfoAssembler()
        var got: BillInfo? = null
        b.add(part(0, "q".repeat(parts[0].length)))
        for (i in parts.indices) got = b.add(part(i, parts[i])) ?: got
        assertEquals(code, got?.payCode)
    }
}
