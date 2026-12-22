package digital.shear.shear_privacy_vpn.engine

import digital.shear.shear_privacy_vpn.rpt.BillInfo
import digital.shear.shear_privacy_vpn.rpt.BillInfoAssembler
import digital.shear.shear_privacy_vpn.rpt.Billing
import digital.shear.shear_privacy_vpn.rpt.Wire
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * What the engine knows of the bill (spv_engine/core.py ClientBilling). The credit secret is
 * kept in memory only and leaves this object only sealed, to the node; it is never shown.
 */
internal class ClientBilling {
    private val lock = Any()
    private var info: BillInfo? = null
    private var state = "none"
    private var bytesLeft = 0L
    private var secret: ByteArray? = null
    private var consented: Long? = null
    private var parts = BillInfoAssembler()
    private val answers = LinkedBlockingQueue<Billing.Credit>()
    private var awaiting: ByteArray? = null // the tag of the receipt being waited for
    private var useAnswered = false // this session's node answered for the credit held now
    private var live = false // a session is up

    val hasInfo: Boolean get() = synchronized(lock) { info != null }

    fun creditUse(): ByteArray = synchronized(lock) { Billing.packCreditUse(secret) }

    /** True when the node should be shown it (a new credit, or one it has not answered for). */
    fun setCredit(s: ByteArray, consentedRate: Long?): Boolean = synchronized(lock) {
        require(s.size == 32) { "a credit secret is 32 bytes" }
        if (!s.contentEquals(secret)) {
            useAnswered = false
            state = "none"
            bytesLeft = 0
        }
        secret = s.copyOf()
        consented = consentedRate
        !useAnswered
    }

    /** A new session knows nothing of the last one's bill or credit until its node says. */
    fun newSession() = synchronized(lock) {
        info = null
        parts = BillInfoAssembler()
        state = "none"
        bytesLeft = 0
        useAnswered = false
        live = true
    }

    fun sessionGone() = synchronized(lock) {
        live = false
        useAnswered = false
    }

    /** CREDIT_USE goes again with the pings until the node answered it and the bill is whole. */
    fun needsUse(): Boolean = synchronized(lock) { !useAnswered || info == null }

    fun onFrame(kind: Int, payload: ByteArray) {
        if (kind == Wire.BILL_INFO) {
            synchronized(lock) { parts.add(payload)?.let { info = it } }
            return
        }
        val c = Billing.parseCredit(payload) ?: return
        synchronized(lock) {
            if (c.re == "receipt") {
                // Only the receipt being waited for takes an answer, matched by its tag; a late
                // one, or another's, is dropped. A receipt's answer never sets the status here.
                val want = awaiting ?: return
                if (c.tag == null || !c.tag.contentEquals(want)) return
                awaiting = null
                answers.offer(c)
                return
            }
            if (c.re != "use" && c.re != "meter") return
            val s = secret
            val mine = if (s != null) Billing.creditId(s) else null
            // About another credit (a late answer to the last one held, or one that overtook
            // ours): the node now bills that one, so what was known about this one lapses and
            // it is shown to the node again.
            if (!(c.creditId?.contentEquals(mine) ?: (mine == null))) {
                useAnswered = false
                return
            }
            useAnswered = true
            if (c.state == "ok" || c.state == "none" || c.state == "empty") {
                state = c.state
                bytesLeft = if (c.state == "empty") 0 else c.bytesLeft
            }
        }
    }

    /** A receipt's own answer for the credit this session's node holds: shown now, not at the next meter. */
    fun paidInto(creditId: ByteArray, c: Billing.Credit) = synchronized(lock) {
        val s = secret
        if (c.state == "ok" && useAnswered && s != null && creditId.contentEquals(Billing.creditId(s))) {
            state = "ok"
            bytesLeft = c.bytesLeft
        }
    }

    fun expectAnswer(tag: ByteArray) = synchronized(lock) {
        answers.clear()
        awaiting = tag.copyOf()
    }

    fun waitAnswer(ms: Long): Billing.Credit? {
        val got = answers.poll(ms, TimeUnit.MILLISECONDS)
        synchronized(lock) { awaiting = null }
        return got
    }

    fun left(): Long = synchronized(lock) { bytesLeft }

    fun asMap(): Map<String, Any?>? = synchronized(lock) {
        val i = info ?: return null
        if (!live) return null
        val s = secret
        linkedMapOf(
            "rate" to i.rate,
            "payCode" to i.payCode,
            "minConf" to i.minConf,
            "grace" to i.grace,
            "state" to state,
            "bytesLeft" to bytesLeft,
            "credit" to (s != null),
            // Which credit the state is about (its id, never the secret), and whether this
            // session's node has answered for it: until it has, state and bytesLeft say nothing.
            "creditId" to s?.let { Billing.creditId(it).joinToString("") { b -> "%02x".format(b.toInt() and 0xff) } },
            "known" to useAnswered,
            "rateChanged" to (consented != null && i.rate > consented!!),
        )
    }
}
