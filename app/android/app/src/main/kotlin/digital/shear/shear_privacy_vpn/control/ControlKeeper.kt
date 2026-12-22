package digital.shear.shear_privacy_vpn.control

import java.io.IOException

/**
 * Keeps the loopback control API listening with the newest pairing code. A port that is taken
 * (another program, or this app's last run not gone yet) is tried again every [retryMs] while
 * the app runs, always with the code wanted then, never one captured earlier: a code the user
 * replaced is never the one that starts working.
 */
internal class ControlKeeper(
    private val make: (String) -> ControlServer,
    private val retryMs: Long = 5_000L,
) {
    @Volatile
    private var wanted: String? = null
    private var control: ControlServer? = null
    private var retrying: Thread? = null

    /** The server listening now (tests). */
    internal val current: ControlServer? @Synchronized get() = control

    val listening: Boolean @Synchronized get() = control?.isRunning == true

    /** Listens with [code], or swaps the running server's code; false while the port is taken. */
    @Synchronized
    fun start(code: String): Boolean {
        if (ControlServer.normalise(code).length != 24) return false
        wanted = code
        val running = control
        if (running != null && running.isRunning) {
            running.setCode(code)
            return true
        }
        if (bind(code)) return true
        retry()
        return false
    }

    @Synchronized
    fun stop() {
        wanted = null
        retrying?.interrupt()
        control?.stop()
        control = null
    }

    private fun bind(code: String): Boolean {
        val s = make(code)
        return try {
            s.start()
            control = s
            true
        } catch (_: IOException) {
            false
        }
    }

    private fun retry() {
        if (retrying?.isAlive == true) return // it binds with whatever code is wanted then
        val t = Thread({
            while (true) {
                try {
                    Thread.sleep(retryMs)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                synchronized(this) {
                    if (control?.isRunning == true) return@Thread
                    val code = wanted ?: return@Thread
                    if (bind(code)) return@Thread
                }
            }
        }, "spv-control-retry")
        t.isDaemon = true
        retrying = t
        t.start()
    }
}
