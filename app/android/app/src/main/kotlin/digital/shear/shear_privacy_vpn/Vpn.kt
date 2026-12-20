package digital.shear.shear_privacy_vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import digital.shear.shear_privacy_vpn.control.ControlServer
import digital.shear.shear_privacy_vpn.control.ControlTarget
import digital.shear.shear_privacy_vpn.engine.Engine
import digital.shear.shear_privacy_vpn.engine.EngineHost
import java.io.IOException

/**
 * One engine and one control server for the whole app process, shared by the
 * activity's channel, the loopback control API and the tunnel service.
 * Nothing is stored: when the process ends, all of it is gone.
 */
internal object Vpn {
    @Volatile
    private var app: Context? = null

    @Volatile
    var service: ShearVpnService? = null

    private val host = object : EngineHost {
        override fun hasConsent(): Boolean {
            val c = app ?: return false
            return try {
                VpnService.prepare(c) == null
            } catch (_: RuntimeException) {
                false
            }
        }

        override fun startTunnelService(): Boolean {
            val c = app ?: return false
            val i = Intent(c, ShearVpnService::class.java).setAction(ShearVpnService.ACTION_CONNECT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) c.startForegroundService(i) else c.startService(i)
            return true
        }

        override fun lockdown(): Boolean? {
            val s = service ?: return null
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) s.isLockdownEnabled else null
        }
    }

    val engine = Engine(host)

    private val target = object : ControlTarget {
        override fun status() = engine.snapshot()
        override fun connect(country: String, killSwitch: Boolean) = engine.connect(country, killSwitch)
        override fun disconnect() = engine.disconnect()
    }

    private var control: ControlServer? = null

    fun init(context: Context) {
        if (app == null) app = context.applicationContext
    }

    /** Starts the loopback API with this pairing code, or swaps the code if it runs. */
    @Synchronized
    fun startControl(code: String): Boolean {
        if (ControlServer.normalise(code).length != 24) return false
        val running = control
        if (running != null && running.isRunning) {
            running.setCode(code)
            return true
        }
        val s = ControlServer(target, code)
        return try {
            s.start()
            control = s
            true
        } catch (_: IOException) {
            false
        }
    }
}
