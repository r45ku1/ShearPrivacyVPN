package digital.shear.shear_privacy_vpn

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * The Dart GUI's door to the tunnel: MethodChannel "shear_privacy_vpn/vpn".
 *
 *   prepare                    -> Boolean   VPN consent (Android's dialog the first time)
 *   startControl {code}        -> Boolean   loopback control API on 127.0.0.1:47830
 *   connect {killSwitch}       -> status    ShearVPN
 *   disconnect                 -> status
 *   status                     -> status
 *   killSwitchNote             -> String?   null when Android's own kill switch is on
 *   controlListening           -> Boolean   whether the loopback control API listens now
 *
 * status is docs/PROTOCOL.md's status JSON as a map. See app/lib/platform/android_vpn_channel.md.
 */
class MainActivity : FlutterActivity() {
    private val main = Handler(Looper.getMainLooper())
    private var pendingPrepare: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        Vpn.init(this)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler(::onCall)
    }

    private fun onCall(call: MethodCall, result: MethodChannel.Result) {
        val engine = Vpn.engine
        when (call.method) {
            "prepare" -> prepare(result)
            "startControl" -> {
                val code = call.argument<String>("code")
                if (code == null) {
                    result.success(false)
                } else {
                    background(result, false) { Vpn.startControl(code) }
                }
            }
            "connect" -> {
                val kill = call.argument<Boolean>("killSwitch") == true
                background(result) { engine.connect("FI", kill) }
            }
            "disconnect" -> background(result) { engine.disconnect() }
            "status" -> result.success(engine.snapshot())
            "controlListening" -> result.success(Vpn.controlListening)
            "killSwitchNote" -> result.success(engine.killSwitchNote())
            else -> result.notImplemented()
        }
    }

    /** Runs off the main thread (a disconnect waits for the tunnel to come down). */
    private fun background(result: MethodChannel.Result, fallback: Any? = null, work: () -> Any?) {
        val t = Thread({
            val v = try {
                work()
            } catch (_: RuntimeException) {
                fallback
            }
            main.post { result.success(v) }
        }, "spv-channel")
        t.isDaemon = true
        t.start()
    }

    private fun prepare(result: MethodChannel.Result) {
        val intent = try {
            VpnService.prepare(this)
        } catch (_: RuntimeException) {
            result.success(false)
            return
        }
        if (intent == null) {
            askNotifications()
            result.success(true)
            return
        }
        pendingPrepare?.success(false) // a newer request replaces it
        pendingPrepare = result
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQUEST_VPN)
        } catch (_: ActivityNotFoundException) {
            pendingPrepare = null
            result.success(false)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_VPN) {
            val r = pendingPrepare
            pendingPrepare = null
            val ok = resultCode == RESULT_OK
            if (ok) askNotifications()
            r?.success(ok)
            return
        }
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
    }

    /** Android 13+: the tunnel's notification needs the user's yes to be shown. Asked once. */
    private fun askNotifications() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        try {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFY)
        } catch (_: RuntimeException) {
        }
    }

    override fun onDestroy() {
        pendingPrepare?.success(false)
        pendingPrepare = null
        super.onDestroy()
    }

    companion object {
        const val CHANNEL = "shear_privacy_vpn/vpn"
        private const val REQUEST_VPN = 0x5350
        private const val REQUEST_NOTIFY = 0x5351
    }
}
