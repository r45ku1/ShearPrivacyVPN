package digital.shear.shear_privacy_vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import digital.shear.shear_privacy_vpn.engine.Engine
import digital.shear.shear_privacy_vpn.engine.Status
import digital.shear.shear_privacy_vpn.engine.Tun
import digital.shear.shear_privacy_vpn.engine.TunnelPlatform
import digital.shear.shear_privacy_vpn.rpt.TunnelParams
import java.io.IOException
import java.net.DatagramSocket

/**
 * The tunnel. Full IPv4 (0.0.0.0/0) to the ShearVPN node; IPv6 (::/0) is routed into the
 * tunnel too and dropped there, so it cannot leave beside it; DNS goes to the node's
 * gateway only. No app is excluded. The socket to the node is protect()ed.
 *
 * Kill switch: the tunnel never allows bypass when it is on, and while the link is lost
 * the tunnel stays up so traffic goes nowhere until the link is back or the user
 * disconnects. Android's own "Block connections without VPN" (with Always-on VPN) is
 * the full kill switch: it also covers the moments before a connect and after the app
 * stops, which no app can cover itself.
 *
 * The notification says only the state. Nothing is logged or written.
 */
class ShearVpnService : VpnService() {
    private val main = Handler(Looper.getMainLooper())

    /** What the engine drives; private, so the engine's internal types stay internal. */
    private val platform = object : TunnelPlatform {
        override fun protect(socket: DatagramSocket) = protectSocket(socket)
        override fun establish(params: TunnelParams, killSwitch: Boolean) = up(params, killSwitch)
        override fun changed(status: Status) = show(status)
        override fun finished() = done()
    }

    override fun onCreate() {
        super.onCreate()
        Vpn.init(this)
        Vpn.service = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Foreground first: Android requires it soon after startForegroundService.
        startForeground(NOTIFICATION_ID, notification(Vpn.engine.status))
        val engine = Vpn.engine
        if (intent?.action == SERVICE_INTERFACE) {
            // Android started us itself (Always-on VPN): connect with the kill switch on.
            engine.connectFromSystem()
        }
        if (engine.attach(platform) == Engine.Attach.NOT_WANTED && !engine.isActive()) {
            stopNow()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        Vpn.engine.revoked(platform)
        super.onRevoke()
    }

    override fun onDestroy() {
        // The tunnel cannot outlive its service.
        Vpn.engine.revoked(platform)
        if (Vpn.service === this) Vpn.service = null
        super.onDestroy()
    }

    // ---- the platform's work

    private fun protectSocket(socket: DatagramSocket): Boolean = try {
        super.protect(socket)
    } catch (_: RuntimeException) {
        false
    }

    private fun up(params: TunnelParams, killSwitch: Boolean): Tun? {
        val b = Builder()
            .setSession(getString(R.string.vpn_session))
            .setMtu(params.mtu)
            .addAddress(params.vpnIpText, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(params.gatewayIpText)
            // IPv6 goes into the tunnel, where it is dropped: it cannot leave beside it.
            .addAddress(IPV6_ADDRESS, 128)
            .addRoute("::", 0)
            // Reads poll with a timeout (see AndroidTun), so the descriptor stays non-blocking.
            .setBlocking(false)
        // No app may route around the tunnel, kill switch or not: the kill switch
        // decides only what happens while the tunnel is down.
        configureIntent()?.let { b.setConfigureIntent(it) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        val pfd = try {
            b.establish()
        } catch (_: RuntimeException) {
            null
        } ?: return null
        return AndroidTun(pfd)
    }

    private fun show(status: Status) {
        try {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification(status))
        } catch (_: RuntimeException) {
        }
    }

    /** Stops the service, unless a new connection has begun meanwhile (checked on the main thread). */
    private fun done() {
        main.post {
            if (!Vpn.engine.isActive()) stopNow()
        }
    }

    private fun stopNow() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: RuntimeException) {
        }
        stopSelf()
    }

    // ---- notification: the state only, no addresses, no data

    private fun configureIntent(): PendingIntent? = try {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0)
        PendingIntent.getActivity(this, 0, i, flags)
    } catch (_: RuntimeException) {
        null
    }

    private fun notification(s: Status): Notification {
        val text = when (s.state) {
            "on" -> getString(R.string.vpn_on, s.label)
            "lost" -> getString(R.string.vpn_lost)
            "connecting" -> getString(R.string.vpn_connecting)
            "error" -> getString(R.string.vpn_error)
            else -> getString(R.string.vpn_off)
        }
        val full = if (s.killSwitch && s.state != "off" && Vpn.engine.killSwitchNote() != null) {
            text + " " + getString(R.string.vpn_kill_switch_note)
        } else {
            text
        }
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW),
            )
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        b.setContentTitle(getString(R.string.app_name))
            .setContentText(full)
            .setStyle(Notification.BigTextStyle().bigText(full))
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(s.state != "off" && s.state != "error")
        configureIntent()?.let { b.setContentIntent(it) }
        return b.build()
    }

    /** The tunnel device: poll() with a timeout, then one read per packet. */
    private class AndroidTun(private val pfd: ParcelFileDescriptor) : Tun {
        @Volatile
        private var closed = false

        override fun read(buf: ByteArray, timeoutMs: Int): Int {
            if (closed) return -1
            val fd = pfd.fileDescriptor
            val p = StructPollfd()
            p.fd = fd
            p.events = OsConstants.POLLIN.toShort()
            return try {
                if (Os.poll(arrayOf(p), timeoutMs) == 0) return 0
                val re = p.revents.toInt()
                if (re and (OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL) != 0) return -1
                if (re and OsConstants.POLLIN == 0) return 0
                Os.read(fd, buf, 0, buf.size)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) 0 else -1
            } catch (_: IOException) {
                -1
            }
        }

        override fun write(buf: ByteArray, off: Int, len: Int) {
            if (closed) throw IOException("closed")
            try {
                Os.write(pfd.fileDescriptor, buf, off, len)
            } catch (e: ErrnoException) {
                // A full queue drops the packet, as a router would; anything else ends the device.
                if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw IOException("tun")
            }
        }

        override fun close() {
            closed = true
            try {
                pfd.close()
            } catch (_: IOException) {
            }
        }
    }

    companion object {
        const val ACTION_CONNECT = "digital.shear.shear_privacy_vpn.CONNECT"
        private const val CHANNEL_ID = "vpn"
        private const val NOTIFICATION_ID = 1

        /** A unique-local address (fd00::/8) so the tunnel can take IPv6 routes. */
        private const val IPV6_ADDRESS = "fd00:5370:7600::2"
    }
}
