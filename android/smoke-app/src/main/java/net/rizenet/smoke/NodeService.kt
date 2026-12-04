package net.rizenet.smoke

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.os.IBinder
import android.util.Log

/**
 * Foreground service, держащий узел живым при свёрнутом приложении
 * и погашенном экране. dataSync-тип: сеть — основная работа узла.
 */
class NodeService : Service() {

    companion object {
        const val EXTRA_SEED = "seed"
        private const val CHANNEL_ID = "node"
        private const val NOTIF_ID = 1
    }

    private val connectivityCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.i("smoke", "network available → networkChanged()")
            NodeHolder.networkChanged()
        }

        override fun onLost(network: Network) {
            Log.i("smoke", "network lost → networkChanged()")
            NodeHolder.networkChanged()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIF_ID, buildNotification())

        val seed = intent?.getStringExtra(EXTRA_SEED) ?: ""
        Thread {
            try {
                NodeHolder.ensureStarted(filesDir, seed)
            } catch (e: Throwable) {
                Log.e("smoke", "node start failed", e)
            }
        }.start()

        val cm = getSystemService(ConnectivityManager::class.java)
        cm.registerDefaultNetworkCallback(connectivityCallback)

        return START_STICKY
    }

    override fun onDestroy() {
        val cm = getSystemService(ConnectivityManager::class.java)
        cm.unregisterNetworkCallback(connectivityCallback)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "rizeNet node", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("rizeNet")
            .setContentText("узел работает")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }
}
