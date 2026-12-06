package com.devchat.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat

/**
 * Foreground service active strictly while a multi-chunk file transfer is running.
 * Displays an explicit persistent status notification in accordance with Android
 * background execution rules and stops itself immediately when transfers finish.
 */
class DevChatForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == ACTION_STOP) {
            DevChatAndroidBridge.onForegroundServiceStopped()
            stopForegroundCompat()
            stopSelf()
            return START_NOT_STICKY
        }

        val title = intent.getStringExtra(EXTRA_TITLE)
            ?.takeIf { it.isNotBlank() }
            ?: "DevChat encrypted file transfer"
        val body = intent.getStringExtra(EXTRA_PROGRESS_TEXT)
            ?.takeIf { it.isNotBlank() }
            ?: "Transferring peer-to-peer..."
        val pct = intent.getIntExtra(EXTRA_PROGRESS_PCT, -1)

        ensureChannel(this)
        val notification = buildNotification(title, body, pct)

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (_: Throwable) {
            DevChatAndroidBridge.onForegroundServiceStopped()
            stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15+ enforces a time limit on dataSync foreground services; stop cleanly to avoid RemoteServiceException.
        DevChatAndroidBridge.onForegroundServiceStopped()
        stopForegroundCompat()
        stopSelf(startId)
    }

    override fun onDestroy() {
        DevChatAndroidBridge.onForegroundServiceStopped()
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun buildNotification(title: String, body: String, pct: Int): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            this.flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_devchat)
            .setContentTitle(title)
            .setContentText(body)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(pendingIntent)
        if (pct in 0..100) {
            builder.setProgress(100, pct, false)
        } else {
            builder.setProgress(100, 0, true)
        }
        return builder.build()
    }

    companion object {
        const val CHANNEL_ID = "devchat_transfers"
        const val NOTIFICATION_ID = 41741
        const val ACTION_START_OR_UPDATE = "com.devchat.android.TRANSFER_START"
        const val ACTION_STOP = "com.devchat.android.TRANSFER_STOP"
        const val EXTRA_TITLE = "title"
        const val EXTRA_PROGRESS_TEXT = "progress_text"
        const val EXTRA_PROGRESS_PCT = "progress_pct"

        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(NotificationManager::class.java) ?: return
                if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                    val channel = NotificationChannel(
                        CHANNEL_ID,
                        "Active File Transfers",
                        NotificationManager.IMPORTANCE_LOW,
                    ).apply {
                        description = "Shown while an end-to-end encrypted P2P transfer is active."
                        setShowBadge(false)
                    }
                    nm.createNotificationChannel(channel)
                }
            }
        }
    }
}
