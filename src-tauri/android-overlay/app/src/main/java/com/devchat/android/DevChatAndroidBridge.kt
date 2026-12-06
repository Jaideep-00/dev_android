package com.devchat.android

import android.Manifest
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.Keep
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Central Android native platform bridge invoked from Rust via JNI and from MainActivity.
 * Handles ConnectivityManager callbacks, WifiManager.MulticastLock, SAF exports, QR scanner
 * activity handoff, notifications, and foreground transfer lifecycle.
 */
@Keep
object DevChatAndroidBridge {
    private const val MSG_CHANNEL_ID = "devchat_messages"
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val lock = Any()
    private val processObserverRegistered = AtomicBoolean(false)

    private var activityRef: WeakReference<MainActivity>? = null
    private var connectivityRegistered = false
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var multicastDesired = false
    private var isForeground = true
    private var foregroundServiceActive = false

    @Volatile
    private var pendingSafRequestId: String? = null

    fun ensureProcessLifecycleObserver(appContext: Context) {
        val ctx = appContext.applicationContext ?: appContext
        startNetworkMonitor(ctx)
        if (!processObserverRegistered.compareAndSet(false, true)) return
        val observer = object : DefaultLifecycleObserver {
            override fun onStart(owner: LifecycleOwner) {
                onHostLifecycle(ctx, true)
            }

            override fun onStop(owner: LifecycleOwner) {
                onHostLifecycle(ctx, false)
            }
        }
        ProcessLifecycleOwner.get().lifecycle.addObserver(observer)
    }

    fun attachActivity(activity: MainActivity) {
        val appCtx = activity.applicationContext ?: activity
        synchronized(lock) {
            activityRef = WeakReference(activity)
            registerConnectivityCallbacksLocked(appCtx)
        }
        pushNetworkSnapshot(appCtx)
    }

    fun detachActivity(activity: MainActivity) {
        synchronized(lock) {
            if (activityRef?.get() === activity) {
                activityRef = null
            }
        }
    }

    fun onHostLifecycle(context: Context, foreground: Boolean) {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            isForeground = foreground
            if (!foreground) {
                releaseMulticastLockLocked()
            } else if (multicastDesired) {
                acquireMulticastLockLocked(appCtx)
            }
        }
        if (foreground) {
            startNetworkMonitor(appCtx)
            pushNetworkSnapshot(appCtx)
        }
        try {
            nativeOnLifecycleEvent(if (foreground) "foreground" else "background")
        } catch (_: UnsatisfiedLinkError) {
            // Native library not loaded yet
        }
    }

    @Keep
    @JvmStatic
    fun startNetworkMonitor(context: Context) {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            registerConnectivityCallbacksLocked(appCtx)
        }
        pushNetworkSnapshot(appCtx)
    }

    @Keep
    @JvmStatic
    fun stopNetworkMonitor(context: Context) {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            unregisterConnectivityCallbacksLocked(appCtx)
        }
        try {
            nativeUpdateNetworkInterfaces("[]")
        } catch (_: UnsatisfiedLinkError) {
            // Native library not loaded
        }
    }

    private fun unregisterConnectivityCallbacksLocked(appContext: Context) {
        val existing = connectivityCallback
        connectivityCallback = null
        connectivityRegistered = false
        if (existing == null) return
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        try {
            cm.unregisterNetworkCallback(existing)
        } catch (_: Throwable) {
            // Callback was already unregistered or system rejected cleanup
        }
    }

    private fun registerConnectivityCallbacksLocked(appContext: Context) {
        if (connectivityRegistered && connectivityCallback != null) return
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                pushNetworkSnapshot(appContext)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                pushNetworkSnapshot(appContext)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                pushNetworkSnapshot(appContext)
            }

            override fun onLost(network: Network) {
                pushNetworkSnapshot(appContext, excludedNetwork = network)
            }
        }
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(request, callback)
            connectivityCallback = callback
            connectivityRegistered = true
        } catch (_: Throwable) {
            try {
                cm.registerDefaultNetworkCallback(callback)
                connectivityCallback = callback
                connectivityRegistered = true
            } catch (_: Throwable) {
                connectivityCallback = null
                connectivityRegistered = false
            }
        }
    }

    internal fun isNetworkEligibleForDiscovery(
        isWifi: Boolean,
        isEthernet: Boolean,
        isCellular: Boolean,
        isVpn: Boolean,
        hasInternet: Boolean,
    ): Boolean {
        // Local-only Wi-Fi routers and offline hotspots do not carry NET_CAPABILITY_INTERNET,
        // yet must participate in LAN discovery and local P2P connections.
        if (isWifi || isEthernet) return true
        if (isCellular || isVpn) return hasInternet
        return hasInternet
    }

    internal fun formatTransportDescription(
        isWifi: Boolean,
        isEthernet: Boolean,
        isCellular: Boolean,
        isVpn: Boolean,
        hasInternet: Boolean,
        ifaceName: String,
    ): String {
        val label = when {
            isWifi && hasInternet -> "Wi-Fi"
            isWifi -> "Wi-Fi Local-Only"
            isEthernet && hasInternet -> "Ethernet"
            isEthernet -> "Ethernet Local-Only"
            isCellular -> "Cellular"
            isVpn -> "VPN"
            else -> "Android Network"
        }
        return "$label ($ifaceName)"
    }

    fun pushNetworkSnapshot(context: Context, excludedNetwork: Network? = null) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return
        val array = JSONArray()
        val seen = HashSet<String>()

        val networks = ArrayList<Network>()
        cm.activeNetwork?.let { networks.add(it) }
        @Suppress("DEPRECATION")
        for (net in cm.allNetworks) {
            if (!networks.contains(net)) {
                networks.add(net)
            }
        }

        for (network in networks) {
            if (excludedNetwork != null && network == excludedNetwork) {
                continue
            }
            val caps = cm.getNetworkCapabilities(network) ?: continue
            val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)

            if (!isNetworkEligibleForDiscovery(isWifi, isEthernet, isCellular, isVpn, hasInternet)) {
                continue
            }
            val linkProps = cm.getLinkProperties(network) ?: continue
            val ifaceName = linkProps.interfaceName ?: "android0"

            var ipv4: String? = null
            var ipv6: String? = null
            for (linkAddr in linkProps.linkAddresses) {
                val addr = linkAddr.address
                if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isMulticastAddress || addr.isLinkLocalAddress) {
                    continue
                }
                when (addr) {
                    is Inet4Address -> if (ipv4 == null) ipv4 = addr.hostAddress
                    is Inet6Address -> {
                        if (ipv6 == null) {
                            ipv6 = addr.hostAddress?.substringBefore('%')
                        }
                    }
                }
            }
            val chosenV4 = ipv4
            if (chosenV4 == null && ipv6 == null) continue
            val dedupKey = "$ifaceName|${chosenV4 ?: ipv6}"
            if (!seen.add(dedupKey)) continue

            val obj = JSONObject().apply {
                put("name", ifaceName)
                put(
                    "description",
                    formatTransportDescription(
                        isWifi = isWifi,
                        isEthernet = isEthernet,
                        isCellular = isCellular,
                        isVpn = isVpn,
                        hasInternet = hasInternet,
                        ifaceName = ifaceName,
                    ),
                )
                put("ipv4", chosenV4 ?: "")
                put("ipv6", ipv6 ?: JSONObject.NULL)
                put("isUp", true)
                put("isLoopback", false)
                put("hasInternet", hasInternet)
            }
            array.put(obj)
        }

        try {
            nativeUpdateNetworkInterfaces(array.toString())
        } catch (_: UnsatisfiedLinkError) {
            // Native library not loaded yet
        }
    }

    @Keep
    @JvmStatic
    fun setLanMulticastLock(context: Context, acquire: Boolean): Boolean {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            multicastDesired = acquire
            return if (acquire && isForeground) {
                acquireMulticastLockLocked(appCtx)
            } else {
                releaseMulticastLockLocked()
                false
            }
        }
    }

    private fun acquireMulticastLockLocked(appCtx: Context): Boolean {
        return try {
            val wifi = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return false
            val existing = multicastLock ?: wifi.createMulticastLock("devchat-lan-discovery").apply {
                setReferenceCounted(false)
                multicastLock = this
            }
            if (!existing.isHeld) {
                existing.acquire()
            }
            existing.isHeld
        } catch (_: Throwable) {
            false
        }
    }

    private fun releaseMulticastLockLocked() {
        try {
            multicastLock?.let { lockObj ->
                if (lockObj.isHeld) {
                    lockObj.release()
                }
            }
        } catch (_: Throwable) {
            // ignore
        }
    }

    @Keep
    @JvmStatic
    fun startQrScanner(context: Context, requestId: String) {
        val activity = activityRef?.get()
        val intent = Intent(activity ?: context, QrScannerActivity::class.java).apply {
            putExtra(QrScannerActivity.EXTRA_REQUEST_ID, requestId)
            if (activity == null) {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
        if (activity != null) {
            activity.runOnUiThread {
                activity.startActivity(intent)
            }
        } else {
            context.startActivity(intent)
        }
    }

    fun deliverQrResult(requestId: String, ok: Boolean, valueOrError: String) {
        try {
            nativeOnQrScanResult(requestId, ok, valueOrError)
        } catch (_: Throwable) {
            // ignore
        }
    }

    private fun deliverSafResult(requestId: String, ok: Boolean, saved: Boolean, error: String) {
        try {
            nativeOnSafSaveResult(requestId, ok, saved, error)
        } catch (_: UnsatisfiedLinkError) {
            // Native library not loaded
        }
    }

    fun failPendingSafSave(reason: String) {
        val reqId = synchronized(lock) {
            val current = pendingSafRequestId
            pendingSafRequestId = null
            current
        } ?: return
        deliverSafResult(reqId, false, false, reason)
    }

    @Keep
    @JvmStatic
    fun startSafSave(context: Context, requestId: String, filename: String, mimeType: String) {
        val activity = activityRef?.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            deliverSafResult(requestId, false, false, "DevChat window is not active.")
            return
        }
        synchronized(lock) {
            if (pendingSafRequestId != null) {
                deliverSafResult(requestId, false, false, "Another file save dialog is already open.")
                return
            }
            pendingSafRequestId = requestId
        }
        activity.runOnUiThread {
            try {
                activity.launchSafCreateDocument(filename, mimeType)
            } catch (t: Throwable) {
                synchronized(lock) {
                    pendingSafRequestId = null
                }
                deliverSafResult(requestId, false, false, t.message ?: "Unable to launch file picker.")
            }
        }
    }

    fun completeSafSave(activity: Activity, uri: android.net.Uri?) {
        val reqId = synchronized(lock) {
            val current = pendingSafRequestId
            pendingSafRequestId = null
            current
        } ?: return

        if (uri == null) {
            deliverSafResult(reqId, true, false, "")
            return
        }

        val resolver = activity.contentResolver
        ioExecutor.execute {
            try {
                val payload = try {
                    nativeTakeSafPayload(reqId)
                } catch (_: UnsatisfiedLinkError) {
                    null
                }
                if (payload == null) {
                    deliverSafResult(reqId, false, false, "File payload expired before write.")
                    return@execute
                }
                val stream = resolver.openOutputStream(uri)
                    ?: throw IllegalStateException("Unable to open destination document stream.")
                stream.use { out ->
                    out.write(payload)
                    out.flush()
                }
                deliverSafResult(reqId, true, true, "")
            } catch (t: Throwable) {
                deliverSafResult(reqId, false, false, t.message ?: "Failed writing document.")
            }
        }
    }

    @Keep
    @JvmStatic
    fun showNotification(
        context: Context,
        notificationId: Int,
        title: String,
        body: String,
        channel: String,
    ) {
        val appCtx = context.applicationContext ?: context
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                appCtx,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        val nm = appCtx.getSystemService(NotificationManager::class.java) ?: return
        val channelId = if (channel == "transfers") {
            DevChatForegroundService.ensureChannel(appCtx)
            DevChatForegroundService.CHANNEL_ID
        } else {
            ensureMessageChannel(nm)
            MSG_CHANNEL_ID
        }

        val openIntent = Intent(appCtx, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pending = PendingIntent.getActivity(
            appCtx,
            notificationId,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(appCtx, channelId)
            .setSmallIcon(R.drawable.ic_stat_devchat)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(pending)
            .build()
        nm.notify(notificationId, notification)
    }

    private fun ensureMessageChannel(nm: NotificationManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm.getNotificationChannel(MSG_CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                MSG_CHANNEL_ID,
                "DevChat Activity",
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = "Peer-to-peer room activity alerts (privacy-protected by default)."
            }
            nm.createNotificationChannel(channel)
        }
    }

    @Keep
    @JvmStatic
    fun setTransferForegroundService(
        context: Context,
        active: Boolean,
        title: String,
        progressText: String,
        progressPct: Int,
    ) {
        val appCtx = context.applicationContext ?: context
        val shouldProceed = synchronized(lock) {
            if (active) {
                if (!isForeground && !foregroundServiceActive) {
                    false
                } else {
                    foregroundServiceActive = true
                    true
                }
            } else {
                val wasActive = foregroundServiceActive
                foregroundServiceActive = false
                wasActive
            }
        }
        if (!shouldProceed) return

        val intent = Intent(appCtx, DevChatForegroundService::class.java).apply {
            action = if (active) {
                DevChatForegroundService.ACTION_START_OR_UPDATE
            } else {
                DevChatForegroundService.ACTION_STOP
            }
            putExtra(DevChatForegroundService.EXTRA_TITLE, title)
            putExtra(DevChatForegroundService.EXTRA_PROGRESS_TEXT, progressText)
            putExtra(DevChatForegroundService.EXTRA_PROGRESS_PCT, progressPct)
        }
        try {
            if (active && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                ContextCompat.startForegroundService(appCtx, intent)
            } else if (!active) {
                appCtx.stopService(intent)
            } else {
                appCtx.startService(intent)
            }
        } catch (_: Throwable) {
            synchronized(lock) {
                if (active) foregroundServiceActive = false
            }
        }
    }

    @Keep
    @JvmStatic
    external fun nativeUpdateNetworkInterfaces(interfacesJson: String)

    @Keep
    @JvmStatic
    external fun nativeOnLifecycleEvent(state: String)

    @Keep
    @JvmStatic
    external fun nativeOnQrScanResult(requestId: String, ok: Boolean, valueOrError: String)

    @Keep
    @JvmStatic
    external fun nativeTakeSafPayload(requestId: String): ByteArray?

    @Keep
    @JvmStatic
    external fun nativeOnSafSaveResult(requestId: String, ok: Boolean, saved: Boolean, error: String)
}
