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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Arrays
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Central Android native platform bridge invoked from Rust via JNI and from MainActivity.
 * Handles ConnectivityManager callbacks, WifiManager.MulticastLock, WifiLock for active transfers,
 * SAF exports, QR scanner activity handoff, notifications, and foreground transfer lifecycle.
 */
@Keep
object DevChatAndroidBridge {
    private const val MSG_CHANNEL_ID = "devchat_messages"
    private const val TRANSFER_STATUS_NOTIFICATION_ID = 41742
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val snapshotExecutor = Executors.newSingleThreadExecutor()
    private val lock = Any()
    private val processObserverRegistered = AtomicBoolean(false)

    private var activityRef: WeakReference<MainActivity>? = null
    private var connectivityRegistered = false
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null
    private val trackedNetworks = LinkedHashSet<Network>()
    private var multicastLock: WifiManager.MulticastLock? = null
    private var transferWifiLock: WifiManager.WifiLock? = null
    private var multicastDesired = false
    private var isForeground = false
    private var foregroundServiceActive = false
    private val pendingQrRequestIds = HashSet<String>()

    @Volatile
    private var lastMonitorError: String? = null
    @Volatile
    private var pendingSafRequestId: String? = null

    internal enum class FgsAction {
        NONE,
        START_OR_UPDATE,
        STOP,
        BLOCKED_BACKGROUND,
    }

    internal data class FgsTransition(
        val nextActive: Boolean,
        val action: FgsAction,
    )

    internal fun transitionForegroundServiceState(
        requestedActive: Boolean,
        appInForeground: Boolean,
        currentlyActive: Boolean,
    ): FgsTransition {
        return if (requestedActive) {
            if (!appInForeground && !currentlyActive) {
                FgsTransition(nextActive = false, action = FgsAction.BLOCKED_BACKGROUND)
            } else {
                FgsTransition(nextActive = true, action = FgsAction.START_OR_UPDATE)
            }
        } else if (currentlyActive) {
            FgsTransition(nextActive = false, action = FgsAction.STOP)
        } else {
            FgsTransition(nextActive = false, action = FgsAction.NONE)
        }
    }

    internal fun shouldAbortPendingRequestsOnDetach(
        isSameTrackedActivity: Boolean,
        isActivityFinishing: Boolean,
    ): Boolean = isSameTrackedActivity && isActivityFinishing

    internal fun selectUsableAddresses(addresses: Iterable<InetAddress>): Pair<String?, String?> {
        var ipv4: String? = null
        var ipv6: String? = null
        for (addr in addresses) {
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
        return Pair(ipv4, ipv6)
    }

    fun ensureProcessLifecycleObserver(appContext: Context) {
        val ctx = appContext.applicationContext ?: appContext
        startNetworkMonitor(ctx)
        if (!processObserverRegistered.compareAndSet(false, true)) return
        try {
            val lifecycle = ProcessLifecycleOwner.get().lifecycle
            val startedNow = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
            synchronized(lock) {
                isForeground = startedNow
            }
            val observer = object : DefaultLifecycleObserver {
                override fun onStart(owner: LifecycleOwner) {
                    onHostLifecycle(ctx, true)
                }

                override fun onStop(owner: LifecycleOwner) {
                    onHostLifecycle(ctx, false)
                }
            }
            lifecycle.addObserver(observer)
        } catch (_: Throwable) {
            processObserverRegistered.set(false)
        }
    }

    fun attachActivity(activity: MainActivity) {
        val appCtx = activity.applicationContext ?: activity
        synchronized(lock) {
            activityRef = WeakReference(activity)
            if (!activity.isFinishing && !activity.isDestroyed) {
                isForeground = true
            }
            registerConnectivityCallbacksLocked(appCtx)
        }
        pushNetworkSnapshot(appCtx)
    }

    fun detachActivity(activity: MainActivity) {
        val finished = synchronized(lock) {
            val isSame = activityRef?.get() === activity
            if (isSame) {
                activityRef = null
            }
            shouldAbortPendingRequestsOnDetach(isSame, activity.isFinishing)
        }
        if (finished) {
            failPendingSafSave("DevChat window closed before file save completed.")
            failPendingQrRequests("DevChat window closed before QR scan completed.")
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
    fun startNetworkMonitor(context: Context): Boolean {
        val appCtx = context.applicationContext ?: context
        val registered = synchronized(lock) {
            registerConnectivityCallbacksLocked(appCtx)
        }
        pushNetworkSnapshot(appCtx)
        return registered
    }

    @Keep
    @JvmStatic
    fun getNetworkMonitorError(): String? = lastMonitorError

    @Keep
    @JvmStatic
    fun stopNetworkMonitor(context: Context) {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            unregisterConnectivityCallbacksLocked(appCtx)
            trackedNetworks.clear()
            releaseMulticastLockLocked()
            releaseTransferWifiLockLocked()
        }
        snapshotExecutor.execute {
            try {
                nativeUpdateNetworkInterfaces("[]")
            } catch (_: UnsatisfiedLinkError) {
                // Native library not loaded
            }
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

    private fun registerConnectivityCallbacksLocked(appContext: Context): Boolean {
        if (connectivityRegistered && connectivityCallback != null) {
            lastMonitorError = null
            return true
        }
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm == null) {
            lastMonitorError = "Android ConnectivityManager service is unavailable."
            connectivityRegistered = false
            return false
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(lock) {
                    trackedNetworks.add(network)
                }
                pushNetworkSnapshot(appContext)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                synchronized(lock) {
                    trackedNetworks.add(network)
                }
                pushNetworkSnapshot(appContext)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                synchronized(lock) {
                    trackedNetworks.add(network)
                }
                pushNetworkSnapshot(appContext)
            }

            override fun onLost(network: Network) {
                synchronized(lock) {
                    trackedNetworks.remove(network)
                }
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
            lastMonitorError = null
            return true
        } catch (primaryErr: Throwable) {
            try {
                cm.registerDefaultNetworkCallback(callback)
                connectivityCallback = callback
                connectivityRegistered = true
                lastMonitorError = null
                return true
            } catch (fallbackErr: Throwable) {
                connectivityCallback = null
                connectivityRegistered = false
                lastMonitorError =
                    fallbackErr.message
                        ?: primaryErr.message
                        ?: "Unable to register Android ConnectivityManager network monitor."
                return false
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

    internal fun isHotspotOrLocalLanInterfaceName(ifaceName: String): Boolean {
        val lower = ifaceName.trim().lowercase()
        if (lower.isEmpty()) return false
        return lower.startsWith("wlan")
            || lower.startsWith("ap")
            || lower.startsWith("swlan")
            || lower.startsWith("softap")
            || lower.startsWith("p2p-")
            || lower.startsWith("eth")
            || lower.startsWith("rndis")
            || lower.startsWith("usb")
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
        val appCtx = context.applicationContext ?: context
        snapshotExecutor.execute {
            val payload = try {
                buildNetworkSnapshotJson(appCtx, excludedNetwork)
            } catch (_: Throwable) {
                null
            } ?: return@execute
            try {
                nativeUpdateNetworkInterfaces(payload)
            } catch (_: UnsatisfiedLinkError) {
                // Native library not loaded yet
            }
        }
    }

    private fun buildNetworkSnapshotJson(context: Context, excludedNetwork: Network?): String? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        val array = JSONArray()
        val seen = HashSet<String>()
        val seenIfaces = HashSet<String>()

        val networks = ArrayList<Network>()
        cm.activeNetwork?.let { networks.add(it) }
        synchronized(lock) {
            for (net in trackedNetworks) {
                if (!networks.contains(net)) {
                    networks.add(net)
                }
            }
        }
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

            val (chosenV4, ipv6) = selectUsableAddresses(linkProps.linkAddresses.map { it.address })
            if (chosenV4 == null && ipv6 == null) continue
            val dedupKey = "$ifaceName|${chosenV4 ?: ipv6}"
            if (!seen.add(dedupKey)) continue
            seenIfaces.add(ifaceName)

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

        // Supplement with Android Wi-Fi Hotspot / SoftAP / USB tethering interfaces that may not
        // appear as ConnectivityManager.Network entries when no upstream router is connected.
        try {
            val rawIfaces = NetworkInterface.getNetworkInterfaces()
            if (rawIfaces != null) {
                for (iface in Collections.list(rawIfaces)) {
                    val ifaceName = iface.name ?: continue
                    if (seenIfaces.contains(ifaceName)) continue
                    if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                    if (!isHotspotOrLocalLanInterfaceName(ifaceName)) continue

                    val (chosenV4, ipv6) = selectUsableAddresses(Collections.list(iface.inetAddresses))
                    if (chosenV4 == null && ipv6 == null) continue
                    val dedupKey = "$ifaceName|${chosenV4 ?: ipv6}"
                    if (!seen.add(dedupKey)) continue

                    val isEth = ifaceName.startsWith("eth", ignoreCase = true) ||
                        ifaceName.startsWith("usb", ignoreCase = true) ||
                        ifaceName.startsWith("rndis", ignoreCase = true)
                    val obj = JSONObject().apply {
                        put("name", ifaceName)
                        put(
                            "description",
                            formatTransportDescription(
                                isWifi = !isEth,
                                isEthernet = isEth,
                                isCellular = false,
                                isVpn = false,
                                hasInternet = false,
                                ifaceName = ifaceName,
                            ),
                        )
                        put("ipv4", chosenV4 ?: "")
                        put("ipv6", ipv6 ?: JSONObject.NULL)
                        put("isUp", true)
                        put("isLoopback", false)
                        put("hasInternet", false)
                    }
                    array.put(obj)
                }
            }
        } catch (_: Throwable) {
            // SELinux or vendor restrictions on raw getNetworkInterfaces() must not block ConnectivityManager updates
        }

        return array.toString()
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
        val alreadyPending = synchronized(lock) {
            if (pendingQrRequestIds.isNotEmpty()) {
                true
            } else {
                pendingQrRequestIds.add(requestId)
                false
            }
        }
        if (alreadyPending) {
            deliverQrResult(requestId, false, "QR scanner already active; cancel or complete the current scan first.")
            return
        }
        val launchTarget: Context = activity ?: context
        val intent = Intent(launchTarget, QrScannerActivity::class.java).apply {
            putExtra(QrScannerActivity.EXTRA_REQUEST_ID, requestId)
            if (activity == null) {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
        val launchAction = {
            try {
                launchTarget.startActivity(intent)
            } catch (t: Throwable) {
                synchronized(lock) {
                    pendingQrRequestIds.remove(requestId)
                }
                deliverQrResult(
                    requestId,
                    false,
                    t.message ?: "Unable to launch camera QR scanner.",
                )
            }
        }
        if (activity != null && !activity.isFinishing && !activity.isDestroyed) {
            activity.runOnUiThread(launchAction)
        } else {
            launchAction()
        }
    }

    @Keep
    @JvmStatic
    fun cancelQrScanner(context: Context, requestId: String) {
        synchronized(lock) {
            pendingQrRequestIds.remove(requestId)
        }
    }

    fun failPendingQrRequests(reason: String) {
        val stale = synchronized(lock) {
            val copy = pendingQrRequestIds.toList()
            pendingQrRequestIds.clear()
            copy
        }
        for (reqId in stale) {
            deliverQrResult(reqId, false, reason)
        }
    }

    fun deliverQrResult(requestId: String, ok: Boolean, valueOrError: String) {
        synchronized(lock) {
            pendingQrRequestIds.remove(requestId)
        }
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
    fun cancelSafSave(context: Context, requestId: String) {
        synchronized(lock) {
            if (pendingSafRequestId == requestId) {
                pendingSafRequestId = null
            }
        }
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
                    if (pendingSafRequestId == requestId) {
                        pendingSafRequestId = null
                    }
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
            var payload: ByteArray? = null
            try {
                payload = try {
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
            } finally {
                payload?.let { Arrays.fill(it, 0.toByte()) }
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

    private fun acquireTransferWifiLockLocked(appCtx: Context) {
        try {
            val wifi = appCtx.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
            val existing = transferWifiLock ?: run {
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifi.createWifiLock(mode, "devchat-active-transfer").apply {
                    setReferenceCounted(false)
                    transferWifiLock = this
                }
            }
            if (!existing.isHeld) {
                existing.acquire()
            }
        } catch (_: Throwable) {
            // Best-effort Wi-Fi keepalive during active foreground service transfer
        }
    }

    private fun releaseTransferWifiLockLocked() {
        try {
            transferWifiLock?.let { lockObj ->
                if (lockObj.isHeld) {
                    lockObj.release()
                }
            }
        } catch (_: Throwable) {
            // ignore
        }
    }

    private fun emitTransferServiceStatus(state: String, detail: String) {
        try {
            nativeOnTransferServiceEvent(state, detail)
        } catch (_: UnsatisfiedLinkError) {
            // Native library not loaded yet
        }
    }

    internal fun onForegroundServiceStopped() {
        val wasActive = synchronized(lock) {
            val prev = foregroundServiceActive
            foregroundServiceActive = false
            releaseTransferWifiLockLocked()
            prev
        }
        if (wasActive) {
            emitTransferServiceStatus("stopped", "")
        }
    }

    internal fun onForegroundServiceTimeout(context: Context) {
        val appCtx = context.applicationContext ?: context
        synchronized(lock) {
            foregroundServiceActive = false
            releaseTransferWifiLockLocked()
        }
        val msg = "Android reached its background data-sync time limit; open DevChat to resume transfers."
        showNotification(
            appCtx,
            TRANSFER_STATUS_NOTIFICATION_ID,
            "DevChat transfer paused",
            msg,
            "transfers",
        )
        emitTransferServiceStatus("timed_out", msg)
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
        val transition = synchronized(lock) {
            val t = transitionForegroundServiceState(
                requestedActive = active,
                appInForeground = isForeground,
                currentlyActive = foregroundServiceActive,
            )
            foregroundServiceActive = t.nextActive
            if (t.action == FgsAction.START_OR_UPDATE) {
                acquireTransferWifiLockLocked(appCtx)
            } else if (t.action != FgsAction.NONE) {
                releaseTransferWifiLockLocked()
            }
            t
        }
        when (transition.action) {
            FgsAction.NONE -> return
            FgsAction.BLOCKED_BACKGROUND -> {
                emitTransferServiceStatus(
                    "blocked",
                    "Android prevented starting a new background transfer service while DevChat was backgrounded; return to the app to continue.",
                )
                return
            }
            FgsAction.START_OR_UPDATE, FgsAction.STOP -> Unit
        }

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
                emitTransferServiceStatus("active", "")
            } else if (!active) {
                appCtx.stopService(intent)
                emitTransferServiceStatus("stopped", "")
            } else {
                appCtx.startService(intent)
                emitTransferServiceStatus("active", "")
            }
        } catch (t: Throwable) {
            synchronized(lock) {
                if (active) {
                    foregroundServiceActive = false
                    releaseTransferWifiLockLocked()
                }
            }
            if (active) {
                emitTransferServiceStatus(
                    "blocked",
                    t.message ?: "Android rejected background foreground-service start.",
                )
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
    external fun nativeOnTransferServiceEvent(state: String, detail: String)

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
