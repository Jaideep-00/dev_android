package com.devchat.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner

class MainActivity : TauriActivity() {
    private val safCreateDocumentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val uri = if (result.resultCode == RESULT_OK) result.data?.data else null
            DevChatAndroidBridge.completeSafSave(this, uri)
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
            // App continues gracefully if notification permission is declined
        }

    private val processObserver = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) {
            DevChatAndroidBridge.onHostLifecycle(applicationContext, true)
        }

        override fun onStop(owner: LifecycleOwner) {
            DevChatAndroidBridge.onHostLifecycle(applicationContext, false)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        DevChatAndroidBridge.attachActivity(this)
        ProcessLifecycleOwner.get().lifecycle.addObserver(processObserver)
        requestNotificationsOnceIfNeeded()
    }

    override fun onResume() {
        super.onResume()
        DevChatAndroidBridge.attachActivity(this)
        DevChatAndroidBridge.onHostLifecycle(applicationContext, true)
    }

    override fun onDestroy() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(processObserver)
        super.onDestroy()
    }

    fun launchSafCreateDocument(filename: String, mimeType: String) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mimeType
            putExtra(Intent.EXTRA_TITLE, filename)
        }
        safCreateDocumentLauncher.launch(intent)
    }

    private fun requestNotificationsOnceIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) return
        val prefs = getSharedPreferences("devchat_ui_prompts", MODE_PRIVATE)
        if (prefs.getBoolean("notif_permission_prompted", false)) return
        prefs.edit().putBoolean("notif_permission_prompted", true).apply()
        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
}
