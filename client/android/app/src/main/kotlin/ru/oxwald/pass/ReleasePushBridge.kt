package ru.oxwald.pass

import android.Manifest
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import org.unifiedpush.android.connector.UnifiedPush
import java.util.UUID

internal class ReleasePushBridge(
    private val activity: MainActivity,
    messenger: BinaryMessenger,
    private val onChanged: () -> Unit
) {
    private val preferences = ReleasePushService.preferences(activity)
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key in setOf(ReleasePushService.ENDPOINT, ReleasePushService.PUBLIC_KEY,
                ReleasePushService.AUTH_SECRET, ReleasePushService.FAILED)) onChanged()
    }
    private var pendingPermission: MethodChannel.Result? = null
    private val channel = MethodChannel(messenger, "ru.oxwald.pass/release_push")

    init {
        preferences.registerOnSharedPreferenceChangeListener(listener)
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "syncSession" -> result.success(syncSession(call.argument("sessionId")))
                "enable" -> enable(result)
                "disable" -> {
                    clearRegistration(clearServer = true)
                    result.success(null)
                }
                "confirmCleared" -> {
                    if (preferences.getString(SESSION, null) == call.argument<String>("sessionId") &&
                        !preferences.contains(ReleasePushService.ENDPOINT)
                    ) preferences.edit().remove(CLEAR_REQUIRED).apply()
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun syncSession(session: String?): Map<String, Any?> {
        if (preferences.getString(SESSION, null) != session) {
            clearRegistration()
            preferences.edit().putString(SESSION, session).apply()
        }
        return mapOf(
            "enabled" to preferences.contains(ReleasePushService.INSTANCE),
            "failed" to preferences.getBoolean(ReleasePushService.FAILED, false),
            "endpoint" to preferences.getString(ReleasePushService.ENDPOINT, null),
            "p256dh" to preferences.getString(ReleasePushService.PUBLIC_KEY, null),
            "auth" to preferences.getString(ReleasePushService.AUTH_SECRET, null),
            "clearRequired" to preferences.getBoolean(CLEAR_REQUIRED, false)
        )
    }

    private fun enable(result: MethodChannel.Result) {
        if (!preferences.contains(SESSION) || pendingPermission != null) {
            result.success("unavailable")
            return
        }
        if (NTFY !in UnifiedPush.getDistributors(activity)) {
            result.success("no_distributor")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            pendingPermission = result
            activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_PERMISSION)
            return
        }
        register(result)
    }

    fun onPermissionResult(requestCode: Int) {
        if (requestCode != REQUEST_PERMISSION) return
        val result = pendingPermission ?: return
        pendingPermission = null
        register(result)
    }

    private fun register(result: MethodChannel.Result) {
        if (!NotificationManagerCompat.from(activity).areNotificationsEnabled()) {
            result.success("permission_denied")
            return
        }
        if (!preferences.contains(SESSION)) {
            result.success("unavailable")
            return
        }
        val instance = preferences.getString(ReleasePushService.INSTANCE, null)
            ?: UUID.randomUUID().toString()
        preferences.edit().putString(ReleasePushService.INSTANCE, instance)
            .remove(ReleasePushService.FAILED).apply()
        try {
            UnifiedPush.saveDistributor(activity, NTFY)
            UnifiedPush.register(activity, instance = instance, messageForDistributor = "OxwaldPass")
            result.success(null)
        } catch (_: IllegalArgumentException) {
            clearRegistration()
            result.success("no_distributor")
        }
    }

    private fun clearRegistration(clearServer: Boolean = false) {
        val instance = preferences.getString(ReleasePushService.INSTANCE, null)
        preferences.edit().remove(ReleasePushService.INSTANCE).remove(ReleasePushService.ENDPOINT)
            .remove(ReleasePushService.PUBLIC_KEY).remove(ReleasePushService.AUTH_SECRET)
            .remove(ReleasePushService.FAILED).remove(ReleasePushService.SEEN)
            .putBoolean(CLEAR_REQUIRED, clearServer).apply()
        if (instance != null) UnifiedPush.unregister(activity, instance)
        val notifications = activity.getSystemService(android.app.NotificationManager::class.java)
        notifications.activeNotifications.filter { it.tag?.startsWith(ReleasePushService.TAG_PREFIX) == true }
            .forEach { notifications.cancel(it.tag, it.id) }
    }

    fun close() {
        preferences.unregisterOnSharedPreferenceChangeListener(listener)
        channel.setMethodCallHandler(null)
        pendingPermission?.success("unavailable")
        pendingPermission = null
    }

    private companion object {
        const val NTFY = "io.heckel.ntfy"
        const val SESSION = "session"
        const val CLEAR_REQUIRED = "clearRequired"
        const val REQUEST_PERMISSION = 720
    }
}
