package ru.oxwald.pass

import android.Manifest
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

internal class ReleasePushBridge(
    private val activity: MainActivity,
    messenger: BinaryMessenger,
    private val onChanged: () -> Unit
) {
    private val preferences = ReleasePushRegistration.preferences(activity)
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key == ReleasePushRegistration.TOKEN || key == ReleasePushRegistration.FAILED) onChanged()
    }
    private var pendingPermission: Pair<String, MethodChannel.Result>? = null
    private val channel = MethodChannel(messenger, "ru.oxwald.pass/release_push")

    init {
        preferences.registerOnSharedPreferenceChangeListener(listener)
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "syncSession" -> result.success(ReleasePushRegistration.syncSession(activity, call.argument("sessionId")))
                "enable" -> enable(call.argument("sessionId"), result)
                "disable" -> {
                    ReleasePushRegistration.disable(activity, call.argument("sessionId"))
                    result.success(null)
                }
                "confirmCleared" -> {
                    ReleasePushRegistration.confirmCleared(activity, call.argument("sessionId"))
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun enable(session: String?, result: MethodChannel.Result) {
        if (session == null || pendingPermission != null) {
            result.success("unavailable")
            return
        }
        if (!ReleasePushRegistration.configured(activity)) {
            result.success("unconfigured")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            pendingPermission = session to result
            activity.requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_PERMISSION)
            return
        }
        register(session, result)
    }

    fun onPermissionResult(requestCode: Int) {
        if (requestCode != REQUEST_PERMISSION) return
        val (session, result) = pendingPermission ?: return
        pendingPermission = null
        register(session, result)
    }

    private fun register(session: String, result: MethodChannel.Result) {
        val status = when {
            !NotificationManagerCompat.from(activity).areNotificationsEnabled() -> "permission_denied"
            !ReleasePushRegistration.enable(activity, session) -> "unavailable"
            else -> null
        }
        result.success(status)
    }

    fun close() {
        preferences.unregisterOnSharedPreferenceChangeListener(listener)
        channel.setMethodCallHandler(null)
        pendingPermission?.second?.success("unavailable")
        pendingPermission = null
    }

    private companion object {
        const val REQUEST_PERMISSION = 720
    }
}
