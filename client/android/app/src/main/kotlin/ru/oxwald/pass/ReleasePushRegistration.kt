package ru.oxwald.pass

import android.app.NotificationManager
import android.content.Context
import android.content.SharedPreferences
import com.google.android.gms.tasks.Task
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import java.util.UUID

internal object ReleasePushRegistration {
    const val TOKEN = "token"
    const val FAILED = "failed"
    private const val SESSION = "session"
    private const val SUBSCRIPTION = "subscription"
    private const val CLEAR_REQUIRED = "clearRequired"
    private const val SEEN = "seen"
    private var requesting: String? = null
    private var deleting: Task<Void>? = null

    fun preferences(context: Context): SharedPreferences =
        context.getSharedPreferences("release_push_fcm", Context.MODE_PRIVATE)

    fun configured(context: Context): Boolean =
        FirebaseApp.getApps(context).any { it.name == FirebaseApp.DEFAULT_APP_NAME }

    @Synchronized
    fun syncSession(context: Context, session: String?): Map<String, Any?> {
        val preferences = preferences(context)
        if (preferences.getString(SESSION, null) != session) {
            clearRegistration(context, clearServer = false, newSession = session)
        }
        requestToken(context.applicationContext)
        return mapOf(
            "enabled" to preferences.contains(SUBSCRIPTION),
            "failed" to preferences.getBoolean(FAILED, false),
            "token" to preferences.getString(TOKEN, null),
            "clearRequired" to preferences.getBoolean(CLEAR_REQUIRED, false)
        )
    }

    @Synchronized
    fun enable(context: Context, session: String): Boolean {
        val preferences = preferences(context)
        if (preferences.getString(SESSION, null) != session || !configured(context)) return false
        if (!preferences.contains(SUBSCRIPTION)) {
            preferences.edit().putString(SUBSCRIPTION, UUID.randomUUID().toString()).remove(FAILED).apply()
        }
        requestToken(context.applicationContext)
        return true
    }

    @Synchronized
    fun disable(context: Context, session: String?) {
        if (session != null && preferences(context).getString(SESSION, null) == session) {
            clearRegistration(context, clearServer = true, newSession = session)
        }
    }

    @Synchronized
    fun confirmCleared(context: Context, session: String?) {
        val preferences = preferences(context)
        if (preferences.getString(SESSION, null) == session && !preferences.contains(TOKEN)) {
            preferences.edit().remove(CLEAR_REQUIRED).apply()
        }
    }

    @Synchronized
    fun tokenChanged(context: Context, token: String) {
        val preferences = preferences(context)
        if (preferences.contains(SUBSCRIPTION) && preferences.contains(SESSION) && token.isNotBlank()) {
            preferences.edit().putString(TOKEN, token).remove(FAILED).remove(CLEAR_REQUIRED).apply()
        }
    }

    @Synchronized
    fun consume(context: Context, data: Map<String, String>, display: (ReleasePushPayload) -> Boolean) {
        val preferences = preferences(context)
        if (!preferences.contains(SUBSCRIPTION)) return
        val session = preferences.getString(SESSION, null) ?: return
        val token = preferences.getString(TOKEN, null) ?: return
        val release = ReleasePushPayload.parse(data, ReleasePushPayload.recipient(session, token)) ?: return
        val seen = preferences.getString(SEEN, "").orEmpty().split(',').filter(String::isNotEmpty)
        if (release.notificationId !in seen && display(release)) {
            preferences.edit().putString(SEEN, (seen.takeLast(63) + release.notificationId).joinToString(",")).apply()
        }
    }

    @Synchronized
    private fun requestToken(context: Context) {
        val preferences = preferences(context)
        val subscription = preferences.getString(SUBSCRIPTION, null) ?: return
        if (requesting == subscription) return
        if (!configured(context)) {
            preferences.edit().putBoolean(FAILED, true).apply()
            return
        }
        requesting = subscription
        val pendingDeletion = deleting
        if (pendingDeletion != null && !pendingDeletion.isComplete) {
            pendingDeletion.addOnCompleteListener { fetchToken(context, subscription) }
        } else {
            fetchToken(context, subscription)
        }
    }

    @Synchronized
    @Suppress("DEPRECATION") // HTTP v1 uses a registration token, without the FID opt-in.
    private fun fetchToken(context: Context, subscription: String) {
        val preferences = preferences(context)
        if (preferences.getString(SUBSCRIPTION, null) != subscription) return
        val messaging = FirebaseMessaging.getInstance()
        messaging.isAutoInitEnabled = true
        messaging.token.addOnCompleteListener { result ->
            synchronized(this) {
                if (requesting == subscription) requesting = null
                if (preferences.getString(SUBSCRIPTION, null) != subscription) return@synchronized
                val token = if (result.isSuccessful) result.result else null
                if (token.isNullOrBlank()) {
                    if (!preferences.contains(TOKEN)) preferences.edit().putBoolean(FAILED, true).apply()
                } else {
                    tokenChanged(context, token)
                }
            }
        }
    }

    @Suppress("DEPRECATION") // Pair with the registration-token API above.
    private fun clearRegistration(context: Context, clearServer: Boolean, newSession: String?) {
        val preferences = preferences(context)
        val registered = preferences.contains(SUBSCRIPTION)
        val editor = preferences.edit().putString(SESSION, newSession).remove(SUBSCRIPTION)
            .remove(TOKEN).remove(FAILED).putBoolean(CLEAR_REQUIRED, clearServer)
        if (!clearServer) editor.remove(SEEN)
        editor.apply()
        requesting = null
        if (registered && configured(context)) {
            val messaging = FirebaseMessaging.getInstance()
            messaging.isAutoInitEnabled = false
            deleting = messaging.deleteToken()
        }
        val notifications = context.getSystemService(NotificationManager::class.java)
        notifications.activeNotifications.filter { it.tag?.startsWith(ReleasePushService.TAG_PREFIX) == true }
            .forEach { notifications.cancel(it.tag, it.id) }
    }
}
