package ru.oxwald.pass

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

internal class ReleasePushService : PushService() {
    private val preferences by lazy { preferences(this) }

    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        if (!isCurrent(instance) || endpoint.temporary) return
        val url = endpoint.url.takeIf(ReleasePushPayload::matchesEndpoint)
        val keys = endpoint.pubKeySet
        if (url == null || keys == null) {
            clearEndpoint()
            return
        }
        preferences.edit().putString(ENDPOINT, url).putString(PUBLIC_KEY, keys.pubKey)
            .putString(AUTH_SECRET, keys.auth).remove(FAILED).apply()
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) {
        if (isCurrent(instance)) clearEndpoint()
    }

    override fun onTempUnavailable(instance: String) = Unit

    override fun onUnregistered(instance: String) {
        if (isCurrent(instance)) clearEndpoint()
    }

    override fun onMessage(message: PushMessage, instance: String) {
        if (!message.decrypted || !isCurrent(instance) || !preferences.contains(ENDPOINT)) return
        val release = ReleasePushPayload.parse(message.content) ?: return
        if (!NotificationManagerCompat.from(this).areNotificationsEnabled()) return
        val seen = preferences.getString(SEEN, "").orEmpty().split(',')
        if (release.notificationId in seen) return

        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL, getString(R.string.release_push_channel),
                    NotificationManager.IMPORTANCE_DEFAULT
                )
            )
        }
        val openUpdates = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).setAction(OPEN_UPDATES)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_release_update)
            .setContentTitle(release.title)
            .setContentText(getString(R.string.release_push_text, release.version))
            .setContentIntent(openUpdates)
            .addAction(R.drawable.ic_release_update, getString(R.string.release_push_action), openUpdates)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build()
        try {
            manager.notify(TAG_PREFIX + release.notificationId, 0, notification)
        } catch (_: SecurityException) {
            // Permission may have changed since the preceding check.
            return
        }
        preferences.edit().putString(SEEN, (seen.filter(String::isNotEmpty).takeLast(63) +
            release.notificationId).joinToString(",")).apply()
    }

    private fun isCurrent(instance: String) = instance == preferences.getString(INSTANCE, null)

    private fun clearEndpoint() = preferences.edit().remove(ENDPOINT).remove(PUBLIC_KEY)
        .remove(AUTH_SECRET).putBoolean(FAILED, true).apply()

    companion object {
        const val OPEN_UPDATES = "ru.oxwald.pass.OPEN_RELEASE_UPDATES"
        const val TAG_PREFIX = "release-update:"
        const val INSTANCE = "instance"
        const val ENDPOINT = "endpoint"
        const val PUBLIC_KEY = "p256dh"
        const val AUTH_SECRET = "auth"
        const val FAILED = "failed"
        const val SEEN = "seen"
        private const val CHANNEL = "ecosystem_releases"

        fun preferences(context: Context): SharedPreferences =
            context.getSharedPreferences("release_push", Context.MODE_PRIVATE)
    }
}
