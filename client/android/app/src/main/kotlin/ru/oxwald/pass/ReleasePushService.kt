package ru.oxwald.pass

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

internal class ReleasePushService : FirebaseMessagingService() {
    override fun onNewToken(token: String) {
        ReleasePushRegistration.tokenChanged(this, token)
    }

    override fun onMessageReceived(message: RemoteMessage) {
        if (message.notification != null) return
        ReleasePushRegistration.consume(this, message.data, ::showRelease)
    }

    private fun showRelease(release: ReleasePushPayload): Boolean {
        if (!NotificationManagerCompat.from(this).areNotificationsEnabled()) return false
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
        return try {
            manager.notify(TAG_PREFIX + release.notificationId, 0, notification)
            true
        } catch (_: SecurityException) {
            false
        }
    }

    companion object {
        const val OPEN_UPDATES = "ru.oxwald.pass.OPEN_RELEASE_UPDATES"
        const val TAG_PREFIX = "release-update:"
        private const val CHANNEL = "ecosystem_releases"
    }
}
