package ru.oxwald.pass

import java.security.MessageDigest

internal data class ReleasePushPayload(
    val notificationId: String,
    val version: String,
    val title: String,
) {
    companion object {
        private val uuid = Regex("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
        private val application = Regex("[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
        private val versionNumber = Regex("(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)")
        private val unwantedTitleCharacter = Regex("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]")

        fun recipient(session: String, token: String): String {
            val binding = "oxwald-release-recipient/v1\n$session\n$token".encodeToByteArray()
            val digest = MessageDigest.getInstance("SHA-256").digest(binding)
            val hex = "0123456789abcdef"
            return buildString(digest.size * 2) {
                for (byte in digest) {
                    val unsigned = byte.toInt() and 0xff
                    append(hex[unsigned ushr 4])
                    append(hex[unsigned and 0x0f])
                }
            }
        }

        fun parse(data: Map<String, String>, expectedRecipient: String): ReleasePushPayload? {
            if (data["type"] != "oxwald_release" || data["recipient"] != expectedRecipient) return null
            val id = data["notification_id"]?.takeIf(uuid::matches) ?: return null
            val app = data["app_id"] ?: return null
            if (!application.matches(app)) return null
            val version = data["version"]?.takeIf { it.length <= 48 && versionNumber.matches(it) } ?: return null
            val title = data["title"]
                ?.takeIf { it.length in 1..160 && it.isNotBlank() && !unwantedTitleCharacter.containsMatchIn(it) }
                ?: return null
            return ReleasePushPayload(id, version, title)
        }
    }
}
