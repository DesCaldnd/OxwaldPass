package ru.oxwald.pass

import org.json.JSONException
import org.json.JSONObject
import java.nio.charset.CharacterCodingException

internal data class ReleasePushPayload(
    val notificationId: String,
    val version: String,
    val title: String,
) {
    companion object {
        private val endpoint = Regex("https://oxwald\\.ru/ntfy/up[A-Za-z0-9_-]{1,62}(?:\\?up=1)?")
        private val uuid = Regex("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
        private val application = Regex("[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
        private val versionNumber = Regex("(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)\\.(?:0|[1-9][0-9]*)")
        private val unwantedTitleCharacter = Regex("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]")

        fun matchesEndpoint(url: String): Boolean = endpoint.matches(url)

        fun parse(bytes: ByteArray): ReleasePushPayload? {
            if (bytes.size !in 1..2048) return null
            val payload = try {
                JSONObject(bytes.decodeToString(throwOnInvalidSequence = true))
            } catch (_: JSONException) {
                return null
            } catch (_: CharacterCodingException) {
                return null
            }
            if (payload.opt("type") != "oxwald_release") return null
            val id = (payload.opt("notification_id") as? String)?.takeIf(uuid::matches) ?: return null
            val app = payload.opt("app_id") as? String ?: return null
            if (!application.matches(app)) return null
            val version = (payload.opt("version") as? String)
                ?.takeIf { it.length <= 48 && versionNumber.matches(it) } ?: return null
            val title = (payload.opt("title") as? String)
                ?.takeIf { it.length in 1..160 && it.isNotBlank() && !unwantedTitleCharacter.containsMatchIn(it) }
                ?: return null
            return ReleasePushPayload(id, version, title)
        }
    }
}
