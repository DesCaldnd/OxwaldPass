package ru.oxwald.pass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ReleasePushPayloadTest {
    private val session = "80ae86b5-a5f8-4edb-8570-df87f12abba3"
    private val token = "fixture-registration-token"
    private val recipient = "7bbcd4f25ee7044b1f0c8133638304e947bbd7f6bf3720be7c66fa3153dbc1cf"
    private val valid = mapOf(
        "type" to "oxwald_release",
        "notification_id" to "b723b184-d553-4471-a4c9-4ad574a8f4fb",
        "recipient" to recipient,
        "app_id" to "oxwald.ibook",
        "version" to "1.2.2",
        "title" to "Доступно обновление OxwaldIBook"
    )

    @Test
    fun supportsReleaseNoticesForAnyApp() {
        val release = ReleasePushPayload.parse(valid + ("app_id" to "Oxwald.Reader"), recipient)
        assertEquals("1.2.2", release?.version)
        assertEquals("Доступно обновление OxwaldIBook", release?.title)
    }

    @Test
    fun verifiesRecipientAgainstTheCurrentSessionAndToken() {
        assertEquals(recipient, ReleasePushPayload.recipient(session, token))
        val otherSession = ReleasePushPayload.recipient("c207a996-a8fc-49ae-92f6-b1bedd641c0b", token)
        val rotatedToken = ReleasePushPayload.recipient(session, "other-registration-token")
        assertNull(ReleasePushPayload.parse(valid, otherSession))
        assertNull(ReleasePushPayload.parse(valid, rotatedToken))
        assertNull(ReleasePushPayload.parse(valid - "recipient", recipient))
    }

    @Test
    fun ignoresOtherMessagesAndMalformedNotices() {
        for (invalid in listOf(
            "type" to "oxwald_wakeup",
            "version" to "1.2.2 nightly",
            "notification_id" to "not-a-uuid",
            "title" to "\u202eПеревёрнутый текст",
            "title" to "a".repeat(161),
            "app_id" to "https://external.test",
        )) assertNull(ReleasePushPayload.parse(valid + invalid, recipient))
    }
}
