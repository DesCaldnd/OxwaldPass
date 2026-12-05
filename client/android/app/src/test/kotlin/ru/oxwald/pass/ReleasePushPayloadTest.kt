package ru.oxwald.pass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReleasePushPayloadTest {
    private val valid = """{"type":"oxwald_release","notification_id":"b723b184-d553-4471-a4c9-4ad574a8f4fb","app_id":"oxwald.ibook","version":"1.2.2","title":"Доступно обновление OxwaldIBook"}"""

    @Test
    fun supportsReleaseNoticesForAnyApp() {
        val release = ReleasePushPayload.parse(valid.replace("oxwald.ibook", "oxwald.reader").encodeToByteArray())
        assertEquals("1.2.2", release?.version)
        assertEquals("Доступно обновление OxwaldIBook", release?.title)
    }

    @Test
    fun ignoresOtherMessagesAndMalformedNotices() {
        for (invalid in listOf(
            valid.replace("oxwald_release", "oxwald_wakeup"),
            valid.replace("1.2.2", "1.2.2 nightly"),
            valid.replace("b723b184", "not-a-uuid"),
            valid.replace("Доступно обновление", "\\u202eДоступно обновление"),
            valid.replace("Доступно обновление OxwaldIBook", "a".repeat(161)),
            "{}",
            " ".repeat(2049),
        )) assertNull(ReleasePushPayload.parse(invalid.encodeToByteArray()))
        assertNull(ReleasePushPayload.parse(byteArrayOf(0xff.toByte())))
    }

    @Test
    fun acceptsOnlyTheConfiguredDistributor() {
        assertTrue(ReleasePushPayload.matchesEndpoint("https://oxwald.ru/ntfy/upAbc_123-z?up=1"))
        assertFalse(ReleasePushPayload.matchesEndpoint("https://ntfy.sh/upAbc123?up=1"))
        assertFalse(ReleasePushPayload.matchesEndpoint("https://oxwald.ru/ntfy/upAbc123?up=0"))
        assertFalse(ReleasePushPayload.matchesEndpoint("https://oxwald.ru/ntfy/upAbc123/other?up=1"))
    }
}
