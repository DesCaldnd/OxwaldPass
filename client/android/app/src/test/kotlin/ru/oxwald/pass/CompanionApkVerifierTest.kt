package ru.oxwald.pass

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CompanionApkVerifierTest {
    @Test
    fun foodRequiresConfiguredCertificateAndExactPackage() {
        val certificate = "ab".repeat(32)
        val target = CompanionApkVerifier.targetFor(CompanionApkVerifier.FOOD_APP_ID, certificate)!!

        assertEquals("ru.oxwald.food", target.packageName)
        assertTrue(CompanionApkVerifier.matchesIdentity("ru.oxwald.food", certificate, target))
        assertFalse(CompanionApkVerifier.matchesIdentity("ru.oxwald.oxwaldibook", certificate, target))
        assertFalse(CompanionApkVerifier.matchesIdentity("ru.oxwald.food", "cd".repeat(32), target))
        assertNull(CompanionApkVerifier.targetFor(CompanionApkVerifier.FOOD_APP_ID, null))
        assertNull(CompanionApkVerifier.targetFor(CompanionApkVerifier.FOOD_APP_ID, "not-a-digest"))
        assertNull(CompanionApkVerifier.targetFor("other.app", certificate))
    }

    @Test
    fun playerRequiresItsCanonicalPackageAndPinnedSigner() {
        val target = CompanionApkVerifier.targetFor(CompanionApkVerifier.PLAYER_APP_ID, "ab".repeat(32))!!
        val sharedSigner = CompanionApkVerifier.targetFor(CompanionApkVerifier.BUFFER_APP_ID, null)!!.certificateSha256

        assertEquals("com.oxwald.player", target.packageName)
        assertEquals(sharedSigner, target.certificateSha256)
        assertTrue(CompanionApkVerifier.matchesIdentity("com.oxwald.player", sharedSigner, target))
        assertFalse(CompanionApkVerifier.matchesIdentity("ru.oxwald.player", sharedSigner, target))
        assertFalse(CompanionApkVerifier.matchesIdentity("com.oxwald.player", "ab".repeat(32), target))
    }

    @Test
    fun nativeSsoRequiresPlayerAppIdFromTheExactPlayerPackage() {
        assertEquals("oxwald.player", CompanionApkVerifier.nativeSsoAppId("com.oxwald.player"))
        assertNull(CompanionApkVerifier.nativeSsoAppId("ru.oxwald.player"))
        assertTrue(CompanionApkVerifier.acceptsNativeSsoAppId("com.oxwald.player", "oxwald.player"))
        assertFalse(CompanionApkVerifier.acceptsNativeSsoAppId("ru.oxwald.player", "oxwald.player"))
        assertFalse(CompanionApkVerifier.acceptsNativeSsoAppId("com.oxwald.player", "oxwald.buffer"))
        assertFalse(CompanionApkVerifier.acceptsNativeSsoAppId("ru.oxwald.buffer", "oxwald.player"))
        assertTrue(CompanionApkVerifier.acceptsNativeSsoAppId("ru.oxwald.buffer", "oxwald.buffer"))
        assertTrue(CompanionApkVerifier.acceptsNativeSsoAppId("ru.oxwald.oxwaldibook", "oxwald.ibook"))
        assertTrue(CompanionApkVerifier.acceptsNativeSsoAppId("ru.oxwald.other", "oxwald.other"))
    }

    @Test
    fun ibookKeepsItsExistingPackageAndPinnedSigner() {
        val target = CompanionApkVerifier.targetFor(CompanionApkVerifier.IBOOK_APP_ID, null)!!
        val actual = CompanionApkVerifier.certificateSha256(certificate = byteArrayOf(1, 2, 3))

        assertEquals("ru.oxwald.oxwaldibook", target.packageName)
        assertEquals(64, actual.length)
        assertTrue(
            CompanionApkVerifier.matchesIdentity(
                "ru.oxwald.oxwaldibook", target.certificateSha256, target
            )
        )
        assertFalse(CompanionApkVerifier.matchesIdentity("ru.oxwald.food", actual, target))
    }
}
