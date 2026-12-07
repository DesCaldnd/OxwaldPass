package ru.oxwald.pass

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.util.Base64
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec

internal data class CompanionAndroidTarget(
    val appId: String,
    val packageName: String,
    val certificateSha256: String,
)

internal class CompanionApkVerifier(private val packages: PackageManager) {
    fun verifyRelease(publicSpki: String, digest: ByteArray?, detached: ByteArray?): Boolean {
        if (digest?.size != 32 || detached?.size != 512) return false
        return try {
            val key = KeyFactory.getInstance("RSA").generatePublic(
                X509EncodedKeySpec(Base64.decode(publicSpki, Base64.NO_WRAP))
            ) as? RSAPublicKey ?: return false
            if (key.modulus.bitLength() != 4096) return false
            Signature.getInstance("SHA256withRSA").run {
                initVerify(key)
                update(digest)
                verify(detached)
            }
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    @Suppress("DEPRECATION")
    fun installedBuild(appId: String?, certificateSha256: String? = null): Long = try {
        val target = targetFor(appId, certificateSha256)
            ?: throw SecurityException("Unknown companion update target")
        val app = packages.getPackageInfo(target.packageName, signingFlags)
        if (!matches(app, target)) throw SecurityException("Untrusted companion package")
        versionCode(app)
    } catch (_: PackageManager.NameNotFoundException) {
        0L
    }

    @Suppress("DEPRECATION")
    fun allows(
        appId: String?, certificateSha256: String?, apk: File,
        expectedBuild: Long, expectedVersion: String?
    ): Boolean {
        val target = targetFor(appId, certificateSha256) ?: return false
        if (expectedBuild !in 1L..2_100_000_000L ||
            expectedBuild <= installedBuild(target.appId, target.certificateSha256)
        ) return false
        val archive = packages.getPackageArchiveInfo(apk.path, signingFlags) ?: return false
        return matches(archive, target) && versionCode(archive) == expectedBuild &&
            !expectedVersion.isNullOrEmpty() && archive.versionName == expectedVersion
    }

    @Suppress("DEPRECATION")
    private fun matches(info: PackageInfo, target: CompanionAndroidTarget): Boolean {
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners
        } else {
            info.signatures
        }
        val certificate = signers?.singleOrNull() ?: return false
        return matchesIdentity(
            info.packageName,
            certificateSha256(certificate.toByteArray()),
            target,
        )
    }

    @Suppress("DEPRECATION")
    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()

    companion object {
        const val IBOOK_APP_ID = "oxwald.ibook"
        const val BUFFER_APP_ID = "oxwald.buffer"
        const val FOOD_APP_ID = "oxwald.food"
        const val PLAYER_APP_ID = "oxwald.player"
        const val IBOOK_PACKAGE = "ru.oxwald.oxwaldibook"
        const val BUFFER_PACKAGE = "ru.oxwald.buffer"
        const val FOOD_PACKAGE = "ru.oxwald.food"
        const val PLAYER_PACKAGE = "com.oxwald.player"
        private const val OXWALD_CERTIFICATE = "66a3c263bc295c3194204e1917f9c8c25b22580fa791e97932d190f248cee87e"
        private const val IBOOK_CERTIFICATE = "99167af34c5994925f657e7578d4be859fd19d31c14defcb516e99bc3b002f30"
        private val certificatePattern = Regex("[0-9a-f]{64}")

        private val nativeSsoClients = mapOf(
            IBOOK_PACKAGE to IBOOK_APP_ID,
            BUFFER_PACKAGE to BUFFER_APP_ID,
            PLAYER_PACKAGE to PLAYER_APP_ID,
        )

        internal fun nativeSsoAppId(packageName: String): String? = nativeSsoClients[packageName]

        internal fun acceptsNativeSsoAppId(packageName: String, appId: String): Boolean =
            nativeSsoAppId(packageName)?.let { it == appId } ?: (appId !in nativeSsoClients.values)

        internal fun targetFor(appId: String?, certificateSha256: String?): CompanionAndroidTarget? = when (appId) {
            IBOOK_APP_ID -> CompanionAndroidTarget(IBOOK_APP_ID, IBOOK_PACKAGE, IBOOK_CERTIFICATE)
            BUFFER_APP_ID -> CompanionAndroidTarget(BUFFER_APP_ID, BUFFER_PACKAGE, OXWALD_CERTIFICATE)
            PLAYER_APP_ID -> CompanionAndroidTarget(PLAYER_APP_ID, PLAYER_PACKAGE, OXWALD_CERTIFICATE)
            FOOD_APP_ID -> certificateSha256
                ?.takeIf { certificatePattern.matches(it) }
                ?.let { CompanionAndroidTarget(FOOD_APP_ID, FOOD_PACKAGE, it) }
            else -> null
        }

        internal fun matchesIdentity(
            packageName: String, actualCertificate: String, target: CompanionAndroidTarget
        ): Boolean = packageName == target.packageName && actualCertificate == target.certificateSha256

        internal fun certificateSha256(certificate: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(certificate)
                .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }

        @Suppress("DEPRECATION")
        private val signingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
    }
}
