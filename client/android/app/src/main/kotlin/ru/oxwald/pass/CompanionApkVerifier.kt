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

internal class CompanionApkVerifier(
    private val packages: PackageManager,
    private val packageName: String = IBOOK_PACKAGE,
    private val fingerprint: String = IBOOK_CERTIFICATE,
) {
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
    fun installedBuild(): Long = try {
        val app = packages.getPackageInfo(packageName, signingFlags)
        if (!matches(app)) throw SecurityException("Untrusted companion package")
        versionCode(app)
    } catch (_: PackageManager.NameNotFoundException) {
        0L
    }

    @Suppress("DEPRECATION")
    fun allows(apk: File, expectedBuild: Long, expectedVersion: String?): Boolean {
        if (expectedBuild !in 1L..2_100_000_000L || expectedBuild <= installedBuild()) return false
        val archive = packages.getPackageArchiveInfo(apk.path, signingFlags) ?: return false
        return matches(archive) && versionCode(archive) == expectedBuild &&
            !expectedVersion.isNullOrEmpty() && archive.versionName == expectedVersion
    }

    @Suppress("DEPRECATION")
    private fun matches(info: PackageInfo): Boolean {
        if (info.packageName != packageName) return false
        val signers = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners
        } else {
            info.signatures
        }
        val certificate = signers?.singleOrNull() ?: return false
        return MessageDigest.getInstance("SHA-256").digest(certificate.toByteArray())
            .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) } == fingerprint
    }

    @Suppress("DEPRECATION")
    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()

    companion object {
        const val IBOOK_PACKAGE = "ru.oxwald.oxwaldibook"
        const val BUFFER_PACKAGE = "ru.oxwald.buffer"
        private const val BUFFER_CERTIFICATE = "66a3c263bc295c3194204e1917f9c8c25b22580fa791e97932d190f248cee87e"

        fun buffer(packages: PackageManager): CompanionApkVerifier =
            CompanionApkVerifier(packages, BUFFER_PACKAGE, BUFFER_CERTIFICATE)
        private const val IBOOK_CERTIFICATE = "99167af34c5994925f657e7578d4be859fd19d31c14defcb516e99bc3b002f30"
        @Suppress("DEPRECATION")
        private val signingFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
    }
}
