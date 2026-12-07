package ru.oxwald.pass

import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.IOException

open class MainActivity : FlutterActivity() {
    private var ingress: MethodChannel? = null
    private var updates: MethodChannel? = null
    private var launcher: MethodChannel? = null
    private var share: ShareBridge? = null
    private var releasePush: ReleasePushBridge? = null
    private val pending = ArrayDeque<Map<String, Any?>>()

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val messenger = flutterEngine.dartExecutor.binaryMessenger
        share = ShareBridge(this, messenger)
        if (javaClass == MainActivity::class.java) {
            releasePush = ReleasePushBridge(this, messenger) {
                enqueueEvent(mapOf("type" to "releasePushChanged"))
            }
        }
        enqueue(intent)
        ingress = MethodChannel(messenger, "ru.oxwald.pass/ingress").apply {
            setMethodCallHandler { call, result ->
                when (call.method) {
                    "takeEvents" -> result.success(pending.toList().also { pending.clear() })
                    "completeSso" -> result.success(
                        completeSso(call.argument("state"), call.argument("authorization_code"))
                    )
                    else -> result.notImplemented()
                }
            }
        }
        updates = MethodChannel(messenger, "ru.oxwald.pass/updates").apply {
            setMethodCallHandler { call, result ->
                when (call.method) {
                    "installApk" -> installApk(call.argument("path"), result)
                    "canInstallApk" -> result.success(canInstallApk())
                    "companionBuildNumber", "bufferBuildNumber" -> {
                        try {
                            val buffer = call.method == "bufferBuildNumber"
                            result.success(
                                CompanionApkVerifier(packageManager).installedBuild(
                                    if (buffer) CompanionApkVerifier.BUFFER_APP_ID else call.argument("appId"),
                                    call.argument("certificate")
                                )
                            )
                        } catch (_: SecurityException) {
                            result.error("untrusted_companion", null, null)
                        }
                    }
                    "verifyCompanionRelease" -> {
                        val verified = call.argument<String>("appId") == CompanionApkVerifier.IBOOK_APP_ID &&
                            CompanionApkVerifier(packageManager).verifyRelease(
                                getString(R.string.ibook_release_rsa_spki),
                                call.argument<ByteArray>("digest"),
                                call.argument<ByteArray>("signature")
                            )
                        result.success(verified)
                    }
                    "installCompanionApk", "installBufferApk" -> installApk(
                        call.argument("path"), result,
                        companionAppId = if (call.method == "installBufferApk") {
                            CompanionApkVerifier.BUFFER_APP_ID
                        } else {
                            call.argument("appId")
                        },
                        companionCertificate = call.argument("certificate"),
                        companionBuild = call.argument<Number>("build")?.toLong() ?: 0L,
                        companionVersion = call.argument<String>("version") ?: ""
                    )
                    else -> result.notImplemented()
                }
            }
        }
        launcher = MethodChannel(messenger, "ru.oxwald.pass/launch").apply {
            setMethodCallHandler { call, result ->
                val target = call.argument<String>("packageName")
                    ?.takeIf {
                        it != packageName && (it.startsWith("ru.oxwald.") || it == CompanionApkVerifier.PLAYER_PACKAGE)
                    }
                when (call.method) {
                    "isInstalled" -> result.success(
                        target?.let(packageManager::getLaunchIntentForPackage) != null
                    )
                    "openApp" -> result.success(
                        openApp(target?.let(packageManager::getLaunchIntentForPackage))
                    )
                    "openUri" -> {
                        val uri = call.argument<String>("uri")?.let(Uri::parse)
                        val link = if (target != null &&
                            uri?.scheme?.matches(Regex("oxwald-?[a-z0-9]+(?:-[a-z0-9]+)*")) == true) {
                            Intent(Intent.ACTION_VIEW, uri).setPackage(target)
                        } else {
                            null
                        }
                        result.success(openApp(link))
                    }
                    else -> result.notImplemented()
                }
            }
        }
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        releasePush?.close()
        releasePush = null
        share?.close()
        share = null
        updates?.setMethodCallHandler(null)
        ingress?.setMethodCallHandler(null)
        launcher?.setMethodCallHandler(null)
        updates = null
        ingress = null
        launcher = null
        super.cleanUpFlutterEngine(flutterEngine)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        enqueue(intent)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        releasePush?.onPermissionResult(requestCode)
    }

    private fun enqueue(intent: Intent?) {
        if (intent == null) return
        val event = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data?.takeIf {
                it.scheme == "oxwald-pass" ||
                    (it.scheme == "https" && it.host == "oxwald.ru" && it.path == "/pass/register")
            }?.let {
                mapOf("type" to "link", "uri" to it.toString().take(8192))
            }
            Intent.ACTION_SEND, Intent.ACTION_SEND_MULTIPLE -> shareEvent(intent)
            ReleasePushService.OPEN_UPDATES -> mapOf("type" to "openUpdates")
            SSO_ACTION -> ssoEvent(intent)
            else -> null
        } ?: return
        enqueueEvent(event)
    }

    private fun enqueueEvent(event: Map<String, Any?>) {
        if (pending.size >= 16) pending.removeFirst()
        pending.addLast(event)
        ingress?.invokeMethod("eventsAvailable", null)
    }

    @Suppress("DEPRECATION")
    private fun shareEvent(intent: Intent): Map<String, Any?> {
        val uris = linkedSetOf<Uri>()
        val clip = intent.clipData
        if (clip != null) {
            for (index in 0 until minOf(clip.itemCount, 64)) {
                clip.getItemAt(index).uri?.let(uris::add)
            }
        }
        if (intent.action == Intent.ACTION_SEND) {
            intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)?.let(uris::add)
        } else {
            intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                ?.take(64)
                ?.let(uris::addAll)
        }
        return mapOf(
            "type" to "share",
            "mime_type" to intent.type,
            "text" to intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.take(65536)?.toString(),
            "uris" to uris.asSequence().filter { it.scheme == "content" }
                .take(64).map(Uri::toString).toList(),
        )
    }

    protected open fun ssoEvent(intent: Intent): Map<String, Any?>? = null

    protected open fun completeSso(state: String?, code: String?): Boolean = false

    private fun openApp(intent: Intent?): Boolean {
        if (intent == null) return false
        return try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun canInstallApk(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()

    private fun installApk(
        path: String?, result: MethodChannel.Result,
        companionAppId: String? = null, companionCertificate: String? = null,
        companionBuild: Long? = null, companionVersion: String? = null
    ) {
        if (path == null) {
            result.error("invalid_update", "Missing APK path", null)
            return
        }
        try {
            val directory = File(cacheDir, "updates").canonicalFile
            val apk = File(path).canonicalFile
            if (!apk.path.startsWith(directory.path + File.separator) ||
                !apk.isFile || !apk.name.endsWith(".apk", ignoreCase = true)
            ) {
                result.error("invalid_update", "APK must be in the private updates cache", null)
                return
            }
            if (companionBuild != null &&
                !CompanionApkVerifier(packageManager).allows(
                    companionAppId, companionCertificate, apk, companionBuild, companionVersion
                )
            ) {
                result.error("untrusted_companion", null, null)
                return
            }
            if (!canInstallApk()) {
                startActivity(
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)
                        .setData(Uri.fromParts("package", packageName, null))
                )
                result.error("install_permission_required", "Allow OxwaldPass to install updates, then retry", null)
                return
            }
            val uri = FileProvider.getUriForFile(this, "$packageName.updates", apk)
            startActivity(
                Intent(Intent.ACTION_VIEW)
                    .setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            )
            result.success(null)
        } catch (_: ActivityNotFoundException) {
            result.error("installer_unavailable", "No Android package installer is available", null)
        } catch (_: SecurityException) {
            result.error("installer_unavailable", "Android refused the installation request", null)
        } catch (_: IOException) {
            result.error("invalid_update", "APK could not be opened", null)
        } catch (_: IllegalArgumentException) {
            result.error("invalid_update", "APK could not be shared with the package installer", null)
        }
    }

    companion object {
        const val SSO_ACTION = "ru.oxwald.pass.ACTION_SSO_AUTH"
    }
}

class SsoActivity : MainActivity() {
    private var requestState: String? = null
    private var requestCaller: String? = null

    private fun isTrustedCaller(caller: String): Boolean {
        val appId = when (caller) {
            CompanionApkVerifier.IBOOK_PACKAGE -> CompanionApkVerifier.IBOOK_APP_ID
            CompanionApkVerifier.BUFFER_PACKAGE -> CompanionApkVerifier.BUFFER_APP_ID
            else -> null
        }
        if (appId != null) {
            return try {
                CompanionApkVerifier(packageManager).installedBuild(appId) > 0
            } catch (_: SecurityException) {
                false
            }
        }
        return caller.startsWith("ru.oxwald.") &&
            packageManager.checkSignatures(packageName, caller) == PackageManager.SIGNATURE_MATCH
    }

    override fun ssoEvent(intent: Intent): Map<String, Any?>? {
        val caller = callingPackage
        if (caller == null || !isTrustedCaller(caller) || requestState != null) {
            finish()
            return null
        }
        val clientId = intent.getStringExtra("client_id")
        val state = intent.getStringExtra("state")
        val challenge = intent.getStringExtra("code_challenge")
        val method = intent.getStringExtra("code_challenge_method") ?: "S256"
        val nonce = intent.getStringExtra("nonce")
        val scopes = intent.getStringArrayListExtra("scopes")
            ?: intent.getStringExtra("scopes")?.split(" ")
            ?: emptyList()
        if (clientId.isNullOrBlank() || clientId.length > 255 ||
            state.isNullOrBlank() || state.length > 1024 ||
            challenge == null || !challenge.matches(Regex("[A-Za-z0-9_-]{43}")) ||
            method != "S256" || nonce?.let { !BUFFER_STATE.matches(it) } == true || scopes.size > 64 || scopes.any { it.length > 128 }
        ) {
            finish()
            return null
        }
        val fromIBook = caller == CompanionApkVerifier.IBOOK_PACKAGE
        val fromBuffer = caller == CompanionApkVerifier.BUFFER_PACKAGE
        if (fromIBook != (clientId == IBOOK_CLIENT) || fromBuffer != (clientId == BUFFER_CLIENT) ||
            fromIBook && (!IBOOK_STATE.matches(state) || scopes.size != LOGIN_SCOPES.size ||
                scopes.toSet() != LOGIN_SCOPES) ||
            fromBuffer && (!BUFFER_STATE.matches(state) || !scopes.containsAll(LOGIN_SCOPES) ||
                scopes.distinct().size != scopes.size)
        ) {
            finish()
            return null
        }
        requestState = state
        requestCaller = caller
        return mapOf(
            "type" to "sso",
            "client_id" to clientId,
            "code_challenge" to challenge,
            "code_challenge_method" to method,
            "scopes" to scopes,
            "state" to state,
            "nonce" to nonce,
            "redirect_uri" to "oxwald-sso://android",
        )
    }

    override fun completeSso(state: String?, code: String?): Boolean {
        val caller = requestCaller
        if (state == null || state != requestState || caller == null ||
            callingPackage != caller || !isTrustedCaller(caller)
        ) return false
        requestState = null
        requestCaller = null
        if (code.isNullOrBlank()) {
            setResult(RESULT_CANCELED)
        } else {
            setResult(
                RESULT_OK,
                Intent().setPackage(caller).putExtra("authorization_code", code)
                    .putExtra("state", state)
                    .putExtra("redirect_uri", "oxwald-sso://android"),
            )
        }
        finish()
        return true
    }

    private companion object {
        const val IBOOK_CLIENT = "oxwald.ibook"
        val IBOOK_STATE = Regex("[A-Za-z0-9_-]{32}")
        const val BUFFER_CLIENT = "oxwald.buffer"
        val BUFFER_STATE = Regex("[A-Za-z0-9_-]{22,128}")
        val LOGIN_SCOPES = setOf("openid", "profile", "email")
    }
}
