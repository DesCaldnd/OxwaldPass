package ru.oxwald.pass

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel

internal class ShareBridge(
    private val activity: Activity,
    messenger: BinaryMessenger,
) {
    private val channel = MethodChannel(messenger, "ru.oxwald.pass/share")

    init {
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "describe" -> result.success(describe(call.argument<String>("uri")))
                "forward" -> result.success(forward(
                    call.argument<String>("packageName"),
                    call.argument<List<String>>("uris") ?: emptyList(),
                    call.argument<String>("mimeType") ?: "application/octet-stream",
                    call.argument<String>("text"),
                ))
                else -> result.notImplemented()
            }
        }
    }

    fun close() = channel.setMethodCallHandler(null)

    private fun contentUri(value: String?): Uri? =
        value?.let(Uri::parse)?.takeIf { it.scheme == "content" && !it.authority.isNullOrEmpty() }

    private fun describe(value: String?): Map<String, Any?>? {
        val uri = contentUri(value) ?: return null
        val resolver = activity.contentResolver
        return try {
            val columns = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
            resolver.query(uri, columns, null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) return null
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                mapOf(
                    "name" to (if (nameIndex < 0) null else cursor.getString(nameIndex)),
                    "mimeType" to resolver.getType(uri),
                    "size" to (if (sizeIndex < 0 || cursor.isNull(sizeIndex)) null else cursor.getLong(sizeIndex)),
                )
            }
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun forward(
        target: String?,
        rawUris: List<String>,
        mimeType: String,
        text: String?,
    ): Boolean {
        if (target == null || !target.matches(Regex("ru\\.oxwald\\.[A-Za-z0-9._]+")) ||
            target == activity.packageName || rawUris.size > 32 ||
            (text?.length ?: 0) > 100_000) {
            return false
        }
        val uris = rawUris.map { contentUri(it) ?: return false }
        if (uris.isEmpty() && text.isNullOrEmpty()) return false

        val action = if (uris.size > 1) Intent.ACTION_SEND_MULTIPLE else Intent.ACTION_SEND
        val intent = Intent(action).setPackage(target).setType(mimeType)
        if (!text.isNullOrEmpty()) intent.putExtra(Intent.EXTRA_TEXT, text)
        if (uris.isNotEmpty()) {
            if (uris.size == 1) {
                intent.putExtra(Intent.EXTRA_STREAM, uris.single())
            } else {
                intent.putParcelableArrayListExtra(Intent.EXTRA_STREAM, ArrayList(uris))
            }
            val clips = ClipData.newRawUri("OxwaldPass", uris.first())
            uris.drop(1).forEach { clips.addItem(ClipData.Item(it)) }
            intent.clipData = clips
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return try {
            activity.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
