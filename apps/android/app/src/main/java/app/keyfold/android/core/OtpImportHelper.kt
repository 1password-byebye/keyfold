package app.keyfold.android.core

import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.InvertedLuminanceSource
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.net.URI
import java.net.URLDecoder
import java.util.Base64

data class ParsedOtpConfig(
    val secret: String,
    val issuer: String? = null,
    val account: String? = null,
    val useSha256: Boolean = false,
    val period: Long = 30L,
    val digits: Int = 6
)

data class OtpImportOutcome(
    val config: ParsedOtpConfig,
    val sourceDescription: String
)

/**
 * Offline universal OTP parser supporting:
 * - Standard `otpauth://totp/...` URIs (standalone or embedded inside pasted text)
 * - Google Authenticator `otpauth-migration://offline?data=...` protobuf URIs
 * - Raw RFC 4648 Base32 secrets (case-insensitive, spaces/hyphens allowed)
 */
object OtpAuthParser {
    private const val MAX_INPUT_LEN = 4096
    private val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun parse(raw: String): ParsedOtpConfig? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_INPUT_LEN) return null

        extractEmbeddedScheme(trimmed, "otpauth://")?.let { return parseOtpAuthUri(it) }
        extractEmbeddedScheme(trimmed, "otpauth-migration://")?.let { return parseGoogleMigrationUri(it) }

        val normalized = normalizeAndValidateBase32(trimmed) ?: return null
        return ParsedOtpConfig(secret = normalized)
    }

    private fun extractEmbeddedScheme(input: String, schemeLower: String): String? {
        val idx = input.lowercase().indexOf(schemeLower)
        if (idx < 0) return null
        val tail = input.substring(idx)
        val stop = tail.indexOfFirst { ch ->
            ch.isWhitespace() || ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == ')' || ch == ']'
        }
        return if (stop >= 0) tail.substring(0, stop) else tail
    }

    private fun parseOtpAuthUri(uriStr: String): ParsedOtpConfig? {
        if (!uriStr.lowercase().startsWith("otpauth://totp/")) return null
        val qIdx = uriStr.indexOf('?')
        if (qIdx < 0) return null
        val labelRaw = uriStr.substring("otpauth://totp/".length, qIdx)
        val query = uriStr.substring(qIdx + 1)

        var rawSecret: String? = null
        var queryIssuer: String? = null
        var useSha256 = false
        var period = 30L
        var digits = 6

        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            val k = pair.substring(0, eq).trim().lowercase()
            val v = percentDecode(pair.substring(eq + 1).trim())
            when (k) {
                "secret" -> rawSecret = v
                "issuer" -> if (v.trim().isNotEmpty()) queryIssuer = v.trim()
                "algorithm" -> {
                    when (v.trim().uppercase()) {
                        "", "SHA1", "SHA-1" -> useSha256 = false
                        "SHA256", "SHA-256" -> useSha256 = true
                        else -> return null
                    }
                }
                "period" -> {
                    val p = v.trim().toLongOrNull() ?: return null
                    if (p !in 1L..300L) return null
                    period = p
                }
                "digits" -> {
                    val d = v.trim().toIntOrNull() ?: return null
                    if (d != 6 && d != 8) return null
                    digits = d
                }
            }
        }

        val secret = normalizeAndValidateBase32(rawSecret ?: return null) ?: return null
        val (lblIssuer, account) = splitLabel(percentDecode(labelRaw))
        return ParsedOtpConfig(
            secret = secret,
            issuer = queryIssuer ?: lblIssuer,
            account = account,
            useSha256 = useSha256,
            period = period,
            digits = digits
        )
    }

    private fun parseGoogleMigrationUri(uriStr: String): ParsedOtpConfig? {
        val qIdx = uriStr.indexOf('?')
        if (qIdx < 0) return null
        val query = uriStr.substring(qIdx + 1)
        var dataB64: String? = null
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            if (eq > 0 && pair.substring(0, eq).equals("data", ignoreCase = true)) {
                dataB64 = percentDecode(pair.substring(eq + 1))
            }
        }
        val b64 = dataB64?.replace('-', '+')?.replace('_', '/')?.replace(" ", "+") ?: return null
        val pad = (4 - (b64.length % 4)) % 4
        val payload = runCatching { Base64.getDecoder().decode(b64 + "=".repeat(pad)) }.getOrNull() ?: return null

        val pos = IntArray(1)
        while (pos[0] < payload.size) {
            val tag = readVarint(payload, pos) ?: break
            val field = tag ushr 3
            val wire = tag and 7L
            if (field == 1L && wire == 2L) {
                val entry = readBytes(payload, pos) ?: break
                parseMigrationEntry(entry)?.let { return it }
            } else if (!skipField(payload, pos, wire)) {
                break
            }
        }
        return null
    }

    private fun parseMigrationEntry(entry: ByteArray): ParsedOtpConfig? {
        val pos = IntArray(1)
        var secretRaw: ByteArray? = null
        var name: String? = null
        var issuer: String? = null
        var useSha256 = false
        var digits = 6
        var otpType = 2L

        while (pos[0] < entry.size) {
            val tag = readVarint(entry, pos) ?: return null
            val field = tag ushr 3
            val wire = tag and 7L
            when {
                field == 1L && wire == 2L -> secretRaw = readBytes(entry, pos)
                field == 2L && wire == 2L -> {
                    val s = readBytes(entry, pos)?.toString(Charsets.UTF_8)?.trim()
                    if (!s.isNullOrEmpty()) name = s
                }
                field == 3L && wire == 2L -> {
                    val s = readBytes(entry, pos)?.toString(Charsets.UTF_8)?.trim()
                    if (!s.isNullOrEmpty()) issuer = s
                }
                field == 4L && wire == 0L -> {
                    val v = readVarint(entry, pos) ?: return null
                    useSha256 = when (v) {
                        0L, 1L -> false
                        2L -> true
                        else -> return null
                    }
                }
                field == 5L && wire == 0L -> {
                    val v = readVarint(entry, pos) ?: return null
                    digits = if (v == 2L) 8 else 6
                }
                field == 6L && wire == 0L -> otpType = readVarint(entry, pos) ?: return null
                else -> if (!skipField(entry, pos, wire)) return null
            }
        }
        if (otpType == 1L || secretRaw == null) return null
        val encoded = encodeBase32(secretRaw) ?: return null
        val valid = normalizeAndValidateBase32(encoded) ?: return null
        val (lblIssuer, account) = splitLabel(name ?: "")
        return ParsedOtpConfig(
            secret = valid,
            issuer = issuer ?: lblIssuer,
            account = account,
            useSha256 = useSha256,
            period = 30L,
            digits = digits
        )
    }

    private fun splitLabel(label: String): Pair<String?, String?> {
        val clean = label.trim().trimStart('/')
        if (clean.isEmpty()) return null to null
        val colon = clean.indexOf(':')
        return if (colon >= 0) {
            val iss = clean.substring(0, colon).trim().ifEmpty { null }
            val acc = clean.substring(colon + 1).trim().ifEmpty { null }
            iss to acc
        } else {
            null to clean
        }
    }

    private fun percentDecode(input: String): String {
        return runCatching { URLDecoder.decode(input, Charsets.UTF_8.name()) }.getOrDefault(input)
    }

    fun normalizeAndValidateBase32(raw: String): String? {
        val cleaned = buildString(raw.length) {
            for (ch in raw) {
                if (ch.isWhitespace() || ch == '-' || ch == '=') continue
                val u = ch.uppercaseChar()
                if (BASE32_ALPHABET.indexOf(u) < 0) return null
                append(u)
            }
        }
        if (cleaned.isEmpty()) return null
        val decodedBytes = (cleaned.length * 5) / 8
        if (decodedBytes < 10 || decodedBytes > 128) return null
        return cleaned
    }

    private fun encodeBase32(bytes: ByteArray): String? {
        if (bytes.size < 10 || bytes.size > 128) return null
        val sb = StringBuilder()
        var buf = 0
        var bits = 0
        for (b in bytes) {
            buf = (buf shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(BASE32_ALPHABET[(buf ushr bits) and 0x1f])
            }
        }
        if (bits > 0) {
            sb.append(BASE32_ALPHABET[(buf shl (5 - bits)) and 0x1f])
        }
        return sb.toString()
    }

    private fun readVarint(data: ByteArray, pos: IntArray): Long? {
        var result = 0L
        var shift = 0
        while (shift < 64 && pos[0] < data.size) {
            val b = data[pos[0]++].toInt() and 0xff
            result = result or ((b and 0x7f).toLong() shl shift)
            if ((b and 0x80) == 0) return result
            shift += 7
        }
        return null
    }

    private fun readBytes(data: ByteArray, pos: IntArray): ByteArray? {
        val len = readVarint(data, pos)?.toInt() ?: return null
        if (len < 0 || pos[0] + len > data.size) return null
        val slice = data.copyOfRange(pos[0], pos[0] + len)
        pos[0] += len
        return slice
    }

    private fun skipField(data: ByteArray, pos: IntArray, wire: Long): Boolean {
        return when (wire) {
            0L -> readVarint(data, pos) != null
            1L -> { if (pos[0] + 8 > data.size) false else { pos[0] += 8; true } }
            2L -> readBytes(data, pos) != null
            5L -> { if (pos[0] + 4 > data.size) false else { pos[0] += 4; true } }
            else -> false
        }
    }
}

/**
 * Offline ZXing QR Code decoder handling camera YUV frames, ARGB pixels, clipboard images,
 * and MediaProjection screen-window captures (both light-mode and inverted dark-mode QR codes).
 */
object ZxingQrDecoder {
    private val hints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.CHARACTER_SET to "UTF-8"
    )

    private fun decodeSource(source: LuminanceSource): String? {
        val reader = QRCodeReader()
        val candidates = listOf(
            BinaryBitmap(HybridBinarizer(source)),
            BinaryBitmap(GlobalHistogramBinarizer(source)),
            BinaryBitmap(HybridBinarizer(InvertedLuminanceSource(source)))
        )
        for (bmp in candidates) {
            val hit = runCatching { reader.decode(bmp, hints)?.text }.getOrNull()
            reader.reset()
            if (!hit.isNullOrBlank()) return hit
        }
        return null
    }

    fun decodeQrFromYuvLuminance(luma: ByteArray, width: Int, height: Int): String? {
        if (width < 21 || height < 21 || luma.size < width * height) return null
        val source = PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false)
        return decodeSource(source)
    }

    fun decodeQrFromArgbPixels(pixels: IntArray, width: Int, height: Int): String? {
        if (width < 21 || height < 21 || pixels.size < width * height) return null
        val source = RGBLuminanceSource(width, height, pixels)
        return decodeSource(source)
    }

    fun decodeOtpFromBitmap(bitmap: Bitmap): ParsedOtpConfig? {
        val maxDim = 1440
        val src = if (bitmap.width > maxDim || bitmap.height > maxDim) {
            val scale = maxDim.toFloat() / maxOf(bitmap.width, bitmap.height)
            Bitmap.createScaledBitmap(
                bitmap,
                (bitmap.width * scale).toInt().coerceAtLeast(1),
                (bitmap.height * scale).toInt().coerceAtLeast(1),
                true
            )
        } else {
            bitmap
        }
        return try {
            val w = src.width
            val h = src.height
            val pixels = IntArray(w * h)
            src.getPixels(pixels, 0, w, 0, 0, w, h)
            val qrText = decodeQrFromArgbPixels(pixels, w, h) ?: return null
            OtpAuthParser.parse(qrText)
        } finally {
            if (src !== bitmap) src.recycle()
        }
    }

    fun decodeOtpFromImageUri(context: Context, uri: Uri): ParsedOtpConfig? {
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, boundsOpts)
        }
        var sampleSize = 1
        while (boundsOpts.outWidth / sampleSize > 2048 || boundsOpts.outHeight / sampleSize > 2048) {
            sampleSize *= 2
        }
        val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
        val bmp = context.contentResolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, decodeOpts)
        } ?: return null
        return try {
            decodeOtpFromBitmap(bmp)
        } finally {
            bmp.recycle()
        }
    }
}

/**
 * Reads Android Clipboard data supporting BOTH text (`otpauth://` / Base32) AND images (copied QR screenshots).
 */
object AndroidClipboardOtpImporter {
    fun importFromClipboard(context: Context): Result<OtpImportOutcome> {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return Result.failure(IllegalStateException(KeyfoldI18n.tr(context, "otp.errClipboardEmpty")))
        val clip = cm.primaryClip
        if (clip == null || clip.itemCount == 0) {
            return Result.failure(IllegalStateException(KeyfoldI18n.tr(context, "otp.errClipboardEmpty")))
        }

        // 1. Check direct text first
        for (i in 0 until clip.itemCount) {
            val item = clip.getItemAt(i)
            val text = item.text?.toString()
            if (!text.isNullOrBlank()) {
                val parsed = OtpAuthParser.parse(text)
                if (parsed != null) {
                    return Result.success(OtpImportOutcome(parsed, KeyfoldI18n.tr(context, "otp.srcClipboardText")))
                }
            }
        }

        // 2. Check clipboard image URI (Gboard / Samsung / MIUI / Pixel screenshot clipboard!)
        for (i in 0 until clip.itemCount) {
            val item = clip.getItemAt(i)
            val uri = item.uri ?: continue
            val mime = context.contentResolver.getType(uri).orEmpty()
            if (mime.startsWith("image/") || clip.description?.hasMimeType("image/*") == true) {
                val parsed = runCatching { ZxingQrDecoder.decodeOtpFromImageUri(context, uri) }.getOrNull()
                if (parsed != null) {
                    return Result.success(OtpImportOutcome(parsed, KeyfoldI18n.tr(context, "otp.srcClipboardImage")))
                }
                return Result.failure(IllegalStateException(KeyfoldI18n.tr(context, "otp.errNoQrInImage")))
            }
        }

        // 3. Fallback: coerced text (e.g. URI or HTML fragment containing otpauth://)
        for (i in 0 until clip.itemCount) {
            val coerced = runCatching { clip.getItemAt(i).coerceToText(context)?.toString() }.getOrNull()
            if (!coerced.isNullOrBlank()) {
                val parsed = OtpAuthParser.parse(coerced)
                if (parsed != null) {
                    return Result.success(OtpImportOutcome(parsed, KeyfoldI18n.tr(context, "otp.srcClipboardText")))
                }
            }
        }

        return Result.failure(IllegalStateException(KeyfoldI18n.tr(context, "otp.errClipboardInvalid")))
    }
}
