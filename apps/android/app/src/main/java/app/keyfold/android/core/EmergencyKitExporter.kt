package app.keyfold.android.core

import android.content.Context
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Immutable in-memory snapshot of an identity's offline Emergency Kit.
 * Never includes the user's Master Password.
 */
data class EmergencyKitDocumentPayload(
    val profileName: String,
    val spaceId: String,
    val emergencyKitString: String,
    val groups: List<String>,
    val createdAtMs: Long = System.currentTimeMillis()
) {
    override fun toString(): String = "EmergencyKitDocumentPayload([REDACTED])"
}

/**
 * Renders a printable A4 Indigo-21 offline Emergency Kit PDF using native Android `PdfDocument`.
 * Never touches Keyfold's encrypted vault directory and NEVER embeds the Master Password.
 */
object EmergencyKitExporter {
    fun suggestedFilename(profileName: String): String {
        val cleaned = profileName.trim().map { ch ->
            if (ch.isLetterOrDigit() || ch == '-' || ch == '_') ch else '-'
        }.joinToString("").replace(Regex("-+"), "-").trim('-')
        val suffix = cleaned.ifEmpty { "Identity" }.take(32)
        return "Keyfold-Emergency-Kit-$suffix.pdf"
    }

    fun writePdf(context: Context, payload: EmergencyKitDocumentPayload, output: OutputStream) {
        val pageWidth = 595
        val pageHeight = 842
        val doc = PdfDocument()
        try {
            val pageInfo = PdfDocument.PageInfo.Builder(pageWidth, pageHeight, 1).create()
            val page = doc.startPage(pageInfo)
            val canvas = page.canvas

            val indigo = Color.rgb(62, 81, 118)
            val indigoDark = Color.rgb(34, 44, 61)
            val subColor = Color.rgb(91, 95, 95)
            val bgLight = Color.rgb(244, 245, 248)
            val borderColor = Color.rgb(219, 225, 236)
            val warnBg = Color.rgb(255, 240, 217)
            val warnInk = Color.rgb(164, 89, 8)

            val margin = 42f
            val contentW = pageWidth - margin * 2f

            val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
            val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
                style = Paint.Style.STROKE
                strokeWidth = 1f
            }

            fun drawBox(x: Float, y: Float, w: Float, h: Float, r: Float, fill: Int, stroke: Int? = null, sw: Float = 1f) {
                val rect = RectF(x, y, x + w, y + h)
                fillPaint.color = fill
                canvas.drawRoundRect(rect, r, r, fillPaint)
                if (stroke != null) {
                    strokePaint.color = stroke
                    strokePaint.strokeWidth = sw
                    strokePaint.pathEffect = null
                    canvas.drawRoundRect(rect, r, r, strokePaint)
                }
            }

            fun drawWrappedText(
                text: String,
                x: Float,
                y: Float,
                w: Float,
                size: Float,
                color: Int,
                bold: Boolean = false,
                mono: Boolean = false
            ) {
                val tp = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                    this.color = color
                    textSize = size
                    typeface = when {
                        mono && bold -> Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                        mono -> Typeface.MONOSPACE
                        bold -> Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
                        else -> Typeface.SANS_SERIF
                    }
                }
                val sl = StaticLayout.Builder.obtain(text, 0, text.length, tp, w.toInt().coerceAtLeast(1))
                    .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                    .setLineSpacing(3f, 1.0f)
                    .build()
                canvas.save()
                canvas.translate(x, y)
                sl.draw(canvas)
                canvas.restore()
            }

            // 1. Header Banner
            drawBox(margin, 36f, contentW, 96f, 14f, indigo)
            val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(payload.createdAtMs))
            drawWrappedText("Keyfold", margin + 22f, 50f, 260f, 24f, Color.WHITE, bold = true)
            drawWrappedText(
                KeyfoldI18n.tr(context, "kit.pdfCreatedAt", "date" to dateStr),
                margin + contentW - 190f,
                58f,
                170f,
                10f,
                Color.rgb(219, 225, 236)
            )
            drawWrappedText(
                KeyfoldI18n.tr(context, "kit.pdfSubtitle"),
                margin + 22f,
                88f,
                contentW - 44f,
                11.5f,
                Color.rgb(235, 240, 250)
            )

            // 2. Identity & Space ID Box
            drawBox(margin, 148f, contentW, 72f, 12f, bgLight, borderColor)
            drawWrappedText(KeyfoldI18n.tr(context, "kit.fieldIdentity"), margin + 18f, 160f, 200f, 10f, subColor)
            drawWrappedText(payload.profileName, margin + 18f, 178f, 210f, 15f, indigoDark, bold = true)
            drawWrappedText(KeyfoldI18n.tr(context, "kit.fieldSpaceId"), margin + 240f, 160f, 240f, 10f, subColor)
            drawWrappedText(payload.spaceId, margin + 240f, 180f, contentW - 258f, 11f, indigoDark, bold = true, mono = true)

            // 3. 14-Group Grid (2 columns × 7 rows)
            drawWrappedText(KeyfoldI18n.tr(context, "kit.fieldSecretKey"), margin, 238f, contentW, 13.5f, indigoDark, bold = true)

            val gridTop = 266f
            val colGap = 14f
            val rowGap = 9f
            val cellW = (contentW - colGap) / 2f
            val cellH = 34f

            payload.groups.take(14).forEachIndexed { idx, grp ->
                val col = idx % 2
                val row = idx / 2
                val x = margin + col * (cellW + colGap)
                val y = gridTop + row * (cellH + rowGap)
                drawBox(x, y, cellW, cellH, 8f, bgLight, borderColor)
                val num = String.format(Locale.US, "#%02d", idx + 1)
                drawWrappedText(num, x + 14f, y + 10f, 36f, 11f, subColor, mono = true)
                drawWrappedText(grp, x + 64f, y + 8f, cellW - 78f, 15f, indigoDark, bold = true, mono = true)
            }

            // 4. Full One-Line String Box
            val fullY = gridTop + 7f * (cellH + rowGap) + 10f
            drawBox(margin, fullY, contentW, 48f, 10f, Color.WHITE, indigo, 1.2f)
            drawWrappedText(payload.emergencyKitString, margin + 14f, fullY + 11f, contentW - 28f, 10.5f, indigoDark, bold = true, mono = true)

            // 5. Blank Handwritten Master Password Box (NEVER populated!)
            val pwY = fullY + 66f
            drawWrappedText(KeyfoldI18n.tr(context, "kit.pdfMasterPwBlank"), margin, pwY, contentW, 11f, indigoDark, bold = true)
            val blankRect = RectF(margin, pwY + 34f, margin + contentW, pwY + 86f)
            fillPaint.color = bgLight
            canvas.drawRoundRect(blankRect, 10f, 10f, fillPaint)
            strokePaint.color = indigo
            strokePaint.strokeWidth = 1.2f
            strokePaint.pathEffect = DashPathEffect(floatArrayOf(6f, 4f), 0f)
            canvas.drawRoundRect(blankRect, 10f, 10f, strokePaint)
            strokePaint.pathEffect = null

            // 6. Warning & Recovery Instructions Footer
            val warnY = pwY + 104f
            drawBox(margin, warnY, contentW, 104f, 12f, warnBg, warnInk)
            val warnBody = KeyfoldI18n.tr(context, "kit.pdfRecoveryHint") + "\n\n" + KeyfoldI18n.tr(context, "kit.pdfSavedWarn")
            drawWrappedText(warnBody, margin + 16f, warnY + 12f, contentW - 32f, 10.5f, warnInk)

            doc.finishPage(page)
            doc.writeTo(output)
        } finally {
            doc.close()
        }
    }
}
