package app.keyfold.android.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Shape
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldColors
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultItemKind
import kotlinx.coroutines.delay

/*
 * Keyfold Design System — Compose components and brand artwork.
 * Tokens (Indigo21Palette, KfType, KfSpace, KfLayout, KfRadius, KfShape, KfSize, KfElevation, KfMotion)
 * live in the generated DesignTokens.kt; the rules are in docs/design-system.md.
 */

val LocalIndigo = staticCompositionLocalOf { LightIndigo21 }

private val KfTypography = Typography(
    displayLarge = KfType.hero,
    headlineLarge = KfType.largeTitle,
    headlineMedium = KfType.title,
    headlineSmall = KfType.title,
    titleLarge = KfType.section,
    titleMedium = KfType.headline,
    titleSmall = KfType.headline,
    bodyLarge = KfType.body,
    bodyMedium = KfType.callout,
    bodySmall = KfType.footnote,
    labelLarge = KfType.headline,
    labelMedium = KfType.caption,
    labelSmall = KfType.micro
)

private val KfShapes = Shapes(
    extraSmall = KfShape.xs,
    small = KfShape.sm,
    medium = KfShape.md,
    large = KfShape.lg,
    extraLarge = KfShape.xl
)

@Composable
fun KeyfoldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val p = if (darkTheme) DarkIndigo21 else LightIndigo21
    val colorScheme = if (darkTheme) {
        darkColorScheme(
            primary = p.action, onPrimary = p.onAction,
            primaryContainer = p.tint, onPrimaryContainer = p.brand,
            secondary = p.brand, onSecondary = p.onAction,
            secondaryContainer = p.tint, onSecondaryContainer = p.brand,
            background = p.bg, onBackground = p.ink,
            surface = p.card, onSurface = p.ink,
            surfaceVariant = p.tray, onSurfaceVariant = p.sub,
            surfaceTint = Color.Transparent,
            surfaceContainerLowest = p.bg, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.card, surfaceContainerHighest = p.tray,
            outline = p.lineStrong, outlineVariant = p.line,
            error = p.danger, onError = p.onAction, errorContainer = p.dangerBg, onErrorContainer = p.danger,
            inverseSurface = p.inverse, inverseOnSurface = p.onInverse, inversePrimary = p.brand,
            scrim = p.scrim
        )
    } else {
        lightColorScheme(
            primary = p.action, onPrimary = p.onAction,
            primaryContainer = p.tint, onPrimaryContainer = p.brand,
            secondary = p.brand, onSecondary = p.onAction,
            secondaryContainer = p.tint, onSecondaryContainer = p.brand,
            background = p.bg, onBackground = p.ink,
            surface = p.card, onSurface = p.ink,
            surfaceVariant = p.tray, onSurfaceVariant = p.sub,
            surfaceTint = Color.Transparent,
            surfaceContainerLowest = p.card, surfaceContainerLow = p.card,
            surfaceContainer = p.card, surfaceContainerHigh = p.card, surfaceContainerHighest = p.tray,
            outline = p.lineStrong, outlineVariant = p.line,
            error = p.danger, onError = p.onAction, errorContainer = p.dangerBg, onErrorContainer = p.danger,
            inverseSurface = p.inverse, inverseOnSurface = p.onInverse, inversePrimary = p.brandMid,
            scrim = p.scrim
        )
    }
    CompositionLocalProvider(LocalIndigo provides p) {
        MaterialTheme(colorScheme = colorScheme, typography = KfTypography, shapes = KfShapes, content = content)
    }
}

// MARK: - Secure Temporary Clipboard Helper (`EXTRA_IS_SENSITIVE` + 45s auto-clear)

object SecureClipboardHelper {
    private val handler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null

    fun copySensitive(context: Context, label: String, secret: String, ttlSeconds: Long = 45L) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        } else {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        cm.setPrimaryClip(clip)

        pendingClear?.let { handler.removeCallbacks(it) }
        val clearTask = Runnable {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip()
                } else {
                    cm.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            } catch (_: Exception) {
            }
        }
        pendingClear = clearTask
        handler.postDelayed(clearTask, ttlSeconds * 1000L)
    }
}

// MARK: - Brand Artwork (Etched Waves & 3-Layer Isometric Keyhole)

@Composable
fun EtchedWavesBackground(modifier: Modifier = Modifier, alpha: Float = 0.09f) {
    val waveColor = LocalIndigo.current.wave.copy(alpha = alpha)
    Canvas(modifier = modifier) {
        val sx = size.width / 402f
        val sy = size.height / 238f
        for (i in 0 until 26) {
            val f = i.toFloat()
            val path = Path().apply {
                moveTo(-20f * sx, (56f + f * 3.8f) * sy)
                cubicTo(
                    120f * sx, (45f + f * 6.7f) * sy,
                    190f * sx, (235f - f * 2.6f) * sy,
                    424f * sx, (12f + f * 4.6f) * sy
                )
            }
            drawPath(path, color = waveColor, style = Stroke(width = 1.2f))
        }
    }
}

@Composable
fun KeyfoldFoldArtwork(width: Dp = 148.dp, modifier: Modifier = Modifier) {
    val height = width * (286f / 300f)
    Canvas(modifier = modifier.size(width = width, height = height)) {
        val sx = size.width / 300f
        val sy = size.height / 286f

        fun diamondFace(dy: Float): Path = Path().apply {
            moveTo(133f * sx, (16f + dy) * sy)
            quadraticTo(150f * sx, (6f + dy) * sy, 167f * sx, (16f + dy) * sy)
            lineTo(257f * sx, (68f + dy) * sy)
            quadraticTo(278f * sx, (80f + dy) * sy, 257f * sx, (93f + dy) * sy)
            lineTo(167f * sx, (145f + dy) * sy)
            quadraticTo(150f * sx, (155f + dy) * sy, 133f * sx, (145f + dy) * sy)
            lineTo(43f * sx, (93f + dy) * sy)
            quadraticTo(22f * sx, (80f + dy) * sy, 43f * sx, (68f + dy) * sy)
            close()
        }

        fun diamondSide(dy: Float): Path = Path().apply {
            moveTo(32.5f * sx, (80.5f + dy) * sy)
            quadraticTo(32.5f * sx, (87f + dy) * sy, 43f * sx, (93f + dy) * sy)
            lineTo(133f * sx, (145f + dy) * sy)
            quadraticTo(150f * sx, (155f + dy) * sy, 167f * sx, (145f + dy) * sy)
            lineTo(257f * sx, (93f + dy) * sy)
            quadraticTo(267.5f * sx, (86f + dy) * sy, 267.5f * sx, (80.5f + dy) * sy)
            lineTo(267.5f * sx, (91f + dy) * sy)
            quadraticTo(267.5f * sx, (98f + dy) * sy, 257f * sx, (104f + dy) * sy)
            lineTo(167f * sx, (156f + dy) * sy)
            quadraticTo(150f * sx, (166f + dy) * sy, 133f * sx, (156f + dy) * sy)
            lineTo(43f * sx, (104f + dy) * sy)
            quadraticTo(32.5f * sx, (98f + dy) * sy, 32.5f * sx, (91f + dy) * sy)
            close()
        }

        // Ground shadow
        drawOval(
            color = Color(0xFF2F425F).copy(alpha = 0.18f),
            topLeft = Offset(69f * sx, 230f * sy),
            size = Size(162f * sx, 26f * sy)
        )

        // Bottom layer (porcelain)
        drawPath(diamondSide(107f), color = Color(0xFF9EAFCD))
        drawPath(
            diamondFace(107f),
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFFFFDF8), Color(0xFFDCE2ED)),
                start = Offset(40f * sx, 120f * sy),
                end = Offset(220f * sx, 260f * sy)
            )
        )
        drawPath(diamondFace(107f), color = Color.White.copy(alpha = 0.85f), style = Stroke(width = 1.6f))

        // Middle layer (ice indigo)
        drawPath(diamondSide(60f), color = Color(0xFF798BAC))
        drawPath(
            diamondFace(60f),
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFB2C2DF), Color(0xFF899ABA)),
                start = Offset(40f * sx, 70f * sy),
                end = Offset(220f * sx, 210f * sy)
            )
        )
        drawPath(diamondFace(60f), color = Color.White.copy(alpha = 0.45f), style = Stroke(width = 1.4f))

        // Top layer (Indigo 21)
        drawPath(
            diamondSide(13f),
            brush = Brush.horizontalGradient(
                colors = listOf(Color(0xFF3E5176), Color(0xFF2F425F), Color(0xFF384B6D)),
                startX = 32f * sx,
                endX = 268f * sx
            )
        )
        drawPath(
            diamondFace(13f),
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFF637598), Color(0xFF3E5176), Color(0xFF394C6F)),
                start = Offset(80f * sx, 20f * sy),
                end = Offset(220f * sx, 165f * sy)
            )
        )
        drawPath(diamondFace(13f), color = Color.White.copy(alpha = 0.42f), style = Stroke(width = 1.4f))

        // Keyhole on top face
        val dy = 13f
        fun keyholePath(offsetY: Float): Path = Path().apply {
            moveTo(134f * sx, (83f + dy + offsetY) * sy)
            cubicTo(
                112f * sx, (75f + dy + offsetY) * sy,
                114f * sx, (59f + dy + offsetY) * sy,
                131f * sx, (52f + dy + offsetY) * sy
            )
            cubicTo(
                146f * sx, (45f + dy + offsetY) * sy,
                168f * sx, (48f + dy + offsetY) * sy,
                178f * sx, (58f + dy + offsetY) * sy
            )
            cubicTo(
                186f * sx, (66f + dy + offsetY) * sy,
                182f * sx, (77f + dy + offsetY) * sy,
                166f * sx, (83f + dy + offsetY) * sy
            )
            lineTo(178f * sx, (104f + dy + offsetY) * sy)
            quadraticTo(180f * sx, (109f + dy + offsetY) * sy, 173f * sx, (109f + dy + offsetY) * sy)
            lineTo(127f * sx, (109f + dy + offsetY) * sy)
            quadraticTo(120f * sx, (109f + dy + offsetY) * sy, 122f * sx, (104f + dy + offsetY) * sy)
            close()
        }
        drawPath(keyholePath(2.5f), color = Color(0xFF55688B))
        drawPath(keyholePath(0f), color = Color(0xFFFFFDF8))
    }
}

@Composable
fun KeyfoldCompactMark(size: Dp = 26.dp, monochromeWhite: Boolean = false) {
    val palette = LocalIndigo.current
    Canvas(modifier = Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        fun diamond(yOffset: Float, color: Color) {
            val p = Path().apply {
                moveTo(w * 0.50f, h * (0.08f + yOffset))
                lineTo(w * 0.90f, h * (0.30f + yOffset))
                lineTo(w * 0.50f, h * (0.52f + yOffset))
                lineTo(w * 0.10f, h * (0.30f + yOffset))
                close()
            }
            drawPath(p, color = color)
        }
        if (monochromeWhite) {
            diamond(0.36f, Color.White.copy(alpha = 0.35f))
            diamond(0.18f, Color.White.copy(alpha = 0.62f))
            diamond(0.0f, Color.White)
        } else {
            diamond(0.36f, palette.brandPale)
            diamond(0.18f, palette.brandMid)
            diamond(0.0f, palette.brandBase)
        }
    }
}

// MARK: - Local Offline Brand Logos (Zero Remote Favicon Fetching)

@Composable
fun PlatformLogoBadge(
    domain: String,
    title: String,
    size: Dp = KfSize.logoMd,
    itemKind: VaultItemKind = VaultItemKind.LOGIN
) {
    val palette = LocalIndigo.current
    val radius = KfRadius.logo(size)

    if (itemKind != VaultItemKind.LOGIN) {
        val (bgColor, fgColor, badgeLabel) = when (itemKind) {
            VaultItemKind.API_CREDENTIAL -> Triple(palette.tint, palette.brand, "AK")
            VaultItemKind.SERVER -> Triple(Color(0xFF1F2B42), Color(0xFF9AC5FF), ">_")
            VaultItemKind.DATABASE -> Triple(palette.okBg, palette.ok, "DB")
            VaultItemKind.SECURE_NOTE -> Triple(palette.pendingBg, palette.pending, "ENV")
            VaultItemKind.LOGIN -> Triple(palette.tint, palette.brand, "KF")
        }
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(radius))
                .background(bgColor)
                .border(KfSize.hairline, fgColor.copy(alpha = 0.24f), RoundedCornerShape(radius)),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = badgeLabel,
                color = fgColor,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.ExtraBold,
                fontSize = (size.value * (if (badgeLabel.length >= 3) 0.28f else 0.35f)).sp
            )
        }
        return
    }

    val d = domain.lowercase()
    val kind = when {
        d.contains("github.com") -> "github"
        d.contains("google.com") -> "google"
        d.contains("apple.com") -> "apple"
        d.contains("figma.com") -> "figma"
        d.contains("dropbox.com") -> "dropbox"
        d.contains("notion.so") -> "notion"
        d.contains("cloudflare.com") -> "cloudflare"
        d.contains("microsoft") || d.contains("live.com") -> "microsoft"
        d.contains("nas.") || d.endsWith(".arpa") || d.contains("synology") -> "server"
        d.contains("corp.") || d.contains("sso.") -> "work"
        else -> "generic"
    }
    val isBrandCard = kind !in setOf("generic", "server", "work")

    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(radius))
            .background(if (isBrandCard) Color.White else palette.tint)
            .border(
                width = if (isBrandCard) KfSize.hairline else KfSpace.s0,
                color = if (isBrandCard) Color(0xFF505879).copy(alpha = 0.14f) else Color.Transparent,
                shape = RoundedCornerShape(radius)
            ),
        contentAlignment = Alignment.Center
    ) {
        when (kind) {
            "github" -> Canvas(modifier = Modifier.size(size * 0.66f)) {
                val s = this.size.width / 40f
                drawCircle(color = Color(0xFF191B22), radius = 18f * s, center = Offset(20f * s, 20f * s))
                drawOval(color = Color.White, topLeft = Offset(10f * s, 12f * s), size = Size(20f * s, 15.5f * s))
                val earL = Path().apply {
                    moveTo(11f * s, 16f * s); lineTo(12f * s, 9.5f * s); lineTo(17f * s, 13f * s); close()
                }
                val earR = Path().apply {
                    moveTo(29f * s, 16f * s); lineTo(28f * s, 9.5f * s); lineTo(23f * s, 13f * s); close()
                }
                drawPath(earL, Color.White)
                drawPath(earR, Color.White)
                drawRoundRect(
                    color = Color.White,
                    topLeft = Offset(15.2f * s, 25.5f * s),
                    size = Size(9.6f * s, 12.5f * s),
                    cornerRadius = CornerRadius(3f * s, 3f * s)
                )
            }

            "google" -> Canvas(modifier = Modifier.size(size * 0.60f)) {
                val sw = this.size.width * 0.21f
                val inset = sw / 2f
                val arcSize = Size(this.size.width - sw, this.size.height - sw)
                drawArc(Color(0xFF4285F4), 0f, 88f, false, Offset(inset, inset), arcSize, style = Stroke(sw))
                drawArc(Color(0xFF34A853), 88f, 92f, false, Offset(inset, inset), arcSize, style = Stroke(sw))
                drawArc(Color(0xFFFBBC05), 180f, 75f, false, Offset(inset, inset), arcSize, style = Stroke(sw))
                drawArc(Color(0xFFEA4335), 255f, 80f, false, Offset(inset, inset), arcSize, style = Stroke(sw))
                drawRect(
                    color = Color(0xFF4285F4),
                    topLeft = Offset(this.size.width * 0.50f, this.size.height * 0.43f),
                    size = Size(this.size.width * 0.45f, sw * 0.85f)
                )
            }

            "microsoft" -> Canvas(modifier = Modifier.size(size * 0.54f)) {
                val gap = this.size.width * 0.08f
                val cell = (this.size.width - gap) / 2f
                drawRect(Color(0xFFF25022), Offset(0f, 0f), Size(cell, cell))
                drawRect(Color(0xFF7FBA00), Offset(cell + gap, 0f), Size(cell, cell))
                drawRect(Color(0xFF00A4EF), Offset(0f, cell + gap), Size(cell, cell))
                drawRect(Color(0xFFFFB900), Offset(cell + gap, cell + gap), Size(cell, cell))
            }

            "figma" -> Canvas(modifier = Modifier.size(width = size * 0.42f, height = size * 0.62f)) {
                val r = this.size.width / 2f
                val cr = CornerRadius(r, r)
                drawRoundRect(Color(0xFFF24E1E), Offset(0f, 0f), Size(r, r), cr)
                drawRoundRect(Color(0xFFFF7262), Offset(r, 0f), Size(r, r), cr)
                drawRoundRect(Color(0xFFA259FF), Offset(0f, r), Size(r, r), cr)
                drawCircle(Color(0xFF1ABCFE), radius = r / 2f, center = Offset(r * 1.5f, r * 1.5f))
                drawRoundRect(Color(0xFF0ACF83), Offset(0f, r * 2f), Size(r, r), cr)
            }

            "notion" -> Box(
                modifier = Modifier
                    .size(size * 0.62f)
                    .border(1.6.dp, Color(0xFF17191E), RoundedCornerShape(size * 0.12f)),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "N",
                    color = Color(0xFF17191E),
                    fontWeight = FontWeight.Black,
                    fontFamily = FontFamily.Serif,
                    fontSize = (size.value * 0.38f).sp
                )
            }

            "cloudflare" -> Text(
                "CF",
                color = Color(0xFFF38020),
                fontWeight = FontWeight.ExtraBold,
                fontSize = (size.value * 0.34f).sp
            )

            "apple" -> Text(
                "",
                color = Color(0xFF101114),
                fontWeight = FontWeight.Bold,
                fontSize = (size.value * 0.44f).sp
            )

            "dropbox" -> Text(
                "DB",
                color = Color(0xFF0660FF),
                fontWeight = FontWeight.ExtraBold,
                fontSize = (size.value * 0.34f).sp
            )

            else -> {
                val initial = title.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "K"
                Text(
                    initial,
                    color = palette.brand,
                    fontWeight = FontWeight.Bold,
                    fontSize = (size.value * 0.40f).sp
                )
            }
        }
    }
}

// MARK: - Identity avatar & capsule

fun glyphIcon(glyph: IdentityGlyph): ImageVector = when (glyph) {
    IdentityGlyph.USER -> Icons.Filled.Person
    IdentityGlyph.WORK -> Icons.Filled.AccountCircle
    IdentityGlyph.HOUSE -> Icons.Filled.Home
    IdentityGlyph.SHIELD -> Icons.Filled.Lock
    IdentityGlyph.STAR -> Icons.Filled.Star
}

@Composable
fun IdentityAvatar(glyph: IdentityGlyph, size: Dp = KfSize.avatarMd) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(palette.brandRim, palette.action))),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = glyphIcon(glyph),
            contentDescription = glyph.label,
            tint = palette.onAction,
            modifier = Modifier.size(size * 0.54f)
        )
    }
}

@Composable
fun IdentityCapsuleButton(
    profile: IdentityProfile,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        shape = KfShape.full,
        color = palette.card,
        border = BorderStroke(KfSize.hairline, palette.line),
        shadowElevation = if (palette.isDark) KfSpace.s0 else KfElevation.e1
    ) {
        Row(
            modifier = Modifier
                .height(KfSize.controlMd)
                .padding(start = KfSpace.s6, end = KfSpace.s12),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
        ) {
            IdentityAvatar(glyph = profile.glyph, size = KfSize.avatarSm)
            Text(
                text = profile.displayName,
                style = KfType.headline,
                color = palette.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Icon(
                imageVector = Icons.Filled.KeyboardArrowDown,
                contentDescription = "切换身份",
                tint = palette.muted,
                modifier = Modifier.size(KfSize.iconMd)
            )
        }
    }
}

// MARK: - Buttons

enum class KfControlSize(val height: Dp) {
    LARGE(KfSize.controlLg), MEDIUM(KfSize.controlMd), SMALL(KfSize.controlSm);

    val textStyle: TextStyle
        get() = if (this == SMALL) KfType.callout.copy(fontWeight = FontWeight.SemiBold) else KfType.headline

    val iconSize: Dp
        get() = if (this == SMALL) KfSize.iconSm else KfSize.iconMd
}

@Composable
private fun KfFilledButton(
    text: String,
    container: Color,
    content: Color,
    enabled: Boolean,
    modifier: Modifier,
    icon: ImageVector?,
    isLoading: Boolean,
    size: KfControlSize,
    border: BorderStroke?,
    fullWidth: Boolean,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        enabled = enabled && !isLoading,
        modifier = modifier
            .then(if (fullWidth) Modifier.fillMaxWidth() else Modifier)
            .heightIn(min = size.height)
            .alpha(if (enabled && !isLoading) 1f else 0.4f),
        shape = KfShape.md,
        color = container,
        contentColor = content,
        border = border
    ) {
        Row(
            modifier = Modifier.padding(horizontal = if (size == KfControlSize.SMALL) KfSpace.s12 else KfSpace.s16),
            horizontalArrangement = Arrangement.spacedBy(KfLayout.inlineGap, Alignment.CenterHorizontally),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (isLoading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(size.iconSize),
                    color = content,
                    strokeWidth = KfSpace.s2
                )
            } else if (icon != null) {
                Icon(icon, contentDescription = null, tint = content, modifier = Modifier.size(size.iconSize))
            }
            Text(text = text, style = size.textStyle, color = content, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

/** Primary action: `action` fill, `headline` label, `md` radius. One per screen. */
@Composable
fun IndigoPrimaryButton(
    text: String,
    enabled: Boolean = true,
    isDanger: Boolean = false,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    isLoading: Boolean = false,
    size: KfControlSize = KfControlSize.LARGE,
    fullWidth: Boolean = true,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    KfFilledButton(
        text = text,
        container = if (isDanger) palette.danger else palette.action,
        content = palette.onAction,
        enabled = enabled,
        modifier = modifier,
        icon = icon,
        isLoading = isLoading,
        size = size,
        border = null,
        fullWidth = fullWidth,
        onClick = onClick
    )
}

/** Secondary action: `tint` fill + `brand` label; `isCardStyle` = card + hairline on tinted backgrounds. */
@Composable
fun IndigoSecondaryButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    isDestructive: Boolean = false,
    isCardStyle: Boolean = false,
    size: KfControlSize = KfControlSize.LARGE,
    fullWidth: Boolean = true,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    KfFilledButton(
        text = text,
        container = when {
            isDestructive -> palette.dangerBg
            isCardStyle -> palette.card
            else -> palette.tint
        },
        content = if (isDestructive) palette.danger else palette.brand,
        enabled = enabled,
        modifier = modifier,
        icon = icon,
        isLoading = false,
        size = size,
        border = if (isCardStyle) BorderStroke(KfSize.hairline, palette.line) else null,
        fullWidth = fullWidth,
        onClick = onClick
    )
}

enum class KfTextTone { BRAND, NEUTRAL, DANGER }

/**
 * Tertiary / link button: no fill, semibold label. Visual height ≥ `controlSm` (spec §8) so it can sit
 * inside rows and headers without inflating them; Compose expands the hit area to the 48dp minimum
 * touch target (ViewConfiguration.minimumTouchTargetSize) automatically.
 */
@Composable
fun KfTextButton(
    text: String,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    tone: KfTextTone = KfTextTone.BRAND,
    style: TextStyle = KfType.callout,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    val color = when (tone) {
        KfTextTone.BRAND -> palette.brand
        KfTextTone.NEUTRAL -> palette.sub
        KfTextTone.DANGER -> palette.danger
    }
    Row(
        modifier = modifier
            .heightIn(min = KfSize.controlSm)
            .clip(KfShape.sm)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = KfSpace.s8)
            .alpha(if (enabled) 1f else 0.4f),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s4)
    ) {
        if (icon != null) Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(KfSize.iconSm))
        Text(text = text, style = style.copy(fontWeight = FontWeight.SemiBold), color = color)
    }
}

/** Circular icon button: 44dp visual inside a 48dp touch target. `filled` = the accent action of a top bar. */
@Composable
fun KfIconButton(
    icon: ImageVector,
    contentDescription: String?,
    modifier: Modifier = Modifier,
    filled: Boolean = false,
    tint: Color? = null,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = modifier
            .minimumInteractiveComponentSize()
            .size(KfSize.iconButton),
        shape = CircleShape,
        color = if (filled) palette.action else palette.card,
        border = if (filled) null else BorderStroke(KfSize.hairline, palette.line),
        shadowElevation = if (palette.isDark) KfSpace.s0 else KfElevation.e1
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = contentDescription,
                tint = if (filled) palette.onAction else (tint ?: palette.ink),
                modifier = Modifier.size(KfSize.iconMd)
            )
        }
    }
}

/** 32dp circular close button for sheet / dialog headers. */
@Composable
fun KfCloseButton(onClick: () -> Unit, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Box(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .size(KfSize.controlSm)
            .clip(CircleShape)
            .background(palette.tray)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(Icons.Filled.Close, contentDescription = "关闭", tint = palette.sub, modifier = Modifier.size(KfSize.iconSm))
    }
}

// MARK: - Headers

/** Section header: `section` title + optional count + trailing text action. */
@Composable
fun KfSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    count: Int? = null,
    actionText: String? = null,
    onAction: (() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
    ) {
        Text(title, style = KfType.section, color = palette.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
        if (count != null) {
            Text("$count", style = KfType.callout.copy(fontWeight = FontWeight.Medium, fontFeatureSettings = "tnum"), color = palette.muted)
        }
        Spacer(Modifier.weight(1f))
        if (actionText != null && onAction != null) {
            KfTextButton(text = actionText, onClick = onAction)
        }
    }
}

/** Sheet / dialog header: `section` title, optional `callout` subtitle, close button. */
@Composable
fun KfSheetHeader(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    onClose: (() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Row(modifier = modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
            Text(title, style = KfType.section, color = palette.ink)
            if (!subtitle.isNullOrBlank()) Text(subtitle, style = KfType.callout, color = palette.sub)
        }
        if (onClose != null) KfCloseButton(onClick = onClose)
    }
}

// MARK: - Surfaces

/** Card / grouped list: `card` fill, `lg` radius, hairline border, e1 (none in dark). */
@Composable
fun GroupedCard(
    modifier: Modifier = Modifier,
    contentPadding: Dp = KfLayout.cardPadding,
    content: @Composable ColumnScope.() -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = KfShape.lg,
        color = palette.card,
        border = BorderStroke(KfSize.hairline, palette.line),
        shadowElevation = if (palette.isDark) KfSpace.s0 else KfElevation.e1
    ) {
        Column(modifier = Modifier.padding(contentPadding), content = content)
    }
}

/** Inset that lines up a divider with the title of a row whose leading icon / logo is [iconSize] wide. */
fun kfRowInset(iconSize: Dp, gap: Dp = KfSpace.s12): Dp = KfLayout.rowPaddingH + iconSize + gap

/** Hairline divider inset to the text column of a list row. */
@Composable
fun KfInsetDivider(leading: Dp = KfLayout.rowPaddingH) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = leading)
            .height(KfSize.hairline)
            .background(palette.line)
    )
}

/** Standard list row: leading slot, `headline` title, `callout` subtitle, trailing slot, chevron. */
@Composable
fun KfRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    showsChevron: Boolean = false,
    onClick: (() -> Unit)? = null,
    leading: (@Composable () -> Unit)? = null,
    trailing: (@Composable RowScope.() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .heightIn(min = KfSize.listRowMin)
            .padding(horizontal = KfLayout.rowPaddingH, vertical = KfLayout.rowPaddingV),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
    ) {
        leading?.invoke()
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
            Text(title, style = KfType.headline, color = palette.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (!subtitle.isNullOrBlank()) {
                Text(subtitle, style = KfType.callout, color = palette.sub, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        trailing?.invoke(this)
        if (showsChevron) {
            Icon(
                Icons.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = palette.hint,
                modifier = Modifier.size(KfSize.iconMd)
            )
        }
    }
}

// MARK: - Callouts, pills, chips

enum class CalloutTone { BRAND, NEUTRAL, OK, PENDING, DANGER }

private fun CalloutTone.colors(p: Indigo21Palette): Pair<Color, Color> = when (this) {
    CalloutTone.BRAND -> p.tint to p.brand
    CalloutTone.NEUTRAL -> p.tray to p.sub
    CalloutTone.OK -> p.okBg to p.ok
    CalloutTone.PENDING -> p.pendingBg to p.pending
    CalloutTone.DANGER -> p.dangerBg to p.danger
}

/** Inline notice: tone background, `md` radius, `body` semibold title + `callout` body. */
@Composable
fun DesignCallout(
    title: String,
    body: String,
    tone: CalloutTone = CalloutTone.BRAND,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null
) {
    val palette = LocalIndigo.current
    val (bg, fg) = tone.colors(palette)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(KfShape.md)
            .background(bg)
            .padding(KfLayout.cardPadding),
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
    ) {
        if (icon != null) Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(KfSize.iconMd))
        Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
            Text(title, style = KfType.body.copy(fontWeight = FontWeight.SemiBold), color = fg)
            if (body.isNotBlank()) Text(body, style = KfType.callout, color = palette.sub)
        }
    }
}

/** Pill inner padding (spec §8: 4 × 10 on touch). 10 is a component metric, not a spacing-scale step. */
val KfPillPadding = PaddingValues(horizontal = 10.dp, vertical = KfSpace.s4)

/** Status pill: `caption` semibold on a tone background. */
@Composable
fun KfPill(text: String, tone: CalloutTone = CalloutTone.BRAND, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    val (bg, fg) = tone.colors(palette)
    Text(
        text = text,
        style = KfType.caption.copy(fontWeight = FontWeight.SemiBold),
        color = fg,
        maxLines = 1,
        modifier = modifier
            .clip(KfShape.full)
            .background(bg)
            .padding(KfPillPadding)
    )
}

/** Numeric badge (`micro`) — e.g. sync count on a tab or account count on a tile. */
@Composable
fun KfCountBadge(count: Int, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Box(
        modifier = modifier
            .sizeIn(minWidth = 18.dp, minHeight = 18.dp)
            .clip(KfShape.full)
            .background(palette.action)
            .padding(horizontal = KfSpace.s4),
        contentAlignment = Alignment.Center
    ) {
        Text("$count", style = KfType.micro.copy(fontFeatureSettings = "tnum"), color = palette.onAction)
    }
}

/** Filter chip (`controlSm`): card + hairline idle, `action` fill active. */
@Composable
fun KfChip(
    text: String,
    active: Boolean,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = modifier.height(KfSize.controlSm),
        shape = KfShape.full,
        color = if (active) palette.action else palette.card,
        border = if (active) null else BorderStroke(KfSize.hairline, palette.line)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = KfSpace.s12),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(KfSpace.s6)
        ) {
            val fg = if (active) palette.onAction else palette.brand
            if (icon != null) Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(KfSize.iconSm))
            Text(text, style = KfType.callout.copy(fontWeight = FontWeight.Medium), color = fg, maxLines = 1)
        }
    }
}

// MARK: - Inputs

/** Field label above a control: `footnote` semibold, `muted`. */
@Composable
fun KfFieldLabel(text: String, modifier: Modifier = Modifier) {
    Text(text, style = KfType.footnote.copy(fontWeight = FontWeight.SemiBold), color = LocalIndigo.current.muted, modifier = modifier)
}

@Composable
fun kfTextFieldColors(): TextFieldColors {
    val p = LocalIndigo.current
    return OutlinedTextFieldDefaults.colors(
        focusedTextColor = p.ink,
        unfocusedTextColor = p.ink,
        disabledTextColor = p.muted,
        focusedContainerColor = p.card,
        unfocusedContainerColor = p.card,
        disabledContainerColor = p.tray,
        errorContainerColor = p.card,
        cursorColor = p.action,
        focusedBorderColor = p.action,
        unfocusedBorderColor = p.lineStrong,
        disabledBorderColor = p.line,
        errorBorderColor = p.danger,
        focusedLabelColor = p.brand,
        unfocusedLabelColor = p.muted,
        disabledLabelColor = p.hint,
        errorLabelColor = p.danger,
        focusedPlaceholderColor = p.hint,
        unfocusedPlaceholderColor = p.hint,
        focusedTrailingIconColor = p.sub,
        unfocusedTrailingIconColor = p.sub,
        focusedLeadingIconColor = p.sub,
        unfocusedLeadingIconColor = p.sub,
        focusedSupportingTextColor = p.muted,
        unfocusedSupportingTextColor = p.muted,
        errorSupportingTextColor = p.danger
    )
}

/** Keyfold text field: Material outlined field with KDS shape (`md`), colours and `body` type. */
@Composable
fun KfOutlinedTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    textStyle: TextStyle = KfType.body,
    label: (@Composable () -> Unit)? = null,
    placeholder: (@Composable () -> Unit)? = null,
    leadingIcon: (@Composable () -> Unit)? = null,
    trailingIcon: (@Composable () -> Unit)? = null,
    supportingText: (@Composable () -> Unit)? = null,
    isError: Boolean = false,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    singleLine: Boolean = false,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    minLines: Int = 1,
    shape: androidx.compose.ui.graphics.Shape = KfShape.md
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier,
        enabled = enabled,
        readOnly = readOnly,
        textStyle = textStyle,
        label = label,
        placeholder = placeholder,
        leadingIcon = leadingIcon,
        trailingIcon = trailingIcon,
        supportingText = supportingText,
        isError = isError,
        visualTransformation = visualTransformation,
        keyboardOptions = keyboardOptions,
        keyboardActions = keyboardActions,
        singleLine = singleLine,
        maxLines = maxLines,
        minLines = minLines,
        shape = shape,
        colors = kfTextFieldColors()
    )
}

/** Search field: `tray` fill, magnifier, clear button, `controlMd` high. */
@Composable
fun KfSearchField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier
) {
    val palette = LocalIndigo.current
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = KfType.body.copy(color = palette.ink),
        cursorBrush = SolidColor(palette.action),
        modifier = modifier.fillMaxWidth(),
        decorationBox = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(KfSize.controlMd)
                    .clip(KfShape.md)
                    .background(palette.tray)
                    .padding(horizontal = KfSpace.s12),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
            ) {
                Icon(Icons.Filled.Search, contentDescription = null, tint = palette.sub, modifier = Modifier.size(KfSize.iconMd))
                Box(modifier = Modifier.weight(1f)) {
                    if (value.isEmpty()) {
                        Text(placeholder, style = KfType.body, color = palette.hint, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    inner()
                }
                if (value.isNotEmpty()) {
                    Icon(
                        Icons.Filled.Clear,
                        contentDescription = "清除",
                        tint = palette.hint,
                        modifier = Modifier
                            .size(KfSize.iconMd)
                            .clip(CircleShape)
                            .clickable { onValueChange("") }
                    )
                }
            }
        }
    )
}

// MARK: - Empty state & code

@Composable
fun KfEmptyState(
    icon: ImageVector,
    title: String,
    modifier: Modifier = Modifier,
    message: String? = null,
    actionText: String? = null,
    onAction: (() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = KfSpace.s48),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(KfSpace.s8)
    ) {
        Icon(icon, contentDescription = null, tint = palette.brand, modifier = Modifier.padding(bottom = KfSpace.s8).size(40.dp))
        Text(title, style = KfType.section, color = palette.ink, textAlign = TextAlign.Center)
        if (!message.isNullOrBlank()) {
            Text(message, style = KfType.callout, color = palette.sub, textAlign = TextAlign.Center, modifier = Modifier.widthIn(max = 280.dp))
        }
        if (actionText != null && onAction != null) {
            KfTextButton(text = actionText, style = KfType.body, onClick = onAction)
        }
    }
}

/** Monospaced block for commands, public keys and IDs. */
@Composable
fun KfCodeBlock(text: String, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Text(
        text = text,
        style = KfType.code,
        color = palette.codeInk,
        modifier = modifier
            .fillMaxWidth()
            .clip(KfShape.md)
            .background(palette.codeBg)
            .padding(horizontal = KfSpace.s16, vertical = KfSpace.s12)
    )
}

// MARK: - Honest sync status link

@Composable
fun InlineSyncStatusLink(state: HonestSyncState, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    val (dotColor, label) = when (state) {
        is HonestSyncState.LocalOnly -> palette.hint to "仅保存在本机 · 配置同步"
        is HonestSyncState.Queued -> palette.pending to "有 ${state.count} 项待同步"
        is HonestSyncState.P2pVerified -> palette.ok to "已与 ${state.peerName} 直连核验"
        is HonestSyncState.HubUnverified -> palette.pending to "自建中心已同步（未独立核验）"
        is HonestSyncState.HubOffline -> palette.pending to "自建中心离线 · 数据安全留在本地"
        is HonestSyncState.ConcurrentConflict -> palette.danger to "${state.branchCount} 个并发分支冲突待合并"
        is HonestSyncState.HistoryGapPaused -> palette.danger to "历史缺口 ${state.missingParentShortHex} · 已暂停"
    }
    Row(
        modifier = Modifier
            .clip(KfShape.sm)
            .clickable(onClick = onClick)
            .padding(vertical = KfSpace.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s6)
    ) {
        Box(
            modifier = Modifier
                .size(KfSpace.s8)
                .clip(CircleShape)
                .background(dotColor)
        )
        Text(text = label, style = KfType.footnote.copy(fontWeight = FontWeight.Medium), color = palette.sub)
        Icon(Icons.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint, modifier = Modifier.size(KfSize.iconSm))
    }
}

// MARK: - Live RFC 6238 TOTP card

@Composable
fun OTPHeroCard(
    secret: String,
    label: String = "动态验证码",
    shape: Shape = KfShape.lg,
    onCopy: (String) -> Unit
) {
    val palette = LocalIndigo.current
    var nowSec by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(secret) {
        while (true) {
            nowSec = System.currentTimeMillis() / 1000L
            delay(1000L)
        }
    }
    val totp = remember(secret, nowSec) {
        runCatching { RustCryptoCore.computeTotp(secret, nowSec) }.getOrNull()
    }
    val remaining = totp?.remainingSeconds ?: 30
    val urgent = remaining <= 5
    val accent = if (urgent) palette.danger else palette.brand

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .clickable(enabled = totp != null) { totp?.let { onCopy(it.digits) } },
        shape = shape,
        color = palette.wash
    ) {
        Box {
            EtchedWavesBackground(modifier = Modifier.matchParentSize(), alpha = 0.05f)
            Row(
                modifier = Modifier.padding(KfLayout.cardPadding),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s16)
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                    Text(label, style = KfType.footnote, color = palette.muted, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(text = totp?.formatted ?: "密钥无效", style = KfType.otp, color = accent)
                }
                Box(contentAlignment = Alignment.Center, modifier = Modifier.size(KfSize.logoMd)) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val stroke = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round)
                        drawArc(color = accent.copy(alpha = 0.16f), startAngle = -90f, sweepAngle = 360f, useCenter = false, style = stroke)
                        drawArc(color = accent, startAngle = -90f, sweepAngle = 360f * (remaining / 30f), useCenter = false, style = stroke)
                    }
                    Text("$remaining", style = KfType.micro.copy(fontFeatureSettings = "tnum"), color = accent)
                }
            }
        }
    }
}


// MARK: - 14-group Emergency Kit card (`KF1-...`)

@Composable
fun EmergencyKeyCard(
    identityName: String,
    groups: List<String>,
    highlightIndex: Int? = null
) {
    val palette = LocalIndigo.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = KfShape.lg,
        color = Color.Transparent,
        shadowElevation = KfElevation.e2
    ) {
        Box(
            modifier = Modifier.background(palette.brandGradient())
        ) {
            EtchedWavesBackground(modifier = Modifier.matchParentSize(), alpha = 0.14f)
            Column(
                modifier = Modifier.padding(KfSpace.s20),
                verticalArrangement = Arrangement.spacedBy(KfSpace.s12)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
                ) {
                    KeyfoldCompactMark(size = KfSize.iconLg, monochromeWhite = true)
                    Text("Keyfold", style = KfType.headline, color = Color.White)
                    Spacer(Modifier.weight(1f))
                    Text("离线应急卡", style = KfType.footnote.copy(fontWeight = FontWeight.Medium), color = Color.White.copy(alpha = 0.9f))
                }
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(identityName, style = KfType.body.copy(fontWeight = FontWeight.SemiBold), color = Color.White, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text("KF1 · 256-bit", style = KfType.caption, color = Color.White.copy(alpha = 0.78f))
                }

                groups.chunked(4).forEachIndexed { rIdx, rowGroups ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                        rowGroups.forEachIndexed { cIdx, g ->
                            val isHl = highlightIndex == rIdx * 4 + cIdx
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(KfShape.xs)
                                    .background(if (isHl) Color.White else Color.White.copy(alpha = 0.12f))
                                    .padding(vertical = KfSpace.s6),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = g,
                                    style = KfType.code.copy(fontWeight = FontWeight.SemiBold),
                                    color = if (isHl) palette.brandShadow else Color.White,
                                    maxLines = 1
                                )
                            }
                        }
                        repeat(4 - rowGroups.size) { Spacer(modifier = Modifier.weight(1f)) }
                    }
                }

                Text(
                    "共 ${groups.size} 组 · 含 24 位 SHA-256 校验码 · 请离线抄写保管，切勿上传网盘或截图",
                    style = KfType.footnote,
                    color = Color.White.copy(alpha = 0.8f)
                )
            }
        }
    }
}

// MARK: - Sync device vector art (phone ⇄ laptop & 4-bay NAS)

// MARK: - Sync Device Vector Art (Phone ⇄ Laptop & 4-Bay NAS)

@Composable
fun SyncDeviceArt(isNas: Boolean, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Canvas(modifier = modifier.size(width = 76.dp, height = 46.dp)) {
        val w = size.width
        val h = size.height
        if (!isNas) {
            // Phone on left
            drawRoundRect(
                color = palette.brandBase,
                topLeft = Offset(4f, 6f),
                size = Size(w * 0.28f, h * 0.78f),
                cornerRadius = CornerRadius(6f, 6f)
            )
            drawRoundRect(
                color = palette.brandPale,
                topLeft = Offset(7f, 11f),
                size = Size(w * 0.28f - 6f, h * 0.78f - 10f),
                cornerRadius = CornerRadius(3f, 3f)
            )
            // Link dots
            for (i in 0..2) {
                drawCircle(
                    color = palette.brandRim,
                    radius = 2.4f,
                    center = Offset(w * 0.39f + i * 7f, h * 0.48f)
                )
            }
            // Laptop on right
            drawRoundRect(
                color = palette.brandBase,
                topLeft = Offset(w * 0.56f, 10f),
                size = Size(w * 0.38f, h * 0.54f),
                cornerRadius = CornerRadius(5f, 5f)
            )
            drawRoundRect(
                color = palette.brandMid,
                topLeft = Offset(w * 0.59f, 13f),
                size = Size(w * 0.32f, h * 0.44f),
                cornerRadius = CornerRadius(3f, 3f)
            )
            drawRoundRect(
                color = palette.brandShadow,
                topLeft = Offset(w * 0.51f, h * 0.67f),
                size = Size(w * 0.48f, h * 0.14f),
                cornerRadius = CornerRadius(3f, 3f)
            )
        } else {
            // 4-bay Synology NAS chassis
            drawRoundRect(
                color = palette.brandBase,
                topLeft = Offset(w * 0.14f, 5f),
                size = Size(w * 0.72f, h * 0.80f),
                cornerRadius = CornerRadius(8f, 8f)
            )
            val bayW = (w * 0.54f) / 4f
            for (i in 0..3) {
                drawRoundRect(
                    color = palette.brandShadow,
                    topLeft = Offset(w * 0.20f + i * (bayW + 3f), 11f),
                    size = Size(bayW - 1f, h * 0.58f),
                    cornerRadius = CornerRadius(2.5f, 2.5f)
                )
                drawCircle(
                    color = Color(0xFF60D6BE),
                    radius = 2f,
                    center = Offset(w * 0.20f + i * (bayW + 3f) + bayW / 2f, h * 0.76f)
                )
            }
        }
    }
}

// MARK: - Floating pill bottom navigation (4 tabs)

enum class AppTab(val label: String, val icon: ImageVector, val selectedIcon: ImageVector) {
    VAULT("保险库", Icons.Outlined.Lock, Icons.Filled.Lock),
    SYNC("同步", Icons.Outlined.Refresh, Icons.Filled.Refresh),
    AUTOFILL("自动填充", Icons.Outlined.CheckCircle, Icons.Filled.CheckCircle),
    SECURITY("身份安全", Icons.Outlined.Settings, Icons.Filled.Settings)
}

@Composable
fun FloatingPillBottomBar(
    selectedTab: AppTab,
    syncBadgeCount: Int,
    onSelect: (AppTab) -> Unit
) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = KfSpace.s16, vertical = KfSpace.s8),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .height(KfLayout.tabBarHeight),
            shape = KfShape.full,
            color = palette.card.copy(alpha = 0.96f),
            border = BorderStroke(KfSize.hairline, palette.line),
            shadowElevation = KfElevation.e2
        ) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(KfSpace.s6),
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s4),
                verticalAlignment = Alignment.CenterVertically
            ) {
                AppTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    val tint = if (selected) palette.brand else palette.muted
                    val tabLabel = when (tab) {
                        AppTab.VAULT -> kfTr("app.allItems")
                        AppTab.SYNC -> kfTr("win.navSync")
                        AppTab.AUTOFILL -> kfTr("chrome.tabSite")
                        AppTab.SECURITY -> kfTr("win.navSecurity")
                    }
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize()
                            .clip(KfShape.full)
                            .background(if (selected) palette.tint else Color.Transparent)
                            .clickable { onSelect(tab) },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(KfSpace.s2, Alignment.CenterVertically)
                    ) {
                        Box {
                            Icon(
                                imageVector = if (selected) tab.selectedIcon else tab.icon,
                                contentDescription = tabLabel,
                                tint = tint,
                                modifier = Modifier.size(KfSize.iconLg)
                            )
                            if (tab == AppTab.SYNC && syncBadgeCount > 0) {
                                Box(
                                    modifier = Modifier
                                        .align(Alignment.TopEnd)
                                        .size(KfSpace.s8)
                                        .clip(CircleShape)
                                        .background(palette.danger)
                                )
                            }
                        }
                        Text(
                            text = tabLabel,
                            style = KfType.micro,
                            color = tint,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

// MARK: - Supplementary icons

/** Stroke icons ported from design/icons.svg (24 grid, 1.75 stroke, round caps) that Material Icons core lacks. */
object KfIcons {
    val Globe: ImageVector by lazy {
        strokeIcon(
            "KfGlobe",
            "M12 3.25a8.75 8.75 0 1 0 0 17.5a8.75 8.75 0 1 0 0-17.5z",
            "M3.4 12h17.2",
            "M12 3.3c2.3 2.5 3.5 5.4 3.5 8.7s-1.2 6.2-3.5 8.7c-2.3-2.5-3.5-5.4-3.5-8.7s1.2-6.2 3.5-8.7z"
        )
    }

    /** Camera QR scan (`i-scan`). */
    val Scan: ImageVector by lazy {
        strokeIcon(
            "KfScan",
            "M4 8.5V6.2A2.2 2.2 0 0 1 6.2 4h2.3",
            "M15.5 4h2.3A2.2 2.2 0 0 1 20 6.2v2.3",
            "M20 15.5v2.3a2.2 2.2 0 0 1-2.2 2.2h-2.3",
            "M8.5 20H6.2A2.2 2.2 0 0 1 4 17.8v-2.3",
            "M7.5 12h9"
        )
    }

    /** Clipboard (`i-clipboard`). */
    val Clipboard: ImageVector by lazy {
        strokeIcon("KfClipboard", rectPath(5.5f, 4.8f, 13f, 16f, 2.2f), rectPath(9f, 3f, 6f, 3.6f, 1.1f))
    }

    /** QR code (`i-qr`): reading a QR from the screen / a window. */
    val Qr: ImageVector by lazy {
        strokeIcon(
            "KfQr",
            rectPath(4f, 4f, 6f, 6f, 1.2f),
            rectPath(14f, 4f, 6f, 6f, 1.2f),
            rectPath(4f, 14f, 6f, 6f, 1.2f),
            "M14 14h2.5v2.5H14z",
            "M20 14v.01",
            "M17.5 20H20v-2.5",
            "M14 20h.01"
        )
    }
}

/** SVG `<rect x y width height rx>` as path data. */
private fun rectPath(x: Float, y: Float, w: Float, h: Float, r: Float): String =
    "M${x + r} ${y}h${w - 2 * r}a$r $r 0 0 1 $r ${r}v${h - 2 * r}a$r $r 0 0 1 -$r ${r}h-${w - 2 * r}" +
        "a$r $r 0 0 1 -$r -${r}v-${h - 2 * r}a$r $r 0 0 1 $r -${r}z"

/** Compact vertical action (icon over `footnote` semibold label) on `tint`, `md` radius — equal-width import actions. */
@Composable
fun KfActionTile(text: String, icon: ImageVector, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(onClick = onClick, modifier = modifier, shape = KfShape.md, color = palette.tint) {
        Column(
            modifier = Modifier.padding(horizontal = KfSpace.s8, vertical = KfSpace.s12),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(KfSpace.s6, Alignment.CenterVertically)
        ) {
            Icon(icon, contentDescription = null, tint = palette.brand, modifier = Modifier.size(KfSize.iconMd))
            Text(
                text,
                style = KfType.footnote.copy(fontWeight = FontWeight.SemiBold),
                color = palette.brand,
                textAlign = TextAlign.Center,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

private fun strokeIcon(name: String, vararg paths: String): ImageVector =
    ImageVector.Builder(
        name = name,
        defaultWidth = KfSize.iconLg,
        defaultHeight = KfSize.iconLg,
        viewportWidth = 24f,
        viewportHeight = 24f
    ).apply {
        paths.forEach { d ->
            addPath(
                pathData = addPathNodes(d),
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.75f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            )
        }
    }.build()

// MARK: - Segmented control

/** Segmented control (spec §8): `tray` track, `md` radius, 2 inset; selected segment `card` + e1 + brand semibold. */
@Composable
fun KfSegmentedControl(
    options: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .heightIn(min = KfSize.controlMd)
            .clip(KfShape.md)
            .background(palette.tray)
            .padding(KfSpace.s2),
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s2)
    ) {
        options.forEachIndexed { idx, label ->
            val selected = idx == selectedIndex
            Surface(
                onClick = { onSelect(idx) },
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
                shape = KfShape.sm,
                color = if (selected) palette.card else Color.Transparent,
                shadowElevation = if (selected && !palette.isDark) KfElevation.e1 else KfSpace.s0
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier.padding(horizontal = KfSpace.s8, vertical = KfSpace.s6)
                ) {
                    Text(
                        label,
                        style = KfType.callout.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
                        color = if (selected) palette.brand else palette.sub,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }
}

/** Thin segmented progress / strength meter: [total] capsules, the first [filled] in [activeColor]. */
@Composable
fun KfSegmentMeter(total: Int, filled: Int, activeColor: Color, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Row(modifier = modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(KfSpace.s6)) {
        for (i in 1..total) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(KfSpace.s4)
                    .clip(KfShape.full)
                    .background(if (i <= filled) activeColor else palette.line)
            )
        }
    }
}

// MARK: - Form & detail building blocks

/** Password show / hide toggle for the trailing slot of a text field. */
@Composable
fun KfRevealToggle(revealed: Boolean, showLabel: String, hideLabel: String, onToggle: () -> Unit) {
    KfTextButton(text = if (revealed) hideLabel else showLabel, style = KfType.footnote, onClick = onToggle)
}

/** Flow-page heading (`title`) with optional `callout` subtitle. */
@Composable
fun KfPageTitle(title: String, subtitle: String? = null) {
    val palette = LocalIndigo.current
    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
        Text(title, style = KfType.title, color = palette.ink)
        if (!subtitle.isNullOrBlank()) Text(subtitle, style = KfType.callout, color = palette.sub)
    }
}

/** Inline form error: `footnote` · danger. */
@Composable
fun KfErrorText(message: String, modifier: Modifier = Modifier) {
    Text(message, style = KfType.footnote, color = LocalIndigo.current.danger, modifier = modifier)
}

/** Card heading block: `headline` title + `callout` description (4 apart). */
@Composable
fun KfCardIntro(title: String, body: String? = null) {
    val palette = LocalIndigo.current
    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
        Text(title, style = KfType.headline, color = palette.ink)
        if (!body.isNullOrBlank()) Text(body, style = KfType.callout, color = palette.sub)
    }
}

/**
 * Read-only field row inside a grouped card: `footnote` semibold label over a value, trailing text actions.
 * End padding drops to 8 when actions exist so the action label lines up with the 16 content edge.
 */
@Composable
fun KfFieldRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueStyle: TextStyle = KfType.body,
    onClick: (() -> Unit)? = null,
    actions: (@Composable RowScope.() -> Unit)? = null
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .heightIn(min = KfSize.listRowMin)
            .padding(
                start = KfLayout.rowPaddingH,
                end = if (actions != null) KfSpace.s8 else KfLayout.rowPaddingH,
                top = KfLayout.rowPaddingV,
                bottom = KfLayout.rowPaddingV
            ),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
            KfFieldLabel(label)
            Text(value, style = valueStyle, color = palette.ink)
        }
        if (actions != null) {
            Row(verticalAlignment = Alignment.CenterVertically, content = actions)
        }
    }
}

// MARK: - Page scaffolding

/** Brand gradient (`brandBase` → `brandShadow`): emergency kit, default-account hero. Ink on it is white. */
fun Indigo21Palette.brandGradient(): Brush = Brush.linearGradient(listOf(brandBase, brandShadow))

/** Bottom sheet shape: `xl` on the top corners only (the sheet runs edge-to-edge at the bottom). */
val KfSheetShape: Shape = RoundedCornerShape(topStart = KfRadius.xl, topEnd = KfRadius.xl)

/** Bottom content inset for tab pages: `tabBarClearance` above the floating tab bar + system navigation bar. */
@Composable
fun kfTabBarClearance(): Dp =
    KfLayout.tabBarClearance + WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()

/** Bottom content inset for pushed pages (no tab bar). */
@Composable
fun kfPageBottomInset(): Dp =
    KfSpace.s32 + WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()

/**
 * One item of a grouped list split across LazyColumn items: paints the `card` fill and the hairline
 * outline of a single `lg` group; only the first / last segment gets rounded corners.
 */
fun Modifier.kfGroupSegment(isFirst: Boolean, isLast: Boolean, fill: Color, line: Color): Modifier {
    val top = if (isFirst) KfRadius.lg else KfSpace.s0
    val bottom = if (isLast) KfRadius.lg else KfSpace.s0
    return this
        .clip(RoundedCornerShape(topStart = top, topEnd = top, bottomStart = bottom, bottomEnd = bottom))
        .drawBehind {
            val r = KfRadius.lg.toPx()
            val stroke = KfSize.hairline.toPx()
            val y0 = if (isFirst) 0f else -(r + stroke)
            val y1 = if (isLast) size.height else size.height + r + stroke
            drawRect(fill)
            drawRoundRect(
                color = line,
                topLeft = Offset(stroke / 2f, y0 + stroke / 2f),
                size = Size(size.width - stroke, y1 - y0 - stroke),
                cornerRadius = CornerRadius(r, r),
                style = Stroke(width = stroke)
            )
        }
}

/** Pushed-page top bar (`toolbarHeight`): back icon button, optional `headline` title, trailing icon actions. */
@Composable
fun KfNavBar(
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    title: String? = null,
    backContentDescription: String = "返回",
    actions: @Composable RowScope.() -> Unit = {}
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = KfLayout.toolbarHeight),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s4)
    ) {
        KfIconButton(icon = Icons.AutoMirrored.Filled.ArrowBack, contentDescription = backContentDescription, onClick = onBack)
        Box(modifier = Modifier.weight(1f).padding(horizontal = KfSpace.s4)) {
            if (!title.isNullOrBlank()) {
                Text(title, style = KfType.headline, color = palette.ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        actions()
    }
}

/**
 * Pushed (non-tab) page: `bg`, status-bar / IME safe, vertical scroll, `gutter` margins, capped at
 * `contentMaxWidth`; a [KfNavBar] when [onBack] is set; [content] stacked with [spacing] (`sectionGap`).
 */
@Composable
fun KfPage(
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
    title: String? = null,
    backContentDescription: String = "返回",
    actions: @Composable RowScope.() -> Unit = {},
    spacing: Dp = KfLayout.sectionGap,
    content: @Composable ColumnScope.() -> Unit
) {
    val palette = LocalIndigo.current
    Column(
        modifier = modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .windowInsetsPadding(WindowInsets.ime.exclude(WindowInsets.navigationBars))
            .verticalScroll(rememberScrollState())
            .padding(horizontal = KfLayout.gutter)
            .padding(top = KfSpace.s8, bottom = kfPageBottomInset()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        if (onBack != null) {
            KfNavBar(
                onBack = onBack,
                title = title,
                backContentDescription = backContentDescription,
                actions = actions,
                modifier = Modifier.widthIn(max = KfLayout.contentMaxWidth)
            )
            Spacer(Modifier.height(KfSpace.s16))
        }
        Column(
            modifier = Modifier
                .widthIn(max = KfLayout.contentMaxWidth)
                .fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(spacing),
            content = content
        )
    }
}

// MARK: - Privacy shield & toast

@Composable
fun PrivacyShieldOverlay() {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg),
        contentAlignment = Alignment.Center
    ) {
        EtchedWavesBackground(modifier = Modifier.fillMaxSize(), alpha = 0.12f)
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(KfSpace.s8)
        ) {
            KeyfoldFoldArtwork(width = 112.dp)
            Spacer(Modifier.height(KfSpace.s8))
            Text("Keyfold 已锁定保护", style = KfType.section, color = palette.ink)
            Text("退入后台时已清零内存中的根密钥", style = KfType.callout, color = palette.muted)
        }
    }
}

/** Floating toast: `inverse` capsule, `callout` medium, e2. */
@Composable
fun DesignToastBanner(message: String, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Surface(
        modifier = modifier.padding(horizontal = KfLayout.gutter),
        shape = KfShape.full,
        color = palette.inverse,
        shadowElevation = KfElevation.e2
    ) {
        Text(
            text = message,
            style = KfType.callout.copy(fontWeight = FontWeight.Medium),
            color = palette.onInverse,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 18.dp, vertical = KfSpace.s12)
        )
    }
}
