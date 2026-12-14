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
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultItemKind
import kotlinx.coroutines.delay

/**
 * Keyfold · 21 号靛蓝 Design Tokens (parity with `docs/design/ios/tokens.css`).
 */
data class Indigo21Palette(
    val isDark: Boolean,
    val brandBase: Color = Color(0xFF3E5176),
    val brandRim: Color = Color(0xFF7586A7),
    val brandShadow: Color = Color(0xFF324260),
    val brandMid: Color = Color(0xFFB2C2DF),
    val brandPale: Color = Color(0xFFDBE1EC),
    val brand: Color,
    val action: Color,
    val press: Color,
    val card: Color,
    val tint: Color,
    val wash: Color,
    val bloom: Color,
    val wave: Color,
    val bg: Color,
    val tray: Color,
    val line: Color,
    val ink: Color,
    val sub: Color,
    val muted: Color,
    val hint: Color,
    val ok: Color,
    val okBg: Color,
    val pending: Color,
    val pendingBg: Color,
    val danger: Color,
    val dangerBg: Color,
    val gold: Color
)

val LightIndigo21 = Indigo21Palette(
    isDark = false,
    brand = Color(0xFF3A4B6D),
    action = Color(0xFF3E5176),
    press = Color(0xFF324260),
    card = Color(0xFFFFFFFD),
    tint = Color(0xFFD9E0EC),
    wash = Color(0xFFE9ECF1),
    bloom = Color(0xFFC8D3E6),
    wave = Color(0xFF65779A),
    bg = Color(0xFFF4F5F8),
    tray = Color(0xFFE9EAEE),
    line = Color(0xFFE1E3E7),
    ink = Color(0xFF222C3D),
    sub = Color(0xFF5B5F5F),
    muted = Color(0xFF636767),
    hint = Color(0xFF969C9D),
    ok = Color(0xFF087567),
    okBg = Color(0xFFE0F5EF),
    pending = Color(0xFFA45908),
    pendingBg = Color(0xFFFFF0D9),
    danger = Color(0xFFC32B41),
    dangerBg = Color(0xFFFFEAED),
    gold = Color(0xFFFFB21B)
)

val DarkIndigo21 = Indigo21Palette(
    isDark = true,
    brand = Color(0xFFBBCAE7),
    action = Color(0xFF60769D),
    press = Color(0xFF4F6181),
    card = Color(0xFF20252D),
    tint = Color(0xFF333944),
    wash = Color(0xFF1C222E),
    bloom = Color(0xFF252F41),
    wave = Color(0xFF93A3C3),
    bg = Color(0xFF14171D),
    tray = Color(0xFF272D36),
    line = Color(0xFF363D48),
    ink = Color(0xFFE9ECF0),
    sub = Color(0xFFB1B8BE),
    muted = Color(0xFFA0A6AD),
    hint = Color(0xFF7E898E),
    ok = Color(0xFF60D6BE),
    okBg = Color(0xFF113B39),
    pending = Color(0xFFFFC06A),
    pendingBg = Color(0xFF402F1E),
    danger = Color(0xFFFF8994),
    dangerBg = Color(0xFF48232E),
    gold = Color(0xFFFFBF44)
)

val LocalIndigo = staticCompositionLocalOf { LightIndigo21 }

@Composable
fun KeyfoldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val palette = if (darkTheme) DarkIndigo21 else LightIndigo21
    val colorScheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.action,
            onPrimary = Color.White,
            background = palette.bg,
            onBackground = palette.ink,
            surface = palette.card,
            onSurface = palette.ink,
            surfaceVariant = palette.tray,
            onSurfaceVariant = palette.sub,
            outline = palette.line,
            error = palette.danger
        )
    } else {
        lightColorScheme(
            primary = palette.action,
            onPrimary = Color.White,
            background = palette.bg,
            onBackground = palette.ink,
            surface = palette.card,
            onSurface = palette.ink,
            surfaceVariant = palette.tray,
            onSurfaceVariant = palette.sub,
            outline = palette.line,
            error = palette.danger
        )
    }
    CompositionLocalProvider(LocalIndigo provides palette) {
        MaterialTheme(colorScheme = colorScheme, content = content)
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
    size: Dp = 44.dp,
    itemKind: VaultItemKind = VaultItemKind.LOGIN
) {
    val palette = LocalIndigo.current
    val radius = size * 0.295f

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
                .border(0.75.dp, fgColor.copy(alpha = 0.24f), RoundedCornerShape(radius)),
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
                width = if (isBrandCard) 0.75.dp else 0.dp,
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

// MARK: - Unified Indigo 21 Identity Avatars & Capsule

fun glyphIcon(glyph: IdentityGlyph): ImageVector = when (glyph) {
    IdentityGlyph.USER -> Icons.Filled.Person
    IdentityGlyph.WORK -> Icons.Filled.AccountCircle
    IdentityGlyph.HOUSE -> Icons.Filled.Home
    IdentityGlyph.SHIELD -> Icons.Filled.Lock
    IdentityGlyph.STAR -> Icons.Filled.Star
}

@Composable
fun IdentityAvatar(glyph: IdentityGlyph, size: Dp = 36.dp) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(palette.tint),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = glyphIcon(glyph),
            contentDescription = glyph.label,
            tint = palette.brand,
            modifier = Modifier.size(size * 0.56f)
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
        shape = RoundedCornerShape(999.dp),
        color = palette.card,
        border = BorderStroke(0.75.dp, palette.line),
        shadowElevation = 1.dp
    ) {
        Row(
            modifier = Modifier.padding(start = 5.dp, end = 10.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp)
        ) {
            IdentityAvatar(glyph = profile.glyph, size = 24.dp)
            Text(
                text = profile.displayName,
                color = palette.ink,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Icon(
                imageVector = Icons.Filled.KeyboardArrowDown,
                contentDescription = "切换身份",
                tint = palette.hint,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

// MARK: - Grouped Card, Primary/Secondary Buttons, Callouts & Inline Honest Sync Link

@Composable
fun GroupedCard(
    modifier: Modifier = Modifier,
    contentPadding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = palette.card,
        border = BorderStroke(0.75.dp, palette.line.copy(alpha = 0.7f)),
        shadowElevation = 1.dp
    ) {
        Column(modifier = Modifier.padding(contentPadding), content = content)
    }
}

@Composable
fun IndigoPrimaryButton(
    text: String,
    enabled: Boolean = true,
    isDanger: Boolean = false,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    val bg = when {
        !enabled -> palette.tint
        isDanger -> palette.danger
        else -> palette.action
    }
    Surface(
        onClick = { if (enabled) onClick() },
        modifier = modifier
            .fillMaxWidth()
            .height(52.dp),
        shape = RoundedCornerShape(16.dp),
        color = bg
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = text,
                color = if (enabled) Color.White else palette.muted,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@Composable
fun IndigoSecondaryButton(
    text: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .height(50.dp),
        shape = RoundedCornerShape(16.dp),
        color = palette.card,
        border = BorderStroke(1.dp, palette.line)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = text,
                color = palette.brand,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

enum class CalloutTone { NEUTRAL, OK, PENDING, DANGER }

@Composable
fun DesignCallout(
    title: String,
    body: String,
    tone: CalloutTone = CalloutTone.NEUTRAL,
    modifier: Modifier = Modifier
) {
    val palette = LocalIndigo.current
    val (bg, fg) = when (tone) {
        CalloutTone.NEUTRAL -> palette.wash to palette.brand
        CalloutTone.OK -> palette.okBg to palette.ok
        CalloutTone.PENDING -> palette.pendingBg to palette.pending
        CalloutTone.DANGER -> palette.dangerBg to palette.danger
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(bg)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(title, color = fg, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
        Text(body, color = palette.sub, fontSize = 12.5.sp, lineHeight = 18.sp)
    }
}

@Composable
fun InlineSyncStatusLink(state: HonestSyncState, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    val (dotColor, label) = when (state) {
        is HonestSyncState.LocalOnly -> palette.hint to "仅保存在本机 · 配置同步 ›"
        is HonestSyncState.Queued -> palette.pending to "有 ${state.count} 项待同步 ›"
        is HonestSyncState.P2pVerified -> palette.ok to "已与 ${state.peerName} 直连核验 ›"
        is HonestSyncState.HubUnverified -> palette.pending to "自建中心已同步（未独立核验）›"
        is HonestSyncState.HubOffline -> palette.pending to "自建中心离线 · 数据安全留在本地 ›"
        is HonestSyncState.ConcurrentConflict -> palette.danger to "${state.branchCount} 个并发分支冲突待合并 ›"
        is HonestSyncState.HistoryGapPaused -> palette.danger to "历史缺口 ${state.missingParentShortHex} · 已暂停 ›"
    }
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(7.dp)
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(dotColor)
        )
        Text(
            text = label,
            color = palette.sub,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

// MARK: - Live Rust RFC 6238 TOTP Hero Card

@Composable
fun OTPHeroCard(
    secret: String,
    label: String = "动态验证码",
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
    val accent = if (urgent) palette.danger else palette.action

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = totp != null) { totp?.let { onCopy(it.digits) } },
        shape = RoundedCornerShape(20.dp),
        color = palette.wash,
        border = BorderStroke(0.75.dp, palette.line)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(label, color = palette.muted, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                Text(
                    text = totp?.formatted ?: "密钥无效",
                    color = if (urgent) palette.danger else palette.ink,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 28.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.5.sp
                )
            }
            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(44.dp)) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    drawArc(
                        color = palette.line,
                        startAngle = -90f,
                        sweepAngle = 360f,
                        useCenter = false,
                        style = Stroke(width = 3.5.dp.toPx(), cap = StrokeCap.Round)
                    )
                    drawArc(
                        color = accent,
                        startAngle = -90f,
                        sweepAngle = 360f * (remaining / 30f),
                        useCenter = false,
                        style = Stroke(width = 3.5.dp.toPx(), cap = StrokeCap.Round)
                    )
                }
                Text(
                    "${remaining}s",
                    color = accent,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

// MARK: - 14-Group Emergency Kit Card (`KF1-...`)

@Composable
fun EmergencyKeyCard(
    identityName: String,
    groups: List<String>,
    highlightIndex: Int? = null
) {
    val palette = LocalIndigo.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = palette.brandBase,
        shadowElevation = 4.dp
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    KeyfoldCompactMark(size = 20.dp, monochromeWhite = true)
                    Text(
                        "KEYFOLD 应急卡 · $identityName",
                        color = Color.White,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text("KF1", color = palette.brandMid, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            }

            // Display 14 groups cleanly in 4 rows (4 + 4 + 4 + 2)
            val rows = groups.chunked(4)
            rows.forEachIndexed { rIdx, rowGroups ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    rowGroups.forEachIndexed { cIdx, g ->
                        val absIdx = rIdx * 4 + cIdx
                        val isHl = highlightIndex == absIdx
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(
                                    if (isHl) Color.White else Color.White.copy(alpha = 0.13f)
                                )
                                .padding(vertical = 7.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = g,
                                color = if (isHl) palette.brandBase else Color.White,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                    repeat(4 - rowGroups.size) {
                        Spacer(modifier = Modifier.weight(1f))
                    }
                }
            }

            Text(
                "256-bit Secret Key + 24-bit SHA-256 校验码 · 请离线抄写保管，切勿上传网盘或截图",
                color = Color.White.copy(alpha = 0.78f),
                fontSize = 11.sp,
                lineHeight = 16.sp
            )
        }
    }
}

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

// MARK: - Floating Pill Bottom Navigation Bar (4 Tabs)

enum class AppTab(val label: String, val icon: ImageVector) {
    VAULT("保险库", Icons.Filled.Lock),
    SYNC("同步", Icons.Filled.Refresh),
    AUTOFILL("自动填充", Icons.Filled.Check),
    SECURITY("身份安全", Icons.Filled.Settings)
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
            .padding(horizontal = 18.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .shadow(10.dp, RoundedCornerShape(999.dp), ambientColor = palette.brandBase.copy(alpha = 0.18f)),
            shape = RoundedCornerShape(999.dp),
            color = palette.card.copy(alpha = 0.96f),
            border = BorderStroke(0.75.dp, palette.line)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically
            ) {
                AppTab.entries.forEach { tab ->
                    val selected = tab == selectedTab
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (selected) palette.tint else Color.Transparent)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 8.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Box {
                                Icon(
                                    imageVector = tab.icon,
                                    contentDescription = tab.label,
                                    tint = if (selected) palette.brand else palette.muted,
                                    modifier = Modifier.size(20.dp)
                                )
                                if (tab == AppTab.SYNC && syncBadgeCount > 0) {
                                    Box(
                                        modifier = Modifier
                                            .align(Alignment.TopEnd)
                                            .size(8.dp)
                                            .clip(CircleShape)
                                            .background(palette.danger)
                                    )
                                }
                            }
                            val tabLabel = when (tab) {
                                AppTab.VAULT -> kfTr("app.allItems")
                                AppTab.SYNC -> kfTr("win.navSync")
                                AppTab.AUTOFILL -> kfTr("chrome.tabSite")
                                AppTab.SECURITY -> kfTr("win.navSecurity")
                            }
                            Text(
                                text = tabLabel,
                                color = if (selected) palette.brand else palette.muted,
                                fontSize = 10.5.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Privacy Shield & Toast Banner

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
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            KeyfoldFoldArtwork(width = 112.dp)
            Text("Keyfold 已锁定保护", color = palette.ink, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Text("退入后台时已清零内存中的根密钥", color = palette.muted, fontSize = 13.sp)
        }
    }
}

@Composable
fun DesignToastBanner(message: String, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = palette.brandBase,
        shadowElevation = 6.dp
    ) {
        Text(
            text = message,
            color = Color.White,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 18.dp, vertical = 10.dp)
        )
    }
}
