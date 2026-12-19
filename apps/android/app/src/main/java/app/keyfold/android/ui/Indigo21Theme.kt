package app.keyfold.android.ui

import android.app.UiModeManager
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
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.dropShadow
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.shadow.Shadow
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.R
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.RustCryptoCore
import kotlinx.coroutines.delay

/**
 * Keyfold · 钥孔蓝 (Keyhole Cobalt) design tokens. Token names are shared with iOS
 * (`apps/apple/Sources/KeyfoldUI/Theme.swift`, `enum Indigo21`); only the values changed.
 */
data class Indigo21Palette(
    val isDark: Boolean,
    val isHighContrast: Boolean = false,
    // Fixed brand colors (same in light and dark).
    val brandBase: Color = Color(0xFF1B3459),   // fingerprint navy
    val brandRim: Color = Color(0xFF53678D),
    val brandShadow: Color = Color(0xFF0D1B38),
    val brandMid: Color = Color(0xFFB6CCEF),    // porcelain
    val brandPale: Color = Color(0xFFDCE8FC),   // porcelain
    val keyhole: Color = Color(0xFF1865FA),     // keyhole cobalt
    val brand: Color,       // tinted text, icons, links
    val action: Color,      // primary button fill (white text)
    val press: Color,
    val card: Color,
    val tint: Color,        // chips, icon tiles, secondary buttons
    val wash: Color,
    val bloom: Color,
    val wave: Color,        // decorative ridges
    val bg: Color,
    val tray: Color,        // text fields, inactive tracks
    val logoTile: Color,    // tile behind brand marks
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
    val gold: Color,        // favorite star
    // Hero surfaces (one-time code, emergency kit): navy gradient, top-leading → bottom-trailing.
    val heroStart: Color,
    val heroMid: Color,
    val heroEnd: Color,
    val ring: Color,        // OTP countdown ring on hero surfaces
    val glow: Color         // halo behind the brand icon
) {
    val heroGradient: Brush
        get() = Brush.linearGradient(listOf(heroStart, heroMid, heroEnd))
}

val LightIndigo21 = Indigo21Palette(
    isDark = false,
    brand = Color(0xFF1556E0),
    action = Color(0xFF1865FA),
    press = Color(0xFF1250D6),
    card = Color(0xFFFFFFFF),
    tint = Color(0xFFE6EDFF),
    wash = Color(0xFFEDF1F8),
    bloom = Color(0xFFD9E5FD),
    wave = Color(0xFF1B3459),
    bg = Color(0xFFF2F4F8),
    tray = Color(0xFFE8ECF3),
    logoTile = Color(0xFFFFFFFF),
    line = Color(0xFFE1E5ED),
    ink = Color(0xFF0B1733),
    sub = Color(0xFF586480),
    muted = Color(0xFF5F6B86),
    hint = Color(0xFF848EA3),
    ok = Color(0xFF0B7A4F),
    okBg = Color(0xFFDFF5EA),
    pending = Color(0xFF975800),
    pendingBg = Color(0xFFFFF1D9),
    danger = Color(0xFFC41E3A),
    dangerBg = Color(0xFFFFE7EA),
    gold = Color(0xFFF2A20C),
    heroStart = Color(0xFF0D1B38),
    heroMid = Color(0xFF1B3459),
    heroEnd = Color(0xFF2D4A7C),
    ring = Color(0xFF6FA6FF),
    glow = Color(0xFF1865FA)
)

val DarkIndigo21 = Indigo21Palette(
    isDark = true,
    brand = Color(0xFF7AA9FF),
    action = Color(0xFF2A68FA),
    press = Color(0xFF2158E0),
    card = Color(0xFF10151F),
    tint = Color(0xFF132449),
    wash = Color(0xFF0B111C),
    bloom = Color(0xFF0F1C3A),
    wave = Color(0xFF7AA9FF),
    bg = Color(0xFF05080F),
    tray = Color(0xFF1A2130),
    logoTile = Color(0xFF1A2130),
    line = Color(0xFF232B3B),
    ink = Color(0xFFEEF2FA),
    sub = Color(0xFF98A3BB),
    muted = Color(0xFF8E99B2),
    hint = Color(0xFF646F87),
    ok = Color(0xFF3DD68C),
    okBg = Color(0xFF0E2E21),
    pending = Color(0xFFFFB547),
    pendingBg = Color(0xFF33240C),
    danger = Color(0xFFFF6B7E),
    dangerBg = Color(0xFF3A1620),
    gold = Color(0xFFFFC24A),
    heroStart = Color(0xFF0F1E42),
    heroMid = Color(0xFF173470),
    heroEnd = Color(0xFF2556CC),
    ring = Color(0xFFA9C8FF),
    glow = Color(0xFF2A68FA)
)

/** Android 14+ "Contrast" (medium / high): secondary text and hairlines step up one level. */
val LightIndigo21HighContrast = LightIndigo21.copy(
    isHighContrast = true,
    line = Color(0xFFB9C1D0),
    sub = Color(0xFF3E4964),
    muted = Color(0xFF3E4964),
    hint = Color(0xFF5F6B86)
)

val DarkIndigo21HighContrast = DarkIndigo21.copy(
    isHighContrast = true,
    line = Color(0xFF46516A),
    sub = Color(0xFFC3CBDC),
    muted = Color(0xFFC3CBDC),
    hint = Color(0xFF98A3BB)
)

val LocalIndigo = staticCompositionLocalOf { LightIndigo21 }

/** True when the system contrast setting (Android 14+) is medium or high. */
@Composable
private fun rememberSystemHighContrast(): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
    val context = LocalContext.current
    val uiModeManager = remember(context) { context.getSystemService(UiModeManager::class.java) }
    var contrast by remember(uiModeManager) { mutableFloatStateOf(uiModeManager?.contrast ?: 0f) }
    DisposableEffect(uiModeManager) {
        val listener = UiModeManager.ContrastChangeListener { contrast = it }
        uiModeManager?.addContrastChangeListener(context.mainExecutor, listener)
        onDispose { uiModeManager?.removeContrastChangeListener(listener) }
    }
    return contrast >= 0.5f
}

@Composable
fun KeyfoldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val highContrast = rememberSystemHighContrast()
    val palette = when {
        darkTheme && highContrast -> DarkIndigo21HighContrast
        darkTheme -> DarkIndigo21
        highContrast -> LightIndigo21HighContrast
        else -> LightIndigo21
    }
    // Material roles: fills use `action`; in dark mode the text-bearing primary role uses the
    // lighter `brand` so text buttons and focused labels keep ≥ 4.5:1 on the dark background.
    val colorScheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.brand,
            onPrimary = palette.bg,
            primaryContainer = palette.tint,
            onPrimaryContainer = palette.brand,
            secondary = palette.brand,
            onSecondary = palette.bg,
            secondaryContainer = palette.tint,
            onSecondaryContainer = palette.brand,
            tertiary = palette.brand,
            background = palette.bg,
            onBackground = palette.ink,
            surface = palette.card,
            onSurface = palette.ink,
            surfaceVariant = palette.tray,
            onSurfaceVariant = palette.sub,
            surfaceTint = Color.Transparent,
            surfaceContainerLowest = palette.bg,
            surfaceContainerLow = palette.card,
            surfaceContainer = palette.card,
            surfaceContainerHigh = palette.card,
            surfaceContainerHighest = palette.tray,
            outline = palette.line,
            outlineVariant = palette.line,
            error = palette.danger,
            onError = palette.bg,
            errorContainer = palette.dangerBg,
            onErrorContainer = palette.danger
        )
    } else {
        lightColorScheme(
            primary = palette.action,
            onPrimary = Color.White,
            primaryContainer = palette.tint,
            onPrimaryContainer = palette.brand,
            secondary = palette.brand,
            onSecondary = Color.White,
            secondaryContainer = palette.tint,
            onSecondaryContainer = palette.brand,
            tertiary = palette.brand,
            background = palette.bg,
            onBackground = palette.ink,
            surface = palette.card,
            onSurface = palette.ink,
            surfaceVariant = palette.tray,
            onSurfaceVariant = palette.sub,
            surfaceTint = Color.Transparent,
            surfaceContainerLowest = palette.card,
            surfaceContainerLow = palette.card,
            surfaceContainer = palette.card,
            surfaceContainerHigh = palette.card,
            surfaceContainerHighest = palette.tray,
            outline = palette.line,
            outlineVariant = palette.line,
            error = palette.danger,
            onError = Color.White,
            errorContainer = palette.dangerBg,
            onErrorContainer = palette.danger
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

// MARK: - Keyfold brand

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
fun KeyfoldBrandIcon(width: Dp = 148.dp, modifier: Modifier = Modifier) {
    KeyfoldCompactMark(
        size = width,
        modifier = modifier.shadow(width * 0.06f, RoundedCornerShape(22), clip = false)
    )
}

@Composable
fun KeyfoldCompactMark(
    size: Dp = 26.dp,
    monochromeWhite: Boolean = false,
    modifier: Modifier = Modifier
) {
    val resource = when {
        monochromeWhite && size <= 24.dp -> R.drawable.keyfold_mark_small
        monochromeWhite -> R.drawable.keyfold_mark
        size <= 24.dp -> R.drawable.keyfold_icon_small
        else -> R.drawable.keyfold_icon
    }
    Image(
        painter = painterResource(resource),
        contentDescription = null,
        modifier = modifier.size(size),
        colorFilter = if (monochromeWhite) ColorFilter.tint(Color.White) else null
    )
}

/**
 * Broken concentric arcs echoing the fingerprint in the app icon (iOS `FingerprintRidgesView`).
 * Drawn inside the navy hero cards.
 */
@Composable
fun FingerprintRidges(
    color: Color,
    modifier: Modifier = Modifier,
    rings: Int = 9,
    lineWidth: Dp = 1.3.dp,
    innerRadius: Float = 0.1f,
    spacing: Float = 0.045f
) {
    Canvas(modifier = modifier) {
        val side = minOf(size.width, size.height)
        val half = side / 2f
        val stroke = lineWidth.toPx()
        for (i in 0 until rings) {
            val radius = side * (innerRadius + i * spacing)
            if (radius >= half - stroke) break
            val start = ((i * 41) % 360).toFloat()
            val fade = (1f - (radius / half) * 0.85f).coerceIn(0f, 1f)
            val topLeft = Offset(center.x - radius, center.y - radius)
            val arcSize = Size(radius * 2f, radius * 2f)
            for ((from, sweep) in listOf(0f to 201f, 226f to 97f)) {
                drawArc(
                    color = color.copy(alpha = color.alpha * fade),
                    startAngle = start + from,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round)
                )
            }
        }
    }
}

// Item emblems (`PlatformLogoBadge`) live in PlatformLogos.kt.

// MARK: - Unified Indigo 21 Identity Avatars & Capsule

/** Identity avatars use filled glyphs: they are drawn in white on the navy hero gradient. */
fun glyphIcon(glyph: IdentityGlyph): ImageVector = when (glyph) {
    IdentityGlyph.USER -> KeyfoldIcons.PersonFill
    IdentityGlyph.WORK -> KeyfoldIcons.BriefcaseFill
    IdentityGlyph.HOUSE -> KeyfoldIcons.HouseFill
    IdentityGlyph.SHIELD -> KeyfoldIcons.CheckShieldFill
    IdentityGlyph.STAR -> KeyfoldIcons.StarFill
}

@Composable
fun IdentityAvatar(glyph: IdentityGlyph, size: Dp = 36.dp) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(palette.heroEnd, palette.heroStart))),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = glyphIcon(glyph),
            contentDescription = glyph.label,
            tint = Color.White,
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
                // Dark `danger` (#FF6B7E) is too light for white text (2.7:1); use the dark ground like Material's onError.
                color = when {
                    !enabled -> palette.muted
                    isDanger && palette.isDark -> palette.bg
                    else -> Color.White
                },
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
    icon: ImageVector? = null,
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
        Row(horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
            if (icon != null) {
                Icon(icon, contentDescription = null, tint = palette.brand, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
            }
            Text(
                text = text,
                color = palette.brand,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

enum class CalloutTone { BRAND, NEUTRAL, OK, PENDING, DANGER }

@Composable
fun DesignCallout(
    title: String,
    body: String,
    tone: CalloutTone = CalloutTone.NEUTRAL,
    modifier: Modifier = Modifier
) {
    val palette = LocalIndigo.current
    val (bg, fg) = when (tone) {
        CalloutTone.BRAND -> palette.tint to palette.brand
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
        is HonestSyncState.P2pVerified -> palette.ok to "已与 ${state.peerName} 核对 ›"
        is HonestSyncState.PeerDeliveredPendingUnlock -> palette.pending to "${kfTr("sync.state.peerDeliveredPeer", "peer" to state.peerName)} ›"
        is HonestSyncState.HubUnverified -> palette.pending to "已同步，待与其他设备核对›"
        is HonestSyncState.HubOffline -> palette.pending to "同步中心离线，更改已保存在本机 ›"
        is HonestSyncState.ConcurrentConflict -> palette.danger to "${state.branchCount} 处版本冲突待处理 ›"
        is HonestSyncState.HistoryGapPaused -> palette.danger to "记录不完整，同步已暂停 ›"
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

/**
 * One-time code card. The prominent (default) style is the navy hero card: white code, `ring`
 * countdown that turns `pending` in the last 5 s so an expiring code isn't copied by mistake.
 * `embedded = true` is the light tint style used for secondary OTP rows inside other cards.
 */
@Composable
fun OTPHeroCard(
    secret: String,
    label: String = "动态验证码",
    embedded: Boolean = false,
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
    val expiring = remaining <= 5

    val captionColor = if (embedded) palette.sub else Color.White.copy(alpha = 0.72f)
    val codeColor = if (embedded) palette.brand else Color.White
    val trackColor = if (embedded) palette.brand.copy(alpha = 0.18f) else Color.White.copy(alpha = 0.18f)
    val ringColor = when {
        expiring -> palette.pending
        embedded -> palette.brand
        else -> palette.ring
    }
    val secondsColor = when {
        expiring -> palette.pending
        embedded -> palette.brand
        else -> Color.White
    }
    val shape = RoundedCornerShape(if (embedded) 16.dp else 22.dp)

    var cardModifier = Modifier.fillMaxWidth()
    if (!embedded) {
        cardModifier = cardModifier.dropShadow(
            shape,
            Shadow(radius = 16.dp, color = palette.heroStart.copy(alpha = 0.28f), offset = DpOffset(0.dp, 8.dp))
        )
    }
    cardModifier = cardModifier
        .clip(shape)
        .background(
            if (embedded) Brush.linearGradient(listOf(palette.tint.copy(alpha = 0.9f), palette.wash))
            else palette.heroGradient
        )
        .clickable(enabled = totp != null) { totp?.let { onCopy(it.digits) } }

    Box(modifier = cardModifier) {
        if (!embedded) {
            FingerprintRidges(
                color = Color.White.copy(alpha = 0.13f),
                modifier = Modifier
                    .matchParentSize()
                    .wrapContentSize(Alignment.TopEnd, unbounded = true)
                    .offset(x = 110.dp, y = (-120).dp)
                    .size(320.dp)
            )
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = if (embedded) 13.dp else 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(label, color = captionColor, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                Text(
                    text = totp?.formatted ?: "密钥无效",
                    color = codeColor,
                    fontFamily = FontFamily.Monospace,
                    fontSize = if (embedded) 28.sp else 32.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.5.sp
                )
            }
            Box(contentAlignment = Alignment.Center, modifier = Modifier.size(44.dp)) {
                Canvas(modifier = Modifier.fillMaxSize()) {
                    val inset = 1.6.dp.toPx()
                    val arcTopLeft = Offset(inset, inset)
                    val arcSize = Size(size.width - inset * 2f, size.height - inset * 2f)
                    drawArc(
                        color = trackColor,
                        startAngle = -90f,
                        sweepAngle = 360f,
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round)
                    )
                    drawArc(
                        color = ringColor,
                        startAngle = -90f,
                        sweepAngle = 360f * (remaining / 30f),
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round)
                    )
                }
                Text(
                    "${remaining}s",
                    color = secondsColor,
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
    val shape = RoundedCornerShape(22.dp)
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .shadow(4.dp, shape, clip = false, spotColor = palette.brandShadow)
            .clip(shape)
            .background(palette.heroGradient)
    ) {
        FingerprintRidges(
            color = Color.White.copy(alpha = 0.12f),
            rings = 10,
            modifier = Modifier
                .matchParentSize()
                .wrapContentSize(Alignment.TopEnd, unbounded = true)
                .offset(x = 120.dp, y = (-120).dp)
                .size(300.dp)
        )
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
                kfTr("auth.emergencyKitSub"),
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
                // Drive LEDs: white on the navy bays, as in the iOS NAS artwork.
                drawCircle(
                    color = Color.White,
                    radius = 2f,
                    center = Offset(w * 0.20f + i * (bayW + 3f) + bayW / 2f, h * 0.76f)
                )
            }
        }
    }
}

// MARK: - Floating Pill Bottom Navigation Bar (4 Tabs)

enum class AppTab(val label: String) {
    VAULT("保险库"),
    SYNC("同步"),
    AUTOFILL("自动填充"),
    SECURITY("身份安全");

    val icon: ImageVector
        get() = when (this) {
            VAULT -> KeyfoldIcons.Key
            SYNC -> KeyfoldIcons.SyncArrows
            AUTOFILL -> KeyfoldIcons.KeyViewfinder
            SECURITY -> KeyfoldIcons.LockShield
        }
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
            KeyfoldBrandIcon(width = 112.dp)
            Text("Keyfold 已锁定保护", color = palette.ink, fontSize = 18.sp, fontWeight = FontWeight.Bold)
            Text("切到后台后，保险库已自动锁定", color = palette.muted, fontSize = 13.sp)
        }
    }
}

/**
 * Covers the whole screen while a migration import has the vault to itself. Editing is refused
 * during an import, so everything that would be refused is put out of reach instead of failing
 * tap by tap. It is its own window, so it also lies over dialogs and sheets that are open.
 * Back and outside taps do nothing; locking stays possible and ends the import.
 */
@Composable
fun ImportInProgressOverlay(onLock: () -> Unit) {
    val palette = LocalIndigo.current
    androidx.compose.ui.window.Dialog(
        onDismissRequest = {},
        properties = androidx.compose.ui.window.DialogProperties(
            dismissOnBackPress = false,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false
        )
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(palette.bg),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                androidx.compose.material3.CircularProgressIndicator(color = palette.brand)
                Text(kfTr("migrate.committing"), color = palette.ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Text(kfTr("migrate.busy"), color = palette.muted, fontSize = 13.sp)
                androidx.compose.material3.TextButton(onClick = onLock) {
                    Text(kfTr("app.lock"), color = palette.brand, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
fun DesignToastBanner(message: String, modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = palette.brandShadow.copy(alpha = 0.94f),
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
