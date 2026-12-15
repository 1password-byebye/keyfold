package app.keyfold.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.dropShadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.shadow.Shadow
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp
import app.keyfold.android.core.VaultItemKind

// MARK: - Emblem model (pure Kotlin, covered by PlatformEmblemsTest)

/** What an item row shows at its leading edge. Mirrors iOS `PlatformLogoView.Emblem`. */
sealed interface PlatformEmblem {
    data class Brand(val mark: BrandMark) : PlatformEmblem
    data object Microsoft : PlatformEmblem
    data class Symbol(val symbol: EmblemSymbol) : PlatformEmblem
    data class Monogram(val initial: String, val tone: MonogramTone) : PlatformEmblem
}

/** Outline glyphs drawn on a tint tile. */
enum class EmblemSymbol { KEY, TERMINAL, DATABASE, NOTE, SERVER_RACK, BRIEFCASE, GLOBE }

/**
 * Six muted tones for initial-letter tiles. The order is part of the cross-platform contract:
 * iOS, Android, Windows and the browser extension all index this list with the same hash.
 */
enum class MonogramTone { COBALT, TEAL, VIOLET, AMBER, ROSE, SLATE }

/**
 * Single-color platform marks. Path data: Simple Icons (https://simpleicons.org, CC0-1.0),
 * 24 × 24 viewBox, nonzero fill. Trademarks belong to their respective owners.
 */
enum class BrandMark(internal val pathData: String) {
    GITHUB("M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"),
    GOOGLE("M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z"),
    APPLE("M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701"),
    FIGMA("M15.852 8.981h-4.588V0h4.588c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.491-4.49 4.491zM12.735 7.51h3.117c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-3.117V7.51zm0 1.471H8.148c-2.476 0-4.49-2.014-4.49-4.49S5.672 0 8.148 0h4.588v8.981zm-4.587-7.51c-1.665 0-3.019 1.355-3.019 3.019s1.354 3.02 3.019 3.02h3.117V1.471H8.148zm4.587 15.019H8.148c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h4.588v8.98zM8.148 8.981c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h3.117V8.981H8.148zM8.172 24c-2.489 0-4.515-2.014-4.515-4.49s2.014-4.49 4.49-4.49h4.588v4.441c0 2.503-2.047 4.539-4.563 4.539zm-.024-7.51a3.023 3.023 0 0 0-3.019 3.019c0 1.665 1.365 3.019 3.044 3.019 1.705 0 3.093-1.376 3.093-3.068v-2.97H8.148zm7.704 0h-.098c-2.476 0-4.49-2.014-4.49-4.49s2.014-4.49 4.49-4.49h.098c2.476 0 4.49 2.014 4.49 4.49s-2.014 4.49-4.49 4.49zm-.097-7.509c-1.665 0-3.019 1.355-3.019 3.019s1.355 3.019 3.019 3.019h.098c1.665 0 3.019-1.355 3.019-3.019s-1.355-3.019-3.019-3.019h-.098z"),
    DROPBOX("M6 1.807L0 5.629l6 3.822 6.001-3.822L6 1.807zM18 1.807l-6 3.822 6 3.822 6-3.822-6-3.822zM0 13.274l6 3.822 6.001-3.822L6 9.452l-6 3.822zM18 9.452l-6 3.822 6 3.822 6-3.822-6-3.822zM6 18.371l6.001 3.822 6-3.822-6-3.822L6 18.371z"),
    NOTION("M4.459 4.208c.746.606 1.026.56 2.428.466l13.215-.793c.28 0 .047-.28-.046-.326L17.86 1.968c-.42-.326-.981-.7-2.055-.607L3.01 2.295c-.466.046-.56.28-.374.466zm.793 3.08v13.904c0 .747.373 1.027 1.214.98l14.523-.84c.841-.046.935-.56.935-1.167V6.354c0-.606-.233-.933-.748-.887l-15.177.887c-.56.047-.747.327-.747.933zm14.337.745c.093.42 0 .84-.42.888l-.7.14v10.264c-.608.327-1.168.514-1.635.514-.748 0-.935-.234-1.495-.933l-4.577-7.186v6.952L12.21 19s0 .84-1.168.84l-3.222.186c-.093-.186 0-.653.327-.746l.84-.233V9.854L7.822 9.76c-.094-.42.14-1.026.793-1.073l3.456-.233 4.764 7.279v-6.44l-1.215-.139c-.093-.514.28-.887.747-.933zM1.936 1.035l13.31-.98c1.634-.14 2.055-.047 3.082.7l4.249 2.986c.7.513.934.653.934 1.213v16.378c0 1.026-.373 1.634-1.68 1.726l-15.458.934c-.98.047-1.448-.093-1.962-.747l-3.129-4.06c-.56-.747-.793-1.306-.793-1.96V2.667c0-.839.374-1.54 1.447-1.632z"),
    CLOUDFLARE("M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727");

    companion object {
        fun matchesHost(host: String, vararg targets: String): Boolean =
            targets.any { t -> host == t || host.endsWith(".$t") }

        /** `domain` must already be lowercased. */
        fun match(domain: String): BrandMark? = when {
            matchesHost(domain, "github.com") -> GITHUB
            matchesHost(domain, "google.com", "gmail.com") -> GOOGLE
            matchesHost(domain, "apple.com", "icloud.com", "me.com") -> APPLE
            matchesHost(domain, "figma.com") -> FIGMA
            matchesHost(domain, "dropbox.com") -> DROPBOX
            matchesHost(domain, "notion.so", "notion.com") -> NOTION
            matchesHost(domain, "cloudflare.com") -> CLOUDFLARE
            else -> null
        }
    }
}

object PlatformEmblems {
    fun resolve(domain: String, title: String, itemKind: VaultItemKind): PlatformEmblem =
        resolve(if (domain.isBlank()) emptyList() else listOf(domain), title, itemKind)

    fun resolve(domains: List<String>, title: String, itemKind: VaultItemKind): PlatformEmblem {
        val cleaned = domains.map { it.trim().lowercase() }.filter { it.isNotEmpty() }
        val primary = cleaned.firstOrNull() ?: ""
        return when (itemKind) {
            VaultItemKind.API_CREDENTIAL -> PlatformEmblem.Symbol(EmblemSymbol.KEY)
            VaultItemKind.SERVER -> PlatformEmblem.Symbol(EmblemSymbol.TERMINAL)
            VaultItemKind.DATABASE -> PlatformEmblem.Symbol(EmblemSymbol.DATABASE)
            VaultItemKind.SECURE_NOTE -> PlatformEmblem.Symbol(EmblemSymbol.NOTE)
            VaultItemKind.LOGIN -> {
                for (d in cleaned) {
                    BrandMark.match(d)?.let { return PlatformEmblem.Brand(it) }
                    if (BrandMark.matchesHost(d, "microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com")) {
                        return PlatformEmblem.Microsoft
                    }
                }
                when {
                    cleaned.any {
                        it.startsWith("nas.") || it.endsWith(".arpa") ||
                            BrandMark.matchesHost(it, "synology.com", "synology.me", "quickconnect.to")
                    } -> PlatformEmblem.Symbol(EmblemSymbol.SERVER_RACK)
                    cleaned.any {
                        it.startsWith("corp.") || it.startsWith("sso.") || it.endsWith(".internal")
                    } -> PlatformEmblem.Symbol(EmblemSymbol.BRIEFCASE)
                    else -> {
                        val seed = title.ifEmpty { primary }
                        val letter = initial(seed)
                        if (letter == null) PlatformEmblem.Symbol(EmblemSymbol.GLOBE)
                        else PlatformEmblem.Monogram(letter, monogramTone(seed))
                    }
                }
            }
        }
    }

    /**
     * Stable across launches and platforms: h = 7; for each code point c of seed.lowercase():
     * h = (h × 31 + c) mod 2³²; tone = tones[h mod 6].
     */
    fun monogramTone(seed: String): MonogramTone = MonogramTone.entries[(monogramHash(seed) % 6u).toInt()]

    fun monogramHash(seed: String): UInt {
        var h = 7u
        val lower = seed.lowercase()
        var i = 0
        while (i < lower.length) {
            val cp = lower.codePointAt(i)
            h = h * 31u + cp.toUInt()
            i += Character.charCount(cp)
        }
        return h
    }

    /** First letter or digit after trimming; Latin uppercased, CJK kept as-is. */
    fun initial(text: String): String? {
        val trimmed = text.trim()
        var i = 0
        while (i < trimmed.length) {
            val cp = trimmed.codePointAt(i)
            val next = i + Character.charCount(cp)
            if (Character.isLetter(cp) || isNumber(cp)) {
                // Keep combining marks that belong to the same visible character (e.g. "é" written as e + ◌́).
                var end = next
                while (end < trimmed.length && isCombiningMark(trimmed.codePointAt(end))) {
                    end += Character.charCount(trimmed.codePointAt(end))
                }
                return trimmed.substring(i, end).uppercase()
            }
            i = next
        }
        return null
    }

    private fun isNumber(cp: Int): Boolean = when (Character.getType(cp).toByte()) {
        Character.DECIMAL_DIGIT_NUMBER, Character.LETTER_NUMBER, Character.OTHER_NUMBER -> true
        else -> false
    }

    private fun isCombiningMark(cp: Int): Boolean = when (Character.getType(cp).toByte()) {
        Character.NON_SPACING_MARK, Character.ENCLOSING_MARK, Character.COMBINING_SPACING_MARK -> true
        else -> false
    }
}

// MARK: - Colors

/** Background and foreground for a monogram tone; every pair keeps ≥ 5:1 contrast. */
fun MonogramTone.colors(palette: Indigo21Palette): Pair<Color, Color> {
    val dark = palette.isDark
    return when (this) {
        MonogramTone.COBALT -> palette.tint to palette.brand
        MonogramTone.TEAL -> if (dark) Color(0xFF0D2B28) to Color(0xFF5ED3C3) else Color(0xFFDCF3EF) to Color(0xFF0B6E63)
        MonogramTone.VIOLET -> if (dark) Color(0xFF221A42) to Color(0xFFB7A4FF) else Color(0xFFEEE9FD) to Color(0xFF5A3FC0)
        MonogramTone.AMBER -> if (dark) Color(0xFF33240C) to Color(0xFFFFC266) else Color(0xFFFCEFD9) to Color(0xFF8A5300)
        MonogramTone.ROSE -> if (dark) Color(0xFF3A1620) to Color(0xFFFF8FA2) else Color(0xFFFDE7EB) to Color(0xFFB0213D)
        MonogramTone.SLATE -> palette.tray to palette.sub
    }
}

/** Brand hue where it reads on both tiles; near-black marks follow the ink color instead. */
fun BrandMark.color(palette: Indigo21Palette): Color = when (this) {
    BrandMark.GITHUB, BrandMark.APPLE, BrandMark.NOTION -> palette.ink
    BrandMark.GOOGLE -> Color(0xFF4285F4)
    BrandMark.FIGMA -> Color(0xFFF24E1E)
    BrandMark.DROPBOX -> if (palette.isDark) Color(0xFF3D86FF) else Color(0xFF0061FF)
    BrandMark.CLOUDFLARE -> Color(0xFFF38020)
}

fun EmblemSymbol.icon(): ImageVector = when (this) {
    EmblemSymbol.KEY -> KeyfoldIcons.KeyHorizontal
    EmblemSymbol.TERMINAL -> KeyfoldIcons.Terminal
    EmblemSymbol.DATABASE -> KeyfoldIcons.Database
    EmblemSymbol.NOTE -> KeyfoldIcons.DocText
    EmblemSymbol.SERVER_RACK -> KeyfoldIcons.ServerRack
    EmblemSymbol.BRIEFCASE -> KeyfoldIcons.Briefcase
    EmblemSymbol.GLOBE -> KeyfoldIcons.Globe
}

private val brandVectors = HashMap<BrandMark, ImageVector>()

private fun BrandMark.vector(): ImageVector = brandVectors.getOrPut(this) {
    ImageVector.Builder(
        name = "Brand.$name",
        defaultWidth = 24.dp,
        defaultHeight = 24.dp,
        viewportWidth = 24f,
        viewportHeight = 24f
    ).addPath(pathData = addPathNodes(pathData), fill = SolidColor(Color.Black)).build()
}

// MARK: - Item emblem

/**
 * Item emblem for lists, favorites and detail headers. Never fetches remote favicons.
 * - Known platforms: the platform's own mark in one color on a neutral `logoTile`.
 * - Other websites: an initial-letter tile whose tone is derived from the title, so it stays stable.
 * - Developer items: a tint tile with an outline glyph, so the type reads at a glance.
 */
@Composable
fun PlatformLogoBadge(
    domain: String,
    title: String,
    size: Dp = 44.dp,
    itemKind: VaultItemKind = VaultItemKind.LOGIN,
    domains: List<String>? = null
) {
    val palette = LocalIndigo.current
    val resolvedDomains = remember(domain, domains) {
        domains ?: if (domain.isBlank()) emptyList() else listOf(domain)
    }
    val emblem = remember(resolvedDomains, title, itemKind) { PlatformEmblems.resolve(resolvedDomains, title, itemKind) }
    val shape = RoundedCornerShape(size * 0.295f)
    val onLogoTile = emblem is PlatformEmblem.Brand || emblem is PlatformEmblem.Microsoft
    val background = when (emblem) {
        is PlatformEmblem.Brand, PlatformEmblem.Microsoft -> palette.logoTile
        is PlatformEmblem.Symbol -> palette.tint
        is PlatformEmblem.Monogram -> emblem.tone.colors(palette).first
    }

    var modifier = Modifier.size(size)
    if (size >= 60.dp) {
        modifier = modifier.dropShadow(
            shape,
            Shadow(radius = 12.dp, color = palette.brandShadow.copy(alpha = 0.08f), offset = DpOffset(0.dp, 4.dp))
        )
    }
    modifier = modifier.background(background, shape)
    if (onLogoTile) modifier = modifier.border(0.75.dp, palette.line, shape)

    Box(modifier = modifier.clearAndSetSemantics { }, contentAlignment = Alignment.Center) {
        when (emblem) {
            is PlatformEmblem.Brand -> Icon(
                imageVector = emblem.mark.vector(),
                contentDescription = null,
                tint = emblem.mark.color(palette),
                modifier = Modifier.size(size * 0.54f)
            )

            PlatformEmblem.Microsoft -> {
                val ink = palette.ink.copy(alpha = 0.86f)
                val gapDp = maxOf(1.5.dp, size * 0.035f)
                Canvas(modifier = Modifier.size(size * 0.46f)) {
                    val gap = gapDp.toPx()
                    val cell = (this.size.width - gap) / 2f
                    for (row in 0..1) for (col in 0..1) {
                        drawRect(ink, Offset(col * (cell + gap), row * (cell + gap)), Size(cell, cell))
                    }
                }
            }

            is PlatformEmblem.Symbol -> Icon(
                imageVector = emblem.symbol.icon(),
                contentDescription = null,
                tint = palette.brand,
                // Glyphs fill ~20/24 of their box, so 0.5 × size draws the 0.42 × size glyph from the spec.
                modifier = Modifier.size(size * 0.5f)
            )

            is PlatformEmblem.Monogram -> {
                val fontSize = with(LocalDensity.current) { (size * 0.44f).toSp() }
                Text(
                    text = emblem.initial,
                    color = emblem.tone.colors(palette).second,
                    maxLines = 1,
                    softWrap = false,
                    style = TextStyle(
                        fontSize = fontSize,
                        lineHeight = fontSize,
                        fontWeight = FontWeight.SemiBold,
                        platformStyle = PlatformTextStyle(includeFontPadding = false),
                        lineHeightStyle = LineHeightStyle(
                            alignment = LineHeightStyle.Alignment.Center,
                            trim = LineHeightStyle.Trim.Both
                        )
                    )
                )
            }
        }
    }
}
