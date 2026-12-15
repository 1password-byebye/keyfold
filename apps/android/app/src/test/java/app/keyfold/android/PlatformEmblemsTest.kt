package app.keyfold.android

import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.ui.BrandMark
import app.keyfold.android.ui.EmblemSymbol
import app.keyfold.android.ui.MonogramTone
import app.keyfold.android.ui.PlatformEmblem
import app.keyfold.android.ui.PlatformEmblems
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Monogram hash, initials and emblem resolution must match the iOS implementation (design spec §4). */
class PlatformEmblemsTest {
    @Test fun monogramToneMatchesSpecSanityValues() {
        val expected = linkedMapOf(
            "Stripe" to MonogramTone.VIOLET,
            "哔哩哔哩" to MonogramTone.AMBER,
            "Linear" to MonogramTone.ROSE,
            "12306" to MonogramTone.TEAL,
            "招商银行" to MonogramTone.VIOLET,
            "知乎" to MonogramTone.ROSE,
            "淘宝" to MonogramTone.ROSE,
            "Vercel" to MonogramTone.ROSE
        )
        expected.forEach { (seed, tone) ->
            assertEquals("tone for $seed", tone, PlatformEmblems.monogramTone(seed))
        }
    }

    @Test fun monogramHashIsCaseInsensitiveAndUInt32() {
        assertEquals(7u, PlatformEmblems.monogramHash(""))
        assertEquals(7u * 31u + 'a'.code.toUInt(), PlatformEmblems.monogramHash("A"))
        assertEquals(PlatformEmblems.monogramHash("stripe"), PlatformEmblems.monogramHash("STRIPE"))
        // Supplementary-plane characters hash by code point, not by UTF-16 unit.
        assertEquals(7u * 31u + 0x20BB7u, PlatformEmblems.monogramHash("𠮷"))
    }

    @Test fun initialExtraction() {
        assertEquals("S", PlatformEmblems.initial("Stripe"))
        assertEquals("S", PlatformEmblems.initial("stripe"))
        assertEquals("知", PlatformEmblems.initial("  知乎"))
        assertEquals("1", PlatformEmblems.initial("12306"))
        assertEquals("G", PlatformEmblems.initial("-github"))
        // A combining accent stays attached to its base letter.
        assertEquals("É", PlatformEmblems.initial("étude"))
        assertNull(PlatformEmblems.initial("@#$"))
        assertNull(PlatformEmblems.initial("   "))
    }

    @Test fun resolveEmblems() {
        fun login(domain: String, title: String = "") = PlatformEmblems.resolve(domain, title, VaultItemKind.LOGIN)

        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.KEY), PlatformEmblems.resolve("api.stripe.com", "Stripe", VaultItemKind.API_CREDENTIAL))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.TERMINAL), PlatformEmblems.resolve("10.0.0.2", "prod", VaultItemKind.SERVER))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.DATABASE), PlatformEmblems.resolve("db.local", "pg", VaultItemKind.DATABASE))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.NOTE), PlatformEmblems.resolve("", "Wi-Fi", VaultItemKind.SECURE_NOTE))

        assertEquals(PlatformEmblem.Brand(BrandMark.GITHUB), login("github.com", "GitHub"))
        assertEquals(PlatformEmblem.Brand(BrandMark.GOOGLE), login("mail.Gmail.com"))
        assertEquals(PlatformEmblem.Brand(BrandMark.APPLE), login("icloud.com"))
        assertEquals(PlatformEmblem.Brand(BrandMark.NOTION), login("www.notion.com"))
        assertEquals(PlatformEmblem.Microsoft, login("outlook.live.com"))
        assertEquals(PlatformEmblem.Microsoft, login("office.com"))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.SERVER_RACK), login("nas.home.arpa"))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.BRIEFCASE), login("sso.corp.example"))

        assertEquals(PlatformEmblem.Monogram("哔", MonogramTone.AMBER), login("bilibili.com", "哔哩哔哩"))
        // Empty title falls back to the domain as the seed.
        assertEquals(PlatformEmblem.Monogram("V", PlatformEmblems.monogramTone("vercel.com")), login("vercel.com"))
        assertEquals(PlatformEmblem.Symbol(EmblemSymbol.GLOBE), login("", "!!!"))
    }
}
