package app.keyfold.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Keyfold glyph set. Same drawings as Windows `icons.js` and the Chrome icon kit; the meaning of
 * each glyph follows the SF Symbol the iOS app uses in the same place.
 *
 * Rules (same as iOS):
 * - One color per icon; `Icon(tint = …)` colors the whole glyph.
 * - Outline by default. The `…Fill` variants are only for state (favorite, selected, verified)
 *   or for glyphs that sit on a solid fill (identity avatars, vault badges).
 * - Every glyph lives in a 24 × 24 viewport with a 3–21 live area (circle Ø17–18, square 16.5,
 *   landscape 18 × 13–15, portrait 14 × 18), so `size = tile × 0.54` gives the ≈ 0.45 × tile glyph
 *   used by [KeyfoldIconTile].
 */
object KeyfoldIcons {
    val Transfer by lazy {
        glyph(
            "Transfer",
            stroke("M4 8h15.5M16 4.5 19.5 8 16 11.5M20 16H4.5M8 12.5 4.5 16 8 19.5")
        )
    }

    val Appearance by lazy {
        glyph(
            "Appearance",
            stroke("M3.5 12a8.5 8.5 0 1 0 17 0a8.5 8.5 0 1 0 -17 0z"),
            fill("M12 3.5a8.5 8.5 0 0 0 0 17z")
        )
    }

    val Phone by lazy {
        glyph(
            "Phone",
            stroke("M9.25 2.75h5.5a2.75 2.75 0 0 1 2.75 2.75v13a2.75 2.75 0 0 1 -2.75 2.75h-5.5a2.75 2.75 0 0 1 -2.75 -2.75v-13a2.75 2.75 0 0 1 2.75 -2.75zM10.75 18h2.5")
        )
    }

    val Branch by lazy {
        glyph(
            "Branch",
            stroke("M12 20.5V15c0-3.25-5.5-4.5-5.5-10.5M12 15c0-3.25 5.5-4.5 5.5-10.5M3.75 7.25 6.5 4.5l2.75 2.75M14.75 7.25l2.75-2.75 2.75 2.75")
        )
    }

    val Privacy by lazy {
        glyph(
            "Privacy",
            stroke("M3.75 3.75l16.5 16.5M10.15 5.9c.6-.1 1.2-.15 1.85-.15 3.9 0 7.25 2.25 9.25 6.25-.55 1.1-1.25 2.1-2.05 2.95M6.65 7.15C5 8.25 3.7 9.9 2.75 12c2 4 5.35 6.25 9.25 6.25 1.65 0 3.15-.4 4.5-1.15M9.9 9.9a3 3 0 0 0 4.2 4.2")
        )
    }

    /** Vault tab / all items (SF `key`). */
    val Key: ImageVector by lazy {
        glyph(
            "Key",
            stroke("M3.65 15.75a4.6 4.6 0 1 0 9.2 0a4.6 4.6 0 1 0 -9.2 0zM11.5 12.5 19.5 4.5M16.75 7.25l2.75 2.75M13.75 10.25l2.25 2.25")
        )
    }

    /** API credential item kind (SF `key.horizontal`). */
    val KeyHorizontal: ImageVector by lazy {
        glyph(
            "KeyHorizontal",
            stroke("M3.4 12a4.1 4.1 0 1 0 8.2 0a4.1 4.1 0 1 0 -8.2 0zM11.6 12h8.9v3M17.25 12v2.25")
        )
    }

    /** Server item kind (SF `terminal`). */
    val Terminal: ImageVector by lazy {
        glyph(
            "Terminal",
            stroke("M5.75 4.5h12.5a2.75 2.75 0 0 1 2.75 2.75v9.5a2.75 2.75 0 0 1 -2.75 2.75h-12.5a2.75 2.75 0 0 1 -2.75 -2.75v-9.5a2.75 2.75 0 0 1 2.75 -2.75zM7.5 9.5 10.25 12 7.5 14.5M12.75 14.5h3.75")
        )
    }

    /** Database item kind (SF `cylinder.split.1x2`). */
    val Database: ImageVector by lazy {
        glyph(
            "Database",
            stroke("M5 6.25a7 2.75 0 1 0 14 0a7 2.75 0 1 0 -14 0zM5 6.25v11.5c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75V6.25M5 12c0 1.52 3.13 2.75 7 2.75s7-1.23 7-2.75")
        )
    }

    /** Secure note item kind, emergency kit (SF `doc.text`). */
    val DocText: ImageVector by lazy {
        glyph(
            "DocText",
            stroke("M13.75 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8.25zM13.75 3v3.75a1.5 1.5 0 0 0 1.5 1.5H19M8.75 12.75h6.5M8.75 16.25h4")
        )
    }

    /** NAS / self-hosted hub (SF `server.rack`). */
    val ServerRack: ImageVector by lazy {
        glyph(
            "ServerRack",
            stroke("M5.75 4h12.5a2.25 2.25 0 0 1 2.25 2.25v2.5a2.25 2.25 0 0 1 -2.25 2.25h-12.5a2.25 2.25 0 0 1 -2.25 -2.25v-2.5a2.25 2.25 0 0 1 2.25 -2.25zM5.75 13h12.5a2.25 2.25 0 0 1 2.25 2.25v2.5a2.25 2.25 0 0 1 -2.25 2.25h-12.5a2.25 2.25 0 0 1 -2.25 -2.25v-2.5a2.25 2.25 0 0 1 2.25 -2.25z"),
            fill("M6.1 7.5a1.15 1.15 0 1 0 2.3 0a1.15 1.15 0 1 0 -2.3 0z"),
            fill("M6.1 16.5a1.15 1.15 0 1 0 2.3 0a1.15 1.15 0 1 0 -2.3 0z"),
            stroke("M11 7.5h5.75M11 16.5h5.75")
        )
    }

    /** Corporate / SSO login (SF `briefcase`). */
    val Briefcase: ImageVector by lazy {
        glyph(
            "Briefcase",
            stroke("M5.75 7.25h12.5a2.75 2.75 0 0 1 2.75 2.75v7.5a2.75 2.75 0 0 1 -2.75 2.75h-12.5a2.75 2.75 0 0 1 -2.75 -2.75v-7.5a2.75 2.75 0 0 1 2.75 -2.75zM8.75 7.25v-1.5A1.75 1.75 0 0 1 10.5 4h3a1.75 1.75 0 0 1 1.75 1.75v1.5M3 13h18")
        )
    }

    /** Website without a usable initial, language (SF `globe`). */
    val Globe: ImageVector by lazy {
        glyph(
            "Globe",
            stroke("M3.25 12a8.75 8.75 0 1 0 17.5 0a8.75 8.75 0 1 0 -17.5 0zM8.4 12a3.6 8.75 0 1 0 7.2 0a3.6 8.75 0 1 0 -7.2 0zM3.25 12h17.5")
        )
    }

    /** Manage vaults (SF `square.stack`). */
    val SquareStack: ImageVector by lazy {
        glyph(
            "SquareStack",
            stroke("M12.9 3.7a2 2 0 0 0-1.8 0L4.2 7.15a.95.95 0 0 0 0 1.7l6.9 3.45a2 2 0 0 0 1.8 0l6.9-3.45a.95.95 0 0 0 0-1.7zM3.75 12.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7M3.75 16.25l7.35 3.7a2 2 0 0 0 1.8 0l7.35-3.7")
        )
    }

    /** Change master password (SF `lock.rotation`). */
    val LockRotation: ImageVector by lazy {
        glyph(
            "LockRotation",
            stroke("M18.76 7.27A8.25 8.25 0 1 1 11.28 3.78M8.89 1.98L11.28 3.78L9.23 5.98"),
            fill("M10.25 11.25h3.5a1.25 1.25 0 0 1 1.25 1.25v2.5a1.25 1.25 0 0 1 -1.25 1.25h-3.5a1.25 1.25 0 0 1 -1.25 -1.25v-2.5a1.25 1.25 0 0 1 1.25 -1.25z"),
            stroke("M10.25 11.25V10a1.75 1.75 0 0 1 3.5 0v1.25")
        )
    }

    /** Generate password / suggest passphrase (SF `dice`). */
    val Dice: ImageVector by lazy {
        glyph(
            "Dice",
            stroke("M7.5 3.75h9a3.75 3.75 0 0 1 3.75 3.75v9a3.75 3.75 0 0 1 -3.75 3.75h-9a3.75 3.75 0 0 1 -3.75 -3.75v-9a3.75 3.75 0 0 1 3.75 -3.75z"),
            fill("M7.15 8.4a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0 -2.5 0z"),
            fill("M14.35 8.4a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0 -2.5 0z"),
            fill("M10.75 12a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0 -2.5 0z"),
            fill("M7.15 15.6a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0 -2.5 0z"),
            fill("M14.35 15.6a1.25 1.25 0 1 0 2.5 0a1.25 1.25 0 1 0 -2.5 0z")
        )
    }

    /** Scan a QR code shown in a screen window (SF `qrcode.viewfinder`). */
    val QrViewfinder: ImageVector by lazy {
        glyph(
            "QrViewfinder",
            stroke("M3.5 8V6.25A2.75 2.75 0 0 1 6.25 3.5H8M16 3.5h1.75a2.75 2.75 0 0 1 2.75 2.75V8M20.5 16v1.75a2.75 2.75 0 0 1-2.75 2.75H16M8 20.5H6.25a2.75 2.75 0 0 1-2.75-2.75V16"),
            fill("M8.25 7.25h1.75a1 1 0 0 1 1 1v1.75a1 1 0 0 1 -1 1h-1.75a1 1 0 0 1 -1 -1v-1.75a1 1 0 0 1 1 -1z"),
            fill("M14 7.25h1.75a1 1 0 0 1 1 1v1.75a1 1 0 0 1 -1 1h-1.75a1 1 0 0 1 -1 -1v-1.75a1 1 0 0 1 1 -1z"),
            fill("M8.25 13h1.75a1 1 0 0 1 1 1v1.75a1 1 0 0 1 -1 1h-1.75a1 1 0 0 1 -1 -1v-1.75a1 1 0 0 1 1 -1z"),
            fill("M13.5 13h0.75a0.5 0.5 0 0 1 0.5 0.5v0.75a0.5 0.5 0 0 1 -0.5 0.5h-0.75a0.5 0.5 0 0 1 -0.5 -0.5v-0.75a0.5 0.5 0 0 1 0.5 -0.5z"),
            fill("M15.5 15h0.75a0.5 0.5 0 0 1 0.5 0.5v0.75a0.5 0.5 0 0 1 -0.5 0.5h-0.75a0.5 0.5 0 0 1 -0.5 -0.5v-0.75a0.5 0.5 0 0 1 0.5 -0.5z")
        )
    }

    /** Capture the screen to scan (SF `rectangle.dashed.badge.record`). */
    val ScreenRecord: ImageVector by lazy {
        glyph(
            "ScreenRecord",
            stroke("M3 9.5V7.75A2.75 2.75 0 0 1 5.75 5H7.5M11 5h2M16.5 5h1.75A2.75 2.75 0 0 1 21 7.75V9M3 13v1.5M3 18v.25A2.75 2.75 0 0 0 5.75 21H7.5M11 21h1"),
            fill("M14.75 18a3.25 3.25 0 1 0 6.5 0a3.25 3.25 0 1 0 -6.5 0z")
        )
    }

    /** LAN discovery (SF `dot.radiowaves.left.and.right`). */
    val Radiowaves: ImageVector by lazy {
        glyph(
            "Radiowaves",
            fill("M10.25 12a1.75 1.75 0 1 0 3.5 0a1.75 1.75 0 1 0 -3.5 0z"),
            stroke("M8.75 8.75a4.6 4.6 0 0 0 0 6.5M15.25 8.75a4.6 4.6 0 0 1 0 6.5M5.75 5.75a8.85 8.85 0 0 0 0 12.5M18.25 5.75a8.85 8.85 0 0 1 0 12.5")
        )
    }

    /** Encrypted-record notice, security tab (SF `lock.shield`). */
    val LockShield: ImageVector by lazy {
        glyph(
            "LockShield",
            stroke("M12 3 19.25 5.9v5.35c0 4.5-3 8.1-7.25 9.75-4.25-1.65-7.25-5.25-7.25-9.75V5.9z"),
            fill("M10.35 10.6a1.65 1.65 0 1 0 3.3 0a1.65 1.65 0 1 0 -3.3 0z"),
            stroke("M12 11.5v3.25")
        )
    }

    /** Scan with the camera (SF `camera.viewfinder`). */
    val CameraViewfinder: ImageVector by lazy {
        glyph(
            "CameraViewfinder",
            stroke("M3.5 8V6.25A2.75 2.75 0 0 1 6.25 3.5H8M16 3.5h1.75a2.75 2.75 0 0 1 2.75 2.75V8M20.5 16v1.75a2.75 2.75 0 0 1-2.75 2.75H16M8 20.5H6.25a2.75 2.75 0 0 1-2.75-2.75V16M8 9.75h1.5l1-1.5h3l1 1.5H16a1 1 0 0 1 1 1V15a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1v-4.25a1 1 0 0 1 1-1zM10.4 12.75a1.6 1.6 0 1 0 3.2 0a1.6 1.6 0 1 0 -3.2 0z")
        )
    }

    /** Read from the clipboard (SF `doc.on.clipboard`). */
    val Clipboard: ImageVector by lazy {
        glyph(
            "Clipboard",
            stroke("M8.75 4.75h-1.5A2.25 2.25 0 0 0 5 7v11.75A2.25 2.25 0 0 0 7.25 21h9.5A2.25 2.25 0 0 0 19 18.75V7a2.25 2.25 0 0 0-2.25-2.25h-1.5M10 3h4a1.25 1.25 0 0 1 1.25 1.25v1a1.25 1.25 0 0 1 -1.25 1.25h-4a1.25 1.25 0 0 1 -1.25 -1.25v-1a1.25 1.25 0 0 1 1.25 -1.25zM8.75 11.75h6.5M8.75 15.5h4")
        )
    }

    /** Pick a screenshot / photo (SF `photo`). */
    val Photo: ImageVector by lazy {
        glyph(
            "Photo",
            stroke("M5.75 4.5h12.5a2.75 2.75 0 0 1 2.75 2.75v9.5a2.75 2.75 0 0 1 -2.75 2.75h-12.5a2.75 2.75 0 0 1 -2.75 -2.75v-9.5a2.75 2.75 0 0 1 2.75 -2.75zM7 9.5a1.75 1.75 0 1 0 3.5 0a1.75 1.75 0 1 0 -3.5 0zM20.75 15.5l-4.4-4.15a1.25 1.25 0 0 0-1.7 0L6.75 19.25")
        )
    }

    /** Sync tab (SF `arrow.triangle.2.circlepath`). */
    val SyncArrows: ImageVector by lazy {
        glyph(
            "SyncArrows",
            stroke("M4 12A8 8 0 0 1 18.3 7.07M18.52 3.98L18.3 7.07L15.25 6.54M20 12A8 8 0 0 1 5.7 16.93M5.48 20.02L5.7 16.93L8.75 17.46")
        )
    }

    /** Autofill tab (SF `key.viewfinder`). */
    val KeyViewfinder: ImageVector by lazy {
        glyph(
            "KeyViewfinder",
            stroke("M3.5 8V6.25A2.75 2.75 0 0 1 6.25 3.5H8M16 3.5h1.75a2.75 2.75 0 0 1 2.75 2.75V8M20.5 16v1.75a2.75 2.75 0 0 1-2.75 2.75H16M8 20.5H6.25a2.75 2.75 0 0 1-2.75-2.75V16M6.5 12a2.25 2.25 0 1 0 4.5 0a2.25 2.25 0 1 0 -4.5 0zM11 12h5.5v2M14.25 12v1.5")
        )
    }

    /** Lock now (SF `lock`). */
    val Lock: ImageVector by lazy {
        glyph(
            "Lock",
            stroke("M7.5 10.5h9a2.75 2.75 0 0 1 2.75 2.75v4.75a2.75 2.75 0 0 1 -2.75 2.75h-9a2.75 2.75 0 0 1 -2.75 -2.75v-4.75a2.75 2.75 0 0 1 2.75 -2.75zM8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75")
        )
    }

    /** Not a favorite (SF `star`). */
    val Star: ImageVector by lazy {
        glyph(
            "Star",
            stroke("M12 3.75L14.51 9.39L20.65 10.04L16.07 14.17L17.35 20.21L12 17.13L6.65 20.21L7.93 14.17L3.35 10.04L9.49 9.39z")
        )
    }

    /** Favorite state (SF `star.fill`). */
    val StarFill: ImageVector by lazy {
        glyph(
            "StarFill",
            fill("M12 3.75L14.51 9.39L20.65 10.04L16.07 14.17L17.35 20.21L12 17.13L6.65 20.21L7.93 14.17L3.35 10.04L9.49 9.39z"),
            stroke("M12 3.75L14.51 9.39L20.65 10.04L16.07 14.17L17.35 20.21L12 17.13L6.65 20.21L7.93 14.17L3.35 10.04L9.49 9.39z")
        )
    }

    /** Identity / vault glyph (SF `person.fill`). */
    val PersonFill: ImageVector by lazy {
        glyph(
            "PersonFill",
            fill("M7.75 7.75a4.25 4.25 0 1 0 8.5 0a4.25 4.25 0 1 0 -8.5 0z"),
            fill("M4 19.75c0-3.9 3.6-6.75 8-6.75s8 2.85 8 6.75c0 .7-.55 1.25-1.25 1.25H5.25C4.55 21 4 20.45 4 19.75z")
        )
    }

    /** Identity / vault glyph (SF `briefcase.fill`). */
    val BriefcaseFill: ImageVector by lazy {
        glyph(
            "BriefcaseFill",
            stroke("M8.75 7v-1.25A1.75 1.75 0 0 1 10.5 4h3a1.75 1.75 0 0 1 1.75 1.75V7"),
            fill("M5.75 7h12.5A2.75 2.75 0 0 1 21 9.75V12H3V9.75A2.75 2.75 0 0 1 5.75 7zM3 13.75h18v3.5A2.75 2.75 0 0 1 18.25 20H5.75A2.75 2.75 0 0 1 3 17.25z")
        )
    }

    /** Identity / vault glyph (SF `house.fill`). */
    val HouseFill: ImageVector by lazy {
        glyph(
            "HouseFill",
            fill("M12 4.25 19.5 10.4V19.75H14.5V15.25H9.5V19.75H4.5V10.4z"),
            stroke("M12 4.25 19.5 10.4V19.75H14.5V15.25H9.5V19.75H4.5V10.4z")
        )
    }

    /** Identity / vault glyph, verified state (SF `checkmark.shield.fill`). */
    val CheckShieldFill: ImageVector by lazy {
        glyph(
            "CheckShieldFill",
            fillEvenOdd("M12 2.6 19.85 5.75v5.5c0 4.85-3.25 8.7-7.85 10.45-4.6-1.75-7.85-5.6-7.85-10.45v-5.5zM9.5 11.53 11.02 13.04 14.53 9.3A1 1 0 0 1 15.99 10.68L11.75 15.2a1 1 0 0 1-1.45.02L8.08 12.95A1 1 0 0 1 9.5 11.53z")
        )
    }

    /** Vault glyph (SF `lock.fill`). */
    val LockFill: ImageVector by lazy {
        glyph(
            "LockFill",
            fill("M7.5 10.5h9a2.75 2.75 0 0 1 2.75 2.75v4.75a2.75 2.75 0 0 1 -2.75 2.75h-9a2.75 2.75 0 0 1 -2.75 -2.75v-4.75a2.75 2.75 0 0 1 2.75 -2.75z"),
            stroke("M8.25 10.5V7.75a3.75 3.75 0 0 1 7.5 0v2.75")
        )
    }

    /** Vault glyph (SF `creditcard.fill`). */
    val CreditCardFill: ImageVector by lazy {
        glyph(
            "CreditCardFill",
            fillEvenOdd("M5.75 5h12.5A2.75 2.75 0 0 1 21 7.75V9H3V7.75A2.75 2.75 0 0 1 5.75 5zM3 11h18v5.25A2.75 2.75 0 0 1 18.25 19H5.75A2.75 2.75 0 0 1 3 16.25zM6.75 14.75a.75.75 0 0 0 0 1.5h3.5a.75.75 0 0 0 0-1.5z")
        )
    }

    /** Vault glyph (SF `folder.fill`). */
    val FolderFill: ImageVector by lazy {
        glyph(
            "FolderFill",
            fill("M3 7.25A2.25 2.25 0 0 1 5.25 5h3.5c.6 0 1.15.25 1.55.65L11.75 7.1h7A2.25 2.25 0 0 1 21 9.35v8.4A2.25 2.25 0 0 1 18.75 20H5.25A2.25 2.25 0 0 1 3 17.75z")
        )
    }

    /** Archive item / archived folder (SF `archivebox`). */
    val Archive: ImageVector by lazy {
        glyph(
            "Archive",
            stroke("M4.5 4h15a1.5 1.5 0 0 1 1.5 1.5v2a1.5 1.5 0 0 1 -1.5 1.5h-15a1.5 1.5 0 0 1 -1.5 -1.5v-2a1.5 1.5 0 0 1 1.5 -1.5zM4.75 9v8.5A2.5 2.5 0 0 0 7.25 20h9.5a2.5 2.5 0 0 0 2.5-2.5V9M10 12.75h4")
        )
    }

    /** Trash / delete item (SF `trash`). */
    val Trash: ImageVector by lazy {
        glyph(
            "Trash",
            stroke("M4 6.5h16M9.25 6.5V5a1.5 1.5 0 0 1 1.5-1.5h2.5a1.5 1.5 0 0 1 1.5 1.5v1.5M6 6.5l.85 12.1a2 2 0 0 0 2 1.9h6.3a2 2 0 0 0 2-1.9L18 6.5M10 10.5v6M14 10.5v6")
        )
    }

    /** Restore / unarchive item (SF `arrow.uturn.backward`). */
    val Restore: ImageVector by lazy {
        glyph(
            "Restore",
            stroke("M4.27 14.07A8 8 0 1 0 9.93 4.27M12.6 5.63L9.93 4.27L11.56 1.76")
        )
    }

    /** Back. */
    val ChevronLeft: ImageVector by lazy {
        glyph(
            "ChevronLeft",
            stroke("M15 5.75 8.75 12 15 18.25")
        )
    }

    /** Opens the next level. */
    val ChevronRight: ImageVector by lazy {
        glyph(
            "ChevronRight",
            stroke("M9 5.75 15.25 12 9 18.25")
        )
    }

    /** Opens a menu. */
    val ChevronDown: ImageVector by lazy {
        glyph(
            "ChevronDown",
            stroke("M5.75 9 12 15.25 18.25 9")
        )
    }

    /** Selected / done. */
    val Check: ImageVector by lazy {
        glyph(
            "Check",
            stroke("M5 12.5l4.5 4.5L19 7.5")
        )
    }

    /** Verified value. */
    val CheckCircle: ImageVector by lazy {
        glyph(
            "CheckCircle",
            stroke("M3.25 12a8.75 8.75 0 1 0 17.5 0a8.75 8.75 0 1 0 -17.5 0zM8.25 12.25 10.9 14.9l5-5.4")
        )
    }

    /** Add. */
    val Plus: ImageVector by lazy {
        glyph(
            "Plus",
            stroke("M12 5v14M5 12h14")
        )
    }

    /** Search field. */
    val Search: ImageVector by lazy {
        glyph(
            "Search",
            stroke("M4 10.75a6.75 6.75 0 1 0 13.5 0a6.75 6.75 0 1 0 -13.5 0zM15.65 15.65 20.5 20.5")
        )
    }

    /** Settings (SF `gearshape`). */
    val Gear: ImageVector by lazy {
        glyph(
            "Gear",
            stroke("M9.84 5.34L10.31 2.65A9.5 9.5 0 0 1 13.69 2.65L14.16 5.34A7 7 0 0 1 16.68 6.8L19.25 5.86A9.5 9.5 0 0 1 20.94 8.79L18.85 10.55A7 7 0 0 1 18.85 13.45L20.94 15.21A9.5 9.5 0 0 1 19.25 18.14L16.68 17.2A7 7 0 0 1 14.16 18.66L13.69 21.35A9.5 9.5 0 0 1 10.31 21.35L9.84 18.66A7 7 0 0 1 7.32 17.2L4.75 18.14A9.5 9.5 0 0 1 3.06 15.21L5.15 13.45A7 7 0 0 1 5.15 10.55L3.06 8.79A9.5 9.5 0 0 1 4.75 5.86L7.32 6.8A7 7 0 0 1 9.84 5.34zM9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0z")
        )
    }

    /** Edit (SF `pencil`). */
    val Pencil: ImageVector by lazy {
        glyph(
            "Pencil",
            stroke("M4.5 19.5l.85-3.85L15.6 5.4a2.05 2.05 0 0 1 2.9 0l.1.1a2.05 2.05 0 0 1 0 2.9L8.35 18.65zM13.75 7.25l3 3")
        )
    }

    /** Warning (SF `exclamationmark.triangle`). */
    val Warning: ImageVector by lazy {
        glyph(
            "Warning",
            stroke("M10.27 4.75a2 2 0 0 1 3.46 0l7 12.25A2 2 0 0 1 19 20H5a2 2 0 0 1-1.73-3zM12 9.25v4.25"),
            fill("M10.9 16.6a1.1 1.1 0 1 0 2.2 0a1.1 1.1 0 1 0 -2.2 0z")
        )
    }

    /** Recently Deleted: counts down to permanent removal (SF `hourglass`). */
    val Hourglass: ImageVector by lazy {
        glyph(
            "Hourglass",
            stroke("M6.25 3.5h11.5M6.25 20.5h11.5M7.75 3.5v2.4c0 2.3 1.6 4.2 4.25 6.1 2.65-1.9 4.25-3.8 4.25-6.1V3.5M7.75 20.5v-2.4c0-2.3 1.6-4.2 4.25-6.1 2.65 1.9 4.25 3.8 4.25 6.1v2.4"),
            fill("M9.5 18.75c.45-1.2 1.3-2.05 2.5-2.85 1.2.8 2.05 1.65 2.5 2.85z")
        )
    }
}

private const val GLYPH_STROKE = 1.75f

private class GlyphPart(val pathData: String, val filled: Boolean, val evenOdd: Boolean = false)

private fun stroke(pathData: String) = GlyphPart(pathData, filled = false)
private fun fill(pathData: String) = GlyphPart(pathData, filled = true)
private fun fillEvenOdd(pathData: String) = GlyphPart(pathData, filled = true, evenOdd = true)

private fun glyph(name: String, vararg parts: GlyphPart): ImageVector {
    val builder = ImageVector.Builder(
        name = "Keyfold.$name",
        defaultWidth = 24.dp,
        defaultHeight = 24.dp,
        viewportWidth = 24f,
        viewportHeight = 24f
    )
    for (part in parts) {
        val nodes = addPathNodes(part.pathData)
        if (part.filled) {
            builder.addPath(
                pathData = nodes,
                pathFillType = if (part.evenOdd) PathFillType.EvenOdd else PathFillType.NonZero,
                fill = SolidColor(Color.Black)
            )
        } else {
            builder.addPath(
                pathData = nodes,
                fill = null,
                stroke = SolidColor(Color.Black),
                strokeLineWidth = GLYPH_STROKE,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            )
        }
    }
    return builder.build()
}

/**
 * Rounded-square tile at the start of settings, sync and info rows (iOS `KeyfoldIconTile`).
 * Corner radius = 0.295 × size, the same ratio as [PlatformLogoBadge], so every row lines up.
 */
@Composable
fun KeyfoldIconTile(
    icon: ImageVector,
    size: Dp = 34.dp,
    tone: CalloutTone = CalloutTone.BRAND,
    modifier: Modifier = Modifier
) {
    val palette = LocalIndigo.current
    val (background, foreground) = tone.tileColors(palette)
    Box(
        modifier = modifier
            .size(size)
            .background(background, RoundedCornerShape(size * 0.295f))
            .clearAndSetSemantics { },
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = foreground,
            modifier = Modifier.size(size * 0.54f)
        )
    }
}

private fun CalloutTone.tileColors(palette: Indigo21Palette): Pair<Color, Color> = when (this) {
    CalloutTone.BRAND -> palette.tint to palette.brand
    CalloutTone.OK -> palette.okBg to palette.ok
    CalloutTone.PENDING -> palette.pendingBg to palette.pending
    CalloutTone.DANGER -> palette.dangerBg to palette.danger
    CalloutTone.NEUTRAL -> palette.tray to palette.sub
}
