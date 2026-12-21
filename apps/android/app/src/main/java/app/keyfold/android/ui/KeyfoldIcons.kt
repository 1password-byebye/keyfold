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
 * Keyfold glyph set, drawn to match the SF Symbols used by the iOS app.
 *
 * Rules (same as iOS):
 * - One color per icon; `Icon(tint = …)` colors the whole glyph.
 * - Outline by default. The `…Fill` variants are only for state (favorite, selected, verified)
 *   or for glyphs that sit on a solid fill (identity avatars, vault badges).
 * - Every glyph lives in a 24 × 24 viewport and fills roughly 18–20 units of it, so
 *   `size = tile × 0.54` gives the ≈ 0.45 × tile glyph used by [KeyfoldIconTile].
 */
object KeyfoldIcons {
    val Transfer by lazy { glyph("Transfer", stroke("M3 7h18l-4-4M21 17H3l4 4")) }
    val Appearance by lazy {
        glyph("Appearance", stroke("M12 3a9 9 0 1 1 0 18a9 9 0 1 1 0-18z"), fill("M12 3a9 9 0 0 0 0 18z"))
    }
    val Phone by lazy { glyph("Phone", stroke("M9 2.5h6a3 3 0 0 1 3 3v13a3 3 0 0 1-3 3H9a3 3 0 0 1-3-3v-13a3 3 0 0 1 3-3zM10.5 18.5h3")) }
    val Branch by lazy { glyph("Branch", stroke("M8 21V4M4.5 7.5 8 4l3.5 3.5M8 15.5c0-4.7 3-8.5 8.5-8.5M13.5 4l3 3-3 3")) }
    val Privacy by lazy {
        glyph("Privacy", stroke("M3 3l18 18M10 5.5q7-1.5 12 6.5-1.3 2-3.4 3.9M6.25 6.9A21 21 0 0 0 2 12q6.5 10.2 15 5.3M9.8 9.8a3.11 3.11 0 0 0 4.4 4.4"))
    }

    /** Vault tab / all items (SF `key`). */
    val Key: ImageVector by lazy {
        glyph(
            "Key",
            stroke("M12 3.25a4 4 0 1 0 0 8a4 4 0 1 0 0-8z"),
            stroke("M12 11.25v9.5M12 15.25h2.75M12 18.25h2.25"),
            fill("M12 5.6a1.15 1.15 0 1 0 0 2.3a1.15 1.15 0 1 0 0-2.3z")
        )
    }

    /** API credential item kind (SF `key.horizontal`). */
    val KeyHorizontal: ImageVector by lazy {
        glyph(
            "KeyHorizontal",
            stroke("M3.25 12a4 4 0 1 0 8 0a4 4 0 1 0-8 0z"),
            stroke("M11.25 12h9.5M16.5 12v2.75M19.5 12v2.25"),
            fill("M5.6 12a1.15 1.15 0 1 0 2.3 0a1.15 1.15 0 1 0-2.3 0z")
        )
    }

    /** Server item kind (SF `terminal`). */
    val Terminal: ImageVector by lazy {
        glyph(
            "Terminal",
            stroke("M6 4.5h12a3 3 0 0 1 3 3v9a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3v-9a3 3 0 0 1 3-3z"),
            stroke("M7.25 9.25l2.75 2.5l-2.75 2.5M12.5 14.5h4.25")
        )
    }

    /** Database item kind (SF `cylinder.split.1x2`). */
    val Database: ImageVector by lazy {
        glyph(
            "Database",
            stroke("M5 6.25a7 2.75 0 1 0 14 0a7 2.75 0 1 0-14 0z"),
            stroke("M5 6.25v11.5a7 2.75 0 0 0 14 0V6.25"),
            stroke("M5 12a7 2.75 0 0 0 14 0")
        )
    }

    /** Secure note item kind, emergency kit (SF `doc.text`). */
    val DocText: ImageVector by lazy {
        glyph(
            "DocText",
            stroke("M14 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8z"),
            stroke("M14 3v3.5A1.5 1.5 0 0 0 15.5 8H19"),
            stroke("M8.75 12.25h6.5M8.75 15.75h6.5M8.75 8.75h2.5")
        )
    }

    /** NAS / self-hosted hub (SF `server.rack`). */
    val ServerRack: ImageVector by lazy {
        glyph(
            "ServerRack",
            stroke("M5.5 3.75h13a2.5 2.5 0 0 1 2.5 2.5v2a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 8.25v-2a2.5 2.5 0 0 1 2.5-2.5z"),
            stroke("M5.5 13.25h13a2.5 2.5 0 0 1 2.5 2.5v2a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.75v-2a2.5 2.5 0 0 1 2.5-2.5z"),
            fill("M6 7.25a1.1 1.1 0 1 0 2.2 0a1.1 1.1 0 1 0-2.2 0zM6 16.75a1.1 1.1 0 1 0 2.2 0a1.1 1.1 0 1 0-2.2 0z"),
            stroke("M11.5 7.25h5.75M11.5 16.75h5.75")
        )
    }

    /** Corporate / SSO login (SF `briefcase`). */
    val Briefcase: ImageVector by lazy {
        glyph(
            "Briefcase",
            stroke("M5 7.5h14a2 2 0 0 1 2 2v8.5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9.5a2 2 0 0 1 2-2z"),
            stroke("M9 7.5V6a1.5 1.5 0 0 1 1.5-1.5h3A1.5 1.5 0 0 1 15 6v1.5"),
            stroke("M3 12.75h18")
        )
    }

    /** Website without a usable initial, language (SF `globe`). */
    val Globe: ImageVector by lazy {
        glyph(
            "Globe",
            stroke("M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0z"),
            stroke("M8.25 12a3.75 9 0 1 0 7.5 0a3.75 9 0 1 0-7.5 0z"),
            stroke("M3 12h18M4.75 7.5h14.5M4.75 16.5h14.5")
        )
    }

    /** Manage vaults (SF `square.stack`). */
    val SquareStack: ImageVector by lazy {
        glyph(
            "SquareStack",
            stroke("M7 9h10a2.25 2.25 0 0 1 2.25 2.25v7.5A2.25 2.25 0 0 1 17 21H7a2.25 2.25 0 0 1-2.25-2.25v-7.5A2.25 2.25 0 0 1 7 9z"),
            stroke("M6.75 6h10.5M8.75 3h6.5")
        )
    }

    /** Change master password (SF `lock.rotation`). */
    val LockRotation: ImageVector by lazy {
        glyph(
            "LockRotation",
            stroke("M20.5 12A8.5 8.5 0 1 1 18.6 6.6"),
            stroke("M19.1 3.1v3.6h-3.6"),
            fill("M9.6 11.25h4.8a1 1 0 0 1 1 1v3.25a1 1 0 0 1-1 1H9.6a1 1 0 0 1-1-1v-3.25a1 1 0 0 1 1-1z"),
            stroke("M10.25 11.25V9.9a1.75 1.75 0 0 1 3.5 0v1.35")
        )
    }

    /** Generate password / suggest passphrase (SF `dice`). */
    val Dice: ImageVector by lazy {
        glyph(
            "Dice",
            stroke("M6.25 3.5h11.5a2.75 2.75 0 0 1 2.75 2.75v11.5a2.75 2.75 0 0 1-2.75 2.75H6.25a2.75 2.75 0 0 1-2.75-2.75V6.25A2.75 2.75 0 0 1 6.25 3.5z"),
            fill("M7.15 8.25a1.35 1.35 0 1 0 2.7 0a1.35 1.35 0 1 0-2.7 0zM14.15 8.25a1.35 1.35 0 1 0 2.7 0a1.35 1.35 0 1 0-2.7 0zM10.65 12a1.35 1.35 0 1 0 2.7 0a1.35 1.35 0 1 0-2.7 0zM7.15 15.75a1.35 1.35 0 1 0 2.7 0a1.35 1.35 0 1 0-2.7 0zM14.15 15.75a1.35 1.35 0 1 0 2.7 0a1.35 1.35 0 1 0-2.7 0z")
        )
    }

    /** Scan a QR code shown in a screen window (SF `qrcode.viewfinder`). */
    val QrViewfinder: ImageVector by lazy {
        glyph(
            "QrViewfinder",
            stroke("M3.5 8V6A2.5 2.5 0 0 1 6 3.5h2M16 3.5h2A2.5 2.5 0 0 1 20.5 6v2M20.5 16v2a2.5 2.5 0 0 1-2.5 2.5h-2M8 20.5H6A2.5 2.5 0 0 1 3.5 18v-2"),
            fill("M7.75 7.25h2.5a.5.5 0 0 1 .5.5v2.5a.5.5 0 0 1-.5.5h-2.5a.5.5 0 0 1-.5-.5v-2.5a.5.5 0 0 1 .5-.5zM13.75 7.25h2.5a.5.5 0 0 1 .5.5v2.5a.5.5 0 0 1-.5.5h-2.5a.5.5 0 0 1-.5-.5v-2.5a.5.5 0 0 1 .5-.5zM7.75 13.25h2.5a.5.5 0 0 1 .5.5v2.5a.5.5 0 0 1-.5.5h-2.5a.5.5 0 0 1-.5-.5v-2.5a.5.5 0 0 1 .5-.5zM13.25 13.25h1.5v1.5h-1.5zM15.25 15.25h1.5v1.5h-1.5zM13.25 15.75h1v1h-1zM15.75 13.25h1v1h-1z")
        )
    }

    /** Capture the screen to scan (SF `rectangle.dashed.badge.record`). */
    val ScreenRecord: ImageVector by lazy {
        glyph(
            "ScreenRecord",
            stroke("M2.75 7.5V7a2.25 2.25 0 0 1 2.25-2.25h.5M9 4.75h2.5M15 4.75h2.5M20.25 8v2M2.75 11v2.5M2.75 17v.25A2.25 2.25 0 0 0 5 19.5h.5M9 19.5h2.5"),
            fill("M14.75 17.5a3.75 3.75 0 1 0 7.5 0a3.75 3.75 0 1 0-7.5 0z")
        )
    }

    /** LAN discovery (SF `dot.radiowaves.left.and.right`). */
    val Radiowaves: ImageVector by lazy {
        glyph(
            "Radiowaves",
            fill("M10.25 12a1.75 1.75 0 1 0 3.5 0a1.75 1.75 0 1 0-3.5 0z"),
            stroke("M8.25 8.25a5.3 5.3 0 0 0 0 7.5M15.75 8.25a5.3 5.3 0 0 1 0 7.5"),
            stroke("M5.25 5.25a9.55 9.55 0 0 0 0 13.5M18.75 5.25a9.55 9.55 0 0 1 0 13.5")
        )
    }

    /** Encrypted-record notice, security tab (SF `lock.shield`). */
    val LockShield: ImageVector by lazy {
        glyph(
            "LockShield",
            stroke("M12 2.75l7.25 2.9v5.6c0 4.6-3.05 8.15-7.25 9.95c-4.2-1.8-7.25-5.35-7.25-9.95v-5.6z"),
            fill("M9.85 11.5h4.3a.85.85 0 0 1 .85.85v2.8a.85.85 0 0 1-.85.85h-4.3a.85.85 0 0 1-.85-.85v-2.8a.85.85 0 0 1 .85-.85z"),
            stroke("M10.5 11.5v-1.1a1.5 1.5 0 0 1 3 0v1.1")
        )
    }

    /** Scan with the camera (SF `camera.viewfinder`). */
    val CameraViewfinder: ImageVector by lazy {
        glyph(
            "CameraViewfinder",
            stroke("M3.5 8V6A2.5 2.5 0 0 1 6 3.5h2M16 3.5h2A2.5 2.5 0 0 1 20.5 6v2M20.5 16v2a2.5 2.5 0 0 1-2.5 2.5h-2M8 20.5H6A2.5 2.5 0 0 1 3.5 18v-2"),
            stroke("M8.25 9.75h1.4l.95-1.4h2.8l.95 1.4h1.4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-7.5a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1z"),
            stroke("M10.4 12.75a1.6 1.6 0 1 0 3.2 0a1.6 1.6 0 1 0-3.2 0z")
        )
    }

    /** Read from the clipboard (SF `doc.on.clipboard`). */
    val Clipboard: ImageVector by lazy {
        glyph(
            "Clipboard",
            stroke("M8.25 5H6.75A1.75 1.75 0 0 0 5 6.75v12.5A1.75 1.75 0 0 0 6.75 21h10.5A1.75 1.75 0 0 0 19 19.25V6.75A1.75 1.75 0 0 0 17.25 5h-1.5"),
            stroke("M9.75 3.25h4.5a1 1 0 0 1 1 1v1.25a1 1 0 0 1-1 1h-4.5a1 1 0 0 1-1-1V4.25a1 1 0 0 1 1-1z"),
            stroke("M8.75 11h6.5M8.75 14.5h6.5M8.75 18h3.5")
        )
    }

    /** Pick a screenshot / photo (SF `photo`). */
    val Photo: ImageVector by lazy {
        glyph(
            "Photo",
            stroke("M5.5 4.5h13A2.5 2.5 0 0 1 21 7v10a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17V7a2.5 2.5 0 0 1 2.5-2.5z"),
            stroke("M3.5 16.25l4.75-4.75l4.25 4.25l2.5-2.5l5.25 5.25"),
            stroke("M14.75 8.75a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0z")
        )
    }

    /** Sync tab (SF `arrow.triangle.2.circlepath`). */
    val SyncArrows: ImageVector by lazy {
        glyph(
            "SyncArrows",
            stroke("M4.5 12A7.5 7.5 0 0 1 16.6 6.1"),
            stroke("M16.9 2.6v3.75h-3.75"),
            stroke("M19.5 12A7.5 7.5 0 0 1 7.4 17.9"),
            stroke("M7.1 21.4v-3.75h3.75")
        )
    }

    /** Autofill tab (SF `key.viewfinder`). */
    val KeyViewfinder: ImageVector by lazy {
        glyph(
            "KeyViewfinder",
            stroke("M3.5 8V6A2.5 2.5 0 0 1 6 3.5h2M16 3.5h2A2.5 2.5 0 0 1 20.5 6v2M20.5 16v2a2.5 2.5 0 0 1-2.5 2.5h-2M8 20.5H6A2.5 2.5 0 0 1 3.5 18v-2"),
            stroke("M6.75 12a2.25 2.25 0 1 0 4.5 0a2.25 2.25 0 1 0-4.5 0z"),
            stroke("M11.25 12h6M15.5 12v2")
        )
    }

    /** Lock now (SF `lock`). */
    val Lock: ImageVector by lazy {
        glyph(
            "Lock",
            stroke("M6.75 10.5h10.5a2 2 0 0 1 2 2v6.25a2 2 0 0 1-2 2H6.75a2 2 0 0 1-2-2V12.5a2 2 0 0 1 2-2z"),
            stroke("M8 10.5V7.75a4 4 0 0 1 8 0v2.75")
        )
    }

    /** Not a favorite (SF `star`). */
    val Star: ImageVector by lazy { glyph("Star", stroke("M12 3.2l2.45 5.85l6.3.45l-4.85 4.1l1.55 6.15L12 16.45l-5.45 3.3l1.55-6.15l-4.85-4.1l6.3-.45z")) }

    /** Favorite state (SF `star.fill`). */
    val StarFill: ImageVector by lazy { glyph("StarFill", fill("M12 2.6c.35 0 .65.2.8.55l2.25 5.4l5.8.45c.8.05 1.1 1.05.5 1.55l-4.45 3.75l1.4 5.7c.2.8-.65 1.4-1.35.95L12 17.9l-4.95 3.05c-.7.45-1.55-.15-1.35-.95l1.4-5.7l-4.45-3.75c-.6-.5-.3-1.5.5-1.55l5.8-.45l2.25-5.4c.15-.35.45-.55.8-.55z")) }

    /** Identity / vault glyph (SF `person.fill`). */
    val PersonFill: ImageVector by lazy {
        glyph(
            "PersonFill",
            fill("M12 3a4.25 4.25 0 1 0 0 8.5a4.25 4.25 0 1 0 0-8.5z"),
            fill("M12 13.25c-4.6 0-8.25 2.6-8.25 6.2c0 .85.7 1.55 1.55 1.55h13.4c.85 0 1.55-.7 1.55-1.55c0-3.6-3.65-6.2-8.25-6.2z")
        )
    }

    /** Identity / vault glyph (SF `briefcase.fill`). */
    val BriefcaseFill: ImageVector by lazy {
        glyph(
            "BriefcaseFill",
            stroke("M9 7.5V6a1.5 1.5 0 0 1 1.5-1.5h3A1.5 1.5 0 0 1 15 6v1.5"),
            fill("M5 6.75h14a2.5 2.5 0 0 1 2.5 2.5v2.75h-19V9.25a2.5 2.5 0 0 1 2.5-2.5z"),
            fill("M2.5 13.5h19v4.75a2.5 2.5 0 0 1-2.5 2.5H5a2.5 2.5 0 0 1-2.5-2.5z")
        )
    }

    /** Identity / vault glyph (SF `house.fill`). */
    val HouseFill: ImageVector by lazy { glyph("HouseFill", fill("M12.65 3.05a1 1 0 0 0-1.3 0l-8.6 7.4c-.55.45-.2 1.3.5 1.3h1.5v7.5a1.75 1.75 0 0 0 1.75 1.75h3.25v-5.25a1 1 0 0 1 1-1h2.5a1 1 0 0 1 1 1V21h3.25a1.75 1.75 0 0 0 1.75-1.75v-7.5h1.5c.7 0 1.05-.85.5-1.3z")) }

    /** Identity / vault glyph, verified state (SF `checkmark.shield.fill`). */
    val CheckShieldFill: ImageVector by lazy { glyph("CheckShieldFill", fillEvenOdd("M12 2.25c.15 0 .3.03.45.09l7.1 2.85c.45.18.7.6.7 1.05v5.01c0 4.95-3.25 8.75-7.8 10.6a1.2 1.2 0 0 1-.9 0c-4.55-1.85-7.8-5.65-7.8-10.6V6.24c0-.45.25-.87.7-1.05l7.1-2.85c.15-.06.3-.09.45-.09zM7.8 13.2L11 16.4L16.5 10.35L15 9.2L11 13.6L9.2 11.8z")) }

    /** Vault glyph (SF `lock.fill`). */
    val LockFill: ImageVector by lazy {
        glyph(
            "LockFill",
            stroke("M8 10.5V7.75a4 4 0 0 1 8 0v2.75"),
            fill("M6.75 9.75h10.5a2.25 2.25 0 0 1 2.25 2.25v6.75a2.25 2.25 0 0 1-2.25 2.25H6.75a2.25 2.25 0 0 1-2.25-2.25V12a2.25 2.25 0 0 1 2.25-2.25z")
        )
    }

    /** Vault glyph (SF `creditcard.fill`). */
    val CreditCardFill: ImageVector by lazy {
        glyph(
            "CreditCardFill",
            fill("M5 4.75h14A2.5 2.5 0 0 1 21.5 7.25v1.25h-19V7.25A2.5 2.5 0 0 1 5 4.75z"),
            fill("M2.5 10.75h19v6a2.5 2.5 0 0 1-2.5 2.5H5a2.5 2.5 0 0 1-2.5-2.5zM6 15.25v1.5h4.5v-1.5z")
        )
    }

    /** Vault glyph (SF `folder.fill`). */
    val FolderFill: ImageVector by lazy {
        glyph(
            "FolderFill",
            fill("M2.75 7.5V6.25A2 2 0 0 1 4.75 4.25h4.1c.55 0 1.05.2 1.45.6l1.4 1.4h7.55a2 2 0 0 1 2 2v.5H2.75z"),
            fill("M2.75 9.75h18.5v8a2 2 0 0 1-2 2H4.75a2 2 0 0 1-2-2z")
        )
    }

    /** Archive item / archived folder (SF `archivebox`). */
    val Archive: ImageVector by lazy {
        glyph(
            "Archive",
            stroke("M3 4.5h18a1.4 1.4 0 0 1 1.4 1.4v1.4a1.4 1.4 0 0 1-1.4 1.4H3a1.4 1.4 0 0 1-1.4-1.4V5.9A1.4 1.4 0 0 1 3 4.5z"),
            stroke("M4.5 8.7v9.3a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8.7"),
            stroke("M9.5 13h5")
        )
    }

    /** Trash / delete item (SF `trash`). */
    val Trash: ImageVector by lazy {
        glyph(
            "Trash",
            stroke("M4 6.5h16"),
            stroke("M9.5 6.5V4.8c0-.7.5-1.3 1.2-1.3h2.6c.7 0 1.2.6 1.2 1.3v1.7"),
            stroke("M6 6.5l.9 12.6c.1 1.2 1 1.9 2.1 1.9h6c1.1 0 2-.7 2.1-1.9L18 6.5"),
            stroke("M10 10.5v6M14 10.5v6")
        )
    }

    /** Restore / unarchive item (SF `arrow.uturn.backward`). */
    val Restore: ImageVector by lazy {
        glyph(
            "Restore",
            stroke("M4.5 9.5a7.5 7.5 0 1 1 2.2 8.3"),
            stroke("M4.5 4.8v4.7h4.7")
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
