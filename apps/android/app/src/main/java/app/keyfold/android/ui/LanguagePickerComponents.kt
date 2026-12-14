package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.KeyfoldLocale
import app.keyfold.android.core.VaultItemKind

/**
 * Reactive Compose translation helper backed by Android's native 5-language `strings.xml`.
 * Subscribes to `KeyfoldI18n.currentLocale` so switching language recomposes immediately.
 */
@Composable
fun kfTr(key: String, vararg params: Pair<String, Any>): String {
    val activeLocale by KeyfoldI18n.currentLocale.collectAsState()
    val context = LocalContext.current
    return KeyfoldI18n.tr(context, key, *params, localeOverride = activeLocale)
}

@Composable
fun VaultItemKind.localizedTitle(): String = when (this) {
    VaultItemKind.LOGIN -> kfTr("kind.login")
    VaultItemKind.API_CREDENTIAL -> kfTr("kind.apiCredential")
    VaultItemKind.SERVER -> kfTr("kind.server")
    VaultItemKind.DATABASE -> kfTr("kind.database")
    VaultItemKind.SECURE_NOTE -> kfTr("kind.secureNote")
}

@Composable
fun VaultItemKind.localizedShortTitle(): String = when (this) {
    VaultItemKind.LOGIN -> kfTr("kind.loginShort")
    VaultItemKind.API_CREDENTIAL -> kfTr("kind.apiCredentialShort")
    VaultItemKind.SERVER -> kfTr("kind.serverShort")
    VaultItemKind.DATABASE -> kfTr("kind.databaseShort")
    VaultItemKind.SECURE_NOTE -> kfTr("kind.secureNoteShort")
}

@Composable
fun VaultItemKind.localizedUserLabel(): String = when (this) {
    VaultItemKind.LOGIN -> kfTr("kind.userLabel.login")
    VaultItemKind.API_CREDENTIAL -> kfTr("kind.userLabel.apiCredential")
    VaultItemKind.SERVER -> kfTr("kind.userLabel.server")
    VaultItemKind.DATABASE -> kfTr("kind.userLabel.database")
    VaultItemKind.SECURE_NOTE -> kfTr("kind.userLabel.secureNote")
}

@Composable
fun VaultItemKind.localizedPwLabel(): String = when (this) {
    VaultItemKind.LOGIN -> kfTr("kind.pwLabel.login")
    VaultItemKind.API_CREDENTIAL -> kfTr("kind.pwLabel.apiCredential")
    VaultItemKind.SERVER -> kfTr("kind.pwLabel.server")
    VaultItemKind.DATABASE -> kfTr("kind.pwLabel.database")
    VaultItemKind.SECURE_NOTE -> kfTr("kind.pwLabel.secureNote")
}

@Composable
fun VaultItemKind.localizedTitleHint(): String = when (this) {
    VaultItemKind.LOGIN -> kfTr("kind.titleHint.login")
    VaultItemKind.API_CREDENTIAL -> kfTr("kind.titleHint.apiCredential")
    VaultItemKind.SERVER -> kfTr("kind.titleHint.server")
    VaultItemKind.DATABASE -> kfTr("kind.titleHint.database")
    VaultItemKind.SECURE_NOTE -> kfTr("kind.titleHint.secureNote")
}

@Composable
fun ExtraFieldType.localizedTitle(): String = when (this) {
    ExtraFieldType.QUESTION -> kfTr("field.question")
    ExtraFieldType.PASSWORD -> kfTr("field.password")
    ExtraFieldType.OTP -> kfTr("field.otp")
    ExtraFieldType.TEXT -> kfTr("field.text")
    ExtraFieldType.URL -> kfTr("field.url")
    ExtraFieldType.EMAIL -> kfTr("field.email")
    ExtraFieldType.TEL -> kfTr("field.tel")
    ExtraFieldType.ADDRESS -> kfTr("field.address")
}

@Composable
fun KeyfoldLanguagePillButton(modifier: Modifier = Modifier) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val current by KeyfoldI18n.currentLocale.collectAsState()
    var expanded by remember { mutableStateOf(false) }

    val activeLabel = if (current == KeyfoldLocale.SYSTEM) kfTr("lang.system") else current.nativeLabel

    Box(modifier = modifier) {
        KfChip(text = activeLabel, active = false, icon = KfIcons.Globe, onClick = { expanded = true })
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            shape = KfShape.md,
            containerColor = palette.card,
            shadowElevation = KfElevation.e2,
            border = BorderStroke(KfSize.hairline, palette.line)
        ) {
            KeyfoldLocale.entries.forEach { loc ->
                val label = if (loc == KeyfoldLocale.SYSTEM) kfTr("lang.system") else loc.nativeLabel
                val selected = loc == current
                DropdownMenuItem(
                    text = {
                        Text(
                            text = label,
                            style = KfType.body.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal),
                            color = if (selected) palette.brand else palette.ink
                        )
                    },
                    trailingIcon = if (selected) {
                        { Icon(Icons.Filled.Check, contentDescription = null, tint = palette.brand, modifier = Modifier.size(KfSize.iconMd)) }
                    } else {
                        null
                    },
                    onClick = {
                        expanded = false
                        KeyfoldI18n.setLocale(context, loc)
                    }
                )
            }
        }
    }
}

@Composable
fun KeyfoldLanguageSettingsCard() {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val current by KeyfoldI18n.currentLocale.collectAsState()

    GroupedCard {
        Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
            Text(text = kfTr("lang.label"), style = KfType.headline, color = palette.ink)
            Text(
                text = "简体中文 · 繁體中文 · English · 日本語 · Русский",
                style = KfType.callout,
                color = palette.sub
            )
        }
        Spacer(modifier = Modifier.height(KfLayout.stackGap))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
        ) {
            KeyfoldLocale.entries.forEach { loc ->
                val label = if (loc == KeyfoldLocale.SYSTEM) kfTr("lang.system") else loc.nativeLabel
                KfChip(text = label, active = loc == current, onClick = { KeyfoldI18n.setLocale(context, loc) })
            }
        }
    }
}
