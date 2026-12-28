package app.keyfold.android.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.keyfold.android.core.AppUpdater
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.UpdateJob
import app.keyfold.android.core.UpdateState
import java.text.DateFormat
import java.util.Date
import java.util.Locale

private const val DOWNLOAD_PAGE = "https://1password-byebye.github.io/keyfold/"

/** The installed version, and every step from a check to the system installer. */
@Composable
internal fun UpdateSettings(updater: AppUpdater, usesHub: Boolean) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val state by updater.state.collectAsState()
    val offer = state.offer
    var mayInstall by remember { mutableStateOf(true) }
    // The permission can change while the system settings are open.
    LifecycleResumeEffect(state.ready) {
        mayInstall = !state.ready || context.packageManager.canRequestPackageInstalls()
        onPauseOrDispose { }
    }
    fun open(url: String) {
        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    }

    SettingsGroup(kfTr("update.title")) {
        val downloading = state.job == UpdateJob.DOWNLOADING && offer != null
        // Read out when a check or a download ends, but not for every percent.
        Column(Modifier.semantics(mergeDescendants = true) { if (!downloading) liveRegion = LiveRegionMode.Polite }) {
            SettingsRow(
                KeyfoldIcons.Restore,
                when {
                    offer == null -> "Keyfold ${state.version}"
                    downloading -> kfTr("update.downloading", "version" to offer.version)
                    state.ready -> kfTr("update.ready", "version" to offer.version)
                    else -> kfTr("update.available", "version" to offer.version)
                },
                subtitle = state.error?.let { kfTr(it) } ?: state.hint(mayInstall),
                subtitleColor = if (state.error != null) palette.pending else palette.sub,
                trailing = {
                    if (state.supported && state.job == UpdateJob.IDLE) when {
                        offer == null -> PillButton(kfTr("update.check"), onClick = updater::checkNow)
                        !state.ready -> PillButton(kfTr("update.download"), primary = true, onClick = updater::download)
                        mayInstall -> PillButton(kfTr("update.install"), primary = true) { updater.install(context) }
                    }
                }
            )
            if (downloading) LinearProgressIndicator(
                progress = { state.received.toFloat() / offer.size },
                modifier = Modifier.fillMaxWidth().padding(start = 62.dp, end = 16.dp, bottom = 16.dp),
                color = palette.action, trackColor = palette.tint, drawStopIndicator = {}
            )
        }
        if (state.ready && !mayInstall) {
            SettingsDivider()
            SettingsRow(KeyfoldIcons.Gear, kfTr("update.openSettings")) {
                val page = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))
                runCatching { context.startActivity(page) }
                    .onFailure { runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
            }
        }
        if (offer != null) {
            if (usesHub) Text(
                kfTr("update.hubFirst"), color = palette.sub, fontSize = 13.sp, lineHeight = 18.sp,
                modifier = Modifier.padding(start = 62.dp, end = 16.dp, bottom = 14.dp)
            )
            SettingsDivider()
            SettingsRow(KeyfoldIcons.DocText, kfTr("update.notes")) { open(offer.notesUrl) }
        }
        if (state.error != null) {
            SettingsDivider()
            SettingsRow(KeyfoldIcons.Globe, kfTr("update.downloadPage")) { open(DOWNLOAD_PAGE) }
        }
        if (state.supported) {
            SettingsDivider()
            val label = kfTr("update.auto")
            SettingsRow(KeyfoldIcons.Hourglass, label, subtitle = kfTr("update.autoHint"), trailing = {
                Switch(
                    checked = state.auto == true, onCheckedChange = updater::setAuto,
                    modifier = Modifier.semantics { contentDescription = label }
                )
            })
        }
    }
}

@Composable
private fun UpdateState.hint(mayInstall: Boolean): String? {
    val offer = offer
    return when {
        !supported -> if (version.endsWith("-dev")) kfTr("update.devBuild") else null
        job == UpdateJob.CHECKING -> kfTr("update.checking")
        offer == null -> if (checkedAt == 0L) null else {
            val locale = KeyfoldI18n.currentLocale.value.javaLocale ?: Locale.getDefault()
            val date = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, locale).format(Date(checkedAt * 1000))
            kfTr("update.latest") + " · " + kfTr("update.lastChecked", "date" to date)
        }
        job == UpdateJob.DOWNLOADING -> "${received * 100 / offer.size}%"
        ready -> kfTr(if (mayInstall) "update.installHint" else "update.allowInstall")
        else -> kfTr("update.current", "version" to version) + String.format(Locale.ROOT, " · %.1f MB", offer.size / 1e6)
    }
}

@Composable
private fun PillButton(text: String, primary: Boolean = false, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick, shape = CircleShape, color = if (primary) palette.action else palette.tint,
        modifier = Modifier.padding(start = 10.dp)
    ) {
        Text(
            text, color = if (primary) Color.White else palette.brand, fontSize = 14.sp, fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
        )
    }
}

/** Asked once. Closing the question is an answer too. */
@Composable
internal fun UpdateQuestion(onAnswer: (Boolean) -> Unit) {
    val palette = LocalIndigo.current
    AlertDialog(
        onDismissRequest = { onAnswer(false) },
        title = { Text(kfTr("update.askTitle")) },
        text = { Text(kfTr("update.askText"), color = palette.sub, fontSize = 14.sp, lineHeight = 21.sp) },
        confirmButton = { TextButton(onClick = { onAnswer(true) }) { Text(kfTr("update.askOn")) } },
        dismissButton = { TextButton(onClick = { onAnswer(false) }) { Text(kfTr("update.askOff")) } }
    )
}
