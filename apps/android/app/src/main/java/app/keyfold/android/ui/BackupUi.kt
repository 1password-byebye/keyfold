package app.keyfold.android.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.PreparedBackup
import app.keyfold.android.core.VaultBackupException
import app.keyfold.android.core.VaultBackupStatus
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import app.keyfold.android.core.checkBackup
import app.keyfold.android.core.discardEmptyBackup
import app.keyfold.android.core.readBackup
import app.keyfold.android.core.writeBackup
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Waits here while the system file picker is open, even if Android recreates the activity. Encrypted. */
private var pendingBackup: PreparedBackup? = null

private fun backupFailure(context: Context, e: Exception): String =
    KeyfoldI18n.tr(context, (e as? VaultBackupException)?.key ?: "backup.failed")

private fun fileName(context: Context, uri: Uri): String? = runCatching {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    }
}.getOrNull()

/**
 * Exports a backup and reports the outcome through [onMessage]. Belongs to the app shell, not to a
 * settings page: a long stay in the file picker locks the vault and removes that page, and the
 * chosen file must still be written.
 */
@Composable
internal fun rememberBackupExport(controller: VaultController, onMessage: (String) -> Unit): () -> Unit {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val prepared = pendingBackup
        pendingBackup = null
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            try {
                val name = withContext(Dispatchers.IO) {
                    if (prepared == null) {
                        context.contentResolver.discardEmptyBackup(uri)
                        throw VaultBackupException("backup.sessionChanged")
                    }
                    context.contentResolver.writeBackup(uri, prepared.file)
                    controller.rememberBackup(prepared)
                    fileName(context, uri) ?: prepared.fileName
                }
                onMessage(KeyfoldI18n.tr(context, "backup.saved", "name" to name))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                onMessage(backupFailure(context, e))
            } finally {
                busy = false
            }
        }
    }
    return {
        if (!busy) {
            busy = true
            scope.launch {
                try {
                    val prepared = controller.prepareBackup()
                    pendingBackup = prepared
                    controller.allowTransientSystemCapture(30_000L)
                    picker.launch(prepared.fileName)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    pendingBackup = null
                    controller.clearTransientSystemCaptureLockBypass()
                    onMessage(backupFailure(context, e))
                } finally {
                    busy = false
                }
            }
        }
    }
}

/** Reads two small files, so it runs again only when the vault or the last backup changed. */
@Composable
internal fun rememberBackupStatus(uiState: VaultUiState, controller: VaultController): VaultBackupStatus? =
    remember(uiState) { controller.backupStatus() }

@Composable
private fun VaultBackupStatus.text(): String {
    val at = lastAtMs ?: return kfTr("backup.never")
    val locale = KeyfoldI18n.currentLocale.value.javaLocale ?: Locale.getDefault()
    val date = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, locale).format(Date(at))
    return kfTr(if (changed) "backup.changed" else "backup.last", "date" to date)
}

@Composable
internal fun BackupSettings(status: VaultBackupStatus?, onExport: () -> Unit) {
    val palette = LocalIndigo.current
    SettingsGroup(kfTr("backup.title")) {
        SettingsRow(KeyfoldIcons.Archive, kfTr("backup.export"), subtitle = kfTr("backup.exportHint"), onClick = onExport)
        if (status != null) {
            SettingsDivider()
            Text(
                status.text(), color = if (status.remind) palette.pending else palette.sub,
                fontSize = 13.sp, lineHeight = 18.sp,
                modifier = Modifier.padding(start = 62.dp, end = 16.dp, top = 12.dp, bottom = 12.dp)
            )
        }
    }
}

/** Restore from a `.kfbackup` file. Needs no network and no other device. */
@Composable
internal fun BackupRestoreForm(
    controller: VaultController,
    onBusyChange: (Boolean) -> Unit,
    onRestored: () -> Unit,
    onUseHub: () -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var file by remember { mutableStateOf<Pair<Uri, String>?>(null) }
    var kit by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun attempt(work: suspend () -> Unit) {
        busy = true
        error = null
        onBusyChange(true)
        scope.launch {
            try {
                work()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = backupFailure(context, e)
            } finally {
                busy = false
                onBusyChange(false)
            }
        }
    }

    // Any type is allowed: storage apps report different types for a backup, or none.
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        file = null
        attempt {
            file = withContext(Dispatchers.IO) {
                context.contentResolver.checkBackup(uri)
                uri to (fileName(context, uri) ?: "Keyfold")
            }
        }
    }

    Text(kfTr("backup.restoreHint"), color = palette.sub, fontSize = 15.sp, lineHeight = 21.sp)
    GroupedCard(contentPadding = 0.dp) {
        Row(
            Modifier.fillMaxWidth().clickable(enabled = !busy) {
                runCatching { picker.launch(arrayOf("*/*")) }
                    .onFailure { error = KeyfoldI18n.tr(context, "backup.failed") }
            }.heightIn(min = 58.dp).padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                if (file == null) KeyfoldIcons.DocText else KeyfoldIcons.CheckCircle, null,
                tint = palette.brand, modifier = Modifier.size(22.dp)
            )
            Spacer(Modifier.width(12.dp))
            Text(
                file?.second ?: kfTr("backup.choose"), color = palette.brand,
                fontSize = 16.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f)
            )
        }
    }
    GroupedCard {
        // The password keyboard keeps input methods from rewriting what is typed.
        OutlinedTextField(
            value = kit,
            onValueChange = { kit = it; error = null },
            label = { Text(kfTr("backup.kit")) },
            minLines = 2,
            textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 15.sp),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            enabled = !busy,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it; error = null },
            label = { Text(kfTr("backup.password")) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            enabled = !busy,
            modifier = Modifier.fillMaxWidth()
        )
    }
    error?.let { Text(it, color = palette.danger, fontSize = 14.sp, lineHeight = 20.sp) }
    IndigoPrimaryButton(
        text = kfTr(if (busy) "backup.restoring" else "backup.restore"),
        enabled = !busy && file != null && kit.isNotBlank() && password.isNotEmpty()
    ) {
        val (uri) = file ?: return@IndigoPrimaryButton
        attempt {
            val bytes = withContext(Dispatchers.IO) { context.contentResolver.readBackup(uri) }
            controller.restoreBackup(bytes, kit.trim(), password)
            onRestored()
        }
    }
    TextButton(onClick = onUseHub, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
        Text(kfTr("backup.noFile"), color = palette.brand, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
    }
}
