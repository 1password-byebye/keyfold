package app.keyfold.android.ui

import android.os.Build
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.*
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.QuickPolicy
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
internal fun DeviceUnlockSettings(controller: VaultController, profile: IdentityProfile) {
    val activity = LocalActivity.current ?: return
    if (Build.VERSION.SDK_INT < 28) return
    val scope = rememberCoroutineScope()
    val palette = LocalIndigo.current
    val store = remember(profile.id) { controller.deviceUnlock(profile) } ?: return
    var record by remember(store) { mutableStateOf(store.read()) }
    var busy by remember(store) { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var failed by remember(store) { mutableStateOf(false) }
    val mode = record?.mode ?: 0
    val hours = record?.hours ?: QuickPolicy.defaultHours
    val editable = controller.canConfigureQuickUnlock
    fun save(next: Int, period: Int = hours) {
        if (busy) return
        busy = true
        failed = false
        scope.launch {
            try {
                controller.configureQuickUnlock(activity, next, period)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                failed = true
            } finally {
                record = store.read()
                busy = false
            }
        }
    }

    SettingsGroup(kfTr("quick.title")) {
        SettingsRow(KeyfoldIcons.LockShield, kfTr("settings.biometric"), trailing = {
            Switch(checked = mode and 1 != 0, enabled = editable && !busy,
                onCheckedChange = { save(mode xor 1) })
        })
        if (Build.VERSION.SDK_INT >= 30) {
            SettingsDivider()
            SettingsRow(KeyfoldIcons.Phone, kfTr("quick.android"), trailing = {
                Switch(checked = mode and 2 != 0, enabled = editable && !busy,
                    onCheckedChange = { save(mode xor 2) })
            })
        }
        if (mode != 0) {
            SettingsDivider()
            SettingsRow(KeyfoldIcons.LockRotation, kfTr("quick.period"), trailing = {
                Box {
                    TextButton(onClick = { menu = true }, enabled = editable && !busy) {
                        Text(kfTr("quick.h$hours"))
                    }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        QuickPolicy.periods.forEach { h ->
                            DropdownMenuItem(text = { Text(kfTr("quick.h$h")) }, onClick = {
                                menu = false
                                if (h != hours) save(mode, h)
                            })
                        }
                    }
                }
            })
        }
        Text(kfTr(if (editable) "quick.hint" else "quick.passwordFirst"), color = palette.sub,
            fontSize = 13.sp, modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp))
        if (!editable && mode != 0) {
            TextButton(onClick = { save(0) }, enabled = !busy) { Text(kfTr("quick.off"), color = palette.danger) }
        }
        if (failed) Text(kfTr("quick.setupFailed"), color = palette.danger, modifier = Modifier.padding(16.dp))
    }
}

@Composable
internal fun DeviceUnlockButton(controller: VaultController, state: VaultUiState, onComplete: (Boolean) -> Unit) {
    val activity = LocalActivity.current ?: return
    if (Build.VERSION.SDK_INT < 28) return
    val profile = state.activeProfile ?: return
    val scope = rememberCoroutineScope()
    val record = remember(profile.id, state.isBusy) { controller.deviceUnlock(profile)?.read() } ?: return
    var remaining by remember(record) { mutableIntStateOf(record.remaining) }
    LaunchedEffect(record) {
        while (remaining > 0) {
            delay(remaining * 1000L)
            remaining = record.remaining
        }
    }
    Spacer(Modifier.height(12.dp))
    if (remaining <= 0) {
        if (state.lastErrorMessage == null) Text(kfTr("quick.expired"), color = LocalIndigo.current.sub, fontSize = 13.sp)
    } else if (!state.isBusy) {
        val label = when (record.mode) {
            1 -> kfTr("settings.quickUnlock", "method" to kfTr("settings.biometric"))
            2 -> kfTr("quick.credential")
            else -> kfTr("quick.either")
        }
        IndigoSecondaryButton(text = label, icon = KeyfoldIcons.LockShield) {
            scope.launch { onComplete(controller.unlockWithDevice(activity)) }
        }
    }
}
