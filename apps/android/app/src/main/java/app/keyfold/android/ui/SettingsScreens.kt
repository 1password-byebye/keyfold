package app.keyfold.android.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.AppUpdater
import app.keyfold.android.core.ConflictBranch
import app.keyfold.android.core.EmergencyKitDocumentPayload
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun SettingsHome(
    uiState: VaultUiState,
    newVersion: String?,
    onOpen: (SettingsPage) -> Unit,
    onSwitchIdentity: () -> Unit,
    onLock: () -> Unit
) {
    val palette = LocalIndigo.current
    val profile = uiState.activeProfile ?: return
    Box(Modifier.fillMaxSize().background(palette.bg).statusBarsPadding().navigationBarsPadding(), contentAlignment = Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 680.dp)) {
            SettingsHeader(kfTr("settings.title"), onLock)
            SettingsList(home = true) {
                GroupedCard {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(13.dp)) {
                        IdentityAvatar(profile.glyph, size = 56.dp)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(profile.displayName, color = palette.ink, fontWeight = FontWeight.Bold, fontSize = 20.sp)
                            Text(profile.shortSpaceID, color = palette.sub, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                        Surface(onClick = onSwitchIdentity, shape = CircleShape, color = palette.tint) {
                            Text(kfTr("auth.switchIdentity"), color = palette.brand, fontSize = 14.sp, fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 13.dp, vertical = 7.dp))
                        }
                    }
                }
                if (newVersion != null) GroupedCard(contentPadding = 0.dp) {
                    SettingsRow(KeyfoldIcons.Restore, kfTr("update.available", "version" to newVersion)) {
                        onOpen(SettingsPage.GENERAL)
                    }
                }
                SettingsGroup(kfTr("settings.preferences")) {
                    SettingsRow(KeyfoldIcons.Gear, kfTr("settings.general"), kfTr("settings.generalHint")) {
                        onOpen(SettingsPage.GENERAL)
                    }
                    SettingsDivider()
                    SettingsRow(KeyfoldIcons.Key, kfTr("settings.fillKeys")) { onOpen(SettingsPage.AUTO_FILL) }
                }
                SettingsGroup(kfTr("settings.syncSecurity")) {
                    SettingsRow(KeyfoldIcons.SyncArrows, kfTr("win.navSyncCenter"), profile.syncDisplayTitle(short = true)) {
                        onOpen(SettingsPage.SYNC)
                    }
                    SettingsDivider()
                    SettingsRow(KeyfoldIcons.LockShield, kfTr("win.securityTitle"), kfTr("settings.protection")) {
                        onOpen(SettingsPage.SECURITY)
                    }
                }
                SettingsGroup(kfTr("settings.data")) {
                    SettingsRow(KeyfoldIcons.SquareStack, kfTr("vault.manage"), kfTr("settings.vaultCount", "count" to uiState.vaults.size)) {
                        onOpen(SettingsPage.VAULTS)
                    }
                    SettingsDivider()
                    SettingsRow(KeyfoldIcons.Transfer, kfTr("settings.migration"), kfTr("settings.transfer")) {
                        onOpen(SettingsPage.MIGRATION)
                    }
                }
            }
        }
    }
}

@Composable
internal fun SettingsDetail(
    page: SettingsPage,
    uiState: VaultUiState,
    controller: VaultController,
    appearance: MutableState<AppAppearance>,
    updater: AppUpdater,
    onOpen: (SettingsPage) -> Unit,
    onBack: () -> Unit,
    onLock: () -> Unit,
    onOpenPairing: (Boolean) -> Unit,
    onOpenConflict: (ConflictBranch) -> Unit,
    onChangePassword: () -> Unit,
    onExportBackup: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val profile = uiState.activeProfile ?: return
    Box(Modifier.fillMaxSize().background(palette.bg).statusBarsPadding().navigationBarsPadding().imePadding(),
        contentAlignment = Alignment.TopCenter) {
        Column(Modifier.widthIn(max = 680.dp)) {
            SettingsHeader(kfTr(page.titleKey), onLock, onBack)
            key(page) {
                when (page) {
                    SettingsPage.GENERAL -> GeneralSettings(uiState, appearance, updater)
                    SettingsPage.AUTO_FILL -> AutofillSettings(onOpen)
                    SettingsPage.PREVIEW -> AutofillPreviewScreen(uiState, controller, onToast = onToast)
                    SettingsPage.SYNC -> SyncOverview(uiState, controller, onOpen, onOpenConflict, onToast)
                    SettingsPage.NEARBY -> NearbyDevicesScreen(uiState, controller, onOpenPairing, onToast)
                    SettingsPage.HUB -> SyncCenterScreen(uiState, controller, onToast)
                    SettingsPage.DEVICES -> DevicesScreen(profile, controller, onOpen)
                    SettingsPage.SECURITY -> IdentitySecurityScreen(uiState, controller, onOpen, onChangePassword, onExportBackup, onLock)
                    SettingsPage.PROTECTION -> DeviceProtectionScreen(profile, controller, onToast)
                    SettingsPage.KIT -> EmergencyKitScreen(controller, onToast)
                    SettingsPage.VAULTS -> VaultManagerContent(uiState, controller, onBack, onToast, embedded = true)
                    SettingsPage.MIGRATION -> MigrationScreen(uiState, controller, onToast)
                }
            }
        }
    }
}

@Composable
private fun GeneralSettings(uiState: VaultUiState, appearance: MutableState<AppAppearance>, updater: AppUpdater) {
    val palette = LocalIndigo.current
    SettingsList {
        SettingsGroup(kfTr("settings.appearance")) {
            AppAppearance.entries.forEachIndexed { i, style ->
                if (i != 0) SettingsDivider()
                val selected = style == appearance.value
                SettingsRow(KeyfoldIcons.Appearance, kfTr(style.label), trailing = {
                    if (selected) Icon(KeyfoldIcons.Check, null, tint = palette.brand)
                }) { appearance.value = style }
            }
        }
        KeyfoldLanguageSettingsCard()
        UpdateSettings(updater, usesHub = uiState.profiles.any { it.synologyHub != null })
    }
}

@Composable
private fun AutofillSettings(onOpen: (SettingsPage) -> Unit) {
    val context = LocalContext.current
    SettingsList {
        GroupedCard(contentPadding = 0.dp) {
            SettingsRow(KeyfoldIcons.Key, kfTr("passkey.title"), subtitle = kfTr("autofill.openSettings")) {
                val target = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    Intent("android.settings.CREDENTIAL_PROVIDER", Uri.parse("package:${context.packageName}"))
                } else Intent(Settings.ACTION_SETTINGS)
                runCatching { context.startActivity(target) }
                    .onFailure { runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
            }
            SettingsDivider()
            SettingsRow(KeyfoldIcons.KeyViewfinder, kfTr("ui.autofillPreview")) { onOpen(SettingsPage.PREVIEW) }
        }
    }
}

@Composable
internal fun IdentityProfile.syncDisplayTitle(short: Boolean = false): String =
    when (val state = honestSyncState) {
        is HonestSyncState.LocalOnly -> kfTr(when {
            trustedPeers.isNotEmpty() -> "settings.paired"
            short -> "settings.localShort"
            else -> "settings.local"
        })
        is HonestSyncState.P2pVerified -> kfTr("settings.syncWith", "peer" to state.peerName)
        is HonestSyncState.PeerDeliveredPendingUnlock -> kfTr("sync.state.peerDeliveredPeer", "peer" to state.peerName)
        is HonestSyncState.Queued -> kfTr("sync.state.pending", "count" to state.count)
        is HonestSyncState.HubUnverified -> kfTr("sync.state.hubUnverified")
        is HonestSyncState.HubOffline -> kfTr("sync.state.hubOffline")
        is HonestSyncState.ConcurrentConflict -> kfTr("sync.state.conflict")
        is HonestSyncState.HistoryGapPaused -> kfTr("sync.state.gap")
    }


@Composable
private fun SyncOverview(
    uiState: VaultUiState,
    controller: VaultController,
    onOpen: (SettingsPage) -> Unit,
    onOpenConflict: (ConflictBranch) -> Unit,
    onToast: (String) -> Unit
) {
    val profile = uiState.activeProfile ?: return
    val palette = LocalIndigo.current
    SettingsList {
        Box(Modifier.fillMaxWidth().background(Brush.horizontalGradient(listOf(palette.tint, palette.bloom)),
            RoundedCornerShape(22.dp))) {
            EtchedWavesBackground(Modifier.matchParentSize(), alpha = 0.10f)
            Row(
                Modifier.fillMaxWidth().heightIn(min = 130.dp).padding(17.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                        Icon(KeyfoldIcons.PersonFill, null, Modifier.size(15.dp), tint = palette.brand)
                        Text(profile.displayName, color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Text(profile.syncDisplayTitle(),
                        color = if (profile.hasConflict || profile.missingParentHex != null) palette.danger else palette.ink,
                        fontWeight = FontWeight.Bold, fontSize = 20.sp, lineHeight = 26.sp)
                    Text(kfTr("settings.summary", "vaults" to uiState.vaults.size, "items" to uiState.items.size),
                        color = palette.sub, fontSize = 13.sp, lineHeight = 18.sp)
                }
                SyncDeviceArt(profile.synologyHub != null, Modifier.size(118.dp, 72.dp))
            }
        }
        SettingsGroup(kfTr("settings.methods")) {
            SettingsRow(KeyfoldIcons.Radiowaves, kfTr("sync.lanTitle"),
                subtitle = kfTr(if (uiState.hasSyncRecords) "settings.nearbyHint" else "auth.receivePairing")) {
                onOpen(SettingsPage.NEARBY)
            }
            SettingsDivider()
            SettingsRow(KeyfoldIcons.ServerRack, kfTr("sync.hubTitle"),
                subtitle = profile.synologyHub?.let { if (it.isWaitingForApproval) kfTr("sync.hubAskWaiting") else it.hostDisplay }
                    ?: kfTr("settings.hubHint")) {
                onOpen(SettingsPage.HUB)
            }
        }
        SettingsGroup(kfTr("settings.options")) {
            SettingsRow(KeyfoldIcons.LockShield, kfTr("sync.whileLockedTitle"),
                subtitle = kfTr("settings.lockedHint"), trailing = {
                    val description = kfTr("sync.whileLockedTitle") + ". " + kfTr("sync.whileLockedSub")
                    Switch(
                        checked = profile.syncWhileLocked,
                        onCheckedChange = { controller.setSyncWhileLocked(it) },
                        modifier = Modifier.semantics { contentDescription = description }
                    )
                })
        }
        SettingsGroup(kfTr("settings.devicesRecords")) {
            SettingsRow(KeyfoldIcons.Phone, kfTr("settings.devices"), kfTr("settings.deviceCount", "count" to profile.trustedPeers.size + 1)) {
                onOpen(SettingsPage.DEVICES)
            }
            SettingsDivider()
            if (uiState.conflicts.isEmpty() && !profile.hasConflict) {
                SettingsRow(KeyfoldIcons.Branch, kfTr("sync.conflictsTitle"), kfTr("settings.noConflict"))
            } else {
                uiState.conflicts.forEachIndexed { index, conflict ->
                    if (index > 0) SettingsDivider()
                    SettingsRow(KeyfoldIcons.Branch, conflict.itemTitle, subtitle = kfTr("sync.conflictsTitle")) {
                        onOpenConflict(conflict)
                    }
                }
            }
        }
        if (profile.missingParentHex != null) HistoryGapActions(controller, onToast)
        SyncActivityLog(uiState)
    }
}

internal val VaultUiState.hasSyncRecords: Boolean
    get() = items.isNotEmpty() || conflicts.isNotEmpty()

@Composable
private fun IdentitySecurityScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpen: (SettingsPage) -> Unit,
    onChangePassword: () -> Unit,
    onExportBackup: () -> Unit,
    onLockNow: () -> Unit
) {
    val profile = uiState.activeProfile ?: return
    var preview by remember { mutableStateOf(false) }
    if (preview) {
        BackHandler { preview = false }
        PrivacyShieldOverlay(onEndPreview = { preview = false })
        return
    }
    SettingsList {
        DeviceUnlockSettings(controller, profile)
        SettingsGroup(kfTr("settings.protection")) {
            SettingsRow(
                KeyfoldIcons.LockRotation, kfTr("auth.changePassword"),
                subtitle = if (controller.shouldReplaceMasterPassword) kfTr("masterPassword.weakNow") else null,
                onClick = onChangePassword
            )
            SettingsDivider()
            SettingsRow(KeyfoldIcons.Lock, kfTr("settings.autoLock"), kfTr("settings.background"))
            SettingsDivider()
            SettingsRow(KeyfoldIcons.Privacy, kfTr("settings.shield")) { preview = true }
        }
        SettingsGroup(kfTr("settings.recovery")) {
            RecoveryCard { onOpen(SettingsPage.KIT) }
        }
        BackupSettings(rememberBackupStatus(uiState, controller), onExportBackup)
        SettingsGroup(kfTr("settings.devices"), kfTr("settings.deviceCount", "count" to profile.trustedPeers.size + 1)) {
            SettingsRow(KeyfoldIcons.Phone, Build.MODEL, kfTr("settings.current")) { onOpen(SettingsPage.DEVICES) }
            SettingsDivider()
            SettingsRow(KeyfoldIcons.SyncArrows, kfTr(if (uiState.hasSyncRecords) "sync.pairTabSend" else "auth.receivePairing")) {
                onOpen(SettingsPage.SYNC)
            }
        }
        IndigoSecondaryButton(text = kfTr("app.lockNow"), icon = KeyfoldIcons.Lock, onClick = onLockNow)
    }
}

@Composable
private fun DevicesScreen(profile: IdentityProfile, controller: VaultController, onOpen: (SettingsPage) -> Unit) {
    SettingsList {
        SettingsGroup(profile.displayName) {
            SettingsRow(KeyfoldIcons.Phone, Build.MODEL, kfTr("settings.current"))
            profile.trustedPeers.forEach { peer ->
                SettingsDivider()
                SettingsRow(KeyfoldIcons.LockShield, peer.name, subtitle = controller.lanLabel(peer))
            }
        }
        GroupedCard(contentPadding = 0.dp) {
            SettingsRow(KeyfoldIcons.Lock, kfTr("settings.securityStatus")) { onOpen(SettingsPage.PROTECTION) }
        }
    }
}

@Composable
private fun DeviceProtectionScreen(profile: IdentityProfile, controller: VaultController, onToast: (String) -> Unit) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    SettingsList {
        GroupedCard(contentPadding = 0.dp) {
            SettingsRow(KeyfoldIcons.Clipboard, kfTr("ui.syncSpaceID"), subtitle = profile.spaceIDString) {
                SecureClipboardHelper.copySensitive(context, "Keyfold Space ID", profile.spaceIDString)
                onToast(KeyfoldI18n.tr(context, "settings.spaceCopied"))
            }
        }
        GroupedCard {
            val hasKey = controller.hasLocalSecretKey(profile)
            SecuritySpecRow("本机解锁信息", if (hasKey) "由 Android 保护" else "缺失（需应急卡恢复）", if (hasKey) palette.ok else palette.danger)
            HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
            SecuritySpecRow("屏幕保护", "禁止截屏，切到后台自动锁定", palette.ok)
            HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
            SecuritySpecRow("系统云备份", "不包含保险库数据", palette.ok)
            HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
            SecuritySpecRow("本机记录", "加密保存", palette.brand)
        }
    }
}

@Composable
private fun EmergencyKitScreen(controller: VaultController, onToast: (String) -> Unit) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var password by remember { mutableStateOf("") }
    var verifying by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    var payload by remember { mutableStateOf<EmergencyKitDocumentPayload?>(null) }
    SettingsList {
        val kit = payload
        if (kit == null) {
            Text(kfTr("settings.verifyHint"), color = palette.sub)
            OutlinedTextField(
                value = password,
                onValueChange = { password = it; failed = false },
                label = { Text(kfTr("auth.masterPassword")) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                enabled = !verifying
            )
            if (failed) Text(kfTr("settings.verifyFailed"), color = palette.danger)
            IndigoPrimaryButton(text = kfTr("settings.verify"), enabled = !verifying && password.isNotEmpty()) {
                verifying = true
                scope.launch {
                    try {
                        payload = controller.verifiedEmergencyKit(password)
                        failed = payload == null
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        failed = true
                    } finally {
                        password = ""
                        verifying = false
                    }
                }
            }
        } else {
            EmergencyKeyCard(identityName = kit.profileName, groups = kit.groups)
            EmergencyKitExportActionsBar(payload = kit, onFeedback = onToast)
            if (controller.hasEmergencyKitItemInVault()) {
                Text(kfTr("kit.storedInVaultBadge"), color = palette.ok, fontWeight = FontWeight.SemiBold)
            } else {
                IndigoSecondaryButton(text = kfTr("kit.storeInVaultBtn")) {
                    runCatching {
                        controller.saveEmergencyKitToDefaultVault()
                        onToast(KeyfoldI18n.tr(context, "kit.storedInVaultToast"))
                    }.onFailure { onToast(it.message ?: KeyfoldI18n.tr(context, "settings.failed")) }
                }
            }
            Text(kfTr("kit.storeInVaultSub"), color = palette.sub, fontSize = 14.sp)
        }
    }
}
