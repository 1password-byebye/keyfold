package app.keyfold.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.keyfold.android.core.AndroidCredentialExchange
import app.keyfold.android.core.AppUpdater
import app.keyfold.android.core.ConflictBranch
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.VaultController
import kotlinx.coroutines.delay

private sealed class ModalRoute {
    data object None : ModalRoute()
    data object CreateIdentity : ModalRoute()
    data object RecoverEmergencyKit : ModalRoute()
    data object ChangeMasterPassword : ModalRoute()
    data class Pairing(val receiving: Boolean) : ModalRoute()
    data class PlatformAccounts(val domain: String) : ModalRoute()
    data class AccountDetail(val accountId: String, val returnDomain: String? = null) : ModalRoute()
    data class Editor(val mode: AccountEditorMode, val returnDomain: String? = null) : ModalRoute()
    data class ConflictMerge(val conflict: ConflictBranch) : ModalRoute()
    data object ArchivedList : ModalRoute()
    data object RecentlyDeletedList : ModalRoute()
    data class ArchivedDetail(val itemId: String) : ModalRoute()
    data class DeletedDetail(val itemId: String) : ModalRoute()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KeyfoldAndroidApp(
    controller: VaultController,
    onDeviceAuthInFlightChange: ((Boolean) -> Unit)? = null
) {
    val context = LocalContext.current
    LaunchedEffect(Unit) {
        KeyfoldI18n.init(context)
    }
    val uiState by controller.uiState.collectAsState()
    var selectedTab by remember { mutableStateOf(AppTab.VAULT) }
    var settings by remember(uiState.selectedProfileId, uiState.isUnlocked) { mutableStateOf(SettingsNavigation()) }
    val appearance = rememberAppearance()
    var modalRoute by remember { mutableStateOf<ModalRoute>(ModalRoute.None) }
    var showIdentitySheet by remember { mutableStateOf(false) }
    var toastMessage by remember { mutableStateOf<String?>(null) }
    val updater = remember { AppUpdater.get(context.applicationContext) }
    val updates by updater.state.collectAsState()
    var mayAskAboutUpdates by remember { mutableStateOf(false) }
    var suppressedManualLockProfileId by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(uiState.isUnlocked, uiState.selectedProfileId) {
        if (uiState.isUnlocked || uiState.selectedProfileId != suppressedManualLockProfileId) {
            suppressedManualLockProfileId = null
        }
    }

    LaunchedEffect(
        uiState.isUnlocked,
        uiState.selectedProfileId,
        uiState.profiles.map { "${it.id}:${it.syncWhileLocked}:${it.lanLinks?.size ?: 0}" }
    ) {
        if (uiState.isUnlocked) {
            runCatching { controller.prepareForLANSync() }
                .onFailure { toastMessage = KeyfoldI18n.tr(context, "settings.lanRetry") }
        } else {
            runCatching { controller.prepareLockedPassiveSync() }
        }
    }

    LaunchedEffect(uiState.profiles.map { "${it.id}:${it.displayName}" }) {
        AndroidCredentialExchange.syncExportRegistration(context, uiState.profiles)
    }

    LaunchedEffect(toastMessage) {
        toastMessage?.let { shown ->
            // Backup messages say where to keep the file and take longer to read.
            delay((shown.length * 80L).coerceIn(2600L, 9000L))
            toastMessage = null
        }
    }

    // Reset unlocked-only routes when session locks
    LaunchedEffect(uiState.isUnlocked) {
        if (!uiState.isUnlocked) {
            if (modalRoute !is ModalRoute.CreateIdentity &&
                modalRoute !is ModalRoute.RecoverEmergencyKit &&
                modalRoute !is ModalRoute.Pairing
            ) {
                modalRoute = ModalRoute.None
            }
            mayAskAboutUpdates = false
        } else {
            updater.checkIfDue()
            // Only after an unlock: the question must not interrupt creating or restoring an identity.
            mayAskAboutUpdates = modalRoute is ModalRoute.None
        }
    }

    val exportBackup = rememberBackupExport(controller) { toastMessage = it }
    val open: (SettingsPage) -> Unit = { settings = settings.open(it) }
    val back: () -> Unit = { settings = settings.back() }
    val lock: () -> Unit = {
        suppressedManualLockProfileId = uiState.selectedProfileId
        controller.lockCurrentSession()
        toastMessage = KeyfoldI18n.tr(context, "auth.lockedToast")
    }
    val dark = when (appearance.value) {
        AppAppearance.SYSTEM -> isSystemInDarkTheme()
        AppAppearance.LIGHT -> false
        AppAppearance.DARK -> true
    }
    KeyfoldTheme(darkTheme = dark) {
        SystemBarAppearance(dark)
        Box(modifier = Modifier.fillMaxSize()) {
            when (val route = modalRoute) {
                is ModalRoute.CreateIdentity -> CreateIdentityWizardScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onFinished = {
                        modalRoute = ModalRoute.None
                        selectedTab = AppTab.VAULT
                        toastMessage = KeyfoldI18n.tr(context, "auth.created")
                    }
                )

                is ModalRoute.RecoverEmergencyKit -> RecoveryScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onRecovered = {
                        modalRoute = ModalRoute.None
                        selectedTab = AppTab.VAULT
                        toastMessage = KeyfoldI18n.tr(context, "backup.restored")
                    }
                )

                is ModalRoute.ChangeMasterPassword -> ChangeMasterPasswordScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onSuccess = {
                        modalRoute = ModalRoute.None
                        toastMessage = KeyfoldI18n.tr(context, "auth.passwordChanged")
                    }
                )

                is ModalRoute.Pairing -> FaceToFacePairingScreen(
                    uiState = uiState,
                    controller = controller,
                    receiving = route.receiving,
                    onBack = { modalRoute = ModalRoute.None },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.PlatformAccounts -> PlatformAccountsScreen(
                    domain = route.domain,
                    uiState = uiState,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onOpenAccount = { acc -> modalRoute = ModalRoute.AccountDetail(acc.id, route.domain) },
                    onAddAccountForPlatform = { doms, title ->
                        modalRoute = ModalRoute.Editor(AccountEditorMode.AddToPlatform(doms, title), route.domain)
                    },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.AccountDetail -> AccountDetailScreen(
                    accountId = route.accountId,
                    uiState = uiState,
                    controller = controller,
                    onBack = {
                        modalRoute = route.returnDomain?.let { ModalRoute.PlatformAccounts(it) } ?: ModalRoute.None
                    },
                    onSwitchAccount = { acc ->
                        modalRoute = ModalRoute.AccountDetail(acc.id, route.returnDomain)
                    },
                    onEditAccount = { acc ->
                        modalRoute = ModalRoute.Editor(AccountEditorMode.EditAccount(acc), route.returnDomain)
                    },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.Editor -> AddOrEditAccountScreen(
                    mode = route.mode,
                    controller = controller,
                    onBack = {
                        modalRoute = route.returnDomain?.let { ModalRoute.PlatformAccounts(it) } ?: ModalRoute.None
                    },
                    onSaved = { saved ->
                        toastMessage = KeyfoldI18n.tr(context, "app.savedEncrypted")
                        modalRoute = ModalRoute.AccountDetail(saved.id, route.returnDomain)
                    }
                )

                is ModalRoute.ConflictMerge -> ConflictMergeScreen(
                    conflict = route.conflict,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onMerged = {
                        modalRoute = ModalRoute.None
                        toastMessage = KeyfoldI18n.tr(context, "sync.resolved")
                    }
                )

                is ModalRoute.ArchivedList -> ArchivedItemsScreen(
                    uiState = uiState,
                    onBack = { modalRoute = ModalRoute.None },
                    onOpenItem = { item -> modalRoute = ModalRoute.ArchivedDetail(item.id) }
                )

                is ModalRoute.RecentlyDeletedList -> RecentlyDeletedScreen(
                    uiState = uiState,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onOpenItem = { item -> modalRoute = ModalRoute.DeletedDetail(item.id) },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.ArchivedDetail -> ArchivedItemDetailScreen(
                    itemId = route.itemId,
                    uiState = uiState,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.ArchivedList },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.DeletedDetail -> DeletedItemDetailScreen(
                    itemId = route.itemId,
                    uiState = uiState,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.RecentlyDeletedList },
                    onToast = { toastMessage = it }
                )

                ModalRoute.None -> {
                    when {
                        uiState.profiles.isEmpty() -> WelcomeScreen(
                            onCreateIdentity = { modalRoute = ModalRoute.CreateIdentity },
                            onRecoverEmergencyKit = { modalRoute = ModalRoute.RecoverEmergencyKit },
                            onReceivePairing = { modalRoute = ModalRoute.Pairing(receiving = true) }
                        )

                        !uiState.isUnlocked -> UnlockScreen(
                            uiState = uiState,
                            controller = controller,
                            suppressAutoQuickUnlock = suppressedManualLockProfileId != null && suppressedManualLockProfileId == uiState.selectedProfileId,
                            identityPickerOpen = showIdentitySheet,
                            onDeviceAuthInFlightChange = onDeviceAuthInFlightChange,
                            onOpenIdentityPicker = { showIdentitySheet = true },
                            onCreateIdentity = { modalRoute = ModalRoute.CreateIdentity },
                            onRecoverEmergencyKit = { modalRoute = ModalRoute.RecoverEmergencyKit },
                            onReceivePairing = { modalRoute = ModalRoute.Pairing(receiving = true) }
                        )

                        else -> {
                            Box(modifier = Modifier.fillMaxSize()) {
                                val page = settings.page
                                if (page != null) {
                                    BackHandler(enabled = !uiState.isImportInProgress, onBack = back)
                                    SettingsDetail(
                                        page = page,
                                        uiState = uiState,
                                        controller = controller,
                                        appearance = appearance,
                                        updater = updater,
                                        onOpen = open,
                                        onBack = back,
                                        onLock = lock,
                                        onOpenPairing = { modalRoute = ModalRoute.Pairing(receiving = it) },
                                        onOpenConflict = { modalRoute = ModalRoute.ConflictMerge(it) },
                                        onChangePassword = { modalRoute = ModalRoute.ChangeMasterPassword },
                                        onExportBackup = exportBackup,
                                        onToast = { toastMessage = it }
                                    )
                                } else {
                                    when (selectedTab) {
                                        AppTab.VAULT -> VaultHomeScreen(
                                            uiState = uiState,
                                            controller = controller,
                                            onOpenIdentityPicker = { showIdentitySheet = true },
                                            onOpenSyncTab = { open(SettingsPage.SYNC) },
                                            onOpenBackup = { open(SettingsPage.SECURITY) },
                                            onAddLogin = { modalRoute = ModalRoute.Editor(AccountEditorMode.NewLogin) },
                                            onOpenPlatform = { g -> modalRoute = ModalRoute.PlatformAccounts(g.domain) },
                                            onOpenAccount = { acc -> modalRoute = ModalRoute.AccountDetail(acc.id) },
                                            onOpenArchived = { modalRoute = ModalRoute.ArchivedList },
                                            onOpenRecentlyDeleted = { modalRoute = ModalRoute.RecentlyDeletedList },
                                            onLock = lock,
                                            onToast = { toastMessage = it }
                                        )

                                        AppTab.AUTOFILL -> AutofillPreviewScreen(
                                            uiState = uiState,
                                            controller = controller,
                                            onLock = lock,
                                            onToast = { toastMessage = it }
                                        )

                                        AppTab.SETTINGS -> SettingsHome(
                                            uiState = uiState,
                                            newVersion = updates.offer?.version,
                                            onOpen = open,
                                            onSwitchIdentity = { showIdentitySheet = true },
                                            onLock = lock
                                        )
                                    }

                                    Box(modifier = Modifier.align(Alignment.BottomCenter)) {
                                        FloatingPillBottomBar(
                                            selectedTab = selectedTab,
                                            syncBadgeCount = uiState.conflicts.size +
                                                (if (uiState.activeProfile?.missingParentHex != null) 1 else 0),
                                            updateAvailable = updates.offer != null,
                                            onSelect = { selectedTab = it }
                                        )
                                    }
                                    if (mayAskAboutUpdates && updates.supported && updates.auto == null) {
                                        UpdateQuestion(onAnswer = updater::setAuto)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (showIdentitySheet) {
                ModalBottomSheet(onDismissRequest = { showIdentitySheet = false }) {
                    IdentitySwitcherContent(
                        profiles = uiState.profiles,
                        selectedId = uiState.activeProfile?.id,
                        onSelect = { id ->
                            showIdentitySheet = false
                            controller.switchIdentity(id)
                        },
                        onCreateNew = {
                            showIdentitySheet = false
                            modalRoute = ModalRoute.CreateIdentity
                        },
                        onRecover = {
                            showIdentitySheet = false
                            modalRoute = ModalRoute.RecoverEmergencyKit
                        }
                    )
                }
            }

            // Toast Banner
            toastMessage?.let { msg ->
                DesignToastBanner(
                    message = msg,
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .statusBarsPadding()
                        .padding(top = 12.dp, start = 20.dp, end = 20.dp)
                )
            }

            // Automatic Privacy Shield Overlay on Background
            if (uiState.isPrivacyShieldActive) {
                PrivacyShieldOverlay()
            }

            if (uiState.isImportInProgress) {
                ImportInProgressOverlay(onLock = { controller.lockCurrentSession() })
            }
        }
    }
}
