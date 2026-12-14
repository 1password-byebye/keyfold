package app.keyfold.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.windowInsetsPadding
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
import app.keyfold.android.core.ConflictBranch
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.VaultController
import kotlinx.coroutines.delay

private sealed class ModalRoute {
    data object None : ModalRoute()
    data object CreateIdentity : ModalRoute()
    data object RecoverEmergencyKit : ModalRoute()
    data object ChangeMasterPassword : ModalRoute()
    data class Pairing(val initialMode: Int) : ModalRoute()
    data class PlatformAccounts(val domain: String) : ModalRoute()
    data class AccountDetail(val accountId: String, val returnDomain: String? = null) : ModalRoute()
    data class Editor(val mode: AccountEditorMode, val returnDomain: String? = null) : ModalRoute()
    data class ConflictMerge(val conflict: ConflictBranch) : ModalRoute()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KeyfoldAndroidApp(controller: VaultController) {
    val context = LocalContext.current
    LaunchedEffect(Unit) {
        KeyfoldI18n.init(context)
    }
    val uiState by controller.uiState.collectAsState()
    var selectedTab by remember { mutableStateOf(AppTab.VAULT) }
    var modalRoute by remember { mutableStateOf<ModalRoute>(ModalRoute.None) }
    var showIdentitySheet by remember { mutableStateOf(false) }
    var toastMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(toastMessage) {
        if (toastMessage != null) {
            delay(KfMotion.TOAST_MS)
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
        }
    }

    KeyfoldTheme {
        Box(modifier = Modifier.fillMaxSize()) {
            when (val route = modalRoute) {
                is ModalRoute.CreateIdentity -> CreateIdentityWizardScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onFinished = {
                        modalRoute = ModalRoute.None
                        selectedTab = AppTab.VAULT
                        toastMessage = "新身份已创建并离线加密就绪"
                    }
                )

                is ModalRoute.RecoverEmergencyKit -> RecoveryScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onRecovered = {
                        modalRoute = ModalRoute.None
                        selectedTab = AppTab.VAULT
                        toastMessage = "离线应急卡验证通过，保险库已恢复"
                    }
                )

                is ModalRoute.ChangeMasterPassword -> ChangeMasterPasswordScreen(
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onSuccess = {
                        modalRoute = ModalRoute.None
                        toastMessage = "主密码已更新，根密钥已重新封装"
                    }
                )

                is ModalRoute.Pairing -> FaceToFacePairingScreen(
                    uiState = uiState,
                    controller = controller,
                    initialMode = route.initialMode,
                    onBack = { modalRoute = ModalRoute.None },
                    onToast = { toastMessage = it }
                )

                is ModalRoute.PlatformAccounts -> PlatformAccountsScreen(
                    domain = route.domain,
                    uiState = uiState,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onOpenAccount = { acc -> modalRoute = ModalRoute.AccountDetail(acc.id, route.domain) },
                    onAddAccountForPlatform = { dom, title ->
                        modalRoute = ModalRoute.Editor(AccountEditorMode.AddToPlatform(dom, title), route.domain)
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
                        toastMessage = "已通过 Rust 核心 AES-256-GCM 加密保存"
                        modalRoute = ModalRoute.AccountDetail(saved.id, route.returnDomain)
                    }
                )

                is ModalRoute.ConflictMerge -> ConflictMergeScreen(
                    conflict = route.conflict,
                    controller = controller,
                    onBack = { modalRoute = ModalRoute.None },
                    onMerged = {
                        modalRoute = ModalRoute.None
                        toastMessage = "双父合并完成，历史已收敛至 SingleHead"
                    }
                )

                ModalRoute.None -> {
                    when {
                        uiState.profiles.isEmpty() -> WelcomeScreen(
                            onCreateIdentity = { modalRoute = ModalRoute.CreateIdentity },
                            onRecoverEmergencyKit = { modalRoute = ModalRoute.RecoverEmergencyKit },
                            onReceivePairing = { modalRoute = ModalRoute.Pairing(initialMode = 0) }
                        )

                        !uiState.isUnlocked -> UnlockScreen(
                            uiState = uiState,
                            controller = controller,
                            onOpenIdentityPicker = { showIdentitySheet = true },
                            onCreateIdentity = { modalRoute = ModalRoute.CreateIdentity },
                            onRecoverEmergencyKit = { modalRoute = ModalRoute.RecoverEmergencyKit },
                            onReceivePairing = { modalRoute = ModalRoute.Pairing(initialMode = 0) }
                        )

                        else -> {
                            Box(modifier = Modifier.fillMaxSize()) {
                                when (selectedTab) {
                                    AppTab.VAULT -> VaultHomeScreen(
                                        uiState = uiState,
                                        controller = controller,
                                        onOpenIdentityPicker = { showIdentitySheet = true },
                                        onOpenSyncTab = { selectedTab = AppTab.SYNC },
                                        onAddLogin = { modalRoute = ModalRoute.Editor(AccountEditorMode.NewLogin) },
                                        onOpenPlatform = { g -> modalRoute = ModalRoute.PlatformAccounts(g.domain) },
                                        onOpenAccount = { acc -> modalRoute = ModalRoute.AccountDetail(acc.id) },
                                        onLock = {
                                            controller.lockCurrentSession()
                                            toastMessage = "已锁定并清零内存根密钥"
                                        }
                                    )

                                    AppTab.SYNC -> SyncHubScreen(
                                        uiState = uiState,
                                        controller = controller,
                                        onOpenPairing = { modalRoute = ModalRoute.Pairing(initialMode = 1) },
                                        onOpenConflictMerge = { c -> modalRoute = ModalRoute.ConflictMerge(c) },
                                        onToast = { toastMessage = it }
                                    )

                                    AppTab.AUTOFILL -> AutofillPreviewScreen(
                                        uiState = uiState,
                                        controller = controller,
                                        onToast = { toastMessage = it }
                                    )

                                    AppTab.SECURITY -> IdentitySecurityScreen(
                                        uiState = uiState,
                                        controller = controller,
                                        onOpenIdentityPicker = { showIdentitySheet = true },
                                        onChangeMasterPassword = { modalRoute = ModalRoute.ChangeMasterPassword },
                                        onLockNow = {
                                            controller.lockCurrentSession()
                                            toastMessage = "已锁定并清零内存根密钥"
                                        },
                                        onToast = { toastMessage = it }
                                    )
                                }

                                Box(modifier = Modifier.align(Alignment.BottomCenter)) {
                                    FloatingPillBottomBar(
                                        selectedTab = selectedTab,
                                        syncBadgeCount = uiState.conflicts.size +
                                            (if (uiState.activeProfile?.missingParentHex != null) 1 else 0),
                                        onSelect = { selectedTab = it }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (showIdentitySheet) {
                ModalBottomSheet(
                    onDismissRequest = { showIdentitySheet = false },
                    shape = KfSheetShape,
                    containerColor = LocalIndigo.current.bg
                ) {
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

            // Toast: bottom-centre, above the floating tab bar when it is showing (spec §8 Toast)
            val tabBarVisible = modalRoute == ModalRoute.None && uiState.profiles.isNotEmpty() && uiState.isUnlocked
            toastMessage?.let { msg ->
                DesignToastBanner(
                    message = msg,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .windowInsetsPadding(WindowInsets.navigationBars.union(WindowInsets.ime))
                        .padding(bottom = if (tabBarVisible) KfLayout.tabBarClearance else KfSpace.s24)
                )
            }

            // Automatic Privacy Shield Overlay on Background
            if (uiState.isPrivacyShieldActive) {
                PrivacyShieldOverlay()
            }
        }
    }
}
