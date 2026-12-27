package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.CreatedIdentityReceipt
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.MasterPasswordStrength
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.launch
import java.util.Base64

// MARK: - Welcome Screen

@Composable
fun WelcomeScreen(
    onCreateIdentity: () -> Unit,
    onRecoverEmergencyKit: () -> Unit,
    onReceivePairing: () -> Unit
) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
    ) {
        // Soft indigo hero bloom + etched waves
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(340.dp)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(palette.bloom.copy(alpha = 0.65f), palette.bg)
                    )
                )
        )
        EtchedWavesBackground(
            modifier = Modifier
                .fillMaxWidth()
                .height(280.dp),
            alpha = 0.14f
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .padding(horizontal = 24.dp, vertical = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                KeyfoldLanguagePillButton()
            }
            Spacer(modifier = Modifier.height(20.dp))
            KeyfoldBrandIcon(width = 160.dp)
            Spacer(modifier = Modifier.height(28.dp))
            Text(
                text = kfTr("app.name"),
                color = palette.ink,
                fontSize = 34.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.5).sp
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = kfTr("app.tagline"),
                color = palette.brand,
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = kfTr("auth.welcomeMeta"),
                color = palette.sub,
                fontSize = 13.5.sp,
                lineHeight = 20.sp,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.weight(1f))

            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                IndigoPrimaryButton(text = kfTr("auth.createFirst"), onClick = onCreateIdentity)
                IndigoSecondaryButton(text = kfTr("auth.receivePairing"), onClick = onReceivePairing)
                TextButton(
                    onClick = onRecoverEmergencyKit,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        kfTr("auth.recoverOffline"),
                        color = palette.brand,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

// MARK: - Multi-Identity Unlock Screen

@Composable
fun UnlockScreen(
    uiState: VaultUiState,
    controller: VaultController,
    suppressAutoQuickUnlock: Boolean = false,
    identityPickerOpen: Boolean = false,
    onDeviceAuthInFlightChange: ((Boolean) -> Unit)? = null,
    onOpenIdentityPicker: () -> Unit,
    onCreateIdentity: () -> Unit,
    onRecoverEmergencyKit: () -> Unit,
    onReceivePairing: () -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val profile = uiState.activeProfile
    var masterPassword by remember(profile?.id) { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(290.dp)
                .background(
                    Brush.verticalGradient(
                        colors = listOf(palette.bloom.copy(alpha = 0.55f), palette.bg)
                    )
                )
        )
        EtchedWavesBackground(
            modifier = Modifier
                .fillMaxWidth()
                .height(240.dp),
            alpha = 0.12f
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (profile != null) {
                    IdentityCapsuleButton(profile = profile, onClick = onOpenIdentityPicker)
                } else {
                    Spacer(modifier = Modifier.size(1.dp))
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    KeyfoldLanguagePillButton()
                    TextButton(onClick = onCreateIdentity) {
                        Icon(KeyfoldIcons.Plus, contentDescription = null, tint = palette.brand, modifier = Modifier.size(18.dp))
                        Text(kfTr("app.add"), color = palette.brand, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            Spacer(modifier = Modifier.height(34.dp))
            KeyfoldBrandIcon(width = 128.dp)
            Spacer(modifier = Modifier.height(20.dp))

            Text(
                text = profile?.displayName ?: kfTr("app.name"),
                color = palette.ink,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = kfTr("auth.unlockSubtitle"),
                color = palette.sub,
                fontSize = 13.5.sp
            )

            if (!uiState.lastPairedNotice.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(14.dp))
                DesignCallout(
                    title = "配对成功",
                    body = uiState.lastPairedNotice,
                    tone = CalloutTone.OK
                )
            }

            Spacer(modifier = Modifier.height(24.dp))

            GroupedCard(contentPadding = 16.dp) {
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = {
                        masterPassword = it
                        controller.clearError()
                    },
                    label = { Text(kfTr("auth.masterPassword")) },
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    trailingIcon = {
                        TextButton(onClick = { showPassword = !showPassword }) {
                            Text(if (showPassword) kfTr("app.hide") else kfTr("app.show"), color = palette.brand, fontSize = 12.sp)
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                if (!uiState.lastErrorMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = uiState.lastErrorMessage,
                        color = palette.danger,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))
                IndigoPrimaryButton(
                    text = if (uiState.isBusy) kfTr("auth.unlocking") else kfTr("auth.unlockBtn"),
                    enabled = !uiState.isBusy && masterPassword.isNotEmpty()
                ) {
                    scope.launch {
                        val ok = controller.unlockSelectedIdentity(masterPassword)
                        if (ok) {
                            masterPassword = ""
                            controller.clearPairedNotice()
                        }
                    }
                }
                DeviceUnlockButton(
                    controller = controller,
                    state = uiState,
                    autoPrompt = true,
                    suppressAutoPrompt = suppressAutoQuickUnlock,
                    hasTypedPassword = masterPassword.isNotEmpty(),
                    blockedByModal = identityPickerOpen,
                    onAuthInFlightChange = onDeviceAuthInFlightChange
                ) { ok ->
                    if (ok) {
                        masterPassword = ""
                        controller.clearPairedNotice()
                    }
                }
            }

            if (profile != null && profile.syncWhileLocked &&
                (profile.unverifiedLockedObjectCount > 0 || profile.trustedPeers.isNotEmpty() || profile.synologyHub?.isApprovedByDSM == true)
            ) {
                Spacer(modifier = Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (profile.unverifiedLockedObjectCount > 0) palette.okBg else palette.tint
                ) {
                    Text(
                        text = if (profile.unverifiedLockedObjectCount > 0) {
                            kfTr("sync.lockedWaitingBadge", "count" to profile.unverifiedLockedObjectCount)
                        } else {
                            kfTr("sync.lockedStandby")
                        },
                        color = if (profile.unverifiedLockedObjectCount > 0) palette.ok else palette.brand,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
                if (profile.synologyHub?.isApprovedByDSM == true) {
                    TextButton(
                        enabled = !uiState.isSyncing,
                        onClick = { scope.launch { controller.syncSynologyHubWhileLocked(profile.id) } }
                    ) {
                        Text(kfTr("sync.lockedSyncHubBtn"), color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (!uiState.lockedSyncNotice.isNullOrBlank()) {
                    Text(
                        text = uiState.lockedSyncNotice,
                        color = palette.sub,
                        fontSize = 12.sp
                    )
                }
            }

            if (uiState.isBusy) {
                Spacer(modifier = Modifier.height(14.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = palette.brand)
                    Text("正在检查主密码…", color = palette.muted, fontSize = 12.sp)
                }
            }

            Spacer(modifier = Modifier.height(22.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly
            ) {
                TextButton(onClick = onReceivePairing) {
                    Text(kfTr("auth.receivePairing"), color = palette.brand, fontSize = 13.sp)
                }
                TextButton(onClick = onRecoverEmergencyKit) {
                    Text(kfTr("auth.recoverOffline"), color = palette.brand, fontSize = 13.sp)
                }
            }
        }
    }
}

// MARK: - 3-Step Create Identity Wizard

@Composable
fun CreateIdentityWizardScreen(
    controller: VaultController,
    onBack: () -> Unit,
    onFinished: () -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()

    var step by remember { mutableIntStateOf(1) }
    var name by remember { mutableStateOf("") }
    var glyph by remember { mutableStateOf(IdentityGlyph.USER) }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var isCreating by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var receipt by remember { mutableStateOf<CreatedIdentityReceipt?>(null) }
    var verifyGroup3 by remember { mutableStateOf("") }

    val strength = remember(password, name) { RustCryptoCore.assessMasterPassword(password, name) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (step < 3) {
                IconButton(onClick = { if (step == 1) onBack() else step-- }) {
                    Icon(KeyfoldIcons.ChevronLeft, contentDescription = "返回", tint = palette.ink)
                }
            }
            Column {
                Text("创建本地身份", color = palette.ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text("第 $step / 3 步", color = palette.muted, fontSize = 12.5.sp)
            }
        }

        // Step indicator bars
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (i in 1..3) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(4.dp)
                        .clip(RoundedCornerShape(99.dp))
                        .background(if (i <= step) palette.action else palette.line)
                )
            }
        }

        when (step) {
            1 -> {
                GroupedCard {
                    Text("身份名称和图标", color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        "每个身份都有自己的主密码和记录。你可以用不同身份分开管理工作和生活。",
                        color = palette.sub,
                        fontSize = 13.sp,
                        lineHeight = 18.sp
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it; errorMsg = null },
                        label = { Text("例如：个人、工作、家庭") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Text("选择 21 号靛蓝标识", color = palette.muted, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        IdentityGlyph.entries.forEach { g ->
                            val selected = g == glyph
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(if (selected) palette.tint else Color.Transparent)
                                    .clickable { glyph = g }
                                    .padding(horizontal = 10.dp, vertical = 8.dp)
                            ) {
                                IdentityAvatar(glyph = g, size = 38.dp)
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    g.label,
                                    color = if (selected) palette.brand else palette.muted,
                                    fontSize = 11.5.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal
                                )
                            }
                        }
                    }
                }
                if (errorMsg != null) {
                    Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)
                }
                IndigoPrimaryButton(
                    text = "下一步：设定主密码",
                    enabled = name.trim().isNotEmpty()
                ) {
                    step = 2
                }
            }

            2 -> {
                GroupedCard {
                    Text("设定主密码", color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        "请牢记主密码，Keyfold 无法帮你找回。请把主密码和应急卡分开保管。",
                        color = palette.sub,
                        fontSize = 13.sp,
                        lineHeight = 18.sp
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text(kfTr("auth.masterPassword")) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { showPassword = !showPassword }) {
                                Text(if (showPassword) "隐藏" else "显示", color = palette.brand, fontSize = 12.sp)
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    NewMasterPasswordMeter(strength) { phrase ->
                        password = phrase
                        confirmPassword = phrase
                        showPassword = true
                        errorMsg = null
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it; errorMsg = null },
                        label = { Text(kfTr("auth.confirmPassword")) },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (errorMsg != null) {
                    Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)
                }

                val mismatch = kfTr("auth.errPwMismatch")
                IndigoPrimaryButton(
                    text = if (isCreating) kfTr("auth.creating") else "创建身份和应急卡",
                    enabled = !isCreating && strength.isAccepted && confirmPassword.isNotEmpty()
                ) {
                    if (password != confirmPassword) {
                        errorMsg = mismatch
                        return@IndigoPrimaryButton
                    }
                    isCreating = true
                    errorMsg = null
                    scope.launch {
                        try {
                            val created = controller.createIdentity(name.trim(), glyph, password)
                            receipt = created
                            step = 3
                        } catch (e: Exception) {
                            errorMsg = e.message ?: "创建身份失败"
                        } finally {
                            isCreating = false
                        }
                    }
                }
            }

            3 -> {
                val rec = receipt
                if (rec != null) {
                    var saveInVault by remember { mutableStateOf(true) }
                    var exportFeedback by remember { mutableStateOf<String?>(null) }
                    val kitPayload = remember(rec) {
                        app.keyfold.android.core.EmergencyKitDocumentPayload(
                            profileName = rec.profile.displayName,
                            spaceId = rec.profile.spaceIDString,
                            emergencyKitString = rec.emergencyKitString,
                            groups = rec.emergencyKitGroups,
                            createdAtMs = rec.profile.createdAtMs
                        )
                    }
                    EmergencyKeyCard(
                        identityName = rec.profile.displayName,
                        groups = rec.emergencyKitGroups,
                        highlightIndex = 2 // Group 3 verification
                    )
                    EmergencyKitExportActionsBar(payload = kitPayload) { msg ->
                        exportFeedback = msg
                    }
                    if (exportFeedback != null) {
                        Text(exportFeedback!!, color = palette.ok, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
                    }
                    GroupedCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    kfTr("kit.storeInVaultToggle"),
                                    color = palette.ink,
                                    fontSize = 14.5.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Spacer(modifier = Modifier.height(3.dp))
                                Text(
                                    kfTr("kit.storeInVaultSub"),
                                    color = palette.sub,
                                    fontSize = 12.sp,
                                    lineHeight = 17.sp
                                )
                            }
                            Switch(checked = saveInVault, onCheckedChange = { saveInVault = it })
                        }
                    }
                    DesignCallout(
                        title = kfTr("auth.emergencyKitTitle"),
                        body = "如果原来的设备都无法使用，恢复记录时需要这张应急卡、主密码和加密备份。",
                        tone = CalloutTone.PENDING
                    )
                    GroupedCard {
                        Text(
                            "离线核对：请输入上方高亮的第 3 组字符（不区分大小写）",
                            color = palette.ink,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        val expectedG3 = rec.emergencyKitGroups.getOrNull(2).orEmpty()
                        OutlinedTextField(
                            value = verifyGroup3,
                            onValueChange = { verifyGroup3 = it.uppercase(); errorMsg = null },
                            label = { Text("第 3 组（4 位字符）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        val matched = verifyGroup3.trim().equals(expectedG3, ignoreCase = true)
                        val finishOnboarding = {
                            if (saveInVault) {
                                runCatching { controller.saveEmergencyKitToDefaultVault() }
                            }
                            onFinished()
                        }
                        IndigoPrimaryButton(
                            text = "我已离线保管，进入保险库",
                            enabled = matched,
                            onClick = finishOnboarding
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        TextButton(onClick = finishOnboarding, modifier = Modifier.fillMaxWidth()) {
                            Text("稍后再抄写（仍可在「身份安全」查看）", color = palette.muted, fontSize = 13.sp)
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Offline Emergency Kit Recovery Screen (`KF1-...` + Master Password + KFW1 or Hub)

@Composable
fun RecoveryScreen(
    controller: VaultController,
    onBack: () -> Unit,
    onRecovered: () -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()

    var mode by remember { mutableIntStateOf(0) } // 0 = Self-Hosted Hub, 1 = Offline KFW1 Base64
    var displayName by remember { mutableStateOf("个人") }
    var emergencyKit by remember { mutableStateOf("") }
    var masterPassword by remember { mutableStateOf("") }
    var hubUrl by remember { mutableStateOf("https://nas.home.arpa:8443") }
    var spaceId by remember { mutableStateOf("") }
    var authToken by remember { mutableStateOf("") }
    var wrappedBase64 by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(KeyfoldIcons.ChevronLeft, contentDescription = "返回", tint = palette.ink)
            }
            Text("用应急卡恢复", color = palette.ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        }

        DesignCallout(
            title = "全设备丢失恢复通道",
            body = "请准备好应急卡和主密码，再选择从同步中心还是本机备份恢复。",
            tone = CalloutTone.NEUTRAL
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf("同步中心", "本机备份").forEachIndexed { idx, label ->
                val sel = mode == idx
                Surface(
                    onClick = { mode = idx; errorMsg = null },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(14.dp),
                    color = if (sel) palette.action else palette.card,
                    border = BorderStroke(0.75.dp, palette.line)
                ) {
                    Text(
                        label,
                        color = if (sel) Color.White else palette.ink,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(vertical = 10.dp)
                    )
                }
            }
        }

        GroupedCard {
            OutlinedTextField(
                value = displayName,
                onValueChange = { displayName = it },
                label = { Text("恢复后的身份名称") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = emergencyKit,
                onValueChange = { emergencyKit = it; errorMsg = null },
                label = { Text("应急卡上的 14 组字符（KF1-…）") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = masterPassword,
                onValueChange = { masterPassword = it; errorMsg = null },
                label = { Text("主密码") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(12.dp))
            if (mode == 0) {
                OutlinedTextField(
                    value = hubUrl,
                    onValueChange = { hubUrl = it },
                    label = { Text("群晖 / keyfold-syncd 地址") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = spaceId,
                    onValueChange = { spaceId = it },
                    label = { Text("空间编号（sp_32位十六进制）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = authToken,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    onValueChange = { authToken = it },
                    label = { Text("设备令牌（不要填主密码）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            } else {
                OutlinedTextField(
                    value = wrappedBase64,
                    onValueChange = { wrappedBase64 = it },
                    label = { Text("备份文件 root-key.kfwrap 的内容（Base64）") },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        if (errorMsg != null) {
            Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)
        }

        IndigoPrimaryButton(
            text = if (busy) "正在恢复…" else "验证并恢复保险库",
            enabled = !busy && emergencyKit.isNotBlank() && masterPassword.isNotEmpty()
        ) {
            busy = true
            errorMsg = null
            scope.launch {
                try {
                    if (mode == 0) {
                        controller.recoverIdentityFromHub(
                            displayName = displayName.ifBlank { "恢复身份" },
                            emergencyKit = emergencyKit.trim(),
                            masterPassword = masterPassword,
                            spaceId = spaceId.trim(),
                            endpointUrl = hubUrl.trim(),
                            authToken = authToken.trim()
                        )
                    } else {
                        val bytes = Base64.getDecoder().decode(wrappedBase64.trim())
                        controller.recoverIdentity(
                            displayName = displayName.ifBlank { "恢复身份" },
                            emergencyKit = emergencyKit.trim(),
                            masterPassword = masterPassword,
                            wrappedRootKeyEnvelope = bytes
                        )
                    }
                    onRecovered()
                } catch (e: Exception) {
                    errorMsg = e.message ?: "恢复失败，请检查主密码和应急卡。"
                } finally {
                    busy = false
                }
            }
        }
    }
}

/** Shows the core's verdict on a new master password, and offers a generated passphrase. */
@Composable
private fun NewMasterPasswordMeter(strength: MasterPasswordStrength, onSuggest: (String) -> Unit) {
    val palette = LocalIndigo.current
    val tone = when {
        strength.isAccepted -> palette.ok
        strength.level == 0 || strength.missing > 0 -> palette.sub
        else -> palette.pending
    }
    val message = when {
        strength.level == 0 -> kfTr("masterPassword.hint")
        strength.missing > 0 -> kfTr("masterPassword.missing", "count" to strength.missing)
        strength.level == 1 -> kfTr("masterPassword.guessable")
        strength.level == 2 -> kfTr("masterPassword.fair")
        strength.level == 3 -> kfTr("masterPassword.good")
        else -> kfTr("masterPassword.strong")
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        for (i in 1..4) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(5.dp)
                    .clip(RoundedCornerShape(99.dp))
                    .background(
                        if (i > strength.level) palette.line else if (strength.isAccepted) palette.ok else palette.pending
                    )
            )
        }
    }
    Spacer(modifier = Modifier.height(8.dp))
    Text(message, color = tone, fontSize = 13.sp, lineHeight = 18.sp)
    TextButton(onClick = { onSuggest(RustCryptoCore.suggestMasterPassword()) }) {
        GenerateLabel(kfTr("masterPassword.suggest"), fontSize = 13f, weight = FontWeight.Normal)
    }
}

// MARK: - Change Master Password Screen

@Composable
fun ChangeMasterPasswordScreen(
    controller: VaultController,
    onBack: () -> Unit,
    onSuccess: () -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    var currentPw by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var confirmPw by remember { mutableStateOf("") }
    var showNew by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }
    val identityName = controller.uiState.collectAsState().value.activeProfile?.displayName.orEmpty()
    val strength = remember(newPw, identityName) { RustCryptoCore.assessMasterPassword(newPw, identityName) }
    val newTransformation = if (showNew) VisualTransformation.None else PasswordVisualTransformation()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(KeyfoldIcons.ChevronLeft, contentDescription = "返回", tint = palette.ink)
            }
            Text("修改主密码", color = palette.ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        }

        DesignCallout(
            title = "应急卡仍然有效",
            body = "修改后用新主密码解锁。已保存的记录不会改变。",
            tone = CalloutTone.NEUTRAL
        )

        GroupedCard {
            OutlinedTextField(
                value = currentPw,
                onValueChange = { currentPw = it; err = null },
                label = { Text("当前主密码") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = newPw,
                onValueChange = { newPw = it; err = null },
                label = { Text(kfTr("auth.newPassword")) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                visualTransformation = newTransformation,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            NewMasterPasswordMeter(strength) { phrase ->
                newPw = phrase
                confirmPw = phrase
                showNew = true
                err = null
            }
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = confirmPw,
                onValueChange = { confirmPw = it; err = null },
                label = { Text(kfTr("auth.confirmPassword")) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                visualTransformation = newTransformation,
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (err != null) Text(err!!, color = palette.danger, fontSize = 13.sp)

        val mismatch = kfTr("auth.errPwMismatch")
        IndigoPrimaryButton(
            text = if (busy) "正在更新…" else "保存新主密码",
            enabled = !busy && currentPw.isNotEmpty() && strength.isAccepted && confirmPw.isNotEmpty()
        ) {
            if (newPw != confirmPw) {
                err = mismatch
                return@IndigoPrimaryButton
            }
            busy = true
            err = null
            scope.launch {
                try {
                    controller.changeMasterPassword(currentPw, newPw)
                    onSuccess()
                } catch (e: Exception) {
                    err = e.message ?: "修改主密码失败"
                } finally {
                    busy = false
                }
            }
        }
    }
}

// MARK: - Multi-Identity Switcher Sheet

@Composable
fun IdentitySwitcherContent(
    profiles: List<IdentityProfile>,
    selectedId: String?,
    onSelect: (String) -> Unit,
    onCreateNew: () -> Unit,
    onRecover: () -> Unit
) {
    val palette = LocalIndigo.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("这台设备上的身份", color = palette.ink, fontSize = 19.sp, fontWeight = FontWeight.Bold)
        Text(
            "每个身份的记录分开保存。切换身份时，之前的保险库会自动锁定。",
            color = palette.sub,
            fontSize = 12.5.sp
        )

        profiles.forEach { p ->
            val selected = p.id == selectedId
            Surface(
                onClick = { onSelect(p.id) },
                shape = RoundedCornerShape(18.dp),
                color = if (selected) palette.wash else palette.card,
                border = BorderStroke(if (selected) 1.5.dp else 0.75.dp, if (selected) palette.action else palette.line)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    IdentityAvatar(glyph = p.glyph, size = 40.dp)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(p.displayName, color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "同步空间 ID · ${p.shortSpaceID}",
                            color = palette.muted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp
                        )
                    }
                    if (selected) {
                        Box(
                            modifier = Modifier
                                .size(24.dp)
                                .clip(CircleShape)
                                .background(palette.action),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(KeyfoldIcons.Check, contentDescription = null, tint = Color.White, modifier = Modifier.size(15.dp))
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(4.dp))
        IndigoPrimaryButton(text = "+ 创建新的本地身份", onClick = onCreateNew)
        IndigoSecondaryButton(text = kfTr("auth.recoverOffline"), onClick = onRecover)
        Spacer(modifier = Modifier.height(14.dp))
    }
}
