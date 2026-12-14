package app.keyfold.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.keyfold.android.core.CreatedIdentityReceipt
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.launch
import java.util.Base64

/** Brand artwork widths on the auth screens (illustration, not layout spacing). */
private val WelcomeArtWidth = 160.dp
private val UnlockArtWidth = 128.dp

/** Soft `bloom` wash + etched waves behind the auth screens (top ~40% of the screen). */
@Composable
private fun AuthBackdrop(bloomAlpha: Float, wavesAlpha: Float) {
    val palette = LocalIndigo.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .fillMaxHeight(0.42f)
            .background(Brush.verticalGradient(colors = listOf(palette.bloom.copy(alpha = bloomAlpha), palette.bg)))
    )
    EtchedWavesBackground(
        modifier = Modifier
            .fillMaxWidth()
            .fillMaxHeight(0.34f),
        alpha = wavesAlpha
    )
}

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
        AuthBackdrop(bloomAlpha = 0.65f, wavesAlpha = 0.14f)

        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = KfLayout.gutter),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = KfSpace.s8),
                horizontalArrangement = Arrangement.End
            ) {
                KeyfoldLanguagePillButton()
            }

            Spacer(modifier = Modifier.weight(1f))

            KeyfoldFoldArtwork(width = WelcomeArtWidth)
            Spacer(modifier = Modifier.height(KfSpace.s16))
            Text(text = kfTr("app.name"), style = KfType.hero, color = palette.ink)
            Spacer(modifier = Modifier.height(KfSpace.s8))
            Text(
                text = kfTr("app.tagline"),
                style = KfType.body,
                color = palette.sub,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(KfSpace.s8))
            Text(
                text = kfTr("auth.welcomeMeta"),
                style = KfType.callout,
                color = palette.muted,
                textAlign = TextAlign.Center,
                modifier = Modifier.widthIn(max = KfLayout.authMaxWidth)
            )

            Spacer(modifier = Modifier.weight(1f))

            Column(
                modifier = Modifier.widthIn(max = KfLayout.authMaxWidth),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)
            ) {
                IndigoPrimaryButton(text = kfTr("auth.createFirst"), onClick = onCreateIdentity)
                IndigoSecondaryButton(text = kfTr("auth.receivePairing"), onClick = onReceivePairing)
                KfTextButton(text = kfTr("auth.recoverOffline"), onClick = onRecoverEmergencyKit)
            }
            Spacer(modifier = Modifier.height(KfSpace.s24))
        }
    }
}

// MARK: - Multi-Identity Unlock Screen

@Composable
fun UnlockScreen(
    uiState: VaultUiState,
    controller: VaultController,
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
        AuthBackdrop(bloomAlpha = 0.55f, wavesAlpha = 0.12f)

        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .windowInsetsPadding(WindowInsets.ime.exclude(WindowInsets.navigationBars))
                .verticalScroll(rememberScrollState())
                .padding(horizontal = KfLayout.gutter),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = KfSpace.s8),
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s4, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                KfTextButton(text = kfTr("app.add"), icon = Icons.Filled.Add, onClick = onCreateIdentity)
                KeyfoldLanguagePillButton()
            }

            Column(
                modifier = Modifier
                    .widthIn(max = KfLayout.authMaxWidth)
                    .fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Spacer(modifier = Modifier.height(KfSpace.s32))
                KeyfoldFoldArtwork(width = UnlockArtWidth)
                Spacer(modifier = Modifier.height(KfSpace.s16))
                // Word mark; the active identity's name lives in the capsule below (spec §5.3 auth rhythm).
                Text(text = kfTr("app.name"), style = KfType.hero, color = palette.ink)
                Spacer(modifier = Modifier.height(KfSpace.s8))
                Text(
                    text = kfTr("auth.unlockSubtitle"),
                    style = KfType.body,
                    color = palette.sub,
                    textAlign = TextAlign.Center
                )

                if (!uiState.lastPairedNotice.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(KfSpace.s16))
                    DesignCallout(
                        title = "X-Wing 抗量子配对已接收",
                        body = uiState.lastPairedNotice,
                        tone = CalloutTone.OK
                    )
                }

                if (profile != null) {
                    Spacer(modifier = Modifier.height(KfSpace.s32))
                    IdentityCapsuleButton(profile = profile, onClick = onOpenIdentityPicker)
                    Spacer(modifier = Modifier.height(KfSpace.s16))
                } else {
                    Spacer(modifier = Modifier.height(KfSpace.s32))
                }

                KfOutlinedTextField(
                    value = masterPassword,
                    onValueChange = {
                        masterPassword = it
                        controller.clearError()
                    },
                    label = { Text(kfTr("auth.masterPassword")) },
                    singleLine = true,
                    isError = !uiState.lastErrorMessage.isNullOrBlank(),
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    trailingIcon = {
                        KfRevealToggle(
                            revealed = showPassword,
                            showLabel = kfTr("app.show"),
                            hideLabel = kfTr("app.hide"),
                            onToggle = { showPassword = !showPassword }
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                if (!uiState.lastErrorMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                    KfErrorText(uiState.lastErrorMessage, modifier = Modifier.fillMaxWidth())
                }

                Spacer(modifier = Modifier.height(KfSpace.s16))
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

                if (uiState.isBusy) {
                    Spacer(modifier = Modifier.height(KfSpace.s12))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(KfLayout.inlineGap)
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(KfSize.iconSm), strokeWidth = KfSpace.s2, color = palette.brand)
                        Text("64 MiB Argon2id + AES-256-GCM 离线校验…", style = KfType.footnote, color = palette.muted)
                    }
                }

                Spacer(modifier = Modifier.height(KfSpace.s16))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8, Alignment.CenterHorizontally)
                ) {
                    KfTextButton(text = kfTr("auth.receivePairing"), style = KfType.footnote, onClick = onReceivePairing)
                    KfTextButton(text = kfTr("auth.recoverOffline"), style = KfType.footnote, onClick = onRecoverEmergencyKit)
                }
                Spacer(modifier = Modifier.height(KfSpace.s24))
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

    val strengthScore = remember(password) {
        var s = 0
        if (password.length >= 10) s++
        if (password.length >= 16) s++
        if (password.any { it.isDigit() } && password.any { it.isLetter() }) s++
        if (password.any { !it.isLetterOrDigit() } || password.count { it == '-' } >= 2) s++
        s
    }

    KfPage(
        onBack = if (step < 3) {
            { if (step == 1) onBack() else step-- }
        } else {
            null
        },
        spacing = KfLayout.formGap
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
            KfPageTitle(title = "创建本地身份", subtitle = "第 $step / 3 步")
            KfSegmentMeter(total = 3, filled = step, activeColor = palette.action)
        }

        when (step) {
            1 -> {
                GroupedCard {
                    KfCardIntro(
                        title = "身份名称与标识",
                        body = "每个身份拥有独立的随机 VaultID、256-bit Secret Key 与隔离密文目录，切换时自动清零前一个身份的根密钥。"
                    )
                    Spacer(modifier = Modifier.height(KfLayout.formGap))
                    KfOutlinedTextField(
                        value = name,
                        onValueChange = { name = it; errorMsg = null },
                        label = { Text("例如：个人、工作、家庭") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(KfLayout.formGap))
                    KfFieldLabel("选择 21 号靛蓝标识")
                    Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(KfSpace.s4)
                    ) {
                        IdentityGlyph.entries.forEach { g ->
                            val selected = g == glyph
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(KfSpace.s6),
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(KfShape.md)
                                    .background(if (selected) palette.tint else Color.Transparent)
                                    .clickable { glyph = g }
                                    .padding(vertical = KfSpace.s8)
                            ) {
                                IdentityAvatar(glyph = g, size = KfSize.avatarLg)
                                Text(
                                    g.label,
                                    style = KfType.caption.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
                                    color = if (selected) palette.brand else palette.sub,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                }
                errorMsg?.let { KfErrorText(it) }
                IndigoPrimaryButton(
                    text = "下一步：设定主密码",
                    enabled = name.trim().isNotEmpty()
                ) {
                    step = 2
                }
            }

            2 -> {
                GroupedCard {
                    KfCardIntro(
                        title = "设定主密码",
                        body = "主密码仅在您的脑中保管，与本机 Android Keystore 中的 256-bit Secret Key 共同通过 Argon2id 解包根密钥。"
                    )
                    Spacer(modifier = Modifier.height(KfLayout.formGap))
                    KfOutlinedTextField(
                        value = password,
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text("主密码（建议 14 位以上或易记词组）") },
                        singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            KfRevealToggle(revealed = showPassword, showLabel = "显示", hideLabel = "隐藏") { showPassword = !showPassword }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(KfSpace.s8))
                    KfSegmentMeter(
                        total = 4,
                        filled = strengthScore,
                        activeColor = when {
                            strengthScore <= 1 -> palette.danger
                            strengthScore == 2 -> palette.pending
                            else -> palette.ok
                        }
                    )
                    Spacer(modifier = Modifier.height(KfSpace.s4))
                    KfTextButton(
                        text = "使用 Rust CSPRNG 生成易记主密码词组",
                        modifier = Modifier.offset(x = -KfSpace.s8),
                        onClick = {
                            val gen = RustCryptoCore.generatePassphrase(4)
                            password = gen
                            confirmPassword = gen
                            showPassword = true
                            errorMsg = null
                        }
                    )
                    Spacer(modifier = Modifier.height(KfSpace.s4))
                    KfOutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it; errorMsg = null },
                        label = { Text("再次确认主密码") },
                        singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                errorMsg?.let { KfErrorText(it) }

                IndigoPrimaryButton(
                    text = if (isCreating) "正在生成 256-bit 密钥与应急卡…" else "生成离线身份与应急卡",
                    enabled = !isCreating && password.isNotEmpty() && password == confirmPassword
                ) {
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
                    EmergencyKeyCard(
                        identityName = rec.profile.displayName,
                        groups = rec.emergencyKitGroups,
                        highlightIndex = 2 // Group 3 verification
                    )
                    DesignCallout(
                        title = "请立即抄写 14 组离线应急卡",
                        body = "本机 Android Keystore 已使用硬件密钥安全保存 Secret Key。若日后更换或遗失全部设备，需同时使用「主密码 + 此应急卡」才能离线恢复数据。",
                        tone = CalloutTone.PENDING
                    )
                    GroupedCard {
                        Text(
                            "离线核对：请输入上方高亮的第 3 组字符（不区分大小写）",
                            style = KfType.headline,
                            color = palette.ink
                        )
                        Spacer(modifier = Modifier.height(KfLayout.stackGap))
                        val expectedG3 = rec.emergencyKitGroups.getOrNull(2).orEmpty()
                        KfOutlinedTextField(
                            value = verifyGroup3,
                            onValueChange = { verifyGroup3 = it.uppercase(); errorMsg = null },
                            label = { Text("第 3 组（4 位字符）") },
                            textStyle = KfType.secret,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(KfSpace.s16))
                        val matched = verifyGroup3.trim().equals(expectedG3, ignoreCase = true)
                        IndigoPrimaryButton(
                            text = "我已离线保管，进入保险库",
                            enabled = matched
                        ) {
                            onFinished()
                        }
                        Spacer(modifier = Modifier.height(KfSpace.s8))
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            KfTextButton(text = "稍后再抄写（仍可在「身份安全」查看）", tone = KfTextTone.NEUTRAL, onClick = onFinished)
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

    KfPage(onBack = onBack, spacing = KfLayout.formGap) {
        KfPageTitle(title = "离线应急卡恢复")

        DesignCallout(
            title = "全设备丢失恢复通道",
            body = "输入 14 组应急卡（KF1-…）与主密码，从自建同步中心或本地备份拉取 115 字节 KFW1 根密钥信封并完全在本地离线解包。",
            tone = CalloutTone.BRAND
        )

        KfSegmentedControl(
            options = listOf("从自建中心拉取", "离线 KFW1 备份"),
            selectedIndex = mode,
            onSelect = { mode = it; errorMsg = null }
        )

        GroupedCard {
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.formGap)) {
                KfOutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("恢复后的身份名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                KfOutlinedTextField(
                    value = emergencyKit,
                    onValueChange = { emergencyKit = it; errorMsg = null },
                    label = { Text("14 组应急卡（KF1-XXXX-…）") },
                    textStyle = KfType.code,
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
                KfOutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it; errorMsg = null },
                    label = { Text("主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )

                if (mode == 0) {
                    KfOutlinedTextField(
                        value = hubUrl,
                        onValueChange = { hubUrl = it },
                        label = { Text("群晖 / keyfold-syncd 地址") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    KfOutlinedTextField(
                        value = spaceId,
                        onValueChange = { spaceId = it },
                        label = { Text("空间编号（sp_32位十六进制）") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    KfOutlinedTextField(
                        value = authToken,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        onValueChange = { authToken = it },
                        label = { Text("设备 Bearer 凭证") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    KfOutlinedTextField(
                        value = wrappedBase64,
                        onValueChange = { wrappedBase64 = it },
                        label = { Text("root-key.kfwrap (Base64)") },
                        textStyle = KfType.code,
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        errorMsg?.let { KfErrorText(it) }

        IndigoPrimaryButton(
            text = if (busy) "正在离线验证并解包…" else "验证并恢复保险库",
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
                    errorMsg = e.message ?: "恢复失败：请核对主密码与 24 位校验码"
                } finally {
                    busy = false
                }
            }
        }
    }
}

// MARK: - Change Master Password Screen

@Composable
fun ChangeMasterPasswordScreen(
    controller: VaultController,
    onBack: () -> Unit,
    onSuccess: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var currentPw by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var confirmPw by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var err by remember { mutableStateOf<String?>(null) }

    KfPage(onBack = onBack, spacing = KfLayout.formGap) {
        KfPageTitle(title = "修改主密码")

        DesignCallout(
            title = "无缝重封装根密钥",
            body = "修改主密码会使用新的 Argon2id 盐值与 AES-GCM Nonce 重新封装 VaultRootKey（KFW1），无需重新加密全部历史条目，且应急卡 Secret Key 保持不变。",
            tone = CalloutTone.BRAND
        )

        GroupedCard {
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.formGap)) {
                KfOutlinedTextField(
                    value = currentPw,
                    onValueChange = { currentPw = it; err = null },
                    label = { Text("当前主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                KfOutlinedTextField(
                    value = newPw,
                    onValueChange = { newPw = it; err = null },
                    label = { Text("新主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                KfOutlinedTextField(
                    value = confirmPw,
                    onValueChange = { confirmPw = it; err = null },
                    label = { Text("确认新主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        err?.let { KfErrorText(it) }

        IndigoPrimaryButton(
            text = if (busy) "Argon2id 重新封装中…" else "保存新主密码",
            enabled = !busy && currentPw.isNotEmpty() && newPw.isNotEmpty() && newPw == confirmPw
        ) {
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
            .padding(start = KfLayout.gutter, end = KfLayout.gutter, top = KfSpace.s8, bottom = KfSpace.s24)
    ) {
        KfSheetHeader(
            title = "本机隔离身份",
            subtitle = "切换身份时将立即清零上一个身份的根密钥，所有身份数据严格按独立 VaultID 隔离。"
        )
        Spacer(modifier = Modifier.height(KfLayout.formGap))

        GroupedCard(contentPadding = KfSpace.s0) {
            profiles.forEachIndexed { idx, p ->
                val selected = p.id == selectedId
                if (idx > 0) KfInsetDivider(leading = kfRowInset(KfSize.avatarMd))
                KfRow(
                    title = p.displayName,
                    subtitle = "${p.shortSpaceID} · Gen ${p.keyGeneration}",
                    onClick = { onSelect(p.id) },
                    leading = { IdentityAvatar(glyph = p.glyph, size = KfSize.avatarMd) },
                    trailing = {
                        if (selected) {
                            Box(
                                modifier = Modifier
                                    .size(KfSize.iconLg)
                                    .clip(CircleShape)
                                    .background(palette.action),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Filled.Check, contentDescription = null, tint = palette.onAction, modifier = Modifier.size(KfSize.iconSm))
                            }
                        }
                    }
                )
            }
        }

        Spacer(modifier = Modifier.height(KfSpace.s24))
        Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
            IndigoPrimaryButton(text = "+ 创建新的本地身份", onClick = onCreateNew)
            IndigoSecondaryButton(text = "用离线应急卡恢复身份", onClick = onRecover)
        }
    }
}
