package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.AndroidClipboardOtpImporter
import app.keyfold.android.core.DevCredentialMeta
import app.keyfold.android.core.DomainDirectory
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.FieldSection
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.VaultActionException
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.OtpAuthParser
import app.keyfold.android.core.OtpImportOutcome
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.core.hasProtectedPrimaryUsername

sealed class AccountEditorMode {
    data object NewLogin : AccountEditorMode()
    data class AddToPlatform(val domains: List<String>, val platformTitle: String) : AccountEditorMode()
    data class EditAccount(val item: LoginItem) : AccountEditorMode()
}

@Composable
fun AddOrEditAccountScreen(
    mode: AccountEditorMode,
    controller: VaultController,
    onBack: () -> Unit,
    onSaved: (LoginItem) -> Unit
) {
    val palette = LocalIndigo.current
    val initialItem = (mode as? AccountEditorMode.EditAccount)?.item
    val initialMeta = initialItem?.resolvedDevMeta ?: DevCredentialMeta()
    val availableVaults = controller.uiState.value.vaults
    var selectedVaultId by remember {
        mutableStateOf(
            initialItem?.vaultId
                ?: controller.uiState.value.selectedVaultId
                ?: controller.uiState.value.defaultVault?.id
        )
    }

    var itemKind by remember { mutableStateOf(initialItem?.resolvedItemKind ?: VaultItemKind.LOGIN) }
    var title by remember {
        mutableStateOf(
            when (mode) {
                is AccountEditorMode.EditAccount -> mode.item.title
                is AccountEditorMode.AddToPlatform -> mode.platformTitle
                AccountEditorMode.NewLogin -> ""
            }
        )
    }
    var domainInputs by remember {
        mutableStateOf(
            when (mode) {
                is AccountEditorMode.EditAccount -> mode.item.resolvedDomains.ifEmpty { listOf("") }
                is AccountEditorMode.AddToPlatform -> mode.domains.ifEmpty { listOf("") }
                AccountEditorMode.NewLogin -> listOf("")
            }
        )
    }
    var titleManuallyEdited by remember {
        mutableStateOf(
            when (mode) {
                is AccountEditorMode.EditAccount -> mode.item.title.isNotBlank()
                is AccountEditorMode.AddToPlatform -> mode.platformTitle.isNotBlank()
                AccountEditorMode.NewLogin -> false
            }
        )
    }
    var lastAutoTitle by remember { mutableStateOf("") }

    fun syncAutoPlatformName(nextDomains: List<String>) {
        if (itemKind != VaultItemKind.LOGIN) return
        if (titleManuallyEdited && title.isNotBlank() && title != lastAutoTitle) return
        val suggested = controller.suggestPlatformName(nextDomains, selectedVaultId) ?: ""
        lastAutoTitle = suggested
        title = suggested
        titleManuallyEdited = false
    }
    var username by remember { mutableStateOf(initialItem?.username ?: "") }
    var password by remember { mutableStateOf(initialItem?.password ?: "") }
    var notes by remember { mutableStateOf(initialItem?.notes ?: "") }
    val initialServerAddress = remember(initialItem?.id) {
        if (initialItem?.resolvedItemKind == VaultItemKind.SERVER) initialMeta.formattedServerAddress else ""
    }
    val initialDatabaseAddress = remember(initialItem?.id) {
        if (initialItem?.resolvedItemKind == VaultItemKind.DATABASE) initialMeta.formattedDatabaseAddress else ""
    }
    var serverAddress by remember { mutableStateOf(initialServerAddress) }
    var databaseAddress by remember { mutableStateOf(initialDatabaseAddress) }
    var sections by remember {
        mutableStateOf(
            initialItem?.sections?.takeIf { it.isNotEmpty() }
                ?: listOf(FieldSection(name = "", fields = emptyList()))
        )
    }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val context = LocalContext.current
    var showGenerator by remember { mutableStateOf(false) }
    var showTypePicker by remember { mutableStateOf(false) }
    var editingFieldTarget by remember { mutableStateOf<Pair<String, ExtraField>?>(null) } // sectionId to field
    var showAddGroupDialog by remember { mutableStateOf(false) }
    var editingGroup by remember { mutableStateOf<FieldSection?>(null) }
    var showCameraQrScanner by remember { mutableStateOf(false) }
    var showScreenWindowQr by remember { mutableStateOf(false) }
    var otpBannerMsg by remember { mutableStateOf<String?>(null) }
    var otpBannerError by remember { mutableStateOf(false) }

    fun applyImportedOtpToAccount(outcome: OtpImportOutcome) {
        val secret = outcome.config.secret
        val firstSec = sections.firstOrNull() ?: FieldSection(name = "", fields = emptyList())
        val existingIdx = firstSec.fields.indexOfFirst { it.type == ExtraFieldType.OTP }
        val updatedFields = if (existingIdx >= 0) {
            firstSec.fields.toMutableList().apply {
                this[existingIdx] = this[existingIdx].copy(value = secret)
            }
        } else {
            firstSec.fields + ExtraField(type = ExtraFieldType.OTP, label = KeyfoldI18n.tr(context, "otp.labelDefault"), value = secret)
        }
        sections = if (sections.isEmpty()) {
            listOf(firstSec.copy(fields = updatedFields))
        } else {
            sections.mapIndexed { i, sec -> if (i == 0) sec.copy(fields = updatedFields) else sec }
        }
        if (title.isBlank() && !outcome.config.issuer.isNullOrBlank()) {
            title = outcome.config.issuer
            titleManuallyEdited = true
        }
        if (username.isBlank() && !sections.hasProtectedPrimaryUsername() && !outcome.config.account.isNullOrBlank()) {
            username = outcome.config.account
        }
        val live = runCatching {
            RustCryptoCore.computeTotp(
                base32Secret = secret,
                period = outcome.config.period,
                useSha256 = outcome.config.useSha256
            )
        }.getOrNull()
        otpBannerError = false
        otpBannerMsg = if (live != null) {
            KeyfoldI18n.tr(
                context,
                "otp.importedSuccess",
                "source" to outcome.sourceDescription,
                "code" to live.formatted,
                "seconds" to live.remainingSeconds
            )
        } else {
            KeyfoldI18n.tr(context, "otp.importedNoPreview", "source" to outcome.sourceDescription)
        }
    }

    val canPickKind = mode is AccountEditorMode.NewLogin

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
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "取消", tint = palette.ink)
                }
                Text(
                    when (mode) {
                        is AccountEditorMode.NewLogin -> "${kfTr("app.add")} · ${itemKind.localizedShortTitle()}"
                        is AccountEditorMode.AddToPlatform -> "${kfTr("app.add")} · ${mode.platformTitle}"
                        is AccountEditorMode.EditAccount -> "${kfTr("app.edit")} · ${itemKind.localizedShortTitle()}"
                    },
                    color = palette.ink,
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        // Target Vault Picker (1..N Vaults under active account)
        if (availableVaults.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(kfTr("vault.belongsTo"), color = palette.muted, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    availableVaults.forEach { v ->
                        val active = selectedVaultId == v.id
                        val accent = v.color.composeColor()
                        Surface(
                            onClick = { selectedVaultId = v.id; errorMsg = null },
                            shape = RoundedCornerShape(999.dp),
                            color = if (active) accent else palette.card,
                            border = BorderStroke(0.75.dp, if (active) accent else palette.line)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                            ) {
                                Icon(
                                    v.icon.glyph(),
                                    contentDescription = null,
                                    tint = if (active) Color.White else accent,
                                    modifier = Modifier.size(13.dp)
                                )
                                Text(
                                    v.name,
                                    color = if (active) Color.White else palette.ink,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }
            }
        }

        // 5-Kind Selector Bar when creating a new item
        if (canPickKind) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                VaultItemKind.entries.forEach { k ->
                    val selected = itemKind == k
                    Surface(
                        onClick = { itemKind = k; errorMsg = null },
                        shape = RoundedCornerShape(999.dp),
                        color = if (selected) palette.action else palette.card,
                        border = BorderStroke(0.75.dp, if (selected) palette.action else palette.line)
                    ) {
                        Text(
                            k.localizedShortTitle(),
                            color = if (selected) Color.White else palette.ink,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp)
                        )
                    }
                }
            }
        }

        // Consolidated Core Credentials & Connection Card (domain-first + auto platform recognition for Login)
        GroupedCard {
            val titleHint = itemKind.localizedTitleHint()
            if (itemKind == VaultItemKind.LOGIN) {
                val previewDomains = DomainDirectory.normalizeDomainsLossy(domainInputs)
                Text(
                    kfTr("editor.domains"),
                    color = palette.muted,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(modifier = Modifier.height(6.dp))
                domainInputs.forEachIndexed { idx, value ->
                    if (idx > 0) Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedTextField(
                            value = value,
                            onValueChange = { updated ->
                                val next = domainInputs.toMutableList().apply { this[idx] = updated }
                                domainInputs = next
                                errorMsg = null
                                syncAutoPlatformName(next)
                            },
                            label = { Text(kfTr("editor.domainPlaceholder")) },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            modifier = Modifier.weight(1f)
                        )
                        if (domainInputs.size > 1) {
                            IconButton(onClick = {
                                val next = domainInputs.toMutableList().apply { removeAt(idx) }
                                domainInputs = next
                                syncAutoPlatformName(next)
                            }) {
                                Icon(Icons.Outlined.Delete, contentDescription = kfTr("editor.removeDomain"), tint = palette.muted)
                            }
                        }
                    }
                }
                TextButton(
                    onClick = { domainInputs = domainInputs + "" },
                    modifier = Modifier.padding(top = 2.dp)
                ) {
                    Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(16.dp), tint = palette.brand)
                    Spacer(modifier = Modifier.size(4.dp))
                    Text(kfTr("editor.addDomain"), color = palette.brand, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    kfTr("editor.domainsOptionalHint"),
                    color = palette.muted,
                    fontSize = 12.sp
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    PlatformLogoBadge(domain = "", domains = previewDomains, title = title, size = 40.dp, itemKind = VaultItemKind.LOGIN)
                    OutlinedTextField(
                        value = title,
                        onValueChange = { updated ->
                            title = updated
                            errorMsg = null
                            if (updated != lastAutoTitle) {
                                titleManuallyEdited = updated.isNotBlank()
                            }
                        },
                        label = { Text(kfTr("editor.platformName")) },
                        placeholder = { Text(titleHint) },
                        supportingText = if (lastAutoTitle.isNotEmpty() && title == lastAutoTitle && !titleManuallyEdited) {
                            { Text(kfTr("editor.autoNameHint"), color = palette.brand, fontSize = 11.5.sp) }
                        } else null,
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
            } else {
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it; errorMsg = null },
                    label = { Text(titleHint) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            when (itemKind) {
                VaultItemKind.LOGIN -> {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it; errorMsg = null },
                        label = { Text(itemKind.localizedUserLabel()) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text(itemKind.localizedPwLabel()) },
                        singleLine = true,
                        trailingIcon = {
                            TextButton(onClick = { showGenerator = true }) {
                                GenerateLabel(kfTr("app.generate"))
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                VaultItemKind.API_CREDENTIAL -> {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it; errorMsg = null },
                        label = { Text(itemKind.localizedUserLabel()) },
                        placeholder = { Text(kfTr("dev.apiKeyOptionalHint")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text(itemKind.localizedPwLabel()) },
                        singleLine = true,
                        trailingIcon = {
                            TextButton(onClick = { showGenerator = true }) {
                                GenerateLabel(kfTr("app.generate"))
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                VaultItemKind.SERVER -> {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = serverAddress,
                        onValueChange = { serverAddress = it; errorMsg = null },
                        label = { Text(kfTr("dev.serverAddress")) },
                        placeholder = { Text(kfTr("dev.serverAddressHint")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it; errorMsg = null },
                        label = { Text(itemKind.localizedUserLabel()) },
                        placeholder = { Text("root / ubuntu") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text(itemKind.localizedPwLabel()) },
                        singleLine = true,
                        trailingIcon = {
                            TextButton(onClick = { showGenerator = true }) {
                                GenerateLabel(kfTr("app.generate"))
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                VaultItemKind.DATABASE -> {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = databaseAddress,
                        onValueChange = { databaseAddress = it; errorMsg = null },
                        label = { Text(kfTr("dev.dbAddress")) },
                        placeholder = { Text(kfTr("dev.dbAddressHint")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it; errorMsg = null },
                        label = { Text(itemKind.localizedUserLabel()) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = password,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        onValueChange = { password = it; errorMsg = null },
                        label = { Text(itemKind.localizedPwLabel()) },
                        singleLine = true,
                        trailingIcon = {
                            TextButton(onClick = { showGenerator = true }) {
                                GenerateLabel(kfTr("app.generate"))
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                VaultItemKind.SECURE_NOTE -> {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = notes,
                        onValueChange = { notes = it; errorMsg = null },
                        label = { Text(kfTr("dev.noteBody")) },
                        minLines = 6,
                        maxLines = 14,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        }

        // Quick One-Time Password (TOTP) Import Card (focused on Web Login; other kinds can still add OTP via custom fields)
        if (itemKind == VaultItemKind.LOGIN) {
            GroupedCard(contentPadding = 14.dp) {
                Text(
                    kfTr("otp.sectionTitle"),
                    color = palette.brand,
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Surface(
                        onClick = { showCameraQrScanner = true },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        color = palette.tint
                    ) {
                        OtpImportButtonLabel(KeyfoldIcons.CameraViewfinder, kfTr("otp.scanCamera"), 12.5f, 9.dp)
                    }
                    Surface(
                        onClick = {
                            AndroidClipboardOtpImporter.importFromClipboard(context)
                                .onSuccess { applyImportedOtpToAccount(it) }
                                .onFailure {
                                    otpBannerError = true
                                    otpBannerMsg = it.message ?: KeyfoldI18n.tr(context, "otp.errClipboardEmpty")
                                }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        color = palette.tint
                    ) {
                        OtpImportButtonLabel(KeyfoldIcons.Clipboard, kfTr("otp.readClipboardShort"), 12.5f, 9.dp)
                    }
                    Surface(
                        onClick = { showScreenWindowQr = true },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        color = palette.tint
                    ) {
                        OtpImportButtonLabel(KeyfoldIcons.QrViewfinder, kfTr("otp.screenWindowQr"), 12.5f, 9.dp)
                    }
                }
                if (otpBannerMsg != null) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        otpBannerMsg!!,
                        color = if (otpBannerError) palette.danger else palette.ok,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }

        // Custom Fields & Sections (8 types)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("扩展字段与分组（8 类）", color = palette.muted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { showAddGroupDialog = true }) {
                    Text("+ 分组", color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
                TextButton(onClick = { showTypePicker = true }) {
                    Icon(Icons.Filled.Add, contentDescription = null, tint = palette.brand)
                    Text("字段", color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        sections.forEach { sec ->
            if (!sec.isUngrouped || sec.fields.isNotEmpty()) {
                GroupedCard(contentPadding = 14.dp) {
                    if (!sec.isUngrouped) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(sec.name, color = palette.brand, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            TextButton(onClick = { editingGroup = sec }) {
                                Text("管理分组", color = palette.muted, fontSize = 12.sp)
                            }
                        }
                        HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                    }
                    if (sec.fields.isEmpty()) {
                        Text("暂无字段，点击右上角「+ 字段」添加", color = palette.hint, fontSize = 12.5.sp, modifier = Modifier.padding(top = 8.dp))
                    } else {
                        sec.fields.forEachIndexed { idx, field ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { editingFieldTarget = sec.id to field }
                                    .padding(vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "${field.type.title} · ${field.label.ifBlank { field.type.defaultLabel.ifBlank { "未命名" } }}",
                                        color = palette.muted,
                                        fontSize = 11.5.sp
                                    )
                                    Text(
                                        field.displayPreview.ifBlank { "未填写" },
                                        color = palette.ink,
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                }
                                Text("编辑", color = palette.brand, fontSize = 12.5.sp)
                            }
                            if (idx < sec.fields.lastIndex) HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                        }
                    }
                }
            }
        }

        // Notes (hidden for Secure Note since main editor already holds `notes`)
        if (itemKind != VaultItemKind.SECURE_NOTE) {
            GroupedCard {
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it; errorMsg = null },
                    label = { Text(kfTr("dev.notes")) },
                    minLines = 2,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        if (errorMsg != null) {
            Text(errorMsg!!, color = palette.danger, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }

        IndigoPrimaryButton(text = kfTr("win.saveEncrypted")) {
            try {
                var resolvedUser = username
                var resolvedPass = password
                val meta = when (itemKind) {
                    VaultItemKind.LOGIN -> DevCredentialMeta()
                    VaultItemKind.API_CREDENTIAL -> initialMeta.safe()
                    VaultItemKind.SERVER -> {
                        if (initialItem != null && serverAddress.trim() == initialServerAddress.trim()) {
                            initialMeta.safe()
                        } else {
                            val (parsedMeta, parsedUser) = initialMeta.safe()
                                .applyingServerAddress(serverAddress, username, sections)
                            resolvedUser = parsedUser
                            parsedMeta
                        }
                    }
                    VaultItemKind.DATABASE -> {
                        if (initialItem != null && databaseAddress.trim() == initialDatabaseAddress.trim()) {
                            initialMeta.safe()
                        } else {
                            val (parsedMeta, parsedUser, parsedPass) = initialMeta.safe().applyingDatabaseAddress(
                                raw = databaseAddress,
                                currentUsername = username,
                                currentPassword = password,
                                sections = sections
                            )
                            resolvedUser = parsedUser
                            resolvedPass = parsedPass
                            parsedMeta
                        }
                    }
                    VaultItemKind.SECURE_NOTE -> initialMeta.safe().copy(
                        noteFormat = initialMeta.noteFormat.ifBlank { "text" }
                    )
                }
                val saved = controller.saveLoginItem(
                    existingId = initialItem?.id,
                    vaultId = selectedVaultId,
                    itemKind = itemKind,
                    title = title,
                    domains = domainInputs,
                    username = resolvedUser,
                    password = resolvedPass,
                    notes = notes,
                    devMeta = meta,
                    sections = sections
                )
                onSaved(saved)
            } catch (e: Exception) {
                errorMsg = if (e is VaultActionException && e.kind in setOf(
                        VaultActionException.Kind.INVALID_DATABASE_ADDRESS, VaultActionException.Kind.INVALID_SERVER_ADDRESS
                    )) {
                    KeyfoldI18n.tr(context, e.message)
                } else {
                    e.message ?: "保存失败"
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))
    }

    // 1. Rust CSPRNG Password / Passphrase Generator Dialog
    if (showGenerator) {
        PasswordGeneratorDialog(
            onDismiss = { showGenerator = false },
            onUse = { generated ->
                password = generated
                showGenerator = false
            }
        )
    }

    // 2. 8-Type Custom Field Picker (2-Column Grid)
    if (showTypePicker) {
        FieldTypePickerDialog(
            onDismiss = { showTypePicker = false },
            onPick = { type ->
                showTypePicker = false
                val targetSectionId = sections.first().id
                editingFieldTarget = targetSectionId to ExtraField(
                    type = type,
                    label = type.defaultLabel
                )
            }
        )
    }

    // 3. Custom Field Editor Dialog
    editingFieldTarget?.let { (sectionId, field) ->
        CustomFieldEditorDialog(
            controller = controller,
            field = field,
            sections = sections,
            initialSectionId = sectionId,
            onDismiss = { editingFieldTarget = null },
            onSave = { targetSecId, updatedField ->
                sections = sections.map { sec ->
                    val removed = sec.fields.filterNot { it.id == updatedField.id }
                    if (sec.id == targetSecId) {
                        val existingIdx = sec.fields.indexOfFirst { it.id == updatedField.id }
                        val nextFields = if (existingIdx >= 0) {
                            sec.fields.toMutableList().apply { this[existingIdx] = updatedField }
                        } else {
                            removed + updatedField
                        }
                        sec.copy(fields = nextFields)
                    } else {
                        sec.copy(fields = removed)
                    }
                }
                editingFieldTarget = null
            },
            onDelete = { fieldId ->
                sections = sections.map { sec -> sec.copy(fields = sec.fields.filterNot { it.id == fieldId }) }
                editingFieldTarget = null
            }
        )
    }

    // 4. Add / Rename / Delete Section Group Dialog
    if (showAddGroupDialog || editingGroup != null) {
        GroupEditorDialog(
            existing = editingGroup,
            onDismiss = {
                showAddGroupDialog = false
                editingGroup = null
            },
            onSave = { newName ->
                val clean = newName.trim()
                if (clean.isNotEmpty()) {
                    val eg = editingGroup
                    sections = if (eg != null) {
                        sections.map { if (it.id == eg.id) it.copy(name = clean) else it }
                    } else {
                        sections + FieldSection(name = clean, fields = emptyList())
                    }
                }
                showAddGroupDialog = false
                editingGroup = null
            },
            onDelete = { secId ->
                val target = sections.firstOrNull { it.id == secId }
                if (target != null && !target.isUngrouped) {
                    val movedFields = target.fields
                    val remaining = sections.filterNot { it.id == secId }
                    sections = remaining.mapIndexed { idx, s ->
                        if (idx == 0) s.copy(fields = s.fields + movedFields) else s
                    }
                }
                editingGroup = null
            }
        )
    }

    // 5. Mobile Camera QR Scanner Dialog
    if (showCameraQrScanner) {
        CameraQrScannerDialog(
            onDismiss = { showCameraQrScanner = false },
            onDetected = { outcome ->
                showCameraQrScanner = false
                applyImportedOtpToAccount(outcome)
            }
        )
    }

    // 6. Mobile Screen / App Window QR Reader Dialog (MediaProjection + Screenshot Picker)
    if (showScreenWindowQr) {
        ScreenWindowQrCaptureDialog(
            controller = controller,
            onDismiss = { showScreenWindowQr = false },
            onDetected = { outcome ->
                showScreenWindowQr = false
                applyImportedOtpToAccount(outcome)
            }
        )
    }
}

@Composable
fun PasswordGeneratorDialog(
    onDismiss: () -> Unit,
    onUse: (String) -> Unit
) {
    val palette = LocalIndigo.current
    var mode by remember { mutableIntStateOf(0) } // 0 = random chars, 1 = passphrase
    var length by remember { mutableFloatStateOf(22f) }
    var includeSymbols by remember { mutableStateOf(true) }
    var wordCount by remember { mutableFloatStateOf(4f) }
    var preview by remember { mutableStateOf(RustCryptoCore.generatePassword(22, true)) }

    fun regenerate() {
        preview = if (mode == 0) {
            RustCryptoCore.generatePassword(length.toInt(), includeSymbols)
        } else {
            RustCryptoCore.generatePassphrase(wordCount.toInt())
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(kfTr("gen.title")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(kfTr("gen.random"), kfTr("gen.passphrase")).forEachIndexed { idx, label ->
                        val sel = mode == idx
                        Surface(
                            onClick = { mode = idx; regenerate() },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(12.dp),
                            color = if (sel) palette.action else palette.wash
                        ) {
                            Text(
                                label,
                                color = if (sel) Color.White else palette.ink,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(vertical = 8.dp)
                            )
                        }
                    }
                }

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = palette.wash
                ) {
                    Text(
                        preview,
                        color = palette.ink,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp)
                    )
                }

                if (mode == 0) {
                    Text(kfTr("gen.length", "count" to length.toInt()), color = palette.sub, fontSize = 13.sp)
                    Slider(
                        value = length,
                        onValueChange = { length = it; regenerate() },
                        valueRange = 12f..40f
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(kfTr("gen.symbols"), color = palette.ink, fontSize = 14.sp)
                        Switch(checked = includeSymbols, onCheckedChange = { includeSymbols = it; regenerate() })
                    }
                } else {
                    Text(kfTr("gen.words", "count" to wordCount.toInt()), color = palette.sub, fontSize = 13.sp)
                    Slider(
                        value = wordCount,
                        onValueChange = { wordCount = it; regenerate() },
                        valueRange = 4f..8f,
                        steps = 3
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onUse(preview) }) { Text(kfTr("gen.usePassword"), fontWeight = FontWeight.Bold) }
        },
        dismissButton = {
            Row {
                TextButton(onClick = { regenerate() }) { GenerateLabel(kfTr("app.regenerate"), weight = FontWeight.Medium) }
                TextButton(onClick = onDismiss) { Text(kfTr("app.cancel")) }
            }
        }
    )
}

@Composable
private fun FieldTypePickerDialog(
    onDismiss: () -> Unit,
    onPick: (ExtraFieldType) -> Unit
) {
    val palette = LocalIndigo.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("选择自定义字段类型（8 类）") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                ExtraFieldType.entries.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        pair.forEach { t ->
                            Surface(
                                onClick = { onPick(t) },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(14.dp),
                                color = palette.wash,
                                border = BorderStroke(0.75.dp, palette.line)
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    Text(t.localizedTitle(), color = palette.ink, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                                    Text(
                                        if (t.isSecret) "默认隐藏敏感项" else "标准加密字段",
                                        color = palette.muted,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@Composable
private fun CustomFieldEditorDialog(
    controller: VaultController,
    field: ExtraField,
    sections: List<FieldSection>,
    initialSectionId: String,
    onDismiss: () -> Unit,
    onSave: (String, ExtraField) -> Unit,
    onDelete: (String) -> Unit
) {
    val context = LocalContext.current
    val palette = LocalIndigo.current
    var label by remember { mutableStateOf(field.label) }
    var value by remember { mutableStateOf(field.value) }
    var region by remember { mutableStateOf(field.region) }
    var postal by remember { mutableStateOf(field.postal) }
    var targetSectionId by remember { mutableStateOf(initialSectionId) }
    var showFieldCameraQr by remember { mutableStateOf(false) }
    var showFieldScreenQr by remember { mutableStateOf(false) }
    var otpImportNote by remember { mutableStateOf<String?>(null) }

    val parsedOtp = remember(field.type, value) {
        if (field.type == ExtraFieldType.OTP && value.isNotBlank()) {
            OtpAuthParser.parse(value)
        } else null
    }
    val otpPreview = remember(parsedOtp) {
        parsedOtp?.let { p ->
            runCatching {
                RustCryptoCore.computeTotp(
                    base32Secret = p.secret,
                    period = p.period,
                    useSha256 = p.useSha256
                )
            }.getOrNull()
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("编辑${field.type.title}")
                IconButton(onClick = { onDelete(field.id) }) {
                    Icon(Icons.Outlined.Delete, contentDescription = "删除字段", tint = palette.danger)
                }
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = {
                        Text(if (field.type == ExtraFieldType.QUESTION) "安全问题内容" else "字段名称")
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                if (field.type == ExtraFieldType.ADDRESS) {
                    OutlinedTextField(
                        value = region,
                        onValueChange = { region = it },
                        label = { Text("省 / 市 / 区") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = value,
                        onValueChange = { value = it },
                        label = { Text("详细街道地址") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = postal,
                        onValueChange = { postal = it },
                        label = { Text("邮政编码") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    OutlinedTextField(
                        value = value,
                        onValueChange = { value = it },
                        label = {
                            Text(
                                when (field.type) {
                                    ExtraFieldType.QUESTION -> "答案（默认隐藏，可随机生成防社工）"
                                    ExtraFieldType.OTP -> "Base32 密钥（如 JBSWY3DPEHPK3PXP）"
                                    else -> "字段内容"
                                }
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (field.type == ExtraFieldType.PASSWORD || field.type == ExtraFieldType.QUESTION) {
                    TextButton(onClick = { value = RustCryptoCore.generatePassword(18, false) }) {
                        GenerateLabel("随机生成", fontSize = 12.5f, weight = FontWeight.Normal)
                    }
                }

                if (field.type == ExtraFieldType.OTP) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Surface(
                            onClick = { showFieldCameraQr = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            color = palette.tint
                        ) {
                            OtpImportButtonLabel(KeyfoldIcons.CameraViewfinder, kfTr("otp.scanCamera"), 12f, 8.dp)
                        }
                        Surface(
                            onClick = {
                                AndroidClipboardOtpImporter.importFromClipboard(context)
                                    .onSuccess {
                                        value = it.config.secret
                                        otpImportNote = KeyfoldI18n.tr(context, "otp.importedNoPreview", "source" to it.sourceDescription)
                                    }
                                    .onFailure {
                                        otpImportNote = it.message ?: KeyfoldI18n.tr(context, "otp.errClipboardEmpty")
                                    }
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            color = palette.tint
                        ) {
                            OtpImportButtonLabel(KeyfoldIcons.Clipboard, kfTr("otp.readClipboardShort"), 12f, 8.dp)
                        }
                        Surface(
                            onClick = { showFieldScreenQr = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            color = palette.tint
                        ) {
                            OtpImportButtonLabel(KeyfoldIcons.QrViewfinder, kfTr("otp.screenWindowQr"), 12f, 8.dp)
                        }
                    }
                    if (otpImportNote != null) {
                        Text(otpImportNote!!, color = palette.brand, fontSize = 11.5.sp)
                    }
                }

                if (field.type == ExtraFieldType.OTP && value.isNotBlank()) {
                    if (otpPreview != null) {
                        // The localized string carries a text "✓"; draw the verified glyph instead.
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                            Icon(Icons.Filled.CheckCircle, contentDescription = null, tint = palette.ok, modifier = Modifier.size(14.dp))
                            Text(
                                kfTr("otp.liveValid", "code" to otpPreview.formatted, "seconds" to otpPreview.remainingSeconds)
                                    .removePrefix("✓").trimStart(),
                                color = palette.ok,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                    } else {
                        Text(
                            kfTr("otp.invalidFormat"),
                            color = palette.danger,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }

                if (sections.size > 1) {
                    Text("所属分组", color = palette.muted, fontSize = 12.sp)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        sections.forEach { sec ->
                            val sel = sec.id == targetSectionId
                            Surface(
                                onClick = { targetSectionId = sec.id },
                                shape = RoundedCornerShape(10.dp),
                                color = if (sel) palette.tint else palette.wash
                            ) {
                                Text(
                                    if (sec.isUngrouped) "未分组（默认）" else sec.name,
                                    color = if (sel) palette.brand else palette.ink,
                                    fontSize = 13.sp,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp)
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val normalizedVal = if (field.type == ExtraFieldType.OTP) {
                    OtpAuthParser.parse(value)?.secret ?: value.trim()
                } else {
                    field.editedValue(value)
                }
                onSave(
                    targetSectionId,
                    field.copy(
                        // A field left unnamed takes the name of its type.
                        label = label.trim().ifEmpty { field.type.title },
                        value = normalizedVal,
                        region = region.trim(),
                        postal = postal.trim()
                    )
                )
            }) { Text("保存字段", fontWeight = FontWeight.Bold) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )

    if (showFieldCameraQr) {
        CameraQrScannerDialog(
            onDismiss = { showFieldCameraQr = false },
            onDetected = {
                showFieldCameraQr = false
                value = it.config.secret
                otpImportNote = KeyfoldI18n.tr(context, "otp.importedNoPreview", "source" to it.sourceDescription)
            }
        )
    }

    if (showFieldScreenQr) {
        ScreenWindowQrCaptureDialog(
            controller = controller,
            onDismiss = { showFieldScreenQr = false },
            onDetected = {
                showFieldScreenQr = false
                value = it.config.secret
                otpImportNote = KeyfoldI18n.tr(context, "otp.importedNoPreview", "source" to it.sourceDescription)
            }
        )
    }
}

@Composable
private fun GroupEditorDialog(
    existing: FieldSection?,
    onDismiss: () -> Unit,
    onSave: (String) -> Unit,
    onDelete: (String) -> Unit
) {
    val palette = LocalIndigo.current
    var name by remember { mutableStateOf(existing?.name ?: "") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (existing == null) "新建字段分组" else "管理字段分组") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("分组名称（如：安全验证、公司信息）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (existing != null && !existing.isUngrouped) {
                    TextButton(onClick = { onDelete(existing.id) }) {
                        Text("删除分组（字段自动保留至未分组）", color = palette.danger, fontSize = 12.5.sp)
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(name) }, enabled = name.trim().isNotEmpty()) {
                Text("保存", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

/** Text label with the dice glyph used for "generate password / suggest passphrase" (iOS `dice`). */
@Composable
internal fun GenerateLabel(text: String, fontSize: Float = 14f, weight: FontWeight = FontWeight.SemiBold) {
    val palette = LocalIndigo.current
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
        Icon(KeyfoldIcons.Dice, contentDescription = null, tint = palette.brand, modifier = Modifier.size(16.dp))
        Text(text, color = palette.brand, fontSize = fontSize.sp, fontWeight = weight)
    }
}

/** Icon + label for the one-time-code import buttons (camera / clipboard / screen window). */
@Composable
private fun OtpImportButtonLabel(icon: ImageVector, text: String, fontSize: Float, verticalPadding: Dp) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = verticalPadding),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally)
    ) {
        Icon(icon, contentDescription = null, tint = palette.brand, modifier = Modifier.size(16.dp))
        Text(
            text,
            color = palette.brand,
            fontSize = fontSize.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
            modifier = Modifier.weight(1f, fill = false)
        )
    }
}
