package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import app.keyfold.android.core.AndroidClipboardOtpImporter
import app.keyfold.android.core.DevCredentialMeta
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.FieldSection
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.OtpAuthParser
import app.keyfold.android.core.OtpImportOutcome
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultItemKind

sealed class AccountEditorMode {
    data object NewLogin : AccountEditorMode()
    data class AddToPlatform(val domain: String, val platformTitle: String) : AccountEditorMode()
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
    var domain by remember {
        mutableStateOf(
            when (mode) {
                is AccountEditorMode.EditAccount -> mode.item.domain
                is AccountEditorMode.AddToPlatform -> mode.domain
                AccountEditorMode.NewLogin -> ""
            }
        )
    }
    var username by remember { mutableStateOf(initialItem?.username ?: "") }
    var password by remember { mutableStateOf(initialItem?.password ?: "") }
    var notes by remember { mutableStateOf(initialItem?.notes ?: "") }
    var serverAddress by remember {
        mutableStateOf(
            if (initialItem?.resolvedItemKind == VaultItemKind.SERVER) initialMeta.formattedServerAddress else ""
        )
    }
    var databaseAddress by remember {
        mutableStateOf(
            if (initialItem?.resolvedItemKind == VaultItemKind.DATABASE) initialMeta.formattedDatabaseAddress else ""
        )
    }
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
        }
        if (username.isBlank() && !outcome.config.account.isNullOrBlank()) {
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

    val domainLocked = mode is AccountEditorMode.AddToPlatform
    val canPickKind = mode is AccountEditorMode.NewLogin
    val generateAction: @Composable () -> Unit = {
        KfTextButton(text = kfTr("app.generate"), onClick = { showGenerator = true })
    }

    KfPage(onBack = onBack, backContentDescription = "取消", spacing = KfLayout.formGap) {
        // Title + 5-kind selector when creating a new item
        Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
            KfPageTitle(
                title = when (mode) {
                    is AccountEditorMode.NewLogin -> "${kfTr("app.add")} · ${itemKind.localizedShortTitle()}"
                    is AccountEditorMode.AddToPlatform -> "${kfTr("app.add")} · ${mode.platformTitle}"
                    is AccountEditorMode.EditAccount -> "${kfTr("app.edit")} · ${itemKind.localizedShortTitle()}"
                }
            )
            if (canPickKind) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
                ) {
                    VaultItemKind.entries.forEach { k ->
                        KfChip(text = k.localizedShortTitle(), active = itemKind == k, onClick = { itemKind = k; errorMsg = null })
                    }
                }
            }
        }

        // Core credentials & connection card (minimal per VaultItemKind)
        GroupedCard {
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.formGap)) {
                val titleHint = itemKind.localizedTitleHint()
                KfOutlinedTextField(
                    value = title,
                    onValueChange = { title = it; errorMsg = null },
                    label = { Text(titleHint) },
                    enabled = !domainLocked,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                when (itemKind) {
                    VaultItemKind.LOGIN -> {
                        KfOutlinedTextField(
                            value = domain,
                            onValueChange = { domain = it.lowercase(); errorMsg = null },
                            label = { Text(kfTr("kind.domainExactNotice")) },
                            textStyle = KfType.code,
                            enabled = !domainLocked,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = username,
                            onValueChange = { username = it; errorMsg = null },
                            label = { Text(itemKind.localizedUserLabel()) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = password,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            onValueChange = { password = it; errorMsg = null },
                            label = { Text(itemKind.localizedPwLabel()) },
                            singleLine = true,
                            trailingIcon = generateAction,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.API_CREDENTIAL -> {
                        KfOutlinedTextField(
                            value = username,
                            onValueChange = { username = it; errorMsg = null },
                            label = { Text(itemKind.localizedUserLabel()) },
                            placeholder = { Text(kfTr("dev.apiKeyOptionalHint")) },
                            textStyle = KfType.code,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = password,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            onValueChange = { password = it; errorMsg = null },
                            label = { Text(itemKind.localizedPwLabel()) },
                            singleLine = true,
                            trailingIcon = generateAction,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.SERVER -> {
                        KfOutlinedTextField(
                            value = serverAddress,
                            onValueChange = { serverAddress = it; errorMsg = null },
                            label = { Text(kfTr("dev.serverAddress")) },
                            placeholder = { Text(kfTr("dev.serverAddressHint")) },
                            textStyle = KfType.code,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = username,
                            onValueChange = { username = it; errorMsg = null },
                            label = { Text(itemKind.localizedUserLabel()) },
                            placeholder = { Text("root / ubuntu") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = password,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            onValueChange = { password = it; errorMsg = null },
                            label = { Text(itemKind.localizedPwLabel()) },
                            singleLine = true,
                            trailingIcon = generateAction,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.DATABASE -> {
                        KfOutlinedTextField(
                            value = databaseAddress,
                            onValueChange = { databaseAddress = it; errorMsg = null },
                            label = { Text(kfTr("dev.dbAddress")) },
                            placeholder = { Text(kfTr("dev.dbAddressHint")) },
                            textStyle = KfType.code,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = username,
                            onValueChange = { username = it; errorMsg = null },
                            label = { Text(itemKind.localizedUserLabel()) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        KfOutlinedTextField(
                            value = password,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            onValueChange = { password = it; errorMsg = null },
                            label = { Text(itemKind.localizedPwLabel()) },
                            singleLine = true,
                            trailingIcon = generateAction,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.SECURE_NOTE -> {
                        KfOutlinedTextField(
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
        }

        // Quick one-time password (TOTP) import (web logins; other kinds add OTP via custom fields)
        if (itemKind == VaultItemKind.LOGIN) {
            GroupedCard {
                KfCardIntro(title = kfTr("otp.sectionTitle"))
                Spacer(modifier = Modifier.height(KfLayout.stackGap))
                OtpImportActions(
                    onCamera = { showCameraQrScanner = true },
                    onClipboard = {
                        AndroidClipboardOtpImporter.importFromClipboard(context)
                            .onSuccess { applyImportedOtpToAccount(it) }
                            .onFailure {
                                otpBannerError = true
                                otpBannerMsg = it.message ?: KeyfoldI18n.tr(context, "otp.errClipboardEmpty")
                            }
                    },
                    onScreen = { showScreenWindowQr = true }
                )
                otpBannerMsg?.let { msg ->
                    Spacer(modifier = Modifier.height(KfLayout.stackGap))
                    Text(
                        msg,
                        style = KfType.footnote.copy(fontWeight = FontWeight.Medium),
                        color = if (otpBannerError) palette.danger else palette.ok
                    )
                }
            }
        }

        // Custom fields & sections (8 types)
        Column(
            modifier = Modifier.padding(top = KfLayout.sectionGap - KfLayout.formGap),
            verticalArrangement = Arrangement.spacedBy(KfLayout.sectionHeaderGap)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "扩展字段与分组（8 类）",
                    style = KfType.section,
                    color = palette.ink,
                    modifier = Modifier.weight(1f)
                )
                KfTextButton(text = "+ 分组", onClick = { showAddGroupDialog = true })
                KfTextButton(text = "字段", icon = Icons.Filled.Add, onClick = { showTypePicker = true })
            }

            sections.forEach { sec ->
                if (!sec.isUngrouped || sec.fields.isNotEmpty()) {
                    GroupedCard(contentPadding = KfSpace.s0) {
                        if (!sec.isUngrouped) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = KfSize.controlLg)
                                    .padding(start = KfLayout.rowPaddingH, end = KfSpace.s8),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    sec.name,
                                    style = KfType.headline,
                                    color = palette.brand,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                KfTextButton(text = "管理分组", tone = KfTextTone.NEUTRAL, onClick = { editingGroup = sec })
                            }
                            KfInsetDivider(leading = KfSpace.s0)
                        }
                        if (sec.fields.isEmpty()) {
                            Text(
                                "暂无字段，点击右上角「+ 字段」添加",
                                style = KfType.callout,
                                color = palette.hint,
                                modifier = Modifier.padding(KfLayout.cardPadding)
                            )
                        } else {
                            sec.fields.forEachIndexed { idx, field ->
                                if (idx > 0) KfInsetDivider()
                                KfFieldRow(
                                    label = "${field.type.title} · ${field.label.ifBlank { field.type.defaultLabel.ifBlank { "未命名" } }}",
                                    value = field.displayPreview.ifBlank { "未填写" },
                                    onClick = { editingFieldTarget = sec.id to field },
                                    actions = { KfTextButton(text = "编辑", onClick = { editingFieldTarget = sec.id to field }) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Notes (hidden for Secure Note since the main editor already holds `notes`)
        if (itemKind != VaultItemKind.SECURE_NOTE) {
            GroupedCard {
                KfOutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it; errorMsg = null },
                    label = { Text(kfTr("dev.notes")) },
                    minLines = 2,
                    maxLines = 5,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        errorMsg?.let { KfErrorText(it) }

        IndigoPrimaryButton(text = kfTr("win.saveEncrypted")) {
            try {
                var resolvedUser = username
                var resolvedPass = password
                val meta = when (itemKind) {
                    VaultItemKind.LOGIN -> DevCredentialMeta()
                    VaultItemKind.API_CREDENTIAL -> initialMeta.safe()
                    VaultItemKind.SERVER -> {
                        val (parsedMeta, parsedUser) = initialMeta.safe()
                            .applyingServerAddress(serverAddress, username)
                        resolvedUser = parsedUser
                        parsedMeta
                    }
                    VaultItemKind.DATABASE -> {
                        val (parsedMeta, parsedUser, parsedPass) = initialMeta.safe().applyingDatabaseAddress(
                            raw = databaseAddress,
                            selectedEngine = initialMeta.dbEngine,
                            currentUsername = username,
                            currentPassword = password
                        )
                        resolvedUser = parsedUser
                        resolvedPass = parsedPass
                        parsedMeta
                    }
                    VaultItemKind.SECURE_NOTE -> initialMeta.safe().copy(
                        noteFormat = initialMeta.noteFormat.ifBlank { "text" }
                    )
                }
                val saved = controller.saveLoginItem(
                    existingId = initialItem?.id,
                    itemKind = itemKind,
                    title = title,
                    domain = domain,
                    username = resolvedUser,
                    password = resolvedPass,
                    notes = notes,
                    devMeta = meta,
                    sections = sections
                )
                onSaved(saved)
            } catch (e: Exception) {
                errorMsg = e.message ?: "保存失败"
            }
        }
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
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                KfSegmentedControl(
                    options = listOf(kfTr("gen.random"), kfTr("gen.passphrase")),
                    selectedIndex = mode,
                    onSelect = { mode = it; regenerate() }
                )

                Text(
                    preview,
                    style = KfType.secret,
                    color = palette.ink,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(KfShape.md)
                        .background(palette.tray)
                        .padding(horizontal = KfSpace.s16, vertical = KfSpace.s12)
                )

                if (mode == 0) {
                    Text(kfTr("gen.length", "count" to length.toInt()), style = KfType.callout, color = palette.sub)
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
                        Text(kfTr("gen.symbols"), style = KfType.body, color = palette.ink)
                        Switch(checked = includeSymbols, onCheckedChange = { includeSymbols = it; regenerate() })
                    }
                } else {
                    Text(kfTr("gen.words", "count" to wordCount.toInt()), style = KfType.callout, color = palette.sub)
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
            TextButton(onClick = { onUse(preview) }) { Text(kfTr("gen.usePassword")) }
        },
        dismissButton = {
            Row {
                TextButton(onClick = { regenerate() }) { Text(kfTr("app.regenerate"), color = palette.sub) }
                TextButton(onClick = onDismiss) { Text(kfTr("app.cancel"), color = palette.sub) }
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
            Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                ExtraFieldType.entries.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
                    ) {
                        pair.forEach { t ->
                            Surface(
                                onClick = { onPick(t) },
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxHeight(),
                                shape = KfShape.md,
                                color = palette.wash,
                                border = BorderStroke(KfSize.hairline, palette.line)
                            ) {
                                Column(
                                    modifier = Modifier.padding(KfSpace.s12),
                                    verticalArrangement = Arrangement.spacedBy(KfSpace.s2)
                                ) {
                                    Text(t.localizedTitle(), style = KfType.callout.copy(fontWeight = FontWeight.SemiBold), color = palette.ink)
                                    Text(
                                        if (t.isSecret) "默认隐藏敏感项" else "标准加密字段",
                                        style = KfType.footnote,
                                        color = palette.muted
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("取消", color = palette.sub) }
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
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s8),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("编辑${field.type.title}", modifier = Modifier.weight(1f))
                KfIconButton(icon = Icons.Filled.Delete, contentDescription = "删除字段", tint = palette.danger, onClick = { onDelete(field.id) })
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(KfSpace.s12)
            ) {
                KfOutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = {
                        Text(if (field.type == ExtraFieldType.QUESTION) "安全问题内容" else "字段名称")
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                if (field.type == ExtraFieldType.ADDRESS) {
                    KfOutlinedTextField(
                        value = region,
                        onValueChange = { region = it },
                        label = { Text("省 / 市 / 区") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    KfOutlinedTextField(
                        value = value,
                        onValueChange = { value = it },
                        label = { Text("详细街道地址") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    KfOutlinedTextField(
                        value = postal,
                        onValueChange = { postal = it },
                        label = { Text("邮政编码") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    KfOutlinedTextField(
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
                        textStyle = if (field.type == ExtraFieldType.OTP) KfType.code else KfType.body,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (field.type == ExtraFieldType.PASSWORD || field.type == ExtraFieldType.QUESTION) {
                    KfTextButton(
                        text = "用 Rust CSPRNG 生成随机高强度内容",
                        modifier = Modifier.offset(x = -KfSpace.s8),
                        onClick = { value = RustCryptoCore.generatePassword(18, false) }
                    )
                }

                if (field.type == ExtraFieldType.OTP) {
                    OtpImportActions(
                        onCamera = { showFieldCameraQr = true },
                        onClipboard = {
                            AndroidClipboardOtpImporter.importFromClipboard(context)
                                .onSuccess {
                                    value = it.config.secret
                                    otpImportNote = KeyfoldI18n.tr(context, "otp.importedNoPreview", "source" to it.sourceDescription)
                                }
                                .onFailure {
                                    otpImportNote = it.message ?: KeyfoldI18n.tr(context, "otp.errClipboardEmpty")
                                }
                        },
                        onScreen = { showFieldScreenQr = true }
                    )
                    otpImportNote?.let { note ->
                        Text(note, style = KfType.footnote, color = palette.brand)
                    }
                }

                if (field.type == ExtraFieldType.OTP && value.isNotBlank()) {
                    Text(
                        if (otpPreview != null) kfTr("otp.liveValid", "code" to otpPreview.formatted, "seconds" to otpPreview.remainingSeconds)
                        else kfTr("otp.invalidFormat"),
                        style = KfType.footnote.copy(fontWeight = FontWeight.Medium),
                        color = if (otpPreview != null) palette.ok else palette.danger
                    )
                }

                if (sections.size > 1) {
                    Column(verticalArrangement = Arrangement.spacedBy(KfLayout.fieldGap)) {
                        KfFieldLabel("所属分组")
                        Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
                            sections.forEach { sec ->
                                val sel = sec.id == targetSectionId
                                Surface(
                                    onClick = { targetSectionId = sec.id },
                                    shape = KfShape.md,
                                    color = if (sel) palette.tint else palette.tray
                                ) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .heightIn(min = KfSize.controlMd)
                                            .padding(horizontal = KfSpace.s12),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Text(
                                            if (sec.isUngrouped) "未分组（默认）" else sec.name,
                                            style = KfType.callout.copy(fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Normal),
                                            color = if (sel) palette.brand else palette.ink
                                        )
                                    }
                                }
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
                    value.trim()
                }
                onSave(
                    targetSectionId,
                    field.copy(
                        label = label.trim(),
                        value = normalizedVal,
                        region = region.trim(),
                        postal = postal.trim()
                    )
                )
            }) { Text("保存字段") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消", color = palette.sub) }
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
            Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s12)) {
                KfOutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("分组名称（如：安全验证、公司信息）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (existing != null && !existing.isUngrouped) {
                    KfTextButton(
                        text = "删除分组（字段自动保留至未分组）",
                        tone = KfTextTone.DANGER,
                        modifier = Modifier.offset(x = -KfSpace.s8),
                        onClick = { onDelete(existing.id) }
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onSave(name) }, enabled = name.trim().isNotEmpty()) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消", color = palette.sub) }
        }
    )
}

/** Three equal-width OTP import actions: camera QR · clipboard · screen / window QR. */
@Composable
internal fun OtpImportActions(onCamera: () -> Unit, onClipboard: () -> Unit, onScreen: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
    ) {
        KfActionTile(
            text = kfTr("otp.scanCamera"),
            icon = KfIcons.Scan,
            modifier = Modifier.weight(1f).fillMaxHeight(),
            onClick = onCamera
        )
        KfActionTile(
            text = kfTr("otp.readClipboardShort"),
            icon = KfIcons.Clipboard,
            modifier = Modifier.weight(1f).fillMaxHeight(),
            onClick = onClipboard
        )
        KfActionTile(
            text = kfTr("otp.screenWindowQr"),
            icon = KfIcons.Qr,
            modifier = Modifier.weight(1f).fillMaxHeight(),
            onClick = onScreen
        )
    }
}
