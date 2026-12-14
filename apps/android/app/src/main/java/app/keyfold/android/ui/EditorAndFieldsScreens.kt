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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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
    var provider by remember { mutableStateOf(initialMeta.provider) }
    var endpoint by remember { mutableStateOf(initialMeta.endpoint) }
    var envPrefix by remember { mutableStateOf(initialMeta.envPrefix) }
    var expiresAt by remember { mutableStateOf(initialMeta.expiresAt) }
    var scope by remember { mutableStateOf(initialMeta.scope) }
    var host by remember { mutableStateOf(initialMeta.host) }
    var port by remember { mutableStateOf(initialMeta.port) }
    var sshPrivateKey by remember { mutableStateOf(initialMeta.sshPrivateKey) }
    var sshPublicKey by remember { mutableStateOf(initialMeta.sshPublicKey) }
    var jumpHost by remember { mutableStateOf(initialMeta.jumpHost) }
    var dbEngine by remember { mutableStateOf(initialMeta.dbEngine.ifBlank { "PostgreSQL" }) }
    var databaseName by remember { mutableStateOf(initialMeta.databaseName) }
    var sslMode by remember { mutableStateOf(initialMeta.sslMode) }
    var noteFormat by remember { mutableStateOf(initialMeta.noteFormat.ifBlank { "env" }) }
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

        // Core Credentials Card tailored per VaultItemKind
        GroupedCard {
            val titleHint = itemKind.localizedTitleHint()
            OutlinedTextField(
                value = title,
                onValueChange = { title = it; errorMsg = null },
                label = { Text(titleHint) },
                enabled = !domainLocked,
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            if (itemKind == VaultItemKind.LOGIN) {
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = domain,
                    onValueChange = { domain = it.lowercase(); errorMsg = null },
                    label = { Text(kfTr("kind.domainExactNotice")) },
                    enabled = !domainLocked,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (itemKind != VaultItemKind.SECURE_NOTE) {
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
                    onValueChange = { password = it; errorMsg = null },
                    label = { Text(itemKind.localizedPwLabel()) },
                    singleLine = true,
                    trailingIcon = {
                        TextButton(onClick = { showGenerator = true }) {
                            Text(kfTr("app.generate"), color = palette.brand, fontWeight = FontWeight.SemiBold)
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
            } else {
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it; errorMsg = null },
                    label = { Text(itemKind.localizedUserLabel()) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        // Tailored Developer / Infrastructure Metadata Card
        if (itemKind != VaultItemKind.LOGIN) {
            GroupedCard {
                Text(
                    "${itemKind.title} · 结构化配置",
                    color = palette.brand,
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.height(10.dp))
                when (itemKind) {
                    VaultItemKind.API_CREDENTIAL -> {
                        OutlinedTextField(
                            value = provider,
                            onValueChange = { provider = it },
                            label = { Text("云厂商 / 服务商（如 Aliyun、AWS、Cloudflare）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = endpoint,
                            onValueChange = { endpoint = it },
                            label = { Text("Region / Endpoint（如 cn-hangzhou）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = envPrefix,
                            onValueChange = { envPrefix = it.uppercase() },
                            label = { Text("环境变量前缀（用于一键复制 export，如 AWS / OSS）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = scope,
                            onValueChange = { scope = it },
                            label = { Text("权限范围 / Scope（可选）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = expiresAt,
                            onValueChange = { expiresAt = it },
                            label = { Text("有效期 / 轮换提醒（如 2027-01-01，可选）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = domain,
                            onValueChange = { domain = it.lowercase() },
                            label = { Text("关联控制台域名（可选，不会触发网页自动填充）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.SERVER -> {
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedTextField(
                                value = host,
                                onValueChange = { host = it; errorMsg = null },
                                label = { Text("主机 / IP") },
                                singleLine = true,
                                modifier = Modifier.weight(1.7f)
                            )
                            OutlinedTextField(
                                value = port,
                                onValueChange = { port = it.filter { ch -> ch.isDigit() } },
                                label = { Text("端口") },
                                placeholder = { Text("22") },
                                singleLine = true,
                                modifier = Modifier.weight(0.8f)
                            )
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = jumpHost,
                            onValueChange = { jumpHost = it },
                            label = { Text("跳板机 JumpHost（可选，如 bastion.internal）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = sshPrivateKey,
                            onValueChange = { sshPrivateKey = it; errorMsg = null },
                            label = { Text("SSH 私钥 PEM（默认隐藏，随条目 AES-256-GCM 加密）") },
                            minLines = 3,
                            maxLines = 6,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = sshPublicKey,
                            onValueChange = { sshPublicKey = it },
                            label = { Text("SSH 公钥（可选）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.DATABASE -> {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            listOf("PostgreSQL", "MySQL", "Redis", "MongoDB").forEach { eng ->
                                val active = dbEngine.equals(eng, ignoreCase = true)
                                Surface(
                                    onClick = {
                                        dbEngine = eng
                                        if (port.isBlank() || port in listOf("5432", "3306", "6379", "27017")) {
                                            port = when (eng) {
                                                "MySQL" -> "3306"
                                                "Redis" -> "6379"
                                                "MongoDB" -> "27017"
                                                else -> "5432"
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                    color = if (active) palette.action else palette.wash
                                ) {
                                    Text(
                                        eng,
                                        color = if (active) Color.White else palette.ink,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                                    )
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedTextField(
                                value = host,
                                onValueChange = { host = it; errorMsg = null },
                                label = { Text("数据库主机") },
                                singleLine = true,
                                modifier = Modifier.weight(1.7f)
                            )
                            OutlinedTextField(
                                value = port,
                                onValueChange = { port = it.filter { ch -> ch.isDigit() } },
                                label = { Text("端口") },
                                placeholder = { Text("5432") },
                                singleLine = true,
                                modifier = Modifier.weight(0.8f)
                            )
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = databaseName,
                            onValueChange = { databaseName = it },
                            label = { Text("数据库名（如 orders_prod）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = sslMode,
                            onValueChange = { sslMode = it },
                            label = { Text("SSL 模式（如 require / verify-full，可选）") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    VaultItemKind.SECURE_NOTE -> {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            listOf("env", "pem", "json", "yaml", "text").forEach { fmt ->
                                val active = noteFormat.equals(fmt, ignoreCase = true)
                                Surface(
                                    onClick = { noteFormat = fmt },
                                    shape = RoundedCornerShape(999.dp),
                                    color = if (active) palette.action else palette.wash
                                ) {
                                    Text(
                                        fmt.uppercase(),
                                        color = if (active) Color.White else palette.ink,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                                    )
                                }
                            }
                        }
                    }

                    VaultItemKind.LOGIN -> Unit
                }
            }
        }

        // Quick One-Time Password (TOTP) Import Card: Camera QR / Clipboard (Text & Image) / Screen Window QR
        if (itemKind != VaultItemKind.SECURE_NOTE) {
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
                        Text(
                            "📷 ${kfTr("otp.scanCamera")}",
                            color = palette.brand,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(vertical = 9.dp)
                        )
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
                        Text(
                            "📋 ${kfTr("otp.readClipboardShort")}",
                            color = palette.brand,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(vertical = 9.dp)
                        )
                    }
                    Surface(
                        onClick = { showScreenWindowQr = true },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        color = palette.tint
                    ) {
                        Text(
                            "🖥️ ${kfTr("otp.screenWindowQr")}",
                            color = palette.brand,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.padding(vertical = 9.dp)
                        )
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

        // Notes / Encrypted Content
        GroupedCard {
            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it; errorMsg = null },
                label = {
                    Text(
                        if (itemKind == VaultItemKind.SECURE_NOTE) {
                            "加密正文（.env / PEM 证书 / 授权码等）"
                        } else {
                            "安全备注（随条目一同 AES-256-GCM 加密）"
                        }
                    )
                },
                minLines = if (itemKind == VaultItemKind.SECURE_NOTE) 6 else 3,
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (errorMsg != null) {
            Text(errorMsg!!, color = palette.danger, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }

        IndigoPrimaryButton(text = "加密保存到本机保险库") {
            try {
                val meta = if (itemKind == VaultItemKind.LOGIN) {
                    DevCredentialMeta()
                } else {
                    DevCredentialMeta(
                        provider = provider.trim(),
                        endpoint = endpoint.trim(),
                        envPrefix = envPrefix.trim().uppercase(),
                        expiresAt = expiresAt.trim(),
                        scope = scope.trim(),
                        host = host.trim(),
                        port = port.trim(),
                        sshPrivateKey = sshPrivateKey.trim(),
                        sshPublicKey = sshPublicKey.trim(),
                        jumpHost = jumpHost.trim(),
                        dbEngine = dbEngine.trim(),
                        databaseName = databaseName.trim(),
                        sslMode = sslMode.trim(),
                        noteFormat = noteFormat.trim().lowercase()
                    )
                }
                val saved = controller.saveLoginItem(
                    existingId = initialItem?.id,
                    itemKind = itemKind,
                    title = title,
                    domain = domain,
                    username = username,
                    password = password,
                    notes = notes,
                    devMeta = meta,
                    sections = sections
                )
                onSaved(saved)
            } catch (e: Exception) {
                errorMsg = e.message ?: "保存失败"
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
                TextButton(onClick = { regenerate() }) { Text(kfTr("app.regenerate")) }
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
                    Icon(Icons.Filled.Delete, contentDescription = "删除字段", tint = palette.danger)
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
                        Text("用 Rust CSPRNG 生成随机高强度内容", color = palette.brand, fontSize = 12.5.sp)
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
                            Text(
                                "📷 ${kfTr("otp.scanCamera")}",
                                color = palette.brand,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(vertical = 8.dp)
                            )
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
                            Text(
                                "📋 ${kfTr("otp.readClipboardShort")}",
                                color = palette.brand,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(vertical = 8.dp)
                            )
                        }
                        Surface(
                            onClick = { showFieldScreenQr = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            color = palette.tint
                        ) {
                            Text(
                                "🖥️ ${kfTr("otp.screenWindowQr")}",
                                color = palette.brand,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(vertical = 8.dp)
                            )
                        }
                    }
                    if (otpImportNote != null) {
                        Text(otpImportNote!!, color = palette.brand, fontSize = 11.5.sp)
                    }
                }

                if (field.type == ExtraFieldType.OTP && value.isNotBlank()) {
                    Text(
                        if (otpPreview != null) kfTr("otp.liveValid", "code" to otpPreview.formatted, "seconds" to otpPreview.remainingSeconds)
                        else kfTr("otp.invalidFormat"),
                        color = if (otpPreview != null) palette.ok else palette.danger,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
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
