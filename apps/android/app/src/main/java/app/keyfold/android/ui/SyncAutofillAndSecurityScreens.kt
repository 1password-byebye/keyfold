package app.keyfold.android.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import app.keyfold.android.core.AndroidCredentialExchange
import app.keyfold.android.core.CxpAvailability
import app.keyfold.android.core.CxpFailureGuidance
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.MigrationCommitReport
import app.keyfold.android.core.MigrationPreviewDTO
import app.keyfold.android.core.awaitStoredMigrationPreview
import app.keyfold.android.core.commitStoredMigrationPreview
import app.keyfold.android.core.PICKED_FILE_MAX_MIB
import app.keyfold.android.core.parseAndStoreMigrationPreview
import app.keyfold.android.core.pickedFileFailureKey
import app.keyfold.android.core.readPickedMigrationFile
import app.keyfold.android.core.exportVaultAsCxfJson
import app.keyfold.android.core.previewPickedFile
import java.io.IOException
import app.keyfold.android.core.HubAccessAnswer
import app.keyfold.android.core.SynologyHubConfig
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.ConflictBranch
import app.keyfold.android.core.PairingOfferDTO
import app.keyfold.android.core.SynologyHubClient
import app.keyfold.android.core.SynologyNetworkSafety
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.launch

// MARK: - Sync Hub Screen (Dual-Channel Honest Sync: LAN KFS1 Direct + Synology/Syncd v0)

@Composable
internal fun HistoryGapActions(controller: VaultController, onToast: (String) -> Unit) {
    val palette = LocalIndigo.current
    GroupedCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(KeyfoldIcons.Warning, contentDescription = null, tint = palette.danger)
            Text("缺少部分更改", color = palette.danger, fontWeight = FontWeight.Bold)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            "请与保留完整记录的设备同步。只有在模拟记录缺失时，才需要手动结束演示。",
            color = palette.sub,
            fontSize = 12.5.sp
        )
        Spacer(modifier = Modifier.height(10.dp))
        IndigoSecondaryButton(text = "结束记录缺失演示") {
            controller.clearHistoryGapDemo()
            onToast("演示已结束")
        }
    }
}

@Composable
internal fun SyncActivityLog(uiState: VaultUiState) {
    if (uiState.syncActivityLog.isEmpty()) return
    val palette = LocalIndigo.current
    GroupedCard {
        Text("最近的同步记录", color = palette.ink, fontSize = 14.5.sp, fontWeight = FontWeight.Bold)
        Spacer(modifier = Modifier.height(8.dp))
        uiState.syncActivityLog.forEach { line ->
            Text(
                line,
                color = palette.sub,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                lineHeight = 17.sp
            )
        }
    }
}

@Composable
internal fun NearbyDevicesScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpenPairing: (receiving: Boolean) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val candidates by controller.nsdLocator.discoveredPeers.collectAsState()
    val discoveredPeers = controller.recognizedPeers(candidates)
    val allowed = controller.pairedServiceNames()
    val hasRecords = uiState.hasSyncRecords
    var manualConnection by remember { mutableStateOf(false) }
    val isBrowsing by controller.nsdLocator.isBrowsing.collectAsState()

    var manualHost by remember { mutableStateOf("") }
    var manualPort by remember { mutableStateOf("") }
    SettingsList {
        GroupedCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("局域网", color = palette.ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text(if (allowed.isEmpty()) "两台设备需连接同一局域网" else "自动查找已配对的设备", color = palette.muted, fontSize = 12.sp)
                }
                SyncDeviceArt(isNas = false)
            }

            Spacer(modifier = Modifier.height(12.dp))

            // LAN TCP listener status
            val port = uiState.lanListeningPort
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    if (port != null) "本机端口 $port" else "局域网直连未开启",
                    color = if (port != null) palette.ok else palette.sub,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium
                )
                TextButton(onClick = {
                    if (port != null) {
                        controller.stopLANServer()
                        onToast("已暂停局域网同步")
                    } else {
                        runCatching {
                            controller.prepareForLANSync()
                            onToast("已开启局域网自动同步")
                        }.onFailure { onToast("启动失败：${it.message}") }
                    }
                }, enabled = port != null || allowed.isNotEmpty()) {
                    Text(if (port != null) "暂停" else "开启同步", color = palette.brand, fontWeight = FontWeight.Bold)
                }
            }

            controller.lanDeviceLabel()?.let { Text("本机标识 " + it, color = palette.muted, fontSize = 12.sp) }
            val peerDeliveredToast = kfTr("sync.state.peerDelivered")
            // Live NSD discovered peers
            if (discoveredPeers.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(KeyfoldIcons.Radiowaves, contentDescription = null, tint = palette.brand, modifier = Modifier.size(16.dp))
                    Text(if (uiState.isSyncing) "正在同步…" else kfTr("sync.autoLAN"), color = palette.muted, fontSize = 12.sp)
                }
                Spacer(modifier = Modifier.height(6.dp))
                discoveredPeers.forEach { peer ->
                    Surface(
                        enabled = !uiState.isSyncing,
                        onClick = {
                            scope.launch {
                                runCatching {
                                    val s = controller.syncWithLANPeer(peer.host, peer.port, serviceName = peer.id)
                                    onToast(
                                        when {
                                            s.checkpointVerified -> "已核对，上传 ${s.uploadedCount} 项，下载 ${s.downloadedCount} 项"
                                            s.peerLockedDelivered -> peerDeliveredToast
                                            else -> "两台设备的记录还不一致，请再次同步。"
                                        }
                                    )
                                }.onFailure { onToast("直连失败：${it.message}") }
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                        color = palette.wash
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column {
                                Text(peer.displayName, color = palette.ink, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text("${peer.host}:${peer.port}", color = palette.muted, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                            }
                            Text(kfTr("sync.now"), color = palette.brand, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                }
            } else {
                Text(
                    when {
                        allowed.isEmpty() && !hasRecords -> "本机还没有记录。请先开启接收，再在存有记录的设备上选择本机代号。"
                        allowed.isEmpty() -> "在另一台设备上选择「从其他设备接收」，然后在本机选择它显示的代号。"
                        port == null -> "自动同步已暂停，重新开启后会继续同步。"
                        isBrowsing -> kfTr("sync.autoWaiting")
                        else -> "没有发现已配对的设备，请检查本地网络权限。"
                    },
                    color = palette.muted,
                    fontSize = 12.sp
                )
            }

            if (allowed.isNotEmpty()) {
                TextButton(onClick = { manualConnection = !manualConnection }) {
                    Text(if (manualConnection) "收起手动连接" else "找不到设备？手动连接")
                }
            }
            if (allowed.isNotEmpty() && manualConnection) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = manualHost,
                        onValueChange = { manualHost = it },
                        label = { Text("对端 IP") },
                        singleLine = true,
                        modifier = Modifier.weight(1.4f)
                    )
                    OutlinedTextField(
                        value = manualPort,
                        onValueChange = { manualPort = it.filter { ch -> ch.isDigit() } },
                        label = { Text("端口") },
                        singleLine = true,
                        modifier = Modifier.weight(0.8f)
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    IndigoPrimaryButton(
                        text = if (uiState.isSyncing) "同步中…" else "局域网直连同步",
                        enabled = !uiState.isSyncing && manualHost.isNotBlank() && (manualPort.toIntOrNull() ?: 0) in 1..65535,
                        modifier = Modifier.weight(1f)
                    ) {
                        val p = manualPort.toIntOrNull() ?: return@IndigoPrimaryButton
                        scope.launch {
                            runCatching {
                                val summary = controller.syncWithLANPeer(manualHost.trim(), p)
                                onToast(
                                    when {
                                        summary.checkpointVerified -> "已核对，上传 ${summary.uploadedCount} 项，下载 ${summary.downloadedCount} 项"
                                        summary.peerLockedDelivered -> peerDeliveredToast
                                        else -> "两台设备的记录还不一致，请再次同步。"
                                    }
                                )
                            }.onFailure { onToast("直连失败：${it.message}") }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            if (hasRecords || allowed.isEmpty()) {
                IndigoSecondaryButton(
                    text = kfTr(if (hasRecords) "sync.pairTabSend" else "auth.receivePairing"),
                    onClick = { onOpenPairing(!hasRecords) }
                )
            }
            Spacer(modifier = Modifier.height(6.dp))
            TextButton(
                onClick = {
                    controller.triggerConcurrentConflictDemo()
                    onToast("已生成两个测试版本，请在上方选择要保留的版本。")
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("模拟版本冲突（会生成两个测试版本）", color = palette.muted, fontSize = 12.sp)
            }
        }
        SyncActivityLog(uiState)
    }
}

@Composable
internal fun SyncCenterScreen(uiState: VaultUiState, controller: VaultController, onToast: (String) -> Unit) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val profile = uiState.activeProfile
    var hubUrl by remember { mutableStateOf(profile?.synologyHub?.endpointURL.orEmpty()) }
    // The address stays after a rejected or cancelled request, so asking again needs no retyping.
    LaunchedEffect(profile?.synologyHub?.endpointURL) { profile?.synologyHub?.endpointURL?.let { hubUrl = it } }
    var hubToken by remember(profile?.synologyHub?.authToken) {
        mutableStateOf(profile?.synologyHub?.authToken.orEmpty())
    }
    var healthStatus by remember { mutableStateOf<String?>(null) }
    var showToken by remember { mutableStateOf(false) }
    var isAsking by remember { mutableStateOf(false) }
    var askError by remember { mutableStateOf<String?>(null) }
    val hub = profile?.synologyHub
    val connected = hub?.isApprovedByDSM == true
    val rejectedText = kfTr("sync.hubAskRejected")
    val approvedText = kfTr("sync.hubAskApproved")
    LaunchedEffect(hub?.takeIf { it.isWaitingForApproval }?.authToken) {
        while (hub?.isWaitingForApproval == true) {
            when (controller.checkHubAccess()) {
                HubAccessAnswer.APPROVED -> {
                    onToast(approvedText)
                    // Not in this effect: it ends as soon as the request is approved.
                    scope.launch { controller.runSynologyAsyncSync() }
                    break
                }
                HubAccessAnswer.REJECTED -> {
                    askError = rejectedText
                    break
                }
                HubAccessAnswer.WAITING, HubAccessAnswer.UNKNOWN -> delay(5_000)
            }
        }
    }
    SettingsList {
        val safety = SynologyHubClient.evaluateNetworkSafety(hubUrl)
        GroupedCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(kfTr("sync.hubTitle"), color = palette.ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                    Text(kfTr("sync.hubZeroKnowledge"), color = palette.muted, fontSize = 12.sp)
                }
                SyncDeviceArt(isNas = true)
            }

            if (hub?.isWaitingForApproval == true) {
                HubApprovalWait(hub) { controller.cancelHubRequest() }
                return@GroupedCard
            }

            Spacer(modifier = Modifier.height(12.dp))
            OutlinedTextField(
                value = hubUrl,
                onValueChange = { hubUrl = it; healthStatus = null; askError = null },
                label = { Text(kfTr("sync.hubAddress")) },
                placeholder = { Text("https://nas.home.arpa:8443") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(6.dp))
            val (safetyText, safetyColor) = when (safety) {
                SynologyNetworkSafety.PRIVATE_OR_VPN -> "使用本机或内网地址" to palette.ok
                SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING -> "这个地址可能对外开放，建议通过内网或 VPN 连接。" to palette.pending
                SynologyNetworkSafety.INVALID_URL -> "请检查地址。连接其他设备时必须使用 HTTPS。" to palette.danger
            }
            if (hubUrl.isNotBlank()) {
                Text(safetyText, color = safetyColor, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
            }

            if (!connected) {
                askError?.let {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(it, color = palette.danger, fontSize = 13.sp)
                }
                Spacer(modifier = Modifier.height(10.dp))
                IndigoPrimaryButton(
                    text = kfTr("sync.hubAsk"),
                    enabled = !isAsking && safety != SynologyNetworkSafety.INVALID_URL
                ) {
                    askError = null
                    isAsking = true
                    scope.launch {
                        try {
                            askError = controller.requestHubAccess(hubUrl)
                        } finally {
                            isAsking = false
                        }
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(kfTr("sync.hubAskHint"), color = palette.muted, fontSize = 12.sp)
                TextButton(onClick = { showToken = !showToken }) {
                    Text(kfTr("sync.hubUseToken"), color = palette.brand, fontSize = 13.sp)
                }
            }

            if (connected || showToken) {
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = hubToken,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    onValueChange = { hubToken = it },
                    label = { Text("设备令牌（不要填主密码）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (healthStatus != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(healthStatus!!, color = palette.brand, fontSize = 12.sp)
            }

            Spacer(modifier = Modifier.height(12.dp))
            if (!connected) {
                if (showToken) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IndigoSecondaryButton(
                        text = "测试连接",
                        modifier = Modifier.weight(1f)
                    ) {
                        scope.launch {
                            val ok = runCatching {
                                SynologyHubClient(hubUrl, profile?.spaceIDString ?: "sp_check", { hubToken }).checkHealth()
                            }.getOrDefault(false)
                            healthStatus = if (ok) "已连接到同步中心" else "连接失败，请检查地址和网络。"
                        }
                    }
                    IndigoPrimaryButton(
                        text = "绑定同步中心",
                        enabled = safety != SynologyNetworkSafety.INVALID_URL && hubToken.isNotBlank(),
                        modifier = Modifier.weight(1f)
                    ) {
                        controller.initiateSynologyBinding(hubUrl, hubToken)
                        controller.approveSynologyBinding()
                        onToast("已连接同步中心，可以开始同步了。")
                    }
                }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IndigoPrimaryButton(
                        text = if (uiState.isSyncing) "同步中…" else kfTr("sync.now"),
                        enabled = !uiState.isSyncing,
                        modifier = Modifier.weight(1f)
                    ) {
                        scope.launch {
                            controller.runSynologyAsyncSync()
                            onToast("请在下方查看同步结果。")
                        }
                    }
                    IndigoSecondaryButton(
                        text = "解绑",
                        modifier = Modifier.weight(0.55f)
                    ) {
                        controller.unbindSynologyHub()
                        onToast("已解绑自建同步中心（本机数据不受影响）")
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    TextButton(onClick = { controller.toggleSynologyOfflineDemo() }) {
                        Text("模拟同步中心离线", color = palette.muted, fontSize = 12.sp)
                    }
                    TextButton(onClick = { controller.triggerHistoryGapDemo() }) {
                        Text("模拟记录缺失（将暂停同步）", color = palette.muted, fontSize = 12.sp)
                    }
                }
            }
        }
        SyncActivityLog(uiState)
    }
}

/** Shows the code that the administrator compares before approving this device. */
@Composable
private fun HubApprovalWait(hub: SynologyHubConfig, onCancel: () -> Unit) {
    val palette = LocalIndigo.current
    Column(modifier = Modifier.padding(top = 14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(kfTr("sync.hubAskWaiting"), color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        Text(hub.hostDisplay, color = palette.muted, fontSize = 13.sp)
        Text(kfTr("sync.hubAskCode"), color = palette.muted, fontSize = 12.sp)
        Text(
            hub.requestCode.orEmpty(), color = palette.brand, fontSize = 28.sp, fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace, letterSpacing = 4.sp
        )
        Text(kfTr("sync.hubAskWaitingHint"), color = palette.muted, fontSize = 13.sp)
        IndigoSecondaryButton(text = kfTr("sync.hubAskCancel"), onClick = onCancel)
    }
}

// MARK: - Face-to-Face X-Wing HPKE Pairing Screen

@Composable
fun FaceToFacePairingScreen(
    uiState: VaultUiState,
    controller: VaultController,
    receiving: Boolean,
    onBack: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    var manualPairing by remember { mutableStateOf(false) }
    var targetHost by remember { mutableStateOf("") }
    var targetPort by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    val nearby by controller.pairingLocator.discoveredPeers.collectAsState()
    BackHandler(onBack = onBack)
    DisposableEffect(receiving) {
        if (!receiving) controller.pairingLocator.startBrowsing(pairing = true)
        onDispose {
            controller.pairingLocator.stopBrowsing()
            controller.cancelReceivingPairing()
        }
    }
    var fetchedOffer by remember { mutableStateOf<PairingOfferDTO?>(null) }
    var fetchedFingerprint by remember { mutableStateOf<String?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var openedReceiver by remember { mutableStateOf(false) }

    fun startReceiving() {
        errorMsg = null
        runCatching { controller.startReceivingPairing() }
            .onSuccess { openedReceiver = true }
            .onFailure { errorMsg = it.message }
    }

    LaunchedEffect(receiving) {
        if (receiving) startReceiving()
    }
    LaunchedEffect(uiState.lastPairedNotice, openedReceiver) {
        if (openedReceiver && uiState.lastPairedNotice != null) onBack()
    }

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
            IconButton(onClick = {
                controller.cancelReceivingPairing()
                onBack()
            }) {
                Icon(KeyfoldIcons.ChevronLeft, contentDescription = "返回", tint = palette.ink)
            }
            Column {
                Text(kfTr(if (receiving) "auth.receivePairing" else "sync.pairTabSend"), color = palette.ink, fontSize = 21.sp, fontWeight = FontWeight.Bold)
                Text("请将两台设备连接到同一局域网", color = palette.muted, fontSize = 11.5.sp)
            }
        }

        if (receiving) {
            // Receiver Side
            val fp = uiState.activePairingFingerprint
            val port = uiState.lanListeningPort
            GroupedCard {
                Text("在本机接收", color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    "请在存有记录的设备上选择本机代号，确认 6 组核对码一致后，在那台设备上输入配对码。",
                    color = palette.sub,
                    fontSize = 13.sp,
                    lineHeight = 19.sp
                )
                Spacer(modifier = Modifier.height(14.dp))
                if (fp != null && port != null) {
                    Text("设备代号 " + uiState.activePairingOffer?.serviceName?.takeLast(8), color = palette.ink)
                    Text("一次性配对码 " + uiState.pairingCode, fontWeight = FontWeight.Bold, color = palette.brand)
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = palette.brandBase
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("确认两台设备上的 6 组核对码完全一致", color = palette.brandMid, fontSize = 12.sp)
                            Text(
                                fp,
                                color = Color.White,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold,
                                textAlign = TextAlign.Center
                            )
                            Text("本机端口 $port · 仅可使用一次，3 分钟后失效", color = Color.White.copy(alpha = 0.8f), fontSize = 12.sp)
                        }
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    IndigoSecondaryButton(text = "取消接收") {
                        controller.cancelReceivingPairing()
                        onBack()
                    }
                } else {
                    IndigoPrimaryButton(text = "重新开启接收") { startReceiving() }
                }
            }
        } else {
            // Sender Side
            nearby.filter { it.id.startsWith("kf-pair-") }.forEach { peer ->
                val selected = !manualPairing && targetHost == peer.host && targetPort == peer.port.toString()
                IndigoSecondaryButton(text = (if (selected) "已选择 " else "设备代号 ") + peer.id.takeLast(8)) {
                    manualPairing = false
                    targetHost = peer.host
                    targetPort = peer.port.toString()
                    fetchedOffer = null
                    code = ""
                }
            }
            GroupedCard {
                Text("选择要同步的设备", color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    "在另一台设备上选择「从其他设备接收」。选择它显示的代号，核对 6 组核对码，再输入配对码。",
                    color = palette.sub,
                    fontSize = 13.sp,
                    lineHeight = 19.sp
                )
                Spacer(modifier = Modifier.height(12.dp))
                TextButton(onClick = {
                    manualPairing = !manualPairing
                    targetHost = ""
                    targetPort = ""
                    code = ""
                    fetchedOffer = null
                    fetchedFingerprint = null
                }) {
                    Text(if (manualPairing) "收起手动连接" else "找不到设备？手动连接")
                }
                if (manualPairing) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = targetHost,
                            onValueChange = { targetHost = it.trim(); fetchedOffer = null; code = "" },
                            label = { Text("接收端 IP") },
                            singleLine = true,
                            modifier = Modifier.weight(1.4f)
                        )
                        OutlinedTextField(
                            value = targetPort,
                            onValueChange = { targetPort = it.filter { ch -> ch.isDigit() }; fetchedOffer = null; code = "" },
                            label = { Text("端口") },
                            singleLine = true,
                            modifier = Modifier.weight(0.8f)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
                IndigoSecondaryButton(text = if (busy) "连接中…" else kfTr("sync.pairFetchOffer")) {
                    val p = targetPort.toIntOrNull()
                    if (p == null || p !in 1..65535 || targetHost.isBlank()) {
                        errorMsg = "请选择设备或输入地址和有效端口号"
                        return@IndigoSecondaryButton
                    }
                    busy = true
                    errorMsg = null
                    scope.launch {
                        try {
                            val (offer, fp) = controller.fetchPeerPairingOffer(targetHost, p)
                            fetchedOffer = offer
                            fetchedFingerprint = fp
                        } catch (e: Exception) {
                            errorMsg = e.message ?: "获取配对信息失败"
                        } finally {
                            busy = false
                        }
                    }
                }

                val offer = fetchedOffer
                val fp = fetchedFingerprint
                if (offer != null && fp != null) {
                    Spacer(modifier = Modifier.height(14.dp))
                    Surface(shape = RoundedCornerShape(16.dp), color = palette.wash) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text("对端设备：${offer.receiverDeviceName}", color = palette.ink, fontWeight = FontWeight.Bold)
                            Text(
                                fp,
                                color = palette.brand,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold,
                                textAlign = TextAlign.Center
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    OutlinedTextField(
                        value = code,
                        onValueChange = { code = it.filter { ch -> ch in '0'..'9' }.take(8) },
                        label = { Text("另一台设备上的 8 位配对码") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IndigoPrimaryButton(
                            text = kfTr("sync.pairConfirmSend"),
                            enabled = !busy && uiState.isUnlocked && code.length == 8,
                            modifier = Modifier.weight(1f)
                        ) {
                            val p = targetPort.toIntOrNull() ?: return@IndigoPrimaryButton
                            busy = true
                            errorMsg = null
                            scope.launch {
                                try {
                                    val peerName = controller.completeXWingPairingAsSender(offer, targetHost, p, code, manualAddress = manualPairing)
                                    code = ""
                                    fetchedOffer = null
                                    fetchedFingerprint = null
                                    onToast("已与 $peerName 配对，在那台设备上解锁后会自动同步")
                                    onBack()
                                } catch (e: Exception) {
                                    errorMsg = e.message ?: "配对发送失败"
                                } finally {
                                    busy = false
                                }
                            }
                        }
                        IndigoSecondaryButton(
                            text = "核对码不一致",
                            modifier = Modifier.weight(0.65f)
                        ) {
                            fetchedOffer = null
                            fetchedFingerprint = null
                            errorMsg = "两台设备上的核对码不同，已取消配对。"
                        }
                    }
                }
            }
        }

        if (errorMsg != null) {
            Text(errorMsg!!, color = palette.danger, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }
    }
}

// MARK: - Real 2-Parent Conflict Merge Screen

@Composable
fun ConflictMergeScreen(
    conflict: ConflictBranch,
    controller: VaultController,
    onBack: () -> Unit,
    onMerged: () -> Unit
) {
    BackHandler(onBack = onBack)
    val palette = LocalIndigo.current
    val branchA = conflict.branches[0]
    val branchB = conflict.branches[1]
    var selectedBase by remember { mutableIntStateOf(0) }
    var mergedPassword by remember(selectedBase) {
        mutableStateOf(if (selectedBase == 0) branchA.password else branchB.password)
    }
    var mergedNotes by remember(selectedBase) {
        mutableStateOf(if (selectedBase == 0) branchA.notes else branchB.notes)
    }
    var errorMsg by remember { mutableStateOf<String?>(null) }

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
            Column {
                Text("处理版本冲突", color = palette.ink, fontSize = 21.sp, fontWeight = FontWeight.Bold)
                Text("${conflict.itemTitle} · ${conflict.domain}", color = palette.muted, fontSize = 12.5.sp)
            }
        }

        DesignCallout(
            title = "两个版本都已保留",
            body = "请选一个版本。你可以先修改内容，确认后再保存。",
            tone = CalloutTone.PENDING
        )

        listOf(branchA, branchB).forEachIndexed { idx, branch ->
            val sel = selectedBase == idx
            Surface(
                onClick = { selectedBase = idx },
                shape = RoundedCornerShape(18.dp),
                color = if (sel) palette.wash else palette.card,
                border = BorderStroke(if (sel) 1.6.dp else 0.75.dp, if (sel) palette.action else palette.line)
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "版本 ${if (idx == 0) "A" else "B"} · ${branch.authorDeviceName}",
                            color = palette.brand,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.5.sp
                        )
                        Text(branch.shortRevisionHex, color = palette.muted, fontFamily = FontFamily.Monospace, fontSize = 11.5.sp)
                    }
                    Text("密码：${branch.password}", color = palette.ink, fontFamily = FontFamily.Monospace, fontSize = 13.5.sp)
                    if (branch.notes.isNotBlank()) {
                        Text("备注：${branch.notes}", color = palette.sub, fontSize = 12.5.sp)
                    }
                }
            }
        }

        GroupedCard {
            Text("要保存的内容", color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = mergedPassword,
                onValueChange = { mergedPassword = it },
                label = { Text("密码") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = mergedNotes,
                onValueChange = { mergedNotes = it },
                label = { Text("备注") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (errorMsg != null) Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)

        val chosen = if (selectedBase == 0) branchA else branchB
        IndigoPrimaryButton(text = "保存这个版本") {
            try {
                controller.resolveConflict(
                    itemId = conflict.id,
                    title = chosen.title,
                    domains = chosen.resolvedDomains,
                    username = chosen.username,
                    password = mergedPassword,
                    notes = mergedNotes,
                    sections = chosen.sections,
                    itemKind = chosen.resolvedItemKind,
                    devMeta = chosen.resolvedDevMeta,
                    selectedRevisionIDBase64 = chosen.revisionIDBase64
                )
                onMerged()
            } catch (e: Exception) {
                errorMsg = e.message ?: "合并失败"
            }
        }
    }
}

// MARK: - Autofill Exact-Domain Match & Phishing Lookalike Preview Screen

@Composable
fun AutofillPreviewScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onLock: (() -> Unit)? = null,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val autofillManager = remember(context) { context.getSystemService(AutofillManager::class.java) }
    var autofillEnabled by remember {
        mutableStateOf(runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false))
    }
    val autofillSupported = remember(autofillManager) {
        runCatching { autofillManager?.isAutofillSupported == true }.getOrDefault(false)
    }
    DisposableEffect(lifecycleOwner, autofillManager) {
        val obs = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                autofillEnabled = runCatching { autofillManager?.hasEnabledAutofillServices() == true }.getOrDefault(false)
            }
        }
        lifecycleOwner.lifecycle.addObserver(obs)
        onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
    }
    var testDomain by remember {
        mutableStateOf(
            uiState.items.firstOrNull {
                it.resolvedItemKind == app.keyfold.android.core.VaultItemKind.LOGIN && it.domain.isNotBlank()
            }?.domain ?: "github.com"
        )
    }
    val rawTrimmed = testDomain.trim()
    val hasNonAscii = rawTrimmed.any { it.code > 127 }
    val normalizedTest = if (!hasNonAscii) app.keyfold.android.core.DomainDirectory.normalizeDomainInput(rawTrimmed) else null
    val cleanTest = normalizedTest ?: rawTrimmed.lowercase()
    val validFormat = normalizedTest != null
    val matchedAccounts = remember(uiState.items, cleanTest, validFormat) {
        if (validFormat) controller.accounts(cleanTest) else emptyList()
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().background(palette.bg)
            .then(if (onLock != null) Modifier.statusBarsPadding() else Modifier),
        contentPadding = PaddingValues(start = 18.dp, end = 18.dp, top = 5.dp, bottom = if (onLock == null) 32.dp else 110.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            if (onLock != null) SettingsHeader(kfTr("autofill.fillPassword"), onLock)
            Text(kfTr("kind.domainExactNotice"), color = palette.sub, fontSize = 13.sp)
        }

        item {
            GroupedCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(kfTr("autofill.systemStatus"), color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                        Text(
                            kfTr("autofill.androidServiceSub"),
                            color = palette.muted,
                            fontSize = 12.sp
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (autofillEnabled) palette.okBg else palette.wash
                    ) {
                        Text(
                            text = if (autofillEnabled) kfTr("autofill.enabled") else kfTr("autofill.disabled"),
                            color = if (autofillEnabled) palette.ok else palette.sub,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
                IndigoPrimaryButton(
                    text = if (autofillEnabled) kfTr("autofill.openSettings") else kfTr("autofill.enableOneTap")
                ) {
                    val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                        data = Uri.parse("package:${context.packageName}")
                    }
                    runCatching { context.startActivity(intent) }.onFailure {
                        runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }.onFailure {
                            onToast(KeyfoldI18n.tr(context, "autofill.settingsUnavailable"))
                        }
                    }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = {
                            val credIntent = Intent("android.settings.CREDENTIAL_PROVIDER", Uri.parse("package:${context.packageName}"))
                            runCatching { context.startActivity(credIntent) }.onFailure {
                                runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(kfTr("autofill.openCredentialManagerSettings"))
                    }
                }
                if (!autofillSupported) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        kfTr("autofill.deviceUnsupportedNotice"),
                        color = palette.muted,
                        fontSize = 12.sp
                    )
                }
            }
        }

        item {
            GroupedCard {
                Text(kfTr("autofill.testDomainTitle"), color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = testDomain,
                    onValueChange = { testDomain = it },
                    label = { Text(kfTr("autofill.testDomainLabel")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("account.apple.com", "github.com", "githuЬ.com", "github.com.evil.net").forEach { sample ->
                        Surface(
                            onClick = { testDomain = sample },
                            shape = RoundedCornerShape(999.dp),
                            color = palette.wash
                        ) {
                            Text(
                                sample,
                                color = palette.brand,
                                fontSize = 11.5.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                            )
                        }
                    }
                }
            }
        }

        item {
            when {
                hasNonAscii -> DesignCallout(
                    title = kfTr("autofill.blockedTitle"),
                    body = kfTr("autofill.blockedBody"),
                    tone = CalloutTone.DANGER
                )

                !validFormat -> DesignCallout(
                    title = kfTr("autofill.invalidDomainTitle"),
                    body = kfTr("autofill.invalidDomainBody"),
                    tone = CalloutTone.DANGER
                )

                matchedAccounts.isEmpty() -> DesignCallout(
                    title = kfTr("autofill.noMatchTitle", "domain" to cleanTest),
                    body = kfTr("autofill.noMatchBody"),
                    tone = CalloutTone.NEUTRAL
                )

                else -> GroupedCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(KeyfoldIcons.Check, contentDescription = null, tint = palette.ok)
                        Text(
                            kfTr("autofill.matchedCount", "count" to matchedAccounts.size),
                            color = palette.ok,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.5.sp
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    matchedAccounts.forEachIndexed { idx, acc ->
                        val accLabel = acc.accountLabel()
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    SecureClipboardHelper.copySensitive(context, "Keyfold 密码", acc.password)
                                    onToast("已安全复制 $accLabel 的密码（45 秒后清空）")
                                }
                                .padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column {
                                Text(
                                    accLabel + if (idx == 0) "（默认）" else "",
                                    color = palette.ink,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(acc.displayDomainsSummary, color = palette.muted, fontSize = 12.sp)
                            }
                            Text("复制密码", color = palette.brand, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        }
                        if (idx < matchedAccounts.lastIndex) HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                    }
                }
            }
        }
    }
}

// MARK: - Migration center

@Composable
private fun migrationWarningMessage(warning: String): String {
    if (warning == "credential_not_imported") return kfTr("migrate.credentialSkipped")
    val details = warning.substringAfter(':')
    val key = when (val kind = warning.substringBefore(':', "")) {
        "empty_password_conflict" -> "migrate.emptyPasswordConflict"
        "multiple_connections" -> "migrate.reviewConnections"
        "url_embedded_userinfo" -> "migrate.protectedURL"
        "review_input", "retained_values" -> {
            if (':' !in details) return warning
            val reason = details.substringBefore(':')
            val title = details.substringAfter(':').ifEmpty { kfTr("migrate.untitledItem") }
            if (kind == "review_input") return kfTr("migrate.reviewInput.$reason", "title" to title)
            val field = kfTr("migrate.reviewField.$reason")
            return kfTr("migrate.reviewValues", "field" to field, "title" to title)
        }
        else -> return warning
    }
    return kfTr(key, "title" to details.ifEmpty { kfTr("migrate.untitledItem") })
}

@Composable
private fun MigrationWarnings(warnings: List<String>, limit: Int) {
    val palette = LocalIndigo.current
    warnings.take(limit).forEach { warning ->
        Text("• ${migrationWarningMessage(warning)}", color = palette.pending, fontSize = 12.sp)
    }
    if (warnings.size > limit) {
        var expanded by remember(warnings) { mutableStateOf(false) }
        TextButton(onClick = { expanded = !expanded }) {
            Text(kfTr(if (expanded) "migrate.showFewerWarnings" else "migrate.showMoreWarnings"))
        }
        if (expanded) {
            LazyColumn(
                modifier = Modifier.fillMaxWidth().heightIn(max = 220.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(warnings.size - limit) { index ->
                    Text("• ${migrationWarningMessage(warnings[limit + index])}", color = palette.pending, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
internal fun MigrationScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pendingMigrationPreviewId by remember { mutableStateOf<String?>(null) }
    var pendingMigrationPreview by remember { mutableStateOf<MigrationPreviewDTO?>(null) }
    var migrationDedupPolicy by remember { mutableStateOf("skip") }
    var migrationBusy by remember { mutableStateOf(false) }
    var migrationParseSeq by remember { mutableLongStateOf(0L) }
    var showCxfExportWarning by remember { mutableStateOf(false) }
    var cxpFallbackDialog by remember { mutableStateOf<CxpFailureGuidance?>(null) }
    var lastMigrationResult by remember { mutableStateOf<Pair<MigrationCommitReport, List<String>>?>(null) }
    val lifecycleOwner = LocalLifecycleOwner.current
    var cxpAvailability by remember {
        mutableStateOf(AndroidCredentialExchange.checkDeviceAvailability(context))
    }
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                cxpAvailability = AndroidCredentialExchange.checkDeviceAvailability(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun clearPendingMigrationPreview() {
        pendingMigrationPreviewId?.let { controller.discardStoredMigrationPreview(it) }
        pendingMigrationPreviewId = null
        pendingMigrationPreview = null
    }

    DisposableEffect(controller) {
        onDispose { clearPendingMigrationPreview() }
    }

    LaunchedEffect(uiState.isUnlocked, uiState.selectedProfileId) {
        migrationParseSeq += 1L
        migrationBusy = false
        clearPendingMigrationPreview()
        showCxfExportWarning = false
        cxpFallbackDialog = null
        lastMigrationResult = null
    }

    var pendingMigrationSessionEpoch by remember { mutableStateOf<Long?>(null) }
    var pendingExportSessionEpoch by remember { mutableStateOf<Long?>(null) }

    val importDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        controller.onForegroundResumeFromTransientCapture()
        val expectedEpoch = pendingMigrationSessionEpoch
        pendingMigrationSessionEpoch = null
        if (uri == null) return@rememberLauncherForActivityResult
        if (expectedEpoch == null || !controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
            return@rememberLauncherForActivityResult
        }
        // Monotonic parse sequence guards against late-finishing older file parses overwriting a
        // newer migration preview within the same unlocked session (`F305`).
        val reqSeq = ++migrationParseSeq
        migrationBusy = true
        scope.launch {
            val result = runCatching {
                controller.awaitStoredMigrationPreview {
                    val (fileName, bytes) = try {
                        val resolver = context.contentResolver
                        val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                            if (c.moveToFirst()) c.getString(0) else null
                        } ?: "import.cxf"
                        name to readPickedMigrationFile(resolver.openInputStream(uri))
                    } catch (e: kotlinx.coroutines.CancellationException) {
                        throw e
                    } catch (e: RuntimeException) {
                        // Document providers can report inaccessible URIs as runtime errors.
                        throw IOException(e)
                    }
                    controller.previewPickedFile(fileName, bytes, expectedEpoch)
                }
            }
            result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
            val isCurrentRequest = reqSeq == migrationParseSeq
            if (isCurrentRequest) {
                migrationBusy = false
            }
            if (!isCurrentRequest ||
                !controller.uiState.value.isUnlocked ||
                controller.currentSessionEpoch() != expectedEpoch
            ) {
                result.onSuccess { (id, _) -> controller.discardStoredMigrationPreview(id) }
                return@launch
            }
            result.onSuccess { (previewId, redactedPreview) ->
                clearPendingMigrationPreview()
                pendingMigrationPreviewId = previewId
                pendingMigrationPreview = redactedPreview
            }.onFailure { e ->
                onToast(KeyfoldI18n.tr(context, pickedFileFailureKey(e), "maxMiB" to PICKED_FILE_MAX_MIB))
            }
        }
    }

    val exportCxfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri: Uri? ->
        controller.onForegroundResumeFromTransientCapture()
        val expectedEpoch = pendingExportSessionEpoch
        pendingExportSessionEpoch = null
        if (uri == null) return@rememberLauncherForActivityResult
        // Fail closed if original export authorization epoch was lost (e.g. Activity recreation
        // while SAF picker was open, `F376`), preventing cross-session plaintext export.
        if (expectedEpoch == null || !controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
            onToast("Vault session changed or locked")
            return@rememberLauncherForActivityResult
        }
        migrationBusy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    // Open SAF output stream BEFORE serializing secrets and verify coroutine + session
                    // epoch immediately before writing so lock/cancel can never write stale plaintext (`F183`).
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        currentCoroutineContext().ensureActive()
                        if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                            error("Vault session changed or locked")
                        }
                        val cxfBytes = controller.exportVaultAsCxfJson(expectedSessionEpoch = expectedEpoch)
                            .toByteArray(Charsets.UTF_8)
                        try {
                            currentCoroutineContext().ensureActive()
                            if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                                error("Vault session changed or locked")
                            }
                            out.write(cxfBytes)
                            out.flush()
                        } finally {
                            cxfBytes.fill(0)
                        }
                    } ?: error("Cannot open output file")
                }
            }
            migrationBusy = false
            result.onSuccess {
                onToast(KeyfoldI18n.tr(context, "migrate.exportCxfFileBtn"))
            }.onFailure { e ->
                onToast(e.message ?: "CXF export failed")
            }
        }
    }

    SettingsList {
        GroupedCard(contentPadding = 0.dp) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = !migrationBusy) {
                        val currentAvailability = AndroidCredentialExchange.checkDeviceAvailability(context)
                        cxpAvailability = currentAvailability
                        if (currentAvailability == CxpAvailability.NO_GOOGLE_PLAY_SERVICES) {
                            cxpFallbackDialog = CxpFailureGuidance(
                                titleKey = "migrate.cxpDialogUnavailableTitle",
                                bodyKey = "migrate.errCxpUnavailable",
                                showFallbackDialog = true
                            )
                            return@clickable
                        }
                        val expectedEpoch = controller.currentSessionEpoch()
                        val reqSeq = ++migrationParseSeq
                        migrationBusy = true
                        controller.allowTransientSystemCapture(30_000L)
                        scope.launch {
                            val result = runCatching {
                                val (sourceName, cxfBytes) = AndroidCredentialExchange.importFromSystemProvider(context)
                                controller.onForegroundResumeFromTransientCapture()
                                if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                                    error("Vault session changed or locked")
                                }
                                controller.awaitStoredMigrationPreview {
                                    controller.parseAndStoreMigrationPreview(
                                        providerId = "cxf",
                                        filename = sourceName,
                                        bytes = cxfBytes,
                                        expectedSessionEpoch = expectedEpoch
                                    )
                                }
                            }
                            controller.onForegroundResumeFromTransientCapture()
                            result.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                            val isCurrentRequest = reqSeq == migrationParseSeq
                            if (isCurrentRequest) {
                                migrationBusy = false
                            }
                            if (!isCurrentRequest ||
                                !controller.uiState.value.isUnlocked ||
                                controller.currentSessionEpoch() != expectedEpoch
                            ) {
                                result.onSuccess { (id, _) -> controller.discardStoredMigrationPreview(id) }
                                if (isCurrentRequest &&
                                    (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch)
                                ) {
                                    onToast(KeyfoldI18n.tr(context, "auth.lockedToast"))
                                }
                                return@launch
                            }
                            result.onSuccess { (previewId, redactedPreview) ->
                                clearPendingMigrationPreview()
                                pendingMigrationPreviewId = previewId
                                pendingMigrationPreview = redactedPreview
                            }.onFailure { err ->
                                val guidance = AndroidCredentialExchange.classifyFailure(err, currentAvailability)
                                if (guidance != null) {
                                    if (guidance.showFallbackDialog) {
                                        cxpFallbackDialog = guidance
                                    } else {
                                        onToast(KeyfoldI18n.tr(context, guidance.bodyKey, "maxMiB" to PICKED_FILE_MAX_MIB))
                                    }
                                }
                            }
                        }
                    }
                    .padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                KeyfoldIconTile(KeyfoldIcons.SyncArrows)
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            kfTr("migrate.cxpImportTitle"),
                            color = palette.ink,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (cxpAvailability != CxpAvailability.SUPPORTED) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = palette.wash
                            ) {
                                Text(
                                    kfTr("migrate.cxpBadgeUnavailable"),
                                    color = palette.sub,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                    Text(
                        kfTr(
                            if (cxpAvailability == CxpAvailability.SUPPORTED) {
                                "migrate.cxpAndroidImportSub"
                            } else {
                                "migrate.cxpAndroidUnavailableSub"
                            }
                        ),
                        color = palette.muted,
                        fontSize = 12.sp
                    )
                }
                Icon(KeyfoldIcons.ChevronRight, contentDescription = null, tint = palette.hint)
            }
            HorizontalDivider(color = palette.line, thickness = 0.6.dp, modifier = Modifier.padding(start = 62.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = !migrationBusy) {
                        pendingMigrationSessionEpoch = controller.currentSessionEpoch()
                        controller.allowTransientSystemCapture(30_000L)
                        importDocumentLauncher.launch(arrayOf("*/*"))
                    }
                    .padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                KeyfoldIconTile(KeyfoldIcons.SquareStack)
                Column(modifier = Modifier.weight(1f)) {
                    Text(kfTr("migrate.fileImportTitle"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text(kfTr("migrate.fileImportSub"), color = palette.muted, fontSize = 12.sp)
                }
                Icon(KeyfoldIcons.ChevronRight, contentDescription = null, tint = palette.hint)
            }
            HorizontalDivider(color = palette.line, thickness = 0.6.dp, modifier = Modifier.padding(start = 62.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = !migrationBusy) {
                        showCxfExportWarning = true
                    }
                    .padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                KeyfoldIconTile(KeyfoldIcons.DocText)
                Column(modifier = Modifier.weight(1f)) {
                    Text(kfTr("migrate.exportCxfFileBtn"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text(kfTr("migrate.exportCxfSub"), color = palette.muted, fontSize = 12.sp)
                }
                Icon(KeyfoldIcons.ChevronRight, contentDescription = null, tint = palette.hint)
            }
        }
    }

    pendingMigrationPreview?.let { preview ->
        AlertDialog(
            onDismissRequest = { if (!migrationBusy) clearPendingMigrationPreview() },
            title = { Text(kfTr("migrate.previewTitle")) },
            text = {
                // Keep summary & warnings vertically scrollable while pinning the dedup policy
                // selector at the bottom so tall warnings or large system fonts can never push
                // the selected import policy off-screen (`F882`).
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(
                        modifier = Modifier
                            .weight(1f, fill = false)
                            .verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            kfTr(
                                "migrate.previewFormat",
                                "format" to preview.detectedFormat.ifBlank { preview.providerId },
                                "count" to preview.summary.totalItems
                            ),
                            color = palette.ink,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        if (preview.summary.passkeyCount > 0) {
                            Text(
                                kfTr("migrate.previewPasskey", "count" to preview.summary.passkeyCount),
                                color = palette.brand,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        if (preview.summary.totpCount > 0) {
                            Text(
                                kfTr("migrate.previewTotp", "count" to preview.summary.totpCount),
                                color = palette.sub,
                                fontSize = 12.5.sp
                            )
                        }
                        if (preview.summary.skippedCount > 0) {
                            Text(
                                kfTr("migrate.previewSkipped", "count" to preview.summary.skippedCount),
                                color = palette.muted,
                                fontSize = 12.sp
                            )
                        }
                        MigrationWarnings(preview.summary.warnings, limit = 3)
                    }
                    HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                    Text(kfTr("migrate.dedupLabel"), color = palette.muted, fontSize = 12.sp)
                    // Keep both choices reachable on a narrow screen.
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            "skip" to kfTr("migrate.dedupSkip"),
                            "keep_both" to kfTr("migrate.dedupKeepBoth")
                        ).forEach { (policy, label) ->
                            val selected = migrationDedupPolicy == policy
                            Surface(
                                onClick = { migrationDedupPolicy = policy },
                                shape = RoundedCornerShape(10.dp),
                                color = if (selected) palette.tint else palette.wash
                            ) {
                                Text(
                                    label,
                                    color = if (selected) palette.brand else palette.sub,
                                    fontSize = 11.5.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !migrationBusy,
                    onClick = {
                        if (migrationBusy) return@TextButton
                        migrationBusy = true
                        val snapshotPreviewId = pendingMigrationPreviewId
                        val snapshotWarnings = preview.summary.warnings
                        val snapshotEpoch = controller.currentSessionEpoch()
                        val requestSeq = ++migrationParseSeq
                        // Close the dialog before dispatch. The pending token remains owned by
                        // this screen until the worker takes it or the screen is disposed.
                        pendingMigrationPreview = null
                        val chosenPolicy = migrationDedupPolicy
                        scope.launch {
                            val report = try {
                                withContext(Dispatchers.Default) {
                                    controller.commitStoredMigrationPreview(
                                        previewId = snapshotPreviewId,
                                        dedupPolicy = chosenPolicy,
                                        preserveSourceVaults = true,
                                        expectedItemCount = preview.items.size
                                    )
                                }
                            } catch (e: kotlinx.coroutines.CancellationException) {
                                throw e
                            } catch (e: Throwable) {
                                MigrationCommitReport(
                                    importedCount = 0,
                                    skippedCount = 0,
                                    failedCount = preview.items.size.coerceAtLeast(1),
                                    createdVaultsCount = 0,
                                    errors = listOf(e.message ?: "Migration commit failed")
                                )
                            } finally {
                                if (requestSeq == migrationParseSeq) {
                                    migrationBusy = false
                                    clearPendingMigrationPreview()
                                }
                            }
                            if (requestSeq != migrationParseSeq || snapshotEpoch != controller.currentSessionEpoch() ||
                                !controller.uiState.value.isUnlocked
                            ) return@launch
                            val msg = when {
                                report.failedCount > 0 && report.importedCount == 0 && report.skippedCount == 0 ->
                                    KeyfoldI18n.tr(context, "migrate.commitFailed", "failed" to report.failedCount)
                                report.failedCount > 0 || report.refreshFailed ->
                                    KeyfoldI18n.tr(
                                        context,
                                        if (report.refreshFailed) "migrate.commitRefreshFailed" else "migrate.commitPartial",
                                        "imported" to report.importedCount,
                                        "skipped" to report.skippedCount,
                                        "failed" to report.failedCount
                                    )
                                else ->
                                    KeyfoldI18n.tr(
                                        context,
                                        "migrate.commitSuccess",
                                        "imported" to report.importedCount,
                                        "skipped" to report.skippedCount
                                    )
                            }
                            onToast(msg)
                            if (report.failedCount > 0 || report.errors.isNotEmpty() || snapshotWarnings.isNotEmpty()) {
                                lastMigrationResult = report to snapshotWarnings
                            }
                        }
                    }
                ) {
                    Text(
                        kfTr("migrate.commitBtn", "count" to preview.summary.totalItems),
                        color = palette.brand,
                        fontWeight = FontWeight.Bold
                    )
                }
            },
            dismissButton = {
                TextButton(enabled = !migrationBusy, onClick = { clearPendingMigrationPreview() }) {
                    Text(kfTr("app.cancel"), color = palette.sub)
                }
            }
        )
    }

    cxpFallbackDialog?.let { guidance ->
        AlertDialog(
            onDismissRequest = { cxpFallbackDialog = null },
            title = {
                Text(
                    kfTr(guidance.titleKey ?: "migrate.cxpDialogUnavailableTitle"),
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Text(
                    kfTr(guidance.bodyKey, "maxMiB" to PICKED_FILE_MAX_MIB),
                    color = palette.sub,
                    fontSize = 13.5.sp
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        cxpFallbackDialog = null
                        pendingMigrationSessionEpoch = controller.currentSessionEpoch()
                        controller.allowTransientSystemCapture(30_000L)
                        importDocumentLauncher.launch(arrayOf("*/*"))
                    }
                ) {
                    Text(
                        kfTr("migrate.cxpFallbackFileImport"),
                        color = palette.brand,
                        fontWeight = FontWeight.Bold
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { cxpFallbackDialog = null }) {
                    Text(kfTr("app.close"), color = palette.sub)
                }
            }
        )
    }

    if (showCxfExportWarning) {
        AlertDialog(
            onDismissRequest = { showCxfExportWarning = false },
            title = { Text(kfTr("migrate.exportCxfWarnTitle")) },
            text = {
                Text(kfTr("migrate.exportCxfWarnBody"), color = palette.sub, fontSize = 13.sp, lineHeight = 19.sp)
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showCxfExportWarning = false
                        pendingExportSessionEpoch = controller.currentSessionEpoch()
                        controller.allowTransientSystemCapture(30_000L)
                        exportCxfLauncher.launch("keyfold-passkeys.cxf")
                    }
                ) {
                    Text(kfTr("migrate.exportCxfConfirm"), color = palette.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showCxfExportWarning = false }) {
                    Text(kfTr("app.cancel"), color = palette.sub)
                }
            }
        )
    }

    lastMigrationResult?.let { (report, warnings) ->
        AlertDialog(
            onDismissRequest = { lastMigrationResult = null },
            title = { Text(kfTr("migrate.previewTitle")) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val summaryMsg = when {
                        report.failedCount > 0 && report.importedCount == 0 && report.skippedCount == 0 ->
                            kfTr("migrate.commitFailed", "failed" to report.failedCount)
                        report.failedCount > 0 || report.refreshFailed ->
                            kfTr(
                                if (report.refreshFailed) "migrate.commitRefreshFailed" else "migrate.commitPartial",
                                "imported" to report.importedCount,
                                "skipped" to report.skippedCount,
                                "failed" to report.failedCount
                            )
                        else ->
                            kfTr(
                                "migrate.commitSuccess",
                                "imported" to report.importedCount,
                                "skipped" to report.skippedCount
                            )
                    }
                    Text(summaryMsg, color = if (report.failedCount > 0 || report.refreshFailed) palette.danger else palette.ink, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                    if (report.errors.isNotEmpty()) {
                        report.errors.forEach { err ->
                            Text("• $err", color = palette.danger, fontSize = 12.sp)
                        }
                    }
                    MigrationWarnings(warnings, limit = 10)
                }
            },
            confirmButton = {
                TextButton(onClick = { lastMigrationResult = null }) {
                    Text("OK", color = palette.brand, fontWeight = FontWeight.Bold)
                }
            }
        )
    }
}

@Composable
internal fun SecuritySpecRow(title: String, value: String, valueColor: Color) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(title, color = palette.sub, fontSize = 13.sp)
        Text(
            value,
            color = valueColor,
            fontSize = 12.5.sp,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}
