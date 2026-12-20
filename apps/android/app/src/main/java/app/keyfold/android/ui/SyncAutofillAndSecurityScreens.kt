package app.keyfold.android.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.MigrationCommitReport
import app.keyfold.android.core.MigrationPreviewDTO
import app.keyfold.android.core.awaitStoredMigrationPreview
import app.keyfold.android.core.commitStoredMigrationPreview
import app.keyfold.android.core.PICKED_FILE_MAX_MIB
import app.keyfold.android.core.pickedFileFailureKey
import app.keyfold.android.core.readPickedMigrationFile
import app.keyfold.android.core.exportVaultAsCxfJson
import app.keyfold.android.core.previewPickedFile
import java.io.IOException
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.PairingOfferDTO
import app.keyfold.android.core.SynologyHubClient
import app.keyfold.android.core.SynologyNetworkSafety
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.launch

// MARK: - Sync Hub Screen (Dual-Channel Honest Sync: LAN KFS1 Direct + Synology/Syncd v0)

@Composable
fun SyncHubScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpenPairing: (receiving: Boolean) -> Unit,
    onOpenConflictMerge: (ConflictBranch) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val profile = uiState.activeProfile
    val candidates by controller.nsdLocator.discoveredPeers.collectAsState()
    val discoveredPeers = controller.recognizedPeers(candidates)
    val allowed = controller.pairedServiceNames()
    val hasRecords = uiState.items.isNotEmpty() || uiState.conflicts.isNotEmpty()
    var manualConnection by remember { mutableStateOf(false) }
    val isBrowsing by controller.nsdLocator.isBrowsing.collectAsState()

    var manualHost by remember { mutableStateOf("") }
    var manualPort by remember { mutableStateOf("") }
    var hubUrl by remember(profile?.synologyHub?.endpointURL) {
        mutableStateOf(profile?.synologyHub?.endpointURL ?: "https://nas.home.arpa:8443")
    }
    var hubToken by remember(profile?.synologyHub?.authToken) {
        mutableStateOf(profile?.synologyHub?.authToken ?: "keyfold-dev-token")
    }
    var healthStatus by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 110.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(kfTr("sync.title"), color = palette.ink, fontSize = 32.sp, fontWeight = FontWeight.Bold)
                Text(
                    "两台设备解锁并打开同步页后，会自动识别已配对设备。选择设备即可同步。",
                    color = palette.sub,
                    fontSize = 13.sp
                )
            }
        }

        // Honest Sync State Summary
        if (profile != null) {
            item {
                val tone = when (profile.honestSyncState) {
                    is HonestSyncState.P2pVerified -> CalloutTone.OK
                    is HonestSyncState.ConcurrentConflict, is HonestSyncState.HistoryGapPaused -> CalloutTone.DANGER
                    is HonestSyncState.PeerDeliveredPendingUnlock,
                    is HonestSyncState.HubUnverified,
                    is HonestSyncState.HubOffline,
                    is HonestSyncState.Queued -> CalloutTone.PENDING
                    is HonestSyncState.LocalOnly -> CalloutTone.NEUTRAL
                }
                val (title, body) = when (val st = profile.honestSyncState) {
                    is HonestSyncState.LocalOnly -> if (allowed.isEmpty()) "仅保存在本机" to "尚未配对其他设备或绑定自建同步中心。"
                        else "已配对，等待首次同步" to "请保持两台设备在同一局域网内，连接后会自动同步。"
                    is HonestSyncState.Queued -> "有 ${st.count} 个版本待同步" to
                        if (profile.pendingPeerCount > 0) "已配对设备上线后（含锁定同步状态）会自动同步。" else "请与自建中心同步。"
                    is HonestSyncState.P2pVerified -> "已与 ${st.peerName} 核对" to "上次同步时，两台设备的记录一致。"
                    is HonestSyncState.PeerDeliveredPendingUnlock ->
                        kfTr("sync.state.peerDeliveredPeer", "peer" to st.peerName) to kfTr("sync.whileLockedSub")
                    is HonestSyncState.HubUnverified -> "已同步，待与其他设备核对" to "已与 ${st.endpointHost} 同步。请定期和其他已配对的设备直接同步，检查是否有遗漏。"
                    is HonestSyncState.HubOffline -> "自建中心暂时离线" to "暂时无法连接 ${st.endpointHost}。更改已保存在本机，恢复连接后可继续同步。"
                    is HonestSyncState.ConcurrentConflict -> "有 ${st.branchCount} 处版本冲突" to "不同设备修改了同一条记录。各个版本都已保留，请在下方选择。"
                    is HonestSyncState.HistoryGapPaused -> "记录不完整，同步已暂停" to "本机记录已保留。请与另一台已配对的设备直接同步，补齐缺少的记录。"
                }
                DesignCallout(title = title, body = body, tone = tone)
            }
            item {
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(kfTr("sync.whileLockedTitle"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(kfTr("sync.whileLockedSub"), color = palette.sub, fontSize = 12.sp)
                        }
                        Switch(
                            checked = profile.syncWhileLocked,
                            onCheckedChange = { controller.setSyncWhileLocked(it) }
                        )
                    }
                }
            }
        }

        // Active Conflicts Card
        if (uiState.conflicts.isNotEmpty()) {
            item {
                GroupedCard {
                    Text("请选择要保留的版本", color = palette.danger, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(10.dp))
                    uiState.conflicts.forEach { conflict ->
                        Surface(
                            onClick = { onOpenConflictMerge(conflict) },
                            shape = RoundedCornerShape(14.dp),
                            color = palette.dangerBg
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column {
                                    Text("${conflict.itemTitle} (${conflict.domain})", color = palette.ink, fontWeight = FontWeight.Bold)
                                    Text("${conflict.branches.size} 个版本 · 点此比较", color = palette.danger, fontSize = 12.sp)
                                }
                                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.danger)
                            }
                        }
                    }
                }
            }
        }

        // History Gap Action
        if (profile?.missingParentHex != null) {
            item {
                GroupedCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Outlined.Warning, contentDescription = null, tint = palette.danger)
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
        }

        // Channel 1: LAN Direct Peer Sync (`_keyfold._tcp` + Rust `KFS1`)
        item {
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
        }

        // Channel 2: Synology DSM / Self-Hosted `keyfold-syncd` (Protocol v0)
        item {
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

                Spacer(modifier = Modifier.height(12.dp))
                OutlinedTextField(
                    value = hubUrl,
                    onValueChange = { hubUrl = it; healthStatus = null },
                    label = { Text("同步中心地址（请使用 HTTPS）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(6.dp))
                val (safetyText, safetyColor) = when (safety) {
                    SynologyNetworkSafety.PRIVATE_OR_VPN -> "使用本机或内网地址" to palette.ok
                    SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING -> "这个地址可能对外开放，建议通过内网或 VPN 连接。" to palette.pending
                    SynologyNetworkSafety.INVALID_URL -> "请检查地址。连接其他设备时必须使用 HTTPS。" to palette.danger
                }
                Text(safetyText, color = safetyColor, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)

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

                if (healthStatus != null) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(healthStatus!!, color = palette.brand, fontSize = 12.sp)
                }

                Spacer(modifier = Modifier.height(12.dp))
                val hub = profile?.synologyHub
                if (hub == null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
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
                            enabled = safety != SynologyNetworkSafety.INVALID_URL,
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
        }

        // Sync Audit Log
        if (uiState.syncActivityLog.isNotEmpty()) {
            item {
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
        }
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
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回", tint = palette.ink)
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
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回", tint = palette.ink)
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
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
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
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 110.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("网页自动填充", color = palette.ink, fontSize = 32.sp, fontWeight = FontWeight.Bold)
                Text(
                    kfTr("kind.domainExactNotice"),
                    color = palette.sub,
                    fontSize = 13.sp
                )
            }
        }

        item {
            GroupedCard {
                Text("测试网站是否匹配", color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = testDomain,
                    onValueChange = { testDomain = it },
                    label = { Text("输入网站域名") },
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
                    title = "已阻止自动填充",
                    body = "“$cleanTest”中有不支持的字符，可能与其他网址看起来很像。请仔细核对网址。",
                    tone = CalloutTone.DANGER
                )

                !validFormat -> DesignCallout(
                    title = "请检查网站域名",
                    body = "请输入有效的网站域名或网址，例如 apple.com 或 https://account.apple.com。",
                    tone = CalloutTone.DANGER
                )

                matchedAccounts.isEmpty() -> DesignCallout(
                    title = "没有找到 $cleanTest 的登录记录",
                    body = "为避免填错密码，Keyfold 不会在这里填写其他网站的账号，即使两个网址很像。",
                    tone = CalloutTone.NEUTRAL
                )

                else -> GroupedCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Filled.Check, contentDescription = null, tint = palette.ok)
                        Text(
                            "找到 ${matchedAccounts.size} 个匹配的账号",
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

// MARK: - Identity & Security Screen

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
fun IdentitySecurityScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpenIdentityPicker: () -> Unit,
    onChangeMasterPassword: () -> Unit,
    onLockNow: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val profile = uiState.activeProfile ?: return
    var showEmergencyKit by remember { mutableStateOf(false) }
    var showVaultManager by remember { mutableStateOf(false) }
    var emergencyGroups by remember { mutableStateOf<List<String>>(emptyList()) }
    var pendingMigrationPreviewId by remember { mutableStateOf<String?>(null) }
    var pendingMigrationPreview by remember { mutableStateOf<MigrationPreviewDTO?>(null) }
    var migrationDedupPolicy by remember { mutableStateOf("skip") }
    var migrationBusy by remember { mutableStateOf(false) }
    var migrationParseSeq by remember { mutableLongStateOf(0L) }
    var showCxfExportWarning by remember { mutableStateOf(false) }
    var lastMigrationResult by remember { mutableStateOf<Pair<MigrationCommitReport, List<String>>?>(null) }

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

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 110.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Text(kfTr("win.securityTitle"), color = palette.ink, fontSize = 32.sp, fontWeight = FontWeight.Bold)
        }

        // Active Identity Card
        item {
            GroupedCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    IdentityAvatar(glyph = profile.glyph, size = 50.dp)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(profile.displayName, color = palette.ink, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Text(
                            "同步空间 ID · ${profile.shortSpaceID}",
                            color = palette.muted,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp
                        )
                    }
                    TextButton(onClick = onOpenIdentityPicker) {
                        Text("切换", color = palette.brand, fontWeight = FontWeight.Bold)
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                Surface(
                    onClick = {
                        SecureClipboardHelper.copySensitive(context, "Keyfold Space ID", profile.spaceIDString)
                        onToast("已复制完整空间 ID（${profile.spaceIDString}）")
                    },
                    shape = RoundedCornerShape(12.dp),
                    color = palette.wash
                ) {
                    Text(
                        "完整空间编号：${profile.spaceIDString}（点击复制）",
                        color = palette.sub,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp)
                    )
                }
            }
        }

        // Hardware & Crypto Protection Summary
        item {
            GroupedCard {
                Text("Android 本机防护状态", color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(10.dp))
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

        // Language Switcher Card (5 languages + Follow System)
        item {
            KeyfoldLanguageSettingsCard()
        }

        // Passkey & Credential Migration (Android Credential Manager + FIDO CXF / 1Password)
        item {
            GroupedCard(contentPadding = 0.dp) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            val targetIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                                Intent("android.settings.CREDENTIAL_PROVIDER", Uri.parse("package:${context.packageName}"))
                            } else {
                                Intent(Settings.ACTION_SETTINGS)
                            }
                            runCatching { context.startActivity(targetIntent) }
                                .onFailure {
                                    runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                                }
                        }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    KeyfoldIconTile(KeyfoldIcons.Key)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(kfTr("passkey.title"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(kfTr("autofill.openSettings"), color = palette.muted, fontSize = 12.sp)
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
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
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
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
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                }
            }
        }

        // Security Actions
        item {
            GroupedCard(contentPadding = 0.dp) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showVaultManager = true }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    KeyfoldIconTile(KeyfoldIcons.SquareStack)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(kfTr("vault.manage"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(kfTr("vault.countSub", "count" to uiState.vaults.size), color = palette.muted, fontSize = 12.sp)
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                }
                HorizontalDivider(color = palette.line, thickness = 0.6.dp, modifier = Modifier.padding(start = 62.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onChangeMasterPassword() }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    KeyfoldIconTile(KeyfoldIcons.LockRotation)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(kfTr("auth.changePassword"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(kfTr("auth.changePasswordSub"), color = palette.muted, fontSize = 12.sp)
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                }
                HorizontalDivider(color = palette.line, thickness = 0.6.dp, modifier = Modifier.padding(start = 62.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            runCatching {
                                emergencyGroups = controller.loadEmergencyKitGroupsForActiveProfile()
                                showEmergencyKit = true
                            }.onFailure { onToast("Error: ${it.message}") }
                        }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    KeyfoldIconTile(KeyfoldIcons.DocText)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(kfTr("auth.emergencyKit"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text("换设备或恢复记录时使用", color = palette.muted, fontSize = 12.sp)
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                }
            }
        }

        // Trusted Peers
        item {
            GroupedCard {
                Text(kfTr("win.trustedDevices", "count" to profile.trustedPeers.size), color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(8.dp))
                if (profile.trustedPeers.isEmpty()) {
                    Text("还没有配对的设备。请在“同步”中添加。", color = palette.muted, fontSize = 13.sp)
                } else {
                    profile.trustedPeers.forEachIndexed { idx, peer ->
                        Column(modifier = Modifier.padding(vertical = 6.dp)) {
                            Text(peer.name, color = palette.ink, fontWeight = FontWeight.SemiBold, fontSize = 14.5.sp)
                            Text(
                                controller.lanLabel(peer) ?: "未配对",
                                color = palette.muted,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.5.sp
                            )
                        }
                        if (idx < profile.trustedPeers.lastIndex) HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                    }
                }
            }
        }

        item {
            // Locking is routine, not destructive: same quiet secondary style as iOS.
            IndigoSecondaryButton(text = kfTr("app.lockNow"), icon = KeyfoldIcons.Lock, onClick = onLockNow)
        }
    }

    if (showVaultManager) {
        VaultManagerDialog(
            uiState = uiState,
            controller = controller,
            onDismiss = { showVaultManager = false },
            onToast = onToast
        )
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

    if (showEmergencyKit) {
        val kitPayload = remember(profile.id, showEmergencyKit) {
            runCatching { controller.loadEmergencyKitPayloadForActiveProfile() }.getOrNull()
        }
        val alreadyStored = controller.hasEmergencyKitItemInVault()
        AlertDialog(
            onDismissRequest = { showEmergencyKit = false },
            title = { Text("离线应急卡（请勿截图）") },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    EmergencyKeyCard(identityName = profile.displayName, groups = emergencyGroups)
                    if (kitPayload != null) {
                        EmergencyKitExportActionsBar(payload = kitPayload, onFeedback = onToast)
                        if (alreadyStored) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Icon(KeyfoldIcons.CheckShieldFill, contentDescription = null, tint = palette.ok, modifier = Modifier.size(16.dp))
                                Text(
                                    kfTr("kit.storedInVaultBadge"),
                                    color = palette.ok,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        } else {
                            IndigoSecondaryButton(text = kfTr("kit.storeInVaultBtn")) {
                                runCatching {
                                    controller.saveEmergencyKitToDefaultVault()
                                    onToast(KeyfoldI18n.tr(context, "kit.storedInVaultToast"))
                                }.onFailure { onToast(it.message ?: "Error") }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showEmergencyKit = false }) { Text("关闭", fontWeight = FontWeight.Bold) }
            }
        )
    }
}

@Composable
private fun SecuritySpecRow(title: String, value: String, valueColor: Color) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(title, color = palette.sub, fontSize = 13.sp)
        Text(value, color = valueColor, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
    }
}
