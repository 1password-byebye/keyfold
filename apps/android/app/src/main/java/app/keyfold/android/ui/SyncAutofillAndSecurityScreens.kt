package app.keyfold.android.ui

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
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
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
                Text("端到端同步", color = palette.ink, fontSize = 32.sp, fontWeight = FontWeight.Bold)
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
                    is HonestSyncState.HubUnverified, is HonestSyncState.HubOffline, is HonestSyncState.Queued -> CalloutTone.PENDING
                    is HonestSyncState.LocalOnly -> CalloutTone.NEUTRAL
                }
                val (title, body) = when (val st = profile.honestSyncState) {
                    is HonestSyncState.LocalOnly -> if (allowed.isEmpty()) "仅保存在本机" to "尚未配对其他设备或绑定自建同步中心。"
                        else "已配对，等待首次同步" to "请保持两台设备解锁，连接后会自动同步。"
                    is HonestSyncState.Queued -> "有 ${st.count} 个版本待同步" to
                        if (profile.pendingPeerCount > 0) "已配对的设备上线并解锁后，会自动同步。" else "请与自建中心同步。"
                    is HonestSyncState.P2pVerified -> "已与 ${st.peerName} 直连核验" to "已通过设备身份校验，两端的最新修订一致。"
                    is HonestSyncState.HubUnverified -> "自建中心已同步（未独立核验）" to "已与 ${st.endpointHost} 完成盲密文交换。由于自建中心不可信，Keyfold 诚实标注为「未独立核验」，建议定期局域网直连核对。"
                    is HonestSyncState.HubOffline -> "自建中心暂时离线" to "无法连接 ${st.endpointHost}，但所有本地数据完整可用，恢复连接后自动幂等补传。"
                    is HonestSyncState.ConcurrentConflict -> "发现 ${st.branchCount} 处并发分支冲突" to "Rust core/sync 检测到多设备离线编辑，已保留全部密文分支，请下方手动双父合并。"
                    is HonestSyncState.HistoryGapPaused -> "历史缺口 ${st.missingParentShortHex} · 已暂停" to "远端缺少前序父版本，为防止静默回滚或省略攻击，Keyfold 已拒绝覆盖本机副本。"
                }
                DesignCallout(title = title, body = body, tone = tone)
            }
        }

        // Active Conflicts Card
        if (uiState.conflicts.isNotEmpty()) {
            item {
                GroupedCard {
                    Text("待手动合并的并发冲突（PreserveBranches）", color = palette.danger, fontSize = 15.sp, fontWeight = FontWeight.Bold)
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
                                    Text("${conflict.branches.size} 个并行密文版本 · 点击对比并双父合并", color = palette.danger, fontSize = 12.sp)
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
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = palette.danger)
                        Text("历史缺口防护已触发 (${profile.missingParentHex})", color = palette.danger, fontWeight = FontWeight.Bold)
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        "请先与持有完整历史的可信设备（Mac / iPhone）执行一次局域网直连补全父对象，或在测试完成后解除该演示标记。",
                        color = palette.sub,
                        fontSize = 12.5.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    IndigoSecondaryButton(text = "清除演示历史缺口状态") {
                        controller.clearHistoryGapDemo()
                        onToast("已清除历史缺口状态")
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
                            onToast("已停止局域网监听")
                        } else {
                            runCatching {
                                controller.prepareForLANSync()
                                onToast("已开启局域网自动同步")
                            }.onFailure { onToast("启动失败：${it.message}") }
                        }
                    }, enabled = port != null || allowed.isNotEmpty()) {
                        Text(if (port != null) "停止" else "开启监听", color = palette.brand, fontWeight = FontWeight.Bold)
                    }
                }

                controller.lanDeviceLabel()?.let { Text("本机标识 " + it, color = palette.muted, fontSize = 12.sp) }
                // Live NSD discovered peers
                if (discoveredPeers.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(if (uiState.isSyncing) "正在同步…" else kfTr("sync.autoLAN"), color = palette.muted, fontSize = 12.sp)
                    Spacer(modifier = Modifier.height(6.dp))
                    discoveredPeers.forEach { peer ->
                        Surface(
                            enabled = !uiState.isSyncing,
                            onClick = {
                                scope.launch {
                                    runCatching {
                                        val s = controller.syncWithLANPeer(peer.host, peer.port, serviceName = peer.id)
                                        onToast(if (s.checkpointVerified) "直连已核验，上传 ${s.uploadedCount} / 下载 ${s.downloadedCount}" else "检查点未一致，请重新同步")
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
                            port == null -> "自动同步已暂停。开启监听后会继续同步。"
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
                                    onToast(if (summary.checkpointVerified) "直连已核验 ↑${summary.uploadedCount} ↓${summary.downloadedCount}" else "检查点未一致，请重新同步")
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
                        onToast("已构造真实双分支加密冲突，请点击上方卡片合并")
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("诊断工具：构造真实双分支并发冲突（验证 PreserveBranches）", color = palette.muted, fontSize = 12.sp)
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
                        Text("群晖 / 自建盲密文中心", color = palette.ink, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        Text("Protocol v0 · 服务端永远只存 SHA-256 盲密文", color = palette.muted, fontSize = 12.sp)
                    }
                    SyncDeviceArt(isNas = true)
                }

                Spacer(modifier = Modifier.height(12.dp))
                OutlinedTextField(
                    value = hubUrl,
                    onValueChange = { hubUrl = it; healthStatus = null },
                    label = { Text("HTTPS 内网 / VPN 地址（或本机 http://10.0.2.2:8443）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(6.dp))
                val (safetyText, safetyColor) = when (safety) {
                    SynologyNetworkSafety.PRIVATE_OR_VPN -> "✓ 私有内网 / VPN / 本地回环地址（安全建议通过）" to palette.ok
                    SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING -> "⚠ 检测到公网域名，强烈建议改用 Tailscale / WireGuard 内网访问" to palette.pending
                    SynologyNetworkSafety.INVALID_URL -> "✗ 远程地址必须使用 HTTPS（明文 HTTP 仅允许回环测试）" to palette.danger
                }
                Text(safetyText, color = safetyColor, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)

                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = hubToken,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    onValueChange = { hubToken = it },
                    label = { Text("独立设备 Bearer 凭证（非主密码）") },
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
                            text = "检测 /v0/health",
                            modifier = Modifier.weight(1f)
                        ) {
                            scope.launch {
                                val ok = runCatching {
                                    SynologyHubClient(hubUrl, profile?.spaceIDString ?: "sp_check", { hubToken }).checkHealth()
                                }.getOrDefault(false)
                                healthStatus = if (ok) "✓ /v0/health 200 OK · 自建中心在线" else "✗ 无法连接到 /v0/health"
                            }
                        }
                        IndigoPrimaryButton(
                            text = "绑定同步中心",
                            enabled = safety != SynologyNetworkSafety.INVALID_URL,
                            modifier = Modifier.weight(1f)
                        ) {
                            controller.initiateSynologyBinding(hubUrl, hubToken)
                            controller.approveSynologyBinding()
                            onToast("已绑定自建同步中心，可立即上传盲密文")
                        }
                    }
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IndigoPrimaryButton(
                            text = if (uiState.isSyncing) "同步中…" else "立即盲密文同步",
                            enabled = !uiState.isSyncing,
                            modifier = Modifier.weight(1f)
                        ) {
                            scope.launch {
                                controller.runSynologyAsyncSync()
                                onToast("自建中心同步流程已执行，请查看下方日志")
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
                            Text("模拟离线容错", color = palette.muted, fontSize = 12.sp)
                        }
                        TextButton(onClick = { controller.triggerHistoryGapDemo() }) {
                            Text("模拟历史缺口阻断", color = palette.muted, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // Sync Audit Log
        if (uiState.syncActivityLog.isNotEmpty()) {
            item {
                GroupedCard {
                    Text("最近一次同步审计日志", color = palette.ink, fontSize = 14.5.sp, fontWeight = FontWeight.Bold)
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
                    "请在存有记录的设备上选择本机代号，确认 6 组指纹一致后，在那台设备上输入配对码。",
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
                            Text("确认两台设备上的 6 组指纹完全一致", color = palette.brandMid, fontSize = 12.sp)
                            Text(
                                fp,
                                color = Color.White,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold,
                                textAlign = TextAlign.Center
                            )
                            Text("正在监听局域网 TCP 端口：$port（单次有效，3 分钟过期）", color = Color.White.copy(alpha = 0.8f), fontSize = 12.sp)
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
                    "在另一台设备上选择「从其他设备接收」。选择它显示的代号，核对 6 组指纹，再输入配对码。",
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
                            text = "指纹不一致",
                            modifier = Modifier.weight(0.65f)
                        ) {
                            fetchedOffer = null
                            fetchedFingerprint = null
                            errorMsg = "安全指纹核对不一致，已中止本次配对"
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
                Text("手动双父合并冲突", color = palette.ink, fontSize = 21.sp, fontWeight = FontWeight.Bold)
                Text("${conflict.itemTitle} · ${conflict.domain}", color = palette.muted, fontSize = 12.5.sp)
            }
        }

        DesignCallout(
            title = "零静默覆盖原则（Rust core/sync PreserveBranches）",
            body = "系统保留了两个并行密文分支。下方选择要保留的基准版本并可微调最终值，保存后将写入一条包含两个父修订号（parents = [A, B]）的加密合并记录。",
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
                            "分支 ${if (idx == 0) "A" else "B"} · ${branch.authorDeviceName}",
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
            Text("合并后的最终内容", color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = mergedPassword,
                onValueChange = { mergedPassword = it },
                label = { Text("合并后的密码") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedTextField(
                value = mergedNotes,
                onValueChange = { mergedNotes = it },
                label = { Text("合并后的备注") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth()
            )
        }

        if (errorMsg != null) Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)

        val chosen = if (selectedBase == 0) branchA else branchB
        IndigoPrimaryButton(text = "写入双父合并版本（SingleHead）") {
            try {
                controller.resolveConflict(
                    itemId = conflict.id,
                    title = chosen.title,
                    domain = chosen.domain,
                    username = chosen.username,
                    password = mergedPassword,
                    notes = mergedNotes,
                    sections = chosen.sections,
                    itemKind = chosen.resolvedItemKind,
                    devMeta = chosen.resolvedDevMeta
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
    val cleanTest = testDomain.trim().lowercase()
    val hasNonAscii = cleanTest.any { it.code > 127 }
    val validFormat = VaultController.isValidExactDomain(cleanTest) && !hasNonAscii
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
                Text("精确域名自动填充", color = palette.ink, fontSize = 32.sp, fontWeight = FontWeight.Bold)
                Text(
                    "严格全等域名匹配，零模糊子域匹配，零网络图标泄露，自动拦截同形字钓鱼网站。",
                    color = palette.sub,
                    fontSize = 13.sp
                )
            }
        }

        item {
            GroupedCard {
                Text("实时域名安全模拟校验", color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = testDomain,
                    onValueChange = { testDomain = it },
                    label = { Text("输入目标页面域名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("github.com", "githuЬ.com", "github.com.evil.net").forEach { sample ->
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
                    title = "已阻断：检测到非 ASCII 同形字钓鱼域名",
                    body = "目标域名「$cleanTest」包含非标准 ASCII 字符（IDN Homograph 攻击特征），Keyfold 拒绝自动填充任何密码。",
                    tone = CalloutTone.DANGER
                )

                !validFormat -> DesignCallout(
                    title = "域名格式无效，禁止填充",
                    body = "仅对标准精确域名执行匹配，拒绝 IP、含路径 URL 或异常主机名。",
                    tone = CalloutTone.DANGER
                )

                matchedAccounts.isEmpty() -> DesignCallout(
                    title = "零模糊匹配 · 未找到 $cleanTest 的凭据",
                    body = "Keyfold 绝不会把父域、兄弟子域或相似域名（例如 github.com.evil.net）的密码填充到当前站点。",
                    tone = CalloutTone.NEUTRAL
                )

                else -> GroupedCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Filled.Check, contentDescription = null, tint = palette.ok)
                        Text(
                            "精确匹配通过 · 找到 ${matchedAccounts.size} 个可用账号",
                            color = palette.ok,
                            fontWeight = FontWeight.Bold,
                            fontSize = 14.5.sp
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    matchedAccounts.forEachIndexed { idx, acc ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    SecureClipboardHelper.copySensitive(context, "Keyfold 密码", acc.password)
                                    onToast("已安全复制 ${acc.username} 的密码（45 秒后清空）")
                                }
                                .padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column {
                                Text(
                                    acc.username + if (idx == 0) "（默认）" else "",
                                    color = palette.ink,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(acc.domain, color = palette.muted, fontSize = 12.sp)
                            }
                            Text("安全填入", color = palette.brand, fontWeight = FontWeight.Bold, fontSize = 13.sp)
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
    val profile = uiState.activeProfile ?: return
    var showEmergencyKit by remember { mutableStateOf(false) }
    var emergencyGroups by remember { mutableStateOf<List<String>>(emptyList()) }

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
                            "空间 ID：${profile.shortSpaceID} · Gen ${profile.keyGeneration}",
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
                SecuritySpecRow("Secret Key 存储", if (hasKey) "Android Keystore AES-256-GCM 硬件封装" else "缺失（需应急卡恢复）", if (hasKey) palette.ok else palette.danger)
                HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
                SecuritySpecRow("防截屏与后台遮罩", "FLAG_SECURE + 退入后台立即清零根密钥", palette.ok)
                HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
                SecuritySpecRow("云端备份排除", "allowBackup=false · 零明文落盘", palette.ok)
                HorizontalDivider(color = palette.line, thickness = 0.5.dp, modifier = Modifier.padding(vertical = 8.dp))
                SecuritySpecRow("共享密码核心", "Rust core/crypto + core/sync (JNI)", palette.brand)
            }
        }

        // Language Switcher Card (5 languages + Follow System)
        item {
            KeyfoldLanguageSettingsCard()
        }

        // Security Actions
        item {
            GroupedCard(contentPadding = 0.dp) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onChangeMasterPassword() }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(kfTr("auth.changePassword"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(kfTr("auth.changePasswordSub"), color = palette.muted, fontSize = 12.sp)
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                }
                HorizontalDivider(color = palette.line, thickness = 0.6.dp)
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
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text(kfTr("auth.emergencyKit"), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text("256-bit Secret Key + 24-bit SHA-256", color = palette.muted, fontSize = 12.sp)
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
                    Text(kfTr("sync.lanDesc"), color = palette.muted, fontSize = 13.sp)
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
            IndigoPrimaryButton(text = kfTr("app.lockNow"), isDanger = true, onClick = onLockNow)
        }
    }

    if (showEmergencyKit) {
        AlertDialog(
            onDismissRequest = { showEmergencyKit = false },
            title = { Text("离线应急卡（请勿截图）") },
            text = {
                EmergencyKeyCard(identityName = profile.displayName, groups = emergencyGroups)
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
