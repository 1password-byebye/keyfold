package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import app.keyfold.android.core.ConflictBranch
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.PairingOfferDTO
import app.keyfold.android.core.SynologyHubClient
import app.keyfold.android.core.SynologyNetworkSafety
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import kotlinx.coroutines.launch

private val MonoFootnoteStyle: TextStyle = KfType.footnote.copy(fontFamily = FontFamily.Monospace)

/** Pairing fingerprints: `section` size in mono so the six groups wrap on group boundaries. */
private val FingerprintStyle: TextStyle = KfType.section.copy(fontFamily = FontFamily.Monospace)

/** Tab page scaffold: LazyColumn on `bg`, gutter margins, clears the floating tab bar. */
@Composable
private fun KfTabPage(content: LazyListScope.() -> Unit) {
    val palette = LocalIndigo.current
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(
            start = KfLayout.gutter,
            end = KfLayout.gutter,
            top = KfSpace.s16,
            bottom = kfTabBarClearance()
        ),
        content = content
    )
}

/** Tab page heading: `largeTitle` + optional `callout` description. */
@Composable
private fun KfTabHeader(title: String, description: String? = null) {
    val palette = LocalIndigo.current
    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
        Text(title, style = KfType.largeTitle, color = palette.ink)
        if (!description.isNullOrBlank()) Text(description, style = KfType.callout, color = palette.sub)
    }
}

/** Channel card heading: `headline` title + `footnote` meta, optional trailing artwork. */
@Composable
private fun ChannelHeader(title: String, meta: String, art: (@Composable () -> Unit)? = null) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
            Text(title, style = KfType.headline, color = palette.ink)
            Text(meta, style = KfType.footnote, color = palette.muted)
        }
        art?.invoke()
    }
}

private val SectionTop = Modifier.padding(top = KfLayout.sectionGap)
private val StackTop = Modifier.padding(top = KfLayout.stackGap)

// MARK: - Sync Hub Screen (Dual-Channel Honest Sync: LAN KFS1 Direct + Synology/Syncd v0)

@Composable
fun SyncHubScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpenPairing: () -> Unit,
    onOpenConflictMerge: (ConflictBranch) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    val profile = uiState.activeProfile
    val discoveredPeers by controller.nsdLocator.discoveredPeers.collectAsState()
    val isBrowsing by controller.nsdLocator.isBrowsing.collectAsState()

    var manualHost by remember { mutableStateOf("192.168.1.10") }
    var manualPort by remember { mutableStateOf("") }
    var hubUrl by remember(profile?.synologyHub?.endpointURL) {
        mutableStateOf(profile?.synologyHub?.endpointURL ?: "https://nas.home.arpa:8443")
    }
    var hubToken by remember(profile?.synologyHub?.authToken) {
        mutableStateOf(profile?.synologyHub?.authToken ?: "keyfold-dev-token")
    }
    var healthStatus by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        controller.nsdLocator.startBrowsing()
        onDispose { controller.nsdLocator.stopBrowsing() }
    }

    KfTabPage {
        // Header + honest sync state summary
        item {
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                KfTabHeader(
                    title = "端到端同步",
                    description = "同一套底层 Rust KFS1 / Protocol v0 协议，零明文传输，诚实展示验证状态。"
                )
                if (profile != null) {
                    val tone = when (profile.honestSyncState) {
                        is HonestSyncState.P2pVerified -> CalloutTone.OK
                        is HonestSyncState.ConcurrentConflict, is HonestSyncState.HistoryGapPaused -> CalloutTone.DANGER
                        is HonestSyncState.HubUnverified, is HonestSyncState.HubOffline, is HonestSyncState.Queued -> CalloutTone.PENDING
                        is HonestSyncState.LocalOnly -> CalloutTone.BRAND
                    }
                    val (title, body) = when (val st = profile.honestSyncState) {
                        is HonestSyncState.LocalOnly -> "仅保存在本机" to "尚未配对其他设备或绑定自建同步中心。你的密文保险库完全离线保存在本机。"
                        is HonestSyncState.Queued -> "有 ${st.count} 个密文对象待同步" to "本地已生成内容寻址的不可变 .kfobj 密文对象，随时可通过局域网或自建中心增量同步。"
                        is HonestSyncState.P2pVerified -> "已与 ${st.peerName} 直连核验" to "最新修订头已与可信设备点对点核对一致（P-256 + ML-DSA-65 / KFS1）。"
                        is HonestSyncState.HubUnverified -> "自建中心已同步（未独立核验）" to "已与 ${st.endpointHost} 完成盲密文交换。由于自建中心不可信，Keyfold 诚实标注为「未独立核验」，建议定期局域网直连核对。"
                        is HonestSyncState.HubOffline -> "自建中心暂时离线" to "无法连接 ${st.endpointHost}，但所有本地数据完整可用，恢复连接后自动幂等补传。"
                        is HonestSyncState.ConcurrentConflict -> "发现 ${st.branchCount} 处并发分支冲突" to "Rust core/sync 检测到多设备离线编辑，已保留全部密文分支，请下方手动双父合并。"
                        is HonestSyncState.HistoryGapPaused -> "历史缺口 ${st.missingParentShortHex} · 已暂停" to "远端缺少前序父版本，为防止静默回滚或省略攻击，Keyfold 已拒绝覆盖本机副本。"
                    }
                    DesignCallout(title = title, body = body, tone = tone)
                }
            }
        }

        // Active conflicts
        if (uiState.conflicts.isNotEmpty()) {
            item {
                GroupedCard(modifier = StackTop) {
                    Text(
                        "待手动合并的并发冲突（PreserveBranches）",
                        style = KfType.headline,
                        color = palette.danger
                    )
                    Spacer(modifier = Modifier.height(KfLayout.stackGap))
                    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                        uiState.conflicts.forEach { conflict ->
                            Surface(
                                onClick = { onOpenConflictMerge(conflict) },
                                shape = KfShape.md,
                                color = palette.dangerBg
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = KfLayout.rowPaddingH, vertical = KfLayout.rowPaddingV),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
                                ) {
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                                        Text(
                                            "${conflict.itemTitle} (${conflict.domain})",
                                            style = KfType.body.copy(fontWeight = FontWeight.SemiBold),
                                            color = palette.ink,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            "${conflict.branches.size} 个并行密文版本 · 点击对比并双父合并",
                                            style = KfType.footnote,
                                            color = palette.danger
                                        )
                                    }
                                    Icon(
                                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                        contentDescription = null,
                                        tint = palette.danger,
                                        modifier = Modifier.size(KfSize.iconMd)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // History gap action
        if (profile?.missingParentHex != null) {
            item {
                GroupedCard(modifier = StackTop) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(KfLayout.inlineGap)) {
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = palette.danger, modifier = Modifier.size(KfSize.iconMd))
                        Text(
                            "历史缺口防护已触发 (${profile.missingParentHex})",
                            style = KfType.headline,
                            color = palette.danger,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(modifier = Modifier.height(KfSpace.s4))
                    Text(
                        "请先与持有完整历史的可信设备（Mac / iPhone）执行一次局域网直连补全父对象，或在测试完成后解除该演示标记。",
                        style = KfType.callout,
                        color = palette.sub
                    )
                    Spacer(modifier = Modifier.height(KfLayout.stackGap))
                    IndigoSecondaryButton(text = "清除演示历史缺口状态") {
                        controller.clearHistoryGapDemo()
                        onToast("已清除历史缺口状态")
                    }
                }
            }
        }

        // Channel 1: LAN direct peer sync (`_keyfold._tcp` + Rust `KFS1`)
        item {
            GroupedCard(modifier = SectionTop) {
                ChannelHeader(
                    title = "局域网直连同步（推荐）",
                    meta = "mDNS (_keyfold._tcp) + Rust KFS1 协议帧",
                    art = { SyncDeviceArt(isNas = false) }
                )

                Spacer(modifier = Modifier.height(KfLayout.stackGap))

                // LAN TCP listener status
                val port = uiState.lanListeningPort
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        if (port != null) "本机监听端口：TCP $port（可被 Mac / iPhone 发现）" else "局域网直连监听未开启",
                        style = KfType.callout.copy(fontWeight = FontWeight.Medium),
                        color = if (port != null) palette.ok else palette.sub,
                        modifier = Modifier.weight(1f)
                    )
                    KfTextButton(
                        text = if (port != null) "停止" else "开启监听",
                        modifier = Modifier.offset(x = KfSpace.s8),
                        onClick = {
                            if (port != null) {
                                controller.stopLANServer()
                                onToast("已停止局域网监听")
                            } else {
                                runCatching {
                                    val p = controller.startLANServer()
                                    onToast("已开启局域网监听端口 $p")
                                }.onFailure { onToast("启动失败：${it.message}") }
                            }
                        }
                    )
                }

                Spacer(modifier = Modifier.height(KfLayout.stackGap))

                // Live NSD discovered peers
                if (discoveredPeers.isNotEmpty()) {
                    KfFieldLabel("发现附近 Keyfold 设备（NSD）：")
                    Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                        discoveredPeers.forEach { peer ->
                            Surface(
                                onClick = {
                                    scope.launch {
                                        runCatching {
                                            val s = controller.syncWithLANPeer(peer.host, peer.port, peer.displayName)
                                            onToast("直连完成：上传 ${s.uploadedCount} / 下载 ${s.downloadedCount}")
                                        }.onFailure { onToast("直连失败：${it.message}") }
                                    }
                                },
                                shape = KfShape.md,
                                color = palette.wash
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = KfLayout.rowPaddingH, vertical = KfLayout.rowPaddingV),
                                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s12),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                                        Text(peer.displayName, style = KfType.body.copy(fontWeight = FontWeight.SemiBold), color = palette.ink)
                                        Text("${peer.host}:${peer.port}", style = MonoFootnoteStyle, color = palette.muted)
                                    }
                                    Text("直连同步", style = KfType.callout.copy(fontWeight = FontWeight.SemiBold), color = palette.brand)
                                }
                            }
                        }
                    }
                } else {
                    Text(
                        if (isBrowsing) "正在扫描局域网 _keyfold._tcp 设备，或手动填写 IP 与端口直连：" else "手动填写局域网对端 IP 与端口直连：",
                        style = KfType.footnote,
                        color = palette.muted
                    )
                }

                Spacer(modifier = Modifier.height(KfLayout.stackGap))
                Row(horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                    KfOutlinedTextField(
                        value = manualHost,
                        onValueChange = { manualHost = it },
                        label = { Text("对端 IP") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.weight(1.4f)
                    )
                    KfOutlinedTextField(
                        value = manualPort,
                        onValueChange = { manualPort = it.filter { ch -> ch.isDigit() } },
                        label = { Text("端口") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.weight(0.8f)
                    )
                }

                Spacer(modifier = Modifier.height(KfLayout.formGap))
                Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                    IndigoPrimaryButton(
                        text = if (uiState.isSyncing) "同步中…" else "局域网直连同步",
                        enabled = !uiState.isSyncing && manualHost.isNotBlank() && manualPort.toIntOrNull() != null
                    ) {
                        val p = manualPort.toIntOrNull() ?: return@IndigoPrimaryButton
                        scope.launch {
                            runCatching {
                                val summary = controller.syncWithLANPeer(manualHost.trim(), p)
                                onToast("直连同步完成：↑${summary.uploadedCount} ↓${summary.downloadedCount}")
                            }.onFailure { onToast("直连失败：${it.message}") }
                        }
                    }
                    IndigoSecondaryButton(text = "当面配对新设备（X-Wing 抗量子通道）", onClick = onOpenPairing)
                }
                Spacer(modifier = Modifier.height(KfSpace.s8))
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    KfTextButton(
                        text = "诊断工具：构造真实双分支并发冲突（验证 PreserveBranches）",
                        tone = KfTextTone.NEUTRAL,
                        style = KfType.footnote,
                        onClick = {
                            controller.triggerConcurrentConflictDemo()
                            onToast("已构造真实双分支加密冲突，请点击上方卡片合并")
                        }
                    )
                }
            }
        }

        // Channel 2: Synology DSM / self-hosted `keyfold-syncd` (Protocol v0)
        item {
            val safety = SynologyHubClient.evaluateNetworkSafety(hubUrl)
            GroupedCard(modifier = SectionTop) {
                ChannelHeader(
                    title = "群晖 / 自建盲密文中心",
                    meta = "Protocol v0 · 服务端永远只存 SHA-256 盲密文",
                    art = { SyncDeviceArt(isNas = true) }
                )

                Spacer(modifier = Modifier.height(KfLayout.formGap))
                KfOutlinedTextField(
                    value = hubUrl,
                    onValueChange = { hubUrl = it; healthStatus = null },
                    label = { Text("HTTPS 内网 / VPN 地址（或本机 http://10.0.2.2:8443）") },
                    textStyle = KfType.code,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                val (safetyText, safetyColor) = when (safety) {
                    SynologyNetworkSafety.PRIVATE_OR_VPN -> "✓ 私有内网 / VPN / 本地回环地址（安全建议通过）" to palette.ok
                    SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING -> "⚠ 检测到公网域名，强烈建议改用 Tailscale / WireGuard 内网访问" to palette.pending
                    SynologyNetworkSafety.INVALID_URL -> "✗ 远程地址必须使用 HTTPS（明文 HTTP 仅允许回环测试）" to palette.danger
                }
                Text(safetyText, style = KfType.footnote.copy(fontWeight = FontWeight.Medium), color = safetyColor)

                Spacer(modifier = Modifier.height(KfLayout.formGap))
                KfOutlinedTextField(
                    value = hubToken,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    onValueChange = { hubToken = it },
                    label = { Text("独立设备 Bearer 凭证（非主密码）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                healthStatus?.let { status ->
                    Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                    Text(status, style = KfType.footnote, color = palette.brand)
                }

                Spacer(modifier = Modifier.height(KfLayout.formGap))
                val hub = profile?.synologyHub
                if (hub == null) {
                    Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                        IndigoSecondaryButton(text = "检测 /v0/health") {
                            scope.launch {
                                val ok = runCatching {
                                    SynologyHubClient(hubUrl, profile?.spaceIDString ?: "sp_check", { hubToken }).checkHealth()
                                }.getOrDefault(false)
                                healthStatus = if (ok) "✓ /v0/health 200 OK · 自建中心在线" else "✗ 无法连接到 /v0/health"
                            }
                        }
                        IndigoPrimaryButton(
                            text = "绑定同步中心",
                            enabled = safety != SynologyNetworkSafety.INVALID_URL
                        ) {
                            controller.initiateSynologyBinding(hubUrl, hubToken)
                            controller.approveSynologyBinding()
                            onToast("已绑定自建同步中心，可立即上传盲密文")
                        }
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                        IndigoPrimaryButton(
                            text = if (uiState.isSyncing) "同步中…" else "立即盲密文同步",
                            enabled = !uiState.isSyncing
                        ) {
                            scope.launch {
                                controller.runSynologyAsyncSync()
                                onToast("自建中心同步流程已执行，请查看下方日志")
                            }
                        }
                        IndigoSecondaryButton(text = "解绑") {
                            controller.unbindSynologyHub()
                            onToast("已解绑自建同步中心（本机数据不受影响）")
                        }
                    }
                    Spacer(modifier = Modifier.height(KfSpace.s4))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        KfTextButton(
                            text = "模拟离线容错",
                            tone = KfTextTone.NEUTRAL,
                            style = KfType.footnote,
                            onClick = { controller.toggleSynologyOfflineDemo() }
                        )
                        KfTextButton(
                            text = "模拟历史缺口阻断",
                            tone = KfTextTone.NEUTRAL,
                            style = KfType.footnote,
                            onClick = { controller.triggerHistoryGapDemo() }
                        )
                    }
                }
            }
        }

        // Sync audit log
        if (uiState.syncActivityLog.isNotEmpty()) {
            item {
                GroupedCard(modifier = SectionTop) {
                    Text("最近一次同步审计日志", style = KfType.headline, color = palette.ink)
                    Spacer(modifier = Modifier.height(KfSpace.s8))
                    Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                        uiState.syncActivityLog.forEach { line ->
                            Text(line, style = MonoFootnoteStyle, color = palette.sub)
                        }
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
    initialMode: Int = 0, // 0 = Receiver (new device), 1 = Sender (existing unlocked device)
    onBack: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val scope = rememberCoroutineScope()
    var mode by remember { mutableIntStateOf(initialMode) }
    var targetHost by remember { mutableStateOf("192.168.1.10") }
    var targetPort by remember { mutableStateOf("") }
    var fetchedOffer by remember { mutableStateOf<PairingOfferDTO?>(null) }
    var fetchedFingerprint by remember { mutableStateOf<String?>(null) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    KfPage(
        onBack = {
            controller.cancelReceivingPairing()
            onBack()
        },
        spacing = KfLayout.formGap
    ) {
        KfPageTitle(
            title = "当面配对（X-Wing HPKE）",
            subtitle = "ML-KEM-768 + X25519 混合抗量子加密 · 一次性 3 分钟会话"
        )

        KfSegmentedControl(
            options = listOf("本机作为新设备（接收）", "向新设备发送当前身份"),
            selectedIndex = mode,
            onSelect = { mode = it; errorMsg = null }
        )

        if (mode == 0) {
            // Receiver side
            val fp = uiState.activePairingFingerprint
            val port = uiState.lanListeningPort
            GroupedCard {
                KfCardIntro(
                    title = "新设备接收端",
                    body = "开启一次性 X-Wing 接收窗口后，请在已有设备（Mac / iPhone / 另一台 Android）输入本机局域网 IP 与端口，并面对面核对 6 组安全指纹。"
                )
                Spacer(modifier = Modifier.height(KfLayout.formGap))
                if (fp != null && port != null) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(palette.brandGradient(), KfShape.md)
                            .padding(KfLayout.cardPadding),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(KfSpace.s8)
                    ) {
                        Text(
                            "6 组双向核对指纹（必须与发送端逐字一致）",
                            style = KfType.footnote,
                            color = palette.brandMid,
                            textAlign = TextAlign.Center
                        )
                        Text(fp, style = FingerprintStyle, color = Color.White, textAlign = TextAlign.Center)
                        Text(
                            "正在监听局域网 TCP 端口：$port（单次有效，3 分钟过期）",
                            style = KfType.footnote,
                            color = Color.White.copy(alpha = 0.8f),
                            textAlign = TextAlign.Center
                        )
                    }
                    Spacer(modifier = Modifier.height(KfLayout.stackGap))
                    IndigoSecondaryButton(text = "取消接收并立即擦除临时私钥") {
                        controller.cancelReceivingPairing()
                        onToast("已擦除 X-Wing 临时私钥")
                    }
                } else {
                    IndigoPrimaryButton(text = "开启 3 分钟 X-Wing 接收窗口") {
                        runCatching {
                            val (p, _, _) = controller.startReceivingPairing()
                            onToast("X-Wing 接收窗口已开启（端口 $p）")
                        }.onFailure { errorMsg = it.message }
                    }
                }
            }
        } else {
            // Sender side
            GroupedCard {
                KfCardIntro(
                    title = "旧设备发送端（需先解锁）",
                    body = "仅当面核对 6 组指纹完全一致后，才使用对端 X-Wing 公钥封装本身份的 256-bit Secret Key 与 KFW1 根密钥信封（不传主密码）。"
                )
                Spacer(modifier = Modifier.height(KfLayout.formGap))
                Row(horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                    KfOutlinedTextField(
                        value = targetHost,
                        onValueChange = { targetHost = it },
                        label = { Text("接收端 IP") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.weight(1.4f)
                    )
                    KfOutlinedTextField(
                        value = targetPort,
                        onValueChange = { targetPort = it.filter { ch -> ch.isDigit() } },
                        label = { Text("端口") },
                        textStyle = KfType.code,
                        singleLine = true,
                        modifier = Modifier.weight(0.8f)
                    )
                }
                Spacer(modifier = Modifier.height(KfLayout.formGap))
                IndigoSecondaryButton(text = if (busy) "连接中…" else "1. 获取新设备 X-Wing 公钥与核对指纹") {
                    val p = targetPort.toIntOrNull()
                    if (p == null) {
                        errorMsg = "请输入有效端口号"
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
                    Spacer(modifier = Modifier.height(KfLayout.formGap))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(palette.wash, KfShape.md)
                            .padding(KfLayout.cardPadding),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(KfSpace.s8)
                    ) {
                        Text(
                            "对端设备：${offer.receiverDeviceName}",
                            style = KfType.body.copy(fontWeight = FontWeight.SemiBold),
                            color = palette.ink,
                            textAlign = TextAlign.Center
                        )
                        Text(fp, style = FingerprintStyle, color = palette.brand, textAlign = TextAlign.Center)
                    }
                    Spacer(modifier = Modifier.height(KfLayout.stackGap))
                    Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
                        IndigoPrimaryButton(
                            text = "指纹一致，加密发送",
                            enabled = !busy && uiState.isUnlocked
                        ) {
                            val p = targetPort.toIntOrNull() ?: return@IndigoPrimaryButton
                            busy = true
                            errorMsg = null
                            scope.launch {
                                try {
                                    val peerName = controller.completeXWingPairingAsSender(offer, targetHost, p)
                                    fetchedOffer = null
                                    fetchedFingerprint = null
                                    onToast("已通过 X-Wing 抗量子通道成功配对 $peerName")
                                    onBack()
                                } catch (e: Exception) {
                                    errorMsg = e.message ?: "配对发送失败"
                                } finally {
                                    busy = false
                                }
                            }
                        }
                        IndigoSecondaryButton(text = "指纹不一致") {
                            fetchedOffer = null
                            fetchedFingerprint = null
                            errorMsg = "安全指纹核对不一致，已中止本次配对"
                        }
                    }
                }
            }
        }

        errorMsg?.let { KfErrorText(it) }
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

    KfPage(onBack = onBack, spacing = KfLayout.formGap) {
        KfPageTitle(title = "手动双父合并冲突", subtitle = "${conflict.itemTitle} · ${conflict.domain}")

        DesignCallout(
            title = "零静默覆盖原则（Rust core/sync PreserveBranches）",
            body = "系统保留了两个并行密文分支。下方选择要保留的基准版本并可微调最终值，保存后将写入一条包含两个父修订号（parents = [A, B]）的加密合并记录。",
            tone = CalloutTone.PENDING
        )

        Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
            listOf(branchA, branchB).forEachIndexed { idx, branch ->
                val sel = selectedBase == idx
                Surface(
                    onClick = { selectedBase = idx },
                    shape = KfShape.lg,
                    color = if (sel) palette.wash else palette.card,
                    border = BorderStroke(if (sel) KfSize.hairline * 2 else KfSize.hairline, if (sel) palette.action else palette.line)
                ) {
                    Column(modifier = Modifier.padding(KfLayout.cardPadding), verticalArrangement = Arrangement.spacedBy(KfSpace.s6)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(KfSpace.s8),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "分支 ${if (idx == 0) "A" else "B"} · ${branch.authorDeviceName}",
                                style = KfType.body.copy(fontWeight = FontWeight.SemiBold),
                                color = palette.brand,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(branch.shortRevisionHex, style = MonoFootnoteStyle, color = palette.muted)
                        }
                        Text("密码：${branch.password}", style = KfType.code, color = palette.ink)
                        if (branch.notes.isNotBlank()) {
                            Text("备注：${branch.notes}", style = KfType.callout, color = palette.sub)
                        }
                    }
                }
            }
        }

        GroupedCard {
            KfCardIntro(title = "合并后的最终内容")
            Spacer(modifier = Modifier.height(KfLayout.stackGap))
            Column(verticalArrangement = Arrangement.spacedBy(KfLayout.formGap)) {
                KfOutlinedTextField(
                    value = mergedPassword,
                    onValueChange = { mergedPassword = it },
                    label = { Text("合并后的密码") },
                    textStyle = KfType.code,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                KfOutlinedTextField(
                    value = mergedNotes,
                    onValueChange = { mergedNotes = it },
                    label = { Text("合并后的备注") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }

        errorMsg?.let { KfErrorText(it) }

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

    KfTabPage {
        item {
            KfTabHeader(
                title = "精确域名自动填充",
                description = "严格全等域名匹配，零模糊子域匹配，零网络图标泄露，自动拦截同形字钓鱼网站。"
            )
        }

        item {
            GroupedCard(modifier = StackTop) {
                KfCardIntro(title = "实时域名安全模拟校验")
                Spacer(modifier = Modifier.height(KfLayout.stackGap))
                KfOutlinedTextField(
                    value = testDomain,
                    onValueChange = { testDomain = it },
                    label = { Text("输入目标页面域名") },
                    textStyle = KfType.code,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(KfLayout.stackGap))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
                ) {
                    listOf("github.com", "githuЬ.com", "github.com.evil.net").forEach { sample ->
                        KfChip(text = sample, active = testDomain == sample, onClick = { testDomain = sample })
                    }
                }
            }
        }

        item {
            Box(modifier = StackTop) {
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
                        tone = CalloutTone.BRAND
                    )

                    else -> GroupedCard(contentPadding = KfSpace.s0) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = KfSize.controlLg)
                                .padding(horizontal = KfLayout.rowPaddingH),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(KfLayout.inlineGap)
                        ) {
                            Icon(Icons.Filled.Check, contentDescription = null, tint = palette.ok, modifier = Modifier.size(KfSize.iconMd))
                            Text(
                                "精确匹配通过 · 找到 ${matchedAccounts.size} 个可用账号",
                                style = KfType.body.copy(fontWeight = FontWeight.SemiBold),
                                color = palette.ok
                            )
                        }
                        matchedAccounts.forEachIndexed { idx, acc ->
                            KfInsetDivider()
                            KfRow(
                                title = acc.username + if (idx == 0) "（默认）" else "",
                                subtitle = acc.domain,
                                onClick = {
                                    SecureClipboardHelper.copySensitive(context, "Keyfold 密码", acc.password)
                                    onToast("已安全复制 ${acc.username} 的密码（45 秒后清空）")
                                },
                                trailing = {
                                    Text("安全填入", style = KfType.callout.copy(fontWeight = FontWeight.SemiBold), color = palette.brand)
                                }
                            )
                        }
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

    KfTabPage {
        item {
            KfTabHeader(title = kfTr("win.securityTitle"))
        }

        // Active identity
        item {
            GroupedCard(modifier = StackTop) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
                ) {
                    IdentityAvatar(glyph = profile.glyph, size = KfSize.avatarLg)
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                        Text(
                            profile.displayName,
                            style = KfType.section,
                            color = palette.ink,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            "空间 ID：${profile.shortSpaceID} · Gen ${profile.keyGeneration}",
                            style = MonoFootnoteStyle,
                            color = palette.muted
                        )
                    }
                    KfTextButton(text = "切换", modifier = Modifier.offset(x = KfSpace.s8), onClick = onOpenIdentityPicker)
                }
                Spacer(modifier = Modifier.height(KfLayout.stackGap))
                Surface(
                    onClick = {
                        SecureClipboardHelper.copySensitive(context, "Keyfold Space ID", profile.spaceIDString)
                        onToast("已复制完整空间 ID（${profile.spaceIDString}）")
                    },
                    shape = KfShape.md,
                    color = palette.wash
                ) {
                    Text(
                        "完整空间编号：${profile.spaceIDString}（点击复制）",
                        style = MonoFootnoteStyle,
                        color = palette.sub,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = KfSpace.s12, vertical = KfSpace.s8)
                    )
                }
            }
        }

        // Hardware & crypto protection summary
        item {
            GroupedCard(modifier = SectionTop) {
                KfCardIntro(title = "Android 本机防护状态")
                Spacer(modifier = Modifier.height(KfSpace.s4))
                val hasKey = controller.hasLocalSecretKey(profile)
                SecuritySpecRow("Secret Key 存储", if (hasKey) "Android Keystore AES-256-GCM 硬件封装" else "缺失（需应急卡恢复）", if (hasKey) palette.ok else palette.danger)
                KfInsetDivider(leading = KfSpace.s0)
                SecuritySpecRow("防截屏与后台遮罩", "FLAG_SECURE + 退入后台立即清零根密钥", palette.ok)
                KfInsetDivider(leading = KfSpace.s0)
                SecuritySpecRow("云端备份排除", "allowBackup=false · 零明文落盘", palette.ok)
                KfInsetDivider(leading = KfSpace.s0)
                SecuritySpecRow("共享密码核心", "Rust core/crypto + core/sync (JNI)", palette.brand)
            }
        }

        // Language switcher (5 languages + follow system)
        item {
            Box(modifier = SectionTop) {
                KeyfoldLanguageSettingsCard()
            }
        }

        // Security actions
        item {
            GroupedCard(modifier = SectionTop, contentPadding = KfSpace.s0) {
                KfRow(
                    title = kfTr("auth.changePassword"),
                    subtitle = kfTr("auth.changePasswordSub"),
                    showsChevron = true,
                    onClick = { onChangeMasterPassword() }
                )
                KfInsetDivider()
                KfRow(
                    title = kfTr("auth.emergencyKit"),
                    subtitle = "256-bit Secret Key + 24-bit SHA-256",
                    showsChevron = true,
                    onClick = {
                        runCatching {
                            emergencyGroups = controller.loadEmergencyKitGroupsForActiveProfile()
                            showEmergencyKit = true
                        }.onFailure { onToast("Error: ${it.message}") }
                    }
                )
            }
        }

        // Trusted peers
        item {
            GroupedCard(modifier = SectionTop) {
                KfCardIntro(title = kfTr("win.trustedDevices", "count" to profile.trustedPeers.size))
                Spacer(modifier = Modifier.height(KfSpace.s8))
                if (profile.trustedPeers.isEmpty()) {
                    Text(kfTr("sync.lanDesc"), style = KfType.callout, color = palette.muted)
                } else {
                    profile.trustedPeers.forEachIndexed { idx, peer ->
                        if (idx > 0) KfInsetDivider(leading = KfSpace.s0)
                        Column(
                            modifier = Modifier.padding(vertical = KfSpace.s8),
                            verticalArrangement = Arrangement.spacedBy(KfSpace.s2)
                        ) {
                            Text(peer.name, style = KfType.body.copy(fontWeight = FontWeight.SemiBold), color = palette.ink)
                            Text(
                                "${peer.deviceIDHex} · ${peer.mldsa65Fingerprint}",
                                style = MonoFootnoteStyle,
                                color = palette.muted
                            )
                        }
                    }
                }
            }
        }

        item {
            IndigoSecondaryButton(
                text = kfTr("app.lockNow"),
                icon = Icons.Filled.Lock,
                isDestructive = true,
                modifier = SectionTop,
                onClick = onLockNow
            )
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
                TextButton(onClick = { showEmergencyKit = false }) { Text("关闭") }
            }
        )
    }
}

@Composable
private fun SecuritySpecRow(title: String, value: String, valueColor: Color) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = KfSize.controlMd)
            .padding(vertical = KfSpace.s8),
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(title, style = KfType.callout, color = palette.sub)
        Text(
            value,
            style = KfType.footnote.copy(fontWeight = FontWeight.SemiBold),
            color = valueColor,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1f)
        )
    }
}
