package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.PlatformGroup
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultSortOrder
import app.keyfold.android.core.VaultUiState

// MARK: - Vault Home Screen

@Composable
fun VaultHomeScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onOpenIdentityPicker: () -> Unit,
    onOpenSyncTab: () -> Unit,
    onAddLogin: () -> Unit,
    onOpenPlatform: (PlatformGroup) -> Unit,
    onOpenAccount: (LoginItem) -> Unit,
    onLock: () -> Unit
) {
    val palette = LocalIndigo.current
    val profile = uiState.activeProfile
    var query by remember { mutableStateOf("") }
    var sortOrder by remember { mutableStateOf(VaultSortOrder.RECENT) }

    val groups = remember(uiState.items, profile?.defaultAccountIDs, query, sortOrder) {
        controller.platformGroups(query, sortOrder)
    }
    val favorites = remember(uiState.items, profile?.defaultAccountIDs) {
        controller.favoritePlatforms()
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 12.dp, bottom = 110.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Top bar: Identity capsule + Lock + Add
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                if (profile != null) {
                    IdentityCapsuleButton(profile = profile, onClick = onOpenIdentityPicker)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Surface(
                        onClick = onLock,
                        shape = CircleShape,
                        color = palette.card,
                        border = BorderStroke(0.75.dp, palette.line)
                    ) {
                        Icon(
                            Icons.Filled.Lock,
                            contentDescription = "立即锁定",
                            tint = palette.brand,
                            modifier = Modifier
                                .padding(9.dp)
                                .size(19.dp)
                        )
                    }
                    Surface(
                        onClick = onAddLogin,
                        shape = CircleShape,
                        color = palette.action
                    ) {
                        Icon(
                            Icons.Filled.Add,
                            contentDescription = "新增登录",
                            tint = Color.White,
                            modifier = Modifier
                                .padding(9.dp)
                                .size(19.dp)
                        )
                    }
                }
            }
        }

        // Large title + inline honest sync link
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "保险库",
                    color = palette.ink,
                    fontSize = 34.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-0.6).sp
                )
                if (profile != null) {
                    InlineSyncStatusLink(state = profile.honestSyncState, onClick = onOpenSyncTab)
                }
            }
        }

        // Search bar
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("搜索平台、精确域名或用户名", fontSize = 14.sp) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = palette.hint) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            )
        }

        // Conflict alert banner when Rust core/sync reports PreserveBranches
        if (uiState.conflicts.isNotEmpty()) {
            item {
                Surface(
                    onClick = onOpenSyncTab,
                    shape = RoundedCornerShape(18.dp),
                    color = palette.dangerBg,
                    border = BorderStroke(0.75.dp, palette.danger.copy(alpha = 0.35f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                "发现 ${uiState.conflicts.size} 处并发分支冲突",
                                color = palette.danger,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                "所有离线版本均已加密保留，点击前往手动双父合并",
                                color = palette.sub,
                                fontSize = 12.sp
                            )
                        }
                        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.danger)
                    }
                }
            }
        }

        // Horizontal Favorites Carousel
        if (query.isBlank() && favorites.isNotEmpty()) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "常用平台",
                        color = palette.muted,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        favorites.forEach { group ->
                            FavoritePlatformTile(
                                group = group,
                                onClick = {
                                    if (group.isMultiAccount) onOpenPlatform(group)
                                    else onOpenAccount(group.primaryAccount)
                                }
                            )
                        }
                    }
                }
            }
        }

        // Header + Sort toggle
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    "全部平台（${groups.size}）",
                    color = palette.muted,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Surface(
                    onClick = {
                        sortOrder = if (sortOrder == VaultSortOrder.RECENT) {
                            VaultSortOrder.ALPHABETICAL
                        } else {
                            VaultSortOrder.RECENT
                        }
                    },
                    shape = RoundedCornerShape(999.dp),
                    color = palette.wash
                ) {
                    Text(
                        "排序：${sortOrder.shortLabel}",
                        color = palette.brand,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp)
                    )
                }
            }
        }

        if (groups.isEmpty()) {
            item {
                GroupedCard(contentPadding = 24.dp) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        KeyfoldCompactMark(size = 40.dp)
                        Text(
                            if (query.isBlank()) "当前身份尚无登录凭据" else "未找到匹配的凭据",
                            color = palette.ink,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "每条凭据均以独立 AES-256-GCM 密文对象落盘，同一精确域名支持多账号收纳与 8 类自定义字段。",
                            color = palette.sub,
                            fontSize = 13.sp,
                            lineHeight = 19.sp
                        )
                        if (query.isBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            IndigoPrimaryButton(text = "+ 添加第一条登录凭据", onClick = onAddLogin)
                        }
                    }
                }
            }
        } else {
            items(groups, key = { it.domain }) { group ->
                PlatformGroupRowCard(
                    group = group,
                    onClick = {
                        if (group.isMultiAccount) onOpenPlatform(group)
                        else onOpenAccount(group.primaryAccount)
                    }
                )
            }
        }
    }
}

@Composable
private fun FavoritePlatformTile(group: PlatformGroup, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = Modifier.width(122.dp),
        shape = RoundedCornerShape(20.dp),
        color = palette.card,
        border = BorderStroke(0.75.dp, palette.line),
        shadowElevation = 1.dp
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                PlatformLogoBadge(domain = group.domain, title = group.title, size = 40.dp)
                if (group.isMultiAccount) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(palette.tint)
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "${group.accounts.size}",
                            color = palette.brand,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
            Text(
                group.title,
                color = palette.ink,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                if (group.isMultiAccount) "${group.accounts.size} 个账号" else group.primaryAccount.username,
                color = palette.muted,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun PlatformGroupRowCard(group: PlatformGroup, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(20.dp),
        color = palette.card,
        border = BorderStroke(0.75.dp, palette.line.copy(alpha = 0.7f)),
        shadowElevation = 1.dp
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            PlatformLogoBadge(domain = group.domain, title = group.title, size = 44.dp)
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        group.title,
                        color = palette.ink,
                        fontSize = 15.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (group.isFavorite) {
                        Icon(
                            Icons.Filled.Star,
                            contentDescription = "常用",
                            tint = palette.gold,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (group.isMultiAccount) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(palette.tint)
                                .padding(horizontal = 7.dp, vertical = 1.dp)
                        ) {
                            Text(
                                "${group.accounts.size} 个账号",
                                color = palette.brand,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
                Text(
                    if (group.isMultiAccount) {
                        "默认：${group.primaryAccount.username} · ${group.domain}"
                    } else {
                        "${group.primaryAccount.username} · ${group.domain}"
                    },
                    color = palette.muted,
                    fontSize = 12.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = null,
                tint = palette.hint
            )
        }
    }
}

// MARK: - Multi-Account Platform Screen (One Platform, Multiple Accounts)

@Composable
fun PlatformAccountsScreen(
    domain: String,
    uiState: VaultUiState,
    controller: VaultController,
    onBack: () -> Unit,
    onOpenAccount: (LoginItem) -> Unit,
    onAddAccountForPlatform: (String, String) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val accounts = remember(uiState.items, uiState.activeProfile?.defaultAccountIDs, domain) {
        controller.accounts(domain)
    }
    val primary = accounts.firstOrNull()
    val others = accounts.drop(1)
    var showDefaultPicker by remember { mutableStateOf(false) }

    if (primary == null) {
        onBack()
        return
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
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回", tint = palette.ink)
            }
            Row {
                IconButton(onClick = {
                    runCatching { controller.togglePlatformFavorite(domain) }
                    onToast(if (primary.isFavorite) "已取消常用收藏" else "已加入常用平台")
                }) {
                    Icon(
                        Icons.Filled.Star,
                        contentDescription = "收藏平台",
                        tint = if (primary.isFavorite) palette.gold else palette.hint
                    )
                }
                IconButton(onClick = { onAddAccountForPlatform(domain, primary.title) }) {
                    Icon(Icons.Filled.Add, contentDescription = "添加账号", tint = palette.brand)
                }
            }
        }

        // Platform Header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            PlatformLogoBadge(domain = domain, title = primary.title, size = 56.dp)
            Column {
                Text(primary.title, color = palette.ink, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text(
                    "$domain · ${accounts.size} 个独立加密账号",
                    color = palette.muted,
                    fontSize = 13.sp
                )
            }
        }

        // Default Account Hero Card (Indigo 21 Gradient)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .background(
                    Brush.linearGradient(
                        colors = listOf(Color(0xFF4D628B), Color(0xFF3E5176), Color(0xFF2D3B58))
                    )
                )
                .clickable { onOpenAccount(primary) }
                .padding(18.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(Color.White.copy(alpha = 0.16f))
                            .padding(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text("默认填充账号", color = Color.White, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                    if (accounts.size > 1) {
                        Text(
                            "切换默认 ›",
                            color = palette.brandMid,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.clickable { showDefaultPicker = true }
                        )
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(primary.username, color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text("点击查看全部字段、动态验证码与密文版本", color = Color.White.copy(alpha = 0.72f), fontSize = 12.sp)
                }

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Surface(
                        onClick = {
                            SecureClipboardHelper.copySensitive(context, "Keyfold 密码", primary.password)
                            controller.markAccountUsed(primary.id)
                            onToast("已复制默认账号密码（45 秒后清空）")
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(14.dp),
                        color = Color.White
                    ) {
                        Text(
                            "复制密码",
                            color = palette.brandBase,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(vertical = 10.dp),
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                        )
                    }
                    Surface(
                        onClick = {
                            SecureClipboardHelper.copySensitive(context, "Keyfold 用户名", primary.username)
                            onToast("已复制用户名")
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(14.dp),
                        color = Color.White.copy(alpha = 0.16f)
                    ) {
                        Text(
                            "复制用户名",
                            color = Color.White,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(vertical = 10.dp),
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center
                        )
                    }
                }
            }
        }

        // Embedded Live OTP for default account if configured
        primary.primaryOTPField?.let { otpField ->
            OTPHeroCard(
                secret = otpField.value,
                label = "默认账号动态验证码 · ${otpField.label.ifBlank { "TOTP" }}",
                onCopy = { code ->
                    SecureClipboardHelper.copySensitive(context, "Keyfold OTP", code)
                    onToast("已复制 6 位动态验证码（45 秒后清空）")
                }
            )
        }

        if (others.isNotEmpty()) {
            Text("其他账号（${others.size}）", color = palette.muted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            GroupedCard(contentPadding = 0.dp) {
                others.forEachIndexed { idx, acc ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenAccount(acc) }
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(acc.username, color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                acc.shortRevisionHex + if (acc.primaryOTPField != null) " · 含 TOTP" else "",
                                color = palette.muted,
                                fontSize = 12.sp
                            )
                        }
                        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                    }
                    if (idx < others.lastIndex) HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                }
            }
        }

        IndigoSecondaryButton(text = "+ 为 ${primary.title} 添加新账号") {
            onAddAccountForPlatform(domain, primary.title)
        }
    }

    if (showDefaultPicker) {
        AlertDialog(
            onDismissRequest = { showDefaultPicker = false },
            title = { Text("选择 ${primary.title} 默认账号") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    accounts.forEach { acc ->
                        val isDef = acc.id == primary.id
                        Surface(
                            onClick = {
                                controller.setDefaultAccount(acc.id, domain)
                                showDefaultPicker = false
                                onToast("已将 ${acc.username} 设为默认账号")
                            },
                            shape = RoundedCornerShape(14.dp),
                            color = if (isDef) palette.wash else palette.card
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(acc.username, color = palette.ink, fontWeight = FontWeight.Medium)
                                if (isDef) Icon(Icons.Filled.Check, contentDescription = null, tint = palette.brand)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showDefaultPicker = false }) { Text("关闭") }
            }
        )
    }
}

// MARK: - Account Detail Screen (8-Type Custom Fields, Live TOTP, Sensitive Clipboard & Crypto Proof)

@Composable
fun AccountDetailScreen(
    accountId: String,
    uiState: VaultUiState,
    controller: VaultController,
    onBack: () -> Unit,
    onSwitchAccount: (LoginItem) -> Unit,
    onEditAccount: (LoginItem) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val item = uiState.items.firstOrNull { it.id == accountId }
    if (item == null) {
        onBack()
        return
    }
    val siblingAccounts = remember(uiState.items, item.domain) { controller.accounts(item.domain) }
    var revealPassword by remember(item.id) { mutableStateOf(false) }
    val revealedFields = remember(item.id) { mutableStateMapOf<String, Boolean>() }
    var showSecuritySheet by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Navigation bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回", tint = palette.ink)
            }
            Row {
                IconButton(onClick = {
                    runCatching { controller.togglePlatformFavorite(item.domain) }
                    onToast(if (item.isFavorite) "已取消收藏" else "已收藏至常用平台")
                }) {
                    Icon(
                        Icons.Filled.Star,
                        contentDescription = "收藏",
                        tint = if (item.isFavorite) palette.gold else palette.hint
                    )
                }
                IconButton(onClick = { onEditAccount(item) }) {
                    Icon(Icons.Filled.Edit, contentDescription = "编辑", tint = palette.brand)
                }
            }
        }

        // Identity Header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            PlatformLogoBadge(domain = item.domain, title = item.title, size = 60.dp)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(item.title, color = palette.ink, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text(
                    "精确域名匹配 · ${item.domain}",
                    color = palette.muted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.5.sp
                )
            }
        }

        // Multi-account switcher pills
        if (siblingAccounts.size > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                siblingAccounts.forEach { acc ->
                    val current = acc.id == item.id
                    Surface(
                        onClick = { if (!current) onSwitchAccount(acc) },
                        shape = RoundedCornerShape(999.dp),
                        color = if (current) palette.action else palette.card,
                        border = BorderStroke(0.75.dp, if (current) palette.action else palette.line)
                    ) {
                        Text(
                            acc.username,
                            color = if (current) Color.White else palette.ink,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
            }
        }

        // Core Credentials Card
        GroupedCard(contentPadding = 0.dp) {
            // Username
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        SecureClipboardHelper.copySensitive(context, "Keyfold 用户名", item.username)
                        onToast("已复制用户名")
                    }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("用户名", color = palette.muted, fontSize = 12.sp)
                    Text(item.username, color = palette.ink, fontSize = 15.5.sp, fontWeight = FontWeight.Medium)
                }
                Text("复制", color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }

            HorizontalDivider(color = palette.line, thickness = 0.6.dp)

            // Password
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("密码", color = palette.muted, fontSize = 12.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                        Text(
                            if (revealPassword) "隐藏" else "显示",
                            color = palette.brand,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.clickable { revealPassword = !revealPassword }
                        )
                        Text(
                            "复制",
                            color = palette.brand,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.clickable {
                                SecureClipboardHelper.copySensitive(context, "Keyfold 密码", item.password)
                                controller.markAccountUsed(item.id)
                                onToast("密码已复制到安全剪贴板（45 秒后自动清空）")
                            }
                        )
                    }
                }
                Text(
                    text = if (revealPassword) item.password else "••••••••••••••••",
                    color = palette.ink,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // Primary live TOTP Hero Card
        item.primaryOTPField?.let { otp ->
            OTPHeroCard(
                secret = otp.value,
                label = otp.label.ifBlank { "动态验证码 (RFC 6238)" },
                onCopy = { digits ->
                    SecureClipboardHelper.copySensitive(context, "Keyfold OTP", digits)
                    onToast("已复制动态验证码（45 秒后自动清空）")
                }
            )
        }

        // Extended 8-Type Custom Field Sections
        item.sections.forEach { sec ->
            val displayFields = sec.fields.filter { f -> f.id != item.primaryOTPField?.id }
            if (displayFields.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!sec.isUngrouped) {
                        Text(sec.name, color = palette.muted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    GroupedCard(contentPadding = 0.dp) {
                        displayFields.forEachIndexed { idx, field ->
                            CustomFieldDetailRow(
                                field = field,
                                revealed = revealedFields[field.id] == true,
                                onToggleReveal = { revealedFields[field.id] = !(revealedFields[field.id] == true) },
                                onCopy = { value ->
                                    SecureClipboardHelper.copySensitive(context, field.label.ifBlank { field.type.title }, value)
                                    onToast("已复制${field.type.copyActionTitle}（45 秒后清空）")
                                }
                            )
                            if (idx < displayFields.lastIndex) {
                                HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                            }
                        }
                    }
                }
            }
        }

        // Notes
        if (item.notes.isNotBlank()) {
            GroupedCard {
                Text("备注", color = palette.muted, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(6.dp))
                Text(item.notes, color = palette.ink, fontSize = 14.5.sp, lineHeight = 21.sp)
            }
        }

        // Version & Crypto Verification Footer
        Surface(
            onClick = { showSecuritySheet = true },
            shape = RoundedCornerShape(18.dp),
            color = palette.wash
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text("版本与加密校验", color = palette.brand, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "${item.shortRevisionHex} · Gen ${item.keyGeneration} · AES-256-GCM 验签通过",
                        color = palette.muted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp
                    )
                }
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.brand)
            }
        }
    }

    if (showSecuritySheet) {
        AlertDialog(
            onDismissRequest = { showSecuritySheet = false },
            title = { Text("条目加密与版本详情") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("修订号：${item.shortRevisionHex}", fontFamily = FontFamily.Monospace, fontSize = 12.5.sp)
                    Text(
                        "不可变对象 ID：${item.objectIDHex.take(16)}…${item.objectIDHex.takeLast(8)}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp
                    )
                    Text("写入设备：${item.authorDeviceName}", fontSize = 13.sp)
                    Text("密钥代次：Generation ${item.keyGeneration}", fontSize = 13.sp)
                    Text(
                        "底层算法：共享 Rust 核心 KFR1 信封 · HKDF-SHA-256 独立条目密钥 + AES-256-GCM AAD 全头认证。",
                        color = palette.sub,
                        fontSize = 12.5.sp
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { showSecuritySheet = false }) { Text("确定") }
            }
        )
    }
}

@Composable
private fun CustomFieldDetailRow(
    field: ExtraField,
    revealed: Boolean,
    onToggleReveal: () -> Unit,
    onCopy: (String) -> Unit
) {
    val palette = LocalIndigo.current
    if (field.type == ExtraFieldType.OTP && field.value.isNotBlank()) {
        Box(modifier = Modifier.padding(12.dp)) {
            OTPHeroCard(secret = field.value, label = field.label.ifBlank { "一次性密码" }, onCopy = onCopy)
        }
        return
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                field.label.ifBlank { field.type.title },
                color = palette.muted,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                if (field.type.isSecret) {
                    Text(
                        if (revealed) "隐藏" else "显示",
                        color = palette.brand,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable(onClick = onToggleReveal)
                    )
                }
                val copyVal = if (field.type == ExtraFieldType.ADDRESS) field.displayPreview else field.value
                if (copyVal.isNotBlank()) {
                    Text(
                        "复制",
                        color = palette.brand,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clickable { onCopy(copyVal) }
                    )
                }
            }
        }
        val text = when {
            field.type.isSecret && !revealed -> "••••••••••"
            field.type == ExtraFieldType.ADDRESS -> field.displayPreview.ifBlank { "未填写" }
            else -> field.value.ifBlank { "未填写" }
        }
        Text(
            text = text,
            color = palette.ink,
            fontFamily = if (field.type == ExtraFieldType.PASSWORD) FontFamily.Monospace else FontFamily.Default,
            fontSize = 14.5.sp
        )
    }
}
