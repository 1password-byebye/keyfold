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
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.filled.Search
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.PasskeyRecord
import app.keyfold.android.core.PlatformGroup
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.core.VaultSortOrder
import app.keyfold.android.core.VaultUiState
import app.keyfold.android.core.removePasskey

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
    onOpenArchived: () -> Unit,
    onOpenRecentlyDeleted: () -> Unit,
    onLock: () -> Unit,
    onToast: (String) -> Unit = {}
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val profile = uiState.activeProfile
    var query by remember { mutableStateOf("") }
    var sortOrder by remember { mutableStateOf(VaultSortOrder.RECENT) }
    var selectedKind by remember { mutableStateOf<VaultItemKind?>(null) }
    var showCreateVault by remember { mutableStateOf(false) }
    var showManageVaults by remember { mutableStateOf(false) }

    val groups = remember(uiState.items, uiState.selectedVaultId, profile?.defaultAccountIDs, query, sortOrder, selectedKind) {
        controller.platformGroups(query, sortOrder, selectedKind, uiState.selectedVaultId)
    }
    val favorites = remember(uiState.items, uiState.selectedVaultId, profile?.defaultAccountIDs) {
        controller.favoritePlatforms(uiState.selectedVaultId)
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
                            KeyfoldIcons.Lock,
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
                    text = uiState.activeVault?.name ?: kfTr("vault.sectionTitle"),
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

        // Horizontal Vault Selector Strip (All Vaults + each vault + New + Manage)
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val allActive = uiState.selectedVaultId == null
                Surface(
                    onClick = { controller.selectVault(null) },
                    shape = RoundedCornerShape(999.dp),
                    color = if (allActive) palette.action else palette.card,
                    border = BorderStroke(0.75.dp, if (allActive) palette.action else palette.line)
                ) {
                    Text(
                        "${kfTr("vault.allVaults")} · ${uiState.items.size}",
                        color = if (allActive) Color.White else palette.ink,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }

                uiState.vaults.forEach { v ->
                    val active = uiState.selectedVaultId == v.id
                    val accent = v.color.composeColor()
                    val count = uiState.items.count { it.vaultId == v.id }
                    Surface(
                        onClick = { controller.selectVault(if (active) null else v.id) },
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
                                "${v.name} · $count",
                                color = if (active) Color.White else palette.ink,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }

                Surface(
                    onClick = { showCreateVault = true },
                    shape = RoundedCornerShape(999.dp),
                    color = palette.tint
                ) {
                    Text(
                        "＋ ${kfTr("vault.create")}",
                        color = palette.brand,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }

                Surface(
                    onClick = { showManageVaults = true },
                    shape = RoundedCornerShape(999.dp),
                    color = palette.card,
                    border = BorderStroke(0.75.dp, palette.line)
                ) {
                    Text(
                        kfTr("vault.manage"),
                        color = palette.sub,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
            }
        }

        // Search bar
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("搜索网站、AK、服务器 IP、数据库或笔记", fontSize = 14.sp) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = palette.hint) },
                singleLine = true,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth()
            )
        }

        // Category Filter Pills (All / Login / API·AK / Server / Database / Note)
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val filterOptions: List<Pair<VaultItemKind?, String>> = listOf(null to "全部") +
                    VaultItemKind.entries.map { it to it.shortTitle }
                filterOptions.forEach { (kind, label) ->
                    val active = selectedKind == kind
                    Surface(
                        onClick = { selectedKind = kind },
                        shape = RoundedCornerShape(999.dp),
                        color = if (active) palette.action else palette.card,
                        border = BorderStroke(0.75.dp, if (active) palette.action else palette.line)
                    ) {
                        Text(
                            label,
                            color = if (active) Color.White else palette.ink,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 13.dp, vertical = 6.dp)
                        )
                    }
                }
            }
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
                                "发现 ${uiState.conflicts.size} 处版本冲突",
                                color = palette.danger,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                "各个版本都已保留，点此选择要保留的版本。",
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
        if (query.isBlank() && selectedKind == null && favorites.isNotEmpty()) {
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
                    "${selectedKind?.title ?: kfTr("app.allItems")}（${groups.size}）",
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
                            if (query.isBlank()) "这个分类还没有记录" else "没有找到匹配的记录",
                            color = palette.ink,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            kfTr("win.emptySelectSub"),
                            color = palette.sub,
                            fontSize = 13.sp,
                            lineHeight = 19.sp
                        )
                        if (query.isBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            IndigoPrimaryButton(text = "+ 添加记录", onClick = onAddLogin)
                        }
                    }
                }
            }
        } else {
            items(groups, key = { it.domain }) { group ->
                val badgeVault = if (uiState.selectedVaultId == null && uiState.vaults.size > 1 && !group.isMultiAccount) {
                    uiState.vaults.firstOrNull { it.id == group.primaryAccount.vaultId }
                } else null
                PlatformGroupRowCard(
                    group = group,
                    badgeVault = badgeVault,
                    onClick = {
                        if (group.isMultiAccount) onOpenPlatform(group)
                        else onOpenAccount(group.primaryAccount)
                    }
                )
            }
        }

        // Archive & Recently Deleted section
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    kfTr("item.organizeSection"),
                    color = palette.muted,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                GroupedCard(contentPadding = 0.dp) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(onClick = onOpenArchived)
                            .padding(horizontal = 16.dp, vertical = 13.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        KeyfoldIconTile(KeyfoldIcons.Archive, tone = CalloutTone.BRAND)
                        Text(
                            kfTr("item.archived"),
                            color = palette.ink,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.weight(1f)
                        )
                        if (uiState.archivedItems.isNotEmpty()) {
                            Text(
                                "${uiState.archivedItems.size}",
                                color = palette.sub,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                    }
                    HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(onClick = onOpenRecentlyDeleted)
                            .padding(horizontal = 16.dp, vertical = 13.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        KeyfoldIconTile(KeyfoldIcons.Trash, tone = CalloutTone.DANGER)
                        Text(
                            kfTr("item.recentlyDeleted"),
                            color = palette.ink,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.weight(1f)
                        )
                        if (uiState.deletedItems.isNotEmpty()) {
                            Text(
                                "${uiState.deletedItems.size}",
                                color = palette.sub,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                        Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
                    }
                }
            }
        }
    }

    if (showCreateVault) {
        VaultEditorDialog(
            controller = controller,
            editingVault = null,
            onDismiss = { showCreateVault = false },
            onSaved = { created ->
                showCreateVault = false
                controller.selectVault(created.id)
                onToast(KeyfoldI18n.tr(context, "vault.createdToast", "name" to created.name))
            }
        )
    }

    if (showManageVaults) {
        VaultManagerDialog(
            uiState = uiState,
            controller = controller,
            onDismiss = { showManageVaults = false },
            onToast = onToast
        )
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
                PlatformLogoBadge(domain = group.domain, domains = group.allDomains, title = group.title, size = 40.dp, itemKind = group.itemKind)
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
                if (group.isMultiAccount) "${group.accounts.size} 个账号" else group.primaryAccount.subtitleText,
                color = palette.muted,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun PlatformGroupRowCard(
    group: PlatformGroup,
    badgeVault: app.keyfold.android.core.VaultRecord? = null,
    onClick: () -> Unit
) {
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
            PlatformLogoBadge(domain = group.domain, domains = group.allDomains, title = group.title, size = 44.dp, itemKind = group.itemKind)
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
                    badgeVault?.let { v ->
                        VaultPillBadge(vault = v)
                    }
                    if (group.isFavorite) {
                        Icon(
                            KeyfoldIcons.StarFill,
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
                    } else if (group.itemKind != VaultItemKind.LOGIN) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .background(palette.tint)
                                .padding(horizontal = 7.dp, vertical = 1.dp)
                        ) {
                            Text(
                                group.itemKind.shortTitle,
                                color = palette.brand,
                                fontSize = 10.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                }
                Text(
                    when {
                        group.isMultiAccount -> "默认：${group.primaryAccount.accountLabel()} · ${group.displayDomain}"
                        group.itemKind == VaultItemKind.LOGIN -> {
                            listOf(group.primaryAccount.username, group.displayDomain)
                                .filter { it.isNotEmpty() }
                                .joinToString(" · ")
                        }
                        else -> group.primaryAccount.subtitleText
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
    onAddAccountForPlatform: (List<String>, String) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val accounts = remember(uiState.items, uiState.activeProfile?.defaultAccountIDs, domain) {
        controller.accountsForGroupKey(domain)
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
                        .onSuccess { onToast(if (primary.isFavorite) "已取消常用收藏" else "已加入常用平台") }
                        .onFailure { onToast(it.message ?: "Error") }
                }) {
                    Icon(
                        if (primary.isFavorite) KeyfoldIcons.StarFill else KeyfoldIcons.Star,
                        contentDescription = "收藏平台",
                        tint = if (primary.isFavorite) palette.gold else palette.hint
                    )
                }
                IconButton(onClick = { onAddAccountForPlatform(primary.resolvedDomains.ifEmpty { listOf(domain) }, primary.title) }) {
                    Icon(Icons.Filled.Add, contentDescription = "添加账号", tint = palette.brand)
                }
            }
        }

        // Platform Header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            PlatformLogoBadge(domain = domain, domains = primary.resolvedDomains, title = primary.title, size = 56.dp)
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
                .background(palette.heroGradient)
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
                    Text(primary.accountLabel(), color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Bold)
                    Text("点此查看账号详情和验证码", color = Color.White.copy(alpha = 0.72f), fontSize = 12.sp)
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
                label = "${otpField.label.ifBlank { "动态验证码" }}",
                embedded = true,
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
                            Text(acc.accountLabel(), color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                if (acc.primaryOTPField != null) "已设置动态验证码" else "查看账号详情",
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
            onAddAccountForPlatform(primary.resolvedDomains.ifEmpty { listOf(domain) }, primary.title)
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
                        val accLabel = acc.accountLabel()
                        Surface(
                            onClick = {
                                controller.setDefaultAccount(acc.id, domain)
                                showDefaultPicker = false
                                onToast("已将 $accLabel 设为默认账号")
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
                                Text(accLabel, color = palette.ink, fontWeight = FontWeight.Medium)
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
    val kind = item.resolvedItemKind
    val siblingAccounts = remember(uiState.items, item.groupKey, kind) {
        if (kind == VaultItemKind.LOGIN && item.resolvedDomains.isNotEmpty()) controller.accountsForGroupKey(item.groupKey) else listOf(item)
    }
    var revealPassword by remember(item.id) { mutableStateOf(false) }
    val revealedFields = remember(item.id) { mutableStateMapOf<String, Boolean>() }
    var showSecuritySheet by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var pendingDeletePasskey by remember { mutableStateOf<Pair<String, String>?>(null) }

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
                    runCatching { controller.togglePlatformFavorite(item.groupKey) }
                        .onSuccess { onToast(if (item.isFavorite) "已取消收藏" else "已加入收藏") }
                        .onFailure { onToast(it.message ?: "Error") }
                }) {
                    Icon(
                        if (item.isFavorite) KeyfoldIcons.StarFill else KeyfoldIcons.Star,
                        contentDescription = "收藏",
                        tint = if (item.isFavorite) palette.gold else palette.hint
                    )
                }
                IconButton(onClick = { onEditAccount(item) }) {
                    Icon(Icons.Outlined.Edit, contentDescription = "编辑", tint = palette.brand)
                }
            }
        }

        // Identity Header
        var showMoveVaultDialog by remember { mutableStateOf(false) }
        val owningVault = uiState.vaults.firstOrNull { it.id == item.vaultId }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            PlatformLogoBadge(domain = item.domain, domains = item.resolvedDomains, title = item.title, size = 60.dp, itemKind = kind)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(item.title, color = palette.ink, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text(
                    when {
                        kind == VaultItemKind.LOGIN && item.resolvedDomains.isNotEmpty() -> item.resolvedDomains.joinToString(" · ")
                        kind == VaultItemKind.LOGIN -> kfTr("kind.login")
                        else -> "${kind.title} · 不会自动填入网页"
                    },
                    color = if (kind == VaultItemKind.LOGIN) palette.muted else palette.brand,
                    fontFamily = if (kind == VaultItemKind.LOGIN && item.resolvedDomains.isNotEmpty()) FontFamily.Monospace else FontFamily.Default,
                    fontSize = 12.5.sp,
                    fontWeight = if (kind == VaultItemKind.LOGIN) FontWeight.Normal else FontWeight.Medium
                )
                owningVault?.let { v ->
                    VaultPillBadge(
                        vault = v,
                        onClick = if (uiState.vaults.size > 1) ({ showMoveVaultDialog = true }) else null
                    )
                }
            }
        }

        if (showMoveVaultDialog) {
            AlertDialog(
                onDismissRequest = { showMoveVaultDialog = false },
                title = { Text(kfTr("vault.moveTo"), fontWeight = FontWeight.Bold) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        uiState.vaults.forEach { target ->
                            val isCurrent = target.id == item.vaultId
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        showMoveVaultDialog = false
                                        if (!isCurrent) {
                                            runCatching { controller.moveItem(item.id, target.id) }
                                                .onSuccess { onToast(KeyfoldI18n.tr(context, "vault.movedToast", "name" to target.name)) }
                                                .onFailure { onToast(it.message ?: "Error") }
                                        }
                                    }
                                    .padding(vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                VaultIconBadge(icon = target.icon, color = target.color, size = 30.dp)
                                Text(target.name, color = palette.ink, fontSize = 15.sp, modifier = Modifier.weight(1f))
                                if (isCurrent) {
                                    Icon(Icons.Filled.Check, contentDescription = null, tint = palette.brand)
                                }
                            }
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = { showMoveVaultDialog = false }) {
                        Text(kfTr("app.close"), color = palette.sub)
                    }
                }
            )
        }

        // Multi-account switcher pills (Web Logins only)
        if (kind == VaultItemKind.LOGIN && siblingAccounts.size > 1) {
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
                            acc.accountLabel(),
                            color = if (current) Color.White else palette.ink,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        )
                    }
                }
            }
        }

        // Core Credentials Card (tailored labels per itemKind)
        val showUserRow = item.username.isNotBlank()
        val showSecretRow = item.password.isNotBlank()
        if (showUserRow || showSecretRow) {
            GroupedCard(contentPadding = 0.dp) {
                if (showUserRow) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                SecureClipboardHelper.copySensitive(context, "Keyfold ${kind.usernameLabel}", item.username)
                                onToast("已复制${kind.usernameLabel}")
                            }
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(kind.usernameLabel, color = palette.muted, fontSize = 12.sp)
                            Text(
                                item.username,
                                color = palette.ink,
                                fontFamily = if (kind == VaultItemKind.LOGIN) FontFamily.Default else FontFamily.Monospace,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        Text("复制", color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }

                if (showUserRow && showSecretRow) {
                    HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                }

                if (showSecretRow) {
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
                            Text(kind.passwordLabel, color = palette.muted, fontSize = 12.sp)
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
                                        SecureClipboardHelper.copySensitive(context, "Keyfold ${kind.passwordLabel}", item.password)
                                        controller.markAccountUsed(item.id)
                                        onToast("已复制到安全剪贴板（45 秒后自动清空）")
                                    }
                                )
                            }
                        }
                        Text(
                            text = if (revealPassword) item.password else "••••••••••••••••",
                            color = palette.ink,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 15.5.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        // Synced Passkeys Section (1Password-compatible: standalone passwordless or hybrid)
        if (item.hasPasskeys) {
            val passkeys = item.resolvedPasskeys
            GroupedCard(contentPadding = 0.dp) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            KeyfoldIcons.Key,
                            contentDescription = null,
                            tint = palette.brand,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            kfTr("passkey.title"),
                            color = palette.ink,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    if (item.isPasskeyOnly) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = palette.tint
                        ) {
                            Text(
                                kfTr("passkey.passwordlessBadge"),
                                color = palette.brand,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp)
                            )
                        }
                    } else {
                        Text(
                            kfTr("passkey.count", "count" to passkeys.size),
                            color = palette.muted,
                            fontSize = 12.sp
                        )
                    }
                }
                HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                passkeys.forEachIndexed { idx, pk ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    pk.rpId,
                                    color = palette.ink,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    "${kfTr("passkey.userLabel")}: ${pk.displayAccountLabel}",
                                    color = palette.sub,
                                    fontSize = 12.5.sp
                                )
                            }
                            Text(
                                kfTr("passkey.delete"),
                                color = palette.danger,
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.clickable { pendingDeletePasskey = pk.rpId to pk.credentialId }
                            )
                        }
                        Text(
                            kfTr("passkey.privateKeyProtected"),
                            color = palette.muted,
                            fontSize = 11.5.sp
                        )
                    }
                    if (idx < passkeys.lastIndex) {
                        HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                    }
                }
            }
        }

        pendingDeletePasskey?.let { (targetRpId, targetCredId) ->
            AlertDialog(
                onDismissRequest = { pendingDeletePasskey = null },
                title = { Text(kfTr("passkey.deleteTitle")) },
                text = { Text(kfTr("passkey.deleteMsg", "rpId" to targetRpId)) },
                confirmButton = {
                    TextButton(
                        onClick = {
                            runCatching {
                                controller.removePasskey(item.id, targetRpId, targetCredId)
                                onToast(KeyfoldI18n.tr(context, "passkey.deletedToast", "rpId" to targetRpId))
                            }.onFailure { e -> onToast(e.message ?: "Error") }
                            pendingDeletePasskey = null
                        }
                    ) {
                        Text(kfTr("passkey.delete"), color = palette.danger, fontWeight = FontWeight.Bold)
                    }
                },
                dismissButton = {
                    TextButton(onClick = { pendingDeletePasskey = null }) {
                        Text(kfTr("app.cancel"), color = palette.sub)
                    }
                }
            )
        }

        // Structured Developer Metadata & One-Click Quick Copy (AK/SSH/DB/Note)
        if (kind != VaultItemKind.LOGIN) {
            DevMetadataDetailCard(
                item = item,
                onCopy = { label, value ->
                    SecureClipboardHelper.copySensitive(context, "Keyfold $label", value)
                    controller.markAccountUsed(item.id)
                    onToast("已复制$label（45 秒后自动清空）")
                }
            )
        }

        // Primary live TOTP Hero Card
        item.primaryOTPField?.let { otp ->
            OTPHeroCard(
                secret = otp.value,
                label = otp.label.ifBlank { "动态验证码" },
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

        // Notes / Encrypted Note Body
        if (item.notes.isNotBlank()) {
            GroupedCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        if (kind == VaultItemKind.SECURE_NOTE) "加密内容" else "备注",
                        color = palette.muted,
                        fontSize = 12.sp
                    )
                    if (kind == VaultItemKind.SECURE_NOTE) {
                        Text(
                            "复制正文",
                            color = palette.brand,
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.clickable {
                                SecureClipboardHelper.copySensitive(context, "Keyfold 加密内容", item.notes)
                                onToast("已复制加密正文（45 秒后清空）")
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    item.notes,
                    color = palette.ink,
                    fontFamily = if (kind == VaultItemKind.SECURE_NOTE) FontFamily.Monospace else FontFamily.Default,
                    fontSize = if (kind == VaultItemKind.SECURE_NOTE) 13.5.sp else 14.5.sp,
                    lineHeight = 21.sp
                )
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
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KeyfoldIconTile(KeyfoldIcons.LockShield)
                Column(modifier = Modifier.weight(1f)) {
                    Text("记录安全", color = palette.brand, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        kfTr("app.savedEncrypted"),
                        color = palette.muted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp
                    )
                }
                Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.brand)
            }
        }

        // Archive & Move to Recently Deleted actions
        GroupedCard(contentPadding = 0.dp) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        runCatching { controller.archiveItem(item.id) }
                            .onSuccess {
                                onToast(KeyfoldI18n.tr(context, "item.archivedToast", "title" to item.title))
                                onBack()
                            }
                            .onFailure { onToast(it.message ?: "Error") }
                    }
                    .padding(horizontal = 16.dp, vertical = 13.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KeyfoldIconTile(KeyfoldIcons.Archive, tone = CalloutTone.BRAND)
                Text(
                    kfTr("item.archive"),
                    color = palette.ink,
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f)
                )
            }
            HorizontalDivider(color = palette.line, thickness = 0.6.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showDeleteConfirm = true }
                    .padding(horizontal = 16.dp, vertical = 13.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                KeyfoldIconTile(KeyfoldIcons.Trash, tone = CalloutTone.DANGER)
                Text(
                    kfTr("app.delete"),
                    color = palette.danger,
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text(kfTr("item.moveToTrashTitle"), fontWeight = FontWeight.Bold) },
            text = { Text(KeyfoldI18n.tr(context, "item.moveToTrashMsg", "title" to item.title)) },
            confirmButton = {
                TextButton(onClick = {
                    showDeleteConfirm = false
                    runCatching { controller.deleteItem(item.id) }
                        .onSuccess {
                            onToast(KeyfoldI18n.tr(context, "item.movedToTrashToast", "title" to item.title))
                            onBack()
                        }
                        .onFailure { onToast(it.message ?: "Error") }
                }) {
                    Text(kfTr("item.moveToTrashConfirm"), color = palette.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) { Text(kfTr("app.cancel")) }
            }
        )
    }

    if (showSecuritySheet) {
        AlertDialog(
            onDismissRequest = { showSecuritySheet = false },
            title = { Text("记录与版本详情") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("版本号 ${item.shortRevisionHex}", fontFamily = FontFamily.Monospace, fontSize = 12.5.sp)
                    Text(
                        "记录 ID ${item.objectIDHex.take(16)}…${item.objectIDHex.takeLast(8)}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp
                    )
                    Text("保存设备 ${item.authorDeviceName}", fontSize = 13.sp)
                    Text("密钥版本 ${item.keyGeneration}", fontSize = 13.sp)
                    Text(
                        "这条记录已加密，检查时没有发现内容被篡改。",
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
            OTPHeroCard(secret = field.value, label = field.label.ifBlank { "一次性密码" }, embedded = true, onCopy = onCopy)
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

@Composable
private fun DevMetadataDetailCard(
    item: LoginItem,
    onCopy: (String, String) -> Unit
) {
    val palette = LocalIndigo.current
    val kind = item.resolvedItemKind
    val m = item.resolvedDevMeta
    var revealSshKey by remember(item.id) { mutableStateOf(false) }

    val snippet = item.quickCopySnippet
    val maskedHint = when (kind) {
        VaultItemKind.API_CREDENTIAL -> {
            val p = m.envPrefix.trim().uppercase().ifEmpty { "API" }
            if (item.username.isBlank()) "export ${p}_API_KEY='••••••'" else "export ${p}_ACCESS_KEY_ID / SECRET_ACCESS_KEY"
        }
        VaultItemKind.SERVER -> {
            val ep = m.resolvedDevEndpoint
            val u = item.username.ifBlank { "root" }
            val pArg = if (ep.port.isNotEmpty() && ep.port != "22") " -p ${ep.port}" else ""
            val jArg = if (ep.jumpHost.isNotEmpty()) " -J ${ep.jumpHost}" else ""
            "ssh$jArg $u@${ep.host}$pArg"
        }
        VaultItemKind.DATABASE -> {
            val ep = m.resolvedDevEndpoint
            val eng = ep.dbEngine.ifBlank { "postgresql" }.lowercase()
            val scheme = when {
                eng.contains("redis") -> "redis"
                eng.contains("mongo") -> "mongodb"
                eng.contains("mysql") || eng.contains("maria") -> "mysql"
                else -> "postgresql"
            }
            val auth = if (scheme == "redis") {
                if (item.password.isBlank()) "" else ":••••••@"
            } else {
                when {
                    item.username.isBlank() -> ""
                    item.password.isBlank() -> "${item.username}@"
                    else -> "${item.username}:••••••@"
                }
            }
            val defaultPort = when (scheme) {
                "redis" -> "6379"
                "mongodb" -> "27017"
                "mysql" -> "3306"
                else -> "5432"
            }
            val p = ep.port.ifEmpty { defaultPort }
            val db = if (scheme == "redis" && ep.databaseName.isEmpty()) "0" else ep.databaseName
            "$scheme://$auth${ep.uriHost}:$p/$db"
        }
        VaultItemKind.SECURE_NOTE -> "加密正文（点击安全复制到 45 秒临时剪贴板）"
        VaultItemKind.LOGIN -> ""
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (snippet != null) {
            Surface(
                onClick = { onCopy(snippet.first, snippet.second) },
                shape = RoundedCornerShape(20.dp),
                color = palette.tint,
                border = BorderStroke(1.dp, palette.brand.copy(alpha = 0.25f))
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(snippet.first, color = palette.brand, fontSize = 14.5.sp, fontWeight = FontWeight.Bold)
                        Text(
                            maskedHint,
                            color = palette.sub,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("一键复制", color = palette.brand, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                }
            }
        }

        val rows = buildList<Triple<String, String, Boolean>> {
            fun add(label: String, value: String, mono: Boolean = false) {
                val clean = value.trim()
                if (clean.isNotEmpty()) add(Triple(label, clean, mono))
            }
            when (kind) {
                VaultItemKind.API_CREDENTIAL -> {
                    add("云厂商 / 服务商", m.provider)
                    add("Region / Endpoint", m.endpoint, true)
                    add("环境变量前缀", m.envPrefix.uppercase(), true)
                    add("权限范围 (Scope)", m.scope)
                    add("轮换 / 有效期", m.expiresAt, true)
                    add("关联控制台域名", item.domain, true)
                }
                VaultItemKind.SERVER -> {
                    add("主机地址 (Host / IP)", m.host, true)
                    add("端口 (Port)", m.port.ifBlank { "22" }, true)
                    add("跳板机 (JumpHost)", m.jumpHost, true)
                    add("SSH 公钥", m.sshPublicKey, true)
                }
                VaultItemKind.DATABASE -> {
                    add("数据库引擎", m.dbEngine)
                    add("主机地址", m.host, true)
                    add("端口", m.port, true)
                    add("数据库名", m.databaseName, true)
                    add("SSL 模式", m.sslMode, true)
                }
                VaultItemKind.SECURE_NOTE -> {
                    add("内容格式", m.noteFormat.ifBlank { "TEXT" }.uppercase(), true)
                    add("关联域名 / 标识", item.domain, true)
                }
                VaultItemKind.LOGIN -> Unit
            }
        }

        val hasSshKey = kind == VaultItemKind.SERVER && m.sshPrivateKey.isNotBlank()
        if (rows.isNotEmpty() || hasSshKey) {
            GroupedCard(contentPadding = 0.dp) {
                rows.forEachIndexed { idx, (label, value, mono) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onCopy(label, value) }
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(label, color = palette.muted, fontSize = 12.sp)
                            Text(
                                value,
                                color = palette.ink,
                                fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                                fontSize = 14.5.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        Text("复制", color = palette.brand, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                    }
                    if (idx < rows.lastIndex || hasSshKey) {
                        HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                    }
                }

                if (hasSshKey) {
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
                            Text("SSH 私钥 (PEM)", color = palette.muted, fontSize = 12.sp)
                            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                                Text(
                                    if (revealSshKey) "隐藏" else "显示",
                                    color = palette.brand,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { revealSshKey = !revealSshKey }
                                )
                                Text(
                                    "复制私钥",
                                    color = palette.brand,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable { onCopy("SSH 私钥", m.sshPrivateKey) }
                                )
                            }
                        }
                        if (revealSshKey) {
                            Surface(shape = RoundedCornerShape(12.dp), color = palette.bg) {
                                Text(
                                    m.sshPrivateKey,
                                    color = palette.ink,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(10.dp)
                                )
                            }
                        } else {
                            Text(
                                "••••••••••••••（已加密隐藏）",
                                color = palette.ink,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 13.5.sp
                            )
                        }
                    }
                }
            }
        }
    }
}
