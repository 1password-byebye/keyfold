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
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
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
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.PlatformGroup
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.core.VaultSortOrder
import app.keyfold.android.core.VaultUiState

/** Width of a favourite-platform tile in the horizontal carousel (≈ 2.5 tiles visible on a phone). */
private val FavoriteTileWidth = 136.dp

private val MonoFootnote: TextStyle = KfType.footnote.copy(fontFamily = FontFamily.Monospace)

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
    var selectedKind by remember { mutableStateOf<VaultItemKind?>(null) }

    val groups = remember(uiState.items, profile?.defaultAccountIDs, query, sortOrder, selectedKind) {
        controller.platformGroups(query, sortOrder, selectedKind)
    }
    val favorites = remember(uiState.items, profile?.defaultAccountIDs) {
        controller.favoritePlatforms()
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding(),
        contentPadding = PaddingValues(
            start = KfLayout.gutter,
            end = KfLayout.gutter,
            top = KfSpace.s8,
            bottom = kfTabBarClearance()
        )
    ) {
        // Top bar: identity capsule · lock · add
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = KfLayout.toolbarHeight),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s4)
            ) {
                if (profile != null) {
                    IdentityCapsuleButton(profile = profile, onClick = onOpenIdentityPicker)
                }
                Spacer(Modifier.weight(1f))
                KfIconButton(icon = Icons.Filled.Lock, contentDescription = "立即锁定", onClick = onLock)
                KfIconButton(icon = Icons.Filled.Add, contentDescription = "新增登录", filled = true, onClick = onAddLogin)
            }
        }

        // Large title + inline honest sync link
        item {
            Column(
                modifier = Modifier.padding(top = KfSpace.s16),
                verticalArrangement = Arrangement.spacedBy(KfSpace.s4)
            ) {
                Text(text = "保险库", style = KfType.largeTitle, color = palette.ink)
                if (profile != null) {
                    InlineSyncStatusLink(state = profile.honestSyncState, onClick = onOpenSyncTab)
                }
            }
        }

        // Search
        item {
            KfSearchField(
                value = query,
                onValueChange = { query = it },
                placeholder = "搜索网站、AK、服务器 IP、数据库或笔记",
                modifier = Modifier.padding(top = KfLayout.stackGap)
            )
        }

        // Kind filter chips (All / Login / API·AK / Server / Database / Note)
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = KfLayout.stackGap)
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
            ) {
                val filterOptions: List<Pair<VaultItemKind?, String>> = listOf(null to "全部") +
                    VaultItemKind.entries.map { it to it.shortTitle }
                filterOptions.forEach { (kind, label) ->
                    KfChip(text = label, active = selectedKind == kind, onClick = { selectedKind = kind })
                }
            }
        }

        // Conflict alert when the Rust core / sync reports PreserveBranches
        if (uiState.conflicts.isNotEmpty()) {
            item {
                Surface(
                    onClick = onOpenSyncTab,
                    modifier = Modifier.padding(top = KfLayout.stackGap),
                    shape = KfShape.md,
                    color = palette.dangerBg
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(KfLayout.cardPadding),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
                    ) {
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = palette.danger, modifier = Modifier.size(KfSize.iconMd))
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
                            Text(
                                "发现 ${uiState.conflicts.size} 处并发分支冲突",
                                style = KfType.body.copy(fontWeight = FontWeight.SemiBold),
                                color = palette.danger
                            )
                            Text(
                                "所有离线版本均已加密保留，点击前往手动双父合并",
                                style = KfType.callout,
                                color = palette.sub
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

        // Favourites carousel
        if (query.isBlank() && selectedKind == null && favorites.isNotEmpty()) {
            item {
                Column(
                    modifier = Modifier.padding(top = KfLayout.sectionGap),
                    verticalArrangement = Arrangement.spacedBy(KfLayout.sectionHeaderGap)
                ) {
                    KfSectionHeader(title = "常用平台")
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(KfLayout.stackGap)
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

        // Section header + sort toggle
        item {
            KfSectionHeader(
                title = selectedKind?.title ?: "全部凭据",
                count = groups.size,
                actionText = "排序：${sortOrder.shortLabel}",
                onAction = {
                    sortOrder = if (sortOrder == VaultSortOrder.RECENT) {
                        VaultSortOrder.ALPHABETICAL
                    } else {
                        VaultSortOrder.RECENT
                    }
                },
                modifier = Modifier.padding(top = KfLayout.sectionGap, bottom = KfLayout.sectionHeaderGap)
            )
        }

        if (groups.isEmpty()) {
            item {
                KfEmptyState(
                    icon = if (query.isBlank()) Icons.Filled.Lock else Icons.Filled.Search,
                    title = if (query.isBlank()) "当前分类尚无加密凭据" else "未找到匹配的凭据",
                    message = "支持网站登录、API AK/SK、服务器 SSH 私钥、数据库与安全笔记，均以独立 AES-256-GCM 密文对象落盘。",
                    actionText = if (query.isBlank()) "+ 添加新凭据" else null,
                    onAction = if (query.isBlank()) onAddLogin else null
                )
            }
        } else {
            itemsIndexed(groups, key = { _, g -> g.domain }) { index, group ->
                Column(
                    modifier = Modifier.kfGroupSegment(
                        isFirst = index == 0,
                        isLast = index == groups.lastIndex,
                        fill = palette.card,
                        line = palette.line
                    )
                ) {
                    if (index > 0) KfInsetDivider(leading = kfRowInset(KfSize.logoMd))
                    PlatformGroupRow(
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

@Composable
private fun FavoritePlatformTile(group: PlatformGroup, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = Modifier.width(FavoriteTileWidth),
        shape = KfShape.lg,
        color = palette.card,
        border = BorderStroke(KfSize.hairline, palette.line)
    ) {
        Column(
            modifier = Modifier.padding(KfLayout.cardPadding),
            verticalArrangement = Arrangement.spacedBy(KfSpace.s2)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = KfSpace.s8),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                PlatformLogoBadge(domain = group.domain, title = group.title, size = KfSize.logoMd, itemKind = group.itemKind)
                if (group.isMultiAccount) {
                    KfCountBadge(count = group.accounts.size)
                }
            }
            Text(
                group.title,
                style = KfType.headline,
                color = palette.ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                if (group.isMultiAccount) "${group.accounts.size} 个账号" else group.primaryAccount.subtitleText,
                style = KfType.footnote,
                color = palette.sub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/** Vault list row (KDS list row): logo 40 · `headline` title + status pill · `callout` subtitle · chevron. */
@Composable
private fun PlatformGroupRow(group: PlatformGroup, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .heightIn(min = KfSize.listRowMin)
            .padding(horizontal = KfLayout.rowPaddingH, vertical = KfLayout.rowPaddingV),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
    ) {
        PlatformLogoBadge(domain = group.domain, title = group.title, size = KfSize.logoMd, itemKind = group.itemKind)
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(KfSpace.s6)) {
                Text(
                    group.title,
                    style = KfType.headline,
                    color = palette.ink,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (group.isFavorite) {
                    Icon(
                        Icons.Filled.Star,
                        contentDescription = "常用",
                        tint = palette.gold,
                        modifier = Modifier.size(KfSize.iconSm)
                    )
                }
                if (group.isMultiAccount) {
                    KfPill(text = "${group.accounts.size} 个账号")
                } else if (group.itemKind != VaultItemKind.LOGIN) {
                    KfPill(text = group.itemKind.shortTitle, tone = CalloutTone.NEUTRAL)
                }
            }
            Text(
                when {
                    group.isMultiAccount -> "默认：${group.primaryAccount.username} · ${group.domain}"
                    group.itemKind == VaultItemKind.LOGIN -> "${group.primaryAccount.username} · ${group.domain}"
                    else -> group.primaryAccount.subtitleText
                },
                style = KfType.callout,
                color = palette.sub,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = palette.hint,
            modifier = Modifier.size(KfSize.iconMd)
        )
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

    KfPage(
        onBack = onBack,
        spacing = KfLayout.stackGap,
        actions = {
            KfIconButton(
                icon = Icons.Filled.Star,
                contentDescription = "收藏平台",
                tint = if (primary.isFavorite) palette.gold else palette.hint,
                onClick = {
                    runCatching { controller.togglePlatformFavorite(domain) }
                    onToast(if (primary.isFavorite) "已取消常用收藏" else "已加入常用平台")
                }
            )
            KfIconButton(
                icon = Icons.Filled.Add,
                contentDescription = "添加账号",
                tint = palette.brand,
                onClick = { onAddAccountForPlatform(domain, primary.title) }
            )
        }
    ) {
        // Platform header
        DetailHeader(
            logo = { PlatformLogoBadge(domain = domain, title = primary.title, size = KfSize.logoLg) },
            title = primary.title,
            subtitle = "$domain · ${accounts.size} 个独立加密账号",
            modifier = Modifier.padding(bottom = KfSpace.s8)
        )

        // Default account hero card (brand gradient)
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(KfShape.lg)
                .background(palette.brandGradient())
                .clickable { onOpenAccount(primary) }
                .padding(KfSpace.s20)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s16)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "默认填充账号",
                        style = KfType.caption.copy(fontWeight = FontWeight.SemiBold),
                        color = Color.White,
                        modifier = Modifier
                            .clip(KfShape.full)
                            .background(Color.White.copy(alpha = 0.16f))
                            .padding(KfPillPadding)
                    )
                    if (accounts.size > 1) {
                        Row(
                            modifier = Modifier
                                .clip(KfShape.sm)
                                .clickable { showDefaultPicker = true }
                                .heightIn(min = KfSize.controlSm)
                                .padding(start = KfSpace.s8),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(KfSpace.s2)
                        ) {
                            Text(
                                "切换默认",
                                style = KfType.callout.copy(fontWeight = FontWeight.SemiBold),
                                color = palette.brandMid
                            )
                            Icon(
                                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                contentDescription = null,
                                tint = palette.brandMid,
                                modifier = Modifier.size(KfSize.iconSm)
                            )
                        }
                    }
                }

                Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
                    Text(
                        primary.username,
                        style = KfType.title,
                        color = Color.White,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        "点击查看全部字段、动态验证码与密文版本",
                        style = KfType.callout,
                        color = Color.White.copy(alpha = 0.72f)
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(KfLayout.inlineGap)) {
                    OnBrandButton(
                        text = "复制密码",
                        filled = true,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            SecureClipboardHelper.copySensitive(context, "Keyfold 密码", primary.password)
                            controller.markAccountUsed(primary.id)
                            onToast("已复制默认账号密码（45 秒后清空）")
                        }
                    )
                    OnBrandButton(
                        text = "复制用户名",
                        filled = false,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            SecureClipboardHelper.copySensitive(context, "Keyfold 用户名", primary.username)
                            onToast("已复制用户名")
                        }
                    )
                }
            }
        }

        // Embedded live OTP for the default account if configured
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
            Column(
                modifier = Modifier.padding(top = KfLayout.sectionGap - KfLayout.stackGap),
                verticalArrangement = Arrangement.spacedBy(KfLayout.sectionHeaderGap)
            ) {
                KfSectionHeader(title = "其他账号", count = others.size)
                GroupedCard(contentPadding = KfSpace.s0) {
                    others.forEachIndexed { idx, acc ->
                        if (idx > 0) KfInsetDivider()
                        KfRow(
                            title = acc.username,
                            subtitle = acc.shortRevisionHex + if (acc.primaryOTPField != null) " · 含 TOTP" else "",
                            showsChevron = true,
                            onClick = { onOpenAccount(acc) }
                        )
                    }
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
                Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                    accounts.forEach { acc ->
                        val isDef = acc.id == primary.id
                        Surface(
                            onClick = {
                                controller.setDefaultAccount(acc.id, domain)
                                showDefaultPicker = false
                                onToast("已将 ${acc.username} 设为默认账号")
                            },
                            shape = KfShape.md,
                            color = if (isDef) palette.tint else palette.tray
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = KfSize.controlLg)
                                    .padding(horizontal = KfLayout.rowPaddingH),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
                            ) {
                                Text(
                                    acc.username,
                                    style = KfType.body.copy(fontWeight = FontWeight.Medium),
                                    color = palette.ink,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                if (isDef) {
                                    Icon(Icons.Filled.Check, contentDescription = null, tint = palette.brand, modifier = Modifier.size(KfSize.iconMd))
                                }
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

/** Button on the brand gradient: white fill + brand ink, or 16% white + white ink. `controlMd`, `md` radius. */
@Composable
private fun OnBrandButton(text: String, filled: Boolean, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        modifier = modifier.heightIn(min = KfSize.controlMd),
        shape = KfShape.md,
        color = if (filled) Color.White else Color.White.copy(alpha = 0.16f)
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = KfSpace.s12)) {
            Text(
                text,
                style = KfType.callout.copy(fontWeight = FontWeight.SemiBold),
                color = if (filled) palette.brandBase else Color.White,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

/** Detail page header: `logoLg` badge · `largeTitle` name · subtitle. */
@Composable
private fun DetailHeader(
    logo: @Composable () -> Unit,
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
    subtitleStyle: TextStyle = KfType.callout,
    subtitleColor: Color = LocalIndigo.current.sub
) {
    val palette = LocalIndigo.current
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KfSpace.s16)
    ) {
        logo()
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
            Text(title, style = KfType.largeTitle, color = palette.ink, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(subtitle, style = subtitleStyle, color = subtitleColor, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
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
    val siblingAccounts = remember(uiState.items, item.domain, kind) {
        if (kind == VaultItemKind.LOGIN) controller.accounts(item.domain) else listOf(item)
    }
    var revealPassword by remember(item.id) { mutableStateOf(false) }
    val revealedFields = remember(item.id) { mutableStateMapOf<String, Boolean>() }
    var showSecuritySheet by remember { mutableStateOf(false) }

    KfPage(
        onBack = onBack,
        spacing = KfLayout.stackGap,
        actions = {
            KfIconButton(
                icon = Icons.Filled.Star,
                contentDescription = "收藏",
                tint = if (item.isFavorite) palette.gold else palette.hint,
                onClick = {
                    runCatching { controller.togglePlatformFavorite(item.groupKey) }
                    onToast(if (item.isFavorite) "已取消收藏" else "已加入收藏")
                }
            )
            KfIconButton(
                icon = Icons.Filled.Edit,
                contentDescription = "编辑",
                tint = palette.brand,
                onClick = { onEditAccount(item) }
            )
        }
    ) {
        // Identity header + multi-account switcher (web logins only)
        Column(
            modifier = Modifier.padding(bottom = KfSpace.s8),
            verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)
        ) {
            DetailHeader(
                logo = { PlatformLogoBadge(domain = item.domain, title = item.title, size = KfSize.logoLg, itemKind = kind) },
                title = item.title,
                subtitle = if (kind == VaultItemKind.LOGIN) "精确域名匹配 · ${item.domain}" else "${kind.title} · 已与网页自动填充隔离",
                subtitleStyle = if (kind == VaultItemKind.LOGIN) MonoFootnote else KfType.callout.copy(fontWeight = FontWeight.Medium),
                subtitleColor = if (kind == VaultItemKind.LOGIN) palette.sub else palette.brand
            )

            if (kind == VaultItemKind.LOGIN && siblingAccounts.size > 1) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s8)
                ) {
                    siblingAccounts.forEach { acc ->
                        val current = acc.id == item.id
                        KfChip(text = acc.username, active = current, onClick = { if (!current) onSwitchAccount(acc) })
                    }
                }
            }
        }

        // Core credentials card (labels tailored per itemKind)
        val showUserRow = kind == VaultItemKind.LOGIN || item.username.isNotBlank()
        val showSecretRow = kind == VaultItemKind.LOGIN || item.password.isNotBlank()
        if (showUserRow || showSecretRow) {
            GroupedCard(contentPadding = KfSpace.s0) {
                if (showUserRow) {
                    val copyUser = {
                        SecureClipboardHelper.copySensitive(context, "Keyfold ${kind.usernameLabel}", item.username)
                        onToast("已复制${kind.usernameLabel}")
                    }
                    KfFieldRow(
                        label = kind.usernameLabel,
                        value = item.username,
                        valueStyle = if (kind == VaultItemKind.LOGIN) KfType.body else KfType.code,
                        onClick = copyUser,
                        actions = { KfTextButton(text = "复制", onClick = copyUser) }
                    )
                }

                if (showUserRow && showSecretRow) KfInsetDivider()

                if (showSecretRow) {
                    KfFieldRow(
                        label = kind.passwordLabel,
                        value = if (revealPassword) item.password else "••••••••••••••••",
                        valueStyle = KfType.secret,
                        actions = {
                            KfTextButton(text = if (revealPassword) "隐藏" else "显示", onClick = { revealPassword = !revealPassword })
                            KfTextButton(text = "复制", onClick = {
                                SecureClipboardHelper.copySensitive(context, "Keyfold ${kind.passwordLabel}", item.password)
                                controller.markAccountUsed(item.id)
                                onToast("已复制到安全剪贴板（45 秒后自动清空）")
                            })
                        }
                    )
                }
            }
        }

        // Structured developer metadata & one-click quick copy (AK / SSH / DB / Note)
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

        // Primary live TOTP card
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

        // Extended 8-type custom field sections
        item.sections.forEach { sec ->
            val displayFields = sec.fields.filter { f -> f.id != item.primaryOTPField?.id }
            if (displayFields.isNotEmpty()) {
                Column(
                    modifier = if (sec.isUngrouped) Modifier else Modifier.padding(top = KfLayout.sectionGap - KfLayout.stackGap),
                    verticalArrangement = Arrangement.spacedBy(KfLayout.sectionHeaderGap)
                ) {
                    if (!sec.isUngrouped) {
                        KfSectionHeader(title = sec.name)
                    }
                    GroupedCard(contentPadding = KfSpace.s0) {
                        displayFields.forEachIndexed { idx, field ->
                            if (idx > 0) KfInsetDivider()
                            CustomFieldDetailRow(
                                field = field,
                                revealed = revealedFields[field.id] == true,
                                onToggleReveal = { revealedFields[field.id] = !(revealedFields[field.id] == true) },
                                onCopy = { value ->
                                    SecureClipboardHelper.copySensitive(context, field.label.ifBlank { field.type.title }, value)
                                    onToast("已复制${field.type.copyActionTitle}（45 秒后清空）")
                                }
                            )
                        }
                    }
                }
            }
        }

        // Notes / encrypted note body
        if (item.notes.isNotBlank()) {
            GroupedCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    KfFieldLabel(if (kind == VaultItemKind.SECURE_NOTE) "加密内容" else "备注")
                    if (kind == VaultItemKind.SECURE_NOTE) {
                        KfTextButton(text = "复制正文", onClick = {
                            SecureClipboardHelper.copySensitive(context, "Keyfold 加密内容", item.notes)
                            onToast("已复制加密正文（45 秒后清空）")
                        })
                    }
                }
                Spacer(modifier = Modifier.height(KfLayout.fieldGap))
                Text(
                    item.notes,
                    style = if (kind == VaultItemKind.SECURE_NOTE) KfType.code else KfType.body,
                    color = palette.ink
                )
            }
        }

        // Version & crypto verification footer
        Surface(
            onClick = { showSecuritySheet = true },
            shape = KfShape.md,
            color = palette.wash
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = KfLayout.rowPaddingH, vertical = KfLayout.rowPaddingV),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s2)) {
                    Text("版本与加密校验", style = KfType.callout.copy(fontWeight = FontWeight.SemiBold), color = palette.brand)
                    Text(
                        "${item.shortRevisionHex} · Gen ${item.keyGeneration} · AES-256-GCM 验签通过",
                        style = MonoFootnote,
                        color = palette.muted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Icon(
                    Icons.AutoMirrored.Filled.KeyboardArrowRight,
                    contentDescription = null,
                    tint = palette.brand,
                    modifier = Modifier.size(KfSize.iconMd)
                )
            }
        }
    }

    if (showSecuritySheet) {
        AlertDialog(
            onDismissRequest = { showSecuritySheet = false },
            title = { Text("条目加密与版本详情") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(KfSpace.s8)) {
                    Text("修订号：${item.shortRevisionHex}", style = MonoFootnote, color = palette.ink)
                    Text(
                        "不可变对象 ID：${item.objectIDHex.take(16)}…${item.objectIDHex.takeLast(8)}",
                        style = MonoFootnote,
                        color = palette.ink
                    )
                    Text("写入设备：${item.authorDeviceName}", style = KfType.callout, color = palette.ink)
                    Text("密钥代次：Generation ${item.keyGeneration}", style = KfType.callout, color = palette.ink)
                    Text(
                        "底层算法：共享 Rust 核心 KFR1 信封 · HKDF-SHA-256 独立条目密钥 + AES-256-GCM AAD 全头认证。",
                        style = KfType.footnote,
                        color = palette.sub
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
    if (field.type == ExtraFieldType.OTP && field.value.isNotBlank()) {
        // Nested inside an `lg` card with 8 padding → inner radius `sm` (≤ 20 − 8).
        Box(modifier = Modifier.padding(KfSpace.s8)) {
            OTPHeroCard(secret = field.value, label = field.label.ifBlank { "一次性密码" }, shape = KfShape.sm, onCopy = onCopy)
        }
        return
    }
    val text = when {
        field.type.isSecret && !revealed -> "••••••••••"
        field.type == ExtraFieldType.ADDRESS -> field.displayPreview.ifBlank { "未填写" }
        else -> field.value.ifBlank { "未填写" }
    }
    val copyVal = if (field.type == ExtraFieldType.ADDRESS) field.displayPreview else field.value
    val hasActions = field.type.isSecret || copyVal.isNotBlank()
    KfFieldRow(
        label = field.label.ifBlank { field.type.title },
        value = text,
        valueStyle = if (field.type == ExtraFieldType.PASSWORD) KfType.secret else KfType.body,
        actions = if (!hasActions) null else {
            {
                if (field.type.isSecret) {
                    KfTextButton(text = if (revealed) "隐藏" else "显示", onClick = onToggleReveal)
                }
                if (copyVal.isNotBlank()) {
                    KfTextButton(text = "复制", onClick = { onCopy(copyVal) })
                }
            }
        }
    )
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
            val u = item.username.ifBlank { "root" }
            val pArg = if (m.port.isNotBlank() && m.port != "22") " -p ${m.port}" else ""
            "ssh $u@${m.host}$pArg"
        }
        VaultItemKind.DATABASE -> {
            val eng = m.dbEngine.ifBlank { "postgresql" }.lowercase()
            "$eng://${item.username}:••••••@${m.host}/${m.databaseName}"
        }
        VaultItemKind.SECURE_NOTE -> "加密正文（点击安全复制到 45 秒临时剪贴板）"
        VaultItemKind.LOGIN -> ""
    }

    Column(verticalArrangement = Arrangement.spacedBy(KfLayout.stackGap)) {
        if (snippet != null) {
            Surface(
                onClick = { onCopy(snippet.first, snippet.second) },
                shape = KfShape.md,
                color = palette.tint
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(KfLayout.cardPadding),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KfSpace.s12)
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(KfSpace.s4)) {
                        Text(snippet.first, style = KfType.body.copy(fontWeight = FontWeight.SemiBold), color = palette.brand)
                        Text(
                            maskedHint,
                            style = MonoFootnote,
                            color = palette.sub,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Text("一键复制", style = KfType.callout.copy(fontWeight = FontWeight.SemiBold), color = palette.brand)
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
            GroupedCard(contentPadding = KfSpace.s0) {
                rows.forEachIndexed { idx, (label, value, mono) ->
                    if (idx > 0) KfInsetDivider()
                    KfFieldRow(
                        label = label,
                        value = value,
                        valueStyle = if (mono) KfType.code else KfType.body,
                        onClick = { onCopy(label, value) },
                        actions = { KfTextButton(text = "复制", onClick = { onCopy(label, value) }) }
                    )
                }

                if (hasSshKey) {
                    if (rows.isNotEmpty()) KfInsetDivider()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(
                                start = KfLayout.rowPaddingH,
                                end = KfSpace.s8,
                                top = KfLayout.rowPaddingV,
                                bottom = KfLayout.rowPaddingV
                            ),
                        verticalArrangement = Arrangement.spacedBy(KfLayout.fieldGap)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            KfFieldLabel("SSH 私钥 (PEM)", modifier = Modifier.weight(1f))
                            KfTextButton(text = if (revealSshKey) "隐藏" else "显示", onClick = { revealSshKey = !revealSshKey })
                            KfTextButton(text = "复制私钥", onClick = { onCopy("SSH 私钥", m.sshPrivateKey) })
                        }
                        if (revealSshKey) {
                            KfCodeBlock(text = m.sshPrivateKey, modifier = Modifier.padding(end = KfSpace.s8))
                        } else {
                            Text(
                                "••••••••••••••（已加密隐藏）",
                                style = KfType.code,
                                color = palette.ink
                            )
                        }
                    }
                }
            }
        }
    }
}
