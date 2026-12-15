package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.core.VaultUiState

/**
 * Recently Deleted empty-state artwork: stopwatch dial + counter-clockwise curved arrow + lower-left `×` badge.
 */
@Composable
fun RecentlyDeletedArtwork(size: Dp = 88.dp) {
    val palette = LocalIndigo.current
    Canvas(modifier = Modifier.size(size)) {
        val s = this.size.minDimension / 100f
        val strokeColor = palette.ink.copy(alpha = 0.68f)
        val stroke = Stroke(width = 3.2f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        val thinStroke = Stroke(width = 2.0f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)

        // Top button stem & cap
        drawLine(strokeColor, Offset(56f * s, 17f * s), Offset(58f * s, 10.5f * s), strokeWidth = 3.2f * s, cap = StrokeCap.Round)
        drawLine(strokeColor, Offset(50.5f * s, 8.5f * s), Offset(65.5f * s, 12.2f * s), strokeWidth = 4.0f * s, cap = StrokeCap.Round)

        // Upper-right side crown
        drawLine(strokeColor, Offset(78.5f * s, 31f * s), Offset(84.5f * s, 26f * s), strokeWidth = 3.4f * s, cap = StrokeCap.Round)
        drawLine(strokeColor, Offset(82.5f * s, 22.5f * s), Offset(88.5f * s, 29.5f * s), strokeWidth = 3.8f * s, cap = StrokeCap.Round)

        // Outer & inner dial
        val center = Offset(54f * s, 54f * s)
        drawCircle(palette.tray, radius = 32f * s, center = center)
        drawCircle(strokeColor, radius = 32f * s, center = center, style = stroke)
        drawCircle(palette.card.copy(alpha = 0.7f), radius = 25.5f * s, center = center)
        drawCircle(strokeColor.copy(alpha = 0.6f), radius = 25.5f * s, center = center, style = thinStroke)

        // Clock hands & pivot
        drawLine(strokeColor, center, Offset(60f * s, 34.5f * s), strokeWidth = 3.0f * s, cap = StrokeCap.Round)
        drawLine(strokeColor, center, Offset(64.5f * s, 69f * s), strokeWidth = 3.0f * s, cap = StrokeCap.Round)
        drawCircle(palette.tray, radius = 3.8f * s, center = center)
        drawCircle(strokeColor, radius = 3.8f * s, center = center, style = Stroke(width = 2.8f * s))

        // Counter-clockwise arc & arrowhead on left
        val arcR = 42f * s
        drawArc(
            color = strokeColor,
            startAngle = -102f,
            sweepAngle = -74f,
            useCenter = false,
            topLeft = Offset(52f * s - arcR, 53f * s - arcR),
            size = Size(arcR * 2f, arcR * 2f),
            style = stroke
        )
        val arrow = Path().apply {
            moveTo(4.5f * s, 47f * s)
            lineTo(10.5f * s, 55.5f * s)
            lineTo(17.5f * s, 48f * s)
        }
        drawPath(arrow, strokeColor, style = stroke)

        // Lower-left × badge
        val badgeCenter = Offset(27f * s, 76f * s)
        val badgeR = 13.5f * s
        drawCircle(palette.bg, radius = badgeR, center = badgeCenter)
        drawCircle(strokeColor, radius = badgeR, center = badgeCenter, style = stroke)
        val d = 4.8f * s
        drawLine(strokeColor, Offset(badgeCenter.x - d, badgeCenter.y - d), Offset(badgeCenter.x + d, badgeCenter.y + d), strokeWidth = 3.2f * s, cap = StrokeCap.Round)
        drawLine(strokeColor, Offset(badgeCenter.x + d, badgeCenter.y - d), Offset(badgeCenter.x - d, badgeCenter.y + d), strokeWidth = 3.2f * s, cap = StrokeCap.Round)
    }
}

@Composable
fun ArchivedItemsScreen(
    uiState: VaultUiState,
    onBack: () -> Unit,
    onOpenItem: (LoginItem) -> Unit
) {
    val palette = LocalIndigo.current
    var query by remember { mutableStateOf("") }
    val filtered = remember(uiState.archivedItems, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) uiState.archivedItems else uiState.archivedItems.filter { it.matchesLifecycleQuery(q) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = kfTr("app.back"), tint = palette.ink)
            }
            Text(
                kfTr("item.archived"),
                color = palette.ink,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
        }

        if (uiState.archivedItems.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(
                    modifier = Modifier.padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        KeyfoldIcons.Archive,
                        contentDescription = null,
                        tint = palette.brand.copy(alpha = 0.85f),
                        modifier = Modifier.size(56.dp)
                    )
                    Text(kfTr("item.archiveEmptyTitle"), color = palette.ink, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Text(
                        kfTr("item.archiveEmptySub"),
                        color = palette.sub,
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text(kfTr("win.searchPlaceholder"), fontSize = 14.sp) },
                        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = palette.hint) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (filtered.isEmpty()) {
                    item {
                        Text(
                            kfTr("ui.searchEmpty"),
                            color = palette.sub,
                            fontSize = 15.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 48.dp)
                        )
                    }
                } else {
                    items(filtered, key = { it.id }) { item ->
                        LifecycleItemRowCard(
                            item = item,
                            trailingBadge = null,
                            warningBadge = false,
                            onClick = { onOpenItem(item) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun RecentlyDeletedScreen(
    uiState: VaultUiState,
    controller: VaultController,
    onBack: () -> Unit,
    onOpenItem: (LoginItem) -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    var showEmptyConfirm by remember { mutableStateOf(false) }

    val filtered = remember(uiState.deletedItems, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) uiState.deletedItems else uiState.deletedItems.filter { it.matchesLifecycleQuery(q) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = kfTr("app.back"), tint = palette.ink)
            }
            Text(
                kfTr("item.recentlyDeleted"),
                color = palette.ink,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            if (uiState.deletedItems.isNotEmpty()) {
                TextButton(onClick = { showEmptyConfirm = true }) {
                    Text(kfTr("item.emptyTrash"), color = palette.danger, fontWeight = FontWeight.SemiBold)
                }
            }
        }

        if (uiState.deletedItems.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Column(
                    modifier = Modifier.padding(32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    RecentlyDeletedArtwork(size = 88.dp)
                    Text(kfTr("item.recentlyDeleted"), color = palette.ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                    Text(
                        kfTr("item.recentlyDeletedEmptySub"),
                        color = palette.sub,
                        fontSize = 14.5.sp,
                        lineHeight = 21.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    Text(
                        kfTr("item.recentlyDeletedNotice"),
                        color = palette.sub,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(horizontal = 4.dp)
                    )
                }
                item {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text(kfTr("win.searchPlaceholder"), fontSize = 14.sp) },
                        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null, tint = palette.hint) },
                        singleLine = true,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                if (filtered.isEmpty()) {
                    item {
                        Text(
                            kfTr("ui.searchEmpty"),
                            color = palette.sub,
                            fontSize = 15.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 48.dp)
                        )
                    }
                } else {
                    items(filtered, key = { it.id }) { item ->
                        val days = item.daysRemainingInRecentlyDeleted()
                        LifecycleItemRowCard(
                            item = item,
                            trailingBadge = KeyfoldI18n.tr(context, "item.daysRemaining", "days" to days.toString()),
                            warningBadge = days <= 3,
                            onClick = { onOpenItem(item) }
                        )
                    }
                }
            }
        }
    }

    if (showEmptyConfirm) {
        AlertDialog(
            onDismissRequest = { showEmptyConfirm = false },
            title = { Text(kfTr("item.emptyTrashTitle"), fontWeight = FontWeight.Bold) },
            text = { Text(KeyfoldI18n.tr(context, "item.emptyTrashMsg", "count" to uiState.deletedItems.size.toString())) },
            confirmButton = {
                TextButton(onClick = {
                    showEmptyConfirm = false
                    runCatching { controller.emptyRecentlyDeleted() }
                        .onSuccess { cnt ->
                            onToast(KeyfoldI18n.tr(context, "item.emptiedTrashToast", "count" to cnt.toString()))
                        }
                        .onFailure { err -> onToast(err.message ?: "Error") }
                }) {
                    Text(kfTr("item.permanentDelete"), color = palette.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showEmptyConfirm = false }) { Text(kfTr("app.cancel")) }
            }
        )
    }
}

@Composable
fun ArchivedItemDetailScreen(
    itemId: String,
    uiState: VaultUiState,
    controller: VaultController,
    onBack: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val item = uiState.archivedItems.firstOrNull { it.id == itemId }
    if (item == null) {
        onBack()
        return
    }
    var showDeleteConfirm by remember { mutableStateOf(false) }

    LifecycleItemDetailScaffold(
        title = kfTr("item.archived"),
        item = item,
        uiState = uiState,
        bannerText = kfTr("item.archiveBanner"),
        bannerIsWarning = false,
        primaryActionLabel = kfTr("item.unarchive"),
        onPrimaryAction = {
            runCatching { controller.unarchiveItem(item.id) }
                .onSuccess {
                    onToast(KeyfoldI18n.tr(context, "item.unarchivedToast", "title" to item.title))
                    onBack()
                }
                .onFailure { onToast(it.message ?: "Error") }
        },
        destructiveActionLabel = kfTr("app.delete"),
        onDestructiveAction = { showDeleteConfirm = true },
        onBack = onBack,
        onToast = onToast
    )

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
}

@Composable
fun DeletedItemDetailScreen(
    itemId: String,
    uiState: VaultUiState,
    controller: VaultController,
    onBack: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val item = uiState.deletedItems.firstOrNull { it.id == itemId }
    if (item == null) {
        onBack()
        return
    }
    val days = item.daysRemainingInRecentlyDeleted()
    var showPermanentConfirm by remember { mutableStateOf(false) }

    LifecycleItemDetailScaffold(
        title = kfTr("item.recentlyDeleted"),
        item = item,
        uiState = uiState,
        bannerText = KeyfoldI18n.tr(context, "item.deletedBanner", "days" to days.toString()),
        bannerIsWarning = true,
        primaryActionLabel = kfTr("item.restore"),
        onPrimaryAction = {
            runCatching { controller.restoreDeletedItem(item.id) }
                .onSuccess {
                    onToast(KeyfoldI18n.tr(context, "item.restoredToast", "title" to item.title))
                    onBack()
                }
                .onFailure { onToast(it.message ?: "Error") }
        },
        destructiveActionLabel = kfTr("item.permanentDelete"),
        onDestructiveAction = { showPermanentConfirm = true },
        onBack = onBack,
        onToast = onToast
    )

    if (showPermanentConfirm) {
        AlertDialog(
            onDismissRequest = { showPermanentConfirm = false },
            title = { Text(kfTr("item.permanentDeleteTitle"), fontWeight = FontWeight.Bold) },
            text = { Text(KeyfoldI18n.tr(context, "item.permanentDeleteMsg", "title" to item.title)) },
            confirmButton = {
                TextButton(onClick = {
                    showPermanentConfirm = false
                    runCatching { controller.permanentlyDeleteItem(item.id) }
                        .onSuccess {
                            onToast(KeyfoldI18n.tr(context, "item.permanentDeletedToast", "title" to item.title))
                            onBack()
                        }
                        .onFailure { onToast(it.message ?: "Error") }
                }) {
                    Text(kfTr("item.permanentDelete"), color = palette.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showPermanentConfirm = false }) { Text(kfTr("app.cancel")) }
            }
        )
    }
}

@Composable
private fun LifecycleItemDetailScaffold(
    title: String,
    item: LoginItem,
    uiState: VaultUiState,
    bannerText: String,
    bannerIsWarning: Boolean,
    primaryActionLabel: String,
    onPrimaryAction: () -> Unit,
    destructiveActionLabel: String,
    onDestructiveAction: () -> Unit,
    onBack: () -> Unit,
    onToast: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    val kind = item.resolvedItemKind
    var revealPassword by remember(item.id) { mutableStateOf(false) }
    val revealedFields = remember(item.id) { mutableStateMapOf<String, Boolean>() }
    val owningVault = uiState.vaults.firstOrNull { it.id == item.vaultId }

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
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = kfTr("app.back"), tint = palette.ink)
            }
            Text(title, color = palette.ink, fontSize = 19.sp, fontWeight = FontWeight.Bold)
        }

        // Status banner
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = if (bannerIsWarning) palette.dangerBg else palette.tint
        ) {
            Text(
                bannerText,
                color = if (bannerIsWarning) palette.danger else palette.brand,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 11.dp)
            )
        }

        // Header
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            PlatformLogoBadge(
                domain = item.domain,
                domains = item.resolvedDomains,
                title = item.title,
                size = 56.dp,
                itemKind = kind
            )
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(item.title, color = palette.ink, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text(
                    if (kind == VaultItemKind.LOGIN && item.resolvedDomains.isNotEmpty()) {
                        item.resolvedDomains.joinToString(" · ")
                    } else {
                        kind.title
                    },
                    color = palette.sub,
                    fontSize = 13.sp
                )
                owningVault?.let { VaultPillBadge(vault = it, onClick = null) }
            }
        }

        // Credentials
        val showUser = kind == VaultItemKind.LOGIN || item.username.isNotBlank()
        val showPass = kind == VaultItemKind.LOGIN || item.password.isNotBlank()
        if (showUser || showPass) {
            GroupedCard(contentPadding = 0.dp) {
                if (showUser) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = item.username.isNotBlank()) {
                                SecureClipboardHelper.copySensitive(context, kind.usernameLabel, item.username)
                                onToast(KeyfoldI18n.tr(context, "app.copied", "label" to kind.usernameLabel))
                            }
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(kind.usernameLabel, color = palette.muted, fontSize = 12.sp)
                            Text(
                                item.username.ifBlank { kfTr("app.empty") },
                                color = palette.ink,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        if (item.username.isNotBlank()) {
                            Text(kfTr("app.copy"), color = palette.brand, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
                if (showUser && showPass) HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                if (showPass) {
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
                            if (item.password.isNotBlank()) {
                                Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                                    Text(
                                        if (revealPassword) kfTr("app.hide") else kfTr("app.show"),
                                        color = palette.brand,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.clickable { revealPassword = !revealPassword }
                                    )
                                    Text(
                                        kfTr("app.copy"),
                                        color = palette.brand,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.clickable {
                                            SecureClipboardHelper.copySensitive(context, kind.passwordLabel, item.password)
                                            onToast(KeyfoldI18n.tr(context, "app.copiedEphemeral", "label" to kind.passwordLabel, "seconds" to "45"))
                                        }
                                    )
                                }
                            }
                        }
                        Text(
                            text = if (revealPassword) item.password else "••••••••••••••••",
                            color = palette.ink,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }

        // Custom fields
        item.sections.forEach { sec ->
            if (sec.fields.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (!sec.isUngrouped) {
                        Text(sec.name, color = palette.muted, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    GroupedCard(contentPadding = 0.dp) {
                        sec.fields.forEachIndexed { idx, field ->
                            val isShown = revealedFields[field.id] == true
                            val displayValue = if (field.type.isSecret && !isShown) "••••••••••" else field.displayPreview
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 16.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(field.label.ifBlank { field.type.title }, color = palette.muted, fontSize = 12.sp)
                                    Text(displayValue.ifBlank { kfTr("app.empty") }, color = palette.ink, fontSize = 14.5.sp)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                    if (field.type.isSecret && field.value.isNotBlank()) {
                                        Text(
                                            if (isShown) kfTr("app.hide") else kfTr("app.show"),
                                            color = palette.brand,
                                            fontSize = 12.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.clickable { revealedFields[field.id] = !isShown }
                                        )
                                    }
                                    if (field.value.isNotBlank()) {
                                        Text(
                                            kfTr("app.copy"),
                                            color = palette.brand,
                                            fontSize = 12.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.clickable {
                                                val v = field.displayPreview
                                                SecureClipboardHelper.copySensitive(context, field.label.ifBlank { field.type.title }, v)
                                                onToast(KeyfoldI18n.tr(context, "app.copied", "label" to field.type.copyActionTitle))
                                            }
                                        )
                                    }
                                }
                            }
                            if (idx < sec.fields.lastIndex) HorizontalDivider(color = palette.line, thickness = 0.6.dp)
                        }
                    }
                }
            }
        }

        if (item.notes.isNotBlank()) {
            GroupedCard {
                Text(
                    if (kind == VaultItemKind.SECURE_NOTE) kfTr("dev.noteBody") else kfTr("dev.notes"),
                    color = palette.muted,
                    fontSize = 12.sp
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(item.notes, color = palette.ink, fontSize = 14.5.sp, lineHeight = 20.sp)
            }
        }

        // Actions
        IndigoPrimaryButton(text = primaryActionLabel, onClick = onPrimaryAction)

        Surface(
            onClick = onDestructiveAction,
            shape = RoundedCornerShape(16.dp),
            color = palette.dangerBg,
            border = BorderStroke(0.75.dp, palette.danger.copy(alpha = 0.28f))
        ) {
            Text(
                destructiveActionLabel,
                color = palette.danger,
                fontSize = 15.5.sp,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 14.dp)
            )
        }
    }
}

@Composable
private fun LifecycleItemRowCard(
    item: LoginItem,
    trailingBadge: String?,
    warningBadge: Boolean,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(20.dp),
        color = palette.card,
        border = BorderStroke(0.75.dp, palette.line)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            PlatformLogoBadge(
                domain = item.domain,
                domains = item.resolvedDomains,
                title = item.title,
                size = 42.dp,
                itemKind = item.resolvedItemKind
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    item.title,
                    color = palette.ink,
                    fontSize = 15.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    item.subtitleText.ifBlank { item.displayDomainsSummary },
                    color = palette.sub,
                    fontSize = 13.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (trailingBadge != null) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (warningBadge) palette.dangerBg else palette.tray
                ) {
                    Text(
                        trailingBadge,
                        color = if (warningBadge) palette.danger else palette.sub,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                    )
                }
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null, tint = palette.hint)
        }
    }
}

private fun LoginItem.matchesLifecycleQuery(q: String): Boolean {
    val meta = resolvedDevMeta
    return title.lowercase().contains(q)
        || username.lowercase().contains(q)
        || resolvedDomains.any { it.contains(q) }
        || subtitleText.lowercase().contains(q)
        || meta.provider.lowercase().contains(q)
        || meta.host.lowercase().contains(q)
        || meta.databaseName.lowercase().contains(q)
}
