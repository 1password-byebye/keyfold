package app.keyfold.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.VaultColor
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultDeleteStrategy
import app.keyfold.android.core.VaultIcon
import app.keyfold.android.core.VaultRecord
import app.keyfold.android.core.VaultUiState

fun VaultColor.composeColor(): Color = Color(hex)

/** Vault glyphs match iOS `VaultIcon.sfSymbol` (filled emblems in the vault's own color). */
fun VaultIcon.glyph(): ImageVector = when (this) {
    VaultIcon.LOCK -> KeyfoldIcons.LockFill
    VaultIcon.USER -> KeyfoldIcons.PersonFill
    VaultIcon.WORK -> KeyfoldIcons.BriefcaseFill
    VaultIcon.HOUSE -> KeyfoldIcons.HouseFill
    VaultIcon.SERVER -> KeyfoldIcons.ServerRack
    VaultIcon.CREDIT_CARD -> KeyfoldIcons.CreditCardFill
    VaultIcon.SHIELD -> KeyfoldIcons.CheckShieldFill
    VaultIcon.STAR -> KeyfoldIcons.StarFill
    VaultIcon.FOLDER -> KeyfoldIcons.FolderFill
}

@Composable
fun VaultIconBadge(icon: VaultIcon, color: VaultColor, size: Dp = 32.dp) {
    val accent = color.composeColor()
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.295f))
            .background(accent.copy(alpha = 0.16f)),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon.glyph(),
            contentDescription = null,
            tint = accent,
            modifier = Modifier.size(size * 0.54f)
        )
    }
}

@Composable
fun VaultPillBadge(vault: VaultRecord, onClick: (() -> Unit)? = null) {
    val palette = LocalIndigo.current
    val accent = vault.color.composeColor()
    Surface(
        onClick = { onClick?.invoke() },
        enabled = onClick != null,
        shape = RoundedCornerShape(999.dp),
        color = accent.copy(alpha = 0.12f),
        border = BorderStroke(0.6.dp, accent.copy(alpha = 0.28f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(accent)
            )
            Text(
                text = vault.name,
                color = palette.ink,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
fun VaultEditorDialog(
    controller: VaultController,
    editingVault: VaultRecord?,
    onDismiss: () -> Unit,
    onSaved: (VaultRecord) -> Unit
) {
    val palette = LocalIndigo.current
    val isEditing = editingVault != null
    val editorState by controller.uiState.collectAsState()
    val currentCount = editorState.vaults.size
    var name by remember { mutableStateOf(editingVault?.name ?: "") }
    var notes by remember { mutableStateOf(editingVault?.notes ?: "") }
    var icon by remember { mutableStateOf(editingVault?.icon ?: VaultIcon.FOLDER) }
    var color by remember {
        mutableStateOf(
            editingVault?.color ?: VaultColor.entries[currentCount % VaultColor.entries.size]
        )
    }
    var makeDefault by remember { mutableStateOf(editingVault?.isDefault ?: false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                VaultIconBadge(icon = icon, color = color, size = 36.dp)
                Text(
                    text = if (isEditing) kfTr("vault.edit") else kfTr("vault.create"),
                    fontWeight = FontWeight.Bold
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it; errorMsg = null },
                    label = { Text(kfTr("vault.nameLabel")) },
                    placeholder = { Text(kfTr("vault.namePlaceholder")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text(kfTr("vault.notesLabel")) },
                    placeholder = { Text(kfTr("vault.notesPlaceholder")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Text(kfTr("vault.iconLabel"), color = palette.sub, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    VaultIcon.entries.forEach { choice ->
                        val active = choice == icon
                        Surface(
                            onClick = { icon = choice },
                            shape = RoundedCornerShape(12.dp),
                            color = if (active) color.composeColor().copy(alpha = 0.20f) else palette.card,
                            border = BorderStroke(
                                if (active) 1.5.dp else 0.75.dp,
                                if (active) color.composeColor() else palette.line
                            )
                        ) {
                            Box(
                                modifier = Modifier.size(40.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    choice.glyph(),
                                    contentDescription = null,
                                    tint = if (active) color.composeColor() else palette.sub,
                                    modifier = Modifier.size(20.dp)
                                )
                            }
                        }
                    }
                }

                Text(kfTr("vault.colorLabel"), color = palette.sub, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    VaultColor.entries.forEach { swatch ->
                        val active = swatch == color
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(swatch.composeColor())
                                .clickable { color = swatch },
                            contentAlignment = Alignment.Center
                        ) {
                            if (active) {
                                Icon(KeyfoldIcons.Check, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }

                if (editingVault?.isDefault != true) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(kfTr("vault.setAsDefault"), color = palette.ink, fontSize = 14.sp)
                        Switch(checked = makeDefault, onCheckedChange = { makeDefault = it })
                    }
                }

                errorMsg?.let {
                    Text(it, color = palette.danger, fontSize = 12.5.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                try {
                    val saved = if (editingVault != null) {
                        controller.updateVault(
                            vaultId = editingVault.id,
                            name = name,
                            icon = icon,
                            color = color,
                            notes = notes,
                            isDefault = if (makeDefault) true else null
                        )
                    } else {
                        controller.createVault(
                            name = name,
                            icon = icon,
                            color = color,
                            notes = notes,
                            markAsDefault = makeDefault
                        )
                    }
                    onSaved(saved)
                } catch (e: Exception) {
                    errorMsg = e.message ?: "保存失败"
                }
            }) {
                Text(kfTr("app.save"), color = palette.brand, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }
    )
}

@Composable
fun DeleteVaultDialog(
    controller: VaultController,
    uiState: VaultUiState,
    targetVault: VaultRecord,
    onDismiss: () -> Unit,
    onDeleted: (String) -> Unit
) {
    val palette = LocalIndigo.current
    val otherVaults = remember(uiState.vaults, targetVault.id) {
        uiState.vaults.filter { it.id != targetVault.id }
    }
    val itemCount = remember(uiState.items, targetVault.id) {
        uiState.items.count { it.vaultId == targetVault.id }
    }
    var deleteWithItems by remember { mutableStateOf(false) }
    var destinationId by remember(otherVaults) {
        mutableStateOf(
            otherVaults.firstOrNull { it.isDefault }?.id ?: otherVaults.firstOrNull()?.id ?: ""
        )
    }
    var confirmedDestructive by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    val canSubmit = uiState.vaults.size > 1 && (
        itemCount == 0 ||
            (!deleteWithItems && otherVaults.any { it.id == destinationId }) ||
            (deleteWithItems && confirmedDestructive)
        )

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(kfTr("vault.deleteTitle"), color = palette.danger, fontWeight = FontWeight.Bold)
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (itemCount == 0) {
                    Text(kfTr("vault.deleteEmptyConfirm", "name" to targetVault.name), color = palette.sub, fontSize = 14.sp)
                } else {
                    Text(
                        kfTr("vault.deleteNonEmptyDesc", "name" to targetVault.name, "count" to itemCount),
                        color = palette.ink,
                        fontSize = 14.sp
                    )

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { deleteWithItems = false },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = !deleteWithItems, onClick = { deleteWithItems = false })
                        Text(kfTr("vault.deleteMoveOption"), color = palette.ink, fontSize = 13.5.sp)
                    }

                    if (!deleteWithItems && otherVaults.isNotEmpty()) {
                        Column(
                            modifier = Modifier.padding(start = 36.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(kfTr("vault.deleteTargetLabel"), color = palette.muted, fontSize = 12.sp)
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                otherVaults.forEach { dest ->
                                    val selected = dest.id == destinationId
                                    Surface(
                                        onClick = { destinationId = dest.id },
                                        shape = RoundedCornerShape(999.dp),
                                        color = if (selected) dest.color.composeColor() else palette.card,
                                        border = BorderStroke(0.75.dp, if (selected) dest.color.composeColor() else palette.line)
                                    ) {
                                        Text(
                                            dest.name,
                                            color = if (selected) Color.White else palette.ink,
                                            fontSize = 12.5.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.padding(horizontal = 11.dp, vertical = 5.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { deleteWithItems = true },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(selected = deleteWithItems, onClick = { deleteWithItems = true })
                        Text(
                            kfTr("vault.deleteWithItemsOption", "count" to itemCount),
                            color = palette.danger,
                            fontSize = 13.5.sp
                        )
                    }

                    if (deleteWithItems) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 24.dp)
                                .clickable { confirmedDestructive = !confirmedDestructive },
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = confirmedDestructive,
                                onCheckedChange = { confirmedDestructive = it },
                                colors = CheckboxDefaults.colors(checkedColor = palette.danger)
                            )
                            Text(
                                kfTr("vault.deleteWithItemsConfirm", "name" to targetVault.name, "count" to itemCount),
                                color = palette.danger,
                                fontSize = 12.sp
                            )
                        }
                    }
                }

                errorMsg?.let {
                    Text(it, color = palette.danger, fontSize = 12.5.sp)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = canSubmit,
                onClick = {
                    try {
                        val strategy = if (itemCount == 0 || deleteWithItems) {
                            VaultDeleteStrategy.DeleteItems
                        } else {
                            VaultDeleteStrategy.MoveItems(destinationId)
                        }
                        controller.deleteVault(targetVault.id, strategy)
                        onDeleted(targetVault.name)
                    } catch (e: Exception) {
                        errorMsg = e.message ?: "删除失败"
                    }
                }
            ) {
                Text(
                    kfTr("vault.deleteBtn"),
                    color = if (canSubmit) palette.danger else palette.hint,
                    fontWeight = FontWeight.Bold
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }
    )
}

@Composable
fun VaultManagerDialog(
    uiState: VaultUiState,
    controller: VaultController,
    onDismiss: () -> Unit,
    onToast: (String) -> Unit
) {
    VaultManagerContent(uiState, controller, onDismiss, onToast, embedded = false)
}

@Composable
internal fun VaultManagerContent(
    uiState: VaultUiState,
    controller: VaultController,
    onDismiss: () -> Unit,
    onToast: (String) -> Unit,
    embedded: Boolean
) {
    val palette = LocalIndigo.current
    val context = LocalContext.current
    var showCreate by remember { mutableStateOf(false) }
    var editingVault by remember { mutableStateOf<VaultRecord?>(null) }
    var deletingVault by remember { mutableStateOf<VaultRecord?>(null) }

    val rows: @Composable () -> Unit = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            uiState.vaults.forEachIndexed { idx, v ->
                if (idx > 0) HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            controller.selectVault(v.id)
                            onDismiss()
                        }
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    VaultIconBadge(icon = v.icon, color = v.color, size = 34.dp)
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(v.name, color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            if (v.isDefault) {
                                Surface(shape = RoundedCornerShape(999.dp), color = palette.tint) {
                                    Text(
                                        kfTr("vault.defaultBadge"),
                                        color = palette.brand,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                    )
                                }
                            }
                        }
                        Text(
                            kfTr("vault.itemCount", "count" to uiState.items.count { it.vaultId == v.id }),
                            color = palette.muted,
                            fontSize = 12.sp
                        )
                    }
                    IconButton(onClick = { editingVault = v }) {
                        Icon(KeyfoldIcons.Pencil, contentDescription = kfTr("vault.edit"), tint = palette.brand, modifier = Modifier.size(18.dp))
                    }
                    if (uiState.vaults.size > 1) {
                        IconButton(onClick = { deletingVault = v }) {
                            Icon(KeyfoldIcons.Trash, contentDescription = kfTr("vault.deleteTitle"), tint = palette.danger, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
    }

    if (embedded) {
        SettingsList {
            GroupedCard { rows() }
            IndigoPrimaryButton(text = kfTr("vault.create")) { showCreate = true }
        }
    } else {
        AlertDialog(
            onDismissRequest = onDismiss,
            title = {
                Text(kfTr("vault.manage"), fontWeight = FontWeight.Bold)
            },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    rows()
                }
            },
            confirmButton = {
                TextButton(onClick = { showCreate = true }) {
                    Icon(KeyfoldIcons.Plus, contentDescription = null, tint = palette.brand, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.size(4.dp))
                    Text(kfTr("vault.create"), color = palette.brand, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismiss) {
                    Text(kfTr("app.close"), color = palette.sub)
                }
            }
        )
    }

    if (showCreate) {
        VaultEditorDialog(
            controller = controller,
            editingVault = null,
            onDismiss = { showCreate = false },
            onSaved = { created ->
                showCreate = false
                controller.selectVault(created.id)
                onToast(KeyfoldI18n.tr(context, "vault.createdToast", "name" to created.name))
            }
        )
    }

    editingVault?.let { target ->
        VaultEditorDialog(
            controller = controller,
            editingVault = target,
            onDismiss = { editingVault = null },
            onSaved = { updated ->
                editingVault = null
                onToast(KeyfoldI18n.tr(context, "vault.updatedToast", "name" to updated.name))
            }
        )
    }

    deletingVault?.let { target ->
        DeleteVaultDialog(
            controller = controller,
            uiState = uiState,
            targetVault = target,
            onDismiss = { deletingVault = null },
            onDeleted = { deletedName ->
                deletingVault = null
                onToast(KeyfoldI18n.tr(context, "vault.deletedToast", "name" to deletedName))
            }
        )
    }
}
