package app.keyfold.android.ui

/** Only routes live here. Sensitive form state belongs to the visible page and is never saved. */
internal enum class SettingsPage(val titleKey: String) {
    GENERAL("settings.general"),
    AUTO_FILL("settings.fillKeys"),
    PREVIEW("ui.autofillPreview"),
    SYNC("win.navSyncCenter"),
    NEARBY("sync.lanTitle"),
    HUB("sync.hubTitle"),
    DEVICES("settings.devices"),
    SECURITY("win.securityTitle"),
    PROTECTION("settings.securityStatus"),
    KIT("settings.kit"),
    VAULTS("vault.manage"),
    MIGRATION("settings.migration")
}

internal data class SettingsNavigation(val path: List<SettingsPage> = emptyList()) {
    val page get() = path.lastOrNull()
    fun open(next: SettingsPage) = SettingsNavigation(path + next)
    fun back() = SettingsNavigation(path.dropLast(1))
}
