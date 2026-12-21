package app.keyfold.android

import app.keyfold.android.ui.AppTab
import app.keyfold.android.ui.SettingsNavigation
import app.keyfold.android.ui.SettingsPage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SettingsNavigationTest {
    @Test fun settingsIsLastAndSyncCanReturnToEitherEntry() {
        assertEquals(listOf(AppTab.VAULT, AppTab.AUTOFILL, AppTab.SETTINGS), AppTab.entries)
        val root = SettingsNavigation()
        assertNull(root.open(SettingsPage.SYNC).back().page)
        val security = root.open(SettingsPage.SECURITY)
        val sync = security.open(SettingsPage.SYNC)
        assertEquals(sync, sync.open(SettingsPage.DEVICES).back())
        assertEquals(security, sync.back())
        assertNull(security.back().page)
    }
}
