package app.keyfold.android

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import app.keyfold.android.core.AndroidKeystoreSecretStore
import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.VaultController
import app.keyfold.android.ui.KeyfoldAndroidApp
import java.io.File

/**
 * Keyfold Android entry point.
 *
 * Security invariants:
 * - Applies `FLAG_SECURE` to prevent OS task-switcher screenshots and screen capture of secrets.
 * - Immediately wipes in-memory `VaultRootKey`, decrypted items, and activates privacy shield on `onStop()`.
 * - Uses hardware-backed `AndroidKeystoreSecretStore` + zero-plaintext private internal storage (`allowBackup=false`).
 */
class MainActivity : ComponentActivity() {
    private lateinit var controller: VaultController
    @Volatile
    private var deviceAuthInFlight: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()

        val vaultRoot = File(filesDir, "Keyfold")
        controller = VaultController(
            secretStore = AndroidKeystoreSecretStore(applicationContext),
            storage = EncryptedVaultStorage(vaultRoot),
            appContext = applicationContext
        )

        setContent {
            KeyfoldAndroidApp(
                controller = controller,
                onDeviceAuthInFlightChange = { deviceAuthInFlight = it }
            )
        }
    }

    override fun onResume() {
        super.onResume()
        controller.onForegroundResumeFromTransientCapture()
    }

    override fun onStop() {
        super.onStop()
        if (controller.consumeTransientSystemCaptureLockBypass()) {
            return
        }
        if (deviceAuthInFlight && !controller.uiState.value.isUnlocked) {
            return
        }
        controller.setPrivacyShield(true)
        controller.lockCurrentSession()
    }

    override fun onDestroy() {
        controller.pairingLocator.stopBrowsing()
        controller.stopLANServer()
        controller.lockCurrentSession()
        super.onDestroy()
    }
}
