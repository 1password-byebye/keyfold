package app.keyfold.android.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.keyfold.android.core.EmergencyKitDocumentPayload
import app.keyfold.android.core.EmergencyKitExporter
import app.keyfold.android.core.KeyfoldI18n

/**
 * Reusable action bar for saving the Emergency Kit PDF via Android Storage Access Framework
 * or copying the 14-group key securely to the sensitive ephemeral clipboard (45s TTL).
 */
@Composable
fun EmergencyKitExportActionsBar(
    payload: EmergencyKitDocumentPayload,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    var didSavePdf by remember { mutableStateOf(false) }

    val createDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            val stream = context.contentResolver.openOutputStream(uri)
                ?: error("Cannot open output stream")
            stream.use { out ->
                EmergencyKitExporter.writePdf(context, payload, out)
            }
            didSavePdf = true
            onFeedback(KeyfoldI18n.tr(context, "kit.pdfSavedToast"))
        }.onFailure { err ->
            onFeedback(err.message ?: "PDF export failed")
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            IndigoSecondaryButton(
                text = kfTr("kit.savePdf"),
                modifier = Modifier.weight(1f)
            ) {
                createDocLauncher.launch(EmergencyKitExporter.suggestedFilename(payload.profileName))
            }
            IndigoSecondaryButton(
                text = kfTr("kit.copySecret"),
                modifier = Modifier.weight(1f)
            ) {
                val label = KeyfoldI18n.tr(context, "kit.fieldSecretKey")
                SecureClipboardHelper.copySensitive(context, label, payload.emergencyKitString)
                onFeedback(KeyfoldI18n.tr(context, "app.copiedEphemeral", "label" to label, "seconds" to 45))
            }
        }

        if (didSavePdf) {
            DesignCallout(
                title = kfTr("kit.pdfSavedToast"),
                body = kfTr("kit.pdfSavedWarn"),
                tone = CalloutTone.PENDING
            )
        }
    }
}
