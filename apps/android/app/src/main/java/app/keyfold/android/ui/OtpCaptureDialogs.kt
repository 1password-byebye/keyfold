package app.keyfold.android.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.media.ImageReader
import android.media.projection.MediaProjectionConfig
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.view.Surface
import android.view.TextureView
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import app.keyfold.android.core.KeyfoldI18n
import app.keyfold.android.core.OtpAuthParser
import app.keyfold.android.core.OtpImportOutcome
import app.keyfold.android.core.ScreenQrCaptureCoordinator
import app.keyfold.android.core.ScreenQrCaptureService
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.ZxingQrDecoder

/**
 * Real Android Camera2 + ZXing offline QR scanner dialog (zero network calls, zero heavy ML downloads).
 */
@Composable
fun CameraQrScannerDialog(
    onDismiss: () -> Unit,
    onDetected: (OtpImportOutcome) -> Unit
) {
    val context = LocalContext.current
    val palette = LocalIndigo.current

    var hasCameraPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var statusText by remember { mutableStateOf(KeyfoldI18n.tr(context, "otp.cameraPrompt")) }
    var permissionRequested by remember { mutableStateOf(false) }

    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPerm = granted
        if (!granted) {
            statusText = KeyfoldI18n.tr(context, "otp.errCameraUnavailable")
        }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPerm && !permissionRequested) {
            permissionRequested = true
            permLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
        ) {
            if (hasCameraPerm) {
                Camera2QrPreviewSurface(
                    onDecodedQr = { rawQr ->
                        val parsed = OtpAuthParser.parse(rawQr)
                        if (parsed != null) {
                            onDetected(OtpImportOutcome(parsed, KeyfoldI18n.tr(context, "otp.srcCamera")))
                        } else {
                            statusText = KeyfoldI18n.tr(context, "otp.cameraNotTotp")
                        }
                    },
                    onError = { msg -> statusText = msg }
                )

                // Indigo 21 viewfinder frame
                Box(
                    modifier = Modifier
                        .size(250.dp)
                        .align(Alignment.Center)
                        .border(2.5.dp, Color.White.copy(alpha = 0.92f), RoundedCornerShape(22.dp))
                )
            } else {
                Column(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(28.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        kfTr("otp.cameraPermTitle"),
                        color = Color.White,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        kfTr("otp.cameraPermDesc"),
                        color = Color.White.copy(alpha = 0.78f),
                        fontSize = 13.5.sp
                    )
                    Surface(
                        onClick = { permLauncher.launch(Manifest.permission.CAMERA) },
                        shape = RoundedCornerShape(999.dp),
                        color = palette.action
                    ) {
                        Text(
                            kfTr("otp.cameraGrantBtn"),
                            color = Color.White,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 10.dp)
                        )
                    }
                }
            }

            // Top close bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 44.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    onClick = onDismiss,
                    shape = RoundedCornerShape(999.dp),
                    color = Color.Black.copy(alpha = 0.55f)
                ) {
                    Text(
                        kfTr("app.close"),
                        color = Color.White,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                    )
                }
                Text(
                    kfTr("otp.cameraTitle"),
                    color = Color.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(modifier = Modifier.size(56.dp))
            }

            // Bottom status pill
            Surface(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(horizontal = 24.dp, vertical = 42.dp),
                shape = RoundedCornerShape(999.dp),
                color = Color.Black.copy(alpha = 0.68f)
            ) {
                Text(
                    statusText,
                    color = Color.White,
                    fontSize = 13.5.sp,
                    modifier = Modifier.padding(horizontal = 18.dp, vertical = 10.dp)
                )
            }
        }
    }
}

@SuppressLint("MissingPermission")
@Composable
private fun Camera2QrPreviewSurface(
    onDecodedQr: (String) -> Unit,
    onError: (String) -> Unit
) {
    val context = LocalContext.current
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    var activeCloser by remember { mutableStateOf<(() -> Unit)?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            activeCloser?.invoke()
            activeCloser = null
        }
    }

    AndroidView(
        modifier = Modifier.fillMaxSize(),
        factory = { ctx ->
            val textureView = TextureView(ctx)
            val bgThread = HandlerThread("kf-cam2-qr").also { it.start() }
            val bgHandler = Handler(bgThread.looper)

            var cameraDevice: CameraDevice? = null
            var captureSession: CameraCaptureSession? = null
            var imageReader: ImageReader? = null
            var closed = false
            var lastDecodeMs = 0L

            fun closeCamera() {
                if (closed) return
                closed = true
                runCatching { captureSession?.close() }
                runCatching { cameraDevice?.close() }
                runCatching { imageReader?.close() }
                bgThread.quitSafely()
            }
            activeCloser = ::closeCamera

            fun startCamera(surfaceTexture: SurfaceTexture) {
                val manager = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
                if (manager == null) {
                    mainHandler.post { onError("当前设备无可用相机服务") }
                    return
                }
                val cameraId = runCatching {
                    manager.cameraIdList.firstOrNull { id ->
                        manager.getCameraCharacteristics(id)
                            .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
                    } ?: manager.cameraIdList.firstOrNull()
                }.getOrNull()

                if (cameraId == null) {
                    mainHandler.post { onError("未检测到后置摄像头") }
                    return
                }

                val previewW = 1280
                val previewH = 720
                surfaceTexture.setDefaultBufferSize(previewW, previewH)
                val previewSurface = Surface(surfaceTexture)
                val reader = ImageReader.newInstance(640, 480, ImageFormat.YUV_420_888, 2)
                imageReader = reader

                reader.setOnImageAvailableListener({ ir ->
                    val img = runCatching { ir.acquireLatestImage() }.getOrNull() ?: return@setOnImageAvailableListener
                    try {
                        val now = System.currentTimeMillis()
                        if (closed || now - lastDecodeMs < 240L) return@setOnImageAvailableListener
                        lastDecodeMs = now
                        val yPlane = img.planes[0]
                        val buf = yPlane.buffer
                        val rowStride = yPlane.rowStride
                        val w = img.width
                        val h = img.height
                        val luma = ByteArray(w * h)
                        if (rowStride == w) {
                            buf.get(luma, 0, w * h)
                        } else {
                            for (row in 0 until h) {
                                buf.position(row * rowStride)
                                buf.get(luma, row * w, w)
                            }
                        }
                        val qrText = ZxingQrDecoder.decodeQrFromYuvLuminance(luma, w, h)
                        if (!qrText.isNullOrBlank()) {
                            mainHandler.post { onDecodedQr(qrText) }
                        }
                    } finally {
                        img.close()
                    }
                }, bgHandler)

                runCatching {
                    manager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                        override fun onOpened(camera: CameraDevice) {
                            if (closed) {
                                camera.close()
                                return
                            }
                            cameraDevice = camera
                            val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                                addTarget(previewSurface)
                                addTarget(reader.surface)
                            }
                            @Suppress("DEPRECATION")
                            camera.createCaptureSession(
                                listOf(previewSurface, reader.surface),
                                object : CameraCaptureSession.StateCallback() {
                                    override fun onConfigured(session: CameraCaptureSession) {
                                        if (closed) return
                                        captureSession = session
                                        runCatching {
                                            session.setRepeatingRequest(req.build(), null, bgHandler)
                                        }
                                    }

                                    override fun onConfigureFailed(session: CameraCaptureSession) {
                                        mainHandler.post { onError("相机会话初始化失败") }
                                    }
                                },
                                bgHandler
                            )
                        }

                        override fun onDisconnected(camera: CameraDevice) {
                            closeCamera()
                        }

                        override fun onError(camera: CameraDevice, error: Int) {
                            mainHandler.post { onError("打开相机失败（错误码 $error）") }
                            closeCamera()
                        }
                    }, bgHandler)
                }.onFailure {
                    mainHandler.post { onError("无法开启相机：${it.message ?: "未知错误"}") }
                }
            }

            textureView.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, width: Int, height: Int) {
                    startCamera(st)
                }

                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, width: Int, height: Int) = Unit
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                    closeCamera()
                    return true
                }

                override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
            }
            textureView
        }
    )
}

/**
 * Android Screen / App Window QR Code Reader Dialog:
 * 1. Live single-window or full-screen MediaProjection capture (`ScreenQrCaptureService`,
 *    Android 14+ single-app window selector supported natively, zero screenshots saved to disk!).
 * 2. Zero-permission Screenshot / Image Picker (`PickVisualMedia`) for already-taken screenshots.
 */
@Composable
fun ScreenWindowQrCaptureDialog(
    controller: VaultController,
    onDismiss: () -> Unit,
    onDetected: (OtpImportOutcome) -> Unit
) {
    val context = LocalContext.current
    val palette = LocalIndigo.current

    var delayThreeSeconds by remember { mutableStateOf(false) }
    var isCapturing by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        ScreenQrCaptureCoordinator.setListener { result ->
            isCapturing = false
            result.onSuccess { outcome ->
                onDetected(outcome)
            }.onFailure { err ->
                isError = true
                statusMsg = err.message ?: KeyfoldI18n.tr(context, "otp.androidErrTimeout")
            }
        }
        onDispose {
            ScreenQrCaptureCoordinator.setListener(null)
        }
    }

    val projectionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val data = res.data
        if (res.resultCode == Activity.RESULT_OK && data != null) {
            isCapturing = true
            isError = false
            statusMsg = if (delayThreeSeconds) {
                KeyfoldI18n.tr(context, "otp.androidCapturingDelay")
            } else {
                KeyfoldI18n.tr(context, "otp.androidCapturingNow")
            }
            val delayMs = if (delayThreeSeconds) 3_000L else 500L
            val serviceIntent = ScreenQrCaptureService.createStartIntent(
                context = context,
                resultCode = res.resultCode,
                projectionData = data,
                delayMs = delayMs
            )
            controller.allowTransientSystemCapture(durationMs = 20_000L)
            ContextCompat.startForegroundService(context, serviceIntent)
        } else {
            isCapturing = false
            isError = true
            statusMsg = KeyfoldI18n.tr(context, "otp.androidErrNoAuth")
        }
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val parsed = runCatching {
            app.keyfold.android.core.ZxingQrDecoder.decodeOtpFromImageUri(context, uri)
        }.getOrNull()
        if (parsed != null) {
            onDetected(OtpImportOutcome(parsed, KeyfoldI18n.tr(context, "otp.srcScreenScreenshot")))
        } else {
            isError = true
            statusMsg = KeyfoldI18n.tr(context, "otp.errNoQrInImage")
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isCapturing) onDismiss() },
        title = { Text(kfTr("otp.screenSheetTitle"), fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    kfTr("otp.screenSheetSub"),
                    color = palette.sub,
                    fontSize = 13.sp
                )

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = palette.wash,
                    border = BorderStroke(0.75.dp, palette.line)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            kfTr("otp.androidLiveTitle"),
                            color = palette.brand,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                kfTr("otp.androidDelayToggle"),
                                color = palette.ink,
                                fontSize = 12.5.sp,
                                modifier = Modifier.weight(1f)
                            )
                            Switch(
                                checked = delayThreeSeconds,
                                onCheckedChange = { delayThreeSeconds = it },
                                enabled = !isCapturing
                            )
                        }
                        Surface(
                            onClick = {
                                if (isCapturing) return@Surface
                                val mpm = context.getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
                                if (mpm == null) {
                                    isError = true
                                    statusMsg = KeyfoldI18n.tr(context, "otp.androidErrNoAuth")
                                    return@Surface
                                }
                                controller.allowTransientSystemCapture(durationMs = 25_000L)
                                val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                                    mpm.createScreenCaptureIntent(MediaProjectionConfig.createConfigForUserChoice())
                                } else {
                                    mpm.createScreenCaptureIntent()
                                }
                                projectionLauncher.launch(intent)
                            },
                            shape = RoundedCornerShape(12.dp),
                            color = if (isCapturing) palette.muted else palette.action,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    KeyfoldIcons.ScreenRecord,
                                    contentDescription = null,
                                    tint = Color.White,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(
                                    if (isCapturing) kfTr("otp.androidCapturing") else kfTr("otp.androidStartCapture"),
                                    color = Color.White,
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }

                Surface(
                    onClick = {
                        if (isCapturing) return@Surface
                        controller.allowTransientSystemCapture(durationMs = 25_000L)
                        photoPickerLauncher.launch(
                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                        )
                    },
                    shape = RoundedCornerShape(14.dp),
                    color = palette.card,
                    border = BorderStroke(0.85.dp, palette.line),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        KeyfoldIconTile(KeyfoldIcons.Photo, size = 32.dp)
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(
                                kfTr("otp.androidPickPhotoTitle"),
                                color = palette.ink,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                kfTr("otp.androidPickPhotoSub"),
                                color = palette.sub,
                                fontSize = 12.sp
                            )
                        }
                    }
                }

                if (statusMsg != null) {
                    Text(
                        statusMsg!!,
                        color = if (isError) palette.danger else palette.brand,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, enabled = !isCapturing) {
                Text(kfTr("app.close"))
            }
        }
    )
}
