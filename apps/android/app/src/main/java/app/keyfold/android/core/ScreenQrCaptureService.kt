package app.keyfold.android.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.view.WindowManager

/**
 * In-memory coordinator delivering single-shot MediaProjection QR results straight back
 * to the active Compose UI without writing any pixels or secrets to disk.
 */
object ScreenQrCaptureCoordinator {
    @Volatile
    private var listener: ((Result<OtpImportOutcome>) -> Unit)? = null

    fun setListener(cb: ((Result<OtpImportOutcome>) -> Unit)?) {
        listener = cb
    }

    internal fun deliver(result: Result<OtpImportOutcome>) {
        val cb = listener
        listener = null
        Handler(Looper.getMainLooper()).post {
            cb?.invoke(result)
        }
    }
}

/**
 * Dedicated Android Foreground Service (`mediaProjection`) for single-shot offline QR code
 * capture from another app window or the screen.
 *
 * Security invariants:
 * - Captures into RAM (`ImageReader`), decodes via ZXing immediately, recycles `Bitmap`,
 *   and tears down `VirtualDisplay` + `MediaProjection` + foreground service immediately.
 * - Zero screenshots or decoded pixels are ever written to disk.
 */
class ScreenQrCaptureService : Service() {
    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var workerThread: HandlerThread? = null
    private var workerHandler: Handler? = null
    private var finished = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundSafely()

        val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, 0)
        val projectionData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(EXTRA_PROJECTION_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(EXTRA_PROJECTION_DATA)
        }
        val initialDelayMs = intent.getLongExtra(EXTRA_DELAY_MS, 400L).coerceIn(200L, 6000L)

        if (resultCode == 0 || projectionData == null) {
            finishWith(Result.failure(IllegalStateException(KeyfoldI18n.tr(this, "otp.androidErrNoAuth"))))
            return START_NOT_STICKY
        }

        val mgr = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? MediaProjectionManager
        val projection = runCatching { mgr?.getMediaProjection(resultCode, projectionData) }.getOrNull()
        if (projection == null) {
            finishWith(Result.failure(IllegalStateException(KeyfoldI18n.tr(this, "otp.androidErrNoAuth"))))
            return START_NOT_STICKY
        }

        mediaProjection = projection
        val thread = HandlerThread("kf-screen-qr").also { it.start() }
        workerThread = thread
        val handler = Handler(thread.looper)
        workerHandler = handler

        projection.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                finishWith(Result.failure(IllegalStateException(KeyfoldI18n.tr(this@ScreenQrCaptureService, "otp.errCancelled"))))
            }
        }, handler)

        val (width, height, density) = resolveCaptureMetrics()
        val reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2)
        imageReader = reader

        virtualDisplay = runCatching {
            projection.createVirtualDisplay(
                "KeyfoldScreenQr",
                width,
                height,
                density,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.surface,
                null,
                handler
            )
        }.getOrNull()

        if (virtualDisplay == null) {
            finishWith(Result.failure(IllegalStateException(KeyfoldI18n.tr(this, "otp.androidErrTimeout"))))
            return START_NOT_STICKY
        }

        val deadline = System.currentTimeMillis() + initialDelayMs + 7_500L
        val pollTask = object : Runnable {
            override fun run() {
                if (finished) return
                val img = runCatching { reader.acquireLatestImage() }.getOrNull()
                if (img != null) {
                    val parsed = try {
                        val plane = img.planes[0]
                        val buf = plane.buffer
                        val pixelStride = plane.pixelStride
                        val rowStride = plane.rowStride
                        val rowPadding = rowStride - pixelStride * width
                        val bmpWidth = width + (rowPadding / pixelStride.coerceAtLeast(1))
                        val rawBmp = Bitmap.createBitmap(bmpWidth, height, Bitmap.Config.ARGB_8888)
                        try {
                            rawBmp.copyPixelsFromBuffer(buf)
                            val cropped = if (bmpWidth != width) {
                                Bitmap.createBitmap(rawBmp, 0, 0, width, height)
                            } else {
                                rawBmp
                            }
                            try {
                                ZxingQrDecoder.decodeOtpFromBitmap(cropped)
                            } finally {
                                if (cropped !== rawBmp) cropped.recycle()
                            }
                        } finally {
                            rawBmp.recycle()
                        }
                    } finally {
                        img.close()
                    }

                    if (parsed != null) {
                        finishWith(Result.success(OtpImportOutcome(parsed, KeyfoldI18n.tr(this@ScreenQrCaptureService, "otp.srcScreenWindow"))))
                        return
                    }
                }

                if (System.currentTimeMillis() >= deadline) {
                    finishWith(Result.failure(IllegalStateException(KeyfoldI18n.tr(this@ScreenQrCaptureService, "otp.androidErrTimeout"))))
                } else {
                    handler.postDelayed(this, 350L)
                }
            }
        }
        handler.postDelayed(pollTask, initialDelayMs)

        return START_NOT_STICKY
    }

    private fun resolveCaptureMetrics(): Triple<Int, Int, Int> {
        val wm = getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        val density = resources.displayMetrics.densityDpi.coerceAtLeast(160)
        val (rawW, rawH) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wm != null) {
            val b = wm.maximumWindowMetrics.bounds
            b.width() to b.height()
        } else {
            val dm = DisplayMetrics()
            @Suppress("DEPRECATION")
            wm?.defaultDisplay?.getRealMetrics(dm)
            dm.widthPixels.coerceAtLeast(720) to dm.heightPixels.coerceAtLeast(1280)
        }
        val maxSide = 1280
        val scale = if (maxOf(rawW, rawH) > maxSide) maxSide.toFloat() / maxOf(rawW, rawH) else 1f
        return Triple(
            (rawW * scale).toInt().coerceAtLeast(320),
            (rawH * scale).toInt().coerceAtLeast(320),
            density
        )
    }

    private fun startForegroundSafely() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            KeyfoldI18n.tr(this, "perm.android.screenQrChannel"),
            NotificationManager.IMPORTANCE_LOW
        )
        nm.createNotificationChannel(channel)

        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(KeyfoldI18n.tr(this, "perm.android.screenQrTitle"))
            .setContentText(KeyfoldI18n.tr(this, "perm.android.screenQrBody"))
            .setSmallIcon(android.R.drawable.ic_menu_camera)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun finishWith(result: Result<OtpImportOutcome>) {
        if (finished) return
        finished = true
        cleanup()
        ScreenQrCaptureCoordinator.deliver(result)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun cleanup() {
        runCatching { virtualDisplay?.release() }
        virtualDisplay = null
        runCatching { imageReader?.close() }
        imageReader = null
        runCatching { mediaProjection?.stop() }
        mediaProjection = null
        workerHandler?.removeCallbacksAndMessages(null)
        workerThread?.quitSafely()
        workerThread = null
        workerHandler = null
    }

    override fun onDestroy() {
        cleanup()
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL_ID = "keyfold_screen_qr_capture"
        private const val NOTIFICATION_ID = 9042
        const val EXTRA_RESULT_CODE = "kf_mp_result_code"
        const val EXTRA_PROJECTION_DATA = "kf_mp_data"
        const val EXTRA_DELAY_MS = "kf_mp_delay_ms"

        fun createStartIntent(
            context: Context,
            resultCode: Int,
            projectionData: Intent,
            delayMs: Long
        ): Intent = Intent(context, ScreenQrCaptureService::class.java).apply {
            putExtra(EXTRA_RESULT_CODE, resultCode)
            putExtra(EXTRA_PROJECTION_DATA, projectionData)
            putExtra(EXTRA_DELAY_MS, delayMs)
        }
    }
}
