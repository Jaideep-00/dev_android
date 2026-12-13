package com.devchat.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import android.util.Size
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Dedicated camera QR scanner for DevChat room invitations (`devchat://join?...`).
 * Strictly returns the scanned string to the JS verification/confirmation dialog
 * and never auto-joins or opens embedded URLs.
 */
class QrScannerActivity : AppCompatActivity() {
    private lateinit var previewView: PreviewView
    private lateinit var statusText: TextView
    private lateinit var torchButton: Button
    private lateinit var settingsButton: Button
    private lateinit var cameraExecutor: ExecutorService
    private var requestId: String = ""
    private var cameraProvider: ProcessCameraProvider? = null
    private var camera: Camera? = null
    private var torchEnabled = false
    private val completed = AtomicBoolean(false)
    private val startingCamera = AtomicBoolean(false)
    private val frameCounter = AtomicInteger(0)

    private val fastQrReader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            ),
        )
    }

    private val thoroughQrReader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.ALSO_INVERTED to true,
            ),
        )
    }

    private val cameraPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) {
                settingsButton.visibility = View.GONE
                if (cameraProvider == null && !completed.get()) {
                    startCameraPreview()
                }
            } else {
                settingsButton.visibility = View.VISIBLE
                statusText.text =
                    "Camera permission was denied. Grant Camera permission in Android Settings to scan DevChat invite QR codes."
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        requestId = intent.getStringExtra(EXTRA_REQUEST_ID) ?: ""
        cameraExecutor = Executors.newSingleThreadExecutor()

        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    finishCancelled()
                }
            },
        )

        setContentView(buildContentView())

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            startCameraPreview()
        } else {
            statusText.text = "Requesting camera permission..."
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    override fun onResume() {
        super.onResume()
        if (!completed.get() &&
            cameraProvider == null &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            settingsButton.visibility = View.GONE
            startCameraPreview()
        }
    }

    private fun buildContentView(): View {
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0E1017"))
        }

        previewView = PreviewView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        }
        root.addView(previewView)

        val reticle = View(this).apply {
            val sizePx = dp(240)
            layoutParams = FrameLayout.LayoutParams(sizePx, sizePx, Gravity.CENTER)
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(20).toFloat()
                setColor(Color.TRANSPARENT)
                setStroke(dp(3), Color.parseColor("#5B6CFA"))
            }
        }
        root.addView(reticle)

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
            setBackgroundColor(Color.parseColor("#B30E1017"))
            setPadding(dp(16), dp(16), dp(16), dp(14))
        }

        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        val titleView = TextView(this).apply {
            text = "Scan DevChat Room QR"
            setTextColor(Color.parseColor("#F5F6FA"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        headerRow.addView(titleView)

        torchButton = Button(this).apply {
            text = "Torch"
            isAllCaps = false
            setTextColor(Color.parseColor("#F5F6FA"))
            setBackgroundColor(Color.parseColor("#23273A"))
            visibility = View.GONE
            setOnClickListener {
                val cam = camera ?: return@setOnClickListener
                if (cam.cameraInfo.hasFlashUnit()) {
                    torchEnabled = !torchEnabled
                    cam.cameraControl.enableTorch(torchEnabled)
                    text = if (torchEnabled) "Torch On" else "Torch"
                }
            }
        }
        headerRow.addView(torchButton)

        settingsButton = Button(this).apply {
            text = "Settings"
            isAllCaps = false
            setTextColor(Color.parseColor("#F5F6FA"))
            setBackgroundColor(Color.parseColor("#23273A"))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                marginStart = dp(8)
            }
            setOnClickListener {
                val appSettingsIntent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", packageName, null),
                )
                startActivity(appSettingsIntent)
            }
        }
        headerRow.addView(settingsButton)

        val cancelBtn = Button(this).apply {
            text = "Cancel"
            isAllCaps = false
            setTextColor(Color.parseColor("#F5F6FA"))
            setBackgroundColor(Color.parseColor("#2A2F42"))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                marginStart = dp(8)
            }
            setOnClickListener { finishCancelled() }
        }
        headerRow.addView(cancelBtn)
        topBar.addView(headerRow)

        statusText = TextView(this).apply {
            text = "Point camera at a DevChat room invitation QR code. You will review the host fingerprint before joining."
            setTextColor(Color.parseColor("#CBD5E1"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(8), 0, 0)
        }
        topBar.addView(statusText)
        root.addView(topBar)

        ViewCompat.setOnApplyWindowInsetsListener(topBar) { v, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(dp(16) + sys.left, dp(16) + sys.top, dp(16) + sys.right, dp(14))
            insets
        }

        return root
    }

    private fun startCameraPreview() {
        if (!startingCamera.compareAndSet(false, true)) return
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener(
            {
                try {
                    val provider = providerFuture.get()
                    if (completed.get() || isFinishing || isDestroyed) {
                        startingCamera.set(false)
                        return@addListener
                    }
                    cameraProvider = provider
                    val resolutionSelector = ResolutionSelector.Builder()
                        .setResolutionStrategy(
                            ResolutionStrategy(
                                Size(1280, 720),
                                ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                            ),
                        )
                        .build()
                    val preview = Preview.Builder()
                        .setResolutionSelector(resolutionSelector)
                        .build()
                        .also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                    val analyzer = ImageAnalysis.Builder()
                        .setResolutionSelector(resolutionSelector)
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                        .also { analysis ->
                            analysis.setAnalyzer(cameraExecutor) { image ->
                                decodeFrame(image)
                            }
                        }

                    provider.unbindAll()
                    val boundCamera = provider.bindToLifecycle(
                        this,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analyzer,
                    )
                    camera = boundCamera
                    runOnUiThread {
                        torchButton.visibility =
                            if (boundCamera.cameraInfo.hasFlashUnit()) View.VISIBLE else View.GONE
                        statusText.text =
                            "Align QR code inside frame. Invitations require explicit confirmation before joining."
                    }
                } catch (err: Exception) {
                    startingCamera.set(false)
                    finishError("Unable to open device camera: ${err.message ?: "unavailable"}")
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    private fun decodeFrame(image: ImageProxy) {
        if (completed.get()) {
            image.close()
            return
        }
        try {
            val yPlane = image.planes.firstOrNull()
            if (yPlane != null) {
                val buffer = yPlane.buffer.duplicate().apply { rewind() }
                val tightY = compactYPlane(
                    buffer = buffer,
                    width = image.width,
                    height = image.height,
                    rowStride = yPlane.rowStride,
                    pixelStride = yPlane.pixelStride,
                )

                val source = PlanarYUVLuminanceSource(
                    tightY,
                    image.width,
                    image.height,
                    0,
                    0,
                    image.width,
                    image.height,
                    false,
                )
                val frameIdx = frameCounter.incrementAndGet()
                var decodedText = ""
                try {
                    val fastBitmap = BinaryBitmap(HybridBinarizer(source))
                    decodedText = fastQrReader.decodeWithState(fastBitmap)?.text?.trim().orEmpty()
                } catch (_: NotFoundException) {
                    if (frameIdx % 3 == 0) {
                        try {
                            val altBitmap = BinaryBitmap(GlobalHistogramBinarizer(source))
                            decodedText = thoroughQrReader.decodeWithState(altBitmap)?.text?.trim().orEmpty()
                        } catch (_: NotFoundException) {
                            // Also run TRY_HARDER + Hybrid on dense high-version QRs
                            val denseBitmap = BinaryBitmap(HybridBinarizer(source))
                            decodedText = thoroughQrReader.decodeWithState(denseBitmap)?.text?.trim().orEmpty()
                        }
                    }
                }
                if (decodedText.isNotEmpty() && completed.compareAndSet(false, true)) {
                    runOnUiThread {
                        releaseCameraResources()
                        DevChatAndroidBridge.deliverQrResult(requestId, true, decodedText)
                        finish()
                    }
                }
            }
        } catch (_: NotFoundException) {
            // Frame contained no QR code
        } catch (_: Throwable) {
            // Ignore malformed single frame
        } finally {
            fastQrReader.reset()
            thoroughQrReader.reset()
            image.close()
        }
    }

    private fun releaseCameraResources() {
        startingCamera.set(false)
        try {
            cameraProvider?.unbindAll()
        } catch (_: Throwable) {
            // Ignore camera teardown races
        }
        camera = null
        cameraProvider = null
    }

    private fun finishCancelled() {
        if (completed.compareAndSet(false, true)) {
            releaseCameraResources()
            DevChatAndroidBridge.deliverQrResult(requestId, true, "")
        }
        finish()
    }

    private fun finishError(message: String) {
        if (completed.compareAndSet(false, true)) {
            releaseCameraResources()
            DevChatAndroidBridge.deliverQrResult(requestId, false, message)
        }
        finish()
    }

    override fun onDestroy() {
        if (completed.compareAndSet(false, true)) {
            DevChatAndroidBridge.deliverQrResult(requestId, true, "")
        }
        releaseCameraResources()
        cameraExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()
    }

    companion object {
        const val EXTRA_REQUEST_ID = "devchat_qr_request_id"

        /**
         * Compacts an Android CameraX Y-plane buffer (which may have row padding where the final row
         * omits trailing padding bytes, or non-unit pixelStride) into a tight `width * height` array
         * compatible with ZXing `PlanarYUVLuminanceSource`.
         */
        internal fun compactYPlane(
            buffer: java.nio.ByteBuffer,
            width: Int,
            height: Int,
            rowStride: Int,
            pixelStride: Int,
        ): ByteArray {
            require(width > 0 && height > 0) { "Invalid image dimensions: ${width}x$height" }
            val out = ByteArray(width * height)
            val dup = buffer.duplicate()
            val startPos = dup.position()
            val limit = dup.limit()

            if (pixelStride == 1 && rowStride == width && dup.remaining() >= out.size) {
                dup.get(out)
                return out
            }

            if (pixelStride == 1) {
                for (row in 0 until height) {
                    val rowStart = startPos + row * rowStride
                    if (rowStart >= limit) break
                    val avail = (limit - rowStart).coerceAtMost(width)
                    dup.position(rowStart)
                    dup.get(out, row * width, avail)
                }
                return out
            }

            for (row in 0 until height) {
                val rowStart = startPos + row * rowStride
                for (col in 0 until width) {
                    val idx = rowStart + col * pixelStride
                    if (idx >= limit) break
                    out[row * width + col] = dup.get(idx)
                }
            }
            return out
        }
    }
}
