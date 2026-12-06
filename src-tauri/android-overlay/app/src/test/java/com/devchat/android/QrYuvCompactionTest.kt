package com.devchat.android

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import java.nio.ByteBuffer

class QrYuvCompactionTest {
    @Test
    fun compactYPlaneHandlesStridePaddingWithoutTrailingRowBytes() {
        val width = 4
        val height = 3
        val rowStride = 6 // 2 padding bytes per row, omitted on final row
        val yuv = ByteArray(rowStride * (height - 1) + width)
        // Row 0
        yuv[0] = 1; yuv[1] = 2; yuv[2] = 3; yuv[3] = 4; yuv[4] = 99; yuv[5] = 99
        // Row 1
        yuv[6] = 5; yuv[7] = 6; yuv[8] = 7; yuv[9] = 8; yuv[10] = 99; yuv[11] = 99
        // Row 2 (final row has no padding bytes!)
        yuv[12] = 9; yuv[13] = 10; yuv[14] = 11; yuv[15] = 12

        val compacted = QrScannerActivity.compactYPlane(
            buffer = ByteBuffer.wrap(yuv),
            width = width,
            height = height,
            rowStride = rowStride,
            pixelStride = 1,
        )

        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12), compacted)
    }
}
