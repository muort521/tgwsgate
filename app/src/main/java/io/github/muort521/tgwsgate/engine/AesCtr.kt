package io.github.muort521.tgwsgate.engine

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * AES-256-CTR (big-endian 128-bit counter) built on AES/ECB/NoPadding.
 *
 * Implemented manually instead of `AES/CTR/NoPadding` so behavior is identical on
 * JVM and Android (no provider buffering quirks). Matches PyCryptodome `modes.CTR(iv)`
 * and Rust `ctr::Ctr64BE<Aes256>` for all realistic stream lengths.
 */
class AesCtr(key: ByteArray, iv: ByteArray) {
    private val ecb: Cipher = Cipher.getInstance("AES/ECB/NoPadding").apply {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
    }
    private val counter = iv.copyOf()
    private val inBuf = ByteArray(BATCH_BLOCKS * 16)
    private val outBuf = ByteArray(BATCH_BLOCKS * 16)
    private var ksPos = BATCH_BLOCKS * 16

    init {
        require(counter.size == 16) { "iv must be 16 bytes" }
    }

    fun process(data: ByteArray): ByteArray = process(data, 0, data.size)

    fun process(data: ByteArray, off: Int, len: Int): ByteArray {
        if (len <= 0) return EMPTY
        val out = ByteArray(len)
        var i = 0
        while (i < len) {
            if (ksPos >= BATCH_BLOCKS * 16) refill()
            val n = minOf(len - i, BATCH_BLOCKS * 16 - ksPos)
            for (j in 0 until n) {
                out[i + j] = (data[off + i + j].toInt() xor outBuf[ksPos + j].toInt()).toByte()
            }
            ksPos += n
            i += n
        }
        return out
    }

    /** Advances the keystream without producing output (used to skip the 64-byte init). */
    fun skip(n: Int) {
        if (n <= 0) return
        var remaining = n
        while (remaining > 0) {
            if (ksPos >= BATCH_BLOCKS * 16) refill()
            val n2 = minOf(remaining, BATCH_BLOCKS * 16 - ksPos)
            ksPos += n2
            remaining -= n2
        }
    }

    private fun refill() {
        for (b in 0 until BATCH_BLOCKS) {
            System.arraycopy(counter, 0, inBuf, b * 16, 16)
            incrementCounter()
        }
        ecb.doFinal(inBuf, 0, inBuf.size, outBuf, 0)
        ksPos = 0
    }

    private fun incrementCounter() {
        for (i in 15 downTo 0) {
            val v = (counter[i].toInt() and 0xFF) + 1
            counter[i] = (v and 0xFF).toByte()
            if (v <= 0xFF) break
        }
    }

    companion object {
        private const val BATCH_BLOCKS = 64
        private val EMPTY = ByteArray(0)
    }
}
