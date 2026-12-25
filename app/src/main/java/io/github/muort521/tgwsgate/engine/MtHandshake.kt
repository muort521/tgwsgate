package io.github.muort521.tgwsgate.engine

import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.abs

data class ParsedHandshake(val dc: Int, val isMedia: Boolean, val protoTag: Int)

/**
 * MTProxy ("obfuscated2" + 16-byte secret) handshake helpers, ported from
 * tg-ws-proxy (proxy/utils.py + proxy/tg_ws_proxy.py).
 */
object MtHandshake {
    const val SKIP_LEN = 8
    const val PREKEY_LEN = 32
    const val IV_LEN = 16
    const val PROTO_TAG_POS = 56
    const val DC_IDX_POS = 60

    val PROTO_ABRIDGED: Int = 0xEFEFEFEF.toInt()
    val PROTO_INTERMEDIATE: Int = 0xEEEEEEEE.toInt()
    val PROTO_PADDED_INTERMEDIATE: Int = 0xDDDDDDDD.toInt()

    private const val RESERVED_FIRST_BYTE = 0xEF
    private val RESERVED_STARTS: Array<ByteArray> = arrayOf(
        ascii("HEAD"), ascii("POST"), ascii("GET "), ascii("OPTI"),
        byteArrayOf(0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte()),
        byteArrayOf(0xDD.toByte(), 0xDD.toByte(), 0xDD.toByte(), 0xDD.toByte()),
        byteArrayOf(0x16, 0x03, 0x01, 0x02)
    )

    private val random = SecureRandom()

    private fun ascii(s: String): ByteArray = s.toByteArray(Charsets.US_ASCII)

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    fun le16Signed(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)).toShort().toInt()

    fun isValidProtoTag(tag: Int): Boolean =
        tag == PROTO_ABRIDGED || tag == PROTO_INTERMEDIATE || tag == PROTO_PADDED_INTERMEDIATE

    /**
     * Validates the client's 64-byte MTProxy init and extracts DC id + protocol tag.
     * Returns null if the secret is wrong or the proto tag is invalid.
     */
    fun tryParse(handshake: ByteArray, secret: ByteArray): ParsedHandshake? {
        if (handshake.size != 64 || secret.isEmpty()) return null
        val prekey = handshake.copyOfRange(SKIP_LEN, SKIP_LEN + PREKEY_LEN)
        val iv = handshake.copyOfRange(SKIP_LEN + PREKEY_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN)
        val decKey = sha256(prekey, secret)
        val decrypted = AesCtr(decKey, iv).process(handshake)
        val protoTag = le32(decrypted, PROTO_TAG_POS)
        if (!isValidProtoTag(protoTag)) return null
        val dcRaw = le16Signed(decrypted, DC_IDX_POS)
        val dc = abs(dcRaw)
        if (dc == 0) return null
        return ParsedHandshake(dc, dcRaw < 0, protoTag)
    }

    /**
     * Builds a fresh 64-byte obfuscated2 init for the upstream (Telegram DC) side.
     * `tail_plain` = protoTag (LE) + dcIdx (signed int16 LE) + 2 random bytes, XORed
     * with the AES-CTR keystream tail so that decrypting this header yields it.
     */
    fun generateRelayInit(protoTag: Int, dcIdx: Int): ByteArray {
        val rnd = ByteArray(64)
        while (true) {
            random.nextBytes(rnd)
            if ((rnd[0].toInt() and 0xFF) == RESERVED_FIRST_BYTE) continue
            var reserved = false
            for (rs in RESERVED_STARTS) {
                if (rnd[0] == rs[0] && rnd[1] == rs[1] && rnd[2] == rs[2] && rnd[3] == rs[3]) {
                    reserved = true
                    break
                }
            }
            if (reserved) continue
            if (rnd[4].toInt() == 0 && rnd[5].toInt() == 0 && rnd[6].toInt() == 0 && rnd[7].toInt() == 0) continue
            break
        }
        val encKey = rnd.copyOfRange(SKIP_LEN, SKIP_LEN + PREKEY_LEN)
        val encIv = rnd.copyOfRange(SKIP_LEN + PREKEY_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN)
        val enc = AesCtr(encKey, encIv)
        val encryptedFull = enc.process(rnd)
        val keystreamTail = ByteArray(8) { i -> (encryptedFull[56 + i].toInt() xor rnd[56 + i].toInt()).toByte() }

        val tailPlain = ByteArray(8)
        tailPlain[0] = (protoTag and 0xFF).toByte()
        tailPlain[1] = ((protoTag ushr 8) and 0xFF).toByte()
        tailPlain[2] = ((protoTag ushr 16) and 0xFF).toByte()
        tailPlain[3] = ((protoTag ushr 24) and 0xFF).toByte()
        tailPlain[4] = (dcIdx and 0xFF).toByte()
        tailPlain[5] = ((dcIdx ushr 8) and 0xFF).toByte()
        val r2 = ByteArray(2)
        random.nextBytes(r2)
        tailPlain[6] = r2[0]
        tailPlain[7] = r2[1]

        val result = rnd.copyOf()
        for (i in 0 until 8) {
            result[56 + i] = (tailPlain[i].toInt() xor keystreamTail[i].toInt()).toByte()
        }
        return result
    }

    fun isHttpTransport(data: ByteArray): Boolean {
        if (data.size < 4) return false
        fun startsWith(s: String): Boolean {
            if (data.size < s.length) return false
            for (i in s.indices) if (data[i] != s[i].code.toByte()) return false
            return true
        }
        return startsWith("POST") || startsWith("GET ") || startsWith("HEAD") || startsWith("OPTI")
    }
}
