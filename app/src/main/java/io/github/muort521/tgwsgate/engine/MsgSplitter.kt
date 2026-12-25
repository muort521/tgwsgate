package io.github.muort521.tgwsgate.engine

/**
 * Splits the upstream obfuscated2 stream into individual MTProto transport packets so
 * each can be sent as its own WebSocket frame (mirrors tg-ws-proxy `MsgSplitter`).
 *
 * `chunk` is the already re-encrypted bytes (what goes to the DC);
 * `plain` is the same chunk after client-decryption (used to inspect packet lengths).
 */
class MsgSplitter(protoTag: Int) {
    private val proto: Int = when (protoTag) {
        MtHandshake.PROTO_INTERMEDIATE -> PROTO_INTERMEDIATE
        MtHandshake.PROTO_PADDED_INTERMEDIATE -> PROTO_PADDED_INTERMEDIATE
        else -> PROTO_ABRIDGED
    }
    private var cipherBuf = EMPTY
    private var plainBuf = EMPTY
    private var disabled = false

    fun split(chunk: ByteArray, plain: ByteArray): List<ByteArray> {
        if (chunk.isEmpty()) return emptyList()
        if (disabled) return listOf(chunk)
        cipherBuf = concat(cipherBuf, chunk)
        plainBuf = concat(plainBuf, plain)

        val parts = ArrayList<ByteArray>()
        var offset = 0
        val bufLen = cipherBuf.size
        while (offset < bufLen) {
            val packetLen = nextPacketLen(offset, bufLen - offset)
            if (packetLen == null) break
            if (packetLen <= 0) {
                parts.add(cipherBuf.copyOfRange(offset, bufLen))
                offset = bufLen
                disabled = true
                break
            }
            parts.add(cipherBuf.copyOfRange(offset, offset + packetLen))
            offset += packetLen
        }
        if (offset > 0) {
            cipherBuf = cipherBuf.copyOfRange(offset, bufLen)
            plainBuf = plainBuf.copyOfRange(offset, plainBuf.size)
        }
        return parts
    }

    fun flush(): List<ByteArray> {
        if (cipherBuf.isEmpty()) return emptyList()
        val tail = cipherBuf
        cipherBuf = EMPTY
        plainBuf = EMPTY
        return listOf(tail)
    }

    private fun nextPacketLen(offset: Int, avail: Int): Int? {
        if (avail <= 0 || plainBuf.size <= offset) return null
        return when (proto) {
            PROTO_ABRIDGED -> nextAbridgedLen(offset, avail)
            PROTO_INTERMEDIATE, PROTO_PADDED_INTERMEDIATE -> nextIntermediateLen(offset, avail)
            else -> 0
        }
    }

    private fun nextAbridgedLen(offset: Int, avail: Int): Int? {
        val first = plainBuf[offset].toInt() and 0xFF
        val headerLen: Int
        val payloadLen: Int
        if (first == 0x7F || first == 0xFF) {
            if (avail < 4) return null
            payloadLen = ((plainBuf[offset + 1].toInt() and 0xFF) or
                ((plainBuf[offset + 2].toInt() and 0xFF) shl 8) or
                ((plainBuf[offset + 3].toInt() and 0xFF) shl 16)) * 4
            headerLen = 4
        } else {
            payloadLen = (first and 0x7F) * 4
            headerLen = 1
        }
        if (payloadLen == 0) return 0
        val packetLen = headerLen + payloadLen
        if (avail < packetLen) return null
        return packetLen
    }

    private fun nextIntermediateLen(offset: Int, avail: Int): Int? {
        if (avail < 4) return null
        val payloadLen = MtHandshake.le32(plainBuf, offset) and 0x7FFFFFFF
        if (payloadLen == 0) return 0
        val packetLen = 4 + payloadLen
        if (avail < packetLen) return null
        return packetLen
    }

    private fun concat(a: ByteArray, b: ByteArray): ByteArray {
        if (a.isEmpty()) return b.copyOf()
        if (b.isEmpty()) return a
        val out = ByteArray(a.size + b.size)
        System.arraycopy(a, 0, out, 0, a.size)
        System.arraycopy(b, 0, out, a.size, b.size)
        return out
    }

    companion object {
        private const val PROTO_ABRIDGED = 0
        private const val PROTO_INTERMEDIATE = 1
        private const val PROTO_PADDED_INTERMEDIATE = 2
        private val EMPTY = ByteArray(0)
    }
}
