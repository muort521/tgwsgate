package io.github.muort521.tgwsgate.engine

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Minimal blocking WebSocket client (RFC 6455) sufficient for Telegram `/apiws`:
 * masked binary frames, ping/pong, close and fragmented messages.
 */
class WsConnection(
    private val socket: Socket,
    private val input: BufferedInputStream,
    private val output: OutputStream
) {
    private val writeLock = Any()
    private val random = SecureRandom()

    fun sendBinary(data: ByteArray) = sendFrame(OP_BINARY, data, 0, data.size)

    fun sendPing() = sendFrame(OP_PING, EMPTY, 0, 0)

    fun sendClose() {
        try {
            sendFrame(OP_CLOSE, EMPTY, 0, 0)
        } catch (_: Throwable) {
        }
    }

    private fun sendPong(payload: ByteArray) = sendFrame(OP_PONG, payload, 0, payload.size)

    private fun sendFrame(opcode: Int, data: ByteArray, off: Int, len: Int) {
        synchronized(writeLock) {
            val header = ByteArrayOutputStream(14)
            header.write(0x80 or (opcode and 0x0F))
            when {
                len < 126 -> header.write(0x80 or len)
                len <= 0xFFFF -> {
                    header.write(0x80 or 126)
                    header.write((len ushr 8) and 0xFF)
                    header.write(len and 0xFF)
                }
                else -> {
                    header.write(0x80 or 127)
                    val l = len.toLong()
                    for (i in 7 downTo 0) header.write(((l ushr (8 * i)) and 0xFF).toInt())
                }
            }
            val mask = ByteArray(4)
            random.nextBytes(mask)
            header.write(mask)
            output.write(header.toByteArray())
            if (len > 0) {
                val chunk = ByteArray(minOf(len, 16 * 1024))
                var remaining = len
                var pos = off
                var maskOffset = 0
                while (remaining > 0) {
                    val n = minOf(remaining, chunk.size)
                    for (i in 0 until n) {
                        chunk[i] = (data[pos + i].toInt() xor mask[(maskOffset + i) and 3].toInt()).toByte()
                    }
                    output.write(chunk, 0, n)
                    pos += n
                    remaining -= n
                    maskOffset = (maskOffset + n) and 3
                }
            }
            output.flush()
        }
    }

    /** Reads one complete data message (binary or text). Returns null on close/EOF. */
    fun readMessage(): ByteArray? {
        var frag: ByteArrayOutputStream? = null
        while (true) {
            val h = ByteArray(2)
            if (!readFully(input, h)) return null
            val b0 = h[0].toInt() and 0xFF
            val b1 = h[1].toInt() and 0xFF
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            var len = (b1 and 0x7F).toLong()
            if (len == 126L) {
                val e = ByteArray(2)
                if (!readFully(input, e)) return null
                len = (((e[0].toInt() and 0xFF) shl 8) or (e[1].toInt() and 0xFF)).toLong()
            } else if (len == 127L) {
                val e = ByteArray(8)
                if (!readFully(input, e)) return null
                len = 0
                for (b in e) len = (len shl 8) or (b.toLong() and 0xFF)
            }
            if (len < 0 || len > MAX_MESSAGE_LEN) return null
            val maskKey = if (masked) {
                val m = ByteArray(4)
                if (!readFully(input, m)) return null
                m
            } else null
            val payload = ByteArray(len.toInt())
            if (payload.isNotEmpty() && !readFully(input, payload)) return null
            if (maskKey != null) {
                for (i in payload.indices) {
                    payload[i] = (payload[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                }
            }
            when (opcode) {
                OP_CLOSE -> return null
                OP_PING -> {
                    try {
                        sendPong(payload)
                    } catch (_: Throwable) {
                        return null
                    }
                }
                OP_PONG -> {
                }
                OP_TEXT, OP_BINARY -> {
                    if (fin) {
                        if (frag == null) return payload
                        frag.write(payload)
                        return frag.toByteArray()
                    } else {
                        frag = ByteArrayOutputStream()
                        frag.write(payload)
                    }
                }
                OP_CONT -> {
                    val f = frag ?: continue
                    f.write(payload)
                    if (fin) return f.toByteArray()
                }
                else -> {
                }
            }
        }
    }

    fun closeQuietly() {
        sendClose()
        try {
            socket.close()
        } catch (_: Throwable) {
        }
    }

    companion object {
        private const val OP_CONT = 0x0
        private const val OP_TEXT = 0x1
        private const val OP_BINARY = 0x2
        private const val OP_CLOSE = 0x8
        private const val OP_PING = 0x9
        private const val OP_PONG = 0xA
        private const val MAX_MESSAGE_LEN = 32L * 1024 * 1024
        private val EMPTY = ByteArray(0)
    }
}

/** WebSocket upgrade was rejected with a non-101 HTTP status (e.g. 429 Too Many Requests). */
class WsHandshakeException(
    val statusCode: Int,
    val statusLine: String,
    val retryAfterSec: Int = 0
) : IOException("ws upgrade rejected: $statusLine")

object WsDialer {
    /**
     * Connects to `wss://host:port/path`. [dialIp] optionally overrides the dialed IP
     * while keeping `host` for SNI/Host header/certificate verification (used for
     * direct `kws*.web.telegram.org` against a DC IP).
     */
    fun dial(
        host: String,
        port: Int,
        path: String,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        dialIp: String? = null
    ): WsConnection {
        val raw = Socket()
        try {
            raw.tcpNoDelay = true
            val target = if (!dialIp.isNullOrEmpty()) InetAddress.getByName(dialIp) else InetAddress.getByName(host)
            raw.connect(InetSocketAddress(target, port), connectTimeoutMs)
            raw.soTimeout = readTimeoutMs

            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(raw, host, port, true) as SSLSocket
            ssl.useClientMode = true
            ssl.soTimeout = readTimeoutMs
            val params = ssl.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            ssl.sslParameters = params
            ssl.startHandshake()

            val input = BufferedInputStream(ssl.inputStream, 32 * 1024)
            val output = ssl.outputStream

            val keyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val keyB64 = Base64.getEncoder().encodeToString(keyBytes)
            val request = "GET $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: $keyB64\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "Sec-WebSocket-Protocol: binary\r\n\r\n"
            output.write(request.toByteArray(Charsets.US_ASCII))
            output.flush()

            val statusLine = readHttpLine(input) ?: throw IOException("ws: no response")
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            val headers = HashMap<String, String>()
            while (true) {
                val line = readHttpLine(input) ?: break
                if (line.isEmpty()) break
                val idx = line.indexOf(':')
                if (idx > 0) {
                    headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
                }
            }
            if (statusCode != 101) {
                val retryAfter = headers["retry-after"]?.toIntOrNull() ?: 0
                throw WsHandshakeException(statusCode, statusLine, retryAfter)
            }
            ssl.soTimeout = 0
            return WsConnection(ssl, input, output)
        } catch (t: Throwable) {
            try {
                raw.close()
            } catch (_: Throwable) {
            }
            throw t
        }
    }

    private fun readHttpLine(input: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = try {
                input.read()
            } catch (_: Throwable) {
                -1
            }
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') sb.setLength(sb.length - 1)
                return sb.toString()
            }
            sb.append(b.toChar())
            if (sb.length > 8192) throw IOException("ws: header line too long")
        }
    }
}
