package io.github.muort521.tgwsgate.engine

import java.io.InputStream

/** Reads exactly [buf].size bytes; returns false on EOF (or error is propagated). */
fun readFully(input: InputStream, buf: ByteArray, off: Int = 0, len: Int = buf.size): Boolean {
    var read = 0
    while (read < len) {
        val n = input.read(buf, off + read, len - read)
        if (n < 0) return false
        read += n
    }
    return true
}
