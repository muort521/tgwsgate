package io.github.muort521.tgwsgate.engine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

class EngineTest {

    /** Builds the 64-byte MTProxy init exactly like a Telegram client would. */
    private fun buildClientInit(secret: ByteArray, dcIdx: Int, protoTag: Int): ByteArray {
        val rnd = ByteArray(64).also { SecureRandom().nextBytes(it) }
        val prekey = rnd.copyOfRange(8, 40)
        val iv = rnd.copyOfRange(40, 56)
        val encKey = MtHandshake.sha256(prekey, secret)
        val ks = AesCtr(encKey, iv).process(rnd) // rnd XOR keystream
        val tail = ByteArray(8)
        tail[0] = (protoTag and 0xFF).toByte()
        tail[1] = ((protoTag ushr 8) and 0xFF).toByte()
        tail[2] = ((protoTag ushr 16) and 0xFF).toByte()
        tail[3] = ((protoTag ushr 24) and 0xFF).toByte()
        tail[4] = (dcIdx and 0xFF).toByte()
        tail[5] = ((dcIdx shr 8) and 0xFF).toByte()
        tail[6] = 0x11
        tail[7] = 0x22
        val out = rnd.copyOf()
        for (i in 0 until 8) {
            val ksTail = (ks[56 + i].toInt() xor rnd[56 + i].toInt()).toByte()
            out[56 + i] = (tail[i].toInt() xor ksTail.toInt()).toByte()
        }
        return out
    }

    @Test
    fun aesCtrMatchesJceCtr() {
        val rnd = SecureRandom()
        repeat(20) {
            val key = ByteArray(32).also { rnd.nextBytes(it) }
            val iv = ByteArray(16).also { rnd.nextBytes(it) }
            val data = ByteArray(rnd.nextInt(5000)).also { rnd.nextBytes(it) }
            val skip = 64
            val jce = Cipher.getInstance("AES/CTR/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            }
            jce.update(ByteArray(skip))
            val expected = jce.update(data) ?: ByteArray(0)
            val ours = AesCtr(key, iv)
            ours.skip(skip)
            assertArrayEquals(expected, ours.process(data))
        }
    }

    @Test
    fun handshakeParseAndRelayCryptoRoundTrip() {
        val secret = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val proto = MtHandshake.PROTO_INTERMEDIATE
        val dcIdx = -2 // media DC2
        val init = buildClientInit(secret, dcIdx, proto)

        val parsed = MtHandshake.tryParse(init, secret)
        assertNotNull(parsed)
        assertEquals(2, parsed!!.dc)
        assertTrue(parsed.isMedia)
        assertEquals(proto, parsed.protoTag)

        assertNull(MtHandshake.tryParse(init, ByteArray(16) { 0x42 }))

        val relayInit = MtHandshake.generateRelayInit(proto, dcIdx)

        // Simulate the upstream (Telegram DC) parsing our relay_init as a standard obfuscated2 init.
        val dcStreamEnc = AesCtr(relayInit.copyOfRange(8, 40), relayInit.copyOfRange(40, 56))
        val dcDecodedHeader = dcStreamEnc.process(relayInit) // consumes first 64 keystream bytes
        assertEquals(proto, MtHandshake.le32(dcDecodedHeader, 56))
        assertEquals(-2, MtHandshake.le16Signed(dcDecodedHeader, 60))

        val crypto = CryptoContext(init, secret, relayInit)

        // client -> DC
        val clientEnc = AesCtr(MtHandshake.sha256(init.copyOfRange(8, 40), secret), init.copyOfRange(40, 56))
        clientEnc.skip(64)
        val msg = ByteArray(1000).also { SecureRandom().nextBytes(it) }
        val wireClient = clientEnc.process(msg)
        val plain = crypto.cltDec.process(wireClient)
        assertArrayEquals(msg, plain)
        val wireDc = crypto.tgEnc.process(plain)
        val dcPlain = dcStreamEnc.process(wireDc)
        assertArrayEquals(msg, dcPlain)

        // DC -> client
        val revRelay = relayInit.copyOfRange(8, 56).reversedArray()
        val dcReplyEnc = AesCtr(revRelay.copyOfRange(0, 32), revRelay.copyOfRange(32, 48))
        val reply = ByteArray(777).also { SecureRandom().nextBytes(it) }
        val wireReply = dcReplyEnc.process(reply)
        val plainReply = crypto.tgDec.process(wireReply)
        assertArrayEquals(reply, plainReply)
        val toClient = crypto.cltEnc.process(plainReply)
        val revInit = init.copyOfRange(8, 56).reversedArray()
        val clientDec = AesCtr(MtHandshake.sha256(revInit.copyOfRange(0, 32), secret), revInit.copyOfRange(32, 48))
        assertArrayEquals(reply, clientDec.process(toClient))
    }

    private fun intermediatePacket(payload: ByteArray): ByteArray {
        val out = ByteArray(4 + payload.size)
        val len = payload.size
        out[0] = (len and 0xFF).toByte()
        out[1] = ((len ushr 8) and 0xFF).toByte()
        out[2] = ((len ushr 16) and 0xFF).toByte()
        out[3] = ((len ushr 24) and 0xFF).toByte()
        System.arraycopy(payload, 0, out, 4, payload.size)
        return out
    }

    @Test
    fun msgSplitterIntermediateStream() {
        val p1 = intermediatePacket(ByteArray(300) { 1 })
        val p2 = intermediatePacket(ByteArray(8) { 2 })
        val stream = p1 + p2
        val splitter = MsgSplitter(MtHandshake.PROTO_INTERMEDIATE)
        val out = ArrayList<ByteArray>()
        val rnd = SecureRandom()
        var i = 0
        while (i < stream.size) {
            val n = minOf(stream.size - i, 1 + rnd.nextInt(80))
            val chunk = stream.copyOfRange(i, i + n)
            out.addAll(splitter.split(chunk, chunk))
            i += n
        }
        out.addAll(splitter.flush())
        assertEquals(2, out.size)
        assertArrayEquals(p1, out[0])
        assertArrayEquals(p2, out[1])
    }

    @Test
    fun msgSplitterAbridgedStream() {
        val p1 = ByteArray(1 + 12)
        p1[0] = 3 // 3 * 4 = 12 payload bytes
        for (i in 1 until p1.size) p1[i] = 0x55
        val p2 = ByteArray(4 + 8)
        p2[0] = 0x7F
        p2[1] = 2 // 2 * 4 = 8 payload bytes (long form)
        val stream = p1 + p2
        val splitter = MsgSplitter(MtHandshake.PROTO_ABRIDGED)
        val out = ArrayList<ByteArray>()
        var i = 0
        while (i < stream.size) {
            val n = minOf(stream.size - i, 3)
            val chunk = stream.copyOfRange(i, i + n)
            out.addAll(splitter.split(chunk, chunk))
            i += n
        }
        out.addAll(splitter.flush())
        assertEquals(2, out.size)
        assertArrayEquals(p1, out[0])
        assertArrayEquals(p2, out[1])
    }

    @Test
    fun domainsParseAndSummary() {
        val list = Domains.parse(" Pclead.co.uk\nWSS://Second.Example.com/path\nthird.example.com:443\npclead.co.uk\n,; ")
        assertEquals(listOf("pclead.co.uk", "second.example.com", "third.example.com"), list)
        assertEquals(Domains.BUILTIN, Domains.parseWithDefault(null, "  "))
        assertEquals(20, Domains.BUILTIN.size)
        assertEquals("pclead.co.uk", Domains.BUILTIN.first())
        assertEquals(listOf("legacy.example.com"), Domains.parseWithDefault(" ", "legacy.example.com"))
        assertEquals("a.com, b.com", Domains.summarize(listOf("a.com", "b.com")))
        assertEquals("a.com, b.com 等3个", Domains.summarize(listOf("a.com", "b.com", "c.com")))
        assertEquals("a.com, b.com +1 more", Domains.summarize(listOf("a.com", "b.com", "c.com"), false))
        assertEquals("内置 20 个域名", Domains.summarize(emptyList(), true))
        assertEquals("20 built-in domains", Domains.summarize(emptyList(), false))
    }

    @Test
    fun cfCooldownBackoffAndRetryAfter() {
        var now = 1_000_000L
        val cd = CfCooldown { now }
        // no state
        assertTrue(!cd.isCoolingDown("a.co.uk"))
        // 45s -> 90s -> 180s -> 300s cap
        assertEquals(45_000L, cd.mark429("a.co.uk", 0))
        assertTrue(cd.isCoolingDown("a.co.uk"))
        now += 10_000
        assertEquals(35_000L, cd.remainingMs("a.co.uk"))
        // another 429 during cooldown doubles
        assertEquals(90_000L, cd.mark429("a.co.uk", 0))
        now += 1_000
        assertEquals(180_000L, cd.mark429("a.co.uk", 0))
        now += 1_000
        assertEquals(300_000L, cd.mark429("a.co.uk", 0))
        // Retry-After wins (capped at 300s)
        assertEquals(120_000L, cd.mark429("b.co.uk", 120))
        assertEquals(300_000L, cd.mark429("c.co.uk", 999))
        // clear on success
        cd.clear("a.co.uk")
        assertEquals(0L, cd.remainingMs("a.co.uk"))
        // retain drops unconfigured domains
        cd.retain(setOf("c.co.uk"))
        assertTrue(!cd.isCoolingDown("b.co.uk"))
        assertTrue(cd.isCoolingDown("c.co.uk"))
        // strikes reset after long idle (> until + 300s) -> 45s again
        assertEquals(45_000L, cd.mark429("b.co.uk", 0))
        now += 1_000_000
        assertEquals(45_000L, cd.mark429("b.co.uk", 0))
    }

    @Test
    fun websocketFramingRoundTrip() {
        val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port = server.localPort
        var received: ByteArray? = null
        var pong: ByteArray? = null
        val serverThread = thread {
            server.accept().use { s ->
                val inp = BufferedInputStream(s.getInputStream())
                val out = s.getOutputStream()
                // read one masked binary frame from client
                val h = ByteArray(2)
                readFully(inp, h)
                assertEquals(0x82, h[0].toInt() and 0xFF)
                var len = h[1].toInt() and 0x7F
                if (len == 126) {
                    val e = ByteArray(2)
                    readFully(inp, e)
                    len = ((e[0].toInt() and 0xFF) shl 8) or (e[1].toInt() and 0xFF)
                }
                val mask = ByteArray(4)
                readFully(inp, mask)
                val data = ByteArray(len)
                readFully(inp, data)
                for (i in 0 until len) data[i] = (data[i].toInt() xor mask[i and 3].toInt()).toByte()
                received = data

                fun sendServerFrame(fin: Boolean, opcode: Int, payload: ByteArray) {
                    val hdr = ByteArrayOutputStream()
                    hdr.write((if (fin) 0x80 else 0) or opcode)
                    hdr.write(payload.size)
                    hdr.write(payload)
                    out.write(hdr.toByteArray())
                    out.flush()
                }
                sendServerFrame(true, 0x9, "hi".toByteArray())      // ping
                sendServerFrame(false, 0x2, "hello ".toByteArray()) // fragmented binary
                sendServerFrame(true, 0x0, "world".toByteArray())   // continuation, fin

                // read pong from client (masked frame)
                val ph = ByteArray(2)
                readFully(inp, ph)
                assertEquals(0x8A, ph[0].toInt() and 0xFF)
                var plen = ph[1].toInt() and 0x7F
                if (plen == 126) {
                    val e = ByteArray(2)
                    readFully(inp, e)
                    plen = ((e[0].toInt() and 0xFF) shl 8) or (e[1].toInt() and 0xFF)
                }
                val pmask = ByteArray(4)
                readFully(inp, pmask)
                val pdata = ByteArray(plen)
                readFully(inp, pdata)
                for (i in 0 until plen) pdata[i] = (pdata[i].toInt() xor pmask[i and 3].toInt()).toByte()
                pong = pdata
                Thread.sleep(200)
            }
        }

        val raw = Socket("127.0.0.1", port)
        val ws = WsConnection(raw, BufferedInputStream(raw.getInputStream()), raw.getOutputStream())
        ws.sendBinary("abc".toByteArray())
        val msg = ws.readMessage()
        assertArrayEquals("hello world".toByteArray(), msg)
        serverThread.join(3000)
        assertEquals("abc", String(received!!))
        assertEquals("hi", String(pong!!))
        ws.closeQuietly()
        server.close()
    }
}
