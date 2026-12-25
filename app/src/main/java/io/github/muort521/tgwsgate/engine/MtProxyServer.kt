package io.github.muort521.tgwsgate.engine

import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local MTProto proxy (loopback only) that implements the same tunnel as tg-ws-proxy:
 *
 *   Telegram client --MTProxy(obfuscated2+secret)--> this server
 *        --re-encrypted obfuscated2--> WSS /apiws via Cloudflare CfProxy domain
 *        (fallbacks: direct kws*.web.telegram.org WSS, raw TCP to DC:443)
 *        --> Telegram DC
 */
class MtProxyServer(
    private val secret: ByteArray,
    domains: List<String>,
    private val preferredPort: Int = 1443
) {
    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var running = false
    @Volatile
    var port: Int = 0
        private set

    @Volatile
    private var cfDomains: List<String> = sanitizeDomains(domains).ifEmpty { Domains.BUILTIN }

    /** Last Cloudflare base domain that worked; tried first for subsequent connections. */
    @Volatile
    private var activeDomain: String? = null

    /** Per-domain HTTP 429 cooldowns (45s base, doubling to 300s; honours Retry-After). */
    private val cfCooldown = CfCooldown()

    fun updateDomains(newDomains: List<String>) {
        val clean = sanitizeDomains(newDomains)
        if (clean.isEmpty()) return
        cfDomains = clean
        val cur = activeDomain
        if (cur != null && cur !in clean) activeDomain = null
        cfCooldown.retain(clean.toSet())
    }

    fun currentDomain(): String? = activeDomain

    private fun sanitizeDomains(list: List<String>): List<String> =
        list.map { it.trim() }.filter { it.isNotEmpty() }.distinct()

    private fun orderedDomains(): List<String> {
        val cur = activeDomain
        val list = cfDomains
        return if (cur != null && cur in list) listOf(cur) + list.filter { it != cur } else list
    }

    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "tgws-client").apply { isDaemon = true }
    }

    fun start(): Int {
        val loopback = InetAddress.getByName("127.0.0.1")
        val ss: ServerSocket = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, preferredPort))
            }
        } catch (_: Throwable) {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, 0))
            }
        }
        serverSocket = ss
        port = ss.localPort
        running = true
        Thread({ acceptLoop() }, "tgws-accept").apply { isDaemon = true }.start()
        return port
    }

    fun stop() {
        running = false
        try {
            serverSocket?.close()
        } catch (_: Throwable) {
        }
    }

    private fun acceptLoop() {
        val ss = serverSocket ?: return
        while (running) {
            val client: Socket = try {
                ss.accept()
            } catch (_: Throwable) {
                if (!running || ss.isClosed) return
                continue
            }
            pool.execute {
                try {
                    handleClient(client)
                } catch (t: Throwable) {
                    Lg.w("client error: ${t.javaClass.simpleName}: ${t.message}")
                } finally {
                    try {
                        client.close()
                    } catch (_: Throwable) {
                    }
                }
            }
        }
    }

    private fun handleClient(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val cin = client.getInputStream()
        val cout = client.getOutputStream()

        val hs = ByteArray(64)
        if (!readFully(cin, hs)) return
        if (MtHandshake.isHttpTransport(hs)) {
            try {
                cout.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray())
                cout.flush()
            } catch (_: Throwable) {
            }
            return
        }
        val parsed = MtHandshake.tryParse(hs, secret)
        if (parsed == null) {
            Lg.w("bad handshake (wrong secret or proto)")
            return
        }
        val dc = if (parsed.dc >= 10000) parsed.dc - 10000 else parsed.dc
        val dcIdx = if (parsed.isMedia) -dc else dc
        val relayInit = MtHandshake.generateRelayInit(parsed.protoTag, dcIdx)
        val crypto = CryptoContext(hs, secret, relayInit)
        client.soTimeout = 0

        Lg.i("handshake ok: DC$dc${if (parsed.isMedia) " media" else ""} proto=0x${Integer.toHexString(parsed.protoTag)}")

        if (tryCfProxy(client, cin, cout, parsed, relayInit, crypto)) return
        if (tryDirectWs(client, cin, cout, parsed, relayInit, crypto)) return
        tryTcpFallback(client, cin, cout, parsed, relayInit, crypto)
    }

    private fun tryCfProxy(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        parsed: ParsedHandshake,
        relayInit: ByteArray,
        crypto: CryptoContext
    ): Boolean {
        val ordered = orderedDomains()
        for (base in ordered) {
            if (cfCooldown.isCoolingDown(base)) {
                Lg.i("cfproxy skip $base (429 cooldown ${(cfCooldown.remainingMs(base) + 999) / 1000}s)")
                continue
            }
            val host = "kws${parsed.dc}.$base"
            val ws = try {
                WsDialer.dial(host, 443, WS_PATH, CF_CONNECT_TIMEOUT_MS, CF_HANDSHAKE_READ_TIMEOUT_MS)
            } catch (t: Throwable) {
                if (t is WsHandshakeException && t.statusCode == 429) {
                    val delayMs = cfCooldown.mark429(base, t.retryAfterSec)
                    Lg.w("cfproxy 429 on $base -> cooldown ${(delayMs + 999) / 1000}s (retryAfter=${t.retryAfterSec}s)")
                } else {
                    Lg.w("cfproxy dial $host failed: ${t.javaClass.simpleName}: ${t.message}")
                }
                null
            } ?: continue
            try {
                ws.sendBinary(relayInit)
            } catch (t: Throwable) {
                Lg.w("cfproxy send init failed via $host: $t")
                ws.closeQuietly()
                continue
            }
            cfCooldown.clear(base)
            activeDomain = base
            Lg.i("upstream via cfproxy wss://$host$WS_PATH")
            bridgeWs(client, cin, cout, ws, relayInit, crypto, MsgSplitter(parsed.protoTag))
            return true
        }
        return false
    }

    private fun tryDirectWs(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        parsed: ParsedHandshake,
        relayInit: ByteArray,
        crypto: CryptoContext
    ): Boolean {
        val dcIp = dcIpFor(parsed.dc) ?: return false
        val officialDc = if (parsed.dc == 203) 2 else parsed.dc
        val domains = if (parsed.isMedia) {
            listOf("kws$officialDc-1.web.telegram.org", "kws$officialDc.web.telegram.org")
        } else {
            listOf("kws$officialDc.web.telegram.org")
        }
        for (domain in domains) {
            val ws = try {
                WsDialer.dial(domain, 443, WS_PATH, CONNECT_TIMEOUT_MS, HANDSHAKE_READ_TIMEOUT_MS, dialIp = dcIp)
            } catch (t: Throwable) {
                Lg.w("direct ws $domain ($dcIp) failed: ${t.javaClass.simpleName}")
                null
            } ?: continue
            try {
                ws.sendBinary(relayInit)
            } catch (t: Throwable) {
                ws.closeQuietly()
                continue
            }
            Lg.i("upstream via direct wss://$domain$WS_PATH ($dcIp)")
            bridgeWs(client, cin, cout, ws, relayInit, crypto, MsgSplitter(parsed.protoTag))
            return true
        }
        return false
    }

    private fun tryTcpFallback(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        parsed: ParsedHandshake,
        relayInit: ByteArray,
        crypto: CryptoContext
    ) {
        val dcIp = dcIpFor(parsed.dc) ?: return
        val remote = try {
            Socket().apply {
                tcpNoDelay = true
                connect(InetSocketAddress(dcIp, 443), CONNECT_TIMEOUT_MS)
            }
        } catch (t: Throwable) {
            Lg.w("tcp fallback connect $dcIp failed: $t")
            return
        }
        try {
            val rin = BufferedInputStream(remote.getInputStream(), 32 * 1024)
            val rout = remote.getOutputStream()
            rout.write(relayInit)
            rout.flush()
            Lg.i("upstream via raw tcp $dcIp:443")
            bridgeTcp(client, cin, cout, remote, rin, rout, crypto)
        } catch (t: Throwable) {
            Lg.w("tcp fallback failed: $t")
        } finally {
            try {
                remote.close()
            } catch (_: Throwable) {
            }
        }
    }

    private fun bridgeWs(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        ws: WsConnection,
        relayInit: ByteArray,
        crypto: CryptoContext,
        splitter: MsgSplitter?
    ) {
        val closed = AtomicBoolean(false)
        fun closeAll() {
            if (closed.compareAndSet(false, true)) {
                try {
                    ws.closeQuietly()
                } catch (_: Throwable) {
                }
                try {
                    client.close()
                } catch (_: Throwable) {
                }
            }
        }

        val lastActivity = java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis())
        val keepalive = Thread({
            try {
                while (!closed.get()) {
                    Thread.sleep(5000)
                    if (closed.get()) break
                    if (System.currentTimeMillis() - lastActivity.get() > 25000) {
                        ws.sendPing()
                        lastActivity.set(System.currentTimeMillis())
                    }
                }
            } catch (_: Throwable) {
            }
        }, "tgws-keepalive").apply { isDaemon = true }

        val up = Thread({
            try {
                val buf = ByteArray(CHUNK)
                while (true) {
                    val n = cin.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    lastActivity.set(System.currentTimeMillis())
                    val plain = crypto.cltDec.process(buf, 0, n)
                    val enc = crypto.tgEnc.process(plain, 0, plain.size)
                    if (splitter != null) {
                        val parts = splitter.split(enc, plain)
                        for (p in parts) if (p.isNotEmpty()) ws.sendBinary(p)
                    } else if (enc.isNotEmpty()) {
                        ws.sendBinary(enc)
                    }
                }
                if (splitter != null) {
                    for (p in splitter.flush()) if (p.isNotEmpty()) ws.sendBinary(p)
                }
            } catch (_: Throwable) {
            } finally {
                closeAll()
            }
        }, "tgws-up").apply { isDaemon = true }

        val down = Thread({
            try {
                while (true) {
                    val msg = ws.readMessage() ?: break
                    if (msg.isEmpty()) continue
                    lastActivity.set(System.currentTimeMillis())
                    val plain = crypto.tgDec.process(msg, 0, msg.size)
                    val out = crypto.cltEnc.process(plain, 0, plain.size)
                    cout.write(out)
                    cout.flush()
                }
            } catch (_: Throwable) {
            } finally {
                closeAll()
            }
        }, "tgws-down").apply { isDaemon = true }

        keepalive.start()
        up.start()
        down.start()
        try {
            up.join()
        } catch (_: InterruptedException) {
        }
        try {
            down.join()
        } catch (_: InterruptedException) {
        }
    }

    private fun bridgeTcp(
        client: Socket,
        cin: InputStream,
        cout: OutputStream,
        remote: Socket,
        rin: InputStream,
        rout: OutputStream,
        crypto: CryptoContext
    ) {
        val closed = AtomicBoolean(false)
        fun closeAll() {
            if (closed.compareAndSet(false, true)) {
                try {
                    remote.close()
                } catch (_: Throwable) {
                }
                try {
                    client.close()
                } catch (_: Throwable) {
                }
            }
        }

        val up = Thread({
            try {
                val buf = ByteArray(CHUNK)
                while (true) {
                    val n = cin.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    val plain = crypto.cltDec.process(buf, 0, n)
                    val enc = crypto.tgEnc.process(plain, 0, plain.size)
                    rout.write(enc)
                    rout.flush()
                }
            } catch (_: Throwable) {
            } finally {
                closeAll()
            }
        }, "tgws-up").apply { isDaemon = true }

        val down = Thread({
            try {
                val buf = ByteArray(CHUNK)
                while (true) {
                    val n = rin.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    val plain = crypto.tgDec.process(buf, 0, n)
                    val out = crypto.cltEnc.process(plain, 0, plain.size)
                    cout.write(out)
                    cout.flush()
                }
            } catch (_: Throwable) {
            } finally {
                closeAll()
            }
        }, "tgws-down").apply { isDaemon = true }

        up.start()
        down.start()
        try {
            up.join()
        } catch (_: InterruptedException) {
        }
        try {
            down.join()
        } catch (_: InterruptedException) {
        }
    }

    companion object {
        const val WS_PATH = "/apiws"
        val DEFAULT_CF_DOMAINS: List<String> = Domains.BUILTIN
        private const val HANDSHAKE_TIMEOUT_MS = 15000
        private const val CONNECT_TIMEOUT_MS = 5000
        private const val HANDSHAKE_READ_TIMEOUT_MS = 8000
        private const val CF_CONNECT_TIMEOUT_MS = 4000
        private const val CF_HANDSHAKE_READ_TIMEOUT_MS = 6000
        private const val CHUNK = 64 * 1024

        private val DC_IPS: Map<Int, String> = mapOf(
            1 to "149.154.175.50",
            2 to "149.154.167.51",
            3 to "149.154.175.100",
            4 to "149.154.167.91",
            5 to "149.154.171.5",
            203 to "91.105.192.100"
        )

        fun dcIpFor(dc: Int): String? = DC_IPS[dc]
    }
}
