package io.github.muort521.tgwsgate.engine

import java.util.concurrent.ConcurrentHashMap

/**
 * Per base-domain 429 (Too Many Requests) cooldown, mirroring tg-ws-proxy:
 *  - Retry-After header (seconds) wins (capped at 300s)
 *  - otherwise 45s base, doubling per consecutive 429 (45 -> 90 -> 180 -> 300 cap)
 *  - successful connection clears the state
 *  - strikes reset if the cooldown ended more than MAX_MS ago
 */
class CfCooldown(private val clock: () -> Long = { System.currentTimeMillis() }) {
    private class State(var strikes: Int, var untilMs: Long)

    private val states = ConcurrentHashMap<String, State>()

    fun remainingMs(domain: String): Long {
        val st = states[domain] ?: return 0
        val left = st.untilMs - clock()
        return if (left > 0) left else 0
    }

    fun isCoolingDown(domain: String): Boolean = remainingMs(domain) > 0

    /** Marks a 429 for [domain]; returns the cooldown delay in milliseconds that was applied. */
    fun mark429(domain: String, retryAfterSec: Int): Long {
        val now = clock()
        val prev = states[domain]
        val expired = prev == null || now > prev.untilMs + MAX_MS
        val oldStrikes = if (expired) 0 else prev!!.strikes
        val delayMs: Long = if (retryAfterSec > 0) {
            minOf(retryAfterSec.toLong() * 1000L, MAX_MS)
        } else {
            var d = BASE_MS
            repeat(oldStrikes) {
                d *= 2
                if (d >= MAX_MS) d = MAX_MS
            }
            minOf(d, MAX_MS)
        }
        states[domain] = State(oldStrikes + 1, now + delayMs)
        return delayMs
    }

    fun clear(domain: String) {
        states.remove(domain)
    }

    /** Drops cooldown records for domains that are no longer configured. */
    fun retain(domains: Set<String>) {
        states.keys.retainAll(domains)
    }

    companion object {
        const val BASE_MS = 45_000L
        const val MAX_MS = 300_000L
    }
}
