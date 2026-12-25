package io.github.muort521.tgwsgate.engine

/** Helper for parsing / normalizing / summarizing the Cloudflare CfProxy domain list. */
object Domains {
    /**
     * 内置 Cloudflare 转发域名池，取自 Flowseal/tg-ws-proxy 的 CFPROXY_DEFAULT_DOMAINS
     * （proxy/config.py 中以 _CFPROXY_ENC 编码存储，运行时经 _dd() 解码，顺序与原项目一致）。
     * 上游用法：wss://kws<DC>.<域名>/apiws。
     */
    val BUILTIN: List<String> = listOf(
        "pclead.co.uk",
        "offshor.co.uk",
        "cakeisalie.co.uk",
        "noskomnadzor.co.uk",
        "lovetrue.co.uk",
        "sorokdva.co.uk",
        "pyatdesyatdva.co.uk",
        "kartoshka.co.uk",
        "sorokodin.co.uk",
        "pyatdesyatodin.co.uk",
        "notelega.co.uk",
        "ebally.co.uk",
        "nebally.co.uk",
        "havegreatday.co.uk",
        "pomogite.co.uk",
        "fixtelega.co.uk",
        "sadnews.co.uk",
        "onedaychamp.co.uk",
        "stopblocking.co.uk",
        "nothingthere.co.uk"
    )

    fun parse(raw: String?): List<String> {
        if (raw.isNullOrBlank()) return emptyList()
        return raw.split('\n', '\r', ',', ';', ' ', '\t')
            .map { normalize(it) }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    /** Accepts plain domains or pasted URLs; strips scheme, path and port. */
    fun normalize(input: String): String {
        var s = input.trim().lowercase()
        if (s.isEmpty()) return ""
        for (prefix in listOf("wss://", "ws://", "https://", "http://")) {
            if (s.startsWith(prefix)) {
                s = s.substring(prefix.length)
                break
            }
        }
        val slash = s.indexOf('/')
        if (slash >= 0) s = s.substring(0, slash)
        val colon = s.indexOf(':')
        if (colon >= 0) s = s.substring(0, colon)
        return s.trim().trim('.')
    }

    fun parseWithDefault(vararg raws: String?): List<String> {
        for (r in raws) {
            val parsed = parse(r)
            if (parsed.isNotEmpty()) return parsed
        }
        return BUILTIN
    }

    fun summarize(domains: List<String>, zh: Boolean = true): String = when {
        domains.isEmpty() -> if (zh) "内置 ${BUILTIN.size} 个域名" else "${BUILTIN.size} built-in domains"
        domains.size <= 2 -> domains.joinToString(", ")
        else -> domains.take(2).joinToString(", ") +
            (if (zh) " 等${domains.size}个" else " +${domains.size - 2} more")
    }
}