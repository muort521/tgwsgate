package io.github.muort521.tgwsgate.engine

/** Tiny logging facade so the engine stays free of Android imports (JVM-testable). */
object Lg {
    @Volatile
    var sink: ((String, Throwable?) -> Unit)? = null

    fun i(msg: String) {
        sink?.invoke(msg, null)
    }

    fun w(msg: String, t: Throwable? = null) {
        sink?.invoke(msg, t)
    }
}
