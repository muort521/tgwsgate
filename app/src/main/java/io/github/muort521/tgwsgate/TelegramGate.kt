package io.github.muort521.tgwsgate

import android.app.Activity
import android.app.AlertDialog
import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.content.res.Configuration
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.Log
import android.view.ContextThemeWrapper
import android.view.ViewGroup
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import io.github.muort521.tgwsgate.engine.Domains
import io.github.muort521.tgwsgate.engine.Lg
import io.github.muort521.tgwsgate.engine.MtProxyServer
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import java.io.File
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Android-side glue running inside the Telegram process:
 *  - starts the loopback MTProto proxy (engine.MtProxyServer)
 *  - persists Telegram's own proxy settings ("mainconfig") so ConnectionsManager.init()
 *    applies them on every account at startup
 *  - hooks ConnectionsManager.setProxySettings(boolean, ProxySettings) so later calls
 *    (UI, rotation controller, reconnects) also end up on our local proxy
 *  - hooks SettingsActivity to insert a "TG WS Gate" entry between Account and Chat
 *    Settings rows; clicking it opens the Cloudflare domain list editor
 */
object TelegramGate {
    const val TAG = "TgWsGate"
    const val TARGET_PKG = "org.telegram.messenger"

    private const val MODULE_PREFS = "tgwsgate_prefs"
    private const val MAIN_PREFS = "mainconfig"
    private const val KEY_SECRET = "secret"
    private const val KEY_BASE_DOMAIN = "base_domain" // legacy single-domain key
    private const val KEY_DOMAINS = "base_domains"   // newline separated list
    private const val KEY_PORT = "port"
    private const val KEY_FIRST_RUN_DONE = "first_run_done"
    private const val DEFAULT_PORT = 1443

    private const val ROW_ID = 0x7A51
    private const val ROW_COLOR_TOP = 0xFF5D7BF8.toInt()
    private const val ROW_COLOR_BOTTOM = 0xFF2CB2F7.toInt()

    @Volatile
    private var server: MtProxyServer? = null

    @Volatile
    private var serverPort: Int = 0

    @Volatile
    private var secretHex: String = ""

    @Volatile
    private var domains: List<String> = Domains.BUILTIN

    @Volatile
    private var ourSettings: Any? = null

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var hooked = false

    @Volatile
    private var settingsHooked = false

    @Volatile
    private var lastSettingsHost: Any? = null

    @Volatile
    private var injectLogged = false

    @Volatile
    private var lastSwitchLogged: Boolean? = null

    private val lock = Any()

    fun resetForHotReload() {
        synchronized(lock) {
            hooked = false
            settingsHooked = false
            ourSettings = null
            server = null
            serverPort = 0
            lastSwitchLogged = null
        }
    }

    fun onAttach(module: XposedModule, context: Context) {
        try {
            if (context.packageName != TARGET_PKG) return
            if (!isMainProcess()) return
            val app = context.applicationContext ?: context
            appContext = app

            if (Lg.sink == null) {
                Lg.sink = { msg, t ->
                    if (t == null) Log.i(TAG, msg) else Log.w(TAG, msg, t)
                }
            }
            debugLog("== onAttach start ==")

            synchronized(lock) {
                val prefs = app.getSharedPreferences(MODULE_PREFS, Context.MODE_PRIVATE)
                secretHex = prefs.getString(KEY_SECRET, null)?.takeIf { it.length == 32 && isHex(it) }
                    ?: newSecretHex().also { prefs.edit().putString(KEY_SECRET, it).apply() }
                domains = Domains.parseWithDefault(
                    prefs.getString(KEY_DOMAINS, null),
                    prefs.getString(KEY_BASE_DOMAIN, null)
                )
                val preferredPort = prefs.getInt(KEY_PORT, DEFAULT_PORT)

                if (server == null || serverPort == 0) {
                    try {
                        val s = MtProxyServer(hexToBytes(secretHex), domains, preferredPort)
                        serverPort = s.start()
                        server = s
                        prefs.edit().putInt(KEY_PORT, serverPort).apply()
                        Log.i(TAG, "local MTProxy listening on 127.0.0.1:$serverPort · cf domains: ${domains.joinToString(",")}")
                    } catch (t: Throwable) {
                        Log.e(TAG, "start local MTProxy failed", t)
                        return
                    }
                }

                // 1) Respect Telegram's own "Use proxy" switch:
                //    - first run after install/upgrade: default ON (write our proxy + proxy_enabled=true)
                //    - later starts: only write our proxy fields if the switch is already ON;
                //      if the user turned it OFF in Telegram settings, leave it OFF.
                val main = app.getSharedPreferences(MAIN_PREFS, Context.MODE_PRIVATE)
                val firstRun = !prefs.getBoolean(KEY_FIRST_RUN_DONE, false)
                if (firstRun) {
                    prefs.edit().putBoolean(KEY_FIRST_RUN_DONE, true).apply()
                }
                val switchOn = if (firstRun) true else main.getBoolean("proxy_enabled", false)
                if (switchOn) {
                    main.edit()
                        .putBoolean("proxy_enabled", true)
                        .putString("proxy_ip", "127.0.0.1")
                        .putInt("proxy_port", serverPort)
                        .putString("proxy_secret", secretHex)
                        .putInt("proxy_type", 1) // ProxySettings.Type.MTPROTO -> 1
                        .remove("proxy_user")
                        .remove("proxy_pass")
                        .commit()
                    debugLog("proxy switch ON (firstRun=$firstRun): wrote our proxy prefs")
                } else {
                    debugLog("proxy switch OFF in Telegram settings (firstRun=false): keeping it off")
                }

                val loader = app.classLoader

                // 2) Build our ProxySettings (builder first; independent of Telegram prefs state)
                ourSettings = buildOurProxySettings(loader)
                if (ourSettings == null) {
                    debugLog("buildOurProxySettings returned null (relying on prefs/hooks)")
                }

                // 3) Force every later ConnectionsManager.setProxySettings(...) call to ours
                installHooks(module, loader)

                // 4) Insert our row into Telegram Settings (between Account and Chat Settings)
                installSettingsHooks(module, loader)

                // 5) Re-apply shortly after startup (covers accounts initialized before prefs were written)
                scheduleApply(loader)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "onAttach error", t)
        }
    }

    private fun isMainProcess(): Boolean {
        return try {
            val proc = if (Build.VERSION.SDK_INT >= 28) {
                Application.getProcessName()
            } else {
                Class.forName("android.app.ActivityThread")
                    .getMethod("currentProcessName")
                    .invoke(null) as? String
            }
            proc == null || proc == TARGET_PKG
        } catch (_: Throwable) {
            true
        }
    }

    private fun newSecretHex(): String {
        val b = ByteArray(16)
        SecureRandom().nextBytes(b)
        return b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    private fun isHex(s: String): Boolean =
        s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    private fun hexToBytes(s: String): ByteArray =
        ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun buildOurProxySettings(loader: ClassLoader): Any? {
        // 1) Preferred: builder reflection (works regardless of current mainconfig state)
        try {
            val cls = Class.forName("org.telegram.utils.proxy.ProxySettings", true, loader)
            val builder = cls.getMethod("builder").invoke(null) ?: return null
            val bCls = builder.javaClass
            bCls.getMethod("setAddress", String::class.java).invoke(builder, "127.0.0.1")
            bCls.getMethod("setPort", Int::class.javaPrimitiveType).invoke(builder, serverPort)
            bCls.getMethod("setSecret", String::class.java).invoke(builder, secretHex)
            val typeCls = Class.forName("org.telegram.utils.proxy.ProxySettings\$Type", true, loader)
            val mtproto = (typeCls.enumConstants as? Array<*>)?.firstOrNull { (it as Enum<*>).name == "MTPROTO" }
            if (mtproto != null) bCls.getMethod("setType", typeCls).invoke(builder, mtproto)
            val s = bCls.getMethod("build").invoke(builder)
            if (s != null && (cls.getMethod("isValid").invoke(s) as? Boolean == true)) return s
        } catch (t: Throwable) {
            debugLog("ProxySettings builder failed: $t")
        }
        // 2) Fallback: parse from mainconfig (contains our values if written before)
        try {
            val cls = Class.forName("org.telegram.utils.proxy.ProxySettings", true, loader)
            val ctx = appContext ?: return null
            val main = ctx.getSharedPreferences(MAIN_PREFS, Context.MODE_PRIVATE)
            val s = cls.getMethod("fromSharedPreferences", SharedPreferences::class.java).invoke(null, main)
            if (s != null && (cls.getMethod("isValid").invoke(s) as? Boolean == true)) return s
        } catch (t: Throwable) {
            debugLog("ProxySettings prefs fallback failed: $t")
        }
        return null
    }

    /** Reads Telegram's own "Use proxy" switch state from mainconfig. */
    private fun isProxySwitchEnabled(): Boolean {
        return try {
            val ctx = appContext ?: return false
            ctx.getSharedPreferences(MAIN_PREFS, Context.MODE_PRIVATE).getBoolean("proxy_enabled", false)
        } catch (_: Throwable) {
            false
        }
    }

    private fun installHooks(module: XposedModule, loader: ClassLoader) {
        if (hooked) return
        try {
            val cls = Class.forName("org.telegram.tgnet.ConnectionsManager", false, loader)
            val target = cls.methods.firstOrNull { m ->
                m.name == "setProxySettings" && m.parameterCount == 2 &&
                    m.parameterTypes[0] == Boolean::class.javaPrimitiveType &&
                    m.parameterTypes[1].name.endsWith("ProxySettings")
            }
            if (target != null) {
                target.isAccessible = true
                module.hook(target)
                    .setId("tgws_set_proxy_settings")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept { chain ->
                        val ours = ourSettings
                        val on = isProxySwitchEnabled()
                        if (lastSwitchLogged != on) {
                            lastSwitchLogged = on
                            debugLog("setProxySettings hook: proxy_enabled=$on")
                        }
                        // Respect Telegram's own proxy switch: only force our proxy while it is ON.
                        if (on && ours != null) chain.proceed(arrayOf<Any?>(true, ours)) else chain.proceed()
                    }
                Log.i(TAG, "hooked ConnectionsManager.setProxySettings")
            } else {
                Log.w(TAG, "setProxySettings(boolean, ProxySettings) not found")
            }
        } catch (t: Throwable) {
            Log.w(TAG, "hook setProxySettings failed: $t")
        }

        // Robustness layer across Telegram updates: whatever prefs keys Telegram reads,
        // ProxySettings.fromSharedPreferences() still returns our settings.
        try {
            val psCls = Class.forName("org.telegram.utils.proxy.ProxySettings", false, loader)
            val fromPrefs = psCls.methods.firstOrNull { m ->
                m.name == "fromSharedPreferences" && m.parameterCount == 1 &&
                    m.parameterTypes[0] == SharedPreferences::class.java
            }
            if (fromPrefs != null) {
                fromPrefs.isAccessible = true
                module.hook(fromPrefs)
                    .setId("tgws_proxy_settings_from_prefs")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept { chain ->
                        val ours = ourSettings
                        if (ours != null && chain.getArg(0) is SharedPreferences) ours else chain.proceed()
                    }
                Log.i(TAG, "hooked ProxySettings.fromSharedPreferences")
            }
        } catch (t: Throwable) {
            Log.w(TAG, "hook fromSharedPreferences failed: $t")
        }

        hooked = true
    }

    private fun scheduleApply(loader: ClassLoader) {
        val handler = Handler(Looper.getMainLooper())
        val delays = longArrayOf(1500L, 4000L, 8000L, 15000L)
        for (d in delays) {
            handler.postDelayed({
                try {
                    if (!isProxySwitchEnabled()) {
                        debugLog("apply skipped: Telegram proxy switch is OFF")
                        return@postDelayed
                    }
                    val cls = Class.forName("org.telegram.tgnet.ConnectionsManager", true, loader)
                    val ours = ourSettings
                    val set = cls.methods.firstOrNull { m ->
                        m.name == "setProxySettings" && m.parameterCount == 2 &&
                            m.parameterTypes[0] == Boolean::class.javaPrimitiveType
                    }
                    if (set != null && ours != null) {
                        set.invoke(null, true, ours)
                        Log.i(TAG, "applied proxy settings via setProxySettings")
                        return@postDelayed
                    }
                    val nat = cls.methods.firstOrNull { it.name == "native_setProxySettings" && it.parameterCount == 6 }
                    if (nat != null) {
                        for (account in 0 until 4) {
                            nat.invoke(null, account, "127.0.0.1", serverPort, "", "", secretHex)
                        }
                        Log.i(TAG, "applied proxy via native_setProxySettings")
                    }
                } catch (t: Throwable) {
                    Log.w(TAG, "apply proxy attempt failed: $t")
                }
            }, d)
        }
    }

    // ---------------------------------------------------------------------
    // Telegram Settings entry
    // ---------------------------------------------------------------------

    private fun installSettingsHooks(module: XposedModule, loader: ClassLoader) {
        if (settingsHooked) return
        val sa = try {
            Class.forName("org.telegram.ui.SettingsActivity", false, loader)
        } catch (t: Throwable) {
            debugLog("load SettingsActivity failed: $t")
            return
        }

        // NOTE: fillItems / onClick are private -> must use declaredMethods (getMethods only returns public)
        try {
            val fill = findDeclaredMethod(sa, "fillItems", 2) { m ->
                ArrayList::class.java.isAssignableFrom(m.parameterTypes[0])
            }
            if (fill != null) {
                fill.isAccessible = true
                module.hook(fill)
                    .setId("tgws_settings_fill")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept { chain ->
                        val result = chain.proceed()
                        try {
                            @Suppress("UNCHECKED_CAST")
                            val items = chain.getArg(0) as? ArrayList<Any?>
                            if (items != null) injectSettingsRow(items, loader)
                        } catch (t: Throwable) {
                            debugLog("inject settings row failed: ${t.stackTraceToString()}")
                        }
                        result
                    }
                debugLog("hooked fillItems OK")
            } else {
                debugLog("fillItems NOT FOUND")
            }
        } catch (t: Throwable) {
            debugLog("hook fillItems failed: ${t.stackTraceToString()}")
        }

        try {
            val click = findDeclaredMethod(sa, "onClick", 5) { m ->
                m.parameterTypes[0].name.endsWith("UItem")
            }
            if (click != null) {
                click.isAccessible = true
                module.hook(click)
                    .setId("tgws_settings_click")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept { chain ->
                        val item = chain.getArg(0)
                        val id = item?.let { readIntField(it, "id") } ?: -1
                        if (id == ROW_ID) {
                            val host = chain.thisObject
                            lastSettingsHost = host
                            val act = resolveActivity(chain)
                            debugLog("click hit: id=$id host=${host?.javaClass?.name} activity=$act")
                            try {
                                showConfigDialog(act)
                            } catch (t: Throwable) {
                                debugLog("onClick handler failed: ${t.stackTraceToString()}")
                            }
                            null
                        } else {
                            chain.proceed()
                        }
                    }
                debugLog("hooked onClick OK")
            } else {
                debugLog("onClick NOT FOUND")
            }
        } catch (t: Throwable) {
            debugLog("hook onClick failed: ${t.stackTraceToString()}")
        }

        settingsHooked = true
    }

    private fun injectSettingsRow(items: ArrayList<Any?>, loader: ClassLoader) {
        if (items.any { it != null && readIntField(it, "id") == ROW_ID }) return
        val factoryCls = Class.forName("org.telegram.ui.SettingsActivity\$SettingCell\$Factory", true, loader)
        val of = factoryCls.declaredMethods.firstOrNull { m ->
            m.name == "of" && m.parameterCount == 6 && m.parameterTypes[0] == Int::class.javaPrimitiveType &&
                CharSequence::class.java.isAssignableFrom(m.parameterTypes[4])
        }
        if (of == null) {
            debugLog("inject row: Factory.of(6) not found")
            return
        }
        val iconRes = findSettingIcon(loader)
        val subtitle = Domains.summarize(domains, isChineseLocale())
        val item = of.invoke(null, ROW_ID, ROW_COLOR_TOP, ROW_COLOR_BOTTOM, iconRes, "TG WS Gate", subtitle)

        val chatIdx = items.indexOfFirst { it != null && readIntField(it, "id") == 2 }
        val accountIdx = items.indexOfFirst { it != null && readIntField(it, "id") == 1 }
        val insertAt = when {
            chatIdx >= 0 -> chatIdx
            accountIdx >= 0 -> accountIdx + 1
            else -> -1
        }
        if (insertAt < 0 || insertAt > items.size) {
            debugLog("inject row: no anchor (chatIdx=$chatIdx accountIdx=$accountIdx size=${items.size})")
            return
        }
        items.add(insertAt, item)
        if (!injectLogged) {
            injectLogged = true
            debugLog("inject row: inserted at $insertAt (chatIdx=$chatIdx accountIdx=$accountIdx size=${items.size})")
        }
    }

    /**
     * org.telegram.ui.SettingsActivity is actually a BaseFragment (not an Activity).
     * Resolve the hosting Activity via getParentActivity() or the clicked View's context chain.
     */
    private fun resolveActivity(chain: XposedInterface.Chain): Activity? {
        val host = chain.thisObject
        if (host is Activity) return host
        if (host != null) {
            try {
                val m = findDeclaredMethod(host.javaClass, "getParentActivity", 0)
                if (m != null) {
                    m.isAccessible = true
                    val a = m.invoke(host)
                    if (a is Activity) return a
                }
            } catch (_: Throwable) {
            }
        }
        try {
            val viewArg = chain.getArg(1)
            if (viewArg is android.view.View) {
                var c: Context? = viewArg.context
                var depth = 0
                while (c != null && depth < 12) {
                    if (c is Activity) return c
                    c = (c as? android.content.ContextWrapper)?.baseContext
                    depth++
                }
            }
        } catch (_: Throwable) {
        }
        return null
    }

    private fun findSettingIcon(loader: ClassLoader): Int {
        try {
            val r = Class.forName("org.telegram.messenger.R\$drawable", false, loader)
            val candidates = listOf("settings_data", "settings_devices", "settings_folders", "settings_power", "settings_chat")
            for (name in candidates) {
                try {
                    val f = r.getField(name)
                    val v = f.getInt(null)
                    if (v != 0) return v
                } catch (_: Throwable) {
                }
            }
        } catch (_: Throwable) {
        }
        return 0
    }

    private fun readIntField(obj: Any, fieldName: String): Int {
        return try {
            var c: Class<*>? = obj.javaClass
            while (c != null) {
                try {
                    val f = c.getDeclaredField(fieldName)
                    f.isAccessible = true
                    return f.getInt(obj)
                } catch (_: NoSuchFieldException) {
                    c = c.superclass
                }
            }
            -1
        } catch (_: Throwable) {
            -1
        }
    }

    private fun showConfigDialog(activity: Activity?) {
        debugLog("showConfigDialog enter: activity=$activity")
        if (activity == null) return
        try {
            val ctx = activity
            // Use a platform dialog theme wrapper so the dialog is independent of Telegram's custom theme.
            val night = (ctx.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
                Configuration.UI_MODE_NIGHT_YES
            val themed: Context = ContextThemeWrapper(
                ctx,
                if (night) android.R.style.Theme_DeviceDefault_Dialog_Alert
                else android.R.style.Theme_DeviceDefault_Light_Dialog_Alert
            )
            debugLog("dialog theme wrapper ok (night=$night)")
            val density = themed.resources.displayMetrics.density
            fun dp(v: Int) = (v * density + 0.5f).toInt()

            val zh = isChineseLocale()
            val input = EditText(themed).apply {
                inputType = InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                setText(domains.joinToString("\n"))
                hint = if (zh) "每行一个域名" else "One domain per line"
                minLines = 3
                maxLines = 6
            }
            val container = LinearLayout(themed).apply {
                orientation = LinearLayout.VERTICAL
                addView(
                    input,
                    LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT
                    ).apply {
                        setMargins(dp(20), dp(8), dp(20), dp(0))
                    }
                )
            }

            AlertDialog.Builder(themed)
                .setTitle(if (zh) "TG WS Gate 代理域名" else "TG WS Gate proxy domains")
                .setMessage(
                    if (zh) {
                        "每行一个 Cloudflare 域名（对应 kws<DC>.<域名>），按顺序尝试，连不上自动换下一个；留空恢复内置域名列表。修改后对新连接生效。"
                    } else {
                        "One Cloudflare domain per line (used as kws<DC>.<domain>), tried in order with automatic failover. Leave empty to restore the built-in domain list. Changes apply to new connections."
                    }
                )
                .setView(container)
                .setPositiveButton(if (zh) "保存" else "Save") { _, _ ->
                    try {
                        val list = Domains.parse(input.text?.toString())
                        saveDomains(list.ifEmpty { Domains.BUILTIN })
                        val saved = if (zh) "已保存：${Domains.summarize(domains, true)}"
                        else "Saved: ${Domains.summarize(domains, false)}"
                        Toast.makeText(ctx.applicationContext, saved, Toast.LENGTH_SHORT).show()
                    } catch (t: Throwable) {
                        debugLog("save domains failed: ${t.stackTraceToString()}")
                    }
                    refreshSettingsList(lastSettingsHost)
                }
                .setNegativeButton(if (zh) "取消" else "Cancel", null)
                .show()
            debugLog("showConfigDialog shown")
        } catch (t: Throwable) {
            debugLog("showConfigDialog failed: ${t.stackTraceToString()}")
        }
    }

    private fun isChineseLocale(): Boolean {
        return try {
            Locale.getDefault().language.lowercase().startsWith("zh")
        } catch (_: Throwable) {
            true
        }
    }

    private fun saveDomains(newList: List<String>) {
        val clean = newList.map { Domains.normalize(it) }.filter { it.isNotEmpty() }.distinct()
            .ifEmpty { Domains.BUILTIN }
        domains = clean
        val ctx = appContext ?: return
        ctx.getSharedPreferences(MODULE_PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_DOMAINS, clean.joinToString("\n"))
            .putString(KEY_BASE_DOMAIN, clean.first())
            .apply()
        server?.updateDomains(clean)
        Log.i(TAG, "saved domains: ${clean.joinToString(",")}")
    }

    private fun refreshSettingsList(host: Any?) {
        if (host == null) return
        try {
            val lvField = findField(host.javaClass, "listView") ?: return
            lvField.isAccessible = true
            val lv = lvField.get(host) ?: return
            val adapterField = findField(lv.javaClass, "adapter") ?: return
            adapterField.isAccessible = true
            val adapter = adapterField.get(lv) ?: return
            val update = findDeclaredMethod(adapter.javaClass, "update", 1) { m ->
                m.parameterTypes[0] == Boolean::class.javaPrimitiveType
            }
            update?.let {
                it.isAccessible = true
                it.invoke(adapter, true)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "refresh settings list failed: $t")
        }
    }

    private fun findDeclaredMethod(
        clazz: Class<*>,
        name: String,
        paramCount: Int,
        predicate: (Method) -> Boolean = { true }
    ): Method? {
        var c: Class<*>? = clazz
        while (c != null && c != Any::class.java) {
            for (m in c.declaredMethods) {
                if (m.name == name && m.parameterCount == paramCount && predicate(m)) return m
            }
            c = c.superclass
        }
        return null
    }

    private fun findField(clazz: Class<*>, name: String): Field? {
        var c: Class<*>? = clazz
        while (c != null && c != Any::class.java) {
            try {
                return c.getDeclaredField(name)
            } catch (_: NoSuchFieldException) {
                c = c.superclass
            }
        }
        return null
    }

    /** Debug log: logcat + app-private file (files/tgwsgate.log) readable via root/MT-MCP. */
    private fun debugLog(msg: String) {
        try {
            Log.i(TAG, msg)
        } catch (_: Throwable) {
        }
        try {
            val ctx = appContext ?: return
            val f = File(ctx.filesDir, "tgwsgate.log")
            val ts = SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(Date())
            f.appendText("$ts $msg\n")
        } catch (_: Throwable) {
        }
    }
}
