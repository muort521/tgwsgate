package io.github.muort521.tgwsgate

import android.app.Application
import android.content.Context
import android.content.ContextWrapper
import android.util.Log
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TgWsGate entry class for libxposed API 102 (Vector / LSPosed modern API).
 *
 * Scope: org.telegram.messenger. Implements tg-ws-proxy's functionality in-process,
 * without installing tg-ws-proxy:
 *   - local loopback MTProto proxy (engine.MtProxyServer)
 *   - forces Telegram to use it via mainconfig prefs + ConnectionsManager hook
 */
class TgWsGateEntry : XposedModule() {
    private val attachHooked = AtomicBoolean(false)

    @Volatile
    private var savedContext: Context? = null

    override fun onPackageLoaded(param: XposedModuleInterface.PackageLoadedParam) {
        if (param.packageName != TelegramGate.TARGET_PKG) return
        hookApplicationAttach()
    }

    private fun hookApplicationAttach() {
        if (!attachHooked.compareAndSet(false, true)) return

        val attach = findAttachMethod(Application::class.java)
        if (attach != null) {
            try {
                attach.isAccessible = true
                hook(attach)
                    .setId("tgws_application_attach")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept { chain ->
                        val result = chain.proceed()
                        val arg = chain.getArg(0)
                        if (arg is Context) onAppAttached(arg)
                        result
                    }
                return
            } catch (t: Throwable) {
                Log.e(TAG, "hook Application.attach failed", t)
            }
        }

        try {
            val attachBase = ContextWrapper::class.java
                .getDeclaredMethod("attachBaseContext", Context::class.java)
            attachBase.isAccessible = true
            hook(attachBase)
                .setId("tgws_application_attach_base")
                .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                .intercept { chain ->
                    val result = chain.proceed()
                    val self = chain.thisObject
                    if (self is ContextWrapper) {
                        val base = self.baseContext ?: self
                        onAppAttached(base)
                    }
                    result
                }
        } catch (t: Throwable) {
            Log.e(TAG, "hook attachBaseContext failed", t)
            attachHooked.set(false)
        }
    }

    private fun onAppAttached(context: Context) {
        try {
            savedContext = context.applicationContext ?: context
        } catch (_: Throwable) {
        }
        TelegramGate.onAttach(this, context)
    }

    private fun findAttachMethod(clazz: Class<*>): Method? {
        for (m in clazz.declaredMethods) {
            if (m.name != "attach" || Modifier.isStatic(m.modifiers)) continue
            val params = m.parameterTypes
            if (params.isNotEmpty() && Context::class.java.isAssignableFrom(params[0])) {
                return m
            }
        }
        return null
    }

    // ---------------- API 102 hot reload ----------------

    override fun onHotReloading(param: XposedModuleInterface.HotReloadingParam): Boolean {
        param.setSavedInstanceState(savedContext)
        return true
    }

    override fun onHotReloaded(param: XposedModuleInterface.HotReloadedParam) {
        param.oldHookHandles.forEach { runCatching { it.unhook() } }
        attachHooked.set(false)
        TelegramGate.resetForHotReload()
        val ctx = param.getSavedInstanceState() as? Context ?: return
        savedContext = ctx
        TelegramGate.onAttach(this, ctx)
        hookApplicationAttach()
    }

    companion object {
        private const val TAG = TelegramGate.TAG
    }
}
