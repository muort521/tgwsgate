# =============================================================================
# TgWsGate — Xposed 模块 R8 规则（对齐 LSPosed 仓库发布规范）
# =============================================================================
# 入口类：保留类与无参构造（框架反射实例化），并固定入口类名，避免 R8 重命名后
# java_init.list 被改写成 "n" 之类的短名导致模块加载不到。
# =============================================================================

-dontwarn io.github.libxposed.api.**
-dontwarn io.github.libxposed.annotation.**

-adaptresourcefilecontents META-INF/xposed/java_init.list

-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}

-keepnames class io.github.muort521.tgwsgate.TgWsGateEntry

-keep class kotlin.Metadata { *; }