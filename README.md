# TgWsGate（TG WS Gate）

免装 tg-ws-proxy 的 LSPosed / Vector 模块：在 Telegram 进程内嵌一个只监听本机回环地址的 MTProto 代理，把 Telegram 流量经 Cloudflare WebSocket 转发到 Telegram DC。基于 libxposed API 102，纯 Kotlin。

- 模块包名：`io.github.muort521.tgwsgate`
- 作用域：`org.telegram.messenger`
- 模块仓库：[Xposed-Modules-Repo/io.github.muort521.tgwsgate](https://github.com/Xposed-Modules-Repo/io.github.muort521.tgwsgate)
- 链路参考：[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)（本地 MTProto → WebSocket 隧道与内置 Cloudflare 域名池）
- 支持的开源 Telegram：[xiaobaiweinuli/Telegram](https://github.com/xiaobaiweinuli/Telegram)（包名 `org.telegram.messenger`）

## 功能特性

- 进程内本地 MTProto 代理（obfuscated2 + 16 字节 secret，仅监听 `127.0.0.1`），无需单独安装 tg-ws-proxy；
- 上游链路优先走 `wss://kws<DC>.<Cloudflare 域名>/apiws`，失败时依次回退直连 `kws<DC>.web.telegram.org` 与 Telegram DC IP 的 443 原生 TCP；
- 默认内置 [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) 的 20 个 CF Proxy 域名（`proxy/config.py` 的 `CFPROXY_DEFAULT_DOMAINS`，如 `pclead.co.uk`、`offshor.co.uk`），按顺序尝试并记住最近可用的域名；某个域名返回 HTTP 429 时按 `Retry-After` 冷却（45s 起、指数退避，最长 300s），自动切到下一个；
- 自动写入 Telegram 的 `mainconfig` 代理配置（`proxy_enabled` / `proxy_ip` / `proxy_port` / `proxy_secret` / `proxy_type`），并 hook `ConnectionsManager.setProxySettings` 与 `ProxySettings.fromSharedPreferences`，启动后再分多次补写，兼容 Telegram 各版本；
- 尊重 Telegram 自带的「使用代理」开关：首次运行默认开启；之后用户在 Telegram 里手动关闭时不再强制启用；
- 在 Telegram「设置」列表中（账号与聊天设置之间）新增「TG WS Gate」入口，可逐行编辑 Cloudflare 域名，留空保存则恢复内置域名列表，修改后对新连接立即生效；
- 16 字节 secret 首次运行随机生成，保存在模块私有 SharedPreferences（`tgwsgate_prefs`）。

## 工作原理

| 环节 | 位置 | 说明 |
| --- | --- | --- |
| 本地代理 | `engine/MtProxyServer` | 监听 `127.0.0.1:1443`（被占用时自动换随机端口），解析 MTProxy obfuscated2 握手并取得目标 DC |
| 握手与加密 | `engine/MtHandshake` / `engine/CryptoContext` / `engine/AesCtr` | 校验 16 字节 secret，生成 relay init，与客户端/上游分别维护 AES-CTR 加密上下文 |
| 上游转发 | `engine/WebSocket` / `engine/MsgSplitter` | 经 Cloudflare WebSocket（`/apiws`）或直连 WebSocket 转发 MTProto 帧，保留媒体 DC（media）标记 |
| 代理注入 | `TelegramGate` | 写 `mainconfig` 预置代理 + hook `setProxySettings` / `fromSharedPreferences` + 启动补写 |
| 设置入口 | `TelegramGate` | hook `SettingsActivity.fillItems` / `onClick`，插入「TG WS Gate」行并弹出域名编辑对话框 |

## 支持环境

- Android 8.0+（minSdk 26），targetSdk 37；
- 框架：支持 libxposed API 102 的框架（Vector，或新版 LSPosed）；
- 作用域：只需勾选 `org.telegram.messenger`；
- 目标应用：开源版 Telegram —— [xiaobaiweinuli/Telegram](https://github.com/xiaobaiweinuli/Telegram)，包名 `org.telegram.messenger`。

## 使用

1. 安装模块 APK；
2. 在框架中启用模块并勾选作用域 `org.telegram.messenger`；
3. 强杀 Telegram 后重新打开，首次启动会自动生成 secret、启动本地代理并开启 Telegram 的代理开关；
4. 打开 Telegram「设置」→「TG WS Gate」，可逐行编辑 Cloudflare 域名（默认是 Flowseal/tg-ws-proxy 内置的 20 个域名，例如 `pclead.co.uk`；支持粘贴 `wss://` / `https://` 链接，会自动去掉协议、路径和端口；留空保存恢复内置列表）；
5. 需要暂时关闭代理时，直接关闭 Telegram 设置里的「使用代理」开关即可，模块不会强行打开。

## 参考项目

- [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)：本模块的本地 MTProto 代理、obfuscated2 握手、Cloudflare WebSocket 转发与内置 CF Proxy 域名池均参考该项目（MIT License）。
- [xiaobaiweinuli/Telegram](https://github.com/xiaobaiweinuli/Telegram)：本模块支持的开源 Telegram 版本，包名 `org.telegram.messenger`，模块作用域与 hook 点按该版本适配。

## 构建

环境要求：JDK 21、Android SDK 37（`build-tools 37.0.0`）、Gradle（使用仓库内 wrapper）。

Debug 包（无需签名）：

```bash
./gradlew assembleDebug
```

Release 包需要仓库根目录的 `keystore.properties`（与 `*.jks` 均被 `.gitignore` 忽略，不提交）：

```properties
storeFile=tgwsgate.jks
storePassword=<你的密码>
keyAlias=tgwsgate
keyPassword=<密钥密码>
```

```bash
./gradlew assembleRelease
```

- 产物：`app/build/outputs/apk/release/app-release.apk`（缺少 `keystore.properties` 时降级为未签名包）；
- 打包只保留 `META-INF/xposed/*` 资源；`packageRelease` 之后会移除 AGP 注入的 `META-INF/com/android/build/gradle/app-metadata.properties`，再用 `zipalign` + `apksigner` 重新对齐和签名。

## 发布到 LSPosed 模块仓库

- 模块仓库内容（`README.md` + `SUMMARY`）放在本地 `xposed-repo-io.github.muort521.tgwsgate/`（已被 `.gitignore` 忽略）；
- 需要配置的 GitHub Actions Secrets：`ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`、`LSPOSED_REPO_TOKEN`（对模块仓库有写权限的 PAT）；
- 推送 `v<versionName>` 标签（如 `v1.6.0`）后，CI 构建并签名 APK，自动在模块仓库创建 Release：标签 `<versionCode>-<versionName>`、标题 `<versionName>`、资产 `io.github.muort521.tgwsgate-<versionName>.apk`。

## 免责声明

本项目仅供学习与个人网络调试使用，请遵守当地法律法规与 Telegram 服务条款；使用内置或第三方 Cloudflare 转发域名产生的一切后果由使用者自行承担。