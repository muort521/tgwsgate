import java.io.File
import java.io.FileInputStream
import java.util.Properties
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

plugins {
    id("com.android.application")
}

// 签名信息只从 keystore.properties 读取（该文件与 *.jks 均被 .gitignore 忽略）。
// 文件不存在时 Release 构建降级为未签名产物；CI 由 Secrets 在构建前还原该文件。
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties()
if (keystorePropsFile.isFile) {
    FileInputStream(keystorePropsFile).use { keystoreProps.load(it) }
}
val hasReleaseKeystore = keystorePropsFile.isFile

fun keystoreProp(name: String): String =
    keystoreProps.getProperty(name)?.takeIf { it.isNotBlank() }
        ?: error("keystore.properties 缺少必填字段: $name")

android {
    // LSPosed / Xposed 模块仓库要求 applicationId 使用 io.github.<GitHub 用户名> 前缀
    namespace = "io.github.muort521.tgwsgate"

    // libxposed api 102.0.0 的 aar-metadata 要求 minCompileSdk=37
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "io.github.muort521.tgwsgate"
        minSdk = 26
        targetSdk = 37
        versionCode = 7
        versionName = "1.6.0"
    }

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = rootProject.file(keystoreProp("storeFile"))
                storePassword = keystoreProp("storePassword")
                keyAlias = keystoreProp("keyAlias")
                keyPassword = keystoreProp("keyPassword")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    buildTypes {
        getByName("release") {
            if (hasReleaseKeystore) {
                signingConfig = signingConfigs.getByName("release")
            } else {
                logger.warn("未找到 keystore.properties，Release 包将以未签名方式产出")
            }
            vcsInfo {
                include = false
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        getByName("debug") {
            isMinifyEnabled = false
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    // 只打包 META-INF/xposed/*（module.prop / scope.list / java_init.list），
    // 其余 Java 资源全部排除，与 E:\AI\screenshot 的 LSPosed 模块打包方式一致。
    packaging {
        resources {
            merges += "META-INF/xposed/*"
            excludes += "**"
        }
    }
}

dependencies {
    // compileOnly：API 102 的 libxposed 桩，绝对不打进 APK
    compileOnly("io.github.libxposed:api:102.0.0")
    compileOnly("androidx.annotation:annotation:1.9.1")

    testImplementation("junit:junit:4.13.2")
}

// =============================================================================
// 移除 AGP 强制注入的 app-metadata.properties（重签名后处理）
// =============================================================================
// META-INF/com/android/build/gradle/app-metadata.properties 由 packageRelease
// 直接注入 APK，绕过资源合并流程，packaging.resources.excludes 对其无效
// （AGP 9.2.1 实测确认），也没有官方 DSL 可以关闭。
// version-control-info.textproto 已由 buildType 的 vcsInfo { include = false }
// 从源头关闭，不需要在这里处理。
// 方案：在 packageRelease 之后用 Zip API 从 APK 删除该 entry，
//       再用 zipalign + apksigner 重新对齐和签名。
// =============================================================================

// 需要从 APK 中移除的文件
private val metadataToStrip = setOf(
    "META-INF/com/android/build/gradle/app-metadata.properties"
)

// 在 doLast 中执行外部命令（Gradle exec 在 doLast 闭包中不可用，改用 ProcessBuilder）
fun runCommand(vararg args: String) {
    val process = ProcessBuilder(*args)
        .redirectErrorStream(true)
        .start()
    val output = process.inputStream.bufferedReader().readText()
    val exitCode = process.waitFor()
    if (exitCode != 0) {
        throw GradleException("命令执行失败 (exit=$exitCode): ${args.joinToString(" ")}\n$output")
    }
}

// 从 local.properties 或环境变量读取 Android SDK 路径
fun findSdkDir(): File {
    val localProps = rootProject.file("local.properties")
    if (localProps.exists()) {
        val props = Properties()
        FileInputStream(localProps).use { props.load(it) }
        val sdkDir = props.getProperty("sdk.dir")
        if (sdkDir != null) {
            return File(sdkDir.replace("\\:", ":"))
        }
    }
    val env = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
    if (env != null) {
        return File(env)
    }
    throw GradleException("找不到 Android SDK 路径，请设置 local.properties 中的 sdk.dir 或 ANDROID_HOME")
}

tasks.matching { it.name == "packageRelease" }.configureEach {
    doLast {
        // 未配置签名（无 keystore.properties）时跳过，产物保持未签名
        val signing = android.signingConfigs.findByName("release")
        if (signing == null || signing.storeFile == null) {
            return@doLast
        }
        val apk = outputs.files.asFileTree.files.firstOrNull { it.extension == "apk" } ?: return@doLast
        val sdkDir = findSdkDir()
        val btDir = File(sdkDir, "build-tools/${android.buildToolsVersion}")
        val isWindows = System.getProperty("os.name").lowercase().contains("win")
        val zipalign = File(btDir, if (isWindows) "zipalign.exe" else "zipalign")
        val apksigner = File(btDir, if (isWindows) "apksigner.bat" else "apksigner")

        val stripped = File(apk.parentFile, "${apk.nameWithoutExtension}-stripped.apk")
        val aligned = File(apk.parentFile, "${apk.nameWithoutExtension}-aligned.apk")

        try {
            // 1. 从 APK 中删除无用的元数据 entry
            val zipIn = ZipFile(apk)
            try {
                val zipOut = ZipOutputStream(stripped.outputStream())
                try {
                    val entries = zipIn.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.name !in metadataToStrip) {
                            val newEntry = ZipEntry(entry.name)
                            newEntry.time = entry.time
                            // 保持原始压缩方法：Android 11+ 要求 resources.arsc
                            // 未压缩（STORED）并在 4 字节边界对齐，否则安装失败
                            if (entry.method == ZipEntry.STORED) {
                                newEntry.method = ZipEntry.STORED
                                newEntry.size = entry.size
                                newEntry.crc = entry.crc
                                newEntry.compressedSize = entry.size
                            } else {
                                newEntry.method = ZipEntry.DEFLATED
                            }
                            zipOut.putNextEntry(newEntry)
                            if (!entry.isDirectory) {
                                zipIn.getInputStream(entry).copyTo(zipOut)
                            }
                            zipOut.closeEntry()
                        }
                    }
                } finally {
                    zipOut.close()
                }
            } finally {
                zipIn.close()
            }

            // 2. zipalign 对齐
            runCommand(zipalign.absolutePath, "-f", "4", stripped.absolutePath, aligned.absolutePath)

            // 3. apksigner 重新签名（覆盖原始 APK）
            runCommand(
                apksigner.absolutePath, "sign",
                "--ks", signing.storeFile!!.absolutePath,
                "--ks-pass", "pass:${signing.storePassword!!}",
                "--ks-key-alias", signing.keyAlias!!,
                "--key-pass", "pass:${signing.keyPassword!!}",
                "--out", apk.absolutePath,
                aligned.absolutePath
            )
        } finally {
            stripped.delete()
            aligned.delete()
        }

        logger.lifecycle("已从 APK 中移除 AGP 构建元数据: ${metadataToStrip.joinToString()}")
    }
}