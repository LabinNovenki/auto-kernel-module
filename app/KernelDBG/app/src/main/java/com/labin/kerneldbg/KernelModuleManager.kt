package com.labin.kerneldbg

import android.content.Context
import android.system.Os
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID

internal sealed interface KernelModuleState {
    val selection: KernelModuleSelection? get() = null
    data object Checking : KernelModuleState
    data class RequiresRoot(override val selection: KernelModuleSelection) : KernelModuleState
    data class NotInstalled(override val selection: KernelModuleSelection) : KernelModuleState
    data class Installing(override val selection: KernelModuleSelection?) : KernelModuleState
    data class Ready(override val selection: KernelModuleSelection, val loadedModuleName: String) : KernelModuleState
    data class Unsupported(val device: KernelIdentity, val reason: String) : KernelModuleState
    data class Failed(
        val summary: String,
        val detail: String = "",
        override val selection: KernelModuleSelection? = null
    ) : KernelModuleState
}

internal object KernelModuleManager {
    private const val CATALOG_PATH = "kernel/modules.json"
    private const val TIMEOUT_SECONDS = 20L
    private val installationMutex = Mutex()
    @Volatile private var cachedCatalog: List<KernelModuleDescriptor>? = null

    private fun readCatalog(context: Context): List<KernelModuleDescriptor> {
        cachedCatalog?.let { return it }
        val json = context.assets.open(CATALOG_PATH).bufferedReader().use { JSONObject(it.readText()) }
        require(json.getInt("schema_version") == 1 && json.getInt("kernel_abi") == 11 && json.getInt("wire_version") == 11) {
            "APP 内核模块清单版本不兼容"
        }
        val array = json.getJSONArray("modules")
        val modules = (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            KernelModuleDescriptor(
                id = item.getString("id"),
                displayName = item.getString("display_name"),
                kernelSeries = item.getString("kernel_series"),
                androidGeneration = item.getInt("android_generation"),
                architecture = item.getString("architecture"),
                assetPath = item.getString("asset_path"),
                moduleName = item.getString("module_name"),
                version = item.getString("version"),
                vermagic = item.getString("vermagic"),
                sha256 = item.getString("sha256"),
                kernelAbi = item.getInt("kernel_abi")
            )
        }
        require(modules.isNotEmpty() && modules.map { it.id }.distinct().size == modules.size) { "内核模块清单为空或重复" }
        cachedCatalog = modules
        return modules
    }

    internal fun moduleNames(context: Context): Set<String> = readCatalog(context)
        .flatMap { it.sysfsNames }.toSet() + setOf("android-kernel-debugger", "android_kernel_debugger")

    private fun deviceIdentity(): KernelIdentity = Os.uname().let { KernelIdentity(it.release, it.machine) }

    private fun inspect(selection: KernelModuleSelection, names: Set<String>): KernelModuleState {
        // Root authorization does not elevate the app's own SELinux domain.
        // Read sysfs metadata in the authorized su child, including on devices
        // that deny untrusted_app access to generic sysfs files.
        val result = RootShell.run(KernelModuleProbe.command(names), timeoutSeconds = 3)
        if (result.timedOut) return KernelModuleState.Failed("读取内核模块状态超时", "Root 状态查询未在 3 秒内返回", selection)
        if (result.exitCode != 0) return KernelModuleState.Failed("无法读取内核模块状态", result.output.ifBlank { "Root 状态查询失败（${result.exitCode}）" }, selection)
        return KernelModuleProbe.interpret(result.output, selection)
    }

    suspend fun check(context: Context, rootGranted: Boolean = true): KernelModuleState = withContext(Dispatchers.IO) {
        val device = try { deviceIdentity() } catch (error: Exception) {
            return@withContext KernelModuleState.Failed("无法读取当前内核版本", error.message.orEmpty())
        }
        try {
            val selection = KernelModuleSelector.select(device, readCatalog(context))
            if (rootGranted) inspect(selection, moduleNames(context)) else KernelModuleState.RequiresRoot(selection)
        } catch (error: UnsupportedKernelException) {
            KernelModuleState.Unsupported(device, error.message.orEmpty())
        } catch (error: Exception) {
            KernelModuleState.Failed("无法读取内核模块状态", error.message.orEmpty())
        }
    }

    suspend fun install(context: Context): KernelModuleState = withContext(Dispatchers.IO) {
        installationMutex.withLock {
            val state = check(context)
            if (state !is KernelModuleState.NotInstalled) return@withLock state
            val selection = state.selection
            var temporaryDirectory: String? = null
            try {
                val bytes = context.assets.open(selection.module.assetPath).use { it.readBytes() }
                selection.module.verifyAsset(bytes)
                // A private, unpredictable directory prevents another /tmp user
                // from replacing the module between validation and insmod.
                temporaryDirectory = "/data/local/tmp/akdbg-app-${UUID.randomUUID()}"
                val temporaryPath = "$temporaryDirectory/module.ko"
                val loader = "if [ -x /data/adb/ksu/bin/ksud ] && /data/adb/ksu/bin/ksud debug insmod --help >/dev/null 2>&1; then " +
                    "/data/adb/ksu/bin/ksud debug insmod '$temporaryPath'; " +
                    "elif [ -x /system/bin/insmod ]; then /system/bin/insmod '$temporaryPath'; " +
                    "elif [ -x /vendor/bin/insmod ]; then /vendor/bin/insmod '$temporaryPath'; " +
                    "else /system/bin/toybox insmod '$temporaryPath'; fi"
                val command = "umask 077; mkdir '$temporaryDirectory' || exit 1; " +
                    "trap \"rm -f '$temporaryPath'; rmdir '$temporaryDirectory' 2>/dev/null\" EXIT HUP INT TERM; " +
                    "cat > '$temporaryPath' && chmod 0600 '$temporaryPath' || exit 1; " +
                    "if $loader; then exit 0; else echo 'kernel module diagnostics:'; dmesg 2>&1 | tail -n 30; exit 1; fi"
                val result = RootShell.run(command, bytes, TIMEOUT_SECONDS)
                if (result.timedOut) {
                    return@withLock KernelModuleState.Failed("加载内核模块超时", "加载器未在 $TIMEOUT_SECONDS 秒内返回。请刷新模块状态。", selection)
                }
                val current = inspect(selection, moduleNames(context))
                if (result.exitCode == 0 && current is KernelModuleState.Ready) {
                    current
                } else {
                    KernelModuleState.Failed(
                        "内核模块安装失败（退出码 ${result.exitCode}）",
                        "${selection.description}\n设备：${selection.device.release}\n模块：${selection.module.vermagic}\n" +
                            result.output.ifBlank { "加载器未返回错误文本，模块或 /dev/akdbg 未就绪" }, selection
                    )
                }
            } catch (error: Exception) {
                KernelModuleState.Failed("无法加载所选内核模块", error.message.orEmpty(), selection)
            } finally {
                // The shell trap covers ordinary failures. A separate cleanup
                // also covers timeout/cancellation or a killed su process.
                temporaryDirectory?.let { path ->
                    runCatching { RootShell.run("rm -f '$path/module.ko'; rmdir '$path' 2>/dev/null", timeoutSeconds = 3) }
                }
            }
        }
    }
}
