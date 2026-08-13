package com.labin.kerneldbg

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

internal sealed interface KernelModuleState {
    data object Checking : KernelModuleState
    data object NotInstalled : KernelModuleState
    data object Installing : KernelModuleState
    data object Ready : KernelModuleState
    data class Failed(val summary: String, val detail: String = "") : KernelModuleState
}

internal object KernelModuleManager {
    // This must match the name embedded in the remotely built .ko. The
    // misc-device name remains "akdbg", but /sys/module uses this name.
    private const val MODULE_NAME = "android-kernel-debugger"
    private const val ASSET_PATH = "kernel/akdbg.ko"
    private const val TIMEOUT_SECONDS = 20L

    suspend fun check(): KernelModuleState = withContext(Dispatchers.IO) {
        try {
            if (isLoaded()) KernelModuleState.Ready else KernelModuleState.NotInstalled
        } catch (error: Exception) {
            KernelModuleState.Failed("无法读取内核模块状态", error.message.orEmpty())
        }
    }

    suspend fun install(context: Context): KernelModuleState = withContext(Dispatchers.IO) {
        try {
            if (isLoaded()) return@withContext KernelModuleState.Ready
        } catch (error: Exception) {
            return@withContext KernelModuleState.Failed(
                "无法确认内核模块状态",
                error.message.orEmpty()
            )
        }

        var process: Process? = null
        try {
            val temporaryPath = "/data/local/tmp/akdbg-${android.os.Process.myPid()}.ko"
            // KernelSU's helper reads the module and invokes init_module from its
            // privileged daemon domain. On enforcing devices this is more reliable
            // than executing the toolbox insmod applet from an ordinary su shell.
            val loader = "if [ -x /data/adb/ksu/bin/ksud ]; then /data/adb/ksu/bin/ksud debug insmod '$temporaryPath'; " +
                "elif [ -x /system/bin/insmod ]; then /system/bin/insmod '$temporaryPath'; " +
                "elif [ -x /vendor/bin/insmod ]; then /vendor/bin/insmod '$temporaryPath'; " +
                "else /system/bin/toybox insmod '$temporaryPath'; fi"
            val command = "umask 077; rm -f '$temporaryPath'; " +
                "cat > '$temporaryPath' && chmod 0600 '$temporaryPath' && " +
                "ls -l '$temporaryPath' && " +
                "if $loader; then rm -f '$temporaryPath'; exit 0; " +
                "else echo '--- kernel module diagnostics ---'; " +
                "dmesg 2>&1 | tail -n 40; rm -f '$temporaryPath'; exit 1; fi"
            process = ProcessBuilder("/system/bin/su", "-c", command)
                .redirectErrorStream(true)
                .start()

            /*
             * Stream the APK asset into the already-root shell. The root
             * process creates the file in /data/local/tmp, so it never has
             * to traverse the untrusted app's private data directory.
             */
            context.assets.open(ASSET_PATH).use { moduleAsset ->
                process.outputStream.use { rootStdin -> moduleAsset.copyTo(rootStdin) }
            }

            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return@withContext KernelModuleState.Failed("加载内核模块超时", "init_module 未在 ${TIMEOUT_SECONDS} 秒内返回")
            }

            val output = process.inputStream.bufferedReader().use { it.readText().trim() }
            if (process.exitValue() == 0 && isLoaded()) {
                KernelModuleState.Ready
            } else {
                KernelModuleState.Failed(
                    summary = "内核模块安装失败（退出码 ${process.exitValue()}）",
                    detail = output.ifBlank { "模块加载器未返回错误文本，且 /sys/module/$MODULE_NAME 不存在" }
                )
            }
        } catch (error: Exception) {
            KernelModuleState.Failed("无法执行 init_module 加载流程", error.message.orEmpty())
        } finally {
            process?.inputStream?.close()
            process?.errorStream?.close()
            process?.outputStream?.close()
            process?.destroy()
        }
    }

    /*
     * Android SELinux denies untrusted_app direct access to /proc/modules.
     * A loaded module always has a kobject below /sys/module, which can be
     * checked without parsing procfs and avoids crashing on proc_modules AVCs.
     */
    private fun isLoaded(): Boolean = File("/sys/module/$MODULE_NAME").isDirectory

}
