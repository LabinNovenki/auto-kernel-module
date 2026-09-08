package com.labin.kerneldbg

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

internal data class PcDebuggerStatus(
    val connected: Boolean = false,
    val moduleVersion: String = "未知",
    val kernelAbi: String = "未知",
    val kernelRelease: String = "未知",
    val diagnostic: String = "等待 Root 授权"
)

internal object PcDebuggerConnection {
    private const val SU_PATH = "/system/bin/su"
    private const val STATE_PATH = "/data/local/tmp/kerneldbg_pc_connected"
    private const val TIMEOUT_SECONDS = 3L

    suspend fun readStatus(): PcDebuggerStatus = withContext(Dispatchers.IO) {
        if (!File(SU_PATH).canExecute()) return@withContext PcDebuggerStatus(diagnostic = "su 不可用")

        val command =
            "connected=no; pid=\$(cat $STATE_PATH 2>/dev/null); " +
                "case \"\$pid\" in ''|*[!0-9]*) ;; *) " +
                "if [ -r /proc/\$pid/cmdline ] && tr '\\000' ' ' < /proc/\$pid/cmdline | grep -q 'akdbg-bridge'; then connected=yes; fi;; esac; " +
                "echo \$connected; " +
                "cat /sys/module/android-kernel-debugger/version 2>/dev/null || echo unknown; " +
                "cat /sys/module/android-kernel-debugger/parameters/abi_version 2>/dev/null || echo unknown; " +
                "uname -r"
        var process: Process? = null
        try {
            process = ProcessBuilder(SU_PATH, "-c", command)
                .redirectErrorStream(true)
                .start()
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return@withContext PcDebuggerStatus(diagnostic = "状态读取超时")
            }
            val lines = process.inputStream.bufferedReader().use { it.readText().trim().lines() }
            if (process.exitValue() != 0 || lines.size != 4) {
                PcDebuggerStatus(diagnostic = "状态读取失败（${process.exitValue()}）")
            } else {
                fun value(index: Int) = lines[index].takeIf { it.isNotBlank() && it != "unknown" } ?: "未知"
                PcDebuggerStatus(lines[0] == "yes", value(1), value(2), value(3),
                    if (lines[2] == "unknown") "模块未加载或旧模块未提供版本信息" else "版本来自已加载模块")
            }
        } catch (error: Exception) {
            PcDebuggerStatus(diagnostic = error.message ?: "状态读取失败")
        } finally {
            process?.inputStream?.close()
            process?.errorStream?.close()
            process?.outputStream?.close()
            process?.destroy()
        }
    }
}
