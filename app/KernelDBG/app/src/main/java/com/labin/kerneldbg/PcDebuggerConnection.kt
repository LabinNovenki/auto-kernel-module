package com.labin.kerneldbg

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

internal data class PcDebuggerStatus(
    val connected: Boolean = false,
    val moduleVersion: String = "未知",
    val kernelAbi: String = "未知",
    val kernelRelease: String = "未知",
    val diagnostic: String = "等待 Root 授权",
    val moduleName: String = "未知"
)

internal object PcDebuggerConnection {
    private const val SU_PATH = "/system/bin/su"
    private const val STATE_PATH = "/data/local/tmp/kerneldbg_pc_connected"

    suspend fun readStatus(context: Context): PcDebuggerStatus = withContext(Dispatchers.IO) {
        if (!File(SU_PATH).canExecute()) return@withContext PcDebuggerStatus(diagnostic = "su 不可用")
        try {
            val names = KernelModuleManager.moduleNames(context).joinToString(" ") { "'$it'" }
            val command =
                "connected=no; pid=\$(cat $STATE_PATH 2>/dev/null); " +
                    "case \"\$pid\" in ''|*[!0-9]*) ;; *) " +
                    "if [ -r /proc/\$pid/cmdline ] && tr '\\000' ' ' < /proc/\$pid/cmdline | grep -q 'akdbg-bridge'; then connected=yes; fi;; esac; " +
                    "echo \$connected; module=unknown; for candidate in $names; do " +
                    "if [ -d /sys/module/\$candidate ]; then module=\$candidate; break; fi; done; " +
                    "cat /sys/module/\$module/version 2>/dev/null || echo unknown; " +
                    "cat /sys/module/\$module/parameters/abi_version 2>/dev/null || echo unknown; " +
                    "uname -r; echo \$module"
            val result = RootShell.run(command, timeoutSeconds = 3)
            val lines = result.output.lines()
            if (result.timedOut) {
                PcDebuggerStatus(diagnostic = "状态读取超时")
            } else if (result.exitCode != 0 || lines.size != 5) {
                PcDebuggerStatus(diagnostic = "状态读取失败（${result.exitCode}）")
            } else {
                fun value(index: Int) = lines[index].takeIf { it.isNotBlank() && it != "unknown" } ?: "未知"
                PcDebuggerStatus(lines[0] == "yes", value(1), value(2), value(3),
                    if (lines[2] == "unknown") "模块未加载或未提供版本信息" else "版本来自已加载模块 ${value(4)}", value(4))
            }
        } catch (error: Exception) {
            PcDebuggerStatus(diagnostic = error.message ?: "状态读取失败")
        }
    }
}
