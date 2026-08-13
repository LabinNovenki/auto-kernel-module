package com.labin.kerneldbg

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

internal object PcDebuggerConnection {
    private const val SU_PATH = "/system/bin/su"
    private const val STATE_PATH = "/data/local/tmp/kerneldbg_pc_connected"
    private const val TIMEOUT_SECONDS = 3L

    suspend fun isConnected(): Boolean = withContext(Dispatchers.IO) {
        if (!File(SU_PATH).canExecute()) return@withContext false

        val command =
            "pid=\$(cat $STATE_PATH 2>/dev/null) || exit 1; " +
                "case \"\$pid\" in ''|*[!0-9]*) exit 1;; esac; " +
                "[ -r /proc/\$pid/cmdline ] || exit 1; " +
                "tr '\\000' ' ' < /proc/\$pid/cmdline | grep -q 'akdbg-bridge'"
        var process: Process? = null
        try {
            process = ProcessBuilder(SU_PATH, "-c", command)
                .redirectErrorStream(true)
                .start()
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return@withContext false
            }
            process.exitValue() == 0
        } catch (_: Exception) {
            false
        } finally {
            process?.inputStream?.close()
            process?.errorStream?.close()
            process?.outputStream?.close()
            process?.destroy()
        }
    }
}
