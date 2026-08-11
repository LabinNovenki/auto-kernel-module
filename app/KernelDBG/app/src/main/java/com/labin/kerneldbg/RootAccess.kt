package com.labin.kerneldbg

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

internal enum class RootAccessState {
    Checking,
    Granted,
    Denied,
    SuUnavailable,
    Failed
}

internal object RootAccess {
    private const val SU_PATH = "/system/bin/su"
    private const val TIMEOUT_SECONDS = 10L

    suspend fun request(): RootAccessState = withContext(Dispatchers.IO) {
        val su = File(SU_PATH)
        if (!su.isFile || !su.canExecute()) return@withContext RootAccessState.SuUnavailable

        var process: Process? = null
        try {
            process = ProcessBuilder(SU_PATH, "-c", "id")
                .redirectErrorStream(true)
                .start()

            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return@withContext RootAccessState.Failed
            }

            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (process.exitValue() == 0 && output.contains("uid=0")) {
                RootAccessState.Granted
            } else {
                RootAccessState.Denied
            }
        } catch (_: SecurityException) {
            RootAccessState.Denied
        } catch (_: Exception) {
            RootAccessState.Failed
        } finally {
            process?.inputStream?.close()
            process?.errorStream?.close()
            process?.outputStream?.close()
            process?.destroy()
        }
    }
}
