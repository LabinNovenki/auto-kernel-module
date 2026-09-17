package com.labin.kerneldbg

import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

internal data class RootCommandResult(val exitCode: Int, val output: String, val timedOut: Boolean = false)

internal object RootShell {
    fun run(command: String, input: ByteArray? = null, timeoutSeconds: Long): RootCommandResult {
        val process = ProcessBuilder("/system/bin/su", "-c", command).redirectErrorStream(true).start()
        val output = StringBuilder()
        val inputFailure = AtomicReference<Exception?>()
        val reader = thread(name = "akdbg-root-output", isDaemon = true) {
            runCatching {
                process.inputStream.bufferedReader().use { stream ->
                    val buffer = CharArray(2048)
                    while (true) {
                        val count = stream.read(buffer)
                        if (count < 0) break
                        synchronized(output) {
                            output.append(buffer, 0, count)
                            if (output.length > 32768) output.delete(0, output.length - 32768)
                        }
                    }
                }
            }
        }
        val writer = thread(name = "akdbg-root-input", isDaemon = true) {
            try { process.outputStream.use { if (input != null) it.write(input) } }
            catch (error: Exception) { inputFailure.set(error) }
        }
        try {
            val completed = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!completed) process.destroyForcibly()
            reader.join(1000)
            writer.join(1000)
            val text = synchronized(output) { output.toString().trim() }
            if (!completed) return RootCommandResult(-1, text, timedOut = true)
            val exit = process.exitValue()
            if (exit == 0) inputFailure.get()?.let { throw it }
            return RootCommandResult(exit, text)
        } finally {
            runCatching { process.outputStream.close() }
            runCatching { process.inputStream.close() }
            runCatching { process.errorStream.close() }
            process.destroy()
        }
    }
}
