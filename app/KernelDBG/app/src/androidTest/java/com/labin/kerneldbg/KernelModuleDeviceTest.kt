package com.labin.kerneldbg

import android.system.Os
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class KernelModuleDeviceTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun packagedCatalogContainsBothVerifiedArm64Modules() {
        val json = context.assets.open("kernel/modules.json").bufferedReader().use { JSONObject(it.readText()) }
        assertEquals(11, json.getInt("kernel_abi"))
        val modules = json.getJSONArray("modules")
        assertEquals(2, modules.length())
        val targets = mutableSetOf<String>()
        repeat(modules.length()) { index ->
            val item = modules.getJSONObject(index)
            targets.add(item.getString("id"))
            val descriptor = KernelModuleDescriptor(
                item.getString("id"), item.getString("display_name"), item.getString("kernel_series"),
                item.getInt("android_generation"), item.getString("architecture"), item.getString("asset_path"),
                item.getString("module_name"), item.getString("version"), item.getString("vermagic"),
                item.getString("sha256"), item.getInt("kernel_abi")
            )
            descriptor.verifyAsset(context.assets.open(descriptor.assetPath).use { it.readBytes() })
        }
        assertEquals(setOf("android12-5.10", "android16-6.12"), targets)
    }

    /** Opt in only on the dedicated rooted test device. Never unloads a module. */
    @Test fun rootInstallSelectsCurrentKernelAndIsIdempotent() = runBlocking {
        val arguments = InstrumentationRegistry.getArguments()
        assumeTrue("Pass -e akdbgInstallModule true to install on the dedicated test device", arguments.getString("akdbgInstallModule") == "true")
        assertEquals("APP root authorization required", RootAccessState.Granted, RootAccess.request())
        val before = KernelModuleManager.check(context)
        assertTrue("Unexpected initial module state: $before", before is KernelModuleState.NotInstalled || before is KernelModuleState.Ready)
        if (arguments.getString("akdbgRequireUnloaded") == "true") {
            assertTrue("Test requires a fresh APP-side installation", before is KernelModuleState.NotInstalled)
        }
        val first = KernelModuleManager.install(context)
        assertTrue("APP module installation failed: $first", first is KernelModuleState.Ready)
        val ready = first as KernelModuleState.Ready
        val uname = Os.uname()
        assertEquals(uname.release, ready.selection.device.release)
        val expectedSeries = arguments.getString("akdbgExpectedSeries")
        if (expectedSeries != null) assertEquals(expectedSeries, ready.selection.module.kernelSeries)
        assertEquals(11, ready.selection.module.kernelAbi)
        assertTrue(ready.loadedModuleName in KernelModuleManager.moduleNames(context))
        assertEquals(ready, KernelModuleManager.check(context))
        assertEquals("Repeated installation must not reload the active module", ready, KernelModuleManager.install(context))
        val temporaryFiles = RootShell.run("find /data/local/tmp -maxdepth 1 -name 'akdbg-app-*' -print", timeoutSeconds = 3)
        assertEquals(0, temporaryFiles.exitCode)
        assertTrue("APP left temporary module files: ${temporaryFiles.output}", temporaryFiles.output.isBlank())
    }
}
