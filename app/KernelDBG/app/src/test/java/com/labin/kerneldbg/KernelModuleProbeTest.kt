package com.labin.kerneldbg

import org.junit.Assert.*
import org.junit.Test

class KernelModuleProbeTest {
    private val selection = KernelModuleSelection(
        KernelIdentity("5.10.136-android12-9-device", "aarch64"),
        KernelModuleDescriptor("android12-5.10", "Android Kernel Debugger 5.10", "5.10", 12, "aarch64",
            "kernel/android12-5.10/akdbg.ko", "android-kernel-debugger-5.10", "11.0",
            "5.10.209-android12-9 SMP preempt mod_unload modversions aarch64", "0".repeat(64), 11)
    )

    @Test fun absentModuleIsInstallable() {
        assertEquals(KernelModuleState.NotInstalled(selection), KernelModuleProbe.interpret("device|missing\n", selection))
    }

    @Test fun abi11ModuleAndCharacterDeviceAreReadyWithActualName() {
        for (name in listOf("android-kernel-debugger-5.10", "android-kernel-debugger", "android_kernel_debugger_5.10")) {
            assertEquals(KernelModuleState.Ready(selection, name), KernelModuleProbe.interpret("device|present\nmodule|$name|11\n", selection))
        }
    }

    @Test fun existingUnknownDebugDeviceIsNotOverwritten() {
        val state = KernelModuleProbe.interpret("device|present", selection)
        assertTrue(state is KernelModuleState.Failed)
        assertTrue((state as KernelModuleState.Failed).summary.contains("无法确认所属模块"))
    }

    @Test fun multipleLoadedModulesProduceExplicitConflict() {
        val state = KernelModuleProbe.interpret("device|present\nmodule|android-kernel-debugger|11\nmodule|android-kernel-debugger-5.10|11", selection)
        assertTrue(state is KernelModuleState.Failed)
        assertTrue((state as KernelModuleState.Failed).summary.contains("多个调试模块"))
    }

    @Test fun incompatibleOrUnreadableAbiCannotBecomeReady() {
        for (abi in listOf("10", "unreadable", "")) {
            val state = KernelModuleProbe.interpret("device|present\nmodule|android-kernel-debugger-5.10|$abi", selection)
            assertTrue(state is KernelModuleState.Failed)
            assertTrue((state as KernelModuleState.Failed).summary.contains("ABI 不兼容"))
        }
    }

    @Test fun loadedModuleWithoutCharacterDeviceReportsMissingNode() {
        val state = KernelModuleProbe.interpret("device|missing\nmodule|android-kernel-debugger-5.10|11", selection)
        assertTrue(state is KernelModuleState.Failed)
        assertTrue((state as KernelModuleState.Failed).detail.contains("字符设备不存在"))
    }

    @Test fun malformedRootOutputFailsClosed() {
        for (output in listOf("", "permission denied", "device|present\nmalformed", "device|missing\nmodule|../other|11")) {
            assertThrows(IllegalArgumentException::class.java) { KernelModuleProbe.interpret(output, selection) }
        }
    }

    @Test fun queryRejectsNamesThatCouldEscapeSysfsOrShellQuoting() {
        for (name in listOf("../other", "module'; id", "a b", "\$x")) {
            assertThrows(IllegalArgumentException::class.java) { KernelModuleProbe.command(setOf(name)) }
        }
    }
}
