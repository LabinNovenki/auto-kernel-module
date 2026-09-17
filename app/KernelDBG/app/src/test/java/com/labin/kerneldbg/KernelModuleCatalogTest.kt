package com.labin.kerneldbg

import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

class KernelModuleCatalogTest {
    private fun descriptor(series: String, android: Int, hash: String = "0".repeat(64)) = KernelModuleDescriptor(
        id = "android$android-$series", displayName = "Android Kernel Debugger $series", kernelSeries = series,
        androidGeneration = android, architecture = "aarch64", assetPath = "kernel/android$android-$series/akdbg.ko",
        moduleName = "android-kernel-debugger-$series".replace('.', '_'), version = "11.0",
        vermagic = "$series.209-android$android-9 SMP preempt mod_unload modversions aarch64", sha256 = hash, kernelAbi = 11
    )
    private val modules = listOf(descriptor("5.10", 12), descriptor("6.12", 16))

    @Test fun selectsAndroid12KernelOnUpgradedPhone() {
        val selection = KernelModuleSelector.select(KernelIdentity("5.10.136-android12-9-g81d5e4dbea54", "aarch64"), modules)
        assertEquals("android12-5.10", selection.module.id)
        assertEquals("5.10", selection.device.series)
        assertEquals(12, selection.device.androidGeneration)
    }

    @Test fun selectsAndroid16KernelWithVendorSuffix() {
        val selection = KernelModuleSelector.select(KernelIdentity("6.12.23-android16-5-g6928909e3148-abogki444322847-4k", "aarch64"), modules)
        assertEquals("android16-6.12", selection.module.id)
    }

    @Test fun neverSubstitutesAnotherAndroidGeneration() {
        assertThrows(UnsupportedKernelException::class.java) {
            KernelModuleSelector.select(KernelIdentity("5.10.209-android13-9", "aarch64"), modules)
        }
    }

    @Test fun rejectsUnknownSeriesArchitectureOrMissingGeneration() {
        listOf(
            KernelIdentity("6.1.1-android14-1", "aarch64"),
            KernelIdentity("5.10.136-vendor", "aarch64"),
            KernelIdentity("5.10.136-android12-9", "x86_64"),
            KernelIdentity("5.10.136-android12-9", "armv7l"),
            KernelIdentity("not-a-kernel", "aarch64")
        ).forEach { device ->
            assertThrows(device.toString(), UnsupportedKernelException::class.java) { KernelModuleSelector.select(device, modules) }
        }
    }

    @Test fun rejectsAmbiguousCatalogInsteadOfDependingOnOrder() {
        assertThrows(UnsupportedKernelException::class.java) {
            KernelModuleSelector.select(KernelIdentity("5.10.136-android12-9", "aarch64"), modules + modules.first())
        }
    }

    @Test fun derivesSysfsNamesFromElfIncludingLegacyNormalization() {
        val module = descriptor("5.10", 12).copy(moduleName = "android-kernel-debugger-5_10")
        assertEquals(setOf("android-kernel-debugger-5_10", "android_kernel_debugger_5_10"), module.sysfsNames)
    }

    @Test fun validatesMetadataOnlyWithinElfModinfo() {
        val module = descriptor("5.10", 12)
        val bytes = elf(module)
        assertEquals(module.moduleName, KernelModuleElf.readMetadata(bytes)["name"])
        module.copy(sha256 = hash(bytes)).verifyAsset(bytes)
    }

    @Test fun rejectsTamperedAsset() {
        val module = descriptor("5.10", 12)
        val bytes = elf(module)
        val expected = module.copy(sha256 = hash(bytes))
        bytes[bytes.lastIndex] = 1
        assertThrows(IllegalArgumentException::class.java) { expected.verifyAsset(bytes) }
    }

    @Test fun rejectsWrongMachineEvenWhenHashMatches() {
        val module = descriptor("5.10", 12)
        val bytes = elf(module).also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putShort(18, 62) }
        assertThrows(IllegalArgumentException::class.java) { module.copy(sha256 = hash(bytes)).verifyAsset(bytes) }
    }

    @Test fun rejectsMetadataForDifferentKernel() {
        val module = descriptor("5.10", 12)
        val bytes = elf(module)
        assertThrows(IllegalArgumentException::class.java) {
            module.copy(kernelSeries = "6.12", sha256 = hash(bytes)).verifyAsset(bytes)
        }
    }

    @Test fun rejectsMismatchInModuleNameVersionOrVermagic() {
        val module = descriptor("5.10", 12)
        val bytes = elf(module)
        val expected = module.copy(sha256 = hash(bytes))
        listOf(
            expected.copy(moduleName = "other-module"), expected.copy(version = "10.0"),
            expected.copy(vermagic = "5.10.136-android12-9 aarch64")
        ).forEach { candidate -> assertThrows(IllegalArgumentException::class.java) { candidate.verifyAsset(bytes) } }
    }

    @Test fun rejectsMalformedElfWithoutOutOfBoundsReads() {
        val good = elf(descriptor("5.10", 12))
        val invalid = listOf(
            good.copyOf(63),
            good.copyOf().also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putLong(40, Long.MAX_VALUE) },
            good.copyOf().also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putLong(64 + 128 + 24, Long.MAX_VALUE) },
            good.copyOf().also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putShort(62, 0) }
        )
        invalid.forEach { bytes -> assertThrows(IllegalArgumentException::class.java) { KernelModuleElf.readMetadata(bytes) } }
    }

    @Test fun rejectsWrongAbiOrUnsafeAssetPaths() {
        val module = descriptor("5.10", 12)
        assertThrows(IllegalArgumentException::class.java) { module.copy(kernelAbi = 10) }
        assertThrows(IllegalArgumentException::class.java) { module.copy(assetPath = "kernel/../../other.ko") }
        assertThrows(IllegalArgumentException::class.java) { module.copy(id = "..", assetPath = "kernel/../akdbg.ko") }
        assertThrows(IllegalArgumentException::class.java) { module.copy(moduleName = "module'; reboot") }
    }

    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun elf(module: KernelModuleDescriptor): ByteArray {
        val names = "\u0000.shstrtab\u0000.modinfo\u0000".toByteArray()
        val info = "name=${module.moduleName}\u0000version=${module.version}\u0000vermagic=${module.vermagic}\u0000".toByteArray()
        val bytes = ByteArray(64 + 3 * 64 + names.size + info.size)
        byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2, 1).copyInto(bytes)
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buffer.putShort(16, 1).putShort(18, 183).putLong(40, 64).putShort(58, 64).putShort(60, 3).putShort(62, 1)
        buffer.putInt(128, 1).putLong(128 + 24, 256).putLong(128 + 32, names.size.toLong())
        buffer.putInt(192, 11).putLong(192 + 24, (256 + names.size).toLong()).putLong(192 + 32, info.size.toLong())
        names.copyInto(bytes, 256)
        info.copyInto(bytes, 256 + names.size)
        return bytes
    }
}
