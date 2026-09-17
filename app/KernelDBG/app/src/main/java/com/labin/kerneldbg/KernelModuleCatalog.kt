package com.labin.kerneldbg

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

internal data class KernelIdentity(val release: String, val machine: String) {
    val series: String? = Regex("^(\\d+\\.\\d+)\\.\\d+(?:[-+.]|$)").find(release)?.groupValues?.get(1)
    // Android OS version is intentionally not used: an upgraded phone can still
    // run its original Android 12 GKI kernel.
    val androidGeneration: Int? = Regex("(?:^|-)android(\\d+)(?:-|$)")
        .find(release)?.groupValues?.get(1)?.toIntOrNull()
    val isArm64: Boolean = machine == "aarch64" || machine == "arm64"
}

internal data class KernelModuleDescriptor(
    val id: String,
    val displayName: String,
    val kernelSeries: String,
    val androidGeneration: Int,
    val architecture: String,
    val assetPath: String,
    val moduleName: String,
    val version: String,
    val vermagic: String,
    val sha256: String,
    val kernelAbi: Int
) {
    init {
        require(Regex("[a-zA-Z0-9][a-zA-Z0-9._-]*").matches(id)) { "非法模块 ID" }
        require(Regex("[a-zA-Z0-9_][a-zA-Z0-9._-]*").matches(moduleName)) { "非法内核模块名称" }
        require(assetPath == "kernel/$id/akdbg.ko") { "非法内核模块资源路径" }
        require(Regex("[0-9a-f]{64}").matches(sha256)) { "非法模块 SHA-256" }
        require(architecture == "aarch64") { "模块架构必须为 ARM64" }
        require(kernelAbi == 11) { "APP 不支持模块 ABI $kernelAbi" }
    }

    val sysfsNames: Set<String> get() = setOf(moduleName, moduleName.replace('-', '_'))

    fun verifyAsset(bytes: ByteArray) {
        val actualHash = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        require(actualHash == sha256) { "模块 SHA-256 校验失败：$id" }
        val metadata = KernelModuleElf.readMetadata(bytes)
        require(metadata["name"] == moduleName) { "模块名称与清单不一致" }
        require(metadata["version"] == version && version == "$kernelAbi.0") { "模块版本与 ABI 不一致" }
        require(metadata["vermagic"] == vermagic) { "模块 vermagic 与清单不一致" }
        val identity = KernelIdentity(vermagic.substringBefore(' '), architecture)
        require(identity.series == kernelSeries && identity.androidGeneration == androidGeneration) {
            "模块 vermagic 与目标内核系列不一致"
        }
    }
}

internal data class KernelModuleSelection(val device: KernelIdentity, val module: KernelModuleDescriptor) {
    val description: String get() = "${module.displayName} · Android ${module.androidGeneration} GKI · ABI ${module.kernelAbi}"
}

internal class UnsupportedKernelException(message: String) : IllegalArgumentException(message)

internal object KernelModuleSelector {
    fun select(device: KernelIdentity, modules: List<KernelModuleDescriptor>): KernelModuleSelection {
        if (!device.isArm64) throw UnsupportedKernelException("不支持当前架构 ${device.machine}，模块仅适用于 ARM64")
        if (device.series == null || device.androidGeneration == null) {
            throw UnsupportedKernelException("无法识别内核 GKI 版本：${device.release}。为避免误加载，未选择模块")
        }
        val matches = modules.filter {
            it.kernelSeries == device.series && it.androidGeneration == device.androidGeneration && it.architecture == "aarch64"
        }
        if (matches.isEmpty()) {
            val supported = modules.joinToString("、") { "Android ${it.androidGeneration} / ${it.kernelSeries}" }
            throw UnsupportedKernelException("未打包适用于 ${device.release} 的模块。当前支持：$supported")
        }
        if (matches.size != 1) throw UnsupportedKernelException("内核模块清单匹配不唯一：${device.release}")
        return KernelModuleSelection(device, matches.single())
    }
}

/** Minimal ELF64 reader; restrict metadata to .modinfo, never arbitrary strings. */
internal object KernelModuleElf {
    fun readMetadata(bytes: ByteArray): Map<String, String> {
        require(bytes.size >= 64 && bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()) { "模块不是 ELF 文件" }
        require(bytes[4] == 2.toByte() && bytes[5] == 1.toByte()) { "模块必须为小端 ELF64" }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(buffer.getShort(16).toInt() == 1 && buffer.getShort(18).toInt() == 183) { "模块必须为 ARM64 ET_REL" }
        val sectionOffset = buffer.getLong(40)
        val sectionSize = buffer.getShort(58).toInt() and 0xffff
        val sectionCount = buffer.getShort(60).toInt() and 0xffff
        val namesIndex = buffer.getShort(62).toInt() and 0xffff
        require(sectionOffset >= 64 && sectionSize >= 64 && sectionCount > 0 && namesIndex in 1 until sectionCount) {
            "模块 ELF 节表无效"
        }
        require(sectionOffset <= bytes.size.toLong() && sectionCount.toLong() * sectionSize <= bytes.size.toLong() - sectionOffset) {
            "模块 ELF 节表越界"
        }
        fun section(index: Int) = (sectionOffset + index.toLong() * sectionSize).toInt()
        fun contents(index: Int): ByteArray {
            val header = section(index)
            val offset = buffer.getLong(header + 24)
            val length = buffer.getLong(header + 32)
            require(offset >= 0 && length >= 0 && offset <= bytes.size.toLong() && length <= bytes.size.toLong() - offset) {
                "模块 ELF 数据越界"
            }
            return bytes.copyOfRange(offset.toInt(), (offset + length).toInt())
        }
        val names = contents(namesIndex)
        var modinfo: ByteArray? = null
        for (index in 1 until sectionCount) {
            val nameOffset = buffer.getInt(section(index))
            require(nameOffset in names.indices) { "模块 ELF 节名无效" }
            val end = (nameOffset until names.size).firstOrNull { names[it] == 0.toByte() }
                ?: throw IllegalArgumentException("模块 ELF 节名未终止")
            if (String(names, nameOffset, end - nameOffset, Charsets.US_ASCII) == ".modinfo") {
                require(modinfo == null) { "模块 ELF 包含重复 .modinfo" }
                modinfo = contents(index)
            }
        }
        val metadataBytes = requireNotNull(modinfo) { "模块缺少 .modinfo" }
        val metadata = mutableMapOf<String, String>()
        for (entry in String(metadataBytes, Charsets.UTF_8).split('\u0000').filter { it.contains('=') }) {
            val key = entry.substringBefore('=')
            if (key !in setOf("name", "version", "vermagic")) continue
            require(metadata.put(key, entry.substringAfter('=')) == null) { "模块元数据重复：$key" }
        }
        require(metadata.keys.containsAll(listOf("name", "version", "vermagic"))) { "模块缺少名称、版本或 vermagic" }
        return metadata
    }
}
