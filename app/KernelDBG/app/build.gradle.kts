import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.labin.kerneldbg"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.labin.kerneldbg"
        minSdk = 29
        targetSdk = 36
        versionCode = 4
        versionName = "1.3"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            optimization {
                enable = false
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }

    sourceSets["main"].assets.srcDir(
        layout.buildDirectory.dir("generated/kernelModuleAssets").get().asFile
    )
}

val kernelManifestFile = rootProject.layout.projectDirectory.file("../../kernel-modules.json")
val kernelRepositoryDirectory = rootProject.layout.projectDirectory.dir("../..")
val generatedKernelAssets = layout.buildDirectory.dir("generated/kernelModuleAssets/kernel")

abstract class PackageKernelModuleTask : DefaultTask() {
    @get:InputFile
    abstract val manifestFile: RegularFileProperty

    @get:InputFiles
    abstract val sourceFiles: ConfigurableFileCollection

    @get:Internal
    abstract val repositoryDirectory: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    private fun metadata(bytes: ByteArray): Map<String, String> {
        require(bytes.size >= 64 && bytes.take(6) == listOf(0x7f, 0x45, 0x4c, 0x46, 2, 1).map(Int::toByte)) {
            "Kernel module must be a little-endian ELF64 file"
        }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(buffer.getShort(16).toInt() == 1 && buffer.getShort(18).toInt() == 183) { "Kernel module must be ARM64 ET_REL" }
        val offset = buffer.getLong(40)
        val size = buffer.getShort(58).toInt() and 0xffff
        val count = buffer.getShort(60).toInt() and 0xffff
        val namesIndex = buffer.getShort(62).toInt() and 0xffff
        require(offset >= 64 && offset <= bytes.size && size >= 64 && count > 0 && namesIndex in 1 until count &&
            size.toLong() * count <= bytes.size.toLong() - offset) { "Invalid kernel module ELF section table" }
        fun section(index: Int) = (offset + index.toLong() * size).toInt()
        fun contents(index: Int): ByteArray {
            val header = section(index)
            val begin = buffer.getLong(header + 24)
            val length = buffer.getLong(header + 32)
            require(begin >= 0 && length >= 0 && begin <= bytes.size && length <= bytes.size.toLong() - begin) { "ELF section outside module" }
            return bytes.copyOfRange(begin.toInt(), (begin + length).toInt())
        }
        val names = contents(namesIndex)
        val matches = (1 until count).filter { index ->
            val begin = buffer.getInt(section(index))
            require(begin in names.indices) { "Invalid ELF section name" }
            val end = (begin until names.size).firstOrNull { names[it] == 0.toByte() } ?: error("Unterminated ELF section name")
            String(names, begin, end - begin, Charsets.US_ASCII) == ".modinfo"
        }
        require(matches.size == 1) { "Kernel module must contain one .modinfo section" }
        val result = mutableMapOf<String, String>()
        String(contents(matches.single()), Charsets.UTF_8).split('\u0000').filter { it.contains('=') }.forEach { entry ->
            val key = entry.substringBefore('=')
            if (key in setOf("name", "version", "vermagic")) {
                require(result.put(key, entry.substringAfter('=')) == null) { "Duplicate kernel metadata: $key" }
            }
        }
        require(result.keys.containsAll(listOf("name", "version", "vermagic"))) { "Kernel module metadata is incomplete" }
        return result
    }

    @TaskAction
    fun packageModule() {
        val manifest = JsonSlurper().parse(manifestFile.asFile.get()) as Map<*, *>
        require((manifest["schema_version"] as Number).toInt() == 1) { "Unsupported kernel catalog schema" }
        val abi = (manifest["kernel_abi"] as Number).toInt()
        require(abi == 11 && (manifest["wire_version"] as Number).toInt() == 11) { "APP requires Kernel ABI 11 / Wire 11" }
        val root = repositoryDirectory.asFile.get().canonicalFile.toPath()
        fun source(path: String): java.io.File {
            val file = root.resolve(path).normalize().toFile().canonicalFile
            require(file.toPath().startsWith(root)) { "Module source escapes repository: $path" }
            return file
        }
        val entries = manifest["modules"] as List<*>
        require(entries.isNotEmpty()) { "No kernel modules configured" }
        val ids = mutableSetOf<String>()
        val targets = mutableSetOf<String>()
        val packaged = entries.map { raw ->
            val item = raw as Map<*, *>
            val id = item["id"] as String
            val series = item["kernel_series"] as String
            val generation = (item["android_generation"] as Number).toInt()
            require(Regex("[a-zA-Z0-9][a-zA-Z0-9._-]*").matches(id) && ids.add(id)) { "Invalid or duplicate kernel module id: $id" }
            require(item["architecture"] == "aarch64") { "Only ARM64 modules are supported" }
            require(targets.add("$series/$generation/aarch64")) { "Ambiguous kernel module target: $id" }
            val header = source(item["uapi_header"] as String).readText()
            val headerAbi = Regex("(?m)^\\s*#define\\s+AKDBG_ABI_VERSION\\s+(\\d+)\\b").find(header)?.groupValues?.get(1)?.toInt()
            require(headerAbi == abi) { "Kernel UAPI ABI mismatch for $id: $headerAbi != $abi" }
            val bytes = source(item["module_file"] as String).readBytes()
            val info = metadata(bytes)
            require(Regex("[a-zA-Z0-9_][a-zA-Z0-9._-]*").matches(info.getValue("name"))) { "Invalid module name for $id" }
            require(info["version"] == "$abi.0") { "Module version must attest ABI $abi for $id" }
            val release = info.getValue("vermagic").substringBefore(' ')
            val compiledSeries = Regex("^(\\d+\\.\\d+)\\.").find(release)?.groupValues?.get(1)
            val compiledGeneration = Regex("(?:^|-)android(\\d+)(?:-|$)").find(release)?.groupValues?.get(1)?.toInt()
            require(compiledSeries == series && compiledGeneration == generation) { "Wrong kernel vermagic for $id: $release" }
            val entry = linkedMapOf<String, Any>(
                "id" to id,
                "display_name" to (item["display_name"] as String),
                "kernel_series" to series,
                "android_generation" to generation,
                "architecture" to "aarch64",
                "asset_path" to "kernel/$id/akdbg.ko",
                "module_name" to info.getValue("name"),
                "version" to info.getValue("version"),
                "vermagic" to info.getValue("vermagic"),
                "sha256" to MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) },
                "kernel_abi" to abi
            )
            entry to bytes
        }
        // Remove obsolete generated assets only after every source has passed
        // validation, so changing the catalog cannot leave a stale .ko in APKs.
        val destination = outputDirectory.asFile.get()
        destination.deleteRecursively()
        destination.mkdirs()
        packaged.forEach { (entry, bytes) ->
            val file = destination.resolve("${entry["id"]}/akdbg.ko")
            file.parentFile.mkdirs()
            file.writeBytes(bytes)
        }
        destination.resolve("modules.json").writeText(JsonOutput.prettyPrint(JsonOutput.toJson(mapOf(
            "schema_version" to 1, "kernel_abi" to abi, "wire_version" to 11,
            "modules" to packaged.map { it.first }
        ))))
    }
}

val packageKernelModule by tasks.registering(PackageKernelModuleTask::class) {
    manifestFile.set(kernelManifestFile)
    repositoryDirectory.set(kernelRepositoryDirectory)
    val manifest = JsonSlurper().parse(kernelManifestFile.asFile) as Map<*, *>
    sourceFiles.from((manifest["modules"] as List<*>).flatMap { raw ->
        val item = raw as Map<*, *>
        listOf("module_file", "uapi_header").map { kernelRepositoryDirectory.file(item[it] as String) }
    })
    outputDirectory.set(generatedKernelAssets)
}

tasks.named("preBuild").configure {
    dependsOn(packageKernelModule)
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
