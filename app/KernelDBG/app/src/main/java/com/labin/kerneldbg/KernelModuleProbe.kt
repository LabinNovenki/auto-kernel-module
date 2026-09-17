package com.labin.kerneldbg

/** Root reads sysfs; this parser never opens the owner-exclusive debug device. */
internal object KernelModuleProbe {
    fun command(moduleNames: Set<String>): String {
        require(moduleNames.isNotEmpty() && moduleNames.all { Regex("[a-zA-Z0-9_][a-zA-Z0-9._-]*").matches(it) }) {
            "非法模块状态查询名称"
        }
        val candidates = moduleNames.joinToString(" ") { "'$it'" }
        return "[ \"\$(id -u)\" = 0 ] || exit 1; " +
            "if [ -c /dev/akdbg ]; then echo 'device|present'; else echo 'device|missing'; fi; " +
            "for candidate in $candidates; do if [ -d \"/sys/module/\$candidate\" ]; then " +
            "abi=\$(cat \"/sys/module/\$candidate/parameters/abi_version\" 2>/dev/null) || abi=unreadable; " +
            "printf 'module|%s|%s\\n' \"\$candidate\" \"\$abi\"; fi; done"
    }

    fun interpret(output: String, selection: KernelModuleSelection): KernelModuleState {
        val lines = output.trim().lines()
        require(lines.firstOrNull() in setOf("device|present", "device|missing")) { "Root 返回的调试设备状态无效" }
        val devicePresent = lines.first() == "device|present"
        val modules = lines.drop(1).map { line ->
            val fields = line.split('|')
            require(fields.size == 3 && fields[0] == "module" &&
                Regex("[a-zA-Z0-9_][a-zA-Z0-9._-]*").matches(fields[1])) { "Root 返回的模块状态无效" }
            fields[1] to fields[2].toIntOrNull()
        }
        if (modules.isEmpty()) {
            return if (devicePresent) {
                KernelModuleState.Failed("调试设备已存在，但无法确认所属模块", "/dev/akdbg 已存在。请确认当前加载的模块；APP 不会覆盖已有调试会话。", selection)
            } else KernelModuleState.NotInstalled(selection)
        }
        if (modules.size != 1) {
            return KernelModuleState.Failed("检测到多个调试模块", modules.joinToString { it.first }, selection)
        }
        val (name, abi) = modules.single()
        if (abi != selection.module.kernelAbi) {
            return KernelModuleState.Failed("已加载的模块 ABI 不兼容", "$name：ABI ${abi ?: "未知"}，当前 APP 要求 ABI ${selection.module.kernelAbi}。请先结束调试并更新已加载的模块。", selection)
        }
        if (!devicePresent) {
            return KernelModuleState.Failed("模块已加载，但调试设备尚未就绪", "/sys/module/$name 存在，/dev/akdbg 字符设备不存在", selection)
        }
        return KernelModuleState.Ready(selection, name)
    }
}
