package com.labin.kerneldbg

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.labin.kerneldbg.ui.theme.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { KernelDBGTheme { KernelDebuggerApp() } }
    }
}

private enum class Page(val title: String, val mark: String) {
    Home("首页", "⌂"), Apps("应用", "▦"), Processes("进程", "≡")
}
private data class DemoApp(val name: String, val id: String, val version: String, val system: Boolean = false)
private data class DemoProcess(val name: String, val pid: Int, val user: String, val memory: String, val app: Boolean)

private val apps = listOf(
    DemoApp("KernelDBG", "com.labin.kerneldbg", "1.0"),
    DemoApp("示例商城", "com.example.store", "4.8.2"),
    DemoApp("即时通讯", "com.example.chat", "12.3.1"),
    DemoApp("系统设置", "com.android.settings", "16", true),
    DemoApp("System UI", "com.android.systemui", "16", true)
)
private val processes = listOf(
    DemoProcess("com.labin.kerneldbg", 18421, "u0_a241", "86 MB", true),
    DemoProcess("com.example.store", 17208, "u0_a196", "214 MB", true),
    DemoProcess("com.example.chat", 16173, "u0_a172", "328 MB", true),
    DemoProcess("system_server", 1248, "system", "412 MB", false),
    DemoProcess("surfaceflinger", 742, "system", "54 MB", false),
    DemoProcess("adbd", 918, "root", "12 MB", false),
    DemoProcess("init", 1, "root", "8 MB", false)
)

@Composable
private fun KernelDebuggerApp() {
    var page by remember { mutableStateOf(Page.Home) }
    var rootState by remember { mutableStateOf(RootAccessState.Checking) }
    var moduleState by remember { mutableStateOf<KernelModuleState>(KernelModuleState.Checking) }
    var pcStatus by remember { mutableStateOf(PcDebuggerStatus()) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val requestRoot: () -> Unit = {
        scope.launch {
            rootState = RootAccessState.Checking
            rootState = RootAccess.request()
        }
    }
    val installModule: () -> Unit = {
        scope.launch {
            if (rootState != RootAccessState.Granted) {
                moduleState = KernelModuleState.Failed("请先获取 Root 权限")
            } else {
                moduleState = KernelModuleState.Installing(moduleState.selection)
                moduleState = KernelModuleManager.install(context.applicationContext)
            }
        }
    }
    LaunchedEffect(Unit) {
        requestRoot()
    }
    LaunchedEffect(rootState) {
        while (true) {
            pcStatus = if (rootState == RootAccessState.Granted) PcDebuggerConnection.readStatus(context.applicationContext) else PcDebuggerStatus()
            if (moduleState !is KernelModuleState.Installing && moduleState !is KernelModuleState.Failed) {
                moduleState = KernelModuleManager.check(context.applicationContext, rootState == RootAccessState.Granted)
            }
            delay(2_000)
        }
    }
    Scaffold(
        containerColor = AppBackground,
        bottomBar = {
            NavigationBar(containerColor = Color.White) {
                Page.entries.forEach { item ->
                    NavigationBarItem(
                        selected = page == item,
                        onClick = { page = item },
                        icon = { Text(item.mark, fontSize = 21.sp, fontWeight = FontWeight.Bold) },
                        label = { Text(item.title) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = Green700, selectedTextColor = Green800,
                            indicatorColor = Green100, unselectedIconColor = InkMuted,
                            unselectedTextColor = InkMuted
                        )
                    )
                }
            }
        }
    ) { insets ->
        Column(Modifier.fillMaxSize().padding(insets)) {
            Header(page)
            when (page) {
                Page.Home -> HomePage(rootState, moduleState, pcStatus, requestRoot, installModule, { page = it })
                Page.Apps -> AppsPage()
                Page.Processes -> ProcessesPage()
            }
        }
    }
}

@Composable
private fun Header(page: Page) {
    Row(Modifier.fillMaxWidth().background(Color.White).padding(20.dp, 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(Green600), contentAlignment = Alignment.Center) {
            Text("K", color = Color.White, fontWeight = FontWeight.Black, fontSize = 21.sp)
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("KernelDBG", fontSize = 21.sp, fontWeight = FontWeight.ExtraBold, color = Ink)
            Text("${page.title} · Android 内核调试桥", color = InkMuted, fontSize = 11.sp)
        }
        Surface(color = Green50, shape = CircleShape) {
            Text("UI PREVIEW", Modifier.padding(9.dp, 5.dp), color = Green800, fontSize = 9.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun HomePage(
    rootState: RootAccessState,
    moduleState: KernelModuleState,
    pcStatus: PcDebuggerStatus,
    onRoot: () -> Unit,
    onInstallModule: () -> Unit,
    navigate: (Page) -> Unit
) {
    LazyColumn(contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(13.dp)) {
        item { Title("设备控制台", "准备调试环境并选择目标应用") }
        item {
            ElevatedCard(colors = CardDefaults.elevatedCardColors(containerColor = Green700), shape = RoundedCornerShape(24.dp)) {
                Column(Modifier.padding(20.dp)) {
                    Text("调试环境", color = Green100, fontSize = 12.sp)
                    Text(
                        when (rootState) {
                            RootAccessState.Checking -> "正在请求 Root 授权…"
                            RootAccessState.Granted -> "Root 已就绪"
                            RootAccessState.Denied -> "Root 授权被拒绝"
                            RootAccessState.SuUnavailable -> "未找到 /system/bin/su"
                            RootAccessState.Failed -> "Root 请求失败"
                        },
                        color = Color.White,
                        fontSize = 23.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(17.dp))
                    Button(
                        onClick = onRoot,
                        enabled = rootState != RootAccessState.Checking && rootState != RootAccessState.Granted,
                        colors = ButtonDefaults.buttonColors(Color.White, Green800),
                        shape = RoundedCornerShape(13.dp)
                    ) {
                        Text(
                            when (rootState) {
                                RootAccessState.Checking -> "正在请求…"
                                RootAccessState.Granted -> "权限已获取"
                                else -> "重新尝试获取 Root 权限"
                            },
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }
        item {
            ModuleCard(moduleState, rootState == RootAccessState.Granted, onInstallModule)
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                StatusCard("内核模块", if (moduleState is KernelModuleState.Ready) "已就绪" else "未就绪", Modifier.weight(1f))
                StatusCard("电脑调试器", if (pcStatus.connected) "已连接" else "未连接", Modifier.weight(1f), pcStatus.connected)
            }
        }
        item { Notice("模块 ${pcStatus.moduleVersion} · ABI ${pcStatus.kernelAbi}", "${pcStatus.kernelRelease}\n${pcStatus.diagnostic}") }
        item { Title("快速操作", "选择要查看的应用或进程") }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Action("▦", "应用列表", "查看安装应用", { navigate(Page.Apps) }, Modifier.weight(1f))
                Action("≡", "进程列表", "搜索运行进程", { navigate(Page.Processes) }, Modifier.weight(1f))
            }
        }
        item { Notice("应用与进程列表为演示数据", "Root、模块安装和连接诊断已启用。实际调试与 Trace 采集由电脑客户端和 root bridge 完成。") }
    }
}

@Composable
private fun ModuleCard(state: KernelModuleState, rootGranted: Boolean, onInstall: () -> Unit) {
    val ready = state is KernelModuleState.Ready
    ElevatedCard(
        colors = CardDefaults.elevatedCardColors(containerColor = Color.White),
        shape = RoundedCornerShape(18.dp)
    ) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(ready)
                Spacer(Modifier.width(9.dp))
                Column(Modifier.weight(1f)) {
                    Text(state.selection?.module?.displayName ?: "Android Kernel Debugger", color = Ink, fontWeight = FontWeight.Bold)
                    Text(
                        when (state) {
                            KernelModuleState.Checking -> "正在识别内核版本与模块状态…"
                            is KernelModuleState.RequiresRoot -> "已选择匹配模块，等待 Root 授权后查询状态"
                            is KernelModuleState.NotInstalled -> "已自动选择匹配模块，尚未加载"
                            is KernelModuleState.Installing -> "正在验证并加载所选模块…"
                            is KernelModuleState.Ready -> "模块已加载，调试接口已就绪"
                            is KernelModuleState.Unsupported -> "当前内核没有兼容模块"
                            is KernelModuleState.Failed -> state.summary
                        },
                        color = if (ready) Green700 else InkMuted,
                        fontSize = 12.sp
                    )
                }
            }
            state.selection?.let { selection ->
                Spacer(Modifier.height(9.dp))
                Text(selection.description, color = Green700, fontSize = 11.sp)
                Text("设备：${selection.device.release}", color = InkMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                Text("构建：${selection.module.vermagic.substringBefore(' ')}", color = InkMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
            }
            if (state is KernelModuleState.Unsupported) {
                Spacer(Modifier.height(9.dp))
                Text(state.reason, color = Color(0xFF9A3E32), fontSize = 11.sp)
                Text("${state.device.release} · ${state.device.machine}", color = InkMuted, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
            }
            if (state is KernelModuleState.NotInstalled || state is KernelModuleState.Failed) {
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = onInstall,
                    enabled = rootGranted,
                    colors = ButtonDefaults.buttonColors(containerColor = Green700),
                    shape = RoundedCornerShape(12.dp)
                ) { Text(if (rootGranted) "安装并加载模块" else "请先获取 Root 权限") }
            }
            if (state is KernelModuleState.Failed) {
                if (state.detail.isNotBlank()) {
                    Spacer(Modifier.height(10.dp))
                    Text(state.detail, color = Color(0xFF9A3E32), fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                }
                Spacer(Modifier.height(8.dp))
                Text("可能原因", color = Ink, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                Text(
                    "• 模块与当前内核版本或 ABI 不匹配\n" +
                        "• 内核禁用了模块加载，或签名/CFI 校验失败\n" +
                        "• SELinux 阻止 su 读取模块文件\n" +
                        "• 模块已存在、依赖符号缺失或硬件断点功能不可用",
                    color = InkMuted,
                    fontSize = 11.sp,
                    lineHeight = 17.sp
                )
            }
        }
    }
}

@Composable
private fun AppsPage() {
    var query by remember { mutableStateOf("") }
    var system by remember { mutableStateOf(false) }
    val shown = apps.filter { (system || !it.system) && (query.isBlank() || it.name.contains(query, true) || it.id.contains(query, true)) }
    Column(Modifier.fillMaxSize().padding(horizontal = 18.dp)) {
        Spacer(Modifier.height(16.dp)); Title("已安装应用", "选择稍后需要附加的目标"); Spacer(Modifier.height(12.dp))
        Search(query, { query = it }, "搜索应用名称或包名")
        Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("显示系统应用", Modifier.weight(1f), color = Ink)
            Switch(system, { system = it }, colors = SwitchDefaults.colors(checkedTrackColor = Green600))
        }
        Text("${shown.size} 个条目 · 演示数据", color = InkMuted, fontSize = 11.sp); Spacer(Modifier.height(7.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) { items(shown) { AppItem(it) } }
    }
}

@Composable
private fun ProcessesPage() {
    var query by remember { mutableStateOf("") }
    var all by remember { mutableStateOf(false) }
    val shown = processes.filter { (all || it.app) && (query.isBlank() || it.name.contains(query, true) || it.pid.toString().contains(query) || it.user.contains(query, true)) }
    Column(Modifier.fillMaxSize().padding(horizontal = 18.dp)) {
        Spacer(Modifier.height(16.dp)); Title("运行进程", "按名称、PID 或用户搜索"); Spacer(Modifier.height(12.dp))
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Green100).padding(4.dp)) {
            Tab("应用进程", !all, { all = false }, Modifier.weight(1f)); Tab("全部进程", all, { all = true }, Modifier.weight(1f))
        }
        Spacer(Modifier.height(10.dp)); Search(query, { query = it }, "搜索进程名称、PID 或用户"); Spacer(Modifier.height(9.dp))
        Text("${shown.size} 个进程 · 演示数据", color = InkMuted, fontSize = 11.sp); Spacer(Modifier.height(7.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) { items(shown) { ProcessItem(it) } }
    }
}

@Composable private fun Search(value: String, change: (String) -> Unit, hint: String) = OutlinedTextField(
    value, change, Modifier.fillMaxWidth(), singleLine = true, leadingIcon = { Text("⌕", color = Green700, fontSize = 22.sp) },
    placeholder = { Text(hint) }, shape = RoundedCornerShape(15.dp),
    colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = Green600, unfocusedBorderColor = Green200, focusedContainerColor = Color.White, unfocusedContainerColor = Color.White)
)

@Composable private fun AppItem(app: DemoApp) {
    ElevatedCard(colors = CardDefaults.elevatedCardColors(containerColor = Color.White), shape = RoundedCornerShape(17.dp)) {
        Row(Modifier.fillMaxWidth().padding(13.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(45.dp).clip(RoundedCornerShape(13.dp)).background(if (app.system) Green100 else Green600), contentAlignment = Alignment.Center) { Text(app.name.take(1), color = if (app.system) Green800 else Color.White, fontWeight = FontWeight.Bold) }
            Spacer(Modifier.width(11.dp)); Column(Modifier.weight(1f)) {
                Text(app.name + if (app.system) "  · 系统" else "", color = Ink, fontWeight = FontWeight.Bold)
                Text(app.id, color = InkMuted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("版本 ${app.version}", color = InkFaint, fontSize = 10.sp)
            }; Text("›", color = Green700, fontSize = 27.sp)
        }
    }
}

@Composable private fun ProcessItem(p: DemoProcess) {
    ElevatedCard(colors = CardDefaults.elevatedCardColors(containerColor = Color.White), shape = RoundedCornerShape(17.dp)) {
        Column(Modifier.fillMaxWidth().padding(13.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) { Dot(true); Spacer(Modifier.width(8.dp)); Text(p.name, Modifier.weight(1f), color = Ink, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis); Text("PID ${p.pid}", color = Green800, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
            Spacer(Modifier.height(7.dp)); Row { Pill(p.user); Spacer(Modifier.width(6.dp)); Pill(p.memory); Spacer(Modifier.weight(1f)); Text(if (p.app) "APP" else "SYSTEM", color = if (p.app) Green700 else InkMuted, fontSize = 9.sp, fontWeight = FontWeight.Bold) }
        }
    }
}

@Composable private fun Action(mark: String, title: String, sub: String, click: () -> Unit, modifier: Modifier) {
    ElevatedCard(modifier.clickable(onClick = click), colors = CardDefaults.elevatedCardColors(Color.White), shape = RoundedCornerShape(18.dp)) {
        Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) { Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(Green100), contentAlignment = Alignment.Center) { Text(mark, color = Green800, fontSize = 21.sp) }; Spacer(Modifier.width(10.dp)); Column { Text(title, color = Ink, fontWeight = FontWeight.Bold); Text(sub, color = InkMuted, fontSize = 10.sp) } }
    }
}
@Composable private fun StatusCard(title: String, value: String, modifier: Modifier, online: Boolean = false) { Surface(modifier, color = Color.White, shape = RoundedCornerShape(16.dp)) { Row(Modifier.padding(13.dp), verticalAlignment = Alignment.CenterVertically) { Dot(online); Spacer(Modifier.width(8.dp)); Column { Text(title, color = InkMuted, fontSize = 10.sp); Text(value, color = if (online) Green700 else Ink, fontWeight = FontWeight.Bold) } } } }
@Composable private fun Title(title: String, sub: String) { Column { Text(title, color = Ink, fontSize = 21.sp, fontWeight = FontWeight.Bold); Text(sub, color = InkMuted, fontSize = 11.sp) } }
@Composable private fun Dot(on: Boolean) { Box(Modifier.size(10.dp).clip(CircleShape).background(if (on) Green500 else Offline)) }
@Composable private fun Pill(text: String) { Surface(color = Green50, shape = CircleShape) { Text(text, Modifier.padding(8.dp, 3.dp), color = InkMuted, fontSize = 9.sp) } }
@Composable private fun Tab(text: String, selected: Boolean, click: () -> Unit, modifier: Modifier) { Box(modifier.clip(RoundedCornerShape(11.dp)).background(if (selected) Color.White else Color.Transparent).clickable(onClick = click).padding(vertical = 9.dp), contentAlignment = Alignment.Center) { Text(text, color = if (selected) Green800 else InkMuted, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal) } }
@Composable private fun Notice(title: String, text: String) { Surface(color = Green50, shape = RoundedCornerShape(16.dp)) { Row(Modifier.padding(14.dp)) { Text("i", Modifier.width(23.dp), color = Green800, fontWeight = FontWeight.Black); Column { Text(title, color = Green900, fontWeight = FontWeight.Bold); Text(text, color = InkMuted, fontSize = 11.sp, lineHeight = 17.sp) } } } }

@Preview(showBackground = true, showSystemUi = true)
@Composable private fun PreviewApp() { KernelDBGTheme { KernelDebuggerApp() } }
