using KernelDBG.Mcp.Server.Runtime;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// 单实例保护：KernelDBG MCP Server 是单会话模型，同一台机器上多个实例会争抢
// 同一台设备的单例 bridge 资源（flock 锁、adb forward、/dev/akdbg），导致相互误杀
// bridge、连接随机断开。用全局命名 Mutex 保证同时只有一个实例；进程退出（包括被
// 强制终止）时操作系统会自动释放该 Mutex，不会留下永久锁。
var singleInstanceName = Environment.GetEnvironmentVariable("KERNELDBG_MCP_INSTANCE_MUTEX")
    ?? @"Global\KernelDBG.Mcp.Server";
using var singleInstance = new Mutex(initiallyOwned: true, name: singleInstanceName, createdNew: out var firstInstance);
if (!firstInstance)
{
    Console.Error.WriteLine("Another KernelDBG.Mcp.Server instance is already running; refusing to start a duplicate.");
    Environment.ExitCode = 2;
    return;
}

var builder = Host.CreateApplicationBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
});
builder.Logging.SetMinimumLevel(LogLevel.Information);

builder.Services.AddSingleton<KernelDbgAgentHost>();
builder.Services
    .AddMcpServer(options =>
    {
        options.ServerInfo = new()
        {
            Name = "kerneldbg-mcp",
            Version = "1.0.0",
        };
    })
    .WithStdioServerTransport()
    .WithToolsFromAssembly();

await builder.Build().RunAsync();
