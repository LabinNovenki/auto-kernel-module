using System.Runtime.InteropServices;
using System.Text.Json;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli;

internal static class Program
{
    private static readonly CommandRegistry Registry = new();

    public static async Task<int> Main(string[] args)
    {
        using var cancellation = new CancellationTokenSource();
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, context =>
        {
            context.Cancel = true;
            cancellation.Cancel();
        });
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context =>
        {
            context.Cancel = true;
            cancellation.Cancel();
        });
        var token = cancellation.Token;

        try
        {
            switch (args)
            {
                case [] or ["--help"] or ["-h"] or ["help"]:
                    Console.WriteLine("""
                        kerneldbg COMMAND [--json JSON | --file PATH | --json -]
                        kerneldbg commands
                        kerneldbg describe COMMAND
                        kerneldbg session-start | session-serve | session-stop

                        Use commands to list operations and describe to read their JSON input schemas.
                        Use session-start before stateful operations. session-serve runs in the foreground.
                        """);
                    return 0;
                case ["--version"]:
                    Console.WriteLine(typeof(Program).Assembly.GetName().Version?.ToString(3));
                    return 0;
                case ["commands"]:
                    return Print(Registry.Commands.Select(command => new
                    {
                        name = command.Name, description = command.Description, requires_session = !command.Local,
                    }));
                case ["describe" or "help", var described]:
                    return Print(Registry.Get(described).Describe());
                case [var documented, "--help" or "-h"]:
                    return Print(Registry.Get(documented).Describe());
                case ["session-start"]:
                    return Print(await LocalSession.StartAsync(token));
                case ["session-serve"]:
                    await LocalSession.ServeAsync(Registry, token);
                    return 0;
                case ["session-stop"]:
                    return Print(await LocalSession.StopAsync(token));
            }

            var command = Registry.Get(args[0]);
            using var input = JsonDocument.Parse(await ReadInputAsync(args, token));
            var workingDirectory = Directory.GetCurrentDirectory();
            var bound = command.Bind(input.RootElement, workingDirectory);
            var result = command.Local
                ? new SessionReply(0, await command.InvokeAsync(bound, null, token))
                : await LocalSession.CallAsync(new SessionRequest(command.Name, input.RootElement, workingDirectory), token);
            Console.WriteLine(result.Json);
            return result.ExitCode;
        }
        catch (Exception error)
        {
            var failure = SessionReply.FromError(error);
            Console.WriteLine(failure.Json);
            return failure.ExitCode;
        }
    }

    private static int Print(object result)
    {
        Console.WriteLine(DebugJson.Serialize(result));
        return 0;
    }

    private static async Task<string> ReadInputAsync(string[] args, CancellationToken token) => args switch
    {
        [_] => "{}",
        [_, "--json", "-"] => await Console.In.ReadToEndAsync(token),
        [_, "--json", var json] => json,
        [_, "--file", var path] => await File.ReadAllTextAsync(path, token),
        _ => throw new ArgumentException("Expected --json JSON, --file PATH or --json -."),
    };
}
