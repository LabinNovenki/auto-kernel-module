using System.ComponentModel;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Schema;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using KernelDBG.Cli.Runtime;

namespace KernelDBG.Cli;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class CliCommandAttribute(bool local = false) : Attribute
{
    public bool Local { get; } = local;
}

[AttributeUsage(AttributeTargets.Parameter)]
internal sealed class LocalPathAttribute : Attribute;

internal sealed record CommandContext(string WorkingDirectory);

internal sealed class CommandRegistry
{
    private static readonly JsonSerializerOptions InputOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    private static readonly JsonSchemaExporterOptions SchemaOptions = new()
    {
        TreatNullObliviousAsNonNullable = true,
    };

    private readonly Dictionary<string, Command> _commands = typeof(CommandRegistry).Assembly.GetTypes()
        .Where(type => type.Namespace == "KernelDBG.Cli.Commands")
        .SelectMany(type => type.GetMethods(BindingFlags.Public | BindingFlags.Static))
        .Where(method => method.IsDefined(typeof(CliCommandAttribute)))
        .Select(method => new Command(method))
        .ToDictionary(command => command.Name, StringComparer.Ordinal);

    public IEnumerable<Command> Commands => _commands.Values.OrderBy(command => command.Name, StringComparer.Ordinal);

    public Command Get(string name) => _commands.TryGetValue(name, out var command)
        ? command : throw new ArgumentException($"Unknown command '{name}'. Run kerneldbg commands for the command list.");

    internal sealed class Command(MethodInfo method)
    {
        private readonly ParameterInfo[] _parameters = method.GetParameters();
        private readonly HashSet<string> _inputNames = method.GetParameters().Where(IsInput)
            .Select(parameter => parameter.Name!).ToHashSet(StringComparer.Ordinal);

        public string Name { get; } = method.Name.Replace('_', '-');
        public bool Local { get; } = method.GetCustomAttribute<CliCommandAttribute>()!.Local;
        public string? Description { get; } = method.GetCustomAttribute<DescriptionAttribute>()?.Description;

        public object Describe()
        {
            var properties = new JsonObject();
            var required = new JsonArray();
            foreach (var parameter in _parameters.Where(IsInput))
            {
                var schema = InputOptions.GetJsonSchemaAsNode(parameter.ParameterType, SchemaOptions);
                if (schema is JsonObject property)
                {
                    if (parameter.GetCustomAttribute<DescriptionAttribute>() is { } description)
                        property["description"] = description.Description;
                    if (parameter.HasDefaultValue)
                        property["default"] = JsonSerializer.SerializeToNode(parameter.DefaultValue, InputOptions);
                    if (IsNullable(parameter) && property["type"] is JsonValue type)
                        property["type"] = new JsonArray(type.DeepClone(), JsonValue.Create("null"));
                }
                if (!parameter.HasDefaultValue && !IsNullable(parameter)) required.Add(parameter.Name);
                properties[parameter.Name!] = schema;
            }
            return new
            {
                name = Name, description = Description, requires_session = !Local,
                input_schema = new { type = "object", properties, required, additionalProperties = false },
            };
        }

        public object?[] Bind(JsonElement input, string workingDirectory)
        {
            if (input.ValueKind != JsonValueKind.Object)
                throw new ArgumentException("Command input must be a JSON object.");
            var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var field in input.EnumerateObject())
            {
                if (!_inputNames.Contains(field.Name))
                    throw new ArgumentException($"Unknown argument '{field.Name}' for {Name}.");
                if (!fields.TryAdd(field.Name, field.Value))
                    throw new ArgumentException($"Argument '{field.Name}' was provided twice.");
            }

            var arguments = new object?[_parameters.Length];
            for (int index = 0; index < _parameters.Length; index++)
            {
                var parameter = _parameters[index];
                if (parameter.ParameterType == typeof(CommandContext)) arguments[index] = new CommandContext(workingDirectory);
                if (!IsInput(parameter)) continue;
                if (!fields.TryGetValue(parameter.Name!, out var value))
                {
                    if (parameter.HasDefaultValue) arguments[index] = parameter.DefaultValue;
                    else if (!IsNullable(parameter)) throw new ArgumentException($"Missing argument '{parameter.Name}'.");
                    continue;
                }

                if (value.ValueKind == JsonValueKind.Null && !IsNullable(parameter))
                    throw new ArgumentException($"Argument '{parameter.Name}' cannot be null.");
                var argument = value.Deserialize(parameter.ParameterType, InputOptions);
                if (argument is string path && path.Length > 0 && parameter.IsDefined(typeof(LocalPathAttribute)))
                    argument = Path.GetFullPath(path, workingDirectory);
                arguments[index] = argument;
            }
            return arguments;
        }

        public async Task<string> InvokeAsync(object?[] arguments, KernelDbgAgentHost? host, CancellationToken token)
        {
            for (int index = 0; index < _parameters.Length; index++)
            {
                var type = _parameters[index].ParameterType;
                if (type == typeof(KernelDbgAgentHost)) arguments[index] = host ?? throw new InvalidOperationException("No session.");
                if (type == typeof(CancellationToken)) arguments[index] = token;
            }
            try
            {
                return method.Invoke(null, arguments) switch
                {
                    Task<string> pending => await pending.ConfigureAwait(false),
                    string result => result,
                    _ => throw new InvalidOperationException($"Unexpected result from {Name}."),
                };
            }
            catch (TargetInvocationException error) when (error.InnerException != null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error.InnerException);
                throw;
            }
        }

        private static bool IsInput(ParameterInfo parameter) => parameter.ParameterType != typeof(KernelDbgAgentHost)
            && parameter.ParameterType != typeof(CancellationToken) && parameter.ParameterType != typeof(CommandContext);

        private static bool IsNullable(ParameterInfo parameter)
            => new NullabilityInfoContext().Create(parameter).ReadState == NullabilityState.Nullable;
    }
}
