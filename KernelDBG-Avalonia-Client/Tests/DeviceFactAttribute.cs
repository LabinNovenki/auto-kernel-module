namespace KernelDBG.Avalonia.Client.Tests;

// Disabled device checks must appear as skipped, rather than passing without
// executing their assertions. Environment switches are opt-in per test group.
public sealed class DeviceFactAttribute : FactAttribute
{
    public DeviceFactAttribute(string environmentVariable = "AKDBG_DEVICE_TESTS")
    {
        if (Environment.GetEnvironmentVariable(environmentVariable) != "1")
            Skip = $"Set {environmentVariable}=1 to run this device test";
    }
}

[CollectionDefinition("Android device", DisableParallelization = true)]
public sealed class AndroidDeviceCollection;
