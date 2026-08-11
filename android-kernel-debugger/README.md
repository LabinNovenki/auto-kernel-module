# AKDBG: Android kernel debugger core

AKDBG is an ARM64 Android kernel module that exposes an auditable, root-only
debug transport at `/dev/akdbg`. It does not patch the syscall table. Requests
use Linux IOCTL numbers plus a 64-bit protocol magic, ABI version and command.

## Implemented core

- Read up to 256 KiB from an authorized process with `access_process_vm()`.
- Query process MM layout and PGD physical address.
- Query the VMA containing a virtual address.
- Install execute/write/read-write task-bound hardware breakpoints by TID.
- Stream fixed-size breakpoint-hit events through `read()`/`poll()`.

Every operation requires `CAP_SYS_PTRACE`; operations targeting a task also use
`ptrace_may_access(PTRACE_MODE_ATTACH_REALCREDS)`. The device is mode `0600`.
The magic number identifies the protocol and is not treated as authentication.

## Build

The configured kernel output must include generated headers and the exact device
`.config`/`Module.symvers` used for the running kernel:

```sh
make KDIR=/absolute/path/to/kernel/out ARCH=arm64 \
  CROSS_COMPILE=aarch64-linux-android- modules
```

Required kernel options include `CONFIG_MODULES`, `CONFIG_PERF_EVENTS`,
`CONFIG_HAVE_HW_BREAKPOINT` and ARM64 hardware debug support. Android production
devices commonly enforce module signatures and SELinux rules; use a controlled
development device and an allowlist policy for the bridge daemon.

## Semantics and current limits

Hardware breakpoints use `register_user_hw_breakpoint()` and bind to one TID. The
perf subsystem activates and restores them as that task is scheduled, so unrelated
processes mapping the same virtual address do not trigger them. A process-wide
logical breakpoint must be expanded to its existing TIDs, and future thread-create
events must add another task-bound event. ARM64 length and alignment constraints
are validated by the perf subsystem and vary by kernel.

The hit callback only records metadata. It deliberately does not sleep, copy user
memory, or stop the task in interrupt context. A later stop/resume design should
use a user-space ptrace controller coordinated with these notifications.

The process query returns a PGD physical address because this is a privileged
kernel-debugging interface. It intentionally does not return kernel virtual
pointers; production builds should compile this field out or gate it behind a
separate policy if address disclosure is unnecessary.

## Proposed transport

Run a small native Android daemon as root. It opens `/dev/akdbg`, validates the PC
client handshake, translates a versioned protobuf/FlatBuffers protocol to IOCTLs,
and forwards events. During development, expose only a local abstract Unix socket
and use `adb forward tcp:<port> localabstract:akdbg`; do not expose a network port
on the device.

## Windows UI choices

1. **C# / .NET 8 / Avalonia (recommended)**: native-feeling debugger UI, MVVM,
   good async/process APIs, cross-platform option, and easy packaging. Use a .NET
   bridge client and launch/monitor `adb.exe` directly.
2. **C# / .NET 8 / WPF**: best Windows integration and mature docking/control
   ecosystem, but Windows-only. Strong choice if Visual Studio-like UX is the
   overriding goal.
3. **Rust / Tauri + TypeScript**: small distribution and shared Rust protocol
   code, but debugger-grade tables, disassembly and docking require more custom UI
   work than .NET.
4. **Qt 6 / C++**: maximum native/control flexibility and easy reuse of LLVM
   disassembly libraries; highest implementation and packaging complexity.

Recommended architecture: Windows UI -> typed client library -> ADB transport ->
Android bridge daemon -> `/dev/akdbg`. Keep UAPI structs private to the daemon so
kernel ABI changes do not leak into the PC application protocol.

## Next milestones

1. Build against the exact target kernel and add compatibility shims.
2. Add a native Android bridge CLI/daemon and ABI conformance tests.
3. Add thread enumeration and breakpoint groups (one logical process breakpoint).
4. Add register snapshots and safe coordinated stop/resume.
5. Build the selected Windows UI and symbol/disassembly services.
