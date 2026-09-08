# AKDBG: Android kernel debugger core

AKDBG is an ARM64 Android kernel module that exposes an auditable, root-only
debug transport at `/dev/akdbg`. It does not patch the syscall table. Requests
use Linux IOCTL numbers plus a 64-bit protocol magic, ABI version and command.

## Implemented core

- Read up to 256 KiB from an authorized process with `access_process_vm()`.
- Query process MM layout and PGD physical address.
- Query the VMA containing a virtual address.
- Install execute/write/read-write task-bound hardware breakpoints by TID.
- Park the thread that hit a breakpoint at a sleepable return-to-user boundary.
- Capture its ARM64 general registers and stream fixed-size hit/step events.
- Continue or single-step the parked thread, then safely reinstall the breakpoint.
- Add one-shot early-attach rules for native `exec`, Android process renames, or
  executable dynamic-library mappings, with UID filtering and a wait-for-match timeout.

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

The perf overflow callback never sleeps. It disables the triggering perf event,
captures `pt_regs`, and schedules task-work on the hit thread. That task-work runs
before the thread returns to userspace, publishes the stopped event, and waits on
a per-breakpoint waitqueue. Because the Android bridge is a separate root process,
it remains able to service memory/register requests while the target thread is
parked. Continue and single-step first execute one instruction with the original
breakpoint disabled; an ARM64 user-step hook then rearms it. This avoids returning
to the same PC with a custom perf handler still armed, which otherwise causes an
exception/event storm.

### ABI 10 (2026-09-06)

Legacy ABI 9 commands and the 336-byte event layout remain readable. New commands
15/16/17 require ABI 10: capture options, stopped-thread SIMD retrieval, and a
leased thread-group snapshot. The native bridge speaks Wire 10 and accepts Wire 9
clients for legacy operations. JSON trace writers emit `kerneldbg.trace` v2.

- `/dev/akdbg` permits one independent open at a time (`EBUSY` for another reader).
  Owner close removes breakpoints/watches and releases stopped threads. The ring
  is reset between owners while global drop counters remain monotonic.
- The ring holds all 256 advertised events. Sequence allocation follows enqueue
  order, and overflow and failed user copies count as dropped events.
- SIMD is opt-in and read-only: V0–V31, FPSR and FPCR are copied at the sleepable
  stop boundary. Feature bit 9 is advertised only when the required kernel symbol
  is available. Existing register mutation confirmation does not authorize SIMD
  writes; no SIMD write command is provided.
- `thread_only` remains the default. Feature bit 11 enables best-effort group
  snapshots with a 10–2000 ms kernel lease. Bridge verifies other threads reached
  signal stop, captures, checks the lease and sends resume before continuing the
  hardware stop. Timeout or owner close automatically sends SIGCONT. Pre-existing
  signal/ptrace stops are rejected. This does not freeze external processes or DMA.
- Read-only sysfs diagnostics expose module `version=10.0` and
  `parameters/abi_version=10`; App reads these without competing for event ownership.

Kernel code must not emit ordinary NEON/FP instructions. Kbuild adds
`-mgeneral-regs-only`, and Clang translation units also disable NEON/FP codegen to
protect custom build services that omit Kbuild flags. Always run
`python scripts/check-kernel-codegen.py <module.ko>` from the repository root.
This check caught vectorized copies that otherwise corrupted the very user SIMD
state being captured.

Run `./test.ps1` from the repository root for Debug/Release and native compilation.
Device execution is opt-in with `AKDBG_DEVICE_TESTS=1`; add `AKDBG_KERNEL_TESTS=1`
for ABI compatibility, owner, ring overflow, SIMD value and group-lease contracts
against an already loaded module. The runner does not replace a module or take
over an active debugger. Full trace and Job evidence is in the delivery report.

Stopping is thread-scoped: other threads in the same process continue to run and
may change memory. Clearing a breakpoint, closing its `/dev/akdbg` owner, or
unloading the module normally wakes every parked thread owned by that breakpoint.
ABI 4 additionally lets the bridge remove the hardware trigger while retaining an
already parked thread: the thread remains inspectable until an explicit Continue
or SingleStep request. Closing the owning file, changing targets, and module unload
always force-release retained stops. The module requires the ARM64 user-step and
perf control symbols used by this state machine and refuses to load when they
cannot be resolved.

ABI 5 adds early-attach rules. The module registers the existing
`sched_process_exec`, `task_rename`, and Android `android_vh_check_mmap_file`
tracepoints. A tracepoint callback only matches and queues task-work; the target
thread is parked at the return-to-user boundary, never inside the tracepoint.
Rules are one-shot and can optionally filter an exact UID. Exec and library rules
match the basename; process-name rules follow Linux's 15-character `comm` limit.
The timeout applies only while a rule is waiting for its first match. An unmatched
rule becomes inert when that deadline expires. Once matched, the timeout is
canceled semantically and the stopped thread remains parked until Continue,
SingleStep, or bridge/file teardown explicitly releases it. Closing the bridge
always removes rules and releases their stopped threads.

ABI 6 adds an opt-in external-debugger handoff flag to each early-attach rule.
When enabled, a parked target periodically checks for a live native ptrace
relationship plus its corresponding stop request: `JOBCTL_TRAP_STOP` for
`PTRACE_SEIZE`/`PTRACE_INTERRUPT`, or the task-private `SIGSTOP` installed by
legacy `PTRACE_ATTACH`. On a match, AKDBG retires its private stop token and
returns through the normal signal/ptrace path, allowing Linux to enter
`TASK_TRACED`. An unrelated `SIGSTOP` without a ptrace relationship does not
release the target. With the flag disabled, waiting behavior is unchanged.

The process query returns a PGD physical address because this is a privileged
kernel-debugging interface. It intentionally does not return kernel virtual
pointers; production builds should compile this field out or gate it behind a
separate policy if address disclosure is unnecessary.

## Transport

`KernelDBG-Avalonia-Client/native/bridge` contains the root daemon. It opens
`/dev/akdbg`, validates the authenticated versioned binary handshake, translates
requests to IOCTLs and drains events into a bounded capture queue. The Windows
`DebugSession` manages ADB forwarding and bridge deployment. Android App handles
module deployment and diagnostics; it does not carry high-frequency Trace data.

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

See the MCP README and `docs/migration-trace-v2.md` under the client directory for
capture profiles, future-thread coverage, retention, asynchronous recipes and
current limits. Build the module against the exact target device kernel.
