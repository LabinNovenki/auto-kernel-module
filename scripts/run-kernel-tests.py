"""Compile and run isolated kernel contracts against an already loaded ABI10 module.

Opt in using AKDBG_DEVICE_TESTS=1 and AKDBG_KERNEL_TESTS=1. This script does not
load/unload modules or take over an active debugger; exclusive open fails EBUSY.
"""
import os
from pathlib import Path
import shutil
import subprocess


def main():
    if any(os.getenv(key) != "1" for key in ("AKDBG_DEVICE_TESTS", "AKDBG_KERNEL_TESTS")):
        raise SystemExit("Set AKDBG_DEVICE_TESTS=1 and AKDBG_KERNEL_TESTS=1")
    root = Path(__file__).resolve().parent.parent
    sdks = [Path(p) for p in (os.getenv("ANDROID_SDK_ROOT"), os.getenv("ANDROID_HOME"),
                             "D:/data/android-sdk") if p]
    compilers = [p for sdk in sdks for p in sdk.glob("ndk/*/toolchains/llvm/prebuilt/*/bin/clang.exe")]
    if not compilers:
        raise SystemExit("Android NDK clang is required")
    adb_path = shutil.which("adb") or next((str(sdk / "platform-tools/adb.exe") for sdk in sdks
                                           if (sdk / "platform-tools/adb.exe").is_file()), None)
    if not adb_path:
        raise SystemExit("Android platform-tools adb is required")
    adb = [adb_path]
    if os.getenv("AKDBG_DEVICE_SERIAL"):
        adb += ["-s", os.environ["AKDBG_DEVICE_SERIAL"]]
    else:
        devices = subprocess.check_output(adb + ["devices"], text=True).splitlines()[1:]
        if len([line for line in devices if line.endswith("\tdevice")]) != 1:
            raise SystemExit("Select one authorized device using AKDBG_DEVICE_SERIAL")
    output = Path(os.getenv("AKDBG_TEST_RESULTS", str(root / "generated/kernel-tests")))
    output.mkdir(parents=True, exist_ok=True)
    binary = output / "akdbg-kernel-contract"
    subprocess.run([str(compilers[-1]), "--target=aarch64-linux-android29", "-Wall", "-Wextra", "-Werror",
                    "-O2", "-pthread", str(root / "android-kernel-debugger/tests/kernel_contract.c"),
                    "-o", str(binary)], check=True)
    remote = "/data/local/tmp/akdbg-kernel-contract"
    subprocess.run(adb + ["push", str(binary), remote], check=True)
    subprocess.run(adb + ["shell", "su", "-c", "chmod 700 " + remote], check=True)
    for mode in ("version", "owner", "ring", "simd", "group"):
        result = subprocess.run(adb + ["shell", "su", "-c", remote + " " + mode],
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        (output / f"kernel-{mode}.log").write_text(result.stdout, encoding="utf-8")
        print(result.stdout, end="")
        result.check_returncode()


if __name__ == "__main__":
    main()
