"""Reject kernel object code that would clobber user SIMD/FP registers.

Run after every custom/remote build. No connected device is needed.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", type=Path)
    parser.add_argument("--objdump")
    args = parser.parse_args()
    candidates = [args.objdump, shutil.which("llvm-objdump"), shutil.which("aarch64-linux-gnu-objdump")]
    for sdk in [os.getenv("ANDROID_SDK_ROOT"), os.getenv("ANDROID_HOME"), "D:/data/android-sdk"]:
        if sdk:
            candidates.extend(str(p) for p in Path(sdk).glob("ndk/*/toolchains/llvm/prebuilt/*/bin/llvm-objdump*"))
    objdump = next((path for path in candidates if path and Path(path).is_file()), None)
    if not objdump:
        raise SystemExit("llvm-objdump is required; set --objdump or ANDROID_SDK_ROOT")
    result = subprocess.run([objdump, "--disassemble", "--no-show-raw-insn", str(args.module)],
                            check=True, capture_output=True, text=True)
    # Restrict matching to disassembly operands, not opcodes, symbol names or raw bytes.
    forbidden = [line for line in result.stdout.splitlines()
                 if re.search(r"^\s*[0-9a-f]+:\s+\w+\s+.*\b(?:v\d+\.|[bhsdqz]\d+\s*[,\]])", line)]
    if forbidden:
        print("\n".join(forbidden[:20]))
        raise SystemExit(f"FAIL: {len(forbidden)} SIMD/FP instructions in kernel module")
    print(f"PASS: no SIMD/FP instructions in {args.module}")


if __name__ == "__main__":
    main()
