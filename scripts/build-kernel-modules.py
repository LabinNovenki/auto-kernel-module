"""Compile selected catalog targets using compile_client.py, then verify them.

Examples:
    python scripts/build-kernel-modules.py
    python scripts/build-kernel-modules.py --id android12-5.10
    python scripts/build-kernel-modules.py --id android16-6.12 --headers
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from kernel_module_manifest import check_contracts, load_manifest, repository_path, validate_module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="kernel-modules.json")
    parser.add_argument("--id", action="append", help="Repeat to select targets; defaults to all")
    parser.add_argument("--headers", action="store_true", help="Download headers instead of compiling")
    parser.add_argument("--dry-run", action="store_true", help="Print commands without remote requests or writes")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    manifest = load_manifest(root, args.manifest)
    check_contracts(root, manifest)
    selected = set(args.id or [item["id"] for item in manifest["modules"]])
    unknown = selected - {item["id"] for item in manifest["modules"]}
    if unknown:
        parser.error(f"Unknown module ids: {', '.join(sorted(unknown))}")
    for item in manifest["modules"]:
        if item["id"] not in selected:
            continue
        output = (root / "kernel-headers" / item["id"] / "kernel-headers.tar.gz") if args.headers else repository_path(root, item["module_file"])
        command = [sys.executable, str(root / "compile_client.py")]
        command += ["--headers"] if args.headers else [str(repository_path(root, item["project_directory"]))]
        command += ["--env", item["id"], "--output", str(output)]
        print(json.dumps({"id": item["id"], "command": command}), flush=True)
        if args.dry_run:
            continue
        output.parent.mkdir(parents=True, exist_ok=True)
        if args.headers:
            subprocess.run(command, cwd=root, check=True)
            continue
        # Preserve an existing tested module if a new compile/validation fails.
        with tempfile.TemporaryDirectory(prefix="akdbg-kernel-build-") as temporary:
            candidate = Path(temporary) / "akdbg.ko"
            command[-1] = str(candidate)
            subprocess.run(command, cwd=root, check=True)
            print(json.dumps(validate_module(candidate.read_bytes(), item, manifest["kernel_abi"]), indent=2), flush=True)
            subprocess.run([sys.executable, str(root / "scripts/check-kernel-codegen.py"), str(candidate)], cwd=root, check=True)
            staged = output.with_suffix(".ko.pending")
            try:
                shutil.copy2(candidate, staged)
                os.replace(staged, output)
            finally:
                staged.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
