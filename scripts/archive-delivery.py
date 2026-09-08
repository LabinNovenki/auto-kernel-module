"""Collect verified delivery evidence, source, checksums and a portable ZIP."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import zipfile
import xml.etree.ElementTree as ET


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delivery", type=Path, default=Path("generated/delivery-20260906"))
    parser.add_argument("--offline", type=Path, required=True)
    parser.add_argument("--device", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    directory = (root / args.delivery).resolve()
    report = root / "KernelDBG_交付报告_20260906.md"
    shutil.copy2(report, directory / "交付报告.md")
    for source, name in ((root / args.offline, "offline"), (root / args.device, "final-device")):
        shutil.copytree(source, directory / "evidence" / name, dirs_exist_ok=True)
    summaries = {}
    for path in (directory / "evidence").glob("*/*.trx"):
        counters = ET.parse(path).find(".//{*}ResultSummary/{*}Counters")
        assert counters is not None and int(counters.attrib["failed"]) == 0, f"Failing test evidence: {path}"
        summaries[path.relative_to(directory).as_posix()] = dict(counters.attrib)
    (directory / "evidence/test-summary.json").write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    for source in (root / "KernelDBG-Avalonia-Client/docs", root / "KernelDBG-Avalonia-Client/Mcp/docs"):
        shutil.copytree(source, directory / "docs", dirs_exist_ok=True)
    shutil.copy2(root / "KernelDBG-Avalonia-Client/Mcp/README.md", directory / "MCP-README.md")
    screenshot = root / "generated/device-tests/app-diagnostics.png"
    if screenshot.exists():
        shutil.copy2(screenshot, directory / "evidence/app-diagnostics.png")
    files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root).decode("utf-8").split("\0")
    with zipfile.ZipFile(directory / "source.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name in sorted(set(files)):
            path = root / name
            if name and path.is_file():
                archive.write(path, name)
    with zipfile.ZipFile(directory / "source.zip") as archive:
        assert archive.testzip() is None
    manifest = {
        "baseline_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=root, text=True).strip(),
        "source_includes_uncommitted_changes": True,
        "versions": {"kernel_abi": 10, "wire": 10, "trace_json": 2, "windows": "1.1.0", "android": "1.1"},
        "offline_results": "evidence/offline", "device_results": "evidence/final-device",
        "tested_kernel_sha256": sha256(directory / "akdbg-android16-6.12-abi10.ko"),
        "bridge_sha256": sha256(directory / "akdbg-bridge"),
    }
    for app in ("client", "mcp"):
        assert sha256(directory / app / "resources/android/arm64-v8a/akdbg-bridge") == manifest["bridge_sha256"]
    with zipfile.ZipFile(directory / "KernelDBG-1.1-debug.apk") as apk:
        assert hashlib.sha256(apk.read("assets/kernel/akdbg.ko")).hexdigest() == manifest["tested_kernel_sha256"]
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    checksums = [f"{sha256(path)}  {path.relative_to(directory).as_posix()}" for path in sorted(directory.rglob("*"))
                 if path.is_file() and path.name != "SHA256SUMS.txt"]
    (directory / "SHA256SUMS.txt").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    output = directory.with_suffix(".zip")
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(directory))
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
    digest = sha256(output)
    output.with_suffix(".zip.sha256").write_text(f"{digest}  {output.name}\n", encoding="utf-8")
    print(json.dumps({"archive": str(output), "bytes": output.stat().st_size, "sha256": digest,
                      "verified_files": len(checksums)}, indent=2))


if __name__ == "__main__":
    main()
