"""Check cross-kernel ABI parity and optionally validate built module targets."""
import argparse
import json
from pathlib import Path

from kernel_module_manifest import check_contracts, check_kernel_510_cfi, load_manifest, repository_path, validate_module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default="kernel-modules.json")
    parser.add_argument("--modules", action="store_true", help="Also validate each .ko's architecture, ABI version and vermagic")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    manifest = load_manifest(root, args.manifest)
    result = {"contracts": check_contracts(root, manifest)}
    if args.modules:
        result["modules"] = [validate_module(repository_path(root, item["module_file"]).read_bytes(), item, manifest["kernel_abi"])
                             for item in manifest["modules"]]
        result["cfi_checks"] = [{"id": item["id"], **check_kernel_510_cfi(repository_path(root, item["module_file"]).read_bytes())}
                                for item in manifest["modules"] if item["kernel_series"] == "5.10"]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
