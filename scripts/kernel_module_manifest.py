"""Shared, dependency-free validation for the multi-kernel delivery catalog."""
import hashlib
import json
from pathlib import Path
import re
import struct


# These callbacks cross from the Android 12 kernel into module text. Their
# compiler-generated jump-table entries must survive the remote build/patch.
KERNEL_510_CFI_CALLBACKS = (
    "akdbg_fork_probe", "akdbg_exit_probe", "akdbg_single_step_hit", "akdbg_bp_hit",
    "akdbg_ioctl", "akdbg_read", "akdbg_poll", "akdbg_open", "akdbg_release",
    "akdbg_group_expire", "akdbg_watch_expire", "akdbg_exec_probe", "akdbg_rename_probe",
    "akdbg_mmap_probe", "akdbg_future_work_run", "akdbg_bp_work_run",
    "akdbg_reg_patch_run", "akdbg_watch_work_run",
)


def check_kernel_510_cfi(data):
    """Check Android 12 cross-DSO CFI without requiring an ELF toolchain.

    Missing imports can be hidden by the remote service's import patching, so
    inspect every symbol-table entry, including symbols without relocations.
    Requiring executable FUNC definitions also rejects an undefined or data
    symbol masquerading as the CFI dispatcher/jump table.
    """
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 183):
        raise ValueError("5.10 CFI check requires little-endian ELF64 ARM64 ET_REL")
    offset = struct.unpack_from("<Q", data, 40)[0]
    size, count = struct.unpack_from("<HH", data, 58)
    if offset < 64 or size < 64 or not count or offset + size * count > len(data):
        raise ValueError("Invalid ELF section table for 5.10 CFI check")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, offset + size * index) for index in range(count)]

    def contents(index):
        if not 0 <= index < count:
            raise ValueError("Invalid ELF linked section for 5.10 CFI check")
        start, length = sections[index][4:6]
        if start + length > len(data):
            raise ValueError("ELF section outside module in 5.10 CFI check")
        return data[start:start + length]

    defined_functions, forbidden_imports, forbidden_adapters = set(), set(), set()
    symbol_tables = 0
    for index, section in enumerate(sections):
        if section[1] != 2:  # SHT_SYMTAB, as used by loadable ET_REL modules.
            continue
        symbol_tables += 1
        strings_index, entry_size = section[6], section[9]
        if not 0 < strings_index < count or sections[strings_index][1] != 3:
            raise ValueError("Invalid ELF symbol string table in 5.10 CFI check")
        table, strings = contents(index), contents(strings_index)
        if entry_size != 24 or len(table) % entry_size:
            raise ValueError("Invalid ELF symbol table entries in 5.10 CFI check")
        for position in range(0, len(table), entry_size):
            name_offset, info, _, section_index, value, symbol_size = struct.unpack_from("<IBBHQQ", table, position)
            end = strings.find(b"\0", name_offset)
            if name_offset >= len(strings) or end < 0:
                raise ValueError("Invalid ELF symbol name in 5.10 CFI check")
            name = strings[name_offset:end].decode("utf-8")
            if section_index == 0 and (name.startswith("__cfi_slowpath") or name == "__ubsan_handle_cfi_check_fail_abort"):
                forbidden_imports.add(name)
            elif section_index != 0 and name.startswith("__cfi_slowpath"):
                # A local adapter was the earlier failing workaround. It can
                # hide all UND imports yet still branch into the wrong runtime.
                forbidden_adapters.add(name)
            if 0 < section_index < count and info & 0xF == 2:  # Defined STT_FUNC.
                code = sections[section_index]
                # LLVM may retain the original function's st_size on an 8-byte
                # jump-table alias, even past the end of the table. Its entry
                # address must still name an actual ARM64 instruction.
                minimum_size = 4 if name.endswith(".cfi_jt") else symbol_size
                if code[1] == 1 and code[2] & 0x4 and symbol_size > 0 and value + minimum_size <= code[5]:
                    contents(section_index)
                    defined_functions.add(name)
    if not symbol_tables:
        raise ValueError("5.10 module must retain its ELF symbol table for CFI validation")
    if forbidden_imports:
        raise ValueError(f"5.10 module imports unsupported CFI runtime symbols: {', '.join(sorted(forbidden_imports))}")
    if forbidden_adapters:
        raise ValueError(f"5.10 module defines unsupported CFI runtime adapters: {', '.join(sorted(forbidden_adapters))}")
    required = {"__cfi_check"} | {name + ".cfi_jt" for name in KERNEL_510_CFI_CALLBACKS}
    missing = required - defined_functions
    if missing:
        raise ValueError(f"5.10 module lacks executable CFI definitions: {', '.join(sorted(missing))}")
    return {"dispatcher": "__cfi_check", "callback_jump_tables": sorted(required - {"__cfi_check"}),
            "unsupported_cfi_imports": [], "unsupported_cfi_adapters": []}


def repository_path(root, relative):
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"Path escapes repository: {relative}")
    return path


def load_manifest(root, manifest_path="kernel-modules.json"):
    manifest = json.loads(repository_path(root, manifest_path).read_text(encoding="utf-8-sig"))
    if manifest.get("schema_version") != 1 or manifest.get("kernel_abi") != 11 or manifest.get("wire_version") != 11:
        raise ValueError("Kernel catalog requires schema 1 / ABI 11 / Wire 11")
    modules = manifest.get("modules")
    if not isinstance(modules, list) or not modules:
        raise ValueError("Kernel catalog must contain modules")
    ids, targets, module_paths = set(), set(), set()
    for item in modules:
        ident = item["id"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", ident) or ident in ids:
            raise ValueError(f"Invalid or duplicate module id: {ident}")
        ids.add(ident)
        if item["architecture"] != "aarch64" or not re.fullmatch(r"\d+\.\d+", item["kernel_series"]):
            raise ValueError(f"Unsupported module target: {ident}")
        if type(item["android_generation"]) is not int or item["android_generation"] < 1:
            raise ValueError(f"Invalid Android generation: {ident}")
        target = (item["kernel_series"], item["android_generation"], item["architecture"])
        if target in targets:
            raise ValueError(f"Ambiguous module target: {ident}")
        targets.add(target)
        project = repository_path(root, item["project_directory"])
        for key in ("module_file", "uapi_header"):
            if not repository_path(root, item[key]).is_relative_to(project):
                raise ValueError(f"{key} is outside its project: {ident}")
        module_path = repository_path(root, item["module_file"])
        if module_path in module_paths:
            raise ValueError(f"Two modules share an output path: {ident}")
        module_paths.add(module_path)
    return manifest


def check_contracts(root, manifest):
    """Check identical public headers and complete ioctl/feature declarations.

    This checks the public contract, not runtime behavior; device tests remain
    necessary for each kernel implementation.
    """
    baseline = None
    results = []
    for item in manifest["modules"]:
        header = repository_path(root, item["uapi_header"]).read_bytes()
        if baseline is None:
            baseline = header
        elif header != baseline:
            raise ValueError(f"UAPI headers differ byte-for-byte: {item['id']}")
        text = header.decode("utf-8")
        abi = re.search(r"(?m)^\s*#define\s+AKDBG_ABI_VERSION\s+(\d+)\b", text)
        if not abi or int(abi.group(1)) != manifest["kernel_abi"]:
            raise ValueError(f"UAPI ABI mismatch: {item['id']}")
        declared = set(re.findall(r"(?m)^\s*#define\s+(AKDBG_IOC_\w+)\s+_IO\w*\(", text))
        features = set(re.findall(r"(?m)^\s*#define\s+(AKDBG_FEATURE_\w+)\b", text))
        source = repository_path(root, item["project_directory"]).joinpath("src/ioctl.c").read_text(encoding="utf-8")
        cases = set(re.findall(r"\bcase\s+(AKDBG_IOC_\w+)\s*:", source))
        advertised = set(re.findall(r"\bAKDBG_FEATURE_\w+\b", source))
        if not declared or cases != declared:
            raise ValueError(f"Incomplete ioctl contract for {item['id']}: missing={sorted(declared - cases)}, extra={sorted(cases - declared)}")
        if not features or advertised != features:
            raise ValueError(f"Feature contract mismatch for {item['id']}: missing={sorted(features - advertised)}, extra={sorted(advertised - features)}")
        results.append({"id": item["id"], "uapi_sha256": hashlib.sha256(header).hexdigest(),
                        "ioctl_count": len(cases), "feature_count": len(features)})
    return results


def module_metadata(data):
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 183):
        raise ValueError("Kernel module must be little-endian ELF64 ARM64 ET_REL")
    offset = struct.unpack_from("<Q", data, 40)[0]
    size, count, names_index = struct.unpack_from("<HHH", data, 58)
    if offset < 64 or size < 64 or not 0 < names_index < count or offset + size * count > len(data):
        raise ValueError("Invalid ELF section table")

    def contents(index):
        start, length = struct.unpack_from("<QQ", data, offset + size * index + 24)
        if start + length > len(data):
            raise ValueError("ELF section outside module")
        return data[start:start + length]

    names = contents(names_index)
    sections = []
    for index in range(1, count):
        start = struct.unpack_from("<I", data, offset + size * index)[0]
        end = names.find(b"\0", start)
        if start >= len(names) or end < 0:
            raise ValueError("Invalid ELF section name")
        if names[start:end] == b".modinfo":
            sections.append(contents(index))
    if len(sections) != 1:
        raise ValueError("Module must contain one .modinfo section")
    info = {}
    for record in sections[0].decode("utf-8").split("\0"):
        key, separator, value = record.partition("=")
        if separator and key in {"name", "version", "vermagic"}:
            if key in info:
                raise ValueError(f"Duplicate module metadata: {key}")
            info[key] = value
    if info.keys() != {"name", "version", "vermagic"}:
        raise ValueError("Incomplete module metadata")
    return info


def validate_module(data, item, abi):
    info = module_metadata(data)
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", info["name"]) or info["version"] != f"{abi}.0":
        raise ValueError(f"Invalid module name/version for {item['id']}")
    release = info["vermagic"].split(" ", 1)[0]
    series = re.match(r"^(\d+\.\d+)\.", release)
    generation = re.search(r"(?:^|-)android(\d+)(?:-|$)", release)
    if not series or series[1] != item["kernel_series"] or not generation or int(generation[1]) != item["android_generation"]:
        raise ValueError(f"Wrong kernel vermagic for {item['id']}: {release}")
    if item["kernel_series"] == "5.10":
        check_kernel_510_cfi(data)
    return {key: item[key] for key in ("id", "display_name", "kernel_series", "android_generation", "architecture")} | {
        "asset_path": f"kernel/{item['id']}/akdbg.ko", "module_name": info["name"],
        "version": info["version"], "vermagic": info["vermagic"],
        "sha256": hashlib.sha256(data).hexdigest(), "kernel_abi": abi,
    }


def delivery_module_path(directory, item):
    return directory / "kernels" / item["id"] / "akdbg.ko"
