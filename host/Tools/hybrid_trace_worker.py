#!/usr/bin/env python3
import base64
import json
import os
import sys
from dataclasses import dataclass, field

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_REG, CS_OP_MEM
    from capstone.arm64 import ARM64_OP_IMM
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn import UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED
    from unicorn import UC_MEM_READ, UC_MEM_WRITE
    from unicorn.arm64_const import (
        UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
        UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
        UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11,
        UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
        UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
        UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
        UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
        UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30, UC_ARM64_REG_SP,
        UC_ARM64_REG_PC, UC_ARM64_REG_NZCV,
    )
except ImportError as error:
    print(json.dumps({"event": "fatal", "message": f"缺少 Python 依赖：{error}。请安装 unicorn capstone pyelftools"}), flush=True)
    sys.exit(2)

PAGE_SIZE = 0x1000
MAXIMUM_EMULATION_CHUNK = 4096
X_REGS = [
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
    UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11,
    UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
    UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
    UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
    UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
    UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30,
]
SYSTEM_MNEMONICS = {"svc", "hvc", "smc", "sys", "sysl", "mrs", "msr", "dc", "ic", "tlbi", "at", "dmb", "dsb", "isb"}
ATOMIC_PREFIXES = ("ldxr", "ldaxr", "stxr", "stlxr", "cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin")
ARCH_STATE_PREFIXES = ("paci", "pacd", "auti", "autd", "xpaci", "xpacd", "braa", "brab", "blraa", "blrab", "retaa", "retab", "irg", "addg", "subg", "stg", "st2g", "stzg", "stz2g", "ldg", "gmi")


def align_down(value):
    return value & ~(PAGE_SIZE - 1)


def align_up(value):
    return (value + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


def emit(payload):
    print(json.dumps(payload, separators=(",", ":")), flush=True)


def read_message():
    line = sys.stdin.readline()
    if not line:
        raise EOFError("controller disconnected")
    return json.loads(line.lstrip("\ufeff"))


@dataclass
class TraceState:
    registers: list
    pc: int
    sp: int
    pstate: int

    def to_json(self):
        return {"registers": self.registers, "pc": self.pc, "sp": self.sp, "pstate": self.pstate}

    @staticmethod
    def from_json(value):
        registers = [int(item) & 0xFFFFFFFFFFFFFFFF for item in value["registers"]]
        if len(registers) != 31:
            raise ValueError("ARM64 state must contain 31 general registers")
        return TraceState(registers, int(value["pc"]), int(value["sp"]), int(value["pstate"]))


@dataclass
class PendingInstruction:
    address: int
    text: str
    register_names: list
    before: dict
    accesses: list = field(default_factory=list)


class ElfImage:
    def __init__(self, path, load_bias):
        self.path = path
        self.load_bias = load_bias
        self.pages = {}
        with open(path, "rb") as stream:
            elf = ELFFile(stream)
            if elf.get_machine_arch() != "AArch64":
                raise ValueError(f"ELF 架构不是 AArch64：{elf.get_machine_arch()}")
            for segment in elf.iter_segments():
                if segment.header.p_type != "PT_LOAD":
                    continue
                virtual_address = load_bias + int(segment.header.p_vaddr)
                memory_size = int(segment.header.p_memsz)
                file_data = segment.data()
                segment_start = align_down(virtual_address)
                segment_end = align_up(virtual_address + memory_size)
                for page in range(segment_start, segment_end, PAGE_SIZE):
                    self.pages.setdefault(page, bytearray(PAGE_SIZE))
                data_offset = virtual_address - segment_start
                remaining = file_data
                page = segment_start
                while remaining:
                    offset = data_offset if page == segment_start else 0
                    size = min(PAGE_SIZE - offset, len(remaining))
                    self.pages[page][offset:offset + size] = remaining[:size]
                    remaining = remaining[size:]
                    page += PAGE_SIZE


class HybridTracer:
    def __init__(self, request):
        self.request = request
        self.start = int(request["start"])
        self.end = int(request["end"])
        self.load_bias = int(request["load_bias"])
        self.module_name = request.get("module_name") or os.path.basename(request["elf_path"])
        self.max_instructions = int(request["max_instructions"])
        self.output_path = request["output_path"]
        self.image = ElfImage(request["elf_path"], self.load_bias)
        self.disassembler = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.disassembler.detail = True
        self.instruction_count = 0
        self.request_id = 0
        self.output = open(self.output_path, "w", encoding="utf-8", newline="\n", buffering=1)
        self.uc = None
        self.state = None
        self.hydrated_pages = set()
        self.initial_pages = {}
        self.dirty_pages = set()
        self.pending = None
        self.barrier = None
        self.stop_reason = None
        self.chunk_start_count = 0
        self.chunk_start_count = 0

    def close(self):
        self.output.close()

    def request_memory(self, address, length):
        self.request_id += 1
        emit({"event": "read_memory", "id": self.request_id, "address": address, "length": length})
        response = read_message()
        if int(response.get("id", -1)) != self.request_id or not response.get("ok"):
            raise RuntimeError(response.get("message", "读取目标内存失败"))
        data = base64.b64decode(response["data"])
        if len(data) != length:
            raise RuntimeError(f"目标内存短读：需要 {length}，实际 {len(data)}")
        return data

    def map_page(self, page):
        try:
            self.uc.mem_map(page, PAGE_SIZE)
        except UcError:
            pass
        static_data = self.image.pages.get(page)
        if static_data is not None:
            self.uc.mem_write(page, bytes(static_data))

    def hydrate_page(self, page):
        if page in self.hydrated_pages:
            return
        self.map_page(page)
        data = self.request_memory(page, PAGE_SIZE)
        self.uc.mem_write(page, data)
        self.hydrated_pages.add(page)

    def hook_unmapped(self, uc, access, address, size, value, user_data):
        first_page = align_down(address)
        last_page = align_down(address + max(size - 1, 0))
        try:
            for page in range(first_page, last_page + PAGE_SIZE, PAGE_SIZE):
                self.hydrate_page(page)
            return True
        except Exception as error:
            self.stop_reason = f"无法映射运行时内存 0x{address:x}: {error}"
            return False

    def hook_memory(self, uc, access, address, size, value, user_data):
        first_page = align_down(address)
        last_page = align_down(address + max(size - 1, 0))
        for page in range(first_page, last_page + PAGE_SIZE, PAGE_SIZE):
            self.hydrate_page(page)
            if access == UC_MEM_WRITE and page not in self.initial_pages:
                self.initial_pages[page] = bytes(self.uc.mem_read(page, PAGE_SIZE))
                self.dirty_pages.add(page)
        if self.pending is not None:
            kind = "mem_w" if access == UC_MEM_WRITE else "mem_r"
            self.pending.accesses.append((kind, address))

    def read_named_register(self, name):
        normalized = name.lower()
        if normalized == "fp":
            normalized = "x29"
        elif normalized == "lr":
            normalized = "x30"
        if normalized == "sp":
            return self.uc.reg_read(UC_ARM64_REG_SP)
        if normalized == "wsp":
            return self.uc.reg_read(UC_ARM64_REG_SP) & 0xFFFFFFFF
        if normalized in ("xzr", "wzr"):
            return 0
        if len(normalized) >= 2 and normalized[0] in ("x", "w") and normalized[1:].isdigit():
            index = int(normalized[1:])
            if 0 <= index < 31:
                value = self.uc.reg_read(X_REGS[index])
                return value if normalized[0] == "x" else value & 0xFFFFFFFF
        return None

    def operand_register_names(self, instruction):
        names = []
        for operand in instruction.operands:
            if operand.type == CS_OP_REG:
                name = instruction.reg_name(operand.reg)
                if name:
                    names.append(name)
            elif operand.type == CS_OP_MEM:
                if operand.mem.base:
                    names.append(instruction.reg_name(operand.mem.base))
                if operand.mem.index:
                    names.append(instruction.reg_name(operand.mem.index))
        return [name for name in names if name]

    def is_vector_instruction(self, instruction):
        try:
            reads, writes = instruction.regs_access()
        except Exception:
            reads, writes = [], []
        for register in list(reads) + list(writes):
            name = instruction.reg_name(register).lower()
            if name.startswith(("v", "q", "d", "s", "h", "z", "p")) and name[1:].isdigit():
                return True
        return False

    def branch_target(self, instruction):
        if instruction.mnemonic in ("bl", "b") and instruction.operands and instruction.operands[0].type == ARM64_OP_IMM:
            return int(instruction.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
        if instruction.mnemonic in ("blr", "br") and instruction.operands and instruction.operands[0].type == CS_OP_REG:
            name = instruction.reg_name(instruction.operands[0].reg)
            return self.read_named_register(name)
        return None

    def classify_barrier(self, instruction):
        mnemonic = instruction.mnemonic.lower()
        if mnemonic in SYSTEM_MNEMONICS or mnemonic.startswith(ATOMIC_PREFIXES + ARCH_STATE_PREFIXES):
            return "single_step", None, None
        if self.is_vector_instruction(instruction):
            return "single_step", None, None
        target = self.branch_target(instruction)
        if mnemonic in ("bl", "blr", "br") and target is not None and not (self.start <= target < self.end):
            return (
                "external_call",
                instruction.address + 4 if mnemonic in ("bl", "blr") else self.uc.reg_read(UC_ARM64_REG_X30),
                target,
            )
        return None, None, None

    def format_register(self, name, value):
        shown = "fp" if name == "x29" else "lr" if name == "x30" else name
        return f"{shown}=0x{value:x}"

    def finalize_pending(self):
        if self.pending is None:
            return
        before_tokens = []
        after_tokens = []
        seen_after = set()
        for name in self.pending.register_names:
            value = self.pending.before.get(name)
            if value is not None:
                before_tokens.append(self.format_register(name, value))
                after = self.read_named_register(name)
                if after is not None and after != value and name not in seen_after:
                    after_tokens.append(self.format_register(name, after))
                    seen_after.add(name)
        access_tokens = [f"{kind}=0x{address:x}" for kind, address in self.pending.accesses]
        state = " ".join(before_tokens + access_tokens)
        suffix = f" -> {' '.join(after_tokens)}" if after_tokens else ""
        offset = self.pending.address - self.load_bias
        self.output.write(f"[{self.module_name}] 0x{self.pending.address:x}!0x{offset:x} {self.pending.text}; {state}{suffix} \n")
        self.instruction_count += 1
        self.pending = None

    def hook_code(self, uc, address, size, user_data):
        self.finalize_pending()
        if not (self.start <= address < self.end):
            self.stop_reason = "range_exit"
            uc.emu_stop()
            return
        if self.instruction_count >= self.max_instructions:
            self.stop_reason = "instruction_limit"
            uc.emu_stop()
            return
        self.hydrate_page(align_down(address))
        code = bytes(uc.mem_read(address, 4))
        instructions = list(self.disassembler.disasm(code, address, count=1))
        if not instructions:
            self.barrier = {"kind": "single_step", "address": address, "return_address": 0, "target_address": 0, "text": ".word 0x" + code[::-1].hex()}
            uc.emu_stop()
            return
        instruction = instructions[0]
        text = f"{instruction.mnemonic} {instruction.op_str}".rstrip()
        if self.instruction_count - self.chunk_start_count >= MAXIMUM_EMULATION_CHUNK:
            self.barrier = {
                "kind": "synchronize",
                "address": address,
                "return_address": 0,
                "target_address": 0,
                "text": text,
            }
            uc.emu_stop()
            return
        kind, return_address, target_address = self.classify_barrier(instruction)
        if kind:
            self.barrier = {
                "kind": kind,
                "address": address,
                "return_address": int(return_address or 0),
                "target_address": int(target_address or 0),
                "text": text,
            }
            uc.emu_stop()
            return
        names = self.operand_register_names(instruction)
        before = {name: self.read_named_register(name) for name in names}
        self.pending = PendingInstruction(address, text, names, before)

    def build_state(self):
        return TraceState(
            [int(self.uc.reg_read(register)) & 0xFFFFFFFFFFFFFFFF for register in X_REGS],
            int(self.uc.reg_read(UC_ARM64_REG_PC)) & 0xFFFFFFFFFFFFFFFF,
            int(self.uc.reg_read(UC_ARM64_REG_SP)) & 0xFFFFFFFFFFFFFFFF,
            int(self.uc.reg_read(UC_ARM64_REG_NZCV)) & 0xF0000000,
        )

    def changed_memory(self):
        changes = []
        for page in sorted(self.dirty_pages):
            before = self.initial_pages[page]
            after = bytes(self.uc.mem_read(page, PAGE_SIZE))
            index = 0
            while index < PAGE_SIZE:
                if before[index] == after[index]:
                    index += 1
                    continue
                start = index
                while index < PAGE_SIZE and before[index] != after[index]:
                    index += 1
                changes.append({
                    "address": page + start,
                    "before": base64.b64encode(before[start:index]).decode("ascii"),
                    "data": base64.b64encode(after[start:index]).decode("ascii"),
                })
        return changes

    def setup(self, state):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.hydrated_pages.clear()
        self.initial_pages.clear()
        self.dirty_pages.clear()
        self.pending = None
        self.barrier = None
        self.stop_reason = None
        self.chunk_start_count = self.instruction_count
        for page, data in self.image.pages.items():
            self.uc.mem_map(page, PAGE_SIZE)
            self.uc.mem_write(page, bytes(data))
        for index, register in enumerate(X_REGS):
            self.uc.reg_write(register, state.registers[index])
        self.uc.reg_write(UC_ARM64_REG_SP, state.sp)
        self.uc.reg_write(UC_ARM64_REG_PC, state.pc)
        self.uc.reg_write(UC_ARM64_REG_NZCV, state.pstate & 0xF0000000)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, self.hook_unmapped)
        self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.hook_memory)
        self.uc.hook_add(UC_HOOK_CODE, self.hook_code)

    def hardware_memory_tokens(self, instruction, state):
        tokens = []
        mnemonic = instruction.mnemonic.lower()
        for operand in instruction.operands:
            if operand.type != CS_OP_MEM:
                continue
            address = int(operand.mem.disp)
            if operand.mem.base:
                base = self.state_value(state, instruction.reg_name(operand.mem.base))
                if base is None:
                    continue
                address += base
            if operand.mem.index:
                index = self.state_value(state, instruction.reg_name(operand.mem.index))
                if index is None:
                    continue
                address += index
            address &= 0xFFFFFFFFFFFFFFFF
            if mnemonic.startswith(("st", "cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin")):
                tokens.append(f"mem_w=0x{address:x}")
            if mnemonic.startswith(("ld", "cas", "swp")):
                tokens.append(f"mem_r=0x{address:x}")
        return tokens

    def write_hardware_line(self, barrier, before, after):
        code = self.request_memory(barrier["address"], 4)
        instructions = list(self.disassembler.disasm(code, barrier["address"], count=1))
        if instructions:
            instruction = instructions[0]
            names = self.operand_register_names(instruction)
            tokens = []
            changed = []
            for name in names:
                value = self.state_value(before, name)
                if value is not None:
                    tokens.append(self.format_register(name, value))
                    new_value = self.state_value(after, name)
                    if new_value is not None and new_value != value and name not in [item[0] for item in changed]:
                        changed.append((name, new_value))
            tokens.extend(self.hardware_memory_tokens(instruction, before))
            suffix = f" -> {' '.join(self.format_register(name, value) for name, value in changed)}" if changed else ""
            offset = barrier["address"] - self.load_bias
            self.output.write(f"[{self.module_name}] 0x{barrier['address']:x}!0x{offset:x} {barrier['text']}; {' '.join(tokens)}{suffix} \n")
            if barrier["kind"] == "external_call":
                target = int(barrier.get("target_address", 0))
                arguments = ", ".join(f"0x{before.registers[index]:x}" for index in range(8))
                self.output.write(f"call func: sub_{target:x}({arguments})\n")
                self.output.write(f"ret: 0x{after.registers[0]:x}\n")
            self.instruction_count += 1

    @staticmethod
    def state_value(state, name):
        normalized = name.lower()
        if normalized == "fp": normalized = "x29"
        if normalized == "lr": normalized = "x30"
        if normalized in ("sp", "wsp"):
            return state.sp if normalized == "sp" else state.sp & 0xFFFFFFFF
        if normalized in ("xzr", "wzr"):
            return 0
        if len(normalized) > 1 and normalized[0] in ("x", "w") and normalized[1:].isdigit():
            index = int(normalized[1:])
            if index < 31:
                value = state.registers[index]
                return value if normalized[0] == "x" else value & 0xFFFFFFFF
        return None

    def run(self, initial_state):
        state = initial_state
        while True:
            self.state = state
            self.setup(state)
            try:
                self.uc.emu_start(state.pc, 0, count=max(self.max_instructions - self.instruction_count, 1))
                self.finalize_pending()
            except UcError as error:
                self.pending = None
                address = int(self.uc.reg_read(UC_ARM64_REG_PC))
                code = bytes(self.uc.mem_read(address, 4)) if address else b"\0\0\0\0"
                instructions = list(self.disassembler.disasm(code, address, count=1))
                text = f"{instructions[0].mnemonic} {instructions[0].op_str}".rstrip() if instructions else f".word 0x{code[::-1].hex()}"
                self.barrier = {"kind": "single_step", "address": address, "return_address": 0, "target_address": 0, "text": text, "error": str(error)}
            current = self.build_state()
            writes = self.changed_memory()
            if self.barrier is not None:
                before = current
                payload = {"event": "barrier", **self.barrier, **before.to_json(), "writes": writes, "instruction_count": self.instruction_count}
                emit(payload)
                response = read_message()
                if not response.get("ok"):
                    raise RuntimeError(response.get("message", "硬件关键节点执行失败"))
                after = TraceState.from_json(response)
                self.write_hardware_line(self.barrier, before, after)
                state = after
                continue
            emit({"event": "complete", "reason": self.stop_reason or "range_exit", **current.to_json(), "writes": writes,
                  "instruction_count": self.instruction_count, "output_path": self.output_path, "bytes_written": self.output.tell()})
            return


def main():
    request = read_message()
    tracer = None
    try:
        tracer = HybridTracer(request)
        emit({"event": "ready", "elf_pages": len(tracer.image.pages)})
        tracer.run(TraceState.from_json(request["initial_state"]))
    except Exception as error:
        emit({"event": "fatal", "message": str(error)})
        return 1
    finally:
        if tracer is not None:
            tracer.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
