#!/usr/bin/env python3
"""Build a synthetic x64 PE image used by the demo and the test-suite.

Why build one instead of shipping a binary
------------------------------------------
* It is deterministic: the same bytes every time, on every machine.
* It is licence-clean: nothing here was copied from a commercial product.
* It is *purpose-built*.  The image deliberately contains the things that
  break naive analysis:

  - a jump table in the middle of ``.text`` (data interleaved with code),
  - int3 padding between functions,
  - a function whose body is reached only through an indirect branch,
  - a vtable in ``.rdata`` whose slots are called from ``.text``,
  - an import directory with two DLLs,
  - several distinct vtable slot displacements, so that slot-index
    enumeration has something to discriminate between.

Every byte is hand-assembled, so the README can show exactly what the
analyser is looking at.

Usage
-----
    python demo/make_sample.py [output_path]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

# --------------------------------------------------------------------------
# layout constants
# --------------------------------------------------------------------------

IMAGE_BASE = 0x140000000
SECTION_ALIGN = 0x1000
FILE_ALIGN = 0x200

TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
DATA_RVA = 0x3000
PDATA_RVA = 0x4000
RELOC_RVA = 0x5000

# Strings used by the synthetic import table.
DLL0 = b"KERNEL32.dll\x00"
DLL1 = b"USER32.dll\x00"
HN0 = b"PeekMessageW\x00"
HN1 = b"TranslateMessage\x00"
HN2 = b"MessageBoxW\x00"


def u8(v: int) -> bytes:
    return struct.pack("<B", v)


def u16(v: int) -> bytes:
    return struct.pack("<H", v)


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


# --------------------------------------------------------------------------
# a very small x86-64 assembler
# --------------------------------------------------------------------------


class Asm:
    """Fixed-size instruction assembler with label resolution.

    Every branch here is a fixed-size rel32, so the label addresses can be
    computed in one pass before the bytes are emitted.
    """

    def __init__(self, base_rva: int, external: dict[str, int] | None = None) -> None:
        self.base = base_rva
        self.items: list[tuple[str, object]] = []
        self.labels: dict[str, int] = dict(external or {})
        self.size = 0

    # -- labels ----------------------------------------------------------
    def label(self, name: str) -> "Asm":
        self.labels[name] = self.base + self.size
        return self

    @property
    def here(self) -> int:
        """The RVA the next emitted byte will occupy."""
        return self.base + self.size

    # -- raw emission ----------------------------------------------------
    def raw(self, data: bytes) -> "Asm":
        self.items.append(("raw", data))
        self.size += len(data)
        return self

    def dword(self, value: int) -> "Asm":
        return self.raw(u32(value & 0xFFFFFFFF))

    def qword(self, value: int) -> "Asm":
        return self.raw(u64(value & 0xFFFFFFFFFFFFFFFF))

    # -- x86-64 instructions ----------------------------------------------
    def nop(self) -> "Asm":
        return self.raw(b"\x90")

    def ret(self) -> "Asm":
        return self.raw(b"\xc3")

    def int3(self, count: int = 1) -> "Asm":
        return self.raw(b"\xcc" * count)

    def push_rbp(self) -> "Asm":
        return self.raw(b"\x55")

    def pop_rbp(self) -> "Asm":
        return self.raw(b"\x5d")

    def mov_rbp_rsp(self) -> "Asm":
        return self.raw(b"\x48\x89\xe5")

    def sub_rsp(self, imm: int) -> "Asm":
        return self.raw(b"\x48\x83\xec" + u8(imm))

    def add_rsp(self, imm: int) -> "Asm":
        return self.raw(b"\x48\x83\xc4" + u8(imm))

    def mov_rcx_rsp(self) -> "Asm":
        return self.raw(b"\x48\x89\xe1")

    def mov_rax_rcx(self) -> "Asm":
        return self.raw(b"\x48\x89\xc8")

    def mov_rcx_rax(self) -> "Asm":
        return self.raw(b"\x48\x89\xc1")

    def mov_ecx_eax(self) -> "Asm":
        return self.raw(b"\x89\xc1")

    def mov_rax_rdx(self) -> "Asm":
        return self.raw(b"\x48\x89\xd0")

    def xor_eax_eax(self) -> "Asm":
        return self.raw(b"\x31\xc0")

    def cmp_eax_imm(self, imm: int) -> "Asm":
        return self.raw(b"\x83\xf8" + u8(imm))

    def add_eax_imm(self, imm: int) -> "Asm":
        return self.raw(b"\x05" + u32(imm))

    def mov_eax_imm(self, imm: int) -> "Asm":
        return self.raw(b"\xb8" + u32(imm))

    def mov_eax_from_rdx_eax(self) -> "Asm":
        return self.raw(b"\x8b\x02")

    def mov_mem_rcx_eax(self, disp: int) -> "Asm":
        return self.raw(b"\x89\x41" + u8(disp & 0xFF))

    # -- branches --------------------------------------------------------
    def lea_rdx_rip(self, label: str) -> "Asm":
        """48 8D 15 <rel32>   lea rdx, [rip+disp32]"""
        self.items.append(("lea_rip", label))
        self.size += 7
        return self

    def call_label(self, label: str) -> "Asm":
        """E8 <rel32>"""
        self.items.append(("call", label))
        self.size += 5
        return self

    def jmp_label(self, label: str) -> "Asm":
        """E9 <rel32>"""
        self.items.append(("jmp", label))
        self.size += 5
        return self

    def jae_label(self, label: str) -> "Asm":
        """0F 83 <rel32>   jae (unsigned >=)"""
        self.items.append(("jae", label))
        self.size += 6
        return self

    # -- indirect transfers ----------------------------------------------
    def call_rax_indirect(self) -> "Asm":
        """FF D0   call rax"""
        return self.raw(b"\xff\xd0")

    def jmp_rax_indirect(self) -> "Asm":
        """FF E0   jmp rax"""
        return self.raw(b"\xff\xe0")

    def call_mem_rax_disp(self, disp: int) -> "Asm":
        """FF 90 <disp32>   call qword ptr [rax+disp32]"""
        return self.raw(b"\xff\x90" + u32(disp))

    def call_mem_rcx_disp(self, disp: int) -> "Asm":
        """FF 91 <disp32>   call qword ptr [rcx+disp32]"""
        return self.raw(b"\xff\x91" + u32(disp))

    def call_mem_rdx_disp(self, disp: int) -> "Asm":
        """FF 92 <disp32>   call qword ptr [rdx+disp32]"""
        return self.raw(b"\xff\x92" + u32(disp))

    def jmp_mem_rax_disp(self, disp: int) -> "Asm":
        """FF A0 <disp32>   jmp qword ptr [rax+disp32]"""
        return self.raw(b"\xff\xa0" + u32(disp))

    def jmp_mem_rcx_disp(self, disp: int) -> "Asm":
        """FF A1 <disp32>   jmp qword ptr [rcx+disp32]"""
        return self.raw(b"\xff\xa1" + u32(disp))

    # -- memory reads ----------------------------------------------------
    def mov_rax_mem_rax_disp(self, disp: int) -> "Asm":
        """48 8B 80 <disp32>   mov rax, [rax+disp32]"""
        return self.raw(b"\x48\x8b\x80" + u32(disp))

    def mov_rax_mem_rcx_disp(self, disp: int) -> "Asm":
        """48 8B 81 <disp32>   mov rax, [rcx+disp32]"""
        return self.raw(b"\x48\x8b\x81" + u32(disp))

    def mov_rax_mem_rdx_disp(self, disp: int) -> "Asm":
        """48 8B 82 <disp32>   mov rax, [rdx+disp32]"""
        return self.raw(b"\x48\x8b\x82" + u32(disp))

    def movsxd_rax_dword_rdx_rcx4(self) -> "Asm":
        """48 63 04 8A   movsxd rax, dword ptr [rdx+rcx*4]"""
        return self.raw(b"\x48\x63\x04\x8a")

    def add_rax_rdx(self) -> "Asm":
        """48 01 D0   add rax, rdx"""
        return self.raw(b"\x48\x01\xd0")

    # -- assembly --------------------------------------------------------
    def assemble(self) -> bytes:
        out = bytearray()
        pos = self.base
        for kind, payload in self.items:
            if kind == "raw":
                out += payload  # type: ignore[arg-type]
                pos += len(payload)  # type: ignore[arg-type]
            elif kind == "lea_rip":
                disp = self.labels[payload] - (pos + 7)  # type: ignore[index]
                out += b"\x48\x8d\x15" + struct.pack("<i", disp)
                pos += 7
            elif kind in ("call", "jmp"):
                disp = self.labels[payload] - (pos + 5)  # type: ignore[index]
                out += (b"\xe8" if kind == "call" else b"\xe9") + struct.pack(
                    "<i", disp
                )
                pos += 5
            elif kind == "jae":
                disp = self.labels[payload] - (pos + 6)  # type: ignore[index]
                out += b"\x0f\x83" + struct.pack("<i", disp)
                pos += 6
            else:  # pragma: no cover - defensive
                raise AssertionError(f"unhandled op {kind}")
        return bytes(out)


# --------------------------------------------------------------------------
# .text
# --------------------------------------------------------------------------


def build_text() -> tuple[bytes, dict[str, int], list[tuple[int, int]]]:
    """Assemble ``.text``.

    Returns the section bytes, the label table, and the ``(begin, end)``
    function ranges that go into the exception directory.
    """
    # The vtable lives in .rdata and is always the first thing there, so its
    # address is known before .text is assembled.
    a = Asm(TEXT_RVA, external={"vtable": RDATA_RVA})
    functions: list[tuple[int, int]] = []

    # ---- func_add: leaf, plain arithmetic ------------------------------
    a.label("func_add")
    begin = a.here
    a.push_rbp()
    a.mov_rbp_rsp()
    a.mov_rcx_rsp()
    a.mov_rax_rcx()
    a.add_eax_imm(7)
    a.pop_rbp()
    a.ret()
    functions.append((begin, a.here))

    # ---- func_dispatch: calls vtable slot 3 through the vtable pointer -
    a.label("func_dispatch")
    begin = a.here
    a.push_rbp()
    a.mov_rbp_rsp()
    a.lea_rdx_rip("vtable")  # rdx = &vtable
    a.call_mem_rdx_disp(0x18)  # call qword ptr [rdx+0x18] -> slot 3
    a.pop_rbp()
    a.ret()
    functions.append((begin, a.here))

    # ---- func_switch: jump table living inside the code ---------------
    a.label("func_switch")
    begin = a.here
    a.push_rbp()
    a.mov_rbp_rsp()
    a.mov_ecx_eax()  # ecx = switch value
    a.cmp_eax_imm(4)
    a.jae_label("sw_default")
    a.lea_rdx_rip("switch_table")
    a.movsxd_rax_dword_rdx_rcx4()  # rax = sign-extended table entry
    a.add_rax_rdx()  # rax = table_base + entry
    a.jmp_rax_indirect()
    a.label("sw_case0")
    a.xor_eax_eax()
    a.pop_rbp()
    a.ret()
    a.label("sw_case1")
    a.mov_eax_imm(1)
    a.pop_rbp()
    a.ret()
    a.label("sw_default")
    a.mov_eax_imm(0xFF)
    a.pop_rbp()
    a.ret()
    a.label("switch_table")
    table_base = a.here
    for target in ("sw_case0", "sw_case1", "sw_default", "sw_default"):
        a.dword(a.labels[target] - table_base)
    # The table sits *inside* the function's recorded range, exactly as
    # MSVC lays it out: the linker records one function covering the whole
    # span, so the range alone does not tell you which bytes are code.
    functions.append((begin, a.here))

    # ---- func_main: entry point ---------------------------------------
    a.label("func_main")
    begin = a.here
    a.push_rbp()
    a.mov_rbp_rsp()
    a.sub_rsp(0x20)
    a.mov_eax_imm(2)
    a.call_label("func_switch")
    a.mov_mem_rcx_eax(0x08)
    a.lea_rdx_rip("vtable")
    a.call_mem_rdx_disp(0x10)  # call qword ptr [rdx+0x10] -> slot 2
    a.call_label("func_dispatch")
    a.add_rsp(0x20)
    a.pop_rbp()
    a.ret()
    functions.append((begin, a.here))

    # ---- a function only reachable through an indirect jump ------------
    a.label("func_indirect_target")
    begin = a.here
    a.push_rbp()
    a.mov_rbp_rsp()
    a.mov_eax_imm(0x42)
    a.pop_rbp()
    a.ret()
    functions.append((begin, a.here))

    # ---- int3 padding, then one more function --------------------------
    a.int3(8)
    a.label("func_tail")
    begin = a.here
    a.mov_eax_imm(0x99)
    a.ret()
    functions.append((begin, a.here))

    a.int3(16)
    return a.assemble(), a.labels, functions


# --------------------------------------------------------------------------
# .rdata
# --------------------------------------------------------------------------


def build_rdata(labels: dict[str, int]) -> tuple[bytes, int]:
    """Assemble ``.rdata``: vtable, import directory, IAT, strings.

    Layout (PE32+ uses 8-byte import thunk entries)::

        +0x000  vtable            4 x qword
        +0x020  import desc[0]    KERNEL32.dll
        +0x034  import desc[1]    USER32.dll
        +0x048  import desc[2]    terminator
        +0x05C  ILT[0]           3 x qword
        +0x074  ILT[1]           2 x qword
        +0x084  IAT[0]           3 x qword
        +0x09C  IAT[1]           2 x qword
        +0x0AC  "KERNEL32.dll"
        +0x0C0  "USER32.dll"
        +0x0D0  hint/name entries

    Returns the section bytes and the RVA of the import descriptor array.
    """
    r = Asm(RDATA_RVA)

    vtable_rva = r.here
    r.label("vtable")
    r.qword(IMAGE_BASE + labels["func_add"])  # slot 0
    r.qword(IMAGE_BASE + labels["func_dispatch"])  # slot 1
    r.qword(IMAGE_BASE + labels["func_indirect_target"])  # slot 2
    r.qword(IMAGE_BASE + labels["func_tail"])  # slot 3

    desc_rva = r.here
    ilt0_rva = desc_rva + 60  # three 20-byte descriptors
    ilt1_rva = ilt0_rva + 24  # three qwords
    iat0_rva = ilt1_rva + 16  # two qwords
    iat1_rva = iat0_rva + 24  # three qwords
    name0_rva = iat1_rva + 16  # two qwords
    name1_rva = name0_rva + len(DLL0)
    hn0_rva = name1_rva + len(DLL1)
    hn1_rva = hn0_rva + 2 + len(HN0)
    hn2_rva = hn1_rva + 2 + len(HN1)

    r.label("import_desc")
    # descriptor 0
    r.dword(ilt0_rva)
    r.dword(0)  # TimeDateStamp
    r.dword(0)  # ForwarderChain
    r.dword(name0_rva)
    r.dword(iat0_rva)
    # descriptor 1
    r.dword(ilt1_rva)
    r.dword(0)
    r.dword(0)
    r.dword(name1_rva)
    r.dword(iat1_rva)
    # terminator
    r.dword(0)
    r.dword(0)
    r.dword(0)
    r.dword(0)
    r.dword(0)

    r.label("ilt0")
    assert r.here == ilt0_rva
    r.qword(hn0_rva)
    r.qword(hn1_rva)
    r.qword(0)

    r.label("ilt1")
    assert r.here == ilt1_rva
    r.qword(hn2_rva)
    r.qword(0)

    r.label("iat0")
    assert r.here == iat0_rva
    r.qword(hn0_rva)
    r.qword(hn1_rva)
    r.qword(0)

    r.label("iat1")
    assert r.here == iat1_rva
    r.qword(hn2_rva)
    r.qword(0)

    r.label("dll0")
    assert r.here == name0_rva
    r.raw(DLL0)

    r.label("dll1")
    assert r.here == name1_rva
    r.raw(DLL1)

    r.label("hn0")
    assert r.here == hn0_rva
    r.raw(u16(0) + HN0)

    r.label("hn1")
    assert r.here == hn1_rva
    r.raw(u16(1) + HN1)

    r.label("hn2")
    assert r.here == hn2_rva
    r.raw(u16(2) + HN2)

    return r.assemble(), desc_rva


# --------------------------------------------------------------------------
# other sections
# --------------------------------------------------------------------------


def build_data() -> bytes:
    """A trivial ``.data`` section with one global."""
    d = Asm(DATA_RVA)
    d.dword(0x2A)
    d.dword(0)
    d.qword(IMAGE_BASE + RDATA_RVA)
    return d.assemble()


def build_pdata(functions: list[tuple[int, int]]) -> bytes:
    """Assemble ``.pdata``: RUNTIME_FUNCTION entries {Begin, End, Unwind}."""
    out = bytearray()
    for begin, end in functions:
        out += u32(begin)
        out += u32(end)
        out += u32(0)  # UnwindData -- not needed for boundary queries
    while len(out) % 16:
        out += b"\x00"
    return bytes(out)


def build_reloc(labels: dict[str, int]) -> bytes:
    """Assemble ``.reloc``: base relocation blocks.

    One block per 4 KB page, holding HIGHLOW fixups for the pointers in
    that page.  The vtable in ``.rdata`` is the natural subject: its four
    entries are absolute VAs and would all need patching if the image
    were loaded at a different base.
    """
    out = bytearray()

    # Group the relocatable pointers by their page.
    pages: dict[int, list[int]] = {}
    for name in ("func_add", "func_dispatch", "func_indirect_target", "func_tail"):
        target = labels[name]
        # The pointer that stores this function lives in the vtable.
        pages.setdefault(RDATA_RVA & ~0xFFF, []).append(RDATA_RVA)
    # One entry per vtable slot.
    pages[RDATA_RVA & ~0xFFF] = [
        RDATA_RVA + i * 8 for i in range(4)
    ]

    for page in sorted(pages):
        offsets = pages[page]
        body = bytearray()
        for slot_rva in offsets:
            # type 3 (HIGHLOW) in the high 4 bits, offset in the low 12
            body += u16((3 << 12) | (slot_rva & 0xFFF))
        # A block must be a multiple of 4 bytes; pad with an ABSOLUTE entry.
        while len(body) % 4:
            body += u16(0)

        out += u32(page)  # VirtualAddress
        out += u32(8 + len(body))  # SizeOfBlock
        out += body

    while len(out) % 16:
        out += b"\x00"
    return bytes(out)


def build_pe(
    text: bytes,
    rdata: bytes,
    data: bytes,
    pdata: bytes,
    reloc: bytes,
    entry_rva: int,
    import_rva: int,
) -> bytes:
    """Wrap the sections into a minimal but valid PE32+ image."""
    sections = [
        (".text", TEXT_RVA, text, 0x60000020),  # CODE | EXECUTE | READ
        (".rdata", RDATA_RVA, rdata, 0x40000040),  # INITIALIZED_DATA | READ
        (".data", DATA_RVA, data, 0xC0000040),  # INITIALIZED_DATA | READ|WRITE
        (".pdata", PDATA_RVA, pdata, 0x40000040),
        (".reloc", RELOC_RVA, reloc, 0x42000040),  # INITIALIZED_DATA | DISCARDABLE
    ]

    n_sections = len(sections)
    headers_size = 0x400

    # --- DOS header ---
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = u32(0x80)  # e_lfanew
    dos[0x40:0x4E] = b"This is a PE\r\n"

    # --- COFF header ---
    coff = bytearray(20)
    struct.pack_into("<H", coff, 0, 0x8664)  # machine: x64
    struct.pack_into("<H", coff, 2, n_sections)
    struct.pack_into("<H", coff, 16, 0xF0)  # SizeOfOptionalHeader (PE32+)
    struct.pack_into("<H", coff, 18, 0x0022)  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    # --- optional header (PE32+) ---
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)  # magic PE32+
    opt[2] = 14  # linker major
    struct.pack_into("<I", opt, 4, len(text))  # SizeOfCode
    struct.pack_into("<I", opt, 16, entry_rva)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 20, TEXT_RVA)  # BaseOfCode
    struct.pack_into("<Q", opt, 24, IMAGE_BASE)
    struct.pack_into("<I", opt, 32, SECTION_ALIGN)
    struct.pack_into("<I", opt, 36, FILE_ALIGN)
    struct.pack_into("<H", opt, 40, 6)  # MajorOperatingSystemVersion
    struct.pack_into("<H", opt, 48, 6)  # MajorSubsystemVersion
    struct.pack_into("<I", opt, 56, 0x5000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, headers_size)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)  # subsystem: console
    struct.pack_into("<H", opt, 70, 0x160)  # DllCharacteristics
    struct.pack_into("<Q", opt, 72, 0x100000)
    struct.pack_into("<Q", opt, 80, 0x1000)
    struct.pack_into("<Q", opt, 88, 0x100000)
    struct.pack_into("<Q", opt, 96, 0x1000)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    dd = 112
    struct.pack_into("<I", opt, dd + 0 * 8, 0)  # export
    struct.pack_into("<I", opt, dd + 1 * 8, import_rva)  # import
    struct.pack_into("<I", opt, dd + 1 * 8 + 4, 60)  # import size
    struct.pack_into("<I", opt, dd + 3 * 8, PDATA_RVA)  # exception (.pdata)
    struct.pack_into("<I", opt, dd + 3 * 8 + 4, len(pdata))
    struct.pack_into("<I", opt, dd + 5 * 8, RELOC_RVA)  # basereloc (.reloc)
    struct.pack_into("<I", opt, dd + 5 * 8 + 4, len(reloc))

    # --- section table ---
    sec_table = bytearray()
    file_offset = headers_size
    for name, rva, payload, chars in sections:
        entry = bytearray(40)
        entry[0 : len(name)] = name.encode("latin1")
        struct.pack_into("<I", entry, 8, len(payload))  # VirtualSize
        struct.pack_into("<I", entry, 12, rva)  # VirtualAddress
        struct.pack_into("<I", entry, 16, len(payload))  # SizeOfRawData
        struct.pack_into("<I", entry, 20, file_offset)  # PointerToRawData
        struct.pack_into("<I", entry, 36, chars)
        sec_table += entry
        file_offset += len(payload)

    out = bytearray()
    out += dos
    out += b"PE\x00\x00"
    out += coff
    out += opt
    out += sec_table
    out += b"\x00" * (headers_size - len(out))
    for _name, _rva, payload, _c in sections:
        out += payload
    return bytes(out)


def main() -> int:
    out_path = Path(
        sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "sample_x64.exe"
    )

    text, labels, functions = build_text()
    rdata, import_rva = build_rdata(labels)
    data = build_data()
    pdata = build_pdata(functions)
    reloc = build_reloc(labels)
    image = build_pe(
        text, rdata, data, pdata, reloc, labels["func_main"], import_rva
    )

    out_path.write_bytes(image)
    print(f"wrote {out_path}  ({len(image)} bytes)")
    print(f"  .text  {len(text)} bytes, {len(functions)} functions")
    print(f"  .rdata {len(rdata)} bytes")
    print(f"  .pdata {len(pdata)} bytes")
    print(f"  .reloc {len(reloc)} bytes")
    for begin, end in functions:
        print(f"    func 0x{begin:X}..0x{end:X}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
