#!/usr/bin/env python3
"""End-to-end demonstration of pelens against the synthetic sample.

The demo is arranged to show the *differences* between methods, because that
is where the value of the toolkit lies:

1.  Parse the image: sections, imports, IAT slots.
2.  Recover exact function boundaries from the exception directory.
3.  Compare a linear sweep against a recursive descent -- the linear sweep
    decodes the jump table as instructions and drifts out of alignment.
4.  Enumerate the call sites of one virtual-table slot across the image.
5.  Answer a reachability question: which dispatch case reaches the call.
6.  Check whether an on-disk image and a runtime dump are the same build.

Usage
-----
    python demo/demo.py [path/to/sample_x64.exe]
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pelens import (  # noqa: E402
    Disassembler,
    PEImage,
    RelocationTable,
    RuntimeImage,
    UnwindTable,
    build_call_graph,
    compare_builds,
    find_vtable_slot_calls,
    find_vtable_slots,
    find_vtables,
    linear_sweep,
    reachable_functions,
    scan_entropy,
)
from pelens.disasm import collect_switch_targets  # noqa: E402


def rule(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def main() -> int:
    sample = Path(
        sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent / "sample_x64.exe"
    )
    if not sample.exists():
        print(f"sample not found: {sample}")
        print("run: python demo/make_sample.py")
        return 1

    data = sample.read_bytes()
    img = PEImage(data, sample.name)

    # ---------------------------------------------------------------- 1
    rule("1. Image layout")
    print(f"machine        : 0x{img.machine:X}  (0x8664 = x86-64)")
    print(f"PE32+          : {img.pe32plus}")
    print(f"image base     : 0x{img.image_base:X}")
    print(f"entry point    : 0x{img.address_of_entry_point:X}")
    print(f"code signature : {img.build_signature()}")
    print()
    for s in img.sections:
        flags = []
        if s.is_code:
            flags.append("CODE")
        if s.is_initialized_data:
            flags.append("IDATA")
        print(
            f"  {s.name:<8} va=0x{s.virtual_address:05X} vs=0x{s.virtual_size:05X} "
            f"ra=0x{s.raw_address:05X} rs=0x{s.raw_size:05X} {'|'.join(flags)}"
        )

    # ---------------------------------------------------------------- 2
    rule("2. Imports -- IAT slots kept separate from names")
    imports = img.imports
    for slot in sorted(imports):
        dll, name = imports[slot]
        print(f"  IAT slot 0x{slot:05X}  ->  {dll}!{name}")
    print()
    unresolved = img.iat_names_in_image()
    print(
        f"  entries resolvable from the IAT as it sits in this image: "
        f"{len(unresolved)} / {len(imports)}"
    )
    print(
        "  (a loader overwrites the IAT with real addresses, so names are read"
    )
    print(
        "   from the import name table while the IAT supplies the slot addresses)"
    )

    # ---------------------------------------------------------------- 3
    rule("3. Function boundaries from the exception directory")
    tbl = UnwindTable.from_pe(img)
    stats = tbl.stats()
    print(f"  .pdata entries : {stats['count']}")
    print(f"  total bytes    : 0x{stats['total_bytes']:X}")
    print(f"  size min/med/max: {stats['min_size']} / {stats['median_size']} / {stats['max_size']}")
    print()
    for f in tbl.functions:
        print(f"  func 0x{f.begin:05X}..0x{f.end:05X}  size={f.size}")

    # ---------------------------------------------------------------- 4
    rule("4. Linear sweep vs recursive descent")
    text = img.section(".text")
    assert text is not None
    lo, hi = text.virtual_address, text.virtual_address + text.virtual_size

    swept = linear_sweep(img, lo, hi)
    print(f"  linear sweep decoded      : {len(swept)} instructions")
    print(f"  linear sweep first/last   : 0x{min(swept):X} .. 0x{max(swept):X}")

    dis = Disassembler(img)
    cfg = dis.region(lo, hi)
    descended = set(cfg.instructions)
    print(f"  recursive descent decoded : {len(descended)} instructions")

    # The descent follows real control-flow edges.  The sweep does not, so
    # it decodes the jump table as instructions and then drifts.
    bogus = sorted(a for a in swept if a not in descended)
    print()
    print(f"  addresses the sweep decoded that the descent did not: {len(bogus)}")
    for a in bogus[:12]:
        print(
            f"    0x{a:05X}  sweep says {swept[a].mnemonic:<8} "
            f"{swept[a].op_str}"
        )
    if bogus:
        print()
        print("  these are the bytes of the jump table, decoded as code.")
        print("  every address after the table in the sweep is meaningless,")
        print("  which is why the sweep stopped short of the last function.")
        missing = sorted(f.begin for f in tbl.functions if f.begin not in swept)
        print()
        print(f"  function entry points the sweep never reached: {len(missing)}")
        for a in missing:
            print(f"    0x{a:05X}  <-- a real function the sweep lost")

    # ---------------------------------------------------------------- 5
    rule("5. Recovering the switch cases")
    # The sample's jump table sits inside .text; the dispatch is
    #   lea rdx, [rip+table] ; movsxd rax, dword [rdx+rcx*4] ; add rax, rdx
    # so the table entries are 32-bit displacements relative to the table.
    table_rva = None
    for a, ins in cfg.instructions.items():
        if ins.mnemonic == "lea" and "rdx" in ins.op_str and "[rip" in ins.op_str:
            disp = int(ins.op_str.split("+ ")[1].rstrip("]"), 16)
            table_rva = (ins.address + ins.size + disp) & 0xFFFFFFFFFFFFFFFF
            break

    if table_rva is not None:
        print(f"  jump table at RVA 0x{table_rva:X}")
        entries = []
        for i in range(4):
            raw = img.read_rva(table_rva + i * 4, 4)
            if raw is None:
                break
            disp = int.from_bytes(raw, "little", signed=True)
            entries.append((i, table_rva + disp))
        for idx, target in entries:
            print(f"    case {idx} -> 0x{target:X}")
        print()
        print("  the table lives inside .text, between instructions.")
        print("  a linear sweep decodes it as code and drifts from there on.")

    # ---------------------------------------------------------------- 6
    rule("6. Virtual-table slot enumeration")
    # The vtable in .rdata has four slots; slot 3 is at displacement 0x18.
    # Two ways to search: a linear sweep (fast, lossy) and the recursive
    # descent (exact).  The sample is built so the two disagree.
    for disp in (0x08, 0x10, 0x18):
        swept_hits = find_vtable_slot_calls(img, disp)
        exact_hits = find_vtable_slot_calls(img, disp, cfg=cfg)
        label = f"slot {disp // 8}"
        print(f"  displacement 0x{disp:02X} ({label}):")
        print(f"    linear sweep found {len(swept_hits)}")
        print(f"    recursive descent found {len(exact_hits)}")
        for s in exact_hits:
            print(
                f"      0x{s.address:05X}  call [{s.base_register}+0x{s.displacement:X}]"
            )
        if len(exact_hits) > len(swept_hits):
            print("    ^ the sweep lost call sites after it desynchronised")

    # ---------------------------------------------------------------- 7
    rule("7. Reachability: which functions can reach a vtable call?")
    entry = img.address_of_entry_point
    graph = build_call_graph(img, cfg, tbl)
    reachable_fns = reachable_functions(graph, [entry])

    print(f"  entry point 0x{entry:X}")
    print(f"  functions transitively reachable: {len(reachable_fns)}")
    for f in sorted(reachable_fns):
        callees = sorted(graph.get(f, ()))
        names = ", ".join(f"0x{c:X}" for c in callees) or "-"
        print(f"    0x{f:X}  calls {names}")
    print()
    print("  a vtable call site is reachable when its owning function is in")
    print("  the reachable set -- the indirect call itself has no static")
    print("  target, so the call graph cannot follow it.")

    for disp in (0x10, 0x18):
        sites = find_vtable_slot_calls(img, disp, cfg=cfg)
        print()
        print(f"  slot displacement 0x{disp:X}:")
        for s in sites:
            inside = tbl.find(s.address)
            owner = inside[0] if inside else None
            hit = "reachable" if owner in reachable_fns else "NOT reachable"
            print(
                f"    call at 0x{s.address:X} in function "
                f"0x{owner:X}..0x{inside[1]:X}: {hit}"
            )

    # ---------------------------------------------------------------- 8
    rule("8. Build consistency: file vs runtime dump")
    runtime_bytes = data[text.raw_address : text.raw_address + text.raw_size]
    rt = RuntimeImage(runtime_bytes, base=text.virtual_address, label="runtime .text")
    report = compare_builds(img, rt, sections=[".text"])
    print(report.format())

    print()
    print("  now perturb one byte of the runtime image and re-check:")
    mutated = bytearray(runtime_bytes)
    mutated[0x40] ^= 0xFF
    rt2 = RuntimeImage(bytes(mutated), base=text.virtual_address, label="patched .text")
    report2 = compare_builds(img, rt2, sections=[".text"])
    for s in report2.sections:
        print("  " + s.summary)
    print(f"  same build: {report2.same_build}")
    print()
    print("  mixing RVAs between two different builds is the classic way to")
    print("  end up debugging a jump table that points at nothing.")

    # ---------------------------------------------------------------- 9
    rule("9. Reverse vtable lookup: which table holds this function?")
    tables = find_vtables(img)
    print(f"  vtables found: {len(tables)}")
    for vt in tables:
        print(f"    @0x{vt.start_rva:X}  {vt.count} slots")
    print()
    # Ask the opposite question: given a function, where does it live?
    target = 0x1011  # func_dispatch
    hits = find_vtable_slots(img, target, tables)
    for vt, idx in hits:
        print(
            f"  function 0x{target:X} is slot {idx} of the vtable at "
            f"0x{vt.start_rva:X} (of {vt.count})"
        )
    print()
    print("  the forward question -- 'which call sites use slot 3?' -- has no")
    print("  displacement to grep for.  the reverse question is what turns an")
    print("  anonymous address into 'method 1 of some interface'.")

    # --------------------------------------------------------------- 10
    rule("10. Base relocations")
    relocs = RelocationTable.from_pe(img)
    print(f"  blocks: {len(relocs.blocks)}  relocations: {len(relocs)}")
    for rel in relocs:
        print(f"    0x{rel.rva:X}  {rel.type_name}")
    print()
    # The point of the table: convert between runtime VAs and file RVAs.
    shifted = img.image_base + 0x100000
    runtime_va = img.image_base + 0x1011
    recovered = relocs.rva_of_pointer(img, shifted, runtime_va + 0x100000)
    print(f"  image loaded at 0x{shifted:X} (preferred 0x{img.image_base:X})")
    print(f"  runtime pointer 0x{runtime_va + 0x100000:X} -> RVA {recovered}")

    # --------------------------------------------------------------- 11
    rule("11. Entropy map")
    for block in scan_entropy(img, 0x100):
        print(f"  0x{block.rva:08X}  {block.entropy:5.2f}  {block.kind:<10} {block.section}")
    print()
    print("  code sits around 5.5-6.4 bits per byte; encrypted or compressed")
    print("  data sits near 8.0.  the gap is wide enough to be decisive, and")
    print("  it tells you which parts of a dump are still ciphertext.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
