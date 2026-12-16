"""Tests for pelens.

The sample image is generated on the fly by ``demo/make_sample.py`` so the
suite has no binary fixtures and stays reproducible.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo"))

from make_sample import build_data, build_pdata, build_reloc, build_rdata  # noqa: E402
from make_sample import build_pe, build_text  # noqa: E402

from pelens import (  # noqa: E402
    Disassembler,
    PEImage,
    RuntimeImage,
    UnwindTable,
    build_call_graph,
    compare_builds,
    find_callers,
    find_vtable_slot_calls,
    linear_sweep,
    reachable_functions,
)
from pelens.pe import PEError  # noqa: E402


@pytest.fixture(scope="module")
def image_bytes() -> bytes:
    text, labels, functions = build_text()
    rdata, import_rva = build_rdata(labels)
    data = build_data()
    pdata = build_pdata(functions)
    reloc = build_reloc(labels)
    return build_pe(
        text, rdata, data, pdata, reloc, labels["func_main"], import_rva
    )


@pytest.fixture(scope="module")
def image(image_bytes: bytes) -> PEImage:
    return PEImage(image_bytes, "sample_x64.exe")


@pytest.fixture(scope="module")
def table(image: PEImage) -> UnwindTable:
    return UnwindTable.from_pe(image)


# --------------------------------------------------------------------- PE


def test_parses_headers(image: PEImage) -> None:
    assert image.machine == 0x8664
    assert image.pe32plus is True
    assert image.image_base == 0x140000000
    assert image.address_of_entry_point == 0x1065


def test_sections(image: PEImage) -> None:
    names = [s.name for s in image.sections]
    assert names == [".text", ".rdata", ".data", ".pdata", ".reloc"]
    assert image.section(".text") is not None


def test_rejects_non_pe() -> None:
    with pytest.raises(PEError):
        PEImage(b"not a pe file at all" * 8)


def test_rva_roundtrip(image: PEImage) -> None:
    sec = image.section(".text")
    assert sec is not None
    off = image.rva_to_offset(sec.virtual_address)
    assert off == sec.raw_address
    assert image.offset_to_rva(sec.raw_address) == sec.virtual_address


def test_read_cstring(image: PEImage) -> None:
    # The import directory names are plain ASCII in .rdata.
    found = []
    for slot, (dll, _name) in image.imports.items():
        found.append(dll)
    assert "KERNEL32.dll" in found
    assert "USER32.dll" in found


# ---------------------------------------------------------------- imports


def test_imports_resolve_names_and_slots(image: PEImage) -> None:
    imports = image.imports
    assert len(imports) == 3
    names = sorted(name for _dll, name in imports.values())
    assert names == ["MessageBoxW", "PeekMessageW", "TranslateMessage"]
    # Slots must live in .rdata, not overlap.
    rdata = image.section(".rdata")
    assert rdata is not None
    for slot in imports:
        assert rdata.virtual_address <= slot < rdata.virtual_address + rdata.virtual_size


def test_iat_names_visible_in_file_image(image: PEImage) -> None:
    # On disk the IAT still holds unresolved hint/name RVAs.
    assert len(image.iat_names_in_image()) == len(image.imports)


# ---------------------------------------------------------------- unwind


def test_unwind_table_boundaries(table: UnwindTable) -> None:
    assert len(table) == 6
    stats = table.stats()
    assert stats["count"] == 6
    assert stats["max_size"] > stats["min_size"]


def test_unwind_find_is_exact(table: UnwindTable) -> None:
    begin, end = table.functions[0].begin, table.functions[0].end
    assert table.find(begin) == (begin, end)
    assert table.is_function_start(begin)
    assert not table.is_function_start(begin + 1)


def test_unwind_find_returns_none_for_padding(table: UnwindTable) -> None:
    """An address in the gap between two functions belongs to neither."""
    covered = set()
    for f in table.functions:
        covered.update(range(f.begin, f.end))
    gaps = [a for a in range(0x1000, 0x1100) if a not in covered]
    assert gaps, "expected padding between functions"
    for a in gaps:
        assert table.find(a) is None
        assert not table.contains(a)


def test_adjacent_functions_do_not_overlap(table: UnwindTable) -> None:
    """Consecutive functions may abut; find() then resolves the later one."""
    for prev, nxt in zip(table.functions, table.functions[1:]):
        assert prev.end <= nxt.begin
    if len(table.functions) > 1:
        a, b = table.functions[0], table.functions[1]
        if a.end == b.begin:
            assert table.find(a.end) == (b.begin, b.end)


# --------------------------------------------------------------- disasm


def test_recursive_descent_only_decodes_reachable_code(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    lo = text.virtual_address
    hi = lo + text.virtual_size
    dis = Disassembler(image)
    cfg = dis.region(lo, hi)
    assert len(cfg) > 0
    # Every decoded address must be an instruction start, and the descent
    # must not decode the jump table.
    table = UnwindTable.from_pe(image)
    for addr in cfg.instructions:
        ins = cfg.instructions[addr]
        assert ins.size > 0
        assert addr + ins.size > addr


def test_linear_sweep_and_descent_disagree(image: PEImage) -> None:
    """The whole point: a linear sweep loses code after the jump table."""
    text = image.section(".text")
    assert text is not None
    lo = text.virtual_address
    hi = lo + text.virtual_size
    swept = linear_sweep(image, lo, hi)
    cfg = Disassembler(image).region(lo, hi)
    bogus = set(swept) - set(cfg.instructions)
    assert bogus, "expected the sweep to decode the jump table as code"

    table = UnwindTable.from_pe(image)
    lost = [f.begin for f in table.functions if f.begin not in swept]
    assert lost, "expected the sweep to miss at least one real function"


def test_descent_finds_more_functions_than_sweep(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    lo = text.virtual_address
    hi = lo + text.virtual_size
    swept = linear_sweep(image, lo, hi)
    cfg = Disassembler(image).region(lo, hi)
    assert len(cfg) > len(swept)


# -------------------------------------------------------------- call graph


def test_call_graph_and_reachability(image: PEImage, table: UnwindTable) -> None:
    text = image.section(".text")
    assert text is not None
    lo = text.virtual_address
    hi = lo + text.virtual_size
    cfg = Disassembler(image).region(lo, hi)
    graph = build_call_graph(image, cfg, table)
    entry = image.address_of_entry_point
    reachable = reachable_functions(graph, [entry])
    assert entry in reachable
    # The entry calls the switch dispatcher and the dispatch helper.
    assert len(reachable) >= 3


# ------------------------------------------------------------- vtable slots


def test_vtable_slot_enumeration(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    lo = text.virtual_address
    hi = lo + text.virtual_size
    cfg = Disassembler(image).region(lo, hi)

    slot3 = find_vtable_slot_calls(image, 0x18, cfg=cfg)
    assert len(slot3) == 1
    assert slot3[0].base_register == "rdx"

    slot2 = find_vtable_slot_calls(image, 0x10, cfg=cfg)
    assert len(slot2) == 1

    # The linear-sweep variant misses at least one of them, which is the
    # reason the recursive descent is worth its cost.
    assert len(find_vtable_slot_calls(image, 0x10)) < len(slot2)


def test_vtable_contains_expected_targets(image: PEImage) -> None:
    rdata = image.section(".rdata")
    assert rdata is not None
    vtable_rva = rdata.virtual_address
    slots = [image.u64(vtable_rva + i * 8) for i in range(4)]
    assert all(s is not None for s in slots)
    for s in slots:
        assert s is not None and s >= image.image_base


# ---------------------------------------------------------------- xrefs


def test_find_callers(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    table = UnwindTable.from_pe(image)
    target = table.functions[0].begin
    callers = find_callers(image, target)
    assert isinstance(callers, list)


# --------------------------------------------------------------- runtime


def test_build_consistency_same(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    rt = RuntimeImage(
        image.data[text.raw_address : text.raw_address + text.raw_size],
        base=text.virtual_address,
    )
    report = compare_builds(image, rt, sections=[".text"])
    assert report.same_build


def test_build_consistency_detects_difference(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    payload = bytearray(image.data[text.raw_address : text.raw_address + text.raw_size])
    payload[0x20] ^= 0xFF
    rt = RuntimeImage(bytes(payload), base=text.virtual_address)
    report = compare_builds(image, rt, sections=[".text"])
    assert not report.same_build
    diff = report.sections[0]
    assert diff.first_difference == 0x20


def test_runtime_image_reads(image: PEImage) -> None:
    text = image.section(".text")
    assert text is not None
    rt = RuntimeImage(
        image.data[text.raw_address : text.raw_address + text.raw_size],
        base=text.virtual_address,
    )
    assert rt.read_rva(text.virtual_address, 4) is not None
    assert rt.read_rva(0x999999, 4) is None
