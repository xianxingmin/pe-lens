"""Tests for the vtable, relocation, entropy and PE-extra modules."""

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
    PEImage,
    RelocationTable,
    classify,
    find_vtable_slots,
    find_vtables,
    read_tls,
    references_to,
    scan_entropy,
    shannon_entropy,
)
from pelens.vtable import read_vtable_at  # noqa: E402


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


# ------------------------------------------------------------------ vtable


def test_finds_the_vtable(image: PEImage) -> None:
    tables = find_vtables(image)
    assert len(tables) == 1
    vt = tables[0]
    assert vt.count == 4
    assert vt.start_rva == 0x2000


def test_vtable_slots_point_at_functions(image: PEImage) -> None:
    vt = find_vtables(image)[0]
    targets = vt.target_rvas()
    assert 0x1000 in targets  # func_add
    assert 0x1011 in targets  # func_dispatch
    assert 0x1092 in targets  # func_indirect_target
    assert 0x10A5 in targets  # func_tail


def test_reverse_lookup_finds_the_slot(image: PEImage) -> None:
    tables = find_vtables(image)
    hits = find_vtable_slots(image, 0x1011, tables)
    assert len(hits) == 1
    vt, idx = hits[0]
    assert idx == 1
    assert vt.count == 4


def test_reverse_lookup_reports_misses(image: PEImage) -> None:
    assert find_vtable_slots(image, 0xDEAD) == []


def test_read_vtable_at_requires_a_pointer(image: PEImage) -> None:
    vt = read_vtable_at(image, 0x2000)
    assert vt is not None and vt.count == 4
    # A location that does not hold a code pointer is not a vtable.
    assert read_vtable_at(image, 0x1000) is None


def test_references_to(image: PEImage) -> None:
    refs = references_to(image, 0x1011)
    assert 0x2008 in refs


# ------------------------------------------------------------------- reloc


def test_relocation_table_parses(image: PEImage) -> None:
    table = RelocationTable.from_pe(image)
    assert len(table.blocks) == 1
    assert len(table) == 4
    assert table.pages() == [0x2000]


def test_relocation_types_are_highlow(image: PEImage) -> None:
    table = RelocationTable.from_pe(image)
    assert table.by_type() == {3: 4}  # IMAGE_REL_BASED_HIGHLOW


def test_relocations_cover_the_vtable(image: PEImage) -> None:
    table = RelocationTable.from_pe(image)
    for i in range(4):
        assert table.covers(0x2000 + i * 8)


def test_relocation_converts_runtime_pointer_back(image: PEImage) -> None:
    """The whole point: turn a runtime VA into a file RVA."""
    table = RelocationTable.from_pe(image)
    shifted_base = image.image_base + 0x100000
    runtime_va = image.image_base + 0x1011 + 0x100000
    recovered = table.rva_of_pointer(image, shifted_base, runtime_va)
    assert recovered == 0x1011


def test_relocation_delta(image: PEImage) -> None:
    table = RelocationTable.from_pe(image)
    assert table.compute_delta(image, image.image_base) == 0
    assert table.compute_delta(image, image.image_base + 0x1000) == 0x1000


def test_relocation_stats(image: PEImage) -> None:
    stats = RelocationTable.from_pe(image).stats()
    assert stats["blocks"] == 1
    assert stats["relocations"] == 4


# ----------------------------------------------------------------- entropy


def test_shannon_entropy_of_uniform_bytes() -> None:
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0, abs=1e-9)


def test_shannon_entropy_of_constant_bytes() -> None:
    assert shannon_entropy(b"\x00" * 4096) == 0.0
    assert shannon_entropy(b"\xaa" * 4096) == 0.0


def test_shannon_entropy_of_empty() -> None:
    assert shannon_entropy(b"") == 0.0


def test_entropy_classification() -> None:
    assert classify(0.0) == "empty"
    assert classify(3.9) == "text"
    assert classify(6.0) == "code"
    assert classify(7.95) == "encrypted"


def test_scan_entropy_covers_every_section(image: PEImage) -> None:
    blocks = scan_entropy(image, 0x100)
    sections = {b.section for b in blocks}
    assert ".text" in sections
    assert ".rdata" in sections
    for b in blocks:
        assert 0.0 <= b.entropy <= 8.0


def test_random_bytes_look_encrypted() -> None:
    import hashlib

    # A deterministic pseudo-random stream with full byte coverage.
    buf = bytearray()
    seed = b"entropy-test"
    while len(buf) < 4096:
        seed = hashlib.sha256(seed).digest()
        buf += seed
    assert shannon_entropy(bytes(buf[:4096])) > 7.9


# --------------------------------------------------------------- TLS/debug


def test_tls_absent_returns_none(image: PEImage) -> None:
    assert read_tls(image) is None


def test_debug_directory_absent(image: PEImage) -> None:
    from pelens import read_debug_directory

    assert read_debug_directory(image) == []
