"""Virtual-table discovery and reverse lookup.

The two directions
------------------
Most tools answer one of two questions:

**Forward** -- "which call sites invoke virtual method *N*?"
    The displacement of ``call qword ptr [reg+0x998]`` *is* the slot index,
    so a single displacement enumerates every call site of one method.
    See :func:`pelens.xrefs.find_vtable_slot_calls`.

**Reverse** -- "which virtual tables contain a given function?"
    The answer tells you the function is method *k* of some interface, and
    therefore which interface it belongs to.  This is the direction that
    turns an anonymous address into a named concept, and it is the harder
    one: there is no displacement to grep for.

How a virtual table is recognised
---------------------------------
A vtable is a contiguous array of pointers into the image's code, one per
virtual method.  The array is usually preceded by a "complete object
locator" (a negative RTTI index, or an RTTI pointer on Itanium ABI), and
followed by either the end of the array or another table.

The recognition rule this module uses is deliberately conservative: a run of
pointers that all resolve into executable sections, with a non-code entry
(or the end of the section) on either side, is a candidate vtable.  No
attempt is made to interpret RTTI -- the layouts differ between ABIs, and
a wrong guess is worse than no guess.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .pe import PEImage, Section

__all__ = [
    "VTable",
    "VTableSlot",
    "find_vtables",
    "find_vtable_slots",
    "read_vtable_at",
    "slot_of",
]


@dataclass(frozen=True)
class VTableSlot:
    """One entry of a virtual table."""

    index: int
    rva: int  #: RVA of the slot itself (where the pointer is stored)
    target_rva: int  #: RVA of the function the slot points at
    target_va: Optional[int]  #: absolute address, when the image base is known

    def format(self) -> str:
        return (
            f"  slot {self.index:<3} @0x{self.rva:X}  ->  "
            f"0x{self.target_rva:X}"
        )


@dataclass
class VTable:
    """A candidate virtual table."""

    start_rva: int
    slots: List[VTableSlot] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.slots)

    @property
    def end_rva(self) -> int:
        return self.slots[-1].rva + 8 if self.slots else self.start_rva

    def target_rvas(self) -> List[int]:
        return [s.target_rva for s in self.slots]

    def index_of(self, target_rva: int) -> Optional[int]:
        """Slot index pointing at *target_rva*, or None."""
        for s in self.slots:
            if s.target_rva == target_rva:
                return s.index
        return None

    def format(self) -> str:
        lines = [f"vtable @0x{self.start_rva:X}  ({self.count} slots)"]
        lines.extend(s.format() for s in self.slots)
        return "\n".join(lines)


def _code_ranges(image: PEImage) -> List[Tuple[int, int]]:
    """Inclusive-exclusive RVA ranges of executable sections."""
    ranges: List[Tuple[int, int]] = []
    for sec in image.sections:
        if not (sec.is_code or sec.contains_code):
            continue
        extent = max(sec.virtual_size, sec.raw_size)
        if extent:
            ranges.append((sec.virtual_address, sec.virtual_address + extent))
    return ranges


def _is_code_rva(image: PEImage, rva: int) -> bool:
    for lo, hi in _code_ranges(image):
        if lo <= rva < hi:
            return True
    return False


def _pointer_at(image: PEImage, rva: int) -> Optional[int]:
    """Read a pointer-sized value at *rva* and convert it to an RVA.

    Returns None when the value is not a pointer into the image's code.
    Handles both stored forms: an absolute VA (needs the image base) and a
    plain RVA (as used by position-independent tables).
    """
    ptr_size = 8 if image.pe32plus else 4
    raw = image.read_rva(rva, ptr_size)
    if raw is None:
        return None

    if ptr_size == 8:
        value = struct.unpack("<Q", raw)[0]
    else:
        value = struct.unpack("<I", raw)[0]

    # Form 1: absolute VA (image base + RVA).
    if value >= image.image_base:
        candidate = value - image.image_base
        if _is_code_rva(image, candidate):
            return candidate

    # Form 2: a bare RVA.
    if _is_code_rva(image, value):
        return value

    return None


def read_vtable_at(
    image: PEImage,
    start_rva: int,
    max_slots: int = 512,
) -> Optional[VTable]:
    """Read a virtual table whose first entry is at *start_rva*.

    The table is read until a pointer that does not resolve into code is
    found, or *max_slots* is reached.

    Returns None when *start_rva* does not begin a code pointer.
    """
    ptr_size = 8 if image.pe32plus else 4
    first = _pointer_at(image, start_rva)
    if first is None:
        return None

    vt = VTable(start_rva=start_rva)
    rva = start_rva
    while len(vt.slots) < max_slots:
        target = _pointer_at(image, rva)
        if target is None:
            break
        raw = image.read_rva(rva, ptr_size)
        value = struct.unpack("<Q" if ptr_size == 8 else "<I", raw)[0]
        vt.slots.append(
            VTableSlot(
                index=len(vt.slots),
                rva=rva,
                target_rva=target,
                target_va=value if value >= image.image_base else None,
            )
        )
        rva += ptr_size

    return vt if vt.slots else None


def find_vtables(
    image: PEImage,
    sections: Optional[Sequence[Section]] = None,
    min_slots: int = 2,
    max_slots: int = 4096,
) -> List[VTable]:
    """Scan for candidate virtual tables in the image.

    A candidate is a maximal run of consecutive code pointers.  Runs shorter
    than *min_slots* are discarded -- a single code pointer in a data
    section is usually a coincidental value, not a table.

    Returns the tables sorted by start RVA.
    """
    ptr_size = 8 if image.pe32plus else 4
    secs = list(sections) if sections is not None else list(image.sections)

    found: List[VTable] = []
    for sec in secs:
        if sec.raw_size < ptr_size:
            continue
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        count = len(raw) // ptr_size

        run_start: Optional[int] = None
        run_len = 0
        for i in range(count):
            slot_rva = sec.virtual_address + i * ptr_size
            target = _pointer_at(image, slot_rva)
            if target is None:
                if run_start is not None and run_len >= min_slots:
                    vt = read_vtable_at(image, run_start, max_slots)
                    if vt is not None and vt.count >= min_slots:
                        found.append(vt)
                run_start = None
                run_len = 0
                continue
            if run_start is None:
                run_start = slot_rva
            run_len += 1

        # A run that reaches the end of the section.
        if run_start is not None and run_len >= min_slots:
            vt = read_vtable_at(image, run_start, max_slots)
            if vt is not None and vt.count >= min_slots:
                found.append(vt)

    found.sort(key=lambda v: v.start_rva)
    return found


def find_vtable_slots(
    image: PEImage,
    target_rva: int,
    tables: Optional[Sequence[VTable]] = None,
) -> List[Tuple[VTable, int]]:
    """Reverse lookup: which virtual tables contain *target_rva*?

    Returns a list of ``(vtable, slot_index)`` pairs.

    Parameters
    ----------
    target_rva:
        The function to look for.
    tables:
        Pre-computed tables.  When None, :func:`find_vtables` is called.
    """
    if tables is None:
        tables = find_vtables(image)

    out: List[Tuple[VTable, int]] = []
    for vt in tables:
        idx = vt.index_of(target_rva)
        if idx is not None:
            out.append((vt, idx))
    return out


def slot_of(
    image: PEImage,
    target_rva: int,
    tables: Optional[Sequence[VTable]] = None,
) -> List[str]:
    """Human-readable summary of where *target_rva* lives in a vtable."""
    results = find_vtable_slots(image, target_rva, tables)
    if not results:
        return []
    return [
        f"vtable @0x{vt.start_rva:X} slot {idx} (of {vt.count})"
        for vt, idx in results
    ]


def references_to(
    image: PEImage,
    target_rva: int,
) -> List[int]:
    """Every RVA that stores a pointer to *target_rva*.

    This is the raw primitive behind :func:`find_vtable_slots`: it scans
    the whole image for the pointer value in both stored forms and returns
    the RVAs of the *references*, not the tables they belong to.
    """
    ptr_size = 8 if image.pe32plus else 4
    results: List[int] = []

    for form in ("rva", "va"):
        if ptr_size == 8:
            value = (
                struct.pack("<Q", target_rva)
                if form == "rva"
                else struct.pack("<Q", image.image_base + target_rva)
            )
        else:
            value = (
                struct.pack("<I", target_rva)
                if form == "rva"
                else struct.pack("<I", image.image_base + target_rva)
            )

        for sec in image.sections:
            raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
            pos = 0
            while True:
                pos = raw.find(value, pos)
                if pos < 0:
                    break
                results.append(sec.virtual_address + pos)
                pos += 1

    return sorted(set(results))
