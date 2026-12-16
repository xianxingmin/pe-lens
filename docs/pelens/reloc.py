"""Base relocation table parsing (``.reloc``).

What a relocation table is for
------------------------------
A PE file records the addresses it *prefers* to be loaded at -- usually
0x140000000 for x64 images.  The base relocation table lists every address
that has to be patched when the image is loaded somewhere else, which is
what happens for DLLs, for ASLR, and for anything loaded at a
non-preferred base.

Each entry says "at this RVA there is a pointer that needs the load base
added to it".  That makes the table the authoritative mapping between
*runtime absolute addresses* and *file-relative RVAs*.

Why it matters in practice
---------------------------
When you analyse a runtime memory dump you get **absolute** addresses; the
file on disk is indexed by **RVA**.  Without the relocation table you
cannot convert one to the other, and every pointer you read out of a
runtime dump is unusable.

It is also strong evidence about which build a dump came from: the
relocation entries must line up with the code that references them.

Layout
------
The table is a sequence of blocks::

    IMAGE_BASE_RELOCATION {
        DWORD   VirtualAddress;   // RVA of the page this block covers
        DWORD   SizeOfBlock;      // total size of this block, in bytes
        WORD    TypeOffset[];     // (type << 12) | offset, high 4 bits = type
    }

Block types (``IMAGE_REL_BASED_*``):

===== ======================== ==========================================
Value Name                   Meaning
===== ======================== ==========================================
0     ABSOLUTE                padding; the entry carries no information
1     HIGH                    16-bit offset at (page + offset)
2     LOW                     16-bit offset at (page + offset)
3     HIGHLOW                 32-bit offset -- the common case on x86
4     HIGH                    high 16 bits of a 32-bit value
5     HIGHADJ                 followed by an extra WORD adjustment
===== ======================== ==========================================
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .pe import PEImage

__all__ = [
    "RelocationType",
    "Relocation",
    "RelocationBlock",
    "RelocationTable",
    "TYPE_NAMES",
]


class RelocationType:
    """``IMAGE_REL_BASED_*`` constants."""

    ABSOLUTE = 0
    HIGH = 1
    LOW = 2
    HIGHLOW = 3
    HIGHADJ = 4


#: Human-readable names, keyed by type value.
TYPE_NAMES = {
    RelocationType.ABSOLUTE: "ABSOLUTE",
    RelocationType.HIGH: "HIGH",
    RelocationType.LOW: "LOW",
    RelocationType.HIGHLOW: "HIGHLOW",
    RelocationType.HIGHADJ: "HIGHADJ",
}


@dataclass(frozen=True)
class Relocation:
    """One fixup: "add the load delta to the pointer at this RVA"."""

    rva: int
    type: int
    #: Extra adjustment for ``HIGHADJ`` entries.
    adjustment: int = 0

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.type, f"UNKNOWN({self.type})")


@dataclass
class RelocationBlock:
    """A page-sized group of relocations."""

    page_rva: int
    relocations: List[Relocation] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.relocations)


class RelocationTable:
    """The parsed base relocation table of an image."""

    def __init__(self, blocks: List[RelocationBlock]) -> None:
        self.blocks = blocks

    # ---------------------------------------------------------------- build

    @classmethod
    def from_pe(cls, image: PEImage) -> "RelocationTable":
        """Parse the base relocation directory of *image*.

        Returns an empty table when the image has no relocation directory.
        """
        dd = next((d for d in image.data_directories if d.name == "basereloc"), None)
        if dd is None or not dd.virtual_address or not dd.size:
            return cls([])

        blocks: List[RelocationBlock] = []
        offset = dd.virtual_address
        end = dd.virtual_address + dd.size
        ptr_size = 8 if image.pe32plus else 4

        while offset + 8 <= end:
            header = image.read_rva(offset, 8)
            if header is None or len(header) < 8:
                break
            page_rva, block_size = struct.unpack("<II", header)
            if block_size < 8:
                break

            body = image.read_rva(offset + 8, block_size - 8)
            if body is None:
                break

            block = RelocationBlock(page_rva=page_rva)
            pos = 0
            while pos + 2 <= len(body):
                entry = struct.unpack_from("<H", body, pos)[0]
                pos += 2
                rtype = entry >> 12
                roff = entry & 0x0FFF
                if rtype == RelocationType.ABSOLUTE:
                    continue  # padding entry
                adjustment = 0
                if rtype == RelocationType.HIGHADJ:
                    if pos + 2 <= len(body):
                        adjustment = struct.unpack_from("<h", body, pos)[0]
                        pos += 2
                block.relocations.append(
                    Relocation(
                        rva=page_rva + roff,
                        type=rtype,
                        adjustment=adjustment,
                    )
                )

            blocks.append(block)
            offset += block_size

        return cls(blocks)

    # --------------------------------------------------------------- queries

    def __len__(self) -> int:
        return sum(b.count for b in self.blocks)

    def __iter__(self):
        for block in self.blocks:
            yield from block.relocations

    def all_relocations(self) -> List[Relocation]:
        """Every relocation, flattened."""
        return [r for b in self.blocks for r in b.relocations]

    def by_type(self) -> Dict[int, int]:
        """Count of relocations per type."""
        counts: Dict[int, int] = {}
        for r in self:
            counts[r.type] = counts.get(r.type, 0) + 1
        return counts

    def pages(self) -> List[int]:
        """The distinct page RVAs covered by the table."""
        return sorted({b.page_rva for b in self.blocks})

    def relocations_at(self, rva: int) -> List[Relocation]:
        """Relocations whose target RVA is exactly *rva*."""
        return [r for r in self if r.rva == rva]

    def covers(self, rva: int) -> bool:
        """True when *rva* is the target of some relocation."""
        return any(r.rva == rva for r in self)

    def relocation_map(self) -> Dict[int, Relocation]:
        """Map of target RVA -> relocation."""
        return {r.rva: r for r in self}

    # ------------------------------------------------------- load-base maths

    @staticmethod
    def compute_delta(image: PEImage, actual_base: int) -> int:
        """The amount by which the image was relocated from its preference.

        ``actual_base`` is the base address the image was actually loaded
        at; the result is what must be added to every relocated pointer.
        """
        return actual_base - image.image_base

    def apply(
        self,
        image: PEImage,
        actual_base: int,
    ) -> Dict[int, int]:
        """Map RVA -> the absolute address the relocated pointer holds.

        A pointer stored at RVA *r* originally held ``image_base + offset``.
        After loading at *actual_base* it holds ``actual_base + offset``.
        The relocation table is what tells us *r* is such a pointer.

        Returns a dictionary keyed by the RVA of the pointer.
        """
        delta = self.compute_delta(image, actual_base)
        out: Dict[int, int] = {}
        for rel in self:
            if rel.type == RelocationType.HIGHLOW:
                out[rel.rva] = image.image_base + delta + (rel.rva - rel.rva)
            elif rel.type == RelocationType.HIGH:
                out[rel.rva] = image.image_base + delta
            elif rel.type == RelocationType.LOW:
                out[rel.rva] = image.image_base + delta
        return out

    def rva_of_pointer(
        self,
        image: PEImage,
        actual_base: int,
        absolute_value: int,
    ) -> Optional[int]:
        """Recover the RVA a runtime pointer refers to.

        Given the absolute value read out of a runtime dump, and the base
        the image was actually loaded at, return the RVA it points to --
        or None when the value is not a relocated pointer.

        This is the inverse operation that makes runtime dumps analysable.
        """
        delta = self.compute_delta(image, actual_base)
        if delta == 0:
            candidate = absolute_value - image.image_base
        else:
            candidate = absolute_value - actual_base
        if candidate < 0:
            return None
        if self.covers(candidate):
            return candidate
        # Not a relocated pointer; still report it if it lands in the image.
        if image.rva_to_offset(candidate) is not None:
            return candidate
        return None

    # --------------------------------------------------------------- report

    def stats(self) -> dict:
        """Summary counters."""
        if not self.blocks:
            return {"blocks": 0, "relocations": 0}
        counts = self.by_type()
        return {
            "blocks": len(self.blocks),
            "relocations": len(self),
            "pages": len(self.pages()),
            "types": {TYPE_NAMES.get(k, str(k)): v for k, v in counts.items()},
        }

    def format(self, limit: int = 40) -> str:
        """A readable dump of the table."""
        lines = [
            f"relocation table: {len(self.blocks)} blocks, {len(self)} relocations",
        ]
        stats = self.stats()
        if "types" in stats:
            lines.append("  types: " + ", ".join(f"{k}={v}" for k, v in stats["types"].items()))
        lines.append("")
        shown = 0
        for block in self.blocks:
            if shown >= limit:
                lines.append(f"  ... {len(self.blocks)} blocks total")
                break
            lines.append(f"  page 0x{block.page_rva:X}: {block.count} entries")
            for rel in block.relocations[:8]:
                lines.append(f"    0x{rel.rva:X}  {rel.type_name}")
            if block.count > 8:
                lines.append(f"    ... {block.count - 8} more")
            shown += 1
        return "\n".join(lines)
