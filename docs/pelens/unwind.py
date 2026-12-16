"""Function boundaries from the x64 exception directory (``.pdata``).

Why this module exists
----------------------
A common way to guess function boundaries is to look for runs of ``0xCC``
(int3) padding between code blocks.  That works until a function contains
embedded padding, a jump table, or data interleaved with code -- and then the
"boundary" you inferred is wrong.  On a large x64 image the failure is not
rare, and a wrong boundary silently corrupts every downstream conclusion
(who calls whom, which slots a vtable holds, where a handler starts).

The x64 exception directory is authoritative.  Each 12-byte RUNTIME_FUNCTION
entry records the exact begin/end RVA of one function together with the RVA of
its unwind data.  It is emitted by the linker, it is present on disk, and it
does not care about padding.

The other thing this module gives you is a *boundary check* for addresses
that came from somewhere else -- a linear disassembly sweep, a byte-pattern
scan, a blog post.  :meth:`UnwindTable.contains` answers "is this address
actually the start of an instruction?" in the only sense that matters: does it
fall inside a function that the linker recorded?
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

from .pe import PEImage

__all__ = ["RuntimeFunction", "UnwindTable"]


@dataclass(frozen=True)
class RuntimeFunction:
    """One RUNTIME_FUNCTION entry: ``(begin_rva, end_rva, unwind_rva)``."""

    begin: int
    end: int
    unwind: int

    @property
    def size(self) -> int:
        return self.end - self.begin


class UnwindTable:
    """The ``.pdata`` / x64 exception directory of an image.

    Examples
    --------
    >>> tbl = UnwindTable.from_pe(img)                  # doctest: +SKIP
    >>> tbl.find(0x140001234)                           # doctest: +SKIP
    (0x140001000, 0x140001580)
    """

    def __init__(self, functions: List[RuntimeFunction]) -> None:
        self.functions = sorted(functions, key=lambda f: f.begin)
        self._begins = [f.begin for f in self.functions]

    # ---------------------------------------------------------------- build

    @classmethod
    def from_pe(cls, image: PEImage) -> "UnwindTable":
        """Parse the exception directory of *image*.

        Works both for a file on disk and for a runtime image whose section
        table is intact, because it only relies on the section table and the
        data directory.
        """
        dd = next((d for d in image.data_directories if d.name == "exception"), None)
        if dd is None or not dd.virtual_address:
            return cls([])

        # The exception directory is a flat array of 12-byte entries; it is
        # not necessarily inside a named section.
        entries: List[RuntimeFunction] = []
        count = dd.size // 12 if dd.size else 0
        for i in range(count):
            raw = image.read_rva(dd.virtual_address + i * 12, 12)
            if raw is None or len(raw) < 12:
                break
            begin, end, unwind = struct.unpack("<III", raw)
            if begin == 0 and end == 0:
                break
            entries.append(RuntimeFunction(begin, end, unwind))
        return cls(entries)

    # --------------------------------------------------------------- queries

    def __len__(self) -> int:
        return len(self.functions)

    def __iter__(self) -> Iterator[RuntimeFunction]:
        return iter(self.functions)

    def find(self, rva: int) -> Optional[Tuple[int, int]]:
        """Return ``(begin, end)`` of the function containing *rva*.

        Returns None when *rva* falls outside every recorded function, which
        includes the case where the address lies in padding or in data.
        """
        i = bisect.bisect_right(self._begins, rva) - 1
        if i < 0:
            return None
        f = self.functions[i]
        if f.begin <= rva < f.end:
            return (f.begin, f.end)
        return None

    def contains(self, rva: int) -> bool:
        """True when *rva* lies inside a linker-recorded function."""
        return self.find(rva) is not None

    def is_function_start(self, rva: int) -> bool:
        """True when *rva* is exactly the first byte of a function."""
        i = bisect.bisect_right(self._begins, rva) - 1
        return i >= 0 and self.functions[i].begin == rva

    def range(self, lo: int, hi: int) -> List[RuntimeFunction]:
        """All functions whose begin RVA lies in ``[lo, hi)``."""
        i = bisect.bisect_left(self._begins, lo)
        j = bisect.bisect_left(self._begins, hi)
        return self.functions[i:j]

    def largest(self) -> Optional[RuntimeFunction]:
        """The largest recorded function, by byte size."""
        if not self.functions:
            return None
        return max(self.functions, key=lambda f: f.size)

    def stats(self) -> dict:
        """Summary counters, handy for a quick sanity check."""
        if not self.functions:
            return {"count": 0}
        sizes = [f.size for f in self.functions]
        return {
            "count": len(self.functions),
            "total_bytes": sum(sizes),
            "min_size": min(sizes),
            "max_size": max(sizes),
            "median_size": sorted(sizes)[len(sizes) // 2],
        }
