"""PE/COFF image reader.

A dependency-free PE parser focused on what static reverse engineering actually
needs:

  * section table with RVA <-> file-offset translation
  * data directories (imports, exports, exception/unwind, ...)
  * import resolution that keeps the *IAT slot* address separate from the
    *import name*

The separation matters.  A loader overwrites the IAT with real addresses, so
on a live image the bytes at an IAT slot are function pointers, not hint/name
RVAs.  The import name table (ILT / OriginalFirstThunk) is the reliable place
to read names from; the IAT is the reliable place to read *slot addresses*
from.  ``PEImage.imports`` therefore resolves names via the ILT and keys them
by IAT slot, and ``PEImage.iat_names_in_image`` tells you whether the IAT in
this particular image still holds unresolved hint/name RVAs.

Only the standard library is required.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

__all__ = [
    "Section",
    "DataDirectory",
    "PEImage",
    "PEError",
]


class PEError(Exception):
    """Raised when a file cannot be parsed as a PE image."""


@dataclass(frozen=True)
class Section:
    """One entry of the PE section table."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_address: int
    raw_size: int
    characteristics: int

    @property
    def is_code(self) -> bool:
        """True for sections carrying executable content."""
        return bool(self.characteristics & 0x20000000)

    @property
    def is_initialized_data(self) -> bool:
        return bool(self.characteristics & 0x00000040)

    @property
    def is_uninitialized_data(self) -> bool:
        return bool(self.characteristics & 0x00000080)

    @property
    def contains_code(self) -> bool:
        return self.name in (".text", ".code", "CODE")

    @property
    def span(self) -> int:
        """Byte count actually occupied on disk (raw size), 0 for BSS."""
        return self.raw_size

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return (
            f"Section(name={self.name!r}, va=0x{self.virtual_address:X}, "
            f"vs=0x{self.virtual_size:X}, ra=0x{self.raw_address:X}, "
            f"rs=0x{self.raw_size:X})"
        )


@dataclass(frozen=True)
class DataDirectory:
    """One entry of the optional header data directory array."""

    name: str
    virtual_address: int
    size: int


# Well-known data directory indices (PE32 and PE32+ share the ordering).
_DATA_DIR_NAMES = (
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "basereloc",
    "debug",
    "architecture",
    "globalptr",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "clr_runtime",
    "reserved",
)


class PEImage:
    """A parsed PE image.

    Parameters
    ----------
    data:
        Raw file bytes.
    label:
        Optional human-readable name used in diagnostics.

    Examples
    --------
    >>> img = PEImage(open("sample.exe", "rb").read())   # doctest: +SKIP
    >>> img.sections[0].name                              # doctest: +SKIP
    '.text'
    """

    def __init__(self, data: bytes, label: str = "<memory>") -> None:
        self.data = data
        self.label = label

        if len(data) < 0x40 or data[:2] != b"MZ":
            raise PEError(f"{label}: not an MZ image")
        self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if self.e_lfanew + 24 > len(data):
            raise PEError(f"{label}: e_lfanew points outside the file")
        if data[self.e_lfanew : self.e_lfanew + 4] != b"PE\0\0":
            raise PEError(f"{label}: PE signature not found")

        coff = self.e_lfanew + 4
        (
            self.machine,
            self.number_of_sections,
            self.time_date_stamp,
            _sym_ptr,
            _num_syms,
            self.size_of_optional_header,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", data, coff)

        self.optional_offset = coff + 20
        magic = struct.unpack_from("<H", data, self.optional_offset)[0]
        if magic == 0x20B:
            self.pe32plus = True
        elif magic == 0x10B:
            self.pe32plus = False
        else:
            raise PEError(f"{label}: unknown optional header magic 0x{magic:X}")

        self._parse_optional_header()
        self._parse_sections()

        self._imports: Optional[Dict[int, Tuple[str, str]]] = None
        self._exports: Optional[List[Tuple[int, str, Optional[int]]]] = None

    # ------------------------------------------------------------------ setup

    def _parse_optional_header(self) -> None:
        d = self.data
        o = self.optional_offset
        plus = self.pe32plus

        self.address_of_entry_point = struct.unpack_from("<I", d, o + 16)[0]
        self.base_of_code = struct.unpack_from("<I", d, o + 20)[0]
        if plus:
            self.image_base = struct.unpack_from("<Q", d, o + 24)[0]
            self.section_alignment = struct.unpack_from("<I", d, o + 32)[0]
            self.file_alignment = struct.unpack_from("<I", d, o + 36)[0]
            self.size_of_image = struct.unpack_from("<I", d, o + 56)[0]
            self.size_of_headers = struct.unpack_from("<I", d, o + 60)[0]
            self.number_of_rva_and_sizes = struct.unpack_from("<I", d, o + 108)[0]
            dir_off = o + 112
        else:
            self.image_base = struct.unpack_from("<I", d, o + 28)[0]
            self.section_alignment = struct.unpack_from("<I", d, o + 32)[0]
            self.file_alignment = struct.unpack_from("<I", d, o + 36)[0]
            self.size_of_image = struct.unpack_from("<I", d, o + 56)[0]
            self.size_of_headers = struct.unpack_from("<I", d, o + 60)[0]
            self.number_of_rva_and_sizes = struct.unpack_from("<I", d, o + 92)[0]
            dir_off = o + 96

        self.data_directories: List[DataDirectory] = []
        count = min(self.number_of_rva_and_sizes, len(_DATA_DIR_NAMES))
        for i in range(count):
            rva, size = struct.unpack_from("<II", d, dir_off + i * 8)
            self.data_directories.append(DataDirectory(_DATA_DIR_NAMES[i], rva, size))

    def _parse_sections(self) -> None:
        d = self.data
        off = self.optional_offset + self.size_of_optional_header
        self.sections: List[Section] = []
        for i in range(self.number_of_sections):
            o = off + i * 40
            if o + 40 > len(d):
                break
            raw_name = d[o : o + 8]
            name = raw_name.split(b"\0", 1)[0].decode("latin1")
            vs, va, rs, ra = struct.unpack_from("<IIII", d, o + 8)
            chars = struct.unpack_from("<I", d, o + 36)[0]
            self.sections.append(Section(name, va, vs, ra, rs, chars))

    # ---------------------------------------------------------------- lookup

    def section(self, name: str) -> Optional[Section]:
        """Return the section with the given name, or None."""
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def section_of_rva(self, rva: int) -> Optional[Section]:
        """Return the section containing *rva*, or None.

        A section covers ``[virtual_address, virtual_address + max(virtual_size,
        raw_size))`` so that virtual padding beyond the raw data is still
        attributed to the right section.
        """
        for s in self.sections:
            extent = max(s.virtual_size, s.raw_size)
            if s.virtual_address <= rva < s.virtual_address + extent:
                return s
        return None

    def rva_to_offset(self, rva: int) -> Optional[int]:
        """Translate an RVA to a file offset, or None when unmapped."""
        for s in self.sections:
            extent = max(s.virtual_size, s.raw_size)
            if s.virtual_address <= rva < s.virtual_address + extent:
                delta = rva - s.virtual_address
                if delta >= s.raw_size:
                    return None  # virtual-only (BSS / uninitialized)
                return s.raw_address + delta
        # Headers are mapped at RVA 0.
        if 0 <= rva < self.size_of_headers:
            return rva
        return None

    def offset_to_rva(self, offset: int) -> Optional[int]:
        """Translate a file offset back to an RVA, or None when unmapped."""
        for s in self.sections:
            if s.raw_address <= offset < s.raw_address + s.raw_size:
                return s.virtual_address + (offset - s.raw_address)
        if 0 <= offset < self.size_of_headers:
            return offset
        return None

    def read_rva(self, rva: int, size: int) -> Optional[bytes]:
        """Read *size* bytes at an RVA, or None when unmapped/truncated."""
        off = self.rva_to_offset(rva)
        if off is None:
            return None
        chunk = self.data[off : off + size]
        return chunk if len(chunk) == size else None

    def read_cstring(self, rva: int, max_length: int = 512) -> Optional[str]:
        """Read a NUL-terminated ASCII string at an RVA."""
        buf = bytearray()
        for i in range(max_length):
            b = self.read_rva(rva + i, 1)
            if b is None:
                break
            if b == b"\0":
                break
            buf += b
        if not buf:
            return None
        return buf.decode("latin1")

    def u32(self, rva: int) -> Optional[int]:
        b = self.read_rva(rva, 4)
        return struct.unpack("<I", b)[0] if b else None

    def u64(self, rva: int) -> Optional[int]:
        b = self.read_rva(rva, 8)
        return struct.unpack("<Q", b)[0] if b else None

    # --------------------------------------------------------------- imports

    @property
    def imports(self) -> Dict[int, Tuple[str, str]]:
        """Map IAT slot RVA -> (dll name, function name).

        Names are read from the import name table (OriginalFirstThunk) when it
        is present, because the IAT itself may already have been overwritten
        with resolved addresses by a loader.  Purely ordinal imports are
        rendered as ``ORD#<n>``.
        """
        if self._imports is not None:
            return self._imports

        out: Dict[int, Tuple[str, str]] = {}
        for dd in self.data_directories:
            if dd.name != "import" or not dd.virtual_address:
                break

        imp = next((d for d in self.data_directories if d.name == "import"), None)
        if imp is None or not imp.virtual_address:
            self._imports = out
            return out

        off = imp.virtual_address
        ptr = 8 if self.pe32plus else 4
        ordinal_flag = 1 << (63 if self.pe32plus else 31)

        for _ in range(4096):  # bounded loop: descriptors end with a null entry
            desc = self.read_rva(off, 20)
            if desc is None or len(desc) < 20:
                break
            original_first_thunk, _ts, _fc, name_rva, first_thunk = struct.unpack(
                "<IIIII", desc
            )
            if name_rva == 0 and first_thunk == 0:
                break

            dll = self.read_cstring(name_rva) or "<unknown>"

            # Prefer the ILT for names; fall back to the IAT.
            lookup_rva = original_first_thunk or first_thunk
            slot_rva = first_thunk or original_first_thunk
            idx = 0
            while True:
                raw = self.read_rva(lookup_rva + idx * ptr, ptr)
                if raw is None:
                    break
                value = struct.unpack("<Q" if ptr == 8 else "<I", raw)[0]
                if value == 0:
                    break
                if value & ordinal_flag:
                    name = f"ORD#{value & 0xFFFF}"
                else:
                    # hint/name entry: 2-byte hint then the name string
                    name = self.read_cstring((value & 0x7FFFFFFF) + 2) or "<unnamed>"
                out[slot_rva + idx * ptr] = (dll, name)
                idx += 1
            off += 20

        self._imports = out
        return out

    def iat_names_in_image(self) -> Dict[int, Tuple[str, str]]:
        """Import names resolvable from the IAT *as it appears in this image*.

        On a live (loader-resolved) image the IAT holds absolute addresses, so
        this returns only the entries whose slot still contains an
        unresolved hint/name RVA.  On a file on disk it usually matches
        :attr:`imports` exactly.
        """
        out: Dict[int, Tuple[str, str]] = {}
        ptr = 8 if self.pe32plus else 4
        ordinal_flag = 1 << (63 if self.pe32plus else 31)
        for slot, (dll, name) in self.imports.items():
            raw = self.read_rva(slot, ptr)
            if raw is None:
                continue
            value = struct.unpack("<Q" if ptr == 8 else "<I", raw)[0]
            if value == 0 or value & ordinal_flag:
                continue
            if self.rva_to_offset(value & 0x7FFFFFFF) is None:
                continue  # looks like a resolved absolute address
            out[slot] = (dll, name)
        return out

    # --------------------------------------------------------------- exports

    @property
    def exports(self) -> List[Tuple[int, str, Optional[int]]]:
        """List of (RVA, name, ordinal) for exported symbols."""
        if self._exports is not None:
            return self._exports

        out: List[Tuple[int, str, Optional[int]]] = []
        dd = next((d for d in self.data_directories if d.name == "export"), None)
        if dd is None or not dd.virtual_address:
            self._exports = out
            return out

        head = self.read_rva(dd.virtual_address, 40)
        if head is None:
            self._exports = out
            return out

        (
            _flags,
            _ts,
            _maj,
            _min,
            name_rva,
            ordinal_base,
            n_funcs,
            n_names,
            funcs_rva,
            names_rva,
            ords_rva,
        ) = struct.unpack_from("<IIHHIIIIIII", head, 0)

        dll_name = self.read_cstring(name_rva) if name_rva else None

        def _name_at(rva: int) -> Optional[str]:
            if not rva:
                return None
            raw = self.read_rva(rva, 4)
            if raw is None:
                return None
            idx = struct.unpack("<I", raw)[0]
            return self.read_cstring(name_rva + idx)

        for i in range(min(n_funcs, 100000)):
            raw = self.read_rva(funcs_rva + i * 4, 4)
            if raw is None:
                break
            func_rva = struct.unpack("<I", raw)[0]
            if func_rva == 0:
                continue
            out.append((func_rva, f"{dll_name or ''}!ord{ordinal_base + i}", ordinal_base + i))

        # Overlay real names where the name pointer table has them.
        by_ordinal: Dict[int, Tuple[int, str, Optional[int]]] = {}
        for item in out:
            by_ordinal[item[2]] = item
        for i in range(min(n_names, 100000)):
            nraw = self.read_rva(names_rva + i * 4, 4)
            oraw = self.read_rva(ords_rva + i * 2, 2)
            if nraw is None or oraw is None:
                break
            name_ptr = struct.unpack("<I", nraw)[0]
            ord_index = struct.unpack("<H", oraw)[0]
            nm = _name_at(name_ptr)
            if nm is None:
                continue
            ordinal = ordinal_base + ord_index
            prev = by_ordinal.get(ordinal)
            if prev is not None:
                by_ordinal[ordinal] = (prev[0], nm, prev[2])

        self._exports = [by_ordinal[k] for k in sorted(by_ordinal)]
        return self._exports

    # ------------------------------------------------------------------ misc

    def iter_code_sections(self) -> Iterator[Section]:
        """Yield sections that plausibly contain executable code."""
        for s in self.sections:
            if s.contains_code or s.is_code:
                yield s

    def build_signature(self) -> str:
        """A cheap fingerprint of the code sections.

        Two dumps of the same build produce the same signature; dumps of
        different builds almost never do.  Used to decide whether a runtime
        memory image may be mixed with on-disk analysis of another file.
        """
        import hashlib

        h = hashlib.md5()
        for s in self.iter_code_sections():
            raw = self.data[s.raw_address : s.raw_address + s.raw_size]
            h.update(s.name.encode("latin1"))
            h.update(raw)
        return h.hexdigest()

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return (
            f"PEImage(label={self.label!r}, machine=0x{self.machine:X}, "
            f"image_base=0x{self.image_base:X}, sections={len(self.sections)}, "
            f"pe32plus={self.pe32plus})"
        )
