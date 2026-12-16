"""TLS callbacks and the debug directory.

TLS callbacks
-------------
The Thread Local Storage directory can hold a list of function pointers
that the loader calls **before the entry point**.  Anti-analysis code
uses this: the real work happens in a callback, so a tool that only
follows the entry point never sees it.

For static analysis the practical consequence is simple -- when you are
trying to understand what a binary does at startup, the TLS callback list
is part of the answer and is easy to miss.

Debug directory
---------------
The debug directory records what the compiler knew about the build: a
CodeView entry usually carries the **PDB path**, and that path often
exposes the original project layout, the build machine, and the toolchain
version.  It is also a useful fingerprint when comparing two builds: two
dumps whose PDB paths and GUIDs agree are almost certainly the same build.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .pe import PEImage

__all__ = [
    "TLSCallback",
    "TLSInfo",
    "DebugEntry",
    "read_tls",
    "read_debug_directory",
    "DEBUG_TYPES",
]


#: ``IMAGE_DEBUG_TYPE_*`` values.
DEBUG_TYPES = {
    0: "UNKNOWN",
    1: "COFF",
    2: "CODEVIEW",
    3: "FPO",
    4: "MISC",
    5: "EXCEPTION",
    6: "FIXUP",
    7: "OMAP_TO_SRC",
    8: "OMAP_FROM_SRC",
    9: "BORLAND",
    10: "RESERVED10",
    11: "CLSID",
    12: "VC_FEATURE",
    13: "POGO",
    14: "ILTCG",
    15: "MPX",
    16: "REPRO",
    19: "EX_DLLCHARACTERISTICS",
}


@dataclass(frozen=True)
class TLSCallback:
    """One TLS callback."""

    index: int
    rva: int
    va: Optional[int]

    def format(self) -> str:
        return f"  callback[{self.index}]  RVA 0x{self.rva:X}"


@dataclass
class TLSInfo:
    """Parsed TLS directory."""

    raw_data_start: int = 0
    raw_data_end: int = 0
    index_address: int = 0
    callbacks_address: int = 0
    zero_fill_size: int = 0
    characteristics: int = 0
    callbacks: List[TLSCallback] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.callbacks is None:
            self.callbacks = []

    def format(self) -> str:
        lines = [
            f"TLS directory: {len(self.callbacks)} callback(s)",
            f"  raw data       : 0x{self.raw_data_start:X} .. 0x{self.raw_data_end:X}",
            f"  callbacks array: 0x{self.callbacks_address:X}",
            f"  zero fill size : {self.zero_fill_size}",
        ]
        lines.extend(c.format() for c in self.callbacks)
        return "\n".join(lines)


def read_tls(image: PEImage) -> Optional[TLSInfo]:
    """Parse the TLS directory of *image*.

    Returns None when the image has no TLS directory.
    """
    dd = next((d for d in image.data_directories if d.name == "tls"), None)
    if dd is None or not dd.virtual_address:
        return None

    raw = image.read_rva(dd.virtual_address, 40)
    if raw is None or len(raw) < 40:
        return None

    (
        raw_start,
        raw_end,
        index_addr,
        callbacks_addr,
        zero_fill,
        characteristics,
    ) = struct.unpack_from("<QQQQII", raw, 0)

    info = TLSInfo(
        raw_data_start=raw_start,
        raw_data_end=raw_end,
        index_address=index_addr,
        callbacks_address=callbacks_addr,
        zero_fill_size=zero_fill,
        characteristics=characteristics,
    )

    # The callback array holds absolute VAs, terminated by a null entry.
    if callbacks_addr:
        ptr_size = 8 if image.pe32plus else 4
        array_rva = callbacks_addr - image.image_base
        idx = 0
        while idx < 64:
            entry = image.read_rva(array_rva + idx * ptr_size, ptr_size)
            if entry is None:
                break
            value = struct.unpack("<Q" if ptr_size == 8 else "<I", entry)[0]
            if value == 0:
                break
            info.callbacks.append(
                TLSCallback(
                    index=idx,
                    rva=value - image.image_base,
                    va=value,
                )
            )
            idx += 1

    return info


@dataclass(frozen=True)
class DebugEntry:
    """One ``IMAGE_DEBUG_DIRECTORY`` record."""

    index: int
    characteristics: int
    timestamp: int
    major_version: int
    minor_version: int
    type: int
    size_of_data: int
    address_of_raw_data: int
    pointer_to_raw_data: int

    @property
    def type_name(self) -> str:
        return DEBUG_TYPES.get(self.type, f"UNKNOWN({self.type})")

    def format(self) -> str:
        return (
            f"  debug[{self.index}]  {self.type_name:<12} "
            f"size={self.size_of_data}  rva=0x{self.address_of_raw_data:X}"
        )


def read_debug_directory(image: PEImage) -> List[DebugEntry]:
    """Parse the debug directory of *image*."""
    dd = next((d for d in image.data_directories if d.name == "debug"), None)
    if dd is None or not dd.virtual_address or not dd.size:
        return []

    out: List[DebugEntry] = []
    count = dd.size // 28
    for i in range(count):
        raw = image.read_rva(dd.virtual_address + i * 28, 28)
        if raw is None or len(raw) < 28:
            break
        (
            characteristics,
            timestamp,
            major,
            minor,
            dtype,
            size_of_data,
            address_of_raw_data,
            pointer_to_raw_data,
        ) = struct.unpack_from("<IIHHIBII", raw, 0)
        out.append(
            DebugEntry(
                index=i,
                characteristics=characteristics,
                timestamp=timestamp,
                major_version=major,
                minor_version=minor,
                type=dtype,
                size_of_data=size_of_data,
                address_of_raw_data=address_of_raw_data,
                pointer_to_raw_data=pointer_to_raw_data,
            )
        )
    return out


def read_pdb_path(image: PEImage) -> Optional[str]:
    """Extract the PDB path from a CodeView debug entry.

    Looks for the ``RSDS`` (PDB 7.0) or ``NB10`` (PDB 2.0) signature.
    Returns None when there is no CodeView entry or the signature is
    unknown.
    """
    for entry in read_debug_directory(image):
        if entry.type != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
            continue
        raw = image.read_rva(entry.address_of_raw_data, entry.size_of_data)
        if raw is None or len(raw) < 24:
            continue
        if raw[:4] == b"RSDS":
            # GUID (16 bytes) + age (4) + path
            path = raw[24:]
            end = path.find(b"\x00")
            if end >= 0:
                path = path[:end]
            return path.decode("latin1", "replace")
        if raw[:4] == b"NB10":
            path = raw[16:]
            end = path.find(b"\x00")
            if end >= 0:
                path = path[:end]
            return path.decode("latin1", "replace")
    return None


def read_codeview(image: PEImage) -> Optional[Dict[str, object]]:
    """Full CodeView record: PDB path, GUID and age."""
    for entry in read_debug_directory(image):
        if entry.type != 2:
            continue
        raw = image.read_rva(entry.address_of_raw_data, entry.size_of_data)
        if raw is None or len(raw) < 24 or raw[:4] != b"RSDS":
            continue
        guid_bytes = raw[4:20]
        age = struct.unpack_from("<I", raw, 20)[0]
        path = raw[24:]
        end = path.find(b"\x00")
        if end >= 0:
            path = path[:end]
        d1, d2, d3 = struct.unpack_from("<IHH", guid_bytes, 0)
        d4 = guid_bytes[8:10]
        d5 = guid_bytes[10:16]
        guid = (
            f"{d1:08X}-{d2:04X}-{d3:04X}-"
            f"{d4[0]:02X}{d4[1]:02X}-"
            f"{d5[0]:02X}{d5[1]:02X}{d5[2]:02X}{d5[3]:02X}{d5[4]:02X}{d5[5]:02X}"
        )
        return {
            "pdb_path": path.decode("latin1", "replace"),
            "guid": guid,
            "age": age,
        }
    return None
