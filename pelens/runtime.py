"""Runtime image dumps and build-consistency checking.

Why this matters
----------------
Analysing a packed or self-modifying binary usually means combining two
sources:

* the **file on disk**, which has intact headers and section tables but may
  have encrypted or compressed payloads;
* a **runtime memory image**, which has the real decrypted bytes but whose
  headers may be stale or whose layout may differ.

The trap: a runtime dump taken from a *different build* (a patch, an
auto-update, a different regional client) will not match the file you are
reading, and every RVA you carry from one into the other is then wrong.  The
symptom is subtle -- code that "obviously" makes no sense, a jump table
pointing at garbage, an import name that resolves to nothing.

The check is cheap: hash the code sections of both and compare.  If the
signatures differ, the two sources are not the same build and RVAs must not
be mixed.  :func:`compare_builds` reports exactly which sections differ, so a
mismatch tells you *how* far apart they are rather than just "no".
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .pe import PEImage, Section

__all__ = [
    "RuntimeImage",
    "SectionDiff",
    "BuildReport",
    "compare_builds",
]


class RuntimeImage:
    """A flat memory dump addressed by RVA.

    Two layouts are common in practice:

    * ``rva == file offset`` -- a dump of the whole module starting at
      imagebase-relative offset 0 (a "full image" dump);
    * ``rva == file offset + base`` -- a dump of a single section.

    Parameters
    ----------
    data:
        The raw dump bytes.
    base:
        The RVA of the first byte in *data*.
    """

    def __init__(self, data: bytes, base: int = 0, label: str = "<runtime>") -> None:
        self.data = data
        self.base = base
        self.label = label

    @property
    def end(self) -> int:
        return self.base + len(self.data)

    def read_rva(self, rva: int, size: int) -> Optional[bytes]:
        off = rva - self.base
        if off < 0 or off + size > len(self.data):
            return None
        return self.data[off : off + size]

    def u32(self, rva: int) -> Optional[int]:
        b = self.read_rva(rva, 4)
        return int.from_bytes(b, "little") if b else None

    def u64(self, rva: int) -> Optional[int]:
        b = self.read_rva(rva, 8)
        return int.from_bytes(b, "little") if b else None

    def cstr(self, rva: int, max_length: int = 512) -> Optional[str]:
        buf = bytearray()
        for i in range(max_length):
            b = self.read_rva(rva + i, 1)
            if b is None:
                break
            if b == b"\0":
                break
            buf += b
        return buf.decode("latin1") if buf else None

    def __repr__(self) -> str:  # pragma: no cover - debug helper
        return (
            f"RuntimeImage(label={self.label!r}, base=0x{self.base:X}, "
            f"size=0x{len(self.data):X})"
        )


@dataclass
class SectionDiff:
    """Per-section comparison between two images."""

    name: str
    file_size: int
    runtime_size: int
    identical: bool
    file_md5: str
    runtime_md5: str
    first_difference: Optional[int] = None

    @property
    def summary(self) -> str:
        state = "same" if self.identical else "DIFFERENT"
        extra = ""
        if self.first_difference is not None:
            extra = f", first diff at +0x{self.first_difference:X}"
        return (
            f"{self.name:<10} file=0x{self.file_size:X} "
            f"runtime=0x{self.runtime_size:X}  {state}{extra}"
        )


@dataclass
class BuildReport:
    """The outcome of comparing two images that are supposed to be one build."""

    file_label: str
    runtime_label: str
    file_signature: str
    runtime_signature: str
    sections: List[SectionDiff] = field(default_factory=list)

    @property
    def same_build(self) -> bool:
        """True when every compared code section is byte-identical."""
        if not self.sections:
            return False
        return all(s.identical for s in self.sections)

    def format(self) -> str:
        lines = [
            f"file    : {self.file_label}",
            f"runtime : {self.runtime_label}",
            f"file signature    : {self.file_signature}",
            f"runtime signature : {self.runtime_signature}",
            "",
        ]
        for s in self.sections:
            lines.append("  " + s.summary)
        lines.append("")
        lines.append(
            "VERDICT: same build -- RVAs may be mixed"
            if self.same_build
            else "VERDICT: DIFFERENT build -- do NOT mix RVAs between these sources"
        )
        return "\n".join(lines)


def _md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def compare_builds(
    image: PEImage,
    runtime: RuntimeImage,
    sections: Optional[List[str]] = None,
) -> BuildReport:
    """Compare the code sections of a file and a runtime dump.

    Parameters
    ----------
    image:
        The on-disk PE.
    runtime:
        The runtime dump.
    sections:
        Section names to compare.  Defaults to every code section of the file.
    """
    names = sections
    if names is None:
        names = [s.name for s in image.iter_code_sections()]

    diffs: List[SectionDiff] = []
    for name in names:
        sec: Optional[Section] = image.section(name)
        file_bytes = b""
        if sec is not None:
            file_bytes = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        rt_bytes = runtime.read_rva(
            sec.virtual_address if sec else 0, sec.raw_size if sec else 0
        ) or b""

        # A section the dump does not cover cannot be compared; skip it
        # instead of reporting a spurious difference.
        if sec is None or not rt_bytes:
            continue

        identical = bool(file_bytes) and file_bytes == rt_bytes
        first_diff: Optional[int] = None
        if not identical:
            limit = min(len(file_bytes), len(rt_bytes))
            for i in range(limit):
                if file_bytes[i] != rt_bytes[i]:
                    first_diff = i
                    break
            if first_diff is None and len(file_bytes) != len(rt_bytes):
                first_diff = limit

        diffs.append(
            SectionDiff(
                name=name,
                file_size=len(file_bytes),
                runtime_size=len(rt_bytes),
                identical=identical,
                file_md5=_md5(file_bytes),
                runtime_md5=_md5(rt_bytes),
                first_difference=first_diff,
            )
        )

    file_sig = image.build_signature()
    rt_sig = hashlib.md5()
    for name in names:
        sec = image.section(name)
        if sec is None:
            continue
        rt_bytes = runtime.read_rva(sec.virtual_address, sec.raw_size) or b""
        if not rt_bytes:
            continue
        rt_sig.update(name.encode("latin1"))
        rt_sig.update(rt_bytes)

    return BuildReport(
        file_label=image.label,
        runtime_label=runtime.label,
        file_signature=file_sig,
        runtime_signature=rt_sig.hexdigest(),
        sections=diffs,
    )
