"""Shannon entropy and data-region classification.

Why entropy, and why it is worth having
---------------------------------------
A byte's entropy measures how unpredictable it is.  Over a block of data:

============================= ==========================================
Block content                 Typical entropy (bits per byte, 0-8)
============================= ==========================================
Zero / repeated padding       0.0
Plain text                    3.5 - 4.5
Native code (x86/x64)         5.5 - 6.4
Structured data / records     4.0 - 5.5
Compressed data (zlib, deflate) 7.5 - 7.99
Encrypted or packed data      7.9 - 8.0
============================= ==========================================

The gap between "code" and "encrypted" is large enough to be decisive.
That is what makes this useful rather than decorative: in a packed or
self-decrypting image, the entropy map tells you **which parts of the dump
are real code and which are still ciphertext**, without executing
anything.

The distinction between "compressed" and "encrypted" is *not* made here.
Both sit near the theoretical maximum and are genuinely hard to tell
apart from bytes alone.  What can be said is that a block is *not*
plaintext or code, which is the useful half of the answer.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from .pe import PEImage, Section

__all__ = [
    "shannon_entropy",
    "EntropyBlock",
    "scan_entropy",
    "classify",
    "entropy_map",
]


def shannon_entropy(data: bytes) -> float:
    """Entropy of *data* in bits per byte (0.0 to 8.0).

    An empty input has zero entropy.
    """
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / total
            entropy -= p * math.log2(p)
    return entropy


def classify(entropy: float) -> str:
    """Name the likely content of a block from its entropy.

    Returns one of: ``empty``, ``padding``, ``text``, ``structured``,
    ``code``, ``compressed``, ``encrypted``, ``unknown``.
    """
    if entropy <= 0.0:
        return "empty"
    if entropy < 1.0:
        return "padding"
    if entropy < 4.6:
        return "text"
    if entropy < 5.4:
        return "structured"
    if entropy < 7.0:
        return "code"
    if entropy < 7.9:
        return "compressed"
    if entropy >= 7.9:
        return "encrypted"
    return "unknown"


@dataclass(frozen=True)
class EntropyBlock:
    """Entropy measurement for one block of an image."""

    rva: int
    size: int
    entropy: float
    kind: str
    section: Optional[str] = None

    def format(self) -> str:
        sec = self.section or "-"
        return (
            f"  0x{self.rva:08X}  {self.entropy:5.2f}  {self.kind:<10} "
            f"{sec}"
        )


def scan_entropy(
    image: PEImage,
    block_size: int = 0x1000,
    sections: Optional[Sequence[Section]] = None,
) -> List[EntropyBlock]:
    """Compute the entropy of every *block_size* block of the image.

    Blocks that fall entirely in unmapped (virtual-only) space are skipped.
    """
    secs = list(sections) if sections is not None else list(image.sections)
    out: List[EntropyBlock] = []

    for sec in secs:
        if sec.raw_size == 0:
            continue
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        for off in range(0, len(raw), block_size):
            chunk = raw[off : off + block_size]
            if not chunk:
                continue
            e = shannon_entropy(chunk)
            out.append(
                EntropyBlock(
                    rva=sec.virtual_address + off,
                    size=len(chunk),
                    entropy=e,
                    kind=classify(e),
                    section=sec.name,
                )
            )

    return out


def entropy_map(
    image: PEImage,
    block_size: int = 0x1000,
) -> Dict[str, List[EntropyBlock]]:
    """Group entropy blocks by their classified kind."""
    grouped: Dict[str, List[EntropyBlock]] = {}
    for block in scan_entropy(image, block_size):
        grouped.setdefault(block.kind, []).append(block)
    return grouped


def summarize(image: PEImage, block_size: int = 0x1000) -> str:
    """A per-section entropy summary, suitable for printing."""
    blocks = scan_entropy(image, block_size)
    by_section: Dict[str, List[EntropyBlock]] = {}
    for b in blocks:
        by_section.setdefault(b.section or "-", []).append(b)

    lines = []
    for name in sorted(by_section):
        group = by_section[name]
        avg = sum(b.entropy for b in group) / len(group)
        highest = max(group, key=lambda b: b.entropy)
        kinds: Dict[str, int] = {}
        for b in group:
            kinds[b.kind] = kinds.get(b.kind, 0) + 1
        kind_str = ", ".join(f"{k}x{v}" for k, v in sorted(kinds.items()))
        lines.append(
            f"  {name:<10} avg={avg:5.2f}  peak={highest.entropy:5.2f} "
            f"({highest.kind} @0x{highest.rva:X})  [{kind_str}]"
        )
    return "\n".join(lines)


def find_packed_regions(
    image: PEImage,
    block_size: int = 0x1000,
    threshold: float = 7.5,
) -> List[EntropyBlock]:
    """Blocks whose entropy exceeds *threshold*.

    These are the regions that are compressed, encrypted or packed -- the
    parts of the image a static analyser cannot read as code.
    """
    return [
        b
        for b in scan_entropy(image, block_size)
        if b.entropy >= threshold
    ]
