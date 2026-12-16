"""Cross-reference scanning.

Three kinds of reference, each with a different failure mode:

``callers``
    ``E8 rel32`` targets.  Reliable -- the displacement is always relative
    to the end of the instruction, so no ambiguity.

``rip_xrefs``
    RIP-relative memory operands, e.g. ``mov rcx, [rip+0x150924B]``.  The
    effective address is ``insn.address + insn.size + displacement``.

``vtable_slot_calls``
    ``call qword ptr [reg+0x998]``.  The displacement *is* the slot index,
    so one displacement enumerates every call site of one virtual method
    across an entire image.  This is how you find "who calls method 307 of
    this interface" without knowing any of the call sites in advance.

A note on byte-pattern scanning
--------------------------------
Searching raw bytes for ``FF 90 60 0D 00 00`` (call [rax+0xD60]) is tempting
and wrong in two ways.  First, a REX prefix byte (``41 FF 91 ...``) makes the
instruction start one byte *earlier* than the pattern implies.  Second, the
same byte sequence occurs inside data and inside misaligned padding, so
matches need validating as real instruction starts.  The pattern scanner in
this module reports candidates and lets you cross-check them against the
recursive descent and the exception directory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, TYPE_CHECKING

from .pe import PEImage

if TYPE_CHECKING:  # pragma: no cover
    from .disasm import CFG

__all__ = [
    "CallSite",
    "find_callers",
    "find_rip_xrefs",
    "find_vtable_slot_calls",
    "scan_indirect_call_pattern",
]


@dataclass(frozen=True)
class CallSite:
    """An indirect call through a register + displacement."""

    address: int
    displacement: int
    base_register: str
    raw_bytes: bytes


def find_callers(
    image: PEImage,
    target: int,
    sections: Optional[Sequence] = None,
    limit: int = 5000,
) -> List[int]:
    """Find every ``E8 rel32`` call whose destination is *target*.

    Parameters
    ----------
    image:
        The image to scan.
    target:
        Destination RVA.
    sections:
        Sections to scan; defaults to every code section.
    limit:
        Stop after this many hits.

    Returns
    -------
    list of int
        RVAs of the ``call`` instructions.
    """
    secs = list(sections) if sections is not None else list(image.iter_code_sections())
    hits: List[int] = []
    for sec in secs:
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        base = sec.virtual_address
        for i in range(len(raw) - 5):
            if raw[i] != 0xE8:
                continue
            disp = struct.unpack_from("<i", raw, i + 1)[0]
            if base + i + 5 + disp == target:
                hits.append(base + i)
                if len(hits) >= limit:
                    return hits
    return hits


def find_rip_xrefs(
    image: PEImage,
    target: int,
    sections: Optional[Sequence] = None,
    limit: int = 5000,
) -> List[int]:
    """Find RIP-relative memory operands that resolve to *target*."""
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

    md = Cs(CS_ARCH_X86, CS_MODE_64 if image.pe32plus else CS_MODE_32)
    md.detail = True
    secs = list(sections) if sections is not None else list(image.iter_code_sections())

    hits: List[int] = []
    for sec in secs:
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        for ins in md.disasm(raw, sec.virtual_address):
            for op in ins.operands:
                if op.type != X86_OP_MEM:
                    continue
                mem = op.mem
                if mem.base != X86_REG_RIP:
                    continue
                if ins.address + ins.size + mem.disp == target:
                    hits.append(ins.address)
                    break
            if len(hits) >= limit:
                return hits
    return hits


def find_vtable_slot_calls(
    image: PEImage,
    displacement: int,
    sections: Optional[Sequence] = None,
    limit: int = 5000,
    cfg: Optional["CFG"] = None,
) -> List[CallSite]:
    """Find every ``call qword ptr [reg+displacement]`` in the image.

    Parameters
    ----------
    displacement:
        The slot displacement, e.g. ``0x998`` for slot 307 of a vtable whose
        first entry is at offset 0.
    sections:
        Sections to scan; defaults to every code section.
    cfg:
        An already-decoded :class:`pelens.disasm.CFG`.  Supplying one makes
        the search *exact*: the recursive descent only reports addresses it
        reached through a real control-flow edge, so a call site that a
        linear sweep would miss (because the sweep desynchronised earlier)
        is still found.

    Without *cfg* the function falls back to a linear sweep, which is fast
    but can miss call sites and can report false positives.
    """
    if cfg is not None:
        hits: List[CallSite] = []
        for ins in cfg.instructions.values():
            if not ins.is_call or ins.memory_disp != displacement:
                continue
            hits.append(
                CallSite(
                    address=ins.address,
                    displacement=displacement,
                    base_register=ins.memory_base or "?",
                    raw_bytes=ins.bytes,
                )
            )
        return hits[:limit]

    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    from capstone.x86_const import X86_OP_MEM

    md = Cs(CS_ARCH_X86, CS_MODE_64 if image.pe32plus else CS_MODE_32)
    md.detail = True
    secs = list(sections) if sections is not None else list(image.iter_code_sections())

    hits = []
    for sec in secs:
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        for ins in md.disasm(raw, sec.virtual_address):
            if not ins.mnemonic.startswith("call") or not ins.operands:
                continue
            op = ins.operands[0]
            if op.type != X86_OP_MEM:
                continue
            if op.mem.disp != displacement:
                continue
            hits.append(
                CallSite(
                    address=ins.address,
                    displacement=displacement,
                    base_register=ins.reg_name(op.mem.base),
                    raw_bytes=bytes(ins.bytes),
                )
            )
            if len(hits) >= limit:
                return hits
    return hits


def scan_indirect_call_pattern(
    image: PEImage,
    displacement: int,
    sections: Optional[Sequence] = None,
) -> List[CallSite]:
    """Byte-pattern scan for ``call [reg+displacement]``.

    This is the fast but *unvalidated* variant.  It finds the ``FF 90|91|92|93
    disp32`` encoding directly in the section bytes, which is much quicker
    than a full disassembly, but:

    * a REX prefix (``41 FF 91 ...``) shifts the real instruction start one
      byte earlier than the pattern match;
    * matches inside data or misaligned padding are false positives.

    Cross-check the results against a recursive descent or the exception
    directory before relying on them.
    """
    secs = list(sections) if sections is not None else list(image.iter_code_sections())
    hits: List[CallSite] = []
    for sec in secs:
        raw = image.data[sec.raw_address : sec.raw_address + sec.raw_size]
        for i in range(len(raw) - 6):
            if raw[i] != 0xFF or raw[i + 1] not in (0x90, 0x91, 0x92, 0x93):
                continue
            disp = struct.unpack_from("<i", raw, i + 2)[0]
            if disp != displacement:
                continue
            start = i
            rex = b""
            if i > 0 and raw[i - 1] in (0x41, 0x44, 0x49):
                start = i - 1
                rex = raw[i - 1 : i]
            hits.append(
                CallSite(
                    address=sec.virtual_address + start,
                    displacement=disp,
                    base_register="?",
                    raw_bytes=rex + raw[i : i + 6],
                )
            )
    return hits
