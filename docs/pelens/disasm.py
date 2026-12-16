"""Recursive-descent disassembly with a real control-flow graph.

The problem this solves
-----------------------
A linear sweep ("decode every byte from A to B") is the obvious way to
disassemble a range of x64 code, and it is wrong surprisingly often.  Two
failure modes bite in practice:

1. **Padding.**  Compilers pad between functions with ``0xCC`` (int3), but
   linker-inserted padding, jump tables, and interleaved data are frequently
   not ``0xCC``.  A linear sweep happily decodes padding as instructions and
   then drifts out of alignment, so every address after the first misalignment
   is garbage.

2. **Data in the middle of code.**  Switch jump tables and constant pools sit
   inside the code section.  Decoding them as instructions desynchronises the
   stream.

A recursive descent never decodes an address it did not *reach* through a
real control-flow edge.  It starts at a known entry point and follows
fall-through and branch targets.  Padding is never reached, because no edge
points into it, and data is never decoded for the same reason.

The result is a set of addresses that are provably instruction starts, plus a
CFG you can query for reachability.  When you need to know "which dispatch
case can reach this call site", the CFG answers it exactly instead of
guessing from proximity.

Limitations, stated honestly
----------------------------
* An indirect branch (``jmp rcx``, ``call [rax+0x18]``) has no statically
  known target.  The descent cannot follow it, so switch case targets must be
  supplied explicitly.  :func:`collect_switch_targets` finds those tables.
* Exception-handler regions (``__except`` filters) are not on the normal CFG
  and are not reached by the descent.
* Tail calls through a register are likewise opaque.

Usage
-----
>>> from pelens.pe import PEImage
>>> from pelens.disasm import Disassembler, CFG
>>> img = PEImage(open("sample.exe", "rb").read())       # doctest: +SKIP
>>> d = Disassembler(img)                                  # doctest: +SKIP
>>> fn = d.function_at(0x140001000)                        # doctest: +SKIP
>>> len(fn.instructions)                                   # doctest: +SKIP
412
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .pe import PEImage

__all__ = [
    "Instruction",
    "CFG",
    "Disassembler",
    "collect_switch_targets",
    "build_call_graph",
    "reachable_functions",
    "linear_sweep",
    "TERMINATORS",
]

try:  # pragma: no cover - exercised implicitly
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

    _HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover
    _HAVE_CAPSTONE = False
    Cs = None  # type: ignore[assignment]


#: Mnemonics that end a basic block and have no fall-through edge.
TERMINATORS = frozenset(
    {
        "ret",
        "retf",
        "iret",
        "iretd",
        "iretq",
        "int3",
        "int",
        "into",
        "ud2",
        "hlt",
        "cli",
        "sti",
        "syscall",
        "sysenter",
        "sysexit",
    }
)

#: Mnemonics whose first operand is a direct branch target.
_BRANCH_MNEMONICS = frozenset(
    {
        "jmp",
        "je",
        "jne",
        "jz",
        "jnz",
        "jb",
        "jbe",
        "ja",
        "jae",
        "jl",
        "jle",
        "jg",
        "jge",
        "js",
        "jns",
        "jo",
        "jno",
        "jp",
        "jnp",
        "jcxz",
        "jecxz",
        "jrcxz",
        "loop",
        "loope",
        "loopne",
    }
)


@dataclass
class Instruction:
    """A decoded instruction, with the edges leaving it."""

    address: int
    size: int
    mnemonic: str
    op_str: str
    bytes: bytes
    branches: Tuple[int, ...] = ()
    is_indirect_branch: bool = False
    #: For ``call qword ptr [reg+disp]``: the displacement, if any.
    memory_disp: Optional[int] = None
    #: For ``call qword ptr [reg+disp]``: the base register, if any.
    memory_base: Optional[str] = None

    @property
    def end(self) -> int:
        return self.address + self.size

    @property
    def is_call(self) -> bool:
        return self.mnemonic.startswith("call")

    @property
    def is_ret(self) -> bool:
        return self.mnemonic.startswith("ret")

    def format(self, annotate: bool = False) -> str:
        """Render the instruction the way a debugger would."""
        head = f"  0x{self.address:08X}  {self.bytes.hex():<22} {self.mnemonic} {self.op_str}"
        if annotate and self.memory_disp is not None:
            head += f"    ; [reg+0x{self.memory_disp:X}]"
        return head.rstrip()


@dataclass
class CFG:
    """A control-flow graph over decoded instructions.

    Attributes
    ----------
    instructions:
        Address -> :class:`Instruction`.
    successors:
        Address -> set of successor addresses.
    """

    instructions: Dict[int, Instruction] = field(default_factory=dict)
    successors: Dict[int, Set[int]] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.instructions)

    def reachable_from(self, start: int) -> Set[int]:
        """All addresses reachable from *start* (including *start*)."""
        if start not in self.instructions:
            return set()
        seen: Set[int] = set()
        stack = [start]
        while stack:
            a = stack.pop()
            if a in seen:
                continue
            seen.add(a)
            for nxt in self.successors.get(a, ()):
                if nxt not in seen:
                    stack.append(nxt)
        return seen

    def reachable_set(self, starts: Iterable[int]) -> Set[int]:
        """Union of :meth:`reachable_from` over several roots."""
        out: Set[int] = set()
        for s in starts:
            out |= self.reachable_from(s)
        return out

    def predecessors(self) -> Dict[int, Set[int]]:
        """Reverse edge map."""
        pred: Dict[int, Set[int]] = {}
        for a, outs in self.successors.items():
            for b in outs:
                pred.setdefault(b, set()).add(a)
        return pred

    def instruction_at(self, address: int) -> Optional[Instruction]:
        return self.instructions.get(address)

    def call_sites_with_disp(self, disp: int) -> List[Instruction]:
        """All ``call [reg+disp]`` instructions using the given displacement.

        This is the workhorse for finding virtual-table dispatch: a vtable
        slot index *is* the displacement, so filtering calls by displacement
        enumerates every call site of one slot across the whole image.
        """
        return [
            i
            for i in self.instructions.values()
            if i.is_call and i.memory_disp == disp
        ]

    def call_targets(self) -> Dict[int, Set[int]]:
        """Map every direct call site to the address it calls.

        Only calls with a statically known destination are included; an
        indirect ``call [rax+0x18]`` has no single target.
        """
        out: Dict[int, Set[int]] = {}
        for addr, ins in self.instructions.items():
            if ins.is_call and ins.branches:
                out[addr] = set(ins.branches)
        return out

    def stats(self) -> dict:
        return {
            "instructions": len(self.instructions),
            "edges": sum(len(v) for v in self.successors.values()),
            "indirect_branches": sum(
                1 for i in self.instructions.values() if i.is_indirect_branch
            ),
        }


class Disassembler:
    """Recursive-descent x64/x86 decoder over a :class:`PEImage`."""

    def __init__(self, image: PEImage, bits: Optional[int] = None) -> None:
        if not _HAVE_CAPSTONE:
            raise RuntimeError(
                "capstone is required for disassembly: pip install capstone"
            )
        self.image = image
        if bits is None:
            bits = 64 if image.pe32plus else 32
        self.bits = bits
        mode = CS_MODE_64 if bits == 64 else CS_MODE_32
        self._md = Cs(CS_ARCH_X86, mode)
        self._md.detail = True
        self._cache: Dict[int, Optional[Instruction]] = {}

    # ------------------------------------------------------------- decoding

    def decode_at(self, address: int) -> Optional[Instruction]:
        """Decode the single instruction at *address*.

        Returns None when the bytes cannot be decoded or are not mapped.
        """
        if address in self._cache:
            return self._cache[address]

        raw = self.image.read_rva(address, 16)
        if not raw:
            self._cache[address] = None
            return None

        result: Optional[Instruction] = None
        for ins in self._md.disasm(raw, address, count=1):
            branches, indirect, disp, base = self._edges(ins)
            result = Instruction(
                address=ins.address,
                size=ins.size,
                mnemonic=ins.mnemonic,
                op_str=ins.op_str,
                bytes=bytes(ins.bytes),
                branches=branches,
                is_indirect_branch=indirect,
                memory_disp=disp,
                memory_base=base,
            )
            break

        self._cache[address] = result
        return result

    def _edges(
        self, ins
    ) -> Tuple[Tuple[int, ...], bool, Optional[int], Optional[str]]:
        """Extract branch targets and memory-operand details from an insn."""
        from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

        branches: List[int] = []
        indirect = False
        disp: Optional[int] = None
        base: Optional[str] = None

        # Direct branch target from the operand list.
        if ins.mnemonic in _BRANCH_MNEMONICS and ins.operands:
            op = ins.operands[0]
            if op.type == X86_OP_IMM:
                branches.append(op.imm)
            elif op.type == X86_OP_MEM:
                indirect = True

        # A direct call has a statically known destination.  Recording it
        # is what makes a function-level call graph possible.
        if ins.mnemonic == "call" and ins.operands:
            op = ins.operands[0]
            if op.type == X86_OP_IMM:
                branches.append(op.imm)

        # Memory operand of a call: the displacement identifies a vtable slot.
        if ins.mnemonic.startswith("call") and ins.operands:
            op = ins.operands[0]
            if op.type == X86_OP_MEM:
                mem = op.mem
                if mem.disp:
                    disp = mem.disp
                if mem.base:
                    base = ins.reg_name(mem.base)
                if mem.base == X86_REG_RIP and mem.disp:
                    # rip-relative: absolute target is known
                    branches.append(ins.address + ins.size + mem.disp)

        return tuple(branches), indirect, disp, base

    # -------------------------------------------------------------- descent

    def function_at(self, start: int, extra_seeds: Sequence[int] = ()) -> CFG:
        """Recursively decode the function starting at *start*.

        Parameters
        ----------
        start:
            Entry RVA of the function.
        extra_seeds:
            Additional entry points to seed the descent with -- required when
            the function contains an indirect dispatch (a switch), because
            case targets are not reachable through a statically known edge.
            Use :func:`collect_switch_targets` to find them.

        Returns
        -------
        CFG
            The decoded subgraph, including *start*.
        """
        cfg = CFG()
        seeds = [start, *extra_seeds]
        work = list(seeds)
        decoded: Set[int] = set()

        while work:
            addr = work.pop()
            if addr in decoded:
                continue
            ins = self.decode_at(addr)
            if ins is None:
                continue
            decoded.add(addr)
            cfg.instructions[addr] = ins

            m = ins.mnemonic
            if m in TERMINATORS:
                continue
            if m == "jmp":
                # Unconditional: only the target continues, never the fall-through.
                if ins.branches:
                    work.extend(ins.branches)
                continue
            if m in _BRANCH_MNEMONICS:
                # Conditional: both the target and the fall-through.
                if ins.branches:
                    work.extend(ins.branches)
                work.append(ins.end)
                continue
            if ins.is_indirect_branch:
                # Opaque: we cannot know where it goes.
                continue
            work.append(ins.end)

        self._build_edges(cfg)
        return cfg

    def region(
        self,
        lo: int,
        hi: int,
        seeds: Optional[Sequence[int]] = None,
    ) -> CFG:
        """Recursively decode everything reachable inside ``[lo, hi)``.

        When *seeds* is None, every function entry recorded in the exception
        directory that falls in the range is used as a seed.
        """
        from .unwind import UnwindTable

        if seeds is None:
            tbl = UnwindTable.from_pe(self.image)
            seeds = [f.begin for f in tbl.range(lo, hi)]
        cfg = CFG()
        work = list(seeds)
        decoded: Set[int] = set()
        while work:
            addr = work.pop()
            if not (lo <= addr < hi) or addr in decoded:
                continue
            ins = self.decode_at(addr)
            if ins is None:
                continue
            decoded.add(addr)
            cfg.instructions[addr] = ins
            m = ins.mnemonic
            if m in TERMINATORS:
                continue
            if m == "jmp":
                if ins.branches:
                    work.extend(ins.branches)
                continue
            if m in _BRANCH_MNEMONICS:
                if ins.branches:
                    work.extend(ins.branches)
                work.append(ins.end)
                continue
            if ins.is_indirect_branch:
                continue
            work.append(ins.end)
        self._build_edges(cfg)
        return cfg

    @staticmethod
    def _build_edges(cfg: CFG) -> None:
        """Recompute the successor map from the decoded instructions."""
        succ: Dict[int, Set[int]] = {}
        for addr, ins in cfg.instructions.items():
            outs: Set[int] = set()
            m = ins.mnemonic
            if m in TERMINATORS:
                pass
            elif m == "jmp":
                if ins.branches:
                    outs.update(ins.branches)
            elif m in _BRANCH_MNEMONICS:
                outs.update(ins.branches)
                outs.add(ins.end)
            else:
                outs.add(ins.end)
            succ[addr] = {o for o in outs if o in cfg.instructions}
        cfg.successors = succ


def collect_switch_targets(
    image: PEImage,
    lo: int,
    hi: int,
    index_rva: int,
    table_rva: int,
    count: int,
    base_value: int = 0,
    entry_size: int = 4,
) -> List[Tuple[int, List[int]]]:
    """Decode a compiler-generated switch jump table.

    MSVC lays a dense switch out as two parallel arrays::

        index table  : index_rva + i       -> byte offset into the target table
        target table : table_rva + off*4    -> 32-bit relative displacement

    Returns a list of ``(case_target_rva, [switch_values])`` pairs, merging
    cases that share a target.

    Parameters
    ----------
    index_rva:
        RVA of the index (byte) table.
    table_rva:
        RVA of the target (dword) table.
    count:
        Number of index entries.
    base_value:
        The switch value corresponding to index 0.
    entry_size:
        4 for 32-bit relative targets, 8 for absolute 64-bit targets.
    """
    groups: Dict[int, List[int]] = {}
    idx = image.read_rva(index_rva, count)
    if idx is None:
        return []

    for i, byte_off in enumerate(idx):
        raw = image.read_rva(table_rva + byte_off * 4, 4)
        if raw is None:
            continue
        disp = struct.unpack("<i", raw)[0]
        if entry_size == 4:
            # Relative to the *end* of the containing instruction, which the
            # caller must supply via image-relative conventions.  The usual
            # encoding is: target = base_of_disp_slot + 4 + disp, where the
            # base is the address of the dword itself in the image.
            target = (table_rva + byte_off * 4 + 4 + disp) & 0xFFFFFFFF
        else:
            target = disp
        groups.setdefault(target, []).append(base_value + i)

    return sorted(groups.items())


def build_call_graph(
    image: PEImage,
    cfg: CFG,
    table: Optional["UnwindTable"] = None,
) -> Dict[int, Set[int]]:
    """Build a function-level call graph from a decoded CFG.

    Returns a mapping of *function begin RVA* -> set of callee begin RVAs.
    Functions are identified through the exception directory, so a call into
    the middle of a function is attributed to that function.

    Only direct calls contribute.  An indirect call through a vtable has no
    statically known callee; use the vtable itself to resolve those.
    """
    from .unwind import UnwindTable

    tbl = table if table is not None else UnwindTable.from_pe(image)
    graph: Dict[int, Set[int]] = {}

    for site, targets in cfg.call_targets().items():
        src = tbl.find(site)
        if src is None:
            continue
        callees = graph.setdefault(src[0], set())
        for t in targets:
            dst = tbl.find(t)
            if dst is not None:
                callees.add(dst[0])

    return graph


def reachable_functions(
    graph: Dict[int, Set[int]],
    roots: Iterable[int],
) -> Set[int]:
    """All functions transitively reachable from *roots*."""
    seen: Set[int] = set()
    stack = list(roots)
    while stack:
        f = stack.pop()
        if f in seen:
            continue
        seen.add(f)
        for callee in graph.get(f, ()):
            if callee not in seen:
                stack.append(callee)
    return seen


def linear_sweep(image: PEImage, lo: int, hi: int) -> Dict[int, Instruction]:
    """Decode a byte range linearly, for comparison against the descent.

    Provided so that the difference is measurable rather than folklore: run
    both over the same range and compare the decoded address sets.
    """
    if not _HAVE_CAPSTONE:
        raise RuntimeError("capstone is required: pip install capstone")
    raw = image.read_rva(lo, hi - lo)
    if raw is None:
        return {}
    md = Cs(CS_ARCH_X86, CS_MODE_64 if image.pe32plus else CS_MODE_32)
    md.detail = True
    out: Dict[int, Instruction] = {}
    for ins in md.disasm(raw, lo):
        out[ins.address] = Instruction(
            address=ins.address,
            size=ins.size,
            mnemonic=ins.mnemonic,
            op_str=ins.op_str,
            bytes=bytes(ins.bytes),
        )
    return out
