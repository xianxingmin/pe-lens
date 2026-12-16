"""pe-lens -- a small, dependency-light toolkit for static PE analysis.

The focus is on *methodology*: the parts of static reverse engineering where
the obvious approach silently produces wrong answers.

Modules
-------
:mod:`pelens.pe`
    PE/COFF parsing: sections, RVA translation, imports with IAT slots kept
    separate from import names.
:mod:`pelens.unwind`
    Exact function boundaries from the x64 exception directory.
:mod:`pelens.disasm`
    Recursive-descent disassembly with a real CFG, plus reachability.
:mod:`pelens.xrefs`
    Callers, RIP-relative references, and vtable-slot call enumeration.
:mod:`pelens.runtime`
    Runtime image dumps and build-consistency checking.
:mod:`pelens.vtable`
    Virtual-table discovery and *reverse* lookup (which table holds this
    function, and at which slot).
:mod:`pelens.reloc`
    Base relocation table parsing -- the bridge between runtime absolute
    addresses and file-relative RVAs.
:mod:`pelens.entropy`
    Shannon entropy per block, used to tell code from encrypted data.
:mod:`pelens.pe_extra`
    TLS callbacks (code that runs *before* the entry point) and the debug
    directory (PDB path, build fingerprints).

Quick start
-----------
>>> from pelens import PEImage, UnwindTable, Disassembler
>>> img = PEImage(open("sample.exe", "rb").read(), "sample.exe")  # doctest: +SKIP
>>> tbl = UnwindTable.from_pe(img)                                    # doctest: +SKIP
>>> d = Disassembler(img)                                             # doctest: +SKIP
>>> cfg = d.function_at(tbl.functions[0].begin)                      # doctest: +SKIP
>>> cfg.stats()                                                       # doctest: +SKIP
{'instructions': 412, 'edges': 480, 'indirect_branches': 3}
"""

from .disasm import (
    CFG,
    Disassembler,
    Instruction,
    build_call_graph,
    collect_switch_targets,
    linear_sweep,
    reachable_functions,
)
from .entropy import (
    EntropyBlock,
    classify,
    entropy_map,
    find_packed_regions,
    scan_entropy,
    shannon_entropy,
)
from .pe import DataDirectory, PEError, PEImage, Section
from .pe_extra import (
    DebugEntry,
    TLSInfo,
    read_codeview,
    read_debug_directory,
    read_pdb_path,
    read_tls,
)
from .reloc import (
    Relocation,
    RelocationBlock,
    RelocationTable,
    RelocationType,
)
from .runtime import BuildReport, RuntimeImage, SectionDiff, compare_builds
from .unwind import RuntimeFunction, UnwindTable
from .vtable import (
    VTable,
    VTableSlot,
    find_vtable_slots,
    find_vtables,
    read_vtable_at,
    references_to,
    slot_of,
)
from .xrefs import (
    CallSite,
    find_callers,
    find_rip_xrefs,
    find_vtable_slot_calls,
    scan_indirect_call_pattern,
)

__version__ = "0.2.0"

__all__ = [
    "PEImage",
    "PEError",
    "Section",
    "DataDirectory",
    "UnwindTable",
    "RuntimeFunction",
    "Disassembler",
    "CFG",
    "Instruction",
    "collect_switch_targets",
    "build_call_graph",
    "reachable_functions",
    "linear_sweep",
    "RuntimeImage",
    "compare_builds",
    "BuildReport",
    "SectionDiff",
    "find_callers",
    "find_rip_xrefs",
    "find_vtable_slot_calls",
    "scan_indirect_call_pattern",
    "CallSite",
    "VTable",
    "VTableSlot",
    "find_vtables",
    "find_vtable_slots",
    "read_vtable_at",
    "references_to",
    "slot_of",
    "RelocationTable",
    "Relocation",
    "RelocationBlock",
    "RelocationType",
    "shannon_entropy",
    "scan_entropy",
    "entropy_map",
    "classify",
    "find_packed_regions",
    "read_tls",
    "read_debug_directory",
    "read_pdb_path",
    "read_codeview",
    "TLSInfo",
    "DebugEntry",
    "__version__",
]
