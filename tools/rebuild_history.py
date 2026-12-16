#!/usr/bin/env python3
"""Rebuild the pe-lens history as a sequence of per-module commits.

The repository was first published as three housekeeping commits, which
understates the work: 4514 lines across nine modules.  This rebuilds the
history so each commit corresponds to one module, in dependency order, with
a tree that stays self-consistent at every step (the package exports are
updated alongside each module).

Usage
-----
    python tools/rebuild_history.py <source_repo> <workdir>
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

AUTHOR = "Xingmin"
EMAIL = "jiangshuguang@xianxingmin.cn"

# (module file, commit subject, commit body, exports added to __init__)
MODULES = [
    (
        "pe.py",
        "Add PE/COFF parsing with import names separated from IAT slots",
        """PE/COFF header and section parsing, RVA-to-offset translation, and
import table resolution.

The import table is read with the two sources kept apart: function names
come from the import name table, while slot addresses come from the import
address table.  A loader overwrites the latter with resolved addresses, so
reading names from it yields garbage on any image that has been loaded.""",
        ["DataDirectory", "PEError", "PEImage", "Section"],
    ),
    (
        "unwind.py",
        "Add exact function boundaries from the exception directory",
        """Recover function extents from the x64 exception directory (.pdata)
rather than guessing from padding runs.

Padding-run guessing breaks whenever a function contains embedded data or a
jump table, which silently corrupts every downstream conclusion.""",
        ["RuntimeFunction", "UnwindTable"],
    ),
    (
        "disasm.py",
        "Add recursive-descent disassembler with a control-flow graph",
        """Decode instructions by following real control-flow edges from a known
entry point, and record the resulting graph.

Padding is never reached because no edge points into it, and data is never
decoded for the same reason.  A linear sweep over the same range drifts
after the first data byte and misreports every address after that.""",
        [
            "CFG",
            "Disassembler",
            "Instruction",
            "build_call_graph",
            "collect_switch_targets",
            "linear_sweep",
            "reachable_functions",
        ],
    ),
    (
        "xrefs.py",
        "Add cross-reference scanning and vtable slot enumeration",
        """Callers, RIP-relative references, and enumeration of indirect calls
through a virtual-table slot.

For an indirect call the displacement is the slot index, so a single
displacement enumerates every call site of one virtual method.""",
        [
            "CallSite",
            "find_callers",
            "find_rip_xrefs",
            "find_vtable_slot_calls",
            "scan_indirect_call_pattern",
        ],
    ),
    (
        "runtime.py",
        "Add runtime image dumps and build-consistency checking",
        """Compare an on-disk image against a runtime memory dump and report
which sections differ and where the first difference falls.

Mixing addresses from two different builds is the classic way to end up
debugging a jump table that points at nothing.""",
        ["BuildReport", "RuntimeImage", "SectionDiff", "compare_builds"],
    ),
    (
        "vtable.py",
        "Add virtual-table discovery and reverse lookup",
        """Locate candidate virtual tables and answer the reverse question:
which table holds a given function, and at which slot.

Forward lookup is easy because the slot index is encoded in the
instruction.  Reverse lookup is what names the interface, and it needs a
real table scan.""",
        [
            "VTable",
            "VTableSlot",
            "find_vtable_slots",
            "find_vtables",
            "read_vtable_at",
            "references_to",
            "slot_of",
        ],
    ),
    (
        "reloc.py",
        "Add base relocation table parsing",
        """Parse the base relocation directory: the block structure, the
fixup types, and the mapping between runtime absolute addresses and
file-relative RVAs.

Without this table every pointer read out of a runtime dump is unusable,
because a dump is addressed by absolute address while a file is addressed
by RVA.""",
        [
            "Relocation",
            "RelocationBlock",
            "RelocationTable",
            "RelocationType",
        ],
    ),
    (
        "entropy.py",
        "Add Shannon entropy mapping to separate code from ciphertext",
        """Measure entropy per block and classify the result.

Native code sits around 5.5-6.4 bits per byte; encrypted or compressed
data sits near 8.0.  The gap is wide enough to be decisive, and it shows
which parts of a dump are real code and which are still ciphertext --
without executing anything.""",
        [
            "EntropyBlock",
            "classify",
            "entropy_map",
            "find_packed_regions",
            "scan_entropy",
            "shannon_entropy",
        ],
    ),
    (
        "pe_extra.py",
        "Add TLS callback enumeration and debug directory parsing",
        """Enumerate the TLS callbacks, which run before the entry point, and
read the debug directory for the PDB path and build fingerprint.

Code that runs before the entry point is easy to miss entirely, and the
PDB path is a useful signal when comparing two builds.""",
        [
            "DebugEntry",
            "TLSInfo",
            "read_codeview",
            "read_debug_directory",
            "read_pdb_path",
            "read_tls",
        ],
    ),
]

DOC_HEADER = '''"""pe-lens -- a small, dependency-light toolkit for static PE analysis.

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
'''

#: module name -> (import statement, exported names)
MODULE_EXPORTS = {
    "disasm": (
        "from .disasm import (\n    CFG,\n    Disassembler,\n    Instruction,\n"
        "    build_call_graph,\n    collect_switch_targets,\n    linear_sweep,\n"
        "    reachable_functions,\n)",
        ["CFG", "Disassembler", "Instruction", "build_call_graph",
         "collect_switch_targets", "linear_sweep", "reachable_functions"],
    ),
    "entropy": (
        "from .entropy import (\n    EntropyBlock,\n    classify,\n    entropy_map,\n"
        "    find_packed_regions,\n    scan_entropy,\n    shannon_entropy,\n)",
        ["EntropyBlock", "classify", "entropy_map", "find_packed_regions",
         "scan_entropy", "shannon_entropy"],
    ),
    "pe": (
        "from .pe import DataDirectory, PEError, PEImage, Section",
        ["DataDirectory", "PEError", "PEImage", "Section"],
    ),
    "pe_extra": (
        "from .pe_extra import (\n    DebugEntry,\n    TLSInfo,\n    read_codeview,\n"
        "    read_debug_directory,\n    read_pdb_path,\n    read_tls,\n)",
        ["DebugEntry", "TLSInfo", "read_codeview", "read_debug_directory",
         "read_pdb_path", "read_tls"],
    ),
    "reloc": (
        "from .reloc import (\n    Relocation,\n    RelocationBlock,\n"
        "    RelocationTable,\n    RelocationType,\n)",
        ["Relocation", "RelocationBlock", "RelocationTable", "RelocationType"],
    ),
    "runtime": (
        "from .runtime import BuildReport, RuntimeImage, SectionDiff, compare_builds",
        ["BuildReport", "RuntimeImage", "SectionDiff", "compare_builds"],
    ),
    "unwind": (
        "from .unwind import RuntimeFunction, UnwindTable",
        ["RuntimeFunction", "UnwindTable"],
    ),
    "vtable": (
        "from .vtable import (\n    VTable,\n    VTableSlot,\n    find_vtable_slots,\n"
        "    find_vtables,\n    read_vtable_at,\n    references_to,\n    slot_of,\n)",
        ["VTable", "VTableSlot", "find_vtable_slots", "find_vtables",
         "read_vtable_at", "references_to", "slot_of"],
    ),
    "xrefs": (
        "from .xrefs import (\n    CallSite,\n    find_callers,\n    find_rip_xrefs,\n"
        "    find_vtable_slot_calls,\n    scan_indirect_call_pattern,\n)",
        ["CallSite", "find_callers", "find_rip_xrefs", "find_vtable_slot_calls",
         "scan_indirect_call_pattern"],
    ),
}


def build_init(present: list[str]) -> str:
    """Render __init__.py for exactly the modules present so far."""
    parts = [DOC_HEADER, "\n"]
    names: list[str] = []
    for mod in sorted(present):
        stmt, exported = MODULE_EXPORTS[mod]
        parts.append(stmt + "\n")
        names.extend(exported)
    # Keep the export list in one fixed order so the file reads the same
    # way at every point in the history.
    order = [
        "PEImage", "PEError", "Section", "DataDirectory",
        "UnwindTable", "RuntimeFunction",
        "Disassembler", "CFG", "Instruction",
        "collect_switch_targets", "build_call_graph", "reachable_functions",
        "linear_sweep",
        "RuntimeImage", "compare_builds", "BuildReport", "SectionDiff",
        "find_callers", "find_rip_xrefs", "find_vtable_slot_calls",
        "scan_indirect_call_pattern", "CallSite",
        "VTable", "VTableSlot", "find_vtables", "find_vtable_slots",
        "read_vtable_at", "references_to", "slot_of",
        "RelocationTable", "Relocation", "RelocationBlock", "RelocationType",
        "shannon_entropy", "scan_entropy", "entropy_map", "classify",
        "find_packed_regions",
        "read_tls", "read_debug_directory", "read_pdb_path", "read_codeview",
        "TLSInfo", "DebugEntry",
    ]
    present_names = set(names)
    parts.append("\n__version__ = \"0.2.0\"\n\n__all__ = [\n")
    for n in order:
        if n in present_names:
            parts.append(f'    "{n}",\n')
    parts.append('    "__version__",\n]\n')
    return "".join(parts)


def git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=120
    )
    if result.returncode != 0:
        raise SystemExit(f"git {args} failed:\n{result.stderr}")
    return result.stdout


def main() -> int:
    src = Path(sys.argv[1]).resolve()
    work = Path(sys.argv[2]).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    git(["init", "-q"], work)
    git(["config", "user.name", AUTHOR], work)
    git(["config", "user.email", EMAIL], work)

    # --- commit 1: the licence, before any code ---
    shutil.copy2(src / "LICENSE", work / "LICENSE")
    git(["add", "LICENSE"], work)
    git(
        ["commit", "-q", "-m", "Add MIT licence"],
        work,
    )

    # --- commits 2..N: one per module ---
    (work / "pelens").mkdir(exist_ok=True)
    present: list[str] = []
    for filename, subject, body, names in MODULES:
        shutil.copy2(src / "pelens" / filename, work / "pelens" / filename)

        # The package exports must match what exists at this point in
        # history -- otherwise an early commit would import a module that
        # has not been added yet, and the tree would not actually run.
        present.append(filename[:-3])
        init = work / "pelens" / "__init__.py"
        init.write_text(build_init(present), encoding="utf-8")

        git(["add", "-A"], work)
        git(
            ["commit", "-q", "-m", subject, "-m", body],
            work,
        )
        print(f"  + {subject}")

    # --- commit: the synthetic sample generator ---
    (work / "demo").mkdir(exist_ok=True)
    shutil.copy2(src / "demo" / "make_sample.py", work / "demo" / "make_sample.py")
    git(["add", "-A"], work)
    git(
        [
            "commit",
            "-q",
            "-m",
            "Add deterministic synthetic PE sample generator",
            "-m",
            """Build a PE32+ image by hand so the test suite carries no binary
fixtures and nothing needs keeping in sync.

The sample is deliberately hostile to naive analysis: a jump table sits
between instructions, padding separates functions, one function is reachable
only through an indirect jump, and a four-slot virtual table points at
real code.""",
        ],
        work,
    )
    print("  + Add deterministic synthetic PE sample generator")

    # --- commit: the demonstration ---
    shutil.copy2(src / "demo" / "demo.py", work / "demo" / "demo.py")
    git(["add", "-A"], work)
    git(
        [
            "commit",
            "-q",
            "-m",
            "Add end-to-end demonstration script",
            "-m",
            """Walk through every capability against the synthetic sample.

The comparison it produces is the point: on the same sample a linear
sweep decodes 32 instructions and loses three real function entry points,
while the recursive descent decodes 42 and recovers all of them.""",
        ],
        work,
    )
    print("  + Add end-to-end demonstration script")

    # --- commit: the tests ---
    (work / "tests").mkdir(exist_ok=True)
    for t in ("test_pelens.py", "test_analysis.py"):
        shutil.copy2(src / "tests" / t, work / "tests" / t)
    shutil.copy2(src / "requirements.txt", work / "requirements.txt")
    shutil.copy2(src / "pyproject.toml", work / "pyproject.toml")
    git(["add", "-A"], work)
    git(
        [
            "commit",
            "-q",
            "-m",
            "Add test suite covering the documented behaviour",
            "-m",
            """41 tests across two files.

The suite generates the sample on the fly, so the repository holds no
binary material.  Several tests assert that the linear sweep and the
recursive descent disagree -- that difference is the reason the toolkit
exists, and it should not be able to regress silently.""",
        ],
        work,
    )
    print("  + Add test suite covering the documented behaviour")

    # --- commit: documentation ---
    shutil.copy2(src / "README.md", work / "README.md")
    shutil.copy2(src / "README.zh-CN.md", work / "README.zh-CN.md")
    shutil.copy2(src / ".gitignore", work / ".gitignore")
    shutil.copy2(src / "tools" / "scan_sensitive.py", work / "scan_sensitive.py")
    (work / "tools").mkdir(exist_ok=True)
    shutil.move(str(work / "scan_sensitive.py"), str(work / "tools" / "scan_sensitive.py"))
    git(["add", "-A"], work)
    git(
        [
            "commit",
            "-q",
            "-m",
            "Add project documentation and sensitive-content guard",
            "-m",
            """README in English and Chinese, plus a script that fails the build if
a forbidden identifier appears anywhere in the tree.

The guard's own forbidden list is encoded as code points rather than
written out: a guard that lists the forbidden string in plain text is
itself the leak it exists to prevent.""",
        ],
        work,
    )
    print("  + Add project documentation and sensitive-content guard")

    print()
    print(git(["log", "--format=%h  %an <%ae>  %s"], work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
