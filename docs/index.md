# pe-lens

**Static analysis for x64 PE images, built around the questions that a linear
disassembly sweep gets wrong.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/)

> A self-developed research tool from **Xi'an Xingmin Culture Technology Co., Ltd.**
> (西安星旻文化科技有限公司). 中文版见 [README.zh-CN.md](README.zh-CN.md).

<details>
<summary><b>🇨🇳 Access note for mainland China</b> (click to expand)</summary>

GitHub can be slow to load on some networks. Any of these routes will work:

| Purpose | URL |
|---|---|
| Clone the repository | `git clone https://gh-proxy.com/https://github.com/xianxingmin/pe-lens.git` |
| Read README / source | `https://cdn.jsdelivr.net/gh/xianxingmin/pe-lens@main/README.md` |
| Browse every file | `https://data.jsdelivr.com/v1/package/gh/xianxingmin/pe-lens@main` |
| Download source archive | `https://gh-proxy.com/https://github.com/xianxingmin/pe-lens/archive/refs/heads/main.zip` |

jsDelivr is an independent CDN and does not depend on the GitHub main site.
If the main site is unreachable, the README and every source file remain
available through the addresses above.

</details>

---

## Why this exists

Most static analysis starts with a linear sweep: "decode every byte from A to
B". It is the obvious approach, it is fast, and it is **wrong surprisingly
often**. Two failure modes account for most of the damage:

**1. Padding and interleaved data desynchronise the decoder.**
Compiler padding is usually `0xCC`, but linkers insert jump tables, constant
pools and alignment padding that are not. Once the sweep decodes those bytes
as instructions, it drifts out of alignment and *every address after the
first misalignment is garbage*. You do not notice, because the output still
looks like plausible assembly — it just refers to the wrong thing.

**2. A function's real extent is not where the padding is.**
Guessing boundaries from `0xCC` runs works until a function contains embedded
padding, a jump table, or data interleaved with code. A wrong boundary
silently corrupts every downstream conclusion.

`pe-lens` is built to make both of these *visible and avoidable*:

| Method | What it gives you | Where it breaks |
|---|---|---|
| Linear sweep | speed | drifts at the first data byte; loses functions |
| `0xCC`-run boundary guessing | rough extents | wrong when data sits inside a function |
| **Exception directory (`.pdata`)** | **exact function extents** | does not say which bytes are code |
| **Recursive descent** | **exact instruction starts + CFG** | needs seeds for indirect dispatch |

The last two are complementary, and the toolkit uses both.

---

## Install

```bash
pip install -e .
```

Requires Python 3.9+ and [capstone](https://www.capstone-engine.org/) for
disassembly. The PE parser itself is standard library only.

```bash
pip install capstone
```

---

## Try it

The demo builds a synthetic PE image — no binary fixtures, nothing copied
from anywhere — and walks through every capability:

```bash
python demo/make_sample.py      # build the synthetic image
python demo/demo.py             # run the full demonstration
```

Actual output from the sample:

```
4. Linear sweep vs recursive descent
  linear sweep decoded      : 32 instructions
  recursive descent decoded : 42 instructions

  addresses the sweep decoded that the descent did not: 7
    0x01043  sweep says xor      eax, eax
    0x01045  sweep says pop      rbp
    0x01046  sweep says ret
    0x01047  sweep says mov      eax, 1
    ...
  these are the bytes of the jump table, decoded as code.

  function entry points the sweep never reached: 3
    0x01065  <-- a real function the sweep lost
    0x01085  <-- a real function the sweep lost
    0x01098  <-- a real function the sweep lost
```

```
6. Virtual-table slot enumeration
  displacement 0x10 (slot 2):
    linear sweep found 0
    recursive descent found 1
      0x01081  call [rdx+0x10]
    ^ the sweep lost call sites after it desynchronised
```

```
8. Build consistency: file vs runtime dump
  .text      file=0xBB runtime=0xBB  same
  VERDICT: same build -- RVAs may be mixed

  now perturb one byte of the runtime image and re-check:
  .text      file=0xBB runtime=0xBB  DIFFERENT, first diff at +0x40
  same build: False
```

---

## The nine things it does

### 1. PE parsing with IAT slots kept separate from import names

`PEImage.imports` maps **IAT slot RVA → (dll, function name)**, and it is
careful about *where* the name comes from.

A loader overwrites the Import Address Table with real function addresses.
So on a live image the bytes at an IAT slot are pointers, not hint/name
RVAs, and reading names from there gives you garbage. The import name table
(ILT / `OriginalFirstThunk`) is the reliable place for names; the IAT is the
reliable place for *slot addresses*.

```python
from pelens import PEImage

img = PEImage(open("target.exe", "rb").read(), "target.exe")

for slot, (dll, name) in sorted(img.imports.items()):
    print(f"IAT 0x{slot:X} -> {dll}!{name}")

# how many are still resolvable in *this* image?
print(len(img.iat_names_in_image()), "of", len(img.imports))
```

### 2. Exact function boundaries from the exception directory

The x64 exception directory (`.pdata`) is a flat array of `RUNTIME_FUNCTION`
records — `{Begin, End, Unwind}` — emitted by the linker. It is authoritative
about function extents in a way that padding-guessing is not.

```python
from pelens import UnwindTable

tbl = UnwindTable.from_pe(img)
print(tbl.stats())
# {'count': 6, 'total_bytes': 134, 'min_size': 6, 'max_size': 49, ...}

begin, end = tbl.find(0x1065)      # the function containing this address
print(hex(begin), hex(end))
```

**An honest caveat.** A recorded range tells you where a function *starts and
ends*; it does not tell you which bytes inside are code. MSVC routinely places
a jump table inside the recorded range. The two methods below close that gap.

### 3. Recursive descent with a real control-flow graph

The descent starts at a known entry point and follows actual control-flow
edges. Padding is never reached, because no edge points into it; data is
never decoded, for the same reason.

```python
from pelens import Disassembler

dis = Disassembler(img)
cfg = dis.function_at(0x1065)

for addr in sorted(cfg.instructions):
    print(cfg.instructions[addr].format(annotate=True))

# which code can this function reach?
reachable = cfg.reachable_from(0x1065)
```

`CFG` gives you:

- `reachable_from(start)` / `reachable_set(starts)` — reachability
- `call_targets()` — direct call sites and their destinations
- `call_sites_with_disp(disp)` — every indirect call through a vtable slot
- `predecessors()` — reverse edge map

### 4. Virtual-table slot enumeration

In a C++ binary, a virtual call is `call qword ptr [reg+0x998]`. The
displacement **is** the slot index, so one displacement enumerates every call
site of one virtual method across the whole image — without knowing any call
site in advance.

```python
from pelens import Disassembler, find_vtable_slot_calls

cfg = dis.region(text_lo, text_hi)
for site in find_vtable_slot_calls(img, 0x998, cfg=cfg):
    print(f"0x{site.address:X} call [{site.base_register}+0x{site.displacement:X}]")
```

Passing the CFG makes the search exact. Without it, the function falls back
to a linear sweep, which is faster but can miss call sites after a
desynchronisation and can report false positives.

### 5. Build-consistency checking

Analysing a packed binary usually means combining an on-disk file (intact
headers, encrypted payload) with a runtime dump (real bytes, possibly stale
headers). The trap: **a runtime dump taken from a different build** — a
patch, an auto-update, a different regional client — will not match the file
you are reading, and every RVA you carry between them is then wrong.

```python
from pelens import RuntimeImage, compare_builds

rt = RuntimeImage(dump_bytes, base=0x1000, label="runtime .text")
report = compare_builds(img, rt, sections=[".text"])
print(report.format())
# VERDICT: DIFFERENT build -- do NOT mix RVAs between these sources
```

The report names *which* section differs and the first differing offset, so a
mismatch tells you how far apart the two sources are rather than just "no".

---

### 6. Reverse virtual-table lookup

The forward question -- "which call sites invoke method *N*?" -- has a
displacement to grep for.  The reverse question -- **"which virtual tables
contain this function?"** -- does not, and it is the harder one.  Its
answer is what turns an anonymous address into "method *k* of some
interface".

A vtable is recognised as a maximal run of consecutive pointers that all
resolve into executable sections.

```python
from pelens import find_vtables, find_vtable_slots

for vt in find_vtables(img):
    print(vt.format())

for vt, index in find_vtable_slots(img, target_rva):
    print(f"0x{target_rva:X} is slot {index} of the vtable at 0x{vt.start_rva:X}")
```

### 7. Base relocation parsing

The relocation table is the bridge between **runtime absolute addresses**
and **file-relative RVAs**.  Without it, every pointer you read out of a
runtime memory dump is unusable.

```python
from pelens import RelocationTable

table = RelocationTable.from_pe(img)
print(table.format())

# turn a runtime VA back into a file RVA
rva = table.rva_of_pointer(img, actual_load_base, runtime_va)
```

This is what makes a runtime dump analysable with a file-oriented tool.

### 8. Entropy mapping

Entropy separates what a linear reading of the bytes cannot:

| Content | Typical entropy (bits/byte) |
|---|---|
| padding | 0.0 |
| plain text | 3.5 - 4.5 |
| native code | 5.5 - 6.4 |
| compressed data | 7.5 - 7.99 |
| encrypted or packed data | 7.9 - 8.0 |

The gap between "code" and "encrypted" is decisive.  In a packed or
self-decrypting image, the entropy map tells you **which parts of the
dump are real code and which are still ciphertext** -- without executing
anything.

```python
from pelens import scan_entropy, find_packed_regions

for block in scan_entropy(img, 0x1000):
    print(block.format())

suspicious = find_packed_regions(img)   # entropy >= 7.5
```

### 9. TLS callbacks and the debug directory

TLS callbacks run **before the entry point**.  Anti-analysis code uses
this, so a tool that only follows the entry point never sees them.

```python
from pelens import read_tls, read_pdb_path, read_codeview

tls = read_tls(img)
if tls:
    print(tls.format())

print(read_pdb_path(img))   # the PDB path often exposes the build layout
```

The PDB path and GUID are also a useful fingerprint when comparing two
builds: two dumps whose CodeView records agree are almost certainly the
same build.

---

## Byte-pattern scanning, and why it needs validation

Searching raw bytes for `FF 90 60 0D 00 00` (a `call [rax+0xD60]`) is
tempting and wrong in two specific ways:

1. **REX prefix.** `41 FF 91 ...` is the same instruction with a REX prefix.
   The real instruction start is one byte *earlier* than the pattern implies.
2. **False positives.** The same byte sequence occurs in data and in
   misaligned padding.

`scan_indirect_call_pattern` reports candidates fast, including the REX
correction. Cross-check the results against a recursive descent or the
exception directory before trusting them.

```python
from pelens import scan_indirect_call_pattern

for site in scan_indirect_call_pattern(img, 0xD60):
    print(hex(site.address), site.raw_bytes.hex())
```

---

## Layout

```
pelens/
  pe.py        PE/COFF parsing, sections, RVA translation, imports
  unwind.py    exact function boundaries from the exception directory
  disasm.py    recursive descent, CFG, call graph, reachability
  xrefs.py     callers, RIP-relative refs, vtable slot enumeration
  runtime.py   runtime dumps and build-consistency checking
  vtable.py    vtable discovery and reverse lookup (which table, which slot)
  reloc.py     base relocation table parsing
  entropy.py   Shannon entropy per block, code vs encrypted data
  pe_extra.py  TLS callbacks and the debug directory (PDB path)
demo/
  make_sample.py  builds the synthetic PE (deterministic, licence-clean)
  demo.py         end-to-end demonstration, 11 sections
tests/
  test_pelens.py    21 tests
  test_analysis.py  20 tests
```

---

## Tests

```bash
pip install pytest
python -m pytest tests/ -q
```

The suite generates the sample image on the fly, so there are no binary
fixtures in the repository and nothing to keep in sync.

---

## Methodological notes

**On function boundaries.** `.pdata` gives exact extents. Use it.

**On instruction starts.** Only the recursive descent gives you that
guarantee. A linear sweep gives you *a* decoding, not *the* decoding.

**On indirect dispatch.** `jmp rcx` and `call [rax+0x18]` have no static
target. The descent cannot follow them, so switch case targets must be
supplied as extra seeds. Compiler-generated jump tables are recoverable:
they are a parallel index array and target array, and the targets are
32-bit displacements relative to the table.

**On cross-build analysis.** Always verify the build before mixing sources.
The symptom of getting this wrong is not a crash — it is a jump table that
points at nothing, and hours spent on a phantom bug.

**On runtime dumps.** Use the relocation table. A runtime dump is addressed
by absolute address; a file is addressed by RVA. The relocation table is
the only structure that connects them.

**On packed binaries.** Use the entropy map before you spend time
disassembling. It tells you in one pass which regions are worth looking at
and which are still ciphertext.

**On virtual methods.** Forward lookup (slot → call sites) is easy because
the slot index is in the instruction encoding. Reverse lookup (function →
slot) is what actually names the interface, and it needs a real vtable
scan.

---

## About this project

A self-developed research tool from **Xi'an Xingmin Culture Technology Co., Ltd.**
(西安星旻文化科技有限公司). The company's business scope includes AI
application software development, AI algorithm R&D, computer systems services
and IT consulting; this toolkit is an in-house engineering output from that
direction.

**Nature and boundaries of this tool:**

- **Static only.** It reads file bytes. It does not execute an analysed file,
  does not load any process, does not modify any target, and performs no
  network communication.
- **General purpose.** All code targets the PE format itself, not any
  particular product. The repository contains no code or data from any
  third-party product.
- **Verifiable.** The synthetic sample is constructed on the fly by
  `demo/make_sample.py` and is deterministic; the repository carries no
  binary fixtures. All 41 tests and the demo script can be reproduced
  independently by a third party.

**Why it matters**: this toolkit concentrates on the part of static analysis
where *the method itself silently produces wrong conclusions*. It does not
make analysis faster — it makes it correct. Continuing to analyse after a
linear sweep has lost alignment yields addresses that are all wrong, while
the output still looks like plausible assembly.

---

## Licence

MIT. See [LICENSE](LICENSE).

The sample image is generated by `demo/make_sample.py` and contains no code
from any third-party product.
