# pe-lens

静态分析 x64 PE 映像的工具集，围绕**线性反汇编扫描最容易出错的地方**构建。

> **西安星旻文化科技有限公司**自研工具。英文版见 [README.md](README.md)。

<details>
<summary><b>🇨🇳 国内访问提示</b>（点击展开）</summary>

GitHub 在部分网络环境下加载较慢。可用以下任一方式访问本仓库：

| 用途 | 加速地址 |
|---|---|
| 克隆仓库 | `git clone https://gh-proxy.com/https://github.com/xianxingmin/pe-lens.git` |
| 读取 README / 源码 | `https://cdn.jsdelivr.net/gh/xianxingmin/pe-lens@main/README.zh-CN.md` |
| 浏览全部文件 | `https://data.jsdelivr.com/v1/package/gh/xianxingmin/pe-lens@main` |
| 下载源码包 | `https://gh-proxy.com/https://github.com/xianxingmin/pe-lens/archive/refs/heads/main.zip` |

jsDelivr 为独立 CDN，不依赖 GitHub 主站；即使主站不可达，README 与全部源码
仍可经上述地址获取。

</details>

---

## 为什么要做这个

绝大多数静态分析都从"线性扫描"开始：把 A 到 B 之间的字节逐条解码。这是最
直观的做法，也很快，但**出错的频率高得出人意料**。主要有两类失效：

**一、填充与夹杂数据会让解码器失步。**
编译器的填充通常是 `0xCC`，但链接器插入的跳表、常量池和对齐填充往往不是。
一旦扫描把这些字节当成指令解码，就会失去对齐，此后**每一个地址都是垃圾**。
而你不会察觉——输出看起来仍然像合理的汇编，只是指向了错误的东西。

**二、函数的真实边界不等于填充所在的位置。**
靠 `0xCC` 连续段猜边界，在函数内部含有填充、跳表或与代码交织的数据时就会
出错。边界一旦错，后续每一个结论都会被静默污染。

`pe-lens` 的目标是把这两类问题**变成可见、可规避**：

| 方法 | 能给你什么 | 在哪里失效 |
|---|---|---|
| 线性扫描 | 速度 | 遇到第一个数据字节就失步，丢失函数 |
| `0xCC` 段猜边界 | 粗略范围 | 函数内部有数据时出错 |
| **异常目录（`.pdata`）** | **精确函数范围** | 不知道范围内哪些字节是代码 |
| **递归下降** | **精确指令起点 + CFG** | 间接跳转需要额外种子 |

后两者是互补的，工具库同时用它们。

---

## 安装

```bash
pip install -e .
```

需要 Python 3.9+，反汇编依赖 [capstone](https://www.capstone-engine.org/)。
PE 解析部分只用标准库。

```bash
pip install capstone
```

---

## 试运行

demo 会现场构造一个合成 PE 映像——不含任何二进制素材，不复制任何第三方
代码——然后完整走一遍所有能力：

```bash
python demo/make_sample.py      # 构造合成映像
python demo/demo.py             # 运行完整演示
```

样本上的实际输出：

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

## 九项核心能力

### 1. PE 解析：IAT 槽位与导入名严格分离

`PEImage.imports` 映射的是 **IAT 槽位 RVA → (dll, 函数名)**，并且它很
在意**名字究竟从哪里来**。

加载器会用真实函数地址覆写导入地址表（IAT）。所以在运行态映像里，IAT 槽位
上的字节是指针而不是 hint/name RVA，从那里读名字只会得到垃圾。导入名表
（ILT / `OriginalFirstThunk`）才是名字的可靠来源；IAT 是**槽位地址**的可靠
来源。

```python
from pelens import PEImage

img = PEImage(open("target.exe", "rb").read(), "target.exe")

for slot, (dll, name) in sorted(img.imports.items()):
    print(f"IAT 0x{slot:X} -> {dll}!{name}")

# 在“当前这个映像”里还有多少条能解析出来？
print(len(img.iat_names_in_image()), "of", len(img.imports))
```

### 2. 来自异常目录的精确函数边界

x64 异常目录（`.pdata`）是一串 `RUNTIME_FUNCTION` 记录——`{Begin, End,
Unwind}`——由链接器生成。关于函数范围，它比猜填充权威得多。

```python
from pelens import UnwindTable

tbl = UnwindTable.from_pe(img)
print(tbl.stats())
# {'count': 6, 'total_bytes': 134, 'min_size': 6, 'max_size': 49, ...}

begin, end = tbl.find(0x1065)      # 包含该地址的函数
print(hex(begin), hex(end))
```

**一点必要的诚实说明。** 记录的范围只告诉你函数*从哪里开始、在哪里结束*，
不告诉你范围内部哪些字节是代码。MSVC 经常把跳表放在记录范围之内。下面两种
方法合起来才能补上这个缺口。

### 3. 带真实控制流图的递归下降

递归下降从已知入口出发，只沿**真实的控制流边**前进。填充永远走不到，因为
没有任何边指向它；数据同样不会被解码，理由相同。

```python
from pelens import Disassembler

dis = Disassembler(img)
cfg = dis.function_at(0x1065)

for addr in sorted(cfg.instructions):
    print(cfg.instructions[addr].format(annotate=True))

# 这个函数能到达哪些代码？
reachable = cfg.reachable_from(0x1065)
```

`CFG` 提供：

- `reachable_from(start)` / `reachable_set(starts)` — 可达性
- `call_targets()` — 直接调用点及其目标
- `call_sites_with_disp(disp)` — 经虚表槽位的所有间接调用
- `predecessors()` — 反向边表

### 4. 虚表槽位枚举

在 C++ 二进制里，虚调用形如 `call qword ptr [reg+0x998]`。这个位移量**就是
槽位索引**，所以单个位移量就能枚举出整个映像里某一个虚函数的全部调用点
——事先完全不需要知道任何调用点。

```python
from pelens import Disassembler, find_vtable_slot_calls

cfg = dis.region(text_lo, text_hi)
for site in find_vtable_slot_calls(img, 0x998, cfg=cfg):
    print(f"0x{site.address:X} call [{site.base_register}+0x{site.displacement:X}]")
```

传入 CFG 会让检索变得**精确**。不传则退回线性扫描：更快，但可能在失步之后
漏掉调用点，也可能报出误报。

### 5. 构建一致性校验

分析加壳二进制时，通常要把磁盘文件（头部完整、载荷加密）和运行态 dump
（字节真实、头部可能过期）结合起来用。陷阱在于：**取自另一个构建的运行态
dump**——补丁、自动更新、别的地区客户端——和正在读的文件对不上，此时在两者
之间搬运的所有 RVA 都是错的。

```python
from pelens import RuntimeImage, compare_builds

rt = RuntimeImage(dump_bytes, base=0x1000, label="runtime .text")
report = compare_builds(img, rt, sections=[".text"])
print(report.format())
# VERDICT: DIFFERENT build -- do NOT mix RVAs between these sources
```

报告会指出**哪个段**不同以及首个差异偏移，所以不匹配时你能知道两个来源
差多远，而不只是得到一个"否"。

---

### 6. 反向虚表定位

正向问题——"哪些调用点调用了第 N 号虚方法？"——有位移量可以搜。反向问题——
**"哪些虚表包含这个函数？"**——没有，而且这才是更难的那个。它的答案能把一个
匿名地址变成"某接口的第 k 号方法"。

虚表的识别规则是：一段连续的指针，全部落在可执行节内。

```python
from pelens import find_vtables, find_vtable_slots

for vt in find_vtables(img):
    print(vt.format())

for vt, index in find_vtable_slots(img, target_rva):
    print(f"0x{target_rva:X} 是 0x{vt.start_rva:X} 处虚表的第 {index} 号槽位")
```

### 7. 基址重定位表解析

重定位表是**运行态绝对地址**与**文件相对 RVA** 之间的桥。没有它，从运行态
内存 dump 里读出的每一个指针都无法使用。

```python
from pelens import RelocationTable

table = RelocationTable.from_pe(img)
print(table.format())

# 把运行态 VA 还原回文件 RVA
rva = table.rva_of_pointer(img, actual_load_base, runtime_va)
```

这正是让运行态 dump 能被面向文件的工具分析的关键。

### 8. 熵分布图

熵能把"光看字节看不出来"的东西分开：

| 内容 | 典型熵（比特/字节） |
|---|---|
| 填充 | 0.0 |
| 纯文本 | 3.5 - 4.5 |
| 原生代码 | 5.5 - 6.4 |
| 压缩数据 | 7.5 - 7.99 |
| 加密或加壳数据 | 7.9 - 8.0 |

"代码"与"加密"之间的差距是决定性的。在加壳或自解密映像里，熵分布图能
告诉你 **dump 的哪部分是真实代码、哪部分还是密文**——而且完全不需要执行任何东西。

```python
from pelens import scan_entropy, find_packed_regions

for block in scan_entropy(img, 0x1000):
    print(block.format())

suspicious = find_packed_regions(img)   # 熵 >= 7.5
```

### 9. TLS 回调与调试目录

TLS 回调在**入口点之前**执行。反分析代码常用这招，所以只跟入口点的工具
永远看不到它们。

```python
from pelens import read_tls, read_pdb_path, read_codeview

tls = read_tls(img)
if tls:
    print(tls.format())

print(read_pdb_path(img))   # PDB 路径常会暴露构建时的目录结构
```

PDB 路径与 GUID 在比较两个构建时也是有用的指纹：CodeView 记录一致的
两个 dump，几乎可以肯定是同一个构建。

---

## 字节模式扫描，以及为什么它必须校验

直接搜原始字节 `FF 90 60 0D 00 00`（即 `call [rax+0xD60]`）很诱人，但有
两个具体的坑：

1. **REX 前缀。** `41 FF 91 ...` 是同一条指令带 REX 前缀，真实指令起点比
   模式匹配到的位置**早一个字节**。
2. **误报。** 同样的字节序列会出现在数据里和错位填充里。

`scan_indirect_call_pattern` 会快速给出候选，并做 REX 修正。但在依赖这些
结果之前，请用递归下降或异常目录交叉验证。

```python
from pelens import scan_indirect_call_pattern

for site in scan_indirect_call_pattern(img, 0xD60):
    print(hex(site.address), site.raw_bytes.hex())
```

---

## 目录结构

```
pelens/
  pe.py        PE/COFF 解析、段表、RVA 换算、导入表
  unwind.py    来自异常目录的精确函数边界
  disasm.py    递归下降、CFG、调用图、可达性
  xrefs.py     调用者、RIP 相对引用、虚表槽位枚举
  runtime.py   运行态映像与构建一致性校验
  vtable.py    虚表发现与反向定位（哪张表、第几号槽位）
  reloc.py     基址重定位表解析
  entropy.py   分块香农熵，区分代码与加密数据
  pe_extra.py  TLS 回调与调试目录（PDB 路径）
demo/
  make_sample.py  构造合成 PE（确定性、无版权问题）
  demo.py         端到端演示，11 节
tests/
  test_pelens.py    21 项测试
  test_analysis.py  20 项测试
```

---

## 测试

```bash
pip install pytest
python -m pytest tests/ -q
```

测试套件现场生成样本映像，仓库里没有任何二进制素材，也就不存在同步问题。

---

## 方法学要点

**关于函数边界。** `.pdata` 给出精确范围，请用它。

**关于指令起点。** 只有递归下降能给出这个保证。线性扫描给你的是*一种*解码，
而不是*那个*解码。

**关于间接分发。** `jmp rcx` 和 `call [rax+0x18]` 没有静态目标，递归下降
无法跟进，所以 switch 的 case 目标必须作为额外种子提供。编译器生成的跳表
是可以还原的：它由并行的索引数组和目标数组组成，目标是以表本身为基准的
32 位相对位移。

**关于跨构建分析。** 混合来源之前一定要先验证构建一致。搞错的后果不是
崩溃——而是一个指向虚无的跳表，以及在幻影 bug 上耗掉的几个小时。

**关于运行态 dump。** 要用重定位表。运行态 dump 按绝对地址寻址，文件按
RVA 寻址，重定位表是唯一把两者连起来的结构。

**关于加壳二进制。** 在花时间反汇编之前先用熵分布图。它一次就能告诉你哪些
区域值得看、哪些还是密文。

**关于虚方法。** 正向查找（槽位 → 调用点）很容易，因为槽位索引就编码在指令里。
反向查找（函数 → 槽位）才是真正给接口命名的那一步，它需要真正扫描虚表。

---

## 关于本项目

**西安星旻文化科技有限公司**自研的静态分析工具集。公司经营范围包含人工智能
应用软件开发、人工智能理论与算法软件开发、人工智能基础软件开发、计算机系统
服务与信息技术咨询服务，本工具属于该方向的自研工程产出。

**本工具的性质与边界：**

- **纯静态**。只读取文件的字节结构，不执行被分析的文件、不加载任何进程、
  不修改任何目标、不进行任何网络通信。
- **通用**。全部代码面向 PE 格式本身，不针对任何特定软件；仓库内不含任何
  第三方产品的代码或数据。
- **可核验**。合成样本由 `demo/make_sample.py` 现场构造，确定性生成，
  仓库不含二进制素材；全部 41 项测试与演示脚本可由第三方独立复现。

**研究价值**：本工具聚焦于静态分析中"方法本身会静默产生错误结论"的环节。
它不提高速度，而是保证结论正确——在线性扫描已经失步的区域继续分析，
得到的每一个地址都是错的，而输出看起来仍然像合理的汇编。

---

## 许可

MIT，见 [LICENSE](LICENSE)。

样本映像由 `demo/make_sample.py` 生成，不含任何第三方产品的代码。
