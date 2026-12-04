# PcodeStringBuilder (Ghidra 12.2 extension)

Recovers string lengths from decompiler **p-code** and creates `char[len]` arrays at referenced
string addresses that are not already defined.

Aimed at binaries whose literals are **not NUL-terminated** and are only meaningful with the
length the code passes next to them: Rust, Go, C++ `string_view`, Delphi, hand-packed string
pools in malware. Ghidra's ASCII string analyzer either misses those or merges a whole pool into
one long bogus string.

## How it works

Every function is decompiled in parallel. Its high p-code is then searched for a constant data
pointer paired with a constant length:

| Evidence | P-code shape | Typical source |
|---|---|---|
| `call(ptr,len)` | `CALL f, .., ptr, len, ..` | Rust/Go `(ptr,len)` args, `write`, `memcpy`, `WriteFile` |
| `store {ptr,len}` | ptr stored at X, const at X+ptrSize (stack, global or base+off) | Rust `&str`/`String`, Go string headers, fmt pieces |
| `call(ptr,_,len)` | `CALL f, .., ptr, x, len` | `memcmp(lit, buf, n)`, `strncmp` |
| `store {len,ptr}` | const at X, ptr at X+ptrSize | libstdc++ `string_view` |
| `piece(len:ptr)` | `PIECE(len, ptr)` | (ptr,len) returned in RAX:RDX |
| `ptr/len table` | `ptr = LOAD(P + i*s)`, `len = LOAD(L + i*t)` with the same `i` | Rust enum name tables, `{ptr,len}` arrays; the tables are walked |
| `select(ptr,len)` | ptr is a phi, len is cmov/setcc arithmetic or a phi | `match x { A => "foo", B => "quux" }` |
| `inline loads` | union of byte ranges read from the literal | inlined `memcpy`/`memcmp` of a literal |

Details:
* **Branchy selects**: when ptr and len are phis in the same block, they are paired input by
  input.
* **Branchless selects**: the decompiler does not export branch polarity to Java. Instead, every
  possible pointer and length is enumerated, with comparison results treated as free 0/1
  variables. A mapping is kept only if exactly one assignment gives valid strings that don't
  overlap.
* **References**: untyped constants must be the target of an existing reference. Constants the
  decompiler already typed as global pointers (`PTRSUB(0,c)`) need not be.
* **Validation**: candidates are checked as text: printable ASCII, tab/CR/LF/ESC, and well-formed
  UTF-8. An interior NUL rejects the candidate. A NUL right after the string is included.
* **Conflicts**: candidates are applied strongest-first (confidence, then length). A weaker
  `inline loads` range is trimmed to end where a stronger string begins.
* **Existing data**: anything already defined (other than `undefined*`) is left alone and listed
  as *already defined*. That includes strings created by other analyzers. Turn on **Replace
  Conflicting String Data** to replace conflicting *string/char-array* data, for example one merged
  auto-string covering several literals. Instructions and non-string data are never touched.

## Build

```powershell
cd PcodeStringBuilder
$env:GHIDRA_INSTALL_DIR = '<path to ghidra_12.2_PUBLIC>'   # or: gradle -PGHIDRA_INSTALL_DIR=<path>
gradle
```
Output: `dist\ghidra_12.2_PUBLIC_<date>_PcodeStringBuilder.zip` (requires JDK 25, Gradle >= 9.1).

## Install / use (GUI)

1. **File → Install Extensions → +**, pick the zip and restart Ghidra.
2. When asked, enable the plugin, or use **File → Configure → Miscellaneous →
   StringBuilderPlugin** in the CodeBrowser.
3. The **Analysis → Build Strings from P-code** menu has three entries:
   * **All Functions**
   * **Current Function / Selection**: functions in the selection, or the function at the cursor
   * **Options...**: also under *Edit → Tool Options → P-code String Builder*
   * The Listing right-click menu also has **Build Strings from P-code**.
4. A summary dialog is shown. The full list (address, length, evidence, function and op address,
   text) goes to the **Console** window. The whole run is one undoable transaction.

Run auto-analysis first. The plugin relies on references and function boundaries.

## Headless

The script `ghidra_scripts/PcodeStringBuilderScript.java` ships with the extension:

```powershell
analyzeHeadless.bat <projectDir> <projectName> -import sample.exe -postScript PcodeStringBuilderScript.java preview:true
analyzeHeadless.bat <projectDir> <projectName> -process sample.exe -noanalysis -postScript PcodeStringBuilderScript.java replace:true min:3
```
Use `key:value` arguments, because `cmd.exe` splits on `=`. Keys: `min`, `max`, `utf8`, `nul`,
`loads`, `ignoreReadOnly`, `replace`, `timeout`, `preview`.

## Options

| Option | Default | Notes |
|---|---|---|
| Minimum String Length | 2 | characters, excluding a NUL |
| Maximum String Length | 4096 | longer p-code lengths are ignored |
| Allow UTF-8 Characters | on | |
| Include Following NUL Terminator | on | `char[n+1]` when byte n is 0 |
| Use Inline Load Evidence | on | weakest evidence |
| Decompile Ignoring Read-Only Flags | on | otherwise the decompiler folds loads from `.rdata` into constants, which hides inline copies. Affects only this plugin's decompiler instances |
| Replace Conflicting String Data | off | see *Existing data* above |
| Decompiler Timeout (seconds) | 60 | per function |
| Preview Only | off | report without creating anything |

## Limits

* Only 8-bit `char` arrays. UTF-16/wide strings are not built.
* A pointer passed without a constant length next to it (plain C `char*`) produces nothing. Those
  are the ASCII string analyzer's job.
* The length must be a compile-time constant somewhere in the function's p-code, or in a table
  the function indexes. Lengths computed at run time, or passed in from callers, are not traced
  across functions.

## Test

`test\strtest.c` is a small MSVC program with 13 unterminated literals, one per evidence kind:

```powershell
cl /O1 /GS- strtest.c      # and /O2 -Fe:strtest_o2.exe for the inline-copy variants
```
Checked headless against both builds: all 13 strings recovered with exact lengths and no false
positives in the ~390 CRT functions. A run with default options on a normal import correctly
creates nothing: Ghidra had already made a merged string there, so every hit is listed as
*already defined*.
