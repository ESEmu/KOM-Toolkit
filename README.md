# Elsword asset toolkit

Credits: RETEX by d3vil401

One application, `kom_toolkit.py`, that extracts and repackages every
proprietary asset format of the KOG/Elsword client `x2.exe`:

| format | what it is | extract gives you | repack |
|---|---|---|---|
| **KOM** | `KOG MASSFILE` container (Blowfish index, Algorithm 0 zlib / Algorithm 3 AES-256-CBC+zlib bodies) | every entry, **Lua decompiled to source**, nested KIM/ESS decoded (`--deep`) | edited Lua is **recompiled to KOG bytecode**, edited KIM/ESS rebuilt |
| **KIM** | `KIM ` item table | text tables + string pool | byte-exact rebuild |
| **ESS** | `.ess` UTF-16LE string table, XOR-0x10 | `ess.json` (editable) + `ess.txt` (view) | byte-exact rebuild |
| **Lua** | KOG-fork LuaJIT 2.1 bytecode (`1B 4B 4C 82`) | Lua source | compiled back to KOG bytecode |

The input type is detected from the file content (for `repack`, from the
extraction directory). Standard library only; no third-party packages.
Validated on CPython 3.13 (3.8+ should work).

---

## 1. Quick start

```bash
python kom_toolkit.py info      data036.kom
python kom_toolkit.py extract   data036.kom -o data036_x --deep
#   ... edit data036_x/lua_src/*.lua, data036_x/nested/General.ess/ess.json, ...
python kom_toolkit.py repack    data036_x -o data036.kom.new
python kom_toolkit.py verify    data036.kom.new
```

An untouched `extract` + `repack` reproduces the original KOM **byte for byte**.

## 2. Commands

```
info      <file>                         format summary
verify    <file>                         structural self-check (KOM reader gates, KIM/ESS round-trip)
extract   <file> [-o DIR] [--no-lua] [--deep] [-j N]
repack    <DIR|ess.json> [-o OUT] [--bodies assets|stored] [--recompile-all-lua]
roundtrip <file> [--deep] [--recompile-all-lua] [-j N] [--workdir DIR] [--keep]
lua decompile <in> [-o OUT]              bytecode -> source
lua compile   <in> [-o OUT] [--no-fr2]   source -> KOG bytecode (stripped, GC64/FR2 by default)
lua disasm    <in> [-n PROTOS]           bytecode listing
selftest                                 built-in tests, no input files needed
```

* `extract`
  * `--no-lua` skips Lua decompilation.
  * `--deep` also decodes nested KIM/ESS entries.
  * `-j` sets the number of parallel decompiler processes (default: CPU count).
* `repack`
  * `--bodies assets` (the default) rebuilds bodies from `files/`, so edits are taken.
  * `--bodies stored` copies the original stored blobs verbatim and refuses to run if anything was edited.
  * `--recompile-all-lua` recompiles every script, not only edited ones (useful to test the compiler).
* `roundtrip` runs extract, repack and a byte compare in a temporary directory.

## 3. KOM extraction layout

```
data036_x/
├── toolkit.json        toolkit state: Lua status per script, nested entries (do not edit)
├── kom_meta.json       container metadata (header, per-entry fields, zlib levels)
├── Komfiles.xml        decrypted index
├── files/<Name>        decoded entry (Lua entries stay as bytecode here)
├── raw/<Name>          original stored blob (for the byte-identical repack)
├── lua_src/<Name>      decompiled Lua source  <- edit these
└── nested/<Name>/      --deep: item.kim/ (KIM layout), General.ess/ (ess.json, ess.txt)
```

At repack time:

* **Lua**: a script in `lua_src/` is recompiled only if its source hash changed
  since extraction. Unedited scripts keep their original bytecode, so the
  container stays byte-identical. You can also drop replacement bytecode
  straight into `files/`. If both were changed, `lua_src/` wins and a warning is printed.
* **Nested KIM/ESS**: rebuilt from `nested/` and swapped in when their bytes changed.
* **Alg3 bodies**: edited entries are re-encrypted. Size, CompressedSize,
  Checksum, FileTime and the index/header gates are updated, and the
  result is checked with the full reader gates.

## 4. Lua decompile/recompile and its verification

The game's scripts are **stripped** bytecode: there are no local names, so locals
and upvalues come out as `slotN` / `slotN_depth`. `kog_lua_compiler.py` is a
faithful port of LuaJIT's `lj_parse.c` with the KOG opcode remap. Source that
reflects the original structure compiles back to the **identical** bytecode.

During `extract`, every decompiled script is recompiled and compared with the
original. The result is stored per script in `toolkit.json`
(`recompile`, `recompile_detail`) and summarized in the log:

| status | meaning |
|---|---|
| `identical` | recompiles to exactly the original bytecode |
| `equivalent` | same code; only constant-table order or table-constructor layout differs |
| `differs` | ljd restructured the code; review the script before editing it (repack warns if you do) |

On `data036.kom` (511 scripts): **190 identical, 197 equivalent, 124 differs**,
0 decompile failures.

Known limitations of the bundled ljd decompiler (`lua/kog_ljd`, vendored,
unmodified) on stripped dumps, which are the usual causes of `differs`:

* Constructors merged (`t = {}` + `t[i] = v` -> one `{...}`) or fields reordered.
  These behave the same but encode differently.
* Temporary elimination across blocks. A value assigned before a loop and used
  both before and inside it can be inlined into its first use, leaving the
  loop body reading an uninitialized local. Example: `ARTIFACT_ADD_3.lua`,
  `CF_ARTIFACT_EFFECT_SET_CLEAR_AT_START_STATE`. Such scripts are always
  flagged `differs`. Fix the source by hand before editing them.

The decompiler front end (`kog_lua_decompiler.py`) adds on top of ljd:

* `local` declarations recovered for stripped slots
* upvalue names resolved
* round-trip-safe string quoting (raw bytes, `\ddd` escapes)
* exact float output (`repr`, ±inf, nan)
* `local a, b` without a right-hand side

## 5. Standalone files

`extract`/`repack`/`roundtrip` also take a lone KIM, ESS or Lua file:

```bash
python kom_toolkit.py extract   item.kim    -o item_x      # KIM layout + toolkit.json
python kom_toolkit.py repack    item_x      -o item.kim
python kom_toolkit.py extract   General.ess -o ess_x       # ess.json + ess.txt
python kom_toolkit.py repack    ess_x       -o General.ess
python kom_toolkit.py lua decompile SkillTrans.lua -o SkillTrans.src.lua
python kom_toolkit.py lua compile   SkillTrans.src.lua -o SkillTrans.lua
```

KIM files (`manifest.json`, `keys_a.txt`, `records_a.txt`, `keys_b.txt`,
`values_b.txt`, `pool.bin`, `dump.txt`) are described in `kim/KIM_FORMAT.md`.
ESS records are `{"id", "text"}` objects in `ess.json`.

## 6. Test results on `data036.kom`

`41,356,584 B`, `KOG MASSFILE V.1.0.`, 746 entries:

| test | result |
|---|---|
| `extract --deep` | 746 entries, 511 Lua decompiled, item.kim + General.ess decoded (~4 min on 24 cores) |
| `repack` (untouched) | **byte-identical** to the original |
| `repack --recompile-all-lua` | all 511 scripts recompiled, passes every reader gate |
| edit 1 Lua script + 1 ESS string + 1 KIM value, repack, re-extract | all three edits present, the other 743 entries unchanged |
| `roundtrip item.kim` / `General.ess`, `extract`+`repack` of each | byte-identical |
| `lua decompile` + `lua compile` of `SkillTrans.lua` (4 MB) | byte-identical |
| `selftest` | passed |

## 7. Contents

```
KOM_Toolkit/
├── kom_toolkit.py              the application (single entry point)
├── kom/
│   ├── kom_tool.py             KOM container extractor / repacker (library + legacy CLI)
│   ├── kom_index_decryptor.py  Komfiles.xml Blowfish codec
│   ├── kom_alg3.py             Algorithm-3 body codec (AES-256-CBC + zlib)
│   └── KOM_*.md                format, algorithms, client call sites, index notes
├── kim/
│   ├── kim_tool.py             KIM decompiler / recompiler
│   └── KIM_FORMAT.md
├── ess/
│   ├── ess_tool.py             ESS decompiler / recompiler
│   └── ESS_FORMAT.md
└── lua/
    ├── kog_lua_decompiler.py   KOG bytecode -> Lua (ljd front end + fixes)
    ├── kog_lua_compiler.py     Lua -> KOG bytecode (lj_parse.c port)
    ├── kog_lua_verify.py       bytecode comparison (identical / equivalent / differs)
    ├── kogdis.py               disassembler
    ├── custom_opcode_table_new.md  KOG opcode remap
    ├── lj_bc_stock_v2.1.txt    stock LuaJIT 2.1 opcode reference (third party)
    └── kog_ljd/                vendored ljd decompiler (MIT, see kog_ljd/LICENSE)
```

The per-format tools in `kom/`, `kim/`, `ess/`, `lua/` still work on their own
(`python kom/kom_tool.py -h`, etc.). `kom_toolkit.py` imports them as libraries.
