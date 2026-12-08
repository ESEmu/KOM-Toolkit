# KOM crypto / serialization site inventory (goal #719)

Credits: RETEX by d3vil401

Proof basis: **static analysis** (disassembly/decompilation) **with emulation-free
constant verification**. Every call site below was re-decoded with capstone
(`x86-64`, file offset = RVA − 0x1000 for the depacked new-build sections) and
each is an `E8 rel32` whose resolved target equals the named primitive. The old
build (`unpacked_x2.exe`, sha256 `508501ca…`) was read through the RETEX tools
(`re_decompile / re_disasm / re_bytes / re_xrefs`).

Address convention:
* **NEW build** = the latest packed `x2.exe` after Themida depack, split into
  `x2_secN_depacked.bin`; for code/data RVA, `file_offset = RVA − 0x1000`.
* **OLD build** = `unpacked_x2.exe` (`508501ca`), RVAs as given by the RETEX tools.

Scope: this document enumerates **every KOM entry point** and **every call site
that reaches a crypto/serialization primitive**, and maps each site to the
already-documented index-table or body branch (goal #719 facts #1029/#1051/
#1064/#1066/#1076/#1079/#1087/#1088/#1097/#1098/#1107/#1117/#1132). No site
resolved to an undocumented transform.

---

## 0. Primitive catalogue (targets called by the KOM code)

| Primitive | NEW-build RVA | OLD-build RVA | Notes |
|---|---|---|---|
| Blowfish key schedule | `0x55f700` | `0x38f770`-class | P/S tables `0x3fa2d90` / `0x3fa2de0` (new) |
| Blowfish ECB decrypt loop | `0x5601d0` | (same family) | 8-byte blocks, no chaining in the index path |
| SHA-1 init | `0x5664b0` | `0x?` | |
| SHA-1 update/final | `0x5665a0` | `0x?` | |
| CryptoPP mode constructor (`StreamTransformationFilter`/AES mode) | `0x16d0b0` | `0x?` | 1758 call sites in image |
| CryptoPP `ProcessString` / `StringSource` put | `0x3b82180` | `0x?` | 1756 call sites in image |
| CryptoPP filter pump | `0x3b86500` | `0x?` | 4 KOM-cluster sites |
| zlib `uncompress` | `0x3b78a10` | `0x?` | 260 call sites in image |
| CRC-32 table/function | `0x3837d0` | `0x?` | used as the v0 stream keystream |
| Adler-32 (inline, mod 0xFFF1) | in `kom_open_read_header` | `0x36c260` | header +0x40 gate, not a call |
| 5-dword per-entry key table | `0x3f69060` (v8/v7/v6/v0 family) | `0x3d0fa20` | 0x14-stride records |
| 5-dword MappedID key table | `0x3f7bd60` | — | V.1.0/9/8 key material |
| index key table (12-byte entries) | `0x3f7b0e0` | `g_kom_key_table` | `[(T%200)+1]` |
| TBL61 (61×48 constant table) | `0x4310800` (`0xb70` bytes) | — | AES-256-CBC-decrypted at run time |
| v9 constant table | `0x4310b70` (`0xc90` bytes) | — | AES-256-CBC-decrypted at run time |
| v0 20-byte stream seed | `0x393f40`-region: `fd e1 08 ec 0d 09 02 dc de 4c 8c 64 16 62 7d e4 97 16 ff dc` | `0x388d72`-region | CRC-32-lookup stream cipher |

---

## 1. KOM entry points (NEW build)

| Entry point | RVA range | Role | Crypto/serializer reach |
|---|---|---|---|
| XML / index parser `kom_parse_table_xml` | `0x371610`–`0x372e3b` | decode 8 version magics, parse Komfiles.xml, build 746-entry table | **none** (pure string/XML; only the XOR magic decoder; no crypto calls) |
| `kom_open` | `0x372e40`–`0x374333` | open/validate header, Adler-32 gate, index-table decrypt dispatch | XOR `0x376ad0`, Blowfish `0x376e40`; helper `0x377050` (file open); parser `0x371610` |
| second opener ("`0x37553c`") = function `0x374530`–`0x37592a` | call site `0x37553c` | alternate open path with same index decrypt dispatch | XOR `0x376ad0`, Blowfish `0x376e40`, parser `0x371610` |
| `kom_read_file_data` | `0x375e50`–`0x376115` | read one entry body (Algorithm 0/2/3/4 handling) | zlib `0x3b78a10` (Algorithm-0 islands) |
| read wrapper | `0x376120` | calls `kom_read_file_data` at `0x376161` | — |
| body consumer | `0x393200`–`0x39461f` | per-entry body transform dispatch after check-sum/mapped-id | SHA-1, Blowfish, CryptoPP AES, CRC-32 stream, zlib |

> The planner's "second opener 0x37553c" is a **call site**, not a function
> start. The containing function begins at `0x374530` (pdata). `0x37553c`
> is its call to the Blowfish index decryptor `0x376e40`.

---

## 2. Index-table decryption sites

### 2.1 `kom_open` `0x372e40` (magic dispatch from the 8 decoded literals)

| Call site | Callee | Branch / algorithm |
|---|---|---|
| `0x372f1b` | `0x377050` | file-open helper (CreateFile-like, `GENERIC_READ`, share 3) — **not** crypto |
| `0x3740f8` | `0x376ad0` | **V.0.4** index cipher: 3 LE dwords of key-entry `[(T%200)+1]` (table `0x3f7b0e0`), u32-block XOR, period 12, XORed tail |
| `0x374258` | `0x376e40` | **V.0.5–V.1.0** index cipher: SHA1(`"%u"` of 3 summed dwords) → Blowfish-ECB, key table `0x3f7b0e0`, `floor(T/8)` blocks, `T%8` tail plaintext, no chaining |
| `0x374262` | (inline) | **V.0.3** plaintext path: writes NUL at buffer[T], parses XML directly — no decryption |
| `0x374295` | `0x371610` | XML parser (re-decodes 8 magics, parses plaintext XML) |

### 2.2 second opener `0x374530`

| Call site | Callee | Branch / algorithm |
|---|---|---|
| `0x374b8c` | `0x376ad0` | V.0.4 XOR-12 index cipher |
| `0x37553c` | `0x376e40` | V.0.5–V.1.0 SHA1→Blowfish index cipher |
| `0x3755ab` | `0x371610` | XML parser |

### 2.3 Blowfish index decryptor `0x376e40` (internals)

| Call site | Callee | Role |
|---|---|---|
| `0x376f96` | `0x5664b0` | SHA-1 init of the `"%u"` decimal key |
| `0x376fa7` | `0x5665a0` | SHA-1 update/final → 20-byte digest |
| `0x376fc1` | `0x55f700` | Blowfish key schedule from the SHA-1 digest |
| `0x376fd6` | `0x5601d0` | Blowfish ECB decrypt loop over `floor(T/8)` blocks |

`0x376ad0` (V.0.4) is a raw slab XOR: it makes **no** crypto/serializer call; its
only inputs are the 12-byte key entry at `0x3f7b0e0[(T%200)+1]` repeated with
period 12 over little-endian u32 blocks plus an XORed tail at ~`0x376d4d`
(fact #1132/#1142).

---

## 3. `kom_read_file_data` `0x375e50`

| Call site | Callee | Role |
|---|---|---|
| `0x376096` | `0x3b78a10` | zlib `uncompress` for the Algorithm-0 plaintext-zlib islands (Algorithm 2/3/4 bodies are returned raw, ±4 slack) |

This is the only crypto/serializer call in the read routine. The call to
`0x375e50` itself is at `0x376161` inside the read wrapper.

---

## 4. Body consumer `0x393200` (version dispatch)

The consumer reads the per-entry version code and dispatches:

| Version | Branch entry | Crypto / serializer calls (site → primitive) | Algorithm |
|---|---|---|---|
| **10** (V.1.0) | `call 0x383fc0 @ 0x393947` | `0x383fc0`: ctor `0x16d0b0 @ 0x384186`, filter `0x3b86500 @ 0x3841e2`; helper `0x383db0` called at `0x384092`: ctor `@0x383e5b`, filter `@0x383ec5` | strips 2×16-byte blocks (RVA `0x383af0`), derives 32-byte AES-256 key from 5-dword table `0x3f7bd60` + AES-CBC-decrypted TBL61 `0x4310800`; CryptoPP **AES-256-CBC** decrypt → zlib inflate. 730/730 data036 bodies validated (fact #1117) |
| **9** | `call 0x384670 @ 0x393966` | `0x384670`: ctor `@0x384778`, filter `@0x3847e0`; helper `0x384460` called at `0x384748`: ctor `@0x38450b`, filter `@0x384575` | CryptoPP AES variant keyed off 5-dword table; helper decrypts the `0xc90`-byte constant table `0x4310b70` |
| **8** | inline `@ 0x393979` | ctor `0x16d0b0 @ 0x3939c3`, ProcessString `0x3b82180 @ 0x3939ec` | CryptoPP AES, 5-dword table `0x3f69060` (`0x3f69064/68` in code) |
| **7** | inline `@ 0x393b05` | ctor `@0x393b5b`, ProcessString `@0x393b87` | CryptoPP AES, 5-dword table |
| **6** | inline `@ 0x393c11` | ctor `@0x393ba1` and `@0x393d14`, ProcessString `@0x393bb7` and `@0x393d81` | CryptoPP AES, 5-dword table |
| **1..5** | inline `@ 0x393e1f` | (none reached) | unreachable for KOM V.1.0 sample (version codes are 0/6/7/8/9/10) |
| **else / default** | `@ 0x393ec8` | SHA-1 init `@0x393ece`, SHA-1 final `@0x393ee1`, BF schedule `0x55f700 @ 0x393efe`, BF ECB `0x5601d0 @ 0x393f19` | SHA1(`"%u"` of summed 5-dword table entry) → **Blowfish-ECB** over `CompressedSize & ~7`, tail left plaintext |
| **0** (MappedID<1) | inline `@ 0x393f23` | CRC-32 `0x3837d0 @ 0x39402e` and `@ 0x394099` | stream cipher keyed by narrowed UTF-16 name + CompressedSize + 20-byte seed `fd e1 08 ec …` |
| **common tail** | `@ 0x39411f` → `0x394165` | zlib `0x3b78a10 @ 0x394165` | inflate final plaintext |

The v10/v9 handler helpers `0x383db0` and `0x384460` are **constant-table
decryptors** (AES-256-CBC with embedded key/IV over `0x4310800` = `0xb70` bytes
and `0x4310b70` = `0xc90` bytes respectively), not per-file ciphers.

**Checks of the candidate vs. the branch map**: every one of the 14 crypto
sites in `0x393200` and its two handlers maps to v6-v10/default/v0 — no site is
left over.

---

## 5. Parallel consumers reaching the same primitives (NOT on the KOM path)

These functions contain identical primitive mixes but are distinct asset
consumers, reached only from generic game code, **not** from `kom_open` /
`kom_read_file_data` / the KOM reader. Listed so the inventory is complete and
so a reader does not mistake them for additional KOM transforms.

| Function | Blowfish | SHA-1 | CryptoPP ctor/ProcessString | zlib | CRC-32 |
|---|---|---|---|---|---|
| `0x399330` | sched `0x399953`, ecb `0x399971` | `0x39991e`/`0x399931` | 5 ctor / 5 PS | `0x399bb0`, `0x39ade1` | `0x399a8e`, `0x399ae5` |
| `0x39f870` | sched `0x39ffc8`, ecb `0x39ffe6` | `0x39ff88`/`0x39ff9b` | 5 ctor / 5 PS | `0x3a0245`, `0x3a2b86` | `0x3a010e`, `0x3a0162` |
| `0x443560` | sched `0x443e6b`, ecb `0x443e86` | `0x443e41`/`0x443e51` | 5 ctor / 5 PS | `0x44417e` | — |
| `0x377580` | — | — | 7 ctor / 7 PS | `0x3781fe` | `0x377f2e`, `0x377fa4`, `0x37804b` |

`0x377580` (adjacent to the KOM cluster but called only from `0x863435`,
`0x873c59`, `0x873d57`) is a generic asset codec. It is **not reachable from
any KOM entry point**, so it does not constitute a KOM producer (see §7).

---

## 6. KOM version-magic literals (8 strings, runtime XOR-decoded)

Both builds materialize the magic strings at run time by XORing a stored
ciphertext byte array with a compiler-emitted per-byte key stream. The key
streams are **sliding windows over one master keystream** (each successive magic
uses the next offset), which is why the per-byte keys shift by one between
magics.

### 6.1 NEW build — 16 decode copies (8 in the parser `0x371610`, 8 in `kom_open` `0x372e40`)

Source ciphertext arrays live in **`x2_sec2_depacked.bin`**; the init writes
(the `MOVDQU`/`MOV dword/word/byte` that copy the ciphertext, then the `MOVZX;
XOR AL,imm` decode) are in sec1. Destinations are **stack locals** (no `.bss`
indirection in the new build).

| Magic | `n` | Parser init-write RVA | `kom_open` init-write RVA | sec2 ciphertext RVA |
|---|---|---|---|---|
| `KOG GC TEAM MASSFILE V.0.3.` | 27 | `0x3716d6` | `0x373038` | `0x4312300` / `0x4312db0` |
| `KOG GC TEAM MASSFILE V.0.4.` | 27 | `0x37188a` | `0x3731f8` | `0x43130a0` / `0x431a360` |
| `KOG GC TEAM MASSFILE V.0.5.` | 27 | `0x371a3e` | `0x3733b5` | `0x4318840` / `0x43140f0` |
| `KOG MASSFILE V.0.6.` | 19 | `0x371bf2` | `0x373579` | `0x43167d0` / `0x43129f0` |
| `KOG MASSFILE V.0.7.` | 19 | `0x371d46` | `0x3736d4` | `0x4314690` / `0x4319cc0` |
| `KOG MASSFILE V.0.8.` | 19 | `0x371e9a` | `0x37382e` | `0x43190d0` / `0x43135b0` |
| `KOG MASSFILE V.0.9.` | 19 | `0x371fee` | `0x373985` | `0x4312890` / `0x431c320` |
| `KOG MASSFILE V.1.0.` | 19 | `0x372136` | `0x373ace` | `0x431cd10` / `0x431b720` |

Full per-byte key lists are in `/app/data/tasks/7/i1138/magics_result.json`
(`keys[]`, with `not` meaning a one's-complement byte). For example V.0.3
(parser copy) uses ciphertext `76 54 e4 73 26 4a 28 8e a7 c1 b4 63 62 7c 43 00`
+ immediates `0d 02 b3 3e 0e 84 32 60 47 03 33` with keys
`3d 1b a3 53 61 09 08 da e2 80 f9 43 2f 3d 10 53 4b 4b not 7b 2e d2 1c 50 69 30 1d`
→ `KOG GC TEAM MASSFILE V.0.3.` (independently re-decoded here from the live
sec2 bytes).

### 6.2 OLD build (`unpacked_x2.exe` 508501ca) — 5 copies, decoded into `.bss`

`kom_open_read_header` at **`0x36c260`** decodes only **V.0.3–V.0.7** (it has no
V.0.8/V.0.9/V.1.0 literal anywhere — fact c-f81b5abf). Each magic is first copied
into a `.bss` magic-static slot, then XOR-decoded from that slot:

| Magic | `.bss` destination | Init write RVA | Ciphertext const | Per-byte XOR keys |
|---|---|---|---|---|
| `KOG GC TEAM MASSFILE V.0.3.` | `0x4561ce0` | `0x36c43e` | `0x4094e40` + imm `2d…f4 61 8f` | `7e b5 10 6e b6 aa 97 e6 68 81 85 01 a7 54 9d 47 6b 89 ba f6 86 fa 64 4a da 52 a1` |
| `KOG GC TEAM MASSFILE V.0.4.` | `0x4561d00` | `0x36c5fd` | `0x409da00` + imm `b0 cf b6 21 6a 8c 7c 91 d2 fc 94` | `6e b6 aa 97 e6 68 81 85 01 a7 54 9d 47 6b 89 ba f6 86 fa 64 4a da 52 a1 fc c8 ba` |
| `KOG GC TEAM MASSFILE V.0.5.` | `0x4561ca8` | `0x36c7b9` | `0x409ae60` + imm `22 03 96 17 81 aa e6 8a 23 3d c2` | `97 e6 68 81 85 01 a7 54 9d 47 6b 89 ba f6 86 fa 64 4a da 52 a1 fc c8 ba 0d 08 ec` |
| `KOG MASSFILE V.0.6.` | `0x4561cc8` | `0x36c96e` | `0x4098ab0` + imm `8f ca e6` | `85 01 a7 54 9d 47 6b 89 ba f6 86 fa 64 4a da 52 a1 fc c8` |
| `KOG MASSFILE V.0.7.` | `0x4561c90` | `0x36cab8` | `0x4099fc0` + imm `23 3f c2` | `9d 47 6b 89 ba f6 86 fa 64 4a da 52 a1 fc c8 ba 0d 08 ec` |

Old-build dispatch after decode: V.0.3 → plaintext; V.0.4 →
`kom_decrypt_table_xor 0x36f490`; V.0.5/V.0.6/V.0.7 → `kom_decrypt_table_blowfish
0x36f800`. Same algorithms, same three-dword key material, as the new build.

The 8 strings are thus **identical between the two builds for V.0.3–V.0.7**;
**V.0.8, V.0.9 and V.1.0 exist only in the new build** (which is why the V.1.0
sample `data036.kom` is rejected by the old client).

---

## 7. Verdict — no undocumented KOM transform remains

* Every KOM entry point's crypto/serializer call resolves to a documented
  index-table branch (V.0.3 plaintext / V.0.4 XOR-12 / V.0.5–V.1.0 SHA1→Blowfish)
  or a documented body branch (v10 AES-256-CBC, v9/v8/v7/v6 CryptoPP, default
  SHA1→Blowfish, v0 CRC-32 stream, common zlib tail).
* The XML parser and `kom_read_file_data` introduce no cipher beyond the
  Algorithm-0 zlib inflate.
* The parallel consumers (`0x399330`, `0x39f870`, `0x443560`, `0x377580`) use the
  same primitives but are not KOM-reachable.
* The old build has no KOM producer; the new build has no producer either
  (facts #1067/#1068: no zlib `deflate`/compressor, no Blowfish encrypt-direction
  data loop, no Komfiles.xml serializer reachable from the KOM reader). The
  "compress-then-encrypt" direction that a repacker must reproduce is therefore
  the inverse of the documented consumer transforms, not a separate hidden
  routine.

Residuals (bounded, not undocumented transforms): the old-build
`P.0.3`/`V.0.3` string naming nuance noted in c-f81b5abf; and the fact that
the new-build magic destinations are stack locals rather than `.bss` (a
mechanism difference, not a cipher difference).
