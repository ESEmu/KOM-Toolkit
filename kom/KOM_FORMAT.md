# KOM container format — complete specification (KOG 'MASSFILE', V.1.0)

Credits: RETEX by d3vil401

Consolidated field-by-field reverse-engineering of the proprietary KOM asset
container of the Elsword x2.exe client (goal #718), and the specification the
delivered extractor/repacker `kom_tool.py` implements (goal #720).

Reverse-engineered from **unpacked_x2.exe** (older client, sha256
508501ca…) and **validated end-to-end offline** on the operator-provided
sample **data036.kom** (sha256 45a15df183d2ae32cd8d18d5869c887bda2b4e8c
2c7ac2b02ab1ab94e2908abb, 41,356,584 B): every field below was parsed,
every gate was executed, and the whole container was rebuilt from the
extracted tree **byte-identically** (proof log in §7).

Companion artifacts (all in this directory):
* `kom_tool.py` — extractor/repacker/verifier (this spec, executable);
  reuses `kom_index_decryptor.py` (validated index cryptanalysis, #826).
* `KOM_INDEX_FORMAT.md` — the index cipher cryptanalysis in depth (#826).
* `data036_komfiles.xml` — the decrypted index of the sample (#826).
* `data036_extracted/` — full extraction of the sample (746 entries).
* `data036_repacked.kom` — repacked from the tree, byte-identical.

Client addresses are RVAs in unpacked_x2.exe; KOM file offsets are absolute
from the container start.

## 1. Reader chain (unpacked_x2.exe)

`kom_open` → `kom_open_read_header` **0x36c260** (header + magic + Adler
gate + decrypt dispatch) → `kom_parse_table_xml` **0x36afc0** (libxml2 parse
of the decrypted index, consistency checks, entry records) → per-file reads
at `0x48+T+cum(CompressedSize)`. Index cipher: `kom_decrypt_table_blowfish`
0x36f800 → schedule 0x38f520 → ECB 0x38fff0 (encrypt 0x38f770 / decrypt
0x38fbb0). No writer exists in the old client (read-only client, #847);
the repacker spec below is derived from the reader's gates.

## 2. Header (0x48 bytes, plaintext, file offset 0)

| offset | size | type | field | value on data036 | semantics (client evidence) |
|--------|------|------|-------|------------------|------------------------------|
| 0x00 | 0x34 | char[0x34] | magic | `KOG MASSFILE V.1.0.` | version magic, NUL-terminated inside the field; NUL/zero-padded to 0x34. Known magics: `KOG GC TEAM MASSFILE P.0.3.`/`V.0.3.`–`V.0.5.` (27 chars+NUL), `KOG MASSFILE V.0.6.`/`V.0.7.`/`V.1.0.` (19 chars+NUL). Reader compares five XOR-decoded magics in `kom_open_read_header` (P.0.3→plaintext table, V.0.4→XOR table, V.0.5/0.6/0.7→Blowfish table). `V.1.0.` itself is absent from the old client — its parser lives in the newer x2.exe (#863); the V.1.0 sample nevertheless satisfies the same gate semantics. |
| 0x1c | 0x18 | bytes | reserved | all zero | never read by the old client (c-2780c091); writer must store zeros to stay byte-identical. |
| 0x34 | 4 | u32 LE | count | 746 (0x2ea) | number of `<File>` entries; gate: `count == <File> element count` (`kom_parse_table_xml`), and `count != 0` (`kom_open_read_header`). |
| 0x38 | 4 | u32 LE | unvalidated | 1 | **unvalidated / reserved** (claim c-d3ab4245): neither `kom_open_read_header` nor `kom_parse_table_xml` reads it (the reader uses +0x34/+0x40/+0x44, the parser +0x34/+0x3c/+0x44), so its meaning is not recoverable from this client; the repacker preserves the value (=1 on the sample). |
| 0x3c | 4 | u32 LE | sum(FileTime) | 0x357c0c4e | sum over entries of `int(FileTime attribute, 16)` mod 2^32; gate in `kom_parse_table_xml`. Because FileTime is a string duplicate of Checksum (746/746 on the sample), this is really the mod-2^32 sum of the per-file stored-blob Adler-32s. |
| 0x40 | 4 | u32 LE | adler32(index) | 0xc1f40ba6 | zlib Adler-32 (mod 65521) of the **raw still-encrypted** index region `[0x48, 0x48+T)` computed **before** decryption; gate in `kom_open_read_header` (`'KOM FILE CHECKSUM ERROR'`). |
| 0x44 | 4 | u32 LE | T (table size) | 109443 (0x1ab83) | index plaintext byte length; index region `[0x48, 0x48+T)`; body base = 0x48+T. Gate: `filesize >= 0x48+T`. |

## 3. Index region `[0x48, 0x48+T)` — encrypted `Komfiles.xml`

* Plaintext: one single-line XML document, `T` bytes, **no trailing newline**:

  `<?xml version="1.0"?><Files>` + 746 × `<File … />` + `</Files>`

  Per-entry template, byte-exact (attribute order, single spaces, ` />`):

  `<File Name="{Name}" Size="{Size}" CompressedSize="{CompressedSize}" Checksum="{Checksum}" FileTime="{FileTime}" Algorithm="{Algorithm}" MappedID="{MappedID}" />`

* Cipher (V.1.0 = the Blowfish path of V.0.5–0.7, with a 3-dword key sum):
  KOG **alternating-register Blowfish** (standard pi P/S tables, non-canonical
  finalization `xR_out = a ^ F(b) ^ P[16]`; see `KOM_INDEX_FORMAT.md` §2),
  **ECB**, 8-byte blocks, big-endian halves, over the **first `T & ~7` bytes
  only; the last `T % 8` bytes (3 on data036) are stored **plaintext**.
* Key: `entry = g_kom_key_table[(T % 200) + 1]` (201×12-byte table @
  0x3d29520) → `seed = (d0+d1+d2) & 0xffffffff` → **20-byte key =
  SHA1('%u' % seed)** (big-endian, cycled into the P-array).
  data036: T=0x1ab83 → entry 44 `{0x69026a11, 0x92421f67, 0x64a78247}` →
  seed 1609305023 → key `0be1f1f73a2219426442f9797aeab153ed8bceec`.
* The repacker derives the key from the **re-serialized** T, so any edited
  index length stays self-consistent.

## 4. `<File>` entry attributes (parsed by `kom_parse_table_xml` 0x36afc0)

| attribute | record field | format | semantics (validated on data036) |
|-----------|--------------|--------|----------------------------------|
| Name | +0x00 (uppercased wide) | string | archive-internal path (flat names in data036, no separators; unique 746/746; client lookup is case-insensitive) |
| Size | +0x20 | %d | decompressed byte length; `== len(zlib.inflate(blob))` for 16/16 Algorithm=0 entries |
| CompressedSize | +0x24 | %d | stored blob length; advances the body cursor |
| Checksum | +0x2c | %08x | **Adler-32 of the stored body blob** (746/746: 16 islands + 730 ciphertext blobs); the client stores it but the container-level integrity is enforced at extraction by this tool |
| FileTime | (summed) | %08x | string duplicate of Checksum (746/746) — **not a timestamp**; its mod-2^32 sum is gate u32@0x3c |
| Algorithm | +0x30 | %d | `0` = stored plaintext **zlib stream** (16 entries; inflates to exactly Size); `3` = compress-then-encrypt payload (730 entries; a 16-byte-block cipher of the newer client, still unidentified — #809/#833/#863) |
| MappedID | +0x34 (client-computed) | 8-char string | obfuscated build-time token: de-rotate by `k = Size % 8`, custom FNV-1a variant (basis 0x84222325, prime 0x1B3), Park–Miller probe into the 298-token client pool — **derivation solved in §4.1** (c-ae664479, c-f8467d99, c-588c8c61, c-12aabb5c). The stored string is a canonical pool token rotated right by k; it is **not** derived from Name/Checksum/Size/index/offset. Entry +0x34 is the client's lookup result and is never serialized. |

### 4.1 MappedID derivation (solved — residual unknown #2)

**Client algorithm** (`kom_parse_table_xml` 0x36afc0, claims c-ae664479 /
c-f8467d99 / c-588c8c61 / c-12aabb5c):

1. Copy the `MappedID` attribute verbatim (the *attribute name* test is
   `_stricmp`, but the value is not case-folded).
2. `k = Size % 8` (decompiled as `Size & 0x80000007` with negative
   normalization). Build the **canonical** token
   `canon[j] = stored[(j-k) mod 8]` — a rotate-left by k of the stored
   8 characters.
3. Hash the canonical 8 bytes with a **custom FNV-1a variant**:
   `h = 0x84222325; for b in canon: h = ((h ^ b) * 0x1B3) mod 2^32`.
4. Reduce and probe: with `x = h & 0x7FFFFFFF`, `q = x / 0x1F31D`,
   `r = x % 0x1F31D`, `i = (r*0x41A7 - q*0xB14) mod 0x7FFFFFFF`
   (Park–Miller minstd step), bucket = `i & 7` into the MSVC
   `std::unordered_map<std::string,uint32>` at **0x4559570** (bucket array
   0x4559588, sentinel 0x4559578, mask 7). Nodes keep the key string at
   +0x10 and the u32 value at +0x30.
5. On a memcmp hit, node+0x30 is stored into entry record **+0x34**; on a
   miss +0x34 stays 0. Entry +0x38 receives the version code (6 for the
   V.0.6 magic, 7 for V.0.7, else 0).

**Token pool.** The map's key set is the hard-coded table
`g_mappedid_token_pool` at **0x3e5bb88..0x3e5ce28** (claim c-f8467d99):
298 records of 16 bytes, each = 8 characters from the fixed 41-symbol
alphabet `!*+-0123456789@ACEGIKMOQSUWY^bdfhjlnprtvx` followed by 8 zero
bytes. It is filled at static init by `FUN_140321070` (one insertion block
per token, payloads 1, 4, … 300 — a 1-based ordinal). Two further 8-char
alphabet strings (`!MG!3Orn`, `t7p9*xj4`) sit after the UTF-16 `MOVE_TITLE`
string, outside the aligned array, and are not used by the sample.

**Validation on data036.kom (746 entries).** De-rotating every stored
MappedID with `k = Size % 8` produces 746/746 strings over the 41-symbol
alphabet and **all 746 are members of the 298-entry pool** (274 distinct
canonical tokens, 24 pool entries unused, largest group 7 entries). The
direction is uniquely confirmed: without de-rotation only 83/746 are pool
members, and the opposite rotation gives 189/746. The 101 extra stored-string
copies form **94 exact-duplicate groups**, and all 94 share the same
`Size % 8` — i.e. fact #869's "94 duplicates" are rotation collisions of one
canonical token, not distinct ids.

**Not metadata-derived (claim c-12aabb5c).** Hashing Name (and case variants),
Checksum, Size, CompressedSize, cumulative body offset or entry index with
FNV-1a-32, the client variant, djb2, sdbm, crc32 and adler32, then reducing
mod 298, reproduces the observed pool position in at most 5 of 746 entries.
The MappedID is therefore an opaque build-time per-asset-group token chosen
from the client's pool, not a function of the entry's metadata.

**Repacker rule.** The XML stores `stored[j] = canon[j+k]` with
`k = Size % 8` (rotate-right of the canonical token), and the canonical token
must be one the client knows. `kom_tool.py` preserves the MappedID string
verbatim together with the Size it was written with; a *new* asset must reuse
an existing canonical token (otherwise the client resolves +0x34 = 0). The u32
id itself is never serialized.

Per-entry body **offsets are not stored anywhere**: entry *i*'s blob sits at
`0x48 + T + sum(CompressedSize of entries 0..i-1)`, `CompressedSize` long.
Proven on data036 by 746/746 Adler-32 matches (§7).

## 5. Body region `[0x48+T, EOF)`

All 746 blobs concatenated **in index order with no alignment/padding**.
Gate: `0x48 + T + sum(CompressedSize) == filesize` exactly (checked by
`kom_open_read_header` via the parser's returned end offset; 'too small size'
otherwise). On data036: body base 0x1abcb, body end 0x2770d28 == EOF.

* Algorithm=0 (16/746): raw **zlib streams** (`78 9c`), deflate level 6 —
  Python `zlib.compress(asset, 6)` reproduces all 16 stored streams
  **byte-exactly** (16/16), so full-asset repacking is byte-identical.
* Algorithm=3 (730/746): opaque 16-byte-multiple blobs (newer-client body
  cipher, #833). Extractor/repacker keep them **verbatim**; the container
  remains structurally fully valid with them in place.

## 6. Reader gates (the acceptance list any repacked KOM must pass)

From `kom_open_read_header`/`kom_parse_table_xml` (c-2780c091), in order:
1. `filesize >= 0x48` ('too small size')
2. header read of 0x48 bytes
3. magic equals one of the version strings ('not kom version invalid')
4. `count@0x34 != 0` and `filesize >= 0x48 + T@0x44`
5. read T bytes at 0x48
6. `adler32(stored index) == u32@0x40` ('kom file checksum error')
7. decrypt index by version ('kom header decrypt failed')
8. NUL-terminate at [T], libxml2 parse
9. `<File> count == u32@0x34` and `sum(FileTime,16) == u32@0x3c` ('kom file header inconsistency')
10. `0x48 + T + sum(CompressedSize) == filesize` exactly — no trailing slack

`kom_tool.py verify` runs all ten plus per-blob Adler-32 and Algorithm=0
inflate checks. Field usage is exhaustive on the old client side: the reader
reads only +0x34, +0x40 and +0x44, the parser +0x34, +0x3c and +0x44, so
header bytes 0x1c..0x33 (zeros) and +0x38 (1) are never read or validated.

## 7. Round-trip proof (data036.kom, executed 2026-12-04)

```
python3 kom_tool.py verify   data036.kom            → all 10 gates PASS
python3 kom_tool.py extract  data036.kom -o data036_extracted
    per-blob adler32==Checksum: 746/746
    16 Algorithm=0 -> assets (zlib level 6 reproduces 16/16 blobs byte-exact)
    730 Algorithm=3 -> files/ verbatim (opaque)
python3 kom_tool.py repack   data036_extracted -o data036_repacked.kom --bodies assets
    index XML re-serialization byte-exact (109443 B == original)
    re-encrypted index == original stored ciphertext (adler 0xc1f40ba6)
    header gates rebuilt from scratch == original header
    → sha256 45a15df183d2ae32cd8d18d5869c887bda2b4e8c2c7ac2b02ab1ab94e2908abb
      == original  (cmp: BYTE-IDENTICAL)
python3 kom_tool.py repack … --bodies stored            → same sha256 (byte-identical)
python3 kom_tool.py roundtrip data036.kom               → same sha256 (one command)
```

Modified-content round trip (repacker generality, not a byte-copier):
editing `files/GameHelper.ini` (4406 → 4445 B) and repacking updates
Size 4406→4445, CompressedSize 1965→1999, Checksum/FileTime
68cac601→79ffddc8, gate u32@0x3c 0x357c0c4e→0x46b12415, adler@0x40
0xc1f40ba6→0xb09b0fb5; the container passes all ten gates and re-extracts
the edited asset byte-exactly (745 other entries unchanged).

## 8. Residual unknowns (kept verbatim by the tool; round-trip unaffected)

1. **u32@0x38** (=1 on the sample): **unvalidated** — never read by either
   `kom_open_read_header` or `kom_parse_table_xml` (claim c-d3ab4245), so its
   meaning cannot be recovered from this client. Repacker preserves it.
2. **MappedID**: **solved** in §4.1 — stored token de-rotated by `Size % 8`,
   custom FNV-1a-variant hashed and probed into the hard-coded 298-token pool;
   metadata derivation ruled out (<=5/746 for every tested hash). Residual
   scope only for *brand-new* assets (reuse a known canonical token); round-
   trips and renames of existing entries are safe.
3. **Algorithm=3 body cipher** (730/746 of the sample): a 16-byte-block
   cipher in the newer client (#833 exhausted the old client's key space;
   #863 hunts it in the recovered newer-client engine). Until then those
   bodies are opaque bytes moved verbatim.
4. The **V.1.0 magic + parser in the newer x2.exe** (the old client caps at
   V.0.7): the V.1.0 gate list above is the V.0.5–0.7 gate semantics, all of
   which the V.1.0 sample demonstrably satisfies; a V.1.0-specific extra
   check cannot be excluded until #863 lands.

## 9. Extraction-tree / repacker interface (`kom_tool.py`)

```
Komfiles.xml     exact decrypted index bytes   (byte-identity reference)
kom_meta.json    header + entries + verification record
files/<Name>     Algorithm=0 → decompressed asset; Algorithm=3 → stored blob
raw/<Name>       original stored blob for the 16 Algorithm=0 entries
```
`repack` re-serializes the index from the (possibly edited) entries,
re-encrypts with the key derived from the new T, rebuilds all header gates,
concatenates bodies in index order and re-verifies its own output with the
full gate list. `--bodies stored` uses `raw/`; `--bodies assets` re-creates
Algorithm=0 bodies from the assets (level from kom_meta.json; 6 here).
```
