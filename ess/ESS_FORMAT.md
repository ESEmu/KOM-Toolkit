# ESS container / obfuscation format (Elsword `.ess` string table)

Credits: RETEX by d3vil401

Status: **recovered and byte-exact validated** (goal #1255).
Sample: `data036_extracted_rerun/files/General.ess`
Size: **9,448,520 bytes** (sha256 `ad7b1b9076cb70ad156d54d4da75be324ad957b7a377b34a6f12b12c757122cd`).
Tool: `ess_tool.py` (`info` / `decompile` / `recompile` / `roundtrip`).

---

## 1. Provenance — two independent layers

`General.ess` is an asset carried inside the KOM container `data036.kom`. It is
recovered in two documented stages, and this document specifies the **second**
stage (the ESS-specific layer); the first is the already-reversed KOM
Algorithm-3 body transform (goal #719, `KOM_ALGORITHMS.md`).

| Layer | Owner | Transform | Reference |
|-------|-------|-----------|-----------|
| 1. KOM body | `x2.exe` KOM reader | AES-256-CBC (key from the MappedID 5-dword table) over a zlib stream; two 16-byte blocks stripped; then stock zlib inflate | `kom_tool.py`, `KOM_ALGORITHMS.md` |
| 2. ESS text | Elsword client string loader | UTF-16LE text with XOR-0x10-per-code-unit obfuscation (CR/LF excepted) | **this document / `ess_tool.py`** |

KOM index metadata for the entry (from `kom_meta.json`):

```
name            : General.ess
size            : 9448520          # plaintext after layer 1
compressed_size : 2096656          # stored Algorithm-3 body bytes
checksum        : 353d8da3
algorithm       : 3
mapped_id       : KdW@p3*v
body_offset     : 18518725
alg3.ordinal    : 105
alg3.plain_size : 9448520
alg3.plain_adler32 : 080ded71
```

`raw/General.ess` (2,096,656 B) is the stored Algorithm-3 body; `files/General.ess`
(9,448,520 B) is its inflation — i.e. the ESS file **before** the XOR-0x10 layer
is undone. `ess_tool.py` consumes that 9,448,520-byte file directly.

---

## 2. On-disk layout (field by field)

The whole file is a single UTF-16LE code-unit stream with a leading BOM and a
per-code-unit XOR obfuscation.

| Offset | Size | Field | Encoding | Meaning |
|--------|------|-------|----------|---------|
| `0x00` | 2 | `bom` | bytes | Literal UTF-16LE BOM `FF FE`. **Never obfuscated.** |
| `0x02` | `len-2` | `body` | little-endian `uint16[]` | Array of UTF-16 code units, **each XOR-0x10-obfuscated except CR and LF** (see §3). |
| `0x02`… | … | `records` | decoded text | After de-obfuscation the body decodes (UTF-16LE) to a text table of `id<TAB>text<CRLF>` records (§4). |

There is no other header, no length/count field, no checksum inside the ESS file
itself — record count and extent are implied by the text. The file ends with a
final `CRLF`.

---

## 3. Obfuscation algorithm (key, unit, order)

**Key:** `0x0010`.
**Unit:** one **UTF-16LE code unit** (16-bit), *not* one byte.
**Exceptions:** code units `0x000D` (CR) and `0x000A` (LF) are stored and read
literally (no XOR). The BOM `FF FE` is also stored literally.

Forward (writer / `recompile`), for each code unit `u` at offset ≥ 2:

```
stored = u                 if u in { 0x000D, 0x000A }
stored = u XOR 0x0010      otherwise
```

Reverse (reader / `decompile`) is identical, because XOR-0x10 is an involution:

```
plain = u                  if u in { 0x000D, 0x000A }
plain = u XOR 0x0010       otherwise
```

Order of application when decoding a file:

1. Read the 2-byte BOM and require `FF FE`; reject otherwise.
2. Read the remaining bytes as little-endian `uint16` code units.
3. XOR-0x10 each unit except CR/LF.
4. Decode the resulting units as UTF-16LE to text.
5. Split the text on `CRLF` into records.

Encoding (`recompile`) is the exact inverse: render `id<TAB>text<CRLF>` records →
UTF-16LE units → XOR-0x10 except CR/LF → prepend `FF FE`.

### Important subtlety

Because the key `0x10` only touches **bit 4 of the low byte**, "XOR each code
unit" and "XOR each low byte" coincide *for the low byte*; the high byte is never
changed by 0x10. However the file contains **non-ASCII UTF-16 text** (Korean
syllables, U+2026 `…`, U+2019 `’`, full-width forms up to U+FF5E), whose high
bytes are non-zero (~136,582 code units). A tool that XORs **every raw byte** with
0x10 would corrupt those high bytes (`0xC7 → 0xD7`) and produce mojibake — the XOR
must be applied per **code unit**, i.e. to the little-endian 16-bit value.

### Round-trip / ambiguity caveat

The transform is not strictly injective at the code-unit level: plaintext
`0x001D` would encode to stored `0x000D`, colliding with a literal CR, and
plaintext `0x001A` similarly collides with LF. The format therefore assumes CR/LF
are used **only** as line terminators (verified: this file's decoded text contains
zero U+001A/U+001D, and all 75,719 CR and 75,719 LF code units form CRLF pairs).
Under that assumption the round-trip is byte-exact.

---

## 4. Record table format

The de-obfuscated text is a flat table, one record per line:

```
<id> <TAB> <text> <CR>
<id> <TAB> <text> <LF>
```

| Field | Encoding | Meaning |
|-------|----------|---------|
| `id` | ASCII decimal, no padding | String/error-table identifier. Sequential, unique. |
| separator | `0x09` TAB | Exactly one TAB per record; the text value never contains a TAB. |
| `text` | UTF-16LE text | Localized string (English + Korean). May contain literal `\n` escapes (backslash + `n`) for in-game line breaks; never a real CR/LF. May be empty. |
| terminator | `0x0D 0x0A` CRLF | Record delimiter; the last record also ends with CRLF. |

Observed statistics for `General.ess`:

```
records            : 75,719
id range           : 0 .. 75,718  (sequential, unique, canonical decimal)
text length        : min 0, median 35, max 1,834 chars
TABs per record    : exactly 1 (separator only); 0 tabs occur inside text
control chars      : 75,719 each of TAB, CR, LF — all CR/LF are line terminators
empty-text records : 8  (ids 27, 806, 807, 946, 947, 31933, 35042, 51427)
character set      : ASCII + Korean (Hangul syllables) + punctuation; max U+FF5E, no surrogates
trailing terminator: present
```

Sample records (decoded):

```
0       Elsword
2       Opening BookTable failed.
5       @1 has not been found.
100     Misc
1000    Crafting was successful, you obtained the item.
11052   [@1]아이템을\n\n구매해주셔서 감사합니다.\n\n구매 감사의 뜻으로\n\n망각의 드링크 큐브(7일)을 드립니다.
75718   STR_ID_75718
```

Records `0..~` are real game/error strings; the tail (`STR_ID_<n>`) are untranslated
placeholder ids.

---

## 5. `ess_tool.py`

Single-file Python 3 tool (standard library only). It only reads the file as
bytes; it never executes it.

```
python3 ess_tool.py info      <file.ess>
python3 ess_tool.py decompile <file.ess> <out.json> [--text <out.txt>]
python3 ess_tool.py recompile <in.json> <out.ess>
python3 ess_tool.py roundtrip <file.ess>
```

* `info` — prints size, sha256, encoding, obfuscation, record count, id range.
* `decompile` — de-obfuscates, parses the records, and writes a JSON document:
  ```json
  {
    "format": "ESS",
    "encoding": "UTF-16LE",
    "bom": "FF FE",
    "obfuscation": {"type":"xor","key":16,"unit":"utf16le-code-unit",
                    "excepted_code_units":[13,10],"bom_obfuscated":false},
    "line_terminator": "\r\n",
    "trailing_terminator": true,
    "record_count": 75719,
    "source_sha256": "ad7b1b90...22cd",
    "records": [{"id":"0","text":"Elsword"}, ...]
  }
  ```
  `--text` additionally writes the decoded UTF-8 text for human reading.
* `recompile` — rebuilds the `.ess` bytes from the JSON document.
* `roundtrip` — decompile+recompile in memory and byte-compare against the input.

### Validation evidence (run on the goal sample)

```
$ python3 ess_tool.py info General.ess
size         : 9448520 bytes
sha256       : ad7b1b9076cb70ad156d54d4da75be324ad957b7a377b34a6f12b12c757122cd
encoding     : UTF-16LE (BOM FF FE)
obfuscation  : XOR 0x10 per UTF-16LE code unit, except CR/LF
records      : 75719
id range     : 0..75718 (sequential=True)
line end     : CRLF (trailing_terminator=True)

$ python3 ess_tool.py roundtrip General.ess
input   : General.ess (9448520 bytes, sha256 ad7b1b90...22cd)
rebuilt : 9448520 bytes, sha256 ad7b1b90...22cd
ROUNDTRIP: BYTE-EXACT PASS

$ sha256sum General.ess General.rebuilt.ess
ad7b1b9076cb70ad156d54d4da75be324ad957b7a377b34a6f12b12c757122cd  General.ess
ad7b1b9076cb70ad156d54d4da75be324ad957b7a377b34a6f12b12c757122cd  General.rebuilt.ess
```

`cmp` reports the recompiled file identical to the original: the decompiled JSON
representation is lossless and the recompile is byte-exact.

---

## 6. Independent re-verification (intent #1262)

A second implementation written from scratch (`/app/data/tasks/7/i1262/ess_verify.py`,
report `ess_verify_report.json`) re-read the 9,448,520-byte file and reproduced every
rule above:

* BOM bytes `fffe` (literal), body length even, 4,724,259 code units.
* Stored code units `0x000D` = `0x000A` = 75,719; after de-obfuscation every CR is
  immediately followed by LF and every LF preceded by CR (75,719 CRLF pairs), file
  ends with CRLF.
* 136,582 code units have a non-zero high byte (max U+FF5E = 65374); 0 surrogates,
  0 U+0000, 0 U+001A, 0 U+001D after decoding.
* 75,719 records, each with exactly one TAB, ids `0..75718` sequential/unique,
  8 empty texts, max text 1,834 chars.
* Re-encode (`stored = u` for CR/LF else `u ^ 0x10`) produced a byte-identical
  9,448,520-byte file, sha256 `ad7b1b90…22cd`; `cmp` original vs rebuilt: identical.

Discriminating controls (why the rule is exactly this):

* XORing every **raw byte** would change the 136,582 non-ASCII code units' high
  bytes (mojibake) and yields only 15 stray CR bytes — line structure is lost.
* XORing the CR/LF units too gives 0 CR, 0 LF and 75,719 U+001D / 75,719 U+001A:
  no records at all. CR/LF must be exempt.
* Per-code-unit XOR and low-byte-only XOR are equivalent here because 0x10 only
  touches bit 4 of the low byte; the high byte is never modified either way.

The "recurring u16 control prefixes 0x0020/0x0019" from the triage note are simply
the obfuscated forms of the id-leading digit `0` (0x0030^0x10 = 0x0020) and TAB
(0x0009^0x10 = 0x0019). The file literally begins (stored units):
`0020 0019 0055 007c 0063 0067 007f 0062 0074 000d 000a …` =
`0<TAB>Elsword<CR><LF>1<TAB>Elsword<CR><LF>2<TAB>Opening BookTable failed.<CR><LF>…`
(TAB occurs exactly 75,719 times, once per record).

## 7. Cross-check for an ESS reader in the readable images

* Attached `unpacked_x2.exe` (sha256 `508501ca…`): `re_strings` finds **no** ASCII or
  UTF-16 `.ess` literal, and the only ASCII `General` string (RVA 0x3c56170) has no
  cross-reference (`re_xrefs` → empty). The old build exposes no statically visible
  `.ess` filename or loader string.
* The depacked new-build section `x2_sec2_depacked.bin` **does** carry UTF-16
  asset/config literals: `General.ess` at file offset `0x25bc16` (preceded by
  `CX2Data`) and `Script.ess` at `0x25bcbc` (next to `Gulim.ttc` and the locale codes
  DEV/KR/CN/TH/ES/EN/IT/PL/EU_*). ESS is therefore a named asset family with at
  least `General.ess` and `Script.ess`; nearby literals also include `CX2Game`,
  `KOM_CHECK` and `Software\ElswordINT\US\PatcherOption`.
* No scalar XOR-0x10 decoder loop was found by a byte-pattern scan of
  `x2_sec1_depacked.bin`: `xor eax,0x10` appears 3× (0x1648c4 and 0x1696812 are
  misaligned false hits; 0x3919bb4 is a flag-clearing routine), `xor ecx,0x10` 0×,
  `xor ax,0x10` 0×. The `cmp ax,0xd` / `cmp ax,0xa` sites (e.g. 0x3108b1 / 0x3108a7)
  belong to a UTF-16 CX2 config-text tokenizer, not an ESS deobfuscator. The ESS XOR
  stage is thus not statically visible in the depacked sec1, so it likely lives in
  the still-packed `.themida`/`.boot` region or is vectorized. (Bounded negative:
  string/xref scan plus the sec1 byte-pattern scan above.)

`raw/General.ess` (2,096,656 B, sha256 `6978e532…bbd6`) is the stored KOM
Algorithm-3 body; `files/General.ess` is its inflation (layer 1), before the ESS
XOR layer of this document is undone.

