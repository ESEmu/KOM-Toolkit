> **Corrections (intent #1137, consolidated in `KOM_ALGORITHMS.md`):**
> (1) the index-key sum is **three** key-entry dwords `d0+d1+d2` — the
> `_Insert_n(&vec,0,key)` call at 0x36f85f inserts dword0 before the two
> explicit pushes (§4.4 there; data036 needs SHA1("1609305023"));
> (2) the KOM Blowfish is **canonical standard Blowfish**, not an
> "alternating-register" flavour — a faithful port passes the standard test
> vectors (§4.5); (3) the V.0.4 XOR keystream is 12 bytes (3 dwords) and the
> `T%4` tail is XORed as well, never left plaintext.

# KOM container — index format & encryption (validated on data036.kom)

Credits: RETEX by d3vil401

Reverse-engineered from `unpacked_x2.exe` (older client build) and validated
end-to-end offline on the operator-provided sample `data036.kom`
(sha256 45a15df1…8abb, 41,356,584 B, KOG 'MASSFILE V.1.0.').
Artifacts: `data036_komfiles.xml` (decrypted index), `kom_index_decryptor.py`
(validated decryptor). All client addresses are RVAs in unpacked_x2.exe.

## 1. Header (0x48 bytes, plaintext)

| offset | type | value (data036) | semantics (client evidence) |
|--------|------|-----------------|------------------------------|
| 0x00 | char[0x34] | `KOG MASSFILE V.1.0.` | magic, NUL-padded; client compares 5 decoded magics in `kom_open_read_header` 0x36c260 (V.0.3→plaintext, V.0.4→12-byte XOR, V.0.5/0.6/0.7→Blowfish paths) |
| 0x34 | u32 | 746 | file count; checked == number of `<File>` elements (`kom_parse_table_xml` 0x36afc0) |
| 0x38 | u32 | 1 | flag; not read by the old client's open path |
| 0x3c | u32 | 0x357c0c4e | **sum of all FileTime attributes** (hex-parsed, mod 2^32); client consistency check (`kom_parse_table_xml`: `iVar21 == param_2[0xf]`) |
| 0x40 | u32 | 0xc1f40ba6 | **adler32 of the RAW ENCRYPTED index region** `data[0x48 : 0x48+u32@0x44]`, computed *before* decryption (`kom_open_read_header`, zlib-semantics Adler: 16-byte inner sums, mod 65521 every 5552 B, `(s2<<16)|s1`) — verified offline: 0xc1f40ba6 PASS |
| 0x44 | u32 | 0x1ab83 | index length L; index region = `[0x48, 0x48+L)`, **body starts at 0x48+L** (size check `file_size < L+0x48` → error in `kom_open_read_header`) |

## 2. Index cipher (encrypt side of the reader: 0x36f800 → 0x38f520 → 0x38fff0)

* Blowfish, **standard pi-digit P-array/S-boxes** (0x3d2fc20 / 0x3d2fc70),
  but a **non-canonical "alternating-register" round dataflow**
  (encrypt 0x38f770, decrypt 0x38fbb0, schedule 0x38f520): rounds run
  `a ^= F(b) ^ P[i]; b ^= F(a) ^ P[i+1]` without swaps and the finalization is
  `xR_out = a ^ F(b) ^ P[16]`. Stock crypto libraries do NOT match this flavor.
* **ECB**, 8-byte blocks, big-endian halves, `len & 0xfffffff8`:
  only `floor(L/8)` blocks are encrypted — the last `L % 8` bytes
  (3 for data036) are stored **plaintext** in the file.
* **Key derivation (V.1.0):**
  `entry = g_kom_key_table[(L % 200) + 1]` (201×12-byte table @0x3d29520,
  entry 0 zero, 1-based) → `seed = (d0+d1+d2) & 0xffffffff` →
  `key = SHA1('%u' % seed)` (20-byte digest, big-endian key cycling into P).
  * data036: L=0x1ab83 → entry 44 = `{0x69026a11, 0x92421f67, 0x64a78247}`,
    seed **0x5FEC0BBF (1609305023)**, key
    `0be1f1f73a2219426442f9797aeab153ed8bceec`.
  * **V.1.0 sums all three dwords** — the older client's V.0.5-0.7 path sums
    only `dword[1]+dword[2]` (0x36f800), which provably fails for V.1.0
    (1 of 14 key/flavor combinations tested yields XML).

## 3. Index plaintext: `Komfiles.xml`

`<?xml version="1.0"?><Files><File … />…</Files>`; the client parses it with
libxml2 (`xmlCreateMemoryParserCtxt` on the NUL-terminated buffer, the parser
context *named* "Komfiles.xml", string @0x3e5cea8). Per-`<File>` attributes
(all consumed by `kom_parse_table_xml`, stored into 0x40-byte records):

| attribute | record field | notes (quantified on data036) |
|-----------|--------------|-------------------------------|
| Name | +0x00 (uppercased wide string) | archive-internal path |
| Size | +0x20 | **== decompressed length for all 16/16 checkable (Algorithm=0) files** |
| CompressedSize | +0x24 | stored size in the body; body cursor advances by it; `0x48+L+sum(CompressedSize) == file size` (client-checked, exact for data036) |
| Checksum | +0x2c | **adler32 of the STORED body blob** (verified 746/746 on data036, both Algorithm=0 and =3) |
| FileTime | (also summed globally) | string duplicate of Checksum in 746/746 entries (not a timestamp); `sum == u32@0x3c` (client check, passes) — so @0x3c is the sum of per-file stored-blob adler32s |
| Algorithm | +0x30 | **0 = stored plaintext zlib (16 entries = exactly the 16 i724 islands), 3 = encrypted payload (730 entries)** |
| MappedID | +0x34 | obfuscated id string → FNV-1a-variant hash (offset basis **0x84222325**, prime 0x1b3, `&0x7fffffff`, `/0x1f31d`, `%0x1f31d` two-part index) into an internal name→id table |

## 4. Body layout

Files are concatenated with **no alignment** starting at `0x48+L`
(= 0x1abcb for data036): entry *i* occupies
`data[0x48+L+cum(CompressedSize) : +CompressedSize]`.
The 16 `Algorithm="0"` files are raw zlib streams (verified byte-exact
against the i724 island decompressions); the 730 `Algorithm="3"` files are
the encrypted bulk (body transform under intent #809).

## 5. Reconciliation of i724's "fixed-144-byte record" observation

The index is NOT a fixed-record table. `<File>` serializations vary
127–158 B (mode 144/145). i724's 549 ciphertext positions where an 8-byte
block equals the block 144 B later are the ECB image of adjacent XML
entries sharing identical 8-byte boilerplate fragments (`" FileTime="`,
`orithm="`, `" Size="`) at that phase — a byproduct of length clustering at
144, not a record stride. Likewise the "22 byte-exact 144-periodic template
entries" are dense runs of such adjacent-entry fragment coincidences.

## 6. Repacker-side constraints (for goal #720)

1. Serialize `Komfiles.xml` (any attribute order the client accepts; keep
   `Checksum="…"` == `FileTime="…"` hex and the 7-decimal-digit Algorithm).
2. Compute `L` = XML byte length; encrypt `floor(L/8)*8` bytes with the
   alternating-register Blowfish-ECB, key = SHA1('%u' % (d0+d1+d2)) of
   `g_kom_key_table[(L%200)+1]`; append the last `L%8` bytes plaintext.
3. Header: magic, count == `<File>` count, flag, `@0x3c = sum(FileTime)`,
   `@0x40 = adler32(encrypted index region)`, `@0x44 = L`.
4. Concatenate file bodies at `0x48+L` (no padding), each
   `CompressedSize` long; `Algorithm=0` bodies = zlib streams,
   `Algorithm=3` = the game's per-file body transform.
5. Client-side invariants that must hold: `0x48+L+sum(CompressedSize) == EOF`,
   `sum(FileTime) == @0x3c`, entry count == `@0x34`, adler == `@0x40`.
