# KOM container — complete algorithm specification (all magics, index and body)

Credits: RETEX by d3vil401

Consolidated reverse-engineering of every encryption/obfuscation transform
applied to KOG `MASSFILE` (KOM) containers by **x2.exe**, and of the functions
that implement them (goal **#719**, consolidation intent **#1137**).  It
supersedes the scattered per-intent notes and reconciles the two recorded
conflicts about the index-key derivation and the Blowfish flavour.

**Proof status.** Everything below is static analysis: the old client
`unpacked_x2.exe` (sha256 `508501ca…512ee`) was read through the RETEX
`re_*` tools, the depacked new client (`x2_sec1/2/3/4_depacked.bin`,
RVA = **file offset + 0x1000**, RVA base 0x140000000) with capstone through
Bash because `re_*` is bound to the old image.  The Python reference was then
executed **offline on the operator-provided sample `data036.kom` only**
(allowed by the task's operation constraints).  No game binary and no sample
code was executed on a CPU.

---

## 1. Reader order of operations (important for a writer)

```
open(file)
 ├─ 1. parse the 0x48-byte plaintext header                     (no crypto)
 ├─ 2. Adler-32 over the RAW, STILL-ENCRYPTED index region
 │       data[0x48 .. 0x48+T)  ==  u32 header+0x40   ← gate BEFORE decryption
 ├─ 3. select the index cipher from the magic string            (§3, §4)
 ├─ 4. decrypt the index region in place → Komfiles.xml         (§4)
 ├─ 5. libxml2-parse the XML; count == header+0x34; sum(FileTime) == +0x3c
 ├─ 6. per entry: parse MappedID into entry+0x34, stamp entry+0x38 = version code
 └─ 7. per entry read: select the body transform from entry+0x38 / +0x44,
        decrypt the stored blob, then zlib-inflate it                (§6)
```

Consequence for the repacker: the header checksum at +0x40 is computed over
the **stored (encrypted)** index bytes, not the XML, and the gate runs before
any decryption.  It must be recomputed after re-encrypting the index.

## 2. Header (0x48 bytes, plaintext)

| off | size | type | field | data036 | semantics |
|-----|------|------|-------|---------|-----------|
| 0x00 | 0x34 | char[0x34] | magic | `KOG MASSFILE V.1.0.` | NUL-terminated inside the field; compared against the decoded magic set (§3) |
| 0x1c | 0x18 | bytes | reserved | zero | never read; writer stores zeros |
| 0x34 | 4 | u32 LE | file count | 746 | must be non-zero and == number of `<File>` elements |
| 0x38 | 4 | u32 LE | flag | 1 | **not validated** by either build's open path (preserved by the tool) |
| 0x3c | 4 | u32 LE | sum(FileTime) | 0x357c0c4e | sum over entries of `int(FileTime,16)` mod 2^32; consistency gate in the XML parser. FileTime duplicates the blob Adler-32 in 746/746 entries, so this is the sum of stored-blob Adler-32s |
| 0x40 | 4 | u32 LE | adler32(raw index) | 0xc1f40ba6 | zlib-semantics Adler-32 of `data[0x48, 0x48+T)` **before decryption**; mismatch → open error (code 0x8f) |
| 0x44 | 4 | u32 LE | T (index size) | 109443 (0x1ab83) | index plaintext length; body base = 0x48+T; file must be >= 0x48+T |

New-build implementing function: `kom_open` **0x372e40–0x374332**; the
Adler-32 routine is 0x373e05–0x374084 (mod 65521 = 0xfff1, NMAX 5552 =
0x15b0, compare at 0x374084).  Old build: `kom_open_read_header` **0x36c260**.
The XML parser (which stamps entry fields) is **0x371610–0x372e3b** (new) /
`kom_parse_table_xml` **0x36afc0** (old).

## 3. Magic set → version code → index cipher

The new build accepts eight magics; `kom_open` compares the header magic
byte-by-byte against eight runtime XOR-decoded literals (membership test
0x373bdd–0x373d27, second dispatch chain 0x3740a4–0x374262).  The parser
**0x371610** stamps the version code into **entry+0x38** (0x372cea/0x372d68;
`[rsp+0x24]` written at 0x372427/0x372457/0x372487/0x3724bf, `cmove edi,0xa`).

| magic string | version code | index-table cipher | dispatch RVA |
|---|---|---|---|
| `KOG GC TEAM MASSFILE V.0.3.` | 0 | **none** (plaintext XML) | 0x374262 |
| `KOG GC TEAM MASSFILE V.0.4.` | 0 | 12-byte repeating XOR | 0x3740c7 → **0x376ad0** |
| `KOG GC TEAM MASSFILE V.0.5.` | 0 | SHA1('%u')→Blowfish-ECB | 0x374227 → **0x376e40** |
| `KOG MASSFILE V.0.6.` | 6 | SHA1('%u')→Blowfish-ECB | 0x374227 → 0x376e40 |
| `KOG MASSFILE V.0.7.` | 7 | SHA1('%u')→Blowfish-ECB | 0x374227 → 0x376e40 |
| `KOG MASSFILE V.0.8.` | 8 | SHA1('%u')→Blowfish-ECB | 0x3741b7 → 0x376e40 |
| `KOG MASSFILE V.0.9.` | 9 | SHA1('%u')→Blowfish-ECB | 0x3741d9 → 0x376e40 |
| `KOG MASSFILE V.1.0.` | 10 | SHA1('%u')→Blowfish-ECB | 0x3741fb → 0x376e40 |

(The old client's five decoded magics cover only V.0.3/P.0.3, V.0.4 and
V.0.5–V.0.7; it **rejects** V.0.8/V.0.9/V.1.0 at the version gate, which is
why it cannot open data036.kom.)

The key material for *both* table ciphers is one 12-byte entry of
`g_kom_key_table[(T % 200) + 1]`:
* new build **0x3f7b0e0** (201 entries × 12 B, index 0 all-zero, 1-based);
* old build **0x3d29520** (byte-identical table; e.g. old entry 1 at
  0x3d2952c = `85 b0 bf 3f 7c ac 87 b0 44 78 5c 46` → dwords
  {0x3fbfb085, 0xb087ac7c, 0x465c7844}, the same entry in the new table).
Index = `((T % 200) + 1)` computed with the div-by-200 sequence
`0x51eb851f` (imul/shr 6) at 0x3740cb–0x3740e1 (new) and 0x36d0xx (old).

## 4. Index-table ciphers

### 4.1 V.0.3 — plaintext (0x374262)

No decryption.  The reader NUL-terminates the table buffer at `[T]`
(`mov eax,[header+0x44]; mov byte[buf+rax],0` at 0x374265) and calls the XML
parser 0x371610.  A writer stores the XML verbatim in `[0x48, 0x48+T)`.
*(The NUL write is on the reader's table buffer; whether a real V.0.3 file
needs a trailing NUL inside T is not observable without a V.0.3 sample —
marked TODO; the Python codec treats T as the exact XML length, like V.1.0.)*

### 4.2 V.0.4 — 12-byte repeating XOR (0x376ad0)

Called from 0x3740f8 with `RCX=dst, RDX=src, R8D=T, R9=key entry`.

* **Keystream** = the full 12 bytes of `g_kom_key_table[(T%200)+1]`, i.e.
  three little-endian u32 dwords `d0,d1,d2` at entry **+0x0, +0x4, +0x8**.
  Construction: `_Insert_n(&vec, 0, key)` at 0x376b28 inserts `*key` = d0
  (helper 0x140380ce0 copies the dword at `[R13]`, 0x380d69), then explicit
  `push_back [key+4]` (0x376b3e) and `[key+8]` (0x376b6a).
* **Block granularity** = one u32: `out_dword = src_dword ^ vec[i]`, i
  cycling 0,1,2 (`lea rax,[rcx+1]; cmp; cmovl` at 0x376d21–0x376d2e).
  Because the vector is LE dwords, this is exactly a byte-wise
  `out[i] = in[i] ^ key[i % 12]` over **every** byte of the table.
* **Tail** (`T % 4` bytes, 0x376d4d–0x376d58): NOT left plaintext.  The code
  forms the next XORed dword and appends its low `T%4` bytes (string append
  helper 0x14016cab0) — byte `i` still uses keystream byte `i%12`.
* Encryption and decryption are the same operation; NULL src → returns 0.
* Equal-length alternative: the byte-wise XOR above is what the Python
  reference implements (`xor12`).

### 4.3 V.0.5 – V.1.0 — SHA1('%u' of 3 summed key dwords) → Blowfish-ECB (0x376e40)

Called from 0x374258 (and a second opener at 0x37553c) with `RCX=buf,
EDX=T, R8=key entry`; returns bool in `al`.

1. **Key vector**: `_Insert_n(&vec,0,key)` at 0x376e9f inserts `key.dword0`
   (helper 0x140380ce0, `mov ecx,[r13]` at 0x380d69), then 0x376ea4
   `lea r8,[rdi+4]` pushes dword1, 0x376ede `lea r8,[rdi+8]` pushes dword2 →
   vec = `{d0,d1,d2}` = the whole 12-byte entry.
2. **Sum** (32-bit wrap): 0x376f20 `add r9d,[rax]; add rax,4; jne` over the
   three dwords.
3. **Decimal formatting**: `sprintf_s(buf,0x20,"%u",sum)` at 0x376f33; the
   **`"%u"` literal is at RVA 0x40c2a80** (new) / **0x3e55fe0** (old,
   verified bytes `25 75 00`).
4. **SHA-1** of that decimal string: init constants 0x67452301/0xefcdab89/
   0x98badcfe/0x10325476/0xc3d2e1f0, update 0x5664b0, final 0x5665a0 →
   20-byte digest.
5. **Canonical Blowfish key schedule** 0x55f700 (P/S tables 0x3fa2d90 /
   0x3fa2de0; old 0x38f520 / 0x3d2fc20 / 0x3d2fc70) and **ECB decrypt**
   0x5601d0 (old 0x38fff0; block decrypt 0x55fd90 / old 0x38fbb0) over
   only `T & 0xfffffff8` bytes, **in place**.  The last `T % 8` bytes are
   stored **plaintext** and left untouched.
6. Blocks are two big-endian u32 halves (8-byte ECB); no IV, no chaining.

### 4.4 Conflict resolved: the sum is THREE dwords (d0+d1+d2), in both builds

Two competing models were recorded: "two dwords `[entry+4]+[entry+8]`"
(facts #1115/#1107) and "three dwords including dword0" (fact #1132, newest).
Independent re-disassembly for this document settles it for **three**, in
both builds:

* **Old `kom_decrypt_table_blowfish` 0x36f800**:
  `0x36f85a lea rcx,[rsp+0x20]; 0x36f858 xor edx,edx; ... 0x36f85f call 0x3791f0`
  with `R8 = RDI` = the key entry.  The helper 0x3791f0 is the
  single-element vector insert: it stores the dword at `[R8]`
  (`0x379279 mov ecx,dword ptr [r13]` where `r13 = r8`).  So dword0 enters
  the vector.  Only then come `0x36f864 lea r8,[rdi+4]` and
  `0x36f89e lea r8,[rdi+8]`.  The sum loop `0x36f8e0 add r9d,dword[rax];
  add rax,4; cmp rax,rcx; jne` therefore adds **three** dwords, and
  `0x36f8ec lea r8,[0x143e55fe0]` (`"%u"`) feeds `sprintf`.
  (The earlier two-dword reading inspected only the two explicit pushes and
  missed the `_Insert_n` seed.)
* **Old `kom_decrypt_table_xor` 0x36f490**: identical construction —
  `0x36f4e8 call 0x3791f0` with `R8=RBX=R9(key)`, then 0x36f4ed `[rbx+4]`
  and 0x36f521 `[rbx+8]`; the XOR loop at 0x36f582 reads the vector in a
  3-element cycle.  Period is therefore **12 bytes**, not 8.
* **New `0x376e40`**: `0x376e9f call 0x380ce0` (R8=RDI=key, EDX=0), helper
  0x380ce0 stores `[r13]` at 0x380d69, then `0x376ea4 lea r8,[rdi+4]`,
  `0x376ede lea r8,[rdi+8]`, sum at 0x376f20, `"%u"` at 0x40c2a80.
* **Data confirmation (data036.kom)**: T = 0x1ab83 → `(T%200)+1 = 44` →
  entry 44 at old RVA 0x3d29730 (read-back bytes
  `11 6a 02 69 67 1f 42 92 47 82 a7 64`) = `{0x69026a11, 0x92421f67,
  0x64a78247}`.
  * d0+d1+d2 = **1609305023** → SHA1("1609305023") =
    `0be1f1f73a2219426442f9797aeab153ed8bceec` → decrypts the whole
    109443-byte index to `<?xml version="1.0"?><Files><File Name=
    "ARTIFACT_ADD_1.lua" …`, ending `…ID="QjCUWI9*" /></Files>` (3 trailing
    ciphertext bytes are the plaintext tail `es>`).
  * d1+d2 = 4142506414 → SHA1 gives garbage on the same bytes.
  * No two-dword combination of any of the 201 key-table entries equals
    1609305023, so this is a build difference in the key idiom only —
    both analysed builds sum three dwords, and the Python reference
    (`derive_key`) implements that.

### 4.5 Blowfish flavour correction

Earlier notes described the KOM Blowfish as a "non-canonical
alternating-register" variant.  That wording is **wrong** and is corrected
here (fact #1115's proof): the implementation is **canonical Blowfish** —
standard pi-digit P-array/S-boxes, the standard key schedule (P[i] ^= next
4 key bytes big-endian, then the zero-block re-encryption of P and S), and
the standard 16-round Feistel network.  A faithful port of the disassembled
dataflow passes the two standard vectors:

* key `00*8`, plaintext `00*8` → `4EF997456198DD78`
* key `FEDCBA9876543210`, plaintext `0123456789ABCDEF` → `0ACEAB0FC6A0A28D`
  (and the inverse decrypts them).

The only KOM-specific wrappers are: **big-endian** 8-byte block halves, ECB
(no chaining), and encrypting only `floor(T/8)` blocks — the `T % 8`
ragged tail is left plaintext in the file.  The old "non-canonical"
conclusion came from comparing the binary decrypt with a differently
word-ordered textbook encrypt.  The docstrings of `kom_index_decryptor.py`
and `kom_tool.py` were updated accordingly.

## 5. Index plaintext and per-entry records

`Komfiles.xml`, one line, no trailing newline:

```
<?xml version="1.0"?><Files>
  <File Name="…" Size="…" CompressedSize="…" Checksum="…" FileTime="…"
        Algorithm="…" MappedID="…" />   × count
</Files>
```

| attribute | record | notes |
|---|---|---|
| Name | +0x00 (upper-cased wide) | archive-internal path |
| Size | +0x20 | decompressed length |
| CompressedSize | +0x24 | stored blob length; body cursor advance |
| Checksum | +0x2c | Adler-32 of the **stored** blob (746/746 on data036) |
| FileTime | (summed) | string duplicate of Checksum (746/746), not a timestamp |
| Algorithm | +0x30 | 0 = plaintext zlib; 3 = encrypted payload; 2/4 also set flags bit 1 |
| MappedID | +0x34 (client-computed) | see §7 |
| — | +0x38 (not in XML) | **version code** stamped by the parser from the magic (§3) |

Bodies are concatenated with **no alignment** from `0x48+T`; entry *i* at
`0x48+T+sum(prev CompressedSize)`.

### MappedID mechanism and the record ordinal

1. `k = Size % 8`; canonical token `canon[j] = stored[(j-k) mod 8]` (rotate
   the stored 8 characters left by k).
2. Hash the canonical 8 bytes:
   * **old build**: custom 32-bit FNV-1a variant, basis `0x84222325`,
     prime `0x1B3` (`kom_parse_table_xml` 0x36afc0);
   * **new build**: standard **FNV-1a 64-bit**, basis `0xcbf29ce484222325`,
     prime `0x100000001b3` (parser 0x371610, 0x372af4/0x372af8).
3. Probe a hard-coded token pool: old MSVC `unordered_map` with Park–Miller
   minstd reduction (`/0x1F31D`, `%0x1F31D`, `*0x41A7 - q*0xB14`), 298
   records × 16 B at **0x3e5bb88**; new map bucket globals 0x481fb28 (mask
   0x481fb40) over the same 298 records at **0x40c2ac0** (first token
   `8h7K2Wx*`), nodes 0x38 B with string at +0x10 and u32 at +0x30.
4. The u32 value (1-based ordinal 1..300) is stored into `entry+0x34`.  The
   initializer inserts 300 tokens with explicit ids 1..300 (old
   `FUN_140321070`; new giant initializer **0x3276b0–0x36cc9a**, 300 call
   sites to the insert helper 0x37e650).  Token→ordinal pairing equals the
   insertion sequence, not the pool index (verified: data036 token `Mb1-lY!t`
   is pool index 2 but ordinal 73; `IU30AESj` is pool index 169 but ordinal
   221).
5. Validation on data036: 746/746 stored MappedIDs de-rotate into the
   298-token pool; 274 distinct canonical tokens.  A miss leaves
   `entry+0x34 = 0`.

## 6. Body transforms

**Dispatch (new build):** consumer **0x393200–0x39461f** (old equivalent
**0x388190**) tests `entry+0x30` flags bit 1, then the version code from
`entry+0x38`:

| version | handler RVA (new) | transform (all followed by zlib inflate) |
|---|---|---|
| 10 (V.1.0) | **0x383fc0** (+0x383af0, +0x383db0) | AES-256-CBC over a body with two 16-byte blocks stripped; TBL61-derived 32-byte key; zlib 0x3b78a10 |
| 9 (V.0.9) | **0x384670** (+0x384460) | AES-256-CBC, key from 5-dword table 0x3f7bd60 + 67×0x30 table 0x430fb70, IV = first 16 data bytes, CryptoPP one-and-zeros padding |
| 8 (V.0.8) | **0x393979** | AES-256-CBC, const key 0x40b3a58, 32-byte blob 0x40b3aa0+(sum5&0x1F)*0x30 as working key, key=IV=working key |
| 7 (V.0.7) | **0x393b05** | same scheme, const key 0x40b70a0, 256 blobs 0x3f66060, selector sum5&0xFF |
| 6 (V.0.6) | **0x393c11** | AES-256-CBC with the decimal sum5 left-padded with `'9'` to 32 B (key) and to 16 B (IV) |
| 1..5 | 0x393e1f | SHA1('%u' of 5-dword record at 0x3f7e7b0 indexed by the version) → Blowfish-ECB.  **Not reachable from any KOM magic** (V.0.3–V.0.5 map to 0) — documented for completeness |
| 0 (V.0.3–V.0.5) | **0x393f23** | CRC-32-table stream cipher: 20-byte seed `fd e1 08 ec 0d 09 02 dc de 4c 8c 64 16 62 7d e4 97 16 ff dc`, key = narrowed UTF-16 name ++ LE CompressedSize, table 0x3837d0 / init 0x3838f0; `CompressedSize==0` or empty name → no transform |

**Version 10 in detail** (the only body path `data036.kom` can exercise):
`0x383fc0` computes `S =` sum of the five LE dwords of record
`MappedID` at `0x3f7bd60 + ordinal*0x14`; for i=0..31 builds the AES key byte
`K[i]` from `x = i ^ S`, the two-step `*0x45d9f3b` mixing, `x %= S+1`,
fmix32 (`0x85ebca6b`/`0xc2b2ae35`), `row = y%61`, `col = y&31`, then the
byte transform `b = ((TBL61[row][col] ^ 0xa7) - 0x5d) & 0xff`,
`ror8(b,3) ^ 0x4d`, where TBL61 (0x4310800, 61×48 B) is itself AES-256-CBC
decrypted with a fixed key/IV.  0x383af0 computes `off1`/`off2`, strips the
16-byte blocks A at off1 and B at off2, and derives
`IV[i] = A[i] ^ B[i] ^ S-byte[i&3]`; `0x383fc0` then AES-256-CBC decrypts the
stripped body (zlib level-6 stream + random pad to 16 B) and the common tail
calls stock zlib `uncompress` **0x3b78a10** with `Size` as the destination
length.  The custom "T-table" in the key step is the CrypTop/`TBL61` table,
not a proprietary codec.

**Old-build equivalents:** consumer **0x388190** dispatches on
`entry+0x2c` Checksum and `entry+0x34` MappedID:
CheckSum==7 at 0x3888c2 (CryptoPP AES-256-CBC, const key/IV 0x3e56398,
0x30-blob array 0x3d111b0, selector `sum5&0xff`); CheckSum==6 at 0x388a47
('9'-padded decimal key/IV); MappedID<=0 at 0x388d72 (CRC-32 stream cipher,
table 0x45a36e0, keyed by UTF-16 name + CompressedSize); otherwise
`SHA1('%u' of sum5)` → Blowfish-ECB 0x38f520/0x38fff0.  The legacy
MappedID<=0 stream code is also present in the new build at 0x393f23
(old 0x392f40 + 0x1000).  The old client has no V.1.0 handler, and no
writer/producer exists in either image (#1067/#1068).

## 7. Empirical proof (offline, operator-allowed sample only)

All runs are from this consolidation pass; artifacts in
`/app/data/tasks/7/i1137/`.

1. **Index decrypt with the three-dword key** (`kom_index_decryptor.py`):
   `key entry 44 = {0x69026a11, 0x92421f67, 0x64a78247} seed=1609305023
   key=SHA1("1609305023")=0be1f1f7…bceec` → `decrypted index: 109443 bytes
   (3 trailing plaintext bytes)` → 746 `<File>` entries; head
   `<?xml version="1.0"?><Files><File Name="ARTIFACT_ADD_1.lua" …`, tail
   `… /></Files>`.
2. **Full reader gates** (`kom_tool.py verify data036.kom`): magic, coverage,
   G2 adler32(stored index) = 0xc1f40ba6, G3 decrypt+XML, G4 count 746,
   G5 sum(FileTime) = 0x357c0c4e, G6 unique names, G7 blob Adler = Checksum
   746/746, G8 Algorithm=0 inflate 16/16, G9 exact EOF — **ALL PASS**.
3. **Extract + repack** (`kom_tool.py roundtrip data036.kom`):
   `730 Algorithm=3: 730 decrypted+inflated to plaintext via kom_alg3
   (AES-256-CBC + zlib); 0 kept verbatim`, repack re-derives the key
   (`T=0x1ab83 key entry 44 seed=1609305023`), rebuilds all header gates, and
   `BYTE-IDENTICAL ROUND TRIP: repacked sha256 45a15df1…8abb == original`.
   The repacked container passes every gate again.
4. **Algorithm-3 bodies** (fact #1117 / finding #1118): a corrected
   pure-Python AES-256 implementation decrypts and inflates
   **730/730** Algorithm-3 entries to exactly their index `Size` (cribs:
   custom Lua bytecode `1B 4B 4C`, `particle`, Korean `-- ` comments, XML,
   UTF-8/16 BOMs), and re-encrypting an unmodified asset reproduces the
   original body byte-identically.
5. **Index codecs for every magic** (`kom_tool.py synthetic`, added in this
   pass): V.0.3 plaintext, V.0.4 12-byte XOR, and V.0.5/V.0.6/V.0.7/V.0.8/
   V.0.9/V.1.0 Blowfish containers were built with `T % 8 == 3`
   (exercising both the Blowfish plaintext tail and the XOR partial-dword
   tail) and round-tripped through encrypt→decrypt→XML-parse→header/Adler/
   body checks: **8/8 round-trip OK**.  (Structural proof of the codecs;
   no real V.0.3–V.0.9 sample exists to validate against.)

## 8. Coverage and limits

* `data036.kom` is V.1.0 → every entry gets version 10 → only the
  `0x383fc0` body pipeline runs.  Versions 6/7/8/9/0 and the unreachable
  1..5 are documented from the disassembly of both builds but cannot be
  exercised by the sample.
* The old client accepts only V.0.3–V.0.7; the new client accepts all
  eight magics.  The index-key idiom is identical (three dwords) in both.
* No KOM writer/producer exists in either image (#1067/#1068); the
  repacker is derived from the reader's gates and the validated codecs.
* V.0.4 XOR semantics (tail is XORed, not plaintext) and the V.0.3
  plaintext path are proven statically/synthetically; the exact on-disk
  trailing-NUL convention for V.0.3 remains a TODO.
* Every index/body cipher above maps to an identified function; no
  undocumented KOM transform remains in the analysed builds (companion
  inventory: intent #1138's `KOM_CRYPTO_SITES.md`).

## 9. Address index

| algorithm | old build (unpacked_x2.exe, 508501ca) | new build (x2_secN_depacked.bin, RVA) |
|---|---|---|
| header + Adler gate | kom_open_read_header 0x36c260 | kom_open 0x372e40, Adler 0x373e05–0x374084 |
| XML parser / entry stamping | kom_parse_table_xml 0x36afc0 | 0x371610–0x372e3b |
| index cipher V.0.3 (plaintext) | 0x36d1xx dispatch | 0x374262 |
| index cipher V.0.4 (XOR-12) | kom_decrypt_table_xor 0x36f490 | 0x376ad0 (call 0x3740f8) |
| index cipher V.0.5–V.1.0 | kom_decrypt_table_blowfish 0x36f800; schedule 0x38f520; decrypt 0x38fff0 | 0x376e40; schedule 0x55f700; ECB 0x5601d0; block 0x55fd90 |
| key table | 0x3d29520 | 0x3f7b0e0 |
| "%u" format string | 0x3e55fe0 | 0x40c2a80 |
| Blowfish P/S | 0x3d2fc20 / 0x3d2fc70 | 0x3fa2d90 / 0x3fa2de0 |
| SHA-1 | 0x2ee930 / 0x2eea20 (helpers) | 0x5664b0 / 0x5665a0 |
| body consumer | 0x388190 | 0x393200–0x39461f |
| body v10 | — (no V.1.0 handler) | 0x383fc0 / 0x383af0 / 0x383db0; TBL61 0x4310800 |
| body v9 | — | 0x384670 / 0x384460; tables 0x3f7bd60, 0x430fb70 |
| body v8 | — | 0x393979; key 0x40b3a58; blobs 0x40b3aa0 |
| body v7 | CheckSum==7 0x3888c2 | 0x393b05; key 0x40b70a0; blobs 0x3f66060 |
| body v6 | CheckSum==6 0x388a47 | 0x393c11 |
| body v1..5 | — | 0x393e1f; table 0x3f7e7b0 |
| body v0 / legacy stream | 0x388d72 (MappedID<=0), legacy 0x392f40 | 0x393f23; CRC table 0x3837d0 / 0x3838f0 |
| zlib uncompress | 0x1439303a0 | 0x3b78a10 |
| MappedID pool | 0x3e5bb88 (298×16); init 0x321070 | 0x40c2ac0 (298×16); init 0x3276b0 |
| MappedID ordinal table | 0x3d0fa20 (5-dword records) | 0x3f7bd60 (5-dword records) |
