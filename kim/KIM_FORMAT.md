# KIM container format (`item.kim`, Elsword / KOG x2.exe)

Credits: RETEX by d3vil401

Status: **recovered and validated byte-exactly** on the real asset
`data036_extracted_rerun/files/item.kim` extracted from the operator sample
`data036.kom` (KOM entry `item.kim`, Algorithm 3 body).

* file size: **126,390,992 B** (`0x78892D0`)
* sha256: `ddc916fcb11beaab1887d9f5459375a93fc9795612d3529adfeae90507040c5e`
* tool: `kim_tool.py` (stdlib only) — `info` / `decompile` / `recompile` / `verify`
* round-trip: decompile → recompile reproduces the file **byte-identically**
  (`cmp` identical, same sha256).

All integers are little-endian.

---

## 1. Container layout

```
offset        size                     field
0x00          4                        magic  "KIM "  (bytes 4B 49 4D 20)
0x04          u32                      version = 0x00001201
0x08          u32                      count_a = 196,355
0x0C          u32                      count_b = 12,168
0x10          count_a * 4              keys_a   : ascending u32 keys
+0x0BFC1C     count_a * 0xE8           records_a: fixed 232-byte records
+0x02C316D4   count_b * 4              keys_b   : ascending u32 keys
+0x02C3D4F4   count_b * 0x20           values_b : fixed 32-byte values
+0x02C9C5F4   to EOF                   pool     : shared heap (79,613,148 B, 63.0 %)
```

Offsets are derived (not stored):

```
keys_a    = 0x10
records_a = keys_a    + count_a*4
keys_b    = records_a + count_a*0xE8
values_b  = keys_b    + count_b*4
pool      = values_b  + count_b*0x20
total     = 0x10 + count_a*(4 + 0xE8) + count_b*(4 + 0x20)
```

For `item.kim`:

| section   | file offset | element | count   | bytes      |
|-----------|-------------|---------|---------|------------|
| keys_a    | `0x00000010`| u32     | 196,355 | 785,420    |
| records_a | `0x000BFC1C`| 0xE8    | 196,355 | 45,554,360 |
| keys_b    | `0x02C316D4`| u32     | 12,168  | 48,672     |
| values_b  | `0x02C3D4F4`| 0x20    | 12,168  | 389,376    |
| pool      | `0x02C9C5F4`| bytes   | —       | 79,613,148 |

Structural invariants verified over **all** rows (independent checker `check_kim.py`):

* `keys_a` strictly ascending: True — first 1, last 2,108,010,562 (`0x7DA5B042`)
* `keys_b` strictly ascending: True — first 10, last 250,000,821
* `records_a[i] field0 == keys_a[i]` for 196,355/196,355 rows
* `values_b[i] field0 == keys_b[i]` for 12,168/12,168 rows
* pool starts on a valid string record: `len=32`, `"Mesh_ElSword_Basic_Hair_Sorted.x"`, u16 NUL terminator

### Client-side load/save code (newest depacked build)

Analyzed in `x2_sec1_depacked.bin` (depacked section image of the newest
`x2.exe`; **RVA = file offset + 0x1000** — a raw section dump, read statically
only, cache not executed):

* **Reader `KIM::load` at RVA 0x16D0730** (file 0x16CF730)
  takes `rcx` = output object, `rdx` = buffer, `r8d` = size:
  - `size >= 0x10` (`cmp rsi,0x10; jb fail`)
  - `*(u32*)buf == 0x204D494B` = `"KIM "` (`cmp eax,0x204D494B`)
  - `*(u32*)(buf+4) == 0x1201` (`shr rax,32; cmp eax,0x1201`)
  - `count_a = *(u32*)(buf+8)`, requires `size >= 0x10 + count_a*0xEC`
    (`imul ecx,eax,0xEC; add ecx,0x10; cmp r8d,ecx; jl fail`)
  - on success copies the whole buffer into a byte vector at `[obj+0x30]`
    (`0x323790` assign) and stores its data pointer in global **RVA 0x470A428**;
    returns 1. On any failure returns 0.
  - `0xEC = 4 + 0xE8` is exactly one serialized table-A entry (its u32 key plus
    its 0xE8-byte value). Note the loader size gate uses only `count_a`;
    `count_b` is consumed by the later table parser.
* **Writer `KIM::save` at RVA 0x17150B6** writes the 16-byte header
  `{magic 0x204D494B, version 0x1201, count_a, count_b}` (`0x17150B2-0x17150C6`),
  first resizes to `0x10 + count_a*0xEC + count_b*0x24`
  (`imul ecx,ebp,0xEC`, `lea eax,[r14*8+4]; add eax,r14d; lea edx,[rcx+rax*4]`)
  and then serializes map A as: all u32 keys in ascending in-order, then all
  0xE8-byte records (`0x1715100` key loop, `0x1715190` 0xE8-byte value loop),
  followed by map B: all u32 keys, then all 0x20-byte values
  (`0x1715238` key loop, `0x17152E1` 0x20-byte value loop). This matches the
  on-disk order (keys before values for both tables).

Negative check: the attached older build `unpacked_x2.exe`
(sha256 `508501ca…`) has **no decompiler-defined `"KIM "` string**, and the code
at RVA 0x16D0730 there is unrelated (string/alloc code), so the KIM asset path
is confirmed only in the newest depacked image. The KOM layer already performed
its per-entry decrypt + zlib inflate before this reader runs: **the KIM body is
plaintext and has no checksum and no compression of its own.**

---

## 2. Table A — `records_a` (item / visual prototype table)

232 bytes = **58 u32 columns**. Column 0 repeats the key; the key array gives
the ascending index, records share its order.

| col | off  | name (inferred) | observed (all 196,355 rows) |
|----:|------|-----------------|------------------------------|
| 0  | 0x00 | key                 | ascending u32 id, == keys_a[i] (1 … 0x7DA5B042) |
| 1  | 0x04 | type_flags          | 443 distinct packed values, e.g. `0x20403100` armour piece, `0x20403200` weapon, `0x20402100` class hair; never a pool pointer |
| 2  | 0x08 | size_class          | small multiples of 4 (8/16/24/56/112/272) |
| 3  | 0x0C | field_0c            | small int 0..0x190 (147,098 zero) |
| 4  | 0x10 | field_10            | int; 100/300/500/1000 seen |
| 5  | 0x14 | field_14_float      | float 0.1..0.9 |
| 6  | 0x18 | reserved_18         | always 0 |
| 7  | 0x1C | field_1c            | int (134400/1000/40320/23040 seen) |
| 8  | 0x20 | field_20            | int |
| 9  | 0x24 | field_24            | often a pool string ptr (mesh name) |
| 10 | 0x28 | field_28_float      | float 5.0/30.0/50.0/55.0/21.0 |
| 11 | 0x2C | field_2c_float      | float |
| 12 | 0x30 | field_30_id         | large numeric id/timestamp |
| 13 | 0x34 | field_34_id         | numeric id |
| 14 | 0x38 | name                | pool string — 196,326/196,355 e.g. `"Elsword's basic hair."` |
| 15 | 0x3C | description         | pool string — 149,163 e.g. `"This is Elsword's basic hair."` |
| 16 | 0x40 | notice              | pool string — 23,404 |
| 17 | 0x44 | dummy_bone          | pool string — 39,193 (`Dummy1_Rhand`, `Dummy2_Lhand`, …) |
| 18 | 0x48 | bone                | pool string — 5,865 (`Bip01_*`) |
| 19 | 0x4C | bone_head           | pool string — 32 (`Bip01_Head`) |
| 20..24 | 0x50..0x60 | reserved_50..reserved_60 | always 0 |
| 25 | 0x64 | start_time          | pool string — 2,892 date/event (`"2018-03-01 10:00"`) |
| 26 | 0x68 | end_time            | pool string — 15 |
| 27 | 0x6C | mesh_x              | pool string — 144,917 (`Mesh_*_Sorted.x`) |
| 28 | 0x70 | mesh_x_b            | pool string — 10,245 (`*_B.X`) |
| 29 | 0x74 | mesh_x_c            | pool string — 1,081 |
| 30 | 0x78 | mesh_x_d            | pool string — 1,027 |
| 31..34 | 0x7C..0x88 | reserved_7c..reserved_88 | always 0 |
| 35 | 0x8C | mesh_xet            | pool string — 72,247 (`Mesh_*.XET`) |
| 36 | 0x90 | face_xet            | pool string — 289 |
| 37 | 0x94 | reserved_94         | always 0 |
| 38 | 0x98 | shop_texture        | pool string — 195,261 (`*_Shop.dds`) |
| 39 | 0x9C | drop_model          | pool string — 195,779 (`DropItemPouch`, `DropItem*`) |
| 40 | 0xA0 | reserved_a0         | always 0 |
| 41..49 | 0xA4..0xC4 | blob_a4..blob_c4 | pool pointers to binary blobs (float blocks / structs), e.g. col41 128,697 refs, col44 110,378, col49 9,232; blob at 0x2C9E910 = float tuple 0,90.0,74.0,0,0,0,0,147.0,121.0 |
| 50 | 0xC8 | field_c8            | price-like `(n<<16)|0x2710` e.g. 0x3C2710 |
| 51 | 0xCC | field_cc            | byte values 60..100 |
| 52 | 0xD0 | union_d0            | pool ptr (e.g. `HQ_Shop_*.dds`, Japanese text) or packed numeric/color |
| 53 | 0xD4 | field_d4            | flag word (0x200/0xB00/0x800/0x900 …) |
| 54 | 0xD8 | union_d8            | pool ptr or small int 1..4 |
| 55 | 0xDC | field_dc            | flag word |
| 56 | 0xE0 | field_e0_flag       | 0/1 |
| 57 | 0xE4 | field_e4            | `0xFFFFFFFF` (-1) sentinel on all 196,355 rows |

Column names beyond the string columns are **inferred from value distributions
and the strings they point at** — the client's C++ struct definition was not
recovered. Any consumer must treat columns 1..13, 20..57 as opaque u32 when the
exact meaning is not needed (the tool does).

## 3. Table B — `values_b` (item-set table)

32 bytes = **8 u32 columns**, key array `keys_b` ascending.

| col | off  | name (inferred) | observed (all 12,168 entries) |
|----:|------|-----------------|------------------------------|
| 0 | 0x00 | key                 | == keys_b[i], ascending |
| 1 | 0x04 | member_count_hint   | 0..0x3C |
| 2 | 0x08 | set_name            | pool string — 11,611 (`"Red Giant Set"`, `"Bandit Set"`, Korean set names) |
| 3 | 0x0C | member_items        | pool blob `[u32 count][count × u32 item ids]` — 10,793 refs |
| 4 | 0x10 | member_slots        | pool blob of small (slot,id) structures — 12,162 refs |
| 5 | 0x14 | field_14            | rarely 1..n |
| 6 | 0x18 | field_18            | 0/1 |
| 7 | 0x1C | field_1c            | rarely a pool ptr |

Cross-reference check: 292/292 member ids of the first 64 sets exist as keys
in table A (`verify` subcommand), proving table B indexes table A.

`member_items` blob example: count 5 → ids `0x1ADB0, 0x1ADB5, 0x1ADBA, 0x1ADBF, 0x1ADC4`.

## 4. Pool (shared heap)

* Addressed by **absolute file offsets** stored in table-A fields and table-B
  values (not section-relative).
* A string entry: `u16 length` in **UTF-16 code units**, then `length`
  UTF-16LE characters, then a `u16 NUL` (`00 00`) terminator.
  Verified on the first entry: pool `0x02C9C5F4`, `len=32`,
  `"Mesh_ElSword_Basic_Hair_Sorted.x"`, terminator `0000`.
* Binary blobs (float blocks, u32 id arrays, inline-string structs, colour
  tuples) are interleaved with strings; no tag distinguishes them, a consumer
  must know the field semantics or probe for a valid string record.
* Totals over all referenced offsets (A cols 1..57, B cols 1..7):
  **862,633 distinct referenced pool offsets**, of which **617,058 (71.5 %)**
  parse as valid length-prefixed UTF-16 strings (the rest are binary blobs or
  references into the interior of longer strings/blobs).
* The pool is preserved **verbatim** by the tool; decompile writes it to
  `pool.bin`, recompile appends it unchanged.

## 5. Integrity

* No checksum, CRC, Adler-32 or length table inside the KIM file.
* No compression or encryption: the KOM container already decrypted
  (AES-256-CBC) and zlib-inflated the entry before `KIM::load` runs.
* Loader only validates magic, version and `0x10 + count_a*0xEC <= size`.

---

## 6. Tool (`kim_tool.py`) and demonstrated round-trip

```
python3 kim_tool.py info      <item.kim>
python3 kim_tool.py decompile <item.kim> <outdir>
python3 kim_tool.py recompile <outdir>   <out.kim>
python3 kim_tool.py verify    <item.kim>
```

`decompile` output (structured representation, all stdlib):

| file | content |
|------|---------|
| `manifest.json`  | header, counts, offsets, sizes, per-column observed schema, source sha256 |
| `keys_a.txt`     | one decimal u32 per line (196,355) |
| `records_a.txt`  | one line per record, 58 decimal u32 fields (196,355 lines) |
| `keys_b.txt`     | one decimal u32 per line (12,168) |
| `values_b.txt`   | one line per entry, 8 decimal u32 fields (12,168 lines) |
| `pool.bin`       | raw 79,613,148-byte heap |
| `dump.txt`       | human-readable schema, column census, sample rows with resolved names/descriptions/meshes/textures/sets |

Demonstration run (this task, asset `data036_extracted_rerun/files/item.kim`):

```
decompiled .../item.kim (126390992 B) -> item_kim_dec/
  table A: 196355 records x 232 B;  table B: 12168 entries x 32 B;  pool: 79613148 B
  sha256 : ddc916fcb11beaab1887d9f5459375a93fc9795612d3529adfeae90507040c5e

recompiled item_kim_dec/ -> item_kim_repacked.kim
  size   : 126390992 (manifest source size 126390992)
  sha256 : ddc916fcb11beaab1887d9f5459375a93fc9795612d3529adfeae90507040c5e
  ROUND-TRIP OK (byte-exact)

verify .../item.kim
  parsed size   : 126390992
  rebuilt size  : 126390992
  round-trip    : byte-exact
  keys_a sorted : True
  keys_b sorted : True
  set members present in table A keys: 292/292 (first 64 sets)
```

`sha256sum` gives the same digest for both files and `cmp` prints nothing
(identical).

## 7. Residual / unverified items

* Semantic names for non-string table-A/B columns are inferred from the data,
  not from the client's type definitions.
* The `KIM::save` disassembly shows the header/size/order clearly; the source
  of the per-entry 0xE8-byte record image in that save path was not fully
  resolved (the loop copies a stack-local template record), so this document
  claims only the header and key/value ordering from the writer; the layout
  itself is proven by the byte-exact file round-trip.
* `count_b` is not part of the loader's size gate; its exact parse site in the
  client (table owner) was not located.

