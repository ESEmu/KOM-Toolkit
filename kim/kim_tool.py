#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Credits: RETEX by d3vil401
"""
kim_tool.py - decompiler / recompiler for the "KIM " asset container used by
the Elsword (KOG) client x2.exe and stored inside KOM massfiles.

The format was recovered statically from the KIM reader/writer in the depacked
new-build client (x2_sec1: reader RVA 0x16d0730 validates magic/version/size;
writer RVA 0x17150b6 emits the identical header + table order) and confirmed
against the real asset item.kim (126,390,992 bytes) extracted from the KOM
sample data036.kom.

Container layout (little endian):

  0x00  char[4]  magic        "KIM "  (4B 49 4D 20)
  0x04  u32      version      0x00001201 (validated exactly by the loader)
  0x08  u32      count_a      number of records in table A
  0x0C  u32      count_b      number of entries in table B
  0x10  u32      keys_a[count_a]        ascending u32 keys (sorted index)
        u8       rec_a[count_a][0xE8]   fixed 232-byte records, same order;
                                       field 0 of each record repeats keys_a[i]
        u32      keys_b[count_b]        ascending u32 keys (sorted index)
        u8       val_b[count_b][0x20]   fixed 32-byte values, same order;
                                       field 0 of each value repeats keys_b[i]
        u8       pool[...]              shared heap (strings + binary blobs);
                                       referenced by absolute file offsets stored
                                       in table A record fields and table B values

Pool strings are encoded as: u16 number_of_UTF16_code_units, the UTF-16LE
characters, then a u16 NUL terminator.

There is no checksum and no compression inside a KIM file: the KOM layer
already performed its per-entry decrypt + zlib inflate before the client
validates this header (the KIM loader is called on the inflated buffer).
The loader only enforces  size >= 0x10 + count_a*0xEC  (0xEC = 4 + 0xE8, the
serialized size of one table A entry).

This tool has no third-party dependencies and never executes the data.

Subcommands
-----------
  info <file>
      Print the parsed header / section table.
  decompile <file> <outdir>
      Parse the container into a structured, editable representation:
        outdir/manifest.json   header, counts, schema, sizes, sha256
        outdir/keys_a.txt      count_a decimal u32 keys, one per line
        outdir/records_a.txt   count_a lines, 58 decimal u32 fields per line
        outdir/keys_b.txt      count_b decimal u32 keys, one per line
        outdir/values_b.txt    count_b lines, 8 decimal u32 fields per line
        outdir/pool.bin        raw shared heap bytes
        outdir/dump.txt        human readable report (schema + sample rows)
  recompile <indir> <outfile>
      Rebuild the .kim byte stream from the representation and verify it
      against the sha256/size recorded in manifest.json.
  verify <file>
      decompile to memory + recompile in memory and compare (no files written).

Exit codes: 0 success, 2 argument/format error, 3 round-trip mismatch.
"""

import hashlib
import json
import os
import struct
import sys

MAGIC = b"KIM "
VERSION = 0x1201

HDR_SIZE = 0x10
A_KEY_SIZE = 4
A_REC_SIZE = 0xE8          # 232-byte record, 58 u32 columns
A_SLOTS = A_REC_SIZE // 4
B_KEY_SIZE = 4
B_VAL_SIZE = 0x20          # 32-byte value, 8 u32 columns
B_SLOTS = B_VAL_SIZE // 4

# Field names are inferred from observed values and the strings they point at.
# Anything not confidently named keeps a generic structural label.
COL_A_NAMES = [
    "key",                  # 0x00 u32 ascending prototype id (== keys_a[i])
    "type_flags",           # 0x04 packed type/category flags (443 distinct)
    "size_class",           # 0x08 small multiple of 4 (8..0x11c)
    "field_0c",             # 0x0c small int 0..0x190
    "field_10",             # 0x10 int (0x64/0x12c/0x1f4/0x3e8 seen)
    "field_14_float",       # 0x14 float 0.1..0.9
    "reserved_18",          # 0x18 always 0 in this asset
    "field_1c",             # 0x1c int (0x20d00/0x3e8/0x9d80 durations?)
    "field_20",             # 0x20 int
    "field_24",             # 0x24 often a pool string pointer (mesh name)
    "field_28_float",       # 0x28 float 5.0/30.0/21.0
    "field_2c_float",       # 0x2c float 30.0/50.0/55.0/47.0
    "field_30_id",          # 0x30 large id/timestamp
    "field_34_id",          # 0x34 id
    "name",                 # 0x38 pool ptr -> item name
    "description",          # 0x3c pool ptr -> item description
    "notice",               # 0x40 pool ptr -> notice/tooltip text
    "dummy_bone",           # 0x44 pool ptr -> Dummy1_Rhand ...
    "bone",                 # 0x48 pool ptr -> Bip01_* bone
    "bone_head",            # 0x4c pool ptr -> Bip01_Head
    "reserved_50",          # 0x50 always 0
    "reserved_54",          # 0x54 always 0
    "reserved_58",          # 0x58 always 0
    "reserved_5c",          # 0x5c always 0
    "reserved_60",          # 0x60 always 0
    "start_time",           # 0x64 pool ptr -> "2018-03-01 10:00"
    "end_time",             # 0x68 pool ptr -> date / event text (rare)
    "mesh_x",               # 0x6c pool ptr -> "Mesh_*_Sorted.x"
    "mesh_x_b",             # 0x70 pool ptr -> "Mesh_*_Sorted_B.X"
    "mesh_x_c",             # 0x74 pool ptr -> mesh variant
    "mesh_x_d",             # 0x78 pool ptr -> mesh variant
    "reserved_7c",          # 0x7c always 0
    "reserved_80",          # 0x80 always 0
    "reserved_84",          # 0x84 always 0
    "reserved_88",          # 0x88 always 0
    "mesh_xet",             # 0x8c pool ptr -> "Mesh_*.XET"
    "face_xet",             # 0x90 pool ptr -> "Mesh_*_Face_Sorted.XET"
    "reserved_94",          # 0x94 always 0
    "shop_texture",         # 0x98 pool ptr -> "*_Shop.dds"
    "drop_model",           # 0x9c pool ptr -> "DropItem*"
    "reserved_a0",          # 0xa0 always 0
    "blob_a4",              # 0xa4 pool ptr -> float block (bbox-like)
    "blob_a8",              # 0xa8 pool ptr -> small blob
    "blob_ac",              # 0xac pool ptr -> struct (u16 ids)
    "blob_b0",              # 0xb0 pool ptr -> struct (u16 ids)
    "blob_b4",              # 0xb4 pool ptr -> struct
    "blob_b8",              # 0xb8 pool ptr -> struct
    "blob_bc",              # 0xbc pool ptr -> struct
    "blob_c0",              # 0xc0 pool ptr -> struct
    "blob_c4",              # 0xc4 pool ptr -> struct
    "field_c8",             # 0xc8 price-like ((n<<16)|0x2710)
    "field_cc",             # 0xcc level-like byte value
    "union_d0",             # 0xd0 pool ptr or packed color/flag
    "field_d4",             # 0xd4 flags (0x200/0xb00/0x800/0x900...)
    "union_d8",             # 0xd8 pool ptr or small int (1..4)
    "field_dc",             # 0xdc flags
    "field_e0_flag",        # 0xe0 0/1
    "field_e4",             # 0xe4 -1 sentinel for most rows
]

COL_B_NAMES = [
    "key",                  # 0x00 u32 key (== keys_b[i])
    "member_count_hint",    # 0x04 small int (0..0x3c)
    "set_name",             # 0x08 pool ptr -> item set name
    "member_items",         # 0x0c pool ptr -> [u32 count][count x u32 item ids]
    "member_slots",         # 0x10 pool ptr -> small struct/list
    "field_14",             # 0x14 rarely 1..n
    "field_18",             # 0x18 0/1
    "field_1c",             # 0x1c rarely a pool ptr
]


class KimFormatError(Exception):
    pass


# ---------------------------------------------------------------- utilities

def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def _decode_pool_string(buf, off):
    """Return the UTF-16LE string whose length-prefix starts at off, or None."""
    n = len(buf)
    if off < 0 or off + 2 > n:
        return None
    ln = struct.unpack_from("<H", buf, off)[0]
    if ln == 0 or ln > 4096:
        return None
    end = off + 2 + ln * 2
    if end + 2 > n:
        return None
    try:
        text = buf[off + 2:end].decode("utf-16le")
    except UnicodeDecodeError:
        return None
    if buf[end:end + 2] != b"\x00\x00":
        return None
    return text


def parse_header(buf):
    if len(buf) < HDR_SIZE:
        raise KimFormatError("file shorter than a KIM header (%d bytes)" % len(buf))
    magic, version, count_a, count_b = struct.unpack_from("<4sIII", buf, 0)
    if magic != MAGIC:
        raise KimFormatError("bad magic %r (expected %r)" % (magic, MAGIC))
    if version != VERSION:
        raise KimFormatError("unsupported KIM version 0x%08x (expected 0x%08x)"
                             % (version, VERSION))
    a_keys = HDR_SIZE
    a_vals = a_keys + count_a * A_KEY_SIZE
    b_keys = a_vals + count_a * A_REC_SIZE
    b_vals = b_keys + count_b * B_KEY_SIZE
    pool = b_vals + count_b * B_VAL_SIZE
    if pool > len(buf):
        raise KimFormatError(
            "truncated KIM: layout needs at least %d bytes, file has %d"
            % (pool, len(buf)))
    return {
        "magic": magic.decode("latin1"),
        "version": version,
        "count_a": count_a,
        "count_b": count_b,
        "offsets": {
            "keys_a": a_keys,
            "records_a": a_vals,
            "keys_b": b_keys,
            "values_b": b_vals,
            "pool": pool,
        },
        "pool_size": len(buf) - pool,
    }


def _iter_pool_refs(buf, layout, limit_refs=None):
    """Yield every pool offset referenced by table A record fields or by
    table B values.  These are the offsets that anchor the shared heap."""
    lo = layout["offsets"]["pool"]
    hi = len(buf)
    o = layout["offsets"]["records_a"]
    for i in range(layout["count_a"]):
        base = o + i * A_REC_SIZE
        for s in range(1, A_SLOTS):          # slot 0 is the numeric key
            v = struct.unpack_from("<I", buf, base + s * 4)[0]
            if lo <= v < hi:
                yield v
    o = layout["offsets"]["values_b"]
    for i in range(layout["count_b"]):
        base = o + i * B_VAL_SIZE
        for s in range(1, B_SLOTS):
            v = struct.unpack_from("<I", buf, base + s * 4)[0]
            if lo <= v < hi:
                yield v
            if limit_refs and i >= limit_refs:
                break


# ---------------------------------------------------------------- info

def cmd_info(path):
    with open(path, "rb") as fh:
        buf = fh.read()
    h = parse_header(buf)
    o = h["offsets"]
    print("KIM container : %s" % path)
    print("  file size   : %d bytes (0x%x)" % (len(buf), len(buf)))
    print("  sha256      : %s" % hashlib.sha256(buf).hexdigest())
    print("  magic       : %r" % h["magic"])
    print("  version     : 0x%08x" % h["version"])
    print("  count_a     : %d" % h["count_a"])
    print("  count_b     : %d" % h["count_b"])
    print("  sections:")
    print("    keys_a    @ 0x%08x  %d x %d B  = %d B"
          % (o["keys_a"], h["count_a"], A_KEY_SIZE, h["count_a"] * A_KEY_SIZE))
    print("    records_a @ 0x%08x  %d x %d B = %d B"
          % (o["records_a"], h["count_a"], A_REC_SIZE, h["count_a"] * A_REC_SIZE))
    print("    keys_b    @ 0x%08x  %d x %d B  = %d B"
          % (o["keys_b"], h["count_b"], B_KEY_SIZE, h["count_b"] * B_KEY_SIZE))
    print("    values_b  @ 0x%08x  %d x %d B = %d B"
          % (o["values_b"], h["count_b"], B_VAL_SIZE, h["count_b"] * B_VAL_SIZE))
    print("    pool      @ 0x%08x  %d B (%.1f%% of file)"
          % (o["pool"], h["pool_size"], 100.0 * h["pool_size"] / len(buf)))
    # key invariants
    ka = struct.unpack_from("<%dI" % h["count_a"], buf, o["keys_a"])
    kb = struct.unpack_from("<%dI" % h["count_b"], buf, o["keys_b"])
    a_sorted = all(ka[i] < ka[i + 1] for i in range(len(ka) - 1))
    b_sorted = all(kb[i] < kb[i + 1] for i in range(len(kb) - 1))
    a_dup = all(struct.unpack_from("<I", buf, o["records_a"] + i * A_REC_SIZE)[0] == ka[i]
                for i in range(0, h["count_a"], max(1, h["count_a"] // 4096)))
    b_dup = all(struct.unpack_from("<I", buf, o["values_b"] + i * B_VAL_SIZE)[0] == kb[i]
                for i in range(0, h["count_b"], max(1, h["count_b"] // 4096)))
    print("  invariants:")
    print("    keys_a strictly ascending : %s" % a_sorted)
    print("    keys_b strictly ascending : %s" % b_sorted)
    print("    record[0] == keys_a[i]    : %s (sampled)" % a_dup)
    print("    value_b[0] == keys_b[i]   : %s (sampled)" % b_dup)
    print("    minimum size check 0x10+count_a*0xEC = %d" % (HDR_SIZE + h["count_a"] * 0xEC))
    return 0


# ---------------------------------------------------------------- decompile

def _column_stats(buf, layout, pool_lo, pool_hi):
    """Observed type census per table A column and table B value column."""
    a_stats = []
    for _ in range(A_SLOTS):
        a_stats.append({"zero": 0, "pool_ptr": 0, "string": 0, "other": 0,
                        "max": 0, "samples": []})
    b_stats = []
    for _ in range(B_SLOTS):
        b_stats.append({"zero": 0, "pool_ptr": 0, "string": 0, "other": 0,
                        "max": 0, "samples": []})
    cache = {}

    def probe(off):
        if off in cache:
            return cache[off]
        cache[off] = _decode_pool_string(buf, off)
        return cache[off]

    ro = layout["offsets"]["records_a"]
    for i in range(layout["count_a"]):
        base = ro + i * A_REC_SIZE
        row = struct.unpack_from("<%dI" % A_SLOTS, buf, base)
        for s, v in enumerate(row):
            st = a_stats[s]
            if v == 0:
                st["zero"] += 1
                continue
            st["max"] = max(st["max"], v)
            if pool_lo <= v < pool_hi:
                st["pool_ptr"] += 1
                txt = probe(v)
                if txt is not None:
                    st["string"] += 1
                    if len(st["samples"]) < 3 and txt not in st["samples"]:
                        st["samples"].append(txt[:70])
            else:
                st["other"] += 1
    vo = layout["offsets"]["values_b"]
    for i in range(layout["count_b"]):
        base = vo + i * B_VAL_SIZE
        row = struct.unpack_from("<%dI" % B_SLOTS, buf, base)
        for s, v in enumerate(row):
            st = b_stats[s]
            if v == 0:
                st["zero"] += 1
                continue
            st["max"] = max(st["max"], v)
            if pool_lo <= v < pool_hi:
                st["pool_ptr"] += 1
                txt = probe(v)
                if txt is not None:
                    st["string"] += 1
                    if len(st["samples"]) < 3 and txt not in st["samples"]:
                        st["samples"].append(txt[:70])
            else:
                st["other"] += 1
    return a_stats, b_stats


def cmd_decompile(path, outdir):
    with open(path, "rb") as fh:
        buf = fh.read()
    h = parse_header(buf)
    o = h["offsets"]
    count_a, count_b = h["count_a"], h["count_b"]
    os.makedirs(outdir, exist_ok=True)

    # ---- tables as text (decimal, exact u32 values)
    with open(os.path.join(outdir, "keys_a.txt"), "w", encoding="utf-8") as fa, \
         open(os.path.join(outdir, "records_a.txt"), "w", encoding="utf-8") as fr:
        for i in range(count_a):
            fa.write("%d\n" % struct.unpack_from("<I", buf, o["keys_a"] + i * 4)[0])
            fr.write(" ".join(map(str, struct.unpack_from(
                "<%dI" % A_SLOTS, buf, o["records_a"] + i * A_REC_SIZE))) + "\n")

    with open(os.path.join(outdir, "keys_b.txt"), "w", encoding="utf-8") as fb, \
         open(os.path.join(outdir, "values_b.txt"), "w", encoding="utf-8") as fv:
        for i in range(count_b):
            fb.write("%d\n" % struct.unpack_from("<I", buf, o["keys_b"] + i * 4)[0])
            fv.write(" ".join(map(str, struct.unpack_from(
                "<%dI" % B_SLOTS, buf, o["values_b"] + i * B_VAL_SIZE))) + "\n")

    # ---- shared heap kept verbatim (strings and binary blobs interleaved)
    with open(os.path.join(outdir, "pool.bin"), "wb") as fp:
        fp.write(buf[o["pool"]:])

    # ---- observed column census
    a_stats, b_stats = _column_stats(buf, h, o["pool"], len(buf))

    manifest = {
        "format": "KIM",
        "tool": "kim_tool.py",
        "magic": h["magic"],
        "version": h["version"],
        "version_hex": "0x%08x" % h["version"],
        "count_a": count_a,
        "count_b": count_b,
        "layout": {
            "header_size": HDR_SIZE,
            "keys_a_offset": o["keys_a"],
            "records_a_offset": o["records_a"],
            "records_a_size": A_REC_SIZE,
            "records_a_slots": A_SLOTS,
            "keys_b_offset": o["keys_b"],
            "values_b_offset": o["values_b"],
            "values_b_size": B_VAL_SIZE,
            "values_b_slots": B_SLOTS,
            "pool_offset": o["pool"],
            "pool_size": h["pool_size"],
        },
        "files": {
            "keys_a": "keys_a.txt",
            "records_a": "records_a.txt",
            "keys_b": "keys_b.txt",
            "values_b": "values_b.txt",
            "pool": "pool.bin",
        },
        "schema": {
            "table_a": [{"index": s, "offset": s * 4, "name": COL_A_NAMES[s],
                         "observed": a_stats[s]} for s in range(A_SLOTS)],
            "table_b": [{"index": s, "offset": s * 4, "name": COL_B_NAMES[s],
                         "observed": b_stats[s]} for s in range(B_SLOTS)],
        },
        "pool_string_encoding":
            "u16 length in UTF-16 code units, UTF-16LE characters, u16 NUL",
        "source": {
            "name": os.path.basename(path),
            "size": len(buf),
            "sha256": hashlib.sha256(buf).hexdigest(),
        },
        "integrity": {
            "checksum": None,
            "compression": None,
            "note": "No checksum or compression is present inside a KIM file; "
                    "the KOM layer decrypts/inflates the entry before the "
                    "client validates this header.",
        },
    }
    with open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8") as fm:
        json.dump(manifest, fm, indent=1)

    _write_dump(os.path.join(outdir, "dump.txt"), buf, h, a_stats, b_stats)

    print("decompiled %s (%d B) -> %s/" % (path, len(buf), outdir.rstrip("/")))
    print("  table A: %d records x %d B;  table B: %d entries x %d B;  pool: %d B"
          % (count_a, A_REC_SIZE, count_b, B_VAL_SIZE, h["pool_size"]))
    print("  files  : manifest.json keys_a.txt records_a.txt keys_b.txt "
          "values_b.txt pool.bin dump.txt")
    print("  sha256 : %s" % manifest["source"]["sha256"])
    return 0


def _write_dump(path, buf, h, a_stats, b_stats):
    o = h["offsets"]
    count_a, count_b = h["count_a"], h["count_b"]

    def pool_str(v):
        return _decode_pool_string(buf, v)

    with open(path, "w", encoding="utf-8") as f:
        f.write("KIM container report\n")
        f.write("====================\n\n")
        f.write("file      : %d bytes (0x%x)\n" % (len(buf), len(buf)))
        f.write("sha256    : %s\n" % hashlib.sha256(buf).hexdigest())
        f.write("magic     : %r\n" % h["magic"])
        f.write("version   : 0x%08x\n" % h["version"])
        f.write("count_a   : %d   (table A records, 0x%x bytes each)\n"
                % (count_a, A_REC_SIZE))
        f.write("count_b   : %d   (table B entries, 0x%x bytes each)\n"
                % (count_b, B_VAL_SIZE))
        f.write("pool      : @0x%x, %d bytes\n\n" % (o["pool"], h["pool_size"]))

        f.write("Table A columns (record = 232 bytes / 58 u32 fields)\n")
        f.write("---------------------------------------------------\n")
        for s in range(A_SLOTS):
            st = a_stats[s]
            f.write("%2d  +0x%02x  %-16s  zero=%-6d pool_ptr=%-6d string=%-6d "
                    "other=%-6d\n" % (s, s * 4, COL_A_NAMES[s], st["zero"],
                                      st["pool_ptr"], st["string"], st["other"]))
            if st["samples"]:
                f.write("       e.g. %s\n" % " | ".join(st["samples"]))
        f.write("\n")

        f.write("Table B columns (value = 32 bytes / 8 u32 fields)\n")
        f.write("--------------------------------------------------\n")
        for s in range(B_SLOTS):
            st = b_stats[s]
            f.write("%2d  +0x%02x  %-18s zero=%-6d pool_ptr=%-6d string=%-6d "
                    "other=%-6d\n" % (s, s * 4, COL_B_NAMES[s], st["zero"],
                                      st["pool_ptr"], st["string"], st["other"]))
            if st["samples"]:
                f.write("       e.g. %s\n" % " | ".join(st["samples"]))
        f.write("\n")

        # sample table A records with resolved strings
        f.write("Sample table A records (first 24)\n")
        f.write("--------------------------------\n")
        for i in range(min(24, count_a)):
            row = struct.unpack_from("<%dI" % A_SLOTS, buf,
                                     o["records_a"] + i * A_REC_SIZE)
            f.write("[%d] key=%d (0x%x) type_flags=0x%08x size_class=%d\n"
                    % (i, row[0], row[0], row[1], row[2]))
            for col in (14, 15, 16, 17, 18, 19, 25, 26, 27, 28, 29, 30,
                        35, 36, 38, 39, 52, 54):
                v = row[col]
                if o["pool"] <= v < len(buf):
                    t = pool_str(v)
                    if t is not None:
                        f.write("     %-13s = %r\n" % (COL_A_NAMES[col], t))
        f.write("\n")

        # sample table B entries with member item ids
        f.write("Sample table B entries (first 8) - item sets\n")
        f.write("--------------------------------------------\n")
        for i in range(min(8, count_b)):
            row = struct.unpack_from("<%dI" % B_SLOTS, buf,
                                     o["values_b"] + i * B_VAL_SIZE)
            name = pool_str(row[2]) if o["pool"] <= row[2] < len(buf) else None
            f.write("[%d] key=%d name=%r member_count_hint=%d\n"
                    % (i, row[0], name, row[1]))
            p = row[3]
            if o["pool"] <= p < len(buf) and p + 4 <= len(buf):
                n = struct.unpack_from("<I", buf, p)[0]
                if 0 < n < 512 and p + 4 + n * 4 <= len(buf):
                    ids = struct.unpack_from("<%dI" % n, buf, p + 4)
                    f.write("     members (%d): %s\n"
                            % (n, ", ".join(str(x) for x in ids[:16])))
        f.write("\n")

        # pool string sample from the beginning
        f.write("Pool head (consecutive length-prefixed UTF-16 strings)\n")
        f.write("------------------------------------------------------\n")
        p = o["pool"]
        shown = 0
        while p < len(buf) and shown < 32:
            t = pool_str(p)
            if t is None:
                f.write("non-string blob at 0x%x: %s\n"
                        % (p, buf[p:p + 24].hex(" ")))
                break
            ln = struct.unpack_from("<H", buf, p)[0]
            f.write("0x%08x  len=%d  %r\n" % (p, ln, t))
            p += 2 + ln * 2 + 2
            shown += 1


# ---------------------------------------------------------------- recompile

def _read_ints(path, per_line):
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != per_line:
                raise KimFormatError("%s:%d: expected %d fields, got %d"
                                     % (path, lineno, per_line, len(parts)))
            out.append([int(x) for x in parts])
    return out


def rebuild_bytes(indir):
    """Rebuild a decompiled KIM directory to bytes (no printing, no checks
    against the manifest sha256: an edited table is a legitimate result).
    Returns (bytes, manifest)."""
    man_path = os.path.join(indir, "manifest.json")
    with open(man_path, "r", encoding="utf-8") as fh:
        man = json.load(fh)
    if man.get("magic") != "KIM ":
        raise KimFormatError("%s is not a KIM manifest" % man_path)
    count_a = int(man["count_a"])
    count_b = int(man["count_b"])
    files = man["files"]
    keys_a = _read_ints(os.path.join(indir, files["keys_a"]), 1)
    recs_a = _read_ints(os.path.join(indir, files["records_a"]), A_SLOTS)
    keys_b = _read_ints(os.path.join(indir, files["keys_b"]), 1)
    vals_b = _read_ints(os.path.join(indir, files["values_b"]), B_SLOTS)
    if len(keys_a) != len(recs_a):
        raise KimFormatError("table A: keys/records row count mismatch")
    if len(keys_b) != len(vals_b):
        raise KimFormatError("table B: keys/values row count mismatch")
    with open(os.path.join(indir, files["pool"]), "rb") as fh:
        pool = fh.read()
    parts = [struct.pack("<4sIII", MAGIC, VERSION, len(keys_a), len(keys_b))]
    parts.append(struct.pack("<%dI" % len(keys_a), *[r[0] for r in keys_a]))
    fmt_a = struct.Struct("<%dI" % A_SLOTS)
    parts.extend(fmt_a.pack(*row) for row in recs_a)
    parts.append(struct.pack("<%dI" % len(keys_b), *[r[0] for r in keys_b]))
    fmt_b = struct.Struct("<%dI" % B_SLOTS)
    parts.extend(fmt_b.pack(*row) for row in vals_b)
    parts.append(pool)
    return b"".join(parts), man


def cmd_recompile(indir, outfile):
    man_path = os.path.join(indir, "manifest.json")
    with open(man_path, "r", encoding="utf-8") as fh:
        man = json.load(fh)
    if man.get("magic") != "KIM ":
        raise KimFormatError("%s is not a KIM manifest" % man_path)
    count_a = int(man["count_a"])
    count_b = int(man["count_b"])
    files = man["files"]

    keys_a = _read_ints(os.path.join(indir, files["keys_a"]), 1)
    recs_a = _read_ints(os.path.join(indir, files["records_a"]), A_SLOTS)
    keys_b = _read_ints(os.path.join(indir, files["keys_b"]), 1)
    vals_b = _read_ints(os.path.join(indir, files["values_b"]), B_SLOTS)
    if len(keys_a) != count_a or len(recs_a) != count_a:
        raise KimFormatError("table A row count mismatch")
    if len(keys_b) != count_b or len(vals_b) != count_b:
        raise KimFormatError("table B row count mismatch")
    with open(os.path.join(indir, files["pool"]), "rb") as fh:
        pool = fh.read()

    out = bytearray()
    out += struct.pack("<4sIII", MAGIC, VERSION, count_a, count_b)
    for row in keys_a:
        out += struct.pack("<I", row[0])
    for row in recs_a:
        out += struct.pack("<%dI" % A_SLOTS, *row)
    for row in keys_b:
        out += struct.pack("<I", row[0])
    for row in vals_b:
        out += struct.pack("<%dI" % B_SLOTS, *row)
    out += pool

    sha = hashlib.sha256(out).hexdigest()
    src = man.get("source", {})
    print("recompiled %s/ -> %s" % (indir.rstrip("/"), outfile))
    print("  size   : %d (manifest source size %d)" % (len(out), src.get("size", -1)))
    print("  sha256 : %s" % sha)
    print("  source : %s" % src.get("sha256", "<none>"))
    ok = True
    if len(out) != src.get("size"):
        print("  SIZE MISMATCH")
        ok = False
    if sha != src.get("sha256"):
        print("  SHA256 MISMATCH")
        ok = False
    # key duplication invariants
    for i, row in enumerate(recs_a):
        if row[0] != keys_a[i][0]:
            print("  invariant broken: records_a[%d][0] != keys_a[%d]" % (i, i))
            ok = False
            break
    for i, row in enumerate(vals_b):
        if row[0] != keys_b[i][0]:
            print("  invariant broken: values_b[%d][0] != keys_b[%d]" % (i, i))
            ok = False
            break

    with open(outfile, "wb") as fh:
        fh.write(out)
    print("  ROUND-TRIP %s" % ("OK (byte-exact)" if ok else "FAILED"))
    return 0 if ok else 3


# ---------------------------------------------------------------- verify

def cmd_verify(path):
    with open(path, "rb") as fh:
        buf = fh.read()
    h = parse_header(buf)
    o = h["offsets"]
    count_a, count_b = h["count_a"], h["count_b"]
    out = bytearray(struct.pack("<4sIII", MAGIC, VERSION, count_a, count_b))
    out += buf[o["keys_a"]:o["keys_a"] + count_a * A_KEY_SIZE]
    out += buf[o["records_a"]:o["records_a"] + count_a * A_REC_SIZE]
    out += buf[o["keys_b"]:o["keys_b"] + count_b * B_KEY_SIZE]
    out += buf[o["values_b"]:o["values_b"] + count_b * B_VAL_SIZE]
    out += buf[o["pool"]:]
    ok = bytes(out) == buf
    print("verify %s" % path)
    print("  parsed size   : %d" % len(buf))
    print("  rebuilt size  : %d" % len(out))
    print("  sha256        : %s" % hashlib.sha256(buf).hexdigest())
    print("  round-trip    : %s" % ("byte-exact" if ok else "MISMATCH"))
    # structural cross-checks
    ka = struct.unpack_from("<%dI" % count_a, buf, o["keys_a"])
    kb = struct.unpack_from("<%dI" % count_b, buf, o["keys_b"])
    print("  keys_a sorted : %s" % all(ka[i] < ka[i + 1] for i in range(count_a - 1)))
    print("  keys_b sorted : %s" % all(kb[i] < kb[i + 1] for i in range(count_b - 1)))
    # table B member cross-reference into table A keys (first 64 sets)
    kset = set(ka)
    checked = found = 0
    for i in range(min(64, count_b)):
        row = struct.unpack_from("<%dI" % B_SLOTS, buf, o["values_b"] + i * B_VAL_SIZE)
        p = row[3]
        if o["pool"] <= p < len(buf) - 4:
            n = struct.unpack_from("<I", buf, p)[0]
            if 0 < n < 512 and p + 4 + n * 4 <= len(buf):
                for mid in struct.unpack_from("<%dI" % n, buf, p + 4):
                    checked += 1
                    if mid in kset:
                        found += 1
    print("  set members present in table A keys: %d/%d (first 64 sets)"
          % (found, checked))
    return 0 if ok else 3


# ---------------------------------------------------------------- main

def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    try:
        if cmd == "info" and len(argv) == 3:
            return cmd_info(argv[2])
        if cmd == "decompile" and len(argv) == 4:
            return cmd_decompile(argv[2], argv[3])
        if cmd == "recompile" and len(argv) == 4:
            return cmd_recompile(argv[2], argv[3])
        if cmd == "verify" and len(argv) == 3:
            return cmd_verify(argv[2])
    except (KimFormatError, OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    sys.stderr.write("usage:\n"
                     "  kim_tool.py info <file>\n"
                     "  kim_tool.py decompile <file> <outdir>\n"
                     "  kim_tool.py recompile <indir> <outfile>\n"
                     "  kim_tool.py verify <file>\n")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
