#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""
kom_tool.py — KOG 'MASSFILE V.1.0.' (KOM) container extractor / repacker
for the Elsword x2.exe asset-archive format (goals #718/#720).

Container layout (fully reverse-engineered from unpacked_x2.exe; complete
field-by-field spec in KOM_FORMAT.md next to this script):

    [0x00,0x34)  magic 'KOG MASSFILE V.1.0.' (19 chars), NUL-padded
    +0x34  u32   file count N   (client checks == number of <File> elements)
    +0x38  u32   flag (1 on data036; not read by the old client's open path)
    +0x3c  u32   sum(int(FileTime,16)) mod 2^32 over all entries
    +0x40  u32   adler32 of the STORED (still-encrypted) index region
    +0x44  u32   index length T (plaintext Komfiles.xml byte length)
    [0x48, 0x48+T)   index: single-line Komfiles.xml, Blowfish-ECB encrypted
                     over the first T&~7 bytes (last T%8 bytes plaintext);
                     key = SHA1('%u' % (d0+d1+d2)) of g_kom_key_table[(T%200)+1]
    [0x48+T, EOF)    bodies: per-entry blobs concatenated in index order,
                     NO alignment; entry i at 0x48+T+sum(prev CompressedSize),
                     CompressedSize bytes long; Checksum attr == adler32(blob).
                     Algorithm=0 -> plaintext zlib stream (inflates to Size);
                     Algorithm=3 -> decrypted asset via kom_alg3 (AES-256-CBC
                     + zlib, goal #719); the original ciphertext is kept in
                     raw/ so repack stays byte-identical.

The canonical Blowfish (standard pi-digit P/S tables and Feistel network;
KOM framing is big-endian 8-byte ECB over T&~7 bytes) and the V.1.0 key
derivation are REUSED VERBATIM from
the validated kom_index_decryptor.py (intent #826) — not re-derived here.

This tool only reads/writes operator-provided KOM files and extraction
trees (allowed by the task's operation constraints).

Usage:
    python3 kom_tool.py info       <file.kom>
    python3 kom_tool.py verify     <file.kom>
    python3 kom_tool.py extract    <file.kom> -o <outdir>
    python3 kom_tool.py repack     <indir> -o <file.kom> [--bodies assets|stored]
    python3 kom_tool.py roundtrip  <file.kom> [-o <outdir>] [--keep]

Extraction directory layout (repack reads it back):
    <outdir>/Komfiles.xml    exact decrypted index bytes (byte-exact ref)
    <outdir>/kom_meta.json   parsed entries + header + verification record
    <outdir>/files/<Name>    Algorithm=0 -> decompressed asset (Size bytes);
                             Algorithm=3 -> decrypted asset (Size bytes)
    <outdir>/raw/<Name>     original stored blob for Algorithm=0 and
                             Algorithm=3 entries (byte-identical repack)

Repack body modes:
    assets  Algorithm=0 bodies re-created by zlib-compressing the extracted
            asset (level recorded per-entry in kom_meta.json; level 6
            reproduces all 16 original streams of data036 byte-exactly);
            Algorithm=3 bodies reused verbatim from raw/ (or re-encrypted
            with kom_alg3 if the extracted asset was modified).
    stored  Algorithm=0/3 bodies from raw/ verbatim.
Both rebuild the index XML, the header gates and the body concatenation
from scratch; on an untouched extraction of data036.kom both reproduce
the original container byte-for-byte (sha256 45a15df1...8abb).
"""
import argparse
import hashlib
import json
import os
import random
import re
import struct
import sys
import tempfile
import zlib
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kom_index_decryptor as kid            # validated crypto (#826), reused
from kom_index_decryptor import KogBlowfish, derive_key
import kom_alg3                              # Algorithm-3 body codec (goal #719)

MAGIC = b'KOG MASSFILE V.1.0.'
HEADER_SIZE = 0x48
M32 = 0xFFFFFFFF
ENTRY_ATTRS = ('name', 'size', 'compressed_size', 'checksum',
               'file_time', 'algorithm', 'mapped_id')


# ---------------------------------------------------------------------------
# crypto glue (reuse #826's validated KogBlowfish; only add the ECB *encrypt*
# side, mirroring the module's own ecb_decrypt byte-for-byte)
# ---------------------------------------------------------------------------

def _ecb_encrypt(self, buf):
    """Mirror of KogBlowfish.ecb_decrypt (client 0x38f770/0x38fff0 encrypt
    path): 8-byte blocks, big-endian halves, len & 0xfffffff8."""
    out = bytearray(buf)
    for off in range(0, len(buf) - 7, 8):
        xl = int.from_bytes(buf[off:off + 4], 'big')
        xr = int.from_bytes(buf[off + 4:off + 8], 'big')
        xl, xr = self.encrypt(xl, xr)
        out[off:off + 4] = xl.to_bytes(4, 'big')
        out[off + 4:off + 8] = xr.to_bytes(4, 'big')
    return bytes(out)


KogBlowfish.ecb_encrypt = _ecb_encrypt


def _selftest():
    t = KogBlowfish(b'\x01' * 20)
    rng = random.Random(1)
    for _ in range(64):
        a = (rng.getrandbits(32), rng.getrandbits(32))
        assert t.decrypt(*t.encrypt(*a)) == a, 'KogBlowfish enc/dec inverse failed'
        assert t.encrypt(*t.decrypt(*a)) == a, 'KogBlowfish dec/enc inverse failed'
    blob = bytes(range(64))
    assert t.ecb_encrypt(t.ecb_decrypt(blob)) == blob, 'ECB round-trip failed'


_selftest()


# ---------------------------------------------------------------------------
# header / index
# ---------------------------------------------------------------------------

def parse_header(data):
    if len(data) < HEADER_SIZE:
        raise SystemExit('[-] file smaller than the 0x48-byte KOM header')
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]
    magic_field = data[:0x34]
    reserved = magic_field[len(MAGIC):].rstrip(b'\x00')
    if not magic_field.startswith(MAGIC) or reserved:
        raise SystemExit("[-] not a KOG MASSFILE V.1.0 container (magic field %r); "
                         'this tool implements V.1.0 only' % magic_field[:0x34])
    return {
        'magic': MAGIC.decode('ascii'),
        'count': u32(0x34),
        'flag_0x38': u32(0x38),
        'sum_filetime': u32(0x3c),
        'adler_index': u32(0x40),
        'table_size': u32(0x44),
    }


def build_header(count, flag, sum_filetime, adler_index, table_size):
    hdr = bytearray(HEADER_SIZE)
    hdr[0:len(MAGIC)] = MAGIC
    struct.pack_into('<5I', hdr, 0x34, count, flag, sum_filetime,
                     adler_index, table_size)
    return bytes(hdr)


def decrypt_index(data, hdr):
    """Return the plaintext index (Komfiles.xml) of a parsed container."""
    T = hdr['table_size']
    raw = data[HEADER_SIZE:HEADER_SIZE + T]
    if len(raw) != T:
        raise SystemExit('[-] file truncated: index region shorter than T')
    _, _, _, key = derive_key(T)
    return KogBlowfish(key).ecb_decrypt(raw)


def encrypt_index(plain):
    """Repack side: T&~7 bytes Blowfish-ECB encrypted + T%8 plaintext tail."""
    T = len(plain)
    _, _, _, key = derive_key(T)
    return KogBlowfish(key).ecb_encrypt(plain[:T & ~7]) + plain[T & ~7:]


def parse_index_xml(plain):
    root = ET.fromstring(plain.decode('utf-8'))
    entries = []
    for f in root.findall('File'):
        e = {
            'name': f.attrib['Name'],
            'size': int(f.attrib['Size']),
            'compressed_size': int(f.attrib['CompressedSize']),
            'checksum': f.attrib['Checksum'],
            'file_time': f.attrib['FileTime'],
            'algorithm': int(f.attrib['Algorithm']),
            'mapped_id': f.attrib['MappedID'],
        }
        assert set(e) == set(ENTRY_ATTRS)
        entries.append(e)
    return entries


def xml_attr_escape(s):
    return (s.replace('&', '&amp;').replace('<', '&lt;')
             .replace('>', '&gt;').replace('"', '&quot;'))


def serialize_index_xml(entries):
    """Byte-exact re-serialization of the single-line index:
    <?xml version="1.0"?><Files><File ... />...</Files>  (no trailing NL)"""
    out = [b'<?xml version="1.0"?><Files>']
    for e in entries:
        out.append(('<File Name="%s" Size="%d" CompressedSize="%d" '
                    'Checksum="%s" FileTime="%s" Algorithm="%d" MappedID="%s" />'
                    % (xml_attr_escape(e['name']), e['size'],
                       e['compressed_size'], e['checksum'], e['file_time'],
                       e['algorithm'], xml_attr_escape(e['mapped_id']))
                    ).encode('utf-8'))
    out.append(b'</Files>')
    return b''.join(out)


# ---------------------------------------------------------------------------
# verification (the reader's own gates, kom_open_read_header @0x36c260 /
# kom_parse_table_xml @0x36afc0 in unpacked_x2.exe)
# ---------------------------------------------------------------------------

def verify_kom(path, verbose=True):
    """Run every reader gate + per-blob integrity check. Returns (ok, lines)."""
    data = open(path, 'rb').read()
    lines = []
    ok_all = True

    def line(ok, text):
        nonlocal ok_all
        ok_all = ok_all and ok
        lines.append(('[+] ' if ok else '[-] ') + text)
        if verbose:
            print(lines[-1])

    hdr = parse_header(data)            # exits on bad magic (gate 1)
    line(True, 'magic %r (NUL-padded to 0x34)' % hdr['magic'])
    line(len(data) >= HEADER_SIZE + hdr['table_size'],
         'file covers header+index (%d >= 0x48+0x%x)' %
         (len(data), hdr['table_size']))

    T = hdr['table_size']
    raw = data[HEADER_SIZE:HEADER_SIZE + T]
    a = zlib.adler32(raw) & M32
    line(a == hdr['adler_index'],
         'G2 adler32(stored index [0x48,0x48+0x%x)) = %#010x vs header@0x40 %#010x'
         % (T, a, hdr['adler_index']))

    try:
        plain = decrypt_index(data, hdr)
        entries = parse_index_xml(plain)
        line(True, 'G3 index decrypts and parses as Komfiles.xml '
                   '(%d <File> entries)' % len(entries))
    except Exception as ex:
        line(False, 'G3 index decrypt/XML parse failed: %s' % ex)
        return False, lines

    line(len(entries) == hdr['count'],
         'G4 entry count %d vs header@0x34 %d' % (len(entries), hdr['count']))

    sft = sum(int(e['file_time'], 16) for e in entries) & M32
    line(sft == hdr['sum_filetime'],
         'G5 sum(int(FileTime,16)) mod 2^32 = %#010x vs header@0x3c %#010x'
         % (sft, hdr['sum_filetime']))

    dup = [e['name'] for e in entries]
    line(len(dup) == len(set(dup)), 'G6 all %d Names unique' % len(dup))

    body_base = HEADER_SIZE + T
    off = 0
    ok_adler = ok_alg0 = 0
    n_alg0 = sum(1 for e in entries if e['algorithm'] == 0)
    for e in entries:
        cs = e['compressed_size']
        blob = data[body_base + off: body_base + off + cs]
        off += cs
        if (zlib.adler32(blob) & M32) == int(e['checksum'], 16):
            ok_adler += 1
        if e['algorithm'] == 0:
            try:
                if len(zlib.decompress(blob)) == e['size']:
                    ok_alg0 += 1
            except zlib.error:
                pass
    line(ok_adler == len(entries),
         'G7 adler32(stored blob)==Checksum for %d/%d entries' %
         (ok_adler, len(entries)))
    if n_alg0:
        line(ok_alg0 == n_alg0,
             'G8 Algorithm=0 blobs inflate to exactly Size bytes: %d/%d' %
             (ok_alg0, n_alg0))

    eof = body_base + off
    line(eof == len(data),
         'G9 0x48+T+sum(CompressedSize) = %d == file size %d (exact EOF)' %
         (eof, len(data)))
    return ok_all, lines


# ---------------------------------------------------------------------------
# path safety
# ---------------------------------------------------------------------------

def safe_rel_path(name):
    parts = re.split(r'[\\/]', name)
    if not name or any(p in ('', '.', '..') for p in parts):
        raise SystemExit('[-] unsafe archive-internal path %r' % name)
    return os.path.join(*parts) if len(parts) > 1 else parts[0]


# ---------------------------------------------------------------------------
# extract
# ---------------------------------------------------------------------------

def cmd_extract(kom, outdir):
    data = open(kom, 'rb').read()
    hdr = parse_header(data)
    print('[*] %s: %d bytes' % (kom, len(data)))
    print('    count=%d flag@0x38=%d sum(FileTime)@0x3c=%#010x '
          'adler@0x40=%#010x T@0x44=%#x (%d)'
          % (hdr['count'], hdr['flag_0x38'], hdr['sum_filetime'],
             hdr['adler_index'], hdr['table_size'], hdr['table_size']))

    a = zlib.adler32(data[HEADER_SIZE:HEADER_SIZE + hdr['table_size']]) & M32
    if a != hdr['adler_index']:
        raise SystemExit('[-] adler32 gate failed (%#010x vs %#010x): corrupt '
                         'or non-V.1.0 index' % (a, hdr['adler_index']))

    idx, dwords, seed, key = derive_key(hdr['table_size'])
    print('[+] key entry %d = {%#010x, %#010x, %#010x} seed=%d '
          'key=SHA1("%d")=%s' % (idx, dwords[0], dwords[1], dwords[2],
                                 seed, seed, key.hex()))

    plain = decrypt_index(data, hdr)
    entries = parse_index_xml(plain)
    print('[+] decrypted index: %d bytes, %d <File> entries '
          '(%d trailing plaintext byte(s) beyond T&~7)'
          % (len(plain), len(entries), hdr['table_size'] & 7))
    if len(entries) != hdr['count']:
        raise SystemExit('[-] entry count %d != header count %d'
                         % (len(entries), hdr['count']))

    files_dir = os.path.join(outdir, 'files')
    raw_dir = os.path.join(outdir, 'raw')
    os.makedirs(files_dir, exist_ok=True)
    os.makedirs(raw_dir, exist_ok=True)

    body_base = HEADER_SIZE + hdr['table_size']
    off = 0
    ok_adler = n_alg0 = n_alg3 = n_alg3_dec = 0
    for i, e in enumerate(entries):
        cs = e['compressed_size']
        blob = data[body_base + off: body_base + off + cs]
        e_abs = body_base + off
        off += cs
        if len(blob) != cs:
            raise SystemExit('[-] entry %d %r: blob truncated at %#x'
                             % (i, e['name'], e_abs))
        if (zlib.adler32(blob) & M32) != int(e['checksum'], 16):
            print('[-] entry %d %r: adler32 %#010x != Checksum %s'
                  % (i, e['name'], zlib.adler32(blob) & M32, e['checksum']))
        else:
            ok_adler += 1
        rel = safe_rel_path(e['name'])
        dst = os.path.join(files_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if e['algorithm'] == 0:
            asset = zlib.decompress(blob)      # validates the stream's own adler32
            if len(asset) != e['size']:
                raise SystemExit('[-] entry %d %r: inflated %d bytes != Size %d'
                                 % (i, e['name'], len(asset), e['size']))
            open(dst, 'wb').write(asset)
            raw_dst = os.path.join(raw_dir, rel)
            os.makedirs(os.path.dirname(raw_dst), exist_ok=True)
            open(raw_dst, 'wb').write(blob)
            lvl = next((l for l in (6, 9, 8, 7, 5, 4, 3, 2, 1, 0)
                        if zlib.compress(asset, l) == blob), None)
            e['zlib_level'] = lvl
            e['zlib_level_reproduces'] = lvl is not None
            n_alg0 += 1
        else:
            dec = None
            try:
                dec = kom_alg3.find_plaintext(blob, e['size'])
            except Exception:
                dec = None
            if dec is not None:
                asset, info = dec
                open(dst, 'wb').write(asset)
                raw_dst = os.path.join(raw_dir, rel)
                os.makedirs(os.path.dirname(raw_dst), exist_ok=True)
                open(raw_dst, 'wb').write(blob)
                a3 = {
                    'ordinal': info['ordinal'],
                    'S_hex': '%08x' % info['S'],
                    'off1': info['off1'], 'off2': info['off2'],
                    'iv_hex': info['iv'].hex(),
                    'A_hex': info['A'].hex(),
                    'B_hex': info['B'].hex(),
                    'key_hex': info['key'].hex(),
                    'plain_adler32': '%08x' % (zlib.adler32(asset) & M32),
                    'plain_size': len(asset),
                }
                z6 = zlib.compress(asset, 6)
                padded = info.get('plain_padded') or b''
                if padded[:len(z6)] == z6:
                    a3['zlib_level'] = 6
                    a3['pad_hex'] = padded[len(z6):].hex()
                e['alg3'] = a3
                n_alg3_dec += 1
            else:
                open(dst, 'wb').write(blob)    # opaque stored blob, verbatim
                n_alg3 += 1
        e['body_offset'] = e_abs
        e['form'] = ('asset' if (e['algorithm'] == 0 or 'alg3' in e)
                     else 'stored-encrypted')

    eof = body_base + off
    if eof != len(data):
        raise SystemExit('[-] body end %#x != file size %d' % (eof, len(data)))

    open(os.path.join(outdir, 'Komfiles.xml'), 'wb').write(plain)
    re_ser = serialize_index_xml(entries)
    if re_ser != plain:
        raise SystemExit('[-] internal error: XML re-serialization not byte-exact')

    meta = {
        'format': 'KOG MASSFILE V.1.0 (KOM)',
        'source': os.path.basename(kom),
        'source_sha256': hashlib.sha256(data).hexdigest(),
        'source_size': len(data),
        'header': {
            'magic': hdr['magic'],
            'count': hdr['count'],
            'flag_0x38': hdr['flag_0x38'],
            'sum_filetime_hex': '%08x' % hdr['sum_filetime'],
            'adler_stored_index_hex': '%08x' % hdr['adler_index'],
            'table_size': hdr['table_size'],
            'reserved_0x1c_0x34_hex': data[0x1c:0x34].hex(),
        },
        'index_key': {
            'keytable_entry': idx,
            'seed': seed,
            'blowfish_key_sha1': key.hex(),
            'flavor': 'canonical Blowfish-ECB, big-endian 8-byte blocks, '
                      'only T&~7 bytes (kom_index_decryptor.KogBlowfish)',
        },
        'body_base': body_base,
        'entry_count': len(entries),
        'algorithm_counts': {'0': n_alg0, '3': n_alg3},
        'entries': [dict({k: e[k] for k in ENTRY_ATTRS},
                         zlib_level=e.get('zlib_level'),
                         zlib_level_reproduces=e.get('zlib_level_reproduces',
                                                     False),
                         body_offset=e['body_offset'],
                         form=e['form'],
                         alg3=e.get('alg3')) for e in entries],
        'verification': {
            'adler32_per_blob_ok': ok_adler,
            'adler32_per_blob_total': len(entries),
            'eof_exact': True,
        },
    }
    open(os.path.join(outdir, 'kom_meta.json'), 'w').write(
        json.dumps(meta, indent=1))

    print('[+] per-blob adler32==Checksum: %d/%d entries' % (ok_adler, len(entries)))
    print('[+] body region [%#x,%#x) == EOF (no alignment, exact size)'
          % (body_base, eof))
    print('[+] %d Algorithm=0 entries -> files/ as usable assets '
          '(zlib level-6 streams reproduce all blobs byte-exactly: %d/%d)'
          % (n_alg0,
             sum(1 for e in entries if e.get('zlib_level_reproduces')),
             n_alg0))
    print('[+] Algorithm=3: %d decrypted+inflated to plaintext via kom_alg3 '
          '(AES-256-CBC + zlib); %d kept verbatim (opaque)'
          % (n_alg3_dec, n_alg3))
    print('[+] wrote %s/Komfiles.xml (byte-exact index), '
          '%s/kom_meta.json, %s/files/ (%d), %s/raw/ (%d)'
          % (outdir, outdir, outdir, len(entries), outdir, n_alg0 + n_alg3_dec))
    if ok_adler != len(entries):
        raise SystemExit('[-] extraction finished with checksum mismatches')
    return 0


# ---------------------------------------------------------------------------
# repack
# ---------------------------------------------------------------------------

def cmd_repack(indir, out, bodies='assets', overrides=None):
    """Rebuild a KOM from an extraction directory.

    overrides: optional {entry name: asset bytes} used instead of files/<name>
    (the unified kom_toolkit.py passes recompiled Lua / KIM / ESS here)."""
    overrides = overrides or {}
    meta_path = os.path.join(indir, 'kom_meta.json')
    if not os.path.isfile(meta_path):
        raise SystemExit('[-] %s missing: extract a KOM with kom_tool.py first'
                         % meta_path)
    meta = json.loads(open(meta_path).read())
    entries = [{k: e[k] for k in ENTRY_ATTRS} for e in meta['entries']]
    extra_entries = meta['entries']
    levels = [e.get('zlib_level', 6) for e in meta['entries']]
    hdr = meta['header']
    flag = hdr.get('flag_0x38', 1)
    reserved = bytes.fromhex(hdr.get('reserved_0x1c_0x34_hex') or '')

    files_dir = os.path.join(indir, 'files')
    raw_dir = os.path.join(indir, 'raw')

    # --- 1. bodies, in index order; recompute CompressedSize/Checksum/FileTime
    body_parts = []
    for i, e in enumerate(entries):
        rel = safe_rel_path(e['name'])
        if e['algorithm'] == 0:
            if bodies == 'stored':
                src = os.path.join(raw_dir, rel)
                if not os.path.isfile(src):
                    raise SystemExit('[-] --bodies stored: raw/%s missing '
                                     '(re-extract to create it)' % e['name'])
                blob = open(src, 'rb').read()
            else:
                src = os.path.join(files_dir, rel)
                if e['name'] in overrides:
                    asset = overrides[e['name']]
                else:
                    asset = open(src, 'rb').read()
                if len(asset) != e['size']:
                    # tolerate a user dropping the stored blob into files/
                    if (len(asset) == e['compressed_size']
                            and (zlib.adler32(asset) & M32) == int(e['checksum'], 16)):
                        print('[!] %s looks like the stored blob, not the asset '
                              '-- keeping it verbatim' % e['name'])
                        blob = asset
                    else:
                        # deliberate content modification: Size follows the asset
                        print('[*] %s: Size %d -> %d (asset modified)'
                              % (e['name'], e['size'], len(asset)))
                        e['size'] = len(asset)
                        blob = zlib.compress(asset,
                                             levels[i] if levels[i] is not None else 6)
                else:
                    blob = zlib.compress(asset, levels[i] if levels[i] is not None else 6)
        else:
            src = os.path.join(files_dir, rel)
            raw_src = os.path.join(raw_dir, rel)
            a3 = extra_entries[i].get('alg3') or {}
            if e['name'] in overrides:
                content = overrides[e['name']]
            else:
                content = open(src, 'rb').read() if os.path.isfile(src) else None
            unchanged = (content is not None
                         and a3.get('plain_adler32')
                         and ('%08x' % (zlib.adler32(content) & M32))
                         == a3['plain_adler32'])
            if unchanged and os.path.isfile(raw_src):
                blob = open(raw_src, 'rb').read()   # original ciphertext
            elif content is None:
                raise SystemExit('[-] %s: files/ entry missing' % e['name'])
            elif (len(content) == e['compressed_size']
                  and (zlib.adler32(content) & M32) == int(e['checksum'], 16)):
                blob = content                      # stored blob dropped in files/
            elif a3.get('ordinal') is not None:
                extra = {}
                if a3.get('pad_hex') is not None:
                    extra['pad'] = bytes.fromhex(a3['pad_hex'])
                if a3.get('A_hex'):
                    extra['A'] = bytes.fromhex(a3['A_hex'])
                if a3.get('B_hex'):
                    extra['B'] = bytes.fromhex(a3['B_hex'])
                if len(content) != e['size']:
                    print('[*] %s: Size %d -> %d (asset modified)'
                          % (e['name'], e['size'], len(content)))
                    e['size'] = len(content)
                blob, _ninfo = kom_alg3.encrypt_body(
                    content, a3['ordinal'],
                    level=a3.get('zlib_level', 6) or 6, **extra)
                print('[*] %s: re-encrypted Algorithm=3 body (%d -> %d bytes)'
                      % (e['name'], e['compressed_size'], len(blob)))
            else:
                raise SystemExit('[-] %s: no raw/ blob or alg3 metadata; '
                                 'cannot re-encrypt Algorithm=3 body'
                                 % e['name'])
        if len(blob) != e['compressed_size']:
            print('[*] %s: CompressedSize %d -> %d'
                  % (e['name'], e['compressed_size'], len(blob)))
            e['compressed_size'] = len(blob)
        new_ck = '%08x' % (zlib.adler32(blob) & M32)
        if new_ck != e['checksum']:
            print('[*] %s: Checksum %s -> %s (FileTime follows)'
                  % (e['name'], e['checksum'], new_ck))
            e['checksum'] = new_ck
            e['file_time'] = new_ck          # FileTime is a duplicate of Checksum
        body_parts.append(blob)

    # --- 2. index XML, re-serialized from the (possibly updated) entries
    xml = serialize_index_xml(entries)
    T = len(xml)
    ref = os.path.join(indir, 'Komfiles.xml')
    if os.path.isfile(ref):
        refb = open(ref, 'rb').read()
        if xml == refb:
            print('[+] index XML re-serialization is byte-exact (%d bytes)'
                  % T)
        else:
            print('[*] index XML differs from the extracted Komfiles.xml '
                  '(%d vs %d bytes) - continuing with the updated index'
                  % (T, len(refb)))

    # --- 3. index cipher + header gates, all rebuilt from scratch
    enc = encrypt_index(xml)
    adler = zlib.adler32(enc) & M32
    sft = sum(int(e['file_time'], 16) for e in entries) & M32
    count = len(entries)
    header = build_header(count, flag, sft, adler, T)
    if reserved and reserved != b'\x00' * len(reserved):
        header = header[:0x1c] + reserved + header[0x34:]

    idx, dwords, seed, key = derive_key(T)
    print('[+] repacked index: T=%#x key entry %d seed=%d '
          'key=SHA1("%d")=%s' % (T, idx, seed, seed, key.hex()))
    print('[+] header gates rebuilt: count=%d flag@0x38=%d '
          'sum(FileTime)=%#010x adler(stored index)=%#010x T=%#x'
          % (count, flag, sft, adler, T))

    out_data = header + enc + b''.join(body_parts)
    open(out, 'wb').write(out_data)
    print('[+] wrote %s (%d bytes = 0x48 + %d + %d)'
          % (out, len(out_data), T, sum(len(b) for b in body_parts)))

    # --- 4. self-check: the repacked container must pass every reader gate
    print('[*] verifying the repacked container with the full reader gates:')
    ok, _ = verify_kom(out)
    if ok:
        print('[+] REPACK OK: %s passes every reader gate' % out)
    else:
        raise SystemExit('[-] REPACK FAILED reader-gate verification')
    return 0


# ---------------------------------------------------------------------------
# roundtrip (one-command proof)
# ---------------------------------------------------------------------------

def cmd_roundtrip(kom, outdir=None, keep=False):
    src_sha = hashlib.sha256(open(kom, 'rb').read()).hexdigest()
    tmp = outdir or tempfile.mkdtemp(prefix='kom_rt_')
    print('[*] round-trip demo on %s (sha256 %s)' % (kom, src_sha))
    print('=== 1/2 extract ->')
    cmd_extract(kom, tmp)
    repacked = os.path.join(tmp, os.path.basename(kom) + '.repacked')
    print('=== 2/2 repack (bodies=assets: Algorithm=0 recompressed) ->')
    cmd_repack(tmp, repacked, bodies='assets')
    out_sha = hashlib.sha256(open(repacked, 'rb').read()).hexdigest()
    ok = out_sha == src_sha
    print('[%s] BYTE-IDENTICAL ROUND TRIP: %s' %
          ('+' if ok else '-', 'repacked sha256 %s %s original %s'
           % (out_sha, '==' if ok else '!=', src_sha)))
    if outdir or keep:
        print('[*] artifacts kept in %s' % tmp)
    elif not ok:
        print('[*] artifacts kept in %s' % tmp)
    else:
        import shutil
        shutil.rmtree(tmp)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------

def cmd_info(kom):
    data = open(kom, 'rb').read()
    hdr = parse_header(data)
    print('%s: %d bytes, magic %r' % (kom, len(data), hdr['magic']))
    for k in ('count', 'flag_0x38', 'sum_filetime', 'adler_index', 'table_size'):
        print('  %-14s = %#010x (%d)' % (k, hdr[k], hdr[k]))
    idx, dwords, seed, key = derive_key(hdr['table_size'])
    print('  index key     = entry %d {%#010x,%#010x,%#010x} -> '
          'SHA1("%d") = %s' % (idx, *dwords, seed, key.hex()))
    plain = decrypt_index(data, hdr)
    entries = parse_index_xml(plain)
    alg = {}
    for e in entries:
        alg[e['algorithm']] = alg.get(e['algorithm'], 0) + 1
    print('  index         = Komfiles.xml, %d <File> entries, Algorithm %s'
          % (len(entries), dict(sorted(alg.items()))))
    print('  body base     = %#x, EOF must equal 0x48+T+sum(CompressedSize)'
          % (HEADER_SIZE + hdr['table_size']))
    return 0


# ---------------------------------------------------------------------------
# multi-magic index codecs + synthetic round-trip (goal #719 / intent #1137)
#
# The depacked new build's kom_open 0x372e40 decrypts the index table by
# magic: V.0.3 -> plaintext (0x374262), V.0.4 -> 12-byte-period u32 XOR
# (0x376ad0), V.0.5 .. V.1.0 -> SHA1('%u' of the three summed key-entry
# dwords) -> canonical Blowfish-ECB over T&~7 bytes (0x376e40).  The key
# entry is always g_kom_key_table[(T%200)+1] (0x3f7b0e0 new / 0x3d29520 old).
# `synthetic` below builds a minimal container of every magic and proves the
# encrypt/decrypt pair round-trips (structure only: it is not a game asset).
# ---------------------------------------------------------------------------
KOM_MAGICS = (
    (b'KOG GC TEAM MASSFILE V.0.3.', 0, 'plain'),
    (b'KOG GC TEAM MASSFILE V.0.4.', 0, 'xor12'),
    (b'KOG GC TEAM MASSFILE V.0.5.', 0, 'blowfish'),
    (b'KOG MASSFILE V.0.6.', 6, 'blowfish'),
    (b'KOG MASSFILE V.0.7.', 7, 'blowfish'),
    (b'KOG MASSFILE V.0.8.', 8, 'blowfish'),
    (b'KOG MASSFILE V.0.9.', 9, 'blowfish'),
    (b'KOG MASSFILE V.1.0.', 10, 'blowfish'),
)


def _key_entry_bytes(table_size):
    """The raw 12-byte g_kom_key_table[(T%200)+1] entry (3 LE u32 dwords)."""
    kt = bytes.fromhex(kid.KEYTABLE_HEX)
    idx = (table_size % 200) + 1
    return kt[idx * 12: idx * 12 + 12]


def xor12(buf):
    """V.0.4 index cipher (0x376ad0): 12-byte (3-dword) repeating XOR over
    EVERY byte of the table, including the T%4 tail (the tail uses the low
    bytes of the next XORed dword, so byte i is XORed with key byte i%12).
    Encryption and decryption are the same operation."""
    key = _key_entry_bytes(len(buf))
    return bytes(b ^ key[i % 12] for i, b in enumerate(buf))


def encrypt_index_magic(plain, cipher):
    T = len(plain)
    if cipher == 'plain':
        return bytes(plain)
    if cipher == 'xor12':
        return xor12(plain)
    if cipher == 'blowfish':
        _, _, _, key = derive_key(T)
        return KogBlowfish(key).ecb_encrypt(plain[:T & ~7]) + plain[T & ~7:]
    raise ValueError('unknown index cipher %r' % cipher)


def decrypt_index_magic(stored, cipher):
    T = len(stored)
    if cipher == 'plain':
        return bytes(stored)
    if cipher == 'xor12':
        return xor12(stored)
    if cipher == 'blowfish':
        _, _, _, key = derive_key(T)
        return KogBlowfish(key).ecb_decrypt(stored[:T & ~7]) + stored[T & ~7:]
    raise ValueError('unknown index cipher %r' % cipher)


def parse_header_any(data):
    """Header parse that accepts every KOM magic of the new build."""
    if len(data) < HEADER_SIZE:
        raise SystemExit('[-] file smaller than the 0x48-byte KOM header')
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]
    magic = data[:max(len(m) for m, _, _ in KOM_MAGICS)].rstrip(b'\x00')
    for m, ver, cipher in KOM_MAGICS:
        if magic == m:
            return {
                'magic': m.decode('ascii'), 'version': ver, 'cipher': cipher,
                'count': u32(0x34), 'flag_0x38': u32(0x38),
                'sum_filetime': u32(0x3c), 'adler_index': u32(0x40),
                'table_size': u32(0x44),
            }
    raise SystemExit('[-] unknown KOM magic %r' % magic)


def _synthetic_entry(name, payload):
    blob = zlib.compress(payload, 6)
    cs = zlib.adler32(blob) & M32
    return {
        'name': name,
        'size': len(payload),
        'compressed_size': len(blob),
        'checksum': '%08x' % cs,
        'file_time': '%08x' % cs,
        'algorithm': 0,
        'mapped_id': '!MG!3Orn',
    }, blob


def build_synthetic(magic, cipher, entries, bodies, flag=1):
    plain = serialize_index_xml(entries)
    stored = encrypt_index_magic(plain, cipher)
    T = len(plain)
    hdr = bytearray(HEADER_SIZE)
    hdr[0:len(magic)] = magic
    sft = sum(int(e['file_time'], 16) for e in entries) & M32
    struct.pack_into('<5I', hdr, 0x34, len(entries), flag, sft,
                     zlib.adler32(stored) & M32, T)
    return bytes(hdr) + stored + b''.join(bodies)


def cmd_synthetic():
    """Round-trip a minimal container of each of the eight KOM magics."""
    ok_all = True
    for magic, ver, cipher in KOM_MAGICS:
        # shift the index length to T%8 == 3 so both the Blowfish plaintext
        # tail (3 bytes) and the XOR partial dword tail are exercised.
        suffix = 0
        while True:
            name = 'SYNTH_' + ('x' * suffix) + '.lua'
            e0, b0 = _synthetic_entry(name, b'-- synthetic ' + magic + b'\n' * 7)
            e1, b1 = _synthetic_entry('SECOND.txt', b'second body')
            entries, bodies = [e0, e1], [b0, b1]
            T = len(serialize_index_xml(entries))
            if T % 8 == 3 or suffix > 8:
                break
            suffix += 1
        buf = build_synthetic(magic, cipher, entries, bodies)
        hdr = parse_header_any(buf)
        plain = decrypt_index_magic(
            buf[HEADER_SIZE:HEADER_SIZE + hdr['table_size']], cipher)
        got = parse_index_xml(plain)
        body_base = HEADER_SIZE + hdr['table_size']
        body_ok = True
        off = 0
        for e, blob in zip(entries, bodies):
            seg = buf[body_base + off: body_base + off + e['compressed_size']]
            off += e['compressed_size']
            body_ok = body_ok and seg == blob
        checks = [
            hdr['magic'] == magic.decode('ascii'),
            hdr['version'] == ver,
            plain == serialize_index_xml(entries),
            len(got) == len(entries),
            (zlib.adler32(buf[HEADER_SIZE:HEADER_SIZE + hdr['table_size']])
             & M32) == hdr['adler_index'],
            body_ok,
            body_base + off == len(buf),
            len(plain) % 8 == 3,
        ]
        ok = all(checks)
        ok_all = ok_all and ok
        print('[%s] %-30s version=%2d cipher=%-8s T=%d (T%%8=%d) %s'
              % ('+' if ok else '-', magic.decode('ascii'), ver, cipher, T,
                 T % 8, 'round-trip OK' if ok else 'FAILED %r' % checks))
    print('[%s] synthetic multi-magic index codec round-trip'
          % ('+' if ok_all else '-'))
    return 0 if ok_all else 1


def main():
    ap = argparse.ArgumentParser(
        description="KOG MASSFILE V.1.0 (KOM) extractor/repacker")
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('info', help='print header/index summary')
    p.add_argument('kom')
    p = sub.add_parser('verify', help='run every reader gate + blob checksums')
    p.add_argument('kom')
    p = sub.add_parser('extract', help='extract all entries to a directory tree')
    p.add_argument('kom')
    p.add_argument('-o', '--outdir', required=True)
    p = sub.add_parser('repack', help='repack an extraction dir into a KOM')
    p.add_argument('indir')
    p.add_argument('-o', '--out', required=True)
    p.add_argument('--bodies', choices=('assets', 'stored'), default='assets',
                   help='assets: re-create Algorithm=0 bodies by zlib-compressing '
                        'the extracted assets; stored: use the preserved raw blobs')
    p = sub.add_parser('synthetic', help='round-trip a minimal container of every KOM magic')
    p = sub.add_parser('roundtrip', help='extract + repack + byte-compare demo')
    p.add_argument('kom')
    p.add_argument('-o', '--outdir', default=None,
                   help='keep extraction/repack artifacts in this directory')
    p.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    if args.cmd == 'info':
        return cmd_info(args.kom)
    if args.cmd == 'verify':
        ok, _ = verify_kom(args.kom)
        print('[%s] %s %s all reader gates' %
              ('+' if ok else '-', args.kom, 'PASSES' if ok else 'FAILS'))
        return 0 if ok else 1
    if args.cmd == 'extract':
        return cmd_extract(args.kom, args.outdir)
    if args.cmd == 'repack':
        return cmd_repack(args.indir, args.out, bodies=args.bodies)
    if args.cmd == 'roundtrip':
        return cmd_roundtrip(args.kom, args.outdir, keep=args.keep)
    if args.cmd == 'synthetic':
        return cmd_synthetic()
    return 2


if __name__ == '__main__':
    sys.exit(main())
