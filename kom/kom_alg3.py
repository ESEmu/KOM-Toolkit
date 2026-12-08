#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""
kom_alg3.py -- KOM V.1.0 Algorithm-3 body codec for the Elsword x2.exe

Fully reverse-engineered from the depacked latest build x2_sec1_depacked.bin,
where RVA = file offset + 0x1000 (goals #719 / #720).  Self-contained, standard
library only.  It contains no network code and reads/writes no sample binaries.

Algorithm (validated on 730/730 Algorithm-3 bodies of the operator sample
data036.kom; each decrypts and inflates to exactly its index Size):

  Ordinal  Every entry's canonical 8-char MappedID maps to an ordinal 0..299
           (deterministic; 274 distinct ordinals for 730 data036 entries).
           S = sum of the five little-endian dwords of record[ordinal] in the
           5-dword table (RVA 0x3f7bd60 in the shipped game build; the S
           values for ordinals 0..299 are embedded below).
  Key      32-byte AES-256 key K derived from S (RVA 0x383fc0 loop):
             for i in 0..31:
               x = (i ^ S)
               x = (x*0x45d9f3b) ^ ((x*0x45d9f3b) >> 16)     (twice)
               x = x % (S+1)
               x = fmix32(x)        # x^=x>>16; *0x85ebca6b; x^=x>>13;
                                    # *0xc2b2ae35; x^=x>>16
               row, col = y % 61, y & 31
               K[i] = ror8((((TBL61_dec[row][col] ^ 0xa7) - 0x5d) & 0xff), 3) ^ 0x4d
           TBL61_dec = AES-256-CBC decrypt of the 61x48-byte table at RVA
           0x4310800 with the fixed key/IV at 0x383dfa (helper RVA 0x383db0).
  Layout    N = CompressedSize - 0x20.  Two 16-byte blocks are inserted into
           the AES-CBC ciphertext C at off1 (RVA 0x383af0):
             off1 = min(N/4 + (h&0xff)%(N/8), N-0x20)
             off2 = min((h>>8&0xff)%(N/8) + 3N/4, N-0x10), fixup o2<=o1+0x10
                    -> o2=o1+0x20 (clamped), h = fmix32(S)
             body = C[0:off1] + A + C[off1:off2] + B + C[off2:N]
             A = body[off1:off1+16], B = body[off2+0x10:off2+0x20]
  IV        16 bytes: IV[i] = A[i] ^ B[i] ^ S[(i & 3)]   (S little-endian)
  Plaintext AES-256-CBC decrypt(K, IV, C) -> zlib stream (level 6) padded with
            random bytes to a 16-byte multiple; zlib.decompress -> Size bytes.
            The reader's final stage is the stock zlib uncompress at RVA
            0x3b78a10, so the plaintext is an ordinary zlib deflate stream.

This module is reused by kom_tool.py; it only processes operator-provided KOM
data and contained assets, never sample code.
"""
import base64
import struct
import zlib

M32 = 0xFFFFFFFF
TBL61_B64 = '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'
S_TABLE_B64 = 'AAAAANo96CrUX2g/Bkf3esK6ZsInZp3XSKWdSaGEJmolRgxniHGNEThJaGGF95KHH3AREdF+qrY99txAv3FIwXKTIMl9Pg1Vlqa9G8vjrU7admVYt4+jMSzeDxMDJtUWc117sjXy1ESDqqPV2E9S9UPDx/9dYjM3N5VXII4A2p2G6ORog9e2nT50yqh+Yi8c9oTeoH2a1Ppyduc+xOPY5V2+BTXoBWURjlVcUTQXkBG+GHQcZPPTX+XyESYt1qa/Tr2Pwvr29EYBbZV+SEMCSyH7WjPLXUh03UU2pqjX6wkaLQVZuQIz7YM2SUHnpUtcWMAWWK9GizlYzkAYbsOmjjBIABUDYmk+I+XSB1PDRWkYCPEVnuj+lI1wEeolcmw3D/3XaqVL8nNO/l4TPA3J2D/xU9bgpHslfcYQr9qhM9O5M8SpeNmxgZ1o5BYt/wW42O/DLwaWPmbLHVEDIsx8WKlThnSLuKuxZ84X/pDKoVJWwHjEaWkUBlMo9mQdvtRRiXKEmtCiZUx7utYon49P3HYrjPZVeR17HdY17p4djBYXbf7YD/NvmRdeRlShrgTAToRJIXixfHAbllCgI2Upuhysb5jrFadaQJCl0KSmNklp6G4ALCq9Qe0HDaf/H05B3IfvDGld0XUt/JFNEZuSUvGggz7K57SFmAHTaQZcTuJpQS8PtEiFj0GY5QHRjedaVYPIopt4xTwD+9XZzb9NOSQrB6Gkj//gUGRVnS9Gn6lFt7m4yDMhVKbV/kxQDGoHiwes7Q4oLhm6wkY353hha0HWVRPikEZdRa0DpKzhQ5t8iXwfDeu0Aw8i1kUoIVayXKB/leqSLY7b+8LqgeoFe2uWPh1DdRUvqlFyIxwnKiKhafE9YvhJSSDQkD5zL1LCgqaGkFYpti2loNkCBafRltM3CAwS3mH+XRJTRVtdsKZ/TokOAFAaLxFkt0HnN7yn3tpixCGeYCInVOr3DMqxCo3i66LLJ4anAcFor4RvputT/nqbVw0HXct9ITuCNcpjtCNPY0yN9ybMfOlFfaQT+hO8GS2w22j3rM75QhwMzSOTLxvKDBO2Vsx8pj/XWt5BSLnbFD1B37vy7N6gyY5Ty2n9ZaIbAtXc6zG6RxV8gCdQDWc4z4h2X2+f66UHHCcMR88MZmAuAxnvtEw5CDrVabMcg8cqJzRK07cZWZLiGyBEAooqD6EttzZE8XKOACvWZOrI8AJC4FhN5AIF9LFtx7aZeKrcO/lFPKBxGoKGZMS6B/URw7FptpP9TLujrN3Hre0ul3Osz2iirVMkwcO+0KeV7fGusYgvGzlbMrHiXJsjdNSiI/aj2V+b4AKiVghoveuto7ES98VD2010c4+wgumLQa14G7gFGmD+/ty11mlVPx2tJok4hdDHB5tgjYTB1tGHZSoNk37PVOTSc7SBtSh+lKmKUqvpuVm7M1heegMrCbgsox4rkSGCbAn/UK85eVqOBYAAcWH4+JAIckdwm252nuoaJfIkkJLgLSAYRil10DJubkS0aI/mHK9ndfQK26tYEHpSkAnjTxXmSGZCrvZUBK9rSTZxV3/apBOk5tXXGiLvMFMOFdlVZewNrdux'

# ---------------------------------------------------------------------------
# AES-256 (FIPS-197; T-table decrypt + straightforward encrypt)
# ---------------------------------------------------------------------------
def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xff

def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        b >>= 1
        a = _xtime(a)
    return r

def _inv(a):
    if a == 0:
        return 0
    r = 1
    for _ in range(254):
        r = _gmul(r, a)
    return r

def _rotl8(x, s):
    return ((x << s) | (x >> (8 - s))) & 0xff

SBOX = [0] * 256
for _a in range(256):
    _i = _inv(_a)
    SBOX[_a] = (_i ^ _rotl8(_i, 1) ^ _rotl8(_i, 2) ^ _rotl8(_i, 3)
                ^ _rotl8(_i, 4) ^ 0x63) & 0xff
INV_SBOX = [0] * 256
for _i in range(256):
    INV_SBOX[SBOX[_i]] = _i

TD = [[0] * 256 for _ in range(4)]
_COEF = [(0x0e, 0x09, 0x0d, 0x0b), (0x0b, 0x0e, 0x09, 0x0d),
         (0x0d, 0x0b, 0x0e, 0x09), (0x09, 0x0d, 0x0b, 0x0e)]
for _x in range(256):
    _s = INV_SBOX[_x]
    for _j in range(4):
        _c = _COEF[_j]
        TD[_j][_x] = ((_gmul(_s, _c[0]) << 24) | (_gmul(_s, _c[1]) << 16)
                      | (_gmul(_s, _c[2]) << 8) | _gmul(_s, _c[3]))

def _sub_word(w):
    return ((SBOX[(w >> 24) & 0xff] << 24) | (SBOX[(w >> 16) & 0xff] << 16)
            | (SBOX[(w >> 8) & 0xff] << 8) | SBOX[w & 0xff])

def _rot_word(w):
    return ((w << 8) | (w >> 24)) & 0xffffffff

def _imc_word(x):
    a0 = (x >> 24) & 0xff; a1 = (x >> 16) & 0xff
    a2 = (x >> 8) & 0xff; a3 = x & 0xff
    return ((_gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)) << 24 |
            (_gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)) << 16 |
            (_gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)) << 8 |
            (_gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)))

def expand_key(key):
    nk = 8
    nr = 14
    w = [int.from_bytes(key[4 * i:4 * i + 4], 'big') for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = _sub_word(_rot_word(t)) ^ (rcon << 24)
            rcon = _xtime(rcon)
        elif i % nk == 4:
            t = _sub_word(t)
        w.append(w[i - nk] ^ t)
    dw = [None] * 14
    for r in range(1, 14):
        dw[r] = [_imc_word(w[4 * r + i]) for i in range(4)]
    return (w, dw)

def decrypt_block(block, keys):
    w, dw = keys
    a0 = int.from_bytes(block[0:4], 'big') ^ w[56]
    a1 = int.from_bytes(block[4:8], 'big') ^ w[57]
    a2 = int.from_bytes(block[8:12], 'big') ^ w[58]
    a3 = int.from_bytes(block[12:16], 'big') ^ w[59]
    for r in range(13, 0, -1):
        k = dw[r]
        b0 = TD[0][(a0 >> 24) & 0xff] ^ TD[1][(a3 >> 16) & 0xff] ^ TD[2][(a2 >> 8) & 0xff] ^ TD[3][a1 & 0xff] ^ k[0]
        b1 = TD[0][(a1 >> 24) & 0xff] ^ TD[1][(a0 >> 16) & 0xff] ^ TD[2][(a3 >> 8) & 0xff] ^ TD[3][a2 & 0xff] ^ k[1]
        b2 = TD[0][(a2 >> 24) & 0xff] ^ TD[1][(a1 >> 16) & 0xff] ^ TD[2][(a0 >> 8) & 0xff] ^ TD[3][a3 & 0xff] ^ k[2]
        b3 = TD[0][(a3 >> 24) & 0xff] ^ TD[1][(a2 >> 16) & 0xff] ^ TD[2][(a1 >> 8) & 0xff] ^ TD[3][a0 & 0xff] ^ k[3]
        a0, a1, a2, a3 = b0, b1, b2, b3
    b0 = ((INV_SBOX[(a0 >> 24) & 0xff] << 24) | (INV_SBOX[(a3 >> 16) & 0xff] << 16)
          | (INV_SBOX[(a2 >> 8) & 0xff] << 8) | INV_SBOX[a1 & 0xff]) ^ w[0]
    b1 = ((INV_SBOX[(a1 >> 24) & 0xff] << 24) | (INV_SBOX[(a0 >> 16) & 0xff] << 16)
          | (INV_SBOX[(a3 >> 8) & 0xff] << 8) | INV_SBOX[a2 & 0xff]) ^ w[1]
    b2 = ((INV_SBOX[(a2 >> 24) & 0xff] << 24) | (INV_SBOX[(a1 >> 16) & 0xff] << 16)
          | (INV_SBOX[(a0 >> 8) & 0xff] << 8) | INV_SBOX[a3 & 0xff]) ^ w[2]
    b3 = ((INV_SBOX[(a3 >> 24) & 0xff] << 24) | (INV_SBOX[(a2 >> 16) & 0xff] << 16)
          | (INV_SBOX[(a1 >> 8) & 0xff] << 8) | INV_SBOX[a0 & 0xff]) ^ w[3]
    return b''.join(x.to_bytes(4, 'big') for x in (b0, b1, b2, b3))

def encrypt_block(block, keys):
    w, _ = keys
    s = [block[i] ^ ((w[i // 4] >> (24 - 8 * (i % 4))) & 0xff) for i in range(16)]
    for rnd in range(1, 14):
        s = [SBOX[x] for x in s]
        s = [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]  # ShiftRows (col-major)
        # MixColumns
        o = [0] * 16
        for c in range(4):
            a0, a1, a2, a3 = s[4 * c:4 * c + 4]
            o[4 * c + 0] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
            o[4 * c + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
            o[4 * c + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
            o[4 * c + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        s = o
        s = [s[i] ^ ((w[4 * rnd + i // 4] >> (24 - 8 * (i % 4))) & 0xff) for i in range(16)]
    s = [SBOX[x] for x in s]
    s = [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]
    s = [s[i] ^ ((w[4 * 14 + i // 4] >> (24 - 8 * (i % 4))) & 0xff) for i in range(16)]
    return bytes(s)

def cbc_decrypt(key, iv, data):
    keys = expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        if len(blk) < 16:
            break
        p = decrypt_block(blk, keys)
        out += bytes(a ^ b for a, b in zip(p, prev))
        prev = blk
    return bytes(out)

def cbc_encrypt(key, iv, data):
    keys = expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        c = encrypt_block(blk, keys)
        out += c
        prev = c
    return bytes(out)

# ---------------------------------------------------------------------------
# game-build constants (embedded; from the shipped x2.exe sections)
# ---------------------------------------------------------------------------
TBL61 = base64.b64decode(TBL61_B64)          # RVA 0x4310800, 61*48 bytes
S_TABLE = struct.unpack('<300I', base64.b64decode(S_TABLE_B64))
FIXED_KEY = bytes([0xd8, 0x2d, 0x21, 0x2e, 0xf3, 0xc3, 0x6b, 0xe0,
                   0x49, 0x25, 0x65, 0xa7, 0xcf, 0xa0, 0xa4, 0xe1,
                   0xbe, 0x39, 0x94, 0x59, 0x47, 0x8d, 0x50, 0xbe,
                   0x8d, 0x6c, 0xf1, 0x36, 0xbc, 0x83, 0xde, 0x42])
FIXED_IV = bytes([0x8d, 0xa0, 0x2d, 0xa4, 0x59, 0x2e, 0xa7, 0xd8,
                  0x25, 0xc3, 0xc3, 0xe0, 0xe1, 0xd8, 0xf3, 0x2d])
_ROW_CACHE = {}
_KS_CACHE = {}
_RK_CACHE = {}


def _plain_row(row):
    v = _ROW_CACHE.get(row)
    if v is None:
        v = cbc_decrypt(FIXED_KEY, FIXED_IV, TBL61[row * 48:(row + 1) * 48])[:32]
        _ROW_CACHE[row] = v
    return v


def _keybyte(row, col):
    v = _plain_row(row)[col]
    v ^= 0xa7
    v = (v - 0x5d) & 0xff
    v = ((v >> 3) | ((v << 5) & 0xff)) & 0xff
    v ^= 0x4d
    return v


def _fmix32(x):
    x &= M32
    x ^= x >> 16
    x = (x * 0x85ebca6b) & M32
    x ^= x >> 13
    x = (x * 0xc2b2ae35) & M32
    x ^= x >> 16
    return x & M32


def keystream(S):
    v = _KS_CACHE.get(S)
    if v is not None:
        return v
    out = bytearray()
    div = S + 1
    if div == 0:
        div = 1 << 32
    for i in range(32):
        x = (i ^ S) & M32
        t = (x * 0x45d9f3b) & M32
        x = (t ^ (t >> 16)) & M32
        t = (x * 0x45d9f3b) & M32
        x = (t ^ (t >> 16)) & M32
        x %= div
        y = _fmix32(x)
        out.append(_keybyte(y % 61, y & 31))
    v = bytes(out)
    _KS_CACHE[S] = v
    return v


def offsets_for(S, compressed_size):
    """RVA 0x383af0: returns (off1, off2)."""
    N = compressed_size - 0x20
    h = _fmix32(S)
    h0 = h & 0xff
    h1 = (h >> 8) & 0xff
    q8 = N // 8
    q4 = N // 4
    if q8 >= 1:
        off1 = q4 + h0 % q8
        blocks = q8
    else:
        off1 = q4
        blocks = 1
    off2 = (h1 % blocks) + (3 * N) // 4
    if off1 >= (N - 0x20) & M32:
        off1 = (N - 0x20) & M32
    if off2 >= (N - 0x10) & M32:
        off2 = (N - 0x10) & M32
    if off2 <= off1 + 0x10:
        off2 = off1 + 0x20
        if off2 >= (N - 0x10) & M32:
            off2 = (N - 0x10) & M32
    return off1, off2


def decrypt_body(body, ordinal):
    """Decrypt one Algorithm-3 body for a given table ordinal.
    Returns (plaintext_with_padding, info_dict) or raises ValueError."""
    if not (0 <= ordinal < len(S_TABLE)):
        raise ValueError('ordinal out of range')
    S = S_TABLE[ordinal]
    if S == 0:
        raise ValueError('ordinal %d has an all-zero record' % ordinal)
    cs = len(body)
    if cs <= 0x20 or cs % 16:
        raise ValueError('bad CompressedSize')
    off1, off2 = offsets_for(S, cs)
    if off1 + 16 > cs or off2 + 0x20 > cs:
        raise ValueError('offsets out of range')
    A = body[off1:off1 + 16]
    B = body[off2 + 0x10:off2 + 0x20]
    sb = struct.pack('<I', S)
    iv = bytes(A[i] ^ B[i] ^ sb[i & 3] for i in range(16))
    C = body[0:off1] + body[off1 + 16:off2 + 16] + body[off2 + 32:cs]
    if len(C) % 16:
        raise ValueError('ciphertext not block aligned')
    ks = keystream(S)
    plain = cbc_decrypt(ks, iv, C)
    return plain, dict(ordinal=ordinal, S=S, off1=off1, off2=off2,
                       iv=iv, A=A, B=B, key=ks, ciphertext=C,
                       plain_padded=plain)


def find_plaintext(body, expected_size, max_ordinal=300):
    """Brute-force the ordinal 0..max_ordinal-1; validate by zlib inflate ==
    expected_size.  Returns (plaintext, info) or None.
    Uses a cheap first-block zlib-header (CMF==0x78) prefilter."""
    cs = len(body)
    if cs <= 0x20 or cs % 16:
        return None
    for ordinal in range(max_ordinal):
        S = S_TABLE[ordinal]
        if S == 0:
            continue
        off1, off2 = offsets_for(S, cs)
        if off1 + 16 > cs or off2 + 0x20 > cs:
            continue
        head = (body[0:off1] + body[off1 + 16:off2 + 16]
                + body[off2 + 32:cs])[:16]
        if len(head) < 16:
            continue
        A = body[off1:off1 + 16]
        B = body[off2 + 0x10:off2 + 0x20]
        sb = struct.pack('<I', S)
        iv = bytes(A[i] ^ B[i] ^ sb[i & 3] for i in range(16))
        # cheap check on the first decrypted block only
        p0 = decrypt_block(head, _rk(S))
        p0 = bytes(x ^ y for x, y in zip(p0, iv))
        if p0[0] != 0x78 or ((p0[0] << 8) | p0[1]) % 31 != 0:
            continue
        try:
            plain, info = decrypt_body(body, ordinal)
            out = zlib.decompress(plain)
        except Exception:
            continue
        if len(out) == expected_size:
            return out, info
    return None


def _rk(S):
    v = _RK_CACHE.get(S)
    if v is None:
        v = expand_key(keystream(S))
        _RK_CACHE[S] = v
    return v


def encrypt_body(asset, ordinal, level=6, pad=b'', A=None, B=None):
    """Re-encrypt an asset into an Algorithm-3 body (used only when a user
    replaces an asset; an untouched extraction repacks from raw/ verbatim).
    `pad` is appended after the zlib stream to reach a 16-byte multiple; `A`
    and `B` are the two inserted 16-byte blocks (random if not given)."""
    S = S_TABLE[ordinal]
    z = zlib.compress(asset, level)
    clen = (len(z) + 15) // 16 * 16
    c_stream = z + pad[:clen - len(z)] if clen > len(z) else z
    if len(c_stream) < clen:
        c_stream += b'\x00' * (clen - len(c_stream))
    cs = clen + 0x20
    off1, off2 = offsets_for(S, cs)
    if A is None or len(A) != 16:
        import os
        A = os.urandom(16)
    if B is None or len(B) != 16:
        import os
        B = os.urandom(16)
    sb = struct.pack('<I', S)
    iv = bytes(A[i] ^ B[i] ^ sb[i & 3] for i in range(16))
    C = cbc_encrypt(keystream(S), iv, c_stream)
    if len(C) != clen:
        raise ValueError('ciphertext length mismatch')
    body = C[0:off1] + A + C[off1:off2] + B + C[off2:clen]
    assert len(body) == cs
    return body, dict(ordinal=ordinal, S=S, off1=off1, off2=off2,
                      iv=iv, A=A, B=B, level=level, pad=c_stream[len(z):])


if __name__ == '__main__':
    # FIPS-197 C.3 self-test (AES-256)
    _k = bytes(range(32))
    _pt = bytes.fromhex('00112233445566778899aabbccddeeff')
    _ct = bytes.fromhex('8ea2b7ca516745bfeafc49904b496089')
    _keys = expand_key(_k)
    assert decrypt_block(_ct, _keys) == _pt, 'AES-256 decrypt self-test failed'
    assert encrypt_block(_pt, _keys) == _ct, 'AES-256 encrypt self-test failed'
    assert cbc_encrypt(_k, bytes(16), _pt) == bytes(
        a ^ b for a, b in zip(_ct, bytes(16)))
    print('kom_alg3 self-test OK (AES-256 FIPS-197 C.3)')
