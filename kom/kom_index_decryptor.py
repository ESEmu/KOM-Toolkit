#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""
kom_index_decryptor.py — decrypt + validate the index of a KOG 'MASSFILE V.1.0.'
KOM container (Elswords x2.exe asset archive, e.g. data036.kom).

Reverse-engineered from unpacked_x2.exe (the older client build, attached to this
task) and validated end-to-end offline on the operator-provided sample
data036.kom (sha256 45a15df1...8abb, 41,356,584 B):

  [+] header Adler-32 oracle: zlib adler32 over the RAW ENCRYPTED index region
      data[0x48 : 0x48+u32@0x44] == u32@0x40                     (0xc1f40ba6)
  [+] decrypted index parses as 746-entry 'Komfiles.xml' == u32@0x34 (746)
  [+] sum(FileTime attrs) == u32@0x3c                             (0x357c0c4e)
  [+] 0x48 + u32@0x44 + sum(CompressedSize attrs) == file size    (exact EOF)
  [+] all 16 plaintext-zlib body islands (Algorithm="0") land exactly on
      entry boundaries; 16/16 Size == zlib-decompressed length

ALGORITHM (goals #718/#719):
  header (0x48 bytes):
    +0x00  'KOG MASSFILE V.1.0.' (19 chars, NUL-padded)
    +0x34  u32  file count                      (checked == number of <File>)
    +0x38  u32  1 (flag, purpose unknown)
    +0x3c  u32  sum of all FileTime attributes (hex-parsed, mod 2^32)
    +0x40  u32  adler32 of the ENCRYPTED index region (see oracle above)
    +0x44  u32  index length L; index = data[0x48 : 0x48+L]; body at 0x48+L
  index cipher (client funcs: schedule 0x38f520, encrypt 0x38f770,
               decrypt 0x38fbb0, ECB 0x38fff0, caller 0x36f800):
    - Blowfish with the standard pi-digit P-array/S-boxes
      (unpacked_x2.exe 0x3d2fc20 / 0x3d2fc70) but a NON-CANONICAL
      canonical Blowfish round dataflow (see KogBlowfish below);
    - ECB, 8-byte blocks, big-endian halves, only floor(L/8) blocks
      encrypted — the last L%8 bytes are stored PLAINTEXT in the file;
    - key = SHA1('%u' % ((d0+d1+d2) & 0xffffffff)) where {d0,d1,d2} are the
      three LE u32s of g_kom_key_table[(L % 200) + 1]
      (201 x 12-byte table @0x3d29520, embedded below);
      NOTE: V.1.0 sums ALL THREE dwords — the older client's V.0.5-0.7 path
      summed only dword[1]+dword[2] (0x36f800), which provably fails here
      (1 of 14 key/flavor combinations tested produces XML).
  entry (XML <File .../> attributes, parsed by client 0x36afc0):
    Name, Size, CompressedSize, Checksum, FileTime, Algorithm, MappedID
    - Checksum = adler32 of the STORED body blob (verified 746/746); FileTime is a
      string duplicate of Checksum in 746/746 entries, so sum(FileTime) = u32@0x3c
      is really the sum of the per-file stored-blob adler32s;
    - Algorithm: 0 = stored plaintext zlib, 3 = encrypted payload (bulk);
    - per-file body = data[0x48+L+cum(CompressedSize) : ...+CompressedSize].

This script only reads the operator-provided sample KOM (allowed by the
task's operation constraints). Usage:
    python3 kom_index_decryptor.py <file.kom> [-o out.xml]
"""
import argparse
import hashlib
import struct
import sys
import zlib

M32 = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# g_kom_key_table @ RVA 0x3d29520 (unpacked_x2.exe): 201 x 12-byte entries,
# entry 0 all-zero (index is 1-based: (table_size % 200) + 1).
# Transcribed from a single 2412-byte re_bytes read (evidence_sha256
# 36556f5bcbefdb8537c809a52cfbe89df702b3f8886ba49b1d67f1803cb81eca);
# cross-validated byte-exact against two independent prior transcriptions
# and fresh anchor reads of entries 0/1/44/45.
# ---------------------------------------------------------------------------
KEYTABLE_HEX = (
    '00000000000000000000000085b0bf3f7cac87b044785c46f3833443cec46fb029267c4875fbb2449576a0af611bcc49d568084560613aaeb8c55c4a30633a45942bfcad2581cb4af8a966455271f8ad4498824c480dff45411884ad79cf9e4c72c1054642ca28ab5665c74c2c857b4674cd08abb914564ee814a44980b01daabf03614e722da4497059b6a95cc3c04ea970704abc4247a832e13a4f7ca7e74ade1c71a6c4df3d4fae910f4b13d33ba6253cd14f65bc0d4ca4fc35a698729c523140df4d12becca4bef6145397f0294e46e29ca454339253d63c684f74ccafa2b8ef8e540bfac44feecd32a13da0f854230ff44f4e23e59f63ccb15594b2a0538f2ecd9ffabfb555f552b8540c74969eb941ce55059eca549672cf9d2ca8ff559ca00a5541e8c19d4d715956541c3057ccb0aa9c0adeeb578426f658b218239c6147ca5864bd4d59c3f7b09b1d67fc583aad085a1e5fc399cee41f59049bc45ac57e76993097125a61cd805b532d5d996f2c245a94b9985c5a09269827cdc05ae2b4d25f3d38b9973df9125bd930ae61468e8696515a995cb19925648600869617769a5e4e2f366430f743964c589c5e292c5f64aff0f995a49daf5f21fd62641c82b095b129e75f03128265b2b5e99435bc296039f9d96593697794ade15a603edbde6576e853946f169961afb2e065fdaff693ec4daa623fadee666395af93bf9f3364ac753168f2455f93d5998564116a0269671f42924782a7647d8457694c1bdf915d8948657952d6698a0e348fc09b26669376bd6baa5e128fb2cd826681fb726c96567f8eacc61767da4e766ccce8c48d9f5db9671d148a6c0b6d998da54eff68249a8e6d8ab2a38abaae0169f03a6c6e81354b8a113b7169ea2f396fd7c3e8884b4eff6cf46c756fdef062867788376db936826fb99c318570b7786e0a4bb77024640c8540b1a971845e7871cacccb84024514732bb73b72206d0a84b70cf1762a1c30730ab8b083c2b354794f652f74449f8e83ae0d1a7bc2ade17419695a834986837c123a5176f4402f83b070267dc84092775c1df68213ebb37e421d697878c51c823fa9247fe3f29f78f1701780b4f3ba7f6cfefd782930537ffbfd38807b8373794c03dc7eb6ad6f806231467a0f69a87e1cf1a284167e8a7bf3def87d0068f4841a48d17c8157887ddd81b0877ef3d27c777f387b92e7b187cfe2007d9cdc227a261cc0874d3e397db7dfc979a629b98edf9b127e2f0489797a1cad8fd70c487feb327c79f1ae4f906e06ae7fce976979889c2a91fe9f9f814a484d7894cfae92c1e0b4814b660d785fa72d93ab4f0282045a8577f93e58932017b2828d208377ae4e609332d24983bfac6c763273b493095b4484f495407623c00994f4baff89bcc5137699794e960f70ce8ad997a774d06b5c96902e828b1f9ddd730d4077975e10c98b681fd372e53b7997d88e3a8c78bb8e71fe369799c014308da22a3e7192c3549ad8f1299051e115719300c49b84fb3d910706db6deef9579d02abc4927f83846d0471799dec4b30938bed7a6d2856389fb9d7ce93674c5c6d8bf020a0ad455194879dbf6c1fb989a0ff1759951ba28c6ce71d90a07e291d979065d16b5fcb7ca2ad8a909722c9156b60cd85a32460ea97da74c26af967cba3cbdc7498ff22f869d1992da4ac0c859927a0ef69f6b597a4c8bead9a12dcca69b3cf1fa5e13c7d9cba64ec6722f77ea61bce8d9e01e56567b5c1a0a659d461a02cadf766c5f8f2a699f0ada0c8abdd655c9103a7f668efa0caca0a65565909a7515a2da61cef8c630f733da757df83a6ee7168604acd0da82810c2a75a814160597972a8c9e6e8a8d4a12b5f138e83a8a902f8a863d2085f9f7121a9dce554aa931a4c5eeea67aa92d12b8aaecd8d95dedb808aa29e75eabe89f5e5c09e6c8aa5fbd70aba867435be60134ad0ecdb5ab75dcf75af4ba7ead909b28acfde0d25aced7f6adfcff77ac819e8c5a7defd2aeee7033ad2837455ae89df8aedb4808aea7e05e588679d7af72d51fae3147d554c2eae6afc1bfccae97dc605300019eb0d03424b1d5178b5244a8a9b0d16651b24a3538528a531eb3599b81b226ee5f5148ab89b3266591b2af89d95075da8cb3f80137b36119fe4f4dea32b4d8486cb33fe36a4f1cbf67b5081fc5b3995cfd4e2f6990b54e30f6b36cefcb4eba821bb6f54d1fb4cd836f4ee55896b6323638b483d8164d6570e9b65e11f9b4ceecd74cfa87dcb7d1c226b63f1b3d4c4494deb7954d8db6dd37724b13c811b855d379b941ca444a058324b88ba49bb988e4d34829d359b88699f5ba92e6d148267172b94398b5bb3eef804854879fb97da36abc07c57f48bade25bac29bafbcf3fd0848261e2eba097f56bde9cc70477aec5ebd8461c4bf5af351475b2462bd75222cc1f7f20e47a850acbdcf1f22c268378746e7391dbe7b9f27c290b11944c53028bec2d86ac2a82bf1436e854dbe5ac5dec2139d414366d72ac09ad493c3dee15b412d1ad7c0703e0cc6dcc7bb3a5b267ec14d67bec6bb42b23ace8cc0c317436dc7e5171e392f65b1c470b6b2c77fd7f638e2b367c6f9bcf4c8c649103674d6eac755d563ca4218f535878854c82e1578ca743eda3589640cc97f7f97cb66f676350ffb5ec98db97ccc79b36435a9b0bac94f95d3ccacb1343579d4c8c985ad3ccd395e2a338651c2ca22d999cd6e59ce32dd3ec3cae9481dd2eb0fa731f6b3e2cbd1203ed216548030c6af36cc3706b9d2f8f8ff2f6e13bdcdd4f8f8d2d152122f86c9b6cf59e379d3272b442ea0e82fd18392b7d322f9252ed8dd10d23ce2dad41f3d992c591539d2b886e6d63e13962cad64c6d2e99013d72682452a9663f7d3197487d71637292a47b513d4f8a9d8da2ea0322634b120d4d6d71adcec22ae257eeadcd4458d45dc30402525df8c5ad66a7fb8dc2b3f8323ac7ab0d7f141cddc2fcbee2221a9ebd7113749ddc5fa3c22e79ed7db22f0b5dd5b20c321f825acdcdcc234df1593d91f6b15ccdd6efc3fdf43c21a1f3a3dffdf281a5adfd22c441d9e8602e07e6f68df575f301b87c607e00391c4df081eb11aa03869e02b6a0ce37c827816c6b8bce1bd9b44e42f4f6b1687cfd2e2551b7ae44fe0dd153bd554e4c8c3a6e46491dd15760bbae55558f0e494c2a31537ad1ae6d010d6e5819b4415b8db0ae736095ae6f015c3146fed30e841a3a5e8596663130efb00e94a898de9b6552511f54025e91f20a0e972b318110da892e9bdd5c8e9d46f0611b59dd4e90e1555eaf21007106d51d8e911a914eb000000108dd31dea1524b46ac737dda8401c6e277331febe0ef57f87616440a1f6a5be554accf617cd240c5a9b46a1f7e99dd1116256a2cd'
)
assert len(bytes.fromhex(KEYTABLE_HEX)) == 2412


# ---------------------------------------------------------------------------
# Blowfish pi-digit constants (standard tables), generated and self-verified
# against dwords read straight from unpacked_x2.exe (P-array @0x3d2fc20,
# S-boxes @0x3d2fc70).
# ---------------------------------------------------------------------------

def _atan_inv_scaled(x, scale):
    total, k, pw, x2 = 0, 0, scale // x, x * x
    while True:
        c = pw // (2 * k + 1)
        if c == 0 and k > 4:
            break
        total += -c if k & 1 else c
        pw //= x2
        k += 1
    return total


def _pi_frac_hexdigits(n_hex):
    scale = 16 ** (n_hex + 16)
    v = 16 * _atan_inv_scaled(5, scale) - 4 * _atan_inv_scaled(239, scale)
    return format(v - 3 * scale, 'x').rjust(n_hex + 16, '0')[:n_hex]


_WORDS = [int(h, 16) for h in
          [_pi_frac_hexdigits(8400)[i:i + 8] for i in range(0, 8400, 8)]]
P_ORIG = _WORDS[:18]
S_ORIG = [_WORDS[18 + 256 * b: 18 + 256 * (b + 1)] for b in range(4)]

_EXPECT_P = {0: 0x243F6A88, 1: 0x85A308D3, 2: 0x13198A2E, 3: 0x03707344,
             4: 0xA4093822, 5: 0x299F31D0, 6: 0x082EFA98, 7: 0xEC4E6C89,
             8: 0x452821E6, 9: 0x38D01377, 14: 0x3F84D5B5, 15: 0xB5470917,
             16: 0x9216D5D9, 17: 0x8979FB1B}
_EXPECT_S0 = {0: 0xD1310BA6, 1: 0x98DFB5AC, 2: 0x2FFD72DB, 3: 0xD01ADFB7}
for _i, _v in _EXPECT_P.items():
    assert P_ORIG[_i] == _v, 'pi P-array mismatch vs binary'
for _i, _v in _EXPECT_S0.items():
    assert S_ORIG[0][_i] == _v, 'pi S-box mismatch vs binary'


class KogBlowfish:
    """unpacked_x2.exe's KOM Blowfish: schedule 0x38f520, encrypt block
    0x38f770, decrypt block 0x38fbb0. CANONICAL Blowfish (corrected by fact
    #1115 and intent #1137): standard pi-digit P/S tables, standard key
    schedule and standard 16-round Feistel network; a faithful port of this
    dataflow passes the standard vectors 00*8/00*8 -> 4EF997456198DD78 and
    FEDCBA9876543210/0123456789ABCDEF -> 0ACEAB0FC6A0A28D (and the inverse
    decrypts them).  KOM-specific wrapping only: big-endian 8-byte halves,
    ECB, and only floor(L/8) blocks transformed (the L%8 tail is plaintext)."""

    def __init__(self, key):
        key = bytes(key)
        self.P = P_ORIG[:]
        self.S = [s[:] for s in S_ORIG]
        j = 0
        for i in range(18):
            val = 0
            for _ in range(4):
                val = ((val << 8) | key[j]) & M32
                j = (j + 1) % len(key)
            self.P[i] ^= val
        l = r = 0
        for i in range(0, 18, 2):
            l, r = self.encrypt(l, r)
            self.P[i], self.P[i + 1] = l, r
        for b in range(4):
            for i in range(0, 256, 2):
                l, r = self.encrypt(l, r)
                self.S[b][i], self.S[b][i + 1] = l, r

    def F(self, x):
        S0, S1, S2, S3 = self.S
        return ((((S1[(x >> 16) & 0xFF] + S0[(x >> 24) & 0xFF]) & M32)
                 ^ S2[(x >> 8) & 0xFF]) + S3[x & 0xFF]) & M32

    def encrypt(self, xl, xr):
        P = self.P
        a = xl ^ P[0]
        b = self.F(a) ^ P[1] ^ xr
        for i in range(2, 16, 2):
            a ^= self.F(b) ^ P[i]
            b ^= self.F(a) ^ P[i + 1]
        return (b ^ P[17]) & M32, (a ^ self.F(b) ^ P[16]) & M32

    def decrypt(self, xl, xr):
        P = self.P
        b = xl ^ P[17]
        a = self.F(b) ^ P[16] ^ xr
        for i in range(15, 2, -2):
            b ^= self.F(a) ^ P[i]
            a ^= self.F(b) ^ P[i - 1]
        return (a ^ P[0]) & M32, (b ^ self.F(a) ^ P[1]) & M32

    def ecb_decrypt(self, buf):
        """0x38fff0: 8-byte blocks, big-endian halves, len & 0xfffffff8
        (trailing <8 bytes are left as stored)."""
        out = bytearray(buf)
        for off in range(0, len(buf) - 7, 8):
            xl = int.from_bytes(buf[off:off + 4], 'big')
            xr = int.from_bytes(buf[off + 4:off + 8], 'big')
            xl, xr = self.decrypt(xl, xr)
            out[off:off + 4] = xl.to_bytes(4, 'big')
            out[off + 4:off + 8] = xr.to_bytes(4, 'big')
        return bytes(out)


_t = KogBlowfish(b'\x01' * 20)
_a = (0x01234567, 0x89ABCDEF)
assert _t.decrypt(*_t.encrypt(*_a)) == _a, 'enc/dec round-trip failed'


# ---------------------------------------------------------------------------
# Decryptor
# ---------------------------------------------------------------------------

def derive_key(table_size):
    """V.1.0: key entry = g_kom_key_table[(table_size % 200) + 1]; the 20-byte
    Blowfish key is SHA1('%u' % ((d0+d1+d2) & 0xffffffff))."""
    kt = bytes.fromhex(KEYTABLE_HEX)
    idx = (table_size % 200) + 1
    d0, d1, d2 = struct.unpack_from('<3I', kt, idx * 12)
    seed = (d0 + d1 + d2) & M32
    key = hashlib.sha1(str(seed).encode('ascii')).digest()
    return idx, (d0, d1, d2), seed, key


def decrypt_kom_index(path, out_path=None):
    data = open(path, 'rb').read()
    u32 = lambda o: struct.unpack_from('<I', data, o)[0]

    magic = data[:0x34].rstrip(b'\x00')
    count, flag = u32(0x34), u32(0x38)
    sum_filetime_hdr, adler_hdr = u32(0x3c), u32(0x40)
    table_size = u32(0x44)
    print(f'[*] {path}: {len(data)} bytes, magic {magic!r}')
    print(f'    count@0x34={count} flag@0x38={flag} sum(FileTime)@0x3c={sum_filetime_hdr:#010x}'
          f' adler@0x40={adler_hdr:#010x} table_size@0x44={table_size:#x}')

    if len(data) < 0x48 + table_size:
        raise SystemExit('[-] file smaller than header + index size')

    # Oracle 1: the header checksum is the adler32 of the RAW ENCRYPTED index
    # region (client kom_open_read_header @0x36c260 checks this BEFORE
    # decrypting). Only then is the region decrypted.
    raw = data[0x48:0x48 + table_size]
    a = zlib.adler32(raw) & M32
    ok = (a == adler_hdr)
    print(f'[{"+" if ok else "-"}] adler32(raw index [0x48,0x48+{table_size:#x})) = {a:#010x}'
          f' vs header {adler_hdr:#010x} -> {"PASS" if ok else "FAIL"}')
    if not ok:
        raise SystemExit('[-] header Adler-32 oracle failed: wrong file or corrupt index')

    idx, dwords, seed, key = derive_key(table_size)
    print(f'[+] key entry {idx} = {{{dwords[0]:#010x}, {dwords[1]:#010x}, {dwords[2]:#010x}}}'
          f' seed={seed} key=SHA1("{seed}")={key.hex()}')

    plain = KogBlowfish(key).ecb_decrypt(raw)
    print(f'[+] decrypted index: {len(plain)} bytes'
          f' ({table_size & 7} trailing byte(s) stored plaintext, kept as-is)')

    # Oracle 2..4: XML parse + the client's own consistency checks
    import xml.etree.ElementTree as ET
    root = ET.fromstring(plain.decode('utf-8'))
    files = root.findall('.//File')
    c = sum(int(f.attrib['CompressedSize']) for f in files)
    sft = sum(int(f.attrib['FileTime'], 16) for f in files) & M32
    print(f'[{"+" if len(files) == count else "-"}] <File> entries = {len(files)} vs count@0x34 = {count}')
    print(f'[{"+" if sft == sum_filetime_hdr else "-"}] sum(FileTime) = {sft:#010x} vs @0x3c {sum_filetime_hdr:#010x}')
    eof = 0x48 + table_size + c
    print(f'[{"+" if eof == len(data) else "-"}] 0x48+{table_size:#x}+sum(CompressedSize)={eof} vs file size {len(data)}')

    if out_path:
        open(out_path, 'wb').write(plain)
        print(f'[+] wrote {out_path}')
    return plain


def main():
    ap = argparse.ArgumentParser(description="KOG MASSFILE V.1.0 KOM index decryptor")
    ap.add_argument('kom', help='KOM file (e.g. data036.kom)')
    ap.add_argument('-o', '--out', default=None, help='output plaintext index XML path')
    args = ap.parse_args()
    out = args.out or (args.kom.rsplit('.', 1)[0] + '_komfiles.xml')
    decrypt_kom_index(args.kom, out)


if __name__ == '__main__':
    main()
