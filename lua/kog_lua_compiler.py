#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""Lua source -> KOG / x2.exe fork LuaJIT bytecode compiler (pure Python).

This is a faithful port of the stock LuaJIT 2.1 front end (lj_lex.c +
lj_parse.c: register allocator, jump lists, constant folding, goto/label
scopes, table templates) followed by a bytecode writer that emits the KOG
fork container understood by x2.exe and by kog_lua_decompiler.py:

  * container magic 1B 4B 4C 82, dump flags (default 0x0a = stripped + FR2,
    which is what every script in data036.kom uses)
  * sizebc = number of instruction words actually written (no FUNCF header)
  * fork opcode numbering (stock mnemonic -> fork slot, see
    custom_opcode_table_new.md); operand layout identical to stock
  * kgc written in complement order (operand X -> kgc[sizekgc-1-X]),
    child prototypes written post-order before their parent

Usage:
    python3 kog_lua_compiler.py <file.lua> -o <out.lua> [--no-fr2]
"""
import math
import os
import struct
import sys

MAGIC = b'\x1bKL\x82'

# ---------------------------------------------------------------------------
# opcode tables
# ---------------------------------------------------------------------------
STOCK_NAMES = (
    'ISLT ISGE ISLE ISGT ISEQV ISNEV ISEQS ISNES ISEQN ISNEN ISEQP ISNEP '
    'ISTC ISFC IST ISF ISTYPE ISNUM MOV NOT UNM LEN '
    'ADDVN SUBVN MULVN DIVVN MODVN ADDNV SUBNV MULNV DIVNV MODNV '
    'ADDVV SUBVV MULVV DIVVV MODVV POW CAT '
    'KSTR KCDATA KSHORT KNUM KPRI KNIL '
    'UGET USETV USETS USETN USETP UCLO FNEW '
    'TNEW TDUP GGET GSET TGETV TGETS TGETB TGETR TSETV TSETS TSETB TSETM TSETR '
    'CALLM CALL CALLMT CALLT ITERC ITERN VARG ISNEXT '
    'RETM RET RET0 RET1 '
    'FORI JFORI FORL IFORL JFORL ITERL IITERL JITERL LOOP ILOOP JLOOP JMP '
    'FUNCF IFUNCF JFUNCF FUNCV IFUNCV JFUNCV FUNCC FUNCCW').split()
OP = {n: i for i, n in enumerate(STOCK_NAMES)}
globals().update({'BC_' + n: i for n, i in OP.items()})

# fork slot -> stock mnemonic (identical to kog_lua_decompiler.OPNAME)
FORK_OPNAME = {
    0: 'ISLT', 1: 'ISGE', 2: 'ISLE', 3: 'ISGT', 4: 'ISEQV', 5: 'ISNEV',
    6: 'ISEQS', 7: 'ISNES', 8: 'ISEQN', 9: 'ISNEN', 10: 'ISEQP', 11: 'ISNEP',
    12: 'MOV', 13: 'NOT', 14: 'UNM', 15: 'LEN', 16: 'ISTC', 17: 'ISFC',
    18: 'IST', 19: 'ISF', 20: 'ISTYPE', 21: 'ISNUM',
    22: 'KSTR', 23: 'KCDATA', 24: 'KSHORT', 25: 'KNUM', 26: 'KPRI', 27: 'KNIL',
    28: 'ADDVN', 29: 'SUBVN', 30: 'MULVN', 31: 'DIVVN', 32: 'MODVN',
    33: 'ADDNV', 34: 'SUBNV', 35: 'MULNV', 36: 'DIVNV', 37: 'MODNV',
    38: 'ADDVV', 39: 'SUBVV', 40: 'MULVV', 41: 'DIVVV', 42: 'MODVV',
    43: 'POW', 44: 'CAT', 45: 'CALLM', 46: 'CALL', 47: 'CALLMT', 48: 'CALLT',
    49: 'ITERC', 50: 'ITERN', 51: 'VARG', 52: 'ISNEXT',
    53: 'UGET', 54: 'USETV', 55: 'USETS', 56: 'USETN', 57: 'USETP',
    58: 'UCLO', 59: 'FNEW', 60: 'TNEW', 61: 'TDUP', 62: 'GGET', 63: 'GSET',
    64: 'TGETV', 65: 'TGETS', 66: 'TGETB', 67: 'TGETR',
    68: 'TSETV', 69: 'TSETS', 70: 'TSETB', 71: 'TSETM', 72: 'TSETR',
    73: 'RETM', 74: 'RET', 75: 'RET0', 76: 'RET1',
    77: 'FORI', 78: 'JFORI', 79: 'FORL', 80: 'IFORL', 81: 'JFORL',
    82: 'ITERL', 83: 'IITERL', 84: 'JITERL', 85: 'LOOP', 86: 'ILOOP',
    87: 'JLOOP', 88: 'JMP',
}
STOCK_TO_FORK = {OP[n]: slot for slot, n in FORK_OPNAME.items()}

NO_REG = 0xff
BCMAX_A = 0xff
BCMAX_B = 0xff
BCMAX_C = 0xff
BCMAX_D = 0xffff
BCBIAS_J = 0x8000
NO_JMP = -1
LJ_MAX_SLOTS = 250
LJ_MAX_UPVAL = 60
LJ_MAX_VSTACK = 65536 - LJ_MAX_UPVAL

PROTO_CHILD = 0x01
PROTO_VARARG = 0x02
PROTO_FFI = 0x04
PROTO_HAS_RETURN = 0x20
PROTO_FIXUP_RETURN = 0x40
PROTO_UV_LOCAL = 0x8000
PROTO_UV_IMMUTABLE = 0x4000

DUMP_F_BE = 0x01
DUMP_F_STRIP = 0x02
DUMP_F_FFI = 0x04
DUMP_F_FR2 = 0x08


class LuaSyntaxError(Exception):
    pass


# --- instruction helpers ----------------------------------------------------
def bc_op(i): return i & 0xff
def bc_a(i): return (i >> 8) & 0xff
def bc_b(i): return (i >> 24) & 0xff
def bc_c(i): return (i >> 16) & 0xff
def bc_d(i): return (i >> 16) & 0xffff
def bc_j(i): return bc_d(i) - BCBIAS_J
def setbc_op(i, o): return (i & ~0xff) | o
def setbc_a(i, a): return (i & ~0xff00) | ((a & 0xff) << 8)
def setbc_b(i, b): return (i & ~0xff000000) | ((b & 0xff) << 24)
def setbc_d(i, d): return (i & 0xffff) | ((d & 0xffff) << 16)
def setbc_j(i, j): return setbc_d(i, j + BCBIAS_J)
def BCINS_ABC(o, a, b, c): return o | (a << 8) | (b << 24) | (c << 16)
def BCINS_AD(o, a, d): return o | (a << 8) | ((d & 0xffff) << 16)
def BCINS_AJ(o, a, j): return BCINS_AD(o, a, j + BCBIAS_J)


def _num2int(n):
    """lj_num2int (cvttsd2si): out-of-range / NaN -> INT32_MIN."""
    if n != n or n >= 2147483648.0 or n < -2147483648.0:
        return -2147483648
    return int(n)


# ---------------------------------------------------------------------------
# lexer (lj_lex.c)
# ---------------------------------------------------------------------------
KEYWORDS = {b'and', b'break', b'do', b'else', b'elseif', b'end', b'false',
            b'for', b'function', b'goto', b'if', b'in', b'local', b'nil',
            b'not', b'or', b'repeat', b'return', b'then', b'true', b'until',
            b'while'}
TK_EOF, TK_NAME, TK_STRING, TK_NUMBER = '<eof>', '<name>', '<string>', '<number>'


def _isident(c):
    return c is not None and (c == 95 or 48 <= c <= 57 or 65 <= c <= 90
                              or 97 <= c <= 122 or c >= 0x80)


class Lexer:
    def __init__(self, src, chunkname='?'):
        if src.startswith(b'\xef\xbb\xbf'):
            src = src[3:]
        if src.startswith(b'#'):          # skip shebang line
            n = src.find(b'\n')
            src = b'' if n < 0 else src[n:]
        self.s = src
        self.p = 0
        self.chunkname = chunkname
        self.linenumber = 1
        self.lastline = 1
        self.tok = None
        self.tokval = None
        self.la_tok = TK_EOF
        self.la_val = None
        self.has_la = False

    def error(self, msg):
        raise LuaSyntaxError('%s:%d: %s' % (self.chunkname, self.linenumber, msg))

    def _c(self, off=0):
        q = self.p + off
        return self.s[q] if q < len(self.s) else None

    def _newline(self):
        c = self.s[self.p]
        self.p += 1
        nc = self._c()
        if nc in (10, 13) and nc != c:
            self.p += 1
        self.linenumber += 1

    def next(self):
        self.lastline = self.linenumber
        if self.has_la:
            self.tok, self.tokval = self.la_tok, self.la_val
            self.has_la = False
        else:
            self.tok, self.tokval = self._scan()

    def lookahead(self):
        assert not self.has_la
        self.la_tok, self.la_val = self._scan()
        self.has_la = True
        return self.la_tok

    def _longbracket_level(self):
        """At '[' or ']': return level if followed by '='* and same bracket,
        else -(count)-1."""
        s = self._c()
        self.p += 1
        n = 0
        while self._c() == 61:
            self.p += 1
            n += 1
        return n if self._c() == s else -n - 1

    def _long_string(self, level, keep):
        self.p += 1                         # skip 2nd '['
        if self._c() in (10, 13):
            self._newline()
        buf = bytearray()
        while True:
            c = self._c()
            if c is None:
                self.error('unfinished long %s' % ('string' if keep else 'comment'))
            if c == 93:                     # ']'
                save = self.p
                if self._longbracket_level() == level:
                    self.p += 1
                    return bytes(buf)
                buf += self.s[save:self.p]
            elif c in (10, 13):
                self._newline()
                buf.append(10)
            else:
                buf.append(c)
                self.p += 1

    def _string(self, delim):
        self.p += 1
        buf = bytearray()
        while True:
            c = self._c()
            if c is None:
                self.error('unfinished string')
            if c in (10, 13):
                self.error('unfinished string')
            if c == delim:
                self.p += 1
                return bytes(buf)
            if c != 92:
                buf.append(c)
                self.p += 1
                continue
            self.p += 1
            c = self._c()
            simple = {110: 10, 116: 9, 114: 13, 97: 7, 98: 8, 102: 12, 118: 11,
                      92: 92, 34: 34, 39: 39}
            if c in simple:
                buf.append(simple[c])
                self.p += 1
            elif c == 120:                  # \xXX
                h = self.s[self.p + 1:self.p + 3]
                try:
                    buf.append(int(h, 16))
                except ValueError:
                    self.error('invalid escape sequence')
                if len(h) != 2:
                    self.error('invalid escape sequence')
                self.p += 3
            elif c == 122:                  # \z
                self.p += 1
                while self._c() is not None and self._c() in b' \t\r\n\v\f':
                    if self._c() in (10, 13):
                        self._newline()
                    else:
                        self.p += 1
            elif c == 117:                  # \u{XXXX}
                if self._c(1) != 123:
                    self.error('invalid escape sequence')
                q = self.p + 2
                v = 0
                while self.s[q:q + 1] and self.s[q] != 125:
                    v = v * 16 + int(chr(self.s[q]), 16)
                    q += 1
                    if v >= 0x80000000:
                        self.error('invalid escape sequence')
                self.p = q + 1
                if v < 0x80:
                    buf.append(v)
                elif v < 0x800:
                    buf += bytes([0xc0 | (v >> 6), 0x80 | (v & 0x3f)])
                elif v < 0x10000:
                    buf += bytes([0xe0 | (v >> 12), 0x80 | ((v >> 6) & 0x3f),
                                  0x80 | (v & 0x3f)])
                else:
                    buf += bytes([0xf0 | (v >> 18), 0x80 | ((v >> 12) & 0x3f),
                                  0x80 | ((v >> 6) & 0x3f), 0x80 | (v & 0x3f)])
            elif c in (10, 13):
                self._newline()
                buf.append(10)
            elif c is not None and 48 <= c <= 57:
                v = 0
                for _ in range(3):
                    c = self._c()
                    if c is None or not 48 <= c <= 57:
                        break
                    v = v * 10 + c - 48
                    self.p += 1
                if v > 255:
                    self.error('invalid escape sequence')
                buf.append(v)
            else:
                self.error('invalid escape sequence')

    def _number(self):
        start = self.p
        c = self._c()
        xp = 101                            # 'e'
        if c == 48 and self._c(1) is not None and (self._c(1) | 0x20) == 120:
            xp = 112                        # 'p'
        prev = c
        self.p += 1
        while True:
            c = self._c()
            if _isident(c) or c == 46 or (c in (43, 45) and prev is not None
                                            and (prev | 0x20) == xp):
                prev = c
                self.p += 1
            else:
                break
        txt = self.s[start:self.p].decode('latin-1')
        low = txt.lower()
        try:
            if low.startswith('0x'):
                if '.' in low or 'p' in low:
                    return float.fromhex(low)
                return float(int(low[2:], 16))
            import re
            if not re.match(r'^(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$', low):
                raise ValueError
            return float(low)
        except (ValueError, OverflowError):
            self.error("malformed number near '%s'" % txt)

    def _scan(self):
        while True:
            c = self._c()
            if c is None:
                return TK_EOF, None
            if c in (10, 13):
                self._newline()
                continue
            if c in (32, 9, 11, 12):
                self.p += 1
                continue
            if c == 45:                     # '-'
                if self._c(1) != 45:
                    self.p += 1
                    return '-', None
                self.p += 2
                if self._c() == 91:
                    save = self.p
                    lvl = self._longbracket_level()
                    if lvl >= 0:
                        self._long_string(lvl, False)
                        continue
                    self.p = save
                while self._c() is not None and self._c() not in (10, 13):
                    self.p += 1
                continue
            if c == 91:                     # '['
                save = self.p
                lvl = self._longbracket_level()
                if lvl >= 0:
                    return TK_STRING, self._long_string(lvl, True)
                if lvl != -1:
                    self.error('invalid long string delimiter')
                self.p = save + 1
                return '[', None
            if c == 61:
                self.p += 1
                if self._c() == 61:
                    self.p += 1
                    return '==', None
                return '=', None
            if c in (60, 62, 126):           # < > ~
                self.p += 1
                if self._c() == 61:
                    self.p += 1
                    return chr(c) + '=', None
                if c == 126:
                    self.error("unexpected symbol near '~'")
                return chr(c), None
            if c == 58:
                self.p += 1
                if self._c() == 58:
                    self.p += 1
                    return '::', None
                return ':', None
            if c in (34, 39):
                return TK_STRING, self._string(c)
            if c == 46:
                if self._c(1) == 46:
                    if self._c(2) == 46:
                        self.p += 3
                        return '...', None
                    self.p += 2
                    return '..', None
                if self._c(1) is not None and 48 <= self._c(1) <= 57:
                    return TK_NUMBER, self._number()
                self.p += 1
                return '.', None
            if 48 <= c <= 57:
                return TK_NUMBER, self._number()
            if _isident(c):
                start = self.p
                while _isident(self._c()):
                    self.p += 1
                word = self.s[start:self.p]
                if word in KEYWORDS:
                    return word.decode(), None
                return TK_NAME, word
            self.p += 1
            return chr(c), None


# ---------------------------------------------------------------------------
# parser data structures
# ---------------------------------------------------------------------------
(VKNIL, VKFALSE, VKTRUE, VKSTR, VKNUM, VKCDATA, VLOCAL, VUPVAL, VGLOBAL,
 VINDEXED, VJMP, VRELOCABLE, VNONRELOC, VCALL, VVOID) = range(15)
VKLAST = VKNUM

(OPR_ADD, OPR_SUB, OPR_MUL, OPR_DIV, OPR_MOD, OPR_POW, OPR_CONCAT,
 OPR_NE, OPR_EQ, OPR_LT, OPR_GE, OPR_LE, OPR_GT, OPR_AND, OPR_OR,
 OPR_NOBINOPR) = range(16)
PRIORITY = [(6, 6), (6, 6), (7, 7), (7, 7), (7, 7), (10, 9), (5, 4),
            (3, 3), (3, 3), (3, 3), (3, 3), (3, 3), (3, 3), (2, 2), (1, 1)]
UNARY_PRIORITY = 8
TOKEN_BINOP = {'+': OPR_ADD, '-': OPR_SUB, '*': OPR_MUL, '/': OPR_DIV,
               '%': OPR_MOD, '^': OPR_POW, '..': OPR_CONCAT, '~=': OPR_NE,
               '==': OPR_EQ, '<': OPR_LT, '>=': OPR_GE, '<=': OPR_LE,
               '>': OPR_GT, 'and': OPR_AND, 'or': OPR_OR}

FSCOPE_LOOP, FSCOPE_BREAK, FSCOPE_GOLA, FSCOPE_UPVAL, FSCOPE_NOCLOSE = \
    0x01, 0x02, 0x04, 0x08, 0x10
VSTACK_VAR_RW, VSTACK_GOTO, VSTACK_LABEL = 0x01, 0x02, 0x04


class _Sentinel:
    def __init__(self, n): self.n = n
    def __repr__(self): return self.n


NAME_BREAK = _Sentinel('<break>')
VARNAME_FOR_IDX = _Sentinel('(for index)')
VARNAME_FOR_STOP = _Sentinel('(for limit)')
VARNAME_FOR_STEP = _Sentinel('(for step)')
VARNAME_FOR_GEN = _Sentinel('(for generator)')
VARNAME_FOR_STATE = _Sentinel('(for state)')
VARNAME_FOR_CTL = _Sentinel('(for control)')


class ExpDesc:
    __slots__ = ('k', 'info', 'aux', 'sval', 'nval', 't', 'f')

    def __init__(self, k=VVOID, info=0):
        self.init(k, info)

    def init(self, k, info):
        self.k = k
        self.info = info
        self.aux = 0
        self.sval = None
        self.nval = 0.0
        self.t = NO_JMP
        self.f = NO_JMP

    def copy_from(self, o):
        for s in self.__slots__:
            setattr(self, s, getattr(o, s))


def expr_hasjump(e): return e.t != e.f
def expr_isk(e): return e.k <= VKLAST
def expr_isk_nojump(e): return expr_isk(e) and not expr_hasjump(e)
def expr_isnumk(e): return e.k == VKNUM
def expr_isnumk_nojump(e): return expr_isnumk(e) and not expr_hasjump(e)
def expr_isstrk(e): return e.k == VKSTR


class VarInfo:
    __slots__ = ('name', 'startpc', 'endpc', 'slot', 'info')

    def __init__(self, name=None):
        self.name = name
        self.startpc = 0
        self.endpc = 0
        self.slot = 0
        self.info = 0


class FuncScope:
    __slots__ = ('vstart', 'nactvar', 'flags', 'prev')


class TemplateTable:
    """Constant table template (TDUP).  `array` index 0 is t[0]."""
    def __init__(self, asize):
        self.asize = asize
        self.array = [None] * asize     # values, None == nil
        self.hash = {}                  # key(tagged) -> value(tagged)

    # tagged values: ('nil',), ('bool', b), ('num', f), ('str', bytes)
    def set(self, key, val):
        if key[0] == 'num':
            n = key[1]
            k = _num2int(n)
            if n == k:
                if 0 <= k < self.asize:
                    self.array[k] = val
                    return
                key = ('num', float(k))
        self.hash[key] = val

    def reasize(self, n):
        """lj_tab_reasize: grow the array part and migrate integer keys
        that now fall inside it out of the hash part (as a rehash would)."""
        if n > self.asize:
            self.array.extend([None] * (n - self.asize))
            self.asize = n
            for key in list(self.hash):
                if key[0] == 'num' and key[1] == int(key[1]) and 0 <= key[1] < n:
                    self.array[int(key[1])] = self.hash.pop(key)


class Proto:
    def __init__(self):
        self.flags = 0
        self.numparams = 0
        self.framesize = 0
        self.uv = []          # final u16 entries
        self.uvtmp = []       # raw vidx / LJ_MAX_VSTACK+uv refs (pre fixup)
        self.kgc = []         # index order: ('str', b) | ('tab', T) | ('proto', P)
        self.knum = []        # floats
        self.bc = []          # stock instruction words, excluding FUNCF


class FuncState:
    def __init__(self):
        self.bc = []          # bcbase[], ins words
        self.kstr = {}        # bytes -> kgc index
        self.knum_map = {}    # packed double -> knum index
        self.kgc = []
        self.knum = []
        self.prev = None
        self.ls = None
        self.bl = None
        self.pc = 0
        self.lasttarget = 0
        self.jpc = NO_JMP
        self.freereg = 0
        self.nactvar = 0
        self.nuv = 0
        self.flags = 0
        self.numparams = 0
        self.framesize = 1
        self.vbase = 0
        self.varmap = [0] * 256
        self.uvmap = [0] * LJ_MAX_UPVAL
        self.uvtmp = [0] * LJ_MAX_UPVAL


# ---------------------------------------------------------------------------
# parser / code generator (lj_parse.c)
# ---------------------------------------------------------------------------
class Parser:
    def __init__(self, src, chunkname='=?', fr2=True):
        self.lx = Lexer(src, chunkname)
        self.fr2 = 1 if fr2 else 0
        self.fs = None
        self.vstack = []
        self.vtop = 0

    # ---- errors / token helpers
    def err(self, msg):
        tok = self.lx.tok
        near = ''
        if tok is not None:
            if tok in (TK_NAME, TK_STRING):
                near = " near '%s'" % self.lx.tokval.decode('utf-8', 'replace')
            elif tok == TK_NUMBER:
                near = " near '%r'" % self.lx.tokval
            else:
                near = " near '%s'" % tok
        self.lx.error(msg + near)

    @property
    def tok(self):
        return self.lx.tok

    def next(self):
        self.lx.next()

    def lex_opt(self, tok):
        if self.tok == tok:
            self.next()
            return True
        return False

    def lex_check(self, tok):
        if self.tok != tok:
            self.err("'%s' expected" % tok)
        self.next()

    def lex_match(self, what, who, line):
        if not self.lex_opt(what):
            if line == self.lx.linenumber:
                self.err("'%s' expected" % what)
            self.err("'%s' expected (to close '%s' at line %d)" % (what, who, line))

    def lex_str(self):
        if self.tok != TK_NAME and self.tok != 'goto':
            self.err('<name> expected')
        s = self.lx.tokval if self.tok == TK_NAME else b'goto'
        self.next()
        return s

    # ---- vstack
    def _vset(self, idx, vi):
        if idx < len(self.vstack):
            self.vstack[idx] = vi
        else:
            self.vstack.append(vi)

    def var_get(self, fs, i):
        return self.vstack[fs.varmap[i]]

    def var_new(self, n, name):
        fs = self.fs
        vtop = self.vtop
        if fs.nactvar + n >= 200:
            self.err('too many local variables')
        if vtop >= LJ_MAX_VSTACK:
            self.err('too many local variables')
        self._vset(vtop, VarInfo(name))
        fs.varmap[fs.nactvar + n] = vtop
        self.vtop = vtop + 1

    def var_add(self, nvars):
        fs = self.fs
        nactvar = fs.nactvar
        while nvars:
            nvars -= 1
            v = self.var_get(fs, nactvar)
            v.startpc = fs.pc
            v.slot = nactvar
            nactvar += 1
            v.info = 0
        fs.nactvar = nactvar

    def var_remove(self, tolevel):
        fs = self.fs
        while fs.nactvar > tolevel:
            fs.nactvar -= 1
            self.var_get(fs, fs.nactvar).endpc = fs.pc

    def var_lookup_local(self, fs, name):
        for i in range(fs.nactvar - 1, -1, -1):
            if self.var_get(fs, i).name == name:
                return i
        return -1

    def var_lookup_uv(self, fs, vidx, e):
        n = fs.nuv
        for i in range(n):
            if fs.uvmap[i] == vidx:
                return i
        if n >= LJ_MAX_UPVAL:
            self.err('too many upvalues')
        fs.uvmap[n] = vidx
        fs.uvtmp[n] = vidx if e.k == VLOCAL else LJ_MAX_VSTACK + e.info
        fs.nuv = n + 1
        return n

    def var_lookup_(self, fs, name, e, first):
        if fs is not None:
            reg = self.var_lookup_local(fs, name)
            if reg >= 0:
                e.init(VLOCAL, reg)
                if not first:
                    self.fscope_uvmark(fs, reg)
                e.aux = fs.varmap[reg]
                return e.aux
            vidx = self.var_lookup_(fs.prev, name, e, 0)
            if vidx >= 0:
                e.info = self.var_lookup_uv(fs, vidx, e)
                e.k = VUPVAL
                return vidx
        else:
            e.init(VGLOBAL, 0)
            e.sval = name
        return -1

    def var_lookup(self, e):
        self.var_lookup_(self.fs, self.lex_str(), e, 1)

    # ---- goto / label
    def gola_new(self, name, info, pc):
        fs = self.fs
        vtop = self.vtop
        if vtop >= LJ_MAX_VSTACK:
            self.err('too many local variables')
        vi = VarInfo(name)
        vi.startpc = pc
        vi.slot = fs.nactvar
        vi.info = info
        self._vset(vtop, vi)
        self.vtop = vtop + 1
        return vtop

    def gola_patch(self, vg, vl):
        fs = self.fs
        pc = vg.startpc
        vg.name = None
        fs.bc[pc] = setbc_a(fs.bc[pc], vl.slot)
        self.jmp_patch(fs, pc, vl.startpc)

    def gola_close(self, vg):
        fs = self.fs
        pc = vg.startpc
        ins = fs.bc[pc]
        ins = setbc_a(ins, vg.slot)
        fs.bc[pc] = ins
        if bc_op(ins) == BC_JMP:
            nxt = self.jmp_next(fs, pc)
            if nxt != NO_JMP:
                self.jmp_patch(fs, nxt, pc)
            ins = setbc_op(fs.bc[pc], BC_UCLO)
            fs.bc[pc] = setbc_j(ins, NO_JMP)

    def gola_resolve(self, bl, idx):
        vl = self.vstack[idx]
        for i in range(bl.vstart, idx):
            vg = self.vstack[i]
            if vg.name is not None and vg.name == vl.name and (vg.info & VSTACK_GOTO):
                if vg.slot < vl.slot:
                    vname = self.var_get(self.fs, vg.slot).name
                    self.lx.error("<goto %s> jumps into the scope of local '%s'"
                                  % (vg.name, vname))
                self.gola_patch(vg, vl)

    def gola_fixup(self, bl):
        ve = self.vtop
        for i in range(bl.vstart, ve):
            v = self.vstack[i]
            name = v.name
            if name is None:
                continue
            if v.info & VSTACK_LABEL:
                v.name = None
                for j in range(i + 1, ve):
                    vg = self.vstack[j]
                    if vg.name is name and (vg.info & VSTACK_GOTO):
                        if (bl.flags & FSCOPE_UPVAL) and vg.slot > v.slot:
                            self.gola_close(vg)
                        self.gola_patch(vg, v)
                    elif (vg.name is not None and vg.name == name
                          and (vg.info & VSTACK_GOTO)):
                        if (bl.flags & FSCOPE_UPVAL) and vg.slot > v.slot:
                            self.gola_close(vg)
                        self.gola_patch(vg, v)
            elif v.info & VSTACK_GOTO:
                if bl.prev is not None:
                    bl.prev.flags |= FSCOPE_BREAK if name is NAME_BREAK else FSCOPE_GOLA
                    v.slot = bl.nactvar
                    if bl.flags & FSCOPE_UPVAL:
                        self.gola_close(v)
                else:
                    if name is NAME_BREAK:
                        self.lx.error('no loop to break')
                    self.lx.error("undefined label '%s'" % name.decode('utf-8', 'replace'))

    def gola_findlabel(self, name):
        for i in range(self.fs.bl.vstart, self.vtop):
            v = self.vstack[i]
            if v.name is not None and v.name == name and (v.info & VSTACK_LABEL):
                return v
        return None

    # ---- scopes
    def fscope_begin(self, fs, bl, flags):
        bl.nactvar = fs.nactvar
        bl.flags = flags
        bl.vstart = self.vtop
        bl.prev = fs.bl
        fs.bl = bl

    def fscope_end(self, fs):
        bl = fs.bl
        fs.bl = bl.prev
        self.var_remove(bl.nactvar)
        fs.freereg = fs.nactvar
        if (bl.flags & (FSCOPE_UPVAL | FSCOPE_NOCLOSE)) == FSCOPE_UPVAL:
            self.bcemit_AJ(fs, BC_UCLO, bl.nactvar, 0)
        if bl.flags & FSCOPE_BREAK:
            if bl.flags & FSCOPE_LOOP:
                idx = self.gola_new(NAME_BREAK, VSTACK_LABEL, fs.pc)
                self.vtop = idx
                self.gola_resolve(bl, idx)
            else:
                self.gola_fixup(bl)
                return
        if bl.flags & FSCOPE_GOLA:
            self.gola_fixup(bl)

    @staticmethod
    def fscope_uvmark(fs, level):
        bl = fs.bl
        while bl is not None and bl.nactvar > level:
            bl = bl.prev
        if bl is not None:
            bl.flags |= FSCOPE_UPVAL

    # ---- constants
    def const_num(self, fs, e):
        n = e.nval
        key = struct.pack('<d', n)
        idx = fs.knum_map.get(key)
        if idx is None:
            idx = len(fs.knum)
            if idx >= 0x10000:
                self.err('too many constants')
            fs.knum.append(n)
            fs.knum_map[key] = idx
        return idx

    def const_str(self, fs, e):
        s = e.sval
        idx = fs.kstr.get(s)
        if idx is None:
            idx = self.const_gc(fs, ('str', s))
            fs.kstr[s] = idx
        return idx

    def const_gc(self, fs, obj):
        idx = len(fs.kgc)
        if idx >= 0x10000:
            self.err('too many constants')
        fs.kgc.append(obj)
        return idx

    # ---- jumps
    @staticmethod
    def jmp_next(fs, pc):
        delta = bc_j(fs.bc[pc])
        if delta == NO_JMP:
            return NO_JMP
        return pc + 1 + delta

    def jmp_novalue(self, fs, lst):
        while lst != NO_JMP:
            p = fs.bc[lst - 1 if lst >= 1 else lst]
            if not (bc_op(p) == BC_ISTC or bc_op(p) == BC_ISFC or bc_a(p) == NO_REG):
                return True
            lst = self.jmp_next(fs, lst)
        return False

    @staticmethod
    def jmp_patchtestreg(fs, pc, reg):
        ip = pc - 1 if pc >= 1 else pc
        ins = fs.bc[ip]
        op = bc_op(ins)
        if op == BC_ISTC or op == BC_ISFC:
            if reg != NO_REG and reg != bc_d(ins):
                fs.bc[ip] = setbc_a(ins, reg)
            else:
                ins = setbc_op(ins, op + (BC_IST - BC_ISTC))
                fs.bc[ip] = setbc_a(ins, 0)
        elif bc_a(ins) == NO_REG:
            if reg == NO_REG:
                fs.bc[ip] = BCINS_AJ(BC_JMP, bc_a(fs.bc[pc]), 0)
            else:
                fs.bc[ip] = setbc_a(ins, reg)
                if reg >= bc_a(fs.bc[ip + 1]):
                    fs.bc[ip + 1] = setbc_a(fs.bc[ip + 1], reg + 1)
        else:
            return False
        return True

    def jmp_dropval(self, fs, lst):
        while lst != NO_JMP:
            self.jmp_patchtestreg(fs, lst, NO_REG)
            lst = self.jmp_next(fs, lst)

    def jmp_patchins(self, fs, pc, dest):
        offset = dest - (pc + 1) + BCBIAS_J
        if offset > BCMAX_D or offset < 0:
            self.err('control structure too long')
        fs.bc[pc] = setbc_d(fs.bc[pc], offset)

    def jmp_append(self, fs, l1, l2):
        """l1 is the current list head; returns the new head."""
        if l2 == NO_JMP:
            return l1
        if l1 == NO_JMP:
            return l2
        lst = l1
        while True:
            nxt = self.jmp_next(fs, lst)
            if nxt == NO_JMP:
                break
            lst = nxt
        self.jmp_patchins(fs, lst, l2)
        return l1

    def jmp_patchval(self, fs, lst, vtarget, reg, dtarget):
        while lst != NO_JMP:
            nxt = self.jmp_next(fs, lst)
            if self.jmp_patchtestreg(fs, lst, reg):
                self.jmp_patchins(fs, lst, vtarget)
            else:
                self.jmp_patchins(fs, lst, dtarget)
            lst = nxt

    def jmp_tohere(self, fs, lst):
        fs.lasttarget = fs.pc
        fs.jpc = self.jmp_append(fs, fs.jpc, lst)

    def jmp_patch(self, fs, lst, target):
        if target == fs.pc:
            self.jmp_tohere(fs, lst)
        else:
            self.jmp_patchval(fs, lst, target, NO_REG, target)

    # ---- registers
    def bcreg_bump(self, fs, n):
        sz = fs.freereg + n
        if sz > fs.framesize:
            if sz >= LJ_MAX_SLOTS:
                self.err('function or expression too complex')
            fs.framesize = sz

    def bcreg_reserve(self, fs, n):
        self.bcreg_bump(fs, n)
        fs.freereg += n

    @staticmethod
    def bcreg_free(fs, reg):
        # Release-build semantics: stock LuaJIT only asserts reg == freereg
        # under LUA_USE_ASSERT.  expr_table() can legitimately free out of
        # order (key register allocated after the value register once a
        # function has > 256 string constants); the per-item
        # `fs.freereg = freg` reset restores the allocator afterwards.
        if reg >= fs.nactvar:
            fs.freereg -= 1

    def expr_free(self, fs, e):
        if e.k == VNONRELOC:
            self.bcreg_free(fs, e.info)

    # ---- emit
    def bcemit_INS(self, fs, ins):
        pc = fs.pc
        self.jmp_patchval(fs, fs.jpc, pc, NO_REG, pc)
        fs.jpc = NO_JMP
        if pc == len(fs.bc):
            fs.bc.append(ins)
        else:
            fs.bc[pc] = ins
            del fs.bc[pc + 1:]
        fs.pc = pc + 1
        return pc

    def bcemit_ABC(self, fs, o, a, b, c):
        return self.bcemit_INS(fs, BCINS_ABC(o, a, b, c))

    def bcemit_AD(self, fs, o, a, d):
        return self.bcemit_INS(fs, BCINS_AD(o, a, d))

    def bcemit_AJ(self, fs, o, a, j):
        return self.bcemit_INS(fs, BCINS_AJ(o, a, j))

    # ---- discharge
    def expr_discharge(self, fs, e):
        if e.k == VUPVAL:
            ins = BCINS_AD(BC_UGET, 0, e.info)
        elif e.k == VGLOBAL:
            ins = BCINS_AD(BC_GGET, 0, self.const_str(fs, e))
        elif e.k == VINDEXED:
            rc = e.aux
            if rc < 0:
                ins = BCINS_ABC(BC_TGETS, 0, e.info, ~rc)
            elif rc > BCMAX_C:
                ins = BCINS_ABC(BC_TGETB, 0, e.info, rc - (BCMAX_C + 1))
            else:
                self.bcreg_free(fs, rc)
                ins = BCINS_ABC(BC_TGETV, 0, e.info, rc)
            self.bcreg_free(fs, e.info)
        elif e.k == VCALL:
            e.info = e.aux
            e.k = VNONRELOC
            return
        elif e.k == VLOCAL:
            e.k = VNONRELOC
            return
        else:
            return
        e.info = self.bcemit_INS(fs, ins)
        e.k = VRELOCABLE

    def bcemit_nil(self, fs, frm, n):
        if fs.pc > fs.lasttarget:
            ip = fs.pc - 1
            ins = fs.bc[ip]
            pfrom = bc_a(ins)
            op = bc_op(ins)
            if op == BC_KPRI:
                if bc_d(ins) == VKNIL:
                    merge = True
                    if frm == pfrom:
                        if n == 1:
                            return
                    elif frm == pfrom + 1:
                        frm = pfrom
                        n += 1
                    else:
                        merge = False
                    if merge:
                        fs.bc[ip] = BCINS_AD(BC_KNIL, frm, frm + n - 1)
                        return
            elif op == BC_KNIL:
                pto = bc_d(ins)
                if pfrom <= frm <= pto + 1:
                    if frm + n - 1 > pto:
                        fs.bc[ip] = setbc_d(ins, frm + n - 1)
                    return
        self.bcemit_INS(fs, BCINS_AD(BC_KPRI, frm, VKNIL) if n == 1
                        else BCINS_AD(BC_KNIL, frm, frm + n - 1))

    def expr_toreg_nobranch(self, fs, e, reg):
        self.expr_discharge(fs, e)
        if e.k == VKSTR:
            ins = BCINS_AD(BC_KSTR, reg, self.const_str(fs, e))
        elif e.k == VKNUM:
            n = e.nval
            k = _num2int(n)
            if -32768 <= k <= 32767 and n == k and not (n == 0 and math.copysign(1, n) < 0):
                ins = BCINS_AD(BC_KSHORT, reg, k & 0xffff)
            else:
                ins = BCINS_AD(BC_KNUM, reg, self.const_num(fs, e))
        elif e.k == VRELOCABLE:
            fs.bc[e.info] = setbc_a(fs.bc[e.info], reg)
            e.info = reg
            e.k = VNONRELOC
            return
        elif e.k == VNONRELOC:
            if reg == e.info:
                e.k = VNONRELOC
                return
            ins = BCINS_AD(BC_MOV, reg, e.info)
        elif e.k == VKNIL:
            self.bcemit_nil(fs, reg, 1)
            e.info = reg
            e.k = VNONRELOC
            return
        elif e.k <= VKTRUE:
            ins = BCINS_AD(BC_KPRI, reg, e.k)
        else:
            assert e.k in (VVOID, VJMP)
            return
        self.bcemit_INS(fs, ins)
        e.info = reg
        e.k = VNONRELOC

    def expr_toreg(self, fs, e, reg):
        self.expr_toreg_nobranch(fs, e, reg)
        if e.k == VJMP:
            e.t = self.jmp_append(fs, e.t, e.info)
        if expr_hasjump(e):
            jfalse = jtrue = NO_JMP
            if self.jmp_novalue(fs, e.t) or self.jmp_novalue(fs, e.f):
                jval = NO_JMP if e.k == VJMP else self.bcemit_jmp(fs)
                jfalse = self.bcemit_AD(fs, BC_KPRI, reg, VKFALSE)
                self.bcemit_AJ(fs, BC_JMP, fs.freereg, 1)
                jtrue = self.bcemit_AD(fs, BC_KPRI, reg, VKTRUE)
                self.jmp_tohere(fs, jval)
            jend = fs.pc
            fs.lasttarget = jend
            self.jmp_patchval(fs, e.f, jend, reg, jfalse)
            self.jmp_patchval(fs, e.t, jend, reg, jtrue)
        e.f = e.t = NO_JMP
        e.info = reg
        e.k = VNONRELOC

    def expr_tonextreg(self, fs, e):
        self.expr_discharge(fs, e)
        self.expr_free(fs, e)
        self.bcreg_reserve(fs, 1)
        self.expr_toreg(fs, e, fs.freereg - 1)

    def expr_toanyreg(self, fs, e):
        self.expr_discharge(fs, e)
        if e.k == VNONRELOC:
            if not expr_hasjump(e):
                return e.info
            if e.info >= fs.nactvar:
                self.expr_toreg(fs, e, e.info)
                return e.info
        self.expr_tonextreg(fs, e)
        return e.info

    def expr_toval(self, fs, e):
        if expr_hasjump(e):
            self.expr_toanyreg(fs, e)
        else:
            self.expr_discharge(fs, e)

    def bcemit_store(self, fs, var, e):
        if var.k == VLOCAL:
            self.vstack[var.aux].info |= VSTACK_VAR_RW
            self.expr_free(fs, e)
            self.expr_toreg(fs, e, var.info)
            return
        elif var.k == VUPVAL:
            self.vstack[var.aux].info |= VSTACK_VAR_RW
            self.expr_toval(fs, e)
            if e.k <= VKTRUE:
                ins = BCINS_AD(BC_USETP, var.info, e.k)
            elif e.k == VKSTR:
                ins = BCINS_AD(BC_USETS, var.info, self.const_str(fs, e))
            elif e.k == VKNUM:
                ins = BCINS_AD(BC_USETN, var.info, self.const_num(fs, e))
            else:
                ins = BCINS_AD(BC_USETV, var.info, self.expr_toanyreg(fs, e))
        elif var.k == VGLOBAL:
            ra = self.expr_toanyreg(fs, e)
            ins = BCINS_AD(BC_GSET, ra, self.const_str(fs, var))
        else:
            assert var.k == VINDEXED
            ra = self.expr_toanyreg(fs, e)
            rc = var.aux
            if rc < 0:
                ins = BCINS_ABC(BC_TSETS, ra, var.info, ~rc)
            elif rc > BCMAX_C:
                ins = BCINS_ABC(BC_TSETB, ra, var.info, rc - (BCMAX_C + 1))
            else:
                ins = BCINS_ABC(BC_TSETV, ra, var.info, rc)
        self.bcemit_INS(fs, ins)
        self.expr_free(fs, e)

    def bcemit_method(self, fs, e, key):
        obj = self.expr_toanyreg(fs, e)
        self.expr_free(fs, e)
        func = fs.freereg
        fr2 = self.fr2
        self.bcemit_AD(fs, BC_MOV, func + 1 + fr2, obj)
        idx = self.const_str(fs, key)
        if idx <= BCMAX_C:
            self.bcreg_reserve(fs, 2 + fr2)
            self.bcemit_ABC(fs, BC_TGETS, func, obj, idx)
        else:
            self.bcreg_reserve(fs, 3 + fr2)
            self.bcemit_AD(fs, BC_KSTR, func + 2 + fr2, idx)
            self.bcemit_ABC(fs, BC_TGETV, func, obj, func + 2 + fr2)
            fs.freereg -= 1
        e.info = func
        e.k = VNONRELOC

    # ---- branches
    def bcemit_jmp(self, fs):
        jpc = fs.jpc
        j = fs.pc - 1
        fs.jpc = NO_JMP
        if j >= fs.lasttarget and j >= 0 and bc_op(fs.bc[j]) == BC_UCLO:
            fs.bc[j] = setbc_j(fs.bc[j], NO_JMP)
            fs.lasttarget = j + 1
        else:
            j = self.bcemit_AJ(fs, BC_JMP, fs.freereg, NO_JMP)
        return self.jmp_append(fs, j, jpc)

    @staticmethod
    def invertcond(fs, e):
        ip = e.info - 1
        fs.bc[ip] = setbc_op(fs.bc[ip], bc_op(fs.bc[ip]) ^ 1)

    def bcemit_branch(self, fs, e, cond):
        if e.k == VRELOCABLE:
            ins = fs.bc[e.info]
            if bc_op(ins) == BC_NOT:
                fs.bc[e.info] = BCINS_AD(BC_ISF if cond else BC_IST, 0, bc_d(ins))
                return self.bcemit_jmp(fs)
        if e.k != VNONRELOC:
            self.bcreg_reserve(fs, 1)
            self.expr_toreg_nobranch(fs, e, fs.freereg - 1)
        self.bcemit_AD(fs, BC_ISTC if cond else BC_ISFC, NO_REG, e.info)
        pc = self.bcemit_jmp(fs)
        self.expr_free(fs, e)
        return pc

    def bcemit_branch_t(self, fs, e):
        self.expr_discharge(fs, e)
        if e.k in (VKSTR, VKNUM, VKTRUE):
            pc = NO_JMP
        elif e.k == VJMP:
            self.invertcond(fs, e)
            pc = e.info
        elif e.k in (VKFALSE, VKNIL):
            self.expr_toreg_nobranch(fs, e, NO_REG)
            pc = self.bcemit_jmp(fs)
        else:
            pc = self.bcemit_branch(fs, e, 0)
        e.f = self.jmp_append(fs, e.f, pc)
        self.jmp_tohere(fs, e.t)
        e.t = NO_JMP

    def bcemit_branch_f(self, fs, e):
        self.expr_discharge(fs, e)
        if e.k in (VKNIL, VKFALSE):
            pc = NO_JMP
        elif e.k == VJMP:
            pc = e.info
        elif e.k in (VKSTR, VKNUM, VKTRUE):
            self.expr_toreg_nobranch(fs, e, NO_REG)
            pc = self.bcemit_jmp(fs)
        else:
            pc = self.bcemit_branch(fs, e, 1)
        e.t = self.jmp_append(fs, e.t, pc)
        self.jmp_tohere(fs, e.f)
        e.f = NO_JMP

    # ---- operators
    @staticmethod
    def foldarith(opr, e1, e2):
        if not expr_isnumk_nojump(e1) or not expr_isnumk_nojump(e2):
            return False
        a, b = e1.nval, e2.nval
        try:
            if opr == OPR_ADD:
                n = a + b
            elif opr == OPR_SUB:
                n = a - b
            elif opr == OPR_MUL:
                n = a * b
            elif opr == OPR_DIV:
                if b == 0:
                    if a == 0 or a != a:
                        return False
                    n = math.copysign(math.inf, a) * math.copysign(1, b)
                else:
                    n = a / b
            elif opr == OPR_MOD:
                if b == 0:
                    return False
                q = a / b
                n = a - math.floor(q) * b
            elif opr == OPR_POW:
                n = math.pow(a, b)
            else:
                return False
        except (OverflowError, ValueError, ZeroDivisionError):
            return False
        if n != n or (n == 0 and math.copysign(1, n) < 0):
            return False
        e1.nval = float(n)
        return True

    def bcemit_arith(self, fs, opr, e1, e2):
        if self.foldarith(opr, e1, e2):
            return
        if opr == OPR_POW:
            op = BC_POW
            rc = self.expr_toanyreg(fs, e2)
            rb = self.expr_toanyreg(fs, e1)
        else:
            op = opr - OPR_ADD + BC_ADDVV
            self.expr_toval(fs, e2)
            rc = None
            if expr_isnumk(e2):
                rc = self.const_num(fs, e2)
                if rc <= BCMAX_C:
                    op -= BC_ADDVV - BC_ADDVN
                else:
                    rc = None
            if rc is None:
                rc = self.expr_toanyreg(fs, e2)
            self.expr_toval(fs, e1)
            t = None
            if expr_isnumk(e1) and not expr_isnumk(e2):
                t = self.const_num(fs, e1)
                if t > BCMAX_B:
                    t = None
            if t is not None:
                rb = rc
                rc = t
                op -= BC_ADDVV - BC_ADDNV
            else:
                rb = self.expr_toanyreg(fs, e1)
        if e1.k == VNONRELOC and e1.info >= fs.nactvar:
            fs.freereg -= 1
        if e2.k == VNONRELOC and e2.info >= fs.nactvar:
            fs.freereg -= 1
        e1.info = self.bcemit_ABC(fs, op, 0, rb, rc)
        e1.k = VRELOCABLE

    def bcemit_comp(self, fs, opr, e1, e2):
        eret = e1
        self.expr_toval(fs, e1)
        if opr == OPR_EQ or opr == OPR_NE:
            op = BC_ISEQV if opr == OPR_EQ else BC_ISNEV
            if expr_isk(e1):
                e1, e2 = e2, eret
            ra = self.expr_toanyreg(fs, e1)
            self.expr_toval(fs, e2)
            if e2.k in (VKNIL, VKFALSE, VKTRUE):
                ins = BCINS_AD(op + (BC_ISEQP - BC_ISEQV), ra, e2.k)
            elif e2.k == VKSTR:
                ins = BCINS_AD(op + (BC_ISEQS - BC_ISEQV), ra, self.const_str(fs, e2))
            elif e2.k == VKNUM:
                ins = BCINS_AD(op + (BC_ISEQN - BC_ISEQV), ra, self.const_num(fs, e2))
            else:
                ins = BCINS_AD(op, ra, self.expr_toanyreg(fs, e2))
        else:
            op = opr - OPR_LT + BC_ISLT
            if (op - BC_ISLT) & 1:
                e1, e2 = e2, eret
                op = ((op - BC_ISLT) ^ 3) + BC_ISLT
                self.expr_toval(fs, e1)
                ra = self.expr_toanyreg(fs, e1)
                rd = self.expr_toanyreg(fs, e2)
            else:
                rd = self.expr_toanyreg(fs, e2)
                ra = self.expr_toanyreg(fs, e1)
            ins = BCINS_AD(op, ra, rd)
        if e1.k == VNONRELOC and e1.info >= fs.nactvar:
            fs.freereg -= 1
        if e2.k == VNONRELOC and e2.info >= fs.nactvar:
            fs.freereg -= 1
        self.bcemit_INS(fs, ins)
        eret.info = self.bcemit_jmp(fs)
        eret.k = VJMP

    def bcemit_binop_left(self, fs, op, e):
        if op == OPR_AND:
            self.bcemit_branch_t(fs, e)
        elif op == OPR_OR:
            self.bcemit_branch_f(fs, e)
        elif op == OPR_CONCAT:
            self.expr_tonextreg(fs, e)
        elif op == OPR_EQ or op == OPR_NE:
            if not expr_isk_nojump(e):
                self.expr_toanyreg(fs, e)
        else:
            if not expr_isnumk_nojump(e):
                self.expr_toanyreg(fs, e)

    def bcemit_binop(self, fs, op, e1, e2):
        if op <= OPR_POW:
            self.bcemit_arith(fs, op, e1, e2)
        elif op == OPR_AND:
            self.expr_discharge(fs, e2)
            e2.f = self.jmp_append(fs, e2.f, e1.f)
            e1.copy_from(e2)
        elif op == OPR_OR:
            self.expr_discharge(fs, e2)
            e2.t = self.jmp_append(fs, e2.t, e1.t)
            e1.copy_from(e2)
        elif op == OPR_CONCAT:
            self.expr_toval(fs, e2)
            if e2.k == VRELOCABLE and bc_op(fs.bc[e2.info]) == BC_CAT:
                self.expr_free(fs, e1)
                fs.bc[e2.info] = setbc_b(fs.bc[e2.info], e1.info)
                e1.info = e2.info
            else:
                self.expr_tonextreg(fs, e2)
                self.expr_free(fs, e2)
                self.expr_free(fs, e1)
                e1.info = self.bcemit_ABC(fs, BC_CAT, 0, e1.info, e2.info)
            e1.k = VRELOCABLE
        else:
            self.bcemit_comp(fs, op, e1, e2)

    def bcemit_unop(self, fs, op, e):
        if op == BC_NOT:
            e.f, e.t = e.t, e.f
            self.jmp_dropval(fs, e.f)
            self.jmp_dropval(fs, e.t)
            self.expr_discharge(fs, e)
            if e.k in (VKNIL, VKFALSE):
                e.k = VKTRUE
                return
            elif expr_isk(e):
                e.k = VKFALSE
                return
            elif e.k == VJMP:
                self.invertcond(fs, e)
                return
            elif e.k == VRELOCABLE:
                self.bcreg_reserve(fs, 1)
                fs.bc[e.info] = setbc_a(fs.bc[e.info], fs.freereg - 1)
                e.info = fs.freereg - 1
                e.k = VNONRELOC
            else:
                assert e.k == VNONRELOC
        else:
            if op == BC_UNM and not expr_hasjump(e):
                if expr_isnumk(e) and e.nval != 0:
                    e.nval = -e.nval
                    return
            self.expr_toanyreg(fs, e)
        self.expr_free(fs, e)
        e.info = self.bcemit_AD(fs, op, 0, e.info)
        e.k = VRELOCABLE

    # ---- expressions
    def expr_str(self, e):
        e.init(VKSTR, 0)
        e.sval = self.lex_str()

    def expr_index(self, fs, t, e):
        t.k = VINDEXED
        if expr_isnumk(e):
            n = e.nval
            k = _num2int(n)
            if 0 <= k <= 255 and n == k:
                t.aux = BCMAX_C + 1 + k
                return
        elif expr_isstrk(e):
            idx = self.const_str(fs, e)
            if idx <= BCMAX_C:
                t.aux = ~idx
                return
        t.aux = self.expr_toanyreg(fs, e)

    def expr_field(self, v):
        fs = self.fs
        key = ExpDesc()
        self.expr_toanyreg(fs, v)
        self.next()
        self.expr_str(key)
        self.expr_index(fs, v, key)

    def expr_bracket(self, v):
        self.next()
        self.expr(v)
        self.expr_toval(self.fs, v)
        self.lex_check(']')

    @staticmethod
    def expr_kvalue(e):
        if e.k == VKNIL:
            return ('nil',)
        if e.k == VKFALSE:
            return ('bool', False)
        if e.k == VKTRUE:
            return ('bool', True)
        if e.k == VKSTR:
            return ('str', e.sval)
        return ('num', e.nval)

    def expr_table(self, e):
        fs = self.fs
        line = self.lx.linenumber
        t = None
        vcall = needarr = fixt = 0
        narr = 1
        nhash = 0
        freg = fs.freereg
        pc = self.bcemit_AD(fs, BC_TNEW, freg, 0)
        e.init(VNONRELOC, freg)
        self.bcreg_reserve(fs, 1)
        freg += 1
        self.lex_check('{')
        while self.tok != '}':
            key = ExpDesc()
            val = ExpDesc()
            vcall = 0
            if self.tok == '[':
                self.expr_bracket(key)
                if not expr_isk(key):
                    self.expr_index(fs, e, key)
                if expr_isnumk(key) and key.nval == 0:
                    needarr = 1
                else:
                    nhash += 1
                self.lex_check('=')
            elif (self.tok == TK_NAME or self.tok == 'goto') and self.lx.lookahead() == '=':
                self.expr_str(key)
                self.lex_check('=')
                nhash += 1
            else:
                key.init(VKNUM, 0)
                key.nval = float(narr)
                narr += 1
                needarr = vcall = 1
            self.expr(val)
            nonconst = True
            if expr_isk(key) and key.k != VKNIL and (key.k == VKSTR or expr_isk_nojump(val)):
                if t is None:
                    t = TemplateTable(narr if needarr else 0)
                    kidx = self.const_gc(fs, ('tab', t))
                    fs.bc[pc] = BCINS_AD(BC_TDUP, freg - 1, kidx)
                vcall = 0
                k = self.expr_kvalue(key)
                if expr_isk_nojump(val):
                    v = self.expr_kvalue(val)
                    t.set(k, None if v[0] == 'nil' else v)
                    nonconst = False
                else:
                    t.set(k, ('dummy',))
                    fixt = 1
            if nonconst:
                if val.k != VCALL:
                    self.expr_toanyreg(fs, val)
                    vcall = 0
                if expr_isk(key):
                    self.expr_index(fs, e, key)
                self.bcemit_store(fs, e, val)
            fs.freereg = freg
            if not self.lex_opt(',') and not self.lex_opt(';'):
                break
        self.lex_match('}', '{', line)
        if vcall:
            ip = fs.pc - 1
            en = ExpDesc(VKNUM, 0)
            en.nval = struct.unpack('<d', struct.pack('<II', narr - 1, 0x43300000))[0]
            if narr > 256:
                fs.pc -= 1
                del fs.bc[fs.pc:]
                ip -= 1
            fs.bc[ip] = BCINS_AD(BC_TSETM, freg, self.const_num(fs, en))
            fs.bc[ip - 1] = setbc_b(fs.bc[ip - 1], 0)
        if pc == fs.pc - 1:
            e.info = pc
            fs.freereg -= 1
            e.k = VRELOCABLE
        else:
            e.k = VNONRELOC
        if t is None:
            if not needarr:
                narr = 0
            elif narr < 3:
                narr = 3
            elif narr > 0x7ff:
                narr = 0x7ff
            fs.bc[pc] = setbc_d(fs.bc[pc], narr | (self.hsize2hbits(nhash) << 11))
        else:
            if needarr and t.asize < narr:
                t.reasize(narr)
            if fixt:
                for kk in list(t.hash):
                    if t.hash[kk] == ('dummy',):
                        t.hash[kk] = None
                for i, vv in enumerate(t.array):
                    if vv == ('dummy',):
                        t.array[i] = None

    @staticmethod
    def hsize2hbits(s):
        if not s:
            return 0
        if s == 1:
            return 1
        return (s - 1).bit_length()

    def parse_params(self, needself):
        fs = self.fs
        nparams = 0
        self.lex_check('(')
        if needself:
            self.var_new(nparams, b'self')
            nparams += 1
        if self.tok != ')':
            while True:
                if self.tok == TK_NAME or self.tok == 'goto':
                    self.var_new(nparams, self.lex_str())
                    nparams += 1
                elif self.tok == '...':
                    self.next()
                    fs.flags |= PROTO_VARARG
                    break
                else:
                    self.err('<name> expected')
                if not self.lex_opt(','):
                    break
        self.var_add(nparams)
        self.bcreg_reserve(fs, nparams)
        self.lex_check(')')
        return nparams

    def fs_init(self, fs):
        fs.prev = self.fs
        self.fs = fs
        fs.ls = self
        fs.vbase = self.vtop

    def parse_body(self, e, needself, line):
        pfs = self.fs
        fs = FuncState()
        bl = FuncScope()
        self.fs_init(fs)
        self.fscope_begin(fs, bl, 0)
        fs.numparams = self.parse_params(needself)
        self.bcemit_AD(fs, BC_FUNCF, 0, 0)
        self.parse_chunk()
        if self.tok != 'end':
            self.lex_match('end', 'function', line)
        pt = self.fs_finish()
        e.init(VRELOCABLE, self.bcemit_AD(pfs, BC_FNEW, 0,
                                          self.const_gc(pfs, ('proto', pt))))
        if not (pfs.flags & PROTO_CHILD):
            if pfs.flags & PROTO_HAS_RETURN:
                pfs.flags |= PROTO_FIXUP_RETURN
            pfs.flags |= PROTO_CHILD
        self.next()

    def expr_list(self, v):
        n = 1
        self.expr(v)
        while self.lex_opt(','):
            self.expr_tonextreg(self.fs, v)
            self.expr(v)
            n += 1
        return n

    def parse_args(self, e):
        fs = self.fs
        args = ExpDesc()
        line = self.lx.linenumber
        if self.tok == '(':
            self.next()
            if self.tok == ')':
                args.k = VVOID
            else:
                self.expr_list(args)
                if args.k == VCALL:
                    fs.bc[args.info] = setbc_b(fs.bc[args.info], 0)
            self.lex_match(')', '(', line)
        elif self.tok == '{':
            self.expr_table(args)
        elif self.tok == TK_STRING:
            args.init(VKSTR, 0)
            args.sval = self.lx.tokval
            self.next()
        else:
            self.err('function arguments expected')
        base = e.info
        if args.k == VCALL:
            ins = BCINS_ABC(BC_CALLM, base, 2, args.aux - base - 1 - self.fr2)
        else:
            if args.k != VVOID:
                self.expr_tonextreg(fs, args)
            ins = BCINS_ABC(BC_CALL, base, 2, fs.freereg - base - self.fr2)
        e.init(VCALL, self.bcemit_INS(fs, ins))
        e.aux = base
        fs.freereg = base + 1

    def expr_primary(self, v):
        fs = self.fs
        if self.tok == '(':
            line = self.lx.linenumber
            self.next()
            self.expr(v)
            self.lex_match(')', '(', line)
            self.expr_discharge(fs, v)
        elif self.tok == TK_NAME or self.tok == 'goto':
            self.var_lookup(v)
        else:
            self.err('unexpected symbol')
        while True:
            if self.tok == '.':
                self.expr_field(v)
            elif self.tok == '[':
                key = ExpDesc()
                self.expr_toanyreg(fs, v)
                self.expr_bracket(key)
                self.expr_index(fs, v, key)
            elif self.tok == ':':
                key = ExpDesc()
                self.next()
                self.expr_str(key)
                self.bcemit_method(fs, v, key)
                self.parse_args(v)
            elif self.tok in ('(', TK_STRING, '{'):
                self.expr_tonextreg(fs, v)
                if self.fr2:
                    self.bcreg_reserve(fs, 1)
                self.parse_args(v)
            else:
                break

    def expr_simple(self, v):
        tok = self.tok
        if tok == TK_NUMBER:
            v.init(VKNUM, 0)
            v.nval = self.lx.tokval
        elif tok == TK_STRING:
            v.init(VKSTR, 0)
            v.sval = self.lx.tokval
        elif tok == 'nil':
            v.init(VKNIL, 0)
        elif tok == 'true':
            v.init(VKTRUE, 0)
        elif tok == 'false':
            v.init(VKFALSE, 0)
        elif tok == '...':
            fs = self.fs
            if not (fs.flags & PROTO_VARARG):
                self.err("cannot use '...' outside a vararg function")
            self.bcreg_reserve(fs, 1)
            base = fs.freereg - 1
            v.init(VCALL, self.bcemit_ABC(fs, BC_VARG, base, 2, fs.numparams))
            v.aux = base
        elif tok == '{':
            self.expr_table(v)
            return
        elif tok == 'function':
            self.next()
            self.parse_body(v, 0, self.lx.linenumber)
            return
        else:
            self.expr_primary(v)
            return
        self.next()

    def expr_unop(self, v):
        if self.tok == 'not':
            op = BC_NOT
        elif self.tok == '-':
            op = BC_UNM
        elif self.tok == '#':
            op = BC_LEN
        else:
            self.expr_simple(v)
            return
        self.next()
        self.expr_binop(v, UNARY_PRIORITY)
        self.bcemit_unop(self.fs, op, v)

    def expr_binop(self, v, limit):
        self.expr_unop(v)
        op = TOKEN_BINOP.get(self.tok, OPR_NOBINOPR)
        while op != OPR_NOBINOPR and PRIORITY[op][0] > limit:
            v2 = ExpDesc()
            self.next()
            self.bcemit_binop_left(self.fs, op, v)
            nextop = self.expr_binop(v2, PRIORITY[op][1])
            self.bcemit_binop(self.fs, op, v, v2)
            op = nextop
        return op

    def expr(self, v):
        self.expr_binop(v, 0)

    def expr_next(self):
        e = ExpDesc()
        self.expr(e)
        self.expr_tonextreg(self.fs, e)

    def expr_cond(self):
        v = ExpDesc()
        self.expr(v)
        if v.k == VKNIL:
            v.k = VKFALSE
        self.bcemit_branch_t(self.fs, v)
        return v.f

    # ---- statements
    def assign_hazard(self, lh, v):
        fs = self.fs
        reg = v.info
        tmp = fs.freereg
        hazard = False
        while lh is not None:
            if lh.v.k == VINDEXED:
                if lh.v.info == reg:
                    hazard = True
                    lh.v.info = tmp
                if lh.v.aux == reg:
                    hazard = True
                    lh.v.aux = tmp
            lh = lh.prev
        if hazard:
            self.bcemit_AD(fs, BC_MOV, tmp, reg)
            self.bcreg_reserve(fs, 1)

    def assign_adjust(self, nvars, nexps, e):
        fs = self.fs
        extra = nvars - nexps
        if e.k == VCALL:
            extra += 1
            if extra < 0:
                extra = 0
            fs.bc[e.info] = setbc_b(fs.bc[e.info], extra + 1)
            if extra > 1:
                self.bcreg_reserve(fs, extra - 1)
        else:
            if e.k != VVOID:
                self.expr_tonextreg(fs, e)
            if extra > 0:
                reg = fs.freereg
                self.bcreg_reserve(fs, extra)
                self.bcemit_nil(fs, reg, extra)
        if nexps > nvars:
            fs.freereg -= nexps - nvars

    class _LHS:
        __slots__ = ('v', 'prev')

    def parse_assignment(self, lh, nvars):
        e = ExpDesc()
        if not (VLOCAL <= lh.v.k <= VINDEXED):
            self.err('syntax error')
        if self.lex_opt(','):
            vl = Parser._LHS()
            vl.prev = lh
            vl.v = ExpDesc()
            self.expr_primary(vl.v)
            if vl.v.k == VLOCAL:
                self.assign_hazard(lh, vl.v)
            self.parse_assignment(vl, nvars + 1)
        else:
            self.lex_check('=')
            nexps = self.expr_list(e)
            if nexps == nvars:
                if e.k == VCALL:
                    if bc_op(self.fs.bc[e.info]) == BC_VARG:
                        self.fs.freereg -= 1
                        e.k = VRELOCABLE
                    else:
                        e.info = e.aux
                        e.k = VNONRELOC
                self.bcemit_store(self.fs, lh.v, e)
                return
            self.assign_adjust(nvars, nexps, e)
        e.init(VNONRELOC, self.fs.freereg - 1)
        self.bcemit_store(self.fs, lh.v, e)

    def parse_call_assign(self):
        fs = self.fs
        vl = Parser._LHS()
        vl.v = ExpDesc()
        vl.prev = None
        self.expr_primary(vl.v)
        if vl.v.k == VCALL:
            fs.bc[vl.v.info] = setbc_b(fs.bc[vl.v.info], 1)
        else:
            self.parse_assignment(vl, 1)

    def parse_local(self):
        fs = self.fs
        if self.lex_opt('function'):
            v = ExpDesc()
            b = ExpDesc()
            self.var_new(0, self.lex_str())
            v.init(VLOCAL, fs.freereg)
            v.aux = fs.varmap[fs.freereg]
            self.bcreg_reserve(fs, 1)
            self.var_add(1)
            self.parse_body(b, 0, self.lx.linenumber)
            self.expr_free(fs, b)
            self.expr_toreg(fs, b, v.info)
            self.var_get(fs, fs.nactvar - 1).startpc = fs.pc
        else:
            e = ExpDesc()
            nvars = 0
            while True:
                name = self.lex_str()
                # Lua 5.4 style attributes are not part of LuaJIT; reject.
                self.var_new(nvars, name)
                nvars += 1
                if not self.lex_opt(','):
                    break
            if self.lex_opt('='):
                nexps = self.expr_list(e)
            else:
                e.k = VVOID
                nexps = 0
            self.assign_adjust(nvars, nexps, e)
            self.var_add(nvars)

    def parse_func(self, line):
        v = ExpDesc()
        b = ExpDesc()
        needself = 0
        self.next()
        self.var_lookup(v)
        while self.tok == '.':
            self.expr_field(v)
        if self.tok == ':':
            needself = 1
            self.expr_field(v)
        self.parse_body(b, needself, line)
        self.bcemit_store(self.fs, v, b)

    @staticmethod
    def endofblock(tok):
        return tok in ('else', 'elseif', 'end', 'until', TK_EOF)

    def parse_return(self):
        fs = self.fs
        self.next()
        fs.flags |= PROTO_HAS_RETURN
        if self.endofblock(self.tok) or self.tok == ';':
            ins = BCINS_AD(BC_RET0, 0, 1)
        else:
            e = ExpDesc()
            nret = self.expr_list(e)
            ins = None
            if nret == 1:
                if e.k == VCALL:
                    ip = fs.bc[e.info]
                    if bc_op(ip) != BC_VARG:
                        fs.pc -= 1
                        del fs.bc[fs.pc:]
                        ins = BCINS_AD(bc_op(ip) - BC_CALL + BC_CALLT, bc_a(ip), bc_c(ip))
                else:
                    ins = BCINS_AD(BC_RET1, self.expr_toanyreg(fs, e), 2)
            if ins is None:
                if e.k == VCALL:
                    fs.bc[e.info] = setbc_b(fs.bc[e.info], 0)
                    ins = BCINS_AD(BC_RETM, fs.nactvar, e.aux - fs.nactvar)
                else:
                    self.expr_tonextreg(fs, e)
                    ins = BCINS_AD(BC_RET, fs.nactvar, nret + 1)
        if fs.flags & PROTO_CHILD:
            self.bcemit_AJ(fs, BC_UCLO, 0, 0)
        self.bcemit_INS(fs, ins)

    def parse_break(self):
        self.fs.bl.flags |= FSCOPE_BREAK
        self.gola_new(NAME_BREAK, VSTACK_GOTO, self.bcemit_jmp(self.fs))

    def parse_goto(self):
        fs = self.fs
        name = self.lex_str()
        vl = self.gola_findlabel(name)
        if vl is not None:
            self.bcemit_AJ(fs, BC_LOOP, vl.slot, -1)
        fs.bl.flags |= FSCOPE_GOLA
        self.gola_new(name, VSTACK_GOTO, self.bcemit_jmp(fs))

    def parse_label(self):
        fs = self.fs
        fs.lasttarget = fs.pc
        fs.bl.flags |= FSCOPE_GOLA
        self.next()
        name = self.lex_str()
        if self.gola_findlabel(name):
            self.lx.error("duplicate label '%s'" % name.decode('utf-8', 'replace'))
        idx = self.gola_new(name, VSTACK_LABEL, fs.pc)
        self.lex_check('::')
        while self.tok == '::':
            self.parse_label()
        if self.endofblock(self.tok) and self.tok != 'until':
            self.vstack[idx].slot = fs.bl.nactvar
        self.gola_resolve(fs.bl, idx)

    def parse_block(self):
        fs = self.fs
        bl = FuncScope()
        self.fscope_begin(fs, bl, 0)
        self.parse_chunk()
        self.fscope_end(fs)

    def parse_while(self, line):
        fs = self.fs
        self.next()
        start = fs.lasttarget = fs.pc
        condexit = self.expr_cond()
        bl = FuncScope()
        self.fscope_begin(fs, bl, FSCOPE_LOOP)
        self.lex_check('do')
        loop = self.bcemit_AD(fs, BC_LOOP, fs.nactvar, 0)
        self.parse_block()
        self.jmp_patch(fs, self.bcemit_jmp(fs), start)
        self.lex_match('end', 'while', line)
        self.fscope_end(fs)
        self.jmp_tohere(fs, condexit)
        self.jmp_patchins(fs, loop, fs.pc)

    def parse_repeat(self, line):
        fs = self.fs
        loop = fs.lasttarget = fs.pc
        bl1 = FuncScope()
        bl2 = FuncScope()
        self.fscope_begin(fs, bl1, FSCOPE_LOOP)
        self.fscope_begin(fs, bl2, 0)
        self.next()
        self.bcemit_AD(fs, BC_LOOP, fs.nactvar, 0)
        self.parse_chunk()
        self.lex_match('until', 'repeat', line)
        condexit = self.expr_cond()
        if not (bl2.flags & FSCOPE_UPVAL):
            self.fscope_end(fs)
        else:
            self.parse_break()
            self.jmp_tohere(fs, condexit)
            self.fscope_end(fs)
            condexit = self.bcemit_jmp(fs)
        self.jmp_patch(fs, condexit, loop)
        self.jmp_patchins(fs, loop, fs.pc)
        self.fscope_end(fs)

    def parse_for_num(self, varname, line):
        fs = self.fs
        base = fs.freereg
        bl = FuncScope()
        self.var_new(0, VARNAME_FOR_IDX)
        self.var_new(1, VARNAME_FOR_STOP)
        self.var_new(2, VARNAME_FOR_STEP)
        self.var_new(3, varname)
        self.lex_check('=')
        self.expr_next()
        self.lex_check(',')
        self.expr_next()
        if self.lex_opt(','):
            self.expr_next()
        else:
            self.bcemit_AD(fs, BC_KSHORT, fs.freereg, 1)
            self.bcreg_reserve(fs, 1)
        self.var_add(3)
        self.lex_check('do')
        loop = self.bcemit_AJ(fs, BC_FORI, base, NO_JMP)
        self.fscope_begin(fs, bl, 0)
        self.var_add(1)
        self.bcreg_reserve(fs, 1)
        self.parse_block()
        self.fscope_end(fs)
        loopend = self.bcemit_AJ(fs, BC_FORL, base, NO_JMP)
        self.jmp_patchins(fs, loopend, loop + 1)
        self.jmp_patchins(fs, loop, fs.pc)

    def predict_next(self, fs, pc):
        ins = fs.bc[pc]
        op = bc_op(ins)
        if op == BC_MOV:
            name = self.var_get(fs, bc_d(ins)).name
        elif op == BC_UGET:
            name = self.vstack[fs.uvmap[bc_d(ins)]].name
        elif op == BC_GGET:
            for nm in (b'pairs', b'next'):
                k = fs.kstr.get(nm)
                if k is not None and k == bc_d(ins):
                    return True
            return False
        else:
            return False
        return name in (b'pairs', b'next')

    def parse_for_iter(self, indexname):
        fs = self.fs
        e = ExpDesc()
        nvars = 0
        base = fs.freereg + 3
        exprpc = fs.pc
        bl = FuncScope()
        for nm in (VARNAME_FOR_GEN, VARNAME_FOR_STATE, VARNAME_FOR_CTL):
            self.var_new(nvars, nm)
            nvars += 1
        self.var_new(nvars, indexname)
        nvars += 1
        while self.lex_opt(','):
            self.var_new(nvars, self.lex_str())
            nvars += 1
        self.lex_check('in')
        self.assign_adjust(3, self.expr_list(e), e)
        self.bcreg_bump(fs, 3 + self.fr2)
        isnext = nvars <= 5 and self.predict_next(fs, exprpc)
        self.var_add(3)
        self.lex_check('do')
        loop = self.bcemit_AJ(fs, BC_ISNEXT if isnext else BC_JMP, base, NO_JMP)
        self.fscope_begin(fs, bl, 0)
        self.var_add(nvars - 3)
        self.bcreg_reserve(fs, nvars - 3)
        self.parse_block()
        self.fscope_end(fs)
        self.jmp_patchins(fs, loop, fs.pc)
        self.bcemit_ABC(fs, BC_ITERN if isnext else BC_ITERC, base, nvars - 3 + 1, 2 + 1)
        loopend = self.bcemit_AJ(fs, BC_ITERL, base, NO_JMP)
        self.jmp_patchins(fs, loopend, loop + 1)

    def parse_for(self, line):
        fs = self.fs
        bl = FuncScope()
        self.fscope_begin(fs, bl, FSCOPE_LOOP)
        self.next()
        varname = self.lex_str()
        if self.tok == '=':
            self.parse_for_num(varname, line)
        elif self.tok in (',', 'in'):
            self.parse_for_iter(varname)
        else:
            self.err("'=' or 'in' expected")
        self.lex_match('end', 'for', line)
        self.fscope_end(fs)

    def parse_then(self):
        self.next()
        condexit = self.expr_cond()
        self.lex_check('then')
        self.parse_block()
        return condexit

    def parse_if(self, line):
        fs = self.fs
        escapelist = NO_JMP
        flist = self.parse_then()
        while self.tok == 'elseif':
            escapelist = self.jmp_append(fs, escapelist, self.bcemit_jmp(fs))
            self.jmp_tohere(fs, flist)
            flist = self.parse_then()
        if self.tok == 'else':
            escapelist = self.jmp_append(fs, escapelist, self.bcemit_jmp(fs))
            self.jmp_tohere(fs, flist)
            self.next()
            self.parse_block()
        else:
            escapelist = self.jmp_append(fs, escapelist, flist)
        self.jmp_tohere(fs, escapelist)
        self.lex_match('end', 'if', line)

    def parse_stmt(self):
        line = self.lx.linenumber
        tok = self.tok
        if tok == 'if':
            self.parse_if(line)
        elif tok == 'while':
            self.parse_while(line)
        elif tok == 'do':
            self.next()
            self.parse_block()
            self.lex_match('end', 'do', line)
        elif tok == 'for':
            self.parse_for(line)
        elif tok == 'repeat':
            self.parse_repeat(line)
        elif tok == 'function':
            self.parse_func(line)
        elif tok == 'local':
            self.next()
            self.parse_local()
        elif tok == 'return':
            self.parse_return()
            return 1
        elif tok == 'break':
            self.next()
            self.parse_break()
            return 0      # lenient (Lua 5.2 semantics): allow trailing stmts
        elif tok == ';':
            self.next()   # lenient: empty statement
        elif tok == '::':
            self.parse_label()
        elif tok == 'goto' and self.lx.lookahead() == TK_NAME:
            self.next()
            self.parse_goto()
        else:
            self.parse_call_assign()
        return 0

    def parse_chunk(self):
        islast = 0
        while not islast and not self.endofblock(self.tok):
            islast = self.parse_stmt()
            self.lex_opt(';')
            self.fs.freereg = self.fs.nactvar

    # ---- finish
    def fs_fixup_ret(self, fs):
        lastpc = fs.pc
        if lastpc <= fs.lasttarget or not (BC_RETM <= bc_op(fs.bc[lastpc - 1]) <= BC_RET1
                                            or bc_op(fs.bc[lastpc - 1]) in (BC_CALLMT, BC_CALLT)):
            if fs.bl.flags & FSCOPE_UPVAL:
                self.bcemit_AJ(fs, BC_UCLO, 0, 0)
            self.bcemit_AD(fs, BC_RET0, 0, 1)
        fs.bl.flags |= FSCOPE_NOCLOSE
        self.fscope_end(fs)
        if fs.flags & PROTO_FIXUP_RETURN:
            for pc in range(1, lastpc):
                ins = fs.bc[pc]
                op = bc_op(ins)
                if op in (BC_CALLMT, BC_CALLT, BC_RETM, BC_RET, BC_RET0, BC_RET1):
                    offset = self.bcemit_INS(fs, ins)
                    offset = offset - (pc + 1) + BCBIAS_J
                    if offset > BCMAX_D:
                        self.err('function too long for return fixup')
                    fs.bc[pc] = BCINS_AD(BC_UCLO, 0, offset)
                elif op == BC_UCLO:
                    return

    def fs_finish(self):
        fs = self.fs
        self.fs_fixup_ret(fs)
        pt = Proto()
        pt.flags = fs.flags & (PROTO_CHILD | PROTO_VARARG | PROTO_FFI)
        pt.numparams = fs.numparams
        pt.framesize = fs.framesize
        pt.bc = fs.bc[1:fs.pc]
        pt.kgc = fs.kgc
        pt.knum = fs.knum
        pt.uvtmp = fs.uvtmp[:fs.nuv]
        # fs_fixup_uv2 for every child prototype (RW flags are final now)
        for kind, obj in fs.kgc:
            if kind == 'proto':
                uv = []
                for vidx in obj.uvtmp:
                    if vidx >= LJ_MAX_VSTACK:
                        uv.append(vidx - LJ_MAX_VSTACK)
                    elif self.vstack[vidx].info & VSTACK_VAR_RW:
                        uv.append(self.vstack[vidx].slot | PROTO_UV_LOCAL)
                    else:
                        uv.append(self.vstack[vidx].slot | PROTO_UV_LOCAL
                                  | PROTO_UV_IMMUTABLE)
                obj.uv = uv
        self.vtop = fs.vbase
        self.fs = fs.prev
        return pt

    def parse(self):
        fs = FuncState()
        bl = FuncScope()
        self.fs_init(fs)
        fs.numparams = 0
        fs.flags |= PROTO_VARARG
        self.fscope_begin(fs, bl, 0)
        self.bcemit_AD(fs, BC_FUNCV, 0, 0)
        self.next()
        self.parse_chunk()
        if self.tok != TK_EOF:
            self.err("'<eof>' expected")
        pt = self.fs_finish()
        return pt


# ---------------------------------------------------------------------------
# KOG fork bytecode writer
# ---------------------------------------------------------------------------
def _uleb(v):
    v &= 0xffffffff
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7f) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _uleb33(v, isnum):
    v &= 0xffffffff
    b = isnum | ((v & 0x3f) << 1)
    v >>= 6
    if not v:
        return bytes([b])
    return bytes([b | 0x80]) + _uleb(v)


def _dbl_words(n):
    lo, hi = struct.unpack('<II', struct.pack('<d', n))
    return lo, hi


def _ktabk(o, narrow):
    if o is None:
        return b'\x00'
    kind = o[0]
    if kind == 'str':
        return _uleb(5 + len(o[1])) + o[1]
    if kind == 'bool':
        return b'\x02' if o[1] else b'\x01'
    if kind == 'num':
        n = o[1]
        if narrow:
            k = _num2int(n)
            if n == k:
                return b'\x03' + _uleb(k)
        lo, hi = _dbl_words(n)
        return b'\x04' + _uleb(lo) + _uleb(hi)
    if kind == 'nil':
        return b'\x00'
    raise ValueError('bad table constant %r' % (o,))


def _write_ktab(t):
    narray = 0
    for i in range(len(t.array) - 1, -1, -1):
        if t.array[i] is not None:
            narray = i + 1
            break
    hpairs = [(k, v) for k, v in t.hash.items() if v is not None]
    out = bytearray(_uleb(narray) + _uleb(len(hpairs)))
    for i in range(narray):
        out += _ktabk(t.array[i], 1)
    for k, v in hpairs:
        out += _ktabk(k, 0)
        out += _ktabk(v, 1)
    return bytes(out)


def _write_proto(pt, out_list):
    # children first (constant index order == stock bcwrite_proto order)
    for kind, obj in pt.kgc:
        if kind == 'proto':
            _write_proto(obj, out_list)
    body = bytearray()
    body.append(pt.flags & 0x07)
    body.append(pt.numparams)
    body.append(pt.framesize)
    body.append(len(pt.uv))
    body += _uleb(len(pt.kgc))
    body += _uleb(len(pt.knum))
    body += _uleb(len(pt.bc))
    for ins in pt.bc:
        op = bc_op(ins)
        fork = STOCK_TO_FORK.get(op)
        if fork is None:
            raise ValueError('opcode %s has no KOG fork slot' % STOCK_NAMES[op])
        body += struct.pack('<I', (ins & 0xffffff00) | fork)
    for u in pt.uv:
        body += struct.pack('<H', u)
    for kind, obj in reversed(pt.kgc):      # complement order
        if kind == 'str':
            body += _uleb(5 + len(obj)) + obj
        elif kind == 'tab':
            body += b'\x01' + _write_ktab(obj)
        elif kind == 'proto':
            body += b'\x00'
        else:
            raise ValueError(kind)
    for n in pt.knum:
        k = _num2int(n)
        if n == k:
            body += _uleb33(k, 0)
        else:
            lo, hi = _dbl_words(n)
            body += _uleb33(lo, 1) + _uleb(hi)
    out_list.append(_uleb(len(body)) + bytes(body))


def compile_source(src, chunkname='=?', flags=DUMP_F_STRIP | DUMP_F_FR2):
    """Compile Lua source (bytes or str) to KOG fork bytecode bytes."""
    if isinstance(src, str):
        src = src.encode('utf-8', 'surrogateescape')
    if flags & DUMP_F_BE:
        raise ValueError('big-endian dumps are not supported')
    if not flags & DUMP_F_STRIP:
        raise ValueError('only stripped dumps are supported by the KOG loader path')
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 20000))
    try:
        pt = Parser(src, chunkname, fr2=bool(flags & DUMP_F_FR2)).parse()
    finally:
        sys.setrecursionlimit(old)
    parts = []
    _write_proto(pt, parts)
    return MAGIC + _uleb(flags) + b''.join(parts) + b'\x00'


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description='Lua -> KOG LuaJIT bytecode compiler')
    ap.add_argument('input')
    ap.add_argument('-o', '--output', required=True)
    ap.add_argument('--no-fr2', action='store_true',
                    help='emit non-FR2 (32-bit frame layout) bytecode')
    a = ap.parse_args(argv[1:])
    flags = DUMP_F_STRIP | (0 if a.no_fr2 else DUMP_F_FR2)
    data = compile_source(open(a.input, 'rb').read(),
                          os.path.basename(a.input), flags)
    open(a.output, 'wb').write(data)
    print('wrote %s (%d bytes)' % (a.output, len(data)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
