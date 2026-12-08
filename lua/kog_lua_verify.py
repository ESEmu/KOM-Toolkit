#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""Semantic comparison of two KOG LuaJIT bytecode dumps.

Used to check that a decompiled script recompiles to the same program:

  identical   the two dumps are byte-for-byte equal
  equivalent  same prototypes, same instruction stream, same upvalues and
              same constants once every constant operand is resolved to its
              value (constant-pool order and table-template hash order may
              differ; neither changes behaviour)
  differs     anything else (the decompiler restructured the code: merged
              table constructors, reordered evaluation, ...); the first
              difference is reported

Usage:
    python3 kog_lua_verify.py <a.lua> <b.lua>
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kog_lua_decompiler import Dump, OPNAME   # noqa: E402

D_STR = {'ISEQS', 'ISNES', 'KSTR', 'GGET', 'GSET', 'USETS'}
C_STR = {'TGETS', 'TSETS'}
D_NUM = {'ISEQN', 'ISNEN', 'KNUM', 'USETN', 'TSETM'}
C_NUM = {'ADDVN', 'SUBVN', 'MULVN', 'DIVVN', 'MODVN',
         'ADDNV', 'SUBNV', 'MULNV', 'DIVNV', 'MODNV'}
FIELDS = ('flags', 'numparams', 'framesize', 'upvalues', 'bytecode')


def _key(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return v
    if isinstance(v, (int, float)):
        return ('n', float(v))
    return v


def _canon_tab(t):
    d = {}
    for i, v in enumerate(t.array):
        if v is not None:
            d[('n', float(i))] = _key(v)
    for k, v in t.dictionary:
        if v is not None:
            d[_key(k)] = _key(v)
    return tuple(sorted(d.items(), key=repr))


def _canon_proto(pt, kids):
    n = len(pt.kgc)

    def kg(i):
        x = pt.kgc[n - 1 - i]
        if x[0] == 'tab':
            return ('tab', _canon_tab(x[1]))
        if x[0] == 'child':
            return ('child', kids.get(n - 1 - i))
        return x

    bc = []
    for w in pt.bytecode:
        op = OPNAME[w & 0xff]
        a = (w >> 8) & 0xff
        b = w >> 24
        c = (w >> 16) & 0xff
        d = w >> 16
        if op in D_STR or op in ('TDUP', 'FNEW'):
            bc.append((op, a, kg(d)))
        elif op in C_STR:
            bc.append((op, a, b, kg(c)))
        elif op in D_NUM:
            bc.append((op, a, float(pt.knum[d])))
        elif op in C_NUM:
            bc.append((op, a, b, float(pt.knum[c])))
        else:
            bc.append((op, w >> 8))
    return (pt.flags, pt.numparams, pt.framesize, tuple(pt.uv), tuple(bc))


def _canon_dump(data):
    stack = []
    out = []
    for pt in Dump(data).protos:
        idx = [i for i, x in enumerate(pt.kgc) if x[0] == 'child']
        ch = stack[len(stack) - len(idx):] if idx else []
        if idx:
            del stack[len(stack) - len(idx):]
        # children were pushed in kgc-index order; the dump stores kgc in
        # complement order, so the last pushed child is the first dump slot
        kids = {i: c for i, c in zip(idx, reversed(ch))}
        c = _canon_proto(pt, kids)
        stack.append(c)
        out.append(c)
    return out


def compare(a, b):
    """Return (status, detail) with status in identical/equivalent/differs."""
    if a == b:
        return 'identical', ''
    try:
        ca, cb = _canon_dump(a), _canon_dump(b)
    except Exception as exc:                       # noqa: BLE001
        return 'differs', 'unparseable dump: %s' % exc
    if len(ca) != len(cb):
        return 'differs', 'prototype count %d vs %d' % (len(ca), len(cb))
    for i, (x, y) in enumerate(zip(ca, cb)):
        if x != y:
            for f, p, q in zip(FIELDS, x, y):
                if p != q:
                    if f == 'bytecode':
                        for pc, (u, v) in enumerate(zip(p, q)):
                            if u != v:
                                return 'differs', 'proto %d pc %d: %s vs %s' % (
                                    i, pc + 1, u[0], v[0])
                        return 'differs', 'proto %d: %d vs %d instructions' % (
                            i, len(p), len(q))
                    return 'differs', 'proto %d %s: %r vs %r' % (i, f, p, q)
    return 'equivalent', ''


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    a = open(argv[1], 'rb').read()
    b = open(argv[2], 'rb').read()
    status, detail = compare(a, b)
    print(status + (': ' + detail if detail else ''))
    return 0 if status != 'differs' else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
