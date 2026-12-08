#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""Decompiler for the KOG / x2.exe fork of LuaJIT bytecode.

Base: ljd (private fork of luajit-decompiler), vendored under ./kog_ljd.
The fork deviations handled here:
  * bytecode container magic 1B 4B 4C 82 (LuaJIT-bc dump "KL", version 0x82)
  * prototype sizebc stored directly (stock writes sizebc-1)
  * KGC string tag = len + 5 (same as stock BCDUMP_KGC_STR semantics)
  * custom opcode enumeration (slot order taken from the newest build's VM
    handler stream; see OPNAME below), operands keep the stock AD/ABC layout
  * stock complement constant indexing kgc[sizekgc-1-D] is preserved
  * jump operands are 16-bit biased offsets: target = pc+1 + (D-0x8000)

Source text policy (so decompile -> edit -> kog_lua_compiler round-trips):
  * string constants are decoded as UTF-8 with 'surrogateescape', and the
    output file is written with the same handler, so non-UTF-8 bytes (e.g.
    CP949 text) are preserved byte-for-byte;
  * string constants are always emitted as escaped "..." literals (the
    vendored writer's [[...]] form would normalise CR/LF and break on "]]");
  * inf / nan numeric constants are emitted as (1/0), -(1/0), (0/0).

Usage:
    python3 kog_lua_decompiler.py <file.lua> [-o out.lua] [--disasm]
"""
import os, sys, struct

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(BASE, 'kog_ljd'))

import ljd                                     # noqa: E402
import ljd.tools                               # noqa: E402
import ljd.rawdump.code as code                # noqa: E402
import ljd.rawdump.header as rawhdr            # noqa: E402
import ljd.bytecode.constants as bcconst       # noqa: E402
import ljd.bytecode.prototype as bcproto       # noqa: E402
import ljd.bytecode.debuginfo as debuginfo     # noqa: E402
import ljd.bytecode.instructions as instructions  # noqa: E402
import ljd.ast.builder as builder              # noqa: E402
import ljd.ast.validator as validator          # noqa: E402
import ljd.lua.writer as writer                # noqa: E402

MAGIC = b'\x1bKL\x82'

# fork opcode slot -> stock LuaJIT mnemonic (semantics identical to stock)
OPNAME = {
 0:'ISLT',1:'ISGE',2:'ISLE',3:'ISGT',4:'ISEQV',5:'ISNEV',6:'ISEQS',7:'ISNES',
 8:'ISEQN',9:'ISNEN',10:'ISEQP',11:'ISNEP',
 12:'MOV',13:'NOT',14:'UNM',15:'LEN',16:'ISTC',17:'ISFC',18:'IST',19:'ISF',
 20:'ISTYPE',21:'ISNUM',
 22:'KSTR',23:'KCDATA',24:'KSHORT',25:'KNUM',26:'KPRI',27:'KNIL',
 28:'ADDVN',29:'SUBVN',30:'MULVN',31:'DIVVN',32:'MODVN',
 33:'ADDNV',34:'SUBNV',35:'MULNV',36:'DIVNV',37:'MODNV',
 38:'ADDVV',39:'SUBVV',40:'MULVV',41:'DIVVV',42:'MODVV',
 43:'POW',44:'CAT',
 45:'CALLM',46:'CALL',47:'CALLMT',48:'CALLT',
 49:'ITERC',50:'ITERN',51:'VARG',52:'ISNEXT',
 53:'UGET',54:'USETV',55:'USETS',56:'USETN',57:'USETP',58:'UCLO',59:'FNEW',
 60:'TNEW',61:'TDUP',62:'GGET',63:'GSET',
 64:'TGETV',65:'TGETS',66:'TGETB',67:'TGETR',
 68:'TSETV',69:'TSETS',70:'TSETB',71:'TSETM',72:'TSETR',
 73:'RETM',74:'RET',75:'RET0',76:'RET1',
 77:'FORI',78:'JFORI',79:'FORL',80:'IFORL',81:'JFORL',
 82:'ITERL',83:'IITERL',84:'JITERL',85:'LOOP',86:'ILOOP',87:'JLOOP',88:'JMP',
}
AD_OPS = set(range(0, 44)) | {52} | {58, 59, 60, 61, 62, 63, 71, 73, 74, 75, 76} | set(range(77, 89))


class Reader:
    def __init__(self, data, pos=0):
        self.d = data
        self.p = pos

    def byte(self):
        b = self.d[self.p]
        self.p += 1
        return b

    def mem(self, n):
        b = self.d[self.p:self.p + n]
        if len(b) != n:
            raise ValueError('truncated read at 0x%x' % self.p)
        self.p += n
        return b

    def uleb(self):
        v = 0
        s = 0
        while True:
            b = self.byte()
            v |= (b & 0x7f) << s
            if b < 0x80:
                return v
            s += 7
            if s > 35:
                raise ValueError('bad uleb')

    def uleb33(self):
        b = self.byte()
        isnum = b & 1
        v = b >> 1
        if v >= 0x40:
            v &= 0x3f
            s = -1
            while True:
                b = self.byte()
                s += 7
                v |= (b & 0x7f) << s
                if b < 0x80:
                    break
        return isnum, v


class Proto:
    __slots__ = ('index', 'rva', 'flags', 'numparams', 'framesize', 'sizeuv',
                 'sizekgc', 'sizekn', 'sizebc', 'bytecode', 'uv', 'kgc', 'knum')


class Dump:
    def __init__(self, data):
        self.data = data
        self.flags = 0
        self.chunkname = b''
        self.protos = []
        self._parse()

    def _ktabk(self, r):
        tp = r.uleb()
        if tp >= 5:
            return r.mem(tp - 5).decode('utf-8', 'surrogateescape')
        if tp == 3:
            v = r.uleb()
            return -0x100000000 + v if v & 0x80000000 else v
        if tp == 4:
            return self._number(r)
        if tp == 0:
            return None
        if tp == 1:
            return False
        if tp == 2:
            return True
        raise ValueError('bad ktabk type %d' % tp)

    @staticmethod
    def _number(r):
        lo = r.uleb()
        hi = r.uleb()
        return struct.unpack('<d', struct.pack('<II', lo & 0xffffffff, hi & 0xffffffff))[0]

    def _ktab(self, r):
        tbl = bcconst.Table()
        na = r.uleb()
        nh = r.uleb()
        for _ in range(na):
            tbl.array.append(self._ktabk(r))
        for _ in range(nh):
            k = self._ktabk(r)
            v = self._ktabk(r)
            tbl.dictionary.append((k, v))
        return tbl

    def _parse(self):
        d = self.data
        if d[:4] != MAGIC:
            raise ValueError('bad magic %s' % d[:4].hex())
        r = Reader(d, 4)
        self.flags = r.uleb()
        if not (self.flags & 0x02):
            self.chunkname = r.mem(r.uleb())
        idx = 0
        while r.p < len(d):
            if d[r.p] == 0:
                r.p += 1
                break
            off = r.p
            length = r.uleb()
            start = r.p
            pt = self._proto(r)
            if r.p != start + length:
                raise ValueError('proto %d length mismatch (%d vs %d)' % (idx, r.p - start, length))
            pt.index = idx
            pt.rva = off
            self.protos.append(pt)
            idx += 1

    def _proto(self, r):
        pt = Proto()
        pt.flags = r.byte()
        pt.numparams = r.byte()
        pt.framesize = r.byte()
        pt.sizeuv = r.byte()
        pt.sizekgc = r.uleb()
        pt.sizekn = r.uleb()
        pt.sizebc = r.uleb()
        pt.bytecode = [struct.unpack('<I', r.mem(4))[0] for _ in range(pt.sizebc)]
        pt.uv = [struct.unpack('<H', r.mem(2))[0] for _ in range(pt.sizeuv)]
        pt.kgc = []
        for _ in range(pt.sizekgc):
            tp = r.uleb()
            if tp >= 5:
                pt.kgc.append(('str', r.mem(tp - 5)))
            elif tp == 0:
                pt.kgc.append(('child', None))
            elif tp == 1:
                pt.kgc.append(('tab', self._ktab(r)))
            elif tp in (2, 3):
                pt.kgc.append(('cdata', self._number(r)))
            elif tp == 4:
                pt.kgc.append(('complex', self._number(r), self._number(r)))
            else:
                raise ValueError('bad kgc type %d' % tp)
        pt.knum = []
        for _ in range(pt.sizekn):
            isnum, lo = r.uleb33()
            if isnum:
                hi = r.uleb()
                pt.knum.append(struct.unpack('<d', struct.pack('<II', lo & 0xffffffff, hi & 0xffffffff))[0])
            else:
                pt.knum.append(-0x100000000 + lo if lo & 0x80000000 else lo)
        return pt


class _FakeStream:
    def __init__(self, word):
        self.word = word

    def read_uint(self, size):
        assert size == 4
        return self.word


class _FakeParser:
    def __init__(self, word, complex_constants_count):
        self.stream = _FakeStream(word)
        self.complex_constants_count = complex_constants_count


def _stock_opcodes():
    """name -> stock opcode number, after ljd's v2.1 opcode table is loaded."""
    import ljd.rawdump.opcode.v21 as v21
    out = {}
    for opcode, cls in v21._OPCODES:
        out[cls.name] = opcode
    return out


def build_prototype(raw, stock, children_stack):
    p = bcproto.Prototype()
    p.flags.has_ffi = bool(raw.flags & 0x04)
    p.flags.has_iloop = bool(raw.flags & 0x10)
    p.flags.has_jit = not (raw.flags & 0x08)
    p.flags.has_sub_prototypes = bool(raw.flags & 0x01)
    p.flags.is_variadic = bool(raw.flags & 0x02)
    p.arguments_count = raw.numparams
    p.framesize = raw.framesize
    p.first_line_number = 0
    p.lines_count = 0

    # constants: kgc order == dump order; child prototypes are popped from the
    # stack of already-parsed prototypes (stock post-order).
    for kind, *rest in raw.kgc:
        if kind == 'str':
            p.constants.complex_constants.append(rest[0].decode('utf-8', 'surrogateescape'))
        elif kind == 'tab':
            p.constants.complex_constants.append(rest[0])
        elif kind == 'child':
            p.constants.complex_constants.append(children_stack.pop())
        elif kind == 'cdata':
            p.constants.complex_constants.append(rest[0])
        elif kind == 'complex':
            p.constants.complex_constants.append((rest[0], rest[1]))
    p.constants.numeric_constants.extend(raw.knum)
    p.constants.upvalue_references.extend(raw.uv)

    # instruction stream: synthetic FUNCF header at index 0
    hdr_cls = instructions.FUNCV if p.flags.is_variadic else instructions.FUNCF
    header_ins = hdr_cls()
    header_ins.A = p.framesize
    p.instructions.append(header_ins)

    n = len(p.constants.complex_constants)
    for word in raw.bytecode:
        fork_op = word & 0xff
        name = OPNAME.get(fork_op)
        if name is None:
            raise ValueError('unmapped fork opcode 0x%02x in proto %d' % (fork_op, raw.index))
        opcode = stock[name]
        stock_word = (word & 0xffffff00) | opcode
        ins = code.read(_FakeParser(stock_word, n))
        p.instructions.append(ins)

    return p


def decompile_bytes(data, source_name='<memory>'):
    dump = Dump(data)

    header = rawhdr.Header()
    header.version = 0x82
    header.flags.is_big_endian = bool(dump.flags & 0x01)
    header.flags.is_stripped = bool(dump.flags & 0x02)
    header.flags.has_ffi = bool(dump.flags & 0x04)
    header.flags.fr2 = bool(dump.flags & 0x08)
    header.origin = source_name
    header.name = dump.chunkname or source_name

    # children are written post-order: a parent pops the prototypes parsed
    # immediately before it.
    stack = []
    roots = []
    for raw in dump.protos:
        p = build_prototype(raw, _stock_opcodes(), stack)
        stack.append(p)
    if len(stack) != 1:
        raise ValueError('expected exactly one root prototype, got %d' % len(stack))
    root = stack[0]

    ast = ljd.tools.decompile(header, root)
    return ast


def _lua_quote(text):
    out = ['"']
    for ch in text:
        o = ord(ch)
        if ch == '\\':
            out.append('\\\\')
        elif ch == '"':
            out.append('\\"')
        elif ch == '\n':
            out.append('\\n')
        elif ch == '\r':
            out.append('\\r')
        elif ch == '\t':
            out.append('\\t')
        elif o < 32 or o == 127:
            out.append('\\%03d' % o)
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def _visit_constant(self, node):
    """Replacement for ljd's Visitor.visit_constant (see module docstring)."""
    import ljd.ast.nodes as nodes
    if node.type == nodes.Constant.T_STRING:
        self._write(_lua_quote(node.value))
        return
    v = node.value
    if isinstance(v, float):
        if v != v:
            self._write('(0/0)')
        elif v in (float('inf'), float('-inf')):
            self._write('(1/0)' if v > 0 else '-(1/0)')
        else:
            self._write(repr(v))
        return
    self._write(str(v))


writer.Visitor.visit_constant = _visit_constant

_orig_visit_assignment = writer.Visitor.visit_assignment


def _visit_assignment(self, node):
    """Allow `local a, b` forward declarations (no right-hand side)."""
    if node.type == node.T_LOCAL_DEFINITION and not node.expressions.contents:
        self._write("local ")
        self._start_statement(writer.STATEMENT_ASSIGNMENT)
        self._visit(node.destinations)
        self._skip(node.expressions)
        self._end_statement(writer.STATEMENT_ASSIGNMENT)
        return
    return _orig_visit_assignment(self, node)


writer.Visitor.visit_assignment = _visit_assignment


# ---------------------------------------------------------------------------
# local / upvalue reconstruction for stripped dumps
#
# The data036 scripts carry no debug info, so ljd prints every register as a
# bare `slotN` (which Lua would treat as a GLOBAL) and every upvalue as
# `uvN`.  This pass makes the output recompile with the original meaning:
#   * every `uvN` is renamed to the enclosing function's `slotM` it captures
#     (resolved through the prototype upvalue table, PROTO_UV_LOCAL = 0x8000);
#   * the first top-level assignment of a slot becomes `local slotN = ...`
#     when nothing referenced that slot earlier in the function;
#   * any other slot a function uses (params / for-loop variables excluded)
#     is forward-declared with `local slotA, slotB` at the top of its body.
# ---------------------------------------------------------------------------
def _children(node):
    import ljd.ast.nodes as nodes
    for k, v in vars(node).items():
        if k.startswith('_'):
            continue
        if isinstance(v, nodes.AstNode):
            yield v
        elif isinstance(v, list):
            for x in v:
                if isinstance(x, nodes.AstNode):
                    yield x


class _Fn:
    __slots__ = ('node', 'parent', 'captures', 'depth')

    def __init__(self, node, parent):
        self.node = node
        self.parent = parent
        self.depth = 0 if parent is None else parent.depth + 1
        self.captures = {}      # id(owner _Fn) -> set(slots), incl. descendants


def _captured_name(slot, depth):
    # A captured local is named slot<N>_<depth of its function>.  Only
    # nested functions can see it, and they live at other depths, so the
    # name cannot be shadowed by an inner function's own slot<N>.
    return 'slot%d_%d' % (slot, depth)


def _fix_locals(ast):
    import ljd.ast.nodes as nodes
    Ident = nodes.Identifier
    special = {writer.SLOT_FALSE, writer.SLOT_TRUE}
    fns = {}

    def resolve(fn, idx):
        ups = fn.node._upvalues or []
        ref = ups[idx]
        if ref & 0x8000:
            return fn.parent, ref & 0xff
        return resolve(fn.parent, ref)

    # pass 1: function tree, upvalue names, capture sets
    def walk(node, fn):
        if isinstance(node, nodes.FunctionDefinition):
            child = _Fn(node, fn)
            fns[id(node)] = child
            for c in _children(node):
                walk(c, child)
            if fn is not None:      # propagate so ancestors see deep captures
                for owner, slots in child.captures.items():
                    fn.captures.setdefault(owner, set()).update(slots)
            return
        if isinstance(node, Ident) and node.type == Ident.T_UPVALUE and not node.name:
            try:
                owner, slot = resolve(fn, node.slot)
            except (IndexError, TypeError, AttributeError):
                return
            node.name = _captured_name(slot, owner.depth)
            fn.captures.setdefault(id(owner), set()).add(slot)
            return
        for c in _children(node):
            walk(c, fn)

    walk(ast, None)

    # slots of function `fn` referenced inside `node` (bound: loop vars)
    def refs(node, fn, bound, out):
        if isinstance(node, nodes.FunctionDefinition):
            child = fns.get(id(node))
            if child is not None:
                out.update(child.captures.get(id(fn), set()) - bound)
            return
        if isinstance(node, Ident):
            if node.type == Ident.T_SLOT and node.slot not in special \
                    and node.slot not in bound:
                out.add(node.slot)
            return
        if isinstance(node, nodes.NumericFor):
            refs(node.expressions, fn, bound, out)
            inner = bound | {node.variable.slot} if isinstance(node.variable, Ident) else bound
            refs(node.statements, fn, inner, out)
            return
        if isinstance(node, nodes.IteratorFor):
            refs(node.expressions, fn, bound, out)
            inner = bound | {i.slot for i in node.identifiers.contents if isinstance(i, Ident)}
            refs(node.statements, fn, inner, out)
            return
        for c in _children(node):
            refs(c, fn, bound, out)

    # pass 2: declarations per function
    for fn in fns.values():
        node = fn.node
        args = {a.slot for a in node.arguments.contents if isinstance(a, Ident)}
        seen = set(args)
        declared = set(args)
        for st in node.statements.contents:
            r = set()
            refs(st, fn, frozenset(), r)
            if isinstance(st, nodes.Assignment):
                dsts = st.destinations.contents
                if dsts and all(isinstance(d, Ident) and d.type == Ident.T_SLOT
                                and d.slot not in special for d in dsts):
                    ds = [d.slot for d in dsts]
                    if st.type == nodes.Assignment.T_LOCAL_DEFINITION:
                        declared.update(ds)
                    else:
                        er = set()
                        refs(st.expressions, fn, frozenset(), er)
                        if (len(set(ds)) == len(ds) and not (set(ds) & seen)
                                and not (set(ds) & er)):
                            st.type = nodes.Assignment.T_LOCAL_DEFINITION
                            declared.update(ds)
            seen |= r
        forward = sorted(seen - declared)
        if forward:
            decl = nodes.Assignment()
            decl.type = nodes.Assignment.T_LOCAL_DEFINITION
            for s in forward:
                ident = Ident()
                ident.type = Ident.T_SLOT
                ident.slot = s
                decl.destinations.contents.append(ident)
            node.statements.contents.insert(0, decl)

    # pass 3: give captured locals their depth-qualified name in the owner
    def rename(node, slots, depth):
        if isinstance(node, nodes.FunctionDefinition):
            return
        if isinstance(node, Ident):
            if node.type == Ident.T_SLOT and node.slot in slots:
                node.type = Ident.T_LOCAL
                node.name = _captured_name(node.slot, depth)
            return
        for c in _children(node):
            rename(c, slots, depth)

    for fn in fns.values():
        own = fn.captures.get(id(fn))
        if own:
            for c in _children(fn.node):
                rename(c, own, fn.depth)
    return ast


def dump_ast(ast):
    import io
    fd = io.StringIO()
    writer.write(fd, ast)
    return fd.getvalue()


def decompile_to_bytes(data, source_name='<memory>'):
    """KOG bytecode -> Lua source bytes (UTF-8 + surrogateescape)."""
    ljd.tools.set_luajit_version(21)
    old = sys.getrecursionlimit()
    sys.setrecursionlimit(max(old, 20000))
    try:
        text = dump_ast(_fix_locals(decompile_bytes(data, source_name)))
    finally:
        sys.setrecursionlimit(old)
    return text.encode('utf-8', 'surrogateescape')


def dump_flags(data):
    """Return the dump flags byte (uleb) of a KOG bytecode blob."""
    if data[:4] != MAGIC:
        raise ValueError('not KOG LuaJIT bytecode')
    return Reader(data, 4).uleb()


def is_kog_bytecode(data):
    return data[:4] == MAGIC


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    path = argv[1]
    out = None
    if '-o' in argv:
        out = argv[argv.index('-o') + 1]
    data = open(path, 'rb').read()
    if '--disasm' in argv:
        import kogdis
        kogdis.dump_file(path, 1 << 30)
    text = decompile_to_bytes(data, os.path.basename(path))
    if out:
        open(out, 'wb').write(text)
        print('wrote %s (%d bytes)' % (out, len(text)))
    else:
        sys.stdout.buffer.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
