#!/usr/bin/env python3
# Credits: RETEX by d3vil401
"""kom_toolkit.py -- single entry point for the Elsword / KOG asset toolkit.

One application for every supported format.  The input type is detected
from the file content (or, for repack, from the extraction directory):

    KOM  'KOG MASSFILE' containers (index + Algorithm 0/3 bodies)
    KIM  'KIM ' item tables
    ESS  '.ess' XOR-obfuscated UTF-16LE string tables
    LUA  KOG-fork LuaJIT bytecode (1B 4B 4C 82)

KOM extraction also decompiles every Lua bytecode entry to editable source
(lua_src/), and KOM repacking recompiles any Lua source that was edited
back into KOG bytecode (kog_lua_compiler.py).  With --deep, nested KIM / ESS
entries are decompiled too (nested/) and rebuilt on repack when edited.

Commands:
    info      <file>                       format summary
    verify    <file>                       structural self-check
    extract   <file> [-o DIR] [--no-lua] [--deep] [-j N]
    repack    <DIR|file.json> [-o OUT] [--bodies assets|stored]
                                           [--recompile-all-lua]
    roundtrip <file> [--deep] [--recompile-all-lua] [-j N]
    lua decompile <in> [-o OUT]            bytecode -> source
    lua compile   <in> [-o OUT] [--no-fr2] source -> bytecode
    lua disasm    <in> [-n PROTOS]         bytecode listing
    selftest                               built-in tests (no inputs needed)

Run with -h on any command for details.  Standard library only.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _sub in ('kom', 'kim', 'ess', 'lua'):
    _p = os.path.join(HERE, _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import kom_tool                          # noqa: E402
import kim_tool                          # noqa: E402
import ess_tool                          # noqa: E402
import kog_lua_compiler as luac          # noqa: E402

TOOLKIT_META = 'toolkit.json'
LUA_SRC_DIR = 'lua_src'
NESTED_DIR = 'nested'
LUA_MAGIC = b'\x1bKL\x82'
VERSION = '1.0'


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    with open(path, 'rb') as fh:
        return fh.read()


def write(path, data):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, 'wb') as fh:
        fh.write(data)


def log(msg):
    print(msg, flush=True)


def luadec():
    """Lazy import: the decompiler pulls in the vendored ljd package."""
    import kog_lua_decompiler
    return kog_lua_decompiler


def detect_bytes(data, name=''):
    if data[:4] == b'KOG ' and b'MASSFILE' in data[:0x34]:
        return 'kom'
    if data[:4] == b'KIM ':
        return 'kim'
    if data[:4] == LUA_MAGIC:
        return 'lua'
    if (data[:2] == b'\xff\xfe' and len(data) >= 4 and data[3] == 0
            and 0x30 <= (data[2] ^ 0x10) <= 0x39):
        return 'ess'
    if name.lower().endswith('.ess') and data[:2] == b'\xff\xfe':
        return 'ess'
    return None


def detect_file(path):
    with open(path, 'rb') as fh:
        head = fh.read(64)
    kind = detect_bytes(head, path)
    if kind is None:
        raise SystemExit('[-] %s: unrecognised format (not KOM/KIM/ESS/KOG Lua)' % path)
    return kind


def detect_dir(path):
    if os.path.isfile(path):
        if path.lower().endswith('.json'):
            try:
                doc = json.loads(read(path).decode('utf-8'))
            except ValueError:
                doc = {}
            if doc.get('format') == 'ESS':
                return 'ess-json'
        return None
    meta = os.path.join(path, TOOLKIT_META)
    if os.path.isfile(meta):
        return json.loads(read(meta).decode('utf-8')).get('type')
    if os.path.isfile(os.path.join(path, 'kom_meta.json')):
        return 'kom'
    man = os.path.join(path, 'manifest.json')
    if os.path.isfile(man):
        if json.loads(read(man).decode('utf-8')).get('magic') == 'KIM ':
            return 'kim'
    if os.path.isfile(os.path.join(path, 'ess.json')):
        return 'ess'
    return None


def save_meta(outdir, meta):
    write(os.path.join(outdir, TOOLKIT_META),
          json.dumps(meta, indent=1, ensure_ascii=False).encode('utf-8'))


def load_meta(indir):
    p = os.path.join(indir, TOOLKIT_META)
    if not os.path.isfile(p):
        return {}
    return json.loads(read(p).decode('utf-8'))


def default_outdir(path, suffix='_extracted'):
    base = os.path.basename(path.rstrip('/\\'))
    return os.path.join(os.path.dirname(os.path.abspath(path)), base + suffix)


# ---------------------------------------------------------------------------
# ESS / KIM single-file adapters (directory based, like KOM)
# ---------------------------------------------------------------------------
def ess_extract(data, outdir, source_name):
    doc, text = ess_tool.build_document(data)
    os.makedirs(outdir, exist_ok=True)
    write(os.path.join(outdir, 'ess.json'),
          (json.dumps(doc, ensure_ascii=False, indent=1) + '\n').encode('utf-8'))
    write(os.path.join(outdir, 'ess.txt'), text.encode('utf-8'))
    save_meta(outdir, {'type': 'ess', 'toolkit': VERSION, 'source': source_name,
                       'source_sha256': sha256(data)})
    return doc['record_count']


def ess_rebuild(indir_or_json):
    path = indir_or_json
    if os.path.isdir(path):
        path = os.path.join(path, 'ess.json')
    doc = json.loads(read(path).decode('utf-8'))
    return ess_tool.document_to_bytes(doc)


def kim_extract(data, outdir, source_name, src_path=None):
    tmp = None
    if src_path is None:
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix='.kim')
        tmp.write(data)
        tmp.close()
        src_path = tmp.name
    try:
        kim_tool.cmd_decompile(src_path, outdir)
    finally:
        if tmp is not None:
            os.unlink(tmp.name)
    save_meta(outdir, {'type': 'kim', 'toolkit': VERSION, 'source': source_name,
                       'source_sha256': sha256(data)})


def kim_rebuild(indir):
    data, _man = kim_tool.rebuild_bytes(indir)
    return data


# ---------------------------------------------------------------------------
# Lua jobs (module level so they can run in worker processes)
# ---------------------------------------------------------------------------
def _decompile_job(args):
    """Decompile one script, then recompile the result and compare it with
    the original bytecode so the user knows whether the source is a faithful
    representation (identical / equivalent) or was restructured (differs)."""
    name, in_path, out_path = args
    t0 = time.time()
    res = {'name': name, 'ok': False}
    try:
        data = read(in_path)
        dec = luadec()
        flags = dec.dump_flags(data)
        src = dec.decompile_to_bytes(data, name)
        write(out_path, src)
        res.update(ok=True, bytecode_sha256=sha256(data), source_sha256=sha256(src),
                   dump_flags=flags)
    except Exception as exc:                       # noqa: BLE001
        res['error'] = '%s: %s' % (type(exc).__name__, exc)
        res['seconds'] = round(time.time() - t0, 2)
        return res
    try:
        import kog_lua_verify
        status, detail = kog_lua_verify.compare(
            data, luac.compile_source(src, name, flags=flags))
    except luac.LuaSyntaxError as exc:
        status, detail = 'recompile-error', str(exc)
    except Exception as exc:                       # noqa: BLE001
        status, detail = 'recompile-error', '%s: %s' % (type(exc).__name__, exc)
    res.update(recompile=status, recompile_detail=detail,
               seconds=round(time.time() - t0, 2))
    return res


def run_decompile_jobs(jobs, nworkers):
    """jobs: list of (name, in_path, out_path). Yields job results."""
    if not jobs:
        return
    nworkers = max(1, min(nworkers, len(jobs)))
    if nworkers == 1:
        for j in jobs:
            yield _decompile_job(j)
        return
    # largest first, so long files do not end up alone at the tail
    jobs = sorted(jobs, key=lambda j: -os.path.getsize(j[1]))
    pending = list(jobs)
    while pending:
        try:
            with concurrent.futures.ProcessPoolExecutor(nworkers) as ex:
                futs = {ex.submit(_decompile_job, j): j for j in pending}
                for fut in concurrent.futures.as_completed(futs):
                    res = fut.result()
                    pending.remove(futs[fut])
                    yield res
        except concurrent.futures.process.BrokenProcessPool:
            # a worker died (e.g. native stack overflow); finish serially
            log('[!] a decompiler worker crashed; continuing serially')
            for j in list(pending):
                pending.remove(j)
                yield _decompile_job(j)


# ---------------------------------------------------------------------------
# KOM
# ---------------------------------------------------------------------------
def kom_extract(path, outdir, do_lua=True, deep=False, nworkers=None):
    t0 = time.time()
    log('=== [1/3] KOM container -> %s' % outdir)
    kom_tool.cmd_extract(path, outdir)
    kmeta = json.loads(read(os.path.join(outdir, 'kom_meta.json')).decode('utf-8'))
    files_dir = os.path.join(outdir, 'files')
    meta = {'type': 'kom', 'toolkit': VERSION, 'source': os.path.basename(path),
            'source_sha256': kmeta['source_sha256'], 'lua': {}, 'nested': {}}

    lua_jobs = []
    nested = []
    for e in kmeta['entries']:
        name = e['name']
        fpath = os.path.join(files_dir, kom_tool.safe_rel_path(name))
        with open(fpath, 'rb') as fh:
            head = fh.read(64)
        kind = detect_bytes(head, name)
        if kind == 'lua' and do_lua:
            lua_jobs.append((name, fpath, os.path.join(
                outdir, LUA_SRC_DIR, kom_tool.safe_rel_path(name))))
        elif kind in ('kim', 'ess') and deep:
            nested.append((name, kind, fpath))

    log('=== [2/3] decompiling %d Lua bytecode entries -> %s/' % (len(lua_jobs), LUA_SRC_DIR))
    nworkers = nworkers or os.cpu_count() or 1
    done = ok = 0
    verdicts = {}
    for r in run_decompile_jobs(lua_jobs, nworkers):
        done += 1
        name = r['name']
        if r['ok']:
            ok += 1
            meta['lua'][name] = {
                'status': 'ok', 'bytecode_sha256': r['bytecode_sha256'],
                'source_sha256': r['source_sha256'], 'dump_flags': r['dump_flags'],
                'recompile': r['recompile'], 'recompile_detail': r['recompile_detail']}
            verdicts[r['recompile']] = verdicts.get(r['recompile'], 0) + 1
        else:
            meta['lua'][name] = {'status': 'failed', 'error': r['error']}
            log('[-] %s: decompile failed: %s' % (name, r['error']))
        if done % 25 == 0 or done == len(lua_jobs):
            log('    %d/%d done (%d ok) %.0fs' % (done, len(lua_jobs), ok, time.time() - t0))
    if verdicts:
        log('[+] decompile->recompile check vs original bytecode: %s'
            % ', '.join('%s=%d' % kv for kv in sorted(verdicts.items())))
        log('    identical/equivalent: source is a faithful, safe-to-edit '
            'representation; differs: the decompiler restructured the code '
            '(see toolkit.json "recompile_detail"), review before editing')

    log('=== [3/3] nested containers (%s)' % ('--deep' if deep else 'skipped, use --deep'))
    for name, kind, fpath in nested:
        ndir = os.path.join(outdir, NESTED_DIR, kom_tool.safe_rel_path(name))
        data = read(fpath)
        log('[*] %s (%s) -> %s' % (name, kind.upper(), ndir))
        if kind == 'kim':
            kim_extract(data, ndir, name, src_path=fpath)
        else:
            ess_extract(data, ndir, name)
        meta['nested'][name] = {'type': kind, 'asset_sha256': sha256(data)}

    save_meta(outdir, meta)
    nfail = sum(1 for v in meta['lua'].values() if v['status'] != 'ok')
    log('[+] KOM extracted: %d entries, %d Lua decompiled (%d failed, kept as '
        'bytecode), %d nested decompiled, %.0fs'
        % (len(kmeta['entries']), ok, nfail, len(meta['nested']), time.time() - t0))
    return 0


def kom_collect_overrides(indir, recompile_all_lua=False):
    meta = load_meta(indir)
    files_dir = os.path.join(indir, 'files')
    overrides = {}
    stats = {'lua_recompiled': 0, 'lua_unchanged': 0, 'nested_rebuilt': 0}
    for name, info in sorted(meta.get('lua', {}).items()):
        if info.get('status') != 'ok':
            continue
        spath = os.path.join(indir, LUA_SRC_DIR, kom_tool.safe_rel_path(name))
        if not os.path.isfile(spath):
            continue
        src = read(spath)
        src_changed = sha256(src) != info['source_sha256']
        if not (src_changed or recompile_all_lua):
            stats['lua_unchanged'] += 1
            continue
        fpath = os.path.join(files_dir, kom_tool.safe_rel_path(name))
        if src_changed and os.path.isfile(fpath) and \
                sha256(read(fpath)) != info['bytecode_sha256']:
            log('[!] %s: both lua_src/ and files/ were modified; the edited '
                'source wins' % name)
        try:
            bc = luac.compile_source(src, name, flags=info.get('dump_flags', 0x0a))
        except luac.LuaSyntaxError as exc:
            raise SystemExit('[-] %s: Lua compile error: %s' % (name, exc))
        overrides[name] = bc
        stats['lua_recompiled'] += 1
        if src_changed:
            log('[*] %s: recompiled edited source (%d bytes bytecode)' % (name, len(bc)))
            if info.get('recompile') == 'differs':
                log('[!] %s: note -- the unedited decompilation of this script '
                    'did not recompile to equivalent bytecode (%s); test the '
                    'result in game' % (name, info.get('recompile_detail')))
    for name, info in sorted(meta.get('nested', {}).items()):
        ndir = os.path.join(indir, NESTED_DIR, kom_tool.safe_rel_path(name))
        if not os.path.isdir(ndir):
            continue
        log('[*] rebuilding nested %s (%s)' % (name, info['type'].upper()))
        data = kim_rebuild(ndir) if info['type'] == 'kim' else ess_rebuild(ndir)
        fpath = os.path.join(files_dir, kom_tool.safe_rel_path(name))
        current = read(fpath) if os.path.isfile(fpath) else None
        if data != current:
            if sha256(current or b'') != info['asset_sha256']:
                log('[!] %s: both nested/ and files/ were modified; nested/ wins' % name)
            overrides[name] = data
            stats['nested_rebuilt'] += 1
            log('[*] %s: nested content changed -> rebuilt (%d bytes)' % (name, len(data)))
    return overrides, stats


def kom_repack(indir, out, bodies='assets', recompile_all_lua=False):
    overrides, stats = kom_collect_overrides(indir, recompile_all_lua)
    log('[+] Lua: %d recompiled, %d unchanged (original bytecode kept); '
        'nested rebuilt: %d' % (stats['lua_recompiled'], stats['lua_unchanged'],
                                stats['nested_rebuilt']))
    if overrides and bodies == 'stored':
        raise SystemExit('[-] --bodies stored copies raw blobs verbatim and cannot '
                         'carry recompiled content; use --bodies assets')
    return kom_tool.cmd_repack(indir, out, bodies=bodies, overrides=overrides)


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
def cmd_info(a):
    kind = detect_file(a.input)
    log('[*] %s: %s' % (a.input, kind.upper()))
    if kind == 'kom':
        return kom_tool.cmd_info(a.input)
    if kind == 'kim':
        return kim_tool.cmd_info(a.input)
    if kind == 'ess':
        return ess_tool.cmd_info(argparse.Namespace(input=a.input))
    import kogdis
    d = kogdis.load(a.input)
    log('KOG LuaJIT bytecode: flags=0x%02x (%s), %d prototypes, %d instructions'
        % (d.flags, ', '.join(n for b, n in ((1, 'big-endian'), (2, 'stripped'),
                                            (4, 'ffi'), (8, 'fr2')) if d.flags & b),
           len(d.protos), sum(len(p.bytecode) for p in d.protos)))
    return 0


def cmd_verify(a):
    kind = detect_file(a.input)
    if kind == 'kom':
        ok, _ = kom_tool.verify_kom(a.input)
        log('[%s] %s %s all KOM reader gates' % ('+' if ok else '-', a.input,
                                                 'PASSES' if ok else 'FAILS'))
        return 0 if ok else 1
    if kind == 'kim':
        return kim_tool.cmd_verify(a.input)
    if kind == 'ess':
        return ess_tool.cmd_roundtrip(argparse.Namespace(input=a.input))
    data = read(a.input)
    src = luadec().decompile_to_bytes(data, os.path.basename(a.input))
    luac.compile_source(src, os.path.basename(a.input), flags=luadec().dump_flags(data))
    log('[+] %s: decompiles and recompiles cleanly' % a.input)
    return 0


def cmd_extract(a):
    kind = detect_file(a.input)
    outdir = a.output or default_outdir(a.input)
    if kind == 'kom':
        return kom_extract(a.input, outdir, do_lua=not a.no_lua, deep=a.deep,
                           nworkers=a.jobs)
    data = read(a.input)
    if kind == 'kim':
        kim_extract(data, outdir, os.path.basename(a.input), src_path=a.input)
        log('[+] KIM decompiled -> %s' % outdir)
        return 0
    if kind == 'ess':
        n = ess_extract(data, outdir, os.path.basename(a.input))
        log('[+] ESS decompiled: %d records -> %s (edit ess.json)' % (n, outdir))
        return 0
    out = a.output or os.path.splitext(a.input)[0] + '.decompiled.lua'
    write(out, luadec().decompile_to_bytes(data, os.path.basename(a.input)))
    log('[+] Lua decompiled -> %s' % out)
    return 0


def _default_repack_out(indir, ext):
    meta = load_meta(indir) if os.path.isdir(indir) else {}
    src = meta.get('source')
    base = os.path.dirname(os.path.abspath(indir.rstrip('/\\')))
    if src:
        stem, e = os.path.splitext(src)
        return os.path.join(base, stem + '.repacked' + (e or ext))
    return os.path.join(base, os.path.basename(indir.rstrip('/\\')) + '.repacked' + ext)


def cmd_repack(a):
    kind = detect_dir(a.input)
    if kind is None:
        raise SystemExit('[-] %s: not an extraction directory produced by this '
                         'toolkit (no toolkit.json / kom_meta.json / manifest.json '
                         '/ ess.json)' % a.input)
    if kind == 'kom':
        out = a.output or _default_repack_out(a.input, '.kom')
        return kom_repack(a.input, out, bodies=a.bodies,
                          recompile_all_lua=a.recompile_all_lua)
    if kind == 'kim':
        out = a.output or _default_repack_out(a.input, '.kim')
        data = kim_rebuild(a.input)
    else:
        out = a.output or _default_repack_out(a.input, '.ess')
        data = ess_rebuild(a.input)
    write(out, data)
    src_sha = load_meta(a.input).get('source_sha256') if os.path.isdir(a.input) else None
    log('[+] %s rebuilt -> %s (%d bytes, sha256 %s)%s'
        % (kind.split('-')[0].upper(), out, len(data), sha256(data),
           '' if not src_sha else (' == original' if sha256(data) == src_sha
                                   else ' (modified vs original)')))
    return 0


def cmd_roundtrip(a):
    kind = detect_file(a.input)
    src = read(a.input)
    tmp = a.workdir or tempfile.mkdtemp(prefix='komtk_rt_')
    log('[*] round-trip %s (%s, sha256 %s) in %s' % (a.input, kind.upper(), sha256(src), tmp))
    try:
        if kind == 'kom':
            kom_extract(a.input, os.path.join(tmp, 'x'), do_lua=True, deep=a.deep,
                        nworkers=a.jobs)
            out = os.path.join(tmp, 'repacked.kom')
            kom_repack(os.path.join(tmp, 'x'), out,
                       recompile_all_lua=a.recompile_all_lua)
            rebuilt = read(out)
        elif kind == 'kim':
            kim_extract(src, os.path.join(tmp, 'x'), os.path.basename(a.input), a.input)
            rebuilt = kim_rebuild(os.path.join(tmp, 'x'))
        elif kind == 'ess':
            ess_extract(src, os.path.join(tmp, 'x'), os.path.basename(a.input))
            rebuilt = ess_rebuild(os.path.join(tmp, 'x'))
        else:
            dec = luadec()
            text = dec.decompile_to_bytes(src, os.path.basename(a.input))
            rebuilt = luac.compile_source(text, os.path.basename(a.input),
                                          flags=dec.dump_flags(src))
        same = rebuilt == src
        log('[%s] %s round-trip: %s' % ('+' if same else '*', kind.upper(),
            'BYTE-IDENTICAL' if same else
            'rebuilt differs (%d vs %d bytes)%s' % (
                len(rebuilt), len(src),
                ' -- expected with --recompile-all-lua / Lua recompile'
                if kind in ('lua',) or a.recompile_all_lua else '')))
        return 0 if (same or kind == 'lua' or a.recompile_all_lua) else 1
    finally:
        if not a.workdir and not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)


def cmd_lua(a):
    if a.lua_cmd == 'decompile':
        data = read(a.input)
        src = luadec().decompile_to_bytes(data, os.path.basename(a.input))
        out = a.output or os.path.splitext(a.input)[0] + '.decompiled.lua'
        write(out, src)
        log('[+] wrote %s (%d bytes)' % (out, len(src)))
    elif a.lua_cmd == 'compile':
        flags = luac.DUMP_F_STRIP | (0 if a.no_fr2 else luac.DUMP_F_FR2)
        bc = luac.compile_source(read(a.input), os.path.basename(a.input), flags)
        out = a.output or os.path.splitext(a.input)[0] + '.luac'
        write(out, bc)
        log('[+] wrote %s (%d bytes, flags 0x%02x)' % (out, len(bc), flags))
    else:
        import kogdis
        kogdis.dump_file(a.input, a.protos)
    return 0


def cmd_selftest(_a):
    ok = True
    log('=== KOM: synthetic container of every magic')
    ok &= kom_tool.cmd_synthetic() == 0
    log('=== Lua: compile -> decompile -> compile fixed point')
    src = b'''
DATA = { 1, 2, 3, name = "x", sub = { a = true, b = -1.5 } }
function Sum(a, b, ...)
  local s = 0
  for i = 1, #DATA do s = s + DATA[i] * a end
  for k, v in pairs(DATA) do if type(v) == "number" then s = s - v end end
  while s > 100 do s = s / 2 end
  if a == b then return s, ... elseif a and not b then return -s end
  return (s > 5) and "big" or "small"
end
function MakeCounter(start)
  local n = start
  return function(step) n = n + step return n end
end
g_pObj:Register("\\xec\\x9a\\xa9\\xeb\\xa7\\xb9", { id = 7, list = { 10, 20, 30 } })
Result = Sum(3, 4, "va")
'''
    import kog_lua_verify
    dec = luadec()
    bc1 = luac.compile_source(src, 'selftest')
    text1 = dec.decompile_to_bytes(bc1, 'selftest')
    bc2 = luac.compile_source(text1, 'selftest')
    text2 = dec.decompile_to_bytes(bc2, 'selftest')
    status, detail = kog_lua_verify.compare(bc1, bc2)
    fp = text1 == text2 and status in ('identical', 'equivalent')
    log('[%s] Lua compile/decompile: bytecode %s%s, source fixed point %s'
        % ('+' if fp else '-', status, (' (%s)' % detail) if detail else '',
           text1 == text2))
    ok &= fp
    log('=== ESS: encode/decode')
    doc = {'records': [{'id': '1', 'text': 'hello\tworld'},
                       {'id': '2', 'text': '안녕'}],
           'trailing_terminator': True}
    blob = ess_tool.document_to_bytes(doc)
    back, _ = ess_tool.build_document(blob)
    eok = ([(r['id'], r['text']) for r in back['records']]
           == [(r['id'], r['text']) for r in doc['records']])
    log('[%s] ESS round-trip' % ('+' if eok else '-'))
    ok &= eok
    log('[%s] selftest %s' % ('+' if ok else '-', 'PASSED' if ok else 'FAILED'))
    return 0 if ok else 1


def build_parser():
    ap = argparse.ArgumentParser(
        prog='kom_toolkit.py',
        description='Elsword / KOG asset toolkit: KOM, KIM, ESS and KOG Lua '
                    '(Credits: RETEX by d3vil401)',
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)

    p = sub.add_parser('info', help='format summary of a KOM/KIM/ESS/Lua file')
    p.add_argument('input')
    p.set_defaults(func=cmd_info)

    p = sub.add_parser('verify', help='structural self-check of a file')
    p.add_argument('input')
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser('extract', help='extract / decompile a KOM, KIM, ESS or Lua file')
    p.add_argument('input')
    p.add_argument('-o', '--output', help='output directory (default <input>_extracted)')
    p.add_argument('--no-lua', action='store_true',
                   help='KOM: do not decompile Lua bytecode entries')
    p.add_argument('--deep', action='store_true',
                   help='KOM: also decompile nested KIM / ESS entries')
    p.add_argument('-j', '--jobs', type=int, default=None,
                   help='parallel Lua decompiler processes (default: CPU count)')
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser('repack', help='rebuild a KOM/KIM/ESS from an extraction')
    p.add_argument('input', help='extraction directory (or an ESS .json document)')
    p.add_argument('-o', '--output', help='output file')
    p.add_argument('--bodies', choices=('assets', 'stored'), default='assets',
                   help='KOM body source (see kom/KOM_FORMAT.md); default assets')
    p.add_argument('--recompile-all-lua', action='store_true',
                   help='KOM: recompile every decompiled Lua script, not only '
                        'edited ones')
    p.set_defaults(func=cmd_repack)

    p = sub.add_parser('roundtrip', help='extract + repack + compare in a temp dir')
    p.add_argument('input')
    p.add_argument('--deep', action='store_true')
    p.add_argument('--recompile-all-lua', action='store_true')
    p.add_argument('-j', '--jobs', type=int, default=None)
    p.add_argument('--workdir', help='keep the work files in this directory')
    p.add_argument('--keep', action='store_true', help='keep the temp directory')
    p.set_defaults(func=cmd_roundtrip)

    p = sub.add_parser('lua', help='KOG LuaJIT bytecode tools')
    lsub = p.add_subparsers(dest='lua_cmd', required=True)
    q = lsub.add_parser('decompile', help='bytecode -> Lua source')
    q.add_argument('input')
    q.add_argument('-o', '--output')
    q = lsub.add_parser('compile', help='Lua source -> KOG bytecode')
    q.add_argument('input')
    q.add_argument('-o', '--output')
    q.add_argument('--no-fr2', action='store_true',
                   help='emit non-FR2 bytecode (data036 scripts all use FR2)')
    q = lsub.add_parser('disasm', help='disassemble bytecode')
    q.add_argument('input')
    q.add_argument('-n', '--protos', type=int, default=1 << 30)
    p.set_defaults(func=cmd_lua)

    p = sub.add_parser('selftest', help='built-in tests, no input files needed')
    p.set_defaults(func=cmd_selftest)
    return ap


def main(argv=None):
    # never die on a console that cannot display Korean asset names/text
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='backslashreplace')
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except OSError as e:
        # output piped into `head` & co. was closed early: not an error.
        # (Windows reports it as EINVAL instead of BrokenPipeError.)
        if isinstance(e, (FileNotFoundError, IsADirectoryError,
                          PermissionError)):
            sys.stderr.write('[-] %s: %s\n' % (e.strerror, e.filename))
            return 1
        if not isinstance(e, BrokenPipeError) and not _stdout_closed():
            raise
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0


def _stdout_closed():
    # only reached while an OSError is propagating; a probe byte on a live
    # stdout just precedes the traceback
    try:
        os.write(sys.stdout.fileno(), b'\n')
        return False
    except (OSError, ValueError, AttributeError):
        return True


if __name__ == '__main__':
    sys.exit(main())
