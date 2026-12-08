#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Credits: RETEX by d3vil401
"""
ess_tool.py -- decompiler / recompiler for Elsword ".ess" string-table files.

The ".ess" asset produced by the x2.exe / Elsword client (and carried inside a
KOM container as an Algorithm-3 body, see kom_tool.py) is a UTF-16LE text file
with a light per-code-unit XOR obfuscation.

Format (fully recovered, byte-exact validated on
data036_extracted_rerun/files/General.ess, 9,448,520 B):

  * bytes [0,2)      : literal UTF-16LE BOM  FF FE  (NOT obfuscated)
  * bytes [2, end)   : array of little-endian uint16 code units.  For each unit
                       u:  stored = u                if u in {0x000D, 0x000A}
                            stored = u XOR 0x0010   otherwise
                       (CR and LF are written literally; every other code unit,
                       including TAB, ASCII and Korean syllables, is XOR-0x10.)
  * file content     : the de-obfuscated text is a sequence of records
                           "<id>\\t<text>\\r\\n"
                       with decimal, zero-padded-free ids and CRLF line ends.

Because XOR-0x10 is an involution and CR/LF are stored literally, the transform
is reversible exactly; recompiling the decompiled records reproduces the input
byte for byte.

Nothing here executes the sample: the file is only read as bytes and parsed.

Usage:
    python3 ess_tool.py info      General.ess
    python3 ess_tool.py decompile General.ess General.ess.json [--text out.txt]
    python3 ess_tool.py recompile General.ess.json General.ess
    python3 ess_tool.py roundtrip General.ess
"""

import argparse
import hashlib
import json
import struct
import sys

BOM = b"\xff\xfe"          # UTF-16LE byte order mark, stored literally
XOR_KEY = 0x0010           # per-code-unit XOR key
CR = 0x000D
LF = 0x000A
KEEP_LITERAL = (CR, LF)    # code units written/read without the XOR
LINE_TERM = "\r\n"


# --------------------------------------------------------------------------- #
# code-unit level obfuscation (XOR is its own inverse)
# --------------------------------------------------------------------------- #
def _xor_units(units):
    """Apply the ESS XOR-0x10 with the CR/LF exception (self-inverse)."""
    return [u if u in KEEP_LITERAL else (u ^ XOR_KEY) for u in units]


def _stored_units_to_plain(data):
    """bytes[2:] (UTF-16LE stored units) -> list of plaintext code units."""
    if len(data) < 2:
        raise ValueError("file is shorter than the 2-byte BOM")
    if data[:2] != BOM:
        raise ValueError(
            "not an ESS file: expected UTF-16LE BOM FF FE, got %s"
            % data[:2].hex()
        )
    body = data[2:]
    if len(body) % 2:
        raise ValueError("odd body length %d: not a UTF-16LE unit stream" % len(body))
    stored = [body[i] | (body[i + 1] << 8) for i in range(0, len(body), 2)]
    return _xor_units(stored)


def _units_to_text(units):
    """list of UTF-16 code units -> Python str."""
    raw = b"".join(struct.pack("<H", u) for u in units)
    return raw.decode("utf-16-le")


def _text_to_units(text):
    """Python str -> list of UTF-16LE code units (surrogate pairs preserved)."""
    raw = text.encode("utf-16-le")
    return [raw[i] | (raw[i + 1] << 8) for i in range(0, len(raw), 2)]


def deobfuscate(data):
    """Full ESS bytes -> decoded plaintext (str, without the BOM character)."""
    return _units_to_text(_stored_units_to_plain(data))


def obfuscate(text):
    """Decoded plaintext (str, without BOM char) -> full ESS bytes."""
    stored = _xor_units(_text_to_units(text))
    body = b"".join(struct.pack("<H", u) for u in stored)
    return BOM + body


# --------------------------------------------------------------------------- #
# record table (id <TAB> text CRLF)
# --------------------------------------------------------------------------- #
def parse_records(text):
    """Split decoded text into (records, has_trailing_terminator).

    Each element of ``records`` is {"id": <str>, "text": <str>}.  The id keeps
    its literal field text so the representation is faithful for recompiling.
    """
    if text == "":
        return [], False
    if text.endswith(LINE_TERM):
        trailing = True
        body = text[:-len(LINE_TERM)]
    else:
        trailing = False
        body = text
    records = []
    for line in body.split(LINE_TERM):
        if "\t" in line:
            ident, val = line.split("\t", 1)
        else:
            ident, val = line, ""
        records.append({"id": ident, "text": val})
    return records, trailing


def render_records(records, trailing=True):
    """records -> decoded text (without BOM character)."""
    body = LINE_TERM.join("%s\t%s" % (r["id"], r["text"]) for r in records)
    if trailing and records:
        body += LINE_TERM
    return body


# --------------------------------------------------------------------------- #
# document (JSON) representation
# --------------------------------------------------------------------------- #
def build_document(data):
    units = _stored_units_to_plain(data)
    text = _units_to_text(units)
    records, trailing = parse_records(text)
    doc = {
        "format": "ESS",
        "description": "Elsword string table: <id>\\t<text>\\r\\n in UTF-16LE, XOR-0x10 per code unit",
        "encoding": "UTF-16LE",
        "bom": "FF FE",
        "obfuscation": {
            "type": "xor",
            "key": XOR_KEY,
            "unit": "utf16le-code-unit",
            "excepted_code_units": [CR, LF],
            "bom_obfuscated": False,
        },
        "line_terminator": "\r\n",
        "trailing_terminator": trailing,
        "record_count": len(records),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "records": records,
    }
    return doc, text


def document_to_bytes(doc):
    records = doc.get("records", [])
    trailing = doc.get("trailing_terminator", True)
    text = render_records(records, trailing)
    return obfuscate(text)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def cmd_info(args):
    data = _read(args.input)
    doc, _text = build_document(data)
    ids = [r["id"] for r in doc["records"]]
    numeric = [int(i) for i in ids] if all(i.isdigit() for i in ids) else []
    print("file         : %s" % args.input)
    print("size         : %d bytes" % len(data))
    print("sha256       : %s" % doc["source_sha256"])
    print("encoding     : %s (BOM %s)" % (doc["encoding"], doc["bom"]))
    print("obfuscation  : XOR 0x%02x per UTF-16LE code unit, except CR/LF" % XOR_KEY)
    print("records      : %d" % doc["record_count"])
    if numeric:
        seq = all(numeric[i] == numeric[i - 1] + 1 for i in range(1, len(numeric)))
        print("id range     : %d..%d (sequential=%s)"
              % (min(numeric), max(numeric), seq))
    print("line end     : CRLF (trailing_terminator=%s)" % doc["trailing_terminator"])
    return 0


def cmd_decompile(args):
    data = _read(args.input)
    doc, text = build_document(data)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    print("decompiled %d records -> %s" % (doc["record_count"], args.output))
    if args.text:
        with open(args.text, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print("decoded text -> %s" % args.text)
    return 0


def cmd_recompile(args):
    with open(args.input, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    data = document_to_bytes(doc)
    with open(args.output, "wb") as fh:
        fh.write(data)
    print("recompiled %d records -> %s (%d bytes, sha256 %s)"
          % (len(doc.get("records", [])), args.output, len(data),
             hashlib.sha256(data).hexdigest()))
    return 0


def cmd_roundtrip(args):
    data = _read(args.input)
    doc, _text = build_document(data)
    rebuilt = document_to_bytes(doc)
    ok = rebuilt == data
    print("input   : %s (%d bytes, sha256 %s)"
          % (args.input, len(data), hashlib.sha256(data).hexdigest()))
    print("rebuilt : %d bytes, sha256 %s"
          % (len(rebuilt), hashlib.sha256(rebuilt).hexdigest()))
    print("ROUNDTRIP: %s" % ("BYTE-EXACT PASS" if ok else "MISMATCH FAIL"))
    if not ok:
        for i in range(min(len(rebuilt), len(data))):
            if rebuilt[i] != data[i]:
                print("first difference at offset %d: rebuilt=%02x original=%02x"
                      % (i, rebuilt[i], data[i]))
                break
        return 1
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Elsword .ess decompiler / recompiler")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("info", help="print format summary of an .ess file")
    pi.add_argument("input")
    pi.set_defaults(func=cmd_info)

    pd = sub.add_parser("decompile", help="decode + parse .ess into a JSON document")
    pd.add_argument("input")
    pd.add_argument("output")
    pd.add_argument("--text", help="also write the decoded text as UTF-8")
    pd.set_defaults(func=cmd_decompile)

    pr = sub.add_parser("recompile", help="rebuild .ess from a JSON document")
    pr.add_argument("input")
    pr.add_argument("output")
    pr.set_defaults(func=cmd_recompile)

    pt = sub.add_parser("roundtrip", help="decompile+recompile and compare bytes")
    pt.add_argument("input")
    pt.set_defaults(func=cmd_roundtrip)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
