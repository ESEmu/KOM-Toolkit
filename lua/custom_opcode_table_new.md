# KOG / x2.exe LuaJIT custom opcode table — NEWEST build (authoritative)

Credits: RETEX by d3vil401

**Supersedes `custom_opcode_table.md`** (the old `unpacked_x2.exe`-derived table). The old-build numbering does not match the extracted asset corpus (fact #1275 / #1290): the two builds agree only on slots `0x00-0x0c`, `0x16` (KSTR), `0x2d` (CALLM) and `0x49-0x58`; only 34 of 89 handler offsets are common. Do **not** use the old file for decompiling `data036.kom` assets.

## Provenance

- Slot → mnemonic → handler RVA: the newest build's 89 in-band entries of the fully relocated 154-entry u64 pointer array at `x2_sec2_depacked.bin` file offset `0x198740` = **RVA `0x403c740`**; handler RVA = `0x60730 + u16 offset`. Handler code lives in `x2_sec1_depacked.bin` (RVA = file offset + `0x1000`). Source: fact **#1290**, 89-slot map of claims `c-667cad43-7946-48e7-8c96-e3a54a7a25b9` and `c-1c9868ca-407a-4499-a421-e8d4eaa88a09` (fact **#1292**).
- Operand roles (A/B/C): verbatim `BCDEF` block of stock LuaJIT v2.1 `src/lj_bc.h`, staged as `lj_bc_stock_v2.1.txt` (open-source reference, third-party data — not sample content).
- Corpus validation: 511 extracted `.lua` assets / 1,361 prototypes / 11,763,234 instructions; every independent anchor reproduced (fact #1292).

## Instruction encoding (fork)

```
bits  0-7   OP        opcode slot (0x00-0x58 used by the corpus; no slot >= 89)
bits  8-15  A         8-bit operand (register / base / constant index)
bits 16-23  C         low byte of the 16-bit field
bits 24-31  B         high byte of the 16-bit field
bits 16-31  D = C | B<<8   (D as read by the handlers, "shr eax,0x10")
jump ops  D is a biased signed 16-bit delta: target = pc+1 + (D - 0x8000)
```

The fork word keeps the stock `OP | A<<8 | C<<16 | B<<24` layout, so a dump word can be converted to a stock instruction by replacing the low opcode byte only. Constant operands use the stock complement indexing `kgc[sizekgc - 1 - X]`.

## Legend (stock operand roles)

`dst` destination register · `var` register operand · `str`/`num`/`pri`/`lit`/`lits`/`cdata`/`tab`/`func`/`uv` constant or upvalue/prototype index · `base`/`rbase` base register · `jump` 16-bit biased code offset in D · `___` unused.

## Slots 0x00-0x58 (89 in-band opcodes)

| slot | mnemonic | stock# | A | B | C | D = C\|B<<8 | handler RVA | corpus uses | notes |
|---|---|---|---|---|---|---|---|---|---|
| 0x00 | **ISLT** | 0 | var | ___ | var | C=var | 0x60730 | — | handler prefix ucomisd+jcc 0x76/0x77/0x72/0x73 identifies the ORDER OPR comparisons (#1290) |
| 0x01 | **ISGE** | 1 | var | ___ | var | C=var | 0x6078b | — |  |
| 0x02 | **ISLE** | 2 | var | ___ | var | C=var | 0x607e6 | — |  |
| 0x03 | **ISGT** | 3 | var | ___ | var | C=var | 0x60841 | — |  |
| 0x04 | **ISEQV** | 4 | var | ___ | var | C=var | 0x6089c | — |  |
| 0x05 | **ISNEV** | 5 | var | ___ | var | C=var | 0x60931 | — |  |
| 0x06 | **ISEQS** | 6 | var | ___ | str | C=str | 0x609c9 | — |  |
| 0x07 | **ISNES** | 7 | var | ___ | str | C=str | 0x60a18 | — |  |
| 0x08 | **ISEQN** | 8 | var | ___ | num | C=num | 0x60a67 | — |  |
| 0x09 | **ISNEN** | 9 | var | ___ | num | C=num | 0x60ab3 | — |  |
| 0x0a | **ISEQP** | 10 | var | ___ | pri | C=pri | 0x60aff | — |  |
| 0x0b | **ISNEP** | 11 | var | ___ | pri | C=pri | 0x60b3a | — |  |
| 0x0c | **MOV** | 18 | dst | ___ | var | C=var | 0x60b74 | 807,339 | TValue copy, no helper call (#1290 0x60b74; #1292 0x60c88 is the OLD-build MOV) |
| 0x0d | **NOT** | 19 | dst | ___ | var | C=var | 0x60b8e | — | logical-not on TValue |
| 0x0e | **UNM** | 20 | dst | ___ | var | C=var | 0x60bbf | — | xor 0x8000000000000000 (#1290) |
| 0x0f | **LEN** | 21 | dst | ___ | var | C=var | 0x60bf7 | — | cvtsi2sd [rax+0x14] string length (#1290) |
| 0x10 | **ISTC** | 12 | dst | ___ | var | C=var | 0x60c51 | — |  |
| 0x11 | **ISFC** | 13 | dst | ___ | var | C=var | 0x60c88 | — |  |
| 0x12 | **IST** | 14 | ___ | ___ | var | C=var | 0x60cbf | — |  |
| 0x13 | **ISF** | 15 | ___ | ___ | var | C=var | 0x60cef | — |  |
| 0x14 | **ISTYPE** | 16 | var | ___ | lit | C=lit | 0x60d1f | — |  |
| 0x15 | **ISNUM** | 17 | var | ___ | lit | C=lit | 0x60d41 | — |  |
| 0x16 | **KSTR** | 39 | dst | ___ | str | C=str | 0x60d65 | 786,550 | store string const, tag 0xfffd800000000000 (#1290) |
| 0x17 | **KCDATA** | 40 | dst | ___ | cdata | C=cdata | 0x60d8f | — | tag 0xfffa800000000000 (#1290) |
| 0x18 | **KSHORT** | 41 | dst | ___ | lits | C=lits | 0x60db9 | 385,693 | movsx eax,ax + cvtsi2sd (#1290) |
| 0x19 | **KNUM** | 42 | dst | ___ | num | C=num | 0x60dd7 | 610,234 | movsd [rdi+rax*8] knum array load (#1290) |
| 0x1a | **KPRI** | 43 | dst | ___ | pri | C=pri | 0x60df3 | 52,865 | shl 0x2f / not primitive-constant select (#1290, #1292) |
| 0x1b | **KNIL** | 44 | base | ___ | base | C=base | 0x60e10 | — | -1 fill loop (#1290) |
| 0x1c | **ADDVN** | 22 | dst | var | num | B=var, C=num | 0x60e42 | — |  |
| 0x1d | **SUBVN** | 23 | dst | var | num | B=var, C=num | 0x60e7b | — |  |
| 0x1e | **MULVN** | 24 | dst | var | num | B=var, C=num | 0x60eb4 | — |  |
| 0x1f | **DIVVN** | 25 | dst | var | num | B=var, C=num | 0x60eed | — |  |
| 0x20 | **MODVN** | 26 | dst | var | num | B=var, C=num | 0x60f26 | — |  |
| 0x21 | **ADDNV** | 27 | dst | var | num | B=var, C=num | 0x60f64 | — |  |
| 0x22 | **SUBNV** | 28 | dst | var | num | B=var, C=num | 0x60f9d | — |  |
| 0x23 | **MULNV** | 29 | dst | var | num | B=var, C=num | 0x60fd6 | — |  |
| 0x24 | **DIVNV** | 30 | dst | var | num | B=var, C=num | 0x6100f | — |  |
| 0x25 | **MODNV** | 31 | dst | var | num | B=var, C=num | 0x61048 | — |  |
| 0x26 | **ADDVV** | 32 | dst | var | var | B=var, C=var | 0x6106f | — |  |
| 0x27 | **SUBVV** | 33 | dst | var | var | B=var, C=var | 0x610ba | — |  |
| 0x28 | **MULVV** | 34 | dst | var | var | B=var, C=var | 0x61105 | — |  |
| 0x29 | **DIVVV** | 35 | dst | var | var | B=var, C=var | 0x61150 | — |  |
| 0x2a | **MODVV** | 36 | dst | var | var | B=var, C=var | 0x6119b | — |  |
| 0x2b | **POW** | 37 | dst | var | var | B=var, C=var | 0x611d4 | — |  |
| 0x2c | **CAT** | 38 | dst | rbase | rbase | B=rbase, C=rbase | 0x6122e | — |  |
| 0x2d | **CALLM** | 65 | base | lit | lit | B=lit, C=lit | 0x61283 | 13 | A += [rsp+0x20] multres then enter function (#1290); distinguished from CALL |
| 0x2e | **CALL** | 66 | base | lit | lit | B=lit, C=lit | 0x612c3 | 808,805 | plain call, no multres add (#1290) |
| 0x2f | **CALLMT** | 67 | base | ___ | lit | C=lit | 0x612ff | — | falls through into CALLT at 0x61303 (#1290) |
| 0x30 | **CALLT** | 68 | base | ___ | lit | C=lit | 0x61303 | 98 |  |
| 0x31 | **ITERC** | 69 | base | lit | lit | B=lit, C=lit | 0x613c2 | — | copies iter/state/ctl triple (#1290) |
| 0x32 | **ITERN** | 70 | base | lit | lit | B=lit, C=lit | 0x61416 | — | hotcount + next (#1290) |
| 0x33 | **VARG** | 71 | base | lit | lit | B=lit, C=lit | 0x614c5 | — | vararg copy (#1290) |
| 0x34 | **ISNEXT** | 72 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x61598 | — | func/table/nil + meta marker==4 check (#1290) |
| 0x35 | **UGET** | 45 | dst | ___ | uv | C=uv | 0x61626 | — | closure upvalue load (#1292) |
| 0x36 | **USETV** | 46 | uv | ___ | var | C=var | 0x61655 | — |  |
| 0x37 | **USETS** | 47 | uv | ___ | str | C=str | 0x616c1 | — |  |
| 0x38 | **USETN** | 48 | uv | ___ | num | C=num | 0x61728 | — |  |
| 0x39 | **USETP** | 49 | uv | ___ | pri | C=pri | 0x61758 | — |  |
| 0x3a | **UCLO** | 50 | rbase | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x61789 | — |  |
| 0x3b | **FNEW** | 51 | dst | ___ | func | C=func | 0x617c3 | — |  |
| 0x3c | **TNEW** | 52 | dst | ___ | lit | C=lit | 0x61817 | 170,178 | asize=A>>11, hsize=A&0x7ff then lj_tab_new (#1292) |
| 0x3d | **TDUP** | 53 | dst | ___ | tab | C=tab | 0x61892 | 1,295,550 | tab_dup + cdata 0xfffa0 tag / template copy (#1290/#1292) |
| 0x3e | **GGET** | 54 | dst | ___ | str | C=str | 0x618fb | 2,441,368 | frame env + string const (#1292) |
| 0x3f | **GSET** | 55 | var | ___ | str | C=str | 0x61917 | 36,033 |  |
| 0x40 | **TGETV** | 56 | dst | var | var | B=var, C=var | 0x61933 | 321,270 | array-bound check, index<<3, hole test, else string-key hash path (#1292) |
| 0x41 | **TGETS** | 57 | dst | var | str | B=var, C=str | 0x619d7 | 1,552,549 | string-key hash lookup call 0x39707f0 (#1290) |
| 0x42 | **TGETB** | 58 | dst | var | lit | B=var, C=lit | 0x61a68 | — |  |
| 0x43 | **TGETR** | 59 | dst | var | var | B=var, C=var | 0x61ad0 | — |  |
| 0x44 | **TSETV** | 60 | var | var | var | B=var, C=var | 0x61b10 | 460,468 | same guard as TGETV with MOVSD store (#1292) |
| 0x45 | **TSETS** | 61 | var | var | str | B=var, C=str | 0x61bd2 | 1,733,803 | string-key hash + MOVSD store (#1290/#1292) |
| 0x46 | **TSETB** | 62 | var | var | lit | B=var, C=lit | 0x61ccf | 292,403 | literal byte C as array index (#1292) |
| 0x47 | **TSETM** | 63 | base | ___ | num | C=num | 0x61d55 | — |  |
| 0x48 | **TSETR** | 64 | var | var | var | B=var, C=var | 0x61df8 | — |  |
| 0x49 | **RETM** | 73 | base | ___ | lit | C=lit | 0x61e56 | — |  |
| 0x4a | **RET** | 74 | rbase | ___ | lit | C=lit | 0x61e5a | — |  |
| 0x4b | **RET0** | 75 | rbase | ___ | lit | C=lit | 0x61ef1 | 1,054 | frame teardown / nil-fill; RET1 copies one result (#1292) |
| 0x4c | **RET1** | 76 | rbase | ___ | lit | C=lit | 0x61f5c | 209 |  |
| 0x4d | **FORI** | 77 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x61fd5 | — | 3-number init/check, biased target=rsi+rax*4-0x20000 (#1290/#1292) |
| 0x4e | **JFORI** | 78 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x62047 | — |  |
| 0x4f | **FORL** | 79 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x620c1 | — | sub word hotcount, jb cold (#1290) |
| 0x50 | **IFORL** | 80 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x620d4 | — | add step / compare / jump (#1290) |
| 0x51 | **JFORL** | 81 | base | ___ | lit | C=lit | 0x6211e | — |  |
| 0x52 | **ITERL** | 82 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x62164 | — |  |
| 0x53 | **IITERL** | 83 | base | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x62177 | — |  |
| 0x54 | **JITERL** | 84 | base | ___ | lit | C=lit | 0x621a2 | — |  |
| 0x55 | **LOOP** | 85 | rbase | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x621c7 | — |  |
| 0x56 | **ILOOP** | 86 | rbase | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x621da | — |  |
| 0x57 | **JLOOP** | 87 | rbase | ___ | lit | C=lit | 0x621ec | — |  |
| 0x58 | **JMP** | 88 | rbase | ___ | jump | jump16 (target = pc+1 + (D-0x8000)) | 0x6226d | 803 | biased jump target = pc+1 + (D-0x8000) (#1290) |

## Resolved open slots

The earlier asset-side run left eight slots unresolved; the newest-build map resolves them (fact #1290): `0x0c`=MOV, `0x1a`=KPRI, `0x2a`=MODVV, `0x35`=UGET, `0x3c`=TNEW, `0x40`=TGETV, `0x44`=TSETV, `0x46`=TSETB. The intent-#1284 anchor `0x2e`=CALLM was **corrected**: corpus 0x2e has 808,805 uses vs 13 for 0x2d, so `0x2e`=CALL and `0x2d`=CALLM.

## Corpus proof anchors (fact #1292)

GGET 0x3e 2,441,368 · TSETS 0x45 1,733,803 · TGETS 0x41 1,552,549 · TDUP 0x3d 1,295,550 · CALL 0x2e 808,805 (vs CALLM 0x2d 13) · MOV 0x0c 807,339 · KSTR 0x16 786,550 · KNUM 0x19 610,234 · TSETV 0x44 460,468 · KSHORT 0x18 385,693 · TGETV 0x40 321,270 · TSETB 0x46 292,403 · TNEW 0x3c 170,178 · KPRI 0x1a 52,865 · GSET 0x3f 36,033 · RET0 0x4b 1,054 · RET1 0x4c 209 · CALLT 0x30 98 · JMP 0x58 803. Terminator closure: RET0+RET1+CALLT = 1361 = number of prototypes exactly; FORI=FORL=56, ITERN=ITERL=ISNEXT=10.

## Notes and caveats

1. Slot 0x2a (MODVV position) was decoded by block position and handler body type, not by a name string (fact #1292 marks the name **inferred**).
2. The dispatch-init routine at RVA `0x3729b70` copies 89 u16 offsets from `0x3ddf780` into the VM state and installs 65 special-slot handlers (`0x622dd..0x63be7`). Intent #1280 additionally reported four init-time overrides (slots 54←55, 57←58, 59←60, 70←`0x61c59`); the pointer array used here is the fully relocated `0x403c740` array, whose 89 entries are strictly monotonic `0x0000..0x1b3d` and reproduce every corpus anchor. The override report is left to the old-vs-new differential (intent #1295).
3. Special slots 89..153 (65 entries, handlers `0x622dd..0x63be7`) are not bytecode opcodes in the asset corpus (no OP >= 89); they are not listed here.
4. Decompiler: `kog_lua_decompiler.py` + vendored `kog_ljd/` (ljd base). It maps each fork slot to the stock instruction class in this table, keeps the stock word layout, uses `target = pc+1 + (D-0x8000)`, `sizebc` stored directly, KGC string tag = len+5, and complement constant indexing.

