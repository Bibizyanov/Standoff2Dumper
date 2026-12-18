#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import io
import itertools
import json
import re
import struct
import sys
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
from capstone import Cs, CS_ARCH_ARM64
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection


layout_120_hash = 'af66433a38d81003d5b59523fada99678669032aa9cc9c8c3a7f2071a4e59ed5'


def apply_layout(elf, header):
    if hashlib.sha256(elf.data).hexdigest() != layout_120_hash:
        return

    vals = header['values']
    sections = header['sections']
    fields = [228, 352, 40, 28, 344, 276, 332, 360, 20]
    prefix = []
    for a, b in zip(fields, fields[1:]):
        prefix.append(dict(start=vals[a], end=vals[b], offset_field=a,
                           offset_fields=[a], size=vals[b]-vals[a], link=None))
    sections[:] = prefix + [s for s in sections if s['start'] >= vals[20]]
    sections[-1].update(size=vals[204], size_field=204)
    header['used'] = {s[k] for s in sections for k in
                      ('offset_field', 'size_field', 'count_field') if k in s}

    header['type_data_offset'] = 8
    header['type_flags'] = {'offset': 0, 'attrs': (5, 16), 'byref': (21, 1), 'valuetype': (22, 1)}
    header['table_strides'] = {0x28: 16, 0x30: 12}



class ProfileError(ValueError):
    pass


def _sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def decode(insn: int, pc: int):

    if (insn & 0x9F000000) == 0x90000000:
        imm = _sx((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3), 21) << 12
        return ('adrp', insn & 31, (pc & ~0xFFF) + imm)
    if (insn & 0x9F000000) == 0x10000000:
        imm = _sx((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3), 21)
        return ('adr', insn & 31, pc + imm)
    if (insn & 0x7F800000) == 0x11000000 and not (insn >> 29) & 1:
        imm = (insn >> 10) & 0xFFF
        if (insn >> 22) & 1:
            imm <<= 12
        return ('addi', insn & 31, (insn >> 5) & 31, imm)
    if (insn & 0x7FE0FFE0) == 0x2A0003E0:
        return ('mov', insn & 31, (insn >> 16) & 31)
    if (insn & 0xFC000000) == 0x94000000:
        return ('bl', pc + (_sx(insn & 0x3FFFFFF, 26) << 2))
    if (insn & 0xFC000000) == 0x14000000:
        return ('b', pc + (_sx(insn & 0x3FFFFFF, 26) << 2))
    if insn == 0xD65F03C0:
        return ('ret',)
    if (insn & 0x3B000000) == 0x39000000 and not (insn >> 26) & 1:
        size = insn >> 30
        opc = (insn >> 22) & 3
        imm = ((insn >> 10) & 0xFFF) << size
        rt, rn = insn & 31, (insn >> 5) & 31
        if opc == 0:
            return ('str', rt, rn, imm, 1 << size)
        return ('ldr', rt, rn, imm, 1 << size, opc >= 2)
    if (insn & 0x3B200C00) == 0x38000000 and not (insn >> 26) & 1:
        size = insn >> 30
        opc = (insn >> 22) & 3
        imm = _sx((insn >> 12) & 0x1FF, 9)
        rt, rn = insn & 31, (insn >> 5) & 31
        if opc == 0:
            return ('str', rt, rn, imm, 1 << size)
        return ('ldr', rt, rn, imm, 1 << size, opc >= 2)
    if (insn & 0x7FC00000) == 0x29400000:
        size = 8 if insn >> 31 else 4
        imm = _sx((insn >> 15) & 0x7F, 7) * size
        return ('ldp', insn & 31, (insn >> 10) & 31, (insn >> 5) & 31, imm, size)
    if (insn & 0x7FE0FC00) == 0x1AC00C00:
        return ('sdiv', insn & 31, (insn >> 5) & 31, (insn >> 16) & 31)
    if (insn & 0x7F800000) == 0x53000000:
        immr, imms = (insn >> 16) & 0x3F, (insn >> 10) & 0x3F
        if imms >= immr:
            return ('ubfx', insn & 31, (insn >> 5) & 31, immr, imms - immr + 1)
    return None


class Code:
    def __init__(self, elf):
        self.elf = elf
        self.segments = []
        for vaddr, off, filesz, _, flags in elf.loads:
            if flags & 1 and filesz:
                words = np.frombuffer(elf.data, dtype='<u4', count=filesz // 4, offset=off)
                self.segments.append((vaddr, words))

    def insn(self, pc: int) -> int:
        return self.elf.u32(pc)

    def window(self, pc: int, count: int):
        for i in range(count):
            yield pc + i * 4, decode(self.insn(pc + i * 4), pc + i * 4)

    def adrp_add_refs(self, target: int) -> list[int]:
        out = []
        page = target & ~0xFFF
        lo = target & 0xFFF
        for vaddr, w in self.segments:
            idx = np.nonzero((w & 0x9F000000) == 0x90000000)[0]
            if not len(idx):
                continue
            ins = w[idx].astype(np.int64)
            imm = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            imm = np.where(imm & (1 << 20), imm - (1 << 21), imm) << 12
            pcs = vaddr + idx.astype(np.int64) * 4
            hit = idx[((pcs & ~0xFFF) + imm) == page]
            for i in hit:
                rd = int(w[i]) & 31
                for j in range(1, 4):
                    if i + j >= len(w):
                        break
                    d = decode(int(w[i + j]), vaddr + (i + j) * 4)
                    if d and d[0] == 'addi' and d[2] == rd and d[3] == lo:
                        out.append(vaddr + int(i) * 4)
                        break
        return out

    def branch_refs(self, target: int) -> list[int]:
        out = []
        for vaddr, w in self.segments:
            op = w >> 26
            idx = np.nonzero((op == 0x25) | (op == 0x05))[0]
            imm = (w[idx] & 0x3FFFFFF).astype(np.int64)
            imm = np.where(imm & (1 << 25), imm - (1 << 26), imm)
            pcs = vaddr + idx.astype(np.int64) * 4
            out.extend(int(x) for x in pcs[pcs + imm * 4 == target])
        return out

    def stores_to(self, target: int, reg: int) -> list[int]:

        out = []
        lo = target & 0xFFF
        if lo % 8:
            return out
        for vaddr, w in self.segments:
            want = 0xF9000000 | ((lo // 8) << 10) | reg
            idx = np.nonzero((w & 0xFFFFFC1F) == want)[0]
            for i in idx:
                rn = (int(w[i]) >> 5) & 31
                for j in range(1, 8):
                    if i - j < 0:
                        break
                    d = decode(int(w[i - j]), vaddr + (i - j) * 4)
                    if d and d[0] == 'adrp' and d[1] == rn:
                        if d[2] == target & ~0xFFF:
                            out.append(vaddr + int(i) * 4)
                        break
        return out

    def function_start(self, pc: int, limit: int = 4096) -> int:
        for i in range(1, limit):
            d = decode(self.insn(pc - i * 4), pc - i * 4)
            if d and d[0] in ('ret', 'b'):
                return pc - (i - 1) * 4
        return pc


class Emu:


    def __init__(self, elf):
        self.elf = elf
        self.regs: dict[int, tuple] = {}

    def get(self, r):
        return self.regs.get(r)

    def step(self, d):
        if d is None:
            return
        op = d[0]
        if op == 'adrp' or op == 'adr':
            self.regs[d[1]] = ('const', d[2])
        elif op == 'addi':
            src = self.regs.get(d[2])
            if src and src[0] == 'const':
                self.regs[d[1]] = ('const', src[1] + d[3])
            else:
                self.regs.pop(d[1], None)
        elif op == 'mov':
            if d[2] == 31:
                self.regs[d[1]] = ('const', 0)
            elif d[2] in self.regs:
                self.regs[d[1]] = self.regs[d[2]]
            else:
                self.regs.pop(d[1], None)
        elif op == 'ldr':
            _, rt, rn, imm, size, _signed = d
            base = self.regs.get(rn)
            if base and base[0] == 'const' and size == 8:
                self.regs[rt] = ('global', base[1] + imm)
            elif base:
                self.regs[rt] = ('field', base, imm, size)
            else:
                self.regs.pop(rt, None)
        elif op == 'ldp':
            _, rt, rt2, rn, imm, size = d
            base = self.regs.get(rn)
            for r, o in ((rt, imm), (rt2, imm + size)):
                if base:
                    self.regs[r] = ('field', base, o, size)
                else:
                    self.regs.pop(r, None)
        elif op == 'sdiv':
            a, b = self.regs.get(d[2]), self.regs.get(d[3])
            self.regs[d[1]] = ('div', a, b) if a and b else None
        elif op == 'ubfx':
            src = self.regs.get(d[2])
            self.regs[d[1]] = ('bits', src, d[3], d[4]) if src else None
        elif op in ('bl',):
            for r in range(0, 19):
                self.regs.pop(r, None)
            self.regs[0] = ('ret', d[1])


def _find_cstring_vas(elf, needle: bytes) -> list[int]:
    out = []
    start = 0
    while True:
        off = elf.data.find(needle, start)
        if off < 0:
            return out
        for vaddr, poff, filesz, _, _ in elf.loads:
            if poff <= off < poff + filesz:
                out.append(vaddr + off - poff)
        start = off + 1


def _resolve_loader(elf, code: Code, func: int) -> Optional[int]:
    emu = Emu(elf)
    for pc, d in code.window(func, 24):
        if d and d[0] == 'ldr' and d[1] == 0 and d[4] == 8:
            base = emu.get(d[2])
            if base and base[0] == 'const':
                return elf.u64(base[1] + d[3])
        if d and d[0] == 'ret':
            reg = emu.get(0)
            if reg and reg[0] == 'global':
                return elf.u64(reg[1])
            return None
        emu.step(d)
    return None


def _trace_initialize(elf, code: Code, site: int) -> dict:

    emu = Emu(elf)
    info = {'site': site, 'header_reads': [], 'calls': [], 'globals': {}}
    loader = None
    callbacks = []
    for pc, d in code.window(site, 160):
        if d is None:
            continue
        if d[0] == 'bl' and loader is None:
            loader = d[1]
            emu.step(d)
            emu.regs[0] = ('hdr',)
            continue
        if d[0] == 'str' and d[4] == 8 and loader is not None:
            src = emu.get(d[1])
            base = emu.get(d[2])
            if src == ('hdr',) and base and base[0] == 'const':
                info['globals'].setdefault('header', []).append(base[1] + d[3])
        if d[0] == 'ldr' and loader is not None:
            base = emu.get(d[2])
            if base and base[0] == 'const' and d[4] == 8 and base[1] + d[3] in info['globals'].get('header', ()):
                emu.regs[d[1]] = ('hdr',)
                continue
            if base == ('hdr',) and d[4] == 4:
                info['header_reads'].append((pc, d[3]))
        if d[0] == 'bl' and loader is not None:
            args = [emu.get(r) for r in range(3)]
            info['calls'].append((pc, d[1], args))
        if d[0] == 'adr':
            callbacks.append(d[2])
        emu.step(d)
        if d[0] == 'ret':
            break
    info['loader'] = loader
    info['callbacks'] = callbacks
    return info


def find_roots(elf, code: Optional[Code] = None) -> dict:
    code = code or Code(elf)
    strings = _find_cstring_vas(elf, b'global-metadata.dat\0')
    if not strings:
        raise ProfileError('"global-metadata.dat" string is missing')
    refs = [r for s in strings for r in code.adrp_add_refs(s)]
    if not refs:
        raise ProfileError('No code reference to "global-metadata.dat"')
    for ref in refs:
        init = _trace_initialize(elf, code, ref)
        if not init['loader']:
            continue
        base = _resolve_loader(elf, code, init['loader'])
        if base is None:
            continue
        mr_global = None
        width_func = None
        for pc, target, args in init['calls']:
            a0 = args[0]
            if a0 and a0[0] == 'field' and a0[1] and a0[1][0] == 'global':
                mr_global = a0[1][1]
                width_func = target
                init['mr_types_count_field'] = a0[2]
                break
        if mr_global is None:
            continue
        init['width_func'] = width_func
        init['width_args'] = [args[0] for pc, t, args in init['calls'] if t == width_func]
        roots = {'metadata_va': base, 'initialize': init, 'mr_global': mr_global}
        roots.update(_find_registrations(elf, code, mr_global))
        return roots
    raise ProfileError('Unable to follow GlobalMetadata::Initialize')


def _find_registrations(elf, code: Code, mr_global: int) -> dict:
    for store in code.stores_to(mr_global, 1):
        func = code.function_start(store)
        cr_global = None
        for pc, d in code.window(func, (store - func) // 4 + 8):
            if d and d[0] == 'str' and d[1] == 0 and d[4] == 8:
                prev = Emu(elf)
                for ppc, pd in code.window(max(func, pc - 32), (pc - max(func, pc - 32)) // 4):
                    prev.step(pd)
                base = prev.get(d[2])
                if base and base[0] == 'const':
                    cr_global = base[1] + d[3]
        found = _resolve_register_args(elf, code, func, depth=0, seen=set())
        if found:
            cr, mr = found
            return {'code_registration': cr, 'metadata_registration': mr,
                    'register_func': func, 'cr_global': cr_global}
    raise ProfileError('Unable to locate il2cpp_codegen_register call')


def _resolve_register_args(elf, code: Code, func: int, depth: int, seen: set):
    if depth > 6 or func in seen:
        return None
    seen.add(func)
    for site in code.branch_refs(func):
        start = max(site - 48, 0)
        emu = Emu(elf)
        for pc, d in code.window(start, (site - start) // 4):
            emu.step(d)
        x0, x1 = emu.get(0), emu.get(1)

        def value(reg):
            if reg and reg[0] == 'const':
                return reg[1]
            if reg and reg[0] == 'global':
                return elf.u64(reg[1])
            return None

        cr, mr = value(x0), value(x1)
        if cr and mr:
            return cr, mr
        caller = code.function_start(site)
        found = _resolve_register_args(elf, code, caller, depth + 1, seen)
        if found:
            return found
    return None


def _trace_handle_callback(elf, code: Code, func: int, header_globals) -> Optional[dict]:

    emu = Emu(elf)
    result = {}
    for pc, d in code.window(func, 32):
        if d is None:
            continue
        if d[0] == 'ldr':
            base = emu.get(d[2])
            if base and base[0] == 'const' and d[4] == 8 and base[1] + d[3] in header_globals:
                emu.regs[d[1]] = ('hdr',)
                continue
            if base == ('hdr',) and d[4] == 4 and d[5]:
                result['offset'] = d[3]
        if d[0] == 'sdiv':
            a, b = emu.get(d[2]), emu.get(d[3])
            if a and b and a[0] == 'field' and b[0] == 'field' and a[1] == ('hdr',) and b[1] == ('hdr',):
                result['size'] = a[2]
                result['count'] = b[2]
        emu.step(d)
        if d[0] == 'ret':
            break
    return result if len(result) == 3 else None


def _trace_process_types(elf, code: Code, func: int, mr_global: int) -> dict:

    emu = Emu(elf)
    out = {}
    pending = None
    for pc, d in code.window(func, 64):
        if d is None:
            continue
        if d[0] == 'ldr':
            base = emu.get(d[2])
            if base == ('global', mr_global):
                if d[4] == 4:
                    out.setdefault('types_count_field', d[3])
                elif d[4] == 8:
                    out.setdefault('types_field', d[3])
            elif pending is None and 'types_field' in out and d[2] == 0 and d[4] in (1, 2, 4):
                pending = (d[1], d[3], d[4])
                out['kind'] = (d[3], 0, 8 * d[4]) if d[4] == 1 else None
        elif d[0] == 'ubfx' and pending and d[2] == pending[0]:
            out['kind'] = (pending[1], d[3], d[4])
            break
        elif pending and out.get('kind'):
            break
        emu.step(d)
    if 'kind' not in out or out['kind'] is None:
        raise ProfileError('Unable to recover Il2CppType kind bitfield from ProcessIl2CppTypeDefinitions')
    return out


def code_anchors(elf, code: Code, roots: dict) -> dict:
    init = roots['initialize']
    hdr_globals = set(init['globals'].get('header', ()))
    out = {}
    process = None
    cbs = []
    for pc, target, args in init['calls']:
        if args[0] and args[0][0] == 'const' and args[1] and args[1][0] == 'const':
            process = target
            cbs = [args[0][1], args[1][1]]
    if process is None:
        raise ProfileError('ProcessIl2CppTypeDefinitions call not found')
    out['type_definitions'] = _trace_handle_callback(elf, code, cbs[0], hdr_globals)
    out['generic_parameters'] = _trace_handle_callback(elf, code, cbs[1], hdr_globals)
    out.update(_trace_process_types(elf, code, process, roots['mr_global']))
    reads = [off for _, off in init['header_reads']]
    out['images_count_field'] = reads[0] if reads else None
    out['width_count_fields'] = [a[2] if a and a[0] == 'field' else None for a in init['width_args']]
    return out


STRIDES = (1, 2, 4, 8, 12, 14, 16, 20, 24, 28, 32, 36, 40, 48, 64, 82)
MAX_BLOB = 0x10000000


def _header_size(values: dict[int, int]) -> int:
    for v in sorted(set(values.values())):
        if 0x40 <= v <= 0x800 and v % 4 == 0 and any(p < v for p, x in values.items() if x == v):
            return v
    raise ProfileError('Unable to determine protected metadata header size')


def solve_header_sections(elf, base: int, probe: int = 0x800) -> dict:
    raw = elf.read(base, probe)
    first = {i: struct.unpack_from('<I', raw, i)[0] for i in range(0, probe, 4)}
    hsize = _header_size(first)
    values = {p: v for p, v in first.items() if p < hsize}
    byval: dict[int, list[int]] = {}
    for p, v in values.items():
        byval.setdefault(v, []).append(p)
    nodes = sorted(v for v in byval if hsize <= v < MAX_BLOB)
    index = {v: i for i, v in enumerate(nodes)}
    edges: list[list[tuple]] = [[] for _ in nodes]
    for i, o in enumerate(nodes):
        for j in range(i + 1, len(nodes)):
            d = nodes[j] - o
            for pad in range(8):
                s = d - pad
                if s <= 0:
                    break
                for p in byval.get(s, ()):
                    edges[i].append((j, (3.0 if pad < 4 else 2.0) - pad * 0.01, ('size', p, s, pad)))
                for st in STRIDES[1:]:
                    if s % st == 0:
                        for p in byval.get(s // st, ()):
                            edges[i].append((j, (2.0 if pad == 0 else 0.5) - pad * 0.01, ('count', p, s // st, st, pad)))
        if i + 1 < len(nodes):
            edges[i].append((i + 1, -5.0, ('gap',)))
    start = index.get(hsize)
    if start is None:
        raise ProfileError('Header does not reference its first section')
    banned: set[int] = set()
    for _ in range(64):
        best = [(0.0, None, None)] * len(nodes)
        for i in range(len(nodes) - 1, -1, -1):
            b = (0.0, None, None)
            for j, w, info in edges[i]:
                if info[0] != 'gap' and info[1] in banned:
                    continue
                score = best[j][0] + w
                if score > b[0]:
                    b = (score, j, info)
            best[i] = b
        path = []
        i = start
        while i is not None:
            path.append(i)
            i = best[i][1]
        offset_positions = {p for i in path for p in byval[nodes[i]]}
        conflicts = {best[i][2][1] for i in path
                     if best[i][2] and best[i][2][0] != 'gap' and best[i][2][1] in offset_positions
                     and len(byval[nodes[i]]) and best[i][2][1] not in byval[nodes[i]]}
        if not conflicts - banned:
            break
        banned |= conflicts
    sections = []
    i = start
    while i is not None:
        _, j, info = best[i]
        sec = {'start': nodes[i], 'offset_fields': list(byval[nodes[i]]),
               'end': nodes[j] if j is not None else None, 'link': info}
        if info and info[0] == 'size':
            sec['size'] = info[2]
            sec['size_field'] = info[1]
        elif info and info[0] == 'count':
            sec['size'] = info[2] * info[3]
            sec['count_field'] = info[1]
            sec['stride'] = info[3]
        sections.append(sec)
        i = j
    used = set()
    for sec in sections:
        for k in ('size_field', 'count_field'):
            if k in sec:
                used.add(sec[k])
    for sec in sections:
        if len(sec['offset_fields']) > 1:
            free = [p for p in sec['offset_fields'] if p not in used]
            sec['offset_fields'] = free or sec['offset_fields']
        sec['offset_field'] = sec['offset_fields'][0]
        used.add(sec['offset_field'])
    return {'header_size': hsize, 'values': values, 'sections': sections, 'used': used}


def index_width(count: int) -> int:
    return 1 if count < 0x100 else 2 if count < 0x10000 else 4


class Tbl:
    def __init__(self, raw: bytes, stride: int):
        self.S = stride
        self.n = len(raw) // stride
        self.b = np.frombuffer(raw, np.uint8, count=self.n * stride).reshape(self.n, stride)
        self._cache = {}

    def u(self, off: int, w: int) -> np.ndarray:
        key = (off, w)
        v = self._cache.get(key)
        if v is None:
            cols = self.b[:, off:off + w].astype(np.int64)
            v = np.zeros(self.n, np.int64)
            for k in range(w):
                v |= cols[:, k] << (8 * k)
            self._cache[key] = v
        return v

    def s(self, off: int, w: int) -> np.ndarray:
        v = self.u(off, w)
        if w == 4:
            return np.where(v >= 1 << 31, v - (1 << 32), v)
        return np.where(v == (1 << (8 * w)) - 1, -1, v)

    def cols(self, w: int):
        return range(0, self.S - w + 1)


def frac(mask) -> float:
    return float(np.mean(mask)) if len(mask) else 0.0


def tiles(start: np.ndarray, count: np.ndarray, total: Optional[int] = None) -> bool:
    m = count > 0
    if not m.any():
        return total == 0
    s, c = start[m], count[m]
    t = int(c.sum())
    if total is not None and t != total:
        return False
    if s.min() != 0 or int((s + c).max()) != t:
        return False
    o = np.argsort(s, kind='stable')
    s, c = s[o], c[o]
    return bool(np.all(s[1:] == s[:-1] + c[:-1]))


def range_pairs(t: Tbl, start_ws=(4,), count_ws=(2, 4), min_total: int = 1) -> list[tuple]:
    out = []
    for cw in count_ws:
        for co in t.cols(cw):
            c = t.u(co, cw)
            if cw == 4 and c.max() >= 1 << 24:
                continue
            total = int(c.sum())
            if total < min_total:
                continue
            for sw in start_ws:
                for so in t.cols(sw):
                    if so < co + cw and co < so + sw:
                        continue
                    s = t.s(so, sw)
                    m = c > 0
                    if not m.any() or s[m].min() != 0 or int((s[m] + c[m]).max()) != total:
                        continue
                    if tiles(s, c, total):
                        out.append((so, sw, co, cw, total))
    return out


def assign(S: int, fields: dict[str, list[tuple]], required: bool = True, fixed_mask: int = 0) -> dict:

    fields = {k: sorted((c for c in v if not fixed_mask & (((1 << c[2]) - 1) << c[1])), reverse=True)
              for k, v in fields.items()}
    names = sorted(fields, key=lambda k: len(fields[k]))
    full = (1 << S) - 1
    best = {'score': -1.0, 'pick': None}
    upper = [0.0] * (len(names) + 1)
    for i in range(len(names) - 1, -1, -1):
        upper[i] = upper[i + 1] + (max(c[0] for c in fields[names[i]]) if fields[names[i]] else 0)

    def rec(i, used, score, pick):
        if score + upper[i] <= best['score'] + 1e-9:
            return
        if i == len(names):
            if not required or used == full:
                best['score'] = score
                best['pick'] = dict(pick)
            return
        for sc, off, w in fields[names[i]]:
            mask = ((1 << w) - 1) << off
            if used & mask:
                continue
            pick[names[i]] = (off, w)
            rec(i + 1, used | mask, score + sc, pick)
            del pick[names[i]]

    rec(0, fixed_mask, 0.0, {})
    if best['pick'] is None:
        raise ProfileError('No consistent field layout: ' + ', '.join(f'{k}:{len(v)}' for k, v in fields.items()))
    return best['pick']


def pick_pairs(pairs: list[tuple], want: int) -> list[tuple]:

    def mask(p):
        so, sw, co, cw, _ = p
        return (((1 << sw) - 1) << so) | (((1 << cw) - 1) << co)
    uniq = {}
    for p in pairs:
        uniq.setdefault(mask(p), p)
    pairs = list(uniq.values())
    best = []

    def rec(i, used, chosen):
        nonlocal best
        if len(chosen) == want:
            best = list(chosen)
            return True
        if i == len(pairs) or len(chosen) + len(pairs) - i < want:
            return False
        m = mask(pairs[i])
        if not used & m:
            chosen.append(pairs[i])
            if rec(i + 1, used | m, chosen):
                return True
            chosen.pop()
        return rec(i + 1, used, chosen)

    if not rec(0, 0, []):
        raise ProfileError(f'Unable to choose {want} disjoint range pairs from {len(pairs)}')
    return best


def pairs_mask(pairs) -> int:
    m = 0
    for so, sw, co, cw, _ in pairs:
        m |= (((1 << sw) - 1) << so) | (((1 << cw) - 1) << co)
    return m


def cand(t: Tbl, w: int, scorer, threshold: float = 0.9, limit: int = 64, fixed: int = 0) -> list[tuple]:
    out = []
    for off in t.cols(w):
        if fixed & (((1 << w) - 1) << off):
            continue
        sc = scorer(off)
        if sc >= threshold:
            out.append((sc, off, w))
    out.sort(reverse=True)
    return out[:limit]


def anywhere(t: Tbl, w: int, scorer=None, fixed: int = 0) -> list[tuple]:
    out = [((scorer(off) if scorer else 0.0), off, w) for off in t.cols(w)
           if not fixed & (((1 << w) - 1) << off)]
    out.sort(reverse=True)
    return out


BITFIELDS = (('attrs', 16), ('type', 8), ('num_mods', 5), ('byref', 1), ('pinned', 1), ('valuetype', 1))


class MetadataSolver:
    def __init__(self, elf, roots: dict, anchors: dict, header: dict):
        self.elf = elf
        self.base = roots['metadata_va']
        self.mr = roots['metadata_registration']
        self.anchors = anchors
        self.header = header
        self.vals = header['values']
        self.sections = header['sections']
        self.assigned: dict[int, str] = {}
        self.records: dict[str, dict] = {}
        self.blobs: dict[str, dict] = {}
        wf = anchors['width_count_fields']
        self.types_count = elf.u32(self.mr + anchors['types_count_field'])
        self.types_ptr = elf.u64(self.mr + anchors['types_field'])
        self.typedef_count = self.vals[wf[1]]
        self.gc_count = self.vals[wf[2]]
        self.params_count = self.vals[wf[3]]
        self.W_t = index_width(self.types_count)
        self.W_td = index_width(self.typedef_count)
        self.W_gc = index_width(self.gc_count)
        self.W_p = index_width(self.params_count)
        self._load_types()


    def _load_types(self):
        e = self.elf
        koff, lsb, width = self.anchors['kind']
        self.desc_off = koff & ~3
        self.kind_shift = (koff & 3) * 8 + lsb
        self.kind_width = width
        self.data_off = self.header.get('type_data_offset', 8 if self.desc_off < 8 else 0)
        n = self.types_count
        desc = np.zeros(n, np.int64)
        data = np.zeros(n, np.int64)
        ptrs = np.zeros(n, np.int64)
        for i in range(n):
            p = e.u64(self.types_ptr + i * 8)
            ptrs[i] = p
            try:
                desc[i] = e.u32(p + self.desc_off)
                data[i] = e.u64(p + self.data_off)
            except Exception:
                desc[i] = -1
        self.type_ptrs, self.type_desc, self.type_data = ptrs, desc, data
        self.type_kind = (desc >> self.kind_shift) & ((1 << width) - 1)

    def size_of(self, sec) -> Optional[int]:
        if sec.get('size') is not None:
            return sec['size']
        if sec.get('end') is not None:
            return sec['end'] - sec['start']
        return None

    def raw(self, start: int, size: int) -> bytes:
        return self.elf.read(self.base + start, size)

    def section_at(self, start: int):
        for sec in self.sections:
            if sec['start'] == start:
                return sec
        raise ProfileError(f'No metadata section starts at 0x{start:X}')

    def free_sections(self):
        return [s for s in self.sections if s['start'] not in self.assigned]

    def find_section(self, count: int, strides=STRIDES, slack: int = 4, allow_open: bool = False):
        out = []
        for sec in self.free_sections():
            size = self.size_of(sec)
            for st in strides:
                if size is None:
                    if allow_open and count * st <= self._readable_size(sec['start']):
                        out.append((sec, st))
                elif 0 <= size - count * st < slack:
                    out.append((sec, st))
        return out

    def claim(self, name: str, sec: dict, stride: int, count: int, fields: dict, **extra):
        self.assigned[sec['start']] = name
        self.records[name] = dict(offset=sec['start'], offset_field=sec['offset_field'],
                                  size=self.size_of(sec), stride=stride, count=count,
                                  fields=fields, **extra)

    def claim_blob(self, name: str, sec: dict, size: Optional[int]):
        self.assigned[sec['start']] = name
        self.blobs[name] = dict(offset=sec['start'], offset_field=sec['offset_field'], size=size)

    def table(self, sec, stride, count) -> Tbl:
        return Tbl(self.raw(sec['start'], stride * count), stride)


    def is_str(self, v: np.ndarray) -> np.ndarray:
        ok = (v >= 0) & (v < len(self.heap))
        idx = np.where(ok, v, 0)
        return ok & self.heap_starts[idx]

    def str_score(self, t: Tbl, off: int) -> float:
        return frac(self.is_str(t.s(off, 4)))

    def str_prefix(self, v: np.ndarray, prefix: bytes) -> np.ndarray:
        ok = (v >= 0) & (v + len(prefix) < len(self.heap))
        idx = np.where(ok, v, 0)
        for k, ch in enumerate(prefix):
            ok &= self.heap[idx + k] == ch
        return ok

    def str_suffix_dll(self, v: np.ndarray) -> np.ndarray:
        out = np.zeros(len(v), bool)
        for i, x in enumerate(v):
            if 0 <= x < len(self.heap):
                end = self.heap_bytes.find(b'\0', int(x))
                out[i] = self.heap_bytes[int(x):end].lower().endswith(b'.dll')
        return out

    @staticmethod
    def tok(t: Tbl, off: int, prefix: int) -> float:
        v = t.u(off, 4)
        return frac(((v >> 24) == prefix) & ((v & 0xFFFFFF) > 0))

    def type_ref_score(self, v: np.ndarray, kinds) -> float:
        ok = (v >= 0) & (v < self.types_count)
        k = self.type_kind[np.where(ok, v, 0)]
        return frac((v == -1) | (ok & np.isin(k, kinds)))

    def valid_type(self, v: np.ndarray, allow_neg=True) -> np.ndarray:
        m = (v >= 0) & (v < self.types_count)
        return m | (v == -1) if allow_neg else m


    def solve_strings(self):
        best = None
        for sec in self.sections:
            size = self.size_of(sec)
            if size is None:
                size = self._readable_size(sec['start'])
            if size < 64:
                continue
            head = self.raw(sec['start'], min(size, 1 << 20))
            if b'mscorlib.dll\0' not in head and b'<Module>\0' not in head:
                continue
            nul = head.count(0) / len(head)
            score = (0.05 < nul < 0.4) + (b'<Module>\0' in head)
            if best is None or score > best[0]:
                best = (score, sec, size)
        if best is None:
            raise ProfileError('String heap not found')
        _, sec, size = best
        self.claim_blob('string', sec, self.size_of(sec))
        self.heap_bytes = self.raw(sec['start'], size)
        self.heap = np.frombuffer(self.heap_bytes, np.uint8)
        starts = np.zeros(len(self.heap) + 1, bool)
        starts[0] = True
        starts[1:] = self.heap == 0
        self.heap_starts = starts[:-1]

        lit = None
        for sec in self.free_sections():
            size = self.size_of(sec)
            if not size or size < 8 or size % 4 > 3:
                continue
            n = size // 4
            v = np.frombuffer(self.raw(sec['start'], n * 4), '<u4').astype(np.int64)
            if v[0] == 0 and np.all(v[1:] >= v[:-1]) and v[-1] > 0:
                if lit is None or n > lit[1]:
                    lit = (sec, n, v)
        if lit is None:
            raise ProfileError('String literal offset table not found')
        sec, n, v = lit
        data_size = int(v[-1])
        self.claim('string_literal_offsets', sec, 4, n, {})
        self.records['string_literal_offsets']['count_value'] = n
        best = None
        for s in self.free_sections():
            size = self.size_of(s)
            if size is None or size < data_size or size - data_size > 8:
                continue
            raw = self.raw(s['start'], min(data_size, 4096))
            printable = sum(1 for c in raw if 32 <= c < 127 or c in (9, 10, 13)) / max(len(raw), 1)
            if best is None or printable > best[0]:
                best = (printable, s)
        if best is None:
            raise ProfileError('String literal data not found')
        self.claim_blob('string_literal_data', best[1], data_size)

    def _readable_size(self, start: int) -> int:
        cache = self.__dict__.setdefault('_readable', {})
        if start in cache:
            return cache[start]
        cache[start] = self._probe_size(start)
        return cache[start]

    def _probe_size(self, start: int) -> int:
        lo, hi = 0, 1 << 26
        while lo < hi:
            mid = (lo + hi + 1) // 2
            try:
                self.elf.read(self.base + start, mid)
                lo = mid
            except Exception:
                hi = mid - 1
        return lo


    def solve_typedefs(self):
        a = self.anchors['type_definitions']
        if not a:
            raise ProfileError('TypeDefinition accessor not recovered')
        sec = self.section_at(self.vals[a['offset']])
        count = self.vals[a['count']]
        stride = self.vals[a['size']] // count
        t = self.table(sec, stride, count)
        pairs = [p for p in range_pairs(t, (4,), (2,)) if self.find_section(p[4], (32, 12, 20, 24, 8, 4))]
        pairs += self._empty_pairs(t, (4,), (2,), pairs)
        chosen = pick_pairs(pairs, 8)
        fixed = pairs_mask(chosen)
        idx = np.arange(count)
        kinds_byval = {}

        def byval(off):
            v = t.s(off, self.W_t)
            ok = (v >= 0) & (v < self.types_count)
            vv = np.where(ok, v, 0)
            kinds_byval[off] = vv
            return frac(ok & (self.type_data[vv] == idx) & np.isin(self.type_kind[vv], (0x11, 0x12)))

        def distinct(off):
            v = t.u(off, 4)
            return len(np.unique(v)) / count

        W = self.W_t
        strong = {
            'name': [(sc * (0.5 + 0.5 * distinct(o)), o, w) for sc, o, w in cand(t, 4, lambda o: self.str_score(t, o), 0.95)],
            'namespace': [(sc * (1.0 - 0.5 * distinct(o)), o, w) for sc, o, w in cand(t, 4, lambda o: self.str_score(t, o), 0.95)],
            'token': cand(t, 4, lambda o: self.tok(t, o, 0x02), 0.98),
            'byval_type': cand(t, W, byval, 0.9),
        }
        pick = assign(stride, strong, required=False, fixed_mask=fixed)
        for off, w in pick.values():
            fixed |= ((1 << w) - 1) << off
        bv = t.s(*pick['byval_type'])
        is_vt = self.type_kind[np.where(bv >= 0, bv, 0)] == 0x11
        bits = cand(t, 4, lambda o: frac((t.u(o, 4) & 1) == is_vt), 0.97)
        bits = [c for c in bits if not fixed & (15 << c[1])]
        if not bits:
            raise ProfileError('TypeDefinition bitfield not found')
        pick['bitfield'] = bits[0][1:]
        fixed |= 15 << bits[0][1]
        parent_kinds = (0x12, 0x15, 0x1C) + tuple(range(2, 0x0F)) + (0x18, 0x19)
        rest = {
            'parent': cand(t, W, lambda o: self.type_ref_score(t.s(o, W), parent_kinds) * (1 - frac(t.s(o, W) == -1)), 0.5),
            'declaring_type': cand(t, W, lambda o: self.type_ref_score(t.s(o, W), (0x11, 0x12)) * (0.5 + 0.5 * frac(t.s(o, W) == -1)), 0.5),
            'generic_container': cand(t, self.W_gc, lambda o: frac((t.s(o, self.W_gc) == -1) | (t.u(o, self.W_gc) < self.gc_count)), 0.99),
            'flags': anywhere(t, 4),
        }
        pick.update(assign(stride, rest, fixed_mask=fixed))
        self.td = t
        self.td_pick = pick
        self.td_pairs = chosen
        self.claim('type_definitions', sec, stride, count, pick, count_field=a['count'], size_field=a['size'])
        self._name_typedef_pairs()

    def _empty_pairs(self, t: Tbl, start_ws, count_ws, found):
        out = []
        for cw in count_ws:
            for co in t.cols(cw):
                if t.u(co, cw).any():
                    continue
                for sw in start_ws:
                    for so in t.cols(sw):
                        if not (so < co + cw and co < so + sw) and np.all(t.s(so, sw) == -1):
                            out.append((so, sw, co, cw, 0))
        return out

    def _name_typedef_pairs(self):
        t, pick = self.td, self.td_pick
        decl = t.s(*pick['declaring_type'])
        nested_total = int(np.sum(decl != -1))
        names = {}
        quad = []
        for p in self.td_pairs:
            total = p[4]
            if total == 0:
                continue
            hits = self.find_section(total, (32, 12, 20, 24, 8, 4))
            if not hits:
                raise ProfileError(f'No section matches TypeDefinition range total {total}')
            sec, st = hits[0]
            name = {32: 'methods', 12: 'fields', 20: 'properties', 24: 'events', 8: 'interface_offsets'}.get(st)
            if st == 4:
                if total == nested_total:
                    name = 'nested_types'
                else:
                    quad.append((p, sec))
                    continue
            names[name] = (p, sec, st)
        for p, sec in quad:
            v = np.frombuffer(self.raw(sec['start'], p[4] * 4), '<u4').astype(np.int64)
            tagged = frac(((v >> 29) & 7) > 0)
            names['vtable_methods' if tagged > 0.5 else 'interfaces'] = (p, sec, 4)
        for name in ('methods', 'fields', 'properties', 'events', 'nested_types',
                     'interfaces', 'vtable_methods', 'interface_offsets'):
            if name not in names:
                names[name] = None
        self.td_ranges = {}
        for name, item in names.items():
            if item is None:
                continue
            p, sec, st = item
            so, sw, co, cw, total = p
            self.td_ranges[name] = dict(start=(so, sw), count=(co, cw), total=total, section=sec, stride=st)
            self.td_pick[name + '_start'] = (so, sw)
            self.td_pick[name + '_count'] = (co, cw)
            if name in ('nested_types', 'interfaces', 'vtable_methods', 'interface_offsets'):
                self.claim(name, sec, st, total, {})

    def owners(self, name: str) -> np.ndarray:
        r = self.td_ranges[name]
        s = self.td.s(*r['start'])
        c = self.td.u(*r['count'])
        out = np.full(r['total'], -1, np.int64)
        for i in np.nonzero(c > 0)[0]:
            out[s[i]:s[i] + c[i]] = i
        return out


    def solve_images(self):
        count = self.vals[self.anchors['images_count_field']]
        for sec, st in self.find_section(count, range(20, 64)):
            t = self.table(sec, st, count)
            name = cand(t, 4, lambda o: frac(self.is_str(t.s(o, 4))) * frac(self.str_suffix_dll(t.s(o, 4))), 0.9)
            if not name:
                continue
            tp = [p for p in range_pairs(t, (self.W_td,), (4,)) if p[4] == self.typedef_count]
            if not tp:
                continue
            type_pair = tp[0]
            fixed = pairs_mask([type_pair])
            ca = [p for p in range_pairs(t, (4,), (4,)) if not pairs_mask([p]) & fixed]
            ca += self._empty_pairs(t, (4,), (4,), ca)
            ca = [p for p in ca if not pairs_mask([p]) & fixed]
            ca.sort(key=lambda p: -p[4])
            if not ca:
                continue
            ca_pair = ca[0]
            fixed |= pairs_mask([ca_pair])
            ar = np.arange(count)
            fields = {
                'name': name,
                'assembly_index': cand(t, 4, lambda o: frac(t.s(o, 4) == ar), 0.5),
                'entry_point_index': anywhere(t, 4, lambda o: frac(t.s(o, 4) == -1)),
                'exported_type_count': anywhere(t, 4, lambda o: frac(t.s(o, 4) == 0) * 0.5),
                'token': anywhere(t, 4, lambda o: 0.1 * frac(t.s(o, 4) > 0)),
                'exported_type_start': anywhere(t, self.W_td, lambda o: frac(t.s(o, self.W_td) == -1)),
            }
            pick = assign(st, fields, fixed_mask=fixed)
            pick['type_start'] = type_pair[0:2]
            pick['type_count'] = type_pair[2:4]
            pick['custom_attribute_start'] = ca_pair[0:2]
            pick['custom_attribute_count'] = ca_pair[2:4]
            self.img = t
            self.img_pick = pick
            self.attribute_count = ca_pair[4]
            self.claim('images', sec, st, count, pick)
            return
        raise ProfileError('ImageDefinition table not found')


    def solve_generic_parameters(self):
        a = self.anchors['generic_parameters']
        sec = self.section_at(self.vals[a['offset']])
        count = self.vals[a['count']]
        stride = self.vals[a['size']] // count
        self.gp_count = count
        self.gp_sec = (sec, stride)

    def solve_generic_containers(self):
        count = self.gc_count
        for sec, st in self.find_section(count, (16, 12, 14, 20, 24)):
            t = self.table(sec, st, count)
            pairs = [p for p in range_pairs(t, (4,), (4,)) if p[4] == self.gp_count]
            if not pairs:
                continue
            fixed = pairs_mask(pairs[:1])
            fields = {
                'is_method': cand(t, 4, lambda o: frac((t.u(o, 4) == 0) | (t.u(o, 4) == 1)), 0.99),
                'owner_index': anywhere(t, 4, lambda o: frac(t.s(o, 4) >= 0) * 0.1),
            }
            pick = assign(st, fields, fixed_mask=fixed)
            pick['generic_parameter_start'] = pairs[0][0:2]
            pick['type_argc'] = pairs[0][2:4]
            self.gc = t
            self.gc_pick = pick
            self.claim('generic_containers', sec, st, count, pick)
            return
        raise ProfileError('GenericContainer table not found')

    def solve_generic_parameter_records(self):
        sec, st = self.gp_sec
        count = self.gp_count
        t = self.table(sec, st, count)
        start = self.gc.s(*self.gc_pick['generic_parameter_start'])
        argc = self.gc.u(*self.gc_pick['type_argc'])
        owner = np.full(count, -1, np.int64)
        num = np.full(count, -1, np.int64)
        for c in np.nonzero(argc > 0)[0]:
            owner[start[c]:start[c] + argc[c]] = c
            num[start[c]:start[c] + argc[c]] = np.arange(argc[c])
        Wg = self.W_gc
        strong = {
            'name': cand(t, 4, lambda o: self.str_score(t, o), 0.95),
            'owner_index': cand(t, Wg, lambda o: frac(t.s(o, Wg) == owner), 0.98),
            'num': cand(t, 2, lambda o: frac(t.u(o, 2) == num), 0.98),
        }
        pick = assign(st, strong, required=False)
        fixed = 0
        for off, w in pick.values():
            fixed |= ((1 << w) - 1) << off
        pairs = [p for p in range_pairs(t, (2,), (2,)) if not pairs_mask([p]) & fixed]
        pairs += [p for p in self._empty_pairs(t, (2,), (2,), pairs) if not pairs_mask([p]) & fixed]
        hits = [p for p in pairs if p[4] == 0 or self.find_section(p[4], (self.W_t,))]
        if not hits:
            raise ProfileError('GenericParameter constraint range not found')
        p = max(hits, key=lambda x: x[4])
        fixed |= pairs_mask([p])
        pick.update(assign(st, {'flags': anywhere(t, 2)}, fixed_mask=fixed))
        pick['constraints_start'] = p[0:2]
        pick['constraints_count'] = p[2:4]
        self.gp = t
        self.gp_pick = pick
        self.claim('generic_parameters', sec, st, count, pick)
        if p[4]:
            csec, cst = self.find_section(p[4], (self.W_t,))[0]
            self.claim('generic_constraints', csec, cst, p[4], {})


    def solve_methods(self):
        r = self.td_ranges['methods']
        sec, st, count = r['section'], r['stride'], r['total']
        t = self.table(sec, st, count)
        owner = self.owners('methods')
        gc_owner = self.gc.s(*self.gc_pick['owner_index'])
        gc_is_method = self.gc.u(*self.gc_pick['is_method'])
        idx = np.arange(count)
        pairs = [p for p in range_pairs(t, (self.W_p,), (2,)) if self.find_section(p[4], (12, 8, 16))]
        if not pairs:
            raise ProfileError('MethodDefinition parameter range not found')
        p = pairs[0]
        fixed = pairs_mask([p])

        def gc_score(o):
            v = t.s(o, self.W_gc)
            ok = (v >= 0) & (v < self.gc_count)
            vv = np.where(ok, v, 0)
            good = (v == -1) | (ok & (gc_owner[vv] == idx) & (gc_is_method[vv] == 1))
            return frac(good) if ok.any() else 0.0

        W = self.W_t
        fields = {
            'name': cand(t, 4, lambda o: self.str_score(t, o), 0.95),
            'token': cand(t, 4, lambda o: self.tok(t, o, 0x06), 0.98),
            'declaring_type': cand(t, self.W_td, lambda o: frac(t.s(o, self.W_td) == owner), 0.98),
            'generic_container': cand(t, self.W_gc, gc_score, 0.99),
            'return_type': cand(t, W, lambda o: frac(self.valid_type(t.s(o, W), False)), 0.98),
            'return_parameter_token': anywhere(t, 4, lambda o: frac((t.u(o, 4) >> 24) == 0x08)),
            'flags': anywhere(t, 2, lambda o: frac(((t.u(o, 2) & 7) >= 1) & ((t.u(o, 2) & 7) <= 6))),
            'iflags': anywhere(t, 2, lambda o: frac(t.u(o, 2) == 0)),
            'slot': anywhere(t, 2, lambda o: frac(t.u(o, 2) == 0xFFFF)),
        }
        pick = assign(st, fields, fixed_mask=fixed)
        pick['parameter_start'] = p[0:2]
        pick['parameter_count'] = p[2:4]
        self.md = t
        self.md_pick = pick
        self.claim('methods', sec, st, count, pick)
        psec, pst = self.find_section(p[4], (12, 8, 16))[0]
        self.param_sec = (psec, pst, p[4])

    def _simple(self, name, sec, st, count, token_prefix):
        t = self.table(sec, st, count)
        W = self.W_t
        fields = {
            'name': cand(t, 4, lambda o: self.str_score(t, o), 0.95),
            'token': cand(t, 4, lambda o: self.tok(t, o, token_prefix), 0.98),
            'type': cand(t, W, lambda o: frac(self.valid_type(t.s(o, W), False)), 0.98),
        }
        pick = assign(st, fields)
        self.claim(name, sec, st, count, pick)
        return t, pick

    def solve_fields(self):
        r = self.td_ranges['fields']
        self.fd, self.fd_pick = self._simple('fields', r['section'], r['stride'], r['total'], 0x04)

    def solve_parameters(self):
        sec, st, count = self.param_sec
        self.pd, self.pd_pick = self._simple('parameters', sec, st, count, 0x08)

    def method_name_prefix(self, prefix: bytes) -> np.ndarray:
        return self.str_prefix(self.md.s(*self.md_pick['name']), prefix)

    def _accessor_score(self, t, off, owner, prefix_mask):
        v = t.s(off, 4)
        mstart = self.td.s(*self.td_pick['methods_start'])
        mcount = self.td.u(*self.td_pick['methods_count'])
        own = np.where(owner >= 0, owner, 0)
        ok = (v >= 0) & (v < mcount[own])
        g = np.where(ok, mstart[own] + v, 0)
        hit = ok & prefix_mask[np.clip(g, 0, len(prefix_mask) - 1)]
        used = frac(ok)
        return frac(hit[ok]) if ok.any() else 0.0, used, frac((v == -1) | ok)

    def solve_properties(self):
        r = self.td_ranges.get('properties')
        if not r:
            return
        sec, st, count = r['section'], r['stride'], r['total']
        t = self.table(sec, st, count)
        owner = self.owners('properties')
        getm, setm = self.method_name_prefix(b'get_'), self.method_name_prefix(b'set_')
        fields = {
            'name': cand(t, 4, lambda o: self.str_score(t, o), 0.95),
            'token': cand(t, 4, lambda o: self.tok(t, o, 0x17), 0.98),
            'get': anywhere(t, 4, lambda o: self._accessor_score(t, o, owner, getm)[0]),
            'set': anywhere(t, 4, lambda o: self._accessor_score(t, o, owner, setm)[0]),
            'attrs': anywhere(t, 4, lambda o: frac(t.u(o, 4) == 0)),
        }
        pick = assign(st, fields)
        self.claim('properties', sec, st, count, pick)

    def solve_events(self):
        r = self.td_ranges.get('events')
        if not r:
            return
        sec, st, count = r['section'], r['stride'], r['total']
        t = self.table(sec, st, count)
        owner = self.owners('events')
        W = self.W_t
        addm = self.method_name_prefix(b'add_')
        remm = self.method_name_prefix(b'remove_')
        fields = {
            'name': cand(t, 4, lambda o: self.str_score(t, o), 0.95),
            'token': cand(t, 4, lambda o: self.tok(t, o, 0x14), 0.98),
            'type': cand(t, W, lambda o: frac(self.valid_type(t.s(o, W), False)), 0.98),
            'add': anywhere(t, 4, lambda o: self._accessor_score(t, o, owner, addm)[0]),
            'remove': anywhere(t, 4, lambda o: self._accessor_score(t, o, owner, remm)[0]),
            'raise': anywhere(t, 4, lambda o: frac(t.s(o, 4) == -1)),
        }
        pick = assign(st, fields)
        self.claim('events', sec, st, count, pick)


    def solve_type_bits(self):
        split = self.header.get('type_flags')
        if split:
            flags = np.array([self.elf.u32(int(ptr) + split['offset']) for ptr in self.type_ptrs], dtype=np.int64)
            if self.desc_off != 16 or self.kind_shift != 1 or self.kind_width != 8:
                raise ProfileError('Unexpected IL2CPP type accessor')
            if np.any(flags & ~0x7fffe0):
                raise ProfileError('Unknown flags in split type layout')
            self.type_bits = {'type': (self.kind_shift, self.kind_width)}
            self.type_attrs = (flags >> split['attrs'][0]) & 0xffff
            return
        desc = self.type_desc
        ok = desc >= 0
        kind = self.type_kind
        byval = self.td.s(*self.td_pick['byval_type'])
        byval = byval[(byval >= 0) & (byval < self.types_count)]
        ftypes = self.fd.s(*self.fd_pick['type'])
        ftypes = ftypes[(ftypes >= 0) & (ftypes < self.types_count)]
        ptypes = self.pd.s(*self.pd_pick['type'])
        ptypes = ptypes[(ptypes >= 0) & (ptypes < self.types_count)]
        cls = ok & np.isin(kind, (0x11, 0x12))
        best = None
        others = [f for f in BITFIELDS if f[0] != 'type']
        for order in itertools.permutations(others):
            for kpos in range(len(order) + 1):
                seq = list(order[:kpos]) + [('type', self.kind_width)] + list(order[kpos:])
                pos, layout = 0, {}
                for name, w in seq:
                    layout[name] = (pos, w)
                    pos += w
                if layout['type'][0] != self.kind_shift:
                    continue

                def get(name, sel=None):
                    p, w = layout[name]
                    v = desc if sel is None else desc[sel]
                    return (v >> p) & ((1 << w) - 1)

                score = frac(get('valuetype')[cls] == (kind[cls] == 0x11)) * 4
                score += frac(get('attrs', byval) == 0) + frac(get('byref', byval) == 0)
                score += frac(get('attrs', ftypes) != 0) * 2
                score += frac(get('byref', ftypes) == 0)
                score += frac(get('num_mods')[ok] == 0) + frac(get('pinned')[ok] == 0)
                score += 0.5 * (get('byref', ptypes).any())
                if best is None or score > best[0]:
                    best = (score, layout)
        self.type_bits = best[1]
        self.type_attrs = (desc >> self.type_bits['attrs'][0]) & 0xFFFF

    def attrs_of(self, type_index: np.ndarray) -> np.ndarray:
        ok = (type_index >= 0) & (type_index < self.types_count)
        return np.where(ok, self.type_attrs[np.where(ok, type_index, 0)], 0)


    def solve_defaults(self):
        ftype = self.fd.s(*self.fd_pick['type'])
        ptype = self.pd.s(*self.pd_pick['type'])
        targets = (('field_default_values', self.records['fields']['count'], ftype, 0x8000),
                   ('parameter_default_values', self.records['parameters']['count'], ptype, 0x1000))
        for name, n_owner, owner_type, flag in targets:
            best = None
            for sec in self.free_sections():
                size = self.size_of(sec)
                if not size or size % 12 > 3 or size < 12:
                    continue
                count = size // 12
                t = self.table(sec, 12, count)
                for io in (0, 4, 8):
                    v = t.s(io, 4)
                    if not np.all((v >= 0) & (v < n_owner)) or not np.all(v[1:] > v[:-1]):
                        continue
                    score = frac(self.attrs_of(owner_type[v]) & flag != 0)
                    if score > 0.9 and (best is None or score > best[0]):
                        best = (score, sec, count, io, t)
            if best is None:
                continue
            _, sec, count, io, t = best
            rest = [o for o in (0, 4, 8) if o != io]
            tscore = [frac(self.valid_type(t.s(o, 4), False)) * (1 - len(np.unique(t.u(o, 4))) / count) for o in rest]
            to = rest[int(np.argmax(tscore))]
            do = [o for o in rest if o != to][0]
            owner_key = 'field_index' if name.startswith('field') else 'parameter_index'
            self.claim(name, sec, 12, count, {owner_key: (io, 4), 'type': (to, 4), 'data': (do, 4)})
        data_max = 0
        for name in ('field_default_values', 'parameter_default_values'):
            rec = self.records.get(name)
            if rec:
                t = self.table(self.section_at(rec['offset']), 12, rec['count'])
                v = t.s(*rec['fields']['data'])
                if (v >= 0).any():
                    data_max = max(data_max, int(v[v >= 0].max()) + 1)
        return data_max


    def solve_attributes(self):
        count = self.attribute_count
        for sec, st in self.find_section(count, (8,), slack=12, allow_open=True):
            t = self.table(sec, 8, count)
            for to, so in ((0, 4), (4, 0)):
                tok = t.u(to, 4) >> 24
                start = t.u(so, 4)
                if frac(np.isin(tok, (0x02, 0x04, 0x06, 0x08, 0x14, 0x17, 0x20))) < 0.99:
                    continue
                if start[0] != 0 or not np.all(start[1:] >= start[:-1]):
                    continue
                self.claim('attribute_data_ranges', sec, 8, count, {'token': (to, 4), 'start': (so, 4)})
                last = int(start[-1])
                best = None
                for s2 in self.free_sections():
                    size = self.size_of(s2)
                    if size is None or size < last:
                        continue
                    if best is None or size < best[0]:
                        best = (size, s2)
                if best is None:
                    raise ProfileError('Custom attribute blob not found')
                self.claim_blob('attribute_data', best[1], best[0])
                return
        raise ProfileError('Custom attribute ranges not found')

    def solve_default_data(self, data_max: int):
        if not data_max:
            return
        best = None
        for sec in self.free_sections():
            size = self.size_of(sec)
            if size is None or size < data_max:
                continue
            if best is None or size < best[0]:
                best = (size, sec)
        if best is None:
            raise ProfileError('Default value blob not found')
        self.claim_blob('field_and_parameter_default_value_data', best[1], best[0])


    def solve_field_refs(self):
        fcount = self.td.u(*self.td_pick['fields_count'])
        kind_ok = (0x11, 0x12, 0x15)
        best = None
        for sec in self.free_sections():
            size = self.size_of(sec)
            if not size or size % 8 > 3 or size < 8 or sec.get('stride') not in (None, 8):
                continue
            count = size // 8
            t = self.table(sec, 8, count)
            for to, fo in ((0, 4), (4, 0)):
                ti = t.s(to, 4)
                fi = t.s(fo, 4)
                ok = (ti >= 0) & (ti < self.types_count)
                if frac(ok) < 0.99:
                    continue
                k = self.type_kind[np.where(ok, ti, 0)]
                d = self.type_data[np.where(ok, ti, 0)]
                direct = np.isin(k, (0x11, 0x12)) & (d >= 0) & (d < self.typedef_count)
                lim = np.where(direct, fcount[np.clip(d, 0, self.typedef_count - 1)], 1 << 16)
                score = frac(np.isin(k, kind_ok)) * frac((fi >= 0) & (fi < lim))
                if score > 0.97 and (best is None or score > best[0]):
                    best = (score, sec, count, to, fo)
        if best:
            _, sec, count, to, fo = best
            self.claim('field_refs', sec, 8, count, {'type': (to, 4), 'field': (fo, 4)})

    def solve_interface_offsets(self):
        rec = self.records.get('interface_offsets')
        if not rec:
            return
        st = rec['stride']
        t = self.table(self.section_at(rec['offset']), st, rec['count'])
        W = self.W_t
        best = None
        for to in t.cols(W):
            oo = [o for o in t.cols(4) if o >= to + W or o + 4 <= to]
            for o in oo:
                score = self.type_ref_score(t.s(to, W), (0x12, 0x15)) + frac((t.s(o, 4) >= 0) & (t.s(o, 4) < 0x10000))
                if best is None or score > best[0]:
                    best = (score, to, o)
        rec['fields'] = {'type': (best[1], W), 'offset': (best[2], 4)}

    def solve(self) -> dict:
        self.solve_strings()
        self.solve_typedefs()
        self.solve_images()
        self.solve_generic_parameters()
        self.solve_generic_containers()
        self.solve_generic_parameter_records()
        self.solve_methods()
        self.solve_fields()
        self.solve_parameters()
        self.solve_properties()
        self.solve_events()
        self.solve_type_bits()
        data_max = self.solve_defaults()
        self.solve_attributes()
        self.solve_default_data(data_max)
        self.solve_field_refs()
        self.solve_interface_offsets()
        for name in ('nested_types', 'interfaces', 'vtable_methods', 'generic_constraints'):
            rec = self.records.get(name)
            if rec:
                rec['fields'] = {'value': (0, rec['stride'])}
        return {
            'metadata_va': self.base,
            'header_size': self.header['header_size'],
            'records': self.records,
            'blobs': self.blobs,
            'widths': {'type_index': self.W_t, 'type_definition': self.W_td,
                       'generic_container': self.W_gc, 'parameter': self.W_p},
            'counts': {'types': self.types_count, 'type_definitions': self.typedef_count,
                       'generic_containers': self.gc_count, 'generic_parameters': self.gp_count,
                       'parameters': self.params_count, 'attributes': self.attribute_count},
            'il2cpp_type': {'descriptor_offset': self.desc_off, 'data_offset': self.data_off,
                            'bits': self.type_bits, 'flags': self.header.get('type_flags')},
            'unclaimed_sections': [hex(s['start']) for s in self.free_sections()],
        }


class RuntimeSolver:
    def __init__(self, elf, roots: dict, anchors: dict, md: MetadataSolver):
        self.elf = elf
        self.cr = roots['code_registration']
        self.mr = roots['metadata_registration']
        self.anchors = anchors
        self.md = md
        self.exec_ranges = [(v, v + fs) for v, _, fs, _, fl in elf.loads if fl & 1]
        self.type_set = set(int(x) for x in md.type_ptrs if x)
        self.images_count = md.records['images']['count']
        self.methods_count = md.records['methods']['count']
        nidx = md.img.s(*md.img_pick['name'])
        self.image_names = set()
        for x in nidx:
            end = md.heap_bytes.find(b'\0', int(x))
            self.image_names.add(md.heap_bytes[int(x):end])


    def q(self, va: int) -> int:
        e = self.elf
        v = e.relocated_u64.get(va)
        if v is not None:
            return v
        try:
            return e.u64(va)
        except Exception:
            for start, _, _, memsz, _ in e.loads:
                if start <= va and va + 8 <= start + memsz:
                    return 0
            raise

    def d(self, va: int) -> int:
        try:
            return self.elf.u32(va)
        except Exception:
            return 0

    def is_ptr_slot(self, va: int) -> bool:
        return va in self.elf.relocated_u64

    def is_exec(self, v: int) -> bool:
        return any(a <= v < b for a, b in self.exec_ranges)

    def mapped(self, v: int, size: int = 8) -> bool:
        return any(s <= v and v + size <= s + m for s, _, _, m, _ in self.elf.loads)

    def cstr(self, v: int) -> Optional[bytes]:
        try:
            off = self.elf.va_to_off(v)
        except Exception:
            return None
        end = self.elf.data.find(b'\0', off, off + 300)
        return self.elf.data[off:end] if end > off else None

    def region(self, base: int, size: int):

        ptrs, counts = {}, {}
        for off in range(0, size, 8):
            if self.is_ptr_slot(base + off):
                ptrs[off] = self.q(base + off)
            else:
                v = self.q(base + off)
                counts[off] = v & 0xFFFFFFFF
                counts[off + 4] = v >> 32
        return ptrs, counts

    def exec_run(self, ptr: int, limit: int) -> int:
        n = 0
        while n < limit:
            try:
                v = self.q(ptr + n * 8)
            except Exception:
                break
            if v and v != 0xFFFFFFFFFFFFFFFF and not self.is_exec(v) and not (self.mapped(v) and self.is_ptr_slot(ptr + n * 8)):
                break
            n += 1
        return n

    def exec_frac(self, ptr: int, count: int) -> float:
        if count <= 0:
            return 0.0
        idx = sorted(set([0, count - 1] + [count * i // 64 for i in range(64)]))
        good = 0
        for i in idx:
            try:
                v = self.q(ptr + i * 8)
            except Exception:
                continue
            good += bool(v) and self.is_exec(v)
        return good / len(idx)


    def solve_metadata_registration(self) -> dict:
        md = self.md
        a = self.anchors
        size = 0x80
        ptrs, counts = self.region(self.mr, size)
        out = {'types': (a['types_field'], a['types_count_field'])}
        ptrs.pop(a['types_field'], None)

        insts = None
        for off, p in ptrs.items():
            ok, layout = self._generic_inst_layout(p)
            if ok:
                insts = (off, p, layout)
                break
        if insts is None:
            raise ProfileError('MetadataRegistration genericInsts not found')
        ptrs.pop(insts[0])
        inst_run = self._run(insts[1], lambda v: self._generic_inst_layout_one(v, insts[2]))
        used_counts = {a['types_count_field']}
        inst_count = self._pick_count(counts, used_counts, inst_run)
        out['generic_insts'] = (insts[0], inst_count[0])
        used_counts.add(inst_count[0])
        self.inst_layout = insts[2]
        self.inst_set = set(self.q(insts[1] + i * 8) for i in range(inst_count[1]))
        self.generic_insts_count = inst_count[1]

        classes = None
        for off, p in ptrs.items():
            layout = self._generic_class_layout(p)
            if layout:
                classes = (off, p, layout)
                break
        if classes is None:
            raise ProfileError('MetadataRegistration genericClasses not found')
        ptrs.pop(classes[0])
        run = self._run(classes[1], lambda v: self._generic_class_one(v, classes[2]))
        cc = self._pick_count(counts, used_counts, run)
        used_counts.add(cc[0])
        out['generic_classes'] = (classes[0], cc[0])
        self.class_layout = classes[2]

        tdc = md.typedef_count
        tdc_slots = [o for o, v in counts.items() if v == tdc]
        field_count = md.td.u(*md.td_pick['fields_count'])
        per_type = []
        for off, p in ptrs.items():
            try:
                first = [self.q(p + i * 8) for i in range(min(tdc, 64))]
            except Exception:
                continue
            if not all(v == 0 or self.mapped(v, 4) for v in first):
                continue
            try:
                vals = np.array([self.q(p + i * 8) for i in range(tdc)], np.int64)
            except Exception:
                continue
            if not np.all((vals == 0) | np.array([self.mapped(int(v), 4) if v else True for v in vals[:2048]] +
                                                [True] * max(0, tdc - 2048))):
                continue
            nulls = vals == 0
            per_type.append((off, frac(nulls == (field_count == 0)), frac(nulls)))
        per_type.sort(key=lambda x: -x[1])
        if len(per_type) < 2 or len(tdc_slots) < 2:
            raise ProfileError('MetadataRegistration fieldOffsets/typeDefinitionsSizes not found')
        fo = max(per_type, key=lambda x: x[1] - x[2] * 0 + (x[2] > 0))
        sizes = [x for x in per_type if x[0] != fo[0]]
        sizes = min(sizes, key=lambda x: x[2])
        out['field_offsets'] = (fo[0], tdc_slots[0])
        out['type_definition_sizes'] = (sizes[0], tdc_slots[1])
        for k in (fo[0], sizes[0]):
            ptrs.pop(k)
        used_counts |= set(tdc_slots[:2])


        tables = []
        for off, p in ptrs.items():
            for stride in (12, 16):
                expected = self.md.header.get('table_strides', {}).get(off)
                if expected and expected != stride:
                    continue
                n = self._int_rows_run(p, stride, 1 << 21)
                if n >= 16:
                    tables.append((off, p, stride, n))
        spec = max((t for t in tables if t[2] == 12), key=lambda t: t[3], default=None)
        gmt = max((t for t in tables if t[2] == 16 and t[0] != (spec[0] if spec else None)), key=lambda t: t[3], default=None)
        if not spec or not gmt:
            raise ProfileError('MetadataRegistration methodSpecs/genericMethodTable not found')
        sc = self._pick_count(counts, used_counts, spec[3])
        used_counts.add(sc[0])
        gc = self._pick_count(counts, used_counts, gmt[3])
        used_counts.add(gc[0])
        out['method_specs'] = (spec[0], sc[0])
        out['generic_method_table'] = (gmt[0], gc[0])
        self.mr_fields = out
        self.mr_counts = counts
        self.spec_layout = self._method_spec_layout(spec[1], sc[1])
        self.gmt_layout = self._gmt_layout(gmt[1], gc[1])
        return out

    def _run(self, ptr: int, check, limit: int = 1 << 21) -> int:
        n = 0
        while n < limit:
            try:
                v = self.q(ptr + n * 8)
            except Exception:
                break
            if not v or not check(v):
                break
            n += 1
        return n

    @staticmethod
    def _pick_count(counts: dict, used: set, run: int) -> tuple[int, int]:
        best = None
        for off, v in counts.items():
            if off in used or not 0 < v <= run:
                continue
            if best is None or v > best[1]:
                best = (off, v)
        if best is None:
            raise ProfileError(f'No registration count matches a table of {run} entries')
        return best

    def _generic_inst_layout_one(self, inst: int, layout) -> bool:
        argc_off, argv_off = layout
        try:
            argc = self.q(inst + argc_off)
            argv = self.q(inst + argv_off)
        except Exception:
            return False
        return 0 < argc <= 64 and self.is_ptr_slot(inst + argv_off) and self.q(argv) in self.type_set

    def _generic_inst_layout(self, p: int):
        for layout in ((0, 8), (8, 0)):
            good = 0
            for i in range(16):
                try:
                    v = self.q(p + i * 8)
                except Exception:
                    break
                good += bool(v) and self._generic_inst_layout_one(v, layout)
            if good == 16:
                return True, layout
        return False, None

    def _generic_class_layout(self, p: int):
        for type_off in (0, 8, 16, 24):
            for inst_off in (0, 8, 16, 24):
                if inst_off == type_off:
                    continue
                if all(self._generic_class_one(self.q(p + i * 8), (type_off, inst_off)) for i in range(16)):
                    return (type_off, inst_off)
        return None

    def _generic_class_one(self, gc: int, layout) -> bool:
        type_off, inst_off = layout
        try:
            return self.q(gc + type_off) in self.type_set and self.q(gc + inst_off) in self.inst_set
        except Exception:
            return False

    def _int_rows_run(self, p: int, stride: int, limit: int) -> int:
        if self.is_ptr_slot(p):
            return 0
        try:
            off = self.elf.va_to_off(p)
        except Exception:
            return 0
        n = min(limit, (len(self.elf.data) - off) // stride)
        raw = np.frombuffer(self.elf.data, '<i4', count=n * stride // 4, offset=off).reshape(n, stride // 4)
        bad = np.nonzero(~np.all((raw >= -1) & (raw < (1 << 22)), axis=1))[0]
        return int(bad[0]) if len(bad) else n

    def _rows(self, p: int, stride: int, count: int) -> np.ndarray:
        off = self.elf.va_to_off(p, stride * count)
        return np.frombuffer(self.elf.data, '<i4', count=count * stride // 4, offset=off).reshape(count, stride // 4).astype(np.int64)

    def _method_spec_layout(self, p: int, count: int) -> dict:
        rows = self._rows(p, 12, count)
        gcm = self.md.md.s(*self.md.md_pick['generic_container'])
        best = None
        for perm in itertools.permutations(range(3)):
            m, ci, mi = (rows[:, k] for k in perm)
            ok = (m >= 0) & (m < self.methods_count)
            if not ok.all():
                continue
            mm = np.where(ok, m, 0)
            score = frac((mi != -1) == (gcm[mm] != -1)) + frac((ci >= -1) & (ci < self.generic_insts_count)) \
                + frac((mi >= -1) & (mi < self.generic_insts_count))
            if best is None or score > best[0]:
                best = (score, perm)
        if best is None:
            raise ProfileError('MethodSpec layout not recovered')
        perm = best[1]
        return {'method_definition': perm[0] * 4, 'class_inst': perm[1] * 4, 'method_inst': perm[2] * 4}

    def _gmt_layout(self, p: int, count: int) -> dict:
        rows = self._rows(p, 16, count)
        cols = list(range(4))
        neg = [frac(rows[:, k] == -1) for k in cols]
        adj = int(np.argmax(neg))
        rest = [k for k in cols if k != adj]
        distinct = {k: len(np.unique(rows[:, k])) for k in rest}
        inv = min(rest, key=lambda k: distinct[k])
        rest.remove(inv)
        gen = max(rest, key=lambda k: distinct[k])
        meth = [k for k in rest if k != gen][0]
        return {'generic_method_index': gen * 4, 'method_index': meth * 4,
                'invoker_index': inv * 4, 'adjustor_thunk_index': adj * 4,
                'max_method_index': int(rows[:, meth].max()), 'max_invoker_index': int(rows[:, inv].max()),
                'max_adjustor_thunk_index': int(rows[:, adj].max())}


    def solve_code_registration(self) -> dict:
        size = 0x80
        if 0 < self.mr - self.cr < size:
            size = self.mr - self.cr
        ptrs, counts = self.region(self.cr, size)
        self.cr_all_ptrs = dict(ptrs)
        out = {}
        used = set()

        mod = None
        for off, p in ptrs.items():
            try:
                if all(self._module_name_off(self.q(p + i * 8)) is not None for i in range(self.images_count)):
                    mod = off
                    break
            except Exception:
                continue
        if mod is None:
            raise ProfileError('CodeRegistration codeGenModules not found')
        cslot = [o for o, v in counts.items() if v == self.images_count]
        if not cslot:
            raise ProfileError('codeGenModulesCount not found')
        out['codegen_modules'] = (mod, cslot[0])
        used.add(cslot[0])
        self.modules_ptr = ptrs.pop(mod)


        interop = None
        for off, p in ptrs.items():
            for stride in (0x38, 0x30, 0x40):
                for toff in range(0, stride, 8):
                    try:
                        if all(self.q(p + i * stride + toff) in self.type_set for i in range(8)):
                            interop = (off, p, stride)
                    except Exception:
                        pass
                if interop:
                    break
            if interop:
                break
        if interop:
            ptrs.pop(interop[0])
            n = 0
            while True:
                try:
                    ok = any(self.q(interop[1] + n * interop[2] + t) in self.type_set for t in range(0, interop[2], 8))
                except Exception:
                    ok = False
                if not ok:
                    break
                n += 1
            ic = self._pick_count(counts, used, n)
            used.add(ic[0])
            out['interop'] = (interop[0], ic[0])


        gmt = self.gmt_layout
        gmp_need = gmt['max_method_index'] + 1
        inv_need = gmt['max_invoker_index'] + 1
        runs = {off: self.exec_run(p, 1 << 21) for off, p in ptrs.items()}

        def exact_count(need):
            cands = [(v, o) for o, v in counts.items() if o not in used and v >= need]
            if not cands:
                raise ProfileError(f'No CodeRegistration count >= {need}')
            return min(cands)[1]

        targets = set(ptrs.values())

        def choose(count, exclude):
            best = None
            for off, p in ptrs.items():
                if off in exclude or runs[off] < min(count, 4096):
                    continue
                score = self.exec_frac(p, count) + (1.0 if p + count * 8 in targets else 0.0)
                if best is None or score > best[0]:
                    best = (score, off)
            if best is None:
                raise ProfileError(f'No executable array of {count} entries in CodeRegistration')
            return best[1]

        islot = exact_count(inv_need)
        used.add(islot)
        inv_off = choose(counts[islot], ())
        out['invoker_pointers'] = (inv_off, islot)
        gslot = exact_count(gmp_need)
        used.add(gslot)
        gmp_off = choose(counts[gslot], (inv_off,))
        out['generic_method_pointers'] = (gmp_off, gslot)
        remaining = {off: p for off, p in ptrs.items() if off not in (inv_off, gmp_off)}
        self.cr_counts = counts
        self.cr_remaining = remaining
        self.cr_used = used
        self.cr_fields = out
        return out

    def _covers(self, p: int, count: int) -> bool:
        try:
            self.q(p + (count - 1) * 8)
            return True
        except Exception:
            return False

    def _adjustor_shaped(self, p: int, count: int) -> float:
        good = total = 0
        for i in range(min(count, 32)):
            try:
                f = self.q(p + i * 8)
            except Exception:
                continue
            if not f:
                continue
            total += 1
            try:
                d0 = decode(self.elf.u32(f), f)
                d1 = decode(self.elf.u32(f + 4), f + 4)
            except Exception:
                continue
            good += bool(d0 and d0[0] == 'addi' and d0[1] == 0 and d0[2] == 0 and d1 and d1[0] in ('b', 'mov', 'addi'))
        return good / total if total else 0.0

    def finish_code_registration(self, reverse_total: int):
        out, counts, used = self.cr_fields, self.cr_counts, self.cr_used
        remaining = dict(self.cr_remaining)
        gcount = self.gmt_layout['max_adjustor_thunk_index'] + 1
        adj = [(self._adjustor_shaped(p, gcount), off) for off, p in remaining.items()] if gcount > 0 else []
        adj = [x for x in adj if x[0] > 0.5]
        if adj:
            off = max(adj)[1]
            out['generic_adjustor_thunks'] = (off, None)
            remaining.pop(off)

        targets = set(self.cr_all_ptrs.values())
        best = None
        for co, v in counts.items():
            if co in used or v <= 0:
                continue
            members = {off for off, p in remaining.items() if p + v * 8 in targets}
            if len(members) >= 2 and (best is None or len(members) > len(best[1])):
                best = (co, members, v)
        if best:
            co, members, v = best
            ordered = sorted(members, key=lambda o: remaining[o])
            virt, rest = ordered[0], ordered[1:]
            out['unresolved_virtual'] = (virt, co)
            if len(rest) >= 1:
                out['unresolved_instance'] = (rest[0], None)
            if len(rest) >= 2:
                out['unresolved_static'] = (rest[1], None)
            used.add(co)
            for o in members:
                remaining.pop(o)
        if reverse_total:
            rslot = [o for o, v in counts.items() if o not in used and v == reverse_total]
            cand_r = [(self.exec_frac(p, reverse_total), off) for off, p in remaining.items()]
            if rslot and cand_r:
                fr, off = max(cand_r)
                if fr > 0.5:
                    out['reverse_pinvoke'] = (off, rslot[0])
                    used.add(rslot[0])
                    remaining.pop(off)
        return out


    def _module_name_off(self, mod: int) -> Optional[int]:
        for off in range(0, 0x88, 8):
            if not self.is_ptr_slot(mod + off):
                continue
            s = self.cstr(self.q(mod + off))
            if s and (s in self.image_names or s.lower().endswith(b'.dll')):
                return off
        return None

    def solve_modules(self) -> dict:
        md = self.md
        mods = [self.q(self.modules_ptr + i * 8) for i in range(self.images_count)]
        name_off = self._module_name_off(mods[0])
        names = [self.cstr(self.q(m + name_off)).decode('utf-8', 'replace') for m in mods]
        img = md.img
        img_names = {}
        nidx = md.img.s(*md.img_pick['name'])
        for i in range(self.images_count):
            end = md.heap_bytes.find(b'\0', int(nidx[i]))
            img_names[md.heap_bytes[int(nidx[i]):end].decode('utf-8', 'replace')] = i
        tstart = img.s(*md.img_pick['type_start'])
        tcount = img.u(*md.img_pick['type_count'])
        mcount = md.td.u(*md.td_pick['methods_count'])
        expect = []
        for n in names:
            i = img_names.get(n)
            if i is None:
                raise ProfileError(f'CodeGenModule {n} has no ImageDefinition')
            expect.append(int(mcount[tstart[i]:tstart[i] + tcount[i]].sum()) if tcount[i] else 0)
        size = 0x88
        slots = list(range(0, size, 4))

        def u32(m, off):
            return self.d(m + off)

        ptr_slots = [o for o in range(0, size, 8) if sum(self.is_ptr_slot(m + o) or self.q(m + o) == 0 for m in mods) == len(mods)
                     and any(self.is_ptr_slot(m + o) for m in mods)]
        count_slot = None
        for o in slots:
            if all(u32(m, o) == e for m, e in zip(mods, expect)) and o not in ptr_slots and o - 4 not in ptr_slots:
                count_slot = o
                break
        if count_slot is None:
            raise ProfileError('CodeGenModule.methodPointerCount not found')
        out = {'name': name_off, 'method_pointer_count': count_slot}
        taken = {name_off}

        def best_ptr(check, exclude):
            best = None
            for o in ptr_slots:
                if o in exclude:
                    continue
                good = total = 0
                for m, e in zip(mods, expect):
                    if not e:
                        continue
                    total += 1
                    try:
                        good += check(self.q(m + o), e)
                    except Exception:
                        pass
                if total and (best is None or good / total > best[0]):
                    best = (good / total, o)
            return best

        mp = best_ptr(lambda p, e: p != 0 and self.exec_frac(p, e) > 0.3, taken)
        out['method_pointers'] = mp[1]
        taken.add(mp[1])
        inv_limit = self.cr_counts[self.cr_fields['invoker_pointers'][1]]

        def inv_check(p, e):
            if not p:
                return False
            off = self.elf.va_to_off(p, e * 4)
            v = np.frombuffer(self.elf.data, '<i4', count=e, offset=off)
            return bool(np.all((v >= -1) & (v < inv_limit)))

        ii = best_ptr(inv_check, taken)
        out['invoker_indices'] = ii[1]
        taken.add(ii[1])


        count_slots = [o for o in slots if o not in out.values() and not any(o in (p, p + 4) for p in ptr_slots)]
        for kind, stride, validator in (('adjustor_thunks', 16, self._thunk_layout),
                                        ('reverse_pinvoke', 24, self._reverse_layout),
                                        ('rgctx_ranges', 12, self._range_layout),
                                        ('rgctxs', 16, self._rgctx_layout)):
            best = None
            for co in count_slots:
                counts = [u32(m, co) for m in mods]
                if not any(counts) or max(counts) > 1 << 20:
                    continue
                for po in ptr_slots:
                    if po in taken:
                        continue
                    layout = validator([(self.q(m + po), c) for m, c in zip(mods, counts) if c])
                    if layout is not None:
                        score = sum(1 for c in counts if c)
                        if best is None or score > best[0]:
                            best = (score, co, po, layout)
            if best:
                _, co, po, layout = best
                out[kind] = {'count': co, 'pointer': po, 'layout': layout}
                taken.add(po)
                count_slots.remove(co)
        self.module_layout = out
        self.module_reverse_total = sum(u32(m, out['reverse_pinvoke']['count']) for m in mods) if 'reverse_pinvoke' in out else 0
        return out

    def _thunk_layout(self, items):
        for fn_off, tok_off in ((0, 8), (8, 0)):
            ok = True
            for p, c in items[:64]:
                for i in (0, c - 1):
                    try:
                        fn = self.q(p + i * 16 + fn_off)
                        tok = self.q(p + i * 16 + tok_off)
                    except Exception:
                        ok = False
                        break
                    if not self.is_exec(fn) or tok >> 24 != 0x06 or tok > 0xFFFFFFFF:
                        ok = False
                        break
                if not ok:
                    break
            if ok and items:
                return {'method': fn_off, 'token': tok_off}
        return None

    def _reverse_layout(self, items):
        for ptr_off in (0, 8, 16):
            dw = [o for o in range(0, 24, 4) if o not in (ptr_off, ptr_off + 4)]
            for tok_off in dw:
                ok = True
                for p, c in items[:64]:
                    for i in (0, c - 1):
                        try:
                            tok = self.d(p + i * 24 + tok_off)
                            fn = self.q(p + i * 24 + ptr_off)
                        except Exception:
                            ok = False
                            break
                        if tok >> 24 != 0x06 or not (fn == 0 or self.mapped(fn)):
                            ok = False
                            break
                    if not ok:
                        break
                if ok and items:
                    others = [o for o in dw if o != tok_off]
                    idx_vals = {o: [self.d(p + i * 24 + o) for p, c in items for i in range(c)] for o in others}
                    index_off = max(others, key=lambda o: len(set(idx_vals[o])))
                    others.remove(index_off)
                    gmi = max(others, key=lambda o: sum(v != 0 for v in idx_vals[o]))
                    return {'method': ptr_off, 'token': tok_off, 'index': index_off, 'generic_method_index': gmi}
        return None

    def _range_layout(self, items):
        for tok_off in (0, 4, 8):
            rest = [o for o in (0, 4, 8) if o != tok_off]
            ok = True
            mins = {o: 1 << 30 for o in rest}
            for p, c in items[:128]:
                try:
                    rows = [(self.d(p + i * 12 + tok_off), self.elf.i32(p + i * 12 + rest[0]),
                             self.elf.i32(p + i * 12 + rest[1])) for i in range(min(c, 64))]
                except Exception:
                    ok = False
                    break
                if not all((t >> 24) in (0x02, 0x06) for t, _, _ in rows):
                    ok = False
                    break
                if not all(0 <= x < 1 << 20 and 0 <= y < 1 << 20 for _, x, y in rows):
                    ok = False
                    break
                mins[rest[0]] = min(mins[rest[0]], min(x for _, x, _ in rows))
                mins[rest[1]] = min(mins[rest[1]], min(y for _, _, y in rows))
            if ok and items:
                so = min(rest, key=lambda o: mins[o])
                lo = [o for o in rest if o != so][0]
                return {'token': tok_off, 'start': so, 'length': lo}
        return None

    def _rgctx_layout(self, items):
        for kind_off in (0, 8):
            ok = True
            for p, c in items[:64]:
                for i in (0, c - 1):
                    try:
                        k = self.q(p + i * 16 + kind_off)
                    except Exception:
                        ok = False
                        break
                    if not 1 <= k <= 8:
                        ok = False
                        break
                if not ok:
                    break
            if ok and items:
                return {'type': kind_off, 'data': 8 - kind_off}
        return None

    def solve(self) -> dict:
        mr = self.solve_metadata_registration()
        cr = self.solve_code_registration()
        mods = self.solve_modules()
        cr = self.finish_code_registration(self.module_reverse_total)
        return {
            'metadata_registration': mr, 'code_registration': cr, 'codegen_module': mods,
            'generic_inst': {'type_argc': self.inst_layout[0], 'type_argv': self.inst_layout[1]},
            'generic_class': {'type': self.class_layout[0], 'class_inst': self.class_layout[1]},
            'method_spec': self.spec_layout, 'generic_method_table': self.gmt_layout,
        }


def build_profile(elf) -> dict:
    code = Code(elf)
    roots = find_roots(elf, code)
    anchors = code_anchors(elf, code, roots)
    header = solve_header_sections(elf, roots['metadata_va'])
    apply_layout(elf, header)
    md = MetadataSolver(elf, roots, anchors, header)
    profile = md.solve()
    rt = RuntimeSolver(elf, roots, anchors, md)
    profile['runtime'] = rt.solve()
    profile['code_registration_va'] = roots['code_registration']
    profile['metadata_registration_va'] = roots['metadata_registration']
    profile['solver'] = md
    return profile



api_patterns = {
    "array_class_get": [
        "mov b sub stp stp stp adrp mov add ldr bl str str adrp add mov",
        "mov b sub stp stp stp adrp mov add ldr bl str str adrp add add"
    ],
    "array_element_size": [
        "ldr ret ldr ret str stp stp stp stp mov mov mov bl mov bl ldrb"
    ],
    "array_length": [
        "ldr ret str stp stp stp stp mov mov mov bl mov bl ldrb cmp b.ne"
    ],
    "array_new": [
        "stp mov mov bl mov ldp b str stp stp mov mov bl lsr cbnz mov"
    ],
    "array_new_specific": [
        "str stp stp mov mov bl lsr cbnz mov bl mov mul ldrb tbnz add bl"
    ],
    "assembly_get_image": [
        "ldr ret stp stp stp stp ldr cmp b.lt mov mov mov mov mov mov mov"
    ],
    "class_array_element_size": [
        "stp stp mov adrp add add ldrb sub cmp b.hi adr ldrb add br mov bl",
        "stp stp mov adrp add add ldr ubfx sub cmp b.hi adr ldrb add br mov",
        "stp stp mov adrp add add ldrh ubfx sub cmp b.hi adr ldrb add br mov"
    ],
    "class_enum_basetype": [
        "ldr add cmp csel ret cbz str stp ldr mov mov cbz ldrh mov ldr add"
    ],
    "class_get_assemblyname": [
        "ldr ldr ret str stp stp stp ldrb ldr mov mov lsr tst csel cbz ldr"
    ],
    "class_get_declaring_type": [
        "ldr ret str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldrb cmp b.eq cmp",
        "ldr ret str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldr ubfx cmp b.eq",
        "ldr ret str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldrh ubfx cmp b.eq"
    ],
    "class_get_element_class": [
        "ldr ret ldr add cmp csel ret cbz str stp ldr mov mov cbz ldrh mov"
    ],
    "class_get_field_from_name": [
        "sub stp stp cbz mov mov str add mov bl cbz mov bl mov mov bl",
        "stp stp cbz mov mov mov cbz ldr ldrh add add cmp b.hs cbnz b mov"
    ],
    "class_get_fields": [
        "cbz str stp ldr mov mov cbz ldrh mov ldr add umaddl cmp b.lo b mov",
        "cbz str stp ldr mov mov cbz ldr ldrh add add cmp b.lo b mov ret"
    ],
    "class_get_image": [
        "ldr ret ldrb tbnz mov ret adrp add mov mov mov b b stp mov bl"
    ],
    "class_get_methods": [
        "cbz str stp ldr mov mov cbz ldr ldrh add add cmp b.lo b mov ret"
    ],
    "class_get_name": [
        "ldr ret ldr ret cbz str stp ldr mov cbz mov b mov ret ldr mov"
    ],
    "class_get_namespace": [
        "ldr ret cbz str stp ldr mov cbz mov b mov ret ldr mov cbz ldr"
    ],
    "class_get_nested_types": [
        "cbz str stp ldr mov cbz mov b mov ret ldr mov cbz ldr ldrh add"
    ],
    "class_get_parent": [
        "ldr ret cbz str stp ldr mov mov cbz ldrh mov ldr add umaddl cmp b.lo"
    ],
    "class_instance_size": [
        "ldr ret cbz str stp ldr mov mov cbz ldr ldrh add add cmp b.lo b"
    ],
    "class_is_generic": [
        "ldrb and ret ldr cmp cset ret ldrb tbnz mov ret ldr cmp cset ret stp"
    ],
    "domain_get": [
        "str stp adrp ldr cbnz mov mov bl adrp mov ldr str ldr bl mov add"
    ],
    "field_get_flags": [
        "ldr ldrh ret ldrsw ret ldrsw ldr mov mov add mov b str stp stp stp",
        "ldr ldr ubfx ret ldrsw ret ldrsw ldr mov mov add mov b stp stp stp",
        "ldr ldr ubfx ret ldrsw ret ldrsw ldr mov mov add mov b str stp stp"
    ],
    "field_get_name": [
        "ldr ret ldr ret ldr ldrh ret ldrsw ret ldrsw ldr mov mov add mov b",
        "ldr ret ldr ret ldr ldr ubfx ret ldrsw ret ldrsw ldr mov mov add mov"
    ],
    "field_get_offset": [
        "ldrsw ret ldrsw ldr mov mov add mov b str stp stp stp ldr mov mov",
        "ldrsw ret ldrsw ldr mov mov add mov b stp stp stp ldr mov mov tbnz",
        "ldrsw ret ldrsw ldr mov mov add mov b str stp stp stp ldrb mov mov"
    ],
    "field_get_parent": [
        "ldr ret ldr ldrh ret ldrsw ret ldrsw ldr mov mov add mov b str stp",
        "ldr ret ldr ldr ubfx ret ldrsw ret ldrsw ldr mov mov add mov b stp",
        "ldr ret ldr ldr ubfx ret ldrsw ret ldrsw ldr mov mov add mov b str"
    ],
    "field_get_type": [
        "ldr ret b mov ret ldrsw ldr mov add mov b mov b str stp stp"
    ],
    "field_get_value": [
        "ldrsw ldr mov mov add mov b str stp stp stp ldr mov mov tbnz mov",
        "ldrsw ldr mov mov add mov b stp stp stp ldr mov mov tbnz mov mov",
        "ldrsw ldr mov mov add mov b str stp stp stp ldrb mov mov tbnz add"
    ],
    "free": [
        "adrp ldr br adrp ldr br adrp ldr br adrp ldr br adrp ldr br ldr"
    ],
    "gc_get_heap_size": [
        "b b b str add bl cbnz add bl cmp b.hs ldr ret bl bl str"
    ],
    "gc_get_used_size": [
        "stp bl mov bl sub ldp ret b b b str add bl cbnz add bl"
    ],
    "get_corlib": [
        "adrp add ldr ret str stp bl ldp mov mov mov bl adrp cmp ldr add"
    ],
    "memory_pool_get_region_size": [
        "adrp ldr ret str stp adrp mov stp ldr str bl ldp ldr ret mov mov"
    ],
    "method_get_class": [
        "ldr ret b ldr ret stp stp stp stp cmp b.lt mov ldr ldr mov mov"
    ],
    "method_get_from_reflection": [
        "ldr ret sub str stp stp mov mov cbnz ldr adrp mov add ldr stp str"
    ],
    "method_get_name": [
        "ldr ret sub stp stp stp ldr mov mov stp str mov bl ldrb tbz ldr"
    ],
    "method_get_object": [
        "sub str stp stp mov mov cbnz ldr adrp mov add ldr stp str bl tbz"
    ],
    "method_get_param": [
        "ldrb cmp b.ls ldr ldr ret mov ret ldrb cmp b.ls sub stp ldrb mov tbz"
    ],
    "method_get_param_count": [
        "ldrb ret ldrb cmp b.ls ldr ldr ret mov ret ldrb cmp b.ls sub stp ldrb"
    ],
    "method_get_return_type": [
        "ldr ret ldr ret sub stp stp stp ldr mov mov stp str mov bl ldrb"
    ],
    "method_has_attribute": [
        "b ldr ret stp stp stp stp cmp b.lt mov ldr ldr mov mov ldr ldr"
    ],
    "method_is_generic": [
        "ldrb and ret ldrb ubfx ret ldrb and cmp b.ne ldr ldr cmp cset ret mov",
        "ldrb ubfx ret ldrb and ret ldrb tbz ldrb tbnz ldr ldr cmp cset ret mov",
        "ldrb ubfx ret ldrb and ret ldrb and cmp b.ne ldr ldr cmp cset ret mov"
    ],
    "method_is_inflated": [
        "ldrb ubfx ret ldrb and cmp b.ne ldr ldr cmp cset ret mov ret ldr cbz",
        "ldrb and ret ldrb tbz ldrb tbnz ldr ldr cmp cset ret mov ret ldr cbz",
        "ldrb and ret ldrb and cmp b.ne ldr ldr cmp cset ret mov ret ldr cbz"
    ],
    "method_is_instance": [
        "ldrh tst cset ret ldrb ret ldrb cmp b.ls ldr ldr ret mov ret ldrb cmp"
    ],
    "object_get_class": [
        "ldr ret ubfx mov movk mul ret str stp ldrh mov and cmp b.ne ldr ldrb"
    ],
    "object_get_virtual_method": [
        "str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldrb cmp b.eq cmp b.ne ldr",
        "str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldr ubfx cmp b.eq cmp b.ne",
        "str stp ldrh mov and cmp b.ne ldr ldrb tbnz ldrh ubfx cmp b.eq cmp b.ne"
    ],
    "object_unbox": [
        "add ret stp stp ldr mov mov mov mov add bl ldr ldr sub cbz add"
    ],
    "register_log_callback": [
        "adrp str ret adrp nop adr ldr cmp cset ret ldp adrp add ldr ldr str"
    ],
    "runtime_invoke": [
        "str stp stp mov mov mov mov cbz str ldrh tbz ldr cbz ldr cbnz bl"
    ],
    "runtime_invoke_convert_args": [
        "stp stp stp stp stp stp mov sub mrs mov mov ldr mov mov mov stur"
    ],
    "runtime_object_init_exception": [
        "stp stp mov ldr mov adrp add mov bl ldr mov ldrb tbz mov bl mov"
    ],
    "runtime_unhandled_exception_policy_set": [
        "adrp str ret sub stp stp mov bl bl adrp add mov ldr adrp add str"
    ],
    "set_config_dir": [
        "mov adrp add b sub stp mov add bl add bl ldrb tbz ldr bl ldp"
    ],
    "set_memory_callbacks": [
        "ldp adrp add ldr ldr str stp str ret adrp ldr br adrp ldr br adrp"
    ],
    "set_temp_dir": [
        "mov adrp add b sub str stp stp adrp add mov ldrb ldr lsr tst csel"
    ],
    "shutdown": [
        "sub str stp adrp add mov bl adrp ldr sub cmp str b.gt adrp ldr adrp"
    ],
    "string_chars": [
        "add ret ldr ret stp mov ldr ldr cbz bl ldr ldr ldp b ldp ret"
    ],
    "string_intern": [
        "sub stp stp adrp mov ldr cbnz mov bl mov bl adrp add mov mov bl"
    ],
    "string_length": [
        "ldr ret stp mov ldr ldr cbz bl ldr ldr ldp b ldp ret stp stp"
    ],
    "string_new": [
        "stp mov bl mov mov ldp b sub stp stp mov add add bl ldrb ldp"
    ],
    "string_new_len": [
        "sub stp stp mov add add bl ldrb ldp orr lsr tst csel csel mov bl"
    ],
    "string_new_wrapper": [
        "stp mov bl mov mov ldp b stp stp mov mov mov bl mov bl sbfiz"
    ],
    "thread_attach": [
        "stp stp adrp mov ldr ldr mov bl mov cbnz bl bl bl adrp mov ldr"
    ],
    "thread_current": [
        "adrp ldr ldr b str adrp ldr ldr bl ldr ldr ldr ret sub stp stp"
    ],
    "thread_detach": [
        "str mov bl ldr b mov ldr cbz str b ret stp ldr cbz ldr bl"
    ],
    "type_get_class_or_element_class": [
        "ldrb cmp b.eq cmp b.ne ldr ldr b ldr mov b stp ldr mov mov and",
        "ldr ubfx cmp b.eq cmp b.ne ldr ldr b ldr mov b stp ldr mov and",
        "ldrh ubfx cmp b.eq cmp b.ne ldr ldr b ldr mov b stp ldrh mov and"
    ],
    "type_get_object": [
        "sub stp adrp stp add ldr mov bl tbz ldr b adrp add ldr bl mov"
    ],
    "type_get_type": [
        "ldrb ret sub str stp stp stp stp stp ldrb mov mov mov mov cmp b.le",
        "ldr ubfx ret sub str stp stp stp stp ldr mov mov mov mov ubfx cmp",
        "ldrh ubfx ret sub str stp stp stp stp ldrh mov mov mov mov ubfx cmp"
    ]
}

FAMILIES = re.compile(
    rb'(?P<init>.....C.C..R)BBB(?P<command>...B)B{5,12}'
    rb'(?P<arrays>B{3,6})[.]R[.]R(?P<elements>B{5,12})'
    rb'(?P<from_type>[.]B)(?P<from_name>.{5,12}C.{3,6}C.{5,9}B.{12,20}R)'
    rb'(?P<classes>B{6,16})(?P<flags>..R..R.R..R.{5,10}R.RB.B)'
    rb'(?P<type>.RB..RBB.R)(?P<domain>B.B..CBB)'
    rb'.{20,42}R.(?P<fields>B{12,28}).{8,18}RB..'
    rb'(?P<methods>B{12,28})(?P<new>.C.R)CC.(?P<strings>B{14,30})[.]R'
    rb'(?P<reflection>.{25,40}R.{6,12}R)..R.R(?P<byref>..R)(?P<attrs>.C..R).RBBR'
)
def scan(words, va):
    cs = Cs(CS_ARCH_ARM64, 0)
    catalog = defaultdict(set)
    for key, variants in api_patterns.items():
        for variant in variants:
            catalog[variant].add(key)
    tokens = np.full(len(words), ord('.'), dtype='u1')
    op = words >> 26
    tokens[op == 5] = ord('B')
    tokens[op == 37] = ord('C')
    tokens[words == 0xd65f03c0] = ord('R')
    for match in FAMILIES.finditer(tokens.tobytes()):
        rows = {}

        def target(index):
            insn = int(words[index])
            if insn >> 26 not in (5, 37):
                raise ValueError('Expected ARM64 B/BL')
            displacement = ((insn & 0x3ffffff) ^ 0x2000000) - 0x2000000
            return va + 4 * (index + displacement)

        def add(name, start, branch=None):
            addr = target(branch) if branch is not None else None
            rows[name] = (va + 4 * start, addr, 'inferred')

        def body(addr, count=16):
            offset = (addr - va) // 4
            if offset < 0 or offset >= len(words):
                return []
            return list(cs.disasm(words[offset:offset+count].tobytes(), addr))

        def unique_region(anchor, pattern, name, limit=80):
            ops = body(rows[anchor][1], limit)
            seq = [x.mnemonic for x in ops]
            wanted = pattern.split()
            hits = [x.address for j, x in enumerate(ops) if seq[j:j+len(wanted)] == wanted]
            if len(hits) == 1:
                rows[name] = (None, hits[0], 'inferred local signature')


        candidates = defaultdict(list)
        for j in range(match.start(), match.end()):
            if op[j] != 5:
                continue
            addr = target(j)
            ops = body(addr)
            fingerprint = ' '.join(x.mnemonic for x in ops)
            for name in catalog.get(fingerprint, ()):
                if name in ('class_get_methods', 'class_get_fields'):
                    pointer_step = any(x.mnemonic == 'add' and x.op_str == 'x8, x8, #8' for x in ops)
                    if pointer_step != (name == 'class_get_methods'):
                        continue
                candidates[name].append((va + j*4, addr, 'inferred target signature'))
        for name, hits in candidates.items():
            if len(hits) == 1:
                rows[name] = hits[0]

        add('init', match.start('init'))
        i = match.start('command')
        add('set_commandline_arguments', i, i + match['command'].index(b'B'))
        i = match.start('from_type')
        add('class_from_il2cpp_type', i, i + 1)
        i = match.end('flags') - 2
        if target(i + 1) == rows['class_from_il2cpp_type'][1]:
            add('class_from_type', i, i + 1)
        i = match.start('from_name')
        add('class_from_name', i, i + match['from_name'].index(b'B'))
        i = match.start('flags')
        add('class_is_valuetype', i)
        add('class_is_blittable', i + 3)
        add('class_get_flags', i + 6)
        add('class_is_abstract', i + 8)
        add('class_is_interface', i + 11)
        i = match.start('type')
        add('class_get_type', i)
        add('class_is_enum', i + 3)
        add('class_get_rank', i + 8)
        i = match.start('domain')
        add('domain_assembly_open', i + 1, i + 2)
        i = match.start('reflection')
        add('type_get_reflection_name', i)
        rows['type_is_byref'] = (va + 4*match.start('byref'), None, 'inferred; bit meaning unverified')


        for name, expected in {
            'string_length': ('ldr', 'w0, [x0, #0x10]'),
            'string_chars': ('add', 'x0, x0, #0x14'),
            'object_unbox': ('add', 'x0, x0, #0x10'),
            'object_get_class': ('ldr', 'x0, [x0]'),
            'array_length': ('ldr', 'w0, [x0, #0x18]'),
        }.items():
            if name in rows:
                ins = body(rows[name][1], 2)
                if len(ins) != 2 or (ins[0].mnemonic, ins[0].op_str) != expected or ins[1].mnemonic != 'ret':
                    del rows[name]
        if 'method_get_param_count' in rows and 'method_get_param' in rows:
            count, param = (body(rows[k][1], 1)[0] for k in ('method_get_param_count', 'method_get_param'))
            if count.op_str.partition(', ')[2] != param.op_str.partition(', ')[2]:
                del rows['method_get_param_count'], rows['method_get_param']

        i = match.start('new')
        add('object_new', i, i + 1)
        j = (target(i + 1) - va) // 4
        if 0 <= j < len(words) and int(words[j]) >> 26 == 5:
            rows['object_new'] = (va + i * 4, target(j), f'inferred via VA 0x{va+j*4:X}')


        for name, pattern in {
            'class_get_interfaces': 'b40001c1 f81e0ffe a9014ff4 f9400028 aa0103f3 aa0003f4 b4000148 * * 91002108 8b0a0d29 eb09011f 54000123 1400000b aa1f03e0 d65f03c0',
            'class_get_method_from_name': '2a1f03e3 aa1f03e4 14000003 aa1f03e4 14000001 d10183ff a9016ffe a90267fa',
            'resolve_icall': 'a9bf4ffe aa0003f3 BL b4000060 a8c14ffe d65f03c0 aa1303e0 BL aa1f03e1 BL * B',
        }.items():
            parts = pattern.split()
            hits = np.flatnonzero(words == int(parts[0], 16))
            hits = hits[hits <= len(words) - len(parts)]
            for k, part in enumerate(parts):
                if part in ('B', 'BL'):
                    hits = hits[op[hits+k] == (5 if part == 'B' else 37)]
                elif part != '*':
                    hits = hits[words[hits+k] == int(part, 16)]
            addresses = {va + 4 * int(h) for h in hits}
            if name == 'class_get_interfaces':
                methods = rows.get('class_get_methods', (None, None))[1]
                if methods not in addresses:
                    continue
                addresses.remove(methods)
            if len(addresses) == 1:
                rows[name] = (None, addresses.pop(), 'inferred signature')
        if 'field_get_type' in rows:
            unique_region('field_get_type', 'str stp stp ldr mov mov ldrb tbnz', 'field_static_get_value')
            unique_region('field_get_type', 'stp stp mov ldr mov bl ldr cmn', 'field_static_set_value')
        if 'method_get_param' in rows:
            unique_region('method_get_param', 'ldrb cmp b.ls sub stp ldrb mov', 'method_get_param_name', 32)
        if 'string_new_wrapper' in rows:
            unique_region('string_new_wrapper', 'stp stp mov mov mov bl mov bl sbfiz mov bl ldp mov ldp ret',
                          'string_new_utf16', 48)
        if 'string_new_len' in rows:

            for key in ('string_new', 'string_new_wrapper'):
                if key not in rows or not any(x.mnemonic == 'b' and int(x.op_str[1:],16) == rows['string_new_len'][1]
                                              for x in body(rows[key][1], 7)):
                    rows.pop('string_new_len')
                    break
        if 'free' in rows:
            funcs = body(rows['free'][1] - 24, 9)
            if [x.mnemonic for x in funcs] == ['adrp', 'ldr', 'br'] * 3 and [x.op_str for x in funcs[2::3]] == ['x1','x2','x1']:
                rows['alloc'] = (None, funcs[0].address, 'inferred allocator dispatch')

        branches = np.flatnonzero(op == 5)
        destinations = branches + ((words[branches] & 0x3ffffff).astype('i') ^ 0x2000000) - 0x2000000

        def alternate_entries(key):
            wrapper, impl, _ = rows[key]
            return [int(h) for h in branches[destinations == (impl - va) // 4]
                    if va + int(h)*4 != wrapper and 0 < h < len(op)-1]

        if 'object_unbox' in rows:
            hits = [h for h in alternate_entries('object_unbox') if op[h-1] == op[h+1] == 5
                    and [x.mnemonic for x in body(target(h-1), 5)] == ['stp','stp','stp','ldrb','mov']]
            if len(hits) == 1:
                add('value_box', hits[0]-1, hits[0]-1)
        if 'method_get_class' in rows:
            hits = alternate_entries('method_get_class')
            if len(hits) == 1:
                rows['method_get_declaring_type'] = (va + hits[0]*4, target(hits[0]),
                                                       'inferred alias of method_get_class')
        if rows:
            yield rows


def extract(path):
    named, candidates, ranges = {}, [], []
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        base = min(s['p_vaddr'] for s in loads)
        for seg in loads:
            if not seg['p_flags'] & 1:
                continue
            va, size = seg['p_vaddr'], seg['p_filesz']
            ranges.append((va, va + size))
            if elf['e_machine'] == 'EM_AARCH64' and elf.little_endian:
                candidates.extend(scan(np.frombuffer(seg.data(), '<u4', size // 4), va))
        for table in elf.iter_sections():
            if isinstance(table, SymbolTableSection):
                for symbol in table.iter_symbols():
                    if symbol['st_info']['type'] == 'STT_FUNC' and symbol.name.startswith('il2cpp_') and symbol['st_shndx'] != 'SHN_UNDEF':
                        named[symbol.name[7:]] = (symbol['st_value'], None, table.name)
    rows = candidates[0] if len(candidates) == 1 else {}
    rows.update(named)
    if not rows:
        raise ValueError(f'No named API and {len(candidates)} matching wrapper blocks (expected one)')
    lines = ['name\twrapper\tinternal']
    for name, (wrapper, internal, _) in sorted(rows.items()):
        values = []
        for addr in (wrapper, internal):
            if addr is None:
                values.append('')
                continue
            if not any(lo <= addr < hi for lo, hi in ranges):
                raise ValueError(f'Non-executable address for {name}')
            values.append(f'0x{addr-base:X}')
        lines.append('\t'.join(['il2cpp_' + name, *values]))
    return '\n'.join(lines) + '\n'





def align4(x: int) -> int:
    return (x + 3) & ~3


class ELF64:
    PT_LOAD = 1

    def __init__(self, path: Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if self.data[:4] != b"\x7fELF":
            raise ValueError("Not an ELF file")
        if self.data[4] != 2:
            raise ValueError("Only ELF64 is supported")
        if self.data[5] != 1:
            raise ValueError("Only little-endian ELF is supported")

        self.e_type = self.u16_file(0x10)
        self.e_phoff = self.u64_file(0x20)
        self.e_shoff = self.u64_file(0x28)
        self.e_phentsize = self.u16_file(0x36)
        self.e_phnum = self.u16_file(0x38)
        self.e_shentsize = self.u16_file(0x3A)
        self.e_shnum = self.u16_file(0x3C)
        self.e_shstrndx = self.u16_file(0x3E)

        self.loads = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type = self.u32_file(off + 0x00)
            if p_type != self.PT_LOAD:
                continue
            p_flags = self.u32_file(off + 0x04)
            p_offset = self.u64_file(off + 0x08)
            p_vaddr = self.u64_file(off + 0x10)
            p_filesz = self.u64_file(off + 0x20)
            p_memsz = self.u64_file(off + 0x28)
            self.loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))

        if not self.loads:
            raise ValueError("ELF has no PT_LOAD segments")

        self.relocated_u64 = {}
        self._load_relative_relocations()

    def u16_file(self, off: int) -> int:
        return struct.unpack_from("<H", self.data, off)[0]

    def u32_file(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def u64_file(self, off: int) -> int:
        return struct.unpack_from("<Q", self.data, off)[0]

    def _load_relative_relocations(self) -> None:
        if not self.e_shoff or not self.e_shnum or not self.e_shentsize:
            return
        SHT_RELA = 4
        R_AARCH64_RELATIVE = 1027
        for i in range(self.e_shnum):
            sh = self.e_shoff + i * self.e_shentsize
            if sh + 0x40 > len(self.data):
                break
            if self.u32_file(sh + 0x04) != SHT_RELA:
                continue
            sh_offset = self.u64_file(sh + 0x18)
            sh_size = self.u64_file(sh + 0x20)
            sh_entsize = self.u64_file(sh + 0x38) or 24
            if sh_entsize < 24:
                continue
            off = sh_offset
            end = min(sh_offset + sh_size, len(self.data))
            while off + 24 <= end:
                r_offset = self.u64_file(off + 0x00)
                r_info = self.u64_file(off + 0x08)
                r_addend = struct.unpack_from("<q", self.data, off + 0x10)[0]
                if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
                    self.relocated_u64[r_offset] = r_addend & 0xFFFFFFFFFFFFFFFF
                off += sh_entsize

    def va_to_off(self, va: int, size: int = 1) -> int:
        for p_vaddr, p_offset, p_filesz, p_memsz, _ in self.loads:
            if p_vaddr <= va and va + size <= p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        raise ValueError(f"VA 0x{va:X} (size {size}) is not file-backed")

    def read(self, va: int, size: int) -> bytes:
        off = self.va_to_off(va, size)
        return self.data[off:off + size]

    def u8(self, va: int) -> int:
        return self.read(va, 1)[0]

    def u16(self, va: int) -> int:
        return struct.unpack("<H", self.read(va, 2))[0]

    def i16(self, va: int) -> int:
        return struct.unpack("<h", self.read(va, 2))[0]

    def u32(self, va: int) -> int:
        return struct.unpack("<I", self.read(va, 4))[0]

    def i32(self, va: int) -> int:
        return struct.unpack("<i", self.read(va, 4))[0]

    def u64(self, va: int) -> int:
        relocated = self.relocated_u64.get(va)
        if relocated is not None:
            return relocated
        return struct.unpack("<Q", self.read(va, 8))[0]

    def cstr(self, va: int, max_len: int = 0x10000) -> str:
        off = self.va_to_off(va)
        end = self.data.find(b"\0", off, min(len(self.data), off + max_len))
        if end < 0:
            end = min(len(self.data), off + max_len)
        raw = self.data[off:end]
        return raw.decode("utf-8", errors="replace")


def _sample_indices(count: int, limit: int = 32) -> list[int]:
    if count <= 0:
        return []
    if count <= limit:
        return list(range(count))
    head = list(range(min(8, count)))
    tail = [count - 1 - i for i in range(min(4, count))]
    middle = [int(i * (count - 1) / (limit - 1)) for i in range(limit)]
    return sorted(set(head + tail + middle))


def _is_file_backed(elf: ELF64, va: int, size: int = 1) -> bool:
    try:
        elf.va_to_off(va, size)
        return True
    except Exception:
        return False


@dataclass
class TypeDef:
    index: int
    name_index: int
    namespace_index: int
    type_index: int
    declaring_type_index: int
    parent_index: int
    generic_container_index: int
    flags: int
    bitfield: int
    token: int
    field_start: int
    field_count: int
    method_start: int
    method_count: int
    event_start: int
    event_count: int
    property_start: int
    property_count: int
    nested_types_start: int
    nested_type_count: int
    interfaces_start: int
    interfaces_count: int
    vtable_start: int
    vtable_count: int
    interface_offsets_start: int
    interface_offsets_count: int
    name: str = ""
    namespace: str = ""


@dataclass
class MethodDef:
    index: int
    name_index: int
    declaring_type: int
    return_type: int
    aux: int
    parameter_start: int
    parameter_count: int
    generic_container_index: int
    token: int
    flags: int
    iflags: int
    slot: int
    name: str = ""


@dataclass
class FieldDef:
    index: int
    name_index: int
    type_index: int
    token: int
    name: str = ""


@dataclass
class ParamDef:
    index: int
    name_index: int
    type_index: int
    token: int
    name: str = ""


@dataclass
class GenericContainer:
    index: int
    owner_index: int
    type_argc: int
    is_method: int
    generic_parameter_start: int


@dataclass
class GenericParameter:
    index: int
    owner_container_index: int
    name_index: int
    constraints_start: int
    constraints_count: int
    num: int
    flags: int
    name: str = ""


@dataclass
class ImageDef:
    index: int
    name_index: int
    assembly_index: int
    type_start: int
    type_count: int
    exported_type_start: int
    exported_type_count: int
    entry_point_index: int
    token: int
    custom_attribute_start: int
    custom_attribute_count: int
    name: str = ""


TYPEDEF_FIELDS = {
    'name_index': 'name', 'namespace_index': 'namespace', 'type_index': 'byval_type',
    'declaring_type_index': 'declaring_type', 'parent_index': 'parent',
    'generic_container_index': 'generic_container', 'flags': 'flags', 'bitfield': 'bitfield',
    'token': 'token',
    'field_start': 'fields_start', 'field_count': 'fields_count',
    'method_start': 'methods_start', 'method_count': 'methods_count',
    'event_start': 'events_start', 'event_count': 'events_count',
    'property_start': 'properties_start', 'property_count': 'properties_count',
    'nested_types_start': 'nested_types_start', 'nested_type_count': 'nested_types_count',
    'interfaces_start': 'interfaces_start', 'interfaces_count': 'interfaces_count',
    'vtable_start': 'vtable_methods_start', 'vtable_count': 'vtable_methods_count',
    'interface_offsets_start': 'interface_offsets_start', 'interface_offsets_count': 'interface_offsets_count',
}
METHOD_FIELDS = {
    'name_index': 'name', 'declaring_type': 'declaring_type', 'return_type': 'return_type',
    'aux': 'return_parameter_token', 'parameter_start': 'parameter_start',
    'parameter_count': 'parameter_count', 'generic_container_index': 'generic_container',
    'token': 'token', 'flags': 'flags', 'iflags': 'iflags', 'slot': 'slot',
}
FIELD_FIELDS = {'name_index': 'name', 'type_index': 'type', 'token': 'token'}
GC_FIELDS = {'owner_index': 'owner_index', 'type_argc': 'type_argc', 'is_method': 'is_method',
             'generic_parameter_start': 'generic_parameter_start'}
GP_FIELDS = {'owner_container_index': 'owner_index', 'name_index': 'name',
             'constraints_start': 'constraints_start', 'constraints_count': 'constraints_count',
             'num': 'num', 'flags': 'flags'}
IMAGE_FIELDS = {
    'name_index': 'name', 'assembly_index': 'assembly_index', 'type_start': 'type_start',
    'type_count': 'type_count', 'exported_type_start': 'exported_type_start',
    'exported_type_count': 'exported_type_count', 'entry_point_index': 'entry_point_index',
    'token': 'token', 'custom_attribute_start': 'custom_attribute_start',
    'custom_attribute_count': 'custom_attribute_count',
}


class ProtectedMetadata:
    def __init__(self, elf: ELF64, profile: dict):
        self.elf = elf
        self.profile = profile
        self.base = profile['metadata_va']
        self.records = profile['records']
        self.blobs = profile['blobs']
        heap = self.blobs['string']
        self.string_off = heap['offset']
        size = heap['size'] or len(profile['solver'].heap_bytes)
        self.heap = profile['solver'].heap_bytes[:size] if heap['size'] else profile['solver'].heap_bytes
        self.type_defs: list[TypeDef] = []
        self.images: list[ImageDef] = []
        self.generic_containers: list[GenericContainer] = []
        self.generic_params: list[GenericParameter] = []
        self.type_index_to_typedef: dict[int, TypeDef] = {}


    def str(self, index: int) -> str:
        if index < 0 or index >= len(self.heap):
            return ""
        end = self.heap.find(b'\0', index)
        return self.heap[index:end if end >= 0 else len(self.heap)].decode('utf-8', errors='replace')

    def count(self, name: str) -> int:
        rec = self.records.get(name)
        return rec['count'] if rec else 0

    def columns(self, name: str, mapping: dict) -> dict[str, list[int]]:
        rec = self.records.get(name)
        if not rec or not rec['count']:
            return {k: [] for k in mapping}
        raw = self.elf.read(self.base + rec['offset'], rec['stride'] * rec['count'])
        t = Tbl(raw, rec['stride'])
        out = {}
        for attr, field in mapping.items():
            off, w = rec['fields'][field]
            out[attr] = t.s(off, w).tolist()
        return out

    def rows(self, cls, name: str, mapping: dict, with_names: bool = False) -> list:
        cols = self.columns(name, mapping)
        n = self.count(name)
        keys = list(mapping)
        out = []
        for i in range(n):
            kw = {k: cols[k][i] for k in keys}
            obj = cls(index=i, **kw)
            if with_names:
                obj.name = self.str(kw['name_index'])
            out.append(obj)
        return out

    def values(self, name: str) -> list[int]:
        rec = self.records.get(name)
        if not rec or not rec['count']:
            return []
        raw = self.elf.read(self.base + rec['offset'], rec['stride'] * rec['count'])
        t = Tbl(raw, rec['stride'])
        return t.s(*rec['fields']['value']).tolist()

    def blob(self, name: str) -> bytes:
        b = self.blobs.get(name)
        if not b or not b['size']:
            return b''
        return self.elf.read(self.base + b['offset'], b['size'])


    def load_all(self) -> None:
        self.generic_containers = self.rows(GenericContainer, 'generic_containers', GC_FIELDS)
        self.generic_params = self.rows(GenericParameter, 'generic_parameters', GP_FIELDS, True)
        self.type_defs = self.rows(TypeDef, 'type_definitions', TYPEDEF_FIELDS, False)
        for td in self.type_defs:
            td.name = self.str(td.name_index)
            td.namespace = self.str(td.namespace_index)
        self.type_index_to_typedef = {t.type_index: t for t in self.type_defs if t.type_index >= 0}
        self.images = self.rows(ImageDef, 'images', IMAGE_FIELDS, True)
        self.methods = self.rows(MethodDef, 'methods', METHOD_FIELDS, True)
        self.fields = self.rows(FieldDef, 'fields', FIELD_FIELDS, True)
        self.params = self.rows(ParamDef, 'parameters', FIELD_FIELDS, True)
        self.properties = []
        cols = self.columns('properties', {'name_index': 'name', 'getter_index': 'get', 'setter_index': 'set',
                                           'attrs': 'attrs', 'token': 'token'})
        for i in range(self.count('properties')):
            self.properties.append({k: cols[k][i] for k in cols} | {'index': i})
        self.events = []
        cols = self.columns('events', {'name_index': 'name', 'type_index': 'type', 'add_method_index': 'add',
                                       'remove_method_index': 'remove', 'raise_method_index': 'raise',
                                       'token': 'token'})
        for i in range(self.count('events')):
            self.events.append({k: cols[k][i] for k in cols} | {'index': i})
        self.nested_values = self.values('nested_types')
        self.interface_values = self.values('interfaces')
        self.vtable_values = [v & 0xFFFFFFFF for v in self.values('vtable_methods')]
        self.constraint_values = self.values('generic_constraints')
        cols = self.columns('interface_offsets', {'type': 'type', 'offset': 'offset'})
        self.interface_offset_pairs = list(zip(cols['type'], cols['offset']))
        self._validate()

    def _validate(self) -> None:
        checks = (
            ('fields', 'field_start', 'field_count'), ('methods', 'method_start', 'method_count'),
            ('events', 'event_start', 'event_count'), ('properties', 'property_start', 'property_count'),
            ('interfaces', 'interfaces_start', 'interfaces_count'),
            ('vtable_methods', 'vtable_start', 'vtable_count'),
            ('interface_offsets', 'interface_offsets_start', 'interface_offsets_count'),
        )
        for table, start, count in checks:
            upper = self.count(table)
            for td in self.type_defs:
                c = getattr(td, count)
                s = getattr(td, start)
                if c and (s < 0 or s + c > upper):
                    raise ValueError(f'TypeDefinition[{td.index}] {table} range {s}+{c} exceeds {upper}')
        for m in self.methods:
            if m.parameter_count and (m.parameter_start < 0 or m.parameter_start + m.parameter_count > len(self.params)):
                raise ValueError(f'MethodDefinition[{m.index}] parameter range invalid')
        if len(self.images) != len(set(img.name for img in self.images)):
            raise ValueError('Duplicate image names: image table layout is wrong')

    def read_string_literals(self) -> list[bytes]:
        rec = self.records['string_literal_offsets']
        n = rec['count']
        offsets = struct.unpack_from(f'<{n}I', self.elf.read(self.base + rec['offset'], n * 4))
        data = self.blob('string_literal_data')
        if offsets[0] != 0 or any(offsets[i + 1] < offsets[i] for i in range(n - 1)) or offsets[-1] > len(data):
            raise ValueError('String literal offset table is inconsistent')
        return [data[offsets[i]:offsets[i + 1]] for i in range(n - 1)]

    def attribute_tables(self) -> tuple[bytes, bytes]:
        rec = self.records.get('attribute_data_ranges')
        if not rec:
            return b'', b''
        cols = self.columns('attribute_data_ranges', {'token': 'token', 'start': 'start'})
        out = bytearray()
        for tok, start in zip(cols['token'], cols['start']):
            out += struct.pack('<II', tok & 0xFFFFFFFF, start & 0xFFFFFFFF)
        return bytes(out), self.blob('attribute_data')

    def default_tables(self) -> tuple[bytes, bytes, bytes]:
        fblob = bytearray()
        cols = self.columns('field_default_values', {'o': 'field_index', 't': 'type', 'd': 'data'})
        for o, t, d in zip(cols['o'], cols['t'], cols['d']):
            fblob += struct.pack('<iii', o, t, d)
        pblob = bytearray()
        cols = self.columns('parameter_default_values', {'o': 'parameter_index', 't': 'type', 'd': 'data'})
        for o, t, d in zip(cols['o'], cols['t'], cols['d']):
            pblob += struct.pack('<iii', o, t, d)
        return bytes(fblob), bytes(pblob), self.blob('field_and_parameter_default_value_data')

    def field_ref_table(self) -> bytes:
        cols = self.columns('field_refs', {'t': 'type', 'f': 'field'})
        return b''.join(struct.pack('<ii', t, f) for t, f in zip(cols['t'], cols['f']))


def _pack_i32(v: int) -> bytes:
    return struct.pack("<i", int(v))


def _pack_u32(v: int) -> bytes:
    return struct.pack("<I", int(v) & 0xFFFFFFFF)


def rebuild_global_metadata_v31(md: ProtectedMetadata) -> tuple[bytes, dict]:


    if not md.type_defs:
        md.load_all()

    fields = md.fields
    methods = md.methods
    params = md.params
    properties = md.properties
    events = md.events

    referenced_string_indices = {0}

    for td in md.type_defs:
        if td.name_index >= 0:
            referenced_string_indices.add(td.name_index)
        if td.namespace_index >= 0:
            referenced_string_indices.add(td.namespace_index)

    for f in fields:
        if f.name_index >= 0:
            referenced_string_indices.add(f.name_index)

    for m in methods:
        if m.name_index >= 0:
            referenced_string_indices.add(m.name_index)

    for p in params:
        if p.name_index >= 0:
            referenced_string_indices.add(p.name_index)

    for p in properties:
        ni = p.get("name_index", -1)
        if ni >= 0:
            referenced_string_indices.add(ni)

    for e in events:
        ni = e.get("name_index", -1)
        if ni >= 0:
            referenced_string_indices.add(ni)

    for gp in md.generic_params:
        if gp.name_index >= 0:
            referenced_string_indices.add(gp.name_index)

    for img in md.images:
        if img.name_index >= 0:
            referenced_string_indices.add(img.name_index)

    string_heap_size = 1
    for idx in referenced_string_indices:
        if idx > 0x1000000 or idx < 0:
            continue
        try:
            raw = md.str(idx).encode("utf-8", errors="replace")
            string_heap_size = max(string_heap_size, idx + len(raw) + 1)
        except Exception:
            pass

    string_heap = bytearray(md.elf.read(md.base + md.string_off, string_heap_size))
    if not string_heap:
        string_heap = bytearray(b"\0")
    if string_heap[-1] != 0:
        string_heap.append(0)

    appended_strings: dict[str, int] = {}

    def add_string(value: str) -> int:
        if value in appended_strings:
            return appended_strings[value]
        off = len(string_heap)
        string_heap.extend(value.encode("utf-8", errors="replace") + b"\0")
        appended_strings[value] = off
        return off

    for prop in properties:
        replacement_name = prop.get('_replacement_name')
        if replacement_name is not None:
            prop['name_index'] = add_string(replacement_name)

    nested_count = 0
    interface_count = 0
    vtable_count = 0
    interface_offset_count = 0

    for td in md.type_defs:
        if td.nested_types_start >= 0:
            nested_count = max(nested_count, td.nested_types_start + td.nested_type_count)
        if td.interfaces_start >= 0:
            interface_count = max(interface_count, td.interfaces_start + td.interfaces_count)
        if td.vtable_start >= 0:
            vtable_count = max(vtable_count, td.vtable_start + td.vtable_count)
        if td.interface_offsets_start >= 0:
            interface_offset_count = max(
                interface_offset_count,
                td.interface_offsets_start + td.interface_offsets_count,
            )

    nested_values = list(md.nested_values[:nested_count])
    interface_values = list(md.interface_values[:interface_count])
    vtable_values = list(md.vtable_values[:vtable_count])
    interface_offset_pairs = list(md.interface_offset_pairs[:interface_offset_count])
    constraint_count = 0
    for gp in md.generic_params:
        constraint_count = max(constraint_count, gp.constraints_start + gp.constraints_count)
    constraint_values = list(md.constraint_values[:constraint_count])

    def declaring_typedef_index(protected_type_index: int) -> int:
        if protected_type_index < 0:
            return -1
        t = md.type_index_to_typedef.get(protected_type_index)
        return t.index if t is not None else -1


    original_nested_values = list(nested_values)


    declared_parent: dict[int, int] = {}
    invalid_declaring = 0
    self_parent = 0

    for child_td in md.type_defs:
        parent = declaring_typedef_index(child_td.declaring_type_index)
        if parent == child_td.index:
            self_parent += 1
            parent = -1
        if parent >= len(md.type_defs):
            invalid_declaring += 1
            parent = -1
        declared_parent[child_td.index] = parent

    expected_children: dict[int, list[int]] = {
        i: [] for i in range(len(md.type_defs))
    }
    for child, parent in declared_parent.items():
        if 0 <= parent < len(md.type_defs):
            expected_children[parent].append(child)


    canonical_nested_values: list[int] = []
    nested_layout: dict[int, tuple[int, int]] = {}

    for parent_td in md.type_defs:
        children = sorted(expected_children[parent_td.index])
        if children:
            out_start = len(canonical_nested_values)
            canonical_nested_values.extend(children)
            nested_layout[parent_td.index] = (out_start, len(children))
        else:
            nested_layout[parent_td.index] = (-1, 0)

    nested_values = canonical_nested_values

    expected_nested_refs = sum(
        1 for child, parent in declared_parent.items()
        if 0 <= parent < len(md.type_defs)
    )
    if len(nested_values) != expected_nested_refs:
        raise ValueError(
            f'Canonical nested graph lost entries: {len(nested_values)} != '
            f'{expected_nested_refs}'
        )
    if len(set(nested_values)) != len(nested_values):
        raise ValueError('Canonical nested graph still contains duplicate children')


    image_of_type = [-1] * len(md.type_defs)
    for img in md.images:
        start_i = max(0, img.type_start)
        end_i = min(len(md.type_defs), img.type_start + img.type_count)
        for ti in range(start_i, end_i):
            image_of_type[ti] = img.index

    cross_image_nested: list[tuple[int, int, int, int]] = []
    orphan_image_types = 0
    for child, parent in declared_parent.items():
        if not (0 <= parent < len(md.type_defs)):
            continue
        ci = image_of_type[child]
        pi = image_of_type[parent]
        if ci < 0 or pi < 0:
            orphan_image_types += 1
            continue
        if ci != pi:
            cross_image_nested.append((child, parent, ci, pi))

    


    original_parent_refs: dict[int, list[int]] = {}
    original_wrong_parent_refs = 0
    original_duplicate_refs = 0
    seen_original: set[int] = set()

    for parent_td in md.type_defs:
        start_i = parent_td.nested_types_start
        count_i = parent_td.nested_type_count
        if start_i < 0 or count_i <= 0:
            continue
        for j in range(count_i):
            pos = start_i + j
            if not (0 <= pos < len(original_nested_values)):
                continue
            child = original_nested_values[pos]
            if not (0 <= child < len(md.type_defs)):
                continue
            original_parent_refs.setdefault(child, []).append(parent_td.index)
            if child in seen_original:
                original_duplicate_refs += 1
            seen_original.add(child)
            if declared_parent.get(child, -1) != parent_td.index:
                original_wrong_parent_refs += 1

    nested_graph_diag = {
        "original_refs": len(original_nested_values),
        "declaring_type_refs": expected_nested_refs,
        "canonical_refs": len(nested_values),
        "wrong_parent_refs_in_old_candidate": original_wrong_parent_refs,
        "duplicate_refs_in_old_candidate": original_duplicate_refs,
        "invalid_declaring_types": invalid_declaring,
        "self_parent_types": self_parent,
        "cross_image_links": len(cross_image_nested),
        "orphan_image_types": orphan_image_types,
    }

    field_by_index = {f.index: f for f in fields}

    type_blob = bytearray()
    for td in md.type_defs:
        nested_start_out, nested_count_out = nested_layout.get(td.index, (-1, 0))
        element_type_index = -1
        if td.bitfield & 0x2 and td.field_start >= 0:
            for j in range(td.field_count):
                fi = td.field_start + j
                f = field_by_index.get(fi)
                if f and f.name == "value__":
                    element_type_index = f.type_index
                    break

        type_blob += struct.pack(
            "<IIiiiiiIiiiiiiiiHHHHHHHHII",
            td.name_index & 0xFFFFFFFF,
            td.namespace_index & 0xFFFFFFFF,
            td.type_index,
            td.declaring_type_index if declared_parent[td.index] >= 0 else -1,
            td.parent_index,
            element_type_index,
            td.generic_container_index,
            td.flags & 0xFFFFFFFF,
            td.field_start,
            td.method_start,
            td.event_start,
            td.property_start,
            nested_start_out,
            td.interfaces_start,
            td.vtable_start,
            td.interface_offsets_start,
            td.method_count & 0xFFFF,
            td.property_count & 0xFFFF,
            td.field_count & 0xFFFF,
            td.event_count & 0xFFFF,
            nested_count_out & 0xFFFF,
            td.vtable_count & 0xFFFF,
            td.interfaces_count & 0xFFFF,
            td.interface_offsets_count & 0xFFFF,
            td.bitfield & 0xFFFFFFFF,
            td.token & 0xFFFFFFFF,
        )

    method_blob = bytearray()
    for m in methods:
        method_blob += struct.pack(
            "<IIIIIIIHHHH",
            m.name_index & 0xFFFFFFFF,
            m.declaring_type & 0xFFFFFFFF,
            m.return_type & 0xFFFFFFFF,
            m.aux & 0xFFFFFFFF,
            m.parameter_start & 0xFFFFFFFF,
            m.generic_container_index & 0xFFFFFFFF,
            m.token & 0xFFFFFFFF,
            m.flags & 0xFFFF,
            m.iflags & 0xFFFF,
            m.slot & 0xFFFF,
            m.parameter_count & 0xFFFF,
        )

    field_blob = bytearray()
    for f in fields:
        field_blob += struct.pack(
            "<III",
            f.name_index & 0xFFFFFFFF,
            f.type_index & 0xFFFFFFFF,
            f.token & 0xFFFFFFFF,
        )

    param_blob = bytearray()
    for p in params:
        param_blob += struct.pack(
            "<III",
            p.name_index & 0xFFFFFFFF,
            p.token & 0xFFFFFFFF,
            p.type_index & 0xFFFFFFFF,
        )

    property_blob = bytearray()
    for p in properties:
        property_blob += struct.pack(
            "<IIIII",
            p["name_index"] & 0xFFFFFFFF,
            p["getter_index"] & 0xFFFFFFFF,
            p["setter_index"] & 0xFFFFFFFF,
            p["attrs"] & 0xFFFFFFFF,
            p["token"] & 0xFFFFFFFF,
        )

    event_blob = bytearray()
    for e in events:
        event_blob += struct.pack(
            "<IIIIII",
            e["name_index"] & 0xFFFFFFFF,
            e["type_index"] & 0xFFFFFFFF,
            e["add_method_index"] & 0xFFFFFFFF,
            e["remove_method_index"] & 0xFFFFFFFF,
            e["raise_method_index"] & 0xFFFFFFFF,
            e["token"] & 0xFFFFFFFF,
        )

    generic_container_blob = bytearray()
    for gc in md.generic_containers:
        generic_container_blob += struct.pack(
            "<IIII",
            gc.owner_index & 0xFFFFFFFF,
            gc.type_argc & 0xFFFFFFFF,
            gc.is_method & 0xFFFFFFFF,
            gc.generic_parameter_start & 0xFFFFFFFF,
        )

    generic_param_blob = bytearray()
    for gp in md.generic_params:
        generic_param_blob += struct.pack(
            "<IIHHHH",
            gp.owner_container_index & 0xFFFFFFFF,
            gp.name_index & 0xFFFFFFFF,
            gp.constraints_start & 0xFFFF,
            gp.constraints_count & 0xFFFF,
            gp.num & 0xFFFF,
            gp.flags & 0xFFFF,
        )

    generic_constraint_blob = b"".join(
        _pack_i32(x) for x in constraint_values
    )
    nested_blob = b"".join(_pack_i32(x) for x in nested_values)
    interfaces_blob = b"".join(_pack_i32(x) for x in interface_values)
    vtable_blob = b"".join(_pack_u32(x) for x in vtable_values)
    interface_offsets_blob = b"".join(
        struct.pack("<ii", ti, off) for ti, off in interface_offset_pairs
    )

    image_blob = bytearray()
    assembly_blob = bytearray()

    for img in md.images:
        simple_name = img.name[:-4] if img.name.lower().endswith(".dll") else img.name
        assembly_name_index = add_string(simple_name)

        image_blob += struct.pack(
            "<IiiIiIiIiI",
            img.name_index & 0xFFFFFFFF,
            img.assembly_index,
            img.type_start,
            img.type_count & 0xFFFFFFFF,
            img.exported_type_start,
            img.exported_type_count & 0xFFFFFFFF,
            img.entry_point_index,
            img.token & 0xFFFFFFFF,
            img.custom_attribute_start,
            img.custom_attribute_count & 0xFFFFFFFF,
        )

        assembly_blob += struct.pack(
            "<iIii"
            "IIIIiI"
            "iiii"
            "8s",
            img.index,
            (0x20000001 + img.index) & 0xFFFFFFFF,
            -1,
            0,
            assembly_name_index,
            0,
            0,
            0,
            0,
            0,
            0, 0, 0, 0,
            b"\0" * 8,
        )

    section_order = [
        "stringLiteral",
        "stringLiteralData",
        "string",
        "events",
        "properties",
        "methods",
        "parameterDefaultValues",
        "fieldDefaultValues",
        "fieldAndParameterDefaultValueData",
        "fieldMarshaledSizes",
        "parameters",
        "fields",
        "genericParameters",
        "genericParameterConstraints",
        "genericContainers",
        "nestedTypes",
        "interfaces",
        "vtableMethods",
        "interfaceOffsets",
        "typeDefinitions",
        "images",
        "assemblies",
        "fieldRefs",
        "referencedAssemblies",
        "attributeData",
        "attributeDataRange",
        "unresolvedVirtualCallParameterTypes",
        "unresolvedVirtualCallParameterRanges",
        "windowsRuntimeTypeNames",
        "windowsRuntimeStrings",
        "exportedTypeDefinitions",
    ]

    protected_string_literals = md.read_string_literals()
    string_literal_blob = bytearray()
    string_literal_data_blob = bytearray()
    for raw in protected_string_literals:
        data_index = len(string_literal_data_blob)
        string_literal_data_blob.extend(raw)
        string_literal_blob += struct.pack("<II", len(raw), data_index)

    attribute_range_blob, attribute_data_blob = md.attribute_tables()
    attribute_range_count = len(attribute_range_blob) // 8
    if attribute_range_count:
        last_start = struct.unpack_from('<I', attribute_range_blob, (attribute_range_count - 1) * 8 + 4)[0]
        if last_start > len(attribute_data_blob):
            raise ValueError('Last attribute start exceeds attribute blob size')

    attribute_range_blob += struct.pack('<II', 0, len(attribute_data_blob))

    field_default_blob, param_default_blob, default_value_data_blob = md.default_tables()
    field_default_count = len(field_default_blob) // 12
    param_default_count = len(param_default_blob) // 12
    field_ref_blob = md.field_ref_table()

    sections: dict[str, bytes] = {
        "stringLiteral": bytes(string_literal_blob),
        "stringLiteralData": bytes(string_literal_data_blob),
        "string": bytes(string_heap),
        "events": bytes(event_blob),
        "properties": bytes(property_blob),
        "methods": bytes(method_blob),
        "parameterDefaultValues": bytes(param_default_blob),
        "fieldDefaultValues": bytes(field_default_blob),
        "fieldAndParameterDefaultValueData": bytes(default_value_data_blob),
        "fieldMarshaledSizes": b"",
        "parameters": bytes(param_blob),
        "fields": bytes(field_blob),
        "genericParameters": bytes(generic_param_blob),
        "genericParameterConstraints": bytes(generic_constraint_blob),
        "genericContainers": bytes(generic_container_blob),
        "nestedTypes": bytes(nested_blob),
        "interfaces": bytes(interfaces_blob),
        "vtableMethods": bytes(vtable_blob),
        "interfaceOffsets": bytes(interface_offsets_blob),
        "typeDefinitions": bytes(type_blob),
        "images": bytes(image_blob),
        "assemblies": bytes(assembly_blob),
        "fieldRefs": bytes(field_ref_blob),
        "referencedAssemblies": b"",
        "attributeData": bytes(attribute_data_blob),
        "attributeDataRange": bytes(attribute_range_blob),
        "unresolvedVirtualCallParameterTypes": b"",
        "unresolvedVirtualCallParameterRanges": b"",
        "windowsRuntimeTypeNames": b"",
        "windowsRuntimeStrings": b"",
        "exportedTypeDefinitions": b"",
    }

    header_size = 0x100
    cursor = header_size
    locs: dict[str, tuple[int, int]] = {}
    body = bytearray()

    for name in section_order:
        while cursor & 3:
            body.append(0)
            cursor += 1
        blob = sections[name]
        locs[name] = (cursor, len(blob))
        body.extend(blob)
        cursor += len(blob)

    header = bytearray()
    header += struct.pack("<Ii", 0xFAB11BAF, 31)
    for name in section_order:
        off, size = locs[name]
        header += struct.pack("<Ii", off, size)

    if len(header) != header_size:
        raise AssertionError(f"v31 header size mismatch: {len(header):#x}")

    rebuilt = bytes(header + body)

    manifest = {
        "sanity": "0xFAB11BAF",
        "version": 31,
        "size": len(rebuilt),
        "header_size": header_size,
        "sections": {
            name: {"offset": off, "size": size}
            for name, (off, size) in locs.items()
        },
        "nested_graph": nested_graph_diag,
        "default_values": {
            "field_count": field_default_count,
            "field_table_size": len(field_default_blob),
            "parameter_count": param_default_count,
            "parameter_table_size": len(param_default_blob),
            "data_size": len(default_value_data_blob),
        },
        "custom_attributes": {
            "range_count": attribute_range_count,
            "range_size": len(attribute_range_blob),
            "data_size": len(attribute_data_blob),
            "last_start_offset": (
                struct.unpack_from('<I', attribute_range_blob,
                                   (attribute_range_count - 1) * 8 + 4)[0]
                if attribute_range_count else 0
            ),
        },
        "record_sizes": {
            "Il2CppTypeDefinition": 88,
            "Il2CppMethodDefinition": 36,
            "Il2CppParameterDefinition": 12,
            "Il2CppFieldDefinition": 12,
            "Il2CppPropertyDefinition": 20,
            "Il2CppEventDefinition": 24,
            "Il2CppGenericContainer": 16,
            "Il2CppGenericParameter": 16,
            "Il2CppImageDefinition": 40,
            "Il2CppAssemblyDefinition": 64,
            "Il2CppInterfaceOffsetPair": 8,
        },
        "notes": [
            "Core protected metadata reconstructed into canonical v31 record order.",
            "returnParameterToken recovered from protected MethodDefinition auxiliary DWORD.",
            "declaringType retains its runtime type index.",
            "Protected string literals reconstructed into canonical Il2CppStringLiteral records.",
            "Protected custom-attribute data/ranges are copied verbatim after validating their exact bounds.",
            "Image customAttributeStart/customAttributeCount and exported-type ranges are restored from protected ImageDefinition records.",
            "Field and parameter default-value tables/data are restored from the protected metadata.",
            "FieldRef records are restored and reordered to stock {typeIndex, fieldIndex} layout.",
            "WinRT/exported-type sections remain empty when they are not required by this title.",
            "Stock Il2CppDumper metadata parsing should accept this file; binary registration remains custom/shuffled.",
        ],
    }
    return rebuilt, manifest


def parse_int(value: str) -> int:
    return int(value, 0)


def parse_auto_int(value: str) -> Optional[int]:
    if value is None or value.lower() in ('auto', 'heuristic', 'none', ''):
        return None
    return int(value, 0)


def _looks_like_elf64(path: Path) -> bool:
    try:
        with path.open('rb') as f:
            return f.read(5) == b'\x7fELF\x02'
    except OSError:
        return False


def _bounded_find_libunity(root: Path, max_depth: int = 5, max_dirs: int = 4000) -> Optional[Path]:
    root = root.resolve()
    for direct in (
        root / 'libunity.so',
        root / 'lib' / 'arm64-v8a' / 'libunity.so',
        root / 'arm64-v8a' / 'libunity.so',
    ):
        if direct.is_file() and _looks_like_elf64(direct):
            return direct

    queue: list[tuple[Path, int]] = [(root, 0)]
    visited = 0
    while queue and visited < max_dirs:
        current, depth = queue.pop(0)
        visited += 1
        if depth > max_depth:
            continue
        candidate = current / 'libunity.so'
        if candidate.is_file() and _looks_like_elf64(candidate):
            return candidate.resolve()
        if depth == max_depth:
            continue
        try:
            children = list(current.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir():
                continue
            if child.name.startswith('.') or child.name.lower() in {'node_modules', 'obj'}:
                continue
            queue.append((child, depth + 1))
    return None


def _pick_libunity_zip_entry(zf: zipfile.ZipFile) -> Optional[str]:
    names = [n for n in zf.namelist() if n.replace('\\', '/').lower().endswith('/libunity.so') or n.lower() == 'libunity.so']
    if not names:
        return None
    for name in names:
        if '/arm64-v8a/' in '/' + name.replace('\\', '/').lower():
            return name
    for name in names:
        if '/armeabi-v7a/' not in '/' + name.replace('\\', '/').lower():
            return name
    return names[0]


def _extract_archive_libunity(path: Path) -> Path:
    cache = Path(__file__).resolve().parent / '.auto-input' / path.stem
    cache.mkdir(parents=True, exist_ok=True)
    output = cache / 'libunity.so'
    with zipfile.ZipFile(path, 'r') as zf:
        entry = _pick_libunity_zip_entry(zf)
        if entry:
            output.write_bytes(zf.read(entry))
            if not _looks_like_elf64(output):
                raise ValueError(f'{entry} is not ELF64')
            print(f'[auto] extracted {entry}')
            return output


        for nested in (n for n in zf.namelist() if n.lower().endswith('.apk')):
            try:
                raw = zf.read(nested)
                with zipfile.ZipFile(io.BytesIO(raw), 'r') as nested_zf:
                    nested_entry = _pick_libunity_zip_entry(nested_zf)
                    if not nested_entry:
                        continue
                    output.write_bytes(nested_zf.read(nested_entry))
                    if not _looks_like_elf64(output):
                        continue
                    print(f'[auto] extracted {nested}!/{nested_entry}')
                    return output
            except (OSError, zipfile.BadZipFile, KeyError):
                continue
    raise FileNotFoundError('ARM64 libunity.so was not found inside archive')


def resolve_input_path(value: Optional[Path]) -> Path:
    if value is not None:
        value = value.expanduser().resolve()
        if value.is_dir():
            found = _bounded_find_libunity(value)
            if found:
                return found
            raise FileNotFoundError(f'libunity.so was not found under {value}')
        if value.is_file():
            if _looks_like_elf64(value):
                return value
            if value.suffix.lower() in {'.apk', '.zip', '.xapk', '.apks'}:
                return _extract_archive_libunity(value)
            raise ValueError(f'{value} is not an ELF64 libunity.so or a supported archive')

    roots = []
    for root in (Path.cwd(), Path(__file__).resolve().parent, Path(__file__).resolve().parent.parent):
        root = root.resolve()
        if root not in roots and root.is_dir():
            roots.append(root)
    for root in roots:
        found = _bounded_find_libunity(root)
        if found:
            return found

    for root in roots:
        try:
            archives = sorted(
                (p for p in root.iterdir() if p.is_file() and p.suffix.lower() in {'.apk', '.zip', '.xapk', '.apks'}),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
        except OSError:
            continue
        for archive in archives:
            try:
                return _extract_archive_libunity(archive)
            except Exception:
                continue

    raise FileNotFoundError(
        'libunity.so was not found automatically. Put it next to this script, under lib/arm64-v8a/, '
        'or pass an APK/ZIP/XAPK path.'
    )


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _is_exec_va(elf: ELF64, va: int) -> bool:
    if va == 0:
        return False
    for p_vaddr, _, _, p_memsz, p_flags in elf.loads:
        if (p_flags & 1) and p_vaddr <= va < p_vaddr + p_memsz:
            return True
    return False


def _is_load_mapped(elf: ELF64, va: int, size: int = 1) -> bool:
    if va == 0 or size < 0:
        return False
    for p_vaddr, _, _, p_memsz, _ in elf.loads:
        if p_vaddr <= va and va + size <= p_vaddr + p_memsz:
            return True
    return False


def _u64_from_load_image(elf: ELF64, va: int) -> int:


    relocated = elf.relocated_u64.get(va)
    if relocated is not None:
        return relocated

    try:
        return struct.unpack("<Q", elf.read(va, 8))[0]
    except Exception:
        pass

    for p_vaddr, p_offset, p_filesz, p_memsz, _ in elf.loads:
        if not (p_vaddr <= va and va + 8 <= p_vaddr + p_memsz):
            continue

        file_end_va = p_vaddr + p_filesz
        if va >= file_end_va:
            return 0

        raw = bytearray(8)
        backed = max(0, min(8, file_end_va - va))
        if backed:
            off = p_offset + (va - p_vaddr)
            raw[:backed] = elf.data[off:off + backed]
        return struct.unpack("<Q", raw)[0]

    raise ValueError(f"VA 0x{va:X} is outside PT_LOAD memory")


def _relative_rela_addend_offsets(elf: ELF64) -> dict[int, int]:
    cache = getattr(elf, '_relative_rela_addend_offset_cache', None)
    if cache is not None:
        return cache
    SHT_RELA = 4
    R_AARCH64_RELATIVE = 1027
    cache = {}
    for i in range(elf.e_shnum):
        sh = elf.e_shoff + i * elf.e_shentsize
        if sh + 0x40 > len(elf.data):
            break
        if elf.u32_file(sh + 0x04) != SHT_RELA:
            continue
        sh_offset = elf.u64_file(sh + 0x18)
        sh_size = elf.u64_file(sh + 0x20)
        sh_entsize = elf.u64_file(sh + 0x38) or 24
        off = sh_offset
        end = min(sh_offset + sh_size, len(elf.data))
        while off + 24 <= end:
            r_offset = elf.u64_file(off + 0x00)
            r_info = elf.u64_file(off + 0x08)
            if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
                cache[r_offset] = off + 0x10
            off += sh_entsize
    setattr(elf, '_relative_rela_addend_offset_cache', cache)
    return cache


def _patch_relative_relocation_addend(
        buf: bytearray, elf: ELF64, target_va: int, value: int
) -> bool:
    addend_off = _relative_rela_addend_offsets(elf).get(target_va)
    if addend_off is None:
        return False
    struct.pack_into('<q', buf, addend_off, int(value))
    return True


def _patch_u64_va(buf: bytearray, elf: ELF64, va: int, value: int) -> None:


    patched_rela = _patch_relative_relocation_addend(buf, elf, va, value)
    try:
        off = elf.va_to_off(va, 8)
        struct.pack_into('<Q', buf, off, value & 0xFFFFFFFFFFFFFFFF)
    except Exception:
        if not patched_rela:
            raise


def _self_check_array_types(path: Path, metadata_reg_va: int) -> dict:
    out = _selfcheck_elf(path)
    type_count = out.u64(metadata_reg_va + 48)
    types_va = out.u64(metadata_reg_va + 56)
    type_ptrs = [out.u64(types_va + i * 8) for i in range(type_count)]
    type_set = {p for p in type_ptrs if p}

    arrays = 0
    for i, type_ptr in enumerate(type_ptrs):
        if not type_ptr:
            continue
        bits = out.u32(type_ptr + 8)
        if ((bits >> 16) & 0xFF) != 0x14:
            continue
        arrays += 1
        array_va = out.u64(type_ptr)
        if not array_va:
            raise ValueError(f'stock ARRAY type[{i}] has null descriptor')
        etype = out.u64(array_va)
        rank = out.u8(array_va + 8)
        if etype not in type_set:
            raise ValueError(
                f'stock ARRAY type[{i}] has unregistered etype 0x{etype:X}'
            )
        if rank == 0:
            raise ValueError(f'stock ARRAY type[{i}] has rank 0')

    return {'array_type_count': arrays}


class _LoadAppender:
    def __init__(self, elf: ELF64, buf: bytearray):
        self.elf = elf
        self.buf = buf
        phdrs = []
        for i in range(elf.e_phnum):
            ph = elf.e_phoff + i * elf.e_phentsize
            p_type = struct.unpack_from('<I', buf, ph)[0]
            if p_type != ELF64.PT_LOAD:
                continue
            p_flags = struct.unpack_from('<I', buf, ph + 0x04)[0]
            p_offset = struct.unpack_from('<Q', buf, ph + 0x08)[0]
            p_vaddr = struct.unpack_from('<Q', buf, ph + 0x10)[0]
            p_filesz = struct.unpack_from('<Q', buf, ph + 0x20)[0]
            p_memsz = struct.unpack_from('<Q', buf, ph + 0x28)[0]
            phdrs.append((i, ph, p_flags, p_offset, p_vaddr, p_filesz, p_memsz))

        data_phdrs = [x for x in phdrs if not (x[2] & 1)]
        if not data_phdrs:
            raise ValueError('ELF has no non-executable PT_LOAD segment for synthetic stock data')
        chosen = max(data_phdrs, key=lambda x: x[3] + x[5])
        self.index, self.phoff, self.flags, self.p_offset, self.p_vaddr, self.old_filesz, self.old_memsz = chosen


        chosen_end = self.p_offset + self.old_filesz
        later = [x for x in phdrs if x[3] > chosen_end]
        if later:
            raise ValueError('Cannot safely extend the selected PT_LOAD: another PT_LOAD follows it in the file')

        max_va_end = max(x[4] + x[6] for x in phdrs)
        start = _align_up(len(buf), 0x10)
        min_off_for_va = self.p_offset + max(0, max_va_end - self.p_vaddr)
        start = max(start, _align_up(min_off_for_va, 0x10))
        if start > len(buf):
            buf.extend(b'\0' * (start - len(buf)))
        self.cursor = start

    def add(self, blob: bytes | bytearray, alignment: int = 8) -> int:
        off = _align_up(self.cursor, alignment)
        if off > len(self.buf):
            self.buf.extend(b'\0' * (off - len(self.buf)))
        va = self.p_vaddr + (off - self.p_offset)
        self.buf.extend(blob)
        self.cursor = off + len(blob)
        return va

    def finish(self) -> None:


        new_filesz = self.cursor - self.p_offset
        new_memsz = max(self.old_memsz, new_filesz)
        struct.pack_into('<Q', self.buf, self.phoff + 0x20, new_filesz)
        struct.pack_into('<Q', self.buf, self.phoff + 0x28, new_memsz)


def _filter_method_rgctx_ranges_for_stock_struct(ranges_blob: bytes) -> tuple[bytes, dict]:


    if not ranges_blob:
        return ranges_blob, {
            'method_ranges_hidden': 0,
            'method_rgctx_items_hidden': 0,
            'non_method_ranges_kept': 0,
        }

    if len(ranges_blob) % 12:
        raise ValueError('normalized RGCTX range blob is not 12-byte aligned')

    out = bytearray()
    hidden = 0
    hidden_items = 0
    kept = 0

    for off in range(0, len(ranges_blob), 12):
        token, start, length = struct.unpack_from('<Iii', ranges_blob, off)
        if (token >> 24) == 0x06:
            hidden += 1
            if length > 0:
                hidden_items += length
            continue
        out.extend(ranges_blob[off:off + 12])
        kept += 1

    return bytes(out), {
        'method_ranges_hidden': hidden,
        'method_rgctx_items_hidden': hidden_items,
        'non_method_ranges_kept': kept,
    }


def _rgctx_defs_look_stock(elf: ELF64, ptr: int, count: int) -> bool:
    if count <= 0:
        return True
    good = total = 0
    for i in _sample_indices(count, 24):
        try:
            kind = elf.u64(ptr + i * 16)
            elf.u64(ptr + i * 16 + 8)
        except Exception:
            continue
        total += 1
        if 0 <= kind <= 5:
            good += 1
    return bool(total) and good / total >= 0.75


def _build_stock_code_registration(layout: dict, modules_array_va: int) -> bytes:
    c = layout['code']
    adjustor_marker = c['generic_adjustor_thunks'] or c['generic_method_pointers']
    return struct.pack(
        '<' + 'Q' * 17,
        c['reverse_pinvoke_count'],
        c['reverse_pinvoke'],
        c['generic_method_pointers_count'],
        c['generic_method_pointers'],
        adjustor_marker,
        c['invoker_pointers_count'],
        c['invoker_pointers'],
        c['unresolved_virtual_count'],
        c['unresolved_virtual'],
        c['unresolved_instance'],
        c['unresolved_static'],
        c['interop_count'],
        c['interop'],
        0,
        0,
        c['codegen_modules_count'],
        modules_array_va,
    )


def _build_stock_metadata_registration(layout: dict, generic_table_va: int, method_specs_va: int, search_type_sizes_va: int) -> bytes:
    m = layout['metadata']
    return struct.pack(
        '<' + 'Q' * 16,
        m['generic_classes_count'], m['generic_classes'],
        m['generic_insts_count'], m['generic_insts'],
        m['generic_method_table_count'], generic_table_va,
        m['types_count'], m['types'],
        m['method_specs_count'], method_specs_va,
        m['field_offsets_count'], m['field_offsets'],
        m['type_definition_sizes_count'], search_type_sizes_va,
        0, 0,
    )


def _pack_phdr_entry(entsize: int, p_type: int, p_flags: int, p_offset: int,
                     p_vaddr: int, p_filesz: int, p_memsz: int, p_align: int) -> bytes:
    if entsize < 56:
        raise ValueError(f'ELF program-header entry is too small ({entsize})')
    out = bytearray(entsize)
    struct.pack_into(
        '<IIQQQQQQ', out, 0,
        p_type, p_flags, p_offset, p_vaddr, p_vaddr,
        p_filesz, p_memsz, p_align
    )
    return bytes(out)


def _install_search_phdrs(buf: bytearray, elf: ELF64,
                          exec_off: int, exec_va: int, exec_size: int,
                          data_off: int, data_va: int, data_size: int) -> tuple[int, int]:


    ph_entries = []
    ph_types = []
    for i in range(elf.e_phnum):
        off = elf.e_phoff + i * elf.e_phentsize
        entry = bytes(buf[off:off + elf.e_phentsize])
        if len(entry) != elf.e_phentsize:
            raise ValueError('Truncated program-header table')
        ph_entries.append(entry)
        ph_types.append(struct.unpack_from('<I', entry, 0)[0])

    PT_LOAD = 1
    PT_DYNAMIC = 2


    disposable_types = {
        4,
        6,
        0x6474E550,
        0x6474E551,
        0x6474E552,
        0x6474E553,
    }

    targets = [0, 1]
    essential_targets = [i for i in targets if ph_types[i] not in disposable_types]
    spare = [
        i for i, t in enumerate(ph_types)
        if i not in targets and t in disposable_types
    ]
    if len(spare) < len(essential_targets):
        raise ValueError(
            'ELF does not have enough nonessential program headers to install '
            'fast stock-search PT_LOAD segments'
        )


    for target, slot in zip(essential_targets, spare):
        ph_entries[slot] = ph_entries[target]

    ph_entries[0] = _pack_phdr_entry(
        elf.e_phentsize, PT_LOAD, 5, exec_off, exec_va,
        exec_size, exec_size, 0x1000
    )
    ph_entries[1] = _pack_phdr_entry(
        elf.e_phentsize, PT_LOAD, 4, data_off, data_va,
        data_size, data_size, 0x1000
    )

    for i, entry in enumerate(ph_entries):
        off = elf.e_phoff + i * elf.e_phentsize
        buf[off:off + elf.e_phentsize] = entry

    return 0, 1


def _install_fast_stock_search(
        buf: bytearray,
        elf: ELF64,
        app: _LoadAppender,
        layout: dict,
        module_vas: list[int],
        mscorlib_index: int,
        mscorlib_template: bytes,
        generic_table_va: int,
        method_specs_va: int,
) -> dict:


    app.finish()

    original_max_va = max(v + m for v, _, _, m, _ in elf.loads)
    extended_rw_end = app.p_vaddr + max(app.old_memsz, app.cursor - app.p_offset)
    search_base_va = _align_up(max(original_max_va, extended_rw_end), 0x1000)


    exec_off = _align_up(len(buf), 0x1000)
    if exec_off > len(buf):
        buf.extend(b'\0' * (exec_off - len(buf)))
    exec_va = search_base_va
    exec_blob = b'mscorlib.dll\0'
    buf.extend(exec_blob)

    data_off = _align_up(len(buf), 0x1000)
    if data_off > len(buf):
        buf.extend(b'\0' * (data_off - len(buf)))
    data_va = _align_up(exec_va + len(exec_blob), 0x1000)
    data_blob = bytearray()

    def data_add(blob: bytes | bytearray, alignment: int = 8) -> int:
        off = _align_up(len(data_blob), alignment)
        if off > len(data_blob):
            data_blob.extend(b'\0' * (off - len(data_blob)))
        va = data_va + off
        data_blob.extend(blob)
        return va


    mscorlib_stock = bytearray(mscorlib_template)
    struct.pack_into('<Q', mscorlib_stock, 0, exec_va)
    mscorlib_module_va = data_add(mscorlib_stock, 8)


    search_modules = [
        va for i, va in enumerate(module_vas)
        if i != mscorlib_index
    ]
    search_modules.append(mscorlib_module_va)
    if len(search_modules) != layout['code']['codegen_modules_count']:
        raise ValueError('Fast-search module array count mismatch')
    modules_array_va = data_add(
        b''.join(struct.pack('<Q', va) for va in search_modules), 8
    )


    type_def_count = layout['metadata']['type_definition_sizes_count']


    search_type_sizes_va = data_add(
        struct.pack('<Q', exec_va) * type_def_count, 8
    )

    metadata_reg_blob = _build_stock_metadata_registration(
        layout, generic_table_va, method_specs_va, search_type_sizes_va
    )
    metadata_reg_va = data_add(metadata_reg_blob, 8)

    code_reg_blob = _build_stock_code_registration(layout, modules_array_va)
    code_reg_va = data_add(code_reg_blob, 8)


    data_add(b'\0' * 0x20, 8)

    buf.extend(data_blob)

    exec_phdr, data_phdr = _install_search_phdrs(
        buf, elf,
        exec_off, exec_va, len(exec_blob),
        data_off, data_va, len(data_blob),
    )

    return {
        'code_reg_va': code_reg_va,
        'metadata_reg_va': metadata_reg_va,
        'exec_anchor_va': exec_va,
        'data_segment_va': data_va,
        'modules_array_va': modules_array_va,
        'mscorlib_module_va': mscorlib_module_va,
        'type_sizes_va': search_type_sizes_va,
        'exec_phdr': exec_phdr,
        'data_phdr': data_phdr,
    }


def _stock_search_sections(out: ELF64) -> tuple[list[tuple], list[tuple]]:

    exec_secs = []
    data_secs = []
    for p_vaddr, p_offset, p_filesz, p_memsz, p_flags in out.loads:
        sec = (p_vaddr, p_offset, p_filesz, p_memsz, p_flags)
        if p_memsz == 0:
            continue
        if p_flags in (1, 3, 5, 7):
            exec_secs.append(sec)
        elif p_flags in (2, 4, 6):
            data_secs.append(sec)
    return exec_secs, data_secs


def _stock_map_va_to_raw(out: ELF64, va: int) -> int:

    for p_vaddr, p_offset, p_filesz, p_memsz, p_flags in out.loads:
        if p_vaddr <= va <= p_vaddr + p_memsz:
            return p_offset + (va - p_vaddr)
    raise ValueError(f'stock MapVATR failed for 0x{va:X}')


def _stock_raw_to_va(sec: tuple, raw: int) -> int:
    p_vaddr, p_offset, *_ = sec
    return raw - p_offset + p_vaddr


def _stock_find_refs(out: ELF64, addr: int, data_secs: list[tuple]):

    for sec in data_secs:
        p_vaddr, p_offset, p_filesz, p_memsz, p_flags = sec
        pos = p_offset
        end = min(p_offset + p_filesz, len(out.data)) - 8
        while pos < end:
            if struct.unpack_from('<Q', out.data, pos)[0] == addr:
                yield _stock_raw_to_va(sec, pos)
            pos += 8


def _stock_find_code_registration_v31(out: ELF64, image_count: int) -> tuple[int, bool]:
    feature = b'mscorlib.dll\0'
    exec_secs, data_secs = _stock_search_sections(out)

    def search(secs: list[tuple]) -> int:
        for sec in secs:
            p_vaddr, p_offset, p_filesz, p_memsz, p_flags = sec
            blob = out.data[p_offset:min(p_offset + p_filesz, len(out.data))]
            start = 0
            while True:
                idx = blob.find(feature, start)
                if idx < 0:
                    break
                dllva = p_vaddr + idx
                for refva in _stock_find_refs(out, dllva, data_secs):
                    for refva2 in _stock_find_refs(out, refva, data_secs):
                        for i in range(image_count - 1, -1, -1):
                            target = refva2 - i * 8
                            for refva3 in _stock_find_refs(out, target, data_secs):
                                raw = _stock_map_va_to_raw(out, refva3 - 8)
                                if raw + 8 <= len(out.data):
                                    value = struct.unpack_from('<Q', out.data, raw)[0]
                                    if value == image_count:

                                        return refva3 - 14 * 8
                start = idx + 1
        return 0

    candidate = search(exec_secs)
    if candidate:
        return candidate, True
    return search(data_secs), False


def _stock_find_metadata_registration_v31(
        out: ELF64, type_def_count: int, pointer_in_exec: bool
) -> int:
    exec_secs, data_secs = _stock_search_sections(out)

    def va_in(secs, va):
        return any(s[0] <= va <= s[0] + s[3] for s in secs)

    def raw_in_data(raw):
        return any(s[1] <= raw <= s[1] + s[2] for s in data_secs)

    for sec in data_secs:
        p_vaddr, p_offset, p_filesz, p_memsz, p_flags = sec
        pos = p_offset
        end = min(p_offset + p_filesz, len(out.data)) - 8
        while pos < end:
            if struct.unpack_from('<Q', out.data, pos)[0] == type_def_count:
                second = pos + 16
                if second + 16 <= len(out.data):
                    if struct.unpack_from('<Q', out.data, second)[0] == type_def_count:
                        ptr_va = struct.unpack_from('<Q', out.data, second + 8)[0]
                        try:
                            ptr_raw = _stock_map_va_to_raw(out, ptr_va)
                        except Exception:
                            ptr_raw = -1
                        if raw_in_data(ptr_raw):
                            need = type_def_count * 8
                            if ptr_raw >= 0 and ptr_raw + need <= len(out.data):
                                values = struct.unpack_from(
                                    '<' + 'Q' * type_def_count, out.data, ptr_raw
                                )
                                if pointer_in_exec:
                                    ok = all(va_in(exec_secs, x) for x in values)
                                else:
                                    ok = all(va_in(data_secs, x) for x in values)
                                if ok:
                                    addr_va = _stock_raw_to_va(sec, pos)
                                    return addr_va - 10 * 8
            pos += 8
    return 0


def _selfcheck_elf(path_or_elf) -> ELF64:
    return path_or_elf if isinstance(path_or_elf, ELF64) else ELF64(path_or_elf)


def _self_check_stock_plussearch_exact(
        path: Path,
        expected_code_reg: int,
        expected_metadata_reg: int,
        image_count: int,
        type_def_count: int,
) -> dict:
    out = _selfcheck_elf(path)
    candidate, pointer_in_exec = _stock_find_code_registration_v31(out, image_count)
    expected_candidate = expected_code_reg + 16
    if candidate != expected_candidate:
        raise ValueError(
            'stock PlusSearch self-check: CodeRegistration search would return '
            f'0x{candidate:X}, expected 0x{expected_candidate:X}'
        )


    raw = _stock_map_va_to_raw(out, candidate + 16)
    v31_marker = struct.unpack_from('<Q', out.data, raw)[0]
    if v31_marker <= 0x50000:
        raise ValueError(
            'stock PlusSearch self-check: AutoPlusInit would downgrade v31 to v29 '
            f'(marker=0x{v31_marker:X})'
        )

    metadata = _stock_find_metadata_registration_v31(
        out, type_def_count, pointer_in_exec
    )
    if metadata != expected_metadata_reg:
        raise ValueError(
            'stock PlusSearch self-check: MetadataRegistration search would return '
            f'0x{metadata:X}, expected 0x{expected_metadata_reg:X}'
        )

    return {
        'plus_candidate': f'0x{candidate:X}',
        'pointer_in_exec': pointer_in_exec,
        'v31_marker': f'0x{v31_marker:X}',
        'metadata_registration': f'0x{metadata:X}',
    }


def _self_check_fast_search(path: Path, fast: dict, expected_images: int, expected_type_defs: int) -> dict:
    out = _selfcheck_elf(path)


    exec_loads = [x for x in out.loads if x[4] & 1]
    data_loads = [x for x in out.loads if not (x[4] & 1)]
    if not exec_loads or exec_loads[0][0] != fast['exec_anchor_va']:
        raise ValueError('fast-search self-check: RX anchor PT_LOAD is not first')
    if not data_loads or data_loads[0][0] != fast['data_segment_va']:
        raise ValueError('fast-search self-check: data PT_LOAD is not first')

    if out.read(fast['exec_anchor_va'], 13) != b'mscorlib.dll\0':
        raise ValueError('fast-search self-check: mscorlib.dll anchor missing')

    module_name = out.u64(fast['mscorlib_module_va'])
    if module_name != fast['exec_anchor_va']:
        raise ValueError('fast-search self-check: mscorlib moduleName link is invalid')


    last_mod = out.u64(fast['modules_array_va'] + (expected_images - 1) * 8)
    if last_mod != fast['mscorlib_module_va']:
        raise ValueError('fast-search self-check: mscorlib is not the last module')

    code_reg = fast['code_reg_va']
    if out.u64(code_reg + 120) != expected_images:
        raise ValueError('fast-search self-check: CodeRegistration image count mismatch')
    if out.u64(code_reg + 128) != fast['modules_array_va']:
        raise ValueError('fast-search self-check: CodeRegistration module array mismatch')

    meta_reg = fast['metadata_reg_va']
    if out.u64(meta_reg + 80) != expected_type_defs:
        raise ValueError('fast-search self-check: fieldOffsetsCount mismatch')
    if out.u64(meta_reg + 96) != expected_type_defs:
        raise ValueError('fast-search self-check: typeDefinitionsSizesCount mismatch')

    return {
        'exec_anchor_va': f"0x{fast['exec_anchor_va']:X}",
        'data_segment_va': f"0x{fast['data_segment_va']:X}",
        'mscorlib_last_index': expected_images - 1,
    }


def _self_check_full_generic_mapping(
        path: Path,
        code_reg_va: int,
        metadata_reg_va: int,
        expected_generic_ptrs: int,
        expected_generic_table: int,
) -> dict:
    out = _selfcheck_elf(path)


    generic_ptr_count = out.u64(code_reg_va + 0x10)
    generic_ptr_va = out.u64(code_reg_va + 0x18)


    generic_table_count = out.u64(metadata_reg_va + 0x20)
    generic_table_va = out.u64(metadata_reg_va + 0x28)

    if generic_ptr_count != expected_generic_ptrs:
        raise ValueError(
            f'FULL generic mapping check failed: genericMethodPointersCount '
            f'{generic_ptr_count} != {expected_generic_ptrs}'
        )
    if generic_table_count != expected_generic_table:
        raise ValueError(
            f'FULL generic mapping check failed: genericMethodTableCount '
            f'{generic_table_count} != {expected_generic_table}'
        )
    if expected_generic_ptrs and not generic_ptr_va:
        raise ValueError('FULL generic mapping check failed: genericMethodPointers pointer is null')
    if expected_generic_table and not generic_table_va:
        raise ValueError('FULL generic mapping check failed: genericMethodTable pointer is null')

    return {
        'generic_method_pointers_count': int(generic_ptr_count),
        'generic_method_table_count': int(generic_table_count),
    }


def _self_check_codegen_modules(path_or_elf, code_reg_va: int,
                                require_file_backed_method_arrays: bool = False) -> dict:
    out = _selfcheck_elf(path_or_elf)
    module_count = int(out.u64(code_reg_va + 120))
    modules_va = out.u64(code_reg_va + 128)
    invoker_count = int(out.u64(code_reg_va + 40))
    global_reverse_count = int(out.u64(code_reg_va + 0))
    global_reverse_ptr = out.u64(code_reg_va + 8)


    if global_reverse_count:
        if not global_reverse_ptr or not _is_load_mapped(out, global_reverse_ptr, global_reverse_count * 8):
            raise ValueError('CodeRegistration reverse P/Invoke wrapper array is not mapped')
        for i in range(global_reverse_count):
            ptr = _u64_from_load_image(out, global_reverse_ptr + i * 8)
            if ptr and not _is_exec_va(out, ptr):
                raise ValueError(
                    f'CodeRegistration reverse P/Invoke wrapper[{i}] '
                    f'has non-executable pointer 0x{ptr:X}'
                )

    total_adjustors = 0
    total_reverse = 0
    total_ranges = 0
    total_rgctxs = 0
    bad_invoker_indices = 0

    for i in range(module_count):
        mod = out.u64(modules_va + i * 8)
        if not mod:
            continue
        name_ptr = out.u64(mod + 0x00)
        if not name_ptr or not _is_file_backed(out, name_ptr, 1):
            raise ValueError(f'CodeGenModule self-check: module[{i}] has invalid name pointer')

        method_count = int(out.u64(mod + 0x08))
        if require_file_backed_method_arrays and method_count:
            method_array = out.u64(mod + 0x10)
            if not _is_file_backed(out, method_array, method_count * 8):
                raise ValueError(
                    f'CodeGenModule self-check: module[{i}] method pointer array '
                    'is not fully file-backed'
                )
            for j in range(method_count):
                fn = out.u64(method_array + j * 8)
                if fn and not _is_exec_va(out, fn):
                    raise ValueError(
                        f'CodeGenModule self-check: module[{i}] method pointer '
                        f'[{j}] is not executable (0x{fn:X})'
                    )
        adjustor_count = int(out.u64(mod + 0x18))
        adjustor_ptr = out.u64(mod + 0x20)
        invoker_indices = out.u64(mod + 0x28)
        reverse_count = int(out.u64(mod + 0x30))
        reverse_ptr = out.u64(mod + 0x38)
        range_count = int(out.u64(mod + 0x40))
        ranges_ptr = out.u64(mod + 0x48)
        rgctx_count = int(out.u64(mod + 0x50))
        rgctx_ptr = out.u64(mod + 0x58)

        total_adjustors += adjustor_count
        total_reverse += reverse_count
        total_ranges += range_count
        total_rgctxs += rgctx_count

        if adjustor_count:
            if not adjustor_ptr:
                raise ValueError(f'CodeGenModule self-check: module[{i}] adjustor pointer is null')
            for j in range(adjustor_count):
                token = out.u32(adjustor_ptr + j * 16)
                fn = out.u64(adjustor_ptr + j * 16 + 8)
                if (token >> 24) != 0x06 or not _is_exec_va(out, fn):
                    raise ValueError(
                        f'CodeGenModule self-check: bad adjustor thunk module[{i}] entry[{j}]'
                    )

        if method_count and invoker_indices:
            for j in range(method_count):
                index = out.i32(invoker_indices + j * 4)
                if index != -1 and not (0 <= index < invoker_count):
                    bad_invoker_indices += 1

        if reverse_count:
            if not reverse_ptr:
                raise ValueError(f'CodeGenModule self-check: module[{i}] reverse P/Invoke pointer is null')
            for j in range(reverse_count):
                va = reverse_ptr + j * 24
                token = out.u32(va + 0)
                index = out.i32(va + 4)
                method = out.u64(va + 8)
                if (token >> 24) != 0x06 or not (0 <= index < global_reverse_count):
                    raise ValueError(
                        f'CodeGenModule self-check: bad reverse P/Invoke tuple module[{i}] entry[{j}]'
                    )
                if not method or not _is_load_mapped(out, method, 8):
                    raise ValueError(
                        f'CodeGenModule self-check: reverse P/Invoke method slot module[{i}] entry[{j}] is invalid'
                    )

        if range_count:
            if not ranges_ptr:
                raise ValueError(f'CodeGenModule self-check: module[{i}] RGCTX ranges pointer is null')
            for j in range(range_count):
                token, start, length = struct.unpack('<Iii', out.read(ranges_ptr + j * 12, 12))
                if start < 0 or length < 0 or start + length > rgctx_count:
                    raise ValueError(
                        f'CodeGenModule self-check: module[{i}] RGCTX range[{j}] is out of bounds'
                    )
                if (token >> 24) not in {0x02, 0x04, 0x06, 0x08, 0x14, 0x17, 0x20, 0x23, 0x26, 0x2A}:
                    raise ValueError(
                        f'CodeGenModule self-check: module[{i}] RGCTX range[{j}] has bad token 0x{token:X}'
                    )

        if rgctx_count:
            if not rgctx_ptr or not _rgctx_defs_look_stock(out, rgctx_ptr, rgctx_count):
                raise ValueError(f'CodeGenModule self-check: module[{i}] RGCTX definitions are invalid')

    if bad_invoker_indices:
        raise ValueError(
            f'CodeGenModule self-check: {bad_invoker_indices} invoker indices are out of range'
        )


    return {
        'modules': module_count,
        'adjustor_thunks': total_adjustors,
        'reverse_pinvoke_records': total_reverse,
        'global_reverse_pinvoke_wrappers': global_reverse_count,
        'rgctx_ranges': total_ranges,
        'rgctx_definitions': total_rgctxs,
    }


def _self_check_stock_output(path: Path, code_reg_va: int, metadata_reg_va: int, expected_images: int, expected_types: int, expected_type_defs: int) -> dict:
    out = _selfcheck_elf(path)
    code_modules_count = out.u64(code_reg_va + 120)
    code_modules = out.u64(code_reg_va + 128)
    types_count = out.u64(metadata_reg_va + 48)
    field_offsets_count = out.u64(metadata_reg_va + 80)
    type_sizes_count = out.u64(metadata_reg_va + 96)
    type_sizes_ptr = out.u64(metadata_reg_va + 104)
    if code_modules_count != expected_images:
        raise ValueError(f'stock self-check: codeGenModulesCount={code_modules_count}, expected {expected_images}')
    if types_count != expected_types:
        raise ValueError(f'stock self-check: typesCount={types_count}, expected {expected_types}')
    if field_offsets_count != expected_type_defs or type_sizes_count != expected_type_defs:
        raise ValueError('stock self-check: type definition counts do not match metadata')
    if not _is_file_backed(out, code_modules, max(8, expected_images * 8)):
        raise ValueError('stock self-check: codeGenModules array is not file-backed')
    if not _is_file_backed(out, type_sizes_ptr, max(8, expected_type_defs * 8)):
        raise ValueError('stock self-check: search typeDefinitionsSizes array is not file-backed')


    version31_marker = out.u64(code_reg_va + 32)
    if version31_marker <= 0x50000:
        raise ValueError('stock self-check: v31 CodeRegistration marker is too small for AutoPlusInit')
    return {
        'codegen_modules_count': code_modules_count,
        'types_count': types_count,
        'type_definitions_count': field_offsets_count,
        'version31_marker': f'0x{version31_marker:X}',
    }


IL2CPP_TYPE_PTR, IL2CPP_TYPE_BYREF = 0x0F, 0x10
IL2CPP_TYPE_ARRAY, IL2CPP_TYPE_GENERICINST, IL2CPP_TYPE_SZARRAY = 0x14, 0x15, 0x1D


def _runtime_layout(elf: ELF64, profile: dict) -> dict:
    rt = profile['runtime']
    cr = profile['code_registration_va']
    mr = profile['metadata_registration_va']

    def ptr(base, slot):
        return _u64_from_load_image(elf, base + slot) if slot is not None else 0

    def cnt(base, slot):
        return elf.u32(base + slot) if slot is not None else 0

    meta = {}
    for key, (p, c) in rt['metadata_registration'].items():
        meta[key] = ptr(mr, p)
        meta[key + '_count'] = cnt(mr, c)
    code = {}
    for key in ('reverse_pinvoke', 'generic_method_pointers', 'generic_adjustor_thunks', 'invoker_pointers',
                'unresolved_virtual', 'unresolved_instance', 'unresolved_static', 'interop', 'codegen_modules'):
        p, c = rt['code_registration'].get(key, (None, None))
        code[key] = ptr(cr, p)
        code[key + '_count'] = cnt(cr, c)
    if meta['field_offsets_count'] != profile['counts']['type_definitions']:
        raise ValueError('fieldOffsetsCount does not match TypeDefinition count')
    if code['codegen_modules_count'] != profile['records']['images']['count']:
        raise ValueError('codeGenModulesCount does not match ImageDefinition count')
    return {'metadata': meta, 'code': code}


class _TypeCodec:
    def __init__(self, elf: ELF64, profile: dict):
        spec = profile['il2cpp_type']
        self.elf = elf
        self.desc_off = spec['descriptor_offset']
        self.data_off = spec['data_offset']
        self.bits = spec['bits']
        self.flags = spec.get('flags')

    def field(self, desc: int, name: str) -> int:
        pos, width = self.bits[name]
        return (desc >> pos) & ((1 << width) - 1)

    def read(self, ptr: int) -> tuple[int, int, int]:
        desc = self.elf.u32(ptr + self.desc_off)
        data = _u64_from_load_image(self.elf, ptr + self.data_off)
        kind = self.field(desc, 'type')
        if self.flags:
            flags = self.elf.u32(ptr + self.flags['offset'])
            def read_flag(name):
                pos, width = self.flags[name]
                return (flags >> pos) & ((1 << width) - 1)
            desc = (read_flag('attrs') | kind << 16 | read_flag('byref') << 29 |
                    read_flag('valuetype') << 31)
        return desc, kind, data

    def stock_bits(self, desc: int) -> int:
        if self.flags:
            return desc
        f = self.field
        return (f(desc, 'attrs') | f(desc, 'type') << 16 | f(desc, 'num_mods') << 24 |
                f(desc, 'byref') << 29 | f(desc, 'pinned') << 30 | f(desc, 'valuetype') << 31)


def _collect_types(elf: ELF64, codec: _TypeCodec, layout: dict, rt: dict) -> list[int]:
    meta = layout['metadata']
    types = [_u64_from_load_image(elf, meta['types'] + i * 8) for i in range(meta['types_count'])]
    known = set(types)
    extra = []
    gi, gc = rt['generic_inst'], rt['generic_class']
    work = list(types)
    while work:
        ptr = work.pop()
        if not ptr:
            continue
        _, kind, data = codec.read(ptr)
        refs = []
        if kind in (IL2CPP_TYPE_PTR, IL2CPP_TYPE_BYREF, IL2CPP_TYPE_SZARRAY) and data:
            refs.append(data)
        elif kind == IL2CPP_TYPE_ARRAY and data:
            refs.append(_array_etype(elf, data, known)[0])
        elif kind == IL2CPP_TYPE_GENERICINST and data:
            refs.append(_u64_from_load_image(elf, data + gc['type']))
            inst = _u64_from_load_image(elf, data + gc['class_inst'])
            if inst:
                argc = _u64_from_load_image(elf, inst + gi['type_argc'])
                argv = _u64_from_load_image(elf, inst + gi['type_argv'])
                refs.extend(_u64_from_load_image(elf, argv + k * 8) for k in range(min(argc, 128)))
        for r in refs:
            if r and r not in known and _is_load_mapped(elf, r, 16):
                known.add(r)
                extra.append(r)
                work.append(r)
    return types + extra


def _array_etype(elf: ELF64, desc_va: int, known: set) -> tuple[int, int, int]:

    etype = None
    rank = 0
    for off in range(0, 40, 8):
        if not _is_load_mapped(elf, desc_va + off, 8):
            break
        q = _u64_from_load_image(elf, desc_va + off)
        if (desc_va + off) in elf.relocated_u64 or q in known:
            if etype is None and q in known:
                etype = (q, off)
            continue
        for k in range(8):
            b = (q >> (8 * k)) & 0xFF
            if 1 <= b <= 32:
                rank = max(rank, b)
    if etype is None:
        raise ValueError(f'Il2CppArrayType 0x{desc_va:X} has no element type')
    return etype[0], rank, etype[1]


def _normalize_types(buf: bytearray, elf: ELF64, codec: _TypeCodec, type_ptrs: list[int], app) -> dict:
    known = set(type_ptrs)
    decoded = {}
    for ptr in known:
        if ptr:
            decoded[ptr] = codec.read(ptr)
    arrays = {}
    for ptr, (desc, kind, data) in decoded.items():
        if kind == IL2CPP_TYPE_ARRAY and data:
            new = arrays.get(data)
            if new is None:
                etype, rank, _ = _array_etype(elf, data, known)
                if not rank:
                    raise ValueError(f'Il2CppArrayType 0x{data:X} has no rank')
                new = app.add(struct.pack('<QBBB5xQQ', etype, rank, 0, 0, 0, 0), 8)
                arrays[data] = new
            data = new
        _patch_u64_va(buf, elf, ptr, data)
        _patch_u64_va(buf, elf, ptr + 8, codec.stock_bits(desc))
    return {'types': len(decoded), 'arrays': len(arrays)}


def _normalize_generic_objects(buf: bytearray, elf: ELF64, layout: dict, rt: dict) -> dict:
    meta = layout['metadata']
    gi, gc = rt['generic_inst'], rt['generic_class']
    insts = set()
    for i in range(meta['generic_insts_count']):
        inst = _u64_from_load_image(elf, meta['generic_insts'] + i * 8)
        argc = _u64_from_load_image(elf, inst + gi['type_argc'])
        argv = _u64_from_load_image(elf, inst + gi['type_argv'])
        if not 0 < argc <= 128 or not _is_load_mapped(elf, argv, argc * 8):
            raise ValueError(f'GenericInst[{i}] is malformed')
        insts.add((inst, argc, argv))
    for inst, argc, argv in insts:
        _patch_u64_va(buf, elf, inst, argc)
        _patch_u64_va(buf, elf, inst + 8, argv)
    classes = set()
    for i in range(meta['generic_classes_count']):
        cls = _u64_from_load_image(elf, meta['generic_classes'] + i * 8)
        classes.add((cls, _u64_from_load_image(elf, cls + gc['type']),
                     _u64_from_load_image(elf, cls + gc['class_inst'])))
    for cls, typ, inst in classes:
        _patch_u64_va(buf, elf, cls, typ)
        _patch_u64_va(buf, elf, cls + 8, inst)
        _patch_u64_va(buf, elf, cls + 16, 0)
        _patch_u64_va(buf, elf, cls + 24, 0)
    return {'generic_insts': len(insts), 'generic_classes': len(classes)}


def _int_table(elf: ELF64, ptr: int, count: int, stride: int, order: list[int]) -> bytes:
    raw = elf.read(ptr, count * stride)
    out = bytearray()
    for i in range(count):
        out += b''.join(raw[i * stride + o:i * stride + o + 4] for o in order)
    return bytes(out)


def _materialize_pointers(elf: ELF64, ptr: int, count: int, app, executable_only: bool = True) -> tuple[int, dict]:
    stats = {'slots': count, 'executable': 0, 'dropped': 0}
    out = bytearray(count * 8)
    for i in range(count):
        v = _u64_from_load_image(elf, ptr + i * 8) if ptr else 0
        if v and (not executable_only or _is_exec_va(elf, v)):
            struct.pack_into('<Q', out, i * 8, v)
            stats['executable'] += 1
        elif v:
            stats['dropped'] += 1
    return (app.add(out, 8) if count else 0), stats


def _build_stock_modules_auto(elf: ELF64, layout: dict, rt: dict, app, struct_rgctx_guard: bool) -> tuple:
    code = layout['code']
    m = rt['codegen_module']
    modules, diag = [], {'method_slots': 0, 'method_rgctx_ranges_hidden': 0,
                         'method_rgctx_items_hidden': 0, 'non_method_rgctx_ranges_kept': 0}
    mscorlib_index, mscorlib_template = -1, None

    def u32(base, off):
        return elf.u32(base + off)

    for i in range(code['codegen_modules_count']):
        mod = _u64_from_load_image(elf, code['codegen_modules'] + i * 8)
        name_ptr = _u64_from_load_image(elf, mod + m['name'])
        name = elf.cstr(name_ptr, 300)
        method_count = u32(mod, m['method_pointer_count'])
        method_ptrs, _ = _materialize_pointers(elf, _u64_from_load_image(elf, mod + m['method_pointers']), method_count, app)
        diag['method_slots'] += method_count
        inv = _u64_from_load_image(elf, mod + m['invoker_indices'])
        if method_count and inv and not _is_file_backed(elf, inv, method_count * 4):
            inv = app.add(bytes(method_count * 4), 8)

        thunk_count, thunks = 0, 0
        spec = m.get('adjustor_thunks')
        if spec:
            thunk_count = u32(mod, spec['count'])
            src = _u64_from_load_image(elf, mod + spec['pointer'])
            blob = bytearray()
            for k in range(thunk_count):
                tok = _u64_from_load_image(elf, src + k * 16 + spec['layout']['token']) & 0xFFFFFFFF
                fn = _u64_from_load_image(elf, src + k * 16 + spec['layout']['method'])
                blob += struct.pack('<IIQ', tok, 0, fn)
            thunks = app.add(blob, 8) if blob else 0

        rev_count, rev = 0, 0
        spec = m.get('reverse_pinvoke')
        if spec:
            rev_count = u32(mod, spec['count'])
            src = _u64_from_load_image(elf, mod + spec['pointer'])
            lay = spec['layout']
            blob = bytearray()
            for k in range(rev_count):
                va = src + k * 24
                blob += struct.pack('<IiQII', elf.u32(va + lay['token']), elf.i32(va + lay['index']),
                                    _u64_from_load_image(elf, va + lay['method']),
                                    elf.u32(va + lay['generic_method_index']), 0)
            rev = app.add(blob, 8) if blob else 0

        range_count, ranges = 0, 0
        spec = m.get('rgctx_ranges')
        if spec:
            n = u32(mod, spec['count'])
            src = _u64_from_load_image(elf, mod + spec['pointer'])
            lay = spec['layout']
            blob = b''.join(struct.pack('<Iii', elf.u32(src + k * 12 + lay['token']),
                                        elf.i32(src + k * 12 + lay['start']),
                                        elf.i32(src + k * 12 + lay['length'])) for k in range(n))
            if struct_rgctx_guard and blob:
                blob, g = _filter_method_rgctx_ranges_for_stock_struct(blob)
                diag['method_rgctx_ranges_hidden'] += g['method_ranges_hidden']
                diag['method_rgctx_items_hidden'] += g['method_rgctx_items_hidden']
                diag['non_method_rgctx_ranges_kept'] += g['non_method_ranges_kept']
            range_count = len(blob) // 12
            ranges = app.add(blob, 8) if blob else 0

        rgctx_count, rgctxs = 0, 0
        spec = m.get('rgctxs')
        if spec:
            rgctx_count = u32(mod, spec['count'])
            src = _u64_from_load_image(elf, mod + spec['pointer'])
            lay = spec['layout']
            if lay['type'] == 0 and (not rgctx_count or _is_file_backed(elf, src, rgctx_count * 16)):
                rgctxs = src
            elif rgctx_count:
                rgctxs = app.add(b''.join(struct.pack('<QQ', _u64_from_load_image(elf, src + k * 16 + lay['type']),
                                                      _u64_from_load_image(elf, src + k * 16 + lay['data']))
                                          for k in range(rgctx_count)), 8)

        stock = struct.pack('<QqQqQQqQqQqQQQQQQ', name_ptr, method_count, method_ptrs, thunk_count, thunks,
                            inv, rev_count, rev, range_count, ranges, rgctx_count, rgctxs, 0, 0, 0, 0, 0)
        modules.append(app.add(stock, 8))
        if name.lower() == 'mscorlib.dll':
            mscorlib_index, mscorlib_template = i, stock
    if mscorlib_template is None:
        raise ValueError('mscorlib.dll CodeGenModule missing')
    array = app.add(b''.join(struct.pack('<Q', p) for p in modules), 8)
    return array, modules, diag, mscorlib_index, mscorlib_template


def build_stock_compatible_lib(elf: ELF64, md: ProtectedMetadata, output_path: Path,
                               keep_method_rgctx: bool = False) -> dict:
    profile = md.profile
    rt = profile['runtime']
    layout = _runtime_layout(elf, profile)
    codec = _TypeCodec(elf, profile)
    buf = bytearray(elf.data)
    app = _LoadAppender(elf, buf)

    type_ptrs = _collect_types(elf, codec, layout, rt)
    original_types = layout['metadata']['types_count']
    generic_diag = _normalize_generic_objects(buf, elf, layout, rt)
    type_diag = _normalize_types(buf, elf, codec, type_ptrs, app)
    layout['metadata']['types'] = app.add(b''.join(struct.pack('<Q', p) for p in type_ptrs), 8)
    layout['metadata']['types_count'] = len(type_ptrs)

    spec = rt['method_spec']
    method_specs_va = app.add(_int_table(
        elf, layout['metadata']['method_specs'], layout['metadata']['method_specs_count'], 12,
        [spec['method_definition'], spec['class_inst'], spec['method_inst']]), 8)
    gmt = rt['generic_method_table']
    generic_table_va = app.add(_int_table(
        elf, layout['metadata']['generic_method_table'], layout['metadata']['generic_method_table_count'], 16,
        [gmt['generic_method_index'], gmt['method_index'], gmt['invoker_index'], gmt['adjustor_thunk_index']]), 8)

    code = layout['code']
    pointer_diag = {}
    for key in ('generic_method_pointers', 'invoker_pointers', 'reverse_pinvoke', 'unresolved_virtual'):
        if code.get(key) and code.get(key + '_count'):
            code[key], pointer_diag[key] = _materialize_pointers(elf, code[key], code[key + '_count'], app)

    modules_array_va, module_vas, module_diag, mscorlib_index, mscorlib_template = _build_stock_modules_auto(
        elf, layout, rt, app, struct_rgctx_guard=not keep_method_rgctx)
    if module_diag['method_slots'] != md.count('methods'):
        raise ValueError(f"CodeGenModule method slots {module_diag['method_slots']} != {md.count('methods')}")

    fast = _install_fast_stock_search(buf, elf, app, layout, module_vas, mscorlib_index, mscorlib_template,
                                      generic_table_va, method_specs_va)
    code_reg_va, metadata_reg_va = fast['code_reg_va'], fast['metadata_reg_va']
    output_path.write_bytes(buf)

    check_elf = ELF64(output_path)
    self_check = _self_check_stock_output(check_elf, code_reg_va, metadata_reg_va, code['codegen_modules_count'],
                                          layout['metadata']['types_count'], layout['metadata']['field_offsets_count'])
    fast_check = _self_check_fast_search(check_elf, fast, code['codegen_modules_count'],
                                         layout['metadata']['field_offsets_count'])
    exact = _self_check_stock_plussearch_exact(check_elf, code_reg_va, metadata_reg_va,
                                               code['codegen_modules_count'], layout['metadata']['field_offsets_count'])
    array_check = _self_check_array_types(check_elf, metadata_reg_va)
    full_generic = _self_check_full_generic_mapping(check_elf, code_reg_va, metadata_reg_va,
                                                    code['generic_method_pointers_count'],
                                                    layout['metadata']['generic_method_table_count'])
    module_check = _self_check_codegen_modules(check_elf, code_reg_va, require_file_backed_method_arrays=True)
    return {
        'stock_code_registration_va': f'0x{code_reg_va:X}',
        'stock_metadata_registration_va': f'0x{metadata_reg_va:X}',
        'type_graph': {'original_types_count': original_types, 'extra_types_count': len(type_ptrs) - original_types,
                       'final_types_count': len(type_ptrs)},
        'type_normalization': type_diag, 'generic_objects': generic_diag,
        'pointer_arrays': pointer_diag, 'codegen_diagnostics': module_diag,
        'method_rgctx_guard_enabled': not keep_method_rgctx,
        'array_self_check': array_check, 'full_generic_mapping': full_generic,
        'codegen_module_self_check': module_check, 'fast_search': fast_check,
        'stock_plussearch_exact': exact, 'self_check': self_check,
    }


def _profile_summary(profile: dict) -> dict:
    out = {k: v for k, v in profile.items() if k not in ('solver',)}
    return json.loads(json.dumps(out, default=lambda o: o if isinstance(o, (int, str)) else str(o)))


class FakeElf:
    def __init__(self, blob: bytes):
        self.blob = blob

    def read(self, va, size):
        if va + size > len(self.blob):
            raise ValueError('not file-backed')
        return self.blob[va:va + size]


def test_header_tiling_recovers_shuffled_sections():
    hsize = 0x40
    values = [0] * (hsize // 4)
    values[3], values[6] = hsize, 0x130
    values[1], values[5] = hsize + 0x130, 0x244
    values[7], values[9] = hsize + 0x376, 0x1B8
    blob = struct.pack(f'<{len(values)}I', *values) + bytes(0x800)
    h = solve_header_sections(FakeElf(blob), 0, probe=hsize)
    got = [(s['start'], s['offset_field'], s.get('size')) for s in h['sections']]
    assert got[0] == (hsize, 12, 0x130)
    assert got[1] == (hsize + 0x130, 4, 0x244)
    assert got[2][:2] == (hsize + 0x376, 28)


def test_range_pairs_find_start_count_columns_that_tile():
    counts = np.array([2, 0, 3, 1], np.int64)
    starts = np.array([0, -1, 3, 2], np.int64)
    raw = b''.join(struct.pack('<HiH', 0xAAAA, int(s), int(c)) for s, c in zip(starts, counts))
    t = Tbl(raw, 8)
    assert (2, 4, 6, 2, 6) in range_pairs(t, (4,), (2,))
    assert tiles(starts, counts, 6)
    assert not tiles(np.array([0, -1, 2, 2]), counts, 6)


def test_assign_requires_full_non_overlapping_cover():
    fields = {'a': [(1.0, 0, 4), (0.5, 2, 4)], 'b': [(1.0, 4, 2), (0.9, 0, 2)]}
    assert assign(6, fields) == {'a': (0, 4), 'b': (4, 2)}
    try:
        assign(8, fields)
    except ProfileError:
        return
    raise AssertionError("Missing coverage check")


def test_decode_aarch64_forms():
    assert decode(0xF9400A60, 0) == ('ldr', 0, 19, 0x10, 8, False)
    assert decode(0x53087D08, 0)[0] == 'ubfx'
    assert decode(0x94000004, 0x100) == ('bl', 0x110)


def test_real_library_profile(lib):
    elf = ELF64(Path(lib))
    profile = build_profile(elf)
    md = ProtectedMetadata(elf, profile)
    md.load_all()
    solver = profile['solver']
    codec = _TypeCodec(elf, profile)
    fields = solver.fd.s(*solver.fd_pick['type'])
    assert np.all((fields >= 0) & (fields < solver.types_count))
    attrs = solver.attrs_of(fields)
    assert np.all((attrs & 7) <= 6)
    assert np.any((attrs & 7) == 6) and np.any((attrs & 7) == 1)
    assert np.any(attrs & 0x10) and np.any(attrs & 0x40)
    for index in np.unique(fields):
        ptr = int(solver.type_ptrs[index])
        desc, kind, data = codec.read(ptr)
        stock = codec.stock_bits(desc)
        assert stock & 0xffff == solver.type_attrs[index]
        assert (stock >> 16) & 0xff == kind == solver.type_kind[index]
        if profile['il2cpp_type'].get('flags'):
            assert stock & 0xffff == (elf.u32(ptr) >> 5) & 0xffff
            assert kind == (elf.u16(ptr + 16) >> 1) & 0xff
    if profile['il2cpp_type'].get('flags'):
        assert np.count_nonzero(attrs & 0x40) == 21342
        assert np.count_nonzero(attrs & 0x10) == 35093
        assert np.count_nonzero(attrs & 0x20) == 26693
        assert profile['records']['field_default_values']['count'] == 22625
    assert len(md.type_defs) == profile['counts']['type_definitions']
    assert sum(img.type_count for img in md.images) == len(md.type_defs)
    assert {'generic_method_pointers', 'invoker_pointers', 'codegen_modules'} <= set(profile['runtime']['code_registration'])


def test_branch_run_alone_is_not_an_api():
    assert not list(scan(np.full(1024, 0x14000001, dtype='<u4'), 0))


def test_arm64_api(path):
    lines = extract(Path(path)).splitlines()
    assert lines[0] == 'name\twrapper\tinternal'
    rows = [line.split('\t') for line in lines[1:]]
    required = set('''il2cpp_array_class_get
il2cpp_array_element_size
il2cpp_array_length
il2cpp_array_new
il2cpp_array_new_specific
il2cpp_assembly_get_image
il2cpp_class_from_name
il2cpp_class_from_type
il2cpp_class_get_element_class
il2cpp_class_get_field_from_name
il2cpp_class_get_fields
il2cpp_class_get_flags
il2cpp_class_get_image
il2cpp_class_get_interfaces
il2cpp_class_get_method_from_name
il2cpp_class_get_methods
il2cpp_class_get_name
il2cpp_class_get_namespace
il2cpp_class_get_nested_types
il2cpp_class_get_parent
il2cpp_class_get_rank
il2cpp_class_get_type
il2cpp_class_instance_size
il2cpp_class_is_abstract
il2cpp_class_is_valuetype
il2cpp_domain_assembly_open
il2cpp_domain_get
il2cpp_field_get_flags
il2cpp_field_get_name
il2cpp_field_get_offset
il2cpp_field_get_parent
il2cpp_field_get_type
il2cpp_field_get_value
il2cpp_gc_get_heap_size
il2cpp_gc_get_used_size
il2cpp_method_get_class
il2cpp_method_get_name
il2cpp_method_get_param
il2cpp_method_get_param_count
il2cpp_method_get_return_type
il2cpp_method_is_generic
il2cpp_method_is_inflated
il2cpp_method_is_instance
il2cpp_object_get_class
il2cpp_object_new
il2cpp_object_unbox
il2cpp_resolve_icall
il2cpp_string_chars
il2cpp_string_intern
il2cpp_string_length
il2cpp_string_new
il2cpp_string_new_len
il2cpp_thread_attach
il2cpp_thread_current
il2cpp_thread_detach
il2cpp_type_get_type'''.split())
    assert required <= {r[0] for r in rows}
    assert len({r[0] for r in rows}) == len(rows)
    assert all((w or i) and all(int(x, 16) % 4 == 0 for x in (w, i) if x)
               for _, w, i in rows)
    assert any(name == 'il2cpp_domain_get' and w and i for name, w, i in rows)

    from capstone import Cs, CS_ARCH_ARM64
    from elftools.elf.elffile import ELFFile
    cs = Cs(CS_ARCH_ARM64, 0)
    with open(path, 'rb') as stream:
        elf = ELFFile(stream)
        seg = next(s for s in elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_flags'] & 1)
        va = seg['p_vaddr']
        data = seg.data()

    def instructions(address, n):
        assert va <= address < va + len(data)
        return list(cs.disasm(data[address-va:address-va+4*n], address))

    addrs = {}
    for name, w, i in rows:
        w, i = int(w or '0', 16), int(i or '0', 16)
        addrs[name[7:]] = (w, i)
        for address in (w, i):
            if address:
                assert instructions(address, 1)
        if not (w and i):
            continue

        length = {'class_from_name': 20, 'set_commandline_arguments': 4,
                  'class_from_type': 2, 'class_from_il2cpp_type': 2,
                  'domain_assembly_open': 2, 'object_new': 2}.get(name[7:], 1)
        dest = set()
        for x in instructions(w, length):
            if x.mnemonic in ('b', 'bl'):
                addr = int(x.op_str[1:], 16)
                dest.add(addr)
                if name == 'il2cpp_object_new':
                    thunk = instructions(addr,1)[0]
                    if thunk.mnemonic == 'b':
                        dest.add(int(thunk.op_str[1:],16))
        assert i in dest, name

    assert addrs['method_get_declaring_type'][1] == addrs['method_get_class'][1]
    assert addrs['method_get_declaring_type'][0] != addrs['method_get_class'][0]
    assert addrs['class_from_type'][1] == addrs['class_from_il2cpp_type'][1]
    assert addrs['class_from_type'][0] != addrs['class_from_il2cpp_type'][0]
    for key, shape in [('class_get_image',['ldr','ret']), ('class_get_assemblyname',['ldr','ldr','ret'])]:
        assert [x.mnemonic for x in instructions(addrs[key][1],len(shape))] == shape
    assert 'sbfiz' in [x.mnemonic for x in instructions(addrs['string_new_utf16'][1],15)]


    words = np.frombuffer(data, '<u4').copy()
    a, b = addrs['string_length'], addrs['string_chars']
    def redirect(w, i):
        words[(w-va)//4] = 0x14000000 | (((i-w)//4) & 0x3ffffff)
    redirect(a[0], b[1])
    redirect(b[0], a[1])
    swapped, = scan(words, va)
    assert swapped['string_length'][:2] == (b[0], a[1])
    assert swapped['string_chars'][:2] == (a[0], b[1])
    redirect(b[0], b[1])
    ambiguous, = scan(words, va)
    assert 'string_length' not in ambiguous and 'string_chars' not in ambiguous


def self_test(libraries, profile):
    if not __debug__:
        raise RuntimeError('Run without -O for tests')
    tests = [test_header_tiling_recovers_shuffled_sections,
             test_range_pairs_find_start_count_columns_that_tile,
             test_assign_requires_full_non_overlapping_cover,
             test_decode_aarch64_forms,
             test_branch_run_alone_is_not_an_api]
    for check in tests:
        check()
    total = len(tests)
    for path in libraries:
        test_arm64_api(path)
        print(f'API OK {path}')
        total += 1
    if profile:
        test_real_library_profile(profile)
        print(f'Profile OK {profile}')
        total += 1
    print(f'{total} tests passed')


def main() -> None:
    parser = argparse.ArgumentParser(
        description='Recovers supported IL2CPP v31 layouts from libunity.so '
                    'and emits stock-Il2CppDumper-compatible global-metadata.dat + libunity.so.')
    parser.add_argument('lib', type=Path, nargs='?', default=None,
                        help='libunity.so, directory, APK/ZIP/XAPK. Omit for auto-search.')
    parser.add_argument('-o', '--out', type=Path, default=None, help='Output directory. Default: ./fordumper')
    parser.add_argument('--quiet', action='store_true', help='Suppress normal progress output')
    parser.add_argument('--progress', action='store_true', help='Emit machine-readable progress on stderr')
    parser.add_argument('--keep-method-rgctx', action='store_true',
                        help='Expose method-level RGCTX ranges to stock StructGenerator (large il2cpp.h).')
    parser.add_argument('--profile-only', action='store_true', help='Recover and print the layout profile, then exit')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--api-only', action='store_true')
    mode.add_argument('--self-test', nargs='*', type=Path, metavar='LIB')
    parser.add_argument('--test-profile', type=Path, metavar='LIB')
    args = parser.parse_args()
    if args.self_test is not None:
        self_test(args.self_test, args.test_profile)
        return
    if args.test_profile:
        parser.error('--test-profile requires --self-test')
    if args.quiet:
        import builtins
        builtins.print = lambda *a, **k: None

    def progress(stage: str) -> None:
        if args.progress:
            sys.stderr.write(f'PROGRESS|{stage}\n')
            sys.stderr.flush()

    lib_path = resolve_input_path(args.lib)
    out_path = args.out.expanduser().resolve() if args.out else (Path.cwd() / 'fordumper').resolve()
    if args.api_only:
        result = extract(lib_path)
        out_path.mkdir(parents=True, exist_ok=True)
        destination = out_path / 'api-il2cpp.txt'
        if destination.resolve() == lib_path.resolve():
            parser.error('Output would replace input')
        destination.write_text(result, encoding='utf8')
        print(f'IL2CPP API: {len(result.splitlines()) - 1} entries')
        return
    print(f'[auto] libunity.so: {lib_path}')
    progress('Reading ELF and relocations')
    elf = ELF64(lib_path)
    progress('Recovering protected layout')
    profile = build_profile(elf)
    summary = _profile_summary(profile)
    print(f"[auto] metadata 0x{profile['metadata_va']:X}, CodeRegistration 0x{profile['code_registration_va']:X}, "
          f"MetadataRegistration 0x{profile['metadata_registration_va']:X}")
    for name, rec in profile['records'].items():
        print(f"[auto] {name}: header+0x{rec['offset_field']:X} -> +0x{rec['offset']:X}, "
              f"{rec['count']} x {rec['stride']} {rec['fields'] if rec['fields'] else ''}")
    if args.profile_only:
        print(json.dumps(summary, indent=1))
        return

    out_path.mkdir(parents=True, exist_ok=True)
    progress('Parsing protected metadata')
    md = ProtectedMetadata(elf, profile)
    md.load_all()
    progress(f'Metadata loaded: {len(md.type_defs):,} classes')
    rebuilt, manifest = rebuild_global_metadata_v31(md)
    metadata_path = out_path / 'global-metadata.dat'
    metadata_path.write_bytes(rebuilt)

    stock_lib_path = out_path / 'libunity.so'
    if stock_lib_path.resolve() == lib_path.resolve():
        raise ValueError('Refusing to overwrite the input libunity.so; choose a separate output directory')
    progress('Normalizing runtime structures')
    stock = build_stock_compatible_lib(elf, md, stock_lib_path, keep_method_rgctx=args.keep_method_rgctx)
    (out_path / 'profile.json').write_text(json.dumps(summary, indent=1), encoding='utf-8')
    print(f"[stock] CodeRegistration: {stock['stock_code_registration_va']}")
    print(f"[stock] MetadataRegistration: {stock['stock_metadata_registration_va']}")
    print(f"[stock] types: {stock['type_graph']}")
    print(f'[ok] wrote {stock_lib_path}')
    print(f'[ok] wrote {metadata_path}')


if __name__ == '__main__':
    main()
