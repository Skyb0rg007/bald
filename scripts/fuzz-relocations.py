#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential relocation fuzzer: synthesize ELF relocatable objects with
random relocations for each target, link them with two bald binaries in
several output modes, and require identical outputs or identical refusals.
A panic in either binary is always a failure. Pass the same binary twice to
look for panics alone.

    scripts/fuzz-relocations.py CONTROL CANDIDATE [--seeds N] [--arch A ...] [--jobs N]
"""
import argparse, os, random, re, shutil, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

ARCHES = {
    'x86_64': dict(m=62, c64=True, le=True, rela=True, flags=0, emu='elf_x86_64', types=range(0, 64)),
    'i386': dict(m=3, c64=False, le=True, rela=False, flags=0, emu='elf_i386', types=range(0, 64)),
    'aarch64': dict(m=183, c64=True, le=True, rela=True, flags=0, emu='aarch64linux',
                    types=list(range(0, 4)) + list(range(256, 320)) + list(range(512, 600)) + list(range(1024, 1040))),
    'arm': dict(m=40, c64=False, le=True, rela=False, flags=0x5000000, emu='armelf_linux_eabi', types=range(0, 256)),
    'riscv64': dict(m=243, c64=True, le=True, rela=True, flags=5, emu='elf64lriscv', types=range(0, 70)),
    'riscv32': dict(m=243, c64=False, le=True, rela=True, flags=5, emu='elf32lriscv', types=range(0, 70)),
    'loongarch64': dict(m=258, c64=True, le=True, rela=True, flags=0x43, emu='elf64loongarch', types=range(0, 130)),
    'loongarch32': dict(m=258, c64=False, le=True, rela=True, flags=0x43, emu='elf32loongarch', types=range(0, 130)),
    'ppc64le': dict(m=21, c64=True, le=True, rela=True, flags=2, emu='elf64lppc', types=range(0, 256)),
    'ppc64v1': dict(m=21, c64=True, le=False, rela=True, flags=0, emu='elf64ppc', types=range(0, 256)),
    'ppc32': dict(m=20, c64=False, le=False, rela=True, flags=0, emu='elf32ppclinux', types=range(0, 256)),
    's390x': dict(m=22, c64=True, le=False, rela=True, flags=0, emu='elf64_s390', types=range(0, 70)),
    'sparc64': dict(m=43, c64=True, le=False, rela=True, flags=0, emu='elf64_sparc', types=range(0, 256)),
    'm68k': dict(m=4, c64=False, le=False, rela=True, flags=0, emu='m68kelf', types=range(0, 45)),
    'sh4': dict(m=42, c64=False, le=True, rela=True, flags=9, emu='shlelf_linux', types=range(0, 256)),
}

SHF_WRITE, SHF_ALLOC, SHF_EXEC, SHF_TLS, SHF_INFO_LINK = 1, 2, 4, 0x400, 0x40
STB_LOCAL, STB_GLOBAL, STB_WEAK = 0, 1, 2
STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_SECTION, STT_TLS, STT_IFUNC = 0, 1, 2, 3, 6, 10
SHN_ABS = 0xfff1


class Strtab:
    def __init__(self):
        self.data = bytearray(b'\0')
        self.index = {'': 0}

    def add(self, s):
        if s not in self.index:
            self.index[s] = len(self.data)
            self.data += s.encode() + b'\0'
        return self.index[s]


def elf(arch, sections, symbols, first_global, relocs):
    """sections: list of (name, type, flags, data, align, entsize);
    symbols: list of (name, bind, type, shndx, value, size, other);
    relocs: {section_index: [(offset, type, sym, addend)]}."""
    a = ARCHES[arch]
    e = '<' if a['le'] else '>'
    c64 = a['c64']
    shstr, strtab = Strtab(), Strtab()
    secs = [None] + list(sections)
    # Relocation sections.
    symtab_index = len(secs) + len(relocs)
    for target, entries in relocs.items():
        name = ('.rela' if a['rela'] else '.rel') + secs[target][0]
        body = bytearray()
        for off, rtype, sym, addend in entries:
            if c64:
                info = (sym << 32) | rtype
                body += struct.pack(e + 'QQ', off, info)
                if a['rela']:
                    body += struct.pack(e + 'q', addend)
            else:
                info = (sym << 8) | (rtype & 0xff)
                body += struct.pack(e + 'II', off, info)
                if a['rela']:
                    body += struct.pack(e + 'i', addend)
        entsize = (24 if a['rela'] else 16) if c64 else (12 if a['rela'] else 8)
        secs.append((name, 4 if a['rela'] else 9, SHF_INFO_LINK, bytes(body), 8 if c64 else 4, entsize,
                     symtab_index, target))
    # Symbol table.
    symbody = bytearray()
    entsz = 24 if c64 else 16
    symbody += b'\0' * entsz
    for name, bind, typ, shndx, value, size, other in symbols:
        info = (bind << 4) | typ
        if c64:
            symbody += struct.pack(e + 'IBBHQQ', strtab.add(name), info, other, shndx, value, size)
        else:
            symbody += struct.pack(e + 'IIIBBH', strtab.add(name), value, size, info, other, shndx)
    strtab_index = symtab_index + 1
    secs.append(('.symtab', 2, 0, bytes(symbody), 8, entsz, strtab_index, first_global))
    secs.append(('.strtab', 3, 0, bytes(strtab.data), 1, 0))
    shstrtab_index = len(secs)
    secs.append(('.shstrtab', 3, 0, b'', 1, 0))
    names = [shstr.add(s[0]) if s else 0 for s in secs]
    secs[-1] = ('.shstrtab', 3, 0, bytes(shstr.data), 1, 0)
    ehsize = 64 if c64 else 52
    shentsize = 64 if c64 else 40
    out = bytearray(b'\0' * ehsize)
    offsets = [0]
    for s in secs[1:]:
        align = max(s[4], 1)
        while len(out) % align:
            out += b'\0'
        offsets.append(len(out))
        out += s[3]
    while len(out) % 8:
        out += b'\0'
    shoff = len(out)
    for i, s in enumerate(secs):
        if s is None:
            out += b'\0' * shentsize
            continue
        name, typ, flags, data, align, entsize = s[:6]
        link = s[6] if len(s) > 6 else 0
        info = s[7] if len(s) > 7 else 0
        if c64:
            out += struct.pack(e + 'IIQQQQIIQQ', names[i], typ, flags, 0, offsets[i], len(data), link, info, align, entsize)
        else:
            out += struct.pack(e + 'IIIIIIIIII', names[i], typ, flags, 0, offsets[i], len(data), link, info, align, entsize)
    ident = b'\x7fELF' + bytes([2 if c64 else 1, 1 if a['le'] else 2, 1, 0]) + b'\0' * 8
    if c64:
        hdr = ident + struct.pack(e + 'HHIQQQIHHHHHH', 1, a['m'], 1, 0, 0, shoff, a['flags'], ehsize, 0, 0,
                                  shentsize, len(secs), shstrtab_index)
    else:
        hdr = ident + struct.pack(e + 'HHIIIIIHHHHHH', 1, a['m'], 1, 0, 0, shoff, a['flags'], ehsize, 0, 0,
                                  shentsize, len(secs), shstrtab_index)
    out[:ehsize] = hdr
    return bytes(out)


TEXT, DATA, TDATA, DEBUG = 1, 2, 3, 4


def base_sections(rnd, size_text=512):
    return [
        ('.text', 1, SHF_ALLOC | SHF_EXEC, bytes(rnd.getrandbits(8) for _ in range(size_text)), 16, 0),
        ('.data', 1, SHF_ALLOC | SHF_WRITE, bytes(rnd.getrandbits(8) for _ in range(256)), 8, 0),
        ('.tdata', 1, SHF_ALLOC | SHF_WRITE | SHF_TLS, bytes(rnd.getrandbits(8) for _ in range(64)), 8, 0),
        ('.debug_info', 1, 0, bytes(rnd.getrandbits(8) for _ in range(256)), 1, 0),
    ]


def main_symbols(ifunc, dyn):
    locals_ = [
        ('', STB_LOCAL, STT_SECTION, TEXT, 0, 0, 0),
        ('', STB_LOCAL, STT_SECTION, DATA, 0, 0, 0),
        ('', STB_LOCAL, STT_SECTION, TDATA, 0, 0, 0),
        ('lf', STB_LOCAL, STT_FUNC, TEXT, 0x10, 16, 0),
        ('lo', STB_LOCAL, STT_OBJECT, DATA, 0x8, 8, 0),
        ('lt', STB_LOCAL, STT_TLS, TDATA, 0, 4, 0),
    ]
    globals_ = [
        ('_start', STB_GLOBAL, STT_FUNC, TEXT, 0, 16, 0),
        ('gf', STB_GLOBAL, STT_FUNC, TEXT, 0x20, 16, 0),
        ('go', STB_GLOBAL, STT_OBJECT, DATA, 0x10, 8, 0),
        ('gt', STB_GLOBAL, STT_TLS, TDATA, 0x8, 4, 0),
        ('hp', STB_GLOBAL, STT_FUNC, TEXT, 0x40, 16, 3),
        ('hh', STB_GLOBAL, STT_OBJECT, DATA, 0x18, 8, 2),
        ('ab', STB_GLOBAL, STT_NOTYPE, SHN_ABS, 0x1234, 0, 0),
        ('wu', STB_WEAK, STT_NOTYPE, 0, 0, 0, 0),
    ]
    if ifunc:
        globals_.append(('gi', STB_GLOBAL, STT_IFUNC, TEXT, 0x30, 16, 0))
    if dyn:
        globals_ += [('df', STB_GLOBAL, STT_NOTYPE, 0, 0, 0, 0),
                     ('do', STB_GLOBAL, STT_NOTYPE, 0, 0, 0, 0),
                     ('dt', STB_GLOBAL, STT_NOTYPE, 0, 0, 0, 0)]
    return locals_ + globals_, len(locals_) + 1


def dso_object(arch):
    rnd = random.Random(1)
    syms = [
        ('df', STB_GLOBAL, STT_FUNC, TEXT, 0x20, 16, 0),
        ('do', STB_GLOBAL, STT_OBJECT, DATA, 0x10, 8, 0),
        ('dt', STB_GLOBAL, STT_TLS, TDATA, 0x8, 4, 0),
        ('gf', STB_GLOBAL, STT_FUNC, TEXT, 0x40, 16, 0),
        ('go', STB_GLOBAL, STT_OBJECT, DATA, 0x20, 8, 0),
    ]
    secs = base_sections(rnd)
    secs[0] = ('.text', 1, SHF_ALLOC | SHF_EXEC, b'\0' * 512, 16, 0)
    return elf(arch, secs, syms, 1, {})


def run(binary, args, cwd):
    env = dict(os.environ, RAYON_NUM_THREADS='1', BALD_CACHE='0')
    p = subprocess.run([binary, '--no-fork', *args], cwd=cwd, env=env, capture_output=True, timeout=60)
    return p.returncode, re.sub(rb"thread '([^']*)' \(\d+\)", rb"thread '\1'", p.stdout + p.stderr)


def link_both(ctrl, cand, args, base):
    results = []
    for side, binary in (('ctrl', ctrl), ('cand', cand)):
        d = os.path.join(base, side)
        os.makedirs(d, exist_ok=True)
        out = os.path.join(d, 'out')
        if os.path.exists(out):
            os.unlink(out)
        rc, msg = run(binary, [*args, '-o', 'out'], d)
        data = open(out, 'rb').read() if rc == 0 and os.path.exists(out) else None
        results.append((rc, msg, data))
    return results


def probe_types(ctrl, arch, work):
    """Relocation types the control's scan accepts in some output mode."""
    a = ARCHES[arch]
    good = []
    d = os.path.join(work, 'probe-' + arch)
    os.makedirs(d, exist_ok=True)
    syms, first = main_symbols(False, False)
    gf = [i for i, s in enumerate(syms) if s[0] == 'gf'][0] + 1
    for t in a['types']:
        rnd = random.Random(t)
        obj = elf(arch, base_sections(rnd), syms, first, {TEXT: [(0x80, t, gf, 0)]})
        open(os.path.join(d, 'm.o'), 'wb').write(obj)
        ok = False
        for mode in (['-static'], ['-shared']):
            rc, msg = run(ctrl, ['-m', a['emu'], *mode, '-e', '_start', 'm.o', '-o', 'out'], d)
            text = msg.decode(errors='replace')
            if rc == 0 or not any(k in text for k in ('not supported', 'unsupported', 'not implemented',
                                                       'is not valid', 'relocation type')):
                ok = True
                break
        if ok:
            good.append(t)
    return good


def case(ctrl, cand, arch, types, seed, work, libd):
    a = ARCHES[arch]
    rnd = random.Random(f'{arch}-{seed}')
    ifunc = rnd.random() < 0.25
    dyn = rnd.random() < 0.5
    syms, first = main_symbols(ifunc, dyn)
    nsym = len(syms) + 1
    relocs = {}
    count = rnd.choice([1, 2, 3, 5, 8, 16])
    for sec, size in ((TEXT, 512), (DATA, 256), (DEBUG, 256)):
        n = rnd.randrange(count + 1) if sec != TEXT else count
        entries = []
        for _ in range(n):
            if rnd.random() < 0.97:
                t = rnd.choice(types)
            else:
                t = rnd.choice(list(a['types']))
            off = rnd.randrange(0, size - 24) & ~3
            sym = rnd.randrange(1, nsym)
            addend = rnd.choice([0, 0, 0, 4, -4, 8, rnd.randrange(-64, 64)])
            entries.append((off, t, sym, addend))
        if rnd.random() < 0.5:
            entries.sort()
        if entries:
            relocs[sec] = entries
    obj = elf(arch, base_sections(rnd), syms, first, relocs)
    base = os.path.join(work, f'{arch}-{seed}')
    os.makedirs(base, exist_ok=True)
    for side in ('ctrl', 'cand'):
        os.makedirs(os.path.join(base, side), exist_ok=True)
        open(os.path.join(base, side, 'm.o'), 'wb').write(obj)
        if dyn:
            shutil.copy(libd, os.path.join(base, side, 'libd.so'))
    modes = [['-static', '-e', '_start'], ['-pie', '--no-dynamic-linker', '-e', '_start'], ['-shared']]
    if dyn:
        modes = [['-pie', '--dynamic-linker=/lib/ld.so', '-e', '_start', 'libd.so'],
                 ['--dynamic-linker=/lib/ld.so', '-e', '_start', 'libd.so'],
                 ['-shared', 'libd.so']]
    stats = {'same-output': 0, 'same-error': 0, 'diff': 0}
    diffs = []
    for mode in modes:
        args = ['-m', a['emu'], *mode[:-1], 'm.o', mode[-1]] if mode[-1] == 'libd.so' else ['-m', a['emu'], *mode, 'm.o']
        (rc1, m1, d1), (rc2, m2, d2) = link_both(ctrl, cand, args, base)
        if b'panicked' in m1 or b'panicked' in m2 or rc1 != rc2 or m1 != m2 or d1 != d2:
            stats['diff'] += 1
            diffs.append((arch, seed, ' '.join(args), rc1, rc2, m1[:300], m2[:300]))
        elif rc1 == 0:
            stats['same-output'] += 1
        else:
            stats['same-error'] += 1
    if not diffs:
        shutil.rmtree(base, ignore_errors=True)
    return stats, diffs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('control')
    ap.add_argument('candidate')
    ap.add_argument('--seeds', type=int, default=100)
    ap.add_argument('--arch', action='append')
    ap.add_argument('--jobs', type=int, default=24)
    ap.add_argument('--work', default=os.path.join(tempfile.gettempdir(), 'bald-fuzz-relocations'))
    a = ap.parse_args()
    a.control, a.candidate = os.path.abspath(a.control), os.path.abspath(a.candidate)
    arches = a.arch or list(ARCHES)
    shutil.rmtree(a.work, ignore_errors=True)
    os.makedirs(a.work)
    totals = {}
    all_diffs = []
    for arch in arches:
        types = probe_types(a.control, arch, a.work)
        d = os.path.join(a.work, 'dso-' + arch)
        os.makedirs(d)
        open(os.path.join(d, 'd.o'), 'wb').write(dso_object(arch))
        rc, msg = run(a.control, ['-m', ARCHES[arch]['emu'], '-shared', '-soname', 'libd.so', 'd.o', '-o', 'libd.so'], d)
        libd = os.path.join(d, 'libd.so')
        if rc != 0:
            print(f'{arch}: cannot build libd.so: {msg[:200]!r}')
        with ThreadPoolExecutor(a.jobs) as pool:
            results = list(pool.map(lambda s: case(a.control, a.candidate, arch, types, s, a.work, libd),
                                    range(a.seeds)))
        t = {'same-output': 0, 'same-error': 0, 'diff': 0}
        for stats, diffs in results:
            for k in t:
                t[k] += stats[k]
            all_diffs += diffs
        totals[arch] = t
        print(f'{arch:12} accepted types {len(types):4}  identical outputs {t["same-output"]:5}  '
              f'identical refusals {t["same-error"]:5}  differences {t["diff"]}', flush=True)
    for diff in all_diffs[:20]:
        print('DIFF', diff)
    sys.exit(1 if all_diffs else 0)


if __name__ == '__main__':
    main()
