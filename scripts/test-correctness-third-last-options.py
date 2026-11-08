#!/usr/bin/env python3
"""Independent emitted-output matrices for F130--F133. Usage: script BALD."""
import itertools
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld
from script_support import require_gnu_ld

BINARY = Path(sys.argv.pop(1)).resolve()

class Options(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        for name in ('ld.lld', 'ld', 'lld-link', 'rust-lld', 'ld64.lld', 'wasm-ld'):
            (self.d / name).symlink_to(BINARY)
        (self.d / 'a.s').write_text('.text\n.globl _start\n_start: ret\n.globl global\nglobal: ret\nlocal: ret\n.Ltemporary: ret\n.data\n.quad global\n.section .debug_info,"",@progbits\n.byte 1,2,3,4\n')
        self.run_tool(['clang', '-target', 'x86_64-linux-gnu', '-c', '-Wa,-L', 'a.s', '-o', 'a.o'])

    def run_tool(self, args, ok=True, cache="off"):
        if Path(args[0]).parent == self.d and Path(args[0]).name != 'wasm-ld' and args[1:3] != ['-flavor','wasm']:
            args = [args[0], *args[1:3], '--no-fork', *args[3:]] if len(args)>2 and args[1]=='-flavor' else [args[0], '--no-fork', *args[1:]]
        p = subprocess.run(list(map(str, args)), cwd=self.d, capture_output=True,
                           text=True, timeout=30, env=dict(os.environ, BALD_CACHE=str(cache)))
        if ok:
            self.assertEqual(p.returncode, 0, f'{args}\n{p.stderr}')
        return p

    def elf(self, path):
        b = path.read_bytes()
        kind = struct.unpack_from('<H', b, 16)[0]
        ph, = struct.unpack_from('<Q', b, 32)
        size, count = struct.unpack_from('<HH', b, 54)
        types = [struct.unpack_from('<I', b, ph+i*size)[0] for i in range(count)]
        return kind, 3 in types

    def test_F131_output_mode_pairs_and_triples(self):
        require_gnu_ld(self)
        # GNU can retain -r's builtin header layout after -no-pie. A
        # header-covering fallback keeps mode comparisons meaningful there.
        layout = self.d / 'modes.ld'
        layout.write_text('PHDRS { header PT_PHDR PHDRS; interp PT_INTERP; '
                          'load PT_LOAD FILEHDR PHDRS; dynamic PT_DYNAMIC; } '
                          'SECTIONS { . = SIZEOF_HEADERS; '
                          '.interp : { *(.interp) } :load :interp '
                          '.text : { *(.text*) } :load '
                          '.data : { *(.data*) } :load '
                          '.dynamic : { *(.dynamic) } :load :dynamic '
                          '.bss : { *(.bss*) } :load }')
        opts = ['-shared', '-pie', '-no-pie', '-static', '-r']
        for n in (2, 3):
            for flags in itertools.product(opts, repeat=n):
                for ref, own in [('ld', self.d/'ld'), (reference_lld('ld.lld'), self.d/'ld.lld')]:
                    results = []
                    reference_error = ''
                    for i, linker in enumerate((ref, own)):
                        out = self.d / f'out{i}'
                        p = self.run_tool([linker, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                                           *flags, 'a.o', '-o', out], ok=False)
                        if i == 0:
                            reference_error = p.stderr
                        results.append((p.returncode == 0, self.elf(out) if p.returncode == 0 else None))
                    if 'PHDR segment not covered by LOAD segment' in reference_error:
                        # Retest both linkers with explicit headers. Ordinary
                        # cases retain their default-layout interpreter checks.
                        results = []
                        for i, linker in enumerate((ref, own)):
                            out = self.d / f'out{i}'
                            p = self.run_tool([linker, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                                               '-T', layout, *flags, 'a.o', '-o', out], ok=False)
                            results.append((p.returncode == 0, self.elf(out) if p.returncode == 0 else None))
                    self.assertEqual(*results, f'{ref}: {flags}')

    def test_F133_strip_discard_symbols_and_relocation_targets(self):
        require_gnu_ld(self)
        opts = ['-s', '-S', '-x', '-X', '--discard-none']
        for n in (2, 3):
            for flags in itertools.product(opts, repeat=n):
                for partial in (False, True):
                    for ref, own in [('ld', self.d/'ld'), (reference_lld('ld.lld'), self.d/'ld.lld')]:
                        results = []
                        for i, linker in enumerate((ref, own)):
                            out = self.d / f'out{i}'
                            self.run_tool([linker, *(['-r'] if partial else []), *flags, 'a.o', '-o', out])
                            syms = self.run_tool(['readelf', '-sW', out]).stdout
                            names = sorted(line.split()[-1] for line in syms.splitlines()
                                           if re.match(r'\s*\d+:', line) and line.split()[-1] in ('global', '_start', 'local', '.Ltemporary'))
                            sections = self.run_tool(['readelf', '-SW', out]).stdout
                            relocs = self.run_tool(['readelf', '-rW', out]).stdout
                            self.assertNotIn('bad symbol', relocs)
                            results.append((names, '.debug_info' in sections))
                        self.assertEqual(*results, f'{ref}: partial={partial}, {flags}')

    def test_F131_macho_bundle_dylib_transitions(self):
        (self.d/'m.s').write_text('.text\n.globl _start\n_start: ret\n')
        self.run_tool(['clang','--target=x86_64-apple-macos','-c','m.s','-o','m.o'])
        for n in (2,3):
            for flags in itertools.product(('-dylib','-bundle'),repeat=n):
                results=[]
                for linker in (reference_lld('ld64.lld'),self.d/'ld64.lld'):
                    p=self.run_tool([linker,'-arch','x86_64','-platform_version','macos','11','11',*flags,'m.o','-o','m.out'],ok=False)
                    if p.returncode: results.append(None)
                    else: results.append(struct.unpack_from('<I',(self.d/'m.out').read_bytes(),12)[0])
                self.assertEqual(*results,flags)

    def test_F131_F133_warm_option_changes_match_fresh(self):
        cache=self.d/'cache'
        (self.d/'fresh').mkdir()
        for flags in (['-s'],['-S'],['-x'],['--discard-none'],['-pie'],['-no-pie'],['-r','-s'],['-r','-S'],['-r','-x'],['-r','--discard-none']):
            args=['--incremental','--stats',*flags,'a.o']
            self.run_tool([self.d/'ld.lld',*args,'-o','warm'],cache=cache)
            self.run_tool([self.d/'ld.lld',*args,'-o','fresh/warm'])
            self.assertEqual((self.d/'warm').read_bytes(),(self.d/'fresh/warm').read_bytes(),flags)

    def test_F132_compound_header_three_occurrences(self):
        (self.d/'w.s').write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n')
        self.run_tool(['clang', '--target=x86_64-windows-msvc', '-c', 'w.s', '-o', 'w.obj'])
        for name, values in [('stack', ['0x200000,0x2000','0x300000','0x400000,0x4000']),
                             ('heap', ['0x200000,0x2000','0x300000','0x400000,0x4000']),
                             ('subsystem', ['console,10.2','windows','console,6.1']),
                             ('base', ['0x180000000,0x200000','0x190000000','0x1a0000000,0x400000'])]:
            for seq in itertools.product(values, repeat=3):
                flags = [f'/{name}:{v}' for v in seq]
                for rsp in (False, True):
                    results=[]
                    for i, linker in enumerate((reference_lld('lld-link'), self.d/'lld-link')):
                        args = ['/entry:mainCRTStartup', '/subsystem:console', '/out:pe', 'w.obj', *flags]
                        if rsp:
                            (self.d/'args.rsp').write_text(' '.join(args))
                            args = ['@args.rsp']
                        p=self.run_tool([linker,*args],ok=False)
                        if p.returncode:
                            results.append(None)
                        else:
                            b=(self.d/'pe').read_bytes(); off=struct.unpack_from('<I',b,60)[0]+24
                            results.append((b[off+24:off+32],b[off+48:off+52],b[off+68:off+70],b[off+72:off+104]))
                    self.assertEqual(*results, f'{name}: {seq}, rsp={rsp}')

    def test_F132_directive_subfields_inherit_across_channels(self):
        for kind,values,cli in [('stack',['0x200000,0x2000','0x300000','0x400000,0x4000'],'/stack:0x500000,0x5000'),
                                ('subsystem',['console,10.2','windows','console,6.1'],'/subsystem:console,8.1')]:
            for seq in itertools.product(values,repeat=3):
                directives=' '.join('/'+kind+':'+v for v in seq)
                (self.d/'w.s').write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .drectve,"yn"\n.ascii " '+directives+'"\n')
                self.run_tool(['clang','--target=x86_64-windows-msvc','-c','w.s','-o','w.obj'])
                results=[]
                for linker in (reference_lld('lld-link'),self.d/'lld-link'):
                    self.run_tool([linker,'/entry:mainCRTStartup','/subsystem:console',cli,'w.obj','/out:pe'])
                    b=(self.d/'pe').read_bytes(); off=struct.unpack_from('<I',b,60)[0]+24
                    results.append((b[off+40:off+52],b[off+68:off+70],b[off+72:off+88]))
                self.assertEqual(*results,(kind,seq))

    def test_F130_dispatch_and_response_boundaries(self):
        for flavor, name, target, source, flags in [
            ('gnu','ld.lld','x86_64-linux-gnu','.text\n.globl _start\n_start: ret\n',['--thinlto-cache-dir=thin-cache']),
            ('link','lld-link','x86_64-windows-msvc','.text\n.globl _start\n_start: ret\n',['/entry:_start','/subsystem:console']),
            ('darwin','ld64.lld','x86_64-apple-macos','.text\n.globl _start\n_start: ret\n',['-arch','x86_64','-platform_version','macos','11.0','11.0','-e','_start','-static']),
            ('wasm','wasm-ld','wasm32','', ['--no-entry'])]:
            if flavor=='wasm':
                (self.d/'f.c').write_text('int value(void){return 42;}')
                self.run_tool(['clang','--target=wasm32','-c','f.c','-o','f.o'])
            else:
                (self.d/'f.s').write_text(source)
                self.run_tool(['clang',f'--target={target}','-c','f.s','-o','f.o'])
            outflag = ['/out:out'] if flavor=='link' else ['-o','out']
            for rsp in (False,True):
                results=[]
                for program, lead in [(self.d/name,[]),(self.d/'rust-lld',['-flavor',flavor])]:
                    args=[*flags,'f.o',*outflag]
                    if rsp:
                        (self.d/'args.rsp').write_text(' '.join(args)); args=['@args.rsp']
                    self.run_tool([program,*lead,*args]); results.append((self.d/'out').read_bytes())
                self.assertEqual(*results, f'{flavor}, rsp={rsp}')
        # Late selectors are errors, matching generic LLD dispatch.
        p=self.run_tool([self.d/'rust-lld','a.o','-flavor','gnu','-o','late'],ok=False)
        self.assertNotEqual(p.returncode,0)

if __name__=='__main__': unittest.main()
