#!/usr/bin/env python3
"""F171--F179 independent-engine and reference-linker investigation matrices.

Usage: python3 scripts/test-correctness-third-ten-wasm.py /path/to/bald-wasm
Requires clang, llvm-ar, Node 22+, and the pinned wasm-ld reference.
"""
import os
from pathlib import Path
import subprocess
import unittest

from script_support import load_script
from reference_lld import reference_lld

f = load_script('test-wasm-link-audit.py', 'third_ten_fixtures')
g = f.f
BINARY = g.BINARY
LLD = reference_lld('wasm-ld')


class ThirdTen(f.LinkingAudit):
    def tool(self, *args, env=None):
        p = subprocess.run(list(map(str, args)), env=env, capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p

    def compile(self, label, source, *flags):
        path = self.dir / (label + '.c')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.tool(os.environ.get('CLANG', 'clang'), '--target=wasm32', '-O1',
                  '-c', path, '-o', obj, *flags)
        return obj

    def warm(self, objects, flags, label='out'):
        out = self.dir / (label + '.wasm')
        def link(path, cache):
            return self.tool(BINARY, '--no-entry', '--stats', *flags, *objects,
                             '-o', path, env=dict(os.environ, BALD_CACHE=str(cache)))
        log = link(out, self.dir / (label + '.cache')).stderr
        fresh = self.dir / 'scratch' / out.name
        fresh.parent.mkdir(exist_ok=True)
        link(fresh, '0')
        self.assertEqual(out.read_bytes(), fresh.read_bytes(), log)
        return out, log

    def test_F171_suffix_owner_edits_removals_and_archives(self):
        for shared in (False, True):
            for archive in (False, True):
                with self.subTest(shared=shared, archive=archive):
                    cc = ['-matomics', '-mbulk-memory'] if shared else []
                    flags = ['--incremental', '-O2'] + ['--export=' + n for n in 'abcde']
                    if shared:
                        flags += ['--shared-memory', '--max-memory=262144']
                    # Duplicate owners, a suffix chain, an interior pointer, empty string.
                    states = [('prefixsuffix', 'prefixsuffix', 'suffix'),
                              ('changedvalue', 'prefixsuffix', 'suffix'),
                              ('changedvalue', 'newestvalue!', 'suffix'),
                              ('prefixsuffix', 'prefixsuffix', 'suffix'),
                              ('prefixsuffix', 'prefixsuffix', ''),
                              ('prefixsuffix', 'prefixsuffix', 'suffix')]
                    for step, strings in enumerate(states):
                        objects = [self.compile(n, 'const char *' + n + '(void){return "' + s + '";}', *cc)
                                   for n, s in zip('abc', strings)]
                        objects += [self.compile('d', 'const char *d(void){return "prefixsuffix"+6;}', *cc),
                                    self.compile('e', 'const char *e(void){return "";}', *cc)]
                        if archive:
                            lib = self.dir / 'strings.a'
                            self.tool('llvm-ar', 'rcs', lib, *objects)
                            objects = [lib]
                        out, log = self.warm(objects, flags, f'pool-{shared}-{archive}')
                        expected = [*strings, 'suffix', '']
                        expr = ('(()=>{const b=new Uint8Array(e.memory.buffer);return '
                                '[e.a(),e.b(),e.c(),e.d(),e.e()].map(p=>{let s="";'
                                'while(b[p])s+=String.fromCharCode(b[p++]);return s})})()')
                        self.assertEqual(self.execute(out, expr), expected)
                        if step == 0:
                            # Prove pooling is exercised, rather than just equal contents.
                            self.assertTrue(self.execute(out, 'e.a()===e.b() && e.c()===e.a()+6 && e.d()===e.c()'))
                        old = g.BINARY
                        try:
                            g.BINARY = LLD
                            ref = self.link(objects, *[x for x in flags if x != '--incremental'], output='reference.wasm')
                            self.assertEqual(self.execute(ref, expr), expected)
                        finally:
                            g.BINARY = old
                    # Removing a sharing owner must leave surviving pointers intact.
                    flags.remove('--export=b')
                    objects = [self.dir / (n + '.o') for n in 'acde']
                    out, _ = self.warm(objects, flags, f'pool-{shared}-{archive}')
                    self.assertTrue(self.execute(out, 'e.c()===e.a()+6 && e.d()===e.c()'))

    def test_F173_reference_producers_and_function_remapping(self):
        for where in ('code', 'global', 'passive', 'declarative'):
            for imported in (False, True):
                with self.subTest(where=where, imported=imported):
                    flags = ['--export=result'] if where == 'code' else ['--export=value'] if where == 'global' else []
                    provider = [] if imported else [('host', 0, b'\0\x41\x2a\x0b')]
                    imports = [('host', 0, 'env', 'host', b'\0')] if imported else []
                    for step, index in enumerate((0, 1, 0)):
                        # Insert an unrelated function before the target, keeping ref.func live.
                        funcs = ([('padding', 0, b'\0\x41\x01\x0b')] if index else []) + provider
                        target = 0 if imported else index
                        elements = ([b'\x05\x70\x01\xd2' + f.u(target) + b'\x0b'] if where == 'passive' else
                                    [b'\x03\0\x01' + f.u(target)] if where == 'declarative' else [])
                        if where == 'code':
                            funcs += [('result', 0, b'\0\xd2' + bytes([0x80 | target, 0x80, 0x80, 0x80, 0]) + b'\x1a\x41\x2a\x0b')]
                        obj = self.object('references', types=[g.I32_RESULT], imports=imports, functions=funcs,
                            globals=[('value', b'\x70\0', b'\xd2' + f.u(target) + b'\x0b')] if where == 'global' else [],
                            elements=elements, features=['reference-types'])
                        if where == 'code':
                            self.relocate(obj, 10, [b'\0' + f.u(len(f.u(len(funcs))) + sum(len(g.blob(body)) for _,_,body in funcs[:-1]) + 1 + 2) + f.u(0 if imported else index)])
                        # Function operands carry the object ABI's symbol relocations.
                        out, _ = self.warm([obj], ['--incremental', '--allow-undefined', *flags], f'refs-{where}-{imported}')
                        expr = 'e.result()' if where == 'code' else 'e.value.value()' if where == 'global' else '42'
                        self.assertEqual(self.execute(out, expr, '{env:{host:()=>42}}'), 42)
                        part = self.link([obj], '-r', output='refs.o')
                        part = self.link([part], '-r', output='refs2.o')
                        out = self.link([part], '--allow-undefined', *flags)
                        self.assertEqual(self.execute(out, expr, '{env:{host:()=>42}}'), 42)

    def test_F175_signature_adaptation_every_call_route(self):
        consumer = self.compile('calls', 'extern int host(void); int (*ptr)(void)=host; '
            'int result(void){return host();} int indirect(void){return ptr();}')
        flags = ['--export=result', '--export=indirect', '--export=host']
        expr = ('[e.host(7), ...[e.result,e.indirect].map(f=>{try{f();return false}'
                'catch(x){return x instanceof WebAssembly.RuntimeError}})]')
        for weak in (False, True):
            provider = self.compile('callee', ('__attribute__((weak)) ' if weak else '') + 'int host(int x){return x;}')
            for reverse in (False, True):
                inputs = [provider, consumer] if reverse else [consumer, provider]
                for partial in (False, True):
                    for linker in (BINARY, LLD):
                        with self.subTest(weak=weak, reverse=reverse, partial=partial, linker=linker):
                            old = g.BINARY
                            try:
                                g.BINARY = linker
                                objects = inputs
                                if partial:
                                    p = self.link(inputs, '-r', output='combined.o')
                                    objects = [self.link([p], '-r', output='combined2.o')]
                                out = self.link(objects, *flags)
                                self.assertEqual(self.execute(out, expr), [7, True, True])
                                if not partial:
                                    self.assertIn('signature mismatch', self.link(objects, *flags, '--fatal-warnings', ok=False))
                            finally:
                                g.BINARY = old

    def test_F176_export_only_native_import_support(self):
        host = '{env:{host:()=>42,__memory_base:0,__table_base:0,memory:new WebAssembly.Memory({initial:1})}}'
        obj = self.object('reexport', types=[g.I32_RESULT], imports=[('host', 0, 'env', 'host', b'\0')])
        parts = self.parts(obj)
        parts.insert(2, (7, f.vec([f.name('result') + b'\0\0'])))
        self.write(obj, parts)
        for mode in ([], ['--shared'], ['--pie']):
            for partial in (False, True):
                objects = [self.link([obj], '-r', output='combined.o')] if partial else [obj]
                out = self.link(objects, *mode, '--allow-undefined')
                self.assertEqual(self.execute(out, 'e.result()', host), 42)
                out, _ = self.warm(objects, [*mode, '--allow-undefined'], 'reexports')
                self.assertEqual(self.execute(out, 'e.result()', host), 42)
        # Nonfunction input exports are outside the supported object ABI;
        # diagnose these before publishing, including in partial output.
        for kind, ty, export_kind in [(2,b'\x7f\0',3),(5,b'\x70\0\1',1),(4,b'\0\0',4)]:
            obj = self.object('nonfunction', types=[b'\x60\0\0'], imports=[('host',kind,'env','host',ty)])
            parts = self.parts(obj)
            parts.insert(2,(7,f.vec([f.name('result')+bytes([export_kind,0])])))
            self.write(obj,parts)
            for flags in ([], ['--shared'], ['--pie'], ['-r']):
                self.assertIn('only function exports', self.link([obj], *flags, '--allow-undefined', ok=False))

    def test_F177_cooperative_helpers_signature_matrix(self):
        signatures = {
            '__wasm_set_tls_base': (b'\x60\1\x7f\0', b'\0\x0b'),
            '__wasm_get_tls_base': (b'\x60\0\1\x7f', b'\0\x41\0\x0b'),
        }
        for helper, (signature, body) in signatures.items():
            for ty, code, valid in [(signature, body, True), (b'\x60\0\0', b'\0\x0b', False),
                                    (b'\x60\1\x7e\0', b'\0\x0b', False),
                                    (b'\x60\0\1\x7e', b'\0\x42\0\x0b', False)]:
                for shared in (False, True):
                    with self.subTest(helper=helper, ty=ty.hex(), shared=shared):
                        obj = self.object('helper', types=[ty], functions=[(helper, 0, code)],
                            data=[('tls', '.tdata', 2, b'\x2a\0\0\0', False)],
                            features=['atomics', 'bulk-memory', 'mutable-globals'])
                        flags = ['--cooperative-threading', '--no-gc-sections', '--export=' + helper]
                        if shared:
                            flags += ['--shared-memory', '--max-memory=262144']
                        if shared:
                            self.assertIn('incompatible', self.link([obj], *flags, ok=False))
                            continue
                        if valid:
                            out = self.link([obj], *flags)
                            expr = 'e.' + helper + '(0)===undefined' if 'set' in helper else 'e.' + helper + '()===0'
                            self.assertTrue(self.execute(out, expr, '{env:{__tls_base:new WebAssembly.Global({value:"i32",mutable:true},0),__wasm_set_tls_base:()=>{},__wasm_get_tls_base:()=>0}}'))
                        else:
                            self.assertIn('function signature mismatch: ' + helper, self.link([obj], *flags, ok=False))
                        # wasm-ld owns the reference decision independently of Bald's diagnostics.
                        old = g.BINARY
                        try:
                            g.BINARY = LLD
                            out = self.link([obj], *flags)
                            if not valid and 'set' in helper:
                                js = 'const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));try{new WebAssembly.Instance(m,{env:{__wasm_get_tls_base:()=>0}});process.exit(1)}catch(e){if(!(e instanceof WebAssembly.RuntimeError))throw e}'
                                self.tool(os.environ.get('NODE','node'), '-e', js, out)
                            else:
                                self.assertTrue(self.execute(out, 'true', '{env:{__tls_base:new WebAssembly.Global({value:"i32",mutable:true},0),__wasm_set_tls_base:()=>{},__wasm_get_tls_base:()=>0}}'))
                        finally:
                            g.BINARY = old

    def test_F178_unresolved_kind_namespace_permutations(self):
        kinds = [(0, b'\0'), (1, None), (2, b'\x7f\0'), (4, b'\0\0'), (5, b'\x70\0\1')]
        for i, (ka, ta) in enumerate(kinds):
            for kb, tb in kinds[i + 1:]:
                objects = []
                for kind, ty in [(ka, ta), (kb, tb)]:
                    obj = self.object('kind-' + str(kind), types=[b'\x60\0\0'],
                        imports=[('same', kind, 'env', 'same', ty)] if kind != 1 else [])
                    if kind == 1:
                        self.symbols(obj, [b'\1' + f.u(0x10) + f.name('same')])
                    objects.append(obj)
                for reverse in (False, True):
                    inputs = list(reversed(objects)) if reverse else objects
                    for flags in (['--allow-undefined', '--no-gc-sections'],
                                  ['--unresolved-symbols=import-dynamic', '--no-gc-sections'], ['-r']):
                        for linker in (BINARY, LLD):
                            with self.subTest(kinds=(ka,kb), reverse=reverse, flags=flags, linker=linker):
                                old = g.BINARY
                                try:
                                    g.BINARY = linker
                                    if linker == LLD:
                                        p = subprocess.run([LLD, '--no-entry', *flags, *map(str, inputs), '-o', str(self.dir/'ref.wasm')], capture_output=True, text=True)
                                        # LLD checks conflicts only if the new kind is function.
                                        self.assertEqual(p.returncode == 0, not (reverse and ka == 0), p.stderr)
                                    else:
                                        error = self.link(inputs, *flags, ok=False)
                                        self.assertIn('same', error)
                                finally:
                                    g.BINARY = old
        # Equal field names in different modules are legal when symbols differ.
        for linker in (BINARY, LLD):
            old = g.BINARY
            try:
                g.BINARY = linker
                obj = self.object('distinct', types=[g.I32_RESULT], imports=[
                    ('one', 0, 'a', 'field', b'\0'), ('two', 0, 'b', 'field', b'\0')])
                out = self.link([obj], '--allow-undefined', '--no-gc-sections')
                self.assertEqual(len(self.execute(out, 'WebAssembly.Module.imports(m)',
                                                 '{a:{field:()=>1},b:{field:()=>2}}')), 2)
            finally:
                g.BINARY = old

    def test_F179_section_offsets_signed_boundaries_and_partial_links(self):
        from struct import unpack
        # Addends are address values, including positions outside the section;
        # the relocation field itself must remain inside its custom payload.
        for addend in (-129, -128, -1, 0, 1, 127, 128, 129, 16383, 16384):
            for size in (0, 1, 127, 128, 129):
                obj = self.object('offset', custom=[('.debug_info', b'\0' * 4), ('.debug_line', b'x' * size)])
                index = next(i for i, (k,p) in enumerate(self.parts(obj)) if k == 0 and p.startswith(f.name('.debug_line')))
                self.symbols(obj, [b'\3\2' + f.u(index)])
                # Signed LEB, independently encoded without the linker's helpers.
                value, encoded = addend, bytearray()
                while True:
                    b = value & 127
                    value >>= 7
                    done = (value == 0 and b < 64) or (value == -1 and b >= 64)
                    encoded.append(b if done else b | 128)
                    if done:
                        break
                self.relocate(obj, '.debug_info', [b'\11\0\0' + bytes(encoded)])
                for linker in (BINARY, LLD):
                    old = g.BINARY
                    try:
                        g.BINARY = linker
                        for depth in ((0,) if linker == LLD and size == 0 else (0, 1, 2)):
                            with self.subTest(addend=addend, size=size, linker=linker, depth=depth):
                                objects = [obj]
                                for stage in range(depth):
                                    objects = [self.link(objects, '-r', output=f'offset-{stage}.o')]
                                out = self.link(objects)
                                self.assertEqual(unpack('<I', self.custom(out, '.debug_info'))[0], addend & 0xffffffff)
                    finally:
                        g.BINARY = old

    def test_F177_memory64_weak_and_imported_helpers(self):
        for wide in (False, True):
            pointer = b'\x7e' if wide else b'\x7f'
            for weak in (False, True):
                for imported in (False, True):
                    signatures = [b'\x60\1'+pointer+b'\0', b'\x60\0\1'+pointer]
                    imports = [('__wasm_set_tls_base',0,'env','__wasm_set_tls_base',b'\0'),
                               ('__wasm_get_tls_base',0,'env','__wasm_get_tls_base',b'\1')] if imported else []
                    functions = [] if imported else [('__wasm_set_tls_base',0,b'\0\x0b'),
                        ('__wasm_get_tls_base',1,b'\0'+(b'\x42' if wide else b'\x41')+b'\0\x0b')]
                    obj = self.object('helpers',types=signatures,imports=imports,functions=functions,
                        data=[('tls','.tdata',2,b'\x2a\0\0\0',False)],memory64=wide,
                        features=['bulk-memory','mutable-globals']+(['memory64'] if wide else []))
                    if weak and not imported:
                        self.symbols(obj,[b'\0\1\0'+f.name('__wasm_set_tls_base'),
                            b'\0\1\1'+f.name('__wasm_get_tls_base'),
                            b'\1'+f.u(0x100)+f.name('tls')+b'\0\0\4'])
                    flags=['--cooperative-threading','--no-gc-sections']+(['-mwasm64'] if wide else [])
                    out=self.link([obj],*flags)
                    host='{env:{__wasm_set_tls_base:()=>{},__wasm_get_tls_base:()=>'+('0n' if wide else '0')+'}}'
                    self.assertTrue(self.execute(out,'true',host))

    def test_F179_compressed_function_offsets_and_bad_field_coordinates(self):
        import struct
        def target_start(out):
            exports = next(p for k, p in self.parts(out) if k == 7)
            count, pos = self.read_u(exports)
            target = None
            for _ in range(count):
                length, pos = self.read_u(exports, pos)
                label = exports[pos:pos+length]
                pos += length
                kind = exports[pos]
                index, pos = self.read_u(exports, pos+1)
                if label == b'target':
                    self.assertEqual(kind, 0)
                    target = index
            self.assertIsNotNone(target)
            code = next(p for k, p in self.parts(out) if k == 10)
            count, pos = self.read_u(code)
            self.assertLess(target, count)
            for index in range(count):
                length, start = self.read_u(code, pos)
                if index == target:
                    return start
                pos = start + length
            self.fail('exported target has no CODE body')

        for length in (0, 120, 127, 128, 16380):
            obj=self.object('code-offset',types=[b'\x60\0\0'],
                functions=[('target',0,b'\0'+b'\x01'*length+b'\x0b')],
                custom=[('offsets',bytes(4))])
            self.relocate(obj,'offsets',[b'\x08\0\0\0'])
            for compressed in (False,True):
                flags=['--no-gc-sections','--export=target']+(['--compress-relocations','--strip-debug'] if compressed else [])
                reference=self.dir/'reference-offset.wasm'
                self.tool(LLD,'--no-entry',*flags,obj,'-o',reference)
                observed=[]
                for out in (reference,self.link([obj],*flags)):
                    field=struct.unpack('<I',self.custom(out,'offsets'))[0]
                    # A synthetic constructor may precede target. Select its
                    # actual function index from exports, then decode CODE.
                    start=target_start(out)
                    self.assertEqual(field,start)
                    self.assertTrue(self.execute(out,'true'))
                    observed.append((field,start))
                self.assertEqual(observed[0],observed[1],(length,compressed))
        obj=self.object('bad-field',custom=[('offsets',bytes(4)),('.debug_line',b'x')])
        index=next(i for i,(k,p) in enumerate(self.parts(obj)) if k==0 and p.startswith(f.name('.debug_line')))
        self.symbols(obj,[b'\3\2'+f.u(index)])
        self.relocate(obj,'offsets',[b'\11\1\0\0'])
        self.link([obj],ok=False)

    def test_F175_archive_selection_and_warm_signature_changes(self):
        consumer=self.compile('warm-caller','extern int host(void); int (*ptr)(void)=host; '
            'int result(void){return host();} int indirect(void){return ptr();}')
        flags=['--incremental','--export=result','--export=indirect','--export=host']
        for step,mismatch in enumerate((False,True,False,True)):
            provider=self.compile('warm-provider','int host('+('int x' if mismatch else 'void')+') {return '+('x' if mismatch else '42')+';}')
            lib=self.dir/'provider.a'
            self.tool('llvm-ar','rcs',lib,provider)
            out,_=self.warm([consumer,lib],flags,'signature-history')
            if mismatch:
                expr='[e.result,e.indirect].every(f=>{try{f();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})'
                self.assertTrue(self.execute(out,expr))
            else:
                self.assertEqual(self.execute(out,'[e.result(),e.indirect()]'),[42,42])

    def test_F178_failed_warm_kind_edits_preserve_the_previous_module(self):
        good=self.object('good',types=[g.I32_RESULT],imports=[('same',0,'env','same',b'\0')])
        bad=self.object('bad',imports=[('same',2,'env','same',b'\x7f\0')])
        out=self.dir/'warm.wasm'
        env=dict(os.environ,BALD_CACHE=str(self.dir/'cache'))
        cmd=[BINARY,'--no-entry','--allow-undefined','--no-gc-sections',str(good),'-o',str(out)]
        self.tool(*cmd,env=env)
        before=out.read_bytes()
        p=subprocess.run([*cmd,str(bad)],env=env,capture_output=True,text=True)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('symbol kind mismatch',p.stderr)
        self.assertEqual(out.read_bytes(),before)
        self.tool(*cmd,env=env)
        self.assertEqual(out.read_bytes(),before)
        self.assertTrue(self.execute(out,'true','{env:{same:()=>42}}'))


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(ThirdTen(n) for n in ThirdTen.__dict__ if n.startswith('test_') and (not loader.testNamePatterns or any(__import__('fnmatch').fnmatch(n, p) for p in loader.testNamePatterns)))


if __name__ == '__main__':
    unittest.main()
