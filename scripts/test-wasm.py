#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Differential wasm32/wasm64 integration tests. Requires clang, llvm-ar, Node,
and the LLVM tools llvm-as, llvm-bcanalyzer, llvm-dis, llvm-dwarfdump,
llvm-objdump, llvm-readobj and obj2yaml.

Usage: uv run --managed-python --script scripts/test-wasm.py [path/to/bald-wasm]
The default binary is target/debug/bald-wasm. No timing assumptions.

Bald follows the current wasm-ld release, and so does this suite: its reference
is the pinned Rust toolchain's rust-lld run as wasm-ld (LLD 23.1.1 today; see
scripts/reference_lld.py). WASM_LD overrides it; releases older than wasm-ld 23
are rejected.
"""
import json
import os
import re
from pathlib import Path
import shutil
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from clang_features import clang_for

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').resolve())
CLANG = os.environ.get('CLANG', 'clang')
LLD = os.environ.get('WASM_LD') or reference_lld('wasm-ld')
AR = os.environ.get('LLVM_AR', 'llvm-ar')
NODE = os.environ.get('NODE', 'node')
for tool in [BINARY, CLANG, LLD, AR, NODE, 'llvm-as', 'llvm-bcanalyzer', 'llvm-dis', 'llvm-dwarfdump', 'llvm-objdump', 'llvm-readobj', 'obj2yaml']:
    if not shutil.which(tool):
        raise SystemExit(f'Required test tool not found: {tool}')


LTO_HELPER = Path(os.environ.get('BALD_LTO_ADAPTER', str(Path(BINARY).with_name(
    'bald-lto.dll' if os.name == 'nt' else 'libbald-lto.dylib' if sys.platform == 'darwin' else 'libbald-lto.so'))))

def is_binary(path):
    # Links of the binary under test, such as an isolated install, are the
    # binary too and take BALD_WASM_ARGS.
    return path == BINARY or (os.path.isabs(path) and os.path.isfile(path) and os.path.samefile(path, BINARY))


def run(*args, ok=True, cwd=None, env=None):
    command = [str(a) for a in args]
    if is_binary(command[0]):
        command[1:1] = shlex.split(os.environ.get('BALD_WASM_ARGS', ''))
    p = subprocess.run(command, capture_output=True, text=True, cwd=cwd,
                       env={**(os.environ if env is None else env), 'LLVM_DISABLE_SYMBOLIZATION':'1'})
    if ok and p.returncode:
        raise AssertionError(f'{args}:\n{p.stdout}\n{p.stderr}')
    return p


MEMORY64_NODE_FLAGS = ['--experimental-wasm-memory64'] if '--experimental-wasm-memory64' in run(NODE, '--v8-options').stdout else []
# Older V8 uses `index`, while newer engines use `address`. Unknown
# descriptor fields are silently ignored, so construction alone does not
# prove that we got a memory64. Instantiate a tiny memory64 import instead.
MEMORY64_PROPERTY, MEMORY64_INITIAL = json.loads(run(NODE, *MEMORY64_NODE_FLAGS, '-e', '''
const module = new WebAssembly.Module(Uint8Array.from([
    0,97,115,109,1,0,0,0,2,15,1,3,101,110,118,6,109,101,109,111,114,121,2,4,1]));
for (const property of ['address', 'index']) {
    for (const initial of [4n, 4]) {
        try {
            const memory = new WebAssembly.Memory({initial, [property]:'i64'});
            new WebAssembly.Instance(module, {env:{memory}});
            console.log(JSON.stringify([property, typeof initial === 'bigint' ? '4n' : '4']));
            process.exit(0);
        } catch (_) {}
    }
}
throw Error('Node cannot instantiate imported wasm64 memory');
''').stdout)
MEMORY64_DESCRIPTOR = MEMORY64_PROPERTY + ":'i64'"


def llvm_major(tool):
    """Return the LLVM major version that ``tool --version`` reports."""
    match = re.search(r'(?:LLD|clang version) (\d+)\.', run(tool, '--version').stdout)
    if not match:
        raise SystemExit(f'Cannot read the LLVM version of {tool}')
    return int(match.group(1))


LLD_MAJOR = llvm_major(LLD)
CLANG_MAJOR = llvm_major(CLANG)
# The oldest wasm-ld whose behaviour the tests assert; see the docstring.
REFERENCE_MAJOR = 23
if LLD_MAJOR < REFERENCE_MAJOR:
    raise SystemExit(f'{LLD} is LLD {LLD_MAJOR}; the suite expects wasm-ld {REFERENCE_MAJOR} or newer (set WASM_LD)')


# Like wasm-ld, bald reports undefined symbols in --shared and --pie
# links; tests that expect the loader to supply them ask for it.
IMPORT_DYNAMIC = '--unresolved-symbols=import-dynamic'


def differential_linkers(wide):
    """Return the linkers whose wasm32 or wasm64 output a test can compare.

    LLVM 19 made wasm64 indirect function tables 64-bit in clang and wasm-ld
    together. An older clang still wraps call_indirect indices to i32, so the
    reference wasm-ld turns its objects into invalid wasm64 modules.
    """
    return [BINARY] if wide and CLANG_MAJOR < 19 else [BINARY, LLD]


def uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    return bytes(out) + bytes([value])


def blob(data):
    return uleb(len(data)) + data


def section(kind, payload):
    return bytes([kind]) + blob(payload)


def read_leb(data, pos, signed=False):
    """Decode the LEB128 value at ``pos``; return it and the following position."""
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            if signed and byte & 64:
                value -= 1 << shift
            return value, pos


def wasm_sections(data):
    """Yield ``(id, payload)`` for each section of a binary module."""
    pos = 8
    while pos < len(data):
        kind = data[pos]
        size, pos = read_leb(data, pos + 1)
        yield kind, data[pos:pos + size]
        pos += size


def memory_limits(path, imported):
    """Return ``(flags, minimum, maximum, page exponent)`` of the module's memory."""
    for kind, payload in wasm_sections(path.read_bytes()):
        if kind != (2 if imported else 5):
            continue
        count, pos = read_leb(payload, 0)
        for _ in range(count if imported else 0):
            for _ in range(2):
                length, pos = read_leb(payload, pos)
                pos += length
            kind = payload[pos]
            pos += 1
            if kind == 2:
                break
            if kind == 1:
                flags, pos = read_leb(payload, pos + 1)
                for _ in range(2 if flags & 1 else 1):
                    _, pos = read_leb(payload, pos)
            elif kind in (0, 4):
                _, pos = read_leb(payload, pos + (kind == 4))
            elif kind == 3:
                pos += 2
            else:
                raise AssertionError(kind)
        else:
            if imported:
                break
        flags, pos = read_leb(payload, pos)
        minimum, pos = read_leb(payload, pos)
        maximum = read_leb(payload, pos)[0] if flags & 1 else None
        if flags & 1:
            pos = read_leb(payload, pos)[1]
        exponent = read_leb(payload, pos)[0] if flags & 8 else 16
        return flags, minimum, maximum, exponent
    raise AssertionError('missing memory')


def skip_import(payload, pos):
    """Return the kind of the import at ``pos`` and the following position."""
    for _ in range(2):
        length, pos = read_leb(payload, pos)
        pos += length
    kind = payload[pos]
    pos += 1
    if kind == 0:
        pos = read_leb(payload, pos)[1]
    elif kind in (1, 2):
        pos += kind == 1
        flags, pos = read_leb(payload, pos)
        for _ in range(2 if flags & 1 else 1):
            pos = read_leb(payload, pos)[1]
        if kind == 2 and flags & 8:
            pos = read_leb(payload, pos)[1]
    elif kind == 3:
        pos += 2
    elif kind == 4:
        pos = read_leb(payload, pos + 1)[1]
    else:
        raise AssertionError(kind)
    return kind, pos


def indirect_table_is_64(path):
    """Read the shared module's table width independently of its memory width."""
    for kind, payload in wasm_sections(path.read_bytes()):
        if kind != 2:
            continue
        count, pos = read_leb(payload, 0)
        for _ in range(count):
            entry = pos
            for _ in range(2):
                length, entry = read_leb(payload, entry)
                name = payload[entry:entry + length]
                entry += length
            if payload[entry] == 1 and name == b'__indirect_function_table':
                assert payload[entry + 1] == 0x70  # funcref
                return bool(read_leb(payload, entry + 2)[0] & 4)
            _, pos = skip_import(payload, pos)
    return False


def constant(payload, pos):
    """Evaluate a constant expression, reading global.get as 0 (a zero
    __memory_base); return its value and the following position."""
    value = 0
    while payload[pos] != 0x0b:
        opcode = payload[pos]
        if opcode in (0x41, 0x42):
            value, pos = read_leb(payload, pos + 1, signed=True)
        elif opcode == 0x23:
            pos = read_leb(payload, pos + 1)[1]
        elif opcode in (0x6a, 0x7c):
            pos += 1
        else:
            raise AssertionError(hex(opcode))
    return value, pos + 1


def data_layout(path):
    """Return the module's constant global exports by name, and the start and
    image of its active data segments, without leading or trailing zeros."""
    imported, globals, exports, image = 0, [], {}, bytearray()
    for kind, payload in wasm_sections(path.read_bytes()):
        count, pos = read_leb(payload, 0)
        for _ in range(count if kind in (2, 6, 7, 11) else 0):
            if kind == 2:
                import_kind, pos = skip_import(payload, pos)
                imported += import_kind == 3
            elif kind == 6:
                value, pos = constant(payload, pos + 2)
                globals.append(value)
            elif kind == 7:
                length, pos = read_leb(payload, pos)
                name = payload[pos:pos + length].decode()
                export = payload[pos + length]
                index, pos = read_leb(payload, pos + length + 1)
                if export == 3 and index >= imported:
                    exports[name] = globals[index - imported]
            else:
                flags, pos = read_leb(payload, pos)
                address = None
                if flags != 1:
                    pos = read_leb(payload, pos)[1] if flags == 2 else pos
                    address, pos = constant(payload, pos)
                length, pos = read_leb(payload, pos)
                if address is not None:
                    image.extend(bytes(max(0, address + length - len(image))))
                    image[address:address + length] = payload[pos:pos + length]
                pos += length
    data = bytes(image).rstrip(b'\0')
    start = len(data) - len(data.lstrip(b'\0'))
    return exports, start, data[start:]


# WASI P3-style objects, as Clang 23 writes them for wasm32-wasip3 (assembled
# here by the test's Clang): TLS through __wasm_get_tls_base.
COOPERATIVE_FEATURES = r"""
	.section	.custom_section.target_features,"",@
	.int8	2
	.int8	43
	.int8	11
	.ascii	"bulk-memory"
	.int8	43
	.int8	15
	.ascii	"mutable-globals"
"""
COOPERATIVE_TLS = r"""
	.functype	__wasm_get_tls_base () -> (i32)
	.section	.text.get,"",@
	.globl	get
	.type	get,@function
get:
	.functype	get () -> (i32)
	.local	i32
	call	__wasm_get_tls_base
	local.tee	0
	i32.const	tv@TLSREL
	i32.add
	i32.load	0
	local.get	0
	i32.const	tz@TLSREL
	i32.add
	i32.load	0
	i32.add
	i32.const	0
	i32.load	word
	i32.add
	end_function
	.section	.text.bump,"",@
	.globl	bump
	.type	bump,@function
bump:
	.functype	bump () -> ()
	.local	i32
	call	__wasm_get_tls_base
	i32.const	tv@TLSREL
	i32.add
	local.tee	0
	local.get	0
	i32.load	0
	i32.const	1
	i32.add
	i32.store	0
	end_function
	.section	.tdata.tv,"T",@
	.globl	tv
	.p2align	2, 0x0
tv:
	.int32	5
	.size	tv, 4
	.section	.tbss.tz,"T",@
	.globl	tz
	.p2align	3, 0x0
tz:
	.int64	0
	.size	tz, 8
	.section	.data.word,"",@
	.globl	word
	.p2align	2, 0x0
word:
	.int32	11
	.size	word, 4
"""
COOPERATIVE_LIBRARY = r"""
	.globaltype	base, i32
base:
	.section	.text.__wasm_get_tls_base,"",@
	.globl	__wasm_get_tls_base
	.type	__wasm_get_tls_base,@function
__wasm_get_tls_base:
	.functype	__wasm_get_tls_base () -> (i32)
	global.get	base
	end_function
	.section	.text.__wasm_set_tls_base,"",@
	.globl	__wasm_set_tls_base
	.type	__wasm_set_tls_base,@function
__wasm_set_tls_base:
	.functype	__wasm_set_tls_base (i32) -> ()
	local.get	0
	global.set	base
	end_function
"""


class WasmTests(unittest.TestCase):
    def test_z7_stdout_output(self):
        obj = self.obj('stdout', 'int result(void){return 42;}')
        for linker in [BINARY, LLD]:
            for flags in [[], ['-r'], ['--build-id=sha1'], *([['--incremental']] if linker == BINARY else [])]:
                command = [str(linker), '--no-entry', *flags, str(obj), '-o', '-']
                result = subprocess.run(command, cwd=self.dir, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith(b'\0asm\1\0\0\0'))
                self.assertFalse((self.dir/'-').exists())
                self.assertFalse(list(self.dir.glob('*.bald-cache')))
                # The stream must also be a usable input to a later link.
                output = self.dir/'stdout.wasm'
                output.write_bytes(result.stdout)
                if '-r' in flags:
                    output = self.link([output], '--export=result', linker=LLD)
                    self.assertEqual(self.execute(output, 'e.result()'), 42)

    def test_z7_stdout_staged_data(self):
        obj = self.obj('stdout_large', 'unsigned char payload[2*1024*1024]={1};'
                       'int result(void){return payload[0]+41;}')
        for linker in [BINARY, LLD]:
            result = subprocess.run([str(linker), '--no-entry', '--export=result',
                                     str(obj), '-o', '-'], cwd=self.dir, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            output = self.dir/'stdout-large.wasm'
            output.write_bytes(result.stdout)
            self.assertGreater(len(result.stdout), 2*1024*1024)
            self.assertEqual(self.execute(output, 'e.result()'), 42)
            self.assertFalse((self.dir/'-').exists())

    def test_z7_print_map_overrides_map_file_in_either_order(self):
        obj = self.obj('map_precedence', 'int result(void){return 42;}')
        for linker in [BINARY, LLD]:
            for flags in [['--print-map', '--Map=unused.map'],
                          ['--Map=unused.map', '--print-map']]:
                result = run(linker, '--no-entry', '--export=result', *flags,
                             obj, '-o', self.dir/'map.wasm', cwd=self.dir)
                self.assertIn('result', result.stdout)
                self.assertFalse((self.dir/'unused.map').exists())

    def test_z7_thinlto_zero_jobs(self):
        for mode in [[], ['-flto=thin']]:
            obj = self.obj('zero_jobs', 'int result(void){return 42;}', *mode)
            self.compare([obj], ['--export=result', '--thinlto-jobs=0'], 'e.result()', 42)

    def test_z7_archive_destructor_dispatcher(self):
        for mode in [[], ['-flto=full'], ['-flto=thin']]:
            main = self.obj('command', 'int count; int result(void){return ++count;}', *mode)
            dtor = self.obj('dtor', 'extern int count; void __wasm_call_dtors(void){count+=10;}', *mode)
            archive = self.dir/'dtors.a'
            run(AR, 'rcs', archive, dtor)
            for inputs in [[main, dtor], [main, archive], [archive, main]]:
                self.compare(inputs, ['--export=result'], '[e.result(),e.result()]', [1,12])

    def test_z7_ignored_destructor_dispatcher(self):
        main = self.obj('command', 'int result(void){return 42;}')
        poison = self.obj('ignored_dtor',
            'extern void missing(void); void __wasm_call_dtors(void){missing();}')
        for flags in [['--export=__wasm_call_ctors'],
                      ['--export-if-defined=__wasm_call_ctors'], ['--shared'],
                      ['--pie', '--export=__wasm_call_ctors']]:
            for linker in [BINARY, LLD]:
                output = self.link([main, poison], '--export=result', *flags, linker=linker)
                imports = json.loads(run(NODE, '-e',
                    'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module('
                    'require("fs").readFileSync(process.argv[1])))))', output).stdout)
                self.assertNotIn('missing', [item['name'] for item in imports])

    def test_z7_dead_ctor_reference_disables_command_wrappers(self):
        obj = self.obj('dead_ctor_reference',
            'volatile int count; __attribute__((constructor)) void init(void){count++;}'
            'extern void __wasm_call_ctors(void); void dead(void){__wasm_call_ctors();}'
            'int result(void){return count;}')
        self.compare([obj], ['--export=result'], '[e.result(),e.result()]', [0,0])

    def test_lifecycle_archive_activation_and_lto(self):
        for mode in [[], ['-flto=full'], ['-flto=thin']]:
            main = self.obj('lifecycle_main',
                'volatile int count; __attribute__((constructor)) void init(void){count++;}'
                'int result(void){return count;}', *mode)
            suppress = self.obj('lifecycle_suppress',
                'extern void __wasm_call_ctors(void); void dead(void){__wasm_call_ctors();}', *mode)
            archive = self.dir/'suppress.a'
            run(AR, 'rcs', archive, suppress)
            for inputs, flags, expected in [
                    ([main, suppress], [], [0,0]),
                    ([main, archive], [], [1,2]),
                    ([main, archive], ['--undefined=dead'], [0,0])]:
                observations = []
                for linker in [LLD, BINARY]:
                    output = self.link(inputs, '--export=result', *flags, linker=linker)
                    observations.append(self.execute(output, '[e.result(),e.result()]'))
                self.assertEqual(*observations, (mode, flags))
                if not mode:
                    self.assertEqual(observations[0], expected)

    def test_z7_user_constructor_dispatcher_is_duplicate(self):
        obj = self.obj('user_ctors', 'void __wasm_call_ctors(void){}')
        for linker in [BINARY, LLD]:
            for inputs in [[obj], [self.partial([obj], linker=linker)]]:
                output = self.dir/'duplicate-ctors.wasm'
                output.write_bytes(b'previous output')
                result = run(linker, '--no-entry', *inputs, '-o', output, ok=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('duplicate symbol', result.stderr)
                self.assertIn('__wasm_call_ctors', result.stderr)
                self.assertEqual(output.read_bytes(), b'previous output')

    def test_z7_weak_stub_dependencies_are_exported(self):
        obj = self.obj('weak_stub', '__attribute__((weak)) extern int host(void);'
                       'int result(void){return host ? host() : 0;}')
        glue = self.obj('weak_glue', 'int glue(void){return 42;}')
        archive = self.dir/'glue.a'
        run(AR, 'rcs', archive, glue)
        stub = self.dir/'host.so'
        stub.write_text('#STUB\nhost: glue\n')
        for linker in [BINARY, LLD]:
            output = self.link([obj, stub, archive], '--export=result', linker=linker)
            self.assertEqual(self.execute(output, 'e.glue()', '{env:{host:()=>0}}'), 42)

    def test_z7_partial_legacy_indirect_and_explicit_table_symbols(self):
        table = self.assembled('explicit_table',
            '.tabletype tab, externref\n.globl tab\ntab:\n', '-mreference-types')
        # MVP objects have no explicit indirect-table symbol.
        caller = self.obj('legacy_table', 'int plus(int x){return x+1;}'
                          'int (*volatile ptr)(int)=plus; int result(void){return ptr(41);}',
                          '-mno-reference-types')
        # New assemblers emit table symbols and table-number relocations even
        # with reference-types disabled. Strip both to model the old MVP ABI.
        yaml = run('obj2yaml', caller).stdout
        yaml = re.sub(r'      - Type: +R_WASM_TABLE_NUMBER_LEB\n'
                      r'        Index: +\d+\n        Offset: +[^\n]+\n', '', yaml)
        yaml = re.sub(r'      - Index: +3\n        Kind: +TABLE\n'
                      r'        Name: +__indirect_function_table\n'
                      r'        Flags: +[^\n]+\n        Table: +0\n', '', yaml)
        legacy = self.dir/'legacy.yaml'
        legacy.write_text(yaml)
        run('yaml2obj', legacy, '-o', caller)
        for producer in [BINARY, LLD]:
            partial = self.partial([table, caller], linker=producer)
            for consumer in [BINARY, LLD]:
                output = self.link([partial], '--export=result', linker=consumer)
                self.assertEqual(self.execute(output, 'e.result()'), 42)

    def test_repeated_partial_table_abi(self):
        table = self.assembled('late_table',
            '.tabletype tab, externref\n.globl tab\ntab:\n', '-mreference-types')
        first = self.obj('first_stage', 'int plus(int x){return x+1;}'
                         'int (*volatile ptr)(int)=plus; int result(void){return ptr(41);}',
                         '-mno-reference-types')
        second = self.obj('second_stage', 'int twice(int x){return x*2;}'
                          'int (*volatile ptr2)(int)=twice; int other(void){return ptr2(21);}',
                          '-mno-reference-types')
        for obj in [first, second]:
            yaml = run('obj2yaml', obj).stdout
            yaml = re.sub(r'      - Type: +R_WASM_TABLE_NUMBER_LEB\n'
                          r'        Index: +\d+\n        Offset: +[^\n]+\n', '', yaml)
            yaml = re.sub(r'      - Index: +3\n        Kind: +TABLE\n'
                          r'        Name: +__indirect_function_table\n'
                          r'        Flags: +[^\n]+\n        Table: +0\n', '', yaml)
            path = obj.with_suffix('.yaml')
            path.write_text(yaml)
            run('yaml2obj', path, '-o', obj)
        archive = self.dir/'late.a'
        run(AR, 'rcs', archive, second)
        for producer in [BINARY, LLD]:
            stage1 = self.partial([first], linker=producer)
            for explicit in [[], [table]]:
                # Whole-archive guarantees the second indirect call participates
                # in the second stage, including with GC at the final link.
                stage2 = self.partial([stage1, *explicit, '--whole-archive', archive,
                                       '--no-whole-archive'], linker=producer)
                for consumer in [BINARY, LLD]:
                    output = self.link([stage2], '--export=result', '--export=other', linker=consumer)
                    self.assertEqual(self.execute(output, '[e.result(),e.other()]'), [42,42])

    def test_z7_pic_relative_relocations_with_dynamic_got(self):
        for wide in [False, True]:
            pointer = 'i64' if wide else 'i32'
            source = '.functype target () -> (i32)\n.globl target\ntarget:\n'
            source += '.functype target () -> (i32)\ni32.const 42\nend_function\n'
            for name, instruction in [('mem_offset', f'{pointer}.const value@MBREL'),
                                      ('mem_got', 'global.get value@GOT'),
                                      ('table_offset', f'{pointer}.const target@TBREL'),
                                      ('table_got', 'global.get target@GOT'),
                                      ('tls_offset', f'{pointer}.const tls_value@TLSREL'),
                                      ('tls_got', 'global.get tls_value@GOT@TLS')]:
                source += (f'.section .text.{name},"",@\n.globl {name}\n{name}:\n'
                           f'.functype {name} () -> ({pointer})\n{instruction}\nend_function\n')
            source += ('.section .data.value,"",@\n.globl value\n.p2align 2\nvalue:\n'
                       '.int32 42\n.size value, 4\n.section .tdata.tls_value,"T",@\n'
                       '.globl tls_value\n.p2align 2\ntls_value:\n.int32 21\n.size tls_value, 4\n')
            obj = self.assembled('relative_got', source,
                                 *(['--target=wasm64'] if wide else []), '-matomics', '-mbulk-memory')
            for linker in [BINARY, LLD]:
                output = self.link([obj], '--shared', '--export-all', '--extra-features=atomics,bulk-memory',
                                   *(['-mwasm64'] if wide else []), linker=linker)
                self.assertEqual(self.shared_execute(output,
                    '[Number(a.mem_got())-Number(a.mem_offset()),'
                    ' Number(b.mem_got())-Number(b.mem_offset()),'
                    ' Number(a.tls_offset())===Number(a.tls_value.value),'
                    ' Number(b.tls_offset())===Number(b.tls_value.value),'
                    ' Number(a.table_offset()), Number(b.table_offset()),'
                    ' table.get(tableIndex(Number(a.table_got())))()]', memory64=wide),
                    [4096,8192,True,True,0,0,42])

    def setUp(self):
        self.node_flags = []
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-wasm-test-')
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def obj(self, name, source, *flags, compiler=None):
        c = self.dir / (name + '.c')
        c.write_text(source)
        o = c.with_suffix('.o')
        run(compiler or CLANG, '--target=wasm32-unknown-unknown', '-O1', '-ffunction-sections',
            '-fdata-sections', '-c', c, '-o', o, *flags)
        return o

    def test_archive_provider_ids_preserve_order_and_errors(self):
        root = self.obj('metadata-root', ''.join(f'int part_{i}(void);' for i in range(8)) +
                        'int choose(void); int result(void){return ' +
                        '+'.join(f'part_{i}()' for i in range(8)) + '+choose()-94;}')
        members = [self.obj(f'metadata-member-{i}',
                   '__attribute__((used)) static unsigned char pad[65536]={1}; '
                   f'int part_{i}(void){{return {i+1};}} '
                   f'__attribute__((weak)) int choose(void){{return {100+i};}}') for i in range(8)]
        originals = [obj.read_bytes() for obj in members]
        output = self.dir/'metadata-output.wasm'
        missing = self.dir/'missing.o'
        bad_archive = self.dir/'broken.a'; bad_archive.write_bytes(b'!<arch>\ninvalid')
        bad_stub = self.dir/'broken.stub'; bad_stub.write_bytes(b'#STUB\n\xff\n')
        bad_object = self.dir/'broken.o'; bad_object.write_bytes(b'\0asm\x02\0\0\0')
        for thin in [False, True]:
            archives = [self.dir/f'metadata-{int(thin)}-{i}.a' for i in range(8)]
            for obj, original, archive in zip(members, originals, archives):
                obj.write_bytes(original)
                run(AR, 'rcST' if thin else 'rcS', archive, obj)
            flags = ['--no-entry', '--export=result', root, *archives]
            expected = None
            for threads in [1, 2, 8, 16]:
                run(BINARY, *flags, '--threads='+str(threads), '-o', output)
                self.assertEqual(self.execute(output, 'e.result()'), 42)
                if expected is None: expected = output.read_bytes()
                self.assertEqual(output.read_bytes(), expected)
            run(BINARY, '--no-entry', '--export=result', root, *reversed(archives), '--threads=8', '-o', output)
            self.assertEqual(self.execute(output, 'e.result()'), 49)
            for index, version in [(0, 3), (7, 4)]:
                damaged_path = members[index] if thin else archives[index]
                damaged = damaged_path.read_bytes()
                self.assertIn(b'\x07linking\x02', damaged)
                damaged_path.write_bytes(damaged.replace(b'\x07linking\x02', b'\x07linking'+bytes([version]), 1))
            first_error = None
            for threads in [1, 2, 8, 16]:
                output.write_bytes(b'previous output')
                result = run(BINARY, *flags, '--threads='+str(threads), '-o', output, ok=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(archives[0].name, result.stderr)
                if first_error is None: first_error = result.stderr
                self.assertEqual(result.stderr, first_error)
                self.assertEqual(output.read_bytes(), b'previous output')
            for tail in [[missing], [bad_archive], [bad_stub], [bad_object], ['--whole-archive', archives[7]]]:
                for threads in [1, 8]:
                    result = run(BINARY, '--no-entry', '--export=result', root, archives[0], *tail,
                                 '--threads='+str(threads), '-o', output, ok=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(archives[0].name, result.stderr)
                    self.assertEqual(output.read_bytes(), b'previous output')

    def test_eager_parse_batch_order_and_errors(self):
        a = self.obj('batch_a', '__attribute__((used)) static const char pad[131072]={1}; int a(void){return 21;}')
        b = self.obj('batch_b', '__attribute__((used)) static const char pad[131072]={2}; extern int a(void); int result(void){return a()+21;}')
        expected = None
        for threads in [1, 2, 8]:
            out = self.link([a,b], '--export=result', f'--threads={threads}')
            self.assertEqual(self.execute(out, 'e.result()'), 42)
            if expected is None: expected = out.read_bytes()
            self.assertEqual(out.read_bytes(), expected)
            trace = run(BINARY, '--no-entry', '--export=result', '--trace-symbol=a',
                        f'--threads={threads}', a, b, '-o', out)
            self.assertEqual(trace.stdout.splitlines(), [f'{a}: definition of a', f'{b}: reference to a'])
        # Fail late enough in parsing for the first input to race a later bad
        # input. A following open/kind error must not displace its diagnostic.
        bad = self.dir/'batch_bad.o'
        bad.write_bytes(a.read_bytes()+b'\x00\x80')
        later = self.dir/'later_bad.o'
        later.write_bytes(b.read_bytes()+b'\x00\x80')
        stub = self.dir/'bad.stub'
        stub.write_bytes(b'#STUB\n\xff\n')
        archive = self.dir/'bad.a'
        archive.write_bytes(b'!<arch>\nbad header')
        native_archive = self.dir/'batch_native.a'
        run(AR, 'rcS', native_archive, a)
        # Exercise both transitions: eager -> archive metadata and archive
        # metadata -> eager. Scheduling must preserve bytes and trace order.
        empty = self.obj('batch_empty', '__attribute__((used)) static const char pad[131072]={3};')
        for inputs in [[b, native_archive], [native_archive, b],
                       [empty, b, native_archive], [native_archive, empty, b]]:
            expected = None
            reference = run(LLD, '--no-entry', '--export=result', '--trace-symbol=a',
                            *inputs, '-o', self.dir/'batch-reference.wasm').stdout
            for threads in [1, 2, 8]:
                out = self.link(inputs, '--export=result', f'--threads={threads}')
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                if expected is None: expected = out.read_bytes()
                self.assertEqual(out.read_bytes(), expected)
                trace = run(BINARY, '--no-entry', '--export=result', '--trace-symbol=a',
                            f'--threads={threads}', *inputs, '-o', out)
                self.assertEqual(trace.stdout, reference)
        malformed_metadata = self.dir/'batch_metadata_bad.a'
        archive_bytes = native_archive.read_bytes()
        self.assertIn(b'\x07linking\x02', archive_bytes)
        malformed_metadata.write_bytes(archive_bytes.replace(b'\x07linking\x02', b'\x07linking\x03', 1))
        # An earlier eager failure wins even when later archive metadata fails
        # concurrently, or a following input causes the batches to drain.
        for tail in [[later], [later,self.dir/'missing.o'], [stub], [archive],
                     [malformed_metadata], [malformed_metadata, self.dir/'missing.o'],
                     [native_archive, later], [native_archive, stub], [native_archive, archive],
                     [b, malformed_metadata], [b, malformed_metadata, self.dir/'missing.o']]:
            for threads in [1, 2, 8]:
                out = self.dir/'preserved.wasm'
                out.write_bytes(b'preserved')
                error = run(BINARY, '--no-entry', f'--threads={threads}', bad, *tail,
                            '-o', out, ok=False)
                self.assertNotEqual(error.returncode, 0)
                self.assertIn(str(bad), error.stderr)
                self.assertNotIn(str(tail[0]), error.stderr)
                self.assertEqual(out.read_bytes(), b'preserved')

    def test_parallel_lazy_archive_scan_order_and_errors(self):
        padding = '__attribute__((used)) static const char pad[131072]={1}; '
        a = self.obj('scan_a', padding+'int a(void){return 20;}')
        b = self.obj('scan_b', padding+'int b(void){return 22;}')
        other = self.obj('scan_other', 'int a(void){return 999;}')
        main = self.obj('scan_main', 'extern int a(void),b(void); int result(void){return a()+b();}')
        rmeta = self.dir/'ignored.rmeta'
        rmeta.write_bytes(b'not a WebAssembly object')
        for thin in [False, True]:
            archive = self.dir/('scan-thin.a' if thin else 'scan.a')
            run(AR, 'rcsT' if thin else 'rcs', archive, a, other, b, rmeta)
            expected = None
            for threads in [1, 2, 8]:
                out = self.link([main,archive], '--export=result', f'--threads={threads}')
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                if expected is None: expected = out.read_bytes()
                self.assertEqual(out.read_bytes(), expected)
            # Both members are malformed, but the second fails immediately.
            # Keep the first archive member's diagnostic and the old output.
            bad = self.dir/'scan_bad.o'
            bad_bytes = a.read_bytes()+b'\x00\x01\x00'
            bad.write_bytes(bad_bytes)
            later = self.dir/'scan_later.o'
            later_bytes = b.read_bytes()
            later.write_bytes(later_bytes)
            malformed = self.dir/('malformed-thin.a' if thin else 'malformed.a')
            run(AR, 'rcST' if thin else 'rcS', malformed, bad, later)
            # Mutate after archiving: llvm-ar itself parses Wasm members.
            bad_mutated = bad_bytes[:-3]+b'\x00\x80\x80'
            later_mutated = b'bad!'+later_bytes[4:]
            if thin:
                bad.write_bytes(bad_mutated)
                later.write_bytes(later_mutated)
            else:
                malformed.write_bytes(malformed.read_bytes().replace(bad_bytes, bad_mutated)
                                      .replace(later_bytes, later_mutated))
            for threads in [1, 2, 8]:
                out = self.dir/'scan-preserved.wasm'
                out.write_bytes(b'preserved')
                error = run(BINARY, '--no-entry', f'--threads={threads}', malformed,
                            '-o', out, ok=False)
                self.assertNotEqual(error.returncode, 0)
                self.assertIn(bad.name, error.stderr)
                self.assertNotIn(later.name, error.stderr)
                self.assertEqual(out.read_bytes(), b'preserved')

    def test_archive_parse_frontier_preserves_new_dependency_order(self):
        padding = '__attribute__((used)) static const char pad[131072]={1}; '
        main = self.obj('frontier_main', 'extern int a(void),b(void); int result(void){return a()+b();}')
        a = self.obj('frontier_a', padding+'extern int c(void); int a(void){return c();}')
        b = self.obj('frontier_b', padding+'extern int missing_b(void); int b(void){return missing_b();}')
        c = self.obj('frontier_c', 'extern int missing_c(void); int c(void){return missing_c();}')
        helpers = self.obj('frontier_helpers', 'int missing_b(void){return 20;} int missing_c(void){return 22;}')
        originals = {p: p.read_bytes() for p in [b,c]}
        corrupted = {}
        for p, data in originals.items():
            # Preserve section framing and the lazy symbol scan, but make full
            # object parsing reject the relocation's target section index.
            self.assertEqual(data.count(b'reloc.CODE'), 1)
            offset = data.index(b'reloc.CODE')+len(b'reloc.CODE')
            self.assertLess(data[offset], 127)
            corrupted[p] = data[:offset]+b'\x7f'+data[offset+1:]
        for thin in [False, True]:
            for p, data in originals.items(): p.write_bytes(data)
            archive = self.dir/('frontier-thin.a' if thin else 'frontier.a')
            run(AR, 'rcsT' if thin else 'rcs', archive, c, a, b)
            expected = None
            for threads in [1, 2, 8]:
                out = self.dir/'frontier.wasm'
                trace = run(BINARY, '--no-entry', '--export=result', '--trace',
                            f'--threads={threads}', main, helpers, archive, '-o', out)
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                lines = trace.stdout.splitlines()
                self.assertEqual(lines[:2], [str(main), str(helpers)])
                self.assertEqual(len(lines), 5)
                for line, member in zip(lines[2:], [a,c,b]):
                    self.assertIn(member.name, line)
                if expected is None: expected = out.read_bytes()
                self.assertEqual(out.read_bytes(), expected)
            if thin:
                for p, data in corrupted.items(): p.write_bytes(data)
            else:
                data = archive.read_bytes()
                for p, original in originals.items():
                    self.assertEqual(data.count(original), 1)
                    data = data.replace(original, corrupted[p])
                archive.write_bytes(data)
            for threads in [1, 2, 8]:
                out.write_bytes(b'preserved')
                error = run(BINARY, '--no-entry', '--export=result', '--trace',
                            f'--threads={threads}', main, helpers, archive, '-o', out, ok=False)
                self.assertNotEqual(error.returncode, 0)
                self.assertIn(c.name, error.stderr)
                self.assertIn('invalid relocation section index', error.stderr)
                self.assertNotIn(b.name, error.stderr)
                lines = error.stdout.splitlines()
                self.assertEqual(lines[:2], [str(main), str(helpers)])
                self.assertEqual(len(lines), 3)
                self.assertIn(a.name, lines[2])
                self.assertEqual(out.read_bytes(), b'preserved')

    def test_parallel_code_patching_matches_serial(self):
        # Two large live bodies exercise both the existing input pool and the
        # direct CODE writer. Calls/data addresses need actual relocations.
        padding = '__asm__ volatile(".rept 131072\\n nop\\n .endr");'
        for wide in [False, True]:
            target = ['--target=wasm64'] if wide else []
            a = self.obj('code_a', 'int value=21; int a(void){'+padding+'return value;}', *target)
            b = self.obj('code_b', 'extern int a(void),value; int result(void){'+padding+'return a()+value;}', *target)
            flags = ['--export=result', *(['-mwasm64'] if wide else [])]
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            for mode in [[], ['--emit-relocs'], ['--compress-relocations', '--strip-debug']]:
                reference = self.link([a,b], *flags, *mode, linker=LLD)
                self.assertEqual(self.execute(reference, 'e.result()'), 42)
                expected = None
                for threads in [1, 2, 8]:
                    out = self.link([a,b], *flags, *mode, f'--threads={threads}')
                    self.assertEqual(self.execute(out, 'e.result()'), 42)
                    if expected is None: expected = out.read_bytes()
                    self.assertEqual(out.read_bytes(), expected)

    def link(self, objects, *flags, linker=BINARY):
        out = self.dir / ('bald.wasm' if linker == BINARY else 'lld.wasm')
        run(linker, '--no-entry', *flags, *objects, '-o', out)
        return out

    def execute(self, path, expression, imports='{}'):
        js = '''const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
if (!WebAssembly.validate(bytes)) throw Error('invalid module');
const m = new WebAssembly.Module(bytes);
const e = new WebAssembly.Instance(m, IMPORTS).exports;
console.log(JSON.stringify(EXPRESSION));'''.replace('IMPORTS', imports).replace('EXPRESSION', expression)
        return json.loads(run(NODE, *self.node_flags, '-e', js, path).stdout)

    def compare(self, objects, flags, expression, expected, imports='{}', linkers=None):
        for linker in (linkers if linkers is not None else (BINARY, LLD)):
            out = self.link(objects, *flags, linker=linker)
            self.assertEqual(self.execute(out, expression, imports), expected, linker)

    def shared_execute(self, path, expression, overrides='{}', memory64=False, initial_fill=0):
        saved = self.dir/'side-module.wasm'
        saved.write_bytes(path.read_bytes()); path=saved
        helper = self.obj('host_callback', 'int callback(int x) { return x*2; }')
        host = self.link([helper], '--export=callback', linker=LLD)
        js = '''const fs = require('fs');
const host = new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const wide=MEMORY64, ptr=n=>wide?BigInt(n):n, type=wide?'i64':'i32';
const memory = new WebAssembly.Memory({initial:wide?MEMORY64_INITIAL:4,...(wide?{MEMORY64_DESCRIPTOR}:{})});
new Uint8Array(memory.buffer).fill(INITIAL_FILL);
const tableWide=TABLE64, tableIndex=n=>tableWide?BigInt(n):n;
const table = new WebAssembly.Table({initial:tableWide?TABLE64_INITIAL:128, element:'anyfunc',...(tableWide?{MEMORY64_DESCRIPTOR}:{})});
table.set(tableIndex(1),host.callback);
new DataView(memory.buffer).setInt32(1024,10,true);
function load(base,tableBase) {
 const imports = {env:{memory,__indirect_function_table:table,callback:host.callback,
   __memory_base:ptr(base),__table_base:ptr(tableBase),__table_base32:tableBase,__stack_pointer:new WebAssembly.Global({value:type,mutable:true},ptr(250000))},
   'GOT.mem':{},'GOT.func':{}};
 for(const i of WebAssembly.Module.imports(module)) {
  if(i.module==='env' && i.kind==='function' && !(i.name in imports.env)) imports.env[i.name]=()=>0;
  if(i.module.startsWith('GOT.')) imports[i.module][i.name]=new WebAssembly.Global({value:type,mutable:true},ptr(0));
 }
 const e = new WebAssembly.Instance(module,imports).exports;
 const overrides = OVERRIDES;
 for(const [name,g] of Object.entries(imports['GOT.mem']))
   g.value = ptr(overrides[name] ?? (name==='external'?1024:(e[name]?base+Number(e[name].value):0)));
 let next=100;
 for(const [name,g] of Object.entries(imports['GOT.func'])) {
  if(name==='callback') g.value=ptr(1);
  else if(!e[name]) g.value=ptr(0);
  else { table.set(tableIndex(next),e[name]); g.value=ptr(next++); }
 }
 e.__wasm_apply_data_relocs?.(); e.__wasm_call_ctors?.();
 return e;
}
const a=load(4096,16),b=load(8192,32);
console.log(JSON.stringify(EXPRESSION));'''.replace('EXPRESSION',expression).replace('OVERRIDES',overrides).replace('MEMORY64_INITIAL',MEMORY64_INITIAL).replace('MEMORY64_DESCRIPTOR',MEMORY64_DESCRIPTOR).replace('MEMORY64',str(memory64).lower()).replace('TABLE64_INITIAL','128n' if MEMORY64_INITIAL.endswith('n') else '128').replace('TABLE64',str(indirect_table_is_64(path)).lower()).replace('INITIAL_FILL',str(initial_fill))
        return json.loads(run(NODE, *(MEMORY64_NODE_FLAGS if memory64 else []), '-e', js, path, host).stdout)

    def test_pie_entry_and_local_binding(self):
        obj = self.obj('pie', '''
            int value=20; int *p=&value; static int result;
            __attribute__((constructor)) static void init(void){value++;}
            void _start(void){result=*p+21;}
            int read_result(void){return result;}
            int *address(void){return &value;}
            int unused(void){return -1;}
        ''', '-fPIC')
        for linker in [BINARY, LLD]:
            for inputs in [[obj], [self.partial([obj])]]:
                for flags in [[], ['--compress-relocations','--strip-all']]:
                    out=self.link(inputs,'--pie','--entry=_start','--import-memory',
                        '--export=read_result','--export=address','--export=__wasm_call_ctors',*flags,linker=linker)
                    self.assertEqual(self.shared_execute(out,
                        '[a.read_result(),(a._start(),a.read_result()),b.read_result(),(b._start(),b.read_result()),a.address()>=4096,a.address()<8192,b.address()-a.address(),"unused" in a]',
                        '{value:1024}'),[0,42,0,42,True,True,4096,False])
                    self.assertNotIn('GOT.mem',run(NODE,'-e',
                        'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1])))))',out).stdout)
        out=self.dir/'entry.wasm'
        run(BINARY,'--pie',obj,'-o',out)
        self.assertIn('_start',run(NODE,'-e','console.log(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))))',out).stdout)
        missing=self.obj('missing','int result(void){return 42;}', '-fPIC')
        p=run(BINARY,'--pie',missing,'-o',out,ok=False)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('_start',p.stderr)

    def test_pic_address_only_functions_use_got_imports(self):
        # Like wasm-ld, PIC links import an undefined function only when code
        # calls it. As in current wasm-ld, the linker's own
        # __wasm_apply_data_relocs never resolves a reference, so a PIE, like
        # a shared library, takes that address from a GOT.func import too.
        obj = self.obj('address_only', '''
            __attribute__((weak)) extern void weakf(void);
            extern int called(void);
            void __wasm_apply_data_relocs(void);
            int has_weak(void){ return weakf ? 1 : 0; }
            int call(void){ return called(); }
            void *apply(void){ return (void*)__wasm_apply_data_relocs; }''', '-fPIC')
        listing = 'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).map(i=>i.module+"."+i.name)))'
        for linker in [BINARY, LLD]:
            for flags in [['--pie', '--import-memory'], ['--shared']]:
                out = self.link([obj], *flags, '--allow-undefined', '--export=has_weak', '--export=call',
                                '--export=apply', linker=linker)
                imports = json.loads(run(NODE, '-e', listing, out).stdout)
                self.assertIn('env.called', imports, linker)
                self.assertIn('GOT.func.weakf', imports, linker)
                self.assertNotIn('env.weakf', imports, linker)
                self.assertIn('GOT.func.__wasm_apply_data_relocs', imports, (linker, flags))
                # The loader finds neither function and leaves both slots 0.
                self.assertEqual(self.shared_execute(out, '[b.has_weak(),b.call(),b.apply()]'),
                                 [0, 0, 0], (linker, flags))

    def test_pic_emit_relocs_keep_got_func_references(self):
        # A function taken only by address has no index of its own, so its
        # retained GOT reference names the GOT.func import, an undefined
        # global. (wasm-ld, still in 23, crashes writing this symbol table.)
        obj = self.obj('address_only_relocs', '''
            __attribute__((weak)) extern int weakf(int);
            int has_weak(void){ return weakf ? 1 : 0; }''', '-fPIC')
        out = self.link([obj], '--shared', '--emit-relocs', '--export=has_weak')
        dump = run('llvm-readobj', '--relocations', '--symbols', out).stdout
        self.assertIn('R_WASM_GLOBAL_INDEX_LEB weakf', dump)
        self.assertIn('ImportModule: GOT.func', dump)
        self.assertIn('Name: weakf', dump)
        run('obj2yaml', out)
        self.assertEqual(self.shared_execute(out, 'b.has_weak()'), 0)

    def test_synthetic_imports_and_exports_match_wasm_ld(self):
        # wasm-ld imports __stack_pointer only for code that uses it and
        # exports a PIE's __wasm_call_ctors only when asked. As in current
        # wasm-ld, __wasm_apply_data_relocs exists, and is exported, only when
        # it applies a relocation: not for data without addresses, nor for a
        # non-PIC --unresolved-symbols=import-dynamic link without dynamic
        # data imports, nor for TLS data under shared memory.
        flat = self.obj('flat', 'int value = 42; int get(void) { return value; }', '-fPIC')
        pointer = self.obj('pointer', 'int value = 42; int *p = &value; int get(void) { return *p; }', '-fPIC')
        tls = self.obj('tls_pointer', 'int v; _Thread_local int *t = &v; int **get(void) { return &t; }',
                       '-fPIC', '-matomics', '-mbulk-memory')
        imported = self.obj('imported', 'extern int ext; int *p = &ext; int get(void) { return *p; }')
        framed = self.obj('framed', '''
            int use(int *p) { return *p; }
            int get(void) { volatile int x = 42; return use((int *)&x); }''', '-fPIC', '-O0')
        plain = self.obj('plain', 'int value = 42; int get(void) { return value; }')
        listing = ('const m = new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
                   'const names = l => l.map(i => (i.module ? i.module + "." : "") + i.name).sort();'
                   'console.log(JSON.stringify([names(WebAssembly.Module.imports(m)),'
                   'names(WebAssembly.Module.exports(m))]))')
        cases = [
            ([flat], ['--shared']),
            ([framed], ['--shared', '--export=get']),
            ([flat], ['--pie', '--import-memory', '--export=get']),
            ([flat], ['--pie', '--import-memory', '--export=get', '--export=__wasm_call_ctors']),
            ([plain], ['--export=get', '--unresolved-symbols=import-dynamic']),
            ([imported], ['--export=get', '--unresolved-symbols=import-dynamic']),
            ([pointer], ['--shared']),
            ([pointer], ['--pie', '--import-memory', '--export=get']),
            ([tls], ['--shared', '--shared-memory', '--export=get']),
        ]
        for objects, flags in cases:
            seen = [json.loads(run(NODE, '-e', listing, self.link(objects, *flags, linker=linker)).stdout)
                    for linker in [BINARY, LLD]]
            self.assertEqual(seen[0], seen[1], flags)

    def test_pie_local_got_initialized_before_loader_callbacks(self):
        obj=self.obj('got', '''
            extern char __dso_handle;
            unsigned long handle(void){return (unsigned long)&__dso_handle;}
            int value=42;
            int read_value(void){return value;}
            int *address(void){return &value;}
        ''','-fPIC')
        imports='''{env:{__memory_base:4096,__table_base:1,
            __stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},65536)}}'''
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--pie','--export=read_value','--export=address','--export=handle',linker=linker)
            # No apply_data_relocs call: allocators can be called during loading.
            self.assertEqual(self.execute(out,'[e.read_value(),e.address(),e.memory.buffer.byteLength,e.handle()]',imports),[42,4096,65536,4096])

    def test_pie_imported_bss_initializes_local_got_before_loader_callbacks(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            obj=self.obj('got_bss', '''
                extern char __dso_handle;
                int value=42; int zeros[16];
                int read_value(void){return value+zeros[0]+zeros[15];}
                void *address(void){return &__dso_handle;}
            ''','-fPIC','-mbulk-memory',*(['--target=wasm64'] if wide else []))
            imports='''(()=>{
                const wide=WIDE, ptr=n=>wide?BigInt(n):n;
                const memory=new WebAssembly.Memory({initial:wide?MEMORY64_INITIAL:4,...(wide?{MEMORY64_DESCRIPTOR}:{})});
                new Uint8Array(memory.buffer).fill(0x55);
                return {env:{memory,__memory_base:ptr(4096),__table_base:ptr(1),__table_base32:1,
                    __stack_pointer:new WebAssembly.Global({value:wide?'i64':'i32',mutable:true},ptr(65536))}};
            })()'''.replace('WIDE',str(wide).lower()).replace('MEMORY64_INITIAL',MEMORY64_INITIAL).replace('MEMORY64_DESCRIPTOR',MEMORY64_DESCRIPTOR)
            for partial in [False,True]:
                inputs=[self.partial([obj])] if partial else [obj]
                for linker in [BINARY,LLD]:
                    out=self.link(inputs,'--pie','--import-memory','--export=read_value','--export=address',
                        *(['-mwasm64'] if wide else []),linker=linker)
                    # Exercise the loader's callbacks before data relocations or constructors.
                    self.assertEqual(self.execute(out,'[e.read_value(),Number(e.address())]',imports),[42,4096])

    def test_pie_loader_owned_bounds_and_lto(self):
        # A PIE imports the bounds wasm-ld leaves to the loader. (Current
        # wasm-ld defines __wasm_first_page_end in a PIE itself.)
        for lto in [[],['-flto']]:
            obj=self.obj('bounds','''
                extern char __heap_base[],__stack_low[],__stack_high[];
                int result(void){return (__stack_high-__stack_low)+((unsigned long)__heap_base==131072);}
            ''','-fPIC',*lto)
            for inputs in [[obj],[self.partial([obj])]]:
                out=self.link(inputs,'--pie',IMPORT_DYNAMIC,'--import-memory','--export=result','--export=__wasm_call_ctors',
                    '--stack-first','-z','stack-size=65536','--initial-memory=262144')
                self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]',
                    '{__heap_base:131072,__stack_low:65536,__stack_high:65577}'),[42,42])

    def test_pie_rejects_incompatible_output_modes(self):
        obj=self.obj('pie_bad','int result(void){return 42;}','-fPIC')
        for flags in [['--shared'],['-r'],['--shared-memory'],['--global-base=1024'],['--table-base=5']]:
            p=run(BINARY,'--pie','--no-entry',*flags,obj,'-o',self.dir/'bad.wasm',ok=False)
            self.assertNotEqual(p.returncode,0,flags)
            self.assertNotIn('panicked',p.stderr)

    def test_shared_library_runtime_relocations(self):
        obj = self.obj('sharedlib', '''
            extern int external; extern int callback(int);
            int value=20; static volatile int local=21;
            int *p=&value; int *q=&external; int (*f)(int)=callback;
            static int twice(int x) { return x*2; }
            int (*own)(int)=twice;
            __attribute__((constructor)) static void init(void) { value++; }
            extern void __wasm_apply_data_relocs(void);
            int result(void) { __wasm_apply_data_relocs(); return *p+local+*q+f(1)+own(1); }
            void set(int n) { value=n; }
        ''', '-fPIC', '-fvisibility=default')
        for linker in [BINARY,LLD]:
            for inputs in [[obj], [self.partial([obj])]]:
                for flags in [[],['--strip-all','--compress-relocations'],['--no-export-dynamic']]:
                    out=self.link(inputs,'--shared',IMPORT_DYNAMIC,'--export=__wasm_call_ctors','--export=result','--export=set','--export=__wasm_apply_data_relocs',*flags,linker=linker)
                    self.assertEqual(self.shared_execute(out,
                        '[a.result(),b.result(),(a.set(7),a.result()),b.result(),(a.__wasm_apply_data_relocs(),a.result())]'),
                        [56,56,42,56,42])

    def test_shared_library_symbol_preemption(self):
        obj=self.obj('preempt', 'int value=42; int *p=&value; int result(void){return value+*p;}', '-fPIC','-fvisibility=default')
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--shared','--export=__wasm_call_ctors','--export=result',linker=linker)
            self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]','{value:1024}'),[20,20])

    def test_shared_weak_direct_calls_use_the_loader_definition(self):
        host_obj = self.obj('weak_host', 'int hook(int x){return x+100;}')
        host = self.dir/'weak_host.wasm'
        host.write_bytes(self.link([host_obj], '--export=hook', linker=LLD).read_bytes())
        js = r"""const fs=require('fs');
const host=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({initial:4});
const table=new WebAssembly.Table({element:'anyfunc',initial:128});table.set(1,host.hook);
const imports={env:{memory,__indirect_function_table:table,__memory_base:4096,__table_base:16,
    __stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},250000),hook:host.hook},
    'GOT.func':{hook:new WebAssembly.Global({value:'i32',mutable:true},1)}};
const e=new WebAssembly.Instance(m,imports).exports;e.__wasm_apply_data_relocs?.();
console.log(JSON.stringify([e.direct(2),e.indirect(2),e.hook?.(2)??null,
    WebAssembly.Module.imports(m).some(i=>i.module==='env'&&i.name==='hook'),e.alias(2),e.const_indirect(2)]));"""
        for visibility in ['default', 'hidden']:
            obj = self.obj('weak_side', '__attribute__((weak,noinline,visibility("'+visibility+'"))) '
                           'int hook(int x){return x+20;} '
                           '__attribute__((visibility("hidden"))) int (*volatile fp)(int)=hook; '
                           'int direct(int x){return hook(x);} int indirect(int x){return fp(x);} '
                           'int alias(int) __attribute__((alias("direct"))); '
                           'int (*const frozen)(int)=hook; int const_indirect(int x){return frozen(x);}', '-fPIC')
            for mode in [[], ['-Bsymbolic'], ['--pie']]:
                expected = [102, 102, 22, True, 102, 102] if visibility == 'default' and mode != ['--pie'] else \
                           [22, 22, None, False, 22, 22]
                for linker in [LLD, BINARY]:
                    flags = mode if mode == ['--pie'] else ['--shared', *mode]
                    out = self.link([obj], *flags, '--export=direct', '--export=indirect', '--export=alias', '--export=const_indirect', linker=linker)
                    actual = json.loads(run(NODE, '-e', js, out, host).stdout)
                    self.assertEqual(actual, expected, (linker, visibility, mode))

    def test_f249_shared_binding_strength_edits_match_fresh_runtime(self):
        host = self.obj('f249_host', 'int hook(int x){return x+100;}')
        host_image = self.dir/'f249-host.wasm'
        host_image.write_bytes(self.link([host], '--export=hook', linker=LLD).read_bytes())
        js = r'''const fs=require('fs');
const host=new WebAssembly.Instance(new WebAssembly.Module(fs.readFileSync(process.argv[2]))).exports;
const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({initial:4});new DataView(memory.buffer).setInt32(1024,77,true);
const table=new WebAssembly.Table({element:'anyfunc',initial:128});table.set(1,host.hook);
const e=new WebAssembly.Instance(m,{env:{memory,__indirect_function_table:table,__memory_base:4096,__table_base:16,
__stack_pointer:new WebAssembly.Global({value:'i32',mutable:true},250000),hook:host.hook},
'GOT.func':{hook:new WebAssembly.Global({value:'i32',mutable:true},1)},
'GOT.mem':{shared_value:new WebAssembly.Global({value:'i32',mutable:true},1024)}}).exports;
e.__wasm_apply_data_relocs?.();
console.log(JSON.stringify([e.direct(2),e.indirect(2),e.global_read(),e.alias(2)]));'''
        flags = ['--shared', '--export=direct', '--export=indirect', '--export=global_read', '--export=alias']
        environment = dict(os.environ, BALD_CACHE=str(self.dir/'f249-cache'))
        warm = self.dir/'f249-warm.wasm'
        for weak, bias in [(True,20), (False,30), (True,45)]:
            attribute = 'weak,' if weak else ''
            obj = self.obj('f249_side', '__attribute__(('+attribute+'noinline,visibility("default"))) '
                           'int hook(int x){return x+'+str(bias)+';} '
                           '__attribute__(('+attribute+'visibility("default"))) int shared_value=3; '
                           '__attribute__((visibility("hidden"))) int (*volatile fp)(int)=hook; '
                           '__attribute__((visibility("hidden"))) int *volatile gp=&shared_value; '
                           'int direct(int x){return hook(x);} int indirect(int x){return fp(x);} '
                           'int global_read(void){return *gp;} int alias(int) __attribute__((alias("direct")));', '-fPIC')
            reference = self.link([obj], *flags, linker=LLD)
            expected = json.loads(run(NODE, '-e', js, reference, host_image).stdout)
            for _ in range(2):
                result = run(BINARY, '--incremental', '--stats', *flags, obj, '-o', warm, env=environment)
                if os.environ.get('BALD_FAMILY_LOG'):
                    with open(os.environ['BALD_FAMILY_LOG'], 'a') as log:
                        log.write(result.stderr+'\n')
                self.assertEqual(json.loads(run(NODE, '-e', js, warm, host_image).stdout), expected)
            fresh = self.link([obj], *flags)
            self.assertEqual(json.loads(run(NODE, '-e', js, fresh, host_image).stdout), expected)

    def test_shared_symbolic_binding(self):
        source = '''
            int value=30; int *p=&value;
            int callback(int x){return x+1;} int (*f)(int)=callback;
            extern int external;
            int result(void){return *p+f(11)+external;}
        '''
        for lto in [[], ['-flto'], ['-flto=thin']]:
            obj=self.obj('symbolic',source,'-fPIC','-fvisibility=default',*lto)
            for inputs in [[obj],[self.partial([obj])]]:
                for linker in [BINARY,LLD]:
                    for flags,expected in [([],42),(['-Bsymbolic'],52),
                            (['--Bsymbolic','--no-export-dynamic'],52),
                            (['-Bsymbolic','--strip-all','--compress-relocations'],52)]:
                        out=self.link(inputs,'--shared',IMPORT_DYNAMIC,'--export=result','--export=__wasm_call_ctors',*flags,linker=linker)
                        if flags:
                            imports=json.loads(run(NODE,'-e',
                                'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1])))))',out).stdout)
                            got=[i['name'] for i in imports if i['module'].startswith('GOT.')]
                            self.assertIn('external',got)
                            self.assertNotIn('value',got)
                            self.assertNotIn('callback',got)
                        self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]','{value:1024}'),[expected,expected])

    def test_shared_symbolic_weak_memory64(self):
        obj=self.obj('weak_symbolic','''
            __attribute__((weak)) int value=42;
            int *p=&value; int result(void){return *p;}
        ''','-fPIC','-fvisibility=default','--target=wasm64-unknown-unknown')
        for linker in [BINARY,LLD]:
            for flags,expected in [([],10),(['-Bsymbolic'],42),(['-Bsymbolic','--no-export-dynamic'],42)]:
                out=self.link([obj],'--shared','-mwasm64','--export=result','--export=__wasm_call_ctors',*flags,linker=linker)
                names=json.loads(run(NODE,*MEMORY64_NODE_FLAGS,'-e','console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).map(e=>e.name)))',out).stdout)
                self.assertIn('value',names)
                self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]','{value:1024}',memory64=True),[expected,expected])

    def test_many_named_exports_survive_partial_links(self):
        for count in [8,9,4096]:
            obj = self.obj(f'named-exports-{count}', ''.join(
                f'__attribute__((export_name("export{i}"))) int func{i}(void){{return {i};}}'
                for i in range(count)))
            # wasm-ld (still 23) drops export_name aliases in its own partial
            # output. Both final consumers can check Bald's preserved names and bodies.
            partial = self.dir/'named-exports.o'
            run(BINARY,'-r',obj,'-o',partial)
            for consumer in [BINARY,LLD]:
                out = self.link([partial],linker=consumer)
                self.assertEqual(self.execute(out,'Object.entries(e).filter(([n,v])=>n.startsWith("export")).map(([n,v])=>[n,v()]).sort()'),
                    sorted([[f'export{i}',i] for i in range(count)]), (count,consumer))

    def test_selected_visibility_survives_partial_links(self):
        for data in [False, True]:
            definitions = []
            for i, (weak, hidden) in enumerate([(True,False),(True,True),(False,False),(False,True)]):
                attr = ('weak,' if weak else '') + f'visibility("{"hidden" if hidden else "default"}")'
                body = f'int value={11+i};' if data else f'int value(void){{return {11+i};}}'
                definitions.append(self.obj(f'visibility-{data}-{i}', f'__attribute__(({attr})) {body}'))
            declaration = 'extern int value;' if data else 'int value(void);'
            read = 'value' if data else 'value()'
            caller = self.obj(f'caller-{data}', f'{declaration} __attribute__((visibility("default"))) int caller(void){{return {read};}}')
            hidden_decl = self.obj(f'hidden-declaration-{data}',
                f'__attribute__((visibility("hidden"))) {declaration} int reference(void){{return {read};}}')
            for a,b in [(0,1),(2,1),(3,0)]:
                for a,b in [(a,b),(b,a)]:
                    winner = a if a >= 2 or b < 2 else b
                    exported = winner % 2 == 0
                    for producer in [BINARY,LLD]:
                        inputs = [caller,hidden_decl,definitions[a],definitions[b]]
                        # wasm-ld 23 writes a malformed name section when it
                        # partially links its own -r output, and then crashes
                        # reading it, so only bald produces the second stage;
                        # both linkers still consume each stage.
                        stages = 2 if producer == LLD else 3
                        for stage in range(stages):
                            for consumer in [BINARY,LLD]:
                                out = self.link(inputs,'--export-dynamic',linker=consumer)
                                self.assertEqual(self.execute(out,'[e.caller(), "value" in e]'),[11+winner,exported],
                                    (data,a,b,producer,consumer,stage))
                            if stage < stages-1:
                                partial = self.dir/f'visibility-stage-{stage}.o'
                                run(producer,'-r',*inputs,'-o',partial)
                                inputs = [partial]

    def test_shared_weak_export_liveness(self):
        obj=self.obj('weak_exports','''
            __attribute__((weak)) int value=42;
            __attribute__((weak,noinline)) int visible(void){return 0;}
            __attribute__((weak,noinline,visibility("hidden"))) int hidden(void){return 0;}
            __attribute__((weak)) int unused(void){return 1;}
            int result(void){return value+visible()+hidden();}
        ''','-fPIC','-fvisibility=default')
        for linker in [BINARY,LLD]:
            for flags in [[],['--no-gc-sections']]:
                out=self.link([obj],'--shared','-Bsymbolic','--no-export-dynamic','--export=result',
                    '--export=__wasm_call_ctors',*flags,linker=linker)
                names=json.loads(run(NODE,'-e','console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).map(e=>e.name)))',out).stdout)
                self.assertIn('value',names)
                self.assertIn('visible',names)
                self.assertNotIn('hidden',names)
                self.assertEqual('unused' in names,bool(flags))
                self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])

    def test_shared_allocation_metadata_and_addends(self):
        obj=self.obj('aligned_side', 'int values[3] __attribute__((aligned(128)))={1,2,42}; int *p=&values[2]; int result(void){return *p;}',
            '-fPIC','-fvisibility=default')
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--shared','--export=__wasm_call_ctors','--export=result',linker=linker)
            raw=out.read_bytes();pos=8
            def leb():
                nonlocal pos
                value=0;shift=0
                while True:
                    byte=raw[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
                    if byte<128:return value
            self.assertEqual(raw[pos],0);pos+=1;section_size=leb();end=pos+section_size
            size=leb();self.assertEqual(raw[pos:pos+size],b'dylink.0');pos+=size
            self.assertEqual(raw[pos],1);pos+=1;size=leb();info_end=pos+size
            memory_size=leb();alignment=leb();table_size=leb();table_alignment=leb()
            self.assertEqual(pos,info_end);self.assertLessEqual(pos,end)
            self.assertEqual(alignment,7);self.assertGreaterEqual(memory_size,16)
            self.assertEqual(table_alignment,0)
            self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])

    def test_rodata_bounds_cover_read_only_data(self):
        # As in current wasm-ld, __rodata_start and __rodata_end bound the
        # .rodata segments, constants and strings but not writable data, and
        # are both 0 without any; a shared library does not define them.
        bounds = 'extern const char __rodata_start, __rodata_end; ' \
                 'unsigned long start(void){return (unsigned long)&__rodata_start;} ' \
                 'unsigned long end(void){return (unsigned long)&__rodata_end;} '
        full = self.obj('rodata_full', bounds + 'const int table[5]={1,2,3,4,5}; int data=3; const char *s="hello";'
                        'const int *t(void){return table;} int *d(void){return &data;} const char *str(void){return s;}')
        other = self.obj('rodata_other', 'const short other[3]={7,8,9}; const short *o(void){return other;}')
        empty = self.obj('rodata_empty', bounds + 'int data=3; int *d(void){return &data;}')
        exports = ['--export=start', '--export=end', '--export=d']
        for flags in [[], ['--no-merge-data-segments'], ['--no-stack-first']]:
            for linker in [BINARY, LLD]:
                out = self.link([full, other], *exports, '--export=t', '--export=str', '--export=o', *flags, linker=linker)
                start, end, *inside, outside = self.execute(out, '[e.start(), e.end(), e.t(), e.str(), e.o(), e.d()]')
                self.assertLess(start, end, (flags, linker))
                for address in inside:
                    self.assertTrue(start <= address < end, (flags, linker, address))
                self.assertFalse(start <= outside < end, (flags, linker))
                out = self.link([empty], *exports, *flags, linker=linker)
                self.assertEqual(self.execute(out, '[e.start(), e.end()]'), [0, 0], (flags, linker))
        shared = self.obj('rodata_shared', bounds, '-fPIC')
        for linker in [BINARY, LLD]:
            p = run(linker, '--no-entry', '--shared', '--export=start', '--export=end', shared, '-o', self.dir/'rodata.wasm', ok=False)
            self.assertIn('undefined symbol: __rodata_start', p.stderr, linker)

    def test_data_layout_matches_wasm_ld(self):
        # Current wasm-ld places read-only data, data, other names, TLS and
        # BSS, each output segment where its first chunk appears in input
        # order, its chunks in input order and its start at its largest
        # alignment. Merged strings take
        # the place of the first string chunk of their segment.
        sources = {
            'a': 'extern int c_data; int *a_c=&c_data; char a_bss[3]; const char a_ro[]="hello"; int a_data=5;'
                 '_Thread_local int a_tls=7; _Thread_local int a_tbss;'
                 '__attribute__((section("items"))) int a_item=9; const char *a_str="string-a";'
                 'const char *a_dup="shared"; const char *a_item_str(void){return "item";}',
            'b': '_Alignas(16) char b_bss[5]; _Alignas(32) const char b_ro[]="w"; char b_data=1;'
                 '_Thread_local char b_tls=3; _Thread_local _Alignas(8) long long b_tbss;'
                 '__attribute__((section("items"))) int b_item=10; const char *b_str="string-b";'
                 'const char *b_dup="shared"; const char *b_more="more"; char b_late=2;',
            'c': 'int c_data=4; const int c_ro=6; char c_bss[7]; _Thread_local int c_tls=8;',
        }
        names = re.findall(r'\b([abc]_[a-z_]+)(?:\[\d*\])?(?:=|;)', ''.join(sources.values()))
        names = list(dict.fromkeys(names))
        exports = ['--export=' + name for name in names]
        for pic in [False, True]:
            flags = ['-matomics', '-mbulk-memory', *(['-fPIC'] if pic else [])]
            objects = {key: self.obj(f'layout_{key}{"_pic" if pic else ""}', source, *flags)
                       for key, source in sources.items()}
            archive = self.dir/f'layout{"_pic" if pic else ""}.a'
            archive.unlink(missing_ok=True)
            run(AR, 'rcs', archive, objects['c'])
            inputs = [objects['a'], objects['b'], archive]
            modes = [['--pie', '--shared-memory', '--max-memory=1048576', '--export=__data_end'],
                     ['--shared', '--shared-memory', '--max-memory=1048576']] if pic else \
                [['--export=__data_end'], ['--no-merge-data-segments'], ['--no-stack-first', '--global-base=4100'],
                 ['-O0'], ['--shared-memory', '--import-memory', '--max-memory=1048576'],
                 ['--shared-memory', '--max-memory=1048576', '--export=__data_end']]
            for mode in modes:
                layouts = [data_layout(self.link(inputs, *exports, *mode, linker=linker)) for linker in (BINARY, LLD)]
                self.maxDiff = None
                self.assertEqual(layouts[0], layouts[1], mode)
                self.assertLessEqual(set(names), layouts[0][0].keys(), mode)
            # Partial output orders its segments the same way.
            segments = []
            for linker in (BINARY, LLD):
                dump = run('llvm-readobj', '--symbols', self.partial(inputs[:2], linker=linker)).stdout
                segments.append(sorted((int(segment, 16), int(offset, 16), name) for name, offset, segment in re.findall(
                    r'Name: ([abc]_\w+)\n\s+Type: DATA.*?\n\s+Offset: (\w+)\n\s+Segment: (\w+)', dump, re.S)))
            self.assertEqual(segments[0], segments[1], pic)
            self.assertEqual(len(segments[0]), len([name for name in names if not name.startswith('c_')]), pic)

    def test_archive_members_load_where_wasm_ld_loads_them(self):
        # wasm-ld processes the inputs in one pass: a strong reference to a
        # name an offered archive member (or --start-lib file) provides
        # extracts it at once, and an extracted member is listed, after its
        # own extractions, before the file that needed it. -u, --export (in
        # its string set's order), wrapping and bitcode references extract
        # too. Functions and data follow that object order.
        def obj(name, source, *flags):
            return self.obj('order_' + name, source, *flags)
        def archive(name, *members):
            path = self.dir/f'order_{name}.a'
            path.unlink(missing_ok=True)
            run(AR, 'rcs', path, *members)
            return path
        a = obj('a', 'extern int c_data; int c_fn(void); int a_data=1; int a_fn(void){return c_fn()+c_data+a_data;}')
        c = obj('c', 'int d_fn(void); int c_data=4; int c_fn(void){return c_data+d_fn();}')
        d = obj('d', 'int d_data=9; int d_fn(void){return d_data;}')
        b = obj('b', 'int b_data=2; int b_fn(void){return b_data;}')
        e = obj('e', 'int e_data=5; int e_fn(void){return e_data;}')
        f = obj('f', 'int e_fn(void); int f_data=6; int f_fn(void){return e_fn()+f_data;}')
        exported = [obj(f'x{i}', f'int x{i}_data={i}; int x{i}(void){{return x{i}_data;}}') for i in range(12)]
        wrap = obj('wrap', 'int __real_c_fn(void); int __wrap_c_fn(void){return __real_c_fn()+1;}')
        bitcode = obj('bitcode', 'int c_fn(void); int bitcode_fn(void){return c_fn();}', '-flto')
        all_ = ['--no-entry', '--export-all']
        cases = [
            (all_, [a, archive('dc', d, c), b]),
            (all_, [a, archive('cd', c, d), b]),
            (all_, [archive('cd2', c, d), a, b]),
            (all_, [a, archive('c', c), b, archive('d', d)]),
            (all_ + ['--start-lib', c, d, '--end-lib'], [a, b]),
            (['--no-entry', '-u', 'f_fn', '-u', 'e_fn', '--export-all'], [a, archive('efcd', e, f, c, d)]),
            (['--no-entry', *[f'--export=x{i}' for i in range(12)]], [a, archive('x', c, d, *exported)]),
            (['--no-entry', '--export=a_fn', '--wrap=c_fn'], [a, archive('wrap', c, d, wrap)]),
        ]
        if LTO_HELPER.is_file():
            cases.append((all_ + ['--lto-adapter=' + str(LTO_HELPER)], [bitcode, archive('lto', c, d), b]))
        for flags, inputs in cases:
            results = []
            for linker in (BINARY, LLD):
                out = self.link(inputs, *[flag for flag in flags if linker == BINARY or not str(flag).startswith('--lto-adapter')], linker=linker)
                names = self.function_names(out)
                functions = [names[i] for i in sorted(names) if not names[i].startswith(('__wasm', 'undefined'))]
                results.append((functions, data_layout(out)))
            self.assertEqual(results[0], results[1], (flags, inputs))

    def test_table_slots_follow_first_reference_as_in_wasm_ld(self):
        # wasm-ld gives table slots in the order relocations first reference
        # the functions, walking each object's functions, then its data.
        a = self.obj('slots_a', 'int fb1(void); int fb2(void); int fa2(void);'
                     'int (*code_pointer(void))(void){return fb2;}'
                     'int (*table[])(void)={fb1,fa2,fb2};'
                     'int fa2(void){return 2;}')
        b = self.obj('slots_b', 'int fb1(void){return 3;} int fb2(void){return 4;}'
                     'int (*late[])(void)={fb1};')
        c = self.obj('slots_c', 'int fc(void){return 5;} int (*c_table[])(void)={fc,fc};')
        for inputs in [[a, b, c], [c, b, a]]:
            results = [(data_layout(out := self.link(inputs, '--export-all', linker=linker)),
                        self.execute(out, '[e.code_pointer(), e.__indirect_function_table.length]'))
                       for linker in (BINARY, LLD)]
            self.assertEqual(results[0], results[1], inputs)

    def test_tls_zeros_stay_in_the_tls_segment_as_in_wasm_ld(self):
        # wasm-ld leaves only BSS out of the data section: zero-initialized
        # TLS stays in the one .tdata segment that each thread copies.
        def segments(path):
            result = []
            for kind, payload in wasm_sections(path.read_bytes()):
                count, pos = read_leb(payload, 0)
                for _ in range(count if kind == 11 else 0):
                    flags, pos = read_leb(payload, pos)
                    address = None
                    if flags != 1:
                        pos = read_leb(payload, pos)[1] if flags == 2 else pos
                        address, pos = constant(payload, pos)
                    length, pos = read_leb(payload, pos)
                    result.append((flags, address, payload[pos:pos + length]))
                    pos += length
            return result
        obj = self.obj('tls_zeros', '_Thread_local int first=7; _Thread_local int zero; _Thread_local char last=3;'
                       '_Thread_local long long wide; int value=5; char zeros[3];'
                       'int get(void){return first+zero+last+wide+value+zeros[1];}', '-matomics', '-mbulk-memory')
        for flags in [[], ['--import-memory'], ['--shared-memory', '--max-memory=131072'],
                      ['--shared-memory', '--import-memory', '--max-memory=131072']]:
            outs = [self.link([obj], '--export=get', *flags, linker=linker) for linker in (BINARY, LLD)]
            self.assertEqual(segments(outs[0]), segments(outs[1]), flags)
            if '--import-memory' not in flags:
                self.assertEqual(self.execute(outs[0], 'e.get()'), 15, flags)

    def test_memory_initialization_functions_match_wasm_ld(self):
        # wasm-ld creates __wasm_init_memory, and with shared memory
        # __wasm_init_memory_flag, only when some segment needs passive
        # initialization: any data, BSS or TLS in shared memory, BSS in
        # imported memory. With __wasm_apply_global_relocs too, __wasm_start
        # calls both. --export-all exports them.
        def summary(path):
            exports, start, imported = [], None, 0
            for kind, payload in wasm_sections(path.read_bytes()):
                count, pos = read_leb(payload, 0)
                if kind == 2:
                    for _ in range(count):
                        import_kind, pos = skip_import(payload, pos)
                        imported += import_kind == 0
                elif kind == 7:
                    for _ in range(count):
                        length, pos = read_leb(payload, pos)
                        name, export = payload[pos:pos + length].decode(), payload[pos + length]
                        index, pos = read_leb(payload, pos + length + 1)
                        exports.append((name, export, index))
                elif kind == 8:
                    start = count
            # The start function, by its export name when it has one.
            names = {index: name for name, kind, index in exports if kind == 0}
            return sorted(name for name, _, _ in exports), names.get(start, start is not None)
        sources = {'none': 'int get(void){return 42;}', 'data': 'int value=41; int get(void){return ++value;}',
                   'bss': 'int zeros[4]; int get(void){return zeros[1]+42;}',
                   'tls': '_Thread_local int t=42; int get(void){return t;}',
                   'tbss': '_Thread_local int t; int get(void){return t+42;}',
                   'got': 'int value=42; int *address(void){return &value;} int get(void){return *address();}',
                   'nogot': 'extern int other; int *address(void){return &other;} int get(void){return 42;}'}
        shared = ['--shared-memory', '--max-memory=1048576']
        for key, source in sources.items():
            pic = key in ('got', 'nogot')
            obj = self.obj('init_' + key, source, '-matomics', '-mbulk-memory',
                           *(['-fPIC', '-fvisibility=default'] if pic else []))
            modes = [['--pie', '--export-all', '--export=get', *shared, *(['--allow-undefined'] if key == 'nogot' else [])]] \
                if pic else [['--export-all', *shared], ['--export-all', '--import-memory', *shared],
                             ['--export-all', '--import-memory'], ['--export=get', *shared]]
            for mode in modes:
                outs = [self.link([obj], *mode, linker=linker) for linker in (BINARY, LLD)]
                self.assertEqual(summary(outs[0]), summary(outs[1]), (key, mode))
                self.assertEqual(data_layout(outs[0])[0], data_layout(outs[1])[0], (key, mode))
                if '--shared-memory' not in mode or '--import-memory' not in mode:
                    continue
                # A second instance sharing the memory, as another thread
                # would, finds it initialized, and sets up its own TLS.
                for out in outs:
                    self.assertEqual(json.loads(run(NODE, '-e', f'''
const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
const memory=new WebAssembly.Memory({{initial:16,maximum:16,shared:true}});
const first=new WebAssembly.Instance(m,{{env:{{memory}}}}).exports;
const second=new WebAssembly.Instance(m,{{env:{{memory}}}}).exports;
second.__wasm_init_tls(900000);
console.log(JSON.stringify([first.get(),second.get()]));''', out).stdout),
                        [42, 43] if key == 'data' else [42, 42], (key, mode, out))

    def test_export_all_exports_what_wasm_ld_defines(self):
        # --export-all exports what current wasm-ld defines: __wasm_call_ctors,
        # __dso_handle, __wasm_first_page_end and an immutable __tls_base
        # everywhere; for non-PIC output also the table it defines, the stack
        # pointer and __memory_base and __table_base; a PIE exports __data_end,
        # the __rodata_* bounds and __wasm_apply_global_relocs too, a shared
        # library none of them. Every link exports the bounds of a section
        # with a C identifier name. Without the mutable-globals feature it
        # leaves out every mutable global it makes, the shared-memory
        # __tls_base among them.
        src='__attribute__((section("items"))) int item=1; int counter=3; static int helper(int x){return x*2;} int (*fptr)(int)=helper; extern int ext_data; int ext_fn(int); int get(void){return counter+fptr(counter);} int call_ext(int x){return ext_fn(x)+ext_data;}'
        plain=self.obj('export_all_plain',src)
        pic=self.obj('export_all_pic',src,'-fPIC','-fvisibility=default')
        threads=self.obj('export_all_threads',src,'-mcpu=mvp','-matomics','-mbulk-memory')
        js='console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).map(e=>e.name+":"+e.kind).sort()))'
        common=['__wasm_call_ctors:function','__dso_handle:global','__wasm_first_page_end:global','__tls_base:global',
                '__start_items:global','__stop_items:global']
        for obj,flags,present,absent in [
            (plain,[],common+['__indirect_function_table:table','__memory_base:global','__table_base:global','__stack_pointer:global','__rodata_end:global'],[]),
            (plain,['--import-table'],common+['__memory_base:global','__table_base:global'],['__indirect_function_table:table']),
            (pic,['--pie'],common+['__data_end:global','__rodata_start:global','__wasm_apply_global_relocs:function'],['__memory_base:global','__stack_pointer:global']),
            (pic,['--shared'],common,['__data_end:global','__rodata_start:global','__memory_base:global']),
            (threads,['--shared-memory'],[n for n in common if n!='__tls_base:global']+['__tls_size:global'],
             ['__tls_base:global','__stack_pointer:global']),
        ]:
            names={}
            for linker in [BINARY,LLD]:
                out=self.link([obj],'--export-all','--allow-undefined',*flags,linker=linker)
                names[linker]=json.loads(run(NODE,'-e',js,out).stdout)
            for name in present:self.assertIn(name,names[BINARY],flags)
            for name in absent:self.assertNotIn(name,names[BINARY],flags)
            self.assertEqual(names[BINARY],names[LLD],flags)

    def test_exports_follow_wasm_ld_symbol_order(self):
        # Export order also determines the indices of globals made for data
        # addresses. Check input order, optional symbols and the table.
        source = ('typedef int (*fp)(int); int inc(int x){return x+1;} '
                  'fp table[] = {inc}; int counter = 3; extern int other(int); '
                  'int run(int x){return table[0](x)+counter+other(x);}')
        js = ('console.log(JSON.stringify(WebAssembly.Module.exports('
              'new WebAssembly.Module(require("fs").readFileSync(process.argv[1])))))')
        for pic in [False, True]:
            flags = ['-fPIC', '-fvisibility=default'] if pic else []
            a = self.obj('export_order_a', source, *flags)
            b = self.obj('export_order_b', 'int other(int x){return x*2;}', *flags)
            modes = ([['--shared', '--export-all'], ['--shared', '--export=run'],
                      ['--shared', '--cooperative-threading', '--export-all']] if pic else
                     [['--export-all'], ['--export=run'], ['--export-all', '--export-table'],
                      ['--export-all', '--import-table']])
            for inputs in [[a, b], [b, a]]:
                for mode in modes:
                    exports = []
                    for linker in [BINARY, LLD]:
                        out = self.link(inputs, *mode, linker=linker)
                        exports.append(json.loads(run(NODE, '-e', js, out).stdout))
                    self.assertEqual(exports[0], exports[1], (pic, mode, inputs))

    def test_non_pic_base_globals_are_globals_wasm_ld_names(self):
        # wasm-ld 23 defines a non-PIC __memory_base and __table_base, for
        # --export-all or an export naming them, as immutable globals after
        # its stack pointer, which its name section names, holding 0 and
        # the table base.
        obj=self.obj('base_globals','int counter=3; int get(void){return counter;}')
        js=('const i=new WebAssembly.Instance(new WebAssembly.Module(require("fs").readFileSync(process.argv[1])),{});'
            'console.log(JSON.stringify(["__memory_base","__table_base"].map(n=>i.exports[n]&&i.exports[n].value)))')
        def globals(path):
            yaml=run('obj2yaml',path).stdout
            names=yaml.split('GlobalNames:')[1].split('DataSegmentNames:')[0] if 'GlobalNames:' in yaml else ''
            return re.findall(r'Name:\s+(\S+)',names)
        for flags in [['--export-all'],['--export-all','--table-base=7'],['--export=__memory_base'],
                      ['--export-if-defined=__table_base'],['--export=__table_base','--export=__memory_base']]:
            results=[]
            for linker in [BINARY,LLD]:
                out=self.link([obj],'--export=get',*flags,linker=linker)
                results.append((globals(out),run(NODE,'-e',js,out).stdout))
            self.assertEqual(results[0],results[1],flags)
            self.assertIn('__memory_base' if flags!=['--export-if-defined=__table_base'] else '__table_base',
                          results[0][0],flags)

    def test_shared_table_leaves_out_functions_the_loader_serves(self):
        # A called function whose address comes from a GOT.func import needs
        # no slot in the module's own table, nor in dylink.0's table size.
        obj=self.obj('got_func_called','int ext_fn(int); static int local_fn(int x){return x;} typedef int (*fp)(int); fp get_ext(void){return ext_fn;} fp get_local(void){return local_fn;} int call(int x){return ext_fn(x)+get_ext()(x);}',
            '-fPIC','-fvisibility=default')
        js="const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));console.log(JSON.stringify([...new Uint8Array(WebAssembly.Module.customSections(m,'dylink.0')[0])]));"
        sizes=[]
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--shared',IMPORT_DYNAMIC,linker=linker)
            raw=bytes(json.loads(run(NODE,'-e',js,out).stdout));pos=0
            def leb():
                nonlocal pos
                value=0;shift=0
                while True:
                    byte=raw[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
                    if byte<128:return value
            self.assertEqual(raw[pos],1);pos+=1;leb()
            leb();leb();sizes.append(leb())
        self.assertEqual(sizes,[1,1])

    def test_shared_table_leaves_out_exported_functions_data_points_to(self):
        # PIC data takes an exported definition's address from its GOT.func
        # import, so only the hidden function needs a table slot.
        source='int ext_fn(int x){return x+1;} static int local_fn(int x){return x;} typedef int (*fp)(int); fp table[]={ext_fn,local_fn}; int call(int i,int x){return table[i](x);}'
        for wide in [False,True]:
            obj=self.obj('got_func_data_'+str(wide),source,'-fPIC','-fvisibility=default',
                *(['--target=wasm64'] if wide else []))
            sizes=[]
            for linker in [BINARY,LLD]:
                out=self.link([obj],'--shared',*(['-mwasm64'] if wide else []),linker=linker)
                body=next(payload for kind,payload in wasm_sections(out.read_bytes())
                    if kind==0 and payload[1:9]==b'dylink.0')
                # Skip the mem-info subsection header, memory size and alignment.
                pos=read_leb(body,read_leb(body,11)[1])[1]
                sizes.append(read_leb(body,pos)[0])
            self.assertEqual(sizes,[1,1],wide)

    def test_archive_members_before_a_library_are_extracted(self):
        # As in wasm-ld, a library defines its names where it is among the
        # inputs: a reference met before it extracts an archive member that
        # comes before it too, and the member's own references extract
        # theirs; after the library, the name binds to it.
        def obj(name, source):
            return self.obj(name, source, '-fPIC', '-fvisibility=default')
        library = self.dir/'libprovides.so'
        run(LLD, '--shared', obj('provides', 'int foo(int x){return x+1;} int bar(int x){return x+5;}'), '-o', library)
        archive = self.dir/'provides.a'
        run(AR, 'rcs', archive, obj('provides_foo', 'int bar(int); int foo(int x){return bar(x)+2;}'),
            obj('provides_bar', 'int bar(int x){return x*3;}'))
        use = obj('provides_use', 'int foo(int); int run(int x){return foo(x);}')
        js = 'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))).map(i=>i.module+"."+i.name).sort()))'
        for order in [[use, archive, library], [archive, use, library], [use, library, archive],
                      [library, use, archive], [library, archive, use]]:
            results = []
            for linker in [BINARY, LLD]:
                why = self.dir/'provides.tsv'
                out = self.link(order, '--shared', '--export=run', f'--why-extract={why}', linker=linker)
                results.append((sorted(why.read_text().splitlines()), run(NODE, '-e', js, out).stdout))
            self.assertEqual(results[0], results[1], order)
            self.assertEqual(len(results[0][0]), 3 if order.index(library) == 2 else 1, order)

    def test_shared_library_lto(self):
        for mode in ['-flto','-flto=thin']:
            obj=self.obj('lto_side','int value=42; int *p=&value; int result(void){return *p;}',
                '-fPIC','-fvisibility=default',mode)
            for inputs in [[obj],[self.partial([obj])]]:
                out=self.link(inputs,'--shared','--export=__wasm_call_ctors','--export=result')
                self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])

    def test_shared_weak_imports_and_metadata(self):
        obj=self.obj('weak_side', '__attribute__((weak)) extern int missing_data; __attribute__((weak)) extern int missing_function(void); int result(void){return !&missing_data && !missing_function ? 42 : 0;}',
            '-fPIC','-fvisibility=default')
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--shared','--export=__wasm_call_ctors','--export=result',linker=linker)
            self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])
            js="const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));console.log(JSON.stringify([...new Uint8Array(WebAssembly.Module.customSections(m,'dylink.0')[0])]));"
            raw=bytes(json.loads(run(NODE,'-e',js,self.dir/'side-module.wasm').stdout))
            def leb(pos):
                value=0;shift=0
                while True:
                    byte=raw[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
                    if byte<128:return value,pos
            def string(pos):
                size,pos=leb(pos);return raw[pos:pos+size].decode(),pos+size
            flags={};pos=0
            while pos<len(raw):
                kind=raw[pos];size,start=leb(pos+1);end=start+size;pos=end
                if kind!=4:continue
                count,start=leb(start)
                for _ in range(count):
                    module,start=string(start);field,start=string(start);value,start=leb(start)
                    flags[(module,field)]=value
            self.assertEqual(flags[('env','missing_data')]&0x11,0x11)
            self.assertEqual(flags[('env','missing_function')]&0x11,0x11)

    def test_shared_weak_import_preserves_explicit_name_flags(self):
        obj = self.obj('weak_named_info',
            '__attribute__((weak,import_module("custom"),import_name("renamed"))) extern int f(void);'
            'int result(void){return f ? f() : 0;}', '-fPIC')
        results = []
        for linker in (BINARY, LLD):
            out = self.link([obj], '--shared', '--export=result', linker=linker)
            payload = next(p for k, p in wasm_sections(out.read_bytes())
                           if k == 0 and p[1:9] == b'dylink.0')
            length, pos = read_leb(payload, 0); pos += length
            imports = {}
            while pos < len(payload):
                kind = payload[pos]; size, pos = read_leb(payload, pos + 1); end = pos + size
                if kind == 4:
                    count, pos = read_leb(payload, pos)
                    for _ in range(count):
                        fields = []
                        for _ in range(2):
                            size, pos = read_leb(payload, pos)
                            fields.append(payload[pos:pos + size].decode()); pos += size
                        flags, pos = read_leb(payload, pos)
                        imports[tuple(fields)] = flags
                pos = end
            results.append(imports)
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], {('custom', 'renamed'): 0x51})

    def test_shared_strong_reference_drops_weak_import_info(self):
        # As in wasm-ld, a strong reference in any input makes a missing
        # symbol strong, so dylink.0 marks no import of it weak, whichever
        # input's reference comes first.
        weak=self.obj('weak_info_weak','__attribute__((weak)) extern int f(void); __attribute__((weak)) extern int d;'
            'int w(void){return (f?f():0)+(&d?d:0);}','-fPIC')
        strong=self.obj('weak_info_strong','extern int f(void); extern int d; int s(void){return f()+d;}','-fPIC')
        def weak_imports(path):
            for kind, payload in wasm_sections(path.read_bytes()):
                if kind != 0:
                    continue
                size, pos = read_leb(payload, 0)
                if payload[pos:pos+size] != b'dylink.0':
                    continue
                pos += size; names = set()
                while pos < len(payload):
                    sub = payload[pos]; size, pos = read_leb(payload, pos+1); end = pos+size
                    if sub == 4:
                        count, pos = read_leb(payload, pos)
                        for _ in range(count):
                            fields = []
                            for _ in range(2):
                                length, pos = read_leb(payload, pos)
                                fields.append(payload[pos:pos+length].decode()); pos += length
                            flags, pos = read_leb(payload, pos)
                            if flags & 1: names.add(tuple(fields))
                    pos = end
                return names
        for inputs in ([weak, strong], [strong, weak], [weak]):
            results = {linker: weak_imports(self.link(inputs, '--shared', IMPORT_DYNAMIC, '--export=w', '--export=s', linker=linker))
                       for linker in (BINARY, LLD)}
            self.assertEqual(results[BINARY], results[LLD], inputs)
            self.assertEqual(bool(results[BINARY]), len(inputs) == 1, inputs)

    def test_shared_library_memory64(self):
        obj=self.obj('wide_side', 'extern int external; static int value=32; int *p=&value; int result(void){return *p+external;}',
            '--target=wasm64','-fPIC','-fvisibility=default')
        for linker in [BINARY,LLD]:
            out=self.link([obj],'-mwasm64','--shared',IMPORT_DYNAMIC,'--export=__wasm_call_ctors','--export=result',linker=linker)
            self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]',memory64=True),[42,42])

    def test_pic_links_report_undefined_symbols(self):
        # wasm-ld reports undefined symbols in --shared and --pie links
        # under the usual policies; only import-dynamic asks the loader.
        both=self.obj('pic_undefined','extern int callback(int); extern int external; int result(void){return callback(16)+external;}','-fPIC')
        function=self.obj('pic_undefined_function','extern int callback(int); int result(void){return callback(21);}','-fPIC')
        data=self.obj('pic_undefined_data','extern int external; int result(void){return external;}','-fPIC')
        weak=self.obj('pic_undefined_weak','extern int callback(int) __attribute__((weak)); extern int external __attribute__((weak));'
            'int result(void){return (callback?callback(16):0)+(&external?external:0);}','-fPIC')
        listed=self.dir/'pic-undefined.txt';listed.write_text('callback\nexternal\n')
        for mode in ['--shared','--pie']:
            for linker in [BINARY,LLD]:
                strict=True
                for obj,flags,success,warning in [
                    (function,[],False,False),
                    (data,[],False,False),
                    (both,['--unresolved-symbols=report-all'],False,False),
                    (both,['--error-unresolved-symbols'],False,False),
                    (data,['--import-undefined'],False,False),
                    (function,['--import-undefined'],True,False),
                    (weak,[],True,False),
                    (both,[IMPORT_DYNAMIC],True,False),
                    (both,['--allow-undefined'],True,False),
                    (both,['--unresolved-symbols=ignore-all'],True,False),
                    (both,['--allow-undefined-file='+str(listed)],True,False),
                    (both,['--warn-unresolved-symbols'],True,True),
                    (data,['--warn-unresolved-symbols','--import-undefined'],True,True),
                    (function,['--warn-unresolved-symbols','--import-undefined'],True,False),
                    (both,['--warn-unresolved-symbols',IMPORT_DYNAMIC],True,False),
                ]:
                    out=self.dir/'pic-undefined.wasm';out.write_bytes(b'previous')
                    result=run(linker,'--no-entry',mode,'--export=result',*flags,obj,'-o',out,ok=False)
                    case=(mode,linker,obj.name,flags,result.stderr)
                    self.assertEqual(result.returncode==0,success or not strict,case)
                    self.assertEqual('undefined symbol:' in result.stderr,strict and (warning or not success),case)
                    if not success and strict:
                        self.assertEqual(out.read_bytes(),b'previous',case)
                    if linker==BINARY:
                        self.assertEqual(IMPORT_DYNAMIC in result.stderr,not success,case)
                for obj,flags,expected in [(both,[IMPORT_DYNAMIC],42),(weak,[],42),(function,['--import-undefined'],42)]:
                    out=self.link([obj],mode,*(['--import-memory'] if mode=='--pie' else []),'--export=result','--export=__wasm_call_ctors',*flags,linker=linker)
                    self.assertEqual(self.shared_execute(out,"[a.result(),b.result()]"),[expected,expected],(mode,linker,obj.name,flags))

    def test_shared_rejects_non_pic_and_preserves_output(self):
        obj=self.obj('nonpic','int value=42; int result(void){return value;}')
        out=self.dir/'shared.wasm';out.write_bytes(b'previous')
        result=run(BINARY,'--shared','--export=__wasm_call_ctors','--export=result',obj,'-o',out,ok=False)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('-fPIC',result.stderr)
        self.assertEqual(out.read_bytes(),b'previous')

    def test_shared_memory_layout_options_match_wasm_ld(self):
        # wasm-ld applies memory limits and the initial heap to the memory a
        # shared library imports and accepts the stack and table options the
        # loader makes moot, but neither PIC mode can export the table.
        obj = self.obj('shared_layout', 'int value = 42; int get(void) { return value; }', '-fPIC')
        for flags in [[], ['--max-memory=131072'], ['--initial-memory=131072'],
                      ['--initial-memory=131072', '--max-memory=196608'], ['-z', 'stack-size=131072'],
                      ['--stack-first'], ['--initial-heap=131072'],
                      ['--initial-heap=131072', '--max-memory=196608'], ['--growable-table']]:
            limits = [memory_limits(self.link([obj], '--shared', '--export=get', *flags, linker=linker), True)
                      for linker in (BINARY, LLD)]
            self.assertEqual(limits[0], limits[1], flags)
            if flags[:1] == ['--initial-heap=131072']:
                # The heap follows the data's page.
                self.assertEqual(limits[0][1], 3, flags)
        for mode in ['--shared', '--pie']:
            for linker in (BINARY, LLD):
                p = run(linker, mode, '--no-entry', '--export-table', obj, '-o', self.dir/'table.wasm', ok=False)
                self.assertIn('-shared/-pie is incompatible with --export-table', p.stderr, (mode, linker))

    def test_shared_memory_default_maximum_matches_wasm_ld(self):
        # Without --max-memory, wasm-ld fixes a non-PIC module's shared
        # memory at its initial size and lets PIC output grow to the limit.
        obj = self.obj('shared_max', 'int value = 42; int get(void) { return value; }',
                       '-matomics', '-mbulk-memory')
        pic = self.obj('shared_max_pic', 'int value = 42; int get(void) { return value; }',
                       '-matomics', '-mbulk-memory', '-fPIC')
        for source, flags, imported in [
            (obj, [], False), (obj, ['--import-memory'], True), (obj, ['--initial-memory=262144'], False),
            (pic, ['--pie', '--no-entry'], False), (pic, ['--shared'], True),
        ]:
            limits = [memory_limits(self.link([source], '--shared-memory', '--export=get', *flags,
                                              linker=linker), imported)
                      for linker in (BINARY, LLD)]
            self.assertEqual(limits[0], limits[1], flags)
            if source == obj:
                self.assertEqual(limits[0][1], limits[0][2], flags)

    def dependency_names(self, path, subsection=2):
        raw=path.read_bytes();pos=9
        def leb():
            nonlocal pos
            value=0;shift=0
            while True:
                byte=raw[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
                if byte<128:return value
        def string():
            nonlocal pos
            size=leb();value=raw[pos:pos+size].decode();pos+=size;return value
        size=leb();end=pos+size
        self.assertEqual(string(),'dylink.0')
        while pos<end:
            kind=raw[pos];pos+=1;size=leb();next_pos=pos+size
            if kind==subsection:return [string() for _ in range(leb())]
            pos=next_pos
        return []

    def make_dso(self, source, linker=LLD, name='libprovider.so', *flags):
        obj=self.obj(name.replace('.','_'),source,'-fPIC','-fvisibility=default',*flags)
        linked=self.link([obj],'--shared','--export=__wasm_call_ctors',linker=linker)
        out=self.dir/name;out.write_bytes(linked.read_bytes());return out

    def test_shared_library_inputs_and_search(self):
        provider=self.make_dso('int callback(int x){return x*2;}')
        source=self.obj('dependent','extern int callback(int); int result(void){return callback(21);}', '-fPIC')
        for inputs in [[source,provider],[source,provider,provider],[source,'-L'+str(self.dir),'-lprovider'],[source,'-L'+str(self.dir),'-l:libprovider.so']]:
            out=self.link(inputs,'--shared','--export=result')
            self.assertEqual(self.dependency_names(out),['libprovider.so'])
            self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])

    def test_runtime_search_path_metadata(self):
        obj=self.obj('paths','int result(void){return 42;}','-fPIC')
        for mode in ['--shared','--pie']:
            for inputs in [[obj],[self.partial([obj])]]:
                out=self.link(inputs,mode,'--rpath=$ORIGIN/../lib','-rpath','/one:/two',
                    '--rpath=','--rpath=lib space/λ','--rpath=$ORIGIN/../lib','--strip-all')
                self.assertEqual(self.dependency_names(out,5),
                    ['$ORIGIN/../lib','/one:/two','','lib space/λ','$ORIGIN/../lib'])
                self.assertEqual(self.dependency_names(out),[])
        out=self.link([obj],'--pie')
        self.assertEqual(self.dependency_names(out,5),[])
        p=run(BINARY,'--rpath',ok=False)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('missing value',p.stderr)

    def test_static_dynamic_library_selection(self):
        provider=self.make_dso('int callback(int x){return x*2;}')
        source=self.obj('selection','extern int callback(int); int result(void){return callback(21);}', '-fPIC')
        fallback=self.obj('selection_fallback','int callback(int x){return 42;}', '-fPIC')
        archive=self.dir/'libprovider.a';run(AR,'rcs',archive,fallback)
        for linker in [BINARY,LLD]:
            for mode in ['--shared','--pie']:
                for flags,needed in [(['-Bstatic','-lprovider'],[]),
                    (['-Bstatic','-Bdynamic','-lprovider'],['libprovider.so']),
                    (['-Bdynamic','-lprovider','-Bstatic'],['libprovider.so']),
                    (['-Bstatic','-l:libprovider.so'],None),
                    (['-static',str(provider)],None),
                    (['-Bstatic','-Bdynamic',str(provider)],['libprovider.so']),
                    (['-Bdynamic','-l:libprovider.a'],[])]:
                    if needed is None:
                        # Like ELF linkers, wasm-ld rejects a shared object
                        # named in a static link mode.
                        out=self.dir/'static.wasm';out.write_bytes(b'previous')
                        p=run(linker,'--no-entry',mode,'--export=result','-L'+str(self.dir),*flags,source,
                              '-o',out,ok=False)
                        self.assertNotEqual(p.returncode,0)
                        self.assertIn('attempted static link of dynamic object',p.stderr)
                        self.assertIn('libprovider.so',p.stderr)
                        self.assertEqual(out.read_bytes(),b'previous')
                        continue
                    out=self.link([source],mode,'--export=result','--export=__wasm_call_ctors',
                        '-L'+str(self.dir),*flags,linker=linker)
                    needed=needed if needed is not None else ['libprovider.so']
                    self.assertEqual(self.dependency_names(out),needed)
                    self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])
        archive.unlink()
        p=run(BINARY,'--shared','-L'+str(self.dir),'-Bstatic','-lprovider',source,ok=False)
        self.assertNotEqual(p.returncode,0)
        self.assertIn('cannot find library provider',p.stderr)

    def test_shared_provider_prevents_archive_extraction(self):
        provider=self.make_dso('int callback(int x){return x*2;}')
        source=self.obj('dependent','extern int callback(int); int result(void){return callback(21);}', '-fPIC')
        fallback=self.obj('fallback','int callback(int x){return 99;}', '-fPIC')
        archive=self.dir/'fallback.a';run(AR,'rcs',archive,fallback)
        out=self.link([source,provider,archive],'--shared','--export=result')
        self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[42,42])
        out=self.link([source,provider,fallback],'--shared','--export=result')
        self.assertEqual(self.shared_execute(out,'[a.result(),b.result()]'),[99,99])

    def test_shared_signature_check_override(self):
        provider=self.make_dso('int callback(int x){return x;}')
        obj=self.obj('sigcheck','extern int callback(void); int result(void){return callback();}','-fPIC')
        for linker in [BINARY,LLD]:
            out=self.link([obj,provider],'--shared','--export=result','--no-shlib-sigcheck',linker=linker)
            self.assertEqual(self.execute(out,'e.result()', '{env:{callback:()=>42,memory:new WebAssembly.Memory({initial:4}),__memory_base:0,__table_base:0,__stack_pointer:new WebAssembly.Global({value:"i32",mutable:true},200000),__indirect_function_table:new WebAssembly.Table({initial:16,element:"anyfunc"})}}'),42)

    def test_shared_interface_mismatches_preserve_output(self):
        provider=self.make_dso('int callback(int x){return x;} int data=42;')
        out=self.dir/'kept.wasm';out.write_bytes(b'previous')
        for declaration,expression in [('extern int callback(void);','callback()'),('extern int data(void);','data()')]:
            obj=self.obj('bad_interface',declaration+'int result(void){return '+expression+';}','-fPIC')
            p=run(BINARY,'--shared','--export=result',obj,provider,'-o',out,ok=False)
            self.assertNotEqual(p.returncode,0);self.assertIn('symbol type mismatch',p.stderr)
            self.assertEqual(out.read_bytes(),b'previous')
        obj=self.obj('wide_interface','int result(void){return 42;}','--target=wasm64','-fPIC')
        p=run(BINARY,'-mwasm64','--shared','--export=result',obj,provider,'-o',out,ok=False)
        self.assertNotEqual(p.returncode,0);self.assertIn('memory width mismatch',p.stderr)
        self.assertEqual(out.read_bytes(),b'previous')

    def test_malformed_shared_metadata_and_unsupported_modes(self):
        provider=self.make_dso('int callback(int x){return x;}')
        obj=self.obj('dependent','extern int callback(int); int result(void){return callback(42);}','-fPIC')
        # Non-PIC links are static unless -Bdynamic says otherwise, as in wasm-ld 20+.
        for flags,error in [([],'attempted static link of dynamic object'),(['-r'],'attempted static link of dynamic object'),
                            (['-r','-Bdynamic'],'attempted static link of dynamic object')]:
            p=run(BINARY,'--no-entry',*flags,obj,provider,'-o',self.dir/'bad.wasm',ok=False)
            self.assertNotEqual(p.returncode,0);self.assertIn(error,p.stderr)
        for linker in (BINARY, LLD):
            run(linker,'--no-entry','-Bdynamic',obj,provider,'-o',self.dir/'dynamic.wasm')
        data=provider.read_bytes();bad=self.dir/'malformed.so'
        for length in [10,20,len(data)-1]:
            bad.write_bytes(data[:length]);p=run(BINARY,'--shared',obj,bad,'-o',self.dir/'bad.wasm',ok=False)
            self.assertNotEqual(p.returncode,0);self.assertNotIn('panicked',p.stderr)

    def test_shared_memory_initializes_once(self):
        obj = self.obj('shared', '''
            volatile int initialized = 42, zero;
            int get(void) { return initialized + zero; }
            void set(int x) { initialized = x; zero = 3; }
        ''', '-matomics', '-mbulk-memory')
        for extra in [[], ['--strip-all', '--compress-relocations']]:
            self.compare([obj], ['--shared-memory', '--import-memory', '--export=get',
                '--export=set', '--initial-memory=131072', '--max-memory=262144', *extra],
                '''(() => {
                    const first = e.get(); e.set(96);
                    const other = new WebAssembly.Instance(m, {env: {memory}}).exports;
                    return [first, other.get(), e.get(), memory.buffer instanceof SharedArrayBuffer];
                })()''', [42, 99, 99, True],
                '{env: {memory: globalThis.memory = new WebAssembly.Memory({initial:2, maximum:4, shared:true})}}')

    def test_shared_tls_allocations_and_template_reuse(self):
        obj = self.obj('tls', '''
            _Thread_local volatile int value = 42;
            _Thread_local volatile int zero __attribute__((aligned(64)));
            int get(void) { return value + zero; }
            void set(int n) { value = n; zero = 1; }
            int *address(void) { return (int *)&zero; }
            extern void __wasm_init_tls(void *);
            void reset(void *p) { __wasm_init_tls(p); }
        ''', '-matomics', '-mbulk-memory')
        self.compare([obj], ['--shared-memory', '--import-memory', '--export=get',
            '--export=set', '--export=address', '--export=reset', '--export=__wasm_init_tls',
            '--export=__tls_base', '--export=__tls_size', '--export=__tls_align',
            '--initial-memory=262144', '--max-memory=524288'], '''(() => {
                const first = e.get(); e.set(9);
                const other = new WebAssembly.Instance(m, {env: {memory}}).exports;
                new Uint8Array(memory.buffer, 131072, 1024).fill(255);
                other.reset(131072);
                const fresh = other.get(); other.set(19);
                e.__wasm_init_tls(196608);
                const freshAgain = e.get(); e.set(29);
                const isolated = [e.get(), other.get()];
                other.reset(131072);
                return [first, fresh, freshAgain, ...isolated, other.get(),
                    e.__tls_base.value, other.__tls_base.value, e.__tls_align.value,
                    e.__tls_size.value > 0, e.address() % 64, other.address() % 64];
            })()''', [42, 42, 42, 30, 20, 42, 196608, 131072, 64, True, 0, 0],
            '{env: {memory: globalThis.memory = new WebAssembly.Memory({initial:4, maximum:8, shared:true})}}')

    def test_element_segment_object_forms(self):
        obj=self.obj('element_forms','int twice(int x){return x*2;} int (*pointer)(int)=twice; int result(void){return pointer(21);}', '-mreference-types')
        original=obj.read_bytes()
        p=8
        while p<len(original):
            start=p;kind=original[p];p+=1;size,p=read_leb(original,p);end=p+size
            if kind==9:break
            p=end
        else:raise AssertionError('missing element section')
        count,q=read_leb(original,p);self.assertEqual(count,1)
        mode,q=read_leb(original,q);self.assertEqual(mode,0)
        self.assertEqual(original[q],0x41);q+=1
        offset,q=read_leb(original,q);self.assertEqual(original[q],0x0b);q+=1
        count,q=read_leb(original,q);functions=[]
        for _ in range(count):
            index,q=read_leb(original,q);functions.append(index)
        for flags in range(8):
            body=uleb(1)+uleb(flags)
            if flags in [2,6]:body+=uleb(0)
            if flags&1==0:body+=b'\x41'+uleb(offset)+b'\x0b'
            if flags&3:body+=bytes([0x70 if flags&4 else 0])
            header=body
            body+=uleb(len(functions))
            for index in functions:body+=(b'\xd2'+uleb(index)+b'\x0b') if flags&4 else uleb(index)
            altered=self.dir/('elements'+str(flags)+'.o')
            altered.write_bytes(original[:start]+b'\x09'+uleb(len(body))+body+original[end:])
            for inputs in [[altered],[self.partial([altered])]]:
                self.compare(inputs,['--export=result'],'e.result()',42)
            if flags in [0,2,3]:
                # Even discarded pointer metadata must check its final index.
                bad=header+uleb(2)+uleb(functions[0])+uleb(0xffffffff)
                altered.write_bytes(original[:start]+b'\x09'+uleb(len(bad))+bad+original[end:])
                output=self.dir/'bad-elements.wasm'
                output.write_bytes(b'previous output')
                result=run(BINARY,'--no-entry','--export=result',altered,'-o',output,ok=False)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('invalid element function index',result.stderr)
                self.assertEqual(output.read_bytes(),b'previous output')

    def test_multiple_tables_and_partial_indices(self):
        source=self.dir/'tables.s'
        # LLVM 22's assembler sets the imported-table maximum flag but omits
        # its value. Keep this indexing fixture valid across compiler versions;
        # the local table below still exercises bounded growth.
        source.write_text('''
.tabletype imported, externref
.globl local_table
local_table:
.tabletype local_table, externref, 1, 4
.globl write_local
write_local:
.functype write_local (externref) -> ()
i32.const 0
local.get 0
table.set local_table
end_function
.globl read_local
read_local:
.functype read_local () -> (externref)
i32.const 0
table.get local_table
end_function
.globl read_imported
read_imported:
.functype read_imported () -> (externref)
i32.const 1
table.get imported
end_function
''')
        table=source.with_suffix('.o')
        run(CLANG,'--target=wasm32','-mreference-types','-c',source,'-o',table)
        caller=self.obj('table_caller','int plus(int x){return x+1;} int (*volatile p)(int)=plus; int indirect(void){return p(41);}','-mreference-types')
        imports='{env:{imported:(()=>{const t=new WebAssembly.Table({initial:2,maximum:8,element:"externref"});t.set(1,"import");return t})()}}'
        expression='[e.indirect(),(e.write_local("local"),e.read_local()),e.read_imported(),e.local_table.length,e.local_table.grow(1),e.local_table.length]'
        for producer in [BINARY,LLD]:
            partial=self.dir/'tables-partial.o'
            run(producer,'-r',table,caller,'-o',partial)
            for consumer in [BINARY,LLD]:
                for inputs in [[table,caller],[partial]]:
                    out=self.link(inputs,'--allow-undefined','--export-dynamic','--export=indirect','--export-table',linker=consumer)
                    self.assertEqual(self.execute(out,expression,imports),[42,'local','import',1,1,2])

    def test_multiple_table_import_types(self):
        source=self.dir/'table_imports.s'
        source.write_text('''
.tabletype t1, funcref
.import_name t1, t
.globl t1
.tabletype t2, funcref
.import_name t2, t
.globl t2
.tabletype t3, externref
.import_name t3, t
.globl t3
.globl get
get:
.functype get () -> ()
i32.const 0
table.get t1
drop
i32.const 0
table.get t2
drop
i32.const 0
table.get t3
drop
end_function
''')
        obj=source.with_suffix('.o')
        run(CLANG,'--target=wasm32','-mreference-types','-c',source,'-o',obj)
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--allow-undefined','--export=get',linker=linker)
            # Differently typed imports with the same field remain separate.
            result=run(NODE,'-e','const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));console.log(WebAssembly.Module.imports(m).filter(i=>i.kind==="table").length)',out)
            self.assertEqual(result.stdout.strip(),'2')

    def test_module_global_data_names_and_demangling(self):
        obj=self.obj('names_cpp','int storage=42; int foo(int x){volatile int a[2]={x,storage}; return a[0]+a[1];}','--driver-mode=g++')
        expression='''(()=>{
            const b=new Uint8Array(WebAssembly.Module.customSections(m,'name')[0]);let p=0;
            const u=()=>{let n=0,s=0,v;do{v=b[p++];n|=(v&127)<<s;s+=7}while(v&128);return n};
            const str=()=>{const n=u(),v=new TextDecoder().decode(b.slice(p,p+n));p+=n;return v};
            const names={};while(p<b.length){const kind=u(),size=u(),end=p+size;
              if(kind===0)names[kind]=str();else{const n=u();names[kind]=[];for(let i=0;i<n;i++){u();names[kind].push(str())}}
              p=end;
            }
            return [e._Z3fooi(0),names[0],names[1].includes(EXPECTED),names[7].includes('__stack_pointer'),names[9].some(n=>n.startsWith('.data'))];
        })()'''
        for linker in [BINARY,LLD]:
            for inputs in [[obj],[self.partial([obj])]]:
                for flags,expected in [([], 'foo(int)'),(['--no-demangle'],'_Z3fooi')]:
                    out=self.link(inputs,'--export=_Z3fooi','--soname=example-module',*flags,linker=linker)
                    self.assertEqual(self.execute(out,expression.replace('EXPECTED',json.dumps('foo(int)' if inputs != [obj] else expected))),[42,'example-module',True,True,True],(linker,inputs,flags))
            for strip, count in [('--strip-debug',1),('--strip-all',0)]:
                out=self.link([obj],'--export=_Z3fooi',strip,linker=linker)
                self.assertEqual(self.execute(out,"WebAssembly.Module.customSections(m,'name').length"),count)

    def function_names(self, path):
        """Return the function subsection of the module's name section."""
        for kind, payload in wasm_sections(path.read_bytes()):
            length, pos = read_leb(payload, 0)
            if kind != 0 or payload[pos:pos + length] != b'name':
                continue
            pos += length
            while pos < len(payload):
                subsection = payload[pos]
                size, pos = read_leb(payload, pos + 1)
                end = pos + size
                if subsection == 1:
                    names = {}
                    count, pos = read_leb(payload, pos)
                    for _ in range(count):
                        index, pos = read_leb(payload, pos)
                        length, pos = read_leb(payload, pos)
                        names[index] = payload[pos:pos + length].decode()
                        pos += length
                    return names
                pos = end
        return {}

    def test_display_names_demangle_only_mangled_symbols(self):
        # Like wasm-ld, only `_Z` names are demangled: `f` and `St` are also
        # Itanium type codes, not `float` and `std`. An imported function is
        # named after its symbol rather than its import name, and the `main`
        # that takes arguments is shown as `main` even with --no-demangle.
        obj = self.obj('display_names', '''
__attribute__((import_module("m"), import_name("realname"))) int alias(int);
__attribute__((noinline)) int i(int x) { return x + 1; }
__attribute__((noinline)) int f(int x) { return x * 3; }
__attribute__((noinline)) int Pc(int x) { return x * 5; }
__attribute__((noinline)) int St(int x) { return x * 7; }
int main(int argc, char **argv) { return i(argc) + f(2) + Pc(3) + St(4) + alias(argc); }''')
        expected = {'alias', 'i', 'f', 'Pc', 'St', 'main'}
        for flags in ([], ['--no-demangle']):
            names = {}
            for linker in (BINARY, LLD):
                map_file = self.dir / 'display-names.map'
                out = self.link([obj], '--export=__main_argc_argv', f'--Map={map_file}',
                                *flags, linker=linker)
                names[linker] = self.function_names(out)
                self.assertEqual(set(names[linker].values()), expected, (linker, flags))
                text = map_file.read_text()
                # The input-body row keeps its object symbol spelling; the
                # following display row and the name section show `main`.
                bodies = set(re.findall(r':\((\w+)\)$', text, re.M))
                self.assertEqual(bodies, expected - {'alias', 'main'} | {'__main_argc_argv'})
                symbols = set(re.findall(r'^\s+-\s+[0-9a-f]+\s+[0-9a-f]+\s{12,}(\w+)$',
                                         text, re.M))
                self.assertEqual(symbols, expected - {'alias'}, (linker, flags))
            self.assertEqual(names[BINARY], names[LLD], flags)

    def test_llvm_cpp_display_names_and_undefined_diagnostics(self):
        symbols = ['_ZN3BoxIS_IiEE1fEv', '_ZTH1x', '_ZTW1x', '_ZZ1fvENKUlvE_clEv',
                   '_ZZ1fvENKUlvE0_clEv', '_ZZ1fvEUt_', '_ZTT1D', '_ZTC1D0_1B',
                   '_ZTv0_n12_N1D1fEv', '_ZThn8_N1D1fEv', '_Z1fv.cold', '_Z1fDv4_i']
        declarations = ''.join(f'void f{i}(void) __asm__("{symbol}");' for i, symbol in enumerate(symbols))
        definitions = self.obj('llvm_names', declarations + ''.join(
            f'void f{i}(void){{}}' for i in range(len(symbols))))
        undefined = self.obj('llvm_missing', declarations + 'void result(void){' + ''.join(
            f'f{i}();' for i in range(len(symbols))) + '}')
        for flags in [[], ['--no-demangle']]:
            names = []
            errors = []
            for linker in [LLD, BINARY]:
                out = self.link([definitions], '--no-gc-sections', *flags, linker=linker)
                names.append(sorted(n for n in self.function_names(out).values() if n != '__wasm_call_ctors'))
                result = run(linker, '--no-entry', '--export=result', *flags, undefined,
                             '-o', self.dir/'llvm_missing.wasm', ok=False)
                self.assertNotEqual(result.returncode, 0)
                errors.append(sorted(line.split('undefined symbol: ', 1)[1]
                                     for line in result.stderr.splitlines() if 'undefined symbol: ' in line))
            self.assertEqual(names[0], names[1], flags)
            self.assertEqual(errors[0], errors[1], flags)
            self.assertEqual(len(names[1]), len(symbols))
            self.assertEqual(len(errors[1]), len(symbols))

    def test_undefined_display_names_and_wrapped_imports(self):
        obj = self.obj('undefined_names', 'int missing(void) __asm__("_Z7missingv"); '
                       'int result(void){return missing();}')
        wrapped = self.obj('undefined_wrapped', 'int __real_ext(void); '
                           'int ext(void); int result(void){return __real_ext()+ext();} '
                           'int __wrap_ext(void){return 1;}')
        for obj, extra, name in [(obj, [], 'missing()'), (wrapped, ['--wrap=ext'], 'ext')]:
            for flags in [[], ['--no-demangle'], ['--warn-unresolved-symbols']]:
                expected_name = '_Z7missingv' if '--no-demangle' in flags and not extra else name
                for linker in [BINARY, LLD]:
                    result = run(linker, '--no-entry', '--export=result', *extra, *flags,
                                 obj, '-o', self.dir/'undefined.wasm', ok=False)
                    self.assertIn('undefined symbol: '+expected_name, result.stderr, (linker, flags))
            names = []
            for linker in [BINARY, LLD]:
                out = self.link([obj], '--export=result', '--allow-undefined', *extra, linker=linker)
                names.append(self.function_names(out))
            self.assertEqual(names[0], names[1])

    def test_exception_reference_function_type(self):
        def section(kind,body):return bytes([kind,len(body)])+body
        def string(s):return bytes([len(s)])+s.encode()
        sym=bytes([1,0,4,0])+string('identity')
        obj=self.dir/'exnref.o'
        obj.write_bytes(b'\0asm\1\0\0\0'+section(1,bytes([1,0x60,1,0x69,1,0x69]))+
            section(3,bytes([1,0]))+section(10,bytes([1,4,0,0x20,0,0x0b]))+
            section(0,string('linking')+bytes([2,8,len(sym)])+sym))
        # Bald's mandatory wasmparser output validation checks both final links
        # of this exnref fixture, which older engines cannot run.
        for inputs in [[obj],[self.partial([obj])]]:
            out=self.link(inputs,'--export=identity')
            self.assertIn(bytes([0x60,1,0x69,1,0x69]),out.read_bytes())

    def test_dynamic_local_tls(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            target=['--target=wasm64'] if wide else []
            obj=self.obj('dynamic_tls','''
                _Thread_local volatile int value=42;
                _Thread_local volatile int zero __attribute__((aligned(64)));
                __attribute__((visibility("hidden"))) volatile int normal=7;
                __attribute__((visibility("hidden"))) volatile int *volatile pointer=&normal;
                _Thread_local volatile int *tls_pointer=&normal;
                int through_tls(void){return *tls_pointer;}
                int get(void){return value+zero;}
                void set(int n){value=n;zero=1;}
                int ordinary(void){return *pointer;}
                void mutate(void){normal=19;}
            ''','-g','-fPIC','-fvisibility=default','-matomics','-mbulk-memory',*target)
            expression='''(()=>{
                const first=e.get();e.set(9);e.mutate();
                const other=new WebAssembly.Instance(m,imports(4096)).exports;
                other.__wasm_apply_data_relocs();other.__wasm_init_tls(ptr(131072));
                const fresh=other.get();other.set(19);
                const separate=new WebAssembly.Instance(m,imports(8192)).exports;
                separate.__wasm_apply_data_relocs();
                separate.__wasm_init_tls(ptr(200704));
                e.__wasm_init_tls(ptr(196608));
                return [first,fresh,e.get(),other.get(),separate.get(),
                    e.ordinary(),other.ordinary(),separate.ordinary(),
                    e.through_tls(),other.through_tls(),separate.through_tls(),
                    Number(e.__tls_base.value),Number(other.__tls_base.value),
                    Number(e.__tls_align.value),e.__tls_size.value>0,
                    new DataView(memory.buffer).getInt32(196608+Number(e.value.value),true),Number(e.zero.value)%64];
            })()'''
            imports='''(()=>{
                globalThis.ptr=n=>WIDE?BigInt(n):n;
                globalThis.memory=new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
                  0,97,115,109,1,0,0,0,5,4,1,LIMITS,4,8,7,10,1,6,109,101,109,111,114,121,2,0
                ]))).exports.memory;
                globalThis.table=new WebAssembly.Table({initial:128,element:'anyfunc'});
                globalThis.imports=base=>({env:{memory,__indirect_function_table:table,
                  __memory_base:ptr(base),__table_base:ptr(1),__table_base32:1,
                  __stack_pointer:new WebAssembly.Global({value:WIDE?'i64':'i32',mutable:true},ptr(250000))}});
                return imports(4096);
            })()'''.replace('WIDE',str(wide).lower()).replace('LIMITS','7' if wide else '3')
            # The loader applies data fixups before allowing application calls.
            expression='(e.__wasm_apply_data_relocs(),'+expression+')'
            for linker in [BINARY,LLD]:
                for objects in [[obj],[self.partial([obj])]]:
                    for extra in [[],['--strip-all','--compress-relocations']]:
                        out=self.link(objects,'--shared','--shared-memory','--max-memory=524288','--export=__wasm_init_tls',
                            '--export=__tls_base','--export=__tls_size','--export=__tls_align',
                            *(['-mwasm64'] if wide else []),*extra,linker=linker)
                        self.assertEqual(self.execute(out,expression,imports),[42,42,42,20,42,19,19,7,19,19,7,196608,131072,64,True,42,0],(wide,linker,extra))
                        if not extra:
                            for name, offset in [('value', 0), ('zero', 64)]:
                                dump = run('llvm-dwarfdump', '--name='+name, out).stdout
                                self.assertIn('DW_OP_addr 0x'+format(offset, 'x')+',', dump, (wide, linker, name))
                                self.assertIn('DW_OP_WASM_location', dump)


    def test_shared_memory_concurrent_workers(self):
        obj = self.obj('workers', '''
            int counter = 7;
            int increment(void) { return __atomic_add_fetch(&counter, 1, __ATOMIC_SEQ_CST); }
            int get(void) { return __atomic_load_n(&counter, __ATOMIC_SEQ_CST); }
        ''', '-matomics', '-mbulk-memory')
        for linker in (BINARY, LLD):
            out = self.link([obj], '--shared-memory', '--import-memory', '--export=increment',
                '--export=get', '--initial-memory=131072', '--max-memory=262144', linker=linker)
            js = r'''
                const {Worker} = require('worker_threads');
                const module = new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
                const memory = new WebAssembly.Memory({initial:2, maximum:4, shared:true});
                const gate = new SharedArrayBuffer(4);
                const timeout = setTimeout(() => { console.error('worker timeout'); process.exit(1); }, 30000);
                const workers = Array.from({length:4}, () => new Worker(`
                    const {workerData:d,parentPort:p} = require('worker_threads');
                    const gate = new Int32Array(d.gate);
                    p.postMessage('ready'); Atomics.wait(gate, 0, 0);
                    const e = new WebAssembly.Instance(d.module, {env:{memory:d.memory}}).exports;
                    for (let i=0;i<1000;i++) e.increment();
                    p.postMessage('done');
                `, {eval:true,workerData:{module,memory,gate}}));
                let ready=0, done=0;
                for (const w of workers) {
                    w.on('error', error => { console.error(error); process.exit(1); });
                    w.on('message', message => {
                        if (message === 'ready' && ++ready === workers.length) {
                            Atomics.store(new Int32Array(gate),0,1); Atomics.notify(new Int32Array(gate),0);
                        }
                        if (message === 'done' && ++done === workers.length) {
                            const e = new WebAssembly.Instance(module,{env:{memory}}).exports;
                            console.log(e.get()); clearTimeout(timeout);
                        }
                    });
                }
            '''
            self.assertEqual(run(NODE, '-e', js, out).stdout.strip(), '4007', linker)

    def test_shared_memory_empty_tls_and_feature_errors(self):
        plain = self.obj('plain', 'int get(void) { return 42; }')
        out = self.dir / 'preserved.wasm'
        out.write_bytes(b'previous output')
        p = run(BINARY, '--no-entry', '--shared-memory', '--export=get', plain, '-o', out, ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('--shared-memory', p.stderr)
        self.assertEqual(out.read_bytes(), b'previous output')
        obj = self.obj('empty_tls', '_Thread_local int unused = 42; int get(void) { return 42; }',
            '-matomics', '-mbulk-memory')
        self.compare([obj], ['--shared-memory', '--initial-memory=131072', '--max-memory=131072', '--export=get',
            '--export=__wasm_init_tls', '--export=__tls_size', '--export=__tls_align'],
            '[e.get(), e.__wasm_init_tls(80000) === undefined, e.__tls_size.value, e.__tls_align.value, '
            'e.memory.buffer instanceof SharedArrayBuffer]', [42, True, 0, 0, True])
        out = self.link([obj], '--shared-memory', '--no-growable-memory', '--export=get')
        self.assertEqual(self.execute(out, '(() => { try { e.memory.grow(1); return false; } catch (_) { return true; } })()'), True)

    def test_mutable_global_imports_and_exports_need_the_feature(self):
        # As in wasm-ld, without mutable-globals no mutable global may be
        # imported or exported; --extra-features or --no-check-features allow it.
        source = self.dir/'mutable_import.s'
        source.write_text('.globaltype foo, i32\n.globl get\nget:\n  .functype get () -> (i32)\n'
                          '  global.get foo\n  end_function\n.import_module foo, env\n.import_name foo, foo\n')
        imported = source.with_suffix('.o')
        run(CLANG, '--target=wasm32', '-c', source, '-o', imported)
        exported = self.obj('mutable_export', 'void g(int *); int f(void) { int x[4]; g(x); return x[0]; }', '-mcpu=mvp')
        for obj, flags, message in [
                (imported, ['--export=get'], 'mutable global imported'),
                (exported, ['--export=f', '--export=__stack_pointer', '--allow-undefined'], 'mutable global exported')]:
            for linker in (BINARY, LLD):
                p = run(linker, '--no-entry', *flags, obj, '-o', self.dir/'mutable.wasm', ok=False)
                self.assertNotEqual(p.returncode, 0, linker)
                self.assertIn(message + " but 'mutable-globals' feature not present in inputs", p.stderr)
                for allow in ['--extra-features=mutable-globals', '--no-check-features']:
                    self.link([obj], *flags, allow, linker=linker)

    def test_shared_memory_assembly_feature_policy(self):
        source = self.dir/'helper.s'
        source.write_text("""
.globl helper
helper:
  .functype helper () -> (i32)
  i32.const 42
  end_function
""")
        helper = source.with_suffix('.o')
        run(CLANG, '--target=wasm32', '-c', source, '-o', helper)
        caller = self.obj('caller', 'extern int helper(void); int get(void) { return helper(); }',
            '-matomics', '-mbulk-memory')
        self.compare([caller, helper], ['--shared-memory', '--export=get'], 'e.get()', 42)
        # A disallowed shared-mem policy must still reject the combined link.
        source.write_text(source.read_text() + """
.section .custom_section.target_features,"",@
.int8 1
.int8 45
.int8 10
.ascii "shared-mem"
""")
        run(CLANG, '--target=wasm32', '-c', source, '-o', helper)
        for linker in [BINARY, LLD]:
            p = run(linker, '--no-entry', '--shared-memory', '--export=get', caller, helper,
                '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('disallowed', p.stderr)

    def test_shared_memory_tls_lto(self):
        for mode in ['-flto', '-flto=thin']:
            obj = self.obj('tls_lto', '_Thread_local volatile int x = 42; int get(void) { return x; }',
                '-matomics', '-mbulk-memory', mode)
            self.compare([obj], ['--shared-memory', '--export=get', '--export=__wasm_init_tls'],
                '[e.get(), (e.__wasm_init_tls(80000), e.get())]', [42, 42])


    def partial(self, objects, *flags, linker=BINARY):
        index = getattr(self, '_partial_index', 0)
        self._partial_index = index + 1
        out = self.dir/f'partial{index}.o'
        run(linker, '-r', *flags, *objects, '-o', out)
        return out

    def test_partial_places_data_segments_like_wasm_ld(self):
        # wasm-ld -r still lays out its data segments in memory: the segment
        # offsets, the addresses that code, data and DWARF hold, and so the
        # data symbol addresses that llvm-dwarfdump and llvm-nm show, all
        # agree. Relinking either output with either linker gives the same
        # program.
        a = self.obj('place_a', 'const char *msg = "hi"; int pad[5] = {1}; int counter = 7;'
            'int *where = &pad[3]; int get(void){ return counter + pad[0] + msg[1] + (where - pad); }', '-g')
        b = self.obj('place_b', 'int other[3] = {4, 5, 6}; int zeros[8];'
            'int get(void); int result(void){ return get() * 100 + other[2] + zeros[7]; }', '-g')
        def placement(path):
            yaml = run('obj2yaml', path).stdout
            data = yaml[yaml.index('Type:            DATA'):yaml.index('Name:            linking')]
            locations = re.findall(r'DW_AT_location\s*\((DW_OP_addr 0x[0-9a-f]+)\)',
                run('llvm-dwarfdump', '--debug-info', path).stdout)
            return re.findall(r'Value:\s+(\d+)', data), re.findall(r'Body:\s+(\w+)', yaml), locations
        partials = {linker: self.partial([a, b], linker=linker) for linker in (BINARY, LLD)}
        expected = placement(partials[LLD])
        self.assertEqual(len(set(expected[0])), len(expected[0]))
        self.assertEqual(placement(partials[BINARY]), expected)
        for partial in partials.values():
            for linker in (BINARY, LLD):
                out = self.link([partial], '--export=result', linker=linker)
                self.assertEqual(self.execute(out, 'e.result()'), 11606, (partial, linker))

    def test_partial_concatenates_debug_sections(self):
        # Like wasm-ld -r, one output section per custom-section name, with
        # section-relative offsets rebased into it.
        a = self.obj('dwarf_a', 'int helper(int x){ int y = x + 1; return y; }', '-g')
        b = self.obj('dwarf_b', 'int helper(int); int result(void){ return helper(41); }', '-g')
        for linker in [BINARY, LLD]:
            partial = self.partial([a, b], linker=linker)
            names = [payload[read_leb(payload, 0)[1]:sum(read_leb(payload, 0))].decode()
                     for kind, payload in wasm_sections(partial.read_bytes()) if kind == 0]
            self.assertEqual(names.count('.debug_info'), 1, (linker, names))
            self.assertEqual(names.count('reloc..debug_info'), 1, (linker, names))
            self.assertIn('No errors.', run('llvm-dwarfdump', '--verify', partial, ok=False).stdout, linker)
            units = run('llvm-dwarfdump', '--debug-info', partial).stdout
            self.assertEqual(units.count('DW_TAG_compile_unit'), 2, linker)
            self.assertIn('"result"', units)
            final = self.link([partial], '--export=result', linker=linker)
            self.assertEqual(self.execute(final, 'e.result()'), 42)
            self.assertIn('No errors.', run('llvm-dwarfdump', '--verify', final, ok=False).stdout, linker)

    def test_partial_link_chains_and_late_resolution(self):
        caller = self.obj('caller', 'extern int helper(int); extern int data; int result(void) { return helper(data); }', '-g')
        helper = self.obj('helper', 'int helper(int n) { return n*2; }', '-g')
        data = self.obj('data', 'int data = 21;', '-g')
        for first in [BINARY, LLD]:
            one = self.partial([caller], linker=first)
            missing = run(BINARY, '--no-entry', '--export=result', one, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('undefined symbol', missing.stderr)
            for second in [BINARY, LLD]:
                two = self.partial([one, helper], linker=second)
                self.compare([two, data], ['--export=result'], 'e.result()', 42)

    def test_partial_comdat_constructors_and_function_pointers(self):
        objects = []
        for name, source in [('a', 'extern "C" int a(){return twice(10);}'),
                             ('b', 'extern "C" int b(){return twice(11);}'),
                             ('c', 'extern "C" int c(){return twice(21);}')]:
            path = self.dir/(name+'.cc')
            path.write_text('template<class T> __attribute__((noinline)) T twice(T x){return x*2;} '+source)
            obj = path.with_suffix('.o')
            run(CLANG, '--target=wasm32', '-O1', '-g', '-c', path, '-o', obj)
            objects.append(obj)
        entry = self.obj('entry', '''
            extern int a(void), b(void), c(void);
            int (*volatile ptr)(void) = a;
            volatile int initialized;
            __attribute__((constructor)) void init(void) { initialized=ptr()+b(); }
            int result(void) { return initialized+c(); }
        ''', '-g')
        for producer in [BINARY, LLD]:
            combined = self.partial([objects[0], objects[1], entry], linker=producer)
            self.compare([combined, objects[2]], ['--export=result'], 'e.result()', 84)

    def test_partial_pic_weak_and_strong_override(self):
        weak = self.obj('weak', '__attribute__((weak)) int helper(void) { return 1; }')
        caller = self.obj('caller', '''
            extern int helper(void); extern int data;
            extern int absent(void) __attribute__((weak));
            int result(void) { return absent ? 0 : helper()+data; }
        ''', '-fPIC')
        strong = self.obj('strong', 'int helper(void) { return 21; } int data=21;')
        for producer in [BINARY, LLD]:
            combined = self.partial([caller, weak], linker=producer)
            self.compare([combined, strong], ['--export=result'], 'e.result()', 42)

    def test_partial_archive_selection_and_forced_symbol(self):
        caller = self.obj('caller', 'extern int helper(void); int result(void){return helper();}')
        helper = self.obj('helper', 'int helper(void){return 42;}')
        unused = self.obj('unused', 'int force_me(void){return 9;} int should_stay_lazy(void){return 3;}')
        archive = self.dir/'library.a'
        run(AR, 'rcs', archive, helper, unused)
        combined = self.partial([caller, archive])
        # Adding a definition of the unused member's symbol must not conflict.
        duplicate = self.obj('duplicate', 'int should_stay_lazy(void){return 4;}')
        self.compare([combined, duplicate], ['--export=result'], 'e.result()', 42)
        for linker in (BINARY, LLD):
            rejected = run(linker, '-r', '-u', 'force_me', caller, archive, '-o', self.dir/'invalid.o', ok=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn('--undefined may not be used together', rejected.stderr)
        forced = self.partial([caller, '--whole-archive', archive, '--no-whole-archive'], '--export=force_me')
        self.compare([forced], ['--export=result', '--export=force_me'], '[e.result(),e.force_me()]', [42,9])

    def test_partial_full_thin_lto(self):
        for mode in ['-flto', '-flto=thin']:
            caller = self.obj('caller', 'extern int helper(int); int result(void){return helper(21);}', mode)
            helper = self.obj('helper', 'int helper(int n){return n*2;}', mode)
            combined = self.partial([caller, helper])
            self.compare([combined], ['--export=result'], 'e.result()', 42)

    def test_partial_memory64_and_shared_tls(self):
        for target in ['wasm32', 'wasm64']:
            self.node_flags = MEMORY64_NODE_FLAGS if target == 'wasm64' else []
            obj = self.obj('tls', '''
                _Thread_local volatile long value = 42;
                _Thread_local volatile long zero;
                long result(void){return value+zero;}
                void set(long n){value=n;zero=1;}
                extern void __wasm_init_tls(void *);
                void reset(void *p){__wasm_init_tls(p);}
            ''', '--target='+target, '-matomics', '-mbulk-memory')
            for producer in [BINARY, LLD]:
                combined = self.partial([obj], '-m', target, linker=producer)
                self.compare([combined], ['-m', target, '--shared-memory', '--max-memory=262144',
                    '--export=result', '--export=set', '--export=reset'],
                    'Number((e.set(9'+('n' if target == 'wasm64' else '')+'),e.reset(80000'+('n' if target == 'wasm64' else '')+'),e.result()))', 42)

    def test_partial_export_names_and_strip_debug(self):
        obj = self.obj('alias', '__attribute__((export_name("answer"))) int implementation(void){return 42;}', '-g')
        for flags in [[], ['--strip-debug'], ['--strip-all']]:
            combined = self.partial([obj], *flags)
            self.compare([combined], [], 'e.answer()', 42)

    def test_partial_rejects_final_layout_options(self):
        obj = self.obj('a', 'int result(void){return 42;}')
        out = self.dir/'preserved.o'
        out.write_bytes(b'previous output')
        for option in ['--gc-sections', '--shared-memory', '--global-base=1024', '--export-table', '--growable-table']:
            result = run(BINARY, '-r', option, obj, '-o', out, ok=False)
            self.assertNotEqual(result.returncode, 0)
            # The diagnostics are wasm-ld's (see
            # test_relocatable_option_diagnostics_match_wasm_ld).
            self.assertTrue(re.search(r'^\S+( error\[[a-z-]+\])?: (-r|--relocatable) ', result.stderr), result.stderr)
            self.assertEqual(out.read_bytes(), b'previous output')

    def test_partial_ignores_final_memory_layout_options(self):
        lld_help=run(LLD,'--help').stdout
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            obj=self.obj('partial_layout','int data=42; int result(void){return data;}',
                *(['--target=wasm64'] if wide else []))
            options=['--import-table','--import-memory','--initial-memory=131072',
                         '--max-memory=262144','--stack-first','--initial-heap=65536',
                         '--page-size=1','--table-base=5','--no-growable-memory','--global-base=0']
            for flags in [[flag] for flag in options]+[['--page-size=1','--import-memory']]:
                with self.subTest(wide=wide,flags=flags):
                    for linker in [BINARY,LLD]:
                        if linker != BINARY and any(flag.split('=')[0] not in lld_help for flag in flags):continue
                        partial=self.partial([obj],*flags,*(['-mwasm64'] if wide else []),linker=linker)
                        for consumer in [BINARY,LLD]:
                            out=self.link([partial],'--export=result',*(['-mwasm64'] if wide else []),linker=consumer)
                            self.assertEqual(self.execute(out,'e.result()'),42)

    def test_partial_retained_data_segment(self):
        def section(kind, payload):
            assert len(payload) < 128
            return bytes([kind, len(payload)]) + payload
        obj = self.dir/'retained.o'
        output = b'\0asm\1\0\0\0'
        output += section(2, bytes([1, 3])+b'env'+bytes([15])+b'__linear_memory'+bytes([2, 0, 0]))
        output += section(11, bytes([1, 0, 0x41, 0, 0x0b, 4, 0x78, 0x56, 0x34, 0x12]))
        # Linking v2: no symbols; one aligned data segment with RETAIN (bit 2).
        output += section(0, bytes([7])+b'linking'+bytes([2, 8, 1, 0, 5, 5, 1, 1])+b'x'+bytes([2, 4]))
        obj.write_bytes(output)
        for inputs in [[obj], [self.partial([obj])]]:
            out = self.link(inputs, '--gc-sections', '--no-stack-first', '--global-base=1024')
            self.assertEqual(self.execute(out, 'new DataView(e.memory.buffer).getUint32(1024,true)'), 0x12345678)

    def test_imported_memory_bss_fill(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            for bulk in [False,True]:
                obj=self.obj('imported_bss','int zeros[16384]; int data=42; int result(void){return data+zeros[0]+zeros[16383];}',
                    *(['--target=wasm64'] if wide else []),'-mbulk-memory' if bulk else '-mno-bulk-memory')
                for linker in [BINARY,LLD]:
                    out=self.link([obj],'--export=result','--import-memory',*(['-mwasm64'] if wide else []),linker=linker)
                    imports='(()=>{const memory=new WebAssembly.Memory({initial:'+(MEMORY64_INITIAL+','+MEMORY64_DESCRIPTOR if wide else '4')+'});new Uint8Array(memory.buffer).fill(0x55);return {env:{memory}}})()'
                    self.assertEqual(self.execute(out,'e.result()',imports),42)
                    if bulk:self.assertLess(out.stat().st_size,2000)
                    else:self.assertGreater(out.stat().st_size,65536)

    def test_cross_object_calls_data_and_bss(self):
        a = self.obj('a', 'extern int value; extern int twice(int); int zero; int result(void) { zero = twice(value); return zero; }')
        b = self.obj('b', 'int value = 21; int twice(int x) { return x * 2; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_function_pointer_type_and_table_relocations(self):
        a = self.obj('a', 'extern int twice(int); int (*ptr)(int) = twice; int result(int x) { return ptr(x); }')
        b = self.obj('b', 'int twice(int x) { return x*2; }')
        self.compare([a, b], ['--export=result'], 'e.result(21)', 42)

    def test_repeated_indirect_type_relocations_drop_dead_signatures(self):
        source = ('int inc(int x){return x+1;} '
                  'long long wide(long long x,long long y){return x+y+2;} '
                  'double unused(double x){return x+3;} '
                  'int (*volatile p)(int)=inc; '
                  'long long (*volatile q)(long long,long long)=wide; '
                  'double (*volatile r)(double)=unused; volatile int flag; ')
        for i in range(64):
            call = 'r(1)' if i >= 32 else ('q(1,2)' if i % 2 else 'p(0)')
            guard = ('if(flag) return (int)((float (*)(float,float))p)(1,2);'
                     if i < 32 else '')
            source += (f'__attribute__((noinline)) int fn{i}(void){{' + guard + 'return '
                       + '+'.join([f'(int){call}'] * 8) + f'+{i};}}')
        source += 'int result(void){return ' + '+'.join(f'fn{i}()' for i in range(32)) + ';}'
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            producers = [(CLANG, differential_linkers(wide))]
            if wide and CLANG_MAJOR < 19:
                # Keep the legacy fixture for Bald and add a modern one for
                # both linkers: LLD cannot link old table32 indices as table64.
                producers.append((clang_for(19, 'wasm64 indirect-call fixtures'), [BINARY, LLD]))
            for compiler, linkers in producers:
                obj = self.obj('dense-type-owners', source, *(['--target=wasm64'] if wide else []),
                               compiler=compiler)
                relocs = run('llvm-readobj', '--relocations', obj).stdout
                self.assertGreaterEqual(relocs.count('R_WASM_TYPE_INDEX_LEB'), 544)
                flags = ['-mwasm64'] if wide else []
                partial = self.partial([obj], *flags)
                for inputs in [[obj], [partial]]:
                    for compression in [[], ['--strip-all', '--compress-relocations']]:
                        for linker in linkers:
                            out = self.link(inputs, *flags, *compression, '--export=result', linker=linker)
                            self.assertEqual(self.execute(out, 'e.result()'), 1264)
                            types = next(payload for kind, payload in wasm_sections(out.read_bytes()) if kind == 1)
                            self.assertEqual(read_leb(types, 0)[0], 4)

    def test_stack_and_data_pointer_addend(self):
        a = self.obj('a', 'extern int sum(int*); int result(void) { int x[3] = {10,20,12}; return sum(x); }')
        b = self.obj('b', 'int sum(int *x) { return x[0]+x[1]+x[2]; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_link_map_offsets_and_partial_output(self):
        obj=self.obj('map_input','int storage=42; int result(void){return storage;} int dead(void){return 99;}', '-g')
        for linker in [BINARY,LLD]:
            for partial in [False,True]:
                for compressed in ([False] if partial else [False,True]):
                    out=self.dir/'map_output.wasm';path=self.dir/'link.map'
                    flags=['-r'] if partial else ['--no-entry','--export=result']
                    if compressed:flags+=['--strip-all','--compress-relocations']
                    run(linker,*flags,'--Map='+str(path),obj,'-o',out)
                    text=path.read_text()
                    result=run(linker,*flags,'--print-map',obj,'-o',out)
                    self.assertEqual(result.stdout,text)
                    self.assertIn('CODE',text)
                    self.assertIn('map_input',text)
                    line=next(line for line in text.splitlines() if line.rstrip().endswith((' storage','(storage)')))
                    address,offset,size=[int(v,16) for v in line.split()[:3]]
                    self.assertEqual(size,4)
                    if linker==BINARY:
                        self.assertEqual(out.read_bytes()[offset:offset+size],bytes([42,0,0,0]))
                    if not partial:
                        self.assertGreaterEqual(address,1024)
                        self.assertEqual(self.execute(out,'e.result()'),42)

    def test_trace_extraction_and_gc_reports(self):
        entry=self.obj('report_entry','extern int middle(void); int result(void){return middle();} int dead(void){return 99;} int dead_data=1;')
        middle=self.obj('report_middle','extern int last(void); int middle(void){return last();}')
        last=self.obj('report_last','int last(void){return 42;}')
        unused=self.obj('report_unused','int unused(void){return 4;}')
        archive=self.dir/'reports.a';run(AR,'rcs',archive,middle,last,unused)
        for linker in [BINARY,LLD]:
            why=self.dir/'why.tsv';out=self.dir/'reports.wasm'
            result=run(linker,'--no-entry','--export=result','--trace','--trace-symbol=middle',
                '--print-gc-sections','--why-extract='+str(why),entry,archive,'-o',out)
            report=result.stdout+result.stderr
            self.assertIn(str(entry),report)
            self.assertIn('definition of middle',report)
            self.assertIn('reference to middle',report)
            self.assertIn('removing unused section',report)
            self.assertIn('dead',report)
            rows=[line.split('\t') for line in why.read_text().splitlines()]
            self.assertEqual(rows[0],['reference','extracted','symbol'])
            self.assertEqual([row[2] for row in rows[1:]],['middle','last'])
            self.assertEqual(self.execute(out,'e.result()'),42)
            # `-` names standard output, not a file.
            result=run(linker,'--no-entry','--export=result','--why-extract=-','--Map=-',entry,archive,'-o',out,cwd=self.dir)
            self.assertIn('reference\textracted\tsymbol\n',result.stdout,linker)
            self.assertIn('Addr      Off     Size Out     In      Symbol',result.stdout,linker)
            self.assertFalse((self.dir/'-').exists(),linker)
        # Collected globals are reported too, by their symbol names.
        source=self.dir/'report_globals.s'
        source.write_text('.globaltype used_global, i32\n.globl used_global\nused_global:\n'
                          '.globaltype unused_global, i32\n.globl unused_global\nunused_global:\n'
                          '.globl get\nget:\n  .functype get () -> (i32)\n  global.get used_global\n  end_function\n')
        globals=source.with_suffix('.o')
        run(CLANG,'--target=wasm32','-c',source,'-o',globals)
        for linker in [BINARY,LLD]:
            report=run(linker,'--no-entry','--export=get','--print-gc-sections',globals,'-o',self.dir/'globals.wasm').stdout
            self.assertIn(f'removing unused section {globals}:(unused_global)',report,linker)
            self.assertNotIn('(used_global)',report,linker)

    def test_archive_root_reports_and_lazy_traces_match_wasm_ld(self):
        root = self.obj('report_root', 'int e0(void); __attribute__((weak)) int e4(void); '
                        'int result(void){return e0()+(e4?e4():0);}')
        members = [self.obj(f'report_e{i}', f'int e{i}(void){{return {i};}}') for i in range(6)]
        for thin in [False, True]:
            archive = self.dir/('report_thin.a' if thin else 'report_normal.a')
            run(AR, 'rcsT' if thin else 'rcs', archive, *members)
            for flags in [['-u', 'e4', '-u', 'e2', '--export=e3', '--export=e1'],
                          ['--export=e4', '--export=e2', '--export=e1', '--export=e3']]:
                expected = None
                for linker in [LLD, BINARY]:
                    why = self.dir/'root-reports.tsv'
                    result = run(linker, '--no-entry', '--export=result', '--trace',
                                 '--trace-symbol=e5', '--trace-symbol=e2', *flags,
                                 '--why-extract='+str(why), root, archive,
                                 '-o', self.dir/'reports.wasm')
                    actual = (result.stdout, why.read_text())
                    if expected is None: expected = actual
                    self.assertEqual(actual, expected, (linker, thin, flags))
                    self.assertIn('lazy definition of e5', actual[0])
                    self.assertIn('<internal>' if '-u' in flags else '--export', actual[1])

    def test_trace_replay_with_incremental_archive_cache(self):
        root = self.obj('trace_cached_root', 'int middle(void); int result(void){return middle();}')
        member = self.obj('trace_cached_member', 'int middle(void){return 42;}')
        unused = self.obj('trace_cached_unused', 'int unused(void){return 17;}')
        archive = self.dir/'trace-cache.a'
        run(AR, 'rcs', archive, member, unused)
        output = self.dir/'trace-cache.wasm'
        flags = ['--no-entry', '--export=result', '--trace',
                 '--trace-symbol=middle', '--trace-symbol=unused']
        environment = {**os.environ, 'BALD_CACHE': str(self.dir/'trace-state')}
        for inputs in [[archive, root], [root, archive]]:
            reference = run(LLD, *flags, *inputs, '-o', output).stdout
            for _ in range(2):
                result = run(BINARY, *flags, '--incremental', *inputs,
                             '-o', output, env=environment)
                self.assertEqual(result.stdout, reference)
                self.assertEqual(self.execute(output, 'e.result()'), 42)

    def test_trace_symbols_in_an_unextracted_archive(self):
        member = self.obj('never_extracted', 'int unused(void){return 1;}')
        archive = self.dir/'unused.a'
        run(AR, 'rcs', archive, member)
        expected = None
        for linker in [LLD, BINARY]:
            result = run(linker, '--no-entry', '--trace-symbol=unused', archive,
                         '-o', self.dir/'unused.wasm')
            if expected is None: expected = result.stdout
            self.assertEqual(result.stdout, expected)
            self.assertIn('lazy definition of unused', result.stdout)

    def test_why_extract_matches_wasm_ld_on_a_long_chain(self):
        # Each member of a long chain is extracted for its predecessor's
        # reference, and one more for a reference the replay of wasm-ld's
        # load order finds before a later weak definition. The report names
        # the first input referring to each extracted name, byte for byte as
        # wasm-ld does. (With the archive first, wasm-ld lists a nested
        # extraction before the one that caused it; see PARITY.md.)
        chain=self.obj('why_chain','int fAAAAAA(int); int fBBBBBB(int x){return x<=0?1:fAAAAAA(x-1)+1;}').read_bytes()
        leaf=self.obj('why_leaf','int fBBBBBB(int x){return x;}').read_bytes()
        members=[]
        for i in range(400):
            member=self.dir/f'why_m{i}.o'
            body=leaf if i==399 else chain.replace(b'fAAAAAA',b'f%06d'%(i+1))
            member.write_bytes(body.replace(b'fBBBBBB',b'f%06d'%i))
            members.append(member)
        main=self.obj('why_main','int f000000(int); int late(void); int run(int x){return f000000(x)+late();}')
        late=self.obj('why_late','int late(void){return 7;}')
        weak=self.obj('why_weak','__attribute__((weak)) int late(void){return 8;}')
        archive=self.dir/'why_chain.a'
        run(AR,'rcs',archive,*members,late)
        reports=[]
        for linker in [BINARY,LLD]:
            why=self.dir/'why_chain.tsv'
            run(linker,'--no-entry','--export=run',f'--why-extract={why}',main,archive,weak,'-o',self.dir/'why.wasm')
            reports.append(why.read_text())
        self.assertEqual(reports[0],reports[1])
        self.assertEqual(len(reports[0].splitlines()),402)

    def test_why_extract_names_bitcode_referrers_and_roots(self):
        # As wasm-ld does, a bitcode file that refers to a member is named
        # like an object, and a member no input refers to is named after the
        # option that asked for it: -u, then --export(-if-defined), then
        # --entry.
        solo=self.obj('why_solo','int solo(void){return 9;}')
        main=self.obj('why_root','int main(void){return 0;}')
        archive=self.dir/'why_solo.a'
        run(AR,'rcs',archive,solo)
        cases=[(['--export=solo'],'--export'),(['--export-if-defined=solo'],'--export'),
               (['--entry=solo'],'--entry'),(['-u','solo'],'<internal>'),
               (['--entry=solo','--export=solo'],'--export'),
               (['--entry=solo','--export=solo','-u','solo'],'<internal>')]
        for flags,reference in cases:
            for linker in [BINARY,LLD]:
                why=self.dir/'why_root.tsv'
                run(linker,'--no-entry',*flags,f'--why-extract={why}',main,archive,'-o',self.dir/'why.wasm')
                self.assertEqual(why.read_text().splitlines()[1:],[f'{reference}\t{archive}(why_solo.o)\tsolo'],(linker,flags))
        if not LTO_HELPER.is_file():self.skipTest('requires LLVM resolution worker')
        caller=self.obj('why_caller','int foo(void); int run(void){return foo();}','-flto')
        foo=self.obj('why_foo','int bar(void); int foo(void){return bar()+1;}','-flto')
        bar=self.obj('why_bar','int bar(void){return 2;}')
        archive=self.dir/'why_bitcode.a'
        run(AR,'rcs',archive,foo,bar)
        reports=[]
        for linker in [BINARY,LLD]:
            why=self.dir/'why_bitcode.tsv'
            run(linker,'--no-entry','--export=run',f'--why-extract={why}',caller,archive,'-o',self.dir/'why.wasm')
            reports.append(why.read_text())
        self.assertEqual(reports[0],reports[1])
        self.assertIn(f'{caller}\t{archive}(why_foo.o)\tfoo',reports[0])
        self.assertIn(f'{archive}(why_foo.o)\t{archive}(why_bar.o)\tbar',reports[0])

    def test_weak_native_definition_wins_over_mismatched_bitcode(self):
        # wasm-ld 23 keeps a bitcode weak definition met first and then
        # writes an invalid module when a native weak definition of the same
        # function has another signature. Bald keeps the native definition in
        # either order and traps the bitcode module's mismatched call.
        if not LTO_HELPER.is_file():self.skipTest('requires LLVM resolution worker')
        bitcode=self.obj('weak_sig_bitcode','__attribute__((weak)) int f(int x){return x+1;} int narrow(void){return f(1);}','-flto')
        native=self.obj('weak_sig_native','__attribute__((weak)) long long f(long long x,int y){return x+y+100;} int wide(void){return (int)f(1,2);}')
        expression='[(()=>{try{return e.narrow()}catch(_){return "trap"}})(),e.wide()]'
        for order in [[bitcode,native],[native,bitcode]]:
            out=self.link(order,'--export=narrow','--export=wide')
            self.assertEqual(self.execute(out,expression),['trap',103],order)

    def test_archive_member_names_match_wasm_ld(self):
        # As in wasm-ld, reports and errors name an archive member
        # `archive(member)`: by its stored name for a thin archive, and with
        # no offset for members that share a name.
        for d in ['one','two','sub/deep']: (self.dir/d).mkdir(parents=True)
        self.obj('entry','extern int used(void); extern int first(void); int result(void){return used()+first();}')
        self.obj('one/md','int first(void){return 1;} int first_dead(void){return 2;}')
        self.obj('two/md','int second_dead(void){return 3;} int missing(void); int calls_missing(void){return missing();}')
        self.obj('sub/deep/t','int used(void){return 41;} int thin_dead(void){return 5;}')
        run(AR,'rcs',self.dir/'libdup.a',self.dir/'one/md.o')
        run(AR,'qS',self.dir/'libdup.a',self.dir/'two/md.o')
        run(AR,'s',self.dir/'libdup.a')
        subprocess.run([AR,'rcsT','libt.a','deep/t.o'],cwd=self.dir/'sub',check=True)
        def link(linker,*flags):
            return run(linker,'--no-entry','--export=result',*flags,'entry.o','libdup.a','sub/libt.a','-o','out.wasm',ok=False,cwd=self.dir)
        def members(text):
            return sorted({line for line in text.splitlines() if '.a(' in line and '<internal>' not in line})
        reports={}
        for linker in [BINARY,LLD]:
            result=link(linker,'--print-gc-sections','--trace','--why-extract=why.tsv','--Map=out.map')
            self.assertEqual(result.returncode,0,result.stderr)
            names=re.findall(r'\S+\.a\([^)]*\)',(self.dir/'out.map').read_text())
            reports[linker]=(members(result.stdout),members((self.dir/'why.tsv').read_text()),sorted(set(names)))
            error=link(linker,'--whole-archive','--export=calls_missing')
            self.assertNotEqual(error.returncode,0)
            self.assertIn('libdup.a(md.o)',error.stderr,linker)
            self.assertNotIn('(at ',error.stderr,linker)
        self.assertEqual(reports[BINARY],reports[LLD])
        self.assertIn('removing unused section libdup.a(md.o):(first_dead)',reports[LLD][0])
        self.assertIn('removing unused section sub/libt.a(deep/t.o):(thin_dead)',reports[LLD][0])

    def test_trace_names_bitcode_inputs_like_wasm_ld(self):
        # As in wasm-ld, --trace and --trace-symbol report a bitcode file when
        # it joins the link, loose, extracted from an archive or from
        # --start-lib, and --trace leaves out the objects LTO compiles.
        if not LTO_HELPER.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full','thin']:
            self.obj('entry','extern int middle(void); extern int native(void); int result(void){return middle()+native();}','-flto='+mode)
            self.obj('native','extern int last(void); int native(void){return last();}')
            self.obj('middle','int middle(void){return 1;}','-flto='+mode)
            self.obj('last','int last(void){return 41;}','-flto='+mode)
            (self.dir/'libbc.a').unlink(missing_ok=True)
            run(AR,'rcs',self.dir/'libbc.a',self.dir/'middle.o')
            reports={}
            for linker in [BINARY,LLD]:
                result=run(linker,'--no-entry','--export=result','--trace','--trace-symbol=middle','--trace-symbol=last',
                           'entry.o','native.o','libbc.a','--start-lib','last.o','--end-lib','-o','out.wasm',cwd=self.dir)
                # LTO objects carry their own names (wasm-ld: out.wasm.lto.o).
                reports[linker]=[line for line in result.stdout.splitlines()
                                 if not line.startswith('<LTO object ') and '.lto.' not in line]
                self.assertEqual(self.execute(self.dir/'out.wasm','e.result()'),42)
            self.assertEqual(reports[BINARY],reports[LLD],mode)
            self.assertIn('libbc.a(middle.o)',reports[LLD])
            self.assertIn('libbc.a(middle.o): definition of middle',reports[LLD])

    def test_print_gc_sections_lists_collected_synthetics(self):
        # As in wasm-ld, the collected linker-synthesized functions and
        # globals follow the input sections as `<internal>:(name)`.
        plain=self.obj('gc_plain','int f(void){return 1;}')
        weak=self.obj('gc_weak','__attribute__((weak)) int wa(void); __attribute__((weak)) int wb(int);'
                      'int dead(void){return wb(1)+wa();} int f(void){return wa();}')
        stack=self.obj('gc_stack','int f(void){volatile int x[100]; x[1]=2; return x[1];}','-O0')
        ctor=self.obj('gc_ctor','extern int x; __attribute__((constructor)) static void c(void){x=1;} int x; int f(void){return x;}')
        tls=self.obj('gc_tls','_Thread_local int t=3; int g(void){return t;} int f(void){return 1;}','-matomics','-mbulk-memory')
        pic=self.obj('gc_pic','int f(void){return 1;}','-fPIC')
        # A strong reference, even from collected code, makes a weak one an
        # import or a strong stub, which is not collected.
        imported=self.obj('gc_imported','__attribute__((weak)) int m(void); int f(void){return &m ? m() : -1;}')
        strong=self.obj('gc_strong','int m(void); int dead(void){return m();}')
        cases=[[plain],[weak],[stack],[ctor],[tls],[plain,'--export-all'],[plain,'--export=__stack_pointer'],
               [pic,'-pie','--experimental-pic'],[imported,strong,'--allow-undefined'],[strong,imported,'--allow-undefined'],
               [imported,strong,'--unresolved-symbols=ignore-all'],[imported,'--allow-undefined']]
        # A weak stub that nothing calls is collected; its address is null.
        address=self.obj('gc_address','__attribute__((weak)) int m(void); int (*p)(void)=&m; long f(void){return (long)&m+(long)p;}')
        for policy in ([],['--allow-undefined'],['--unresolved-symbols=ignore-all'],['--unresolved-symbols=import-dynamic']):
            cases.append([address,*policy])
            functions=[]
            for linker in [BINARY,LLD]:
                out=self.link([address],'--export=f',*policy,linker=linker)
                self.assertEqual(self.execute(out,'e.f()'),0,(linker,policy))
                functions.append([p for k,p in wasm_sections(out.read_bytes()) if k==3])
            self.assertEqual(functions[0],functions[1],policy)
        for case in cases:
            reports=[run(linker,'--no-entry','--export=f','--print-gc-sections',*case,'-o',self.dir/'gc.wasm').stdout
                     for linker in [BINARY,LLD]]
            self.assertEqual(reports[0],reports[1],case)
        report=run(BINARY,'--no-entry','--export=f','--print-gc-sections',weak,'-o',self.dir/'gc.wasm').stdout
        self.assertIn('removing unused section <internal>:(__wasm_call_ctors)\n'
                      'removing unused section <internal>:(wb)\n'
                      'removing unused section <internal>:(__stack_pointer)\n',report)

    def test_no_gc_sections_keeps_wasm_ld_synthetics(self):
        # Without garbage collection wasm-ld 23 keeps every synthetic it
        # makes: __wasm_call_ctors, and the stack pointer, defined, or
        # imported in PIC output, even when nothing uses them.
        plain=self.obj('nogc_plain','int counter=3; int f(int x){return x+counter;}')
        entry=self.obj('nogc_entry','int _start(void){return 0;}')
        pic=self.obj('nogc_pic','int counter=3; int f(int x){return x+counter;}','-fPIC')
        tls=self.obj('nogc_tls','int counter=3; int f(int x){return x+counter;}','-matomics','-mbulk-memory')
        def names(path):
            yaml=run('obj2yaml',path).stdout
            imports=re.findall(r'Field:\s+(\S+)',yaml.split('Type:            IMPORT')[-1].split('  - Type:')[0]) \
                if 'Type:            IMPORT' in yaml else []
            return sorted(imports),sorted(re.findall(r'Name:\s+(__\w+)',yaml.split('FunctionNames:')[-1]))
        for case in [[plain,'--no-entry'],[entry],[plain,'--no-entry','--export=f'],
                     [pic,'--no-entry','--experimental-pic','--pie','--import-memory'],
                     [pic,'--no-entry','--experimental-pic','--shared'],
                     [tls,'--no-entry','--shared-memory','--max-memory=131072']]:
            results=[]
            for linker in [BINARY,LLD]:
                out=self.dir/'nogc.wasm'
                run(linker,'--no-gc-sections',*case,'-o',out)
                results.append(names(out))
            self.assertEqual(results[0],results[1],case)
            self.assertIn('__wasm_call_ctors',results[0][1],case)
            self.assertIn('__stack_pointer',results[0][0]+results[0][1],case)

    def test_no_gc_sections_lets_lto_drop_unused_bitcode(self):
        # Without garbage collection, wasm-ld still lets LTO internalize
        # and drop bitcode definitions nothing outside the bitcode uses, so
        # their references to missing symbols are no error.
        for mode in ['full', 'thin']:
            obj=self.obj('nogc_lto','int missing(void); int unused(void){return missing();} int result(void){return 1;}','-flto='+mode)
            for linker in [BINARY,LLD]:
                out=self.link([obj],'--export=result','--no-gc-sections',linker=linker)
                self.assertEqual(self.execute(out,'[e.result(),"unused" in e]'),[1,False],(mode,linker))
                self.assertNotIn('unused',run('obj2yaml',out).stdout,(mode,linker))

    def test_shared_memory_tls_synthetics_are_collected(self):
        # As in wasm-ld, garbage collection drops shared memory's
        # __wasm_init_tls, __tls_size and __tls_align unless something uses
        # or exports them, and lists them; it lists an unused __tls_base too
        # but keeps it whenever __wasm_init_memory exists.
        def obj(name, source, *flags):
            return self.obj('tls_gc_' + name, source, '-matomics', '-mbulk-memory', *flags)
        data = obj('data', 'int used = 1; int f(void) { return used; }')
        empty = obj('empty', 'int f(void) { return 1; }')
        tls = obj('tls', '_Thread_local int t = 3; int f(void) { return t; }')
        size = obj('size', 'int f(void) { return __builtin_wasm_tls_size(); }')
        weak = obj('weak', '__attribute__((weak)) int w(void); int f(void) { return 1; } int dead(void) { return w(); }',
                   '-ffunction-sections')
        calls = obj('calls', 'void __wasm_init_tls(void *); _Thread_local int t = 3; '
                    'void init(void *p) { __wasm_init_tls(p); } int f(void) { return t; }')
        pic = obj('pic', 'int used = 1; int f(void) { return used; }', '-fPIC')
        shared = ['--shared-memory', '--max-memory=131072']
        def names(path):
            yaml = run('obj2yaml', path).stdout
            return sorted(re.findall(r'Name:\s+(__wasm_\w+|__tls_\w+)', yaml.split('FunctionNames:')[-1]))
        for case in [[data], [empty], [tls], [size], [weak], [calls], [calls, '--export=init'],
                     [data, '--export=__wasm_init_tls'], [empty, '--export=__wasm_init_tls'],
                     [empty, '--export-if-defined=__tls_align'], [empty, '--export=__tls_base'],
                     [data, '--import-memory'], [empty, '--export-all'],
                     [pic, '--experimental-pic', '--shared'], [pic, '--experimental-pic', '--pie', '--import-memory']]:
            results = []
            for linker in [BINARY, LLD]:
                out = self.dir/'tls_gc.wasm'
                report = run(linker, '--no-entry', '--export=f', '--print-gc-sections', *shared, *case, '-o', out).stdout
                run(NODE, '-e', 'new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))', out)
                results.append((report, names(out)))
            self.assertEqual(results[0], results[1], case)
        report = run(BINARY, '--no-entry', '--export=f', '--print-gc-sections', *shared, data, '-o', self.dir/'tls_gc.wasm').stdout
        self.assertTrue(report.endswith('removing unused section <internal>:(__wasm_init_tls)\n'
                                        'removing unused section <internal>:(__stack_pointer)\n'
                                        'removing unused section <internal>:(__tls_base)\n'
                                        'removing unused section <internal>:(__tls_size)\n'
                                        'removing unused section <internal>:(__tls_align)\n'), report)

    def test_plain_links_match_wasm_ld_in_size(self):
        # wasm-ld's type section holds only the types the output uses, and
        # its name section names no tables (nor in -r output), so with the
        # same output name a plain link is the same size, and without options
        # the same bytes (wasm-ld numbers a weak function's stub first).
        address = self.obj('size_address', 'int g(void){return 1;} long pa(void){return (long)&g;}')
        plain = self.obj('size_plain', 'int g(void){return 1;}')
        ctor = self.obj('size_ctor', 'int x; __attribute__((constructor)) static void c(void){x=1;} int g(void){return x;}')
        weak = self.obj('size_weak', '__attribute__((weak)) int f(void); long pa(void){return (long)&f;} int g(void){return f ? f() : 2;}')
        indirect = self.obj('size_indirect', 'typedef int (*fn)(int); int twice(int x){return 2*x;} volatile fn p = twice; int g(void){return p(3);}')
        table = self.assembled('size_table', '.tabletype tab, externref\n.globl tab\ntab:\n.section .text.g,"",@\n.globl g\n.type g,@function\ng:\n.functype g () -> (i32)\ntable.size tab\nend_function\n', '-mreference-types')
        for inputs, flags in [([address], []), ([plain], []), ([ctor], []), ([weak], []), ([indirect], []),
                              ([table], []), ([address], ['--export-table']), ([ctor], ['--export=__wasm_call_ctors']),
                              ([plain], ['-r'])]:
            outputs = {}
            for linker in (BINARY, LLD):
                directory = self.dir/('size_bald' if linker == BINARY else 'size_lld')
                directory.mkdir(exist_ok=True)
                out = directory/'out.wasm'
                exports = [] if '-r' in flags else ['--no-entry', '--export-if-defined=g', '--export-if-defined=pa']
                run(linker, *exports, *flags, *inputs, '-o', out)
                outputs[linker] = out.read_bytes()
            def summary(data):
                types = [p for k, p in wasm_sections(data) if k == 1]
                names = [p for k, p in wasm_sections(data) if k == 0 and p[:5] == b'\x04name']
                subsections, at = [], 5
                while names and at < len(names[0]):
                    size, start = read_leb(names[0], at + 1)
                    subsections.append(names[0][at])
                    at = start + size
                return types, subsections
            self.assertEqual(summary(outputs[BINARY]), summary(outputs[LLD]), (inputs, flags))
            if '-r' not in flags:
                self.assertEqual(len(outputs[BINARY]), len(outputs[LLD]), (inputs, flags))
            if not flags and weak not in inputs:
                self.assertEqual(outputs[BINARY], outputs[LLD], (inputs, flags))

    def test_start_lib_lazy_native_and_bitcode(self):
        for mode in [None,'full','thin']:
            flags=['-flto='+mode] if mode else []
            entry=self.obj('entry','extern int middle(void); int result(void){return middle();}',*flags)
            middle=self.obj('middle','extern int last(void); int middle(void){return last();}',*flags)
            last=self.obj('last','int last(void){return 42;}',*flags)
            unused=self.obj('unused','extern int missing(void); int unused(void){return missing();}',*flags)
            # As in wasm-ld, an unterminated --start-lib runs to the end.
            for linker in [BINARY,LLD]:
                for partial,end in [(False,['--end-lib']),(True,['--end-lib']),(False,[]),(True,[])]:
                    out=self.dir/'startlib.wasm'
                    inputs=[entry,'--start-lib',unused,middle,last,*end]
                    if partial:
                        combined=self.dir/'startlib.o'
                        run(linker,'-r',*inputs,'-o',combined)
                        inputs=[combined]
                    run(linker,'--no-entry','--export=result',*inputs,'-o',out)
                    self.assertEqual(self.execute(out,'e.result()'),42)
        for linker in [BINARY,LLD]:
            self.assertIn('stray --end-lib',run(linker,entry,'--end-lib','-o',self.dir/'stray.wasm',ok=False).stderr)

    def test_lazy_archive_transitive_and_unused_member(self):
        a = self.obj('a', 'extern int middle(void); int result(void) { return middle(); }')
        b = self.obj('b', 'extern int last(void); int middle(void) { return last(); }')
        c = self.obj('long_archive_member_name', 'int last(void) { return 42; }')
        d = self.obj('unused', 'extern int missing(void); int unused(void) { return missing(); }')
        archive = self.dir / 'libhelpers.a'
        run(AR, 'rcs', archive, d, c, b)
        self.compare([a, archive], ['--export=result'], 'e.result()', 42)

    def test_archive_member_constructors_need_a_live_definition(self):
        # As in wasm-ld, a member extracted only for dead code contributes no
        # constructors; --whole-archive or a live definition from the member
        # keeps them.
        lib = self.obj('ctor_lib', 'int def_fn(void); int lib_func(void) { return 1; } '
                       'int unused_lib_func(void) { return def_fn(); }')
        ctor = self.obj('ctor_member', 'extern void hook(int); int def_fn(void) { return 2; } '
                        '__attribute__((constructor)) static void init(void) { hook(99); }')
        archive = self.dir / 'libctors.a'
        run(AR, 'rcs', archive, lib, ctor)
        imports = '(()=>{globalThis.calls=[];return {env:{hook:v=>calls.push(v)}}})()'
        for source, flags, expected in [
                ('int lib_func(void); int result(void) { return lib_func(); }', [archive], [1, []]),
                ('int lib_func(void); int result(void) { return lib_func(); }',
                 ['--whole-archive', archive, '--no-whole-archive'], [1, [99]]),
                ('int lib_func(void), def_fn(void); int result(void) { return lib_func() + def_fn(); }',
                 [archive], [3, [99]])]:
            main = self.obj('ctor_main', source)
            for linker in (BINARY, LLD):
                out = self.link([main, *flags], '--export=result', '--export=__wasm_call_ctors',
                                '--allow-undefined', linker=linker)
                self.assertEqual(self.execute(out, '(e.__wasm_call_ctors(), [e.result(), calls])', imports),
                                 expected, (linker, flags))

    def test_local_no_strip_does_not_make_archive_member_live(self):
        # wasm-ld roots only global NO_STRIP symbols, so a member extracted
        # for dead code keeps neither its constructors nor a local `used`
        # static. bald keeps that static only once the member is live.
        lib = self.obj('used_lib', 'int dead_fn(void); int lib_func(void) { return 1; } '
                       'int unused_lib_func(void) { return dead_fn(); }')
        member = self.obj('used_member', 'extern void hook(int); int dead_fn(void) { return 2; } '
                          '__attribute__((used)) static int keepme[4] = {0x5eed1, 0x5eed2, 0x5eed3, 0x5eed4}; '
                          '__attribute__((constructor)) static void init(void) { hook(40); }')
        archive = self.dir / 'libused.a'
        run(AR, 'rcs', archive, lib, member)
        imports = '(()=>{globalThis.calls=[];return {env:{hook:v=>calls.push(v)}}})()'
        keepme = struct.pack('<4I', 0x5eed1, 0x5eed2, 0x5eed3, 0x5eed4)
        for source, expected in [
                ('int lib_func(void); int result(void) { return lib_func(); }', [1, []]),
                ('int lib_func(void), dead_fn(void); int result(void) { return lib_func() + dead_fn(); }',
                 [3, [40]])]:
            main = self.obj('used_main', source)
            for linker in (BINARY, LLD):
                out = self.link([main, archive], '--export=result', '--export=__wasm_call_ctors',
                                '--allow-undefined', linker=linker)
                self.assertEqual(self.execute(out, '(e.__wasm_call_ctors(), [e.result(), calls])', imports),
                                 expected, linker)
                if expected[1] == [] or linker == BINARY:
                    self.assertEqual(keepme in out.read_bytes(), expected[1] != [], linker)

    def test_undefined_option_extracts_without_rooting(self):
        # As in wasm-ld, -u NAME extracts the archive member that defines
        # NAME but does not keep NAME alive for garbage collection.
        caller = self.obj('u_caller', 'int result(void) { return 42; }')
        member = self.obj('u_member', 'int helper(void) { return 7; } '
            '__attribute__((export_name("extracted"))) int extracted(void) { return 21; }')
        archive = self.dir/'u.a'
        run(AR, 'rcs', archive, member)
        for inputs in ([caller, archive], [caller, member]):
            for linker in (BINARY, LLD):
                out = self.link(inputs, '--export=result', '-u', 'helper', linker=linker)
                self.assertEqual(self.execute(out, '[e.result(), e.extracted()]'), [42, 21], (linker, inputs))
                self.assertNotIn('helper', self.function_names(out).values(), (linker, inputs))

    def test_archive_member_order_with_multiple_unresolved_symbols(self):
        caller = self.obj('caller', 'extern int a(void),b(void),chosen(void); int result(void){return a()+b()+chosen();}')
        a = self.obj('first', '__attribute__((weak,noinline)) int chosen(void){return 21;} int a(void){return 21;}')
        b = self.obj('second', '__attribute__((weak,noinline)) int chosen(void){return 99;} int b(void){return 0;}')
        for index, (members, expected) in enumerate([([a,b],42), ([b,a],120)]):
            archive = self.dir/f'order{index}.a'
            run(AR, 'rcs', archive, *members)
            # Several members are eligible at once. A symbol index must retain
            # bald's member encounter order, including weak-definition choice.
            for roots in [[], ['-ua', '-ub'], ['-ub', '-ua']]:
                out = self.link([caller, archive], '--export=result', *roots)
                self.assertEqual(self.execute(out, 'e.result()'), expected)

    def test_shared_bsd_and_thin_archives(self):
        a = self.obj('a', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('helper_with_a_long_member_name', 'int helper(void) { return 42; }')
        for style, flags in [('bsd', ['--format=bsd', 'rcs']), ('thin', ['rcsT'])]:
            archive = self.dir / (style+'.a')
            run(AR, *flags, archive, b)
            self.compare([a, archive], ['--export=result'], 'e.result()', 42)

    def test_shared_archive_pool(self):
        a = self.obj('a', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('b', 'int helper(void) { return 42; }')
        archive = self.dir / 'many.a'
        # Repeated inactive members exercise the shared archive fan-out without
        # requiring a large compiler workload. Only one helper is extracted.
        run(AR, 'qc', archive, *([b]*70))
        for threads in [1, 2]:
            out = self.link([a,archive], '--export=result', '--threads='+str(threads))
            self.assertEqual(self.execute(out,'e.result()'),42)

    def test_dead_undefined_reference_is_discarded(self):
        a = self.obj('a', 'extern int missing(void); int dead(void) { return missing(); } int result(void) { return 42; }')
        self.compare([a], ['--export=result'], 'e.result()', 42)
        p = run(BINARY, '--no-entry', '--no-gc-sections', '--export=result', a, '-o', self.dir/'fail.wasm', ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('undefined symbol: missing', p.stderr)

    def test_imports(self):
        a = self.obj('a', 'extern int host(int); int result(void) { return host(21); }')
        self.compare([a], ['--export=result', '--allow-undefined'], 'e.result()', 42, '{env: {host: x => x*2}}')

    def test_explicit_import_module_and_wasi_call(self):
        a = self.obj('a', '__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit"))) extern void leave(int); void result(void) { leave(42); }')
        for linker in (BINARY, LLD):
            out = self.link([a], '--export=result', linker=linker)
            self.assertEqual(self.execute(out, '(() => { try { e.result(); } catch (x) { return x.code; } })()', '{wasi_snapshot_preview1: {proc_exit: code => {throw {code};}}}'), 42)

    def function_imports(self, path):
        return json.loads(run(NODE,'-e','console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module('
            'require("fs").readFileSync(process.argv[1]))).filter(i=>i.kind==="function").map(i=>i.module+"."+i.name)))',path).stdout)

    def test_import_module_alone_needs_an_undefined_policy(self):
        # Only an explicit import name exempts an undefined function; an
        # import module alone just names where an allowed import comes from.
        a = self.obj('import_module_only', '__attribute__((import_module("host"))) int hostfn(int); int result(void) { return hostfn(21); }')
        for linker in (BINARY, LLD):
            out = self.dir/'import-module.wasm'
            result = run(linker, '--no-entry', '--export=result', a, '-o', out, ok=False)
            self.assertNotEqual(result.returncode, 0, linker)
            self.assertIn('undefined symbol: hostfn', result.stderr, linker)
            out = self.link([a], '--export=result', '--allow-undefined', linker=linker)
            self.assertEqual(self.function_imports(out), ['host.hostfn'], linker)
            self.assertEqual(self.execute(out, 'e.result()', '{host: {hostfn: x => x*2}}'), 42)
            out = self.link([a], '--export=result', '--unresolved-symbols=ignore-all', linker=linker)
            self.assertEqual(self.function_imports(out), [], linker)

    def test_import_attributes_are_per_symbol(self):
        # Like wasm-ld, every reference to a function shares its one import,
        # so conflicting import modules or names are errors rather than
        # separate imports.
        def importer(name, attributes, export, symbol='foo'):
            return self.obj(name, f'{attributes} int {symbol}(int); '
                f'__attribute__((export_name("{export}"))) int {export}(void) {{ return {symbol}(1); }}')
        m1x = importer('m1x', '__attribute__((import_module("m1"), import_name("x")))', 'a')
        m2x = importer('m2x', '__attribute__((import_module("m2"), import_name("x")))', 'b')
        m1y = importer('m1y', '__attribute__((import_module("m1"), import_name("y")))', 'b')
        plain = importer('plain', '', 'b')
        for inputs, message in [([m1x, m2x], 'import module mismatch for symbol: foo'),
                                ([m2x, m1x], 'import module mismatch for symbol: foo'),
                                ([m1x, m1y], 'import name mismatch for symbol: foo'),
                                ([m1x, plain], 'import module mismatch for symbol: foo')]:
            for linker in (BINARY, LLD):
                p = run(linker, '--no-entry', '--allow-undefined', *inputs, '-o', self.dir/'mismatch.wasm', ok=False)
                self.assertNotEqual(p.returncode, 0, (linker, inputs))
                self.assertIn(message, p.stderr, (linker, inputs))
        # A reference without an explicit name takes the one given elsewhere.
        # Symbols share an import only when its module, name and type agree.
        module_only = importer('m1only', '__attribute__((import_module("m1")))', 'b')
        same = importer('same', '__attribute__((import_module("m1"), import_name("x")))', 'c', 'bar')
        wide = self.obj('wide', '__attribute__((import_module("m1"), import_name("x"))) long long baz(long long); '
            '__attribute__((export_name("d"))) int d(void) { return baz(1); }')
        for inputs in ([module_only, m1x, same, wide], [m1x, module_only, same, wide]):
            for linker in (BINARY, LLD):
                out = self.link(inputs, '--allow-undefined', linker=linker)
                self.assertEqual(self.function_imports(out), ['m1.x', 'm1.x'], (linker, inputs))
                names = self.function_names(out)
                self.assertEqual(sorted([names[0], names[1]]), ['baz', 'foo'], (linker, inputs))

    def test_pic_ignore_all_traps_without_an_import_policy(self):
        # Pinned wasm-ld 23 retains the PIC function import but binds ignored
        # calls to a trap. An explicit import policy calls the loader's function.
        a = self.obj('pic_ignore_all', 'extern int callback(int); int result(void) { return callback(21); }', '-fPIC')
        address = self.obj('pic_ignore_all_address',
                           'extern int callback(int); long result(void) { return (long)callback; }', '-fPIC')
        policies = [(['--unresolved-symbols=ignore-all'], False),
                    (['--unresolved-symbols=ignore-all', '--import-undefined'], True),
                    (['--unresolved-symbols=import-dynamic'], True)]
        expression = '''[a,b].map(e => {
            try { return e.result(); }
            catch (error) { return error instanceof WebAssembly.RuntimeError ? 'trap' : error.message; }
        })'''
        for mode in ['--shared', '--pie']:
            for linker in (BINARY, LLD):
                for policy, calls_host in policies:
                    with self.subTest(mode=mode, linker=linker, policy=policy):
                        out = self.link([a], mode, '--export=result', *policy, linker=linker)
                        self.assertEqual(self.function_imports(out), ['env.callback'])
                        self.assertEqual(self.shared_execute(out, expression), [42, 42] if calls_host else ['trap', 'trap'])
                # Address-only references use GOT.func rather than retaining
                # an unused function import for the trapping call target.
                out = self.link([address], mode, '--export=result',
                                '--unresolved-symbols=ignore-all', linker=linker)
                self.assertEqual(self.function_imports(out), [])
                self.assertEqual(self.shared_execute(out, '[a.result(),b.result()]'), [1, 1])

    def test_export_attribute(self):
        a = self.obj('a', '__attribute__((export_name("answer"))) int result(void) { return 42; }')
        self.compare([a], [], 'e.answer()', 42)

    def test_weak_resolution(self):
        a = self.obj('a', '__attribute__((weak)) int value(void) { return 1; } int result(void) { return value(); }')
        b = self.obj('b', 'int value(void) { return 42; }')
        self.compare([a, b], ['--export=result'], 'e.result()', 42)

    def test_equally_weak_definitions_keep_the_first_met(self):
        # wasm-ld keeps the weak definition it meets first. The second member
        # defines weak `value` before its reference to `other` extracts the
        # first member, and weak `data` after it, so `value` comes from the
        # member listed second and `data` from the one listed first. The same
        # holds in bitcode, native or not, where a module's functions precede
        # its variables, and against a native definition.
        sources = {
            'first': '__attribute__((weak)) int value(void) { return 1; } '
                     '__attribute__((weak)) int data = 2; int other(void) { return 3; }',
            'second': '__attribute__((weak)) int value(void) { return 10; } int other(void); '
                      'int use(void) { return other(); } int entry(void) { return 4; } '
                      '__attribute__((weak)) int data = 20;',
            'main': 'int entry(void); __attribute__((weak)) int value(void); '
                    '__attribute__((weak)) extern int data; '
                    'int result(void) { return entry() * 1000 + value() * 100 + data; }',
        }
        results = []
        for bitcode in [(), ('main',), ('first', 'second'), ('second',), ('main', 'first', 'second')]:
            objects = {name: self.obj(f'weak_met_{name}' + ('_lto' if name in bitcode else ''), source,
                                      *(['-flto'] if name in bitcode else []))
                       for name, source in sources.items()}
            first, second, main = objects['first'], objects['second'], objects['main']
            for members in ([first, second], [second, first]):
                archive = self.dir/'weak_met.a'
                archive.unlink(missing_ok=True)
                run(AR, 'rcs', archive, *members)
                for inputs in ([main, archive], [archive, main], [main, '--start-lib', *members, '--end-lib']):
                    expected = self.execute(self.link(inputs, '--export=result', linker=LLD), 'e.result()')
                    self.compare(inputs, ['--export=result'], 'e.result()', expected, linkers=[BINARY])
                    results.append(expected)
        self.assertIn(5002, results)

    def lazy_variants(self, prefix, sources, members, orders, expression='e.result()'):
        # Link each input order with every object native, then each in
        # bitcode in turn, then all in bitcode, against wasm-ld 23, and
        # relink both linkers' -r output with wasm-ld. Returns the results.
        results = set()
        for bitcode in [(), *((name,) for name in sources), tuple(sources)]:
            objects = {name: self.obj(f'{prefix}_{name}' + ('_lto' if name in bitcode else ''), source,
                                      *(['-flto'] if name in bitcode else []))
                       for name, source in sources.items()}
            archive = self.dir/f'{prefix}.a'
            archive.unlink(missing_ok=True)
            run(AR, 'rcs', archive, *(objects[name] for name in members))
            for order in orders:
                inputs = [archive if name == 'lib' else objects.get(name, name) for name in order]
                if 'lib' not in order:
                    inputs = [x for name in order for x in
                              (['--start-lib', *(objects[m] for m in members), '--end-lib']
                               if name == 'start-lib' else [objects[name]])]
                expected = self.execute(self.link(inputs, '--export=result', linker=LLD), expression)
                self.compare(inputs, ['--export=result'], expression, expected, linkers=[BINARY])
                for linker in (BINARY, LLD):
                    partial = self.partial(inputs, linker=linker)
                    relinked = self.link([partial], '--export=result', linker=LLD)
                    self.assertEqual(self.execute(relinked, expression), expected, (linker, order, bitcode))
                results.add(expected)
        return results

    def test_reference_extracts_before_a_later_weak_definition(self):
        # wasm-ld meets the inputs in order: a strong reference to a name an
        # archive member offers extracts the member at once, so a weak
        # definition met later loses to it, while a weak definition met
        # before the reference replaces the lazy name and extracts nothing.
        # A weak reference does not extract.
        sources = {
            'member': 'int value(void) { return 1; } int data = 2;',
            'main': 'int value(void); extern int data; int result(void) { return value() * 10 + data; }',
            'later': '__attribute__((weak)) int value(void) { return 3; } __attribute__((weak)) int data = 4;',
            'weakref': '__attribute__((weak)) int value(void); int maybe(void) { return value ? value() : 5; }',
        }
        orders = [['lib', 'main', 'later'], ['main', 'lib', 'later'], ['lib', 'later', 'main'],
                  ['later', 'lib', 'main'], ['lib', 'weakref', 'later', 'main'],
                  ['weakref', 'lib', 'main', 'later'], ['start-lib', 'main', 'later']]
        results = self.lazy_variants('lazy_weak', sources, ['member'], orders)
        self.assertEqual(results, {12, 34})

    def test_member_extracted_first_leaves_other_providers_lazy(self):
        # `result` references `y`, then `x`. The second member, extracted for
        # `y`, defines `x` too, so wasm-ld never extracts the first member,
        # which also defines `x`, whether or not a weak `y` comes later.
        sources = {
            'p': 'int x(void) { return 10; }',
            'n': 'int y(void) { return 1; } int x(void) { return 20; }',
            'main': 'int y(void); int x(void); int result(void) { int a = y(); return a * 100 + x(); }',
            'later': '__attribute__((weak)) int y(void) { return 3; }',
        }
        orders = [['lib', 'main'], ['lib', 'main', 'later'], ['start-lib', 'main', 'later']]
        results = self.lazy_variants('lazy_first', sources, ['p', 'n'], orders)
        self.assertEqual(results, {120})

    def test_constructor_dispatch(self):
        a = self.obj('a', 'volatile int x; __attribute__((constructor)) void init(void) { x+=42; } int result(void) { return x; }')
        self.compare([a], ['--export=result', '--export=__wasm_call_ctors'], '(e.__wasm_call_ctors(), e.result())', 42)

    def test_constructor_results_are_dropped(self):
        # wasm-ld drops what a constructor returns; only arguments are errors.
        a = self.obj('ctor_result', 'volatile int x; __attribute__((constructor)) int init(void) { x+=42; return x; } int result(void) { return x; }')
        self.compare([a], ['--export=result', '--export=__wasm_call_ctors'], '(e.__wasm_call_ctors(), e.result())', 42)
        b = self.obj('ctor_argument', '__attribute__((constructor)) void init(int y) { (void)y; }')
        for linker in (BINARY, LLD):
            p = run(linker, '--no-entry', b, '-o', self.dir/'ctor.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0, linker)
            self.assertIn('constructor functions cannot take arguments: init', p.stderr, linker)

    def test_data_export_and_initial_memory(self):
        a = self.obj('a', 'int value = 42;')
        self.compare([a], ['--export=value', '--initial-memory=196608'], '[new Int32Array(e.memory.buffer)[e.value.value/4], e.memory.buffer.byteLength]', [42, 196608])

    def test_data_symbol_size_may_pass_its_segment(self):
        # LLVM's reader bounds a data symbol's offset, not its size, and
        # assembly can declare a size its segment does not hold.
        source = self.dir/'sized.s'
        source.write_text('.globl first,second\n.section .data,"",@\nfirst:\n.int32 7\n.size first,8\n'
                          'second:\n.size second,4\n')
        obj = source.with_suffix('.o')
        run(CLANG, '--target=wasm32', '-c', source, '-o', obj)
        self.compare([obj], ['--export=first', '--export=second'], 'e.second.value - e.first.value', 4)

    def test_output_to_dev_null(self):
        # Build systems probe with -o /dev/null, whose directory is not
        # writable: the temporary output must not be created beside it.
        small = self.obj('null_small', 'int value = 5; int result(void) { return value; }')
        large = self.obj('null_large', 'char big[64<<20] = {1}; char *result(void) { return big; }')
        for obj in [small, large]:
            for flags in [[], ['-r']]:
                p = run(BINARY, *(flags or ['--no-entry', '--export=result']), obj, '-o', '/dev/null', ok=False)
                self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(Path('/dev/null').is_char_device())

    def test_default_entry_is_exported(self):
        a = self.obj('a', 'int _start(void) { return 42; }')
        out = self.dir / 'entry.wasm'
        run(BINARY, a, '-o', out)
        self.assertEqual(self.execute(out, 'e._start()'), 42)

    def test_empty_entry_means_no_entry(self):
        # wasm-ld treats --entry= (empty) as --no-entry.
        a = self.obj('no_start', 'int value(void) { return 42; }')
        for linker in [BINARY, LLD]:
            for flag in [['--entry='], ['-e', '']]:
                out = self.dir / 'empty_entry.wasm'
                run(linker, *flag, '--export=value', a, '-o', out)
                self.assertEqual(self.execute(out, 'Object.keys(e).sort()'), ['memory', 'value'], (linker, flag))

    def test_missing_entry_is_reported_before_missing_exports(self):
        # wasm-ld stops at a missing entry before it checks the exports.
        a = self.obj('entry_missing', 'int value(void) { return 42; }')
        for linker in [BINARY, LLD]:
            failed = run(linker, '--entry=foo', '--export=bar', a, '-o', self.dir/'missing.wasm', ok=False)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn('entry symbol not defined (pass --no-entry to suppress): foo', failed.stderr)
            self.assertNotIn('bar', failed.stderr, linker)

    def test_allow_multiple_definitions(self):
        a = self.obj('first', 'int value=12; int result(void){return value;}')
        b = self.obj('second', 'int value=42; int result(void){return value+1;}')
        for linker in [BINARY] + ([LLD] if "--allow-multiple-definition" in run(LLD,"--help").stdout else []):
            for partial in [False, True]:
                for inputs, expected in [([a,b],12),([b,a],43)]:
                    if partial:
                        inputs = [self.partial(inputs, '--allow-multiple-definition', linker=linker)]
                    out = self.link(inputs, '--allow-multiple-definition', '--export=result', linker=linker)
                    self.assertEqual(self.execute(out, 'e.result()'), expected)
            out = self.dir/'duplicate.wasm'
            failed = run(linker, '--no-entry', '--allow-multiple-definition',
                         '--no-allow-multiple-definition', a,b,'-o',out,ok=False)
            self.assertNotEqual(failed.returncode,0)

    def test_keep_custom_section_when_stripping(self):
        obj = self.obj('custom', 'int result(void){return 42;}')
        payload = bytes([8])+b'buildtag'+b'hello'
        obj.write_bytes(obj.read_bytes()+bytes([0,len(payload)])+payload)
        for linker in [BINARY,LLD]:
            for partial in [False,True]:
                for keep in [False,True]:
                    flags=['--strip-all']+(['--keep-section=buildtag'] if keep else [])
                    inputs=[self.partial([obj],*flags,linker=linker)] if partial else [obj]
                    out=self.link(inputs,'--export=result',*flags,linker=linker)
                    self.assertEqual(self.execute(out,
                        '[e.result(),WebAssembly.Module.customSections(m,"buildtag").map(b=>Buffer.from(b).toString())]'),
                        [42,['hello']])

    def test_custom_memory_page_size(self):
        for wide in [False,True]:
            obj=self.obj('small_pages','int result(void){return 42;}',*(['--target=wasm64'] if wide else []))
            for linker in [BINARY]+([LLD] if '--page-size' in run(LLD,'--help').stdout else []):
                for imported in [False,True]:
                    out=self.link([obj],'--export=result','--page-size=1','--initial-memory=70001',
                        '--max-memory=80003',*(['-mwasm64'] if wide else []),
                        *(['--import-memory'] if imported else []),linker=linker)
                    self.assertEqual(memory_limits(out,imported),(9+(4 if wide else 0),70001,80003,0))
            if not wide:
                out=self.link([obj],'--export=result','--page-size=1',
                    '--initial-memory=4294967295','--max-memory=4294967295')
                self.assertEqual(memory_limits(out,False),(9,4294967295,4294967295,0))

    def test_memory_limits_reject_unencodable_and_implicit_maximum_overflows(self):
        for wide, variants in [
            (False, [
                ['--page-size=1','--initial-memory=4294967296'],
                ['--page-size=1','--max-memory=4294967296'],
                ['--page-size=1','--initial-memory=4294967296','--no-growable-memory'],
            ]),
            # Only PIC shared memory has an implicit maximum below the
            # initial size; static shared memory keeps its initial size.
            (True, [
                ['--experimental-pic','-pie','--shared-memory','--initial-memory=17179934720'],
                ['--experimental-pic','-pie','--shared-memory','--initial-heap=17179869184'],
            ]),
        ]:
            # Data makes a 16 GiB initial heap too large, as in wasm-ld.
            obj=self.obj('memory_limits_'+str(wide),'int value=42; int result(void){return value;}',
                '-matomics','-mbulk-memory',*(['--target=wasm64','-fPIC'] if wide else []))
            for flags in variants:
                for imported in [False,True]:
                    with self.subTest(wide=wide,flags=flags,imported=imported):
                        out=self.dir/'invalid-memory.wasm'
                        out.write_bytes(b'preserved output')
                        p=run(BINARY,'--no-entry',*(['-mwasm64'] if wide else []),'--export=result',obj,*flags,
                            *(['--import-memory'] if imported else []),'-o',out,ok=False)
                        self.assertNotEqual(p.returncode,0,p.stderr)
                        self.assertRegex(p.stderr,'memory|heap')
                        self.assertNotIn('panicked',p.stderr)
                        self.assertEqual(out.read_bytes(),b'preserved output')

        # The implicit wasm64 shared maximum itself remains valid. Validate
        # without instantiating, so this test allocates no 16 GiB memory.
        out=self.link([obj],'-mwasm64','--experimental-pic','-pie','--export=result','--shared-memory','--initial-memory=17179869184')
        self.assertEqual(run(NODE,*MEMORY64_NODE_FLAGS,'-e',
            'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))',out).stdout.strip(),'true')

    def test_memory_layout_diagnostics_match_wasm_ld(self):
        # The memory options are validated as wasm-ld validates them,
        # including the initial heap's alignment, with its diagnostics.
        obj = self.obj('memory_layout', 'int value = 5; int result(void) { return value; }')
        for flags in [['--initial-heap=1000'], ['--initial-heap=4294967296'],
                      ['--initial-heap=65536', '--max-memory=131072'],
                      ['--initial-heap=4294967296', '--export=__heap_base'],
                      ['--initial-memory=1000'], ['--initial-memory=65536'],
                      ['--initial-memory=65536', '--export=__heap_base'],
                      ['--initial-memory=8589934592'], ['--max-memory=1000'],
                      ['--max-memory=65536'], ['--max-memory=8589934592'],
                      ['--initial-memory=196608', '--max-memory=131072'],
                      ['--global-base=2000', '--stack-first'], ['--global-base=2000'],
                      ['-z', 'stack-size=100']]:
            first = {}
            for linker in (BINARY, LLD):
                p = run(linker, '--no-entry', '--export=result', *flags, obj, '-o', self.dir/'layout.wasm', ok=False)
                self.assertNotEqual(p.returncode, 0, (linker, flags))
                # The first diagnostic, without the tool and severity prefix.
                first[linker] = re.sub(r'^\S+: (error[^:]*: )?', '', p.stderr.splitlines()[0])
            self.assertEqual(first[BINARY], first[LLD], flags)
        # wasm-ld limits memory64 options to 16 GiB.
        wide = self.obj('memory_layout_64', 'int value = 5; int result(void) { return value; }', '--target=wasm64')
        for flags in [['--initial-memory=17179934720'], ['--max-memory=17179934720'], ['--initial-heap=17179869184']]:
            first = {}
            for linker in (BINARY, LLD):
                p = run(linker, '-mwasm64', '--no-entry', '--export=result', *flags, wide, '-o', self.dir/'layout.wasm', ok=False)
                self.assertNotEqual(p.returncode, 0, (linker, flags))
                first[linker] = re.sub(r'^\S+: (error[^:]*: )?', '', p.stderr.splitlines()[0])
            self.assertEqual(first[BINARY], first[LLD], flags)
        for mode, input_flags in [('--pie', ['-fPIC']), ('--shared', ['-fPIC'])]:
            pic = self.obj('memory_layout_pic', 'int value = 5; int result(void) { return value; }', *input_flags)
            for linker in (BINARY, LLD):
                p = run(linker, mode, '--no-entry', '--initial-heap=1000', pic, '-o', self.dir/'layout.wasm', ok=False)
                self.assertIn('initial heap must be aligned to the page size (65536 bytes)', p.stderr, (mode, linker))

    def test_zero_global_base_is_the_default(self):
        # wasm-ld treats --global-base=0 as unset: data starts after the
        # stack, which comes first by default, or at 1024 with --no-stack-first.
        obj = self.obj('zero_global_base', 'int x = 5; int *address(void) { return &x; }')
        for flags, expected in [([], 65536), (['--global-base=0'], 65536),
                                (['--global-base=0', '--no-stack-first'], 1024),
                                (['--global-base=0', '--stack-first'], 65536)]:
            self.compare([obj], ['--export=address', *flags], 'e.address()', expected)

    def test_zero_memory_sizes_are_unset(self):
        # wasm-ld treats a zero initial or maximum memory as unset.
        obj = self.obj('zero_memory', 'int value = 5; int result(void) { return value; }')
        limits = [memory_limits(self.link([obj], '--export=result', '--initial-memory=0', '--max-memory=0',
                                          linker=linker), False) for linker in (BINARY, LLD)]
        self.assertEqual(limits, [(0, 2, None, 16)] * 2)

    def test_implicit_shared_memory_maximum_matches_wasm_ld(self):
        # Without --max-memory, wasm-ld caps static shared memory at its
        # initial size and lets PIC shared memory span the address space.
        static = self.obj('shared_maximum', 'int value = 5; int result(void) { return value; }',
                          '-matomics', '-mbulk-memory')
        pic = self.obj('shared_maximum_pic', 'int value = 5; int result(void) { return value; }',
                       '-matomics', '-mbulk-memory', '-fPIC')
        for objects, flags, imported in [
                ([static], ['--export=result'], False),
                ([static], ['--export=result', '--import-memory', '--initial-memory=262144'], True),
                ([pic], ['--experimental-pic', '-pie', '--import-memory'], True)]:
            with self.subTest(flags=flags):
                limits = [memory_limits(self.link(objects, '--shared-memory', *flags, linker=linker), imported)[2]
                          for linker in (BINARY, LLD)]
                self.assertEqual(limits[0], limits[1])

    def test_fixed_memory_rejects_a_maximum(self):
        # wasm-ld rejects a --max-memory beside --no-growable-memory instead
        # of picking one of the two.
        obj = self.obj('fixed_memory', 'int result(void) { return 42; }')
        for linker in [BINARY, LLD]:
            p = run(linker, '--no-entry', '--no-growable-memory', '--max-memory=131072', obj,
                    '-o', self.dir/'fixed.wasm', ok=False)
            self.assertIn('--max-memory is incompatible with --no-growable-memory', p.stderr, linker)
            out = self.link([obj], '--no-growable-memory', '--initial-memory=131072', linker=linker)
            self.assertEqual(memory_limits(out, False), (1, 2, 2, 16), linker)
            # A side module without data needs no pages; a zero maximum
            # would leave it no memory to instantiate with, so none is set.
            pic = self.obj('fixed_memory_pic', 'int result(void) { return 42; }', '-fPIC')
            out = self.link([pic], '--experimental-pic', '--shared', '--no-growable-memory', linker=linker)
            self.assertEqual(memory_limits(out, True)[:2], (0, 0), linker)

    def test_build_ids(self):
        import hashlib
        obj=self.obj('build_id','int result(void){return 42;}')
        for linker in [BINARY,LLD]:
            for style,size in [('fast',16),('sha1',20),('uuid',16),('0x0102abcd',4),('none',0)]:
                out=self.link([obj],'--export=result','--strip-all','--build-id='+style,linker=linker)
                values=self.execute(out,'WebAssembly.Module.customSections(m,"build_id").map(b=>Array.from(new Uint8Array(b)))')
                if not size:
                    self.assertEqual(values,[])
                    continue
                self.assertEqual(values[0][0],size)
                identifier=bytes(values[0][1:])
                self.assertEqual(len(identifier),size)
                if style.startswith('0x'):
                    self.assertEqual(identifier,bytes.fromhex(style[2:]))
                if style in ['fast','uuid']:
                    self.assertEqual(identifier[6]>>4,5 if style=='fast' else 4)
                    self.assertEqual(identifier[8]>>6,2)
                if style=='sha1':
                    contents=out.read_bytes()
                    self.assertTrue(contents.endswith(identifier))
                    contents=contents[:-size]+b' '*size
                    hashes=b''.join(hashlib.sha1(contents[i:i+1024*1024]).digest() for i in range(0,len(contents),1024*1024))
                    self.assertEqual(identifier,hashlib.sha1(hashes).digest())
                again=self.link([obj],'--export=result','--strip-all','--build-id='+style,linker=linker)
                second=self.execute(again,'Array.from(new Uint8Array(WebAssembly.Module.customSections(m,"build_id")[0])).slice(1)')
                self.assertEqual(identifier==bytes(second),style!='uuid')

    def test_target_feature_policy(self):
        def object_with_features(name, entries):
            def blob(b):
                assert len(b)<128
                return bytes([len(b)])+b
            obj=self.dir/(name+'.o')
            feature=blob(b'target_features')+bytes([len(entries)])
            for prefix,feature_name in entries:
                feature+=prefix.encode()+blob(feature_name.encode())
            obj.write_bytes(b'\0asm\1\0\0\0'+bytes([0])+blob(blob(b'linking')+b'\2')+bytes([0])+blob(feature))
            return obj
        used=object_with_features('used',[('+','simd128')])
        banned=object_with_features('banned',[('-','simd128')])
        for linker in [BINARY,LLD]:
            for inputs,flags,success in [
                ([used,banned],[],False),([used,banned],['--no-check-features'],True),
                ([used],['--features='],False),([used],['--features=simd128'],True),
                ([used],['--features=','--extra-features=simd128'],True),
                ([used],['--features=','--no-check-features'],True),
            ]:
                out=self.dir/'features.wasm'
                result=run(linker,'--no-entry',*flags,*inputs,'-o',out,ok=False)
                self.assertEqual(result.returncode==0,success,(linker,inputs,flags,result.stderr))
            # As in current wasm-ld, LLVM 18's required-feature prefix (=) is
            # not a policy, in final and partial links alike.
            required=object_with_features('required',[('=','simd128')])
            for flags in [[],['--no-check-features'],['-r']]:
                result=run(linker,'--no-entry',*flags,required,used,'-o',self.dir/'features.wasm',ok=False)
                self.assertNotEqual(result.returncode,0,(linker,flags))
                self.assertIn('unknown feature policy prefix',result.stderr,(linker,flags))
                # The error names the input once.
                self.assertEqual(result.stderr.count('required.o'),1,(linker,flags,result.stderr))
            archive=self.dir/'required.a'
            archive.unlink(missing_ok=True)
            # An index would make llvm-ar validate this deliberately malformed
            # object before the linker sees it. --whole-archive needs no index.
            run(AR,'rcS',archive,required)
            result=run(linker,'--no-entry','--whole-archive',archive,used,'-o',self.dir/'features.wasm',ok=False)
            self.assertNotEqual(result.returncode,0,linker)
            self.assertEqual(result.stderr.count('required.o'),1,(linker,result.stderr))

    def test_multimemory_feature_marking(self):
        # -mcpu=bleeding-edge marks +multimemory on objects with one memory;
        # wasm-ld links them, and keeps the marking in the output.
        obj=self.obj('multimemory','int result(void){return 42;}','-mmultimemory')
        for linker in [BINARY,LLD]:
            out=self.link([obj],'--export=result',linker=linker)
            self.assertEqual(self.execute(out,'e.result()'),42,linker)
            self.assertIn(b'+\x0bmultimemory',out.read_bytes(),linker)
        # A second memory is still refused.
        imports=section(2,uleb(2)+b''.join(blob(b'env')+blob(name)+b'\x02\x00\x01' for name in [b'm0',b'm1']))
        two=self.dir/'two-memories.o'
        two.write_bytes(b'\0asm\1\0\0\0'+imports+section(0,blob(b'linking')+b'\2'))
        result=run(BINARY,'--no-entry',two,'-o',self.dir/'two.wasm',ok=False)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('multiple input memories are unsupported',result.stderr)

    def test_local_relative_64_bit_data_relocation(self):
        # LLVM 23 writes R_WASM_MEMORY_ADDR_LOCREL_I64 (27) for `.int64 x-d`.
        # Older assemblers cannot, so retype a LOCREL_I32 over 8 bytes. The
        # field is the 64-bit distance to the target, negative here.
        for wide in [False,True]:
            target=f'--target=wasm{64 if wide else 32}-unknown-unknown'
            source=self.dir/'locrel.s'
            source.write_text('\t.section .data.x,"",@\n\t.globl x\n\t.p2align 2\nx:\n\t.int32 5\n\t.size x, 4\n'
                              '\t.section .data.d,"",@\n\t.globl d\n\t.p2align 3\nd:\n\t.int32 x-d+4\n\t.int32 0\n\t.size d, 8\n')
            obj=self.dir/'locrel.o'
            run(CLANG,target,'-c',source,'-o',obj)
            data=bytearray(obj.read_bytes())
            record=data.index(b'reloc.DATA')+len(b'reloc.DATA')+2
            self.assertEqual(data[record],23)
            data[record]=27
            obj.write_bytes(data)
            reader=self.obj('locrel-reader','extern long long d; extern int x; '
                            'long long distance(void){return d;} '
                            'int follow(void){return *(int*)((char*)&d+d-4);}',target)
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            for linker in differential_linkers(wide):
                for inputs in [[obj,reader],[self.partial([obj],linker=BINARY),reader]]:
                    out=self.link(inputs,'--export=distance','--export=follow',*(['-mwasm64'] if wide else []),linker=linker)
                    self.assertEqual(self.execute(out,'[String(e.distance()),e.follow()]'),['-4',5],(linker,wide))

    def test_emit_relocs_symbol_table_matches_wasm_ld(self):
        # As in wasm-ld: global symbols in the order their names first
        # appear, then locals; no explicit names for defined symbols; the
        # indirect function table (hidden, or an undefined NO_STRIP import);
        # the linker's own symbols only when an input names them.
        a = self.obj('relocs_symbols_a', 'typedef int (*fp)(int); static int sq(int x){return x*x;} int inc(int x){return x+1;} '
                     'fp table[] = {sq, inc}; const char *msg = "hello"; int counter = 3; extern int other(int); '
                     'extern int ext_import(int) __attribute__((import_module("m"), import_name("ext_field"))); '
                     'int run(int i){return table[i&1](i) + counter + msg[1] + other(i) + ext_import(i);}')
        b = self.obj('relocs_symbols_b', 'static int cache[64]; int other(int i){cache[i&63]+=i; return cache[i&63];}')
        for inputs in [[a, b], [b, a]]:
            for flags in [[], ['--import-table']]:
                listings = []
                for linker in [BINARY, LLD]:
                    out = self.link(inputs, '--export=run', '--emit-relocs', *flags, linker=linker)
                    listings.append(run('llvm-readobj', '--symbols', '-r', out).stdout.split('\n', 2)[2])
                self.assertEqual(listings[0], listings[1], ([i.name for i in inputs], flags))

    def test_pic_data_and_imports_match_wasm_ld(self):
        # As in wasm-ld, PIC data words hold the address relative to the
        # module's bases (0 for an imported symbol) before
        # __wasm_apply_data_relocs stores it; the import section starts with
        # the memory and table; and a GOT entry is stored without adding 0.
        source = ('static int local = 7; int global_def = 8; extern int ext; int fn(void){return 1;} '
                  'extern int extfn(void); static int sfn(void){return 2;} '
                  'int *ptrs[] = {&local, &global_def, &ext, (int*)&fn, (int*)&extfn, &local+3, (int*)&sfn}; '
                  'int use(void){return *ptrs[0];}')
        hidden = self.obj('pic_words_hidden', source, '-fPIC')
        visible = self.obj('pic_words_visible', source, '-fPIC', '-fvisibility=default')
        for obj, flags in [(hidden, ['--shared', '--export=use']), (visible, ['--shared']), (visible, ['--pie', '--export=use'])]:
            sections = []
            for linker in [BINARY, LLD]:
                out = self.link([obj], IMPORT_DYNAMIC, *flags, linker=linker)
                sections.append({kind: payload for kind, payload in wasm_sections(out.read_bytes()) if kind in (2, 11)})
            self.assertEqual(sections[0][11], sections[1][11], (obj.name, flags))
            if obj == hidden:
                self.assertEqual(sections[0][2], sections[1][2], flags)
        out = self.link([visible], IMPORT_DYNAMIC, '--shared')
        listing = run('llvm-objdump', '-d', out).stdout
        self.assertNotIn('i32.const\t0\n', listing.split('<__wasm_apply_data_relocs>:')[1].split('\n\n')[0].replace(' ', '\t').replace('\t\t', '\t'))

    def test_relocatable_shared_and_import_dynamic_match_wasm_ld(self):
        # As in wasm-ld, -r output defines the memory holding its data, or
        # imports it as env.memory (first) for --import-memory and --shared;
        # -r --shared and -r --unresolved-symbols=import-dynamic add a
        # dylink.0 section with no memory or table yet, at the data's
        # alignment, and refuse absolute addresses (against undefined symbols
        # for import-dynamic). wasm-ld 23 crashes linking -r --shared with
        # data, so that case is checked against bald alone.
        def summary(path):
            sections = list(wasm_sections(path.read_bytes()))
            first = sections[0][1][1:1 + sections[0][1][0]] if sections[0][0] == 0 else None
            imports = []
            for kind, payload in sections:
                if kind != 2:
                    continue
                count, pos = read_leb(payload, 0)
                for _ in range(count):
                    names = []
                    for _ in range(2):
                        length, pos = read_leb(payload, pos)
                        names.append(payload[pos:pos + length].decode()); pos += length
                    kind = payload[pos]; pos += 1
                    imports.append(('.'.join(names), kind))
                    if kind == 0: _, pos = read_leb(payload, pos)
                    elif kind == 1: pos += 1; flags, pos = read_leb(payload, pos); _, pos = read_leb(payload, pos); pos = read_leb(payload, pos)[1] if flags & 1 else pos
                    elif kind == 2: flags, pos = read_leb(payload, pos); _, pos = read_leb(payload, pos); pos = read_leb(payload, pos)[1] if flags & 1 else pos
                    elif kind == 3: pos += 2
                    elif kind == 4: pos += 1; _, pos = read_leb(payload, pos)
            dylink = next((p for k, p in sections if k == 0 and p[1:1 + p[0]] == b'dylink.0'), None)
            return first, imports, any(k == 5 for k, _ in sections), dylink and dylink[1 + dylink[0]:]
        code = self.obj('partial_pic_code', 'int other(int); int call(int x){return other(x)+1;}', '-fPIC')
        data = self.obj('partial_pic_data', 'long long wide = 5; int narrow = 2; int get(void){return narrow;}', '-fPIC')
        absolute = self.obj('partial_absolute', 'extern int far; int read(void){return far;}')
        for linker in [BINARY, LLD]:
            plain = summary(self.partial([code], linker=linker))
            self.assertNotIn(('env.memory', 2), plain[1], linker)
            self.assertNotIn(('env.__linear_memory', 2), plain[1], linker)
            self.assertTrue(plain[2], linker)
            for flags in [['--shared'], ['--import-memory'], ['--unresolved-symbols=import-dynamic']]:
                first, imports, memory, dylink = summary(self.partial([code], *flags, linker=linker))
                self.assertEqual(imports[0] == ('env.memory', 2), flags != ['--unresolved-symbols=import-dynamic'], (linker, flags, imports))
                self.assertEqual(memory, flags == ['--unresolved-symbols=import-dynamic'], (linker, flags))
                self.assertEqual(first == b'dylink.0', flags != ['--import-memory'], (linker, flags))
                if flags != ['--import-memory']:
                    self.assertEqual(dylink, bytes([1, 4, 0, 0, 0, 0]), (linker, flags))
            dylink = summary(self.partial([data], '--unresolved-symbols=import-dynamic', linker=linker))[3]
            self.assertEqual(dylink, bytes([1, 4, 0, 3, 0, 0]), linker)
            for flags in [['--shared'], ['--unresolved-symbols=import-dynamic']]:
                result = run(linker, '-r', *flags, absolute, '-o', self.dir/'partial.o', ok=False)
                self.assertNotEqual(result.returncode, 0, (linker, flags))
                self.assertIn('relocation R_WASM_MEMORY_ADDR_LEB cannot be used against symbol `far`; recompile with -fPIC',
                              result.stderr, (linker, flags))
        first, imports, memory, dylink = summary(self.partial([data], '--shared'))
        self.assertEqual((first, imports[0], memory, dylink), (b'dylink.0', ('env.memory', 2), False, bytes([1, 4, 0, 3, 0, 0])))
        # Its dylink.0 makes the output a dynamic object to both linkers.
        dynamic = self.partial([data], '--unresolved-symbols=import-dynamic')
        for linker in [BINARY, LLD]:
            result = run(linker, '--no-entry', dynamic, '-o', self.dir/'static.wasm', ok=False)
            self.assertIn('attempted static link of dynamic object', result.stderr, linker)

    def test_relocatable_option_diagnostics_match_wasm_ld(self):
        obj=self.obj('partial_options','int result(void){return 42;}')
        for flags,message in [
            (['--entry=result'],'entry point specified for relocatable output file'),
            (['--gc-sections'],'-r and --gc-sections may not be used together'),
            (['--compress-relocations','--strip-debug'],'-r -and --compress-relocations may not be used together'),
            (['--shared-memory'],'-r and --shared-memory may not be used together'),
            (['--global-base=1024'],'-r and --global-base may not by used together'),
            (['-pie'],'-r and -pie may not be used together'),
            (['--export-table','--entry=result'],'--relocatable is incompatible with --export-table'),
            (['--growable-table'],'--relocatable is incompatible with --growable-table'),
            (['--export=missing'],'symbol exported via --export not found: missing'),
        ]:
            for linker in [BINARY,LLD]:
                result=run(linker,'-r',*flags,obj,'-o',self.dir/'partial.o',ok=False)
                self.assertNotEqual(result.returncode,0,(linker,flags))
                self.assertIn(message,result.stderr,(linker,flags))
                # Only the table diagnostics are reported when they apply.
                if '--export-table' in flags:
                    self.assertNotIn('entry point',result.stderr,linker)
        # Like a final link, a partial one leaves a missing export to the
        # unresolved-symbol policy.
        for linker in [BINARY,LLD]:
            run(linker,'-r','--export=missing','--allow-undefined',obj,'-o',self.dir/'partial.o')
            result=run(linker,'-r','--export=missing','--warn-unresolved-symbols',obj,'-o',self.dir/'partial.o')
            self.assertIn('warning: symbol exported via --export not found: missing',result.stderr,linker)

    def test_keep_synthesized_metadata_when_stripping(self):
        obj=self.obj('metadata', 'int result(void){return 42;}')
        for linker in [BINARY,LLD]:
            for section in ['name','producers','target_features']:
                for partial in [False,True]:
                    flags=['--strip-all','--keep-section='+section]
                    inputs=[self.partial([obj],*flags,linker=linker)] if partial else [obj]
                    out=self.link(inputs,'--export=result',*flags,linker=linker)
                    self.assertEqual(self.execute(out,
                        'WebAssembly.Module.customSections(m,'+json.dumps(section)+').length'),1)

    def test_mergeable_strings_and_suffixes(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            compiler=['--target=wasm64'] if wide else []
            a=self.obj('string_a','const char *a(void){return "prefixsuffix";}',*compiler)
            b=self.obj('string_b','const char *b(void){return "prefixsuffix";}',*compiler)
            c=self.obj('string_c','const char *c(void){return "suffix";}',*compiler)
            d=self.obj('string_d','const char *d(void){return "prefixsuffix"+6;}',*compiler)
            for partial in [False,True]:
                inputs=[self.partial([a,b,c,d],'-O0')] if partial else [a,b,c,d]
                for level in [0,1,2]:
                    flags=['--export='+n for n in ['a','b','c','d']]+['-O'+str(level)]+(['-mwasm64'] if wide else [])
                    self.compare(inputs,flags,'[e.a()==e.b(),e.c()==e.a()+6'+('n' if wide else '')+',e.d()==e.a()+6'+('n' if wide else '')+']',
                        [level>0,level>0,level>0])
            combined=self.partial([a,b,c,d],'-O1',*(['-mwasm64'] if wide else []),linker=LLD)
            self.compare([combined],['--export='+n for n in ['a','b','c','d']]+(['-mwasm64'] if wide else []),
                '[e.a()==e.b(),e.c()==e.d()]',[True,True])

    def test_data_merging_and_zero_fill(self):
        obj = self.obj('segments', 'int a=20,b=22; int zeros[16384]; int result(void){return a+b+zeros[0]+zeros[16383];}')
        for linker in [BINARY,LLD]:
            sizes=[]
            for merge in [False,True]:
                out=self.link([obj],'--export=result',
                    '--merge-data-segments' if merge else '--no-merge-data-segments',linker=linker)
                self.assertEqual(self.execute(out,'e.result()'),42)
                sizes.append(out.stat().st_size)
            self.assertLess(sizes[1],sizes[0])
            self.assertLess(max(sizes),2000)

    def test_undefined_error_limit_and_warning_color(self):
        obj=self.obj('missing_many','extern int missing_a(void), missing_b(void), missing_c(void); int result(void){return missing_a()+missing_b()+missing_c();}')
        for linker in [BINARY,LLD]:
            for limit,expected in [(1,1),(2,2),(0,3)]:
                out=self.dir/'missing.wasm';out.write_bytes(b'previous')
                result=run(linker,'--no-entry','--export=result','--error-limit='+str(limit),obj,'-o',out,ok=False)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(result.stderr.count('undefined symbol:'),expected)
                self.assertEqual(out.read_bytes(),b'previous')
            for mode,color in [('always',True),('never',False)]:
                result=run(linker,'--no-entry','--export=result','--warn-unresolved-symbols','--color-diagnostics='+mode,obj,'-o',self.dir/'warnings.wasm')
                self.assertEqual('\x1b[' in result.stderr,color)

    def test_duplicate_and_signature_errors_preserve_output(self):
        a = self.obj('a', 'int value(void) { return 42; }')
        b = self.obj('b', 'int value(void) { return 1; }')
        c = self.obj('c', 'extern int value(int); int result(void) { return value(1); }')
        out = self.dir/'output.wasm'
        out.write_bytes(b'keep me')
        for inputs, expected in [([a,b], 'duplicate symbol'), ([a,c], 'function signature mismatch')]:
            p = run(BINARY, '--no-entry', '--fatal-warnings', *inputs, '-o', out, ok=False)
            self.assertNotEqual(p.returncode, 0, f"expected {expected}: {p.stderr}")
            self.assertIn(expected, p.stderr)
            self.assertEqual(out.read_bytes(), b'keep me')

    def test_wrap_native_lto_archives_and_partial(self):
        for mode in [None,'full','thin']:
            flags=['-flto='+mode] if mode else []
            original=self.obj('wrap_original','int value(int x){return x+1;}',*flags)
            caller=self.obj('wrap_caller','extern int value(int); int (*pointer)(int)=value; int result(void){return value(20);} int indirect(void){return pointer(20);}',*flags)
            wrapper=self.obj('wrap_wrapper','extern int __real_value(int); int __wrap_value(int x){return __real_value(x)*2;}',*flags)
            late=self.obj('wrap_later','extern int value(int); int later(void){return value(1);}')
            archive=self.dir/'wrap.a';run(AR,'rcs',archive,original,wrapper)
            for linker in [BINARY,LLD]:
                for inputs in [[original,caller,wrapper],[caller,archive]]:
                    out=self.link(inputs,'--wrap=value','--export=result','--export=indirect',linker=linker)
                    self.assertEqual(self.execute(out,'[e.result(),e.indirect()]'),[42,42],(mode,linker))
                    partial=self.partial(inputs,'--wrap=value',linker=linker)
                    self.compare([partial,late],['--export=result','--export=indirect','--export=later'],
                        '[e.result(),e.indirect(),e.later()]',[42,42,2])

    def test_members_only_unextracted_members_need_stay_out(self):
        # -u g comes after the inputs in wasm-ld, by when the member
        # extracted for f defines g, so the archive's first provider of g is
        # not extracted, nor the member defining the h it needs (which
        # duplicates x). Bald selected both and reported x as a duplicate.
        main = self.obj('unreached_main', 'int f(void); int result(void){return f();}')
        first = self.obj('unreached_first', 'int h(void); __attribute__((weak)) int g(void){return 5+h();}')
        for flags in ([], ['-flto']):
            needed = self.obj('unreached_needed', 'int h(void){return 1;} int x(void){return 2;}', *flags)
            later = self.obj('unreached_later', 'int f(void){return 3;} __attribute__((weak)) int g(void){return 4;} int x(void){return 9;}', *flags)
            archive = self.dir/'unreached.a'
            archive.unlink(missing_ok=True)
            run(AR, 'rcs', archive, first, needed, later)
            for linker in (BINARY, LLD):
                why = self.dir/'unreached.tsv'
                out = self.link([main, archive], '--export=result', '--undefined=g', f'--why-extract={why}', linker=linker)
                self.assertEqual(self.execute(out, 'e.result()'), 3, (flags, linker))
                self.assertEqual(why.read_text().splitlines()[1:], [f'{main}\t{archive}(unreached_later.o)\tf'], (flags, linker))

    def test_real_reference_extracts_no_wrapped_member(self):
        # As in wasm-ld, a reference to __real_value does not extract the
        # archive member defining value, so that member's duplicate of the
        # wrapper's `shared` is no error. wasm-ld then calls an arbitrary
        # function for __real_value; Bald's call traps.
        for flags in ([], ['-flto']):
            wrapper = self.obj('real_lazy_wrapper', 'int __real_value(void); int shared(void){return 1;} int __wrap_value(void){return __real_value()+shared();}', *flags)
            original = self.obj('real_lazy_original', 'int value(void){return 2;} int shared(void){return 3;}', *flags)
            archive = self.dir/'real_lazy.a'
            archive.unlink(missing_ok=True)
            run(AR, 'rcs', archive, original)
            for inputs in ([wrapper, archive], [archive, wrapper]):
                why = self.dir/'real_lazy.tsv'
                rows = []
                for linker in (BINARY, LLD):
                    self.link(inputs, '--wrap=value', '--export=__wrap_value', f'--why-extract={why}', linker=linker)
                    rows.append(why.read_text())
                self.assertEqual(rows[0], rows[1], (flags, inputs))
                out = self.link(inputs, '--wrap=value', '--export=__wrap_value')
                self.assertEqual(self.execute(out, '(()=>{try{return e.__wrap_value()}catch(x){return x instanceof WebAssembly.RuntimeError?"trap":String(x)}})()'), 'trap')

    def test_wrapped_entry_is_the_definition_before_wrapping(self):
        # wasm-ld finds the entry before applying --wrap: it exports the
        # wrapped definition under the entry's name, keeps the wrapper, and
        # links without one; an --export of the name exports the wrapper.
        target = self.obj('entry_target', 'int f(void){return 1;}')
        wrapper = self.obj('entry_wrapper', 'int __wrap_f(void){return 2;}')
        listing = ('const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
                   'const e=new WebAssembly.Instance(m).exports;'
                   'console.log(JSON.stringify(Object.keys(e).filter(n=>n!=="memory").sort().map(n=>[n,e[n]()])))')
        for inputs, flags, expected in [
            ([target, wrapper], [], [['f', 1]]),
            ([target], [], [['f', 1]]),
            ([target, wrapper], ['--export=f'], [['__wrap_f', 2], ['f', 1]]),
        ]:
            outputs = []
            for linker in [BINARY, LLD]:
                out = self.dir/'entry.wasm'
                run(linker, '--entry=f', '--wrap=f', *flags, *inputs, '-o', out)
                outputs.append(json.loads(run(NODE, '-e', listing, out).stdout))
            self.assertEqual(outputs, [expected, expected], flags)
        for linker in [BINARY, LLD]:
            result = run(linker, '--entry=f', '--wrap=f', '--export=f', target, '-o', self.dir/'entry.wasm', ok=False)
            self.assertIn('symbol exported via --export not found: f', result.stderr, linker)

    def test_wrapped_definition_may_differ_from_the_wrapper_signature(self):
        # wasm-ld accepts a wrapped function whose only definition has
        # another signature than the wrapper. Calls whose signature does
        # not match what they reach become trapping stubs, so the module
        # stays valid.
        main = self.obj('wrap_sig_main', 'int value(void); int result(void){return value();}')
        wrapper = self.obj('wrap_sig_wrapper', 'int __real_value(void); int __wrap_value(void){return __real_value()+1000;}')
        original = self.obj('wrap_sig_original', 'long long v(long long a) __asm__("value"); long long v(long long a){return a+90;} long long call_v(void){return v(5);}')
        for inputs in ([main, wrapper, original], [original, wrapper, main]):
            for linker in (BINARY, LLD):
                run(linker, '--no-entry', '--export=result', '--export=call_v', '--wrap=value', *inputs, '-o', self.dir/'wrap_sig.wasm')
            out = self.link(inputs, '--export=result', '--export=call_v', '--wrap=value')
            self.assertEqual(self.execute(out, '[(()=>{try{return e.result()}catch(x){return x instanceof WebAssembly.RuntimeError?"trap":String(x)}})(),Number(e.call_v())]'), ['trap', 95])

    def test_wrapper_defined_in_selected_bitcode_extracts_no_other_member(self):
        # Once a bitcode member defines the wrapper, a second member that
        # also defines it is not selected (Bald used to select it, find
        # wasm-ld never extracts it, return it and select it again forever).
        original = self.obj('wrap_twice_original', 'int value(void){return 1;}', '-flto')
        caller = self.obj('wrap_twice_caller', 'int value(void); int result(void){return value();}')
        wrappers = [self.obj(f'wrap_twice_{n}', f'int __real_value(void); int __wrap_value(void){{return __real_value()+{n};}}', '-flto')
                    for n in (10, 20)]
        archive = self.dir/'wrap_twice.a'
        run(AR, 'rcs', archive, original, *wrappers)
        for linker in (BINARY, LLD):
            out = self.dir/'wrap_twice.wasm'
            extra = shlex.split(os.environ.get('BALD_WASM_ARGS', '')) if linker == BINARY else []
            subprocess.run([linker, *extra, '--no-entry', '--wrap=value', '--export=result', caller, archive, '-o', out],
                           check=True, capture_output=True, timeout=60)
            self.assertEqual(self.execute(out, 'e.result()'), 11, linker)

    def test_lto_wrap_preserves_unrelated_optimization(self):
        for mode in ['full', 'thin']:
            flags = ['-flto='+mode]
            calc = self.obj('calc', 'int calc(void){return 42;} int target(void){return 1;}', *flags)
            caller = self.obj('caller', 'int calc(void),target(void); int answer(void){return calc();} int wrapped(void){return target();}', *flags)
            wrapper = self.obj('wrapper', 'int __wrap_target(void){return 99;}', *flags)
            out = self.link([calc, caller, wrapper], '--wrap=target', '--export=answer', '--export=wrapped')
            self.assertEqual(self.execute(out, '[e.answer(),e.wrapped()]'), [42, 99])
            # Inspect the exported body: no call to calc may survive wrapping.
            raw = out.read_bytes()
            pos = 8
            def leb():
                nonlocal pos
                value = shift = 0
                while True:
                    byte = raw[pos]; pos += 1
                    value |= (byte & 127) << shift
                    if byte < 128: return value
                    shift += 7
            answer = None
            bodies = []
            while pos < len(raw):
                section = raw[pos]; pos += 1
                size = leb(); end = pos + size
                if section == 7:
                    for _ in range(leb()):
                        size = leb(); name = raw[pos:pos+size]; pos += size
                        kind = raw[pos]; pos += 1
                        index = leb()
                        if name == b'answer':
                            self.assertEqual(kind, 0)
                            answer = index
                elif section == 10:
                    for _ in range(leb()):
                        size = leb(); bodies.append(raw[pos:pos+size]); pos += size
                pos = end
            self.assertIsNotNone(answer)
            self.assertEqual(bodies[answer], b'\x00\x41\x2a\x0b')

    def test_lto_escaped_symbol_names_and_wrapping(self):
        for width in [32,64]:
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ['full','thin']:
                flags = ['--target=wasm'+str(width), '-flto='+mode]
                caller = self.obj('escaped_caller', 'extern int target(int) __asm__("raw.name"); int result(void){return target(5);}', *flags)
                original = self.obj('escaped_original', 'int target(int) __asm__("raw.name"); int target(int x){return x+30;}', *flags)
                wrapper = self.obj('escaped_wrapper', 'extern int real(int) __asm__("__real_raw.name"); int wrapped(int) __asm__("__wrap_raw.name"); int wrapped(int x){return real(x)+7;}', *flags)
                archive = self.dir/'escaped.a'
                archive.unlink(missing_ok=True)
                run(AR, 'rcs', archive, original, wrapper)
                for linker in [BINARY,LLD]:
                    for wrapped in [False,True]:
                        out = self.link([caller,archive], '--export=result',
                                        *(['--wrap=raw.name'] if wrapped else []),
                                        *(['-mwasm64'] if width == 64 else []), linker=linker)
                        self.assertEqual(self.execute(out, 'e.result()'), 42 if wrapped else 35)

    def test_wrap_exports_and_missing_wrapper(self):
        original=self.obj('wrap_original','int value(int x){return x+1;}')
        wrapper=self.obj('wrap_wrapper','extern int __real_value(int); int __wrap_value(int x){return __real_value(x)*2;}')
        for linker in [BINARY,LLD]:
            for requested,export,expected in [('value','__wrap_value',42),('__real_value','value',21),('__wrap_value','__wrap_value',42)]:
                out=self.link([original,wrapper],'--wrap=value','--export='+requested,linker=linker)
                self.assertEqual(self.execute(out,'e['+json.dumps(export)+'](20)'),expected)
            # The original body keeps its own name; only references move.
            out=self.link([original,wrapper],'--wrap=value','--export=__wrap_value',linker=linker)
            self.assertEqual(sorted(self.function_names(out).values()),['__wrap_value','value'],linker)
            # So does it in a relocatable link.
            partial=self.partial([original,wrapper],'--wrap=value',linker=linker)
            self.assertEqual(sorted(self.function_names(partial).values()),['__wrap_value','value'],linker)
            failed=run(linker,'--no-entry','--wrap=value','--export=value',original,'-o',self.dir/'missing.wasm',ok=False)
            self.assertNotEqual(failed.returncode,0)
            # The wrapped name looks up the missing wrapper.
            self.assertIn('symbol exported via --export not found: value',failed.stderr)
            # Nothing calls the missing wrapper: --export-all exports the
            # original body under its name, and other export policies link.
            for flags in [['--export-all'],['--export-if-defined=value'],['--export=value','--allow-undefined']]:
                out=self.link([original],'--wrap=value',*flags,linker=linker)
                names=json.loads(run(NODE,'-e','const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
                    'console.log(JSON.stringify([WebAssembly.Module.imports(m).length,WebAssembly.Module.exports(m).map(e=>e.name)]))',out).stdout)
                self.assertEqual(names[0],0,(linker,flags))
                self.assertEqual('value' in names[1],flags==['--export-all'],(linker,flags))
                self.assertNotIn('__wrap_value',names[1],(linker,flags))
            out=self.link([original],'--wrap=absent','--export=value',linker=linker)
            self.assertEqual(self.execute(out,'e.value(41)'),42)

    def test_missing_wrapper_blames_its_callers(self):
        # wasm-ld names each object that calls a wrapped function whose
        # __wrap_ symbol nothing defines, not a linker-made stand-in.
        original=self.obj('blame_original','void value(void){}')
        first=self.obj('blame_first','void value(void); void first(void){value();}')
        pointer=self.obj('blame_pointer','void value(void); void (*pointer)(void)=value;')
        late=self.obj('blame_late','void value(void); void late(void){value();}')
        archive=self.dir/'blame.a';run(AR,'rcs',archive,late)
        def report(linker,*flags):
            result=run(linker,'--wrap=value','--export=first','--export=pointer',*flags,
                pointer,first,original,archive,'-u','late','--export=late','-o',self.dir/'blame.wasm',ok=False)
            lines=[re.sub(r'^.*?((?:\S+: )?undefined symbol:)',r'\1',line)
                for line in result.stderr.splitlines() if 'undefined symbol:' in line]
            return result.returncode!=0,list(dict.fromkeys(lines)),'warning' in result.stderr
        for flags in [['--no-entry'],['--no-entry','--unresolved-symbols=report-all'],
                ['--no-entry','--warn-unresolved-symbols'],['--no-entry','--unresolved-symbols=ignore-all']]:
            expected=report(LLD,*flags)
            self.assertEqual(report(BINARY,*flags),expected,flags)
            if flags[-1]!='--unresolved-symbols=ignore-all':
                self.assertEqual(expected[1],[f'{n}: undefined symbol: __wrap_value'
                    for n in [pointer,first,f'{archive}(blame_late.o)']],flags)

    def test_wraps_map_the_symbols_before_any_wrapping(self):
        # wasm-ld maps every --wrap from the unwrapped symbols at once: with
        # --wrap=foo --wrap=__wrap_foo, foo reaches the __wrap_foo body and
        # only references to __wrap_foo move on to __wrap___wrap_foo.
        original=self.obj('chain_original','int foo(void){return 7;}')
        wrapper=self.obj('chain_wrapper','int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}')
        caller=self.obj('chain_caller','int foo(void); int call_foo(void){return foo();}')
        direct=self.obj('chain_direct','int __wrap_foo(void); int call_wrap(void){return __wrap_foo();}')
        imports='{env:{__wrap___wrap_foo:()=>100}}'
        for order in [['--wrap=foo','--wrap=__wrap_foo'],['--wrap=__wrap_foo','--wrap=foo']]:
            self.compare([original,wrapper,caller],[*order,'--export=call_foo'],'e.call_foo()',17)
            self.compare([original,wrapper,caller,direct],[*order,'--export=call_foo','--export=call_wrap','--allow-undefined'],
                         '[e.call_foo(),e.call_wrap()]',[17,100],imports)

    def test_wrap_applies_only_to_names_present_when_reached(self):
        # wasm-ld takes each --wrap in turn and wraps a name only if its
        # symbol table holds it then: a name that only a later --wrap's
        # extracted wrapper references stays unwrapped.
        use=self.obj('wrap_late_use','int a(void); int call_a(void){return a();}')
        real=self.obj('wrap_late_real','int a(void){return 9;}')
        user=self.obj('wrap_late_user','int d(void); int __wrap_a(void){return d();}')
        wrapper=self.obj('wrap_late_wrapper','int __wrap_d(void){return 3;}')
        archive=self.dir/'wrap_late.a'
        run(AR,'rcs',archive,user,wrapper)
        imports='{env:{d:()=>100}}'
        for order,expected in [(['--wrap=d','--wrap=a'],100),(['--wrap=a','--wrap=d'],3)]:
            self.compare([use,real,archive],[*order,'--export=call_a','--allow-undefined'],'e.call_a()',expected,imports)
        for linker in [BINARY,LLD]:
            failed=run(linker,'--no-entry','--wrap=d','--wrap=a','--export=call_a',use,real,archive,'-o',self.dir/'late.wasm',ok=False)
            self.assertNotEqual(failed.returncode,0,linker)
            self.assertIn('undefined symbol: d',failed.stderr)

    def test_wrap_extracts_wrappers_in_command_line_order(self):
        # wasm-ld adds each --wrap's symbols in command-line order, so the
        # archive members defining the wrappers, and their data, follow it.
        main = self.obj('wrap_order_main', 'long a(void), b(void), c(void); long run(int k) { return k == 0 ? a() : k == 1 ? b() : c(); }')
        defs = self.obj('wrap_order_defs', 'long a(void) { return 1; } long b(void) { return 2; } long c(void) { return 3; }')
        members = [self.obj(f'wrap_order_{n}', f'long __real_{n}(void); int {n}data[4] = {{{i}}}; '
                            f'long __wrap_{n}(void) {{ return (long){n}data * 8 + __real_{n}(); }}')
                   for i, n in enumerate('abc', 1)]
        archive = self.dir/'wrap_order.a'
        run(AR, 'rcs', archive, members[2], members[0], members[1])
        expression = '[0,1,2].map(k=>e.run(k))'
        for order in (['b','a','c'], ['c','b','a']):
            for inputs in ([main, defs, archive], [archive, main, defs]):
                flags = ['--export=run', *(f'--wrap={n}' for n in order)]
                expected = self.execute(self.link(inputs, *flags, linker=LLD), expression)
                self.assertEqual(self.execute(self.link(inputs, *flags), expression), expected, (order, inputs))

    def test_variant_diagnostics_precede_ordinary_duplicates(self):
        # A later signature-variant group has a duplicate of its own. Variant
        # analysis must still run before reporting the earlier ordinary pair.
        for wide in [False, True]:
            target = ['--target=wasm64'] if wide else []
            flags = ['-mwasm64'] if wide else []
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            a = self.obj('precedence_a', 'int early(void){return 1;} int late(int x){return x;}', '-O0', *target)
            b = self.obj('precedence_b', 'int early(void){return 2;} int late(void){return 3;}', '-O0', *target)
            c = self.obj('precedence_c', 'int late(void){return 4;}', '-O0', *target)
            for partial in [False, True]:
                out = self.dir/('precedence.o' if partial else 'precedence.wasm')
                mode = ['-r'] if partial else ['--no-entry', '--export=early']
                out.write_bytes(b'preserved')
                failed = run(BINARY, *flags, *mode, a, b, c, '-o', out, ok=False)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('duplicate symbol late', failed.stderr)
                self.assertNotIn('duplicate symbol early', failed.stderr)
                self.assertEqual(out.read_bytes(), b'preserved')
                for policy, expected in [('--noinhibit-exec', 2), ('--allow-multiple-definition', 1)]:
                    linked = run(BINARY, *flags, *mode, policy, a, b, c, '-o', out)
                    if policy == '--noinhibit-exec':
                        self.assertLess(linked.stderr.index('duplicate symbol late'),
                                        linked.stderr.index('duplicate symbol early'))
                    else:
                        self.assertNotIn('duplicate symbol', linked.stderr)
                    runtime = self.link([out], *flags, '--export=early') if partial else out
                    self.assertEqual(self.execute(runtime, 'e.early()'), expected)

    def test_competing_signature_definitions(self):
        for weak in [False,True]:
            a=self.obj('variant_a',('__attribute__((weak)) ' if weak else '')+'int value(int x){return x+1;} int good(void){return value(41);}', '-O0')
            b=self.obj('variant_b','int value(void){return 9;} int bad(void){return value();}', '-O0')
            decl=self.obj('variant_decl','extern int value(void); int caller(void){return value();}', '-O0')
            for objects in [[a,b],[b,a],[decl,a,b],[decl,b,a]]:
                probe=run(LLD,'--no-entry','--export=good','--export=bad',*objects,'-o',self.dir/'probe.wasm',ok=False)
                if probe.returncode:
                    failed=run(BINARY,'--no-entry','--export=good','--export=bad',*objects,'-o',self.dir/'probe.wasm',ok=False)
                    self.assertNotEqual(failed.returncode,0)
                    self.assertIn('duplicate symbol',failed.stderr)
                    continue
                for partial in [False,True]:
                    results=[]
                    # Verify bald's partial object with both consumers.
                    inputs=[self.partial(objects)] if partial else objects
                    for linker in [BINARY,LLD]:
                        flags=['--export=good','--export=bad']+(['--export=caller'] if decl in objects else [])
                        if not partial: flags+=['--export=value']
                        out=self.link(inputs,*flags,linker=linker)
                        results.append(self.execute(out,
                            '[... ["good","bad","caller"].filter(n=>e[n]).map(n=>{try{return e[n]()}catch(x){return x instanceof WebAssembly.RuntimeError?"trap":"other"}}),typeof e.value]'))
                    self.assertEqual(results[0],results[1],(weak,objects,partial,results))

    def test_weak_signature_variants_keep_the_definition_met_first(self):
        # wasm-ld meets an object's weak definition before those of the
        # members its later references extract, and keeps it although the
        # members are listed first; only the other signature becomes a stub.
        bar=self.obj('first_met_bar','__attribute__((weak)) int foo(void){return 2;} int baz(void); int bar(void){return baz();}','-O0')
        baz=self.obj('first_met_baz','__attribute__((weak)) long long foo(long long x){return x+5;} int baz(void){return 0;}','-O0')
        main=self.obj('first_met_main','__attribute__((weak)) int foo(void){return 1;} int bar(void); int use(void){return bar()+foo();}','-O0')
        archive=self.dir/'first_met.a'
        run(AR,'rcs',archive,bar,baz)
        for inputs in [[archive,main],[main,archive]]:
            self.compare(inputs,['--export=use'],'e.use()',1)

    def test_competing_signature_pointers_and_three_variants(self):
        import itertools
        for bindings in [(False,False,False),(True,False,True),(True,True,True)]:
            specs=[('a','int value(int x){return x+1;}','int','int','41'),
                   ('b','int value(void){return 9;}','int','void',''),
                   ('c','double value(double x){return x+0.5;}','double','double','1.0')]
            objs=[]
            for weak,(label,definition,result,params,arg) in zip(bindings,specs):
                code=('__attribute__((weak)) ' if weak else '')+definition
                code+=f'{result} {label}(void){{return value({arg});}} {result} (*{label}_ptr)({params})=value; int {label}_address(void){{return {label}_ptr!=0;}}'
                objs.append(self.obj(label,code,'-O0'))
            for inputs in itertools.permutations(objs):
                for flags in [[],['--strip-all','--compress-relocations']]:
                    results=[]
                    for linker in [BINARY,LLD]:
                        out=self.dir/'variants.wasm'
                        linked=run(linker,'--no-entry','--export-all',*flags,*inputs,'-o',out,ok=False)
                        if linked.returncode:
                            self.assertIn('duplicate symbol',linked.stderr)
                            results.append('duplicate')
                        else:
                            results.append(self.execute(out,
                                '[... ["a","b","c"].map(n=>{try{return e[n]()}catch(x){return "trap"}}),e.a_address(),e.b_address(),e.c_address()]'))
                    self.assertEqual(results[0],results[1],(bindings,inputs,flags,results))

    def test_signature_mismatch_stubs_keep_valid_callers(self):
        definition=self.obj('signature_def','int value(int x){return x+1;}')
        good=self.obj('signature_good','extern int value(int); int good(void){return value(41);}')
        bad=self.obj('signature_bad','extern int value(void); int bad(void){return value();} int (*p)(void)=value; int indirect(void){return p();} int address(void){return p!=0;}','-g')
        other=self.obj('signature_other','extern double value(double); double other(void){return value(1.0);}')
        expression='[e.good(),e.value(41),e.address(),... [e.bad,e.indirect,e.other].map(f=>{try{f();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})]'
        for linker in [BINARY,LLD]:
            for flags in [[],['--strip-all','--compress-relocations']]:
                out=self.dir/'mismatch.wasm'
                result=run(linker,'--no-entry','--export=good','--export=bad','--export=indirect','--export=address','--export=other','--export=value',*flags,definition,good,bad,other,'-o',out)
                self.assertIn('function signature mismatch',result.stderr)
                self.assertEqual(self.execute(out,expression),[42,42,0,True,True,True],(linker,flags))
        result=run(BINARY,'--no-entry','--export=bad','--no-warnings',definition,bad,'-o',out)
        self.assertNotIn('warning:',result.stderr)
        self.assertEqual(self.execute(out,'(()=>{try{e.bad();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()'),True)

    def test_signature_mismatch_lto_and_partial_inputs(self):
        bad=self.obj('bad_partial','extern int value(void); int bad(void){return value();}')
        for lto in [[],['-flto'],['-flto=thin']]:
            definition=self.obj('definition_lto','int value(int x){return x+1;}',*lto)
            for caller in [bad,self.partial([bad])]:
                out=self.link([definition,caller],'--export=value','--export=bad')
                self.assertEqual(self.execute(out,'[e.value(41),(()=>{try{e.bad();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()]'),[42,True])

    def test_signature_mismatch_partial_recovery(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            target=['--target=wasm64-unknown-unknown'] if wide else []
            link_flags=['-mwasm64'] if wide else []
            definition=self.obj('partial_signature_def','int value(int x){return x+1;}',*target)
            bad=self.obj('partial_signature_bad','''extern int value(void);
int bad(void){return value();} int (*volatile p)(void)=value;
int indirect(void){return p();} int address(void){return p!=0;}''','-g',*target)
            for producer in differential_linkers(wide):
                partial=self.dir/'signature-partial.o'
                result=run(producer,'-r',*link_flags,definition,bad,'-o',partial)
                self.assertIn('function signature mismatch',result.stderr)
                for consumer in differential_linkers(wide):
                    for flags in [[],['--strip-all','--compress-relocations']]:
                        out=self.link([partial],*link_flags,*flags,'--export=value','--export=bad','--export=indirect','--export=address','--fatal-warnings',linker=consumer)
                        self.assertEqual(self.execute(out,'[e.value(41),e.address(),... [e.bad,e.indirect].map(f=>{try{f();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})]'),[42,1,True,True])
                partial.write_bytes(b'previous')
                result=run(producer,'-r','--fatal-warnings',*link_flags,definition,bad,'-o',partial,ok=False)
                self.assertNotEqual(result.returncode,0)
                self.assertEqual(partial.read_bytes(),b'previous')
                if producer == BINARY:
                    result=run(producer,'-r','--no-warnings',*link_flags,definition,bad,'-o',partial)
                    self.assertNotIn('warning:',result.stderr)

    def test_signature_mismatch_shared_memory64(self):
        for wide in [False,True]:
            compile_flags=['-fPIC','-fvisibility=default',*(['--target=wasm64-unknown-unknown'] if wide else [])]
            definition=self.obj('definition_pic','int value(int x){return x+1;}',*compile_flags)
            bad=self.obj('bad_pic','extern int value(void); int bad(void){return value();} int (*p)(void)=value; int indirect(void){return p();}',*compile_flags)
            for linker in differential_linkers(wide):
                out=self.link([definition,bad],'--shared','--export=__wasm_call_ctors',*(['-mwasm64'] if wide else []),linker=linker)
                self.assertEqual(self.shared_execute(out,'[a.value(41),b.value(41),... [a.bad,a.indirect,b.bad,b.indirect].map(f=>{try{f();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})]',memory64=wide),[42,42,True,True,True,True])

    def test_signature_mismatch_address_only(self):
        definition=self.obj('address_def','int value(int x){return x+1;}')
        caller=self.obj('address_user','''extern void value(void);
void (*volatile p)(void)=value;
int indirect(void){return ((int (*)(int))p)(41);}
void (*address(void))(void){return value;}''','-g')
        flags=['--export=indirect','--export=address']
        expression='[e.indirect(),e.address()>0]'
        for inputs in [[definition,caller],[caller,definition]]:
            for linker in [BINARY,LLD]:
                for extra in [[],['--strip-all','--compress-relocations']]:
                    out=self.dir/'address.wasm'
                    result=run(linker,'--no-entry','--fatal-warnings',*flags,*extra,*inputs,'-o',out)
                    self.assertNotIn('signature mismatch',result.stderr)
                    self.assertEqual(self.execute(out,expression),[42,True])
                partial=self.dir/'address-partial.o'
                run(linker,'-r','--fatal-warnings',*inputs,'-o',partial)
                for final_linker in [BINARY,LLD]:
                    out=self.link([partial],*flags,'--fatal-warnings',linker=final_linker)
                    self.assertEqual(self.execute(out,expression),[42,True])

    def test_signature_mismatch_address_only_shared_memory64(self):
        for wide in [False,True]:
            compile_flags=['-fPIC','-fvisibility=default',*(['--target=wasm64-unknown-unknown'] if wide else [])]
            definition=self.obj('address_pic_def','int value(int x){return x+1;}',*compile_flags)
            caller=self.obj('address_pic_user','''extern void value(void);
void (*volatile p)(void)=value;
int indirect(void){return ((int (*)(int))p)(41);}
void (*address(void))(void){return value;}''',*compile_flags)
            for linker in differential_linkers(wide):
                out=self.dir/'address-shared.wasm'
                result=run(linker,'--no-entry','--shared','--export=__wasm_call_ctors',*(['-mwasm64'] if wide else []),caller,definition,'-o',out)
                self.assertNotIn('signature mismatch',result.stderr)
                self.assertEqual(self.shared_execute(out,'[a.indirect(),b.indirect(),a.address()>0,b.address()>0]',memory64=wide),[42,42,True,True])

    def test_signature_mismatch_imports_still_rejected(self):
        a=self.obj('import_sig_a','extern int host(void); int a(void){return host();}')
        b=self.obj('import_sig_b','extern int host(int); int b(void){return host(1);}')
        for linker in [BINARY,LLD]:
            out=self.dir/'imports.wasm';out.write_bytes(b'previous')
            result=run(linker,'--no-entry','--export=a','--export=b','--allow-undefined',a,b,'-o',out,ok=False)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('signature mismatch',result.stderr)
            self.assertEqual(out.read_bytes(),b'previous')

    def test_signature_mismatch_address_only_import(self):
        direct=self.obj('import_direct','extern int host(int); int direct(void){return host(41);}')
        address=self.obj('import_address','''extern void host(void);
void (*volatile p)(void)=host;
int indirect(void){return ((int (*)(int))p)(41);}''')
        same=self.obj('import_same','extern int host(int); int (*volatile q)(int)=host; int same(void){return q(41);}')
        flags=['--allow-undefined','--export=direct','--export=indirect','--export=same','--fatal-warnings']
        expression='[e.direct(),e.indirect(),e.same()]'
        for inputs in [[address,same,direct],[direct,same,address],[same,direct,address]]:
            for linker in [BINARY,LLD]:
                out=self.link(inputs,*flags,linker=linker)
                self.assertEqual(self.execute(out,expression,'{env:{host:x=>x+1}}'),[42,42,42])
                partial=self.dir/'import-address-partial.o'
                run(linker,'-r','--fatal-warnings',*inputs,'-o',partial)
                for final_linker in [BINARY,LLD]:
                    out=self.link([partial],*flags,linker=final_linker)
                    self.assertEqual(self.execute(out,expression,'{env:{host:x=>x+1}}'),[42,42,42])

    def test_signature_mismatch_import_without_direct_calls(self):
        integer=self.obj('address_integer','extern int host(int); int (*volatile p)(int)=host; int integer(void){return p(41);}')
        empty=self.obj('address_empty','extern void host(void); void (*volatile q)(void)=host; int empty(void){q();return 0;}')
        expression='[e.integer,e.empty].map(f=>{try{return f()}catch(x){if(x instanceof WebAssembly.RuntimeError)return "trap";throw x}})'
        for inputs,expected in [([integer,empty],[42,'trap']),([empty,integer],['trap',0])]:
            for linker in [BINARY,LLD]:
                partial=self.dir/'address-only-import.o'
                run(linker,'-r','--fatal-warnings',*inputs,'-o',partial)
                for objects in [inputs,[partial]]:
                    out=self.link(objects,'--allow-undefined','--export=integer','--export=empty','--fatal-warnings',linker=linker)
                    self.assertEqual(self.execute(out,expression,'{env:{host:()=>42}}'),expected)

    def test_signature_mismatch_address_only_import_shared_memory64(self):
        for wide in [False,True]:
            flags=['-fPIC','-fvisibility=default',*(['--target=wasm64-unknown-unknown'] if wide else [])]
            direct=self.obj('callback_direct','extern int callback(int); int direct(void){return callback(21);}',*flags)
            address=self.obj('callback_address','''extern void callback(void);
void (*volatile p)(void)=callback;
int indirect(void){return ((int (*)(int))p)(21);}''',*flags)
            for inputs in [[address,direct],[direct,address]]:
                for linker in differential_linkers(wide):
                    partial=self.dir/'callback-partial.o'
                    run(linker,'-r',*(['-mwasm64'] if wide else []),*inputs,'-o',partial)
                    for objects in [inputs,[partial]]:
                        out=self.link(objects,'--shared',IMPORT_DYNAMIC,'--export=__wasm_call_ctors',*(['-mwasm64'] if wide else []),linker=linker)
                        self.assertEqual(self.shared_execute(out,'[a.direct(),a.indirect(),b.direct(),b.indirect()]',memory64=wide),[42,42,42,42])

    def test_signature_mismatch_address_only_import_keeps_direct_errors(self):
        address=self.obj('conflict_address','extern int host(int); int (*volatile p)(int)=host; int address(void){return p(41);}')
        direct=self.obj('conflict_direct','extern int host(int); int direct(void){return host(41);}')
        bad=self.obj('conflict_bad','extern int host(void); int bad(void){return host();}')
        for inputs in [[address,direct,bad],[bad,address,direct]]:
            for linker in [BINARY,LLD]:
                for flags in [['--no-entry','--allow-undefined','--export=address','--export=direct','--export=bad'],['-r']]:
                    out=self.dir/'conflict.wasm';out.write_bytes(b'previous')
                    result=run(linker,*flags,*inputs,'-o',out,ok=False)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn('mismatch',result.stderr)
                    self.assertEqual(out.read_bytes(),b'previous')

    def test_response_files_and_library_search(self):
        a = self.obj('input with spaces', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('b', 'int helper(void) { return 42; }')
        run(AR, 'rcs', self.dir/'libhelper.a', b)
        out = self.dir/'response.wasm'
        rsp = self.dir/'args.rsp'
        rsp.write_text(f'--no-entry --export=result "{a}" -L "{self.dir}" -lhelper -o "{out}"')
        run(BINARY, '@'+str(rsp))
        self.assertEqual(self.execute(out,'e.result()'),42)

    def test_clang_driver(self):
        c = self.dir/'driver.c'
        c.write_text('int result(void) { return 42; }')
        out = self.dir/'driver.wasm'
        run(CLANG, '--target=wasm32-unknown-unknown', '-nostdlib', '-fuse-ld='+BINARY,
            '-Wl,--no-entry', '-Wl,--export=result', c, '-o', out)
        self.assertEqual(self.execute(out,'e.result()'),42)

    def test_real_wasi_runtime(self):
        a = self.obj('wasi', r'''typedef unsigned int u32;
struct iovec { const char *ptr; u32 len; };
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern u32 fd_write(u32, const struct iovec*, u32, u32*);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void proc_exit(u32);
void _start(void) {
    struct iovec v = {"hello from bald wasm\n", 21};
    u32 written = 0;
    u32 error = fd_write(1, &v, 1, &written);
    proc_exit(error || written != 21);
}''')
        js = '''const fs = require('fs'); const {WASI} = require('wasi');
const wasi = new WASI({version: 'preview1', args: [], env: {}, returnOnExit: true});
const module = new WebAssembly.Module(fs.readFileSync(process.argv[1]));
const instance = new WebAssembly.Instance(module, {wasi_snapshot_preview1: wasi.wasiImport});
process.exitCode = wasi.start(instance);'''
        for linker in (BINARY, LLD):
            out = self.dir / 'wasi.wasm'
            run(linker, a, '-o', out)
            self.assertEqual(run(NODE, '-e', js, out).stdout, 'hello from bald wasm\n')

    def test_data_addends_and_alignment(self):
        a = self.obj('a', 'extern int array[4]; int *p = &array[2]; int result(void) { return *p; }')
        b = self.obj('b', '__attribute__((aligned(64))) int array[4] = {1,2,42,4};')
        self.compare([a,b], ['--export=result'], 'e.result()', 42)

    def test_function_address_in_code(self):
        a = self.obj('a', 'extern int apply(int (*)(int)); extern int twice(int); int result(void) { return apply(twice); }')
        b = self.obj('b', 'int twice(int x) { return x*2; } int apply(int (*f)(int)) { return f(21); }')
        self.compare([a,b], ['--export=result'], 'e.result()', 42)

    def test_mutated_inputs_never_panic(self):
        a = self.obj('a', 'int x=42; int result(void) { return x; }')
        data = a.read_bytes()
        bad = self.dir/'mutated.o'
        for offset in range(len(data)):
            mutated = bytearray(data)
            mutated[offset] ^= 0xff
            bad.write_bytes(mutated)
            p = run(BINARY, '--no-entry', '--export=result', bad, '-o', self.dir/'mutated.wasm', ok=False)
            self.assertNotIn('panicked', p.stderr, f'offset {offset}')
            self.assertGreaterEqual(p.returncode, 0, f'crash at offset {offset}')

    def test_malformed_object_diagnostic_names_input(self):
        bad = self.dir/'offending-input.o'
        bad.write_bytes(b'\0asm\x01\0\0\0\x01')
        output = self.dir/'previous.wasm'
        output.write_bytes(b'previous output')
        result = run(BINARY, '--no-entry', bad, '-o', output, ok=False)
        self.assertGreater(result.returncode, 0)
        self.assertIn(str(bad), result.stderr)
        self.assertEqual(output.read_bytes(), b'previous output')

    def check_damaged_staged_code(self, original, obj, archive, output, flags, nops):
        position = original.index(b'\x01' * nops + b'\x41\x2a\x0b')
        damaged = bytearray(original); damaged[position] = 0x1a  # drop from an empty stack
        obj.write_bytes(damaged); run(AR, 'rcs', archive, obj)
        for threads in [1, 2, 4, 8]:
            output.write_bytes(b'previous output')
            run(BINARY, *flags, '--threads='+str(threads), '-o', output)
            self.assertEqual(run(NODE, *self.node_flags, '-e',
                'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))',
                output).stdout.strip(), 'false')

    def test_large_names_preserve_function_bodies(self):
        # Linking preserves bodies; the runtime checks their operand stacks.
        identifiers = ['pipeline_' + 'x' * 180 + str(i) for i in range(512)]
        symbols = ['_Z' + str(len(name)) + name + 'v' for name in identifiers]
        self.check_code_name_staging(symbols, stem='pipeline', nops=300,
                                     name_flags=[], trace_threads=2)

    def test_large_data_staging_preserves_bytes_and_failed_output(self):
        self.check_data_staging_size(4 * 1024 * 1024 + 17)

    def test_medium_data_staging_boundaries_preserve_bytes_and_failed_output(self):
        for size in [1024 * 1024 - 1, 1024 * 1024, 1024 * 1024 + 17]:
            with self.subTest(size=size):
                self.check_data_staging_size(size)

    def check_data_staging_size(self, size):
        source = ('volatile unsigned char payload[' + str(size) + ']={42}; '
                  'int result(void){__asm__("' + 'nop\\n' * 16 + '"); '
                  'return payload[0]+payload[' + str(size - 1) + '];}')
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            obj = self.obj('staged-data', source, *(['--target=wasm64'] if wide else []))
            flags = ['--no-entry', '--export=result', *(['-mwasm64'] if wide else []), obj]
            output = self.dir/'staged-data.wasm'
            for strip in [[], ['--strip-all']]:
                # Map output requires the contiguous buffer path, and must
                # produce exactly the same module as direct temporary writes.
                run(BINARY, *flags, *strip, '--Map='+str(self.dir/'staged.map'), '-o', output)
                expected = output.read_bytes()
                for threads in [1, 2, 8]:
                    run(BINARY, *flags, *strip, '--threads='+str(threads), '-o', output)
                    self.assertEqual(output.read_bytes(), expected)
                    self.assertEqual(self.execute(output, 'e.result()'), 42)
            entries = set(self.dir.iterdir())
            for threads in [1, 8]:
                output.write_bytes(b'previous output')
                result = run(BINARY, *flags, '--threads='+str(threads),
                             '-z', 'unknown-staging-test', '--fatal-warnings', '-o', output, ok=False)
                self.assertGreater(result.returncode, 0)
                self.assertIn('--fatal-warnings', result.stderr)
                self.assertEqual(output.read_bytes(), b'previous output')
                self.assertEqual(set(self.dir.iterdir()), entries)

    def test_large_code_and_plain_names_preserve_function_bodies(self):
        # Name collection must preserve large bodies across worker counts.
        names = ['plain_pipeline_' + str(i) for i in range(64)]
        self.check_code_name_staging(names, stem='plain-pipeline', nops=5000,
                                     name_flags=['--no-demangle'], trace_threads=3)

    def check_code_name_staging(self, names, *, stem, nops, name_flags, trace_threads):
        assembly = '.text\n' + ''.join(
            f'.globl {name}\n.type {name},@function\n{name}:\n'
            f'.functype {name} () -> (i32)\n.rept {nops}\nnop\n.endr\n'
            'i32.const 42\nend_function\n' for name in names)
        source = self.dir/(stem+'.s'); source.write_text(assembly)
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            obj = self.dir/(stem+'.o'); archive = self.dir/(stem+'.a')
            run(CLANG, '--target=' + ('wasm64' if wide else 'wasm32') + '-unknown-unknown',
                '-c', source, '-o', obj)
            original = obj.read_bytes()
            run(AR, 'rcs', archive, obj)
            flags = ['--no-entry', '--export-all', *name_flags, '--build-id=sha1',
                     *(['-mwasm64'] if wide else []), '--whole-archive', archive]
            output = self.dir/(stem+'.wasm'); trace = self.dir/(stem+'-trace.json')
            expected = None
            for threads in [1, 2, 4, 8]:
                run(BINARY, *flags, '--threads='+str(threads), '--time-trace='+str(trace), '-o', output)
                self.assertEqual(self.execute(output, 'e['+json.dumps(names[0])+']()'), 42)
                if expected is None: expected = output.read_bytes()
                self.assertEqual(output.read_bytes(), expected)
                if threads >= trace_threads:
                    self.assertIn('wasm-names',
                                  [e.get('name') for e in json.loads(trace.read_text())['traceEvents']])
            self.check_damaged_staged_code(original, obj, archive, output, flags, nops)

    def test_bitcode_archive_metadata_checked_across_index_formats(self):
        import struct
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            target = ['--target=wasm64'] if wide else []
            flags = ['--export=result', *(['-mwasm64'] if wide else [])]
            for mode in ['full', 'thin']:
                root = self.obj('indexed_root', 'extern int helper(void); int result(void){return helper();}', *target)
                helper = self.obj('indexed_helper', 'int helper(void){return 42;}', *target, '-flto='+mode)
                unused = self.obj('indexed_unused', 'extern int missing(void); int unused(void){return missing();}', *target, '-flto='+mode)
                archive = self.dir/'indexed.a'; archive.unlink(missing_ok=True)
                run(AR, 'rcs', archive, unused, helper)
                original = archive.read_bytes()
                size = int(original[56:66]); body = original[68:68+size]
                count = int.from_bytes(body[:4], 'big'); self.assertGreater(count, 0)
                delta = 4+4*count
                body64 = struct.pack('>Q', count) + b''.join(
                    struct.pack('>Q', int.from_bytes(body[4+4*i:8+4*i], 'big')+delta)
                    for i in range(count)) + body[4+4*count:]
                header = bytearray(original[8:68]); header[:16] = b'/SYM64/'.ljust(16)
                header[48:58] = str(len(body64)).encode().ljust(10)
                wide_index = original[:8]+header+body64+original[68+size:]
                for contents in [original, wide_index]:
                    archive.write_bytes(contents)
                    self.compare([root, archive], flags, 'e.result()', 42)
                # Bad index metadata falls back to the established member reader.
                bad_offset = bytearray(original); bad_offset[72:76] = b'\xff'*4
                bad_name = bytearray(original); bad_name[72+4*count] = 255
                for contents in [bad_offset, bad_name]:
                    archive.write_bytes(contents)
                    result = run(BINARY, '--no-entry', '--verbose', *flags, root, archive, '-o', self.dir/'fallback.wasm')
                    self.assertNotIn('using archive symbol index', result.stderr)
                    self.assertEqual(self.execute(self.dir/'fallback.wasm', 'e.result()'), 42)
                for options in [['rcS'], ['--format=darwin','rcs'], ['rcsT']]:
                    archive.unlink()
                    run(AR, *options, archive, unused, helper)
                    self.compare([root, archive], flags, 'e.result()', 42)
                # Metadata in unselected members must still be checked, like
                # LLD: a valid archive index cannot hide a damaged IR header.
                damaged = bytearray(original)
                start = original.index(unused.read_bytes())
                damaged[start+4:start+32] = b'\xff'*28
                archive.write_bytes(damaged)
                for extra in [[], ['--export=unused']]:
                    for linker in [BINARY, LLD]:
                        output = self.dir/'previous.wasm'; output.write_bytes(b'previous output')
                        result = run(linker, '--no-entry', *flags, *extra, root, archive,
                                     '-o', output, ok=False)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertNotIn('panicked', result.stderr)
                        self.assertEqual(output.read_bytes(), b'previous output')

    def test_conditional_exports_extract_archive_definitions(self):
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            target = ['--target=wasm64-unknown-unknown'] if wide else []
            for mode in ['native', 'full', 'thin']:
                compile_flags = [*target, *([] if mode == 'native' else ['-flto='+mode])]
                root = self.obj('conditional_root', 'int result(void){return 1;}', *compile_flags)
                provider = self.obj('conditional_provider',
                    'extern int leaf(void); int optional(void){return leaf();}', *compile_flags)
                weak = self.obj('conditional_weak',
                    '__attribute__((weak)) int optional_weak(void){return 17;}', *compile_flags)
                leaf = self.obj('conditional_leaf', 'int leaf(void){return 42;}', *compile_flags)
                unused = self.obj('conditional_unused',
                    'extern int missing(void); int poison(void){return missing();}', *compile_flags)
                archive = self.dir/'conditional.a'; run(AR, 'rcs', archive, unused, weak, leaf, provider)
                stub = self.dir/'absent.so'; stub.write_text('#STUB\nabsent: poison\n')
                flags = [*(['-mwasm64'] if wide else []), '--export=result',
                         '--export-if-defined=optional', '--export-if-defined=optional_weak',
                         '--export-if-defined=absent']
                for inputs in [[root, stub, archive], [archive, stub, root]]:
                    self.compare(inputs, flags,
                        '[e.result(),e.optional(),e.optional_weak(),e.absent===undefined,e.poison===undefined]',
                        [1,42,17,True,True])
                wrapper = self.obj('conditional_wrapper',
                    'extern int __real_optional(void); int __wrap_optional(void){return __real_optional()+1;}',
                    *compile_flags)
                self.compare([root, wrapper, archive], [*flags, '--wrap=optional'],
                             '[e.__wrap_optional(),e.optional===undefined]', [43,True])
                # A direct definition satisfies the optional export without
                # extracting a lazy alternate and its unresolved dependencies.
                direct = self.obj('conditional_direct', 'int poison(void){return 9;}', *compile_flags)
                self.compare([root, direct, archive], [*flags, '--export-if-defined=poison'],
                             'e.poison()', 9)
                # An optional archive export does not hide real undefined references.
                for linker in [BINARY, LLD]:
                    output = self.dir/'previous.wasm'; output.write_bytes(b'previous output')
                    result = run(linker, '--no-entry', *flags, '--export-if-defined=poison',
                                 root, archive, '-o', output, ok=False)
                    self.assertGreater(result.returncode, 0, result.stderr)
                    self.assertIn('missing', result.stderr)
                    self.assertEqual(output.read_bytes(), b'previous output')

    def test_conditional_constructor_dispatcher_export(self):
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            for mode in ['native', 'full', 'thin']:
                obj = self.obj('conditional_ctor',
                    'static volatile int value; __attribute__((constructor)) void init(void){value++;}'
                    ' int result(void){return value;}',
                    *(['--target=wasm64'] if wide else []),
                    *([] if mode == 'native' else ['-flto='+mode]))
                self.compare([obj], [*(['-mwasm64'] if wide else []), '--export=result',
                             '--export-if-defined=__wasm_call_ctors'],
                             '[e.result(),(e.__wasm_call_ctors(),e.result())]', [0,1])

    def test_stub_dependency_closure_keeps_archive_and_import_order(self):
        root = self.obj('stub_root', 'extern int host(void); int result(void){return host();}')
        glue = self.obj('stub_glue', 'extern int host_second(void); int glue(void){return host_second();}')
        leaf = self.obj('stub_leaf', 'int leaf(void){return 42;}')
        unused = self.obj('stub_unused', 'extern int missing(void); int unused_bad_name(void){return missing();}')
        archive = self.dir/'stub_support.a'; run(AR, 'rcs', archive, unused, leaf, glue)
        stub = self.dir/'imports.so'
        # As in wasm-ld, a symbol without a colon has no dependencies.
        stub.write_text('#STUB\nhost: glue\n  # indented comment\nhost_second: leaf,glue\nunused\n')
        flags = ['--export-all']
        imports = '{env:{host:()=>e.glue(),host_second:()=>e.leaf()}}'
        expression = '[e.result(),e.glue(),e.leaf(),e.unused_bad_name===undefined]'
        for inputs in [[root, stub, archive], [archive, stub, root]]:
            for linker in [BINARY, LLD]:
                output = self.link(inputs, *flags, linker=linker)
                self.assertEqual(self.execute(output, expression, imports), [42,42,42,True])
        # Bald's existing map replacement policy is last-definition-wins.
        stub.write_text('#STUB\nhost: unused_bad_name\nhost: glue\nhost_second: leaf,glue\n')
        output = self.link([root, stub, archive], *flags)
        self.assertEqual(self.execute(output, expression, imports), [42,42,42,True])

    def test_truncated_archive_headers_preserve_output(self):
        header = b'broken.o/'.ljust(16) + b'0'.ljust(12) + b'0'.ljust(6) + b'0'.ljust(6) + b'644'.ljust(8) + b'0'.ljust(10) + b'`\n'
        for magic in (b'!<arch>\n', b'!<thin>\n'):
            archive = self.dir/'broken.a'
            for size in range(1, 60):
                archive.write_bytes(magic + header[:size])
                for linker in (BINARY, LLD):
                    output = self.dir/'previous.wasm'
                    output.write_bytes(b'previous output')
                    result = run(linker, '--no-entry', archive, '-o', output, ok=False)
                    self.assertGreater(result.returncode, 0, (magic, size, result.stderr))
                    self.assertNotIn('panicked', result.stderr)
                    self.assertTrue(result.stderr.strip())
                    self.assertEqual(output.read_bytes(), b'previous output')

    def test_truncated_inputs_never_panic(self):
        a = self.obj('a', 'int result(void) { return 42; }')
        data = a.read_bytes()
        bad = self.dir/'bad.o'
        for length in range(len(data)):
            bad.write_bytes(data[:length])
            p = run(BINARY, '--no-entry', '--export=result', bad, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotIn('panicked', p.stderr)
            # Truncation exactly after linking metadata may remove only optional
            # custom sections, leaving a legitimate smaller object.
            if p.returncode == 0:
                self.assertEqual(self.execute(self.dir/'bad.wasm','e.result()'),42)

    def test_automatic_constructor_wrappers(self):
        a = self.obj('a', 'volatile int x; __attribute__((constructor)) void init(void) { x += 21; } int result(int y) { return x+y; }')
        self.compare([a], ['--export=result'], '[e.result(1), e.result(1)]', [22,43])

    def test_weak_undefined_function_and_data(self):
        a = self.obj('a', '__attribute__((weak)) extern int absent(void); __attribute__((weak)) extern int data; int result(void) { return (absent ? absent() : 21) + (&data ? data : 21); }')
        self.compare([a], ['--export=result'], 'e.result()', 42)
        # wasm-ld defines the weak function as a hidden stub, so --export
        # finds it but exports nothing; undefined data is still an error.
        self.compare([a], ['--export=result', '--export=absent'], 'Object.keys(e).sort()', ['memory', 'result'])
        # Trap stubs are named for what they stand in for, demangled behind
        # their prefix, never as the missing function itself.
        stubs = self.obj('stubs', '__attribute__((weak)) extern int absent(void) __asm__("_Z6absentv"); extern int value(void) __asm__("_Z5valuev"); int stubs(void) { return (absent ? absent() : 0) + value(); }')
        definition = self.obj('stub_value', 'double value(double x) __asm__("_Z5valuev"); double value(double x) { return x; }')
        names = {linker: sorted(self.function_names(self.link([stubs, definition], '--export=stubs', linker=linker)).values()) for linker in (BINARY, LLD)}
        self.assertEqual(names[BINARY], names[LLD])
        self.assertIn('undefined_weak:absent()', names[BINARY])
        for linker in (BINARY, LLD):
            p = run(linker, '--no-entry', '--export=data', a, '-o', self.dir/'weak-data.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0, linker)

    def test_cpp_comdat_groups(self):
        objects = []
        for name, code in [('a','extern "C" int helper(); extern "C" int result() { return twice(10)+helper(); }'), ('b','extern "C" int helper() { return twice(11); }')]:
            source = self.dir/(name+'.cc')
            source.write_text('template<class T> __attribute__((noinline)) T twice(T x) { return x*2; } '+code)
            obj = source.with_suffix('.o')
            run(CLANG, '--target=wasm32-unknown-unknown', '-O1', '-fno-exceptions', '-c', source, '-o', obj)
            objects.append(obj)
        for gc in ['--gc-sections','--no-gc-sections']:
            self.compare(objects, ['--export=result', gc], 'e.result()', 42)
            # The second COMDAT arrives during archive extraction, after the
            # first object's symbol presence has already been cached.
            archive = self.dir/'comdat.a'
            run(AR, 'rcs', archive, objects[1])
            self.compare([objects[0], archive], ['--export=result', gc], 'e.result()', 42)


    def test_defined_and_imported_globals(self):
        source = self.dir/'globals.s'
        source.write_text("""
.globl result
.globl counter
.globaltype counter, i32
.globaltype external, i32, immutable
.globaltype __stack_pointer, i32
result:
  .functype result (i32) -> (i32)
  local.get 0
  global.set counter
  global.get __stack_pointer
  drop
  global.get counter
  global.get external
  i32.add
  end_function
counter:
.section .custom_section.target_features,"",@
.int8 1
.int8 43
.int8 15
.ascii "mutable-globals"
""")
        obj = source.with_suffix('.o')
        run(CLANG, '--target=wasm32-unknown-unknown', '-mmutable-globals', '-c', source, '-o', obj)
        self.compare([obj], ['--export=result', '--export=counter', '--allow-undefined'],
                     '[e.result(21),e.counter.value]', [42,21], '{env:{external:21}}')

    def test_lto_optimization_and_object_output(self):
        for mode in ['full','thin']:
            obj=self.obj('lto_controls','int result(int x){int y=0; for(int i=0;i<10;i++) y+=x; return y+2;}',
                '-O0','-Xclang','-disable-O0-optnone','-flto='+mode)
            for linker in [BINARY,LLD]:
                sizes=[]
                for level in [0,3]:
                    native=self.dir/(linker.split('/')[-1]+mode+str(level)+'.o')
                    out=self.link([obj],'--export=result','--lto-O'+str(level),
                        '--thinlto-jobs=1','--disable-verify','--lto-obj-path='+str(native),linker=linker)
                    self.assertEqual(self.execute(out,'e.result(4)'),42)
                    sizes.append(out.stat().st_size)
                    self.assertTrue(native.read_bytes().startswith(b'\0asm'))
                    again=self.link(sorted(self.dir.glob(native.name+'*')),'--export=result',linker=linker)
                    self.assertEqual(self.execute(again,'e.result(4)'),42)
                self.assertLess(sizes[1],sizes[0])

    def test_lto_preserves_simd_vectorization(self):
        # Leave straight-line vectorization for LTO, rather than Clang's
        # prelink optimizer. Link-time speedups must retain SIMD code quality.
        source = '''
            __attribute__((noinline))
            void scale(int *restrict out, const int *restrict in, int bias) {
                out[0] = in[0] + bias; out[1] = in[1] + bias;
                out[2] = in[2] + bias; out[3] = in[3] + bias;
            }
            int result(int x) {
                int in[4] = {x, x+1, x+2, x+3}, out[4];
                scale(out, in, 2);
                return out[0] + out[1] + out[2] + out[3];
            }
        '''
        for mode in ('full', 'thin'):
            obj = self.obj('lto_simd_'+mode, source, '-O2', '-msimd128',
                           '-fno-slp-vectorize', '-flto='+mode)
            scalar = self.obj('lto_scalar_'+mode, 'int scalar(int x){return x+1;}', '-flto='+mode)
            mixed = self.obj('lto_mixed_simd_'+mode,
                            source.replace('__attribute__((noinline))',
                                           '__attribute__((noinline,target("simd128")))'),
                            '-O2', '-fno-slp-vectorize', '-flto='+mode)
            for objects in ([obj], [scalar, obj], [obj, scalar], [mixed]):
                out = self.link(objects, '--export=result', '--export=scale', '--thinlto-jobs=1')
                self.assertEqual(self.execute(out, 'e.result(7)'), 42)
                assembly = run('llvm-objdump', '-d', out).stdout
                self.assertIn('i32x4.add', assembly, (mode, objects))
            # A backend feature override can enable SIMD even when bitcode
            # has no function target settings. Do not infer a scalar target.
            ir = run('llvm-dis', obj, '-o', '-').stdout
            ir = re.sub(r' "target-(?:cpu|features)"="[^"]*"', '', ir)
            plain = self.dir/('lto_plain_'+mode+'.ll')
            plain.write_text(ir)
            run('llvm-as', plain, '-o', plain.with_suffix('.o'))
            out = self.link([plain.with_suffix('.o')], '--export=result', '--export=scale',
                            '--thinlto-jobs=1', '-mllvm', '-mattr=+simd128')
            self.assertEqual(self.execute(out, 'e.result(7)'), 42)
            self.assertIn('i32x4.add', run('llvm-objdump', '-d', out).stdout, mode)

    def test_lto_companion_preserves_expanded_response_arguments(self):
        companion = Path(BINARY).with_name('bald-wasm-lto')
        if sys.platform != 'linux' or not companion.is_file():
            self.skipTest('requires the Linux LTO companion')
        install = self.dir/'toolchain with spaces'
        install.mkdir()
        binary = install/'bald-wasm'
        shutil.copy2(BINARY, binary)
        obj = self.obj('handoff', 'int result(void){return 42;}', '-flto=thin')
        # Enough real input bytes to amortize the optional host startup.
        padding = self.obj('handoff_padding', 'const char padding[300000] = {1};')
        output = self.dir/'handoff.wasm'
        response = self.dir/'large response.rsp'
        # Larger than Linux's total exec argument limit. Delete the response
        # before entering the real companion to catch accidental re-expansion.
        arguments = [*shlex.split(os.environ.get('BALD_WASM_ARGS', '')),
                     '--no-entry', '--export=result',
                     *(f'--export-if-defined=unused_{i}' for i in range(100_000)),
                     str(obj), str(padding), '-o', str(output)]
        response.write_text('\n'.join(map(shlex.quote, arguments)))
        proxy = install/'bald-wasm-lto'
        proxy.write_text('#!/bin/sh\nset -e\n/bin/rm -- '+shlex.quote(str(response))+
                         '\nexec '+shlex.quote(str(companion))+' "$@"\n')
        proxy.chmod(0o755)
        run(binary, '@'+str(response))
        self.assertFalse(response.exists())
        self.assertEqual(self.execute(output, 'e.result()'), 42)

    def test_small_lto_keeps_optional_host_unstarted(self):
        companion = Path(BINARY).resolve().with_name('bald-wasm-lto')
        if sys.platform != 'linux' or not companion.is_file():
            self.skipTest('Linux optional companion')
        install = self.dir/'tiny toolchain'
        install.mkdir()
        binary = install/'bald-wasm'
        shutil.copy2(BINARY, binary)
        proxy = install/'bald-wasm-lto'
        proxy.write_text('#!/bin/sh\nexit 99\n')
        proxy.chmod(0o755)
        for mode in ('full', 'thin'):
            obj = self.obj('tiny_'+mode, 'int result(void){return 42;}', '-flto='+mode)
            out = self.dir/(mode+'.wasm')
            run(binary, *shlex.split(os.environ.get('BALD_WASM_ARGS', '')),
                '--no-entry', '--export=result', obj, '-o', out)
            self.assertEqual(self.execute(out, 'e.result()'), 42)

    def test_full_and_thin_lto_with_lazy_archives(self):
        for mode in ('full', 'thin'):
            a = self.obj('a', 'extern int middle(void); int result(void) { return middle(); }', '-flto='+mode)
            b = self.obj('b', 'extern int last(void); int middle(void) { return last(); }', '-flto='+mode)
            c = self.obj('c', 'int last(void) { return 42; }')
            unused = self.obj('unused', 'extern int missing(void); int unused(void) { return missing(); }', '-flto='+mode)
            archive = self.dir/(mode+'.a')
            run(AR, 'rcs', archive, unused, b, c)
            flags = ['--export=result', '-mllvm', '-disable-lsr']
            if mode == 'thin':
                flags += ['--thinlto-cache-dir='+str(self.dir/'cache')]
            self.compare([a,archive], flags, 'e.result()', 42)
            if mode == 'thin':
                out = self.link([a,archive], *flags)
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                self.assertTrue(any((self.dir/'cache').iterdir()))

    def test_lto_symbol_ir_name_spellings_and_guid_reuse(self):
        # Explicit asm labels use LLVM's mangling escape; ordinary declarations
        # and definitions can reach the same linker name with different IR names.
        # Exercise prevailing-name changes, exported summaries and --wrap, with
        # each linker's own cold/warm cache output required to stay identical.
        for width in [32,64]:
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ['full','thin']:
                flags = ['--target=wasm'+str(width), '-flto='+mode]
                caller = self.obj('spelling_caller', '''
                    extern int named(void) __asm__("helper");
                    extern int value __asm__("data");
                    int result(void){return named()+value;}
                ''', *flags)
                provider = self.obj('spelling_provider', 'int helper(void){return 40;} int data=2;', *flags)
                wrapper = self.obj('spelling_wrapper', '''
                    extern int __real_helper(void);
                    int __wrap_helper(void){return __real_helper()+1;}
                ''', '--target=wasm'+str(width))
                for reverse in [False,True]:
                    inputs = [caller,provider] if not reverse else [provider,caller]
                    for wrapped in [False,True]:
                        for linker in [BINARY,LLD]:
                            with self.subTest(width=width,mode=mode,reverse=reverse,wrapped=wrapped,linker=linker):
                                cache = self.dir/('spelling-cache-'+Path(linker).name+str(width)+mode+str(reverse)+str(wrapped))
                                link_flags = ['--export=result', '--export-if-defined=helper', '-mwasm'+str(width),
                                              *(['--wrap=helper'] if wrapped else []),
                                              *(['--thinlto-cache-dir='+str(cache)] if mode=='thin' else [])]
                                out = self.link([*inputs, *([wrapper] if wrapped else [])], *link_flags, linker=linker)
                                first = out.read_bytes()
                                self.assertEqual(self.execute(out,'e.result()'),43 if wrapped else 42)
                                if mode == 'thin':
                                    out = self.link([*inputs, *([wrapper] if wrapped else [])], *link_flags, linker=linker)
                                    self.assertEqual(out.read_bytes(),first)

    def check_lto_archive_provider(self, caller, archive, providers, linker, width, why, trace):
        out = self.link([caller, archive], '--export=result',
                        '--why-extract='+str(why),
                        *(['--time-trace='+str(trace)] if linker == BINARY else []),
                        *(['-mwasm64'] if width == 64 else []), linker=linker)
        self.assertEqual(self.execute(out, 'e.result(1)'), 42)
        rows = why.read_text()
        self.assertIn(providers[0].name, rows)
        if len(providers) > 1:
            self.assertNotIn(providers[1].name, rows)
        return rows

    def test_lto_generated_libcall_archive_order(self):
        # llvm.memcpy is not an undefined symbol until code generation. Runtime
        # preselection must not skip an earlier native archive provider, nor
        # pull an alternate bitcode provider after the first LTO round.
        for width in (32, 64):
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ('full', 'thin'):
                target = '--target=wasm'+str(width)
                caller = self.obj('copy_caller', '''
                    unsigned char source[64] = {42}, destination[64];
                    int result(unsigned n) {
                        __builtin_memcpy(destination, source, n);
                        return destination[0];
                    }
                ''', target, '-mcpu=mvp', '-flto='+mode)
                helper_source = '''
                    __attribute__((optnone,noinline))
                    void *memcpy(void *d, const void *s, __SIZE_TYPE__ n) {
                        for (__SIZE_TYPE__ i=0; i<n; ++i)
                            ((unsigned char *)d)[i] = ((const unsigned char *)s)[i];
                        return d;
                    }
                '''
                bitcode = self.obj('copy_bitcode', helper_source, target, '-mcpu=mvp', '-flto='+mode)
                native = self.obj('copy_native', helper_source, target, '-mcpu=mvp')
                archive = self.dir/'copy.a'
                for providers in ([bitcode], [native, bitcode], [bitcode, native]):
                    archive.unlink(missing_ok=True)
                    run(AR, 'rcs', archive, *providers)
                    for linker in (BINARY, LLD):
                        why = self.dir/'copy-extract.tsv'
                        trace = self.dir/'copy-phases.json'
                        rows = self.check_lto_archive_provider(caller, archive, providers, linker, width, why, trace)
                        if linker == BINARY:
                            events = json.loads(trace.read_text())['traceEvents']
                            self.assertEqual(sum(e['name'] == 'wasm-lto-adapter' for e in events), 1)

    def test_lto_archive_duplicate_member_names(self):
        for width in (32, 64):
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ('native', 'full', 'thin'):
                flags = ['--target=wasm'+str(width)] + ([] if mode == 'native' else ['-flto='+mode])
                caller = self.obj('duplicate_caller',
                                  'extern int first(void), second(void), pick(void); int result(void) { return first()+second()+pick(); }', *flags)
                members = []
                for function, value in [('first',20), ('second',22)]:
                    folder = self.dir/function; folder.mkdir(exist_ok=True)
                    source = folder/'same.c'
                    source.write_text(f'int {function}(void) {{ return {value}; }} '
                                      f'__attribute__((weak)) int pick(void) {{ return {value}; }}')
                    obj = folder/'same.o'
                    run(CLANG, *flags, '-O1', '-c', source, '-o', obj)
                    members.append(obj)
                for reverse in (False, True):
                    archive = self.dir/'duplicates.a'; archive.unlink(missing_ok=True)
                    run(AR, 'qc', archive, *(members[::-1] if reverse else members))
                    run(AR, 's', archive)
                    for linker in (BINARY, LLD):
                        cache = self.dir/f'cache-{width}-{mode}-{reverse}-{linker == BINARY}'
                        options = ['--export=result'] + (['-mwasm64'] if width == 64 else [])
                        if mode == 'thin':
                            options += ['--thinlto-cache-dir='+str(cache)]
                        out = self.link([caller,archive], *options, linker=linker)
                        self.assertEqual(self.execute(out, 'e.result()'), 64 if reverse else 62)
                        if mode == 'thin':
                            previous = out.read_bytes()
                            objects = {p:(p.read_bytes(),p.stat().st_mtime_ns) for p in cache.rglob('llvmcache-*')}
                            self.assertTrue(objects)
                            out = self.link([caller,archive], *options, linker=linker)
                            self.assertEqual(out.read_bytes(), previous)
                            self.assertEqual({p:(p.read_bytes(),p.stat().st_mtime_ns) for p in cache.rglob('llvmcache-*')}, objects)

    def test_lto_intrinsic_runtime_hint_closure(self):
        for width in (32, 64):
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ('full', 'thin'):
                flags = ['--target=wasm'+str(width), '-ffast-math', '-flto='+mode]
                caller = self.obj('hint_chain', 'double result(double x) { return __builtin_cos(x); }', *flags)
                members = []
                for function, body in [('cos','__builtin_sin(x)'), ('sin','__builtin_exp(x)'),
                                       ('exp','x+41'), ('tan','x+99')]:
                    attributes = 'noinline' if function in ('cos','sin') else 'optnone,noinline'
                    members.append(self.obj('hint_'+function,
                        f'__attribute__(({attributes})) double {function}(double x) {{ return {body}; }}', *flags))
                archive = self.dir/'hint_chain.a'; archive.unlink(missing_ok=True)
                run(AR,'rcs',archive,*members)
                for linker in (BINARY,LLD):
                    trace = self.dir/'hint-chain.json'; why = self.dir/'hint-chain.tsv'
                    out = self.link([caller,archive], '--export=result',
                        *(['-mwasm64'] if width == 64 else []),
                        *(['--time-trace='+str(trace),'--why-extract='+str(why)] if linker == BINARY else []), linker=linker)
                    self.assertEqual(self.execute(out,'e.result(1)'),42)
                    if linker == BINARY:
                        # wasm-ld preselects every lazy bitcode runtime provider.
                        self.assertIn('hint_tan.o', why.read_text())
                        self.assertEqual(sum(e['name']=='wasm-lto-adapter' for e in json.loads(trace.read_text())['traceEvents']),1)

    def test_lto_intrinsic_runtime_hints(self):
        for width in (32, 64):
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ('full', 'thin'):
                target = '--target=wasm'+str(width)
                caller = self.obj('sine_caller', 'double result(double x) { return __builtin_sin(x); }',
                                  target, '-ffast-math', '-flto='+mode)
                helper = '__attribute__((optnone,noinline)) double sin(double x) { return x+41; }'
                bitcode = self.obj('sine_bitcode', helper, target, '-flto='+mode)
                native = self.obj('sine_native', helper, target)
                unused = self.obj('cosine_unused', 'double cos(double x) { return x+99; }',
                                  target, '-flto='+mode)
                archive = self.dir/'trig.a'
                for providers in ([bitcode], [native, bitcode], [bitcode, native]):
                    archive.unlink(missing_ok=True)
                    run(AR, 'rcs', archive, *providers, unused)
                    for linker in (BINARY, LLD):
                        why = self.dir/'trig-extract.tsv'
                        trace = self.dir/'trig-phases.json'
                        rows = self.check_lto_archive_provider(caller, archive, providers, linker, width, why, trace)
                        if linker == BINARY:
                            # LLVM may introduce any runtime libcall during optimization.
                            self.assertIn(unused.name, rows)
                            events = json.loads(trace.read_text())['traceEvents']
                            self.assertEqual(sum(e['name'] == 'wasm-lto-adapter' for e in events), 1)

    def test_bitcode_archive_metadata_order_and_fallback(self):
        for width in [32,64]:
            self.node_flags = MEMORY64_NODE_FLAGS if width == 64 else []
            for mode in ['full','thin']:
                flags = ['--target=wasm'+str(width), '-flto='+mode]
                main = self.obj('parallel_main', 'extern int value17(void); int result(void){return value17()+25;}', *flags)
                members = [self.obj('parallel_'+str(i), 'int value'+str(i)+'(void){return '+str(i)+';}', *flags)
                           for i in range(40)]
                # One selected member requires the serial producer-upgrade route.
                subprocess.run([CLANG, *flags, '-O1', '-c', str(members[17].with_suffix('.c')),
                                '-o', str(members[17])], check=True,
                               env={**os.environ, 'LLVM_OVERRIDE_PRODUCER':'parallel-fallback-test'})
                archive = self.dir/'parallel.a'
                archive.unlink(missing_ok=True)
                run(AR, 'rcs', archive, *members)
                hashes = []
                for threads in [1,4]:
                    out = self.link([main,archive], '--export=result', '--threads='+str(threads),
                                    *(['-mwasm64'] if width == 64 else []))
                    self.assertEqual(self.execute(out, 'e.result()'), 42)
                    hashes.append(out.read_bytes())
                self.assertEqual(*hashes)
                out = self.link([main,archive], '--export=result',
                                *(['-mwasm64'] if width == 64 else []), linker=LLD)
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                # Foreign archive members are skipped; use a recognized but
                # malformed Wasm object to exercise ordered native decoding.
                bad_native = self.dir/'bad-native.o'; bad_native.write_bytes(b'\0asm\1\0\0\0')
                bad_bitcode = self.dir/'bad-bitcode.o'; bad_bitcode.write_bytes(b'BC\xc0\xdeinvalid')
                bad_archive = self.dir/'parallel-bad.a'
                bad_archive.unlink(missing_ok=True)
                # A later bitcode decoding error must not overtake the earlier
                # native-member diagnostic from the ordered consumption loop.
                run(AR, 'rcS', bad_archive, *members[:5], bad_native, *members[5:], bad_bitcode)
                errors = []
                for threads in [1,4]:
                    protected = self.dir/'protected.wasm'; protected.write_bytes(b'preserve')
                    result = run(BINARY, '--no-entry', main, bad_archive, '--threads='+str(threads),
                                 '-o', protected, ok=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(protected.read_bytes(), b'preserve')
                    errors.append(result.stderr)
                self.assertEqual(*errors)
                self.assertIn('bad-native.o', errors[0])

    def test_advanced_lto_module_local_alias_targets(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full', 'thin']:
            a=self.obj('local_function', 'static int dummy(void){return 20;} int first(void) __attribute__((weak,alias("dummy"),visibility("hidden")));', '-flto='+mode)
            b=self.obj('local_data', 'static int dummy=22; extern int second __attribute__((weak,alias("dummy"),visibility("hidden")));', '-flto='+mode)
            caller=self.obj('alias_caller', 'extern int first(void),second; int result(void){return first()+second;}', '-flto='+mode)
            for archived in [False, True]:
                inputs=[a,b]
                if archived:
                    archive=self.dir/(mode+'.a')
                    run(AR,'rcs',archive,a,b)
                    inputs=[archive]
                for linker,flags in [(BINARY,[]), (BINARY,['--lto-adapter='+str(worker)]), (LLD,[])]:
                    out=self.link([caller,*inputs],'--export=result',*flags,linker=linker)
                    self.assertEqual(self.execute(out,'e.result()'),42)

    def test_advanced_lto_internalization_and_empty_modules(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full','thin']:
            ir=self.obj('internalize_ir','int needed(int x){return x*2;} int ir_result(void){return needed(20)+2;} int unused_unique(void){return 99;}','-flto='+mode)
            native=self.obj('internalize_native','extern int needed(int),ir_result(void); int result(void){return needed(20)+ir_result()-40;}')
            out=self.link([ir,native],'--export=result','--save-temps','--lto-adapter='+str(worker))
            self.assertEqual(self.execute(out,'e.result()'),42)
            optimized=list(self.dir.glob('*.opt.bc'))
            self.assertTrue(optimized)
            for path in optimized:
                text=run('llvm-dis',path,'-o','-').stdout
                self.assertNotRegex(text,r'define[^\n]*@unused_unique')
            attributes=self.obj('attributes_ir', 'static int x; __attribute__((constructor)) static void init(void){x=42;} __attribute__((export_name("answer"))) int answer_impl(void){return x;}', '-flto='+mode)
            out=self.link([attributes],'--export=__wasm_call_ctors','--lto-adapter='+str(worker))
            self.assertEqual(self.execute(out,'(e.__wasm_call_ctors(),e.answer())'),42)
            for wide in [False,True]:
                dead=self.obj('empty_ir','int unused(void){return 42;}','-flto='+mode,*(['--target=wasm64'] if wide else []))
                out=self.link([dead],'--lto-adapter='+str(worker),*(['-mwasm64'] if wide else []))
                self.node_flags=MEMORY64_NODE_FLAGS if wide else []
                self.assertEqual(self.execute(out,'WebAssembly.Module.exports(m).filter(x=>x.kind==="function").length'),0)

    def test_advanced_lto_shared_memory64_and_partial(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full','thin']:
            for wide in [False,True]:
                flags=['-flto='+mode,'-fPIC',*(['--target=wasm64'] if wide else [])]
                a=self.obj('worker_pic_a','extern int twice(int); int value=21; int *p=&value; int result(void){return twice(*p);}',*flags)
                b=self.obj('worker_pic_b','int twice(int x){return x*2;}',*flags)
                for partial in [False,True]:
                    for linker in [BINARY,LLD]:
                        controls=['--lto-CGO3','--lto-partitions=2','--thinlto-jobs=2',
                            *(['-mwasm64'] if wide else []),*(['--lto-adapter='+str(worker)] if linker==BINARY else [])]
                        inputs=[self.partial([a,b],*controls,linker=linker)] if partial else [a,b]
                        out=self.link(inputs,'--shared','-Bsymbolic','--export-all',*controls,linker=linker)
                        self.assertEqual(self.shared_execute(out,'a.result()',memory64=wide),42)

    @unittest.skipUnless(os.name == 'posix', 'shared-library discovery fixture uses POSIX paths')
    def test_advanced_lto_adapter_discovery_and_install_failure(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        isolated=self.dir/'isolated';isolated.mkdir()
        executable=isolated/Path(BINARY).name
        # Installation fixtures must not change the tested executable's ctime:
        # hard-link creation/removal invalidates concurrent derived-cache proofs.
        shutil.copy2(BINARY,executable)
        wrong=isolated/'libbald-lto.so'
        wrong.write_bytes(b'invalid shared library')
        matching=self.dir/'matching';matching.mkdir()
        installed=matching/'libbald-lto.so'
        shutil.copy2(worker,installed)
        obj=self.obj('worker_discovery','int result(void){return 42;}','-flto=thin')
        out=self.dir/'discovery.wasm'
        env=dict(os.environ,PATH=str(matching)+os.pathsep+os.environ['PATH'])
        env.pop('BALD_LTO_ADAPTER',None)
        command=[executable,*shlex.split(os.environ.get('BALD_WASM_ARGS','')),
                 '--no-entry','--export=result','--lto-CGO2',obj,'-o',out]
        # Helpers beside libLTO take priority over executable/PATH discovery.
        # Give this installation fixture its own copy of the selected runtime.
        probe=run(*command,'--verbose','--lto-adapter='+str(worker),env=env,ok=False)
        self.assertEqual(probe.returncode,0,probe.stderr)
        self.assertEqual(self.execute(out,'e.result()'),42)
        runtime_line=next(line for line in probe.stderr.splitlines() if 'using libLTO ' in line)
        runtime=Path(runtime_line.split('using libLTO ',1)[1])
        runtime_dir=self.dir/'runtime';runtime_dir.mkdir()
        library=runtime_dir/runtime.name
        shutil.copy2(runtime,library)
        command.append('--lto-library='+str(library))
        result=run(*command,env=env,ok=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.execute(out,'e.result()'),42)
        # A discovered helper that cannot load is skipped, and --verbose
        # says why; with no other helper the embedded one serves.
        result=run(*command,'--verbose',env=env,ok=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn(f'skipping LTO helper {wrong}: ',result.stderr)
        self.assertIn(f'using LTO helper {installed}',result.stderr)
        embedded=dict(env,PATH=os.environ['PATH'],XDG_CACHE_HOME=str(self.dir/'xdg'))
        result=run(*command,'--verbose',env=embedded,ok=False)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn(f'skipping LTO helper {wrong}: ',result.stderr)
        self.assertIn(f'using LTO helper {self.dir/"xdg"}',result.stderr)
        self.assertEqual(self.execute(out,'e.result()'),42)
        previous=out.read_bytes()
        result=run(*command,'--lto-adapter='+str(wrong),env=env,ok=False)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('cannot load',result.stderr)
        self.assertEqual(out.read_bytes(),previous)
        manifest=Path(__file__).resolve().parent.parent/'Cargo.toml'
        previous=installed.stat().st_ino
        failed=run('cargo','run','--quiet','--locked','--manifest-path',manifest,'-p','bald-lto-build','--',
                   '--cxx','/bin/false','--output',installed,ok=False)
        self.assertNotEqual(failed.returncode,0)
        self.assertEqual(installed.stat().st_ino,previous)
        self.assertEqual(installed.read_bytes(),worker.read_bytes())

    def test_advanced_lto_mixed_definition_order(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full','thin']:
            for native_weak,ir_weak in [(False,False),(True,True),(True,False),(False,True)]:
                native=self.obj('order_native',('__attribute__((weak)) ' if native_weak else '')+'int value(void){return 21;}')
                ir=self.obj('order_ir',('__attribute__((weak)) ' if ir_weak else '')+'int value(void){return 42;}','-flto='+mode)
                caller=self.obj('order_caller','extern int value(void); int result(void){return value();}','-flto='+mode)
                for inputs in [[native,ir,caller],[ir,native,caller]]:
                    for flag in ['--allow-multiple-definition','--noinhibit-exec']:
                        if native_weak != ir_weak:
                            expected=42 if native_weak else 21
                        else:
                            last = flag=='--noinhibit-exec' and not native_weak
                            expected=42 if inputs[-2 if last else 0]==ir else 21
                        reference=self.execute(self.link(inputs,'--export=result',flag,linker=LLD),'e.result()')
                        self.assertEqual(reference,expected)
                        actual=self.execute(self.link(inputs,'--export=result',flag,'--lto-adapter='+str(worker)),'e.result()')
                        self.assertEqual(actual,expected,(mode,native_weak,ir_weak,inputs,flag))

    def test_lto_duplicate_resolution_controls(self):
        if not LTO_HELPER.is_file():self.skipTest('requires LLVM resolution worker')
        for mode in ['full','thin']:
            a=self.obj('lto_duplicate_a','int result(void){return 21;}','-flto='+mode)
            b=self.obj('lto_duplicate_b','int result(void){return 42;}','-flto='+mode)
            for flag,expected in [('--allow-multiple-definition',21),('--noinhibit-exec',42)]:
                out=self.link([a,b],'--export=result',flag)
                self.assertEqual(self.execute(out,'e.result()'),expected)
            out=self.dir/'protected.wasm';out.write_bytes(b'previous')
            p=run(BINARY,'--no-entry','--export=result','--noinhibit-exec','--fatal-warnings',a,b,'-o',out,ok=False)
            self.assertNotEqual(p.returncode,0)
            self.assertEqual(out.read_bytes(),b'previous')

    def test_passive_and_explicit_memory_data_objects(self):
        for wide in [False,True]:
            obj=self.obj('data_forms','int data=42; int result(void){return data;}',*(['--target=wasm64'] if wide else []))
            original=obj.read_bytes()
            for flag in [1,2]:
                rewritten=bytearray(original[:8]);p=8
                while p<len(original):
                    kind=original[p];size,start=read_leb(original,p+1);end=start+size
                    payload=original[start:end]
                    if kind==11:
                        count,q=read_leb(payload,0);self.assertEqual(count,1)
                        old,q=read_leb(payload,q);self.assertEqual(old,0)
                        begin=q;q+=1;_,q=read_leb(payload,q);self.assertEqual(payload[q],11);q+=1
                        payload=uleb(1)+uleb(flag)+(uleb(0)+payload[begin:q] if flag==2 else b'')+payload[q:]
                    rewritten+=bytes([kind])+uleb(len(payload))+payload;p=end
                changed=self.dir/('data-form-'+str(flag)+'.o');changed.write_bytes(rewritten)
                flags=['--export=result',*(['-mwasm64'] if wide else [])]
                self.node_flags=MEMORY64_NODE_FLAGS if wide else []
                for linker in [BINARY,LLD]:
                    self.assertEqual(self.execute(self.link([changed],*flags,linker=linker),'e.result()'),42)
                    partial=self.partial([changed],*(['-mwasm64'] if wide else []),linker=linker)
                    for consumer in [BINARY,LLD]:
                        self.assertEqual(self.execute(self.link([partial],*flags,linker=consumer),'e.result()'),42)

    def test_reproduction_archive_and_response_quoting(self):
        import tarfile
        obj=self.obj('input with spaces','int result(void){return 42;}')
        for quoting in ['posix','windows']:
            archive=self.dir/(quoting+'.tar')
            out=self.dir/(quoting+'.wasm')
            response=self.dir/(quoting+'.rsp')
            response.write_text('--no-entry --export=result "'+str(obj)+'" -o "'+str(out)+'"')
            run(BINARY,'--rsp-quoting='+quoting,'--reproduce',archive,'@'+str(response))
            self.assertEqual(self.execute(out,'e.result()'),42)
            extracted=self.dir/(quoting+'-extracted')
            with tarfile.open(archive) as tar:
                tar.extractall(extracted,filter='data')
            root=extracted/quoting
            obj.rename(obj.with_suffix('.saved'))
            try:
                result=run(BINARY,'--rsp-quoting='+quoting,'@response.txt',cwd=root,ok=False)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(self.execute(root/out.name,'e.result()'),42)
            finally:obj.with_suffix('.saved').rename(obj)
        missing=self.obj('missing','extern int absent(void); int result(void){return absent();}')
        archive=self.dir/'failure.tar'
        failed=run(BINARY,'--no-entry','--export=result','--reproduce='+str(archive),missing,'-o',out,ok=False)
        self.assertNotEqual(failed.returncode,0)
        self.assertTrue(archive.is_file())

    def test_pic_bss_without_stored_zeros(self):
        for wide in [False,True]:
            sizes=[]
            for bulk in [False,True]:
                obj=self.obj('pic_zeros','int zero[4096]; int data=21; int result(void){return data*2+zero[7];}',
                    '-fPIC','-mbulk-memory' if bulk else '-mno-bulk-memory',*(['--target=wasm64'] if wide else []))
                for linker in [BINARY,LLD]:
                    out=self.link([obj],'--shared','--export-all',*(['-mwasm64'] if wide else []),linker=linker)
                    size=out.stat().st_size
                    self.assertEqual(self.shared_execute(out,'a.result()',memory64=wide,initial_fill=85),42)
                    if linker == BINARY:sizes.append(size)
            self.assertLess(sizes[1]+12000,sizes[0])

    def test_distributed_thinlto_path_mapping_and_lazy_inputs(self):
        worker=LTO_HELPER
        if not worker.is_file():self.skipTest('requires LLVM resolution worker')
        a=self.obj('index_main','int result(void){return 42;}','-flto=thin')
        unused=self.obj('index_unused','int unused(void){return 9;}','-flto=thin')
        for linker in [BINARY,LLD]:
            destination=self.dir/(Path(linker).name+'.indexes')
            destination.mkdir()
            native=self.dir/'native'
            listing=self.dir/(Path(linker).name+'.listed')
            run(linker,'--no-entry','--export=result','--thinlto-index-only='+str(listing),
                '--thinlto-emit-imports-files','--thinlto-object-suffix-replace=.o;.native',
                '--thinlto-prefix-replace='+str(self.dir)+';'+str(destination)+';'+str(native),
                a,'--start-lib',unused,'--end-lib','-o',self.dir/'unused.wasm')
            for obj in [a,unused]:
                path=destination/(obj.stem+'.native.thinlto.bc')
                run('llvm-bcanalyzer',path)
                self.assertTrue(path.with_name(obj.stem+'.native.imports').exists())
            self.assertEqual(listing.read_text().splitlines(),[str(native/(a.stem+'.native'))])

    def test_resolution_lto_controls(self):
        worker = LTO_HELPER
        if not worker.is_file():
            self.skipTest('run cargo run --locked -p bald-lto-build -- to test LLVM resolution controls')
        for mode in ['full','thin']:
            a=self.obj('worker_a','extern int twice(int); int result(int x){return twice(x)+2;}', '-flto='+mode)
            b=self.obj('worker_b','int twice(int x){return x*2;}', '-flto='+mode)
            for linker in [BINARY,LLD]:
                for cgo in [0,3]:
                    native=self.dir/(Path(linker).name+mode+str(cgo)+'.native')
                    out=self.link([a,b],'--export=result','--lto-O2','--lto-CGO'+str(cgo),
                        '--lto-partitions=2','--thinlto-jobs=2','--save-temps',
                        '--lto-obj-path='+str(native),linker=linker)
                    self.assertEqual(self.execute(out,'e.result(20)'),42)
                    saved=list(self.dir.glob('*.bc'))
                    self.assertTrue(saved)
                    for bitcode in saved:
                        if bitcode.stat().st_size:
                            run('llvm-bcanalyzer',bitcode)
                    objects=sorted(self.dir.glob(native.name+'*'))
                    self.assertGreaterEqual(len(objects),2)
                    out=self.link(objects,'--export=result',linker=linker)
                    self.assertEqual(self.execute(out,'e.result(20)'),42)

    def test_distributed_thinlto_and_cache_policy(self):
        worker=LTO_HELPER
        if not worker.is_file():
            self.skipTest('run cargo run --locked -p bald-lto-build -- to test distributed ThinLTO')
        a=self.obj('distributed_a','extern int twice(int); int result(int x){return twice(x)+2;}','-flto=thin')
        b=self.obj('distributed_b','int twice(int x){return x*2;}','-flto=thin')
        for linker in [BINARY,LLD]:
            cache=self.dir/(Path(linker).name+'.cache')
            for _ in range(2):
                out=self.link([a,b],'--export=result','--thinlto-emit-index-files','--thinlto-emit-imports-files',
                    '--thinlto-cache-dir='+str(cache),'--thinlto-cache-policy=prune_interval=0s:cache_size_files=1',linker=linker)
                self.assertEqual(self.execute(out,'e.result(20)'),42)
                self.assertLessEqual(len(list(cache.rglob('llvmcache-*'))),1)
                for obj in [a,b]:
                    run('llvm-bcanalyzer',str(obj)+'.thinlto.bc')
                    self.assertTrue(Path(str(obj)+'.imports').exists())
            listing=self.dir/(Path(linker).name+'.objects')
            protected=self.dir/'no-final-output.wasm'
            protected.write_bytes(b'preserve')
            run(linker,'--no-entry','--export=result','--thinlto-index-only='+str(listing),
                '--thinlto-emit-imports-files',a,b,'-o',protected)
            self.assertEqual(protected.read_bytes(),b'preserve')
            self.assertEqual(set(listing.read_text().splitlines()),{str(a),str(b)})
            backend_clang = str(Path(linker).with_name('clang')) if linker != BINARY and Path(linker).with_name('clang').is_file() else CLANG
            # Clang reads only the summary index versions its own LLVM writes;
            # an older one turns wasm-ld's index into an empty object.
            if linker != BINARY and backend_clang == CLANG and CLANG_MAJOR != LLD_MAJOR:
                continue
            generated=[]
            for obj in [a,b]:
                native=obj.with_suffix('.native.o')
                run(backend_clang,'--target=wasm32-unknown-unknown','-x','ir','-c',obj,
                    '-fthinlto-index='+str(obj)+'.thinlto.bc','-o',native)
                generated.append(native)
            self.assertEqual(self.execute(self.link(generated,'--export=result',linker=linker),'e.result(20)'),42)

    def test_emit_relocations_list_shared_undefined_symbols_once(self):
        # Each input declares its own __stack_pointer and imported function;
        # like wasm-ld, the retained symbol table names each once.
        a = self.obj('stack_a', 'int b(int); int ext(int); int a(int x){volatile int buf[4]; buf[0]=x; return b(buf[0])+ext(x);}')
        b = self.obj('stack_b', 'int ext(int); int b(int x){volatile int buf[4]; buf[1]=x; return buf[1]+ext(1);}')
        for linker in [BINARY, LLD]:
            out = self.link([a, b], '--export=a', '--emit-relocs', '--allow-undefined', linker=linker)
            dump = run('llvm-readobj', '--symbols', '--relocations', out).stdout
            for symbol in ['__stack_pointer', 'ext']:
                self.assertEqual(len(re.findall(rf'^\s+Name: {symbol}$', dump, re.M)), 1, (linker, symbol))
            self.assertEqual(self.execute(out, 'e.a(20)', '{env:{ext:x=>1}}'), 22)

    def test_retained_aliases_debug_globals_and_comdats(self):
        aliases = self.obj('retained_aliases', 'int value=21; '
                           'extern int alias_value __attribute__((alias("value"))); '
                           'int result(int x){return value+x;} '
                           'extern int alias_result(int) __attribute__((alias("result")));', '-g')
        cpp = self.obj('retained_comdats', 'template<class T> __attribute__((noinline)) '
                       'T twice(T x){return x*2;} template<class T> T storage=3; '
                       'extern "C" int result(int x){return twice(x)+storage<int>;} '
                       'extern "C" __attribute__((constructor(123))) void init(){storage<int> =4;}',
                       '--driver-mode=g++', '-g')
        for obj in [aliases, cpp]:
            for flags in [[], ['--no-gc-sections'], ['--no-merge-data-segments']]:
                listings = []
                metadata = []
                for linker in [LLD, BINARY]:
                    out = self.link([obj], '--export=result', '--emit-relocs', *flags, linker=linker)
                    listing = run('llvm-readobj', '--symbols', '--relocations', out).stdout.split('Format:', 1)[1]
                    listings.append(listing)
                    payload = self.custom_sections(out)['linking']
                    version, pos = read_leb(payload, 0)
                    sections = {}
                    while pos < len(payload):
                        kind = payload[pos]
                        size, pos = read_leb(payload, pos+1)
                        sections[kind] = payload[pos:pos+size]
                        pos += size
                    if 6 in sections:
                        encoded = sections[6]
                        count, pos = read_leb(encoded, 0)
                        init = []
                        symnames = re.findall(r'^    Name: (.*)$', listing, re.M)
                        for _ in range(count):
                            priority, pos = read_leb(encoded, pos)
                            index, pos = read_leb(encoded, pos)
                            init.append((priority, symnames[index]))
                        sections[6] = init
                    if 7 in sections:
                        encoded = sections[7]
                        count, pos = read_leb(encoded, 0)
                        groups = {}
                        names = self.function_names(out)
                        for _ in range(count):
                            size, pos = read_leb(encoded, pos)
                            group = encoded[pos:pos+size].decode()
                            pos += size
                            _, pos = read_leb(encoded, pos)
                            n, pos = read_leb(encoded, pos)
                            entries = []
                            for _ in range(n):
                                kind = encoded[pos]
                                index, pos = read_leb(encoded, pos+1)
                                entries.append((kind, names[index] if kind == 1 else index))
                            groups[group] = entries
                        sections[7] = groups
                    metadata.append(sections)
                    run('obj2yaml', out)
                symbols = lambda text: sorted(re.sub(r'ElementIndex: 0x[0-9A-F]+', 'ElementIndex: <mapped>', s) for s in re.findall(r'  Symbol \{(.*?)\n  \}', text, re.S) if 'Type: SECTION' not in s)
                self.assertEqual(symbols(listings[0]), symbols(listings[1]), (obj.name, flags))
                if obj == aliases:
                    self.assertIn('Name: alias_value', listings[1])
                    self.assertIn('Name: alias_result', listings[1])
                else:
                    for kind in [6, 7]:
                        self.assertIn(kind, metadata[0])
                        self.assertEqual(metadata[0][kind], metadata[1][kind], (kind, flags))

    def test_retained_debug_relocations_name_synthetic_globals(self):
        source = self.dir/'debug_globals.s'
        source.write_text('.globaltype __stack_pointer, i32\n'
                          '.globaltype __tls_base, i32, immutable\n'
                          '.globl result\nresult:\n.functype result () -> (i32)\n'
                          'i32.const 42\nend_function\n'
                          '.section .debug_test,"",@\n.int32 __stack_pointer\n.int32 __tls_base\n')
        obj = source.with_suffix('.o')
        run(CLANG, '--target=wasm32', '-c', source, '-o', obj)
        dumps = []
        for linker in [LLD, BINARY]:
            out = self.link([obj], '--export-all', '--emit-relocs', linker=linker)
            dumps.append(run('llvm-readobj', '--symbols', '--relocations', out).stdout.split('Format:', 1)[1])
            run('obj2yaml', out)
        for dump in dumps:
            self.assertIn('R_WASM_GLOBAL_INDEX_I32 __stack_pointer', dump)
            self.assertIn('R_WASM_GLOBAL_INDEX_I32 __tls_base', dump)
            self.assertEqual(dump.count('R_WASM_GLOBAL_INDEX_I32'), 2)
        symbols = lambda text: sorted(re.sub(r'ElementIndex: 0x[0-9A-F]+', 'ElementIndex: <mapped>', s)
                                     for s in re.findall(r'  Symbol \{(.*?)\n  \}', text, re.S))
        self.assertEqual(symbols(dumps[0]), symbols(dumps[1]))

    def test_emit_relocations(self):
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            target = ['--target=wasm64-unknown-unknown'] if wide else []
            a = self.obj('retained_a', 'extern int twice(int); int data=21; int zero[32]; int *ptr=&data; int result(void){return twice(*ptr)+zero[7];}', '-g', *target)
            b = self.obj('retained_b', 'int twice(int n){return n*2;}', '-g', *target)
            for linker in [BINARY, LLD]:
                for flags in [[], ['--strip-all','--compress-relocations']]:
                    out = self.link([a,b], '--export=result', '--emit-relocs', *(['-mwasm64'] if wide else []), *flags, linker=linker)
                    self.assertEqual(self.execute(out,'e.result()'),42)
                    reader = str(Path(linker).with_name('llvm-readobj')) if linker != BINARY and Path(linker).with_name('llvm-readobj').is_file() else 'llvm-readobj'
                    probe = run(reader,'--relocations','--symbols',out,ok=False)
                    if linker != BINARY and wide and flags and probe.returncode:
                        self.assertIn('invalid relocation offset',probe.stderr)
                        continue  # Both pinned references retain invalid compressed memory64 offsets.
                    self.assertEqual(probe.returncode,0,probe.stderr)
                    dump = probe.stdout
                    self.assertIn(b'reloc.CODE',out.read_bytes())
                    self.assertIn(b'reloc.DATA',out.read_bytes())
                    self.assertIn('Name: zero',dump)
                    self.assertIn('R_WASM_FUNCTION_INDEX_LEB',dump)
                    if not flags:
                        self.assertIn(b'reloc..debug_info',out.read_bytes())
                        self.assertIn('No errors.',run('llvm-dwarfdump','--verify',out).stdout)
                        # LLVM validates symbol and relocation coordinates while reading.
                        run('obj2yaml',out)
            pic = self.obj('retained_pic','int value=21; int *p=&value; int result(void){return *p*2;}', '-fPIC', *target)
            for linker in [BINARY,LLD]:
                out=self.link([pic],'--shared','--export-all','--emit-relocs',*(['-mwasm64'] if wide else []),linker=linker)
                run('llvm-readobj','--relocations','--symbols',out)
                run('obj2yaml',out)
                self.assertEqual(self.shared_execute(out,'a.result()',memory64=wide),42)

    def test_noinhibit_duplicate_policy(self):
        a = self.obj('duplicate_first', 'int value(void){return 21;}')
        b = self.obj('duplicate_last', 'int value(void){return 42;}')
        caller = self.obj('duplicate_caller', 'extern int value(void); int result(void){return value();}')
        for linker in [BINARY, LLD]:
            for extra, expected in [([],42), (['--allow-multiple-definition'],21), (['-z','muldefs'],21)]:
                out = self.dir/'duplicate.wasm'
                p = run(linker, '--no-entry', '--export=result', '--noinhibit-exec', *extra, caller,a,b,'-o',out)
                self.assertEqual(self.execute(out,'e.result()'),expected)
                self.assertEqual('duplicate symbol' in p.stderr, not extra)
            p = run(linker, '--no-entry','--export=result','--noinhibit-exec',caller,'-o',out,ok=False)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('undefined symbol',p.stderr)

    def test_partial_data_merging_defaults(self):
        obj = self.obj('partial_gc_data', 'int unused[1024]={1}; int live=42; int result(void){return live;}')
        for linker in [BINARY, LLD]:
            sizes = {}
            for label, flags in [
                ('default', []),
                ('separate', ['--no-merge-data-segments']),
                ('merged', ['--merge-data-segments']),
                ('last_separate', ['--merge-data-segments', '--no-merge-data-segments']),
                ('last_merged', ['--no-merge-data-segments', '--merge-data-segments']),
            ]:
                partial = self.partial([obj], *flags, linker=linker)
                for consumer in [BINARY, LLD]:
                    out = self.link([partial], '--export=result', '--strip-all', linker=consumer)
                    self.assertEqual(self.execute(out, 'e.result()'), 42)
                    sizes[label, consumer] = out.stat().st_size
            for consumer in [BINARY, LLD]:
                self.assertEqual(sizes['default', consumer], sizes['separate', consumer])
                self.assertEqual(sizes['last_separate', consumer], sizes['separate', consumer])
                self.assertEqual(sizes['last_merged', consumer], sizes['merged', consumer])
                self.assertGreater(sizes['merged', consumer] - sizes['default', consumer], 4000)

    def test_debug_string_merging(self):
        a = self.obj('strings_debug_a', 'extern int twice(int); int result(void) { return twice(21); }', '-g')
        b = self.obj('strings_debug_b', 'int twice(int n) { return n*2; }', '-g')
        for linker in [BINARY, LLD]:
            sizes = []
            for level in [0, 1, 2]:
                out = self.link([a,b], '--export=result', '-O'+str(level), linker=linker)
                self.assertEqual(self.execute(out, 'e.result()'), 42)
                self.assertIn('No errors.', run('llvm-dwarfdump', '--verify', out).stdout)
                dump = run('llvm-dwarfdump', '--debug-info', out).stdout
                self.assertIn('twice', dump)
                self.assertIn('result', dump)
                sizes.append(out.stat().st_size)
            self.assertLess(sizes[1], sizes[0])
            partial = self.partial([a,b], linker=linker)
            for consumer in [BINARY, LLD]:
                out = self.link([partial], '--export=result', linker=consumer)
                self.assertIn('No errors.', run('llvm-dwarfdump', '--verify', out).stdout)
                self.assertEqual(self.execute(out, 'e.result()'), 42)

    def test_debug_relocations_and_stripping(self):
        a = self.obj('debug_a', 'extern int twice(int); int result(void) { return twice(21); }', '-g')
        b = self.obj('debug_b', 'int twice(int n) { return n*2; }', '-g')
        out = self.link([a,b], '--export=result')
        self.assertEqual(self.execute(out, 'e.result()'), 42)
        verified = run('llvm-dwarfdump', '--verify', out)
        self.assertIn('No errors.', verified.stdout)
        self.assertIn(b'.debug_info', out.read_bytes())
        self.assertIn(b'producers', out.read_bytes())
        for flag in ('--strip-debug', '--strip-all'):
            out = self.link([a,b], '--export=result', flag)
            self.assertNotIn(b'.debug_info', out.read_bytes())
            self.assertEqual(self.execute(out, 'e.result()'), 42)

    def custom_sections(self, path):
        """Return ``{name: payload}`` for the custom sections of ``path``."""
        result = {}
        for kind, payload in wasm_sections(path.read_bytes()):
            if kind == 0:
                size, pos = read_leb(payload, 0)
                result[payload[pos:pos+size].decode()] = payload[pos+size:]
        return result

    def assembled(self, name, source, *flags):
        path = self.dir/(name+'.s')
        path.write_text(source)
        run(CLANG, '--target=wasm32', *flags, '-c', path, '-o', path.with_suffix('.o'))
        return path.with_suffix('.o')

    def test_negative_memory_address_offsets(self):
        # -O2 folds the index bias into `i32.const arr-1200`, and the data
        # pointer below is below address 0. Like wasm-ld, signed and
        # fixed-width address fields wrap instead of overflowing.
        source = ('static int arr[400]={1,2,3}; int get(int i){return arr[i-300];} '
                  'int *volatile q=arr-350; int via(int i){return q[i];}')
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            obj = self.obj('negative_offsets', source, '-O2', *(['--target=wasm64'] if wide else []))
            for linker in differential_linkers(wide):
                out = self.link([obj], '--export=get', '--export=via', *(['-mwasm64'] if wide else []), linker=linker)
                self.assertEqual(self.execute(out, '[e.get(300),e.get(302),e.via(350),e.via(351)]'),
                                 [1, 3, 1, 2], (wide, linker))

    def test_apply_data_relocs_reference_after_memory_init(self):
        # Zeroing imported .bss also adds __wasm_init_memory;
        # __wasm_apply_data_relocs must still reach its own body.
        obj = self.obj('apply_relocs', '''
            int zeros[10]; int x=5; int *px=&x;
            void set(int v){zeros[1]=v;}
            int get(void){return zeros[1]+*px;}''', '-fPIC', '-mbulk-memory')
        for linker in [BINARY, LLD]:
            out = self.link([obj], '--experimental-pic', '--shared', '--export=set', '--export=get', linker=linker)
            self.assertEqual(self.shared_execute(out, '[a.get(),(a.set(10),a.__wasm_apply_data_relocs(),a.get())]'),
                             [5, 15], linker)

    def test_apply_data_relocs_references_stay_undefined(self):
        # Current wasm-ld synthesizes __wasm_apply_data_relocs after symbol
        # resolution: a reference to it is an undefined symbol, an error
        # unless the policy imports it, even beside the linker's own export.
        obj = self.obj('apply_reference', '''
            extern void __wasm_apply_data_relocs(void);
            int x=5; int *px=&x;
            int get(void){__wasm_apply_data_relocs(); return *px;}''', '-fPIC')
        listing = ('const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
                   'console.log(JSON.stringify([WebAssembly.Module.imports(m).map(i=>i.module+"."+i.name).sort(),'
                   'WebAssembly.Module.exports(m).map(e=>e.name).sort()]))')
        for mode in [['--shared'], ['--pie', '--import-memory']]:
            seen = []
            for linker in [BINARY, LLD]:
                p = run(linker, '--no-entry', *mode, '--export=get', obj, '-o', self.dir/'reference.wasm', ok=False)
                self.assertIn('undefined symbol: __wasm_apply_data_relocs', p.stderr, (mode, linker))
                out = self.link([obj], *mode, IMPORT_DYNAMIC, '--export=get', linker=linker)
                seen.append(json.loads(run(NODE, '-e', listing, out).stdout))
            self.assertEqual(seen[0], seen[1], mode)
            self.assertIn('env.__wasm_apply_data_relocs', seen[0][0], mode)
            self.assertIn('__wasm_apply_data_relocs', seen[0][1], mode)

    def test_debug_relocations_against_dead_symbols_use_tombstones(self):
        # wasm-ld writes -2 into .debug_ranges/.debug_loc and -1 into other
        # DWARF sections for collected functions and data.
        source = '''extern int ext(int);
            int dead(int x){int y=ext(x); y=ext(y*3); return ext(y)+x;}
            static int table[4]={1,2,3,4}; int dead_data(int x){return table[x];}
            int result(int x){int y=ext(x); y=ext(y*3); return ext(y)+x;}
            int other(int x){return x+1;}'''
        for dwarf in ['-gdwarf-4', '-gdwarf-5']:
            obj = self.obj('tombstones', source, '-O2', dwarf)
            sections = [self.custom_sections(self.link([obj], '--export=result', '--export=other', '--allow-undefined', linker=linker))
                        for linker in [BINARY, LLD]]
            names = [name for name in sections[1] if name.startswith('.debug_')]
            self.assertIn('.debug_info', names)
            for name in names:
                self.assertEqual(sections[0].get(name), sections[1][name], (dwarf, name))
            if dwarf == '-gdwarf-4':
                self.assertIn(b'\xfe\xff\xff\xff\xfe\xff\xff\xff', sections[0]['.debug_ranges'])
                self.assertIn(b'\xfe\xff\xff\xff', sections[0]['.debug_loc'])
            self.assertIn(b'\xff\xff\xff\xff', sections[0]['.debug_line'])

    def test_debug_tls_variable_locations(self):
        source = '_Thread_local int tv = 3; int pad[64] = {1}; int run(void){ return tv + pad[0]; }'
        for wide in [False, True]:
            self.node_flags = MEMORY64_NODE_FLAGS if wide else []
            for shared in [False, True]:
                for imported in [False, True]:
                    compile_flags = (['--target=wasm64'] if wide else []) + (['-matomics', '-mbulk-memory'] if shared else [])
                    obj = self.obj('dbgtls', source, '-g', *compile_flags)
                    link_flags = (['-mwasm64'] if wide else []) + (['--shared-memory'] if shared else [])
                    link_flags += ['--max-memory=262144'] + (['--import-memory'] if imported else [])
                    locations = []
                    for linker in [BINARY, LLD]:
                        out = self.link([obj], '--export=run', *link_flags, linker=linker)
                        dump = run('llvm-dwarfdump', '--name=tv', out).stdout
                        location = re.search(r'DW_AT_location\s+\((.*)\)', dump).group(1)
                        locations.append(location)
                        imports = '{}'
                        if imported:
                            pages = MEMORY64_INITIAL if wide else '4'
                            descriptor = '{initial:'+pages+',maximum:'+pages+',shared:'+str(shared).lower()
                            if wide:
                                descriptor += ','+MEMORY64_DESCRIPTOR
                            imports = '{env:{memory:new WebAssembly.Memory('+descriptor+'})}}'
                        self.assertEqual(self.execute(out, 'e.run()', imports), 4)
                    if shared:
                        self.assertEqual(locations[0].split(', ', 1)[1], locations[1].split(', ', 1)[1])
                        self.assertIn('DW_OP_addr 0x0,', locations[0])
                    else:
                        # No __tls_base exists; both writers use an unresolved
                        # debug-only global tombstone rather than a fake address.
                        self.assertEqual(locations[0].split(', ')[0], locations[1].split(', ')[0])

    def test_debug_type_unit_comdat_sections(self):
        # -fdebug-types-section puts each type unit in a COMDAT custom
        # section; only the first copy of a type unit is kept.
        header = 'struct Foo { int a; int b; };'
        sources = [header+'inline int get(Foo f){return f.a+f.b;} int use(Foo f){return get(f);} extern "C" int result(void){Foo f{20,22}; return use(f);}',
                   header+'int use2(Foo f){return f.a;}']
        for dwarf in ['-gdwarf-4', '-gdwarf-5']:
            objects = []
            for i, source in enumerate(sources):
                cc = self.dir/f'types_{i}.cc'
                cc.write_text(source)
                objects.append(cc.with_suffix('.o'))
                run(CLANG, '--target=wasm32-unknown-unknown', '-O1', '-ffunction-sections', dwarf,
                    '-fdebug-types-section', '-c', cc, '-o', objects[-1])
            for flags in [[], ['-O0']]:
                sections = []
                for linker in [BINARY, LLD]:
                    out = self.link(objects, '--export=result', *flags, linker=linker)
                    self.assertEqual(self.execute(out, 'e.result()'), 42)
                    # LLVM 22's verifier rejects legal suffix-pooled DWARF 5
                    # strings (Foo inside a mangled name) from both linkers.
                    # Verify unmerged strings, and compare every debug payload
                    # against wasm-ld in both optimized and unmerged output.
                    if dwarf == '-gdwarf-4' or flags:
                        self.assertIn('No errors.', run('llvm-dwarfdump', '--verify', out).stdout)
                    else:
                        self.assertRegex(run('llvm-dwarfdump', '--name=Foo', out).stdout,
                                         r'DW_AT_name\s+\("Foo"\)')
                    sections.append(self.custom_sections(out))
                for name, payload in sections[1].items():
                    if name.startswith('.debug_'):
                        self.assertEqual(sections[0].get(name), payload, (dwarf, flags, name))

    def test_table_index_relocation_in_custom_section(self):
        # A table-index relocation outside code and data does not give a
        # function a table slot; wasm-ld writes 0 there.
        obj = self.assembled('custom_table_index', '''
.functype f () -> (i32)
.section .text.f,"",@
.globl f
.type f,@function
f:
.functype f () -> (i32)
i32.const 42
end_function
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
call f
end_function
.section .custom_section.mysec,"",@
.int32 f
.int32 f@FUNCINDEX
''')
        # The assembler emits FUNCTION_OFFSET_I32 for `.int32 f`; turn it
        # into TABLE_INDEX_I32 (kind 2), as other producers can emit.
        data = obj.read_bytes()
        patched = data[:8]
        for kind, payload in wasm_sections(data):
            if kind == 0 and payload.startswith(blob(b'reloc.mysec')):
                _, pos = read_leb(payload, len(blob(b'reloc.mysec')))
                count, pos = read_leb(payload, pos)
                # Type 8, offset 0, symbol 0, addend 0; kind 2 has no addend.
                self.assertEqual((count, payload[pos:pos+4]), (2, b'\x08\0\0\0'))
                payload = payload[:pos] + b'\x02\0\0' + payload[pos+4:]
            patched += section(kind, payload)
        obj.write_bytes(patched)
        for linker in [BINARY, LLD]:
            out = self.link([obj], '--export=result', linker=linker)
            self.assertEqual(self.execute(out, 'e.result()'), 42)
            self.assertEqual(self.custom_sections(out)['mysec'], bytes(8), linker)

    def cooperative_object(self, name, source, wide=False):
        """Assemble WASI P3-style code: TLS through __wasm_get_tls_base."""
        path = self.dir/(name+'.s')
        features = COOPERATIVE_FEATURES
        if wide:
            # Pointers are i64, the TLS base functions' values included.
            for old, new in [('() -> (i32)\n\t.section\t.text.get', '() -> (i64)\n\t.section\t.text.get'),
                             ('.local\ti32', '.local\ti64'), ('i32.const\ttv@TLSREL\n\ti32.add', 'i64.const\ttv@TLSREL\n\ti64.add'),
                             ('i32.const\ttz@TLSREL\n\ti32.add', 'i64.const\ttz@TLSREL\n\ti64.add'),
                             ('i32.const\t0\n\ti32.load\tword', 'i64.const\t0\n\ti32.load\tword'),
                             ('.globaltype\tbase, i32', '.globaltype\tbase, i64'),
                             ('() -> (i32)\n\tglobal.get', '() -> (i64)\n\tglobal.get'),
                             ('(i32) -> ()\n\tlocal.get', '(i64) -> ()\n\tlocal.get')]:
                source = source.replace(old, new)
            features = features.replace('.int8\t2\n', '.int8\t3\n') + '\t.int8\t43\n\t.int8\t8\n\t.ascii\t"memory64"\n'
        path.write_text(source + features)
        obj = path.with_suffix('.o')
        run(CLANG, '--target=wasm%d-unknown-unknown' % (64 if wide else 32), '-c', path, '-o', obj)
        return obj

    def test_cooperative_threading(self):
        # Clang 23 passes --cooperative-threading for wasm32-wasip3, whose
        # objects reach the TLS block through __wasm_get_tls_base instead of
        # the __tls_base global. As in wasm-ld 23: the module imports
        # __wasm_set_tls_base and __wasm_get_tls_base, first, unless an
        # input defines them; the TLS template is passive and the start
        # function copies it for the main thread, setting its base, while
        # __wasm_init_tls does so for each later thread; __init_tls_base,
        # __tls_size and __tls_align are kept for the embedder, and the
        # table is exported. TLS needs bulk-memory but not atomics.
        tls = self.cooperative_object('coop_tls', COOPERATIVE_TLS)
        plain = self.obj('coop_plain', 'int plain(int x){return x*3;}')
        imports = ('(()=>{let base=-1; globalThis.tlsBase=()=>base; return {env:{'
                   '__wasm_set_tls_base:v=>{base=v}, __wasm_get_tls_base:()=>base}}})()')
        expression = ('[tlsBase(), e.get(), (e.bump(), e.get()), (e.__wasm_init_tls(0x18000), tlsBase()), '
                      'e.get(), e.__init_tls_base.value, e.__tls_size.value, e.__tls_align.value, '
                      'typeof e.__indirect_function_table]')
        listing = ('const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));'
                   'console.log(JSON.stringify([WebAssembly.Module.imports(m).map(i=>i.module+"."+i.name+":"+i.kind),'
                   'WebAssembly.Module.exports(m).map(e=>e.name).sort()]))')
        flags = ['--cooperative-threading', '--export=get', '--export=bump', '--export=__wasm_init_tls',
                 '--export=__init_tls_base', '--export=__tls_size', '--export=__tls_align']
        results = []
        for linker in [BINARY, LLD]:
            out = self.link([tls], *flags, linker=linker)
            results.append((self.execute(out, expression, imports),
                            json.loads(run(NODE, '-e', listing, out).stdout)))
        self.assertEqual(results[0], results[1])
        values, (imported, exported) = results[0]
        # tv is 5 and tz 0 in each thread's block; data holds 11.
        self.assertEqual(values[1:5], [16, 17, 0x18000, 16])
        self.assertEqual(values[0], values[5])
        self.assertEqual(values[6:], [16, 8, 'object'])
        self.assertEqual(imported[:2], ['env.__wasm_set_tls_base:function', 'env.__wasm_get_tls_base:function'])
        self.assertIn('__indirect_function_table', exported)
        # Without TLS the functions are imported all the same, and the TLS
        # globals are 0.
        for linker in [BINARY, LLD]:
            out = self.link([plain], '--cooperative-threading', '--export=plain', '--export=__init_tls_base',
                            '--export=__tls_size', '--export=__tls_align', linker=linker)
            self.assertEqual(self.execute(out, '[e.plain(2), e.__init_tls_base.value, e.__tls_size.value, '
                                          'e.__tls_align.value]', imports), [6, 0, 0, 0], linker)
            self.assertEqual(json.loads(run(NODE, '-e', listing, out).stdout)[0][:2],
                             ['env.__wasm_set_tls_base:function', 'env.__wasm_get_tls_base:function'], linker)
        # An input that defines them, as a C library does, is used instead,
        # and kept although only the linker's startup code calls the setter.
        library = self.cooperative_object('coop_library', COOPERATIVE_LIBRARY)
        for linker in [BINARY, LLD]:
            out = self.link([tls, library], '--cooperative-threading', '--export=get', linker=linker)
            self.assertEqual(self.execute(out, 'e.get()'), 16, linker)
            self.assertEqual(json.loads(run(NODE, '-e', listing, out).stdout)[0], [], linker)
        # Code using the __stack_pointer global cannot take part, and the
        # mode excludes shared memory.
        stack = self.obj('coop_stack', 'int big(int n){volatile char b[200]; for(int i=0;i<n;i++)b[i]=i; return b[n-1];}')
        for linker in [BINARY, LLD]:
            result = run(linker, '--no-entry', '--cooperative-threading', '--export=big', stack,
                         '-o', self.dir/'coop.wasm', ok=False)
            self.assertIn('object file uses globals for thread context, but --cooperative-threading was specified',
                          result.stderr, linker)
            result = run(linker, '--no-entry', '--cooperative-threading', '--shared-memory', tls,
                         '-o', self.dir/'coop.wasm', ok=False)
            self.assertIn('--cooperative-threading is incompatible with --shared-memory', result.stderr, linker)
        # PIC output: the TLS template is passive after the combined data,
        # and the start function sets __init_tls_base from __memory_base.
        pic = self.cooperative_object('coop_tls_pic', '\t.globaltype\t__memory_base, i32, immutable\n' + COOPERATIVE_TLS.replace(
            'i32.const\t0\n\ti32.load\tword', 'global.get\t__memory_base\n\ti32.const\tword@MBREL\n\ti32.add\n\ti32.load\t0'))
        loader = ('''const m=new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));let base=-1;
const env={memory:new WebAssembly.Memory({initial:4}),__memory_base:65536,__table_base:1,
 __indirect_function_table:new WebAssembly.Table({initial:4,element:"anyfunc"}),
 __wasm_set_tls_base:v=>{base=v},__wasm_get_tls_base:()=>base};
const e=new WebAssembly.Instance(m,{env}).exports;const r=[base,e.get()];e.bump();r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(base,e.get(),WebAssembly.Module.imports(m).map(i=>i.name).filter(n=>n.includes("tls")));
console.log(JSON.stringify(r))''')
        results = []
        for linker in [BINARY, LLD]:
            out = self.link([pic], '--shared', '--cooperative-threading', '--export=get', '--export=bump',
                            '--export=__wasm_init_tls', linker=linker)
            results.append(json.loads(run(NODE, '-e', loader, out).stdout))
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0][1:5], [16, 17, 0x30000, 16])
        self.assertEqual(results[0][5], ['__wasm_set_tls_base', '__wasm_get_tls_base'])

    def test_cooperative_tls_template_zero_transitions(self):
        unrelated = self.cooperative_object('unrelated_passive', r"""
.globaltype __memory_base, i32, immutable
.functype unrelated_get () -> (i32)
.section .text.unrelated_get,"",@
.globl unrelated_get
unrelated_get:
.functype unrelated_get () -> (i32)
global.get __memory_base
i32.const unrelated@MBREL
i32.add
i32.load 0
end_function
.section .data.unrelated,"",@
unrelated:
.int32 19
.size unrelated, 4
""")
        original = unrelated.read_bytes()
        rewritten = bytearray(original[:8])
        for kind, payload in wasm_sections(original):
            if kind == 11:
                count, pos = read_leb(payload, 0)
                self.assertEqual(count, 1)
                flag, pos = read_leb(payload, pos)
                self.assertEqual(flag, 0)
                pos += 1  # i32.const
                _, pos = read_leb(payload, pos)
                self.assertEqual(payload[pos], 11)
                payload = uleb(1) + uleb(1) + payload[pos+1:]
            rewritten += bytes([kind]) + uleb(len(payload)) + payload
        unrelated.write_bytes(rewritten)
        loader = r"""const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
let base=-1; const memory=new WebAssembly.Memory({initial:4});
new Uint8Array(memory.buffer).fill(0x55);
const env={memory,__memory_base:65536,__table_base:1,
 __indirect_function_table:new WebAssembly.Table({initial:4,element:'anyfunc'}),
 __wasm_set_tls_base:v=>{base=v},__wasm_get_tls_base:()=>base};
const e=new WebAssembly.Instance(m,{env}).exports;
const r=[e.get()];e.bump();r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(e.get());
e.__wasm_init_tls(0x30000);r.push(e.get());
r.push(e.unrelated_get());console.log(JSON.stringify(r));"""
        for value in [5, 0, 7, 0]:
            source = COOPERATIVE_TLS.replace('.int32\t5', '.int32\t' + str(value)).replace(
                'i32.const\t0\n\ti32.load\tword',
                'global.get\t__memory_base\n\ti32.const\tword@MBREL\n\ti32.add\n\ti32.load\t0')
            obj = self.cooperative_object('edit_template',
                '\t.globaltype\t__memory_base, i32, immutable\n' + source)
            for linker in [BINARY, LLD]:
                out = self.link([unrelated, obj], '--shared', '--cooperative-threading', '--export=get',
                                '--export=bump', '--export=__wasm_init_tls', '--export=unrelated_get', linker=linker)
                self.assertEqual(json.loads(run(NODE, '-e', loader, out).stdout),
                                 [value+11, value+12, value+11, value+11, 19], (linker, value))

    def test_cooperative_threading_wasm64(self):
        # wasm-ld 23 gives the TLS base functions i32 values in wasm64 output
        # too, so it rejects objects that use i64 pointers for them, and
        # Clang 23's wasm64-wasip3 objects, which declare i32 but use i64,
        # make it write an invalid module. Bald gives them pointer-width
        # values and reports a declaration of any other type.
        self.node_flags = MEMORY64_NODE_FLAGS
        tls = self.cooperative_object('coop_tls64', COOPERATIVE_TLS, wide=True)
        imports = ('(()=>{let base=-1n; globalThis.tlsBase=()=>base; return {env:{'
                   '__wasm_set_tls_base:v=>{base=v}, __wasm_get_tls_base:()=>base}}})()')
        out = self.link([tls], '-mwasm64', '--cooperative-threading', '--export=get', '--export=bump', '--export=__wasm_init_tls',
                        '--export=__init_tls_base', '--export=__tls_size', '--export=__tls_align')
        values = self.execute(out, '[tlsBase(), e.get(), (e.bump(), e.get()), (e.__wasm_init_tls(0x18000n), tlsBase()), '
                              'e.get(), e.__init_tls_base.value, e.__tls_size.value, e.__tls_align.value].map(String)', imports)
        self.assertEqual(values[1:5], ['16', '17', str(0x18000), '16'])
        self.assertEqual(values[0], values[5])
        self.assertEqual(values[6:], ['16', '8'])
        library = self.cooperative_object('coop_library64', COOPERATIVE_LIBRARY, wide=True)
        out = self.link([tls, library], '-mwasm64', '--cooperative-threading', '--export=get')
        self.assertEqual(self.execute(out, 'e.get()'), 16)
        result = run(LLD, '--no-entry', '-mwasm64', '--cooperative-threading', '--export=get', tls,
                     '-o', self.dir/'lld.wasm', ok=False)
        self.assertIn('function signature mismatch: __wasm_get_tls_base', result.stderr)
        narrow = self.dir/'coop_narrow.s'
        narrow.write_text('\t.functype\t__wasm_get_tls_base () -> (i32)\n\t.section\t.text.get,"",@\n'
                          '\t.globl\tget\n\t.type\tget,@function\nget:\n\t.functype\tget () -> (i32)\n'
                          '\tcall\t__wasm_get_tls_base\n\tend_function\n')
        run(CLANG, '--target=wasm64-unknown-unknown', '-c', narrow, '-o', narrow.with_suffix('.o'))
        narrow = narrow.with_suffix('.o')
        result = run(BINARY, '--no-entry', '-mwasm64', '--cooperative-threading', '--export=get', narrow, '-o', self.dir/'coop.wasm', ok=False)
        self.assertIn('function signature mismatch: __wasm_get_tls_base\n>>> defined as () -> i64 in <internal>\n'
                      '>>> defined as () -> i32 in', result.stderr)

    def test_tls_export_is_tls_offset(self):
        # Exported TLS globals hold the offset from __tls_base, as in wasm-ld,
        # with or without shared memory.
        obj = self.obj('tls_export', '''
            int pad=1; _Thread_local int first=1; _Thread_local int tv=7;
            int get(void){return tv+pad+first;}
            void *address(void){return &tv;}
            void *base(void){return __builtin_wasm_tls_base();}''', '-matomics', '-mbulk-memory')
        for flags in [['--shared-memory', '--max-memory=131072'], []]:
            for linker in [BINARY, LLD]:
                out = self.link([obj], *flags, '--export=get', '--export=address',
                                '--export=base', '--export=tv', linker=linker)
                self.assertEqual(self.execute(out, 'e.get()'), 9, (flags, linker))
                offset, value = self.execute(out, '[e.address()-e.base(),e.tv.value]')
                self.assertEqual(value, offset, (flags, linker))
                self.assertLess(value, 8, (flags, linker))

    def test_explicit_import_name_exempts_undefined_globals(self):
        # Like functions, globals need an explicit import name to be
        # imported without an undefined-symbol policy; a module alone is not
        # enough, and the env module is not special.
        module_only = self.assembled('global_module_only', '''
.globaltype gx, i32, immutable
.import_module gx, foo
.functype result () -> (i32)
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
global.get gx
end_function
''')
        named = self.assembled('global_env_named', '''
.globaltype gy, i32, immutable
.import_module gy, env
.import_name gy, bar
.functype result () -> (i32)
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
global.get gy
end_function
''')
        for linker in [BINARY, LLD]:
            out = self.dir/'global-imports.wasm'
            failed = run(linker, '--no-entry', '--export=result', module_only, '-o', out, ok=False)
            self.assertNotEqual(failed.returncode, 0, linker)
            self.assertIn('undefined symbol: gx', failed.stderr, linker)
            out = self.link([module_only], '--export=result', '--allow-undefined', linker=linker)
            self.assertEqual(self.execute(out, 'e.result()', '{foo:{gx:41}}'), 41)
            out = self.link([named], '--export=result', linker=linker)
            self.assertEqual(self.execute(out, 'e.result()', '{env:{bar:42}}'), 42)
            out = self.link([named], '--experimental-pic', '--shared', '--export=result', linker=linker)
            self.assertIn('env.bar', [i['module']+'.'+i['name'] for i in json.loads(run(NODE, '-e',
                'console.log(JSON.stringify(WebAssembly.Module.imports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1])))))', out).stdout)])

    def test_tls_relocation_against_non_tls_data(self):
        obj = self.assembled('tls_non_tls', '''
.functype result () -> (i32)
.section .text.result,"",@
.globl result
.type result,@function
result:
.functype result () -> (i32)
i32.const x@TLSREL
i32.const t@TLSREL
i32.add
end_function
.section .tdata.t,"T",@
.globl t
.p2align 2
t:
.int32 1
.size t, 4
.section .data.x,"",@
.globl x
.p2align 2
x:
.int32 5
.size x, 4
.section .custom_section.target_features,"",@
.int8 2
.int8 43
.int8 7
.ascii "atomics"
.int8 43
.int8 11
.ascii "bulk-memory"
''')
        for linker in [BINARY, LLD]:
            out = self.dir/'tls-non-tls.wasm'
            failed = run(linker, '--no-entry', '--export=result', '--shared-memory', '--max-memory=131072', obj, '-o', out, ok=False)
            self.assertNotEqual(failed.returncode, 0, linker)
            self.assertIn('relocation R_WASM_MEMORY_ADDR_TLS_SLEB cannot be used against `x` in non-TLS section: .data',
                          failed.stderr, linker)
            self.link([obj], '--export=result', linker=linker)

    def test_tls_in_unshared_memory(self):
        a = self.obj('a', '_Thread_local int value=21; int result(void) { return value*2; }', '-matomics', '-mbulk-memory', '-ftls-model=local-exec')
        self.assertEqual(self.execute(self.link([a], '--export=result'), 'e.result()'), 42)

    def test_pic_tls_without_shared_memory(self):
        # wasm-ld 23 accepts PIC TLS without --shared-memory but reads the
        # wrong addresses (PARITY.md), so Bald differs on purpose: the TLS
        # block stays in the one PIC data segment, and
        # __wasm_apply_global_relocs sets a mutable __tls_base to
        # __memory_base plus the block's offset. A PIE and a side module in
        # one memory each find their own TLS at any pair of bases.
        source = '''
            int normal = 7;
            _Thread_local int first = 1;
            _Thread_local int value = 8;
            _Thread_local int counter;
            _Thread_local int *pointer = &normal;
            int get(void) { return value; }
            int bump(void) { return ++counter + first; }
            int through(void) { return *pointer; }
            int *address(void) { return &value; }
            void *base(void) { return __builtin_wasm_tls_base(); }'''
        js = '''
const fs = require('fs'), wide = WIDE, ptr = n => wide ? BigInt(n) : n, num = Number;
const results = [];
for (const [mainBase, sideBase] of [[0, 4096], [4096, 1024], [49152, 16384], [100008, 8]]) {
  // Unshared memory of 4 to 8 pages, 64-bit when wide.
  const memory = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
    0,97,115,109,1,0,0,0,5,4,1,wide?5:1,4,8,7,10,1,6,109,101,109,111,114,121,2,0]))).exports.memory;
  const table = new WebAssembly.Table({initial: 4, element: 'anyfunc'});
  const load = (path, base) => {
    const module = new WebAssembly.Module(fs.readFileSync(path));
    const got = {};
    for (const i of WebAssembly.Module.imports(module))
      if (i.module === 'GOT.mem') got[i.name] = new WebAssembly.Global({value: wide ? 'i64' : 'i32', mutable: true}, ptr(0));
    const e = new WebAssembly.Instance(module, {'GOT.mem': got, env: {memory, __indirect_function_table: table,
      __memory_base: ptr(base), __table_base: ptr(0), __table_base32: 0}}).exports;
    // Like a dynamic loader: a GOT.mem address is the export plus the base.
    for (const [name, g] of Object.entries(got)) g.value = ptr(base + num(e[name].value));
    e.__wasm_apply_data_relocs?.();
    return e;
  };
  const main = load(process.argv[1], mainBase), side = load(process.argv[2], sideBase);
  const view = new DataView(memory.buffer);
  results.push([main.get(), side.get(), main.bump(), main.bump(), side.bump(),
    main.through(), side.through(), view.getInt32(num(main.address()), true),
    num(main.base()) - mainBase, num(side.base()) - sideBase,
    num(main.__tls_base.value) === num(main.base()), num(side.__tls_base.value) === num(side.base()),
    num(main.address()) - num(main.base()) === num(main.value.value),
    num(side.address()) - num(side.base()) === num(side.value.value)]);
}
console.log(JSON.stringify(results));'''
        for wide in [False, True]:
            obj = self.obj('pic_tls', source, '-fPIC', '-fvisibility=default', '-matomics', '-mbulk-memory',
                           *(['--target=wasm64'] if wide else []))
            width = ['-mwasm64'] if wide else []
            for inputs in [[obj], [self.partial([obj], *width)]]:
                main = self.dir/'pic-tls-main.wasm'
                main.write_bytes(self.link(inputs, '--pie', '--import-memory', '--export-all', *width).read_bytes())
                side = self.link(inputs, '--shared', '--export-all', *width)
                # The TLS block follows `normal` (and its alignment) in each
                # module's data.
                offset = 8 if wide else 4
                results = json.loads(run(NODE, *(MEMORY64_NODE_FLAGS if wide else []), '-e',
                    js.replace('WIDE', str(wide).lower()), main, side).stdout)
                self.assertEqual(results, [[8, 8, 2, 3, 2, 7, 7, 8, offset, offset, True, True, True, True]] * 4,
                                 (wide, inputs))

    def test_tls_only_pic_active_data(self):
        for wide in [False, True]:
            width = ['-mwasm64'] if wide else []
            for visibility in ['hidden', 'default']:
                obj = self.obj('tls_only', '_Thread_local int value=42; _Thread_local int zero;'
                               'int get(void){return value+zero;} int *address(void){return &value;}',
                               '-fPIC', '-fvisibility='+visibility, '-matomics', '-mbulk-memory',
                               *(['--target=wasm64'] if wide else []))
                for inputs in [[obj], [self.partial([obj], *width)]]:
                    for mode in ['--pie', '--shared']:
                        output = self.link(inputs, mode, '--import-memory',
                                           '--export=get', '--export=address', *width)
                        self.assertEqual(self.shared_execute(output,
                            '[a.get(),b.get(),Number(a.address())-4096,Number(b.address())-8192]',
                            memory64=wide, initial_fill=0x55), [42,42,0,0],
                            (wide, visibility, inputs, mode))

    def test_tls_features(self):
        # As in wasm-ld, live TLS needs the atomics and bulk-memory features,
        # in every output kind. Beyond them, PIC TLS without shared memory
        # needs none: the TLS block is active data, startup code sets
        # __tls_base (no extended-const), and PIC output always allows the
        # mutable globals it defines and --export-all exports. A TLS GOT
        # entry is the variable's address, like any data GOT entry.
        source = '''
.globaltype __tls_base, i32
.functype get () -> (i32)
.section .text.get,"",@
.globl get
.type get,@function
get:
.functype get () -> (i32)
global.get __tls_base
i32.const value@TLSREL
i32.add
i32.load 0
end_function
.functype through_got () -> (i32)
.section .text.through_got,"",@
.globl through_got
.type through_got,@function
through_got:
.functype through_got () -> (i32)
global.get value@GOT@TLS
i32.load 0
end_function
.section .tdata.pad,"T",@
.globl pad
.p2align 2
pad:
.int32 1
.size pad, 4
.section .tdata.value,"T",@
.globl value
.hidden value
.p2align 2
value:
.int32 42
.size value, 4
'''
        featureless = self.assembled('tls_featureless', source)
        for mode in [[], ['--pie'], ['--shared']]:
            for linker in [BINARY, LLD]:
                failed = run(linker, '--no-entry', *mode, '--export-all', featureless,
                             '-o', self.dir/'tls-featureless.wasm', ok=False)
                self.assertNotEqual(failed.returncode, 0, (mode, linker))
                for feature in ['bulk-memory', 'atomics']:
                    self.assertIn(f"'{feature}' feature must be used in order to use thread-local storage",
                                  failed.stderr, (mode, linker))
                for allow in [['--extra-features=atomics,bulk-memory'], ['--no-check-features']]:
                    self.link([featureless], *mode, '--export-all', *allow, linker=linker)
        obj = self.assembled('tls_minimal_features', source + '''
.section .custom_section.target_features,"",@
.int8 2
.int8 43
.int8 7
.ascii "atomics"
.int8 43
.int8 11
.ascii "bulk-memory"
''')
        imports = '{env:{memory:new WebAssembly.Memory({initial:1}),__memory_base:BASE,__table_base:0}}'
        for mode in ['--pie', '--shared']:
            out = self.link([obj], mode, '--export-all', '--import-memory')
            self.assertNotIn(b'extended-const', self.custom_sections(out)['target_features'], mode)
            for base in [0, 1000, 40000]:
                self.assertEqual(self.execute(out, '[e.get(), e.through_got(), e.__tls_base.value]',
                                              imports.replace('BASE', str(base))), [42, 42, base], (mode, base))

    def test_many_common_symbols_keep_maxima_and_allocation_order(self):
        # Independently varying size/alignment and reversed input order
        # exercise losing declarations as well as both allocation paths.
        for count in [8, 9, 64]:
            names = [f'common{i:03d}' for i in range(count)]
            orders = [names[3:]+names[:3], list(reversed(names))]
            specs = [{name: (1+i%5, i%3) for i,name in enumerate(names)},
                     {name: (16+i%7, (i+1)%6) for i,name in enumerate(names)}]
            objects = []
            for index,order in enumerate(orders):
                symbols = uleb(count)
                for name in order:
                    size,alignment = specs[index][name]
                    encoded = name.encode()
                    symbols += bytes([1,3])+uleb(len(encoded))+encoded+uleb(size)+uleb(alignment)
                linking = bytes([7])+b'linking'+bytes([2,8])+uleb(len(symbols))+symbols
                obj = self.dir/f'commons-{count}-{index}.o'
                obj.write_bytes(b'\0asm\1\0\0\0'+bytes([0])+uleb(len(linking))+linking)
                objects.append(obj)
            for first in [0,1]:
                inputs = [objects[first],objects[1-first]]
                expected = {}
                end = 65536 # after the stack, which comes first
                for name in orders[first]:
                    size = max(specs[0][name][0],specs[1][name][0])
                    alignment = 1 << max(specs[0][name][1],specs[1][name][1])
                    end = (end+alignment-1)//alignment*alignment
                    expected[name] = end
                    end += size
                expression = '['+','.join(f'e.{name}.value' for name in names)+',e.__data_end.value]'
                for stage in [inputs,[self.partial(inputs)]]:
                    out = self.link(stage,'--export-all')
                    self.assertEqual(self.execute(out,expression),[expected[name] for name in names]+[end])
                    self.assertTrue(self.execute(out,'new Uint8Array(e.memory.buffer,65536,e.__data_end.value-65536).every(x=>x===0)'))

    def test_common_and_absolute_symbols(self):
        def symbol_object(filename, flags, payload):
            symbol = bytes([1])+uleb(flags)+bytes([6])+b'shared'+payload
            symbols = bytes([1])+symbol
            linking = bytes([7])+b'linking'+bytes([2,8])+uleb(len(symbols))+symbols
            path = self.dir/filename
            path.write_bytes(b'\0asm\1\0\0\0'+bytes([0])+uleb(len(linking))+linking)
            return path
        a = self.obj('a', 'extern int shared[16]; int result(void) { shared[15]=42; return shared[15]+((unsigned long)shared%64); }')
        b = symbol_object('small.o', 3, uleb(4)+bytes([2]))
        c = symbol_object('large.o', 3, uleb(64)+bytes([6]))
        archive = self.dir/'common.a'
        # The current system LLVM predates common-symbol metadata; no LLVM index is needed.
        payload = c.read_bytes()
        header = f'{"large.o/":<16}{0:<12}{0:<6}{0:<6}{"644":<8}{len(payload):<10}`\n'.encode()
        archive.write_bytes(b'!<arch>\n'+header+payload+(b'\n' if len(payload)%2 else b''))
        for inputs in [[a,b,c], [self.partial([a,b,c])]]:
            out = self.link(inputs, '--export=result', '--export=shared')
            self.assertEqual(self.execute(out, '[e.result(),e.shared.value%64]'), [42,0])
        out = self.link([a,archive], '--export=result')
        self.assertEqual(self.execute(out, 'e.result()'), 42)
        d = symbol_object('absolute.o', 0x200, uleb(0xffffffff)+uleb(42)+bytes([0]))
        a = self.obj('address', 'extern char shared; int result(void) { return (unsigned long)&shared; }')
        for inputs in [[a,d], [self.partial([a,d])]]:
            self.assertEqual(self.execute(self.link(inputs, '--export=result'), 'e.result()'), 42)

    def test_named_section_boundaries(self):
        a = self.obj('a', '__attribute__((section("items"))) int first=21; extern int __start_items[],__stop_items[]; int result(void) { int n=0; for(int *p=__start_items;p<__stop_items;p++) n+=*p; return n; }')
        b = self.obj('b', '__attribute__((section("items"))) int second=21;')
        self.compare([a,b], ['--export=result','--no-gc-sections'], 'e.result()', 42)
        # As in wasm-ld, the bounds keep no segment alive: they bound the live
        # ones (b's is collected), and are undefined when none is live.
        for linker in [BINARY, LLD]:
            result = run(linker, '--no-entry', '--export=result', a, b, '-o', self.dir/'gc.wasm', ok=False)
            self.assertNotEqual(result.returncode, 0, linker)
            self.assertIn('undefined symbol: __start_items', result.stderr, linker)
        kept = self.obj('kept', '__attribute__((section("items"),used)) int kept=21;')
        self.compare([a,kept,b], ['--export=result'], 'e.result()', 21)

    def test_forced_archive_symbol_and_conditional_export(self):
        a = self.obj('a', 'int result(void) { return 42; }')
        b = self.obj('b', 'int helper(void) { return 21; }')
        archive = self.dir/'force.a'
        run(AR,'rcs',archive,b)
        self.compare([a,archive], ['--export=result','-uhelper','--export-if-defined=helper'], '[e.result(),e.helper()]', [42,21])

    def test_global_initializer_indices_are_remapped(self):
        def string(s):
            b = s.encode()
            return bytes([len(b)])+b
        def section(kind, payload):
            assert len(payload)<128
            return bytes([kind,len(payload)])+payload
        def obj(prefix):
            output=b'\0asm\1\0\0\0'
            output+=section(1,bytes([1,0x60,0,1,0x7f]))
            output+=section(2,bytes([1])+string('env')+string(prefix)+bytes([3,0x7f,0]))
            output+=section(3,bytes([1,0]))
            output+=section(6,bytes([1,0x7f,0,0x23,0,0x0b]))
            output+=section(10,bytes([1,8,0,0x23,0x81,0x80,0x80,0x80,0,0x0b]))
            symbols=bytes([3,0,0,0])+string(prefix+'_read')
            symbols+=bytes([2,0x50,0])+string(prefix)
            symbols+=bytes([2,0,1])+string(prefix+'_copy')
            output+=section(0,string('linking')+bytes([2])+section(8,symbols))
            output+=section(0,string('reloc.CODE')+bytes([4,1,7,4,2]))
            path=self.dir/(prefix+'.o')
            path.write_bytes(output)
            return path
        objects = [obj('left'), obj('right')]
        for inputs in [objects, [self.partial(objects)]]:
            out=self.link(inputs, '--export=left_read','--export=right_read','--allow-undefined')
            self.assertEqual(self.execute(out,'[e.left_read(),e.right_read()]','{env:{left:7,right:42}}'),[7,42])

    def test_imported_table_with_custom_base(self):
        a = self.obj('table', 'int twice(int n) { return n*2; } int (*volatile ptr)(int)=twice; int result(void) { return ptr(21); }')
        for base in (0,1,17):
            self.compare([a], ['--export=result','--import-table',f'--table-base={base}'],
                         'e.result()', 42,
                         '{env:{__indirect_function_table:new WebAssembly.Table({element:"anyfunc",initial:32})}}')
            self.compare([a], ['--export=result','--export-table',f'--table-base={base}'],
                         '[e.result(),e.__indirect_function_table.length]', [42,max(1,base)+1])
        # Nothing uses a table here, so --import-table asks the host for none.
        b = self.obj('no_table', 'int plain(int n) { return n+1; }')
        for linker in (BINARY, LLD):
            out = self.link([b], '--export=plain', '--import-table', '--table-base=3', linker=linker)
            self.assertEqual(self.execute(out, 'WebAssembly.Module.imports(m).length'), 0, linker)

    def test_unresolved_symbol_policies(self):
        a = self.obj('missing', 'extern int absent; extern int missing(void); int *pointer=&absent+3; int address(void) { return (unsigned long)pointer; } int call(void) { return missing(); }')
        flags=['--export=address','--export=call']
        self.compare([a], [*flags,'--unresolved-symbols=ignore-all'],
                     '[e.address(),(()=>{try{e.call();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()]', [0,True])
        self.compare([a], [*flags,'--allow-undefined'], '[e.address(),e.call()]', [0,42], '{env:{missing:()=>42}}')
        failed=run(BINARY,'--no-entry',*flags,'--import-undefined',a,'-o',self.dir/'bad.wasm',ok=False)
        self.assertNotEqual(failed.returncode,0)
        self.assertIn('undefined symbol: absent',failed.stderr)
        allowed=self.dir/'allowed.txt'
        allowed.write_text('missing\nabsent\n')
        self.compare([a], [*flags,'--allow-undefined-file='+str(allowed)], '[e.address(),e.call()]',[0,42],'{env:{missing:()=>42}}')

    def test_ignored_undefined_function_addresses(self):
        # As in wasm-ld, an ignored strong reference's address is a table
        # slot holding a trap stub, one per symbol, shared by every object
        # that refers to it, even weakly; a weak-only one stays null.
        a = self.obj('ignored_a', '__attribute__((weak)) int x(void); __attribute__((weak)) int wk(void); long pa(void) { return (long)&x; } long pk(void) { return (long)&wk; } int ca(void) { return wk(); }')
        b = self.obj('ignored_b', 'int x(void); int z(void); int w(int,int); int (*tablep)(void) = &x; long pb(void) { return (long)&x; } long pd(void) { return (long)tablep; } long pz(void) { return (long)&z; } long pw(void) { return (long)&w; } int cb(void) { return x() + z() + w(1,2); }')
        flags = [f'--export={name}' for name in ('pa','pk','pb','pd','pz','pw','ca','cb')]
        expression = '[e.pa(),e.pk(),e.pb(),e.pd(),e.pz(),e.pw(),...["ca","cb"].map(f=>{try{e[f]();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})]'
        for policy in ('--unresolved-symbols=ignore-all', '--warn-unresolved-symbols'):
            for inputs in ([a,b], [b,a]):
                results = {linker: self.execute(self.link(inputs, *flags, policy, linker=linker), expression) for linker in (BINARY, LLD)}
                self.assertEqual(results[BINARY], results[LLD], (policy, inputs))
                self.assertEqual(results[BINARY][1], 0)
                self.assertTrue(all(results[BINARY][i] > 0 for i in (0,2,3,4,5)))
                self.assertEqual(results[BINARY][0], results[BINARY][2])
                self.assertEqual(results[BINARY][-2:], [True,True])
        # wasm-ld names these stubs for what they are, not for the symbol.
        names = sorted(self.function_names(self.link([a,b], *flags, '--unresolved-symbols=ignore-all')).values())
        self.assertIn('undefined_stub', names)
        self.assertIn('undefined_weak:wk', names)
        self.assertFalse(any(name.endswith(':x') for name in names))

    def test_ignored_undefined_function_slot_follows_scan_order(self):
        # wasm-ld gives an ignored strong reference a table slot only when
        # the first live relocation it scans against the symbol (each input's
        # code, then its data) takes its address. Any other reference marks
        # it a stub first, and its address is then null everywhere.
        one = self.obj('scan_one', 'int f(void); int cg(void){return f();} long pa(void){return (long)&f;}')
        call = self.obj('scan_call', 'int f(void); int cc(void){return f();}')
        weak = self.obj('scan_weak', '__attribute__((weak)) int f(void); int cw(void){return f?f():-1;}')
        data = self.obj('scan_data', 'int f(void); int (*fp)(void)=&f; long pd(void){return (long)fp;}')
        mixed = self.obj('scan_mixed', 'int f(void); int (*fp)(void)=&f; long pd(void){return (long)fp;} int cg(void){return f();}')
        names = ('cg', 'pa', 'cc', 'cw', 'pd')
        expression = '(()=>{const r={};for(const k of %s)if(e[k]){try{r[k]=e[k]()}catch(x){r[k]=x instanceof WebAssembly.RuntimeError?"trap":String(x)}}return r})()' % json.dumps(names)
        flags = [f'--export-if-defined={name}' for name in names]
        cases = [([one], {'pa': 0}), ([call, weak], {'cw': -1}), ([weak, call], {'cw': 'trap'}),
                 ([call, data], {'pd': 0}), ([data, call], {}), ([mixed], {'pd': 0}), ([weak, one], {'pa': 1})]
        for policy in ('--unresolved-symbols=ignore-all', '--warn-unresolved-symbols'):
            for inputs, expected in cases:
                results = {linker: self.execute(self.link(inputs, *flags, policy, linker=linker), expression) for linker in (BINARY, LLD)}
                self.assertEqual(results[BINARY], results[LLD], (policy, inputs))
                self.assertEqual({k: results[BINARY][k] for k in expected}, expected, (policy, inputs))
        self.assertGreater(results[BINARY]['pa'], 0)

    def test_weak_reference_to_imported_function(self):
        # One strong reference makes a missing function strong, so a weak
        # reference elsewhere shares its import and its address, as in wasm-ld.
        a = self.obj('weak_import_a', '__attribute__((weak)) int x(void); long pa(void) { return (long)&x; } int ca(void) { return &x ? x() : 0; }')
        b = self.obj('weak_import_b', 'int x(void); int (*tablep)(void) = &x; long pb(void) { return (long)&x; } long pd(void) { return (long)tablep; }')
        for policy in (['--allow-undefined'], ['--import-undefined'], ['--unresolved-symbols=ignore-all', '--allow-undefined']):
            for inputs in ([a,b], [b,a]):
                self.compare(inputs, ['--export=pa','--export=pb','--export=pd','--export=ca', *policy],
                             '[e.pa(),e.pb(),e.pd(),e.ca()]', [1,1,1,42], '{env:{x:()=>42}}')

    def test_dead_strong_reference_makes_symbol_strong(self):
        # wasm-ld makes a missing symbol strong when any input refers to it
        # strongly, even from code that garbage collection then drops.
        weak = self.obj('dead_strong_weak', '__attribute__((weak)) int f(void); long pa(void){return (long)&f;} int ca(void){return &f ? f() : -1;}')
        dead = self.obj('dead_strong_dead', 'int f(void); int deadfn(void){return f();} int live(void){return 5;}')
        expression = '[e.pa(),(()=>{try{return e.ca()}catch(x){return x instanceof WebAssembly.RuntimeError?"trap":String(x)}})()]'
        for policy in ('--allow-undefined', '--import-undefined', '--unresolved-symbols=ignore-all'):
            for inputs in ([weak, dead], [dead, weak]):
                results = {linker: self.execute(self.link(inputs, '--export=pa', '--export=ca', '--export=live', policy, linker=linker), expression, '{env:{f:()=>7}}')
                           for linker in (BINARY, LLD)}
                self.assertEqual(results[BINARY], results[LLD], (policy, inputs))
                self.assertGreater(results[BINARY][0], 0, (policy, inputs))
        # Weak undefined data turns strong too, so it is reported.
        weak_data = self.obj('dead_strong_weak_data', 'extern int d __attribute__((weak)); long pd(void){return (long)&d;}')
        dead_data = self.obj('dead_strong_dead_data', 'extern int d; int deadd(void){return d;} int live(void){return 5;}')
        for linker in (BINARY, LLD):
            result = run(linker, '--no-entry', '--export=pd', '--export=live', weak_data, dead_data, '-o', self.dir/'dead_strong.wasm', ok=False)
            self.assertNotEqual(result.returncode, 0, linker)
            self.assertIn('undefined symbol: d', result.stderr, linker)

    def test_import_undefined_covers_only_functions(self):
        # Like wasm-ld, --import-undefined turns only undefined functions into
        # imports; globals, tables and tags still follow the unresolved policy.
        body = '.functype run () -> (i32)\n.section .text.run,"",@\n.globl run\n.type run,@function\nrun:\n.functype run () -> (i32)\n'
        cases = [('global', 'g1', '.globaltype g1, i32, immutable\n', 'global.get g1\n', []),
                 ('table', 'tab', '.tabletype tab, externref\n', 'table.size tab\n', ['-mreference-types']),
                 ('tag', 'ex', '.tagtype ex i32\n', 'i32.const 1\nthrow ex\n', ['-mexception-handling'])]
        for kind, symbol, declaration, code, features in cases:
            obj = self.assembled('undefined_'+kind, declaration+body+code+'end_function\n', *features)
            for linker in [BINARY, LLD]:
                for flags, success, warning in [(['--import-undefined'], False, False),
                                                (['--import-undefined', '--warn-unresolved-symbols'], True, True),
                                                (['--allow-undefined'], True, False)]:
                    result = run(linker, '--no-entry', '--export=run', *flags, obj, '-o', self.dir/'undefined.wasm', ok=False)
                    self.assertEqual(result.returncode == 0, success, (kind, linker, flags, result.stderr))
                    if warning or not success:
                        self.assertIn(f'undefined symbol: {symbol}', result.stderr)
                    self.assertEqual('warning:' in result.stderr, warning, (kind, linker, flags, result.stderr))

    def test_unresolved_warnings_and_fatal_output_preservation(self):
        obj=self.obj('warning','extern int missing(void); extern int absent; int call(void){return missing();} unsigned long address(void){return (unsigned long)&absent;}')
        for linker in [BINARY,LLD]:
            out=self.dir/'warnings.wasm'
            flags=['--no-entry','--export=call','--export=address','--warn-unresolved-symbols']
            result=run(linker,*flags,obj,'-o',out)
            self.assertIn('warning:',result.stderr)
            self.assertIn('undefined symbol: missing',result.stderr)
            self.assertIn('undefined symbol: absent',result.stderr)
            self.assertEqual(self.execute(out,'[e.address(),(()=>{try{e.call();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()]'),[0,True])
            out.write_bytes(b'previous output')
            failed=run(linker,*flags,'--fatal-warnings',obj,'-o',out,ok=False)
            self.assertNotEqual(failed.returncode,0)
            self.assertEqual(out.read_bytes(),b'previous output')
            run(linker,*flags,'--fatal-warnings','--no-fatal-warnings',obj,'-o',out)
        result=run(BINARY,*flags,'--fatal-warnings','--no-warnings',obj,'-o',out)
        self.assertNotIn('warning:',result.stderr)

    def test_warning_policy_precedence(self):
        obj=self.obj('policy_warning','extern int missing(void); int call(void){return missing();}')
        for linker in [BINARY,LLD]:
            for flags,success,warning in [
                (['--warn-unresolved-symbols'],True,True),
                (['--warn-unresolved-symbols','--error-unresolved-symbols'],False,False),
                (['--error-unresolved-symbols','--warn-unresolved-symbols'],True,True),
                (['--warn-unresolved-symbols','--unresolved-symbols=ignore-all'],True,False),
                (['--unresolved-symbols=ignore-all','--warn-unresolved-symbols'],True,False),
                (['--warn-unresolved-symbols','--unresolved-symbols=report-all'],True,True),
                (['--warn-unresolved-symbols','--allow-undefined'],True,False),
                (['--warn-unresolved-symbols','--import-undefined'],True,False),
                (['--warn-unresolved-symbols','--unresolved-symbols=import-dynamic','--experimental-pic'],True,False),
            ]:
                result=run(linker,'--no-entry','--export=call',*flags,obj,'-o',self.dir/'policy.wasm',ok=False)
                self.assertEqual(result.returncode==0,success,(linker,flags,result.stderr))
                self.assertEqual('warning:' in result.stderr,warning,(linker,flags,result.stderr))

    def test_allow_undefined_overrides_warning_policy(self):
        obj=self.obj('allow_warning','extern int absent; unsigned long address(void){return (unsigned long)&absent;}')
        for linker in [BINARY,LLD]:
            for flags in [['--allow-undefined','--unresolved-symbols=report-all'],
                          ['--unresolved-symbols=report-all','--allow-undefined']]:
                out=self.dir/'allow.wasm'
                result=run(linker,'--no-entry','--export=address','--warn-unresolved-symbols','--fatal-warnings',*flags,obj,'-o',out)
                self.assertNotIn('warning:',result.stderr)
                self.assertEqual(self.execute(out,'e.address()'),0)

    def test_warning_liveness_and_allow_lists(self):
        obj=self.obj('warning_live','''
            extern int dead(void); int unused(void){return dead();}
            __attribute__((weak)) extern int weak(void);
            extern int host(void); int result(void){return host()+(weak?weak():0);}
        ''')
        allowed=self.dir/'allowed.txt';allowed.write_text('host\n')
        for linker in [BINARY,LLD]:
            out=self.dir/'allowed.wasm'
            result=run(linker,'--no-entry','--export=result','--warn-unresolved-symbols',
                '--fatal-warnings','--allow-undefined-file='+str(allowed),obj,'-o',out)
            self.assertNotIn('warning:',result.stderr)
            self.assertEqual(self.execute(out,'e.result()','{env:{host:()=>42}}'),42)

    def test_warning_lto_partial_and_memory64(self):
        for flags in [[],['-flto'],['-flto=thin'],['--target=wasm64-unknown-unknown']]:
            obj=self.obj('warning_modes','extern int missing(void); int call(void){return missing();}',*flags)
            width = ['-mwasm64'] if flags==['--target=wasm64-unknown-unknown'] else []
            for inputs in [[obj],[self.partial([obj], *width)]]:
                out=self.dir/'mode.wasm'
                result=run(BINARY,'--no-entry',*width,'--export=call','--warn-unresolved-symbols',*inputs,'-o',out)
                self.assertEqual(result.stderr.count('undefined symbol: missing'),1)
                self.node_flags=MEMORY64_NODE_FLAGS if flags==['--target=wasm64-unknown-unknown'] else []
                self.assertEqual(self.execute(out,'(()=>{try{e.call();return false}catch(x){return x instanceof WebAssembly.RuntimeError}})()'),True)

    def test_opt_in_phase_timing_preserves_output(self):
        obj = self.obj('timed', 'int value=42; int result(void){return value;}')
        plain = self.link([obj], '--export=result').read_bytes()
        trace = self.dir/'phases.json'
        timed = self.link([obj], '--export=result', '--time', '--time-trace='+str(trace))
        self.assertEqual(timed.read_bytes(), plain)
        self.assertEqual(self.execute(timed, 'e.result()'), 42)
        events = json.loads(trace.read_text())['traceEvents']
        names = {event.get('name') for event in events}
        self.assertIn('wasm-gc', names)
        self.assertIn('wasm-layout', names)
        self.assertIn('wasm-emit', names)
        for event in events:
            if event.get('name', '').startswith('wasm-'):
                self.assertIn('child cpu ms', event['args'])
        # Bare --time-trace uses the final -o path, independent of option order.
        other = self.dir/'later.wasm'
        run(BINARY, '--time-trace', '--no-entry', '--export=result', obj, '-o', other)
        self.assertTrue(other.with_suffix('.time-trace.json').exists())

    def test_local_relative_data_relocations_use_containing_chunk(self):
        source = self.dir/'local_relative.s'
        source.write_text(""".section .data.z_target,"",@
.globl target
target:
.int32 42
.size target, 4
.section .data.a_delta,"",@
.globl delta
delta:
.int32 target - .
.int32 target - .
.size delta, 8
""")
        obj = source.with_suffix('.o')
        run(CLANG, '--target=wasm32', '-c', source, '-o', obj)
        entry = self.obj('read_relative', 'extern int delta[2]; int result(void) {'
                         'return *(int*)((char*)&delta[0]+delta[0])+'
                         '*(int*)((char*)&delta[1]+delta[1]);}')
        # The containing chunk is second in the object but sorts before target.
        # Its two relocations also have different offsets within that chunk.
        for flags in [[], ['--emit-relocs']]:
            self.compare([entry, obj], ['--export=result', *flags], 'e.result()', 84)

    def test_compressed_relocations(self):
        a = self.obj('calls', 'extern int helper(int); int result(int n) {'+'n=helper(n);'*25+'return n;}', '-g')
        b = self.obj('helper', 'int helper(int n) { return n+1; }', '-g')
        flags=['--export=result','--strip-debug']
        normal=self.link([a,b],*flags).stat().st_size
        self.compare([a,b], [*flags,'--compress-relocations'], 'e.result(17)', 42)
        compressed=self.link([a,b],*flags,'--compress-relocations')
        self.assertLess(compressed.stat().st_size, normal-90)
        preserved=self.dir/'preserved.wasm'
        preserved.write_bytes(b'previous')
        failed=run(BINARY,'--no-entry','--export=result','--compress-relocations',a,b,'-o',preserved,ok=False)
        self.assertNotEqual(failed.returncode,0)
        self.assertEqual(preserved.read_bytes(),b'previous')

    def test_compressed_pic_function_addresses(self):
        a = self.obj('pic', 'int twice(int n) { return n*2; } int (*volatile ptr)(int)=twice; int result(void) { return ptr(21); }','-fPIC')
        self.compare([a], ['--export=result','--strip-all','--compress-relocations','--table-base=127'], 'e.result()', 42)

    def test_dynamic_data_import_in_static_module(self):
        a = self.obj('dynamic', 'extern int value, local; extern int twice(int); int result(void) { return twice(value)+local; }', '-fPIC')
        local = self.obj('local', 'int local=2;')
        imports='(()=>{const memory=new WebAssembly.Memory({initial:2});new Int32Array(memory.buffer)[16]=21;return {env:{memory,twice:n=>n*2},"GOT.mem":{value:new WebAssembly.Global({value:"i32",mutable:true},64)}}})()'
        self.compare([a,local], ['--export=result','--unresolved-symbols=import-dynamic','--import-memory'], 'e.result()',44,imports)
        # As in wasm-ld, __wasm_apply_data_relocs stores an imported address
        # that non-PIC data holds; only code needs a GOT relocation.
        b = self.obj('absolute', 'extern int value; int *ptr=&value; struct { int a; int *p; } s={1,&value+1}; '
                     'int result(void) { return *ptr+(s.p-ptr); }')
        self.compare([b], ['--export=result','--unresolved-symbols=import-dynamic','--import-memory'],
                     '(e.__wasm_apply_data_relocs(), e.result())',22,imports)
        c = self.obj('absolute_code', 'extern int value; int *address(void) { return &value; }')
        for linker in (BINARY, LLD):
            failed=run(linker,'--no-entry','--export=address','--unresolved-symbols=import-dynamic',c,'-o',self.dir/'bad.wasm',ok=False)
            self.assertNotEqual(failed.returncode,0)
            self.assertIn('relocation R_WASM_MEMORY_ADDR_SLEB cannot be used against symbol `value`; recompile with -fPIC',failed.stderr)
        # Weak undefined data is the loader's to supply too, in code and data.
        weak = self.obj('weak_dynamic', '__attribute__((weak)) extern int value; int *ptr=&value; '
                        'int result(void) { return (&value ? value : 0)+(ptr ? *ptr : 0); }', '-fPIC')
        self.compare([weak], ['--export=result','--unresolved-symbols=import-dynamic','--import-memory'],
                     '(e.__wasm_apply_data_relocs(), e.result())',42,imports)
        # The module still describes itself to the loader in dylink.0,
        # weak import included.
        dylink = {}
        for linker in (BINARY, LLD):
            out = self.link([weak], '--export=result', '--unresolved-symbols=import-dynamic', '--import-memory', linker=linker)
            dylink[linker] = [p for k, p in wasm_sections(out.read_bytes()) if k == 0 and p[1:9] == b'dylink.0']
        self.assertEqual(len(dylink[BINARY]), 1)
        self.assertEqual(dylink[BINARY], dylink[LLD])

    def test_dynamic_imports_compile_lto_as_pic(self):
        # Like wasm-ld, --unresolved-symbols=import-dynamic compiles LTO
        # inputs PIC, so their code reaches imported data, weak or strong,
        # through GOT.mem imports.
        source = ('extern int wd __attribute__((weak)); extern int sd; int ext(int); int local_data=40; '
                  'static int helper(int x){return x+1;} int (*volatile fp)(int)=helper; int (*volatile ep)(int)=ext; '
                  'int lf(int x){return x*3;} '
                  'int result(void){int (*volatile g)(int)=lf; return (&wd?wd:7)+sd+ext(1)+fp(2)+g(3)+local_data+(ep==0);}')
        imports = ('(()=>{const memory=new WebAssembly.Memory({initial:2});new Int32Array(memory.buffer)[16]=21;'
                   'return {env:{memory,ext:x=>x+100},"GOT.mem":{wd:new WebAssembly.Global({value:"i32",mutable:true},64),'
                   'sd:new WebAssembly.Global({value:"i32",mutable:true},64)},"GOT.func":{ext:new WebAssembly.Global({value:"i32",mutable:true},0)}}})()')
        for mode in ('full', 'thin'):
            obj = self.obj('dynamic_lto_'+mode, source, '-flto='+mode)
            names = {}
            for linker in (BINARY, LLD):
                out = self.link([obj], '--export=result', '--unresolved-symbols=import-dynamic', '--import-memory', linker=linker)
                self.assertEqual(self.execute(out, '(e.__wasm_apply_data_relocs(), e.result())', imports), 21+21+101+3+9+40+1, (mode, linker))
                names[linker] = self.execute(out, 'WebAssembly.Module.imports(m).map(i=>i.module+"."+i.name).sort()', imports)
            self.assertEqual(names[BINARY], names[LLD], mode)
            self.assertIn('GOT.mem.wd', names[BINARY])

    def test_dynamic_function_address_in_static_module(self):
        # As in wasm-ld, non-PIC data holds the loader's table index for an
        # imported function, from its GOT.func import, stored by
        # __wasm_apply_data_relocs; the module's own table has no slot for it,
        # so defined functions keep wasm-ld's slots. Explicitly named imports
        # count too.
        a = self.obj('dynamic_function', 'int x(void); __attribute__((import_name("imp"))) int named(void); '
                     'int defined(void) { return 4; } __attribute__((visibility("hidden"))) int hidden(void) { return 5; } '
                     'int (*fx)(void) = &x; int (*fd)(void) = &defined; int (*fh)(void) = &hidden; int (*fn)(void) = &named; '
                     'long px(void) { return (long)fx; } long pd(void) { return (long)fd; } long ph(void) { return (long)fh; } '
                     'long pn(void) { return (long)fn; } long pcode(void) { return (long)&defined; } int cx(void) { return x(); }')
        imports = '{env:{x:()=>6,imp:()=>7},"GOT.func":{x:new WebAssembly.Global({value:"i32",mutable:true},40),named:new WebAssembly.Global({value:"i32",mutable:true},41)}}'
        self.compare([a], ['--export=px','--export=pd','--export=ph','--export=pn','--export=pcode','--export=cx',IMPORT_DYNAMIC],
                     '(e.__wasm_apply_data_relocs(), [e.px(),e.pd(),e.ph(),e.pn(),e.pcode(),e.cx()])', [40,1,2,41,1,6], imports)
        # Code cannot take the address without -fPIC.
        b = self.obj('dynamic_function_code', 'int x(void); long px(void) { return (long)&x; }')
        for linker in (BINARY, LLD):
            failed = run(linker, '--no-entry', '--export=px', IMPORT_DYNAMIC, b, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotEqual(failed.returncode, 0, linker)
            self.assertIn('relocation R_WASM_TABLE_INDEX_SLEB cannot be used against symbol `x`; recompile with -fPIC', failed.stderr)

    def test_absolute_relocations_against_dynamic_symbols(self):
        # As in wasm-ld, PIC output, and non-PIC output against a symbol that
        # import-dynamic imports, reject an absolute table index or memory
        # address in code, function or data, wasm32 or wasm64, with one error
        # per relocation in scan order, naming the demangled symbol.
        cases = [
            ('dynamic_data_address', 'extern int d; long get(void) { return (long)&d; }', 'c'),
            ('dynamic_data_load', 'extern int d; int get(void) { return d; }', 'c'),
            ('dynamic_weak_data', '__attribute__((weak)) extern int d; int get(void) { return d; }', 'c'),
            ('dynamic_both', 'namespace n { extern int d; int f(int); }\n'
             'extern "C" long get() { return n::d + (long)&n::f; }', 'c++'),
        ]
        for name, source, language in cases:
            c = self.dir/f'{name}.src'
            c.write_text(source)
            for target in ['wasm32', 'wasm64']:
                o = self.dir/f'{name}.{target}.o'
                run(CLANG, f'--target={target}-unknown-unknown', '-x', language, '-O1', '-c', c, '-o', o)
                width = ['-mwasm64'] if target == 'wasm64' else []
                for flags in ([IMPORT_DYNAMIC], [IMPORT_DYNAMIC, '--no-demangle'],
                              ['--experimental-pic', '--pie', '--import-memory', IMPORT_DYNAMIC]):
                    errors = {}
                    for linker in (BINARY, LLD):
                        p = run(linker, '--no-entry', '--export=get', *width, *flags, o,
                                '-o', self.dir/f'{name}.wasm', ok=False)
                        self.assertNotEqual(p.returncode, 0, (linker, name, target, flags))
                        errors[linker] = [re.sub(r'^(wasm-ld|bald[\w-]*): ((error|warning)[^:]*: )?', '', line)
                                          for line in p.stderr.splitlines()]
                    self.assertEqual(errors[BINARY], errors[LLD], (name, target, flags))
                    self.assertIn('recompile with -fPIC', errors[LLD][0])

    def test_explicit_export_resolves_first_function_alias(self):
        # Both aliases name function zero. The first is weak and resolves to a
        # strong definition elsewhere; the second keeps this object's body.
        symbols = (bytes([2, 0, 1, 0]) + blob(b'first_alias') +
                   bytes([0, 0, 0]) + blob(b'result'))
        obj = self.dir/'export_alias.o'
        provider = self.obj('strong_alias', 'int first_alias(void){return 77;}')
        for count in [1,9]:
            exports = uleb(count) + b''.join(blob(f'explicit_alias{i}'.encode()) + bytes([0,0]) for i in range(count))
            obj.write_bytes(b'\0asm\1\0\0\0' +
                            section(1, bytes([1, 0x60, 0, 1, 0x7f])) +
                            section(3, bytes([1, 0])) + section(7, exports) +
                            section(10, bytes([1]) + blob(bytes([0, 0x41, 42, 0x0b]))) +
                            section(0, blob(b'linking') + bytes([2]) + section(8, symbols)))
            # Current wasm-ld retains the original body for a direct export.
            # A partial link drops names attached to the losing first alias,
            # leaving the separately named result available to the final link.
            # Bald retains every explicit name; wasm-ld stores only the last
            # export_name for one function. Both must bind the original body.
            for linker in [BINARY, LLD]:
                partial = self.dir/('export_alias.'+('bald' if linker == BINARY else 'lld')+'.o')
                run(linker,'-r',obj,provider,'-o',partial)
                for inputs in [[obj,provider],[partial]]:
                    out = self.link(inputs, '--export=result', linker=linker)
                    actual = self.execute(out, "Object.entries(e).filter(([k,v])=>typeof v==='function').map(([k,v])=>[k,v()])")
                    if inputs == [partial]:
                        expected = [['result',42]]
                    else:
                        indices = range(count) if linker == BINARY else [count-1]
                        expected = [[f'explicit_alias{i}',42] for i in indices]
                    self.assertEqual(actual, expected)

    def test_local_no_strip_retention_policy(self):
        def functions(path):
            return next((read_leb(payload,0)[0] for kind,payload in wasm_sections(path.read_bytes())
                         if kind==10),0)
        for flags in (2,0x80,0x82,0xa2):
            symbols=bytes([3,0,0,0])+blob(b'result')
            symbols+=bytes([0])+uleb(flags)+bytes([1])+blob(b'keep')
            symbols+=bytes([0,2,2])+blob(b'dead')
            obj=self.dir/'retain.o'
            obj.write_bytes(b'\0asm\1\0\0\0'+section(1,bytes([1,0x60,0,1,0x7f]))+
                section(3,bytes([3,0,0,0]))+section(10,bytes([3])+
                    blob(bytes([0,0x41,42,0x0b]))+blob(bytes([0,0x41,7,0x0b]))+
                    blob(bytes([0,0x41,9,0x0b])))+
                section(0,blob(b'linking')+bytes([2])+section(8,symbols)))
            for inputs in ([obj],[self.partial([obj])]):
                for strip in ([],['--strip-all']):
                    out=self.link(inputs,'--export=result',*strip)
                    self.assertEqual(self.execute(out,'e.result()'),42)
                    self.assertEqual(functions(out),2 if flags&0x80 else 1)
                # Without garbage collection, __wasm_call_ctors stays too, as
                # in wasm-ld.
                out=self.link(inputs,'--export=result','--no-gc-sections')
                self.assertEqual(functions(out),4)
            # Global NO_STRIP agrees with LLD. Local NO_STRIP deliberately
            # retains in bald even though wasm-ld drops it.
            out=self.link([obj],'--export=result',linker=LLD)
            self.assertEqual(functions(out),2 if flags==0x80 else 1)

    def test_function_names_preserve_first_alias_and_debug_override(self):
        symbols = (bytes([3, 0, 0, 0]) + blob(b'first_alias') +
                   bytes([0, 0, 0]) + blob(b'result') + bytes([0, 0, 1]) + blob(b'dead'))
        base = (b'\0asm\1\0\0\0' + section(1, bytes([1, 0x60, 0, 1, 0x7f])) +
                section(3, bytes([2, 0, 0])) +
                section(10, bytes([2]) + blob(bytes([0, 0x41, 42, 0x0b])) +
                        blob(bytes([0, 0x41, 0, 0x0b]))) +
                section(0, blob(b'linking') + bytes([2]) + section(8, symbols)))
        for debug in [False, True]:
            obj = self.dir/'aliases.o'
            names = section(1, bytes([2, 0]) + blob(b'debug_result') + bytes([1]) + blob(b'debug_dead'))
            obj.write_bytes(base + (section(0, blob(b'name') + names) if debug else b''))
            out = self.link([obj], '--export=result')
            self.assertEqual(self.execute(out, 'e.result()'), 42)
            # Read the actual name subsection, not linking symbols or exports.
            script = """const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
              const b=new Uint8Array(WebAssembly.Module.customSections(m,'name')[0]);let p=0;
              function u(){let n=0,s=0,c;do{c=b[p++];n|=(c&127)<<s;s+=7}while(c&128);return n}
              let names={};while(p<b.length){let k=u(),n=u(),end=p+n;
                if(k===1){let count=u();for(let i=0;i<count;i++){let id=u(),len=u();
                  names[id]=Buffer.from(b.slice(p,p+len)).toString();p+=len}}p=end}
              console.log(JSON.stringify(names));"""
            actual = json.loads(run(NODE, '-e', script, out).stdout)
            self.assertEqual(actual, {'0': 'debug_result' if debug else 'first_alias'})

    def test_compressed_function_offset_metadata(self):
        body=bytes([0])+bytes([0x10,0x81,0x80,0x80,0x80,0,0x1a])*25+bytes([0x41,42,0x0b])
        code=bytes([2])+blob(body)+blob(bytes([0,0x41,0,0x0b]))
        symbols=bytes([2,0,0,0])+blob(b'result')+bytes([0,0,1])+blob(b'helper')
        metadata=blob(b'linking')+bytes([2])+section(8,symbols)
        reloc=bytes([2,25])+b''.join(bytes([0])+uleb(5+i*7)+bytes([1]) for i in range(25))
        # 179 as signed LEB128; points one past the original first function body.
        anchor=bytes([3,1,8,0,0,0xb3,1])
        obj=self.dir/'offsets.o'
        obj.write_bytes(b'\0asm\1\0\0\0'+section(1,bytes([1,0x60,0,1,0x7f]))+
                        section(3,bytes([2,0,0]))+section(10,code)+section(0,blob(b'anchors')+bytes(4))+
                        section(0,metadata)+section(0,blob(b'reloc.CODE')+reloc)+section(0,blob(b'reloc.anchors')+anchor))
        # wasm-ld (still 23) leaves custom function-offset addends stale under
        # compression. Validate the fixture with it uncompressed, then bald's remapping.
        for linker,compress in ((BINARY,True),(LLD,False)):
            flags=['--export=result','--strip-debug']
            if compress: flags.append('--compress-relocations')
            out=self.link([obj],*flags,linker=linker)
            self.assertEqual(self.execute(out,'e.result()'),42)
            parsed=list(wasm_sections(out.read_bytes()))
            code=next(b for k,b in parsed if k==10)
            count,p=read_leb(code,0); size,p=read_leb(code,p)
            anchors=next(b for k,b in parsed if k==0 and b.startswith(blob(b'anchors')))
            self.assertEqual(int.from_bytes(anchors[-4:],'little'),p+size,linker)

    def test_retained_function_offset_signed_addends(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            width,kind=(8,22) if wide else (4,8)
            obj=self.dir/'signed_offsets.o'
            body=b'\x00\x10\x81\x80\x80\x80\x00\x1a\x41\x2a\x0b'
            symbols=b'\x02\x00\x00\x00'+blob(b'result')+b'\x00\x00\x01'+blob(b'helper')
            obj.write_bytes(b'\0asm\1\0\0\0'+section(1,b'\x01\x60\x00\x01\x7f')+
                section(2,b'\x01'+blob(b'env')+blob(b'__linear_memory')+bytes([2,4 if wide else 0,0]))+
                section(3,b'\x02\x00\x00')+section(10,b'\x02'+blob(body)+blob(b'\x00\x41\x00\x0b'))+
                section(0,blob(b'anchors')+bytes(width*2))+
                section(0,blob(b'linking')+b'\x02'+section(8,symbols))+
                section(0,blob(b'reloc.CODE')+b'\x03\x01\x00\x04\x01')+
                section(0,blob(b'reloc.anchors')+bytes([4,2,kind,0,0,0x7f,kind,width,0,7])))
            for partial in [False,True]:
                inputs=[self.partial([obj],*(['-mwasm64'] if wide else []))] if partial else [obj]
                # LLVM's compressed custom-section addends are tested separately:
                # its uncompressed output is the reference for signed addends.
                for linker,compressed in [(LLD,False),(BINARY,False),(BINARY,True)]:
                    with self.subTest(wide=wide,partial=partial,linker=linker,compressed=compressed):
                        out=self.link(inputs,'--export=result','--emit-relocs','--strip-debug',
                            *(['--compress-relocations'] if compressed else []),
                            *(['-mwasm64'] if wide else []),linker=linker)
                        self.assertEqual(self.execute(out,'e.result()'),42)
                        parsed=list(wasm_sections(out.read_bytes()))
                        code=next(b for k,b in parsed if k==10)
                        _,start=read_leb(code,0);_,start=read_leb(code,start)
                        anchors=next(b[len(blob(b'anchors')):] for k,b in parsed if k==0 and b.startswith(blob(b'anchors')))
                        self.assertEqual([int.from_bytes(anchors[i:i+width],'little') for i in range(0,len(anchors),width)],
                            [start-1,start+(3 if compressed else 7)])
                        relocs=next(b[len(blob(b'reloc.anchors')):] for k,b in parsed if k==0 and b.startswith(blob(b'reloc.anchors')))
                        _,p=read_leb(relocs,0);count,p=read_leb(relocs,p);self.assertEqual(count,2)
                        addends=[]
                        for _ in range(count):
                            p+=1;_,p=read_leb(relocs,p);_,p=read_leb(relocs,p);addend,p=read_leb(relocs,p,True);addends.append(addend)
                        self.assertEqual(addends,[-1,3 if compressed else 7])

    def test_retained_section_offset_negative_addend(self):
        for wide in [False,True]:
            self.node_flags=MEMORY64_NODE_FLAGS if wide else []
            main=self.obj('section_main','int result(void){return 42;}',*(['--target=wasm64'] if wide else []))
            prefix=b'\0asm\1\0\0\0'+section(2,b'\x01'+blob(b'env')+blob(b'__linear_memory')+bytes([2,4 if wide else 0,0]))
            pad=self.dir/'section_pad.o'
            pad.write_bytes(prefix+section(0,blob(b'target')+b'pad!')+
                section(0,blob(b'linking')+b'\x02'+section(8,b'\x00')))
            obj=self.dir/'section_offsets.o'
            obj.write_bytes(prefix+section(0,blob(b'target')+b'body')+
                section(0,blob(b'anchor')+bytes(4))+
                section(0,blob(b'linking')+b'\x02'+section(8,b'\x01\x03\x02\x01'))+
                section(0,blob(b'reloc.anchor')+b'\x02\x01\x09\x00\x00\x7f'))
            for partial in [False,True]:
                for linker in [LLD,BINARY]:
                    with self.subTest(wide=wide,partial=partial,linker=linker):
                        inputs=[self.partial([main,pad,obj],*(['-mwasm64'] if wide else []),linker=linker)] if partial else [main,pad,obj]
                        out=self.link(inputs,'--export=result','--emit-relocs',*(['-mwasm64'] if wide else []),linker=linker)
                        self.assertEqual(self.execute(out,'e.result()'),42)
                        script='''const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
console.log(JSON.stringify([new DataView(WebAssembly.Module.customSections(m,'anchor')[0]).getUint32(0,true),
 Array.from(new Uint8Array(WebAssembly.Module.customSections(m,'reloc.anchor')[0])).at(-1)]));'''
                        value,addend=json.loads(run(NODE,*self.node_flags,'-e',script,out).stdout)
                        self.assertEqual(value,3)
                        # LLVM may omit custom relocation metadata from final
                        # output. Bald must retain the correctly rebased addend.
                        if linker == BINARY:self.assertEqual(addend,3)

    def test_pic_static_link(self):
        a = self.obj('a', 'extern int value; extern int twice(int); int (*volatile ptr)(int)=twice; int result(void) { return ptr(value); }', '-fPIC')
        b = self.obj('b', 'int value=21; int twice(int x) { return x*2; }', '-fPIC')
        self.compare([a,b], ['--export=result'], 'e.result()', 42)

    def test_memory_import_and_table_export(self):
        a = self.obj('a', 'int value=42; int result(void) { return value; }')
        self.compare([a], ['--export=result', '--import-memory', '--export-table', '--growable-table'],
                     '[e.result(), e.__indirect_function_table.grow(2), e.__indirect_function_table.length]',
                     [42,1,3], '{env:{memory:new WebAssembly.Memory({initial:2})}}')

    def test_stack_first_and_conditional_exports(self):
        a = self.obj('a', 'extern char __stack_low, __stack_high; int result(void) { return &__stack_high-&__stack_low; }')
        self.compare([a], ['--stack-first', '-z', 'stack-size=32768', '--export-if-defined=result', '--export-if-defined=absent'],
                     '[e.result(), "absent" in e]', [32768,False])

    def test_no_stack_first_and_option_order(self):
        a = self.obj('layout', '''
            extern char __stack_low, __stack_high;
            int value = 42;
            int data_address(void) { return (int)&value; }
            int stack_low(void) { return (int)&__stack_low; }
            int stack_high(void) { return (int)&__stack_high; }
        ''')
        flags = ['--export=data_address', '--export=stack_low', '--export=stack_high',
                 '-z', 'stack-size=32768']
        expression = '[e.data_address(), e.stack_low(), e.stack_high()]'
        # As in current wasm-ld, the stack comes first unless --no-stack-first
        # says otherwise, and the last of the two spellings wins.
        for stack_first, variants in [
            (True, [[], ['--stack-first'], ['--no-stack-first', '--stack-first']]),
            (False, [['--no-stack-first'], ['--stack-first', '--no-stack-first']]),
        ]:
            reference = self.link([a], *flags, *variants[0], linker=LLD)
            expected = self.execute(reference, expression)
            self.assertEqual(expected[2] - expected[1], 32768)
            self.assertEqual(expected[0] >= expected[2], stack_first)
            expected_bytes = None
            for variant in variants:
                with self.subTest(flags=variant):
                    out = self.link([a], *flags, *variant)
                    self.assertEqual(self.execute(out, expression), expected)
                    if expected_bytes is None:
                        expected_bytes = out.read_bytes()
                    self.assertEqual(out.read_bytes(), expected_bytes)

    def test_command_destructor_wrapper(self):
        a = self.obj('a', 'volatile int x; void __wasm_call_dtors(void) { x+=21; } int result(int n) { return x+n; }')
        self.compare([a], ['--export=result'], '[e.result(0),e.result(0),e.result(0)]', [0,21,42])

    def test_unused_unsupported_archive_member(self):
        a = self.obj('a', 'extern int helper(void); int result(void) { return helper(); }')
        b = self.obj('b', 'int helper(void) { return 42; }')
        c = self.obj('unsupported', 'int unused(void) { return 0; }', '--target=wasm64-unknown-unknown')
        archive = self.dir/'liblazy.a'
        run(AR, 'rcs', archive, c, b)
        self.assertEqual(self.execute(self.link([a,archive], '--export=result'), 'e.result()'), 42)

    def test_conflicting_export_names(self):
        a = self.obj('a', '__attribute__((export_name("same"))) int one(void) { return 1; }')
        b = self.obj('b', '__attribute__((export_name("same"))) int two(void) { return 2; }')
        p = run(BINARY, '--no-entry', a, b, '-o', self.dir/'bad.wasm', ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('conflicting export name', p.stderr)

    def test_export_name_replaces_the_symbol_name(self):
        # wasm-ld exports a function with an export name under that name
        # alone, so two functions can swap names.
        a = self.obj('renamed', '__attribute__((export_name("pretty"))) int ugly(void) { return 7; }'
                     '__attribute__((export_name("b"))) int a(void) { return 1; }'
                     '__attribute__((export_name("a"))) int b(void) { return 2; }')
        self.compare([a], [], '[Object.keys(e).sort(), e.pretty(), e.a(), e.b()]',
                     [['a', 'b', 'memory', 'pretty'], 7, 2, 1])

    def test_export_name_replaces_the_symbol_name_named_by_export_flags(self):
        # --export, --export-if-defined and --export-all do not export it
        # under its symbol name either.
        a = self.obj('renamed_flags', '__attribute__((export_name("pretty"))) int ugly(void) { return 7; }'
                     'int other(void) { return 2; }')
        for flags in (['--export=ugly'], ['--export-if-defined=ugly'], ['--export-all']):
            self.compare([a], flags, '[Object.keys(e).includes("ugly"), e.pretty()]', [False, 7])

    def test_undefined_calls_with_conflicting_signatures(self):
        # As in current wasm-ld, a function that code calls with two
        # signatures and nothing defines is an error, weak or not, stubbed or
        # imported, and whether or not the calls are live: it keeps a variant
        # for each signature an object calls it with. References that only
        # take its address are not checked, and a definition turns the
        # mismatch into a warning, once per signature, and a trapping call.
        # The messages are wasm-ld's.
        weak_int = self.obj('conflict_weak_int', '__attribute__((weak)) extern int f(int); int a(void) { return f ? f(1) : 7; }')
        weak_void = self.obj('conflict_weak_void', '__attribute__((weak)) extern void f(void); int b(void) { if (f) f(); return 8; }')
        strong_void = self.obj('conflict_void', 'extern void f(void); int b(void) { f(); return 8; }')
        strong_int = self.obj('conflict_int', 'extern int f(int); int a(void) { return f(1); }')
        address_int = self.obj('conflict_address_int', '__attribute__((weak)) extern int f(int); void *a(void) { return (void *)f; }')
        address_void = self.obj('conflict_address_void', '__attribute__((weak)) extern void f(void); void *b(void) { return (void *)f; }')
        definition = self.obj('conflict_definition', 'int f(int x) { return x + 40; }')
        dead_wide = self.obj('conflict_dead_wide', '__attribute__((weak)) extern long long f(long long, double); long long dead(void) { return f(1, 2); }')
        dead_wide2 = self.obj('conflict_dead_wide2', 'extern long long f(long long, double); long long dead2(void) { return f(3, 4); }')
        dead_float = self.obj('conflict_dead_float', 'extern float f(float); float dead3(void) { return f(1); }')
        weak_def_int = self.obj('conflict_weak_def_int', '__attribute__((weak)) int f(int x) { return x + 1; } int a(void) { return f(1); }')
        weak_def_void = self.obj('conflict_weak_def_void', '__attribute__((weak)) void f(void) {} int b(void) { f(); return 2; }')
        both = ['--export=a', '--export=b']
        for inputs, flags, linked in [
                ([weak_int, weak_void], both, False),
                ([weak_int, strong_void], both + ['--allow-undefined'], False),
                ([strong_int, strong_void], both + ['--unresolved-symbols=ignore-all'], False),
                ([address_int, address_void], both, True),
                ([weak_int, weak_void, definition], both, True),
                # Dead callers count.
                ([strong_int, strong_void], ['--export=a', '--allow-undefined'], False),
                ([dead_wide, weak_int], ['--export=a'], False),
                ([address_void, dead_float, strong_int], ['--export=b', '--allow-undefined'], False),
                ([dead_wide, dead_wide2, dead_float, strong_int], ['--export=a', '--allow-undefined'], False),
                ([dead_wide, dead_wide2, weak_void, definition], ['--export=b'], True),
                ([weak_def_int, weak_def_void], ['--export=a'], True)]:
            stderr = {}
            for linker in [BINARY, LLD]:
                p = run(linker, '--no-entry', *flags, *inputs, '-o', self.dir/'conflict.wasm', ok=False)
                self.assertEqual(p.returncode == 0, linked, ([i.name for i in inputs], flags, linker, p.stderr))
                stderr[linker] = [re.sub(r'^(wasm-ld|bald[\w-]*): ((error|warning)[^:]*: )?', '', line)
                                  for line in p.stderr.splitlines() if line]
            self.assertEqual(stderr[BINARY], stderr[LLD], ([i.name for i in inputs], flags))
            if inputs != [address_int, address_void]:
                self.assertIn('function signature mismatch: f', stderr[LLD][0])

    def test_exports_name_the_stack_pointer_and_table(self):
        # An export can name the non-PIC __stack_pointer, used or not, and
        # __indirect_function_table when the module has a table, as in wasm-ld.
        framed = self.obj('sp_framed', 'int f(int i) { volatile char b[64]; b[i] = i; return b[i]; }'
                          'int (*fp)(int) = f; int g(void) { return fp(3); }')
        leaf = self.obj('sp_leaf', 'int f(int x) { return x + 1; }')
        js = ('console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module('
              'require("fs").readFileSync(process.argv[1]))).map(e => e.name + ":" + e.kind).sort()))')
        names = ['__stack_pointer', '__indirect_function_table']
        for obj in [framed, leaf]:
            for option in ['--export', '--export-if-defined']:
                flags = ['--export=f', *(f'{option}={name}' for name in names)]
                seen = []
                for linker in [BINARY, LLD]:
                    out = self.dir/'exports.wasm'
                    p = run(linker, '--no-entry', *flags, obj, '-o', out, ok=False)
                    seen.append(json.loads(run(NODE, '-e', js, out).stdout) if p.returncode == 0 else None)
                self.assertEqual(seen[0], seen[1], (obj.name, option))
                self.assertEqual(seen[0] is None, obj == leaf and option == '--export')
                if seen[0] is not None:
                    self.assertIn('__stack_pointer:global', seen[0])

    def test_export_dynamic_and_export_all_export_the_stack_pointer(self):
        # Current wasm-ld's non-PIC __stack_pointer has default visibility:
        # --export-dynamic exports it as --export-all does, used or not, but
        # only when the inputs allow mutable globals; it is defined either way.
        js = ('console.log(JSON.stringify(WebAssembly.Module.exports(new WebAssembly.Module('
              'require("fs").readFileSync(process.argv[1]))).map(e => e.name + ":" + e.kind).sort()))')
        for cflags in [[], ['-mno-mutable-globals']]:
            leaf = self.obj('sp_export_leaf', 'int f(int x) { return x + 1; }', *cflags)
            for flags in [['--export-dynamic'], ['--export-all'], ['--export-dynamic', '--export=__stack_pointer']]:
                if cflags and '--export=__stack_pointer' in flags:
                    continue
                seen = [json.loads(run(NODE, '-e', js, self.link([leaf], '--export=f', *flags, linker=linker)).stdout)
                        for linker in [BINARY, LLD]]
                for names in seen:
                    self.assertEqual('__stack_pointer:global' in names, not cflags, (cflags, flags))
                self.assertEqual(seen[0], seen[1], (cflags, flags))

    def test_reactor_initialize_keeps_constructors_hidden(self):
        # wasm-ld exports __wasm_call_ctors only when asked, even when code
        # (a reactor's _initialize) calls it.
        reactor = self.obj('reactor', 'int n; __attribute__((constructor)) static void init(void) { n += 1; }'
                           'extern void __wasm_call_ctors(void);'
                           'void _initialize(void) { __wasm_call_ctors(); } int get(void) { return n; }')
        for extra in [[], ['--export=__wasm_call_ctors']]:
            self.compare([reactor], ['--export=get', '--export=_initialize', *extra],
                         '[Object.keys(e).sort(), (e._initialize(), e.get())]',
                         [sorted(['_initialize', 'get', 'memory',
                                  *(['__wasm_call_ctors'] if extra else [])]), 1])

    def test_missing_export_follows_the_unresolved_symbol_policy(self):
        # wasm-ld leaves out a missing --export under --allow-undefined,
        # ignore-all or import-dynamic, warns under
        # --warn-unresolved-symbols and fails otherwise.
        a = self.obj('missing_export', 'int f(int x) { return x + 1; }')
        for flags, linked in [
            (['--allow-undefined'], True),
            (['--allow-undefined', '--unresolved-symbols=report-all'], True),
            (['--unresolved-symbols=ignore-all'], True),
            (['--unresolved-symbols=import-dynamic'], True),
            (['--warn-unresolved-symbols'], True),
            (['--import-undefined'], False),
            ([], False),
        ]:
            for linker in [BINARY, LLD]:
                out = self.dir/'missing.wasm'
                p = run(linker, '--no-entry', '--export=f', '--export=absent', *flags, a, '-o', out, ok=False)
                self.assertEqual(p.returncode == 0, linked, (flags, linker, p.stderr))
                if linked:
                    self.assertEqual(self.execute(out, '["f" in e, "absent" in e]'), [True, False], flags)
                    self.assertEqual('--warn-unresolved-symbols' in flags, 'absent' in p.stderr, (flags, linker))
                else:
                    self.assertIn('symbol exported via --export not found: absent', p.stderr, linker)
                # A missing entry is an error under every policy, worded as
                # wasm-ld words it.
                p = run(linker, '--entry=absent', *flags, a, '-o', out, ok=False)
                self.assertNotEqual(p.returncode, 0, (flags, linker))
                self.assertIn('entry symbol not defined (pass --no-entry to suppress): absent', p.stderr, linker)

    def test_debug_frame_base_names_the_stack_pointer(self):
        # PIC imports follow the reference's current order. Also exercise a
        # nonzero defined stack pointer, after an ordinary imported global:
        # an unvisited DWARF reference must never fall back to addend zero.
        leaf = self.obj('fb_leaf', 'int g; int leaf(void) { return g + 1; }', '-g', '-fPIC')
        framed = self.obj('fb_framed', 'int frame(int i) { volatile char b[64]; b[i] = i; return b[i]; }',
                          '-g', '-fPIC')
        source = self.dir/'fb_host.s'
        source.write_text('.globaltype host, i32\n.import_module host, env\n'
                          '.import_name host, host\n.globl use_host\nuse_host:\n'
                          '.functype use_host () -> (i32)\nglobal.get host\nend_function\n')
        host = source.with_suffix('.o')
        run(CLANG, '--target=wasm32-unknown-unknown', '-c', source, '-o', host)
        for pic in (True, False):
            observed = []
            for linker in (LLD, BINARY):
                flags = ['--shared'] if pic else ['--allow-undefined', '--export=__stack_pointer']
                out = self.link([host, leaf, framed], '--export-all', *flags, linker=linker)
                if pic:
                    imports = json.loads(run(NODE, '-e', 'console.log(JSON.stringify(WebAssembly.Module.imports('
                                             'new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))'
                                             ').filter(i => i.kind == "global").map(i => i.name)))', out).stdout)
                    stack_pointer = imports.index('__stack_pointer')
                else:
                    exports = next(payload for kind, payload in wasm_sections(out.read_bytes()) if kind == 7)
                    count, pos = read_leb(exports, 0)
                    indices = {}
                    for _ in range(count):
                        length, pos = read_leb(exports, pos)
                        label = exports[pos:pos+length].decode()
                        pos += length
                        kind = exports[pos]
                        index, pos = read_leb(exports, pos+1)
                        if kind == 3:
                            indices[label] = index
                    stack_pointer = indices['__stack_pointer']
                    self.assertNotEqual(stack_pointer, 0)
                bases = re.findall(r'DW_AT_frame_base\s+\(DW_OP_WASM_location 0x3 (0x[0-9a-f]+)',
                                   run('llvm-dwarfdump', '--debug-info', out).stdout)
                self.assertEqual([int(base, 16) for base in bases], [stack_pointer] * 2)
                observed.append(stack_pointer)
            self.assertEqual(observed[0], observed[1], pic)

    def test_debug_frame_base_of_an_absent_stack_pointer_is_a_tombstone(self):
        # As in current wasm-ld, a frame base naming a __stack_pointer that
        # the output does not have, because no code uses it, gets the -1
        # tombstone; one that an export keeps names it.
        leaf = self.obj('fb_unused', 'int g; int leaf(void) { return g + 1; }', '-g')
        pic = self.obj('fb_unused_pic', 'int g; int leaf(void) { return g + 1; }', '-g', '-fPIC')
        for obj, flags, base in [
                (leaf, ['--export=leaf'], 0xffffffff),
                (leaf, ['--export=leaf', '--export-dynamic'], 0),
                (leaf, ['--export=leaf', '--export-if-defined=__stack_pointer'], 0),
                (pic, ['--shared', '--export-all'], 0xffffffff),
                (pic, ['--pie', '--import-memory', '--export=leaf'], 0xffffffff)]:
            for linker in [BINARY, LLD]:
                out = self.link([obj], *flags, linker=linker)
                bases = re.findall(r'DW_AT_frame_base\s+\(DW_OP_WASM_location 0x3 (0x[0-9a-f]+)',
                                   run('llvm-dwarfdump', '--debug-info', out).stdout)
                self.assertEqual([int(b, 16) for b in bases], [base], (flags, linker))

    def test_memory64_data_function_pointers_and_stack(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        a = self.obj('a', '''
            extern long sum(long *); long value = 19, zero;
            long *volatile pointer = &value;
            long twice(long n) { return n*2; }
            long (*volatile fn)(long) = twice;
            __attribute__((constructor)) void init(void) { zero = 2; }
            long result(void) { long x[2] = {*pointer, zero}; return fn(sum(x)); }
        ''', '--target=wasm64')
        b = self.obj('b', 'long sum(long *x) { return x[0] + x[1]; }', '--target=wasm64')
        for extra in [[], ['--strip-all', '--compress-relocations'], ['--stack-first']]:
            self.compare([a, b], ['-mwasm64', '--export=result', *extra], 'Number(e.result())', 42,
                linkers=differential_linkers(True))
        # The standalone frontend requires the same explicit width as wasm-ld.
        rejected = run(BINARY, '--no-entry', '--export=result', a, b, '-o', self.dir/'invalid.wasm', ok=False)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('must specify -mwasm64', rejected.stderr)
        out = self.link([a, b], '-mwasm64', '--export=result')
        self.assertEqual(self.execute(out, 'Number(e.result())'), 42)

    def test_memory64_pic_got_and_weak_symbols(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        obj = self.obj('pic', '''
            long data = 42;
            extern long absent(void) __attribute__((weak));
            extern long missing __attribute__((weak));
            long *address(void) { return &data; }
            long result(void) { return absent || &missing ? 0 : *address(); }
        ''', '--target=wasm64', '-fPIC')
        self.compare([obj], ['-mwasm64', '--export=result', '--export=address', '--export=data'],
            '[Number(e.result()), e.address() === e.data.value]', [42, True])

    def test_memory64_dynamic_got_preserves_high_bits(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        obj = self.obj('got64', 'extern long external; long *address(void) { return &external; }',
            '--target=wasm64', '-fPIC')
        self.compare([obj], ['-mwasm64', '--unresolved-symbols=import-dynamic', '--export=address'],
            'Number(e.address())', 1099511627776,
            '{"GOT.mem":{external:new WebAssembly.Global({value:"i64",mutable:true},1099511627776n)}}')

    def test_memory64_full_thin_lto_and_archive(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        for mode in ['-flto', '-flto=thin']:
            caller = self.obj('caller', 'extern long helper(void); long result(void) { return helper(); }',
                '--target=wasm64', mode)
            callee = self.obj('callee', 'long value = 42; long helper(void) { return value; }',
                '--target=wasm64', mode)
            archive = self.dir/'libhelper.a'
            run(AR, 'rcs', archive, callee)
            self.compare([caller, archive], ['-mwasm64', '--export=result'], 'Number(e.result())', 42)

    def test_memory64_shared_tls(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        obj = self.obj('tls64', '''
            _Thread_local volatile long value = 42;
            _Thread_local volatile long zero __attribute__((aligned(64)));
            long result(void) { return value + zero; }
            void set(long n) { value = n; zero = 1; }
            extern void __wasm_init_tls(void *);
            void reset(void *p) { __wasm_init_tls(p); }
        ''', '--target=wasm64', '-matomics', '-mbulk-memory')
        for extra in [[], ['--strip-all', '--compress-relocations']]:
            self.compare([obj], ['-mwasm64', '--shared-memory', '--max-memory=262144',
                '--export=result', '--export=set', '--export=reset', '--export=__tls_size',
                '--export=__tls_align', *extra], '''(() => {
                    const first = e.result(); e.set(9n); e.reset(80000n);
                    const fresh = e.result(); e.set(19n); e.reset(81024n);
                    return [Number(first), Number(fresh), Number(e.result()),
                        Number(e.__tls_align.value), e.__tls_size.value > 0n,
                        e.memory.buffer instanceof SharedArrayBuffer];
                })()''', [42, 42, 42, 64, True, True])

    def test_memory64_imported_memory(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        obj = self.obj('import64', 'volatile long value = 42; long result(void) { return value; }', '--target=wasm64')
        # The Node 20 JS Memory constructor cannot request memory64. Obtain the
        # correctly typed memory from a tiny memory64 module without that API.
        imports = '''{env: new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array([
            0,97,115,109,1,0,0,0,5,4,1,5,2,4,7,10,1,6,109,101,109,111,114,121,2,0
        ]))).exports}'''
        self.compare([obj], ['-mwasm64', '--import-memory', '--max-memory=262144', '--export=result'],
            'Number(e.result())', 42, imports)

    def test_memory64_addresses_above_four_gib(self):
        self.node_flags = MEMORY64_NODE_FLAGS
        obj = self.obj('high', 'long data = 42; long *ptr = &data; long *address(void) { return ptr; } long *direct(void) { return &data; }', '--target=wasm64')
        for linker in [BINARY, LLD]:
            out = self.link([obj], '-mwasm64', '--global-base=4294967552', '--export=address', '--export=direct', linker=linker)
            # Validate without allocating a >4-GiB linear memory on the host.
            js = "console.log(WebAssembly.validate(require('fs').readFileSync(process.argv[1])))"
            self.assertEqual(run(NODE, *self.node_flags, '-e', js, out).stdout.strip(), 'true')
            data = out.read_bytes(); pos = 8; found = False
            while pos < len(data):
                kind = data[pos]; size, start = read_leb(data, pos+1); pos = start+size
                if kind != 11: continue
                count, cursor = read_leb(data, start)
                for _ in range(count):
                    flags, cursor = read_leb(data, cursor); self.assertEqual(flags, 0)
                    self.assertEqual(data[cursor], 0x42)
                    address, cursor = read_leb(data, cursor+1, True)
                    self.assertGreaterEqual(address, 4294967552)
                    self.assertEqual(data[cursor], 0x0b)
                    length, cursor = read_leb(data, cursor+1)
                    payload = data[cursor:cursor+length]; cursor += length
                    found |= (4294967552).to_bytes(8, 'little') in payload
            self.assertTrue(found, '64-bit pointer relocation must retain high address bits')

    def test_memory64_local_relative_above_four_gib(self):
        # R_WASM_MEMORY_ADDR_LOCREL_I32 holds a distance, so data above
        # 4 GiB must not trip the absolute-address range check.
        obj = self.assembled('locrel', '''.section .data.x,"",@
.globl x
.p2align 3
x:
.int64 1
.size x, 8
.section .data.rel,"",@
.globl rel
.p2align 2
rel:
.int32 x-.
.size rel, 4
.functype run () -> (i64)
.section .text.run,"",@
.globl run
.type run,@function
run:
.functype run () -> (i64)
i64.const rel
end_function
''', '--target=wasm64')
        for linker in [BINARY, LLD]:
            out = self.link([obj], '-mwasm64', '--export=run', '--global-base=4294967296',
                            '--initial-memory=4295098368', linker=linker)
            data = out.read_bytes(); pos = 8; payload = None
            while pos < len(data):
                kind = data[pos]; size, start = read_leb(data, pos+1); pos = start+size
                if kind == 11:
                    _, cursor = read_leb(data, start); _, cursor = read_leb(data, cursor)
                    _, cursor = read_leb(data, cursor+1, True)
                    length, cursor = read_leb(data, cursor+1)
                    payload = data[cursor:cursor+length]
            self.assertEqual(len(payload), 12 if payload[:8] == (1).to_bytes(8, 'little') else 16, linker)
            if payload[:8] == (1).to_bytes(8, 'little'):
                self.assertEqual(payload[8:], (-8 & 0xffffffff).to_bytes(4, 'little'), linker)
            else:
                self.assertEqual(payload[:4], (8).to_bytes(4, 'little'), linker)

    def test_memory_width_mismatch_preserves_output(self):
        narrow = self.obj('narrow', 'int narrow(void) { return 42; }')
        wide = self.obj('wide', 'int wide(void) { return 42; }', '--target=wasm64')
        output = self.dir/'preserved.wasm'
        output.write_bytes(b'previous output')
        narrow_bc = self.obj('narrow_bc', 'int a(void) { return 1; }', '-flto')
        wide_bc = self.obj('wide_bc', 'int b(void) { return 2; }', '-flto', '--target=wasm64')
        for args in [['-mwasm64', narrow, wide], ['-mwasm32', wide], ['-m', 'wasm64', narrow], ['-mwasm64', narrow_bc, wide_bc]]:
            p = run(BINARY, '--no-entry', *args, '-o', output, ok=False)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('memory width mismatch', p.stderr)
            self.assertEqual(output.read_bytes(), b'previous output')

    def test_lld_option_spellings(self):
        obj=self.obj('spellings','int result(void){return 42;}')
        cases=[['-O','2'],['-O9'],['-E'],['-no-pie'],['--pie','--no-pie'],
            ['-gc-sections'],['-strip-debug'],['-threads=1'],['-entry=result'],
            ['-eresult'],['-zstack-size=65536'],['-export=result'],
            ['--mllvm=-enable-machine-outliner=never']]
        for flags in cases:
            with self.subTest(flags=flags):
                for linker in [BINARY,LLD]:
                    out=self.dir/'joined.wasm'
                    run(linker,'--no-entry','--export=result',*flags,obj,'-o'+str(out))
                    self.assertEqual(self.execute(out,'e.result()'),42)
        for linker in [BINARY,LLD]:
            self.assertEqual(run(linker,'-V').returncode,0)
        lib=self.obj('library','int answer(void){return 42;}')
        run(AR,'rcs',self.dir/'libanswer.a',lib)
        for flags in [['--library-path',self.dir,'--library','answer'],
                      ['-library-path='+str(self.dir),'-library=answer']]:
            for linker in [BINARY,LLD]:
                out=self.link([], '--export=answer',*flags,linker=linker)
                self.assertEqual(self.execute(out,'e.answer()'),42)

    def test_memory_option_precedence(self):
        obj=self.obj('memory_options','int result(void){return 42;}')
        cases=[(['--export-memory','--import-memory'],['env','memory'],'memory'),
            (['--import-memory=host,heap','--import-memory'],['host','heap'],None),
            (['--export-memory=heap','--export-memory'],None,'heap'),
            (['--export-memory=heap','--import-memory=host,heap'],['host','heap'],'heap'),
            (['--shared','--import-memory=host,heap'],['host','heap'],None),
            # wasm-ld imports a bare name from env.
            (['--import-memory=heap'],['env','heap'],None)]
        for flags,expected_import,expected_export in cases:
            with self.subTest(flags=flags):
                for linker in [BINARY,LLD]:
                    out=self.link([obj],*flags,linker=linker)
                    result=json.loads(run(NODE,'-e','''const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));
const i=WebAssembly.Module.imports(m).find(x=>x.kind==='memory');
const e=WebAssembly.Module.exports(m).find(x=>x.kind==='memory');
console.log(JSON.stringify([i?[i.module,i.name]:null,e?e.name:null]));''',out).stdout)
                    self.assertEqual(result,[expected_import,expected_export])
        for flags in [['--shared','--export-memory'],['--export-memory','--shared']]:
            for linker in [BINARY,LLD]:
                self.assertNotEqual(run(linker,'--no-entry',obj,*flags,'-o',self.dir/'bad.wasm',ok=False).returncode,0)

    def test_shared_export_and_partial_gc_option_precedence(self):
        obj=self.obj('defaults','int result(void){return 42;}','-fPIC','-fvisibility=default')
        for flags in [['--no-export-dynamic','--shared'],['--shared','--no-export-dynamic']]:
            for linker in [BINARY,LLD]:
                out=self.link([obj],*flags,linker=linker)
                exports=run(NODE,'-e','console.log(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))))',out).stdout
                self.assertNotIn('result',exports)
        for flags in [['--gc-sections','-r'],['-r','--gc-sections']]:
            for linker in [BINARY,LLD]:
                self.assertNotEqual(run(linker,obj,*flags,'-o',self.dir/'bad.o',ok=False).returncode,0)

    def test_response_quoting_spellings(self):
        obj=self.obj("apostrophe'input",'int result(void){return 42;}')
        response=self.dir/'input.rsp'
        response.write_text(str(obj))
        for flags in [['--rsp-quoting=windows'],['--rsp-quoting','windows'],
                      ['-rsp-quoting=windows'],['-rsp-quoting','windows']]:
            with self.subTest(flags=flags):
                for linker in [BINARY,LLD]:
                    out=self.link(['@'+str(response)],'--export=result',*flags,linker=linker)
                    self.assertEqual(self.execute(out,'e.result()'),42)

    def test_explicit_entry_with_shared_and_partial(self):
        obj=self.obj('entry_options','int result(void){return 42;}','-fPIC')
        for flags in [['--entry=result','-r'],['-r','--entry=result']]:
            for linker in [BINARY,LLD]:
                self.assertNotEqual(run(linker,obj,*flags,'-o',self.dir/'bad.o',ok=False).returncode,0)
        for flags in [['--entry=result','--shared'],['--shared','--entry=result']]:
            for linker in [BINARY,LLD]:
                out=self.link([obj],'--no-export-dynamic',*flags,linker=linker)
                exports=run(NODE,'-e','console.log(WebAssembly.Module.exports(new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))))',out).stdout
                self.assertIn('result',exports)

    def test_unknown_z_option_warning_policy(self):
        obj=self.obj('z_options','int result(void){return 42;}')
        for linker in [BINARY,LLD]:
            for flags in [[],['--fatal-warnings'],['--fatal-warnings','--no-warnings']]:
                if linker != BINARY and '--no-warnings' in flags:continue
                out=self.dir/'z.wasm';out.write_bytes(b'preserved')
                p=run(linker,'--no-entry','--export=result',obj,'-z','now',*flags,'-o',out,ok=False)
                if flags == ['--fatal-warnings']:
                    self.assertNotEqual(p.returncode,0)
                    self.assertEqual(out.read_bytes(),b'preserved')
                else:
                    self.assertEqual(p.returncode,0,p.stderr)
                    self.assertEqual(self.execute(out,'e.result()'),42)
                if not flags:self.assertIn('unknown -z value',p.stderr)
                if '--no-warnings' in flags:self.assertNotIn('unknown -z value',p.stderr)

    def test_invalid_options_and_memory(self):
        a = self.obj('a', 'int result(void) { return 42; }')
        for flags in (['--as-needed'], ['--initial-memory=1'], ['--no-stack-first', '--initial-memory=65536'],
                      ['--global-base=4294967296'], ['--max-memory=4295032832']):
            p = run(BINARY, '--no-entry', '--export=result', *flags, a, '-o', self.dir/'bad.wasm', ok=False)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn('panicked', p.stderr)

    def test_f33_observation_combinations_success_failure_and_map_edits(self):
        root = self.obj('observe_root', 'int middle(void); __attribute__((weak)) int unused(void); '
                        'int result(void){return middle()+(unused?unused():0);}')
        middle = self.obj('observe_middle', 'int leaf(void); int middle(void){return leaf()+1;}')
        leaf = self.obj('observe_leaf', 'int leaf(void){return 41;}')
        unused = self.obj('observe_unused', 'int unused(void){return 90;}')
        missing = self.obj('observe_failure', 'int absent(void); int failure(void){return absent();}')
        archive = self.dir/'observe.a'
        run(AR, 'rcs', archive, middle, leaf, unused)
        output = self.dir/'observe.wasm'
        selected_module = None
        for failure in (False, True):
            inputs = [root, archive, archive] + ([missing] if failure else [])
            exports = ['--export=result'] + (['--export=failure'] if failure else [])
            for flags in ([], ['--trace'], ['--trace-symbol=middle', '--trace-symbol=unused'],
                          ['--trace', '--trace-symbol=middle', '--trace-symbol=unused']):
                with self.subTest(failure=failure, flags=flags):
                    why = self.dir/'observe.tsv'
                    expected = run(LLD, '--no-entry', *exports, *flags, '--why-extract='+str(why),
                                   *inputs, '-o', output, ok=not failure)
                    expected_why = why.read_bytes() if why.exists() else None
                    for threads in (1,4):
                        for cache in ('off',str(self.dir/'observe.cache')):
                            why.unlink(missing_ok=True)
                            previous = output.read_bytes() if output.exists() else None
                            actual = run(BINARY, '--no-entry', *exports, *flags, '--threads='+str(threads),
                                         '--why-extract='+str(why), *inputs, '-o', output,
                                         ok=not failure, env={**os.environ,'BALD_CACHE':cache})
                            self.assertEqual(actual.returncode == 0, not failure)
                            self.assertEqual(actual.stdout, expected.stdout)
                            self.assertEqual(why.read_bytes() if why.exists() else None, expected_why)
                            if failure:
                                self.assertEqual(output.read_bytes() if output.exists() else None,previous)
                            else:
                                if selected_module is None: selected_module = output.read_bytes()
                                self.assertEqual(output.read_bytes(),selected_module)
                                self.assertEqual(self.execute(output,'e.result()'),42)
        for destination in ('first.map','second.map'):
            report = self.dir/destination
            flags = ['--no-entry','--export=result','--Map='+str(report)]
            for _ in range(2):
                run(BINARY,*flags,root,archive,'-o',output,
                    env={**os.environ,'BALD_CACHE':str(self.dir/'map.cache')})
                saved = report.read_bytes()
                self.assertIn(b'result',saved)
                report.write_text('corrupt previous report')
                run(BINARY,*flags,root,archive,'-o',output,
                    env={**os.environ,'BALD_CACHE':'off'})
                self.assertEqual(saved,report.read_bytes())



if __name__ == '__main__':
    unittest.main()
