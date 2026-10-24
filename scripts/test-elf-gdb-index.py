#!/usr/bin/env -S uv run --managed-python --script
"""F75: independent index decoding, capacity transitions and real GDB lookups."""
import atexit
import json
import os
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
REF = reference_lld('ld.lld')
OBSERVATIONS = []
if os.environ.get('BALD_GDB_AUDIT_REPORT'):
    atexit.register(lambda: Path(os.environ['BALD_GDB_AUDIT_REPORT']).write_text(
        json.dumps(OBSERVATIONS, indent=2) + '\n'))


def elf_sections(path):
    data = path.read_bytes()
    assert data[:6] == b'\x7fELF\x02\x01'
    table = struct.unpack_from('<Q', data, 40)[0]
    width, count, names_index = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, table + i * width) for i in range(count)]
    h = headers[names_index]
    names = data[h[4]:h[4] + h[5]]
    return {names[h[0]:names.index(0, h[0])].decode():
            (h, data[h[4]:h[4] + h[5]]) for h in headers}


def index(path):
    """Decode the documented little-endian v7 layout without linker readers."""
    sections = elf_sections(path)
    _, data = sections['.gdb_index']
    version, cus, tus, addresses, symbols, pool = struct.unpack_from('<6I', data)
    assert version == 7
    assert 24 <= cus <= tus <= addresses <= symbols <= pool <= len(data)
    assert (tus - cus) % 16 == (addresses - tus) % 24 == (symbols - addresses) % 20 == 0
    cu_count = (tus - cus) // 16 + (addresses - tus) // 24
    debug_info = sections['.debug_info'][1]
    for offset, size in struct.iter_unpack('<QQ', data[cus:tus]):
        assert size and offset + size <= len(debug_info)
    slots = list(struct.iter_unpack('<II', data[symbols:pool]))
    assert len(slots) >= 1024 and len(slots) & (len(slots) - 1) == 0
    assert any(slot == (0, 0) for slot in slots)
    for low, high, cu in struct.iter_unpack('<QQI', data[addresses:symbols]):
        assert low < high and cu < cu_count
    decoded = {}
    for at, (name_offset, vector_offset) in enumerate(slots):
        if (name_offset, vector_offset) == (0, 0): continue
        assert pool + name_offset < len(data) and vector_offset % 4 == 0
        end = data.index(0, pool + name_offset)
        name = data[pool + name_offset:end].decode()
        assert name and name not in decoded
        vector = pool + vector_offset
        assert vector + 4 <= len(data)
        length = struct.unpack_from('<I', data, vector)[0]
        assert length > 0 and vector + 4 + length * 4 <= len(data)
        values = list(struct.unpack_from('<' + 'I' * length, data, vector + 4))
        units = [value & 0xffffff for value in values]
        assert all(unit < cu_count for unit in units)
        assert len(set(values)) == len(values)
        # GDB's published case-insensitive hash and odd-step probe sequence.
        hashed = 0
        for byte in name.encode().lower(): hashed = (hashed * 67 + byte - 113) & 0xffffffff
        position = hashed & (len(slots) - 1)
        step = ((hashed * 17) & (len(slots) - 1)) | 1
        for _ in range(len(slots)):
            assert slots[position] != (0, 0), f'unreachable name {name}'
            if position == at: break
            position = (position + step) & (len(slots) - 1)
        else: raise AssertionError(f'nonterminating probe for {name}')
        decoded[name] = values
    return decoded, len(slots), cu_count


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64' and shutil.which('gdb'), 'Linux and GDB required')
class GdbIndex(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-gdb-index-audit-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        (self.root / 'entry.s').write_text('.text\n.globl _start\n_start: mov $42,%edi\n'
            'mov $60,%eax\nsyscall\n.section .note.GNU-stack,"",@progbits\n')
        self.tool(['as', 'entry.s', '-o', 'entry.o'])
        (self.root / 'other.c').write_text('int auxiliary_value=7; int helper(void){return 3;}')
        self.compile('other')

    def tool(self, command, env=None):
        result = subprocess.run(list(map(str, command)), cwd=self.root, env=env or self.env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, f'{command}: {result.stderr}')
        return result

    def compile(self, name, debug=None):
        debug = ['-gdwarf-4', '-ggnu-pubnames'] if debug is None else debug
        self.tool(['clang', '-g', *debug, '-O0', '-c', name + '.c', '-o', name + '.o'])

    def names(self, count):
        return [f'Audited_Debug_Symbol_With_A_Long_Name_{i:05d}' for i in range(count)] + getattr(self, 'extra_names', [])

    def source(self, count, value=5):
        (self.root / 'input.c').write_text(f'int global_value={value};\n' + ''.join(
            f'int {name}(void){{return 42;}}\n' for name in self.names(count)) +
            ('__attribute__((used)) static int shared_local=3;\n' if getattr(self, 'with_local', False) else ''))
        self.compile('input')

    def linked(self, linker, output='out', cache=False, workers=1):
        own = ['--no-fork', f'--threads={workers}', '--stats'] if linker == BINARY else []
        env = dict(self.env, BALD_CACHE=str(self.root / 'cache')) if cache else self.env
        result = self.tool([linker, *own, '--incremental', '--gdb-index', 'entry.o', 'input.o',
                            'other.o', '-o', output] if linker == BINARY else
                           [linker, '--gdb-index', 'entry.o', 'input.o', 'other.o', '-o', output], env)
        return self.root / output, result.stderr

    def debugger(self, path, count, allow_index_warning=False):
        names = [*self.names(count), 'global_value', 'auxiliary_value', 'helper']
        script = 'set pagination off\npython\nimport gdb,json\nresult={}\n'
        script += f'for name in {names!r}:\n'
        script += ('  symbol=gdb.lookup_global_symbol(name)\n'
                   '  assert symbol is not None, name\n'
                   '  result[name]=[symbol.symtab.filename, int(symbol.value().address)]\n'
                   '')
        if getattr(self, 'with_local', False):
            script += ('rows=gdb.lookup_static_symbols("shared_local")\n'
                       'result["@static"]=[[x.symtab.filename,int(x.value().address)] for x in rows]\n')
        script += 'print("AUDIT:"+json.dumps(result,sort_keys=True))\nend\n'
        (self.root / 'lookup.gdb').write_text(script)
        result = self.tool(['gdb', '-q', '-nx', '-batch', str(path), '-x', 'lookup.gdb'])
        self.last_debugger_stderr = result.stderr
        line = next(line for line in result.stdout.splitlines() if line.startswith('AUDIT:'))
        found = json.loads(line[6:])
        table = self.tool(['llvm-nm', '--defined-only', str(path)]).stdout
        addresses = {row.split()[-1]: int(row.split()[0], 16) for row in table.splitlines() if len(row.split()) == 3}
        static = found.pop('@static', None)
        if getattr(self, 'with_local', False):
            self.assertIsNotNone(static)
            self.assertEqual(sorted(Path(row[0]).name for row in static), ['input.c', 'other.c'])
            expected_addresses = sorted(int(row.split()[0], 16) for row in table.splitlines()
                                        if row.split()[-1:] == ['shared_local'])
            self.assertEqual(sorted(row[1] for row in static), expected_addresses)
        for name, (filename, address) in found.items():
            self.assertEqual(Path(filename).name, 'other.c' if name in ['auxiliary_value', 'helper'] else 'input.c')
            self.assertEqual(address, addresses[name], name)
        warnings = [line.lower() for line in result.stderr.splitlines() if 'warning:' in line.lower()]
        if allow_index_warning:
            self.assertTrue(all('.debug_names' in line and 'ignoring .debug_names' in line
                                for line in warnings), result.stderr)
        else:
            self.assertFalse(warnings, result.stderr)
        return {name: Path(row[0]).name for name, row in found.items()}

    def test_capacity_boundaries_and_every_probe(self):
        for count in [0, 1, 2, 3, 7, 15, 31, 63, 127, 255, 511, 762, 763, 764, 765, 766,
                      1531, 1532, 1533, 3067, 3068, 3069, 4095, 4096]:
            self.source(count)
            expected = None
            expected_symbols = None
            for linker in [REF, BINARY]:
                with self.subTest(count=count, linker=str(linker)):
                    out, _ = self.linked(linker)
                    symbols, slots, cus = index(out)
                    self.assertEqual(cus, 2)
                    for name in self.names(count): self.assertIn(name, symbols)
                    membership = self.debugger(out, count)
                    if expected is None:
                        expected, expected_symbols = membership, symbols
                    else:
                        self.assertEqual(membership, expected)
                        self.assertEqual(symbols, expected_symbols)
                    OBSERVATIONS.append({'count':count,'linker':str(linker),'slots':slots,
                                         'indexed_names':len(symbols),'gdb_lookups':len(membership)})

    def test_collisions_shared_vectors_and_parallel_planning(self):
        self.extra_names = ['Collision_Long_Symbol_Prefix_as', 'Collision_Long_Symbol_Prefix_b0']
        self.with_local = True
        # h("as") == h("b0") for GDB's polynomial; both are valid C identifiers.
        def hashed(name):
            result = 0
            for byte in name.encode().lower(): result = (result * 67 + byte - 113) & 0xffffffff
            return result
        self.assertEqual(*map(hashed, self.extra_names))
        self.source(16384)
        (self.root / 'other.c').write_text('int auxiliary_value=7; int helper(void){return 3;}\n'
            '__attribute__((used)) static int shared_local=2;\n')
        self.compile('other')
        expected = previous = None
        for linker, workers in [(REF, 1), (BINARY, 1), (BINARY, 4)]:
            with self.subTest(linker=str(linker), workers=workers):
                out, route = self.linked(linker, workers=workers)
                symbols, slots, cus = index(out)
                self.assertGreaterEqual(len(symbols), 16384)
                membership = self.debugger(out, 16384)
                if expected is None: expected = (symbols, membership)
                else: self.assertEqual((symbols, membership), expected)
                raw = elf_sections(out)['.gdb_index'][1]
                if linker == BINARY:
                    if previous is not None: self.assertEqual(raw, previous)
                    previous = raw
                OBSERVATIONS.append({'parallel_symbols':len(symbols),'workers':workers,
                    'linker':str(linker),'slots':slots,'gdb_symbol_results':len(membership)+2,
                    'colliding_names':self.extra_names,'route_stderr':route})

    def test_other_debug_name_sources_keep_complete_lookup(self):
        self.source(16)
        for style, first, second in [
                ('dwarf5-gnu', ['-gdwarf-5', '-ggnu-pubnames'], ['-gdwarf-5', '-ggnu-pubnames']),
                ('no-pubs', ['-gdwarf-4'], ['-gdwarf-4']),
                ('debug-names', ['-gdwarf-5', '-gpubnames'], ['-gdwarf-5', '-gpubnames']),
                ('mixed-coverage', ['-gdwarf-4', '-ggnu-pubnames'], ['-gdwarf-4'])]:
            with self.subTest(style=style):
                self.compile('input', first)
                self.compile('other', second)
                if style == 'debug-names':
                    reference, _ = self.linked(REF, 'reference')
                    self.debugger(reference, 16, allow_index_warning=True)
                    self.assertIn('ignoring .debug_names', self.last_debugger_stderr)
                out, route = self.linked(BINARY)
                present = '.gdb_index' in elf_sections(out)
                symbols = index(out)[0] if present else {}
                if symbols:
                    self.assertTrue(set([*self.names(16), 'global_value', 'auxiliary_value', 'helper']) <= set(symbols))
                self.debugger(out, 16, allow_index_warning=style == 'debug-names')
                OBSERVATIONS.append({'debug_style':style,'index_emitted':present,
                                     'indexed_names':len(symbols),'route_stderr':route,
                                     'gdb_stderr':self.last_debugger_stderr})

    def test_edited_warm_index_matches_fresh_lookups(self):
        for count, value in [(763, 5), (764, 5), (763, 5), (763, 9), (764, 9)]:
            self.source(count, value)
            warm, route = self.linked(BINARY, 'warm', cache=True)
            warm_names, _, _ = index(warm)
            warm_membership = self.debugger(warm, count)
            fresh, _ = self.linked(BINARY, 'fresh')
            fresh_names, _, _ = index(fresh)
            self.assertEqual(warm_names, fresh_names)
            self.assertEqual(warm_membership, self.debugger(fresh, count))
            OBSERVATIONS.append({'warm_count':count,'value':value,'route_stderr':route})


if __name__ == '__main__':
    unittest.main()
