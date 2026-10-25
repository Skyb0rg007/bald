#!/usr/bin/env python3
"""F233: actual cold/null/edited depfiles, ordered replay and Make parsing."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64

from correctness_elf_support import Elf

BALD = str(Path(sys.argv.pop(1)).resolve())



class Depfiles(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)

    def test_special_paths_repeated_inputs_and_generated_auxiliaries_replay(self):
        with tempfile.TemporaryDirectory(prefix='bald-depfile-f233-') as name:
            root = Path(name)
            source = root / 'main.s'
            source.write_text('.text\n.globl _start\n_start:mov $60,%eax;xor %edi,%edi;syscall\n')
            base = root / 'base.o'
            subprocess.run(['clang', '-c', source, '-o', base], check=True, capture_output=True)
            aux_source = root / 'aux.s'
            aux_source.write_text('.data\n.long 42\n')
            aux = root / 'generated #$.o'
            subprocess.run(['clang', '-c', aux_source, '-o', aux], check=True, capture_output=True)
            version = root / 'generated #$.map'
            version.write_text('{ global: *; };')
            for index, input_name in enumerate(['object space.o', 'obj#$.o', 'tab\t.o', 'tail\\', r'colon\:name.o']):
                with self.subTest(path=input_name):
                    obj = root / input_name
                    obj.write_bytes(base.read_bytes())
                    output = root / ('out:put' + str(index))
                    depfile = root / 'deps.mk'
                    command = [BALD, '--no-fork', '--stats', '--incremental',
                               '--version-script=' + str(version), obj, aux, aux,
                               '--dependency-file=' + str(depfile), '-o', output]
                    settings = dict(os.environ, BALD_CACHE=str(root / ('cache' + str(index))))
                    original = None
                    for stage in ['cold', 'null', 'edited']:
                        if stage == 'edited':
                            data = bytearray(aux.read_bytes())
                            data[Elf(aux).sections['.data'][4]] ^= 1
                            aux.write_bytes(data)
                        depfile.unlink(missing_ok=True)
                        result = subprocess.run(command, env=settings, capture_output=True, text=True, timeout=60)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        report = depfile.read_bytes()
                        self.assertEqual(report.count(b"generated\\ \\#$$.o"), 2)
                        self.assertEqual(report.count(b"generated\\ \\#$$.map"), 2)
                        if original is None:
                            original = report
                        self.assertEqual(original, report, stage + ': dependency order changed')
                        make = subprocess.run(['make', '-rR', '-n', '-f', depfile, output],
                                              capture_output=True, text=True, timeout=10)
                        self.assertEqual(make.returncode, 0, make.stderr)
                        if os.environ.get('BALD_FAMILY_LOG'):
                            with open(os.environ['BALD_FAMILY_LOG'], 'a') as log:
                                log.write(f'F233 {index} {stage}\n{result.stderr}\n')
                    before = output.read_bytes()
                    fresh = subprocess.run(command, env=dict(settings, BALD_CACHE='0'),
                                           capture_output=True, timeout=60)
                    self.assertEqual(fresh.returncode, 0, fresh.stderr)
                    self.assertEqual(before, output.read_bytes())
                    self.assertEqual(original, depfile.read_bytes())
                    subprocess.run([output], check=True, capture_output=True, timeout=10)


if __name__ == '__main__':
    unittest.main()
