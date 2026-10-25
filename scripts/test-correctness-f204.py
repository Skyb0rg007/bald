#!/usr/bin/env python3
"""F204: live zero, weak null, and discarded definitions in real ELF links."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())

class ZeroDefinitions(unittest.TestCase):
    def test_winning_identity_survives_zero_nonzero_edits(self):
        require_linux_x86_64(self)
        with tempfile.TemporaryDirectory(prefix='bald-f204-') as directory:
            root = Path(directory)
            def run(args, ok=True, env=None):
                result = subprocess.run(list(map(str,args)), env=env, capture_output=True, text=True, timeout=90)
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                return result
            def obj(name, source):
                src = root / (name + '.s')
                src.write_text(source)
                out = src.with_suffix('.o')
                run(['clang','-c',src,'-o',out])
                return out
            use = obj('use', '.text\n.globl _start\n_start:mov $target,%rax\n'
                      'cmp $0,%rax\nsete %dil\nmovzbl %dil,%edi\nadd $41,%edi\nmov $60,%eax\nsyscall\n'
                      '.data\n.globl pointer\npointer:.quad target,alias\n')
            weak = obj('weak', '.section .discard,"aw"\n.weak target\ntarget:.quad 99\n')
            script = root / 'layout.ld'
            script.write_text('ENTRY(_start) alias = target; SECTIONS { .zero 0 : { *(.zero) } . = 0x400000; .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } /DISCARD/ : { *(.discard) } }')
            for section in (False, True):
                for value in (0, 0, 7, 0):
                    definition = obj('definition', (f'.section .zero,"aw"\n.space {value}\n.globl target\ntarget:.quad 42\n' if section
                                                   else f'.globl target\ntarget={value}\n'))
                    for personality in ('gnu', 'lld'):
                        alias = root / ('ld' if personality == 'gnu' else 'ld.lld')
                        if not alias.exists(): alias.symlink_to(BALD)
                        for binary, cache in ((str(alias),False),(str(alias),True),
                                              ('ld' if personality == 'gnu' else reference_lld('ld.lld'),False)):
                            output = root / ('cached' if cache else 'fresh')
                            env = dict(os.environ, BALD_CACHE=str(root / ('cache-'+personality)) if cache else '0')
                            args = [binary,'-T',script,'-o',output,use,weak,definition]
                            if str(binary) == str(alias): args[1:1] = ['--no-fork','--threads=1']
                            run(args,env=env)
                            symbols = run(['readelf','-sW',output]).stdout
                            line = next(line for line in symbols.splitlines() if line.endswith(' target'))
                            self.assertEqual(int(line.split()[1],16),value)
                            payload = root / 'payload'
                            run(['objcopy','-O','binary','--only-section=.data',output,payload])
                            self.assertEqual(payload.read_bytes(), value.to_bytes(8,'little') * 2)
                            # Running a zero-address PT_LOAD is prohibited by
                            # Linux; absolute controls have no low mapping.
                            if not section:
                                result = subprocess.run([output],capture_output=True,timeout=10)
                                self.assertEqual(result.returncode,42 if value == 0 else 41, (binary, section, value, run(['readelf','-lW',output]).stdout))
            # Distinguish weak null from a discarded COMMON winner under GC,
            # then replace both by a zero-valued absolute definition.
            weak_use = obj('weak-use', '.weak target\n' + (root/'use.s').read_text())
            weak_script = root / 'weak-null.ld'
            weak_script.write_text(script.read_text().replace('alias = target;', 'alias = 0;'))
            common = obj('common', '.comm target,8,8\n')
            common_script = root / 'discard-common.ld'
            common_script.write_text(script.read_text().replace('*(.discard)', '*(.discard) *(COMMON)'))
            for personality, reference in [('gnu','ld'), ('lld',reference_lld('ld.lld'))]:
                driver = root / ('ld' if personality == 'gnu' else 'ld.lld')
                for gc in ([], ['--gc-sections', '-u', 'pointer']):
                    for inputs, layout, good in [
                        ([weak_use], weak_script, True),
                        ([use,common], common_script, False),
                        ([use,common,obj('zero', '.globl target\ntarget=0\n')], common_script, True),
                    ]:
                        for binary, cache in [(reference,False),(str(driver),False),(str(driver),True)]:
                            output = root / ('cached-extra' if cache else 'fresh-extra')
                            env = dict(os.environ, BALD_CACHE=str(root / ('cache-extra-'+personality)) if cache else '0')
                            flags = ['--no-fork','--threads=1','--stats'] if str(binary) == str(driver) else []
                            run([binary,*flags,*gc,'-T',layout,'-o',output,*inputs],ok=good,env=env)
                            if good:
                                payload = root / 'extra-payload'
                                run(['objcopy','-O','binary','--only-section=.data',output,payload])
                                self.assertEqual(payload.read_bytes(),bytes(16))
            # A genuinely discarded strong winner still fails.
            discarded = obj('discarded','.section .discard,"aw"\n.globl target\ntarget:.quad 1\n')
            for binary in (BALD,reference_lld('ld.lld'),'ld'):
                result = run([binary,'-T',script,'-o',root/'bad',use,discarded],ok=False)
                self.assertIn('discard', result.stderr.lower())

if __name__ == '__main__': unittest.main()
