#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Archive-member drift facts, compressed-output isolation and folding guards."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from elf_drift_fixture import ENTRY, HELPER, SCRIPT, options, source

BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())

def section(path,name):
    data=Path(path).read_bytes();table=struct.unpack_from('<Q',data,40)[0];width,count,strings=struct.unpack_from('<HHH',data,58)
    names=struct.unpack_from('<IIQQQQIIQQ',data,table+strings*width)
    text=data[names[4]:names[4]+names[5]]
    for i in range(count):
        row=struct.unpack_from('<IIQQQQIIQQ',data,table+i*width)
        if text[row[0]:].split(b'\0',1)[0]==name.encode():return data[row[4]:row[4]+row[5]]
    raise AssertionError('missing section '+name)

class DriftProofs(unittest.TestCase):
    def exercise(self,kind):
        with tempfile.TemporaryDirectory(prefix='bald-elf-drift-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode());return result.stderr.decode()
            def asm(name,text):
                (d/(name+'.s')).write_text(text);run(['clang','-c',name+'.s','-o',name+'.o'])
            asm('entry',ENTRY)
            asm('z',HELPER)
            if kind=='script-gdb':(d/'map.ld').write_text(SCRIPT)
            flags=['--no-fork','--threads=1','--stats','--incremental','entry.o','lib.a']
            flags+=options(kind)
            for step in range(3):
                name=['original','modified','original'][step] if kind in ['gdb','compressed','script-gdb'] else 'original'
                value=42+step if kind in ['data-icf','code-rule'] else 42
                asm('a',source(kind,name,value))
                run(['llvm-ar','rcsD','lib.a','a.o','z.o'])
                log=run([BINARY,*flags,'-o','out'])
                run([CONTROL,*flags,'-o','scratch/control'],True)
                actual=subprocess.run([str(d/'out')]).returncode;expected=subprocess.run([str(d/'scratch/control')]).returncode
                self.assertEqual(actual,expected);self.assertEqual(actual,value)
                target='.gdb_index' if kind in ['gdb','script-gdb'] else '.debug_info'
                if kind=='compressed':
                    run(['llvm-objcopy','--decompress-debug-sections','out','actual.raw'])
                    run(['llvm-objcopy','--decompress-debug-sections','scratch/control','expected.raw'])
                    actual=section(d/'actual.raw',target);expected=section(d/'expected.raw',target)
                else:actual=section(d/'out',target);expected=section(d/'scratch/control',target)
                self.assertEqual(actual,expected,(kind,step,log))
                if step and kind in ['data-icf','code-rule']:self.assertIn('patch-link:',log,log)
                self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))

    def test_partial_compression_preserves_sections_on_both_sides(self):
        with tempfile.TemporaryDirectory(prefix='bald-partial-compression-') as directory:
            d=Path(directory)
            for step in range(3):
                # Place both allocated contributions after debug in the input,
                # forcing the compressor to move their physical file offsets.
                (d/'a.s').write_text('.section .aa_before,"aw",@progbits\n.quad 17\n.section .debug_info,"",@progbits\n.rept 4096\n.byte 1\n.endr\n.text\n.globl foo\nfoo: mov $'+str(42+step)+', %eax\nret\n.section .zz_after,"aw",@progbits\n.quad '+str(90+step)+'\n')
                subprocess.run(['clang','-c',str(d/'a.s'),'-o',str(d/'a.o')],check=True,capture_output=True)
                flags=['--no-fork','--threads=1','--stats','--incremental','-r','--compress-debug-sections=zlib','a.o']
                for binary,out,cache in [(BINARY,'out',str(d/'cache')),(CONTROL,'fresh','0')]:
                    result=subprocess.run([binary,*flags,'-o',out],cwd=d,env=dict(os.environ,BALD_CACHE=cache,RAYON_NUM_THREADS='1'),capture_output=True)
                    self.assertEqual(result.returncode,0,result.stderr.decode())
                for name in ['.text','.aa_before','.zz_after','.debug_info','.symtab']:
                    self.assertEqual(section(d/'out',name),section(d/'fresh',name),(step,name))

    def test_archive_member_file_selectors_preserve_gdb_output_dependencies(self):self.exercise('script-gdb')
    def test_debug_changes_in_an_earlier_archive_member_rebuild_gdb_index(self):self.exercise('gdb')
    def test_debug_changes_in_an_earlier_archive_member_refresh_compressed_output(self):self.exercise('compressed')
    def test_allocated_archive_body_edits_leave_compression_rules_unchanged(self):self.exercise('code-rule')
    def test_archived_writable_data_edits_preserve_folding_candidates(self):self.exercise('data-icf')

if __name__=='__main__':unittest.main()
