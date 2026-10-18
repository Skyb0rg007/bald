#!/usr/bin/env python3
"""Archive-member drift facts, compressed-output isolation and folding guards."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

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
            asm('entry','.text\n.globl _start\n_start:call foo\nmovl %eax,%edi\ncall helper\nmovl $60,%eax\nsyscall\n')
            asm('z','.text\n.globl helper\n.type helper,@function\nhelper:xorl %eax,%eax\nret\n.size helper,.-helper\n')
            debug='''.section .debug_abbrev,"",@progbits
.byte 1,0x11,1,0x25,8,0x11,1,0x12,6,0,0
.byte 2,0x2e,0,3,8,0x11,1,0x12,6,0,0,0
.section .debug_info,"",@progbits
.Linfo:
.long .Lend-.Lunit
.Lunit:.short 4
.long 0
.byte 8,1
.rept 512
.ascii "repeat-producer!"
.endr
.byte 0
.quad foo
.long .Lfend-foo
.Ldie:
.byte 2
.asciz "NAMEHERE"
.quad foo
.long .Lfend-foo
.byte 0
.Lend:
.section .debug_gnu_pubnames,"",@progbits
.long .Lpubend-.Lpub
.Lpub:.short 2
.long .Linfo
.long .Lend-.Linfo
.long .Ldie-.Linfo
.byte 0x30
.asciz "NAMEHERE"
.long 0
.Lpubend:
'''
            if kind=='script-gdb':
                debug=debug.replace('.debug_info,','.debug_custom_info,').replace('.debug_gnu_pubnames,','.debug_custom_pubs,')
                (d/'map.ld').write_text('SECTIONS { .text 0x401000 : { *(.text) } .data 0x402000 : { *(.data) } .debug_abbrev 0 : { *(.debug_abbrev) } .debug_info 0 : { lib.a:a.o(.debug_custom_info) } .debug_gnu_pubnames 0 : { lib.a:a.o(.debug_custom_pubs) } }')
            flags=['--no-fork','--threads=1','--stats','--incremental','entry.o','lib.a']
            if kind in ['gdb','compressed','code-rule']:flags+=['--gdb-index'] if kind=='gdb' else ['--compress-debug-sections=zlib'] if kind=='compressed' else ['--compress-sections=.debug_info=zlib']
            if kind=='script-gdb':flags+=['--gdb-index','-T','map.ld']
            if kind=='data-icf':flags+=['--icf=all']
            for step in range(3):
                name=['original','modified','original'][step] if kind in ['gdb','compressed','script-gdb'] else 'original'
                value=42+step if kind in ['data-icf','code-rule'] else 42
                body='movl value(%rip),%eax\nret' if kind=='data-icf' else f'movl ${value},%eax\nret'
                asm('a',f'.text\n.globl foo\n.type foo,@function\nfoo:{body}\n.Lfend:\n.size foo,.-foo\n.data\n.globl value\n.type value,@object\nvalue:.long {value}\n.size value,4\n'+debug.replace('NAMEHERE',name))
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

    def test_archive_member_file_selectors_preserve_gdb_output_dependencies(self):self.exercise('script-gdb')
    def test_debug_changes_in_an_earlier_archive_member_rebuild_gdb_index(self):self.exercise('gdb')
    def test_debug_changes_in_an_earlier_archive_member_refresh_compressed_output(self):self.exercise('compressed')
    def test_allocated_archive_body_edits_leave_compression_rules_unchanged(self):self.exercise('code-rule')
    def test_archived_writable_data_edits_preserve_folding_candidates(self):self.exercise('data-icf')

if __name__=='__main__':unittest.main()
