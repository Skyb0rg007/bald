#!/usr/bin/env python3
"""LLD output-offset sentinels retain their base and evaluation-time extent."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary=Path(sys.argv.pop(1)).resolve()

class SectionOffsets(Audit):
    def compare_script(self,source,names,partial=False,object_source=None):
        obj=self.obj('input',object_source or '.globl _start,foo\n.text\n_start: ret\nfoo: ret\n.data\n.quad x\n')
        layout=self.root/'script.ld';layout.write_text(source)
        images=[]
        for reference in [False,True]:
            result,image=self.link('ld.lld',[obj],['-T',layout,*(['-r'] if partial else [])],reference=reference,output='ref' if reference else 'candidate')
            self.assertEqual(result.returncode,0,result.stderr.decode())
            symbols=self.checked(['llvm-nm',image]).decode()
            values={name:re.search(r'(?m)^([0-9a-f]+) ([A-Za-z]) '+re.escape(name)+r'$',symbols).groups() for name in names}
            sections=elf(image)['sections']
            images.append((values,{name:(row[3],data) for name,(row,data) in sections.items() if name in ['.data','.text']}))
        self.assertEqual(images[0],images[1])

    def test_input_bases_never_interpret_minus_one_as_output_end(self):
        for partial in [False,True]:
            for location in ['x = foo - 2;','']:
                self.compare_script('SECTIONS { . = 0x1000; .text : { *(.text) '+location+' alias = foo; y = alias - 2; a = ABSOLUTE(foo) - 2; } '+('' if location else 'x = foo - 2;')+' .data : { *(.data) QUAD(x) QUAD(foo - 2) QUAD(y) QUAD(a) } }',['foo','x','y','a'],partial)

    def test_current_output_minus_one_uses_extent_at_each_assignment(self):
        self.compare_script('''SECTIONS { . = 0x1000; .text : { *(.text) x = foo - 2; }
          .data : { c = ADDR(.data) - 1; z = . - 1; ca = ADDR(.data); da = .; ac = ca - 1; ad = da - 1;
                    before = ADDR(.other) - 1; *(.data) middle = ADDR(.data) - 1;
                    QUAD(c) QUAD(z) QUAD(ac) QUAD(ad) QUAD(middle) QUAD((ADDR(.data) - 1) + 1)
                    after = ADDR(.data) - 1; }
          .other : { QUAD(0) } final = ADDR(.data) - 1; }''',['c','z','ac','ad','middle','after','final','before'])

    def test_partial_prefix_offset_minus_one_uses_current_extent(self):
        self.compare_script('''SECTIONS { . = 0x1000; .text : { . += 5; x = . - 6; y = x + 1; *(.text) QUAD(x) QUAD(foo - 10) } .data : { *(.data) } }''',['x','y','foo'],True)

if __name__=='__main__':unittest.main()
