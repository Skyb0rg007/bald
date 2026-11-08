#!/usr/bin/env python3
"""Wasm64 table ABI users outweigh data-only table32 placeholders (F1513)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from clang_features import clang_for

Audit.binary = Path(sys.argv.pop(1)).resolve()

from correctness_wasm_table_support import table_flags

# LLVM 19 changed wasm64 indirect calls to use table64. These fixtures mix
# that modern ABI with deliberately retained legacy table32 objects.
CLANG = clang_for(19, 'mixed wasm64 table32/table64 fixtures')

class Tables(Audit):
    def c(self,name,text):
        source=self.root/(name+'.c');source.write_text(text)
        self.checked([CLANG,'--target=wasm64','-O2','-c',source,'-o',source.with_suffix('.o')])
        return source.with_suffix('.o')

    def legacy(self):
        source=self.root/'u.c'
        assembly=self.root/'legacy.s'
        self.checked([CLANG,'--target=wasm64','-O2','-S',source,'-o',assembly])
        text=assembly.read_text().replace('\tcall_indirect','\ti32.wrap_i64\n\tcall_indirect')
        text=text.replace('run','oldrun').replace('hp','oldhp')
        # h is a definition in the modern object; let legacy code share it.
        begin=text.index('\t.section\t.text.h')
        finish=text.index('\t.section\t.text.oldrun',begin)
        text=text[:begin]+text[finish:]
        assembly.write_text(text)
        output=assembly.with_suffix('.o')
        self.checked([CLANG,'--target=wasm64','-c',assembly,'-o',output])
        data=bytearray(output.read_bytes())
        for at,flags in table_flags(data):data[at]=flags&~4
        output.write_bytes(data)
        return output

    def runtime(self,image,export='run'):
        runner=self.root/'run.js'
        runner.write_text("const fs=require('fs'); const m=new WebAssembly.Module(fs.readFileSync(process.argv[2])); const i=new WebAssembly.Instance(m,{}); if(i.exports[process.argv[3]](2)!==42)throw Error('wrong indirect call');")
        self.checked(['node',runner,image,export])

    def test_table64_code_with_table32_data_in_both_orders(self):
        data=self.c('d','int h(int); int (*hp)(int)=h;')
        code=self.c('u','int h(int x){return x+40;} extern int (*hp)(int); int run(int x){return hp(x);}')
        # Explicitly retain the problematic producer spelling, across LLVM versions.
        raw=bytearray(data.read_bytes())
        for at,flags in table_flags(raw):raw[at]=flags&~4
        data.write_bytes(raw)
        for order in ([data,code],[code,data]):
            for reference in (True,False):
                result,image=self.link('wasm-ld',order,['-mwasm64','--no-entry','--export=run'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.runtime(image)

    def test_partial_link_preserves_the_table64_abi(self):
        data=self.c('d','int h(int); int (*hp)(int)=h;')
        code=self.c('u','int h(int x){return x+40;} extern int (*hp)(int); int run(int x){return hp(x);}')
        raw=bytearray(data.read_bytes())
        for at,flags in table_flags(raw):raw[at]=flags&~4
        data.write_bytes(raw)
        for order in ([data,code],[code,data]):
            for reference in (True,False):
                result,partial=self.link('wasm-ld',order,['-mwasm64','-r'],output='partial.o',reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                result,image=self.link('wasm-ld',[partial],['-mwasm64','--no-entry','--export=run'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode());self.runtime(image)

    def test_legacy_table32_code_and_dead_mixed_code(self):
        data=self.c('d','int h(int); int (*hp)(int)=h; int (*oldhp)(int)=h;')
        code=self.c('u','int h(int x){return x+40;} extern int (*hp)(int); int run(int x){return hp(x);}')
        legacy=self.legacy()
        # Current wasm-ld defaults legacy memory64 code to table64; Node is
        # the independent oracle for our deliberately retained table32 ABI.
        for reference in (False,):
            result,image=self.link('wasm-ld',[data,legacy,self.c('h','int h(int x){return x+40;}')],['-mwasm64','--no-entry','--export=oldrun'],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode());self.runtime(image,'oldrun')
        # A dead legacy caller must not reject the modern ABI.
        result,image=self.link('wasm-ld',[data,code,legacy],['-mwasm64','--no-entry','--export=run'])
        self.assertEqual(result.returncode,0,result.stderr.decode());self.runtime(image)
        result,_=self.link('wasm-ld',[data,code,legacy],['-mwasm64','--no-entry','--export=run','--export=oldrun'])
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b'table width mismatch',result.stderr)

if __name__=='__main__':unittest.main()
