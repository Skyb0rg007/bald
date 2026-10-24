#!/usr/bin/env python3
"""F198: repeated import-prefix spellings retain code/IAT roles across archives."""
import struct
import unittest
from script_support import load_script
f = load_script('test-pe-coff-edges.py', 'import_name_fixtures')

class Names(f.Edges):
    def execute_thunk(self, image, iat, thunk, arch):
        from unicorn import Uc, UC_ARCH_X86, UC_ARCH_ARM64, UC_MODE_32, UC_MODE_64, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_EAX
        from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_W0
        arm = arch == 'aarch64'
        narrow = arch == 'i686'
        uc = Uc(UC_ARCH_ARM64 if arm else UC_ARCH_X86, UC_MODE_ARM if arm else UC_MODE_32 if narrow else UC_MODE_64)
        length = max(start+size for _,start,size,_,_ in image.sections.values())
        uc.mem_map(image.base, (length+4095)&~4095)
        for _,start,size,raw,offset in image.sections.values():
            if raw: uc.mem_write(image.base+start,image.data[offset:offset+min(raw,size)])
        stub, stop, stack = 0x70000000, 0x70001000, 0x71000000
        uc.mem_map(stub,8192)
        uc.mem_write(stub, bytes.fromhex('40058052c0035fd6') if arm else b'\xb8\x2a\0\0\0\xc3')
        uc.mem_write(image.base+iat,stub.to_bytes(image.width,'little'))
        uc.mem_map(stack,8192)
        uc.mem_write(stack+4096,stop.to_bytes(image.width,'little'))
        uc.reg_write(UC_ARM64_REG_SP if arm else UC_X86_REG_ESP if narrow else UC_X86_REG_RSP,stack+4096)
        if arm: uc.reg_write(UC_ARM64_REG_LR,stop)
        uc.hook_add(UC_HOOK_CODE,lambda machine,address,size,data: machine.emu_stop() if address==stop else None)
        uc.emu_start(image.base+thunk,stop,count=50)
        self.assertEqual(uc.reg_read(UC_ARM64_REG_W0 if arm else UC_X86_REG_EAX),42)

    def test_prefix_kind_and_order_matrix(self):
        for arch in f.ARCHES:
            pre = '_' if arch == 'i686' else ''
            width = 4 if pre else 8
            ptr = '.long' if pre else '.quad'
            for depth in range(4):
                name = '__imp_'*depth+pre+'api'
                for kind in [0,1,2]:
                    library = self.imp(name,'sample.dll',arch,kind)
                    for reverse in [False,True]:
                        source = self.entry(arch,'.data\n'+ptr+' __imp_'+name+'\n'+(ptr+' '+name+'\n' if kind==0 else ''))
                        objects = [library,source] if reverse else [source,library]
                        results = []
                        for binary in [f.reference_lld('lld-link'), f.BINARY]:
                            image, dump = self.pdb('names',objects,'/nodefaultlib','/opt:noref',binary=binary)
                            data = image.section(b'.data')
                            pointers = [int.from_bytes(data[i:i+width],'little')-image.base for i in range(0,len(data),width)]
                            iat, size = image.directory(12)
                            self.assertTrue(iat <= pointers[0] < iat+size)
                            self.assertIn('`__imp_'+name+'`',dump)
                            if kind == 0:
                                self.assertNotEqual(pointers[0],pointers[1])
                                self.assertIn('`'+name+'`',dump)
                                self.execute_thunk(image,pointers[0],pointers[1],arch)
                                thunk = image.bytes(pointers[1],12)
                                if arch == 'aarch64': self.assertEqual(thunk[8:12], bytes.fromhex('00021fd6'))
                                else: self.assertEqual(thunk[:2],b'\xff\x25')
                            results.append((len(image.imports()), len(pointers)))
                        self.assertEqual(results[0],results[1])

if __name__ == '__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([Names('test_prefix_kind_and_order_matrix')]))
    raise SystemExit(not result.wasSuccessful())
