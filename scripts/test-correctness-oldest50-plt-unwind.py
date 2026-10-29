#!/usr/bin/env python3
"""F523: GNU PLT unwind records, independently decoded and used by libunwind."""
import ctypes
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

REFERENCE_ONLY='--reference-only' in sys.argv
if REFERENCE_ONLY:sys.argv.remove('--reference-only')
Audit.binary=Path(sys.argv.pop(1)).resolve()

def leb(data,at,signed=False):
    value=shift=0
    while True:
        byte=data[at];at+=1;value|=(byte&127)<<shift;shift+=7
        if byte<128:break
    if signed and byte&64:value-=1<<shift
    return value,at

def frames(image):
    section=image.sections.get('.eh_frame');start=None
    header=image.sections.get('.eh_frame_hdr')
    if header:
        h=image.section_bytes(header);width=8 if h[1]&15==12 else 4
        start=header[3]+4+int.from_bytes(h[4:4+width],'little',signed=True)
        section=next((row for row in image.headers if row[1]==1 and row[3]<=start<row[3]+row[5]),section)
    if section is None:return []
    data=image.section_bytes(section);base=section[3];at=0 if start is None else start-base
    cies={};result=[]
    while at+4<=len(data):
        length=struct.unpack_from('<I',data,at)[0]
        if length==0:
            if not any(data[at+4:]):break
            at+=4;continue
        end=at+length+4;assert end<=len(data)
        pointer=struct.unpack_from('<I',data,at+4)[0]
        if pointer==0:
            pos=at+9;zero=data.index(0,pos);augmentation=data[pos:zero];pos=zero+1
            code,pos=leb(data,pos);scale,pos=leb(data,pos,True)
            ra,pos=leb(data,pos);encoding=0
            if augmentation.startswith(b'z'):
                size,pos=leb(data,pos);augend=pos+size
                for token in augmentation[1:]:
                    if token==ord('R'):encoding=data[pos];pos+=1
                    elif token==ord('L'):pos+=1
                    elif token==ord('P'):
                        kind=data[pos];pos+=1;pos+=8 if kind&15==0 and image.wide else 4
                    elif token==ord('S'):pass
                    else:raise AssertionError(augmentation)
                pos=augend
            cies[at]=(code,scale,ra,encoding,augmentation,data[pos:end])
        else:
            cie=cies[at+4-pointer];encoding=cie[3];width=8 if encoding&15==12 else 4
            pc=base+at+8+int.from_bytes(data[at+8:at+8+width],'little',signed=True)
            extent=int.from_bytes(data[at+8+width:at+8+2*width],'little')
            pos=at+8+2*width
            if cie[4].startswith(b'z'):size,pos=leb(data,pos);pos+=size
            result.append((pc,extent,data[pos:end],cie,base+at))
        at=end
    return result

def expression(program,sp,ip,spreg,ipreg):
    stack=[];at=0
    while at<len(program):
        op=program[at];at+=1
        if 0x70<=op<=0x8f:
            value,at=leb(program,at,True);stack.append((sp if op-0x70==spreg else ip if op-0x70==ipreg else None)+value)
        elif 0x30<=op<=0x4f:stack.append(op-0x30)
        else:
            right,left=stack.pop(),stack.pop()
            stack.append({0x1a:lambda:left&right,0x2a:lambda:int(left>=right),0x24:lambda:left<<right,0x22:lambda:left+right}[op]())
    assert len(stack)==1
    return stack[0]

def cfa(frame,pc,bits):
    start,_,program,cie,_=frame;code,_,_,_,_,initial=cie
    word=bits//8;spreg,ipreg=(7,16)if bits==64 else(4,8)
    sp=0x700000;offset=word;expr=None
    for instructions in [initial,program]:
        at=0;location=start
        while at<len(instructions):
            op=instructions[at];at+=1
            if 0x40<=op<=0x7f:
                location+=(op&63)*code
                if location>pc:break
            elif 0x80<=op<=0xbf:_,at=leb(instructions,at)
            elif op==0:pass
            elif op==0x0c:
                register,at=leb(instructions,at);offset,at=leb(instructions,at);assert register==spreg;expr=None
            elif op==0x0e:offset,at=leb(instructions,at);expr=None
            elif op==0x0f:
                size,at=leb(instructions,at);expr=instructions[at:at+size];at+=size
            else:raise AssertionError(f'unsupported PLT CFI opcode {op:#x}')
    return (expression(expr,sp,pc,spreg,ipreg)if expr is not None else sp+offset)-sp

def actual_stack_words(image,name,row,delta):
    code=image.section_bytes(row)
    if name in('.plt.got','.plt.sec'):return 1
    if code.startswith(b'\xf3\x0f\x1e\xfa\x41\x53'):
        return (1 if delta<6 else 2 if delta<12 else 3)if delta<32 else 1
    if delta<16:return 2 if delta<6 else 3
    within=(delta-16)%16;entry=code[16+(delta-16)//16*16:]
    push=4 if entry.startswith(b'\xf3\x0f\x1e\xfa')else 6
    assert entry[push]==0x68,entry
    return 1+int(within>=push+5)

class PltUnwind(Audit):
    def good(self,flavor,objects,flags=(),reference=False,output='out'):
        result,path=self.link(flavor,objects,flags,reference=reference,output=output)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'));return path
    def references(self):return [True]if REFERENCE_ONLY else[True,False]
    def replay(self,flavor,objects,flags):
        if REFERENCE_ONLY:return
        self.compare(flavor,objects,flags);_,route=self.compare(flavor,objects,flags);self.assertIn('null-link:',route)
    def inputs(self,bits,cfi=True,signal=False,got=False):
        target='x86_64-linux-gnu'if bits==64 else'i386-linux-gnu'
        provider=self.obj('provider'+str(bits),'.text\n.globl imported,addressed\n.type imported,@function\nimported: mov $37,%eax\nret\n.type addressed,@function\naddressed: ret\n',target)
        library=self.good('bald',[provider],(['-m','elf_i386']if bits==32 else[])+['-shared','-soname','libprovider.so'],True,output='libprovider.so')
        source='.text\n.globl _start\n_start:\n'+('.cfi_startproc\n'if cfi else'')+('.cfi_signal_frame\n'if signal else'')
        if got:source+=('mov addressed@GOTPCREL(%rip),%rax\n'if bits==64 else'mov addressed@GOT(%ebx),%eax\n')+'call addressed@PLT\n'
        source+='call imported@PLT\n'+('mov %eax,%edi\nmov $60,%eax\nsyscall\n'if bits==64 else'mov %eax,%ebx\nmov $1,%eax\nint $0x80\n')+('.cfi_endproc\n'if cfi else'')+'.section .note.GNU-stack,"",@progbits\n'
        user=self.obj('user'+str(bits)+str(cfi)+str(signal)+str(got),source,target)
        flags=(['-m','elf_i386']if bits==32 else[])+['--eh-frame-hdr','-dynamic-linker','/lib64/ld-linux-x86-64.so.2'if bits==64 else'/lib/ld-linux.so.2','-rpath',self.root]
        return user,library,flags
    def plt_frames(self,image):
        regions=frames(image)
        return [(name,row,[f for f in regions if f[0]<=row[3] and row[3]+row[5]<=f[0]+f[1]])for name,row in image.sections.items()if name in('.plt','.plt.got','.plt.sec')and row[5]]
    def test_classic_flags_live_frames_and_cie_reuse(self):
        for bits in [32,64]:
            for live in [False,True]:
                user,library,base=self.inputs(bits,live)
                for extra,enabled in [([],True),(['-z','now'],True),(['--no-ld-generated-unwind-info'],False),(['--no-ld-generated-unwind-info','--ld-generated-unwind-info'],True),(['--ld-generated-unwind-info','--no-ld-generated-unwind-info'],False)]:
                    for reference in self.references():
                        path=self.good('bald',[user,library],base+extra,reference,output='ref'if reference else'out');image=Elf(path)
                        regions=self.plt_frames(image);self.assertTrue(regions)
                        self.assertEqual(bool(regions[0][2]),live and enabled)
                        if live and enabled:
                            cies={f[3]for f in frames(image)};word=bits//8;ra=16 if bits==64 else 8
                            initial=bytes([0x0c,7 if bits==64 else 4,word,0x80+ra,1,0,0])
                            self.assertEqual({cie[:3]+cie[4:]for cie in cies},{(1,-word,ra,b'zR',initial)})
                            # GNU reuses one pcrel32 CIE. Bald's x86-64 PLT CIE
                            # uses pcrel64 for the separately tested far layout;
                            # code/data alignment, RA and initial CFA stay identical.
                            encodings={cie[3]for cie in cies}
                            self.assertIn(0x1b,encodings)
                            self.assertTrue(encodings <= ({0x1b,0x1c}if bits==64 and not reference else{0x1b}))
                            fde=regions[0][2][0];plt=regions[0][1][3];word=bits//8
                            self.assertEqual((fde[0],fde[1]),(plt,regions[0][1][5]))
                            for offset,depth in [(0,2),(5,2),(6,3),(15,3),(16,1),(21,1),(22,1),(26,1),(27,2),(31,2)]:self.assertEqual(cfa(fde,plt+offset,bits),depth*word)
                        self.assertEqual(self.tool([path]).returncode,37)
                    if live:self.replay('bald',[user,library],base+extra)
            # GNU retains eligibility after every function FDE was collected.
            # A raw input larger than8bytes qualifies too; a short terminator doesn't.
            user,library,base=self.inputs(bits,False)
            cie=[20,0,0,0,0,0,0,0,1,122,82,0,1,120 if bits==64 else 124,16 if bits==64 else 8,1,27,12,7 if bits==64 else 4,bits//8,144 if bits==64 else 136,1,0,0]
            target='x86_64-linux-gnu'if bits==64 else'i386-linux-gnu'
            for source,extra,expected in [('.section .eh_frame,"a",@progbits\n.byte '+','.join(map(str,cie))+'\n',[],True),
                    ('.section .text.dead,"ax",@progbits\ndead: .cfi_startproc\nret\n.cfi_endproc\n',['--gc-sections','-e','_start'],True),
                    ('.section .text.dead,"ax",@progbits\ndead: .cfi_startproc\nret\n.cfi_endproc\n',['--gc-sections','-e','_start','--no-eh-frame-hdr'],True),
                    ('.section .text.dead,"ax",@progbits\ndead: .cfi_startproc\nret\n.cfi_endproc\n',['--gc-sections','-e','_start','--no-ld-generated-unwind-info'],False),
                    ('.section .eh_frame,"a",@progbits\n.long 0,0,0\n',[],True),
                    ('.section .eh_frame,"a",@progbits\n.long 0\n',[],False)]:
                auxiliary=self.obj('auxiliary'+str(bits),source+'.section .note.GNU-stack,"",@progbits\n',target)
                for reference in self.references():
                    path=self.good('bald',[user,auxiliary,library],base+extra,reference)
                    image=Elf(path);regions=self.plt_frames(image);self.assertEqual(bool(regions[0][2]),expected,(bits,extra,source))
                    self.assertEqual(self.tool([path]).returncode,37)
                    if expected:
                        self.assertEqual(len(frames(image)),1)  # Collected function FDEs stay absent.
                        fde=regions[0][2][0];plt=regions[0][1][3]
                        self.assertEqual((fde[0],fde[1]),(plt,regions[0][1][5]))
                        for offset,depth in [(0,2),(6,3),(16,1)]:self.assertEqual(cfa(fde,plt+offset,bits),depth*(bits//8))
                    if '--no-eh-frame-hdr'in extra:self.assertNotIn('.eh_frame_hdr',image.sections)
                self.replay('bald',[user,auxiliary,library],base+extra)
            user,library,base=self.inputs(bits)
            for reference in self.references():
                image=Elf(self.good('bald',[user,library],base+['--no-eh-frame-hdr'],reference));self.assertNotIn('.eh_frame_hdr',image.sections);self.assertTrue(self.plt_frames(image)[0][2])
            self.replay('bald',[user,library],base+['--no-eh-frame-hdr'])
            # A nonstandard input CIE requires its own additional standard CIE.
            user,library,base=self.inputs(bits,True,True)
            for reference in self.references():self.assertTrue(self.plt_frames(Elf(self.good('bald',[user,library],base,reference)))[0][2])
            # LLD and relocatable output do not synthesize these GNU records.
            for reference in self.references():self.assertFalse(self.plt_frames(Elf(self.good('ld.lld',[user,library],base,reference)))[0][2])
            for reference in self.references():self.assertEqual(len(frames(Elf(self.good('bald',[user],(['-m','elf_i386']if bits==32 else[])+['-r'],reference)))),1)
    def test_ibt_actual_backend_cfa_and_retpoline_exclusion(self):
        for bits in [32,64]:
            user,library,base=self.inputs(bits)
            for now in [[],['-z','now']]:
                reference=Elf(self.good('bald',[user,library],base+['-z','ibtplt']+now,True,output='ref'))
                self.assertTrue(all(covered for _,_,covered in self.plt_frames(reference)))
                if REFERENCE_ONLY:continue
                image=Elf(self.good('bald',[user,library],base+['-z','ibtplt']+now));name,row,covered=self.plt_frames(image)[0];self.assertTrue(covered);fde=covered[0];pc=row[3]
                expected=[(0,1),(5,1),(6,2),(11,2),(12,3),(31,3),(32,1),(47,1)]if bits==64 else[(0,2),(5,2),(6,3),(15,3),(16,1),(25,1),(26,1),(34,1),(35,2),(39,2),(47,2)]
                for offset,depth in expected:self.assertEqual(cfa(fde,pc+offset,bits),depth*(bits//8),(bits,offset))
                self.assertEqual(self.tool([self.root/'out']).returncode,37);self.replay('bald',[user,library],base+['-z','ibtplt']+now)
                image=Elf(self.good('bald',[user,library],base+['-z','retpolineplt']+now));self.assertFalse(self.plt_frames(image)[0][2]);self.replay('bald',[user,library],base+['-z','retpolineplt']+now)
    def test_prefix_alias_edits_and_gnu_separate_plt_region_controls(self):
        user,library,base=self.inputs(64,True,False,True)
        for reference in self.references():
            image=Elf(self.good('bald',[user,library],base+['-z','ibtplt'],reference,output='ref'if reference else'out'))
            self.assertTrue(all(covered for _,_,covered in self.plt_frames(image)))
        user,library,base=self.inputs(64)
        script=self.root/'prefix.ld'
        for prefix in [8,16,8]:
            script.write_text(f'SECTIONS {{ .text 0x400000 + SIZEOF_HEADERS : {{ *(.text) }} .plt ALIGN(16) : {{ *(.plt) }} .eh_frame ALIGN(8) : {{ . += {prefix}; *(.eh_frame) }} . = ALIGN(4096); .data : {{ *(.data) }} .got : {{ *(.got) *(.got.plt) }} .dynamic : {{ *(.dynamic) }} }}')
            flags=base+['-T',script]
            for reference in self.references():
                image=Elf(self.good('bald',[user,library],flags,reference,output='ref'if reference else'out'));self.assertNotEqual(image.sections['.eh_frame'][1],8);self.assertTrue(self.plt_frames(image)[0][2])
            self.replay('bald',[user,library],flags)
        for code_prefix in [0,16]:
            script.write_text(f'SECTIONS {{ .text 0x400000 + SIZEOF_HEADERS : {{ *(.text) }} .code ALIGN(16) : {{ . += {code_prefix}; plt_begin = .; *(.plt) plt_end = .; }} .eh_frame ALIGN(8) : {{ . += 16; *(.eh_frame) }} . = ALIGN(4096); .data : {{ *(.data) }} .got : {{ *(.got) *(.got.plt) }} .dynamic : {{ *(.dynamic) }} }}')
            flags=base+['-T',script]
            for reference in self.references():
                image=Elf(self.good('bald',[user,library],flags,reference,output='ref'if reference else'out'))
                start=image.symbols()['plt_begin'][0];end=image.symbols()['plt_end'][0]
                covered=[f for f in frames(image)if f[0]<=start and end<=f[0]+f[1]]
                if reference and code_prefix:
                    # GNU2.42's synthetic FDE incorrectly uses the host section
                    # start, ignoring the prefixed PLT's actual input offset.
                    self.assertFalse(covered)
                    self.assertTrue(any(pc==image.sections['.code'][3]and size==end-start for pc,size,*_ in frames(image)))
                else:self.assertTrue(covered)
            self.replay('bald',[user,library],flags)
    def test_system_libunwind_steps_from_synthetic_plt_states(self):
        if not Path('/usr/lib/x86_64-linux-gnu/libunwind-x86_64.so.8').exists():self.skipTest('system x86-64 libunwind is required')
        source=self.root/'runtime.c';source.write_text(r'''
#define _GNU_SOURCE
#include <stdint.h>
#include <ucontext.h>
extern int _Ux86_64_init_local2(void *,ucontext_t *,int);
extern int _Ux86_64_step(void *);
extern int _Ux86_64_get_reg(void *,int,uint64_t *);
__attribute__((noinline)) static void marker(void) { __asm__ volatile(""); }
int check(uint64_t pc,int words) {
  ucontext_t context; uint64_t cursor[512] __attribute__((aligned(16)));
  volatile uint64_t stack[32]={0}; uint64_t ip=0;
  if(getcontext(&context)) return 1;
  stack[words-1]=(uintptr_t)marker;
  context.uc_mcontext.gregs[REG_RIP]=pc;
  context.uc_mcontext.gregs[REG_RSP]=(uintptr_t)stack;
  if(_Ux86_64_init_local2(cursor,&context,1)<0) return 2;
  if(_Ux86_64_step(cursor)<=0) return 3;
  if(_Ux86_64_get_reg(cursor,16,&ip)<0) return 4;
  return ip!=(uintptr_t)marker ? 5 : 0;
}
''')
        obj=self.root/'runtime.o';self.checked(['gcc','-fPIC','-fomit-frame-pointer','-fasynchronous-unwind-tables','-c',source,'-o',obj])
        libraries=[Path('/usr/lib/x86_64-linux-gnu')/name for name in ['libunwind-x86_64.so.8','libunwind.so.8']]
        for ibt in [False,True]:
            flags=['-shared','--eh-frame-hdr']+(['-z','ibtplt']if ibt else[])
            for reference in self.references():
                path=self.good('bald',[obj,*libraries],flags,reference,output=f'probe-{ibt}-{reference}.so');image=Elf(path)
                loaded=ctypes.CDLL(str(path));check=loaded.check;check.argtypes=[ctypes.c_uint64,ctypes.c_int];check.restype=ctypes.c_int
                bias=ctypes.cast(check,ctypes.c_void_p).value-image.symbols()['check'][0]
                for name,row,covered in self.plt_frames(image):
                    self.assertTrue(covered)
                    probes=[0,5,6,11,12,min(15,row[5]-1),min(16,row[5]-1),min(27,row[5]-1),min(32,row[5]-1),row[5]-1]
                    for delta in probes:
                        frame=next(f for f in covered if f[0]<=row[3]+delta<f[0]+f[1]);words=actual_stack_words(image,name,row,delta)
                        self.assertEqual(cfa(frame,row[3]+delta,64),words*8)
                        self.assertEqual(check(bias+row[3]+delta,words),0,(reference,ibt,name,delta,words))
            self.replay('bald',[obj,*libraries],flags)

if __name__=='__main__':unittest.main()
