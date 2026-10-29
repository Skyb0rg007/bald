#!/usr/bin/env python3
"""GNU linker-generated x86 PLT CFI: independent decoding and native unwind."""
from pathlib import Path
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

def leb(data,at,signed=False):
    result=shift=0
    while True:
        byte=data[at];at+=1;result|=(byte&127)<<shift;shift+=7
        if byte<128:break
    if signed and byte&64:result-=1<<shift
    return result,at

def pointer(data,at,encoding,address,word):
    kind=encoding&15; width={0:word,3:4,4:8,11:4,12:8}[kind]
    value=int.from_bytes(data[at:at+width],'little',signed=kind in [11,12])
    if encoding&0x70==0x10:value+=address+at
    return value,at+width

def frames(image):
    if '.eh_frame' not in image['sections']:return []
    header,data=image['sections']['.eh_frame']; base=header[3];word=image['bits']//8; cies={};out=[];at=0
    while at<len(data):
        length=int.from_bytes(data[at:at+4],'little')
        if length==0:break
        end=at+length+4; identity=int.from_bytes(data[at+4:at+8],'little');p=at+8
        if identity==0:
            version=data[p];p+=1;z=data.index(0,p);augmentation=data[p:z].decode();p=z+1
            align,p=leb(data,p);factor,p=leb(data,p,True);ra,p=leb(data,p)
            encoding=0
            if augmentation.startswith('z'):
                size,p=leb(data,p);finish=p+size
                for char in augmentation[1:]:
                    if char=='R':encoding=data[p];p+=1
                    elif char=='L':p+=1
                    elif char=='P':p_encoding=data[p];p+=1;_,p=pointer(data,p,p_encoding,base,word)
                p=finish
            cies[at]=(encoding,data[p:end],align,factor,ra,augmentation)
        else:
            cie=cies[at+4-identity];encoding=cie[0];start,p=pointer(data,p,encoding,base,word)
            extent,p=pointer(data,p,encoding&15,0,word)
            if cie[5].startswith('z'):size,p=leb(data,p);p+=size
            out.append(dict(start=start,end=start+extent,cie=cie,program=data[p:end],address=base+at))
        at=end
    return out

def cfa(frame,pc,word):
    registers={4 if word==4 else 7:0,8 if word==4 else 16:pc}
    def expression(data):
        stack=[];at=0
        while at<len(data):
            op=data[at];at+=1
            if 0x30<=op<=0x4f:stack.append(op-0x30)
            elif 0x70<=op<=0x8f:value,at=leb(data,at,True);stack.append(registers[op-0x70]+value)
            else:
                b=stack.pop();a=stack.pop();stack.append({0x22:lambda:a+b,0x1a:lambda:a&b,0x2a:lambda:int(a>=b),0x24:lambda:a<<b}[op]())
        assert len(stack)==1
        return stack[0]
    rule=None;location=frame['start']
    for program in [frame['cie'][1],frame['program']]:
        at=0
        while at<len(program):
            op=program[at];at+=1
            if op&0xc0==0x40:
                location+=(op&63)*frame['cie'][2]
                if location>pc:break
            elif op&0xc0==0x80:_,at=leb(program,at)
            elif op==0:pass
            elif op==0x0c:register,at=leb(program,at);offset,at=leb(program,at);rule=('offset',register,offset)
            elif op==0x0e:offset,at=leb(program,at);rule=('offset',rule[1] if rule and rule[0]=='offset' else (4 if word==4 else 7),offset)
            elif op==0x0f:size,at=leb(program,at);rule=('expression',program[at:at+size]);at+=size
            else:raise AssertionError(('unexpected CFI',hex(op),program.hex()))
    return registers[rule[1]]+rule[2] if rule[0]=='offset' else expression(rule[1])

class Plt(Audit):
    def setup_objects(self,bits=64,marker='',cfi=True):
        triple='x86_64-linux-gnu' if bits==64 else 'i386-linux-gnu'
        library=self.obj('library','.text\n.globl foreign\n.type foreign,@function\nforeign: mov $42,%eax\nret\n',target=triple)
        machine=['-m','elf_i386'] if bits==32 else []
        result,lib=self.link('bald',[library],[*machine,'-shared','-soname','libforeign.so'],reference=True,output='libforeign.so')
        self.assertEqual(result.returncode,0,result.stderr.decode())
        start='call foreign@PLT\ncmp $42,%eax\nsetne %bl\nmovzbl %bl,%ebx\nmov $1,%eax\nint $0x80' if bits==32 else 'call foreign@PLT\ncmp $42,%eax\nsetne %dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall'
        obj=self.obj('main','.text\n.globl _start\n_start: '+('.cfi_startproc\n' if cfi else '')+start+'\n'+('.cfi_endproc\n' if cfi else '')+marker,target=triple)
        loader='/lib/ld-linux.so.2' if bits==32 else '/lib64/ld-linux-x86-64.so.2'
        return obj,lib,[*machine,'--dynamic-linker',loader,'-rpath',self.root]

    def test_generated_frames_header_toggle_and_precise_cfa(self):
        for bits in [32,64]:
            obj,lib,base=self.setup_objects(bits)
            for flags in [[],['--ld-generated-unwind-info'],['--no-ld-generated-unwind-info','--ld-generated-unwind-info'],['-z','ibtplt'],['--gc-sections']]:
                for reference in [False,True]:
                    result,out=self.link('bald',[obj,lib],[*base,'--eh-frame-hdr',*flags],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode());image=elf(out);decoded=frames(image)
                    self.assertEqual(self.tool([out]).returncode,0)
                    self.assertIn('.eh_frame_hdr',image['sections'],(bits,flags,reference))
                    hdr=image['sections']['.eh_frame_hdr'][1]
                    self.assertEqual(int.from_bytes(hdr[8:12],'little'),len(decoded))
                    for name,(header,payload) in image['sections'].items():
                        if name not in ['.plt','.plt.got','.plt.sec']:continue
                        address=header[3]; frame=next((fde for fde in decoded if fde['start']<=address and fde['end']>=address+len(payload)),None)
                        self.assertIsNotNone(frame,(bits,flags,reference,name))
                        word=bits//8
                        if name!='.plt':self.assertEqual(cfa(frame,address,word),word);continue
                        if payload.startswith(bytes.fromhex('f30f1efa')):
                            expected=[(0,8),(4,8),(6,16),(12,24),(32,8),(47,8)]
                        elif bits==32 and '-z' in flags:
                            expected=[(0,8),(6,12),(16,4),(30,4),(35,8),(39,8)] if not reference else [(0,8),(6,12),(16,4),(20,4),(25,8)]
                        elif '-z' in flags and reference:
                            expected=[(0,2*word),(6,3*word),(16,word),(20,word),(25,2*word)]
                        else:expected=[(0,2*word),(6,3*word),(16,word),(22,word),(27,2*word)]
                        for offset,value in expected:self.assertEqual(cfa(frame,address+offset,word),value,(bits,flags,reference,offset))
            for flags in [['--no-ld-generated-unwind-info'],['--ld-generated-unwind-info','--no-ld-generated-unwind-info']]:
                for reference in [False,True]:
                    result,out=self.link('bald',[obj,lib],[*base,'--eh-frame-hdr',*flags],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual(len(frames(elf(out))),1)
            for reference in [False,True]:
                result,out=self.link('bald',[obj,lib],[*base,'--no-eh-frame-hdr'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual(len(frames(elf(out))),2);self.assertNotIn('.eh_frame_hdr',elf(out)['sections'])
            for lld_flags in [[],['-z','retpolineplt']]:
                for reference in [False,True]:
                    result,out=self.link('ld.lld',[obj,lib],[*base,'--eh-frame-hdr',*lld_flags],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual(len(frames(elf(out))),1)
                    self.assertEqual(self.tool([out]).returncode,0)

    def test_header_marker_and_no_input_cfi_gate(self):
        for cfi in [False,True]:
            for weak in [False,True]:
                marker=('.weak __GNU_EH_FRAME_HDR\n' if weak else '')+'.section .marker,"a",@progbits\n.quad __GNU_EH_FRAME_HDR\n'
                obj,lib,base=self.setup_objects(marker=marker,cfi=cfi)
                for flags in [[],['--no-ld-generated-unwind-info'],['--no-eh-frame-hdr']]:
                    available=cfi and '--no-eh-frame-hdr' not in flags
                    for reference in [False,True]:
                        result,out=self.link('bald',[obj,lib],[*base,'--eh-frame-hdr',*flags],reference=reference)
                        self.assertEqual(result.returncode==0,available or weak,(cfi,weak,flags,reference,result.stderr.decode()))
                        if result.returncode==0:
                            image=elf(out)
                            value=struct.unpack('<Q',image['sections']['.marker'][1])[0]
                            self.assertEqual(value,image['sections']['.eh_frame_hdr'][0][3] if available else 0)
                            if not cfi:self.assertEqual(frames(image),[])
        # A DSO by itself does not imply a PLT or a header.
        obj=self.obj('only-data','.text\n.globl _start\n_start:ret\n.section .marker,"a",@progbits\n.quad __GNU_EH_FRAME_HDR\n')
        for reference in [False,True]:
            result,_=self.link('bald',[obj,lib],[*base,'--eh-frame-hdr'],reference=reference)
            self.assertNotEqual(result.returncode,0)

    def test_empty_terminator_cie_only_and_collected_input_gates(self):
        for bits in [32,64]:
            obj,lib,base=self.setup_objects(bits,cfi=False)
            triple='i386-linux-gnu' if bits==32 else 'x86_64-linux-gnu'
            word=bits//8;ra=8 if bits==32 else 16;sp=4 if bits==32 else 7
            cie='.section .eh_frame,"a",@progbits\n.long 20,0\n.byte 1\n.asciz "zR"\n.uleb128 1\n.sleb128 -'+str(word)+'\n.byte '+str(ra)+'\n.uleb128 1\n.byte 0x1b,0xc,'+str(sp)+','+str(word)+','+str(0x80+ra)+',1,0,0\n.long 0\n'
            fixtures=[('terminator','.section .eh_frame,"a",@progbits\n.long 0\n',False),('cie-only',cie,True),('collected','.section .text.dead,"ax",@progbits\ndead: .cfi_startproc\nret\n.cfi_endproc\n',True),('empty','.section .eh_frame,"a",@progbits\n',False),('collected-unsorted','.section .text.dead,"ax",@progbits\ndead: .cfi_startproc\nret\n.cfi_endproc\ndead2: .cfi_startproc\nret\n.cfi_endproc\n',True)]
            for name,source,available in fixtures:
                extra=self.obj(name,source,target=triple)
                if name=='collected-unsorted':
                    table,relocations=next(value for key,value in elf(extra)['sections'].items() if key in ['.rel.eh_frame','.rela.eh_frame'])
                    width=table[9];self.assertGreaterEqual(len(relocations)//width,2)
                    data=bytearray(extra.read_bytes())
                    data[table[4]:table[4]+table[5]]=b''.join(reversed([relocations[at:at+width] for at in range(0,len(relocations),width)]))
                    extra.write_bytes(data)
                for header in [False,True]:
                    for reference in [False,True]:
                        result,out=self.link('bald',[obj,extra,lib],[*base,*(['--eh-frame-hdr'] if header else []),'--gc-sections'],reference=reference)
                        self.assertEqual(result.returncode,0,result.stderr.decode());image=elf(out)
                        self.assertEqual(self.tool([out]).returncode,0)
                        plt=image['sections']['.plt'][0][3]
                        self.assertEqual(any(frame['start']==plt for frame in frames(image)),available,(bits,name,header,reference))
            # Header marker reservation follows a real input CIE, with or without PLT.
            exit_='mov $1,%eax;xor %ebx,%ebx;int $0x80' if bits==32 else 'mov $60,%eax;xor %edi,%edi;syscall'
            noplt=self.obj('no-plt','.text\n.globl _start\n_start: '+exit_+'\n',target=triple)
            directive='.long' if bits==32 else '.quad'
            for name,source,available in fixtures[:2]:
                extra=self.obj('boundary-'+name,source,target=triple)
                for with_plt in [False,True]:
                    for weak in [False,True]:
                        marker=self.obj('marker',('.weak __GNU_EH_FRAME_HDR\n' if weak else '')+'.section .data,"aw",@progbits\n'+directive+' __GNU_EH_FRAME_HDR\n',target=triple)
                        for disabled in [False,True]:
                            flags=['--no-ld-generated-unwind-info'] if disabled else []
                            for reference in [False,True]:
                                result,out=self.link('bald',[obj if with_plt else noplt,extra,marker,lib],[*base,'--eh-frame-hdr',*flags],reference=reference)
                                self.assertEqual(result.returncode==0,available or weak,(bits,name,with_plt,weak,disabled,reference,result.stderr.decode()))
                                if result.returncode==0:
                                    image=elf(out);value=int.from_bytes(image['sections']['.data'][1][:word],'little')
                                    self.assertEqual(value,image['sections']['.eh_frame_hdr'][0][3] if available else 0)
                                    self.assertEqual(self.tool([out]).returncode,0)

    def test_multiple_entries_and_scripted_plt_bias(self):
        for bits in [32,64]:
            _,_,base=self.setup_objects(bits)
            triple='i386-linux-gnu' if bits==32 else 'x86_64-linux-gnu'
            library=self.obj('many-library','.text\n.globl foreign,other\n.type foreign,@function\n.type other,@function\nforeign: mov $42,%eax\nret\nother: ret\n',target=triple)
            machine=['-m','elf_i386'] if bits==32 else []
            result,lib=self.link('bald',[library],[*machine,'-shared','-soname','libforeign.so'],reference=True,output='libforeign.so')
            self.assertEqual(result.returncode,0,result.stderr.decode())
            exit_='mov $1,%eax;xor %ebx,%ebx;int $0x80' if bits==32 else 'mov $60,%eax;xor %edi,%edi;syscall'
            caller=self.obj('many','.text\n.globl _start\n_start: .cfi_startproc\ncall foreign@PLT\ncall other@PLT\n'+exit_+'\n.cfi_endproc\n',target=triple)
            for ibt in [False,True]:
                for shifted in [False,True]:
                    flags=['-z','ibtplt'] if ibt else []
                    if shifted:flags+=['--section-start=.plt=0x601010']
                    result,out=self.link('bald',[caller,lib],[*base,'--eh-frame-hdr',*flags])
                    self.assertEqual(result.returncode,0,result.stderr.decode());image=elf(out)
                    self.assertEqual(self.tool([out]).returncode,0)
                    header,payload=image['sections']['.plt'];address=header[3];frame=next(fde for fde in frames(image) if fde['start']==address)
                    if shifted:self.assertEqual(address,0x601010)
                    start=32 if ibt and bits==64 else 16
                    stride=32 if ibt and bits==32 else 16
                    offsets=[0,6,11,15,19,23,31] if stride==32 else [0,6,11,15]
                    for entry in range(2):
                        for offset in offsets:
                            pushed=not (ibt and bits==64) and offset >= (19 if ibt else 11)
                            self.assertEqual(cfa(frame,address+start+stride*entry+offset,bits//8),(bits//8)*(1+pushed),(bits,ibt,shifted,entry,offset))

    def test_generated_fde_requests_a_wide_header_when_plt_is_far(self):
        _,lib,base=self.setup_objects()
        obj=self.obj('far','.text\n.globl _start\n_start: .cfi_startproc\nmovabs $foreign,%rax\ncall *%rax\ncmp $42,%eax\nsetne %dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall\n.cfi_endproc\n')
        script=self.root/'far.ld';script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .eh_frame : { *(.eh_frame) } .eh_frame_hdr : { *(.eh_frame_hdr) } .plt 0x90000000 : { *(.plt) } .got.plt : { *(.got.plt) } }')
        for reference in [False,True]:
            result,out=self.link('bald',[obj,lib],[*base,'--eh-frame-hdr','-T',script],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            self.assertEqual(self.tool([out]).returncode,0)
            if not reference:
                image=elf(out);header,data=image['sections']['.eh_frame_hdr']
                self.assertEqual((data[1],data[3]),(0x1c,0x3c))
                count=int.from_bytes(data[12:16],'little');self.assertEqual(count,2)
                rows=[tuple(header[3]+x for x in struct.unpack_from('<qq',data,16+i*16)) for i in range(count)]
                decoded=frames(image)
                self.assertEqual(set(rows),set((frame['start'],frame['address']) for frame in decoded))
                self.assertIn(0x90000000,[pc for pc,_ in rows])

    def test_retained_toggle_matches_fresh_and_invalidates_null_reuse(self):
        obj,lib,base=self.setup_objects()
        for phase,enabled in enumerate([True,False,True]):
            toggle='--ld-generated-unwind-info' if enabled else '--no-ld-generated-unwind-info'
            flags=[*base,'--eh-frame-hdr',toggle]
            expected=2 if enabled else 1
            for repeat in range(2):
                result,out=self.link('bald',[obj,lib],flags,warm=True,output='retained')
                self.assertEqual(result.returncode,0,result.stderr.decode())
                image=elf(out);self.assertEqual(len(frames(image)),expected)
                header=image['sections']['.eh_frame_hdr'][1]
                self.assertEqual(int.from_bytes(header[8:12],'little'),expected)
                self.assertEqual(self.tool([out]).returncode,0)
                cache=self.root/'cache'
                self.assertTrue(cache.is_file() and cache.stat().st_size>0)
                trace=result.stderr.decode()
                if repeat:self.assertIn('null-link:',trace)
                elif phase:
                    self.assertNotIn('null-link:',trace)
                    self.assertIn('command line changed',trace)
                product=out.read_bytes()
                # Every fresh output has a new path and disabled persistent cache.
                result,fresh=self.link('bald',[obj,lib],[*flags,'--incremental','--stats'],output='fresh-'+str(phase)+'-'+str(repeat))
                self.assertEqual(result.returncode,0,result.stderr.decode())
                self.assertNotIn('null-link:',result.stderr.decode())
                self.assertEqual(product,fresh.read_bytes())
                self.assertEqual(self.tool([fresh]).returncode,0)

    def test_signal_backtrace_through_lazy_plt_instruction_states(self):
        _,lib,_=self.setup_objects()
        source=self.root/'unwind.c'
        source.write_text(r'''#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unwind.h>
extern int foreign(void);
extern char unwind_test_call_start[], unwind_test_call_end[];
struct bases {void *text, *data, *function;};
extern void *_Unwind_Find_FDE(void *, struct bases *);
static volatile int active, seen;
static volatile unsigned char *trap;
static unsigned char original;
static _Unwind_Reason_Code visit(struct _Unwind_Context *context, void *ignored) {
  (void)ignored;
  uintptr_t pc=_Unwind_GetIP(context);
  if(pc >= (uintptr_t)unwind_test_call_start && pc <= (uintptr_t)unwind_test_call_end) seen=1;
  return _URC_NO_REASON;
}
static void handler(int signal, siginfo_t *information, void *opaque) {
  (void)signal; (void)information;
  _Unwind_Backtrace(visit,0);
  if(active){
    ucontext_t *context=opaque;
    *trap=original;
    context->uc_mcontext.gregs[REG_RIP]--;
    active=0;
  }
}
int main(int argc,char **argv) {
  unsigned char *entry;
  __asm__("lea foreign@plt(%%rip),%0":"=r"(entry));
  unsigned char *site=entry;
  int mode=argc>1 ? argv[1][0]-'0' : 0;
  if(mode==1)site+=6;
  if(mode==2)site+=11;
  if(mode>=3){
    int32_t delta; __builtin_memcpy(&delta,entry+12,4);
    site=entry+16+delta+(mode==4?6:0);
  }
  struct bases bases;
  int registered=_Unwind_Find_FDE(site,&bases)!=0;
  struct sigaction action={0}; action.sa_sigaction=handler; action.sa_flags=SA_SIGINFO;
  if(sigaction(SIGTRAP,&action,0))return 8;
  raise(SIGTRAP); /* Resolve all unwinder dependencies before patching PLT0. */
  if(mprotect((void*)((uintptr_t)site&~4095UL),4096,PROT_READ|PROT_WRITE|PROT_EXEC))return 9;
  trap=site; original=*trap; seen=0; active=1; *trap=0xcc;
  __asm__ volatile(".globl unwind_test_call_start\nunwind_test_call_start:":::"memory");
  int result=foreign();
  __asm__ volatile(".globl unwind_test_call_end\nunwind_test_call_end:":::"memory");
  return (result!=42 || active) ? 4 : (!registered || !seen) ? 2 : 0;
}
''')
        for reference in [False,True]:
            linker='ld' if reference else str(self.root/'bald')
            for disabled in [False,True]:
                output=self.root/'unwind'
                flags=['--no-ld-generated-unwind-info'] if disabled else ['--ld-generated-unwind-info']
                arguments=['clang-18','--ld-path='+linker,'-O2','-fomit-frame-pointer','-no-pie',source,lib,'-lgcc_s','-Wl,-rpath,'+str(self.root),*[ '-Wl,'+flag for flag in flags],'-o',output]
                if not reference:arguments.insert(2,'-Wl,--no-fork')
                self.checked(arguments)
                for mode in range(5):
                    self.assertEqual(self.tool([output,str(mode)]).returncode,2 if disabled else 0,(reference,disabled,mode))

if __name__=='__main__':
    Plt.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
