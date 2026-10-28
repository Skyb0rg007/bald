#!/usr/bin/env python3
"""Runtime/cold-link controls for round-2 ELF re-placement contracts."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()

class Replace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-replace-round2-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'ld.lld').symlink_to(BINARY)
        self.flags = ['-pie']
        self.cflags = ['-O1', '-fPIE', '-ffunction-sections', '-fdata-sections']

    def run_tool(self, args, ok=True, cold=False):
        result = subprocess.run(list(map(str,args)), cwd=self.root, capture_output=True,
            text=True, timeout=90, env=dict(os.environ,
            BALD_CACHE='0' if cold else str(self.root/'cache'), DEBUGINFOD_URLS=''))
        if ok: self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def compile(self, name, source):
        suffix = '.cc' if name.endswith('.cc') else '.c'
        path = self.root/name
        path.write_text(source)
        self.run_tool(['clang++' if suffix == '.cc' else 'clang', *self.cflags,
                       '-c', name, '-o', path.with_suffix('.o').name])

    def link(self, objects, cold=False, ok=True, cpp=False):
        return self.run_tool(['clang++' if cpp else 'clang', '--ld-path='+str(self.root/'ld.lld'),
            *self.flags, '-Wl,--incremental,--stats,--no-fork,--threads=1', *objects,
            '-o', 'cold' if cold else 'out'], ok=ok, cold=cold)

    def same(self, objects, expected, cpp=False, replaces=None):
        warm = self.link(objects, cpp=cpp)
        if replaces is not None:
            self.assertEqual('replace-link:' in warm.stderr, replaces, warm.stderr)
        self.link(objects, cold=True, cpp=cpp)
        actual = self.run_tool([self.root/'out']).stdout
        self.assertEqual(actual, self.run_tool([self.root/'cold']).stdout)
        self.assertEqual(actual.strip(), expected)
        return warm

    def test_f974_pinned_initialized_data_becomes_zero(self):
        self.compile('m.c', '#include <stdio.h>\nextern int v; int f(void); int main(){printf("%d %d\\n",v,f());}')
        self.compile('a.c', 'int v=1; int f(void){return 2;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'int v; int extra[3]={1,2,3}; int f(void){return extra[1];}')
        self.same(['m.o','a.o'], '0 2', replaces=True)

    def test_f975_constructor_is_not_collected_by_patch_gc(self):
        self.flags += ['-Wl,--gc-sections']
        self.compile('m.c', '#include <stdio.h>\nextern volatile int v; int a(void); int main(){printf("%d %d\\n",v,a());}')
        self.compile('a.c', 'volatile int v; int a(void){return 1;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'volatile int v; int a(void){return 1;} __attribute__((constructor)) static void c(void){v=4;}')
        self.same(['m.o','a.o'], '4 1', replaces=False)

    def test_f976_new_ifunc_definition_requires_full_resolution(self):
        self.compile('m.c', '#include <stdio.h>\nint f(int); int main(){printf("%d\\n",f(1));}')
        self.compile('a.c', 'volatile int k; int f(int x){k=x;k+=3;k*=7;return x+1+k-k;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'static int impl(int x){return x+41;} static void*res(void){return (void*)impl;} int f(int) __attribute__((ifunc("res")));')
        self.same(['m.o','a.o'], '42', replaces=False)

    def test_f983_existing_ifunc_is_not_called_as_its_resolver(self):
        self.compile('m.c', '#include <stdio.h>\nint a(int); int main(){printf("%d\\n",a(1));}')
        self.compile('b.c', 'static int impl(int x){return x+1;} static void*res(void){return (void*)impl;} int f(int) __attribute__((ifunc("res")));')
        self.compile('a.c', 'int f(int); int a(int x){return f(x);}')
        self.link(['m.o','a.o','b.o'])
        self.compile('a.c', 'int f(int); int a(int x){return f(x)*10+1;} int extra(void){return 3;}')
        self.same(['m.o','a.o','b.o'], '21', replaces=False)

    def test_f986_user_build_id_survives_replacement(self):
        self.flags += ['-Wl,--build-id=0xdeadbeefcafe0102']
        self.compile('m.c', '#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(3));}')
        self.compile('a.c', 'int f(int x){return x*3;}')
        self.link(['m.o','a.o'])
        self.compile('m.c', '#include <stdio.h>\nint f(int);int extra[3]={1,2,3};int main(){printf("%d\\n",f(3)+extra[1]);}')
        self.same(['m.o','a.o'], '11', replaces=True)
        self.assertIn('deadbeefcafe0102',self.run_tool(['readelf','-n','out']).stdout)

    def test_f987_absolute_symbol_pointers_keep_their_value(self):
        self.compile('m.c', '#include <stdio.h>\nextern void*p;int f(void);int main(){printf("%lx %d\\n",(unsigned long)p,f());}')
        self.compile('k.c', '__asm__(".globl K\\n.set K,0x1234\\n");int k(void){return 2;}')
        self.compile('a.c', 'extern char K[]; void*p=K;int f(void){return 1;}')
        self.link(['m.o','a.o','k.o'])
        self.compile('a.c', 'extern char K[];void*p=K;void*q[2]={K+16,K};int f(void){return 3;}')
        self.same(['m.o','a.o','k.o'], '1234 3', replaces=True)

    def test_f988_size_uses_other_changed_objects_definition(self):
        self.compile('m.c', '#include <stdio.h>\nlong f(void);int main(){printf("%ld\\n",f());}')
        self.compile('a.c', 'int arr[10]={1};int af(void){return 1;}')
        self.compile('b.c', 'long f(void){long r;__asm__("movabs $arr@SIZE,%0":"=r"(r));return r;}')
        self.link(['m.o','a.o','b.o'])
        self.compile('a.c', 'int arr[10]={2};int extra[3]={1,2,3};int af(void){return 2;}')
        self.compile('b.c', 'long f(void){long r;__asm__("movabs $arr@SIZE,%0":"=r"(r));return r;}int more(void){return 3;}')
        self.same(['m.o','a.o','b.o'], '40', replaces=True)

    def test_f989_retargeted_pinned_aliases_require_full_link(self):
        self.compile('m.c', '#include <stdio.h>\nint f(int),g(int);int main(){printf("%d %d\\n",f(2),g(2));}')
        original='volatile int s;int f(int x){for(int i=0;i<x;i++)s+=i;return x*3;}'
        self.compile('a.c',original+'int g(int) __attribute__((alias("f")));')
        self.link(['m.o','a.o'])
        self.compile('a.c',original+'int h(int x){for(int i=0;i<x;i++)s+=2*i;return x*5;}int g(int) __attribute__((alias("h")));')
        self.same(['m.o','a.o'], '6 10', replaces=False)

    def test_f990_static_pie_gets_relative_relocations(self):
        self.flags = ['-static-pie']
        self.compile('m.c', '#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(3));}')
        self.compile('a.c', 'int tab[4]={1,2,3,4};int f(int x){return x*3+tab[1];}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'int tab[4]={1,2,3,4};static int other[3]={9,8,7};int*ptrs[3]={&tab[2],&other[1],0};int f(int x){return x*3+tab[1]+*ptrs[0]+*ptrs[1];}')
        self.same(['m.o','a.o'], '22')

    def test_f991_earlier_new_weak_definition_can_win(self):
        self.compile('m.c', '#include <stdio.h>\nint af(int),hook(int);int main(){printf("%d %d\\n",af(1),hook(1));}')
        self.compile('w.c', '__attribute__((weak)) int hook(int x){return x+7;}')
        self.compile('a.c', 'int af(int x){return x+1;}')
        self.link(['a.o','m.o','w.o'])
        self.compile('a.c', 'int af(int x){return x+1;}__attribute__((weak)) int hook(int x){return x+5000;}')
        self.same(['a.o','m.o','w.o'], '2 5001', replaces=False)

    def test_f994_readonly_definition_becomes_writable(self):
        self.compile('m.c', '#include <stdio.h>\nextern const int tab[];int f(void);int main(){printf("%d %d\\n",f(),tab[1]);}')
        self.compile('a.c', 'const int tab[4]={1,2,3,4};int f(void){return 1;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'int tab[4]={1,2,3,4};int f(void){tab[0]=40;return tab[0]+10;}int extra(void){return 3;}')
        self.same(['m.o','a.o'], '50 2', replaces=False)

    def test_f995_compressed_output_debug_is_not_appended_raw(self):
        self.flags += ['-Wl,--compress-debug-sections=zlib']
        self.cflags += ['-g']
        self.compile('m.c', '#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(3));}')
        self.compile('a.c', 'int f(int x){return x*3;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', '__attribute__((noinline)) static int helper2(int x){return x+2;}int f(int x){return helper2(x)*3;}int extra(void){return 3;}')
        self.same(['m.o','a.o'], '15', replaces=False)
        if shutil.which('llvm-dwarfdump'):
            self.assertIn('helper2', self.run_tool(['llvm-dwarfdump','--name=helper2','out']).stdout)

    def test_f996_f1012_static_exception_registration_and_strip(self):
        self.flags=['-static']
        self.cflags=['-O1','-fno-pie','-ffunction-sections','-fdata-sections']
        self.compile('m.cc','#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(3));}')
        self.compile('a.cc','int f(int x){try {if(x)throw 7;return 0;}catch(int n){return x+n;}}')
        self.link(['m.o','a.o'],cpp=True)
        for step in [1,2,3]:
            self.compile('a.cc',f'int f(int x){{try {{if(x)throw {7+step};return 0;}}catch(int n){{return x+n;}}}} int extra{step}(void){{return 3;}}')
            self.same(['m.o','a.o'],str(10+step),cpp=True,replaces=True)
            shutil.copy2(self.root/'out',self.root/'stripped')
            self.run_tool(['strip','stripped'])
            self.assertEqual(self.run_tool([self.root/'stripped']).stdout.strip(),str(10+step))

    def test_f972_wrap_keeps_interposition_after_growth(self):
        self.flags += ['-Wl,--wrap=f']
        self.compile('a.c', 'int f(int x){return x*3;}')
        self.compile('m.c', '#include <stdio.h>\nint f(int),__real_f(int);int __wrap_f(int x){return __real_f(x)+1000;}int main(){printf("%d\\n",f(3));}')
        self.link(['m.o','a.o'])
        self.compile('m.c', '#include <stdio.h>\nint f(int),__real_f(int);int extra[3]={1,2,3};int __wrap_f(int x){return __real_f(x)+1000;}int main(){printf("%d\\n",f(3)+extra[1]);}')
        self.same(['m.o','a.o'],'1011',replaces=False)

    def test_f973_import_address_identity_does_not_use_a_private_stub(self):
        self.flags = ['-no-pie','-Wl,-rpath,$ORIGIN']
        self.cflags = ['-O1','-fno-pie','-ffunction-sections','-fdata-sections']
        self.compile('d.c','int dso_0(void){return 7;}void*getp(void){return (void*)dso_0;}')
        self.run_tool(['clang','-shared','-fPIC','d.c','-o','libd.so'])
        self.compile('m.c','#include <stdio.h>\nint dso_0(void);void*getp(void);int main(){printf("%d %d\\n",(void*)dso_0==getp(),dso_0());}')
        self.link(['m.o','libd.so'])
        self.compile('m.c','#include <stdio.h>\nint dso_0(void);void*getp(void);int extra[3]={1,2,3};int main(){printf("%d %d\\n",(void*)dso_0==getp(),extra[1]);}')
        self.same(['m.o','libd.so'],'1 2',replaces=False)

    def test_f977_new_linker_set_requires_updated_bounds(self):
        self.compile('m.c','#include <stdio.h>\nextern int __start_myset[] __attribute__((weak)),__stop_myset[] __attribute__((weak));int a(void);int main(){printf("%ld %d\\n",(long)(__stop_myset-__start_myset),a());}')
        self.compile('a.c','int a(void){return 3;}')
        self.link(['m.o','a.o'])
        self.compile('a.c','int a(void){return 3;}__attribute__((used,section("myset")))static int s=1;')
        self.same(['m.o','a.o'],'1 3',replaces=False)

    def test_f980_defsym_reference_cannot_silently_point_to_freed_code(self):
        self.flags += ['-Wl,--defsym=alias=f']
        self.compile('m.c','#include <stdio.h>\nint alias(int),g(int);int main(){printf("%d %d\\n",alias(3),g(1));}')
        self.compile('a.c','int f(int x){return x*2;}int g(int x){return x+1;}')
        self.link(['m.o','a.o'])
        self.compile('a.c','int g(int x){return x+1;}int h(int x){return x+9;}')
        self.assertNotEqual(self.link(['m.o','a.o'],ok=False).returncode,0)
        self.assertNotEqual(self.link(['m.o','a.o'],cold=True,ok=False).returncode,0)

    def test_f981_changed_cet_properties_require_full_recomputation(self):
        self.flags += ['-nostartfiles','-Wl,-e,main']
        self.cflags += ['-fcf-protection=full']
        self.compile('m.c','int f(int);int main(){return f(1);}')
        self.compile('a.c','int f(int x){volatile int k=x;k+=3;return k+1;}')
        self.link(['m.o','a.o'])
        self.cflags.remove('-fcf-protection=full')
        self.cflags += ['-fcf-protection=none']
        self.compile('a.c','int f(int x){volatile int k=x;k+=4;return k+1;}int more(int x){return x*9;}')
        self.assertNotIn('replace-link:',self.link(['m.o','a.o']).stderr)
        self.assertNotIn('IBT',self.run_tool(['readelf','-n','out']).stdout)

    def test_f997_ibt_lazy_calls_use_the_original_plt_entry(self):
        self.flags += ['-nostartfiles','-Wl,-e,_start,-z,force-ibt']
        self.cflags += ['-fcf-protection=branch']
        (self.root/'start.s').write_text('.text\n.globl _start\n_start: andq $-16,%rsp\ncall main\nmov %eax,%edi\ncall exit\n.section .note.GNU-stack,"",@progbits\n')
        self.run_tool(['clang','-c','start.s','-o','start.o'])
        self.compile('m.c','#include <stdio.h>\nint f(int);int main(){int r=f(2);puts("main");printf("%d\\n",r);return 0;}')
        self.compile('a.c','volatile int s;int f(int x){s+=x;s^=3;return x*3+s;}')
        self.link(['start.o','m.o','a.o'])
        self.compile('a.c','#include <stdio.h>\nvolatile int s;int f(int x){s+=x;s^=3;puts("in f");return x*3+s;}')
        self.same(['start.o','m.o','a.o'],'in f\nmain\n7',replaces=True)

    def test_f992_android_dynamic_table_is_not_left_stale(self):
        self.flags += ['-Wl,--pack-dyn-relocs=android']
        self.compile('m.c','extern long p[];int f(int);int main(){return p[0]+p[1]+f(1);}')
        self.compile('a.c','int x=1,y=2;void*p[2]={&x,&y};int f(int a){x+=a;y+=a;x^=y;return x;}')
        self.link(['m.o','a.o'])
        self.compile('a.c','int x=1,y=2;long p[2]={5,6};int f(int a){x+=a;y+=a;x^=y;return x+1;}')
        self.assertNotIn('replace-link:',self.link(['m.o','a.o']).stderr)
        self.link(['m.o','a.o'],cold=True)
        if shutil.which('llvm-readelf'):
            warm=self.run_tool(['llvm-readelf','-r','out']).stdout
            cold=self.run_tool(['llvm-readelf','-r','cold']).stdout
            self.assertEqual(warm.count('RELATIVE'),cold.count('RELATIVE'))

    def test_f993_readonly_dynamic_relocations_still_refuse(self):
        self.compile('m.c','int f(int);int main(){return f(3);}')
        self.compile('a.c','int tab[4]={1,2,3,4};int f(int x){return x*3+tab[1];}')
        self.link(['m.o','a.o'])
        self.compile('a.c','int tab[4]={1,2,3,4};__asm__(".section .rodata.pt,\\\"a\\\"\\n.globl pt\\npt:.quad tab\\n.text\\n");extern int*const pt;int f(int x){return x*3+pt[1];}')
        self.assertNotEqual(self.link(['m.o','a.o'],ok=False).returncode,0)
        self.assertNotEqual(self.link(['m.o','a.o'],ok=False,cold=True).returncode,0)

    def test_f994_increased_vector_alignment_is_checked(self):
        self.compile('m.c','#include <stdio.h>\nextern double vv[];double af(void);int main(){printf("%g %g\\n",af(),vv[1]);}')
        self.compile('a.c','long pre=5,pre2=6;struct{double a,b;}vv={1.5,2.5};__attribute__((noinline))double af(void){return vv.a*vv.b+pre+pre2;}')
        self.link(['m.o','a.o'])
        self.compile('a.c','typedef double V __attribute__((vector_size(16)));long pre=5,pre2=6;V vv={1.5,2.5};__attribute__((noinline))double af(void){V t=vv*vv;return t[0]+t[1]+pre+pre2;}int more(void){return 3;}')
        self.same(['m.o','a.o'],'19.5 2.5')

    def test_f998_new_writable_executable_section_gets_right_permissions(self):
        self.compile('m.c','#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(2));}')
        self.compile('a.c','volatile int s;int f(int x){s+=x;s^=3;return x*3+s;}')
        self.link(['m.o','a.o'])
        self.compile('a.c','__asm__(".section .wxt,\\\"awx\\\",@progbits\\n.globl wxf\\nwxf: movl wxv(%rip),%eax\\naddl $1,%eax\\nmovl %eax,wxv(%rip)\\nret\\nwxv:.long 41\\n.text\\n");int wxf(void);volatile int s;int f(int x){s+=x;s^=3;return x*3+s+wxf();}')
        self.same(['m.o','a.o'],'49',replaces=False)

if __name__ == '__main__': unittest.main()
