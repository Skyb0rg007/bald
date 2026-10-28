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

class Transitions(unittest.TestCase):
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

    def base(self, source, main='int f(int);int main(){printf("%d\\n",f(2));}'):
        self.compile('m.c', '#include <stdio.h>\n'+main)
        self.compile('a.c', source)

    def test_f1015_new_weak_got_slot_stays_null_in_a_pie(self):
        self.base('volatile int s;int f(int x){s+=x;return x*3;}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'volatile int s;extern int missing(int) __attribute__((weak));int f(int x){s+=x;s^=3;return x*3+(missing?missing(x):-1000);}')
        self.same(['m.o','a.o'], '-994', replaces=True)

    def test_f1016_new_weak_reference_binds_to_an_existing_dso(self):
        self.compile('d.c', 'int missing(int x){return x+500;}int dother(void){return 7;}')
        self.run_tool(['clang','-fPIC','-shared','d.c','-o','libd.so'])
        self.flags += ['-Wl,-rpath,$ORIGIN']
        self.base('volatile int s;int f(int x){s+=x;return x*3;}', 'int f(int),dother(void);int main(){printf("%d %d\\n",f(2),dother());}')
        self.link(['m.o','a.o','libd.so'])
        self.compile('a.c', 'volatile int s;extern int missing(int) __attribute__((weak));int f(int x){s+=x;s^=3;return x*3+(missing?missing(x):-1000);}')
        self.same(['m.o','a.o','libd.so'], '508 7', replaces=False)

    def test_f1017_new_definition_rebinds_unchanged_hidden_weak_probe(self):
        self.base('volatile int s;int f(int x){s+=x;return x*3;}', 'int f(int);extern int hook(int) __attribute__((weak,visibility("hidden")));int main(){printf("%d %d\\n",f(2),hook?hook(1):-1);}')
        self.link(['m.o','a.o'])
        self.compile('a.c', 'volatile int s;int f(int x){s+=x;s^=3;return x*3;}int hook(int x){return x+1000;}')
        self.same(['m.o','a.o'], '6 1001', replaces=False)

    def test_f1014_removing_an_archive_demand_unselects_its_constructor(self):
        self.compile('c.c', '#include <stdio.h>\nint cfun(int x){return x+100;}__attribute__((constructor))static void init(void){puts("archive ctor");}')
        self.run_tool(['ar','rcs','libc1.a','c.o'])
        self.base('volatile int s;int cfun(int);int f(int x){s+=x;return x*3+cfun(x);}')
        self.link(['a.o','m.o','libc1.a'])
        self.compile('a.c', 'volatile int s;int f(int x){s+=x;s^=7;s+=9;s*=3;return x*3+s;}')
        self.same(['a.o','m.o','libc1.a'], '48', replaces=False)

    def test_f1014_second_patch_retains_its_previous_undefined_names(self):
        self.compile('c.c', 'int cfun(int x){return x+100;}')
        self.run_tool(['ar','rcs','libc1.a','c.o'])
        self.base('volatile int s;int cfun(int);int f(int x){s+=x;return x*3+cfun(x);}')
        self.link(['a.o','m.o','libc1.a'])
        self.compile('a.c', 'volatile int s;int cfun(int);int f(int x){s+=x;s^=3;return x*3+cfun(x);}')
        self.same(['a.o','m.o','libc1.a'], '108', replaces=True)
        self.compile('a.c', 'volatile int s;int f(int x){s+=x;s^=7;s+=9;s*=3;return x*3+s;}')
        self.same(['a.o','m.o','libc1.a'], '48', replaces=False)

    def test_f1022_removed_constructor_cannot_leave_a_stale_slot(self):
        self.base('#include <stdio.h>\nint g=1;__attribute__((constructor))static void init(void){g=5;puts("ctor");}int f(int x){return x*g;}')
        self.link(['a.o','m.o'])
        self.compile('a.c', 'int g=1;int f(int x){return x*g+100;}')
        self.same(['a.o','m.o'], '102', replaces=False)

    def test_f1023_new_prefix_cannot_overwrite_the_previous_object(self):
        self.cflags = ['-O1','-fPIE']
        self.compile('before.c', 'int keep=123;int before(void){return keep;}')
        self.base('int data=7;int f(int x){return x+data;}', 'int f(int),before(void);int main(){printf("%d %d\\n",f(2),before());}')
        self.link(['m.o','before.o','a.o'])
        self.compile('a.c', 'int prefix=99;int data=7;int f(int x){return x+data+prefix;}')
        self.same(['m.o','before.o','a.o'], '108 123', replaces=False)

    def test_f978_dropped_definition_reveals_an_unchanged_weak_copy(self):
        self.compile('w.c', '__attribute__((weak))int hook(int x){return x+7;}')
        self.base('int hook(int x){return x+1000;}int f(int x){return x*3;}', 'int f(int),hook(int);int main(){printf("%d %d\\n",f(2),hook(1));}')
        self.link(['a.o','m.o','w.o'])
        self.compile('a.c', 'volatile int s;int f(int x){s+=x;s^=7;return x*3;}')
        self.same(['a.o','m.o','w.o'], '6 8', replaces=False)

    def test_f979_unchanged_image_bound_reference_rejects_growth_past_it(self):
        self.compile('m.c', '#include <stdio.h>\nextern char _end;void*f(void);int main(){printf("%d\\n",(char*)f() < &_end);}')
        self.compile('a.c', 'static volatile char data[4];void*f(void){return (void*)&data[3];}')
        self.link(['a.o','m.o'])
        self.compile('a.c', 'static volatile char data[10000];void*f(void){return (void*)&data[9999];}')
        self.same(['a.o','m.o'], '1', replaces=False)

    def test_f982_new_definition_exports_to_an_unchanged_dso(self):
        self.compile('d.c', 'extern int hook(int)__attribute__((weak));int probe(void){return hook?hook(1):-1;}')
        self.run_tool(['clang','-fPIC','-shared','d.c','-o','libd.so'])
        self.flags += ['-Wl,-rpath,$ORIGIN']
        self.base('int f(int x){return x*3;}', 'int f(int),probe(void);int main(){printf("%d %d\\n",f(2),probe());}')
        self.link(['a.o','m.o','libd.so'])
        self.compile('a.c', 'volatile int s;int f(int x){s+=x;return x*3;}int hook(int x){return x+1000;}')
        self.same(['a.o','m.o','libd.so'], '6 1001', replaces=False)

    def test_f999_changed_plain_reference_uses_the_dso_default_version(self):
        self.compile('d.c', 'int one(void){return 1;}int two(void){return 2;}__asm__(".symver one,foo@V1\\n.symver two,foo@@V2");')
        (self.root/'v.map').write_text('V1 {}; V2 {} V1;')
        self.run_tool(['clang','-fPIC','-shared','d.c','-Wl,--version-script=v.map','-o','libd.so'])
        self.flags += ['-Wl,-rpath,$ORIGIN']
        self.base('extern int old(void);__asm__(".symver old,foo@V1");int f(int x){return x*old();}')
        self.link(['a.o','m.o','libd.so'])
        self.compile('a.c', 'extern int foo(void);volatile int s;int f(int x){s+=x;s^=7;return x*foo();}')
        self.same(['a.o','m.o','libd.so'], '4', replaces=False)

if __name__ == '__main__':
    unittest.main()
