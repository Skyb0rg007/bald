#!/usr/bin/env python3
"""Re-placement symbol ownership and last-import reference regressions."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Incremental(Audit):
    def setUp(self):
        super().setUp()
        (self.root/'ld').symlink_to(self.binary)
        self.flags = []
        self.objects = ['m.o', 'a.o']

    def compile(self, name, text):
        path = self.root/(name+'.c');path.write_text(text)
        self.checked(['gcc', '-O1', '-fPIE', '-c', path, '-o', path.with_suffix('.o')])

    def link(self, cold=False):
        result = self.tool(['gcc', '-B'+str(self.root)+'/', '-pie', '-Wl,--incremental,--stats,--no-fork,--threads=1', *self.objects, *self.flags, '-o', 'cold' if cold else 'out'], cache=not cold)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result

    def same_runtime(self, expected):
        for name in ['out', 'cold']:
            result = self.tool([self.root/name])
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stdout.decode().strip(), expected)

    def owner(self, path, name):
        image = Elf(path)
        index = image.symbols()[name][4]
        if index >= len(image.headers):return str(index)
        return next(n for n,h in image.sections.items() if h == image.headers[index])

    def test_f1409_unchanged_symbols_keep_sections(self):
        self.compile('m', '#include <stdio.h>\n__thread int tb[4]; extern int arr[]; int get(int); int main(){tb[1]=3;printf("%d %d\\n",get(2),tb[1]);}')
        self.compile('a', 'int arr[16]={1,2,3}; int get(int i){return arr[i];}')
        self.link()
        self.compile('a', 'int arr[8]={1,2,4}; int get(int i){return arr[i];}')
        result = self.link()
        self.assertIn(b'replace-link:', result.stderr)
        self.link(cold=True)
        self.same_runtime('4 3')
        for symbol in ['__frame_dummy_init_array_entry', '__do_global_dtors_aux_fini_array_entry', '__TMC_END__', '_end']:
            self.assertEqual(self.owner(self.root/'out', symbol), self.owner(self.root/'cold', symbol), symbol)
        null = self.link()
        self.assertIn(b'null-link:', null.stderr)

    def test_f1409_later_edit_uses_relocated_linker_set_end(self):
        self.objects = ['m.o', 'a.o', 'b.o']
        main = '#include <stdio.h>\nextern const int __start_set_a[] __attribute__((weak)), __stop_set_a[] __attribute__((weak)); int fa(int); int main(){int n=0;for(const int*p=__start_set_a;p<__stop_set_a;p++)n+=*p%s;printf("%%d %%d\\n",n,fa(3));}'
        self.compile('m', main % '')
        self.compile('b', '__asm__(".pushsection set_a,\\\"a\\\"\\n.long 5\\n.popsection"); __attribute__((aligned(64))) const int tbl[4]={1,2,3,4}; int fb(int x){return tbl[x&3];}')
        self.compile('a', 'int fa(int x){volatile int k=x;for(int i=0;i<x;i++)k+=i;return k;}')
        self.link()
        self.compile('a', 'int fa(int x){volatile int k=x;for(int i=0;i<x;i++)k+=i;__asm__ volatile(".rept 64; nop; .endr");return k+4;}')
        self.assertIn(b'replace-link:', self.link().stderr)
        self.assertEqual(self.owner(self.root/'out', '__stop_set_a'), 'set_a')
        self.compile('m', main % '*10')
        self.assertIn(b'replace-link:', self.link().stderr)
        self.link(cold=True)
        self.same_runtime('50 10')

    def library(self, drop_f=False):
        source = self.root/'lib.c'
        source.write_text('#include <stdio.h>\n__attribute__((constructor)) static void c(void){puts("loaded");}\n'+('' if drop_f else 'int dso_f(int x){return x+1;}')+' int dso_g(int x){return x+3;}')
        self.checked(['gcc', '-fPIC', '-shared', source, '-Wl,-soname,libprobe.so', '-o', self.root/'libprobe.so'])

    def test_f1410_last_reference_drops_needed_library(self):
        self.library()
        self.objects = ['m.o']
        self.flags = ['-Wl,--as-needed', '-L'+str(self.root), '-lprobe', '-Wl,-rpath,'+str(self.root)]
        self.compile('m', '#include <stdio.h>\nint dso_f(int); int main(){printf("%d %d\\n",dso_f(1),7);}')
        self.link()
        self.compile('m', '#include <stdio.h>\nint main(){printf("%d %d\\n",9,7);}')
        result = self.link()
        self.assertNotIn(b'replace-link:', result.stderr)
        self.link(cold=True)
        self.same_runtime('9 7')
        self.assertNotIn(b'libprobe.so', self.checked(['readelf', '-dW', self.root/'out']))

    def test_f1410_z_now_import_removed_while_library_stays(self):
        self.library()
        self.objects = ['m.o']
        self.flags = ['-Wl,--as-needed,-z,now', '-L'+str(self.root), '-lprobe', '-Wl,-rpath,'+str(self.root)]
        self.compile('m', '#include <stdio.h>\nint dso_f(int), dso_g(int); int main(){printf("%d %d\\n",dso_f(1),dso_g(2));}')
        self.link()
        self.compile('m', '#include <stdio.h>\nint dso_g(int); int main(){printf("%d %d\\n",9,dso_g(2));}')
        result = self.link()
        self.assertNotIn(b'replace-link:', result.stderr)
        self.link(cold=True)
        self.library(drop_f=True)
        self.same_runtime('loaded\n9 5')
        self.assertNotIn('dso_f', Elf(self.root/'out').symbols(dynamic=True))


if __name__ == '__main__':
    Incremental.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
