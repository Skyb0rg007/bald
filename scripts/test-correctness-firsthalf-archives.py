#!/usr/bin/env python3
"""F1307--F1312 archive chronology, reference/runtime and retained-link proofs."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('oldest_archives', Path(__file__).with_name('test-correctness-oldest10-elf.py'))
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)


class FirstHalfArchives(previous.OldestArchives):
    def test_f1311_needed_as_needed_provider_shadows_backward_dso_extraction(self):
        archive = self.archive('earlier', [self.cc('member', 'int s2=1002; int archive_marker=1; '
            'extern int effect; __attribute__((constructor)) static void init(void){effect++;}')])
        provider = self.library('case1311provider', 'int s0(void){return 90000;} int s2=90002;')
        consumer = self.library('case1311consumer', 'extern int s2; void *r[]={&s2};')
        main = self.cc('main', '#include <stdio.h>\nint s0(void); extern int s2 __attribute__((weak)); '
            'int effect; int main(void){printf("%d %d %d\\n",s0(),&s2?s2:-1,effect);return 0;}')
        for flavor in ['bald', 'ld.lld']:
            for provider_mode in ['--as-needed', '--no-as-needed']:
                self.compare_runtime(flavor,
                    [archive, main, '-Wl,' + provider_mode, provider, '-Wl,--no-as-needed', consumer],
                    ['-Wl,--no-as-needed'], ['s2', 'archive_marker'], '90000 90002 0\n')

    def test_f1312_common_from_member_reference_revisits_weak_map_entry(self):
        for weak_definition in [False, True]:
            m3 = self.cc('m3', 'int s6; int s0(void); void *r3=(void*)&s0;')
            m1 = self.cc('m1', 'int s2=2002; int archive_marker=1; extern int effect; '
                '__attribute__((constructor)) static void init(void){effect++;}')
            m0 = self.cc('m0', ('__attribute__((weak)) ' if weak_definition else '') +
                'int s0(void){return 1000;} int s2;')
            main = self.cc('main', '#include <stdio.h>\nextern int s6; extern int s2 __attribute__((weak)); '
                'int effect; int main(void){printf("%d %d %d\\n",s6,&s2?s2:-1,effect);return 0;}')
            for order in [[m3, m1, m0], [m1, m3, m0]]:
                (self.root / 'members.a').unlink(missing_ok=True)
                archive = self.archive('members', order)
                for flavor in ['bald', 'ld.lld']:
                    self.compare_runtime(flavor, [main, archive], [], ['s2', 'archive_marker'], '0 2002 1\n')

    def test_f1312_weak_reference_becoming_strong_grows_undefined_list(self):
        first = self.cc('first', 'int s6; int s0(void); void *r3=(void*)&s0;')
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s0(void){return 1000;} int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s6; extern int s2 __attribute__((weak)); '
            'extern int s0(void) __attribute__((weak)); void * volatile keep=(void*)s0; '
            'int main(void){printf("%d %d\\n",s6,&s2?s2:-1);return 0;}')
        archive = self.archive('already_known', [first, strong, common])
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, archive], [], ['s2', 'archive_marker'], '0 2002\n')

    def test_f1312_existing_strong_demand_does_not_rescan(self):
        first = self.cc('first', 'int s6; int s0(void); void *r3=(void*)&s0;')
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s0(void){return 1000;} int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s6; extern int s2 __attribute__((weak)); '
            'extern int s0(void); void * volatile keep=(void*)s0; '
            'int main(void){printf("%d %d\\n",s6,&s2?s2:-1);return 0;}')
        archive = self.archive('already_known', [first, strong, common])
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, archive], [], ['s2', 'archive_marker'], '0 0\n')

    def test_f1312_command_root_is_already_known_demand(self):
        first = self.cc('first', 'int s6; int s0(void); void *r3=(void*)&s0;')
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s0(void){return 1000;} int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s6; extern int s2 __attribute__((weak)); '
            'int main(void){printf("%d %d\\n",s6,&s2?s2:-1);return 0;}')
        archive = self.archive('command_known', [first, strong, common])
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, archive], ['-Wl,-u,s0'], ['s2', 'archive_marker'], '0 0\n')

    def test_f1312_dropped_as_needed_names_do_not_hide_new_demand(self):
        provider = self.library('case1312unused', 'int s0(void){return 5000;}')
        first = self.cc('first', 'int s6; int s0(void); void *r3=(void*)&s0;')
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s0(void){return 1000;} int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s6; extern int s2 __attribute__((weak)); '
            'int main(void){printf("%d %d\\n",s6,&s2?s2:-1);return 0;}')
        archive = self.archive('dropped_provider', [first, strong, common])
        self.compare_runtime('bald', [main, '-Wl,--as-needed', provider, archive], [],
                             ['s2', 'archive_marker'], '0 2002\n')

    def test_f1312_kept_as_needed_names_remain_known(self):
        provider = self.library('case1312kept', 'int y=9; int anchor=1;')
        first = self.cc('first', 'int s6; int s0(void); extern int y; void *r3[]={&s0,&y};')
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s0(void){return 1000;} int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s6,anchor; extern int s2 __attribute__((weak)); '
            'int s0(void); void *keep=(void*)s0; '
            'int main(void){printf("%d %d %d\\n",s6,&s2?s2:-1,anchor);return 0;}')
        archive = self.archive('kept_provider', [first, strong, common])
        self.compare_runtime('bald', [main, '-Wl,--as-needed', provider, archive], [],
                             ['s2', 'archive_marker'], '0 0 1\n')

    def test_f1312_new_weak_or_common_names_also_repeat_map(self):
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        main = self.cc('main', '#include <stdio.h>\nextern int s1; extern int s2 __attribute__((weak)); '
            'int main(void){printf("%d %d\\n",s1,&s2?s2:-1);return 0;}')
        for declaration, expected in [('extern int missing __attribute__((weak)); void *keep=&missing;', '7 0\n'), ('int newcommon;', '7 2002\n')]:
            common = self.cc('common', 'int s1=7; int s2;' + declaration)
            (self.root / 'new_names.a').unlink(missing_ok=True)
            archive = self.archive('new_names', [strong, common])
            for flavor in ['bald', 'ld.lld']:
                self.compare_runtime(flavor, [main, archive], [], ['s2', 'archive_marker'], expected)

    def test_f1312_direct_object_demand_preserves_f532(self):
        strong = self.cc('strong', 'int s2=2002; int archive_marker=1;')
        common = self.cc('common', 'int s1=7; int s2;')
        main = self.cc('main', '#include <stdio.h>\nextern int s1; extern int s2 __attribute__((weak)); '
            'int main(void){printf("%d %d\\n",s1,&s2?s2:-1);return 0;}')
        archive = self.archive('direct', [strong, common])
        for flavor in ['bald', 'ld.lld']:
            self.compare_runtime(flavor, [main, archive], [], ['s2', 'archive_marker'], '7 0\n')


if __name__ == '__main__':
    unittest.main()
