#!/usr/bin/env python3
"""GNU COMMON, grouped DSO and versioned-export regressions (rounds 6/8)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary = Path(sys.argv.pop(1)).resolve()


class Resolution(Audit):
    def shared(self, name, source, version=False):
        obj = self.obj(name, source)
        path = self.root / ('lib' + name + '.so')
        flags = []
        if version:
            script = self.root / 'version.map'
            script.write_text('V1 { global: *; };')
            flags = ['--version-script=' + str(script)]
        self.checked(['ld', '-shared', obj, *flags, '-o', path])
        return path

    def runtime(self, inputs, expected, flavor='bald'):
        flags = ['-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2',
                 '-rpath', str(self.root)]
        for reference in [True, False]:
            result, path = self.link(flavor, inputs, flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.tool([path]).returncode, expected,
                             (reference, inputs, self.checked(['readelf', '-sW', path])))
        self.compare(flavor, inputs, flags)
        self.compare(flavor, inputs, flags)

    def test_F1325_weak_provider_needs_a_prior_strong_regular_reference(self):
        library = self.shared('weak', '.data\n.weak cv\n.type cv,@object\n.size cv,8\ncv:.quad 7\n'
                              '.text\n.globl get\n.type get,@function\n'
                              'get:mov cv@GOTPCREL(%rip),%rax;mov (%rax),%eax;ret\n')
        common = self.obj('common', '.comm cv,8,8\n')
        start = self.obj('start', '.globl _start\n_start:call get@PLT;mov %eax,%edi;mov $60,%eax;syscall\n')
        for inputs in [[library, start, common], [library, common, start], [start, library, common]]:
            self.runtime(inputs, 0)
        for binding, value in [('.globl', 7), ('.weak', 7)]:
            ref = self.obj('reference', '.text\n' + binding + ' cv\nmov cv(%rip),%eax;ret\n')
            self.runtime([library, ref, common, start], value)
        # A direct reference still needs the inherited copy provenance.
        ref = self.obj('late', '.text\n.globl cv\nmov cv(%rip),%eax;ret\n')
        self.runtime([library, common, ref, start], 7)

    def test_F1330_first_provider_controls_common_then_weak(self):
        weak = self.shared('weak', '.data\n.weak cv\n.type cv,@object\n.size cv,8\ncv:.quad 11\n')
        bss = self.shared('bss', '.bss\n.globl cv\n.type cv,@object\n.size cv,8\ncv:.zero 8\n')
        init = self.shared('init', '.data\n.globl cv\n.type cv,@object\n.size cv,8\ncv:.quad 1\n')
        common = self.obj('common', '.comm cv,8,8\n')
        local = self.obj('weak-local', '.data\n.weak cv\n.type cv,@object\n.size cv,8\ncv:.quad 42\n')
        start = self.obj('start', '.globl _start\n.weak cv\n_start:mov cv(%rip),%edi;mov $60,%eax;syscall\n')
        for first in [weak, bss]:
            self.runtime([first, init, common, local, start], 0)
            self.runtime([init, first, common, local, start], 42)

    def test_F1408_F1422_needed_grouped_provider_shadows_archives(self):
        library = self.shared('provider', '.globl s,s2\n.type s,@function\n.type s2,@function\ns:mov $4,%eax;ret\ns2:mov $103,%eax;ret\n')
        member = self.obj('member', '.globl s\n.type s,@function\ns:mov $6,%eax;ret\n')
        archive = self.root / 'libmember.a'
        self.checked(['ar', 'rcs', archive, member])
        start = self.obj('start', '.globl _start\n_start:call s2@PLT;call use;mov %eax,%edi;mov $60,%eax;syscall\n')
        later = self.obj('later', '.globl use\nuse:jmp s@PLT\n')
        later_dso = self.shared('later', '.globl use\n.type use,@function\nuse:jmp s@PLT\n')
        for flavor in ['bald', 'ld.lld']:
            for ref in [later, later_dso]:
                for group in [[library, ref, archive], [archive, library]]:
                    tail = [] if ref in group else [ref]
                    self.runtime([start, '--as-needed', '--start-group', *group,
                                  '--end-group', *tail], 4, flavor)
        # A provider needed only on the rescan must not preempt the current pass.
        no_demand = self.obj('no-demand', '.globl _start\n_start:call use;mov %eax,%edi;mov $60,%eax;syscall\n')
        self.runtime([no_demand, '--as-needed', '--start-group', library, later,
                      archive, '--end-group'], 6)

    def test_F1420_versioned_function_and_ifunc_are_compatible(self):
        func = '.globl cv\n.type cv,@function\ncv:mov ${value},%eax;ret\n'
        ifunc = '.globl cv\n.type cv,@gnu_indirect_function\ncv:lea impl(%rip),%rax;ret\nimpl:mov ${value},%eax;ret\n'
        start = self.obj('start', '.globl _start\n_start:call get@PLT;mov %eax,%edi;mov $60,%eax;syscall\n')
        for shared, regular in [(ifunc, func), (func, ifunc)]:
            for weak in [False, True]:
                library = self.shared('versioned', shared.format(value=7) +
                                      '.globl get\n.type get,@function\nget:jmp cv@PLT\n', True)
                local = self.obj('local', regular.format(value=5).replace('.globl cv', '.weak cv' if weak else '.globl cv'))
                for inputs in [[start, library, local], [start, local, library]]:
                    self.runtime(inputs, 5)

    def test_F1421_versioned_tls_conflicts_only_ignore_library_first(self):
        tls = '.section .tdata,"awT",@progbits\n.globl cv\n.type cv,@tls_object\ncv:.long 7\n'
        data = '.data\n.globl cv\n.type cv,@object\ncv:.long 5\n'
        start = self.obj('start', '.globl _start\n_start:call get@PLT;mov %eax,%edi;mov $60,%eax;syscall\n')
        for shared, regular in [(tls, data), (data, tls)]:
            local = self.obj('local', regular)
            for version in [False, True]:
                library = self.shared('versioned', shared + '.text\n.globl get\n.type get,@function\nget:mov $7,%eax;ret\n', version)
                if version:
                    self.runtime([start, library, local], 7)
                    self.runtime([start, local, library], 7)
                else:
                    for reference in [True, False]:
                        result, _ = self.link('bald', [start, library, local], reference=reference)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b'TLS', result.stderr)


if __name__ == '__main__':
    unittest.main()
