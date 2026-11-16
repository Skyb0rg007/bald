#!/usr/bin/env python3
"""Marker GC follows reachability and explicit roots, independently of reference counts."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


class MarkerGC(Audit):
    def start(self, weak=False, extra='', dead=''):
        return self.obj('start', '.text\n.globl _start\n' +
                        ('.weak __start_registry,__stop_registry\n' if weak else '') +
                        '_start:' + extra + '\nxor %edi,%edi\n'
                        'lea __start_registry(%rip),%rsi\nlea __stop_registry(%rip),%rdx\n'
                        '1: cmp %rdx,%rsi\nje 2f\nadd (%rsi),%edi\nadd $4,%rsi\njmp 1b\n'
                        '2: mov $60,%eax\nsyscall\n' + dead)

    def check(self, objects, flags, flavors=('bald', 'ld.lld'), sections=('registry',), whole_merge=False):
        for flavor in flavors:
            with self.subTest(flavor=flavor, flags=flags):
                # LLD follows the intended start-stop-gc reachability rule.
                # GNU's explicit marker-root extension still uses GNU as its control.
                explicit_marker = any('__start_' in flag or '__stop_' in flag for flag in flags)
                control = 'ld.lld' if flavor == 'bald' and 'start-stop-gc' in flags and not explicit_marker else flavor
                reference, image = self.link(control, objects, ['--gc-sections', *flags],
                                             reference=True, output='reference')
                expected = self.tool([image]).returncode if reference.returncode == 0 else None
                if whole_merge and flavor == 'ld.lld' and 'nostart-stop-gc' in flags:
                    # Intentional divergence: Bald keeps a live merge section
                    # whole, like GNU, in both personalities. LLD sweeps its
                    # unreferenced pieces (docs/output-order-policy.md).
                    self.assertEqual(expected, 0, 'LLD collects the unreferenced merge pieces')
                    reference, image = self.link('bald', objects, ['--gc-sections', *flags],
                                                 reference=True, output='whole-merge-reference')
                    self.assertEqual(reference.returncode, 0, reference.stderr.decode())
                    expected = self.tool([image]).returncode
                    self.assertNotEqual(expected, 0, 'GNU keeps the live merge section whole')
                personality = ['--personality=gnu'] if flavor == 'bald' else []
                actual, _ = self.compare(flavor, objects, [*personality, '--gc-sections', *flags],
                                         success=reference.returncode == 0)
                if expected is not None:
                    self.assertEqual(self.tool([actual]).returncode, expected)
                    self.assertNotIn(b'MARKER_WHOLE_DEAD_MERGE_MUST_DIE', actual.read_bytes())
                    ref, out = Elf(image), Elf(actual)
                    for name in sections:
                        # Merge order is independent of which entries GC retains.
                        data = lambda elf: elf.section_bytes(elf.sections[name]) if name in elf.sections else b''
                        words = lambda data: sorted(data[i:i+4] for i in range(0, len(data), 4))
                        self.assertEqual(words(data(out)), words(data(ref)))

    def test_first_and_repeated_live_references(self):
        for kind, payload in [('a', '.long 1,8'), ('aM', '.long 1,8'),
                              ('aMS', '.asciz "abc"\n.asciz "def"')]:
            entry = ',4' if kind == 'aM' else ',1' if kind == 'aMS' else ''
            items = self.obj('items', '.section registry,"' + kind + '",@progbits' + entry + '\n' + payload + '\n'
                             '.section .rodata.deadmerge,"aMS",@progbits,1\n'
                             '.asciz "MARKER_WHOLE_DEAD_MERGE_MUST_DIE"\n')
            for weak in (False, True):
                for repeated in ('', '__start_registry', '__stop_registry'):
                    start = self.start(weak, 'lea ' + repeated + '(%rip),%rax' if repeated else '')
                    for policy in ([], ['-z', 'start-stop-gc'], ['-z', 'nostart-stop-gc']):
                        with self.subTest(kind=kind, weak=weak, repeated=repeated, policy=policy):
                            self.check([start, items], policy, whole_merge=kind != 'a')

    def test_separate_live_and_dead_referrers(self):
        first = self.obj('first', '.section registry,"a",@progbits\n.long 1\n')
        second = self.obj('second', '.section registry,"a",@progbits\n.long 8\n')
        for live in (False, True):
            for weak in (False, True):
                for separate_file in (False, True):
                    helper = '.section .text.extra,"ax"\n.globl extra\nextra: lea __stop_registry(%rip),%rax; ret\n'
                    start = self.start(weak, 'call extra' if live else '', '' if separate_file else helper)
                    extra = [self.obj('extra', helper)] if separate_file else []
                    for policy in ([], ['-z', 'start-stop-gc'], ['-z', 'nostart-stop-gc']):
                        with self.subTest(live=live, weak=weak, separate_file=separate_file, policy=policy):
                            self.check([start, *extra, first, second], policy)

    def test_independent_retained_and_explicit_roots(self):
        first = self.obj('first', '.section registry,"a",@progbits\n.long 1\n')
        for root in ('retain', 'undefined', 'reference'):
            for same_file in (False, True):
                prefix = '.section registry,"a",@progbits\n.long 1\n' if same_file else ''
                flags = 'aR' if root == 'retain' else 'a'
                kept = self.obj('kept', prefix + '.section registry,"' + flags + '",@progbits,unique,1\n.globl member\nmember: .long 8\n')
                for weak in (False, True):
                    start = self.start(weak, 'lea member(%rip),%rax' if root == 'reference' else '')
                    policy = ['-z', 'start-stop-gc', *(['-u', 'member'] if root == 'undefined' else [])]
                    with self.subTest(root=root, weak=weak, same_file=same_file):
                        self.check([start, *([] if same_file else [first]), kept], policy)
        start = self.start()
        self.check([start, first], ['-z', 'start-stop-gc', '-u', '__start_registry'], flavors=('bald',))

    def test_cached_live_reference_count_changes(self):
        first = self.obj('first', '.section registry,"a",@progbits\n.long 1\n')
        second = self.obj('second', '.section registry,"a",@progbits\n.long 8\n')
        for flavor in ('bald', 'ld.lld'):
            for extra, dead in [('lea __stop_registry(%rip),%rax', ''), ('', ''),
                                ('lea __stop_registry(%rip),%rax\nlea __stop_registry(%rip),%rax', ''),
                                ('', '.section .text.dead,"ax"\nlea __stop_registry(%rip),%rax; ret\n'),
                                ('lea __start_registry(%rip),%rax', '')]:
                start = self.start(extra=extra, dead=dead)
                with self.subTest(flavor=flavor, extra=extra, dead=bool(dead)):
                    self.check([start, first, second], ['-z', 'start-stop-gc'], flavors=(flavor,))

    def test_marker_owner_exposes_more_live_marker_references(self):
        for repeats in (1, 2):
            start = self.obj('cascade', '.text\n.globl _start\n_start:mov $37,%edi;mov $60,%eax;syscall\n'
                             + '.quad __start_alpha\n' * repeats +
                             '.section alpha,"a",@progbits\n.quad later\n'
                             '.section .text.later,"ax"\nlater:lea __start_beta(%rip),%rax\nlea __start_beta(%rip),%rax\nret\n'
                             '.section beta,"a",@progbits\n.quad 5\n')
            other = self.obj('other', '.section beta,"a",@progbits\n.quad 7\n')
            # Compare the second wave's data; alpha contains a layout-specific pointer.
            with self.subTest(repeats=repeats):
                self.check([start, other], ['-z', 'start-stop-gc'], sections=('beta',))


if __name__ == '__main__':
    unittest.main()
