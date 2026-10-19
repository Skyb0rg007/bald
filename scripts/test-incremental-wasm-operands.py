#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Repeated localized updates of Wasm type and runtime-segment operands.

Uses the independent binary fixtures and Node oracle from test-wasm-gc.py.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import unittest

binary = str(Path(sys.argv.pop(1)).resolve())
saved_argv = sys.argv
sys.argv = [__file__, binary]
spec = importlib.util.spec_from_file_location('gc_fixtures', Path(__file__).with_name('test-wasm-gc.py'))
gc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gc)
sys.argv = saved_argv


class IncrementalOperands(unittest.TestCase):
    setUp = gc.GcTests.setUp
    object = gc.GcTests.object
    execute = gc.GcTests.execute

    def test_collected_function_relocations_still_prove_signature_selection(self):
        # ref.func keeps foo live without invoking it. A different declaration
        # of foo becomes a direct-call dependency even in collected code.
        first = self.object('first', [gc.func(results=[gc.I32])], [
            ('result', 0, gc.Body().op(b'\xd2').index(0, 'foo', 0)
             .op(b'\x1a\x41\x2a').end()),
        ], imports=[('foo', 0)], modern=False)
        flags = ['--wasm', '--threads=1', '--stats', '--incremental',
                 '--no-entry', '--export=result', '--allow-undefined']
        output = self.dir/'out.wasm'
        (self.dir/'scratch').mkdir()
        for step, (direct, nops, address) in enumerate([
                (False, 0, 'foo'), (False, 1, 'bar'), (True, 1, 'foo'),
                (False, 2, 'foo'), (True, 2, 'foo')]):
            body = gc.Body().op(b'\x01'*nops)
            if direct:
                body.op(b'\x41\x00\x10').index(0, 'foo', 0)
            else:
                body.op(b'\x41').index(1, address, int(address == 'bar')).op(b'\x1a')
            # Keep code_ref_funcs true in both generations: that object-wide
            # flag alone cannot prove which declarations became direct calls.
            other = gc.Body().op(b'\xd2').index(0, 'bar', 1).op(b'\x1a').end()
            edit = self.object('edit', [gc.func([gc.I32]), gc.func()], [
                ('dead', 1, body.end()), ('also_dead', 1, other),
            ], imports=[('foo', 0), ('bar', 1)], modern=False)
            def link(path, cache):
                return subprocess.run([binary, *flags, str(first), str(edit), '-o', str(path)],
                                      env=dict(os.environ, BALD_CACHE=str(cache)),
                                      capture_output=True, text=True)
            cached = link(output, self.dir/'cache')
            fresh = link(self.dir/'scratch/out.wasm', '0')
            self.assertEqual(cached.returncode, fresh.returncode, cached.stderr)
            if direct:
                self.assertNotEqual(cached.returncode, 0, cached.stderr)
                self.assertIn('function signature mismatch: foo', cached.stderr)
                self.assertIn('function signature mismatch: foo', fresh.stderr)
                self.assertNotIn('patch-link:', cached.stderr)
            else:
                self.assertEqual(cached.returncode, 0, cached.stderr)
                self.assertEqual(output.read_bytes(), (self.dir/'scratch/out.wasm').read_bytes())
                if step:
                    self.assertIn('patch-link:', cached.stderr)

    def check_link(self, objects, expected, patch, extra=()):
        flags = ['--wasm', '--threads=1', '--stats', '--incremental', '--no-entry', '--export=result', *extra, *getattr(self, 'extra_flags', [])]
        output = self.dir / 'out.wasm'
        def link(path, cache):
            p = subprocess.run([binary, *flags, *map(str, objects), '-o', str(path)],
                               env=dict(os.environ, BALD_CACHE=str(cache), DEBUGINFOD_URLS=''), capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.stderr
        log = link(output, self.dir/'cache')
        if patch:
            self.assertIn('patch-link:', log, log)
        else:
            self.assertNotIn('patch-link:', log, log)
        (self.dir/'scratch').mkdir(exist_ok=True)
        fresh = self.dir/'scratch/out.wasm'
        link(fresh, '0')
        self.assertEqual(output.read_bytes(), fresh.read_bytes())
        if '-r' in flags:
            executable = self.dir/'executable.wasm'
            p = subprocess.run([binary, '--wasm', '--no-entry', '--export=result', str(output), '-o', str(executable)], env=dict(os.environ, BALD_CACHE='0'), capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            output = executable
        self.execute(output, expected=str(expected))

    def test_struct_type_operands_follow_shifted_fields_and_slots(self):
        padding = self.object('padding', [gc.func([gc.I32] * n) for n in range(130)])
        for step, (value, nops) in enumerate([(42, 0), (43, 1), (44, 128), (42, 0)]):
            body = gc.Body().op(b'\x01'*nops+b'\x41'+gc.signed(value)+b'\xfb\x00').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
            obj = self.object('edit', [gc.STRUCT, gc.func(results=[gc.I32])], [('result', 1, body)])
            self.check_link([padding, obj], value, step > 0)

    def test_typed_locals_and_call_ref_keep_current_type_and_function_bindings(self):
        padding = self.object('padding', [gc.func([gc.I32] * n) for n in range(130)])
        for step, (value, nops) in enumerate([(42, 0), (43, 1), (44, 128), (42, 0)]):
            callee = gc.Body().op(b'\x41'+gc.signed(value)).end()
            body = gc.Body(b'\x01\x01\x63').index(6, 0).op(b'\x01'*nops+b'\xd2').index(0, 'callee', 0).op(b'\x21\x00\x20\x00\x14').index(6, 0).end()
            obj = self.object('edit', [gc.func(results=[gc.I32])], [('callee', 0, callee), ('result', 0, body)])
            self.check_link([padding, obj], value, step > 0)

    def test_type_metadata_change_replans_then_patches_the_new_generation(self):
        for step, (mutable, value) in enumerate([(0, 42), (1, 43), (1, 44), (0, 42)]):
            body = gc.Body().op(b'\x41'+gc.signed(value)+b'\xfb\x00').index(6, 0).op(b'\xfb\x02').index(6, 0).op(b'\x00').end()
            obj = self.object('edit', [b'\x5f\x01\x7f'+bytes([mutable]), gc.func(results=[gc.I32])], [('result', 1, body)])
            self.check_link([obj], value, step == 2)

    def test_runtime_segment_operands_keep_their_output_indices_after_growth(self):
        padding = self.object('padding', [gc.func([gc.I32] * n) for n in range(130)], data=[b'\x00'*4]*130)
        for step, nops in enumerate([0, 1, 128, 0]):
            body = gc.Body().op(b'\x01'*nops+b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
            obj = self.object('edit', [gc.ARRAY, gc.func(results=[gc.I32])], [('result', 1, body)], data=[b'\x2a\x00\x00\x00'])
            self.check_link([padding, obj], 42, step > 0, ['--no-gc-sections'])

    def test_partial_struct_updates(self):
        self.extra_flags = ['-r']
        self.test_struct_type_operands_follow_shifted_fields_and_slots()

    def test_partial_typed_local_updates(self):
        self.extra_flags = ['-r']
        self.test_typed_locals_and_call_ref_keep_current_type_and_function_bindings()

    def test_partial_runtime_segment_updates(self):
        self.extra_flags = ['-r']
        self.test_runtime_segment_operands_keep_their_output_indices_after_growth()

    def test_runtime_segment_binding_change_replans_then_patches(self):
        padding = self.object('padding', [gc.func()], data=[b'\x00'*4]*130)
        for step, (index, nops) in enumerate([(0, 0), (1, 1), (1, 2), (0, 0)]):
            body = gc.Body().op(b'\x01'*nops+b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(index).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
            obj = self.object('edit', [gc.ARRAY, gc.func(results=[gc.I32])], [('result', 1, body)], data=[b'\x2a\x00\x00\x00', b'\x2b\x00\x00\x00'])
            self.check_link([padding, obj], 42+index, step == 2)

    def test_element_operands_follow_merged_segment_indices(self):
        padding = self.object('padding', [gc.func([gc.I32]*n) for n in range(130)], elements=[b'\x05\x70\x00']*130)
        array = b'\x5e'+gc.ref(0)+b'\x01'
        element = b'\x05'+gc.ref(0)+b'\x01\xd2\x00\x0b'
        for step, nops in enumerate([0, 1, 128, 0]):
            body = gc.Body().op(b'\x01'*nops+b'\x41\x00\x41\x01\xfb\x0a').index(6, 1).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 1).op(b'\xd4\x14').index(6, 0).end()
            obj = self.object('edit', [gc.func(results=[gc.I32]), array], [('hidden', 0, gc.Body().op(b'\x41\x2a').end()), ('result', 0, body)], elements=[element])
            self.check_link([padding, obj], 42, step > 0, ['--no-gc-sections'])

    def test_partial_element_operands(self):
        self.extra_flags=['-r']
        self.test_element_operands_follow_merged_segment_indices()

    def test_passive_payload_updates_follow_recorded_segment_placement(self):
        padding = self.object('padding', [gc.func()], data=[b'\x00'*4]*130)
        for step, value in enumerate([42, 43, 44, 42]):
            body = gc.Body().op(b'\x41\x00\x41\x01\xfb\x09').index(6, 0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6, 0).end()
            obj = self.object('edit', [gc.ARRAY, gc.func(results=[gc.I32])], [('result', 1, body)], data=[bytes([value, 0, 0, 0])])
            self.check_link([padding, obj], value, step > 0, ['--no-gc-sections'])

    def test_unchanged_custom_function_offsets_follow_code_growth(self):
        fixed = self.object('fixed', [gc.func(), gc.func(results=[gc.I32])], [('result', 1, gc.Body().op(b'\x41\x2a').end())], imports=[('grow', 0)], offsets=[('result', 1), ('grow', -1)])
        for mode in ['', '--emit-relocs', '-r']:
            self.extra_flags=[mode] if mode else []
            for step, nops in enumerate([0, 1, 128, 0]):
                grow=self.object('grow', [gc.func()], [('grow', 0, gc.Body().op(b'\x01'*nops).end())], modern=False)
                self.check_link([grow, fixed], 42, step > 0, ['--no-gc-sections'])

    def test_function_offset_fields_move_with_changed_code_and_target_bodies(self):
        for step, nops in enumerate([0, 1, 128, 0]):
            grow=self.object('grow', [gc.func()], [('grow', 0, gc.Body().op(b'\x01'*nops).end())], modern=False)
            width=8 if gc.MEMORY64 else 4
            body=gc.Body().op(b'\x01'*nops+bytes([0x44 if gc.MEMORY64 else 0x43]))
            body.relocs.append((22 if gc.MEMORY64 else 8, len(body.data), 'target'))
            body.op(b'\x00'*width+b'\x1a\x41\x2a').end()
            fixed=self.object('fixed', [gc.func(results=[gc.I32])], [('target', 0, gc.Body().op(b'\x41\x07').end()), ('result', 0, body)], modern=False)
            # This fixture's only relocation is a function offset. Add its
            # signed zero addend to the generic fixture builder's record.
            parts=[]
            for kind, payload in gc.sections(fixed):
                if kind==0 and payload.startswith(gc.name('reloc.CODE')):
                    payload+=b'\x00'
                parts.append(gc.section(kind, payload))
            fixed.write_bytes(b'\x00asm\x01\x00\x00\x00'+b''.join(parts))
            self.check_link([grow, fixed], 42, step > 0, ['--no-gc-sections'])

    def test_function_relative_addends_follow_segment_width_edits(self):
        for mode in ['', '--emit-relocs', '-r']:
            self.extra_flags=[mode] if mode else []
            fixed=self.object('fixed', [gc.func(results=[gc.I32])], imports=[('result', 0)], data=[b'\x00'*4]*130, offsets=[('result', 13)], modern=False)
            for step, nops in enumerate([0, 2, 128, 0]):
                body=gc.Body().op(b'\x01'*nops+b'\x41\x00\x41\x01\xfb\x09').index(6,0).data_index(0).op(b'\x41\x00\xfb\x0b').index(6,0).end()
                edit=self.object('edit',[gc.ARRAY,gc.func(results=[gc.I32])],[('result',1,body)],data=[b'\x2a\x00\x00\x00'])
                self.check_link([fixed,edit],42,step>0,['--no-gc-sections'])


if __name__ == '__main__':
    unittest.main()
