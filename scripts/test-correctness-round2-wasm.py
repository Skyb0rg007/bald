#!/usr/bin/env python3
"""F955: custom coverage records retain wasm-ld's eight-byte alignment."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit


def uint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def custom(name, payload):
    content = uint(len(name)) + name + payload
    return b'\0' + uint(len(content)) + content


def payload(data, name):
    def read(at):
        value, shift = 0, 0
        while True:
            byte = data[at]; at += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                return value, at
            shift += 7
    at = 8
    while at < len(data):
        kind = data[at]; length, start = read(at + 1)
        at = start + length
        if kind == 0:
            size, body = read(start)
            if data[body:body + size] == name:
                return data[body + size:at]
    raise AssertionError(name)


class Coverage(Audit):
    def test_f955_coverage_alignment_and_other_custom_sections(self):
        objects = []
        for i, chunk in enumerate([b'abc', b'd', b'ef']):
            source = self.root / (str(i) + '.c')
            source.write_text('int function' + str(i) + '(void){return 42;}')
            obj = source.with_suffix('.o')
            self.checked(['clang', '--target=wasm32', '-c', source, '-o', obj])
            obj.write_bytes(obj.read_bytes() + custom(b'__llvm_covfun', chunk) + custom(b'ordinary', chunk))
            objects.append(obj)
        for reference in [True, False]:
            result, output = self.link('wasm-ld', objects, ['--no-entry', '--no-gc-sections'], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(payload(output.read_bytes(), b'__llvm_covfun'), b'abc' + bytes(5) + b'd' + bytes(7) + b'ef')
            self.assertEqual(payload(output.read_bytes(), b'ordinary'), b'abcdef')


if __name__ == '__main__':
    Coverage.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
