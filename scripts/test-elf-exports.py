#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Regression: GNU-unique binding and IFUNC type must not depend on OSABI presentation."""

import pathlib
import struct
import tempfile
import unittest
from elf_exports import dynamic_exports


class ExportTests(unittest.TestCase):
    def test_bindings_visibility_endianness_and_osabi(self):
        for wide in (False, True):
            for endian in ("<", ">"):
                for abi in (0, 3):
                    with (
                        self.subTest(wide=wide, endian=endian, abi=abi),
                        tempfile.TemporaryDirectory() as tmp,
                    ):
                        data = bytearray(1024)
                        data[:8] = b"\x7fELF" + bytes(
                            [2 if wide else 1, 1 if endian == "<" else 2, 1, abi]
                        )
                        shfmt = endian + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
                        shsize = struct.calcsize(shfmt)
                        hdrfmt = endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH")
                        struct.pack_into(
                            hdrfmt,
                            data,
                            16,
                            3,
                            62,
                            1,
                            0,
                            0,
                            128,
                            0,
                            64 if wide else 52,
                            0,
                            0,
                            shsize,
                            3,
                            0,
                        )
                        strings = b"\0global\0unique\0weak\0hidden\0local\0undefined\0protected\0ifunc\0"
                        data[400 : 400 + len(strings)] = strings
                        stride = 24 if wide else 16
                        struct.pack_into(
                            shfmt,
                            data,
                            128 + shsize,
                            0,
                            3,
                            0,
                            0,
                            400,
                            len(strings),
                            0,
                            0,
                            1,
                            0,
                        )
                        struct.pack_into(
                            shfmt,
                            data,
                            128 + 2 * shsize,
                            0,
                            11,
                            0,
                            0,
                            512,
                            9 * stride,
                            1,
                            0,
                            8,
                            stride,
                        )
                        for i, (name, bind, vis, ndx) in enumerate(
                            [
                                ("global", 1, 0, 1),
                                ("unique", 10, 0, 1),
                                ("weak", 2, 0, 1),
                                ("hidden", 1, 2, 1),
                                ("local", 0, 0, 1),
                                ("undefined", 1, 0, 0),
                                ("protected", 1, 3, 1),
                                ("ifunc", 1, 0, 1),
                            ],
                            1,
                        ):
                            off = strings.index(name.encode() + b"\0")
                            info = bind << 4 | (10 if name == "ifunc" else 1)
                            values = (
                                (off, info, vis, ndx, 0, 4)
                                if wide
                                else (off, 0, 4, info, vis, ndx)
                            )
                            struct.pack_into(
                                endian + ("IBBHQQ" if wide else "IIIBBH"),
                                data,
                                512 + i * stride,
                                *values,
                            )
                        path = pathlib.Path(tmp) / "test.elf"
                        path.write_bytes(data)
                        self.assertEqual(
                            dynamic_exports(path),
                            {"global", "unique", "weak", "protected", "ifunc"},
                        )


if __name__ == "__main__":
    unittest.main()
