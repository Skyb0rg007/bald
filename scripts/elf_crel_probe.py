"""Reject linkers that silently ignore the corpus's LLVM CREL relocations."""

from pathlib import Path
import struct
import subprocess
import tempfile


def probe_object():
    names = b"\0.data\0.crel.data\0.symtab\0.strtab\0.shstrtab\0"
    symbols = bytes(24) + struct.pack("<IBBHQQ", 1, 17, 0, 1, 8, 8)
    sections = [
        (b".data", 1, 3, bytes(16), 0, 0, 8, 0),
        (b".crel.data", 0x40000014, 0, bytes([12, 7, 1, 1, 0]), 3, 1, 1, 1),
        (b".symtab", 2, 0, symbols, 4, 1, 8, 24),
        (b".strtab", 3, 0, b"\0target\0", 0, 0, 1, 0),
        (b".shstrtab", 3, 0, names, 0, 0, 1, 0),
    ]
    data = bytearray(64)
    headers = [bytes(64)]
    for name, kind, flags, body, link, info, alignment, stride in sections:
        data.extend(bytes((-len(data)) % alignment))
        offset = len(data)
        data.extend(body)
        headers.append(struct.pack("<IIQQQQIIQQ", names.index(name + b"\0"), kind,
                                   flags, 0, offset, len(body), link, info, alignment, stride))
    data.extend(bytes((-len(data)) % 8))
    shoff = len(data)
    data.extend(b"".join(headers))
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + bytes(9),
                           1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 6, 5)
    return data


def validate_crel_support(binary, env):
    with tempfile.TemporaryDirectory(prefix="bald-crel-probe-") as tmp:
        root = Path(tmp)
        source, output = root / "probe.o", root / "probe"
        source.write_bytes(probe_object())
        result = subprocess.run([str(binary), "-m", "elf_x86_64", "-e", "target",
                                 str(source), "-o", str(output)], env=env,
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError(f"{binary}: CREL capability probe failed: {result.stderr}")
        data = output.read_bytes()
        if data[:6] != b"\x7fELF\x02\x01":
            raise RuntimeError(f"{binary}: CREL probe produced an invalid ELF")
        entry, phoff = struct.unpack_from("<QQ", data, 24)
        stride, count = struct.unpack_from("<HH", data, 54)
        for i in range(count):
            kind, _, offset, address, _, size, _, _ = struct.unpack_from(
                "<IIQQQQQQ", data, phoff + i * stride)
            site = entry - 8
            if kind == 1 and address <= site and site + 8 <= address + size:
                relocated = struct.unpack_from("<Q", data, offset + site - address)[0]
                if relocated == entry:
                    return {"status": "passed", "relocation": "CREL R_X86_64_64"}
        raise RuntimeError(f"{binary}: CREL relocation was not applied; use a current CREL-capable linker")
