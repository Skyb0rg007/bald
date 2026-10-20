"""Functionally check requested identical-code folding before comparing work."""

from pathlib import Path
import struct
import subprocess
import tempfile


def probe_object():
    # The entry stores relocated pointers to two identical executable sections.
    # Reading those pointers works even when a linker omits folded symbol aliases.
    names = (b"\0.text.start\0.text.probe_a\0.text.probe_b\0.rela.text.start"
             b"\0.symtab\0.strtab\0.shstrtab\0")
    strings = b"\0_start\0__bald_icf_probe_a\0__bald_icf_probe_b\0"
    symbols = bytes(24)
    for name, section, size in [(b"_start", 1, 16),
                                (b"__bald_icf_probe_a", 2, 1),
                                (b"__bald_icf_probe_b", 3, 1)]:
        symbols += struct.pack("<IBBHQQ", strings.index(name + b"\0"),
                               18, 0, section, 0, size)
    relocations = (struct.pack("<QQq", 0, (2 << 32) | 1, 0)
                   + struct.pack("<QQq", 8, (3 << 32) | 1, 0))
    sections = [
        (b".text.start", 1, 6, bytes(16), 0, 0, 1, 0),
        (b".text.probe_a", 1, 6, b"\xc3", 0, 0, 1, 0),
        (b".text.probe_b", 1, 6, b"\xc3", 0, 0, 1, 0),
        (b".rela.text.start", 4, 0, relocations, 5, 1, 8, 24),
        (b".symtab", 2, 0, symbols, 6, 1, 8, 24),
        (b".strtab", 3, 0, strings, 0, 0, 1, 0),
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
                           1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 8, 7)
    return data


def symbol_values(path):
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise RuntimeError("ICF probe produced an invalid ELF")
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    loads = []
    for index in range(count):
        kind, _, offset, address, _, size, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * stride)
        if kind == 1:
            loads.append((offset, address, size))

    def read(address, length):
        for offset, start, size in loads:
            if start <= address and address + length <= start + size:
                return data[offset + address - start:offset + address - start + length]
        raise RuntimeError("ICF probe address is not file-backed")

    a, b = struct.unpack("<QQ", read(entry, 16))
    if not a or not b or read(a, 1) != b"\xc3" or read(b, 1) != b"\xc3":
        raise RuntimeError("ICF probe function relocations were not applied")
    return {"__bald_icf_probe_a": a, "__bald_icf_probe_b": b}


def validate_icf_support(binary, env):
    with tempfile.TemporaryDirectory(prefix="bald-icf-probe-") as temporary:
        root = Path(temporary)
        source, output = root / "probe.o", root / "probe"
        source.write_bytes(probe_object())
        command = [str(binary), "-m", "elf_x86_64", "-e", "_start", "--icf=all",
                   str(source), "-o", str(output)]
        probe_env = dict(env)
        probe_env["BALD_CACHE"] = "0"
        result = subprocess.run(command, env=probe_env, capture_output=True,
                                text=True, timeout=30)
        # Stable receipts are also part of the benchmark's resume contract.
        report = {
            "feature": "--icf=all",
            "command": [argument.replace(str(root), "<probe>") for argument in command],
            "exit_code": result.returncode,
            "stderr": result.stderr.replace(str(root), "<probe>"),
        }
        if result.returncode:
            report.update(status="unsupported", reason="ICF probe link failed")
            return report
        values = symbol_values(output)
        folded = values["__bald_icf_probe_a"] == values["__bald_icf_probe_b"]
        report.update(status="passed" if folded else "unsupported", addresses=values)
        if not folded:
            report["reason"] = "Requested identical executable sections were not folded"
        return report
