"""Compare ELF relinks without confusing owned patch reserves with corruption.

In-place patches and full links retain their byte oracle. Re-placing patches
may change layout, as documented in docs/elf-incremental.md; compare their
loader-facing facts and global names, independently validate both images, and
compare their execution separately. This follows the Rust loader_view oracle.
"""

from pathlib import Path
import struct

from elf_facts import DT_STRING, DT_VALUE, Elf, NotElf
from elf_verify import check


class Mismatch(Exception):
    pass


def _symbols(elf, dynamic=False):
    kind = 11 if dynamic else 2
    table = next((s for s in elf.sections if s["type"] == kind), None)
    return elf.symbols(table)[1:] if table else []


def global_symbols(elf):
    # A re-place may retain collected definitions and old visibility marks.
    # Every name a scratch link keeps must still have its type and binding.
    return {(s["name"], s["type"], s["bind"], s["shndx"] != 0)
            for s in _symbols(elf) if s["name"] and s["bind"] in (1, 2, 10)}


def loader_view(elf):
    facts = {("header", elf.is64, elf.e, elf.type, elf.machine,
              elf.flags, elf.osabi, bool(elf.entry))}
    versions = elf.versions()
    versym = next((s for s in elf.sections if s["type"] == 0x6FFFFFFF), None)
    dynamic = _symbols(elf, True)
    for i, symbol in enumerate(dynamic, 1):
        version = elf.u("H", versym["offset"] + 2 * i)[0] if versym else 0
        version_name = versions.get(version & 0x7FFF, "")
        size = symbol["size"] if symbol["shndx"] and not (
            elf.machine == 243 and symbol["type"] == 2) else None
        facts.add(("dynamic symbol", symbol["name"], symbol["type"],
                   symbol["bind"], symbol["vis"], symbol["shndx"] != 0,
                   size, version_name, bool(version & 0x8000)))
    # Table addresses/sizes and whether an import is bound lazily are layout.
    layout_tags = {2, 3, 20, 23, 0x6FFFFFF9, 0x6FFFFFFA}
    valued_tags = set(DT_VALUE) | {27, 28, 33}  # constructor array lengths
    for section in elf.sections:
        if section["type"] == 6:
            strings = elf.sections[section["link"]]
            size, fmt = (16, "qQ") if elf.is64 else (8, "iI")
            for offset in range(section["offset"], section["offset"] + section["size"], size):
                tag, value = elf.u(fmt, offset)
                if tag == 0:
                    break
                if tag in DT_STRING:
                    facts.add(("dynamic", tag, elf.cstr(strings["offset"] + value)))
                elif tag in valued_tags:
                    facts.add(("dynamic", tag, value))
                elif tag not in layout_tags:
                    facts.add(("dynamic", tag))
        elif section["type"] == 0x6FFFFFFE:
            strings = elf.sections[section["link"]]
            offset = section["offset"]
            for _ in range(section["info"]):
                _, count, name, aux, next_record = elf.u("HHIII", offset)
                library = elf.cstr(strings["offset"] + name)
                entry = offset + aux
                for _ in range(count):
                    _, flags, _, name, next_aux = elf.u("IHHII", entry)
                    facts.add(("version", library, elf.cstr(strings["offset"] + name), flags))
                    if not next_aux:
                        break
                    entry += next_aux
                if not next_record:
                    break
                offset += next_record
        elif section["type"] in (4, 9) and section["flags"] & 2:
            symbols = elf.symbols(elf.sections[section["link"]])
            for _, kind, symbol, _ in elf.relocations(section):
                name = symbols[symbol]["name"] if symbol < len(symbols) else ""
                if name:
                    copy = kind == {62: 5, 183: 1024, 243: 4}.get(elf.machine)
                    facts.add(("relocation binds", name, copy))
                elif kind == {62: 37, 183: 1032, 243: 58}.get(elf.machine):
                    facts.add(("indirect function",))
        elif section["type"] == 7 and section["flags"] & 2:
            offset, end = section["offset"], section["offset"] + section["size"]
            alignment = max(4, section["align"])
            while offset + 12 <= end:
                namesize, size, kind = elf.u("III", offset)
                name_start = offset + 12
                body = (name_start + namesize + alignment - 1) & -alignment
                # Build IDs describe the different bytes of each valid layout.
                name = elf.data[name_start:name_start + namesize]
                value = b"" if name.startswith(b"GNU") and kind == 3 else elf.data[body:body + size]
                facts.add(("note", name, kind, value))
                offset = (body + size + alignment - 1) & -alignment
    for segment in elf.segments:
        kind = segment["type"]
        if kind == 7:
            facts.add(("TLS", segment["memsz"], segment["align"]))
        elif kind == 0x6474E551:
            facts.add(("stack", segment["flags"]))
        elif kind in {2, 3, 0x6474E550, 0x6474E552, 0x6474E553}:
            facts.add(("segment", kind))
            if kind == 3:
                facts.add(("interpreter", elf.data[segment["offset"]:
                           segment["offset"] + segment["filesz"]]))
    return facts


def _symbol_bytes(elf, symbol):
    section = elf.sections[symbol["shndx"]]
    if section["type"] == 8:
        return bytes(symbol["size"])
    start = section["offset"] + symbol["value"] - section["addr"]
    return elf.data[start:start + symbol["size"]]


def compare_images(patched, fresh, *, byte_identity, data_symbols=None):
    patched, fresh = Path(patched), Path(fresh)
    contents = [path.read_bytes() for path in (patched, fresh)]
    if byte_identity and contents[0] != contents[1]:
        raise Mismatch("byte-preserving relink differs from its scratch link")
    images = []
    for path, data in zip((patched, fresh), contents):
        try:
            images.append(Elf(data))
            problems = check(path)
        except (NotElf, struct.error, IndexError, KeyError, ZeroDivisionError) as error:
            raise Mismatch(f"invalid ELF {path.name}: {type(error).__name__}: {error}") from error
        if problems is None or problems:
            raise Mismatch(f"invalid ELF {path.name}: {problems!r}")
    actual, expected = map(loader_view, images)
    missing = expected - actual
    extra = actual - expected
    if missing or extra:
        raise Mismatch(f"loader facts differ: missing {sorted(missing, key=repr)!r}; extra {sorted(extra, key=repr)!r}")
    missing = global_symbols(images[1]) - global_symbols(images[0])
    if missing:
        raise Mismatch(f"scratch global symbols missing or changed: {sorted(missing)!r}")
    for name, alignment in (data_symbols or {}).items():
        symbols = [{s["name"]: s for s in _symbols(elf)} for elf in images]
        if name not in symbols[1]:  # A scratch GC link may collect unused data.
            continue
        if name not in symbols[0]:
            raise Mismatch(f"missing data symbol {name}")
        for elf, table in zip(images, symbols):
            if table[name]["value"] % alignment:
                raise Mismatch(f"data symbol {name} lost alignment {alignment}")
        if _symbol_bytes(images[0], symbols[0][name]) != _symbol_bytes(images[1], symbols[1][name]):
            raise Mismatch(f"data symbol {name} differs from the scratch link")


def compare_execution(actual, expected):
    for label, result in (("cached", actual), ("scratch", expected)):
        if result.returncode < 0:
            raise Mismatch(f"{label} program died with signal {-result.returncode}")
    def outcome(result):
        return result.returncode, result.stdout, result.stderr
    if outcome(actual) != outcome(expected):
        raise Mismatch(f"execution differs: cached {outcome(actual)!r}; scratch {outcome(expected)!r}")
