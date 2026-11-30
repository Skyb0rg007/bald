"""Adapted assertions for SDK-free source fixtures from Apple's ld64 suite.

No original Makefile or platform helper is reported as having passed.
Each function names the assertion carried over and any narrower scope.
"""

from ld64_cross_support import require


def alias_basic(r):
    """Alias visibility and dead stripping; execute the original mymain body."""
    main = r.cc("main.c")
    unused = r.variant == "unused-alias"
    aliases = r.cc("aliases.s", f"-DUNUSED_ALIAS={int(unused)}")
    image = r.link([main, aliases], ["-dead_strip"] if unused else [])
    require("_barHidden" not in image.symbols or not image.symbols["_barHidden"]["kind"] & 1,
            "private alias became external")
    if unused:
        r.absent(image, "_barAlt", "_unusedAlias")
    r.runtime(image, 1)


def archive_force_load(r):
    """The forced archive contributes foo/bar; the unused archive contributes nothing."""
    first = r.archive("libfoobar.a", [r.cc("foo.c"), r.cc("bar.c")])
    second = r.archive("libbazbat.a", [r.cc("baz.c"), r.cc("bat.c")])
    image = r.link([r.cc("main.c"), second], ["-force_load", str(first)])
    r.present(image, "_foo", "_bar")
    r.absent(image, "_baz", "_bat")
    r.runtime(image)


def archive_order(r):
    """Retain the exact archive member order asserted by the upstream fixture."""
    foo = r.archive("libfoo.a", [r.cc(name + ".c") for name in ("foo", "foo2", "foo3")])
    bar = r.archive("libbar.a", [r.cc(name + ".c") for name in ("bar3", "bar2", "bar")])
    image = r.link([r.cc("main.c"), bar, foo])
    actual = sorted((name for name in image.symbols if name.startswith(("_foo", "_bar"))), key=image.value)
    expected = (r.fixture.original / "expected.order").read_text().splitlines()
    require(actual == expected, f"archive function order {actual}, expected {expected}")
    r.runtime(image)


def commons_order(r):
    """Concrete BSS before commons, then the fixture's exact common-symbol order."""
    objects = [r.cc(name) for name in ("main.c", "foo.c", "bar.c")]
    image = r.link([*objects, r.cc("baz.c", "-fno-common")])
    actual = sorted((name for name in image.symbols if name.endswith("_common")), key=image.value)
    expected = (r.fixture.original / "expected.order").read_text().splitlines()
    require(actual == expected, f"common order {actual}, expected {expected}")
    r.runtime(image)


def commons_alignment(r):
    """Check the requested alignment in final output; upstream also checks -r."""
    image = r.link([r.cc("foo.s")], dylib=True)
    for name, alignment in (("_mycomm64aligned", 64), ("_mycomm16kaligned", 16384)):
        require(image.value(name) % alignment == 0, f"{name} lost alignment {alignment}")


def dead_strip(r):
    """Executable/export-list roots versus the public exports of a dylib."""
    objects = [r.cc("main.c"), r.cc("deadwood.c")]
    if r.variant == "executable":
        image = r.link(objects, ["-dead_strip"])
        r.absent(image, "_dead_wood", "_dead_door_knob")
        r.runtime(image)
    elif r.variant == "export-list":
        image = r.link(objects, ["-dead_strip", "-exported_symbols_list",
                               str(r.fixture.directory / "source/main.exp")], dylib=True)
        r.absent(image, "_dead_wood", "_dead_door_knob")
    else:
        image = r.link(objects, ["-dead_strip"], dylib=True)
        r.present(image, "_dead_door_knob")
        r.absent(image, "_dead_wood")


def dead_strip_archive(r):
    """Extract an archive member defining a needed function and a COMMON."""
    library = r.archive("libfoo.a", [r.cc("foo.c")])
    image = r.link([r.cc("main.c"), library], ["-dead_strip"])
    r.present(image, "_foo", "_my_common")
    r.runtime(image)


def dead_strip_weak(r):
    """A no-dead-strip weak hidden symbol survives coalescing exactly once."""
    library = r.archive("libbaz.a", [r.cc("baz.c")])
    image = r.link([r.cc("main.c"), r.cc("foo.c"), library], ["-dead_strip"])
    r.present(image, "_hidden")
    # The image reader rejects duplicate-symbol ambiguity through the nm check.
    output = r.fixture.command(["llvm-nm", "-j", image.path], r.log)
    require(output.splitlines().count("_hidden") == 1, "hidden weak definition duplicated")
    r.runtime(image)


def long_sections(r):
    """Preserve the long section names and each assembly symbol's segment."""
    image = r.link([r.cc(name) for name in ("main.c", "a.s", "c.s", "b.s")])
    for letter in "abc":
        section = "__" + letter * 14
        for suffix, segment in (("t", "__TEXT"), ("d", "__DATA")):
            require(image.symbol_section("_" + letter + suffix) == (segment, section), "wrong long section identity")
    r.runtime(image)


def section_labels(r):
    """Resolve section$start/end and execute the original loop over that range."""
    image = r.link([r.cc("main.c")])
    section = image.sections["__DATA", "__my"]
    require(section["size"] == 16, "custom section lost a struct")
    r.runtime(image)


def zero_fill(r):
    """Keep BSS as zero-fill, then run the original stores into static arrays."""
    image = r.link([r.cc("test.c")])
    bss = [section for section in image.sections.values() if section["flags"] & 0xff == 1]
    require(sum(section["size"] for section in bss) >= 12 * 256 * 4, "zero-fill storage missing")
    r.runtime(image)


def uuid(r):
    """The upstream no-uuid case actually asserts UUID presence with debug info."""
    image = r.link([r.cc("foo.c", "-gdwarf-2")])
    require(0x1b in image.commands, "LC_UUID missing")
    r.runtime(image)


def align_modulus(r):
    """The _b symbol must retain its input alignment modulus of 3 modulo 16."""
    image = r.link([r.cc("foo.c"), r.cc("align.s")], ["-dead_strip", "-exported_symbols_list",
                   str(r.fixture.directory / "source/foo.exp")], dylib=True)
    require(image.value("_b") % 16 == 3, "_b lost its alignment modulus")
    r.runtime(image, 6, "_foo")


def cstring_custom(r):
    """Custom cstrings remain separate from standard strings in final dylibs."""
    # The pinned Apple linker used separate namespaces by default.
    image = r.link([r.cc("foo.s"), r.cc("bar.s")], ["--separate-cstring-literal-sections"], dylib=True)
    for name, size in (("__cstring", 13), ("__mystring", 15)):
        section = image.sections["__TEXT", name]
        require(section["size"] == size, f"{name} size {section['size']}, expected {size}")
        require(section["flags"] & 0xff == 2, f"{name} lost cstring type")


def weak_flags(r):
    """Assert MH_WEAK_DEFINES for visible, hidden and compiler-local weak defs."""
    source, flags, expected = {
        "visible": ("main.c", [], True), "hidden": ("main.c", ["-exported_symbol", "_main"], False),
        "explicit-export": ("main.c", ["-exported_symbol", "_my_weak"], True),
        "compiler-local": ("main-strip-weak.c", [], False)}[r.variant]
    image = r.link([r.cc(source)], flags)
    require(bool(image.flags & 0x8000) == expected, f"wrong MH_WEAK_DEFINES for {source} {flags}")
    r.runtime(image)


def filelist(r):
    """Absolute, base-directory and comma-containing filelists, plus dependency info."""
    objectfile = r.cc("hello.c")
    name = r.variant
    content = objectfile.name if name == "relative" else str(objectfile)
    suffix = "," + str(objectfile.parent) if name == "relative" else ""
    file = r.directory / name
    file.write_text(content + "\n")
    flags = ["-filelist", str(file) + suffix]
    if name == "with,comma":
        flags += ["-dependency_info", str(r.directory / "dependencies")]
    image = r.link([], flags)
    r.runtime(image)
    if name == "with,comma":
        require(b"with,comma" in (r.directory / "dependencies").read_bytes(), "filelist absent from dependency info")


def absolute(r):
    """Keep the absolute symbol's value/type; main intentionally dereferences it, so do not run it."""
    image = r.link([r.cc("main.c"), r.cc("abs.s")])
    require(image.value("_myAbs") == 0x102345678, "absolute value changed")
    require(image.symbols["_myAbs"]["kind"] & 0xe == 2, "absolute symbol lost N_ABS")


def large_bss(r):
    """Check >4 GiB zero-fill without allocating that virtual memory in Unicorn."""
    require(r.arch == "x86_64", "upstream assembly contains only an x86-64 body")
    image = r.link([r.cc("test.s")], dylib=True)
    require(sum(s["size"] for s in image.sections.values() if s["flags"] & 0xff == 1) > 6000000000,
            "large zero-fill truncated")
    require(len(image.data) < 1024 * 1024, "zero-fill unnecessarily materialized in file")


def cstring_labels(r):
    """Final cstring labels must not leak weak/private coalescing attributes."""
    image = r.link([r.cc("foo.c"), r.cc("bar.c")], dylib=True)
    labels = [symbol for name, symbol in image.symbols.items()
              if image.symbol_section(name) == ("__TEXT", "__cstring")]
    require(len(labels) <= 1, f"too many surviving cstring labels: {len(labels)}")
    require(not any(symbol["desc"] & 0x80 for symbol in labels), "cstring label became weak")


CASES = {
    "alias-basic": alias_basic, "archive-force-load": archive_force_load, "archive-order": archive_order,
    "commons-order": commons_order, "commons-alignment": commons_alignment,
    "dead_strip": dead_strip, "dead_strip-archive": dead_strip_archive,
    "dead_strip-weak-coalesce": dead_strip_weak, "section-names-long": long_sections,
    "section-labels": section_labels, "zero-fill": zero_fill, "no-uuid": uuid,
    "align-modulus": align_modulus, "cstring-custom-section": cstring_custom,
    "weak-def-flag": weak_flags, "filelist": filelist, "absolute-symbol": absolute,
    "large-bss": large_bss, "cstring-labels": cstring_labels,
}

# Keep independently checkable assertions separate: one unsupported reference
# variant must not hide a Bald regression in a sibling variant.
VARIANTS = {"alias-basic": ("basic", "unused-alias"),
            "dead_strip": ("executable", "export-list", "public-dylib"),
            "weak-def-flag": ("visible", "hidden", "explicit-export", "compiler-local"),
            "filelist": ("absolute", "relative", "with,comma")}
