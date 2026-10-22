"""Boundary controls for defects uncovered by gold companion tests."""
import struct

from gold_semantic_support import require, section, symbols


def ordering_barriers(c):
    obj = c.compile(''.join(f'.section .part.{name},"a",@progbits\n.byte {value}\n'
                           for name, value in zip("abcd", [1, 2, 3, 4])) +
                    '.text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n'
                    '.section .note.GNU-stack,"",@progbits\n', name="barriers.s")
    script = c.output / "barriers.lds"
    script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } '
                      '.out : { *(.part.a .part.b) mark = .; BYTE(0x77); . = ALIGN(8); *(.part.c .part.d) } }')
    order = c.output / "order.txt"
    order.write_text(".part.d\n.part.b\n.part.c\n.part.a\n")
    image = c.output / "barriers"
    c.ld([obj, "-T", script, "--section-ordering-file=" + str(order), "-o", image])
    e = c.elf(image); s = section(e, ".out"); body = e.body(s)
    require(body[:3] == bytes([2, 1, 0x77]) and body[-2:] == bytes([4, 3]),
            "section ordering crossed a script assignment/data/alignment barrier")
    require(symbols(e)["mark"]["value"] == s["addr"] + 2, "script assignment moved")
    require((s["addr"] + len(body) - 2) % 8 == 0, "script alignment moved")
    c.inspect(image); c.execute(image)


def legacy_twins(c):
    for reverse in [False, True]:
        for size in [1, 2]:
            legacy = c.compile('.section .gnu.linkonce.t.foo,"ax",@progbits\n'
                               '.weak foo\nfoo: .Lcopy: .byte 0xc3\n'
                               '.section .debug_semantic,"",@progbits\n.quad .Lcopy\n'
                               '.section .note.GNU-stack,"",@progbits\n', name="legacy.s")
            modern = c.compile('.section .text.foo,"axG",@progbits,foo,comdat\n'
                               '.weak foo\nfoo: .Lcopy: .byte 0xc3\n' + ('.byte 0x90\n' if size == 2 else '') +
                               '.section .debug_semantic,"",@progbits\n.quad .Lcopy\n'
                               '.section .note.GNU-stack,"",@progbits\n', name="modern.s")
            inputs = [modern, legacy] if reverse else [legacy, modern]
            for partial in [False, True]:
                objects = inputs
                if partial:
                    combined = c.output / "combined.o"
                    c.ld(["-r", *inputs, "-o", combined]); objects = [combined]
                image = c.output / f"twins-{reverse}-{size}-{partial}"
                c.ld(["-e", "foo", *objects, "-o", image])
                e = c.elf(image); address = symbols(e)["foo"]["value"]
                values = struct.unpack("<QQ", e.body(section(e, ".debug_semantic")))
                require(values[0] == address, "surviving section's debug address changed")
                require(values[1] == (address if size == 1 else 0),
                        "discarded copy must follow a same-size twin only")
    # An unrelated legacy section must not relax the name-matching rule
    # between two ordinary COMDAT copies with different member names.
    other = c.compile('.section .gnu.linkonce.t.other,"ax",@progbits\n.weak other\nother: ret\n', name="other.s")
    inputs = [other]
    for name in ["alpha", "beta"]:
        inputs.append(c.compile(f'.section .text.{name},"axG",@progbits,foo,comdat\n'
                                '.weak foo\nfoo: .Lcopy: ret\n'
                                '.section .debug_semantic,"",@progbits\n.quad .Lcopy\n', name=name+".s"))
    image = c.output / "unrelated"
    c.ld(["-e", "foo", *inputs, "-o", image])
    e = c.elf(image)
    require(struct.unpack("<QQ", e.body(section(e, ".debug_semantic"))) == (symbols(e)["foo"]["value"], 0),
            "unrelated legacy section caused a false COMDAT twin")
    c.observations.append({"controls": "legacy/group in both orders, direct/partial, equal/different size; unrelated legacy signature"})
