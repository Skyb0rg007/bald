//! PowerPC edge cases built from assembly alone (clang as the assembler),
//! each checked against what GNU ld and lld produce and, where qemu is
//! installed, run.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LE: &[&str] = &["-target", "powerpc64le-linux-gnu"];

fn ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for PowerPC fixtures");
        false
    }
}

/// Link with bald as GNU ld or, with `lld`, as ld.lld.
fn link(t: &TestDir, lld: bool, objects: &[&Path], flags: &[&str]) -> (PathBuf, Output) {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    let image = t.path(if lld { "image.lld" } else { "image" });
    let output = Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "--threads=1"])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    (image, output)
}

fn success((image, out): (PathBuf, Output)) -> PathBuf {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    image
}

/// The exit status of a static program under qemu, or `None` when qemu is
/// not installed. A program killed by a signal fails the test.
fn run(qemu: &str, args: &[&str], image: &Path) -> Option<i32> {
    let Ok(output) = Command::new(qemu).args(args).arg(image).output() else {
        eprintln!("skipping run: {qemu} not installed");
        return None;
    };
    let code = output.status.code();
    assert!(code.is_some(), "{} died: {}", image.display(), String::from_utf8_lossy(&output.stderr));
    code
}

fn words_le(image: &Path, va: u64, count: usize) -> Vec<u32> {
    read_at_va(image, va, count * 4).chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect()
}

#[test]
fn tls_relaxation_preserves_the_argument_setup_register() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, qemu, big_endian) in
        [("powerpc64le-linux-gnu", "qemu-ppc64le-static", false), ("powerpc64-linux-gnu", "qemu-ppc64-static", true)]
    {
        for (model, extra) in [("tlsgd", ""), ("tlsld", "addi 3,3,tv@dtprel\n")] {
            for prefixed in [false, true] {
                let (setup, call) = if prefixed {
                    (format!("pla 4,tv@got@{model}@pcrel"), "__tls_get_addr@notoc")
                } else {
                    (format!("addis 4,2,tv@got@{model}@ha\naddi 4,4,tv@got@{model}@l"), "__tls_get_addr")
                };
                let object = clang_object(
                    &t.path("hoisted-tls.s"),
                    &format!(
                        ".abiversion 2\n.text\n.globl _start\n_start:\n\
                 lis 13,storage@ha\naddi 13,13,storage@l\naddi 13,13,0x7000\n\
                 lis 2,.TOC.@ha\naddi 2,2,.TOC.@l\nli 4,0\n\
                 {setup}\nmr 3,4\nbl {call}(tv@{model})\nnop\n{extra}\
                 lwz 3,0(3)\nli 0,1\nsc\n\
                 .section .tdata,\"awT\",@progbits\n.balign 8\n.type tv,@tls_object\ntv: .long 37\n\
                 .data\n.balign 8\nstorage: .long 37\n.section .note.GNU-stack,\"\",@progbits\n"
                    ),
                    &["-target", target, "-mcpu=power10"],
                );
                for lld in [false, true] {
                    let image = success(link(&t, lld, &[&object], &["-static"]));
                    let start = sym_addr(&image, "_start");
                    let bytes = read_at_va(&image, start + 28, 4).try_into().unwrap();
                    let setup = if big_endian { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
                    assert_eq!(setup >> 16, if prefixed { 0x388d } else { 0x3c8d }, "{model}: expected r4,r13");
                    if let Some(code) = run(qemu, &["-cpu", "power10"], &image) {
                        assert_eq!(code, 37, "{model}");
                    }
                }
            }
        }
    }
}

#[test]
fn got_addends_apply_to_the_stored_address_and_dtp_offset() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, qemu) in
        [("powerpc64le-linux-gnu", "qemu-ppc64le-static"), ("powerpc64-linux-gnu", "qemu-ppc64-static")]
    {
        for tls in [false, true] {
            for addend in [-8, 0, 8] {
                let kind = if tls { "@dtprel" } else { "" };
                let base = if tls { "add 3,3,13\naddi 3,3,0x1000\n" } else { "" };
                let data = if tls {
                    ".section .tdata,\"awT\",@progbits\n.balign 8\n.long 37,99\n\
                     .type value,@tls_object\nvalue: .long 37,99,37,99\n\
                     .data\n.balign 8\nstorage: .long 37,99,37,99,37,99\n"
                } else {
                    ".data\n.balign 8\nstorage: .long 37,99\nvalue: .long 37,99,37,99\n"
                };
                let object = clang_object(
                    &t.path("got-addend.s"),
                    &format!(
                        ".abiversion 2\n.text\n.globl _start\n_start:\n\
                         lis 13,storage@ha\naddi 13,13,storage@l\naddi 13,13,0x7000\n\
                         lis 2,.TOC.@ha\naddi 2,2,.TOC.@l\n\
                         addis 3,2,value@got{kind}@ha+({addend})\n\
                         ld 3,value@got{kind}@l+({addend})(3)\n{base}\
                         lwz 3,0(3)\nli 0,1\nsc\n{data}\
                         .section .note.GNU-stack,\"\",@progbits\n"
                    ),
                    &["-target", target],
                );
                for lld in [false, true] {
                    for partial in [false, true] {
                        let combined = t.path("combined.o");
                        let input = if partial {
                            let program = if lld { "--personality=lld" } else { "--personality=gnu" };
                            let output = Command::new(bald_executable())
                                .env("BALD_CACHE", "off")
                                .args([program, "-r", "-o"])
                                .arg(&combined)
                                .arg(&object)
                                .output()
                                .unwrap();
                            assert!(output.status.success(), "{output:?}");
                            &combined
                        } else {
                            &object
                        };
                        let image = success(link(&t, lld, &[input], &["-static", "--no-toc-optimize"]));
                        if let Some(code) = run(qemu, &[], &image) {
                            assert_eq!(code, 37, "{target} tls={tls} A={addend} lld={lld} partial={partial}");
                        }
                    }
                }
            }
        }
    }
}

/// `pld rt, sym@got@pcrel+4` asks for the word at `sym+4`, which no GOT slot
/// holds: like GNU ld and lld, the load becomes `paddi rt, sym+4@pcrel`
/// rather than a load from four bytes past the symbol's slot.
#[test]
fn got_pcrel34_with_an_addend_addresses_the_symbol_directly() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("start.s"),
        ".abiversion 2\n.text\n.globl _start\n_start:\n\
         pld 6, dd@got@pcrel+4\nlwz 3, 0(6)\npld 7, dd@got@pcrel\nlwz 4, 0(7)\n\
         add 3, 3, 4\nli 0, 1\nsc\n\
         .data\n.globl dd\ndd: .long 16, 32\n",
        &[LE, &["-mcpu=power10"]].concat(),
    );
    for (lld, flags) in [(false, &[][..]), (false, &["-pie"]), (true, &[])] {
        let image = success(link(&t, lld, &[&object], flags));
        let start = sym_addr(&image, "_start");
        let words = words_le(&image, start, 2);
        // paddi 6, 0, disp, 1
        assert_eq!(words[0] & 0xfffc_0000, 0x0610_0000, "{flags:?}: {words:x?}");
        assert_eq!(words[1] & 0xffff_0000, 0x38c0_0000, "{flags:?}: {words:x?}");
        let disp = (u64::from(words[0] & 0x3_ffff) << 16) | u64::from(words[1] & 0xffff);
        assert_eq!(start + disp, sym_addr(&image, "dd") + 4, "{flags:?}");
        // The plain GOT load stays a load.
        let plain = words_le(&image, start + 12, 2);
        assert_eq!(plain[1] & 0xfc00_0000, 0xe400_0000, "{flags:?}: {plain:x?}");
        if flags.is_empty()
            && let Some(code) = run("qemu-ppc64le-static", &["-cpu", "power10"], &image)
        {
            assert_eq!(code, 48);
        }
    }
}

/// TOC-relative references measure from `.got` + 0x8000 even when nothing
/// needs a GOT slot or names `.TOC.`: the link still has a `.got`, as with
/// GNU ld and lld, and a kernel-style script that gathers `.toc` into it
/// and points r2 at its start + 0x8000 runs.
#[test]
fn toc_relative_references_alone_give_the_link_a_got() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("toc.s"),
        ".abiversion 2\n.text\n.globl _start\n_start:\n\
         lis 2, (__toc_start+0x8000)@highest\nori 2, 2, (__toc_start+0x8000)@higher\n\
         rldicr 2, 2, 32, 31\noris 2, 2, (__toc_start+0x8000)@h\n\
         ori 2, 2, (__toc_start+0x8000)@l\n\
         addis 4, 2, .LC0@toc@ha\nld 4, .LC0@toc@l(4)\nlwz 3, 0(4)\n\
         addis 4, 2, v2@toc@ha\nlwz 4, v2@toc@l(4)\nadd 3, 3, 4\nli 0, 1\nsc\n\
         .section .toc,\"aw\"\n.LC0: .tc v[TC], v\n\
         .data\nv: .long 40\nv2: .long 2\n",
        LE,
    );
    let script = t.path("kernel.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x10000000;\n  .text : { *(.text) }\n  . = ALIGN(0x10000);\n  \
         .data : { *(.data) }\n  .got ALIGN(256) : { __toc_start = .; *(.got) *(.toc) }\n}\n",
    )
    .unwrap();
    for lld in [false, true] {
        let image = success(link(&t, lld, &[&object], &["-T", script.to_str().unwrap()]));
        let sections = readelf_stdout(&["-SW"], &image);
        assert!(sections.contains(" .got "), "{sections}");
        let start = sym_addr(&image, "_start");
        // `addis 4, 2, hi; ld 4, lo(4)` reaches `.LC0` from the TOC base.
        let words = words_le(&image, start + 20, 2);
        let disp = (i64::from(words[0] as i16) << 16) + i64::from((words[1] & 0xfffc) as i16);
        let toc = sym_addr(&image, "__toc_start") + 0x8000;
        let entry = (toc as i64 + disp) as u64;
        assert_eq!(
            u64::from_le_bytes(read_at_va(&image, entry, 8).try_into().unwrap()),
            sym_addr(&image, "v"),
            "lld={lld}"
        );
        if let Some(code) = run("qemu-ppc64le-static", &[], &image) {
            assert_eq!(code, 42, "lld={lld}");
        }
    }
}

/// GNU ld gives a script's `alias = f;` the st_other of `f`, so an ELFv2
/// call to the alias enters `f` at its local entry point, past the TOC
/// setup that expects r12 to hold `f`'s address. ld.lld keeps the global
/// entry, as lld does.
#[test]
fn script_alias_keeps_the_local_entry_point_in_gnu_mode() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("alias.s"),
        ".abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n\
         0: addis 2, 12, .TOC.-0b@ha\naddi 2, 2, .TOC.-0b@l\n.localentry _start, .-_start\n\
         bl alias\nnop\nli 0, 1\nsc\n\
         .section .text.sf,\"ax\"\n.globl sf\n.type sf,@function\nsf:\n\
         0: addis 2, 12, .TOC.-0b@ha\naddi 2, 2, .TOC.-0b@l\n.localentry sf, .-sf\n\
         li 3, 7\nblr\n",
        LE,
    );
    let script = t.path("alias.ld");
    std::fs::write(&script, "alias = sf;\n").unwrap();
    for (lld, skip) in [(false, 8), (true, 0)] {
        let image = success(link(&t, lld, &[&object, &script], &[]));
        let call = sym_addr(&image, "_start") + 8;
        let insn = words_le(&image, call, 1)[0];
        assert_eq!(insn & 0xfc00_0003, 0x4800_0001, "{insn:#x}");
        let disp = (((insn & 0x03ff_fffc) << 6) as i32 >> 6) as i64;
        assert_eq!((call as i64 + disp) as u64, sym_addr(&image, "sf") + skip, "lld={lld}");
    }
}

/// Data holding a thread-pointer offset (`.quad x@tprel`) or a module ID is
/// a link-time constant in an executable: GNU ld writes it, and so does
/// bald in its dialect. lld has no such relocations, and refuses them.
#[test]
fn static_thread_pointer_words_are_written_in_executables() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    for (target, word, big) in [
        ("powerpc64le-linux-gnu", ".quad", false),
        ("powerpc64-linux-gnu", ".quad", true),
        ("powerpc-linux-gnu", ".long", true),
    ] {
        let width = if word == ".quad" { 8 } else { 4 };
        // clang's 32-bit assembler writes `.long x@tprel` as R_PPC_ADDR32,
        // so name the relocations outright.
        let (offset, module) =
            if width == 8 { ("R_PPC64_TPREL64", "R_PPC64_DTPMOD64") } else { ("R_PPC_TPREL32", "R_PPC_DTPMOD32") };
        let object = clang_object(
            &t.path("tp.s"),
            &format!(
                ".text\n.globl _start\n_start: nop\n.data\n.p2align 3\n.globl field\n\
                 field: .reloc ., {offset}, x\n{word} 0\n.reloc ., {offset}, y+4\n{word} 0\n\
                 .reloc ., {module}, x\n{word} 0\n\
                 .section .tdata,\"awT\",@progbits\n.p2align 2\nx: .long 40\ny: .long 1, 2\n"
            ),
            &["-target", target],
        );
        let image = success(link(&t, false, &[&object], &[]));
        let values: Vec<u64> = read_at_va(&image, sym_addr(&image, "field"), 3 * width)
            .chunks(width)
            .map(|chunk| {
                let mut bytes = [0u8; 8];
                if big {
                    bytes[8 - width..].copy_from_slice(chunk);
                    u64::from_be_bytes(bytes)
                } else {
                    bytes[..width].copy_from_slice(chunk);
                    u64::from_le_bytes(bytes)
                }
            })
            .collect();
        // TP is the TLS block + 0x7000, and x sits at its start.
        let mask = if width == 8 { u64::MAX } else { u64::from(u32::MAX) };
        assert_eq!(values, [0u64.wrapping_sub(0x7000) & mask, 0u64.wrapping_sub(0x6ff8) & mask, 1], "{target}");
        let (_, refused) = link(&t, true, &[&object], &[]);
        assert!(!refused.status.success(), "{target}: ld.lld accepted it");
        let (_, refused) = link(&t, false, &[&object], &["-shared"]);
        assert!(!refused.status.success(), "{target}: -shared accepted it");
    }
}

/// Imported absolute CIE personalities use a loader-bound GOT slot, preserving
/// unwind record size while removing the dependency on canonical call stubs.
#[test]
fn absolute_personality_pointer_to_an_import_uses_indirect_encoding() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let lib =
        clang_object(&t.path("lib.s"), ".abiversion 2\n.text\n.globl lf\n.type lf,@function\nlf:\nli 3, 1\nblr\n", LE);
    let (dso, out) = link(&t, false, &[&lib], &["-shared"]);
    let dso = success((dso, out));
    let library = t.path("libl.so");
    std::fs::rename(&dso, &library).unwrap();
    let object = clang_object(
        &t.path("eh.s"),
        ".abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n\
         .cfi_startproc\n.cfi_personality 0x0, lf\nnop\nli 0, 1\nsc\n.cfi_endproc\n",
        LE,
    );
    for lld in [false, true] {
        let path = success(link(&t, lld, &[&object, &library], &[]));
        let frames = Command::new("readelf").args(["-wf"]).arg(path).output().unwrap();
        let frames = String::from_utf8_lossy(&frames.stdout);
        assert!(frames.contains("Augmentation data:     9c"), "lld={lld}: {frames}");
    }
}

/// A non-PIC ELFv2 global entry may become lis/addi only when the complete
/// TOC address is reachable. High-address kernels must retain addis r2,r12.
/// Decode the resulting instructions and compare GNU ld at both HA limits.
#[test]
fn non_pic_toc_setup_preserves_full_width_addresses() {
    if !ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("full_toc.s"),
        ".abiversion 2\n.text\n.p2align 4\n.globl _start\n.type _start,@function\n_start:\n\
         0: addis 2,12,.TOC.-0b@ha\naddi 2,2,.TOC.-0b@l\n.localentry _start,.-_start\nblr\n\
         .section .toc,\"aw\"\n.quad 1\n",
        LE,
    );
    for (code, explicit_toc, absolute) in [
        (0x1000_0000u64, None, true),
        (0x1_0000_0000, None, false),
        (0xc000_0000_0000_0000, None, false),
        (0x7ffe_0000, Some(0x7fff_7fff), true),
        (0x7ffe_0000, Some(0x7fff_8000), false),
        (0xffff_ffff_7fff_0000, Some(0xffff_ffff_7fff_8000), true),
        (0xffff_ffff_7fff_0000, Some(0xffff_ffff_7fff_7fff), false),
        (0x1_0000_0000, Some(0x1001_8000), true),
    ] {
        let script = t.path("full_toc.ld");
        let assignment = explicit_toc.map_or_else(String::new, |toc| format!(".TOC. = {toc:#x};\n"));
        std::fs::write(
            &script,
            format!(
                "ENTRY(_start)\nSECTIONS {{ . = {code:#x}; .text : {{ *(.text) }}\n\
                 . = ALIGN(0x10000); .got : ALIGN(256) {{ __toc_start = .; *(.got .toc) }}\n\
                 {assignment} }}\n"
            ),
        )
        .unwrap();
        let image = success(link(&t, false, &[&object], &["-T", script.to_str().unwrap()]));
        let start = sym_addr(&image, "_start");
        let toc = sym_addr(&image, ".TOC.");
        assert_eq!(toc, explicit_toc.unwrap_or_else(|| sym_addr(&image, "__toc_start") + 0x8000));
        let words = words_le(&image, start, 2);
        assert_eq!(words[0] & 0xffff_0000, if absolute { 0x3c40_0000 } else { 0x3c4c_0000 });
        assert_eq!(words[1] & 0xffff_0000, 0x3842_0000);
        let displacement = (i64::from(words[0] as i16) << 16) + i64::from(words[1] as i16);
        let base: u64 = if absolute { 0 } else { start };
        assert_eq!(base.wrapping_add(displacement as u64), toc, "{code:#x}: {words:x?}");
        let reference = Path::new("/usr/bin/powerpc64le-linux-gnu-ld");
        if reference.exists() {
            let expected = t.path("full_toc.ref");
            let output =
                Command::new(reference).arg("-T").arg(&script).arg(&object).arg("-o").arg(&expected).output().unwrap();
            assert!(output.status.success(), "GNU ld: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(words, words_le(&expected, sym_addr(&expected, "_start"), 2));
            assert_eq!(toc, sym_addr(&expected, ".TOC."));
        }
    }
}
