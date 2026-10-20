#![cfg(target_os = "linux")]
//! LLD lit cases the 2026-10-20 differential rerun still split on: a script
//! alias of a symbol in an empty section, a script `.got` whose file pattern
//! also made it the COMMON home, ARM PLT entries far from `.got.plt`,
//! `.eh_frame` CIEs whose augmentation has no `z` length, and
//! `.eh_frame_hdr` pointers beyond sdata4's reach.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn link(linker: &Path, image: &Path, objects: &[&Path], flags: &[&str]) {
    let output = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{linker:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// bald run as ld.lld, then the reference LLD.
fn linkers(t: &TestDir) -> [PathBuf; 2] {
    let lld = t.path("ld.lld");
    if !lld.exists() {
        std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    }
    [lld, reference_lld_path(Flavor::LdLld)]
}

/// (index, type, address, offset, size) of the section named `name`.
fn section(image: &Path, name: &str) -> (u32, String, u64, usize, usize) {
    let sections = readelf_stdout(&["-SW"], image);
    let line = sections
        .lines()
        .find(|line| line.split_whitespace().any(|s| s == name))
        .unwrap_or_else(|| panic!("no {name}: {sections}"));
    let (index, rest) = line
        .trim()
        .strip_prefix('[')
        .unwrap()
        .split_once(']')
        .unwrap();
    let fields: Vec<_> = rest.split_whitespace().collect();
    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
    (
        index.trim().parse().unwrap(),
        fields[1].to_string(),
        hex(fields[2]),
        hex(fields[3]) as usize,
        hex(fields[4]) as usize,
    )
}

/// The section index readelf gives `symbol` in every symbol table.
fn symbol_sections(image: &Path, symbol: &str) -> Vec<String> {
    readelf_stdout(&["-Ws"], image)
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .last()
                .is_some_and(|s| s.split('@').next() == Some(symbol))
        })
        .map(|line| line.split_whitespace().nth(6).unwrap().to_string())
        .collect()
}

#[test]
fn a_script_alias_takes_the_section_of_its_empty_target() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("alias.s"),
        ".text\n.globl foo\n.type foo,@function\nfoo:\n",
        &[],
    );
    let script = t.path("alias.lds");
    std::fs::write(
        &script,
        "SECTIONS { .text : { bar = foo; *(.text) } }\n\
         VERSION { V { global: foo; bar; local: *; }; }\n",
    )
    .unwrap();
    for linker in linkers(&t) {
        let image = t.path("alias.so");
        let flags = ["-T", script.to_str().unwrap(), "-shared"];
        link(&linker, &image, &[&object], &flags);
        let text = section(&image, ".text").0.to_string();
        for symbol in ["foo", "bar"] {
            let found = symbol_sections(&image, symbol);
            assert!(!found.is_empty(), "{linker:?}: no {symbol}");
            assert!(
                found.iter().all(|s| *s == text),
                "{linker:?} {symbol}: {found:?}"
            );
        }
    }
}

#[test]
fn a_script_got_that_is_also_the_common_home_keeps_its_slots() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("gotpage.s"),
        ".globl _start\n.type _start,@function\n_start:\n\
         adrp x0, _GLOBAL_OFFSET_TABLE_\n\
         ldr x0, [x0, #:gotpage_lo15:global1]\n\
         ldr x1, [x0, #:gotpage_lo15:global2]\n\
         .type global1,@object\n.comm global1,8,8\n\
         .type global2,@object\n.comm global2,8,8\n",
        &["--target=aarch64-linux-gnu"],
    );
    let script = t.path("got.lds");
    std::fs::write(&script, "SECTIONS { .got (0x10000 - 8) : { *.got } }\n").unwrap();
    for linker in linkers(&t) {
        for mode in ["-shared", "-pie"] {
            let image = t.path("got.so");
            link(
                &linker,
                &image,
                &[&object],
                &[mode, "--script", script.to_str().unwrap()],
            );
            let (_, kind, address, ..) = section(&image, ".got");
            assert_eq!(
                (kind.as_str(), address),
                ("PROGBITS", 0xfff8),
                "{linker:?} {mode}"
            );
            // One dynamic relocation per GOT slot (GLOB_DAT, or RELATIVE in a PIE).
            let relocations = readelf_stdout(&["-rW"], &image);
            let slots = relocations.matches("R_AARCH64_").count();
            assert_eq!(slots, 2, "{linker:?} {mode}: {relocations}");
        }
    }
}

/// What `add|sub ip, pc; add|sub ip, ip; ldr pc, [ip, #±L]!` adds to `pc`.
fn arm_plt_reach(words: [u32; 3]) -> u32 {
    let imm = |w: u32| (w & 0xff).rotate_right(2 * ((w >> 8) & 0xf));
    let term = |w: u32| match w & 0x01e0_0000 {
        0x0080_0000 => imm(w),
        0x0040_0000 => imm(w).wrapping_neg(),
        _ => panic!("not add/sub: {w:#010x}"),
    };
    assert_eq!(words[2] & 0xff7f_f000, 0xe53c_f000, "{:#010x}", words[2]);
    let offset = words[2] & 0xfff;
    let offset = if words[2] & (1 << 23) != 0 {
        offset
    } else {
        offset.wrapping_neg()
    };
    term(words[0])
        .wrapping_add(term(words[1]))
        .wrapping_add(offset)
}

#[test]
fn arm_plt_entries_far_from_their_slots_still_reach_them() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("calls.s"),
        ".text\n.globl _start\n_start:\nbl func1\nbl func2\nbl func3\n",
        &["--target=armv7a-linux-gnueabi"],
    );
    let script = t.path("far.lds");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x1000 : { *(.text) } .plt 0x2000 : { *(.plt) *(.plt.*) } \
         .got.plt 0x11111100 : { *(.got.plt) } }\n",
    )
    .unwrap();
    let bald = &linkers(&t)[0];
    let image = t.path("far.so");
    let flags = [
        "--hash-style=sysv",
        "--script",
        script.to_str().unwrap(),
        "-shared",
    ];
    link(bald, &image, &[&object], &flags);
    let (_, _, plt, offset, _) = section(&image, ".plt");
    let bytes = std::fs::read(&image).unwrap();
    let slots: Vec<u64> = readelf_stdout(&["-rW"], &image)
        .lines()
        .filter(|line| line.contains("R_ARM_JUMP_SLOT"))
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .collect();
    assert_eq!(slots.len(), 3);
    for (i, slot) in slots.into_iter().enumerate() {
        // PLT0 is 20 bytes; each entry is a Thumb `bx pc; nop` and three ARM words.
        let arm = 20 + i * 16 + 4;
        let word = |k: usize| {
            let at = offset + arm + 4 * k;
            u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
        };
        let pc = (plt as u32).wrapping_add(arm as u32 + 8);
        let reached = pc.wrapping_add(arm_plt_reach([word(0), word(1), word(2)]));
        assert_eq!(u64::from(reached), slot, "entry {i}");
    }
}

/// A CIE with augmentation `R` (no `z`) giving FDE pointers as `encoding`.
fn bare_augmentation_cie(encoding: u8, pc_begin: &str, pc_range: &str) -> String {
    // The CIE pointer, then pc_begin and pc_range in the encoding's width.
    let fde_size = 4 + 2 * if pc_begin == ".short" { 2 } else { 4 };
    format!(
        ".text\n.globl foo\nfoo:\nnop\n\
         .section .eh_frame,\"a\",@unwind\n\
         .long 12\n.long 0\n.byte 1\n.byte 0x52\n.byte 0\n.byte 1\n.byte 1\n.byte 1\n\
         .byte {encoding:#x}\n.byte 0xff\n\
         .long {fde_size}\n.long 0x14\n{pc_begin} foo\n{pc_range} 1\n"
    )
}

#[test]
fn eh_frame_hdr_reads_pointers_a_bare_augmentation_encodes() {
    let t = TestDir::new();
    for (name, encoding, pc_begin, pc_range) in [
        ("udata4", 0x03, ".long", ".long"),
        ("udata2", 0x02, ".short", ".short"),
    ] {
        let object = clang_object(
            &t.path(&format!("{name}.s")),
            &bare_augmentation_cie(encoding, pc_begin, pc_range),
            &["--target=x86_64-linux-gnu"],
        );
        for linker in linkers(&t) {
            let image = t.path(name);
            let flags = [
                "--eh-frame-hdr",
                "--image-base=0",
                "-Ttext=0x1000",
                "-e",
                "foo",
            ];
            link(&linker, &image, &[&object], &flags);
            let (_, _, hdr, offset, _) = section(&image, ".eh_frame_hdr");
            let bytes = std::fs::read(&image).unwrap();
            let field = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            assert_eq!(
                bytes[offset..offset + 4],
                [1, 0x1b, 0x03, 0x3b],
                "{name} {linker:?}"
            );
            assert_eq!(field(offset + 8), 1, "{name} {linker:?}: FDE count");
            let initial = hdr.wrapping_add_signed(i64::from(field(offset + 12)));
            assert_eq!(initial, sym_addr(&image, "foo"), "{name} {linker:?}");
        }
    }
}

/// eh-frame-hdr-sdata8.s's input: two FDEs with 8-byte pc_begin fields,
/// and RELR sites whose encoding grows past 63 words between them.
fn sdata8_object(t: &TestDir) -> PathBuf {
    let source = t.path("sdata8.s");
    std::fs::write(
        &source,
        ".text\n.global _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\n\
         .cfi_startproc\nnop\n.cfi_endproc\n\
         .data\n.balign 8\n.dc.a __ehdr_start\n.dc.a __ehdr_start\n\
         .section .data.1,\"aw\"\n.balign 8\n.dc.a __ehdr_start\n",
    )
    .unwrap();
    let object = t.path("sdata8.o");
    let output = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple=x86_64", "--large-code-model"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    object
}

fn section_bytes(image: &Path, name: &str) -> Vec<u8> {
    let (_, _, _, offset, size) = section(image, name);
    std::fs::read(image).unwrap()[offset..offset + size].to_vec()
}

/// A table pointer beyond a signed 32-bit offset (`.text` or `.eh_frame`
/// placed above 4 GiB) makes the table sdata8, as lld does. Its size moves
/// `.relr.dyn`'s sites in the third script, and both settle together before
/// the script's ASSERT is checked.
#[test]
fn eh_frame_hdr_switches_to_sdata8_beyond_32_bit_reach() {
    let t = TestDir::new();
    let object = sdata8_object(&t);
    let scripts = [
        "SECTIONS { . = 0x1000; .eh_frame_hdr : {} .eh_frame : {} \
         .text 0x100002000 : AT(0x2000) {} }",
        "SECTIONS { . = 0x1000; .text : {} .eh_frame_hdr : {} \
         .eh_frame 0x100002000 : AT(0x2000) {} }",
        "SECTIONS { .eh_frame_hdr : {} .eh_frame : {} .relr.dyn : {} \
         .data : { *(.data) . += 63*8-40 + SIZEOF(.eh_frame_hdr); *(.data.*) } \
         . = SIZEOF(.relr.dyn) > 16 ? 0x100008000 : 0x3000; .text : AT(0x2000) {} \
         ASSERT(SIZEOF(.relr.dyn) > 16, \".relr.dyn size should increase\") }",
    ];
    for (case, script) in scripts.iter().enumerate() {
        let path = t.path(&format!("sdata8-{case}.lds"));
        std::fs::write(&path, script).unwrap();
        let script = path.to_str().unwrap();
        let mut flags = vec!["--eh-frame-hdr", "-T", script];
        if case == 2 {
            flags.extend(["-pie", "-z", "pack-relative-relocs"]);
        }
        let [bald, lld] = linkers(&t).map(|linker| {
            let image = t.path(&format!("sdata8-{case}"));
            link(&linker, &image, &[&object], &flags);
            let hdr = section_bytes(&image, ".eh_frame_hdr");
            let addresses =
                [".eh_frame_hdr", ".eh_frame", ".text"].map(|name| section(&image, name).2);
            let metadata = if case == 2 {
                [".dynamic", ".dynsym", ".hash", ".gnu.hash", ".dynstr"]
                    .map(|name| section(&image, name).2)
                    .to_vec()
            } else {
                Vec::new()
            };
            (hdr, addresses, metadata)
        });
        assert_eq!(bald.0[..4], [1, 0x1c, 0x03, 0x3c], "case {case}");
        assert_eq!(bald, lld, "case {case}");
    }
}

/// CIE headers must be checked even without a live FDE demanding their
/// pointer encoding. Exercise both a lone CIE and one after valid unwind
/// records, as well as serial/parallel section collection.
#[test]
fn unused_malformed_cies_are_rejected() {
    let t = TestDir::new();
    for (case, body) in [
        ".long 4\n.long 0\n",
        ".long 8\n.long 0\n.byte 1\n.asciz \"zR\"\n",
        ".long 12\n.long 0\n.byte 1\n.asciz \"zR\"\n.byte 1, 0x78, 16, 0\n",
    ]
    .iter()
    .enumerate()
    {
        for used in [false, true] {
            let prefix = if used {
                ".cfi_startproc\nnop\n.cfi_endproc\n"
            } else {
                "nop\n"
            };
            let object = clang_object(
                &t.path(&format!("bad-{case}-{used}.s")),
                &format!(
                    ".text\n.globl _start\n_start:\n{prefix}\n.section .eh_frame,\"a\",@unwind\n{body}"
                ),
                &["--target=x86_64-linux-gnu"],
            );
            for linker in linkers(&t) {
                for workers in ["1", "4"] {
                    let output = Command::new(&linker)
                        .env("BALD_CACHE", "0")
                        .args(["--eh-frame-hdr", &format!("--threads={workers}")])
                        .arg(&object)
                        .arg("-o")
                        .arg(t.path("bad.out"))
                        .output()
                        .unwrap();
                    assert!(
                        !output.status.success(),
                        "{linker:?}: case {case}, used={used}"
                    );
                    let error = String::from_utf8_lossy(&output.stderr);
                    assert!(error.contains("eh_frame"), "{error}");
                }
            }
        }
    }
}

/// GNU's orphan matching uses the input unwind type, and its entirely
/// synthetic header is not an input anchor. Neither should pull .data
/// away from the script's .text.
#[test]
fn gnu_data_orphans_skip_rebuilt_unwind_sections() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("gnu-cfi.s"),
        ".text\n.globl _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\n.data\n.quad 1\n",
        &["--target=x86_64-linux-gnu"],
    );
    for (case, body) in [
        ".eh_frame_hdr : {} .eh_frame : {}",
        ".eh_frame_hdr : { *(.eh_frame_hdr) } .eh_frame : { *(.eh_frame) }",
        ".eh_frame : { *(.eh_frame) }",
    ]
    .iter()
    .enumerate()
    {
        let script = t.path(&format!("gnu-{case}.lds"));
        std::fs::write(
            &script,
            format!("SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} {body} }}"),
        )
        .unwrap();
        for header in [false, true] {
            let mut flags = vec!["-T", script.to_str().unwrap()];
            if header {
                flags.push("--eh-frame-hdr");
            }
            let positions = [bald_executable(), PathBuf::from("ld")].map(|linker| {
                let image = t.path("gnu.out");
                link(&linker, &image, &[&object], &flags);
                let data = section(&image, ".data");
                assert!(
                    data.2 < section(&image, ".eh_frame").2,
                    "{linker:?}, {body}"
                );
                data.2
            });
            assert_eq!(positions[0], positions[1]);
        }
    }
}

/// An empty-bodied description of a section the linker makes holds it, as
/// an orphan joins the output section of its name: its address, alignment
/// and position in the script count.
#[test]
fn empty_script_sections_hold_the_linker_sections_of_their_name() {
    let t = TestDir::new();
    let object = clang_object(
        &t.path("cfi.s"),
        ".text\n.globl _start\n_start:\n.cfi_startproc\nnop\n.cfi_endproc\n.data\n.quad 1\n",
        &["--target=x86_64-linux-gnu"],
    );
    for (case, body) in [
        ".eh_frame_hdr 0x5000 : {} .eh_frame : {}",
        ".eh_frame_hdr : {} .eh_frame 0x5000 : {}",
        ".eh_frame ALIGN(0x1000) : {}",
        ".eh_frame : { . = . ; }",
    ]
    .iter()
    .enumerate()
    {
        let path = t.path(&format!("empty-{case}.lds"));
        std::fs::write(
            &path,
            format!("SECTIONS {{ . = 0x1000; .text : {{}} {body} }}"),
        )
        .unwrap();
        let flags = ["--eh-frame-hdr", "-T", path.to_str().unwrap()];
        let [bald, lld] = linkers(&t).map(|linker| {
            let image = t.path(&format!("empty-{case}"));
            link(&linker, &image, &[&object], &flags);
            [".eh_frame_hdr", ".eh_frame", ".data"].map(|name| section(&image, name).2)
        });
        assert_eq!(bald, lld, "{body}");
    }
}
