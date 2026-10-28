//! ICF must compare the values produced by relocation expressions.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, sym_addr};
use bald_test_support_macho::image::{read_at_vmaddr, segments};
use bald_test_support_macho::macho::{Md, have_tools, sym_addr as macho_symbol};
use std::path::Path;
use std::process::Command;

fn lea_target(image: &Path, symbol: &str) -> u64 {
    let address = macho_symbol(image, symbol);
    let bytes = std::fs::read(image).unwrap();
    let code = read_at_vmaddr(&bytes, address, 7).unwrap();
    assert_eq!(&code[..3], &[0x48, 0x8d, 0x05]);
    (address + 7).wrapping_add_signed(i32::from_le_bytes(code[3..].try_into().unwrap()) as i64)
}

fn macho_links(source: &str, check: impl Fn(&Path, bool)) {
    if !have_tools() {
        eprintln!("skipping: Mach-O LLVM tools unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc_for("x86_64-apple-macos11", "input.s", source);
    for threads in ["--threads=1", "--threads=4"] {
        for folded in [false, true] {
            let image = t.path("out.dylib");
            for revision in [1, 2] {
                // Change an independent object to exercise retained ICF analysis.
                let version = t.cc_for(
                    "x86_64-apple-macos11",
                    "version.s",
                    &format!(".data\n.globl _revision\n_revision: .quad {revision}\n"),
                );
                if revision == 2 {
                    std::fs::remove_file(&image).unwrap();
                }
                let linked = output_ok(
                    bald_test_support_macho::macho::link_command()
                        .args(["--no-fork", "-dylib", "--incremental", "--stats", threads])
                        .arg(if folded { "--icf=all" } else { "--icf=none" })
                        .args([&object, &version])
                        .arg("-o")
                        .arg(&image)
                        .env("BALD_CACHE", t.path("cache")),
                    "link Mach-O relocation identities",
                );
                if folded && revision == 2 {
                    let stats = String::from_utf8_lossy(&linked.stderr);
                    assert!(
                        stats.contains("incremental icf: reused 1")
                            || stats.lines().any(|line| line
                                .strip_prefix("bald: incremental icf-candidates: reused ")
                                .and_then(|rest| rest.split_whitespace().next())
                                .and_then(|count| count.parse::<usize>().ok())
                                .is_some_and(|count| count > 0)),
                        "{stats}"
                    );
                }
                check(&image, folded);
            }
        }
    }
}

#[test]
fn macho_local_pc_relative_fields_keep_their_input_place() {
    macho_links(
        r#"
.subsections_via_symbols
.text
.globl _f,_g
_f: leaq Lfirst(%rip),%rax
 retq
_g: leaq Lsecond(%rip),%rax
 retq
.data
Lfirst: .quad 1
Lsecond: .quad 2
"#,
        |image, _| {
            let bytes = std::fs::read(image).unwrap();
            let first = segments(&bytes)
                .iter()
                .flat_map(|s| &s.sections)
                .find(|s| s.name == "__data")
                .unwrap()
                .address;
            assert_eq!(
                read_at_vmaddr(&bytes, first, 8).unwrap(),
                1u64.to_le_bytes()
            );
            assert_eq!(lea_target(image, "_f"), first);
            assert_eq!(lea_target(image, "_g"), first + 8);
            assert_ne!(macho_symbol(image, "_f"), macho_symbol(image, "_g"));
        },
    );
}

#[test]
fn macho_got_slot_addresses_keep_aliases_distinct() {
    let source = r#"
.subsections_via_symbols
.text
.globl _f,_g,_h
_f: leaq _a@GOTPCREL(%rip),%rax
 retq
_g: leaq _b@GOTPCREL(%rip),%rax
 retq
_h: leaq _a@GOTPCREL(%rip),%rax
 retq
.data
.globl _a,_b
_a:
_b: .quad 42
"#;
    for globals in [true, false] {
        macho_links(
            &source.replace(".globl _a,_b", if globals { ".globl _a,_b" } else { "" }),
            |image, folded| {
                assert_eq!(macho_symbol(image, "_a"), macho_symbol(image, "_b"));
                assert_ne!(lea_target(image, "_f"), lea_target(image, "_g"));
                assert_eq!(lea_target(image, "_f"), lea_target(image, "_h"));
                assert_eq!(
                    macho_symbol(image, "_f") == macho_symbol(image, "_h"),
                    folded
                );
            },
        );
    }
}

// LLVM's SPARC assembler does not name SIZE32/SIZE64 in .reloc. Assemble
// ordinary absolute words, then change only the executable sections' types.
fn sparc_size_relocations(path: &Path, size_type: u32) {
    let mut bytes = std::fs::read(path).unwrap();
    let be64 = |b: &[u8], at| u64::from_be_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let be32 = |b: &[u8], at| u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let headers = be64(&bytes, 40);
    let count = u16::from_be_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let shnames = u16::from_be_bytes(bytes[62..64].try_into().unwrap()) as usize;
    let shnames = be64(&bytes, headers + shnames * 64 + 24);
    let name = |b: &[u8], at: usize| {
        let end = at + b[at..].iter().position(|&c| c == 0).unwrap();
        b[at..end].to_vec()
    };
    let mut targets = [0u64; 2];
    for section in 0..count {
        let header = headers + section * 64;
        if be32(&bytes, header + 4) != bald_elf_types::SHT_SYMTAB as usize {
            continue;
        }
        let strings = be64(&bytes, headers + be32(&bytes, header + 40) * 64 + 24);
        let start = be64(&bytes, header + 24);
        let len = be64(&bytes, header + 32);
        for (index, at) in (start..start + len).step_by(24).enumerate() {
            match name(&bytes, strings + be32(&bytes, at)).as_slice() {
                b"a" => targets[0] = index as u64,
                b"b" => targets[1] = index as u64,
                _ => {}
            }
        }
    }
    assert!(targets.iter().all(|&index| index != 0));
    for section in 0..count {
        let header = headers + section * 64;
        if be32(&bytes, header + 4) != bald_elf_types::SHT_RELA as usize {
            continue;
        }
        let target = headers + be32(&bytes, header + 44) * 64;
        if be64(&bytes, target + 8) & bald_elf_types::SHF_EXECINSTR as usize == 0 {
            continue;
        }
        let start = be64(&bytes, header + 24);
        let len = be64(&bytes, header + 32);
        let second = name(&bytes, shnames + be32(&bytes, target)) == b".text.g";
        for at in (start..start + len).step_by(24) {
            // Absolute relocations to locals may have been canonicalized to
            // the section symbol; SIZE needs the original named symbol.
            let info = targets[usize::from(second)] << 32 | u64::from(size_type);
            bytes[at + 8..at + 16].copy_from_slice(&info.to_be_bytes());
        }
    }
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn sparc_size_relocations_compare_sizes_instead_of_alias_addresses() {
    if !available("clang") || !available(readelf()) {
        eprintln!("skipping: clang or readelf unavailable");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let source = t.path().join("sizes.s");
    let object = t.path().join("sizes.o");
    std::fs::write(&source, ".text\nnop\n").unwrap();
    let compile = || {
        Command::new("clang")
            .args(["--target=sparc64-linux-gnu", "-c"])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap()
    };
    if !compile().status.success() {
        eprintln!("skipping: clang SPARC assembler unavailable");
        return;
    }
    for (word, kind, width) in [(".word", 86, 4), (".xword", 87, 8)] {
        for globals in ["", ".globl a,b\n"] {
            for size in [1, 2] {
                let mut text = String::from(".text\n.globl _start\n_start: nop\n");
                for (function, target) in [("f", "a"), ("g", "b"), ("h", "a")] {
                    text += &format!(
                        ".section .text.{function},\"ax\",@progbits\n\
                         .globl {function}\n{function}:\n.reloc .,R_SPARC_{}, {target}+3\n{word} 0\n",
                        width * 8
                    );
                }
                text += &format!(
                    ".data\n{globals}a:\nb: .xword 0\n.size a,1\n.size b,{size}\n\
                     .globl probes\nprobes: .xword f,g,h\n"
                );
                std::fs::write(&source, text).unwrap();
                let out = compile();
                assert!(out.status.success(), "{out:?}");
                sparc_size_relocations(&object, kind);
                for folded in [false, true] {
                    let image = t.path().join("sizes");
                    output_ok(
                        Command::new(bald_executable())
                            .args(["--no-fork", "--threads=2"])
                            .arg(if folded { "--icf=all" } else { "--icf=none" })
                            .arg(&object)
                            .arg("-o")
                            .arg(&image)
                            .env("BALD_CACHE", "0"),
                        "link SPARC sizes",
                    );
                    let pointers = read_at_va(&image, sym_addr(&image, "probes"), 24);
                    let pointers: Vec<_> = pointers
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|b| u64::from_be_bytes(*b))
                        .collect();
                    for (index, value) in [4u64, size + 3, 4].into_iter().enumerate() {
                        let bytes = read_at_va(&image, pointers[index], width);
                        assert_eq!(bytes, value.to_be_bytes()[8 - width..]);
                    }
                    assert_eq!(pointers[0] == pointers[1], folded && size == 1);
                    assert_eq!(pointers[0] == pointers[2], folded);
                }
            }
        }
    }
}
