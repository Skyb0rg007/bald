#![cfg(target_os = "linux")]
//! Load addresses whose last byte is the target's last address, and their
//! one-past neighbours, compared with GNU ld 2.44 and LLD under bounded
//! memory, file size and CPU time.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, SHT_NOBITS};
use bald_test_support_host_tools::elf_symbols::PT_LOAD;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Command;

/// `.a`'s type, flags, address, size, alignment and bytes, and the load
/// address, file size, memory size and flags of the part of its `PT_LOAD`
/// from `.a` on.
type Placement = (u32, u64, u64, u64, u64, Vec<u8>, (u64, u64, u64, u32));

fn placement(path: &Path) -> Placement {
    let image = Image::read(path);
    let a = image.expect(".a");
    let loads: Vec<_> = image
        .segments
        .iter()
        .filter(|p| p.kind == PT_LOAD && p.vaddr <= a.addr && a.addr < p.vaddr + p.memsz)
        .map(|p| {
            let delta = a.addr - p.vaddr;
            (p.paddr + delta, p.filesz.saturating_sub(delta), p.memsz - delta, p.flags)
        })
        .collect();
    assert_eq!(loads.len(), 1, "{loads:x?}");
    let payload = if a.kind == SHT_NOBITS { Vec::new() } else { image.contents(a).to_vec() };
    (a.kind, a.flags, a.addr, a.size, a.align, payload, loads[0])
}

fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    Some(AsmLinks::new())
}

fn assemble(t: &AsmLinks, bits: u32, source: &str) {
    t.write("a.s", source);
    let wide: &[&str] = if bits == 32 { &["--32", "a.s", "-o", "a.o"] } else { &["a.s", "-o", "a.o"] };
    t.tool("as", wide);
}

/// Link `script.ld` with `linker` (bald with `--no-fork` and `threads`) under
/// resource limits, requiring `success`; the placement of a success.
fn link(t: &AsmLinks, linker: &Path, bits: u32, success: bool, threads: Option<u32>, cache: &str) -> Option<Placement> {
    let mut command = Command::new(linker);
    if let Some(threads) = threads {
        command.args(["--no-fork".to_owned(), format!("--threads={threads}")]);
    }
    if bits == 32 {
        command.args(["-m", "elf_i386"]);
    }
    command.current_dir(t.path("")).env("BALD_CACHE", cache).args(["-T", "script.ld", "a.o", "-o", "out"]);
    // SAFETY: setrlimit is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            for (resource, value) in [
                (libc::RLIMIT_AS, 2 << 30),
                (libc::RLIMIT_FSIZE, 16 << 20),
                (libc::RLIMIT_CPU, 5),
                (libc::RLIMIT_CORE, 0),
            ] {
                if libc::setrlimit(resource, &libc::rlimit { rlim_cur: value, rlim_max: value }) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let why = format!("{bits}-bit {}: {stderr}", linker.display());
    assert!(!stderr.contains("panicked") && !stderr.contains("memory allocation"), "{why}");
    assert!(output.status.code().is_some(), "{why}");
    assert_eq!(output.status.success(), success, "{why}");
    success.then(|| placement(&t.path("out")))
}

fn clear_caches(t: &AsmLinks) {
    for entry in std::fs::read_dir(t.path("")).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().unwrap().to_string_lossy().starts_with("cache") {
            let _ = std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir_all(&path));
        }
    }
}

/// LLD can include explicit NOBITS in `p_filesz`, so its load file size is
/// not compared. LLD 23 accepts overflowing LMAs; GNU rejects them, and bald
/// keeps that rejection rather than serializing wrapped ranges.
#[test]
fn last_byte_load_addresses_link_and_one_past_is_rejected() {
    let Some(t) = setup() else { return };
    let lld = reference_lld_path(Flavor::LdLld);
    if !lld.is_file() {
        eprintln!("skipping: the reference LLD is not available");
        return;
    }
    let bald = t.bald("ld.bfd");
    for bits in [32, 64] {
        for declared in [false, true] {
            for nobits in [false, true] {
                for size in [2u32, 8, 16, 4096] {
                    let contents =
                        if nobits { format!(".zero {size}") } else { format!(".byte 0x31\n.zero {}", size - 1) };
                    let kind = if nobits { "nobits" } else { "progbits" };
                    assemble(
                        &t,
                        bits,
                        &format!(".text\n.globl _start\n_start: ret\n.section .seed,\"aw\",@{kind}\n{contents}\n"),
                    );
                    for displacement in [-1i128, 0, 1] {
                        let lma = (1i128 << bits) - i128::from(size) + displacement;
                        let (phdrs, membership) =
                            if declared { ("PHDRS { data PT_LOAD; } ", ":data") } else { ("", "") };
                        let noload = if nobits { "(NOLOAD)" } else { "" };
                        t.write(
                            "script.ld",
                            &format!(
                                "{phdrs}SECTIONS {{ .a 0x10000 {noload} : AT({lma}) {{ *(.seed) }} {membership} \
                                 /DISCARD/ : {{ *(.text) }} }}"
                            ),
                        );
                        let valid = displacement <= 0;
                        let why = format!("bits={bits} declared={declared} nobits={nobits} size={size} {displacement}");
                        let expected = link(&t, &gnu_ld(), bits, valid, None, "0");
                        if let Some(expected) = &expected {
                            let lld = link(&t, &lld, bits, true, None, "0").unwrap();
                            assert_eq!(
                                (&lld.0, &lld.1, &lld.2, &lld.3, &lld.4, &lld.5),
                                (&expected.0, &expected.1, &expected.2, &expected.3, &expected.4, &expected.5),
                                "{why}"
                            );
                            let (load, gnu) = (lld.6, expected.6);
                            assert_eq!((load.0, load.2, load.3), (gnu.0, gnu.2, gnu.3), "{why}");
                        }
                        clear_caches(&t);
                        for (threads, cache) in [(1, "0"), (4, "0"), (1, "cache"), (1, "cache")] {
                            let observed = link(&t, &bald, bits, valid, Some(threads), cache);
                            assert_eq!(observed, expected, "{why} threads={threads} cache={cache}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn relro_repacking_keeps_a_last_byte_at_the_target_limit() {
    let Some(t) = setup() else { return };
    let bald = t.bald("ld.bfd");
    for bits in [32, 64] {
        for alignment in [8, 4096, 8192, 8] {
            assemble(
                &t,
                bits,
                &format!(
                    ".text\n.globl _start\n_start: ret\n\
                     .section .data.rel.ro,\"aw\",@progbits\n.balign {alignment}\n.byte 7\n\
                     .section .seed,\"aw\",@progbits\n.byte 0x12,0x34,0x56,0x78\n"
                ),
            );
            for displacement in [0, 1] {
                let lma = (1i128 << bits) - 4 + displacement;
                t.write(
                    "script.ld",
                    &format!(
                        "SECTIONS {{ .text 0x10000 : {{ *(.text) }} . = DATA_SEGMENT_ALIGN(4096,4096); \
                         .data.rel.ro : {{ *(.data.rel.ro) }} . = DATA_SEGMENT_RELRO_END(0,.); \
                         .a : AT({lma}) {{ *(.seed) }} . = DATA_SEGMENT_END(.); }}"
                    ),
                );
                let valid = displacement == 0;
                let expected = link(&t, &gnu_ld(), bits, valid, None, "0");
                for cache in ["0", "combined-cache", "combined-cache"] {
                    let observed = link(&t, &bald, bits, valid, Some(1), cache);
                    assert_eq!(observed, expected, "{bits} {alignment} {displacement} {cache}");
                }
            }
        }
    }
}
