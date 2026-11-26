//! `SIZEOF_HEADERS` counts the program headers the output finally has, across
//! TLS, note and dynamic segments and an explicit `PHDRS` table.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, PT_TLS};
use bald_test_support_host_tools::elf_symbols::{PT_DYNAMIC, PT_LOAD, PT_NOTE, PT_PHDR};
use bald_test_support_host_tools::{gnu_ld, have};

#[test]
fn generated_header_size_thresholds_and_explicit_header_mapping() {
    if !elf_x86_64_host() || !have(&["clang"]) {
        eprintln!("skipping: needs clang on an x86-64 Linux ELF host");
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let t = AsmLinks::new();
    let drivers = t.gnu_lld_and_bald();
    let provider = t.obj("provider", ".text\n.globl external\nexternal:ret\n");
    let soname = t.path("provider.so").display().to_string();
    t.link_to_ok(&drivers[0], "provider.so", &[&provider, "-shared", "-soname", &soname], false);
    for tls in [false, true] {
        for note in [false, true] {
            for dynamic in [false, true] {
                let mut source = format!(
                    ".text\n.globl _start\n_start:{}ret\n.data\n.quad 7\n",
                    if dynamic { "call external@PLT\n" } else { "" }
                );
                if tls {
                    source += ".section .tdata,\"awT\",@progbits\n.quad 17\n.section .tbss,\"awT\",@nobits\n.zero 32\n";
                }
                if note {
                    source += ".section .note.test,\"a\",@note\n.p2align 2\n.long 4,4,1\n.asciz \"ABC\"\n.long 7\n";
                }
                let obj = t.obj("headers", &source);
                for threshold in [0x100, 0x180, 0x200] {
                    t.write(
                        "headers.ld",
                        &format!(
                            "SECTIONS {{ . = 0x400000 + (SIZEOF_HEADERS > {threshold} ? 0x2000 : 0x1000); \
                             headers = SIZEOF_HEADERS; .text : {{ *(.text) }} .note : {{ *(.note*) }} \
                             .tdata : {{ *(.tdata) }} .tbss : {{ *(.tbss) }} .data : {{ *(.data) }} }}"
                        ),
                    );
                    for (n, driver) in drivers.iter().enumerate() {
                        let case =
                            format!("tls {tls} note {note} dynamic {dynamic} {threshold:#x} {}", driver.display());
                        let mut args = vec![obj.as_str(), "-T", "headers.ld", "-z", "relro"];
                        if dynamic {
                            args.push("provider.so");
                        }
                        t.link_to_ok(driver, "out", &args, false);
                        let image = Image::read(&t.path("out"));
                        let (phoff, phentsize) = image.program_header_table();
                        let table = 64 + image.segments.len() as u64 * phentsize;
                        let headers = image.symbol("headers");
                        if n % 2 == 1 {
                            // LLD reserves a conservative table before final segment removal.
                            assert!(headers >= table, "{case}: {headers:#x}");
                        } else {
                            assert_eq!(headers, table, "{case}");
                        }
                        let has = |kind: u32| image.segments.iter().any(|segment| segment.kind == kind);
                        assert_eq!([has(PT_TLS), has(PT_NOTE), has(PT_DYNAMIC)], [tls, note, dynamic], "{case}");
                        assert!(phoff + image.segments.len() as u64 * phentsize <= image.file_size(), "{case}");
                        for segment in image.segments.iter().filter(|segment| segment.kind == PT_LOAD) {
                            assert!(segment.filesz <= segment.memsz, "{case}");
                            assert!(segment.offset + segment.filesz <= image.file_size(), "{case}");
                        }
                    }
                }
            }
        }
    }
    t.write(
        "phdr.ld",
        "PHDRS { h PT_PHDR PHDRS; t PT_LOAD FILEHDR PHDRS FLAGS(5); d PT_LOAD FLAGS(6); } \
         SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :t .data : { *(.data) } :d }",
    );
    let obj = t.obj("phdr", ".text\n.globl _start\n_start:ret\n.data\n.quad 7\n");
    for driver in &drivers {
        t.link_to_ok(driver, "out", &["-T", "phdr.ld", &obj], false);
        let image = Image::read(&t.path("out"));
        let (_, phentsize) = image.program_header_table();
        assert_eq!(image.segments.len(), 3, "{}", driver.display());
        let phdr = image.segments.iter().find(|segment| segment.kind == PT_PHDR).unwrap();
        assert_eq!((phdr.filesz, phdr.memsz), (3 * phentsize, 3 * phentsize), "{}", driver.display());
    }
}
