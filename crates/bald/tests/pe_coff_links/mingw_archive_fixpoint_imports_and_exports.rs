#![cfg(target_os = "linux")]
//! MinGW-style PE links: archive rescans, loader-resolved auto-imports and
//! the auto-export exclusion list, compared with ld.lld and GNU ld 2.44.

use crate::lld_link_fixture::Image;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::{contains_bytes, reference_mingw_ld};

/// The concatenated `.text` payloads of `out`.
fn text(t: &AsmLinks) -> Vec<u8> {
    let image = Image::read(&t.path("out"));
    image
        .sections
        .iter()
        .filter(|section| section.name == b".text")
        .flat_map(|section| {
            let at = section.offset as usize;
            image.data[at..at + section.size.min(section.raw) as usize].to_vec()
        })
        .collect()
}

#[test]
fn pe_archives_follow_the_personality_fixpoint() {
    let Some(t) = AsmLinks::ready(&["clang", "ar"], false) else { return };
    let target = "x86_64-windows-msvc";
    t.obj_for("win", target, &[], ".text\n.globl entry\nentry: ret\n");
    t.obj_for("later", target, &[], ".data\n.quad value\n");
    for (name, value) in [("first", 42), ("second", 7)] {
        let member = t.obj_for(name, target, &[], &format!(".text\n.globl value\nvalue: mov ${value},%eax\nret\n"));
        t.archive(name, &[&member]);
    }
    let inputs = ["-o", "out", "win.o", "first.a", "later.o", "second.a"];
    let [lld, bald_lld] = t.lld_pair(Flavor::LdLld);
    for (linker, value) in [(lld, 42), (bald_lld, 42), (t.bald("bald"), 7)] {
        t.run_ok(&linker, &[&["-m", "i386pep", "-e", "entry", "--subsystem", "console"][..], &inputs].concat());
        assert!(contains_bytes(&text(&t), &[0xb8, value, 0, 0, 0, 0xc3]), "{}", linker.display());
    }
    match reference_mingw_ld() {
        Some(gnu) => {
            t.run_ok(&gnu, &[&["-e", "entry", "--subsystem", "console"][..], &inputs].concat());
            assert!(contains_bytes(&text(&t), &[0xb8, 7, 0, 0, 0, 0xc3]));
        }
        None => eprintln!("skipping: no MinGW GNU ld reference"),
    }
}

/// Changed inputs must not reuse a native patch lacking these descriptors.
/// pe/auto_import.rs covers a full link's refusal.
#[test]
fn loader_auto_imports_get_their_own_descriptors_and_refuse_stale_patches() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-dlltool"], false) else { return };
    t.write("data.def", "LIBRARY data.dll\nEXPORTS\ndatum DATA\n");
    t.tool("llvm-dlltool", &["-m", "i386:x86-64", "-d", "data.def", "-l", "data.lib"]);
    let pointer = |addend: &str, rdata: &str| {
        let source = format!(
            ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.globl pointer\npointer: .quad datum{addend}\n{rdata}"
        );
        t.obj_for("pointer", "x86_64-windows-msvc", &[], &source)
    };
    let object = pointer("", ".section .rdata,\"dr\"\n.long 7\n");
    let bald = t.bald("bald");
    let args =
        ["-m", "i386pep", "-e", "mainCRTStartup", "--disable-runtime-pseudo-reloc", "-o", "out", &object, "data.lib"];
    t.run_ok(&bald, &args);
    let image = Image::read(&t.path("out"));
    let (directory, size) = image.directory(1);
    let tables: Vec<u32> = (0..(size - 20) / 20)
        .map(|index| {
            let descriptor = image.bytes(directory + index * 20, 20);
            let field = |at: usize| u32::from_le_bytes(descriptor[at..at + 4].try_into().unwrap());
            assert!(field(0) != 0 && field(0) % 8 == 0, "lookup table {:#x}", field(0));
            let name = image.bytes(field(12), 9);
            assert_eq!(name, b"data.dll\0");
            field(16)
        })
        .collect();
    assert_eq!(tables.len(), 2);
    assert!(tables.contains(&image.find(b".data").unwrap().rva), "{tables:x?}");
    let cache = t.path("auto.cache");
    let incremental = [&args[..], &["--incremental"]].concat();
    for _ in 0..2 {
        assert!(t.run_cached(&bald, &incremental, &cache).status.success());
    }
    pointer("+8", "");
    let refused = t.run_cached(&bald, &incremental, &cache);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("requires runtime pseudo-relocations"));
}

/// The auto-export exclusions match raw COFF names: `_environ` is an i386
/// spelling, so an x86-64 `_environ` is exported.
#[test]
fn auto_export_exclusions_match_raw_coff_names() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-readobj"], false) else { return };
    for i386 in [false, true] {
        let (plain, entry) = if i386 { ("_plain", "_mainCRTStartup") } else { ("plain", "mainCRTStartup") };
        let object = t.obj_for(
            "exports",
            if i386 { "i686-w64-windows-gnu" } else { "x86_64-w64-windows-gnu" },
            &[],
            &format!(
                ".text\n.globl {entry}\n{entry}: ret\n.data\n.globl {plain}, __profc_plain, _environ\n\
                 {plain}: .long 1\n__profc_plain: .long 2\n_environ: .quad 0\n"
            ),
        );
        let emulation = if i386 { "i386pe" } else { "i386pep" };
        let observed: Vec<Vec<String>> = t
            .lld_pair(Flavor::LdLld)
            .iter()
            .map(|linker| {
                t.run_ok(linker, &["-m", emulation, "-e", "mainCRTStartup", "-shared", "-o", "out", &object]);
                let exports = t.tool("llvm-readobj", &["--coff-exports", "out"]);
                let names: Vec<String> =
                    exports.lines().filter(|line| line.contains("Name:")).map(|line| line.trim().to_owned()).collect();
                let has = |name: &str| names.iter().any(|row| row == &format!("Name: {name}"));
                assert!(has("plain") && !has("__profc_plain"), "{}: {names:?}", linker.display());
                assert_eq!(has("_environ"), !i386, "{}: {names:?}", linker.display());
                names
            })
            .collect();
        assert_eq!(observed[0], observed[1], "i386={i386}");
    }
}
