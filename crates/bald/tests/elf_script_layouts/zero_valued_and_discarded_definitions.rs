//! Zero-valued, weak null and discarded definitions of one symbol under a
//! script that places a section at address 0 and discards others, by bald
//! (fresh and cached) and its GNU ld 2.44 or LLD reference.

use bald_test_support_host_tools::asm_links::AsmLinks;
use std::path::Path;

const USE: &str = ".text\n.globl _start\n_start:mov $target,%rax\ncmp $0,%rax\nsete %dil\nmovzbl %dil,%edi\n\
                   add $41,%edi\nmov $60,%eax\nsyscall\n.data\n.globl pointer\npointer:.quad target,alias\n";
const SCRIPT: &str = "ENTRY(_start) alias = target; SECTIONS { .zero 0 : { *(.zero) } . = 0x400000; \
                      .text : { *(.text) } . = ALIGN(0x1000); .data : { *(.data) } /DISCARD/ : { *(.discard) } }";

fn data(t: &AsmLinks, image: &str) -> Vec<u8> {
    t.tool("llvm-objcopy", &["--dump-section", &format!(".data={image}.data"), image, "inspected.o"]);
    std::fs::read(t.path(&format!("{image}.data"))).unwrap()
}

fn target(t: &AsmLinks, image: &str) -> u64 {
    let symbols = t.tool("readelf", &["-sW", image]);
    let row = symbols.lines().find(|line| line.ends_with(" target")).unwrap_or_else(|| panic!("{symbols}"));
    u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

fn link(t: &AsmLinks, linker: &Path, image: &str, args: &[&str], cache: Option<&str>) -> bool {
    let bald: &[&str] = if linker.starts_with(t.path("")) { &["--threads=1", "--stats"] } else { &[] };
    let cache = cache.map_or_else(|| "0".into(), |name| t.path(name).into_os_string());
    let output = t.run_cached(linker, &[bald, args, &["-o", image]].concat(), cache);
    output.status.success()
}

#[test]
fn zero_valued_definitions_keep_their_identity_across_edits() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], true) else { return };
    t.obj("use", USE);
    t.obj("weak", ".section .discard,\"aw\"\n.weak target\ntarget:.quad 99\n");
    t.write("layout.ld", SCRIPT);
    for section in [false, true] {
        for value in [0u64, 0, 7, 0] {
            t.obj(
                "definition",
                &if section {
                    format!(".section .zero,\"aw\"\n.space {value}\n.globl target\ntarget:.quad 42\n")
                } else {
                    format!(".globl target\ntarget={value}\n")
                },
            );
            for (index, [reference, bald]) in t.pairs().iter().enumerate() {
                let cache = format!("cache-{index}");
                for (linker, image, cache) in
                    [(bald, "fresh", None), (bald, "cached", Some(cache.as_str())), (reference, "reference", None)]
                {
                    let what = format!("{} section={section} value={value} {cache:?}", linker.display());
                    let args = ["-T", "layout.ld", "use.o", "weak.o", "definition.o"];
                    assert!(link(&t, linker, image, &args, cache), "{what}");
                    assert_eq!(target(&t, image), value, "{what}");
                    assert_eq!(data(&t, image), [value.to_le_bytes(), value.to_le_bytes()].concat(), "{what}");
                    // Linux refuses to map a PT_LOAD at address 0, so only
                    // absolute definitions run.
                    if !section {
                        assert_eq!(t.exit_code(image), Some(if value == 0 { 42 } else { 41 }), "{what}");
                    }
                }
            }
        }
    }
}

/// A weak null and a COMMON winner the script discards differ, under GC
/// too; a zero-valued absolute definition then replaces the COMMON.
#[test]
fn weak_null_and_discarded_common_winners_differ() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy"], true) else { return };
    t.obj("use", USE);
    t.obj("weak-use", &format!(".weak target\n{USE}"));
    t.obj("common", ".comm target,8,8\n");
    t.obj("zero", ".globl target\ntarget=0\n");
    t.write("weak-null.ld", &SCRIPT.replace("alias = target;", "alias = 0;"));
    t.write("discard-common.ld", &SCRIPT.replace("*(.discard)", "*(.discard) *(COMMON)"));
    let rows: [(&[&str], &str, bool); 3] = [
        (&["weak-use.o"], "weak-null.ld", true),
        (&["use.o", "common.o"], "discard-common.ld", false),
        (&["use.o", "common.o", "zero.o"], "discard-common.ld", true),
    ];
    for (index, [reference, bald]) in t.pairs().iter().enumerate() {
        let cache = format!("cache-extra-{index}");
        for gc in [&[][..], &["--gc-sections", "-u", "pointer"]] {
            for (inputs, layout, good) in rows {
                for (linker, image, cache) in
                    [(reference, "reference", None), (bald, "fresh", None), (bald, "cached", Some(cache.as_str()))]
                {
                    let args = [gc, &["-T", layout], inputs].concat();
                    let what = format!("{} {args:?} {cache:?}", linker.display());
                    assert_eq!(link(&t, linker, image, &args, cache), good, "{what}");
                    if good {
                        assert_eq!(data(&t, image), [0; 16], "{what}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_discarded_strong_winner_still_fails() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj("use", USE);
    t.obj("discarded", ".section .discard,\"aw\"\n.globl target\ntarget:.quad 1\n");
    t.write("layout.ld", SCRIPT);
    for linker in t.gnu_lld_and_bald() {
        let output = t.link(&linker, &["-T", "layout.ld", "use.o", "discarded.o"]);
        assert!(!output.status.success(), "{}", linker.display());
        assert!(String::from_utf8_lossy(&output.stderr).to_lowercase().contains("discard"), "{}", linker.display());
    }
}
