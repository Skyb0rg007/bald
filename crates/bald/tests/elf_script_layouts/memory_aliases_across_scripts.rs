//! MEMORY and REGION_ALIAS identities declared across explicit (`-T`) and
//! input scripts, compared with GNU ld 2.44 and LLD; a retained relink after
//! a script edit matches a fresh link.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::Path;

const REGION: &str = "MEMORY { ram(rwx) : ORIGIN = 0x400000, LENGTH = 0x10000 }\n";
const LAYOUT: &str = "SECTIONS { .text : { *(.text) } >ram } value = ORIGIN(ram);\n";

const CASES: &[&[&str]] = &[
    &["-T", "base.ld", "alias.ld"],
    &["alias.ld", "-T", "base.ld"],
    &["-T", "base.ld", "-T", "alias.ld"],
    &["-T", "base.ld", "nested.ld"],
    &["-T", "base.ld", "alias.ld", "chain.ld"],
    &["-T", "base.ld", "collision.ld"],
    &["-T", "base.ld", "-T", "collision.ld"],
    &["region.ld", "alias.ld", "-T", "layout.ld"],
    &["region.ld", "-T", "alias.ld", "-T", "layout.ld"],
    &["region.ld", "-T", "alias.ld", "-T", "chain.ld", "-T", "layout.ld"],
    &["alias.ld", "region.ld", "-T", "layout.ld"],
    &["-T", "base.ld", "redecl.ld"],
    &["-T", "base.ld", "-T", "redecl.ld"],
    &["redecl.ld", "-T", "base.ld"],
    &["-T", "base.ld", "noop.ld"],
    &["-T", "base.ld", "noop.ld", "alias.ld"],
];

/// `.text`'s address and bytes, `_start` and `value`, and the exit status.
type Linked = (u64, Vec<u8>, [Option<u64>; 2], Option<i32>);

fn observe(t: &AsmLinks, output: &str) -> Linked {
    let image = Image::read(&t.path(output));
    let text = image.expect(".text");
    let symbols = image.symbols();
    let status = t.exit_code(output);
    (text.addr, image.contents(text).to_vec(), ["_start", "value"].map(|name| symbols.get(name).copied()), status)
}

/// Link `main.o <args>` into `output`; a failure leaves an earlier output
/// as it was, and a bald link matches a fresh one without the cache.
fn link(t: &AsmLinks, linker: &Path, args: &[&str], output: &str, cache: Option<&str>) -> Option<Linked> {
    let previous = std::fs::read(t.path(output)).ok();
    let all = [&["main.o"][..], args, &["-o", output]].concat();
    let result = t.run_cached(linker, &all, cache.map_or_else(|| "0".into(), |cache| t.path(cache)));
    if !result.status.success() {
        let why = format!("{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&result.stderr));
        assert!(std::fs::read(t.path(output)).ok() == previous, "{why}: a failed link changed {output}");
        return None;
    }
    if cache.is_some() {
        let fresh = format!("{output}-fresh");
        t.run_ok(linker, &[&["main.o"][..], args, &["-o", &fresh]].concat());
        assert!(std::fs::read(t.path(&fresh)).unwrap() == std::fs::read(t.path(output)).unwrap(), "{args:?}");
    }
    Some(observe(t, output))
}

#[test]
fn memory_regions_and_aliases_from_every_script_kind_match_the_references() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj(
        "main",
        ".globl _start\n.text\n_start:\n  movabs $value,%rdi\n  shr $20,%edi\n  add $3,%edi\n  mov $60,%eax\n  syscall\n",
    );
    for (name, text) in [
        ("alias.ld", "REGION_ALIAS(\"alias\", \"ram\")\n"),
        ("chain.ld", "REGION_ALIAS(\"chain\", \"alias\")\n"),
        ("collision.ld", "REGION_ALIAS(\"ram\", \"ram\")\n"),
        ("nested.ld", "INPUT(alias.ld chain.ld)\n"),
        ("noop.ld", "/* no declarations */\n"),
        ("region.ld", REGION),
        ("layout.ld", LAYOUT),
        ("base.ld", &format!("{REGION}{LAYOUT}")),
    ] {
        t.write(name, text);
    }
    for (pair, [reference, candidate]) in t.pairs().iter().enumerate() {
        for (case, args) in CASES.iter().enumerate() {
            for origin in [0x500000, 0x600000] {
                t.write("redecl.ld", &format!("MEMORY {{ ram(rwx) : ORIGIN = {origin}, LENGTH = 0x20000 }}\n"));
                let [expected, output] = ["reference", "candidate"].map(|who| format!("{pair}-{case}-{who}"));
                let _ = std::fs::remove_file(t.path(&expected));
                if origin == 0x500000 {
                    let _ = std::fs::remove_file(t.path(&output));
                }
                let cache = format!("cache-{pair}-{case}");
                assert_eq!(
                    link(&t, reference, args, &expected, None),
                    link(&t, candidate, args, &output, Some(&cache)),
                    "{} {args:?} {origin:#x}",
                    candidate.display()
                );
            }
        }
    }
}
