//! Round-34 audit of PE/COFF linking (lld-link and MinGW personalities)
//! against LLD 23's lld-link and GNU ld 2.42, found by differential
//! comparison of image structure and bytes.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald_as_lld_link, readobj, tools};
use std::path::{Path, PathBuf};

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}

/// Link `inputs` with bald's lld-link personality into `<out>`, entry
/// `mainCRTStartup`, console subsystem, no default libraries.
fn link(t: &P, out: &str, inputs: &[&Path], extra: &[&str]) -> PathBuf {
    let image = t.path(out);
    let output = bald_as_lld_link(t.dir.path())
        .env("BALD_CACHE", "0")
        .current_dir(t.dir.path())
        .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", image.display()))
        .args(inputs)
        .args(extra)
        .output()
        .unwrap();
    assert!(output.status.success(), "bald lld-link failed: {}", String::from_utf8_lossy(&output.stderr));
    image
}

/// The image's section names in header order.
fn section_names(image: &Path) -> Vec<String> {
    readobj(&["--sections"], image)
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(|name| name.split(' ').next().unwrap().to_string())
        .collect()
}

/// Severity: wrong-output (section order). LLD's `Writer::createSections`
/// creates the standard output sections first, in the fixed order `.text`,
/// `.bss`, `.rdata`, `.buildid`, `.data`, `.pdata`, `.idata`, `.edata`,
/// `.didat`, `.rsrc`, `.reloc`, `.ctors`, `.dtors`, so `.data` always comes
/// before `.pdata` (link.exe agrees), and an unmerged `.bss` (kept apart
/// because `.data` is `/SECTION:.data,S` shared) comes right after `.text`.
/// Repro: any x64 object with a non-leaf function (`.pdata`) and `.data`;
/// `lld-link a.obj /entry:mainCRTStartup` -> LLD 23 and 18: `.text .data
/// .pdata`; bald: `.text .pdata .data`. With `/section:.data,s` and a
/// `.bss` contribution LLD gives `.text .bss .rdata .data`, bald `.text
/// .rdata .data .bss`. Offending code: `order_key` in
/// `output_order_with_text`, crates/bald-pe-write-prepare/src/synthetics.rs
/// (ranks `.pdata`/`.xdata` 2 ahead of `.data` at 3, and `.bss` 4 last).
#[test]
fn lld_link_standard_output_sections_follow_lld_creation_order() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "a",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.long 1\n.section .pdata,\"dr\"\n.long 2,2,2\n\
         .section .rdata,\"dr\"\n.long 3\n.section .bss,\"bw\"\n.zero 16\n",
    );
    let image = link(&t, "a.exe", &[&object], &[]);
    assert_eq!(section_names(&image), [".text", ".rdata", ".data", ".pdata"], "LLD: .data before .pdata");
    let shared = link(&t, "s.exe", &[&object], &["/section:.data,s"]);
    assert_eq!(
        section_names(&shared),
        [".text", ".bss", ".rdata", ".data", ".pdata"],
        "LLD: an unmerged .bss directly follows .text"
    );
}

/// Severity: wrong-output (section order). After its fixed standard
/// sections, LLD creates output sections while iterating a
/// `std::map<(name, characteristics), chunks>`, i.e. in byte order of the
/// output name, whatever the order the inputs mention them in (LLD 23 and
/// 18 agree). Repro: one object defining, in this order, `zzz`, `.tls$`,
/// `.CRT$XCU`, `aaa`, `.A`, `.Z` -> LLD: `.A .CRT .Z .tls aaa zzz`; bald
/// keeps first-seen order `zzz .tls .CRT aaa .A .Z`. The same applies to
/// MinGW `.debug_*` sections (LLD `.debug_abbrev .debug_aranges ...`, bald
/// in input order). Offending code: the `index` tie-break of
/// `output_order_with_text`, crates/bald-pe-write-prepare/src/synthetics.rs.
#[test]
fn lld_link_custom_output_sections_are_sorted_by_name() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "a",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section zzz,\"dr\"\n.long 1\n.section .tls$,\"dw\"\n.long 1\n\
         .section .CRT$XCU,\"dr\"\n.long 1\n.section aaa,\"dw\"\n.long 1\n.section .A,\"dr\"\n.long 1\n\
         .section .Z,\"dw\"\n.long 1\n",
    );
    let image = link(&t, "a.exe", &[&object], &[]);
    assert_eq!(section_names(&image), [".text", ".A", ".CRT", ".Z", ".tls", "aaa", "zzz"]);
}

/// Severity: wrong-output (section order). LLD's final `stable_sort` in
/// `Writer::createSections` moves every `IMAGE_SCN_MEM_DISCARDABLE` output
/// section behind all mapped ones (and `.rsrc` behind the other mapped
/// ones), "because the loader cannot handle holes" left when stripping
/// discardable sections. Repro: an object with a custom `"drD"` section
/// `.disc`, then `.data`, `.rsrc`, `.zz` -> LLD 23: `.text .data .zz .rsrc
/// .disc`; bald: `.text .data .disc .zz .rsrc` (a discardable section in
/// the middle of the image). Offending code: `order_key` in
/// `output_order_with_text`, crates/bald-pe-write-prepare/src/synthetics.rs
/// (only `.reloc` and `.debug_*` names are ranked last).
#[test]
fn lld_link_discardable_custom_sections_go_last() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "a",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .disc,\"drD\"\n.long 1\n.data\n.long 1\n\
         .section .rsrc,\"dr\"\n.long 1\n.section .zz,\"dr\"\n.long 2\n",
    );
    let image = link(&t, "a.exe", &[&object], &[]);
    assert_eq!(section_names(&image), [".text", ".data", ".zz", ".rsrc", ".disc"]);
}
