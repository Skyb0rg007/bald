//! Round-34 audit of PE/COFF linking (lld-link and MinGW personalities)
//! against LLD 23's lld-link and GNU ld 2.42, found by differential
//! comparison of image structure and bytes.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald, bald_as_lld_link, readobj, tools};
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

/// Severity: wrong-output (image layout, `.CRT` protection). Without `-T`,
/// GNU ld 2.41/2.42 lays a MinGW image out by its built-in i386pep/i386pe
/// script: `.text .data .rdata .pdata .xdata .bss .edata .idata .CRT .tls
/// .rsrc .reloc`, with `.CRT` (the `.CRT$XC*`/`$XI*`/`$XL*` initializer and
/// TLS-callback tables) its own writable section (0xC0000040). Bald's GNU
/// personality uses LLD's MinGW model instead: `.rdata` and `.edata` before
/// `.data`, `.tls` before `.bss`, and `.CRT` merged into the read-only
/// `.rdata`. Repro: one object with `.text`, `.data`, `.rdata`, `.CRT$XCU`,
/// `.tls`, `.edata`, `.bss`, `.rsrc`; `x86_64-w64-mingw32-ld -m i386pep`
/// (2.41.90): `.text .data .rdata .bss .edata .idata .CRT .tls .rsrc
/// .reloc`; bald `-m i386pep`: `.text .rdata .edata .data .tls .bss .rsrc
/// .reloc` (i386pe the same). Offending code: the GNU personality shares
/// lld-link's `output_order_with_text`
/// (crates/bald-pe-write-prepare/src/synthetics.rs) and canonical `.CRT` ->
/// `.rdata` placement (`bald_pe_write_plan::canonical`, used by
/// crates/bald-pe-section-discovery/src/lib.rs `discover`).
#[test]
fn gnu_pe_builtin_layout_follows_the_default_script() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "g",
        "x86_64-w64-windows-gnu",
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.long 1\n.section .rdata,\"dr\"\n.long 2\n\
         .section .CRT$XCU,\"dw\"\n.quad mainCRTStartup\n.section .tls,\"dw\"\n.long 5\n.section .edata,\"dr\"\n\
         .long 0\n.bss\n.long 0\n.section .rsrc,\"dr\"\n.long 0\n",
    );
    let image = t.path("g.exe");
    let output =
        bald("mainCRTStartup", &image).env("BALD_CACHE", "0").args(["-m", "i386pep"]).arg(&object).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // GNU ld also emits an (empty) `.idata`; only the relative order of the
    // sections both linkers create is checked here.
    let names: Vec<String> = section_names(&image).into_iter().filter(|name| name != ".idata").collect();
    assert_eq!(names, [".text", ".data", ".rdata", ".bss", ".edata", ".CRT", ".tls", ".rsrc", ".reloc"]);
    let sections = readobj(&["--sections"], &image);
    let crt = sections.split("Section {").find(|section| section.contains("Name: .CRT ")).unwrap();
    assert!(crt.contains("IMAGE_SCN_MEM_WRITE"), "GNU .CRT must remain writable: {crt}");
}

/// The COFF header's TimeDateStamp.
fn time_date_stamp(image: &Path) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    u32::from_le_bytes(bytes[pe + 8..pe + 12].try_into().unwrap())
}

/// Severity: wrong-output (reproducible-build stamp). LLD 23 stamps the
/// image with `SOURCE_DATE_EPOCH` when it is set and neither `/TIMESTAMP` nor
/// `/Brepro` is given: lld-link, and the `ld.lld` MinGW driver, whose default
/// is `--insert-timestamp`. Bald's documented default stamp is 0 (where LLD
/// uses the clock), but it also ignores an explicit `SOURCE_DATE_EPOCH`, so
/// builds that pin the stamp get 0 instead. Repro: `SOURCE_DATE_EPOCH=
/// 1700000000 lld-link a.obj /entry:mainCRTStartup` -> LLD 23 TimeDateStamp
/// 0x6553F100 (2023-11-14), bald 0; `SOURCE_DATE_EPOCH=1700000000 ld.lld -m
/// i386pep e.o` -> LLD 0x6553F100, bald 0 (bald honours it only with an
/// explicit `--insert-timestamp`). Offending code: the stamp defaults in
/// crates/bald-args-pe-options/src/lld.rs and the GNU/MinGW `now()` that
/// only `--insert-timestamp` consults (crates/bald-args-pe-gnu/src/lib.rs).
#[test]
fn lld_personalities_stamp_source_date_epoch() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(&t, "a", ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    let image = t.path("a.exe");
    let output = bald_as_lld_link(t.dir.path())
        .env("BALD_CACHE", "0")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .args(["/entry:mainCRTStartup", "/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", image.display()))
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(time_date_stamp(&image), 0x6553_f100, "lld-link: SOURCE_DATE_EPOCH");

    let mingw = t.assemble("m", "x86_64-w64-windows-gnu", ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    let link = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).unwrap();
    let image = t.path("m.exe");
    let output = std::process::Command::new(&link)
        .env("BALD_CACHE", "0")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .args(["--no-fork", "-m", "i386pep", "-o"])
        .arg(&image)
        .arg(&mingw)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(time_date_stamp(&image), 0x6553_f100, "ld.lld -m i386pep: SOURCE_DATE_EPOCH");
}

/// Severity: wrong-output (header size, every file offset). LLD's
/// `Writer::finalizeAddresses` sizes the header area as `sizeof(coff_section)
/// * outputSections.size()` *before* `removeEmptySections`: `.reloc` always
/// counts (`removeUnusedSections` never drops it), and so does any output
/// section that still holds a zero-size chunk, such as the empty `.data`
/// every clang/llvm-mc object carries. Repro: `l1.obj` (`.text` calling
/// `*__imp_foo` for a local `foo`, plus the assembler's empty `.data` and
/// `.bss`) -> LLD 23 and 18: sections `.text .rdata .reloc` but
/// `SizeOfHeaders` 1024 (four headers counted: 0x78 + 0x108 + 4 * 40 >
/// 512), so `.text` starts at file offset 0x400; bald 512 and 0x200 (its
/// estimate counts the emitted sections plus one). Offending code:
/// `nsec_hint` in crates/bald-pe-image-layout/src/layout.rs.
#[test]
fn lld_link_header_size_counts_sections_removed_as_empty() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = x64(
        &t,
        "l1",
        ".text\n.globl mainCRTStartup, foo\nmainCRTStartup: call *__imp_foo(%rip)\nret\nfoo: ret\n.data\n.bss\n",
    );
    let image = link(&t, "l1.exe", &[&object], &[]);
    assert_eq!(section_names(&image), [".text", ".rdata", ".reloc"]);
    let headers = readobj(&["--file-headers"], &image);
    assert!(headers.contains("SizeOfHeaders: 1024"), "LLD counts the empty .data's header too:\n{headers}");
}

/// Severity: wrong-output (delay-import hint). LLD's
/// `DelayLoadContents::create` builds each delay-load name entry as
/// `HintNameChunk(extName, 0)`: the hint is always 0, while the regular
/// import table keeps the import library's ordinal hint (LLD 23 and 18).
/// Repro: `llvm-lib /def:` with `LIBRARY d.dll / EXPORTS f @7`, an object
/// calling `f` and defining `__delayLoadHelper2`, `lld-link ... d.lib
/// /delayload:d.dll` -> `llvm-readobj --coff-imports`: LLD `Symbol: f (0)`
/// under DelayImport, bald `Symbol: f (7)`. Offending code: the delay-load
/// hint/name table writer in crates/bald-pe-import/src/delay.rs (it reuses
/// the regular import's hint).
#[test]
fn lld_link_delay_import_hints_are_zero() {
    if !tools() {
        return;
    }
    let t = P::new();
    let def = t.path("d.def");
    std::fs::write(&def, "LIBRARY d.dll\nEXPORTS\n f @7\n").unwrap();
    let lib = t.path("d.lib");
    let status = std::process::Command::new("llvm-lib")
        .arg("/machine:x64")
        .arg(format!("/def:{}", def.display()))
        .arg(format!("/out:{}", lib.display()))
        .status();
    if !status.is_ok_and(|status| status.success()) {
        eprintln!("skipping: llvm-lib missing");
        return;
    }
    let object = x64(
        &t,
        "m",
        ".text\n.globl mainCRTStartup, __delayLoadHelper2\nmainCRTStartup: call f\nret\n__delayLoadHelper2: ret\n",
    );
    let image = link(&t, "m.exe", &[&object, &lib], &["/delayload:d.dll"]);
    let imports = readobj(&["--coff-imports"], &image);
    let delay = imports.split("DelayImport {").nth(1).expect("a delay-import descriptor");
    assert!(delay.contains("Symbol: f (0)"), "LLD writes hint 0 in delay-load names:\n{imports}");
}
