#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, bald, bald_as_lld_link, readobj, tools};
use std::path::{Path, PathBuf};

/// Assemble `source` for `x86_64-pc-windows-msvc` into `<name>.obj`.
fn x64(t: &P, name: &str, source: &str) -> PathBuf {
    t.assemble(name, "x86_64-pc-windows-msvc", source)
}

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

/// LLD's `Writer::createSections` creates the standard output sections first,
/// in the fixed order `.text`, `.bss`, `.rdata`, `.buildid`, `.data`, `.pdata`,
/// `.idata`, `.edata`, `.didat`, `.rsrc`, `.reloc`, `.ctors`, `.dtors`, so
/// `.data` always comes before `.pdata` (link.exe agrees), and an unmerged
/// `.bss` (kept apart because `.data` is `/SECTION:.data,S` shared) comes right
/// after `.text`.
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

/// After its fixed standard sections, LLD creates output sections while
/// iterating a `std::map<(name, characteristics), chunks>`, i.e. in byte order
/// of the output name, whatever the order the inputs mention them in (LLD 23
/// and 18 agree).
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

/// LLD's final `stable_sort` in `Writer::createSections` moves every
/// `IMAGE_SCN_MEM_DISCARDABLE` output section behind all mapped ones (and
/// `.rsrc` behind the other mapped ones), "because the loader cannot handle
/// holes" left when stripping discardable sections.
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

/// GNU ld 2.44's i386pep default script keeps the ordinary section order `.text
/// .data .rdata .bss .edata .idata .tls .rsrc .reloc` and places initializer
/// `.CRT$XC*` contributions inside read-only `.rdata`. Keep the table's actual
/// section and protection covered alongside the ordinary section order.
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
         .section .CRT$XCU,\"dw\"\n.globl crt_record\ncrt_record: .quad mainCRTStartup\n.section .tls,\"dw\"\n.long 5\n.section .edata,\"dr\"\n\
         .long 0\n.bss\n.long 0\n.section .rsrc,\"dr\"\n.long 0\n",
    );
    let image = t.path("g.exe");
    let output =
        bald("mainCRTStartup", &image).env("BALD_CACHE", "0").args(["-m", "i386pep"]).arg(&object).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    // GNU ld also emits an (empty) `.idata`; only the relative order of the
    // sections both linkers create is checked here.
    let names: Vec<String> = section_names(&image).into_iter().filter(|name| name != ".idata").collect();
    assert_eq!(names, [".text", ".data", ".rdata", ".bss", ".edata", ".tls", ".rsrc", ".reloc"]);
    let sections = readobj(&["--sections"], &image);
    let rdata = sections.split("Section {").find(|section| section.contains("Name: .rdata ")).unwrap();
    assert!(!rdata.contains("IMAGE_SCN_MEM_WRITE"), "GNU 2.44 keeps the initializer table read-only: {rdata}");
    let symbols = readobj(&["--symbols"], &image);
    let crt = symbols.split("Symbol {").find(|symbol| symbol.contains("Name: crt_record\n")).unwrap();
    assert!(crt.contains("Section: .rdata "), "GNU 2.44 places the initializer table in .rdata: {crt}");
}

/// The COFF header's TimeDateStamp.
fn time_date_stamp(image: &Path) -> u32 {
    let bytes = std::fs::read(image).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    u32::from_le_bytes(bytes[pe + 8..pe + 12].try_into().unwrap())
}

/// LLD 23 stamps the image with `SOURCE_DATE_EPOCH` when it is set and neither
/// `/TIMESTAMP` nor `/Brepro` is given: lld-link, and the `ld.lld` MinGW
/// driver, whose default is `--insert-timestamp`.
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

/// LLD's `Writer::finalizeAddresses` sizes the header area as
/// `sizeof(coff_section) * outputSections.size()` *before*
/// `removeEmptySections`: `.reloc` always counts (`removeUnusedSections` never
/// drops it), and so does any output section that still holds a zero-size
/// chunk, such as the empty `.data` every clang/llvm-mc object carries.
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

/// LLD's `DelayLoadContents::create` builds each delay-load name entry as
/// `HintNameChunk(extName, 0)`: the hint is always 0, while the regular import
/// table keeps the import library's ordinal hint (LLD 23 and 18).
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
