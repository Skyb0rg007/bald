//! `-sectalign` naming a section by its output (renamed) name, compared with
//! ld64.lld, and `-r -d` defining common symbols in `__DATA,__common`.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

#[test]
fn sectalign_applies_to_the_output_segment_and_section_names() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-readobj"], false) else { return };
    let obj = t.obj_for(
        "mac",
        "x86_64-apple-macos",
        &[],
        ".text\n.globl _main\n_main: ret\n.section __DATA,__const\n.quad 7\n",
    );
    let rename = ["-rename_section", "__DATA", "__const", "__RENAMED", "__value"];
    for (options, segment, section) in [(&[][..], "__DATA_CONST", "__const"), (&rename[..], "__RENAMED", "__value")] {
        for linker in t.lld_pair(Flavor::Ld64Lld) {
            let platform = ["-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0", "-dylib", "-data_const"];
            let align = ["-sectalign", segment, section, "0x4000", "-o", "out", &obj];
            t.run_ok(&linker, &[&platform[..], options, &align].concat());
            let headers = t.tool("llvm-readobj", &["--sections", "out"]);
            let record =
                headers.split("Section {").find(|record| record.contains(&format!("Name: {section} "))).unwrap();
            let case = format!("{} {section}:\n{record}", linker.display());
            assert!(record.contains(&format!("Segment: {segment} ")) && record.contains("Alignment: 14\n"), "{case}");
            let address = record.split_once("Address: 0x").unwrap().1.lines().next().unwrap();
            assert_eq!(u64::from_str_radix(address, 16).unwrap() % 0x4000, 0, "{case}");
        }
    }
}

/// LLD's Mach-O driver does not implement `-r`, so the section and nlist
/// contract is checked directly, with the ordinary `-r` as a control.
#[test]
fn relocatable_define_commons_allocates_them_in_data_common() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-nm", "llvm-objdump", "llvm-readobj"], false) else { return };
    let ld64 = t.bald("ld64.lld");
    let partial = |define: bool, inputs: &[&str]| {
        let mut args = vec!["-platform_version", "macos", "11", "11", "-r"];
        args.extend(define.then_some("-d"));
        args.extend(["-arch", "x86_64", "-o", "out"]);
        args.extend(inputs);
        t.run_ok(&ld64, &args);
        t.tool("llvm-nm", &["-m", "out"])
    };
    let obj = t.obj_for("common", "x86_64-apple-macos", &[], ".comm _common,24,4\n");
    assert!(partial(false, &[&obj]).contains("(common)"));
    let symbols = partial(true, &[&obj]);
    assert!(symbols.contains("(__DATA,__common)") && !symbols.contains("(common)"), "{symbols}");
    let other = t.obj_for("common2", "x86_64-apple-macos", &[], ".comm _common,40,5\n.comm _second,8,3\n");
    let symbols = partial(true, &[&obj, &other]);
    assert_eq!(symbols.matches("external _common").count(), 1, "{symbols}");
    assert!(!symbols.contains("(common)"), "{symbols}");
    assert!(t.tool("llvm-objdump", &["--macho", "--section-headers", "out"]).contains("__common"));
    let details = t.tool("llvm-readobj", &["--sections", "out"]);
    let common = details.split("Section {").find(|record| record.contains("Name: __common ")).unwrap();
    assert!(common.contains("Size: 0x30\n") && common.contains("Alignment: 5\n"), "{common}");
    let strong = t.obj_for("strong", "x86_64-apple-macos", &[], ".data\n.globl _common\n_common: .quad 7\n");
    let symbols = partial(true, &[&obj, &other, &strong]);
    assert!(
        symbols.lines().any(|line| line.contains("(__DATA,__data)") && line.contains("external _common")),
        "{symbols}"
    );
}
