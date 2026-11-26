//! Mach-O common symbols: an archive's strong definition is not extracted
//! for a common, as in ld64.lld, and `-commons` chooses between a common
//! and a dylib export, the last option winning.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};

const MACOS: [&str; 6] = ["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0"];
const TARGET: &str = "x86_64-apple-macos";

#[test]
fn a_common_does_not_extract_an_archive_definition() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let common = t.obj_for("common", TARGET, &[], ".comm _value,8,3\n");
    let strong = t.obj_for("strong", TARGET, &[], ".data\n.globl _value\n_value: .quad 123\n");
    t.tool("llvm-ar", &["rcs", "strong.a", &strong]);
    for linker in [reference_lld_path(Flavor::Ld64Lld), t.bald("bald")] {
        t.link_ok(&linker, &[&MACOS[..], &["-dylib", &common, "strong.a"]].concat());
        let symbols = t.tool("llvm-readobj", &["--symbols", "out"]);
        assert!(symbols.contains("Section: __common"), "{linker:?}: {symbols}");
    }
}

#[test]
fn commons_option_chooses_between_the_common_and_a_dylib_export() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let common = t.obj_for("common", TARGET, &[], ".comm _value,8,3\n.data\n.quad _value\n");
    t.write(
        "lib.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libvalue.dylib\n\
         exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _value ]\n...\n",
    );
    let args = [&MACOS[..], &["-dylib", &common, "lib.tbd"]].concat();
    let bald = t.bald("bald");
    for (flags, imported) in [
        (&[][..], false),
        (&["-commons", "use_dylibs"][..], true),
        (&["-commons", "use_dylibs", "-commons", "ignore_dylibs"][..], false),
    ] {
        t.link_ok(&bald, &[&args[..], flags].concat());
        let symbols = t.tool("llvm-nm", &["out"]);
        assert_eq!(symbols.contains("U _value"), imported, "{flags:?}: {symbols}");
    }
    t.link_fails(&bald, &[&args[..], &["-commons", "error"]].concat(), "_value");
}
