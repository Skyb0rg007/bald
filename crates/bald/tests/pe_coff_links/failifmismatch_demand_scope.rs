//! `/FAILIFMISMATCH` with quoted values, from directives, the command line,
//! unextracted, whole and LTO archive members, against lld-link.

use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::available;
use bald_test_support_pe::coff_object::section;
use std::ffi::OsStr;

#[test]
fn quoted_mismatch_values_apply_to_live_and_whole_archive_objects() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let archive = f.path("directives.lib");
    let whole = format!("/wholearchive:{}", archive.display());
    for values in [["one", "one"], ["one", "two"], ["a b=c", "a b=c"], ["a b=c", "a b=d"]] {
        let same = values[0] == values[1];
        for reverse in [false, true] {
            let mut objects: Vec<_> = values
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    let directive = format!(" /FAILIFMISMATCH:\"key={value}\"");
                    f.object(
                        &format!("d{i}"),
                        &[section(".drectve", directive.as_bytes(), 0x10_0a00, &[])],
                        &[],
                        0x8664,
                    )
                })
                .collect();
            if reverse {
                objects.reverse();
            }
            let command_line = format!("/FAILIFMISMATCH:key={}", values[usize::from(reverse)]);
            let _ = std::fs::remove_file(&archive);
            f.tool("llvm-ar", &[OsStr::new("rcs"), archive.as_os_str(), objects[1].as_os_str()]);
            for linker in LINKERS {
                f.raw_link(linker, &[&entry, &objects[0], &objects[1]], &[], same);
                f.raw_link(linker, &[&entry, &objects[1]], &[&command_line], same);
                f.raw_link(linker, &[&entry, &objects[0], &archive], &[], true);
                f.raw_link(linker, &[&entry, &objects[0], &archive], &[&whole], same);
            }
        }
    }
}

#[test]
fn lto_archive_members_check_mismatches_only_when_selected() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    for mode in ["-flto", "-flto=thin"] {
        let bitcode: Vec<_> = [("entry", "one=tail"), ("provider", "two=tail")]
            .iter()
            .map(|(name, value)| {
                let source = f.path(&format!("{name}.c"));
                let source_text =
                    format!("#pragma detect_mismatch(\"mode\", \"{value}\")\nint {name}(void){{return 42;}}\n");
                std::fs::write(&source, source_text).unwrap();
                let object = source.with_extension("bc");
                let args = ["-target", "x86_64-windows-msvc", mode, "-c"].map(OsStr::new);
                f.tool("clang", &[&args[..], &[source.as_os_str(), OsStr::new("-o"), object.as_os_str()]].concat());
                object
            })
            .collect();
        let archive = f.path("lto.lib");
        let _ = std::fs::remove_file(&archive);
        f.tool("llvm-ar", &[OsStr::new("rcs"), archive.as_os_str(), bitcode[1].as_os_str()]);
        for linker in LINKERS {
            for demanded in [false, true] {
                let flags: &[&str] = if demanded { &["/include:provider"] } else { &[] };
                let (image, output) = f.try_link(linker, "lto", &[&bitcode[0], &archive], flags);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(image.is_none(), demanded, "{mode} {linker:?}: {stderr}");
                if demanded {
                    assert!(stderr.contains("one=tail") && stderr.contains("two=tail"), "{mode} {linker:?}: {stderr}");
                }
            }
        }
    }
}
