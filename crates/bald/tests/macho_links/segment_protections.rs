use crate::support::macho_tools;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::LC_DYLD_CHAINED_FIXUPS;
use bald_test_support_macho::lld_pairs::LldPairs;

const SG_READ_ONLY: u32 = 0x10;

#[test]
fn segprot_sets_existing_and_custom_segment_protections() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    let obj = t.asm("arm64", ".text\n.globl _api\n_api: ret\n.section __CUSTOM,__stuff\n.quad 1\n");
    let flags = ["-dylib", "-segprot", "__TEXT", "rwx", "r", "-segprot", "__CUSTOM", "rw", "r"];
    for image in t.both("arm64", &[&obj], &flags) {
        let protections = image.protections();
        assert_eq!(protections["__TEXT"], (7, 1));
        assert_eq!(protections["__CUSTOM"], (3, 1));
    }
}

/// Segment flags are independent of the placement fields.
#[test]
fn segprot_keeps_data_const_read_only_after_fixups() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        for count in [1, 2200] {
            let obj = t.asm(
                arch,
                &format!(
                    ".text\n.globl _api\n_api: ret\n.data\n.globl _mutable\n_mutable: .quad 7\n\
                     .section __DATA_CONST,__const\n{}",
                    ".quad _mutable\n".repeat(count)
                ),
            );
            for chained in [false, true] {
                for segprot in [
                    None,
                    Some(["__TEXT", "rwx", "r"]),
                    Some(["__DATA", "rw", "r"]),
                    Some(["__DATA_CONST", "rw", "rw"]),
                    Some(["__LINKEDIT", "rw", "r"]),
                    Some(["__ABSENT", "rw", "r"]),
                ] {
                    let mut flags = vec!["-dylib", if chained { "-fixup_chains" } else { "-no_fixup_chains" }];
                    if let Some(segprot) = segprot {
                        flags.push("-segprot");
                        flags.extend(segprot);
                    }
                    if segprot.is_some_and(|s| s[0] == "__LINKEDIT") {
                        t.both_fail(arch, &[&obj], &flags);
                        continue;
                    }
                    let what = format!("{arch} count={count} {flags:?}");
                    let images = t.both(arch, &[&obj], &flags);
                    assert_eq!(images[0].protections(), images[1].protections(), "{what}");
                    for image in &images {
                        assert_eq!(image.section("__DATA_CONST", "__const").unwrap().size, 8 * count as u64, "{what}");
                        assert_eq!(image.has_command(LC_DYLD_CHAINED_FIXUPS), chained, "{what}");
                        assert!(image.segment("__DATA").is_some(), "{what}");
                        let flags = image.segment("__DATA_CONST").unwrap().flags;
                        assert_eq!(flags & SG_READ_ONLY, SG_READ_ONLY, "{what}");
                    }
                    let [candidate, reference] =
                        images.map(|i| i.segments().into_iter().map(|s| s.flags).collect::<Vec<_>>());
                    assert_eq!(candidate, reference, "{what}");
                }
            }
        }
    }
}

/// Import records and names force LINKEDIT fixup metadata growth.
#[test]
fn segprot_applies_to_renamed_segments_across_linkedit_pages() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let mut sizes = Vec::new();
        for count in [1, 2200] {
            let quads: String = (0..count).map(|i| format!(".quad _ext{i}\n")).collect();
            let obj = t.asm(
                arch,
                &format!(".text\n.globl _api\n_api: ret\n.data\n_value: .quad 1\n.section __MOVABLE,__data\n{quads}"),
            );
            let symbols = (0..count).map(|i| format!("_ext{i}")).collect::<Vec<_>>().join(",");
            let stub = t.stub(&format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {symbols} ]\n"));
            let flags = [
                "-dylib",
                "-fixup_chains",
                "-rename_segment",
                "__MOVABLE",
                "__RENAMED",
                "-segprot",
                "__RENAMED",
                "rw",
                "rw",
            ];
            let images = t.both(arch, &[&obj, &stub], &flags);
            for image in &images {
                let protections = image.protections();
                assert!(!protections.contains_key("__MOVABLE"), "{arch} {count}");
                assert_eq!(protections["__RENAMED"], (3, 3), "{arch} {count}");
                assert_eq!(image.section("__RENAMED", "__data").unwrap().size, 8 * count as u64, "{arch} {count}");
                assert_eq!(protections["__TEXT"], images[0].protections()["__TEXT"], "{arch} {count}");
            }
            sizes.push(images.map(|i| Le::get_at::<u32>(i.commands(LC_DYLD_CHAINED_FIXUPS)[0], 12)));
        }
        for (small, large) in sizes[0].iter().zip(&sizes[1]) {
            assert!(*large > small + 4096, "{arch}: {sizes:?}");
        }
    }
}
