use crate::support::macho_tools;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::read_at_vmaddr;
use bald_test_support_macho::lld_pairs::{Image, LldPairs};
use bald_test_support_macho::macho::objdump;
use std::path::{Path, PathBuf};

const LC_ROUTINES_64: u32 = 0x1a;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const S_MOD_INIT_FUNC_POINTERS: u32 = 9;
const S_INIT_FUNC_OFFSETS: u32 = 22;

fn link(t: &LldPairs, arch: &str, version: &'static str, obj: &Path, flags: &[&str]) -> (PathBuf, Image) {
    t.set_version(version);
    let path = t.link(arch, false, &[obj], &[&["-dylib"], flags].concat(), true).0.unwrap();
    let image = Image::read(&path);
    (path, image)
}

fn init_address(image: &Image) -> u64 {
    Le::get_at::<u64>(image.commands(LC_ROUTINES_64)[0], 8)
}

fn has_type(image: &Image, kind: u32) -> bool {
    image.sections().iter().any(|s| s.flags & 0xff == kind)
}

#[test]
fn explicit_chains_do_not_enable_init_offsets_on_older_targets() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(arch, ".text\n.globl _first\n_first: ret\n");
        let (_, image) = link(&t, arch, "11", &obj, &["-init", "_first", "-fixup_chains"]);
        assert!(image.section("__TEXT", "__init_offsets").is_none(), "{arch}");
        assert_eq!(init_address(&image), image.value("_first"), "{arch}");
        assert!(!has_type(&image, S_MOD_INIT_FUNC_POINTERS), "{arch}");
    }
}

#[test]
fn legacy_init_needs_no_data_page() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for (arch, version) in [("arm64", "11"), ("x86_64", "10.14")] {
        let obj = t.asm(arch, ".text\n.globl _first\n_first: ret\n");
        let (_, ordinary) = link(&t, arch, version, &obj, &[]);
        let (path, image) = link(&t, arch, version, &obj, &["-init", "_first"]);
        assert_eq!(init_address(&image), image.value("_first"), "{arch}");
        assert!(!image.sections().iter().any(|s| s.segment.starts_with("__DATA")), "{arch}");
        assert_eq!(image.data.len(), ordinary.data.len(), "{arch}");
        assert!(objdump(&["--macho", "--private-headers"], &path).contains("LC_ROUTINES_64"), "{arch}");
    }
}

#[test]
fn init_command_precedes_aligned_source_pointers() {
    if !macho_tools() {
        return;
    }
    let t = LldPairs::new();
    for arch in ["arm64", "x86_64"] {
        let obj = t.asm(
            arch,
            ".text\n.globl _first, _second, _third\n_first: ret\n_second: ret\n_third: ret\n\
             .section __DATA_CONST,__aaa,mod_init_funcs\n.p2align 5\n.globl _aligned\n_aligned: .quad _second\n\
             .section __DATA,__mod_init_func,mod_init_funcs\n.p2align 3\n.quad _third\n.subsections_via_symbols\n",
        );
        for version in ["10.14", "11", "13"] {
            for extra in [&[][..], &["-no_fixup_chains"]] {
                let what = format!("{arch} {version} {extra:?}");
                let (path, image) = link(&t, arch, version, &obj, &[&["-init", "_first"], extra].concat());
                assert_eq!(init_address(&image), image.value("_first"), "{what}");
                let expected = vec![image.value("_second"), image.value("_third")];
                let converted = version == "13" && extra.is_empty();
                let offsets = image.section("__TEXT", "__init_offsets");
                assert_eq!(offsets.is_some(), converted, "{what}");
                if let Some(offsets) = offsets {
                    assert_eq!(offsets.flags & 0xff, S_INIT_FUNC_OFFSETS, "{what}");
                    let at = offsets.file_offset as usize;
                    let pointers: Vec<u64> = (0..offsets.size as usize / 4)
                        .map(|i| u64::from(Le::get_at::<u32>(&image.data, at + 4 * i)))
                        .collect();
                    assert_eq!(pointers, expected, "{what}");
                    continue;
                }
                let mut sections: Vec<_> =
                    image.sections().into_iter().filter(|s| s.flags & 0xff == S_MOD_INIT_FUNC_POINTERS).collect();
                sections.sort_by_key(|s| s.address);
                let classic = image.has_command(LC_DYLD_INFO_ONLY);
                let pointers: Vec<u64> = sections
                    .iter()
                    .flat_map(|s| (0..s.size).step_by(8).map(move |offset| s.address + offset))
                    .map(|address| Le::get_at::<u64>(&read_at_vmaddr(&image.data, address, 8).unwrap(), 0))
                    .map(|value| if classic { value } else { value & ((1 << 36) - 1) })
                    .collect();
                assert_eq!(pointers, expected, "{what}");
                assert_eq!(image.value("_aligned") % 32, 0, "{what}");
                assert!(objdump(&["--macho", "--private-headers"], &path).contains("LC_ROUTINES_64"), "{what}");
                if classic {
                    let rebases = objdump(&["--macho", "--rebase"], &path);
                    assert!(rebases.contains(&format!("0x{:08X}", sections[0].address)), "{what}: {rebases}");
                }
            }
        }
    }
}
