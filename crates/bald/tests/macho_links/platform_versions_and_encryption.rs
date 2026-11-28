use crate::support::{Ld64Pairs, MACOS13, macho_tools};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::{LC_BUILD_VERSION, load_commands};
use bald_test_support_macho::lld_pairs::Image;

const LC_ENCRYPTION_INFO_64: u32 = 0x2c;

/// Each LC_BUILD_VERSION's `(platform, minos, sdk)`.
fn build_versions(image: &Image) -> Vec<(u32, u32, u32)> {
    image
        .commands(LC_BUILD_VERSION)
        .iter()
        .map(|c| (Le::get_at::<u32>(c, 8), Le::get_at::<u32>(c, 12), Le::get_at::<u32>(c, 16)))
        .collect()
}

#[test]
fn zippered_outputs_keep_both_platform_versions() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let macos = t.c("arm64", "int macos_symbol;", &[]);
    let catalyst = t.compile("arm64-apple-ios14-macabi", "int catalyst_symbol;", &[], "c");
    for reverse in [false, true] {
        let mut versions =
            [["-platform_version", "macos", "11", "12"], ["-platform_version", "mac-catalyst", "14", "15"]];
        if reverse {
            versions.reverse();
        }
        let versions = versions.concat();
        for mode in ["-dylib", "-bundle"] {
            for reference in [false, true] {
                let image = Image::read(&t.link_as(
                    reference,
                    "arm64",
                    MACOS13,
                    &[&macos],
                    &[&[mode], &versions[..]].concat(),
                    true,
                ));
                assert_eq!(
                    build_versions(&image),
                    [(1, 11 << 16, 12 << 16), (6, 14 << 16, 15 << 16)],
                    "reverse={reverse} {mode} reference={reference}"
                );
            }
        }
        // Pinned LLD checks native object platforms against macOS only.
        t.link_as(false, "arm64", MACOS13, &[&macos, &catalyst], &[&["-dylib"], &versions[..]].concat(), true);
    }
    for reference in [false, true] {
        t.fails(reference, &[&macos], &["-dylib", "-platform_version", "ios", "16", "16"]);
        t.fails(reference, &[&macos], &["-execute", "-platform_version", "mac-catalyst", "14", "15"]);
        let flags = ["-dylib", "-platform_version", "macos", "11", "12", "-platform_version", "macos", "12", "13"];
        assert_eq!(
            build_versions(&t.link(reference, &[&macos], &flags)),
            [(1, 12 << 16, 13 << 16)],
            "reference={reference}"
        );
    }
}

/// Device platforms encrypt by default, simulators and macOS do not, and the
/// last of `-no_encryption` and `-encryptable` wins. The range starts after
/// the first page and ends with `__TEXT`.
#[test]
fn device_encryption_ranges_follow_the_last_option() {
    if !macho_tools() {
        return;
    }
    let t = Ld64Pairs::new();
    let object = t.c("arm64", "int main(void){return 0;}", &[]);
    let original = std::fs::read(&object).unwrap();
    for (platform, identifier, minimum, target, default) in [
        ("ios", 2, "16", "arm64-ios", true),
        ("tvos", 3, "16", "arm64-tvos", true),
        ("watchos", 4, "9", "arm64-watchos", true),
        ("xros", 11, "1", "arm64-xros", true),
        ("ios-simulator", 7, "16", "arm64-ios-simulator", false),
        ("macos", 1, "13", "arm64-macos", false),
    ] {
        let mut raw = original.clone();
        let version = minimum.parse::<u32>().unwrap() << 16;
        for command in load_commands(&original).into_iter().filter(|c| c.cmd == LC_BUILD_VERSION) {
            for (at, value) in [(8, identifier), (12, version), (16, version)] {
                raw[command.offset + at..][..4].copy_from_slice(&u32::to_le_bytes(value));
            }
        }
        std::fs::write(&object, raw).unwrap();
        t.system(&format!("[ {target} ]"), "dyld_stub_binder");
        for mode in [&[][..], &["-dylib"]] {
            for (options, present) in [
                (&[][..], default),
                (&["-no_encryption"], false),
                (&["-no_encryption", "-encryptable"], true),
                (&["-encryptable", "-no_encryption"], false),
            ] {
                for reference in [false, true] {
                    let what = format!("{platform} {mode:?} {options:?} reference={reference}");
                    let flags = [mode, options].concat();
                    let image = Image::read(&t.link_as(
                        reference,
                        "arm64",
                        [platform, minimum, minimum],
                        &[&object],
                        &flags,
                        true,
                    ));
                    let commands = image.commands(LC_ENCRYPTION_INFO_64);
                    assert_eq!(commands.len(), usize::from(present), "{what}");
                    let text = image.section("__TEXT", "__text").unwrap();
                    let start = text.file_offset as usize;
                    assert_eq!(image.data[start..start + 8], [0, 0, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6], "{what}");
                    if present {
                        let command = commands[0];
                        let (cryptoff, cryptsize) =
                            (u64::from(Le::get_at::<u32>(command, 8)), u64::from(Le::get_at::<u32>(command, 12)));
                        let segment = image.segment("__TEXT").unwrap();
                        assert_eq!(cryptoff, 16384, "{what}");
                        assert_eq!(cryptoff + cryptsize, segment.fileoff + segment.filesize, "{what}");
                        assert_eq!(cryptsize % 16384, 0, "{what}");
                        assert_eq!((Le::get_at::<u32>(command, 16), Le::get_at::<u32>(command, 20)), (0, 0), "{what}");
                        assert!(text.address - segment.vmaddr >= cryptoff, "{what}");
                    }
                }
            }
        }
    }
}
