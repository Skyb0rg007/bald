use crate::retained_link_fixture::{RetainedLinks, args};
use crate::support::macho_tools;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::image::LC_ID_DYLIB;
use bald_test_support_macho::lld_pairs::Image;

/// `value` quoted for a response file, as Python's `shlex.quote` would.
pub(crate) fn quote(value: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
    if !value.is_empty() && value.chars().all(safe) { value.to_owned() } else { format!("'{value}'") }
}

/// The `LC_ID_DYLIB` `(current, compatibility)` versions.
fn identity(image: &std::path::Path) -> (u32, u32) {
    let image = Image::read(image);
    let command = image.commands(LC_ID_DYLIB)[0];
    (Le::get_at::<u32>(command, 16), Le::get_at::<u32>(command, 20))
}

/// `-current_version` and `-platform_version` spellings edited in a response
/// file between retained links: each link matches a fresh one, a dylib
/// version skips empty components (`1..3` is 1.3) where a deployment target
/// rejects them, a failed edit leaves the output as it was, and repeating a
/// good link is a null link.
#[test]
fn version_spellings_edited_in_a_response_file_match_fresh_links() {
    if !macho_tools() {
        return;
    }
    let t = RetainedLinks::new();
    let response = t.path("versions.rsp");
    let at = format!("@{}", response.display());
    for arch in ["x86_64", "arm64"] {
        let obj = t.asm(arch, ".text\n.globl _foo\n_foo: ret\n");
        let base = ["-arch", arch, "-dylib", "-no_uuid", "-install_name", "/versions"];
        let flags = args(base.iter().chain(&["-platform_version", "macos", "11", "11", &at]));
        for (value, expected) in [
            ("1.2.3", Some(0x10203)),
            ("1..3", Some(0x10300)),
            (".2", Some(0x20000)),
            ("+1", None),
            ("", None),
            ("65535.255.255", Some(0xffff_ffff)),
            ("1.2.3..", Some(0x10203)),
        ] {
            let text = format!("-current_version {} -compatibility_version 1..2\n", quote(value));
            std::fs::write(&response, text).unwrap();
            let mut log = String::new();
            for _ in 0..2 {
                let (image, stderr) = t.compare(&[&obj], &flags, expected.is_some());
                if let Some(expected) = expected {
                    assert_eq!(identity(&image), (expected, 0x10200), "{value:?}");
                }
                log = stderr;
            }
            if expected.is_some() {
                assert!(log.contains("null-link:"), "{value:?}: {log}");
            }
        }
        let flags = args(base.iter().chain(&[at.as_str()]));
        for value in ["11.2", "11..2", "11.2.3", ".11", "12"] {
            std::fs::write(&response, format!("-platform_version macos {value} 13.1\n")).unwrap();
            let good = !["11..2", ".11"].contains(&value);
            t.compare(&[&obj], &flags, good);
            let (_, log) = t.compare(&[&obj], &flags, good);
            if good {
                assert!(log.contains("null-link:"), "{value}: {log}");
            }
        }
    }
}
