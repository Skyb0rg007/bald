//! Executable metadata oracle against the repository's pinned LLD 23.
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::CetReport;
use bald_gnu_property_metadata::pauth::{self, CoreInfo};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn assemble(
    dir: &Path,
    name: &str,
    big: bool,
    note: Option<CoreInfo>,
    attrs: Option<CoreInfo>,
) -> PathBuf {
    let mut text = format!(".text\n.global {name}\n{name}: ret\n");
    if let Some(core) = note {
        text.push_str(&format!(".section .note.gnu.property,\"a\",%note\n.p2align 3\n.word 4,24,5\n.asciz \"GNU\"\n.word 0xc0000001,16\n.xword {},{}\n", core.platform, core.version));
    }
    if let Some(core) = attrs {
        let mut bytes = b"aeabi_pauthabi\0\0\0\x01".to_vec();
        fn uleb(mut value: u64, out: &mut Vec<u8>) {
            loop {
                let byte = value as u8 & 127;
                value >>= 7;
                out.push(byte | if value == 0 { 0 } else { 128 });
                if value == 0 {
                    break;
                }
            }
        }
        uleb(core.platform, &mut bytes);
        bytes.push(2);
        uleb(core.version, &mut bytes);
        let size = (4 + bytes.len()) as u32;
        let mut section = vec![b'A'];
        section.extend(if big {
            size.to_be_bytes()
        } else {
            size.to_le_bytes()
        });
        section.extend(bytes);
        text.push_str(".section .ARM.attributes,\"\",%0x70000003\n.byte ");
        text.push_str(
            &section
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        text.push('\n');
    }
    let source = dir.join(format!("{name}.s"));
    let object = source.with_extension("o");
    std::fs::write(&source, text).unwrap();
    run(Command::new("aarch64-linux-gnu-as")
        .arg(if big { "-EB" } else { "-EL" })
        .arg("-o")
        .arg(&object)
        .arg(source));
    object
}
fn output_note(path: &Path, big: bool) -> (Option<CoreInfo>, u32) {
    let bytes = std::fs::read(path).unwrap();
    let word = |at: usize, size: usize| {
        let mut value = 0u64;
        for i in 0..size {
            value = value << 8 | u64::from(bytes[at + if big { i } else { size - 1 - i }]);
        }
        value as usize
    };
    let headers = word(40, 8);
    let entry_size = word(58, 2);
    let count = word(60, 2);
    for index in 1..count {
        let at = headers + index * entry_size;
        if word(at + 4, 4) != 7 {
            continue;
        }
        let (start, size, align) = (word(at + 24, 8), word(at + 32, 8), word(at + 48, 8));
        let (words, metadata) = bald_gnu_property_metadata::read(
            &bytes[start..start + size],
            big,
            false,
            align as u64,
            true,
            |_| false,
            true,
        )
        .unwrap();
        let bits = words
            .iter()
            .find(|(kind, _)| *kind == 0xc0000000)
            .map_or(0, |(_, value)| *value);
        if metadata.pauth.is_some() || bits != 0 {
            return (metadata.pauth, bits);
        }
    }
    (None, 0)
}
fn output_core(path: &Path, big: bool) -> Option<CoreInfo> {
    output_note(path, big).0
}

#[test]
#[ignore = "requires pinned LLD23 and AArch64 binutils; run explicitly for metadata qualification"]
fn actual_lld_matches_core_merge_reports_attributes_and_output() {
    let reference = std::env::var_os("BALD_REFERENCE_LLD")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from("/root/projects/bald/target/reference-lld/7adf2479d6108373/ld.lld")
        });
    let version_output = run(Command::new(&reference).arg("--version"));
    let version = String::from_utf8(version_output.stdout).unwrap();
    assert!(
        version.starts_with("LLD 23.1.1 "),
        "metadata oracle requires pinned LLD23.1.1: {version}"
    );
    eprintln!("PAuth metadata reference: {}", version.trim());
    let dir =
        std::env::temp_dir().join(format!("bald-pauth-metadata-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let core = CoreInfo {
        platform: 0x123456789abcdef0,
        version: 0x23456789abcdef01,
    };
    let zero = CoreInfo {
        platform: 0,
        version: 0,
    };
    let mut checked = 0;
    for big in [false, true] {
        let marked = assemble(&dir, "marked", big, Some(core), None);
        let same = assemble(&dir, "same", big, Some(core), None);
        let missing = assemble(&dir, "missing", big, None, None);
        let invalid = assemble(&dir, "invalid", big, Some(zero), None);
        let other_platform = CoreInfo {
            platform: 8,
            ..core
        };
        let platform = assemble(&dir, "platform", big, Some(other_platform), None);
        let other_schema = CoreInfo { version: 9, ..core };
        let schema = assemble(&dir, "schema", big, Some(other_schema), None);
        // Pinned LLD23 incorrectly truncates attribute tags to unsigned32.
        // Keep parity cases within that range; the ABI-width exception below
        // verifies that Bald preserves high bits and refuses false matches.
        let attr_core = CoreInfo {
            platform: core.platform as u32 as u64,
            version: core.version as u32 as u64,
        };
        let attrs = assemble(&dir, "attrs", big, None, Some(attr_core));
        let attr_marked = assemble(&dir, "attr_marked", big, Some(attr_core), None);
        let attrs_zero = assemble(
            &dir,
            "attrs_zero",
            big,
            None,
            Some(CoreInfo {
                platform: 0,
                version: 1,
            }),
        );
        let unmarked_attrs = assemble(&dir, "attrs_none", big, None, Some(zero));
        let conflicting = assemble(&dir, "conflicting", big, Some(core), Some(other_schema));
        for (level, report) in [
            ("none", CetReport::None),
            ("warning", CetReport::Warning),
            ("error", CetReport::Error),
        ] {
            for inputs in [
                vec![(&marked, Some(core)), (&same, Some(core))],
                vec![(&missing, None), (&marked, Some(core))],
                vec![(&missing, None)],
                vec![(&invalid, Some(zero)), (&missing, None)],
                vec![(&marked, Some(core)), (&platform, Some(other_platform))],
                vec![(&marked, Some(core)), (&schema, Some(other_schema))],
                vec![(&attrs, Some(attr_core)), (&attr_marked, Some(attr_core))],
                vec![(&attrs_zero, Some(zero)), (&invalid, Some(zero))],
                vec![(&unmarked_attrs, None), (&missing, None)],
            ] {
                let diagnostics = Diagnostics::default();
                diagnostics.silence();
                let expected = pauth::merge(
                    inputs
                        .iter()
                        .map(|(path, core)| (path.to_str().unwrap(), *core)),
                    report,
                    &diagnostics,
                );
                let output = dir.join("out.so");
                let result = Command::new(&reference)
                    .args([
                        "-shared",
                        "--build-id=none",
                        "-z",
                        &format!("pauth-report={level}"),
                        "-o",
                    ])
                    .arg(&output)
                    .args(inputs.iter().map(|(path, _)| path))
                    .output()
                    .unwrap();
                assert_eq!(
                    result.status.success(),
                    expected.is_ok(),
                    "big={big} level={level} inputs={inputs:?}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                if let Ok(core) = expected {
                    assert_eq!(output_core(&output, big), core);
                }
                checked += 1;
            }
        }
        let output = dir.join("pac.so");
        let result = Command::new(&reference)
            .args(["-shared", "-z", "pac-plt", "-o"])
            .arg(&output)
            .arg(&marked)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            output_note(&output, big),
            (Some(core), 0),
            "valid core must not force legacy FEATURE_1_PAC"
        );
        let result = Command::new(&reference)
            .args(["-shared", "-z", "pauth-report=error", "--just-symbols"])
            .arg(&missing)
            .arg("-o")
            .arg(&output)
            .arg(&marked)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains("file does not have AArch64 PAuth core info")
        );
        checked += 2;
        let wide = assemble(&dir, "wide_attrs", big, None, Some(core));
        let output = dir.join("wide.so");
        let result = Command::new(&reference)
            .args(["-shared", "-o"])
            .arg(&output)
            .arg(&wide)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            output_core(&output, big),
            Some(attr_core),
            "freeze the LLD23 unsigned32 truncation bug"
        );
        assert_ne!(
            output_core(&output, big),
            Some(core),
            "ABI-width exception must stay explicit"
        );
        // Canonical Arm buildattr64 7.5.5 maps these to the full 64-bit GNU
        // property identity. The unit attribute oracle verifies lossless u64.
        assert!(pauth::reconcile(Some(attr_core), Some(core)).is_err());
        let result = Command::new(&reference)
            .args(["-shared", "-o"])
            .arg(&output)
            .arg(&wide)
            .arg(&attr_marked)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "freeze the incorrect ABI alias accepted by LLD23"
        );
        checked += 2;
        let invalid_both = assemble(
            &dir,
            "invalid_both",
            big,
            Some(zero),
            Some(CoreInfo {
                platform: 0,
                version: 1,
            }),
        );
        let output = dir.join("invalid_both.so");
        let result = Command::new(&reference)
            .args(["-shared", "-o"])
            .arg(output)
            .arg(invalid_both)
            .output()
            .unwrap();
        assert!(
            !result.status.success(),
            "freeze LLD23's pre-normalization invalid-pair comparison"
        );
        assert_eq!(
            pauth::reconcile(
                Some(zero),
                Some(CoreInfo {
                    platform: 0,
                    version: 1
                })
            )
            .unwrap(),
            Some(zero)
        );
        checked += 1;
        let output = dir.join("conflict.so");
        let result = Command::new(&reference)
            .args(["-shared", "-o"])
            .arg(output)
            .arg(conflicting)
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("conflicting AArch64 PAuth data"));
        assert!(pauth::reconcile(Some(core), Some(other_schema)).is_err());
        checked += 1;
    }
    eprintln!("PAuth metadata oracle: {checked} real LLD23 cases passed (ELF64LE/BE)");
    std::fs::remove_dir_all(dir).unwrap();
}
