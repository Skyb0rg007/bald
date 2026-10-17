//! Inputs without a direct placement can still affect generated output.
#![cfg(unix)]

use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, section};
use bald_test_support_macho::macho::have_arm64_clang;
use std::path::Path;
use std::process::{Command, Output};

struct Project(tempfile::TempDir);

fn tools() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let available = *AVAILABLE.get_or_init(have_arm64_clang);
    if !available {
        eprintln!("skipping: clang cannot assemble arm64 Mach-O");
    }
    available
}

impl Project {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("fresh")).unwrap();
        Self(temp)
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn compile(&self, name: &str, source: &str) {
        std::fs::write(self.path().join(format!("{name}.s")), source).unwrap();
        success(
            &Command::new("clang")
                .current_dir(self.path())
                .args([
                    "-target",
                    "arm64-apple-macos11",
                    "-c",
                    &format!("{name}.s"),
                    "-o",
                    &format!("{name}.o"),
                ])
                .output()
                .unwrap(),
        );
    }

    fn link(&self, objects: &[&str], incremental: bool, fresh: bool) -> Output {
        let mut command = Command::new(bald_executable());
        command.current_dir(self.path()).args([
            "--no-fork",
            "--stats",
            "-dylib",
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-install_name",
            "/test/safety.dylib",
            "-o",
            if fresh { "fresh/out" } else { "out" },
        ]);
        if incremental {
            command.arg("--incremental");
        }
        command.args(objects).env(
            "BALD_CACHE",
            if fresh {
                "0".into()
            } else {
                self.path().join("cache").into_os_string()
            },
        );
        command.output().unwrap()
    }

    fn agrees(&self, objects: &[&str], incremental: bool) -> String {
        let output = self.link(objects, incremental, false);
        success(&output);
        success(&self.link(objects, incremental, true));
        let cached = std::fs::read(self.path().join("out")).unwrap();
        let fresh = std::fs::read(self.path().join("fresh/out")).unwrap();
        if incremental {
            // Re-placement can retain different LINKEDIT symbol/string slots.
            // Compare the current executable, data and generated table bytes.
            for name in ["__text", "__data", "__unwind_info", "__objc_imageinfo"] {
                let payload = |bytes: &[u8]| {
                    section(bytes, name)
                        .map(|s| bytes[s.file_offset as usize..][..s.size as usize].to_vec())
                };
                assert!(
                    payload(&cached) == payload(&fresh),
                    "{name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        } else {
            assert!(
                cached == fresh,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        String::from_utf8(output.stderr).unwrap()
    }
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn unwind(encoding: u32, value: u32) -> String {
    format!(
        ".text\n.globl _foo\n_foo: mov w0, #{value}\nret\n\
         .section __LD,__compact_unwind,regular,debug\n\
         .quad _foo\n.long 8\n.long {encoding}\n.quad 0\n.quad 0\n"
    )
}

#[test]
fn compact_unwind_edits_refresh_generated_tables() {
    if !tools() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        for encoding in [0x0200_0000, 0x0400_0000, 0x0200_0000] {
            t.compile("a", &unwind(encoding, 42));
            t.agrees(&["a.o"], incremental);
        }
        // Unchanged metadata must keep ordinary body edits patchable.
        t.compile("a", &unwind(0x0200_0000, 43));
        let stats = t.agrees(&["a.o"], incremental);
        assert!(stats.contains("patch-link"), "{stats}");
    }
}

#[test]
fn compact_unwind_edits_do_not_hide_current_errors() {
    if !tools() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        t.compile("a", &unwind(0x0200_0000, 42));
        t.agrees(&["a.o"], incremental);
        // DWARF mode requires an FDE that this object does not supply.
        t.compile("a", &unwind(0x0300_0000, 42));
        for fresh in [false, true] {
            let output = t.link(&["a.o"], incremental, fresh);
            assert!(
                !output.status.success(),
                "cached link hid invalid unwind metadata"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("no __eh_frame FDE"));
        }
    }
}

#[test]
fn coalesced_objc_records_refresh_flags_and_validate_swift_versions() {
    if !tools() {
        return;
    }
    let source = |flags| {
        format!(".section __DATA,__objc_imageinfo,regular,no_dead_strip\n.long 0\n.long {flags}\n")
    };
    for incremental in [false, true] {
        let t = Project::new();
        t.compile("a", &source(0x640));
        for flags in [0x640, 0x600, 0x640] {
            t.compile("b", &source(flags));
            t.agrees(&["a.o", "b.o"], incremental);
            let bytes = std::fs::read(t.path().join("out")).unwrap();
            let info = section(&bytes, "__objc_imageinfo").unwrap();
            assert_eq!(le32(&bytes, info.file_offset as usize + 4), flags);
        }
        t.compile("b", &source(0x740));
        for fresh in [false, true] {
            let output = t.link(&["a.o", "b.o"], incremental, fresh);
            assert!(
                !output.status.success(),
                "cached link hid incompatible Swift ABIs"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("Swift version mismatch"));
        }
    }
}

#[test]
fn repeated_objects_update_every_contribution() {
    if !tools() {
        return;
    }
    for incremental in [false, true] {
        let t = Project::new();
        for value in [42u64, 43, 44] {
            t.compile("a", &format!(".data\n.quad {value}\n"));
            t.agrees(&["a.o", "a.o"], incremental);
            let bytes = std::fs::read(t.path().join("out")).unwrap();
            let data = section(&bytes, "__data").unwrap();
            let start = data.file_offset as usize;
            for offset in [0, 8] {
                assert_eq!(
                    &bytes[start + offset..start + offset + 8],
                    &value.to_le_bytes()
                );
            }
            let null = t.link(&["a.o", "a.o"], incremental, false);
            success(&null);
            assert!(String::from_utf8_lossy(&null.stderr).contains("null-link"));
        }
    }
}
