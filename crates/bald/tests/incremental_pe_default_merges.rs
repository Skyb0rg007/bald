//! Default merges retain native patch ownership for inputs and generated tables.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, assert_ok, export_rva, read_at_rva, stderr, tools};
use std::process::Command;

#[test]
fn default_aliases_and_generated_exports_keep_native_patch_proofs() {
    if !tools() {
        return;
    }
    for target in [
        "x86_64-pc-windows-msvc",
        "i686-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        let t = P::new();
        for (step, value) in [0u32, 7, 13].into_iter().enumerate() {
            let object = t.cc_flags(target, "code.c", &format!(
                "int zero[32]; int state={value}; int entry(void){{return state+zero[0];}} int caller(void){{return entry();}}"
            ), &["-O0"]);
            let mut images = Vec::new();
            for fresh in [false, true] {
                let image = t.path(if fresh { "fresh.exe" } else { "app.exe" });
                let output = Command::new(bald_executable())
                    .args([
                        "--no-fork",
                        "--threads=1",
                        "--stats",
                        "/incremental",
                        "/entry:entry",
                        "/subsystem:console",
                        "/nodefaultlib",
                        "/safeseh:no",
                        "/opt:noref,noicf",
                        "/timestamp:0",
                        "/export:state,data",
                        "/export:entry",
                        "/export:caller",
                    ])
                    .arg(format!("/out:{}", image.display()))
                    .arg(&object)
                    .env(
                        "BALD_CACHE",
                        if fresh {
                            "0".into()
                        } else {
                            t.path("cache").into_os_string()
                        },
                    )
                    .output()
                    .unwrap();
                assert_ok(&output);
                if step != 0 && !fresh {
                    assert!(
                        stderr(&output).contains("patch-link:"),
                        "{target}: {}",
                        stderr(&output)
                    );
                }
                let rva = export_rva(&image, "state");
                if value != 0 {
                    assert_eq!(read_at_rva(&image, rva, 4), value.to_le_bytes());
                }
                assert_eq!(&std::fs::read(&image).unwrap()[..2], b"MZ");
                images.push(image);
            }
            // Both output paths expose all three exports after each edit.
            for image in images {
                assert_ne!(export_rva(&image, "entry"), 0);
                assert_ne!(export_rva(&image, "caller"), 0);
            }
        }
    }
}
