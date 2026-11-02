//! Default merges retain native patch ownership for inputs and generated tables.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, assert_ok, export_rva, read_at_rva, stderr, tools};
use std::process::Command;

#[test]
fn default_aliases_and_generated_exports_keep_native_patch_proofs() {
    if !tools() {
        return;
    }
    for target in ["x86_64-pc-windows-msvc", "i686-pc-windows-msvc", "aarch64-pc-windows-msvc"] {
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
                    .env("BALD_CACHE", if fresh { "0".into() } else { t.path("cache").into_os_string() })
                    .output()
                    .unwrap();
                assert_ok(&output);
                if step != 0 && !fresh {
                    assert!(stderr(&output).contains("patch-link:"), "{target}: {}", stderr(&output));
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

#[test]
fn gnu_readonly_runtime_tables_keep_native_patches_and_callback_bounds() {
    if !tools() {
        return;
    }
    let t = P::new();
    let fixed = t.assemble(
        "fixed",
        "x86_64-w64-windows-gnu",
        ".text\n.globl entry\nentry: retq\n.section .rdata,\"dr\"\n.quad 0x5a5a5a5a5a5a5a5a\n",
    );
    for (step, count) in [1usize, 1, 2, 2, 1].into_iter().enumerate() {
        let changed = t.assemble(
            "changed",
            "x86_64-w64-windows-gnu",
            &format!(".data\n.long {step}\n.section .CRT$XCU,\"dr\"\n{}", ".quad entry\n".repeat(count)),
        );
        for fresh in [false, true] {
            let image = t.path(if fresh { "fresh.exe" } else { "app.exe" });
            let output = Command::new(bald_executable())
                .args(["--no-fork", "--threads=1", "--stats", "--incremental", "-m", "i386pep", "-e", "entry", "-o"])
                .arg(&image)
                .arg(&fixed)
                .arg(&changed)
                .env("BALD_CACHE", if fresh { "0".into() } else { t.path("cache").into_os_string() })
                .output()
                .unwrap();
            assert_ok(&output);
            if !fresh && matches!(step, 1 | 3) {
                assert!(stderr(&output).contains("patch-link:"), "{}", stderr(&output));
            }
            if !fresh && matches!(step, 2 | 4) {
                assert!(stderr(&output).contains("GNU CRT geometry changed"), "{}", stderr(&output));
            }
            let symbols = bald_test_support_pe::pe::run(Command::new("llvm-nm").arg(&image));
            let address = |name: &str| {
                symbols
                    .lines()
                    .find_map(|line| {
                        line.strip_suffix(&format!(" {name}"))
                            .and_then(|row| u64::from_str_radix(row.split_whitespace().next()?, 16).ok())
                    })
                    .unwrap()
            };
            let start = address("___crt_xc_start__");
            let end = address("___crt_xc_end__");
            // Incremental links also reserve 32 null initializer entries.
            assert_eq!(end - start, ((count + 32) * 8) as u64, "{symbols}");
            let base = bald_test_support_pe::pe::hex(&bald_test_support_pe::pe::header_field(&image, "ImageBase"));
            let bytes = read_at_rva(&image, start - base, count * 8);
            for word in bytes.chunks_exact(8) {
                assert_eq!(u64::from_le_bytes(word.try_into().unwrap()), address("entry"));
            }
        }
    }
}
