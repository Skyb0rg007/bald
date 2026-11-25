#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, contains_bytes, has, run};
use std::path::PathBuf;
use std::process::Command;

fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// Compile C `source` (written to `name`) with clang for `target`.
fn cc(t: &P, target: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    run(Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .args(flags)
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// LLD 23: an optional include that names a lazy archive symbol becomes an ordinary
/// `/include:` (`addUndefined`, a GC root), so the member is loaded AND the function
/// survives `/OPT:REF` / `--gc-sections` (the image holds `mov eax, 0x5a17b`).
#[test]
fn lld_optional_include_satisfied_by_a_native_comdat_member_keeps_its_definition() {
    if !has("clang") || !has("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let t = P::new();
    let mut wrong = Vec::new();
    for target in ["x86_64-pc-windows-msvc", "x86_64-w64-mingw32"] {
        let msvc = target.ends_with("msvc");
        let reference = reference_lld_path(if msvc { Flavor::LldLink } else { Flavor::LdLld });
        if !reference.is_file() {
            eprintln!("skipping: no reference LLD");
            return;
        }
        let main = cc(&t, target, &format!("main-{target}.c"), "int mainCRTStartup(void) { return 0; }\n", &[]);
        let member = cc(
            &t,
            target,
            &format!("zp-{target}.c"),
            "int zlib_plugin(void) { return 0x5a17b; }\n",
            &["-ffunction-sections"],
        );
        let library = t.path(&format!("libzp-{target}.a"));
        let _ = std::fs::remove_file(&library);
        run(Command::new("llvm-ar").arg("rcs").arg(&library).arg(&member));
        let mut kept = Vec::new();
        for (who, linker) in [("lld", reference), ("bald", bald_as(&t, if msvc { "lld-link" } else { "ld.lld" }))] {
            let image = t.path(&format!("{target}-{who}.exe"));
            let mut command = Command::new(linker);
            command.env("BALD_CACHE", "0");
            if msvc {
                command
                    .args([
                        "/entry:mainCRTStartup",
                        "/subsystem:console",
                        "/nodefaultlib",
                        "/includeoptional:zlib_plugin",
                    ])
                    .arg(format!("/out:{}", image.display()));
            } else {
                command
                    .args(["-m", "i386pep", "--entry=mainCRTStartup", "-u", "zlib_plugin", "--gc-sections", "-o"])
                    .arg(&image);
            }
            let out = command.arg(&main).arg(&library).output().unwrap();
            assert!(out.status.success(), "{who} {target}: {}", String::from_utf8_lossy(&out.stderr));
            // mov eax, 0x5a17b
            kept.push(contains_bytes(&std::fs::read(&image).unwrap(), &[0xb8, 0x7b, 0xa1, 0x05, 0x00]));
        }
        assert!(kept[0], "LLD 23 {target} no longer keeps the optional include's definition");
        if !kept[1] {
            wrong.push(target);
        }
    }
    assert!(
        wrong.is_empty(),
        "bald collects the native COMDAT definition an optional include loaded:\n{}",
        wrong.join("\n")
    );
}
