//! Hot archive members whose COMDAT data sits in fixed-order sections leave
//! the warm image once nothing references them.

use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::bald_as_lld_link;
use bald_test_support_pe::pe::has;
use bald_test_support_pe::pe::pe_has_section;
use bald_test_support_pe::pe::run;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

fn assemble(t: &P, name: &str, source: &str, arch: &str) -> PathBuf {
    let path = t.path(&format!("{name}.s"));
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("obj");
    run(Command::new("clang")
        .args(["-target", &format!("{arch}-pc-windows-msvc"), "-c"])
        .arg(&path)
        .arg("-o")
        .arg(&object));
    object
}

/// Link `name.exe` with `cache` as `BALD_CACHE`; returns its stderr.
fn link(t: &P, name: &str, inputs: &[&Path], flags: &[&str], cache: &Path) -> (PathBuf, String) {
    let out = t.path(&format!("{name}.exe"));
    let output = bald_as_lld_link(t.dir.path())
        .current_dir(t.dir.path())
        .env("BALD_CACHE", cache)
        .args(["/entry:entry", "/subsystem:console", "/safeseh:no"])
        .arg(format!("/out:{}", out.display()))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{name}: {stderr}");
    (out, stderr)
}

#[test]
fn hot_fixed_sections_leave_with_unneeded_archive_members() {
    for tool in ["clang", "llvm-ar"] {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return;
        }
    }
    let t = P::new();
    let flags = ["--no-fork", "--stats", "/incremental", "/opt:noref,noicf"];
    for arch in ["x86_64", "i686", "aarch64"] {
        let prefix = if arch == "i686" { "_" } else { "" };
        let word = if arch == "i686" { ".long" } else { ".quad" };
        for section in [".CRT$XCU", ".tls$M", ".ctors", ".rdata"] {
            for role in ["associative", "discard"] {
                let case = format!("{arch}{}-{role}", section.replace('$', "-"));
                let cache = t.path(&format!("cache-{case}"));
                let context = format!("{arch} {section} {role}");
                let entry = assemble(
                    &t,
                    &format!("entry-{arch}"),
                    &format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n{word} {prefix}foo\n"),
                    arch,
                );
                let library = t.path(&format!("initializers-{case}.lib"));
                let output_section = section.split('$').next().unwrap().as_bytes();
                let leader = if role == "associative" { "anchor" } else { "init_table" };
                let table = if role == "discard" { ".globl init_table\ninit_table:\n" } else { "" };
                let incremental = format!("incremental-{case}");
                for value in [41, 42] {
                    let body = if arch == "aarch64" {
                        format!("mov w0,#{value}\nret")
                    } else {
                        format!("mov ${value},%eax\nret")
                    };
                    let source = format!(
                        ".text\n.globl {prefix}foo\n{prefix}foo:{body}\n.text\ninit:ret\n\
                         .section .data,\"dw\",discard,anchor\n.globl anchor\nanchor:.long 0\n\
                         .section {section},\"dr\",{role},{leader}\n{table}{word} init\n"
                    );
                    let object = assemble(&t, &format!("initializer-{arch}"), &source, arch);
                    let _ = std::fs::remove_file(&library);
                    run(Command::new("llvm-ar").arg("rcs").arg(&library).arg(&object));
                    let (image, log) = link(&t, &incremental, &[&entry, &library], &flags, &cache);
                    if value == 42 && !log.contains("patch-link:") {
                        let hot = std::fs::read_to_string(format!("{}.pe-hot", cache.display())).unwrap();
                        assert!(hot.contains(&format!("initializer-{arch}.obj")), "{context}: {hot}");
                    }
                    assert!(pe_has_section(&image, output_section), "{context}");
                }
                // The first edit either reconstructs a detail from cold runs, or
                // records the member as hot in a full link. Both compact COMDAT keys.
                let entry = assemble(
                    &t,
                    &format!("entry-{arch}"),
                    &format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n"),
                    arch,
                );
                let (image, log) = link(&t, &incremental, &[&entry, &library], &flags, &cache);
                let (fresh, _) = link(&t, &format!("cold-{case}"), &[&entry, &library], &[], Path::new("0"));
                assert!(!pe_has_section(&fresh, output_section), "{context}");
                if section == ".rdata" {
                    // Ordinary unused COMDAT data can stay without observable effects.
                    assert!(log.contains("patch-link:"), "{context}: {log}");
                } else {
                    assert!(!pe_has_section(&image, output_section), "{context}: {log}");
                }
                let (_, log) = link(&t, &incremental, &[&entry, &library], &flags, &cache);
                assert!(log.contains("null-link:"), "{context}: {log}");
            }
        }
    }
}
