//! Preserve declaration precedence while avoiding redundant NOTYPE updates.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn metadata(image: &Path) -> Vec<String> {
    let rows = readelf_stdout(&["--dyn-syms", "-W"], image);
    rows.lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == "external").then(|| {
                fields[3..7]
                    .iter()
                    .map(|field| (*field).to_owned())
                    .collect()
            })
        })
        .unwrap_or_else(|| panic!("missing dynamic declaration: {rows}"))
}

#[test]
fn undefined_type_precedence_matches_each_native_frontend() {
    if !available("cc") || !available("ld") || !available("llvm-readelf") {
        return;
    }
    let mut t = TestDir::new();
    let specifications = [
        ("weak", Some("function")),
        ("globl", None),
        ("globl", Some("object")),
        ("globl", Some("function")),
        ("weak", Some("object")),
        ("weak", None),
    ];
    let objects: Vec<_> = specifications.iter().enumerate().map(|(index, (binding, kind))| {
        let kind = kind.map_or_else(String::new, |kind| format!(".type external,@{kind}\n"));
        t.obj(&format!("declaration{index}.s"), &format!(
            ".{binding} external\n{kind}.data\n.quad external\n.section .note.GNU-stack,\"\",@progbits\n"
        ), &[])
    }).collect();
    let lld_driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld_driver).unwrap();
    let mut mismatches = Vec::new();
    for lld in [false, true] {
        let reference = if lld {
            reference_lld_path(Flavor::LdLld)
        } else {
            PathBuf::from("ld")
        };
        let candidate = if lld {
            lld_driver.clone()
        } else {
            bald_executable()
        };
        // Native producers distinguish first-typed (GNU) from first-seen (LLD)
        // metadata, independently of later changes to reference strength.
        for (case, order) in [[0, 1, 4], [0, 1, 2], [3, 1, 2], [1, 1, 0], [5, 4, 0]]
            .into_iter()
            .chain((0..6).flat_map(|first| (0..6).map(move |second| [first, second, second])))
            .enumerate()
        {
            let inputs: Vec<_> = order.iter().map(|&index| &objects[index]).collect();
            let expected = t.path("reference.so");
            output_ok(
                Command::new(&reference)
                    .arg("-shared")
                    .args(&inputs)
                    .arg("-o")
                    .arg(&expected),
                "reference declaration order",
            );
            let expected = metadata(&expected);
            for workers in [1, 4] {
                let image = t.path("candidate.so");
                output_ok(
                    Command::new(&candidate)
                        .env("BALD_CACHE", "0")
                        .arg("--no-fork")
                        .arg(format!("--threads={workers}"))
                        .arg("-shared")
                        .args(&inputs)
                        .arg("-o")
                        .arg(&image),
                    "candidate declaration order",
                );
                let actual = metadata(&image);
                eprintln!(
                    "lld={lld} case={case} workers={workers}: reference={expected:?}, candidate={actual:?}"
                );
                if actual != expected {
                    mismatches.push(format!("lld={lld} case={case} workers={workers}: reference={expected:?}, candidate={actual:?}"));
                }
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn repeated_untyped_references_still_merge_hidden_and_protected_visibility() {
    if !available("cc") || !available("ld") {
        return;
    }
    let mut t = TestDir::new();
    let first = t.obj("first.s", ".data\n.globl external\n.quad external\n", &[]);
    let driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &driver).unwrap();
    for visibility in ["hidden", "internal", "protected"] {
        let later = t.obj(
            "later.s",
            &format!(".data\n.globl external\n.{visibility} external\n.quad external\n"),
            &[],
        );
        for lld in [false, true] {
            let reference = if lld {
                reference_lld_path(Flavor::LdLld)
            } else {
                PathBuf::from("ld")
            };
            let candidate = if lld {
                driver.clone()
            } else {
                bald_executable()
            };
            for (program, workers) in [
                (&reference, None),
                (&candidate, Some(1)),
                (&candidate, Some(4)),
            ] {
                let mut command = Command::new(program);
                if let Some(workers) = workers {
                    command
                        .env("BALD_CACHE", "0")
                        .arg("--no-fork")
                        .arg(format!("--threads={workers}"));
                }
                let out = command
                    .arg("-shared")
                    .arg(&first)
                    .arg(&later)
                    .arg("-o")
                    .arg(t.path("bad.so"))
                    .output()
                    .unwrap();
                assert!(
                    !out.status.success(),
                    "lld={lld} visibility={visibility} unexpectedly linked"
                );
                assert!(String::from_utf8_lossy(&out.stderr).contains("external"));
            }
        }
    }
}
