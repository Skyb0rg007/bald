#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-42 audit: ld.lld-personality symbol resolution against the pinned
//! LLD 23 after the 9f7ca78de/e24c0c09b repairs (default-version bitcode
//! names, PROVIDE and `--defsym` over shared and excluded definitions).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `ld.lld`.
fn bald_lld(dir: &Path) -> PathBuf {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit42-lldres-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it to `<object>` with
/// `clang -c -O1 -fPIC` plus `flags`.
fn compile(dir: &Path, stem: &str, object: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIC"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(object),
        &file,
    );
}

/// Sorted `<binding> <name>` pairs of the `.dynsym` entries of `path` whose
/// name is `name` with any version suffix.
fn dynsym_versions(path: &Path, name: &str) -> Vec<String> {
    let out = run_ok(Command::new("llvm-readelf").arg("--dyn-syms").arg(path), "llvm-readelf");
    let mut found: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let symbol = *fields.get(7)?;
            let base = symbol.split('@').next()?;
            (base == name && fields.get(6) != Some(&"UND")).then(|| format!("{} {symbol}", fields[4]))
        })
        .collect();
    found.sort();
    found
}

/// Severity: wrong-output (missing export; programs linking against the
/// library fail: "undefined symbol: foo"). Input: compiler-generated
/// (found while probing the 9f7ca78de default-version repair; reduced to
/// C: a shared library whose non-LTO compatibility file keeps `foo@V1`
/// and a weak default `foo@@V2` with `.symver`, next to an `-flto` file
/// that defines the real `foo`, exported through a glibc-style version
/// script that lists `foo` in both version nodes).
///
/// LLD 23 enters `foo@@V2` under its stem `foo`, and when a default-version
/// name joins an existing symbol the symbol takes the versioned name
/// (`SymbolTable::insert`: `sym->setName(name)`, `hasVersionSuffix`). So in
/// `-shared compat.o real.o` the strong bitcode `foo` replaces the weak
/// native `foo@@V2` body but stays `foo@@V2`; the version script does not
/// re-version it. The library exports `foo@V1` and `foo@@V2`, and a program
/// calling `foo` links and prints "foo real" (full or thin LTO, either
/// order). bald agrees when `real.o` is native, and when both are bitcode.
///
/// With a native `compat.o` and a bitcode `real.o` bald writes only
/// `foo@V1`: the default version is gone, so a program built against the
/// library cannot link (`undefined symbol: foo`). Without `foo@V1` in the
/// compat file, bald instead exports `foo@@V1` (after "attempt to reassign
/// symbol 'foo' of version 'V1' to version 'V2'"), the version the script
/// gives the plain name. The bitcode winner keeps its plain name instead of
/// the native `@@` name it joined. Likely: crates/bald-lto-resolution
/// (`lookup_name` is now used for both personalities, but the merged
/// symbol's emitted name/version still follow the IR winner) and
/// crates/bald-resolve-symver (`fold_versions`).
#[test]
fn lld_bitcode_definition_joining_a_native_default_version_keeps_the_versioned_name() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = scratch("bitcode-joins-default");
    compile(
        &dir,
        "compat",
        "compat.o",
        "const char *foo_v1(void) { return \"foo v1\"; }\n\
         __attribute__((weak)) const char *foo_v2(void) { return \"foo default\"; }\n\
         __asm__(\".symver foo_v1, foo@V1\");\n\
         __asm__(\".symver foo_v2, foo@@V2\");\n",
        &[],
    );
    let real = "const char *foo(void) { return \"foo real\"; }\n";
    compile(&dir, "real", "real-full.o", real, &["-flto"]);
    compile(&dir, "real", "real-thin.o", real, &["-flto=thin"]);
    compile(
        &dir,
        "drv",
        "drv.o",
        "#include <stdio.h>\nconst char *foo(void);\nint main(void) { puts(foo()); return 0; }\n",
        &["-fPIE"],
    );
    std::fs::write(dir.join("v.map"), "V1 { global: foo; local: *; };\nV2 { global: foo; } V1;\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for real in ["real-full.o", "real-thin.o"] {
        for inputs in [["compat.o", real], [real, "compat.o"]] {
            let mut results = Vec::new();
            for linker in [&reference, &bald] {
                let _ = std::fs::remove_file(dir.join("libv.so"));
                run_ok(
                    Command::new(linker)
                        .current_dir(&dir)
                        .env("BALD_CACHE", "0")
                        .args(["-shared", "-soname", "libv.so", "--version-script=v.map"])
                        .args(inputs)
                        .args(["-o", "libv.so"]),
                    "shared link",
                );
                let exports = dynsym_versions(&dir.join("libv.so"), "foo");
                let program = Command::new("clang")
                    .current_dir(&dir)
                    .arg("-fuse-ld=lld")
                    .arg(format!("--ld-path={}", reference.display()))
                    .args(["-pie", "drv.o", "libv.so", "-Wl,-rpath,$ORIGIN", "-o", "drv"])
                    .output()
                    .expect("spawn clang");
                let run = if program.status.success() {
                    String::from_utf8_lossy(&run_ok(&mut Command::new(dir.join("drv")), "drv").stdout).into_owned()
                } else {
                    format!("link failed: {}", String::from_utf8_lossy(&program.stderr).lines().next().unwrap_or(""))
                };
                results.push((exports, run));
            }
            assert_eq!(
                results[0],
                (vec!["GLOBAL foo@@V2".to_owned(), "GLOBAL foo@V1".to_owned()], "foo real\n".to_owned()),
                "LLD 23 {inputs:?}"
            );
            assert_eq!(results[1], results[0], "bald {inputs:?}: the bitcode foo must be exported as foo@@V2");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
