#![cfg(target_os = "linux")]
//! Round-5 audit: language toolchains and runtimes (Rust, Go/cgo, Java JNI,
//! Python extensions) driving bald, reduced to self-contained reproducers.
//! LLD expectations are LLD 23's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// Assemble `source` for x86-64 with llvm-mc.
fn mc(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let src = t.path(&format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = t.path(&format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-triple=x86_64-linux-gnu", "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("run llvm-mc");
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn dynamic_symbols(image: &Path) -> String {
    let out = Command::new("llvm-readelf").arg("--dyn-syms").arg("-W").arg(image).output().expect("run llvm-readelf");
    assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Link with `linker` (`bald -flavor gnu` when `None`); panics on failure.
fn link(t: &TestDir, linker: Option<&Path>, out: &str, args: &[&std::ffi::OsStr]) -> PathBuf {
    let image = t.path(out);
    let mut cmd = match linker {
        Some(path) => Command::new(path),
        None => {
            let mut c = Command::new(bald_executable());
            c.env("BALD_CACHE", "0").args(["-flavor", "gnu"]);
            c
        }
    };
    let o = cmd.args(args).arg("-o").arg(&image).output().expect("run linker");
    assert!(o.status.success(), "{linker:?} {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    image
}

/// Severity: wrong-output. Input: compiler-generated (every Rust `cdylib`,
/// proc-macro and executable linked through `clang -fuse-ld=lld
/// --ld-path=<bald as ld.lld>`, e.g. a PyO3-style Python extension: std's
/// unused weak `getrandom`, `copy_file_range`, `pidfd_spawnp`, `pidfd_getpid`
/// and `posix_spawn_file_actions_addchdir_np` references).
/// A weak reference that only sections discarded by `--gc-sections` make is
/// dropped by LLD 23 exactly like a strong one: it is not written to `.dynsym`
/// of a shared library linked with rustc's `{ global: <exports>; local: *; };`
/// version script, nor to `.dynsym` of an executable whose DSO defines it.
/// bald's ld.lld personality drops the strong references but keeps the weak
/// ones, so a Rust cdylib gains five weak versioned glibc imports and
/// `.gnu.version_r` needs `GLIBC_2.25/2.27/2.29/2.39 (WEAK)` (a hello-world
/// executable `copy_file_range@GLIBC_2.27`) that the LLD-linked file does not
/// have. Symbol-version policy checkers (auditwheel's manylinux check,
/// dpkg-shlibdeps) read those entries and demand a newer glibc than the code
/// uses. bald's GNU personality omits them, as GNU ld 2.44 does.
#[test]
fn lld_gc_drops_weak_references_made_only_by_discarded_sections() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let t = TestDir::new();
    // What clang/rustc emit for `if (getrandom) getrandom(...)` in a function
    // nobody calls, beside one live function.
    let obj = mc(
        &t,
        "lib",
        "\t.section .text.live,\"ax\",@progbits\n\t.globl live\n\t.type live,@function\nlive:\n\tmovl $1, %eax\n\tret\n\
         \t.section .text.dead,\"ax\",@progbits\n\t.globl dead\n\t.type dead,@function\ndead:\n\
         \tmovq getrandom@GOTPCREL(%rip), %rax\n\ttestq %rax, %rax\n\tje 1f\n\tjmp getrandom@PLT\n1:\tret\n\
         \t.weak getrandom\n",
    );
    let provider = mc(&t, "prov", "\t.text\n\t.globl getrandom\n\t.type getrandom,@function\ngetrandom:\n\tret\n");
    let provider = link(&t, None, "libprov.so", &["-shared".as_ref(), provider.as_os_str()]);
    let map = t.path("lib.map");
    std::fs::write(&map, "{ global: live; local: *; };\n").unwrap();
    let mut version_script = std::ffi::OsString::from("--version-script=");
    version_script.push(&map);
    let shared: Vec<&std::ffi::OsStr> =
        vec!["-shared".as_ref(), "--gc-sections".as_ref(), version_script.as_os_str(), obj.as_os_str()];
    let pie: Vec<&std::ffi::OsStr> = vec![
        "-pie".as_ref(),
        "--gc-sections".as_ref(),
        "-e".as_ref(),
        "live".as_ref(),
        obj.as_os_str(),
        provider.as_os_str(),
    ];

    let reference = reference_lld_path(Flavor::LdLld);
    for (name, args) in [("lib.so", &shared), ("exe", &pie)] {
        if reference.exists() {
            let image = link(&t, Some(&reference), &format!("ref-{name}"), args);
            assert!(!dynamic_symbols(&image).contains("getrandom"), "LLD 23 itself exports the dead weak reference");
        }
        let dynsym = dynamic_symbols(&link(&t, None, &format!("bald-{name}"), args));
        assert!(
            !dynsym.contains("getrandom"),
            "bald (ld.lld) {name}: weak reference made only by a discarded section is in .dynsym:\n{dynsym}"
        );
    }
}

#[test]
fn lld_gc_preserves_live_weak_imports_and_non_gc_declarations() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let t = TestDir::new();
    let provider = mc(&t, "provider", ".text\n.globl provided\nprovided: ret\n");
    let provider = link(&t, None, "provider.so", &["-shared".as_ref(), provider.as_os_str()]);
    let reference = reference_lld_path(Flavor::LdLld);
    for (name, code) in [("absolute", "mov $live_weak, %eax"), ("call", "call live_weak@PLT")] {
        let obj = mc(
            &t,
            name,
            &format!(
                ".section .text.live,\"ax\",@progbits\n.globl live\nlive: {code}\nret\n\
                 .section .text.dead,\"ax\",@progbits\n.globl dead\ndead: call dead_weak@PLT\nret\n\
                 .weak live_weak, dead_weak\n"
            ),
        );
        for gc in [false, true] {
            for linker in [Some(reference.as_path()).filter(|path| path.exists()), None] {
                let mut args: Vec<&std::ffi::OsStr> =
                    vec!["-e".as_ref(), "live".as_ref(), obj.as_os_str(), provider.as_os_str()];
                if gc {
                    args.push("--gc-sections".as_ref());
                }
                let image = link(&t, linker, &format!("{name}-{gc}-{}", linker.is_some()), &args);
                let symbols = dynamic_symbols(&image);
                assert!(symbols.contains("live_weak"), "{name} gc={gc}: {symbols}");
                assert_eq!(symbols.contains("dead_weak"), !gc, "{name} gc={gc}: {symbols}");
            }
        }
    }
}
