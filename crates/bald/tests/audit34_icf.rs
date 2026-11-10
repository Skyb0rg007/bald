//! Round-34 audit: ICF, GC, ordering and symbol-rank rewrites.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::Path;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn ok(command: &mut Command) {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Links `liba.so` (sel/cb from `libs.a`, listed first, then `a1.o`) and
/// `libb.so` with LLD 23 or bald's ld.lld personality, then runs the program.
fn link_and_run(dir: &Path, bald: bool) -> Option<i32> {
    let tag = if bald { "bald" } else { "lld" };
    let linker = |args: &[&str]| {
        let mut command = if bald {
            let mut command = Command::new(dir.join("ld.lld"));
            command.env("BALD_CACHE", "0").arg("--no-fork");
            command
        } else {
            reference_lld(Flavor::LdLld)
        };
        ok(command.current_dir(dir).args(args));
    };
    let sub = dir.join(tag);
    std::fs::create_dir_all(&sub).unwrap();
    let libb = sub.join("libb.so");
    let liba = sub.join("liba.so");
    linker(&["-shared", "--hash-style=sysv", "-o", libb.to_str().unwrap(), "b.o"]);
    linker(&["-shared", "--hash-style=sysv", "-o", liba.to_str().unwrap(), "libs.a", "a1.o", libb.to_str().unwrap()]);
    let exe = sub.join("run");
    ok(Command::new("clang")
        .current_dir(dir)
        .arg("m.o")
        .args([&liba, &libb])
        .arg(format!("-Wl,-rpath,{}", sub.display()))
        .arg("-o")
        .arg(&exe));
    Command::new(&exe).output().unwrap().status.code()
}

/// Severity: runtime. Input: compiler-generated (clang -fPIC C shared
/// libraries; an imported GNU ifunc whose resolver calls back into the
/// consumer library, the shape of
/// `ifunc_order.rs::sysv_imported_ifunc_observes_initialized_export` and
/// `audit34_fixregress::lld_imported_ifunc_keeps_lld_dynamic_relocation_order`).
///
/// Incomplete repair of the fdb8d052b regression (a8a44a63b). LLD 23 orders a
/// SysV-hashed `.dynsym`, and with `-z combreloc` the `GLOB_DAT` records,
/// by symbol insertion order, and it inserts an archive's (lazy) names when
/// it reads the archive. `liba.so` = `libs.a` (`int sel=1; int cb(void)
/// {return sel;}`) listed before `a1.o` (`int gif(void); extern int sel;
/// int api(void){... gif ... sel ...}`) therefore gets `GLOB_DAT sel` before
/// `GLOB_DAT gif`. Since a8a44a63b a link that defines no ifunc takes no
/// LLD ranks; for SysV the import-ifunc-last rule is overridden by
/// `bald_layout_import_flags::order::file_ranks`, which ignores archive
/// insertion points and ranks `gif` (first mentioned by `a1.o`) before `sel`.
/// glibc applies `GLOB_DAT gif` first, `libb.so`'s resolver calls `cb()`,
/// which reads `sel` through the unrelocated slot: the program exits 0 with
/// LLD and segfaults with bald (docs/output-order-policy.md promises imported
/// IFUNCs bind after the rest of the output).
#[test]
fn lld_sysv_imported_ifunc_binds_after_archive_inserted_definitions() {
    if !cfg!(target_arch = "x86_64") || !have("clang") || !have("ar") {
        eprintln!("skipping: needs an x86-64 host with clang and ar");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    bald_test_support_base::fs::make_file_link(&bald_executable(), &dir.join("ld.lld")).unwrap();
    for (name, source) in [
        (
            "b",
            "int cb(void); static int one(void){return 1;} static int two(void){return 2;}\n\
             static void *r(void){return cb()==1?one:two;} int gif(void) __attribute__((ifunc(\"r\")));\n",
        ),
        ("a1", "int gif(void); extern int sel;\nint api(void){int (*volatile p)(void)=gif; return p()*10+sel;}\n"),
        ("a2", "int sel=1; int cb(void){return sel;}\n"),
        ("m", "int api(void); int main(void){return api()!=11;}\n"),
    ] {
        std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
        ok(Command::new("clang").current_dir(dir).args(["-O2", "-fPIC", "-c", &format!("{name}.c")]));
    }
    ok(Command::new("ar").current_dir(dir).args(["rcs", "libs.a", "a2.o"]));
    assert_eq!(link_and_run(dir, false), Some(0), "LLD 23 behaviour changed");
    assert_eq!(link_and_run(dir, true), Some(0), "bald ld.lld: imported ifunc bound before an archive-inserted export");
}
