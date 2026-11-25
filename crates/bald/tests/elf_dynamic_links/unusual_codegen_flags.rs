#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-ccflags-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding `ld` and `ld.lld` symlinks to bald, for `gcc -B`.
fn driver_dir(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

fn gcc(dir: &Path, args: &[&str]) {
    let out = Command::new("gcc").current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap();
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Links `objects` into `out` with bald through gcc, as `ld` (GNU) or as
/// `ld.lld` (`-fuse-ld=lld`), and returns the program's stdout.
fn link_and_run(dir: &Path, lld: bool, extra: &[&str], objects: &[&str], out: &str) -> String {
    let bin = format!("-B{}/", driver_dir(dir).display());
    let mut args = vec![bin.as_str()];
    if lld {
        args.push("-fuse-ld=lld");
    }
    args.extend_from_slice(extra);
    args.extend_from_slice(objects);
    args.extend_from_slice(&["-o", out]);
    gcc(dir, &args);
    let run = Command::new(dir.join(out)).output().unwrap();
    assert!(run.status.success(), "{out} exited with {:?}", run.status);
    String::from_utf8(run.stdout).unwrap()
}

/// Reference: GNU ld 2.42 (`/usr/bin/ld`) and LLD 23 give a local IFUNC's
/// GOT slot (or `.igot`/`.iplt` slot) an `R_X86_64_IRELATIVE` record in
/// `.rela.dyn` when the dynamic executable has no ordinary PLT entries, so
/// the loader stores the resolver's result there. Both programs print
/// `201`.
#[test]
fn a34_ccflags_01_no_plt_dynamic_exe_keeps_local_ifunc_irelative() {
    if !have("gcc") {
        return;
    }
    let dir = scratch("01");
    std::fs::write(
        dir.join("a.c"),
        "static int impl_b(int x){ return x + 200; }\n\
         static void *resolve_f(void){ return impl_b; }\n\
         int f(int) __attribute__((ifunc(\"resolve_f\")));\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("m.c"),
        "#include <stdio.h>\nint f(int);\nint main(void){ printf(\"%d\\n\", f(1)); return 0; }\n",
    )
    .unwrap();
    gcc(&dir, &["-O2", "-fPIC", "-c", "a.c", "-o", "a.o"]);
    gcc(&dir, &["-O2", "-fno-plt", "-c", "m.c", "-o", "m.o"]);
    let gnu = link_and_run(&dir, false, &["-no-pie"], &["m.o", "a.o"], "gnu");
    let lld = link_and_run(&dir, true, &["-no-pie"], &["m.o", "a.o"], "lld");
    assert_eq!((gnu.as_str(), lld.as_str()), ("201\n", "201\n"), "GNU ld 2.42 and LLD 23 programs print 201");
}
