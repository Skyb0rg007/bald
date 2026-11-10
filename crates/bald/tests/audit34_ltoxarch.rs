#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 34, LTOXARCH (round 16, strict criteria): LTO on targets other
//! than x86-64. Random multi-file C and C++ programs with a random subset
//! of files compiled with clang 18 `-flto` / `-flto=thin` /
//! `-flto -ffat-lto-objects` or GCC 13 `-flto` for aarch64, arm/thumb,
//! riscv64, ppc64le, ppc64 (ELFv1), s390x, loongarch64 and i686, mixed with
//! native objects (archives with IR members, COMDAT, weak, common, TLS,
//! IFUNC, prioritised constructors, destructors, exceptions, function
//! pointers across IR and native code, `--gc-sections`, `-shared` LTO
//! libraries with version scripts, `-r` with bitcode, static, static-PIE,
//! PIE and non-PIE), linked by bald in both personalities and by GNU ld 2.44
//! cross (LLVMgold 18 / the cross `liblto_plugin`) and LLD 23, run under
//! qemu-user with glibc 2.39 cross sysroots and compared value by value.
//! Each test here is a minimized divergence that runs the program. Tests
//! that need a missing tool print "skipping: <reason>" and prove nothing.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::Command;

fn compiler() -> std::ffi::OsString {
    std::env::var_os("BALD_A34_CLANG").unwrap_or_else(|| "clang".into())
}

fn have(tool: impl AsRef<std::ffi::OsStr>) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn llvm_gold() -> Option<PathBuf> {
    let out = Command::new(compiler()).arg("-print-file-name=LLVMgold.so").output().ok()?;
    let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    (out.status.success() && path.is_file()).then_some(path)
}

/// A scratch directory holding `ld`/`ld.bfd` -> bald (GNU personality) for
/// `clang -fuse-ld=bfd -B<dir>/`.
struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.bfd", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn clang(&self, args: &[&str]) -> std::process::Output {
        Command::new(compiler())
            .arg(format!("-B{}/", self.dir.display()))
            .args(args)
            .current_dir(&self.dir)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }
}

/// Severity: wrong-output at run time (category A: misordered
/// initialization).
///
/// Reference: GNU ld 2.44 offers every input object to the loaded plugins'
/// claim handlers. LLVMgold 18 claims a clang fat LTO object
/// (`-flto -ffat-lto-objects`: machine code plus bitcode in `.llvm.lto`)
/// because it finds the bitcode in `.llvm.lto`, so with an explicit
/// `-plugin LLVMgold.so` (what `clang -flto` passes to a GNU linker) the fat
/// object is compiled from its bitcode into the generated LTO object, which
/// GNU ld places where the first claimed input was. With `m.o` (IR),
/// `a.o` (native) and `b.o` (fat) the `.init_array` is `m, b, a` and the
/// program prints `ctor main`, `ctor fb`, `ctor fa`. Seen identically with
/// GNU ld 2.44 for x86-64 and aarch64 (qemu); LLD 23 links fat objects from
/// machine code unless `--fat-lto-objects`, so the ld.lld personality is
/// right.
///
/// Repro: `clang -O2 -flto -c m.c; clang -O2 -c a.c;
/// clang -O2 -flto -ffat-lto-objects -c b.c; clang -flto -fuse-ld=bfd m.o
/// a.o b.o`, each file with a `printf` constructor. bald (GNU personality)
/// links `b.o` from its machine code even though LLVMgold is the loaded
/// plugin, so `b.o`'s constructor runs after `a.o`'s (`m, a, b`): the
/// GNU-mode input classification only turns `.llvm.lto` into IR under
/// `--fat-lto-objects` (crates/bald-elf-prepare/src/lib.rs,
/// `bald_link_lto_plugin::fat::extract` is gated on `fat_lto_objects`,
/// which is false by default in both personalities).
#[test]
fn gnu_llvmgold_claims_clang_fat_lto_objects_from_their_bitcode() {
    if !have(compiler()) || llvm_gold().is_none() {
        eprintln!("skipping: clang or LLVMgold 18 not found");
        return;
    }
    let case = Case::new();
    case.write(
        "m.c",
        "#include <stdio.h>\nint fa(void); int fb(void);\n\
         __attribute__((constructor)) static void cm(void) { printf(\"ctor main\\n\"); }\n\
         int main(void) { printf(\"%d\\n\", fa() + fb()); return 0; }\n",
    );
    case.write(
        "a.c",
        "#include <stdio.h>\n\
         __attribute__((constructor)) static void ca(void) { printf(\"ctor fa\\n\"); }\n\
         int fa(void) { return 1; }\n",
    );
    case.write(
        "b.c",
        "#include <stdio.h>\n\
         __attribute__((constructor)) static void cb(void) { printf(\"ctor fb\\n\"); }\n\
         int fb(void) { return 2; }\n",
    );
    for (source, flags) in [("m.c", &["-flto"][..]), ("a.c", &[][..]), ("b.c", &["-flto", "-ffat-lto-objects"][..])] {
        let mut args = vec!["-O2", "-c", source];
        args.extend_from_slice(flags);
        let out = case.clang(&args);
        assert!(out.status.success(), "clang -c {source}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let fat = std::fs::read(case.dir.join("b.o")).unwrap();
    let view = bald_elf64_view::Elf64View::parse(&fat).unwrap();
    assert!(
        view.sections().any(|section| view.section_name_eq(section, b".llvm.lto")),
        "clang must emit a genuine fat object with .llvm.lto; use a fat-LTO-capable clang (19 or newer)"
    );
    let out = case.clang(&["-flto", "-fuse-ld=bfd", "m.o", "a.o", "b.o", "-o", "prog"]);
    assert!(out.status.success(), "bald refused the link: {}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(case.dir.join("prog")).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "ctor main\nctor fb\nctor fa\n3\n");
    let out = case.clang(&["-flto", "-fuse-ld=lld", "m.o", "a.o", "b.o", "-o", "native"]);
    assert!(out.status.success(), "lld-mode link: {}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(case.dir.join("native")).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "ctor fa\nctor fb\nctor main\n3\n");
}
