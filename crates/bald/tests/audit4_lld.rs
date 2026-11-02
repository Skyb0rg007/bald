#![cfg(target_os = "linux")]
//! Round-4 audit of bald's `ld.lld` personality against the pinned LLD 23,
//! driven by real compiler output (clang/gcc, ordinary flags) on x86-64 and
//! the cross targets with glibc sysroots (armhf, ppc64le, s390x, ...).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Work {
    dir: tempfile::TempDir,
    /// A directory holding `ld.lld -> bald`, for `-B` / `--ld-path`.
    bald_bin: PathBuf,
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

impl Work {
    /// A scratch directory, or `None` (after explaining) when a tool is missing.
    fn new(tools: &[&str]) -> Option<Work> {
        for tool in tools {
            if !have(tool) {
                eprintln!("skipping: {tool} not found");
                return None;
            }
        }
        if !reference_lld_path(Flavor::LdLld).is_file() {
            eprintln!("skipping: no reference ld.lld");
            return None;
        }
        let dir = tempfile::tempdir().expect("create temp dir");
        let bald_bin = dir.path().join("bald-bin");
        std::fs::create_dir(&bald_bin).expect("create bald dir");
        std::os::unix::fs::symlink(bald_executable(), bald_bin.join("ld.lld")).expect("symlink bald as ld.lld");
        Some(Work { dir, bald_bin })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.path(name), text).expect("write input");
    }

    fn run(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .args(args)
            .current_dir(self.dir.path())
            .env("BALD_CACHE", "0")
            .output()
            .unwrap_or_else(|err| panic!("run {}: {err}", program.display()))
    }

    fn ok(&self, program: &str, args: &[&str]) -> Output {
        let out = self.run(Path::new(program), args);
        assert!(out.status.success(), "{program} {args:?} failed:\n{}", String::from_utf8_lossy(&out.stderr));
        out
    }

    fn bald_lld(&self) -> PathBuf {
        self.bald_bin.join("ld.lld")
    }
}

/// Severity: runtime. Input: compiler-generated.
///
/// gcc's ARM TLS descriptor dialect (`arm-linux-gnueabihf-gcc -fPIC
/// -mtls-dialect=gnu2`) calls the descriptor through `bl/blx sym` carrying
/// `R_ARM_THM_TLS_CALL` (or `R_ARM_TLS_CALL` in ARM state). In a shared
/// library the call must reach a descriptor trampoline (`add r0, lr, r0;
/// ldr r1, [r0, #4]; bx r1`), as bald's GNU personality and GNU ld write it.
/// LLD 23 refuses these relocations outright ("unknown relocation (93)"). bald's
/// ld.lld personality instead links the call as an ordinary branch to the
/// thread-local symbol through a Thumb-to-ARM interworking veneer (`bx pc;
/// mov r8, r8; ldr ip, [pc]; add pc, ip, pc`) that `blx` enters in ARM state:
/// the library crashes (SIGSEGV) on its first TLS access. Found linking
/// gcc-built libraries for armhf with `-fuse-ld=lld`. Either refusal (as LLD)
/// or a working trampoline is acceptable; this test asserts the link is not
/// a silently broken library.
#[test]
fn lld_arm_tls_descriptor_call_in_shared_library_is_not_a_plain_branch() {
    let gcc = "arm-linux-gnueabihf-gcc";
    let Some(w) = Work::new(&[gcc, "qemu-arm-static"]) else {
        return;
    };
    w.write("bump.c", "extern __thread int counter;\nint bump(void) { return ++counter; }\n");
    w.write("def.c", "__thread int counter = 41;\n");
    w.write("main.c", "#include <stdio.h>\nint bump(void);\nint main(void) { printf(\"%d\\n\", bump()); return 0; }\n");
    w.ok(gcc, &["-O2", "-fPIC", "-mtls-dialect=gnu2", "-c", "bump.c", "def.c"]);
    let b = format!("-B{}", w.bald_bin.display());
    let lib = w.run(Path::new(gcc), &["-fuse-ld=lld", &b, "-shared", "bump.o", "def.o", "-o", "libbump.so"]);
    if !lib.status.success() {
        // Refused, as LLD 23 refuses it: acceptable.
        return;
    }
    // The program itself is linked by GNU ld, so only bald's library is under test.
    w.ok(gcc, &["-O2", "main.c", "-L.", "-lbump", "-o", "prog"]);
    let out =
        w.run(Path::new("qemu-arm-static"), &["-L", "/usr/arm-linux-gnueabihf", "-E", "LD_LIBRARY_PATH=.", "./prog"]);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout) == "42\n",
        "bald ld.lld library with ARM TLS descriptors misbehaves: status {:?}, stdout {:?}, stderr {:?}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Severity: rejection. Input: compiler-generated.
///
/// With full-LTO bitcode (`clang -flto`), LLD 23's `--lto-emit-asm` writes
/// the LTO module's assembly to `<out>.lto.s` and `--lto-emit-llvm`
/// (`-plugin-opt=emit-llvm`) writes the optimized bitcode to `<out>`, and
/// both links succeed (exit 0). bald's ld.lld personality writes the file but
/// then fails with "reading isolated LTO session: failed to fill whole
/// buffer" and exits 1, so a build rule using either option (common for
/// inspecting LTO codegen) breaks. ThinLTO objects link fine.
#[test]
fn lld_full_lto_emit_asm_and_emit_llvm_links_succeed() {
    let Some(w) = Work::new(&["clang"]) else {
        return;
    };
    w.write("b.c", "int bvar = 21;\nint bfun(int x) { return x + bvar; }\n");
    w.ok("clang", &["-flto", "-O2", "-fPIC", "-c", "b.c", "-o", "b.o"]);
    let reference = reference_lld_path(Flavor::LdLld);
    for (flag, produced) in [("--lto-emit-asm", "asm.so.lto.s"), ("--lto-emit-llvm", "llvm.so")] {
        let out_name = if flag == "--lto-emit-asm" { "asm.so" } else { "llvm.so" };
        let r = w.run(&reference, &["-shared", "b.o", flag, "-o", &format!("ref-{out_name}")]);
        assert!(r.status.success(), "reference {flag}: {}", String::from_utf8_lossy(&r.stderr));
        let out = w.run(&w.bald_lld(), &["-shared", "b.o", flag, "-o", out_name]);
        assert!(
            out.status.success(),
            "bald ld.lld {flag} failed (LLD 23 succeeds):\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(w.path(produced).is_file(), "bald ld.lld {flag} did not write {produced}");
    }
}
