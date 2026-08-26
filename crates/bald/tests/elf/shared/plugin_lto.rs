use super::*;

#[test]
fn lto_link_via_plugin_optimizes_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A real -flto build: gcc compiles slim-LTO objects (IR only), and bald
    // (as gcc's ld) drives the plugin to recompile the IR into machine code,
    // splices the result in, and links a working executable. An
    // internal-only static function should be inlined away by the optimizer.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let mk = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("gcc")
            .args(["-O2", "-flto", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
    let a = mk(
        "la.c",
        r#"
extern int helper(int);
static int internal_only(int x) { return x * 3; }
int compute(int x) { return helper(x) + internal_only(x); }
"#,
    );
    let b = mk("lb.c", "int helper(int x) { return x + 1; }\n");
    let m = mk(
        "lm.c",
        r#"
#include <stdio.h>
extern int compute(int);
int main(void) { printf("lto=%d\n", compute(10)); return compute(10) - 41; }
"#,
    );

    for extra in [&["-no-pie"][..], &[][..]] {
        let exe = t.path("lto.out");
        let mut cmd = Command::new("gcc");
        cmd.arg(format!("-B{}", bdir.display()));
        cmd.args(["-O2", "-flto"])
            .args(extra)
            .arg("-o")
            .arg(&exe)
            .args([&m, &a, &b]);
        // Bald expands the system static archives before offering their
        // members to the LTO plugin. Keep this link under an ordinary, low
        // descriptor limit: retaining one staging fd per offered member used
        // to fail around m256.o, and leaking them into lto-wrapper could trip
        // its FD_SETSIZE assumption under a raised limit.
        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 256,
                    rlim_max: 256,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "LTO link ({extra:?}) failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let res = run(&exe);
        assert_eq!(
            String::from_utf8_lossy(&res.stdout),
            "lto=41\n",
            "extra={extra:?}"
        );
        assert_eq!(res.status.code(), Some(0));

        // internal_only must not survive as its own symbol (inlined away).
        let nm = Command::new("nm").arg(&exe).output().unwrap();
        assert!(
            !String::from_utf8_lossy(&nm.stdout).contains("internal_only"),
            "LTO should have inlined internal_only away"
        );
    }
}

#[test]
fn relocatable_lto_preserves_ir_for_the_final_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // GCC's plugin returns another slim-LTO object for -r. Bald must retain
    // those intermediate sections rather than rejecting them as machine-code
    // input or dropping them as it correctly does in a final executable.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let mk = |name: &str, source: &str| {
        let src = t.path(name);
        let obj = src.with_extension("o");
        std::fs::write(&src, source).unwrap();
        let out = Command::new("gcc")
            .args(["-O2", "-flto", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "LTO compile failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };
    let answer = mk("partial-answer.c", "int answer(void) { return 42; }");
    let main = mk(
        "partial-main.c",
        "extern int answer(void); int main(void) { return answer(); }",
    );
    let merged = t.path("partial-lto.o");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args([
            "-flto",
            "-r",
            "-nostdlib",
            "-nodefaultlibs",
            "-nostartfiles",
            "-o",
        ])
        .arg(&merged)
        .args([&main, &answer])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "relocatable LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sections = Command::new(readelf())
        .args(["-SW"])
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&sections.stdout).contains(".gnu.lto_"),
        "all-LTO relocatable link discarded GCC IR sections"
    );

    let exe = t.path("partial-lto.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-flto", "-o"])
        .arg(&exe)
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "final LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(42));

    // A slim object cannot also carry ordinary machine code: the plugin
    // claims the whole file at the final link. Mixed -r therefore asks GCC
    // for its nolto-rel fallback, just like GNU ld.
    let regular_src = t.path("partial-regular.c");
    let regular = t.path("partial-regular.o");
    std::fs::write(&regular_src, "int regular(void) { return 2; }").unwrap();
    let out = Command::new("gcc")
        .args(["-O2", "-c"])
        .arg(&regular_src)
        .arg("-o")
        .arg(&regular)
        .output()
        .unwrap();
    assert!(out.status.success(), "regular compile failed");
    let mixed_main = mk(
        "partial-mixed-main.c",
        "extern int answer(void), regular(void); int main(void) { return answer() + regular() - 2; }",
    );
    let mixed = t.path("partial-mixed.o");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args([
            "-flto",
            "-r",
            "-nostdlib",
            "-nodefaultlibs",
            "-nostartfiles",
            "-o",
        ])
        .arg(&mixed)
        .args([&mixed_main, &answer, &regular])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mixed relocatable LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sections = Command::new(readelf())
        .args(["-SW"])
        .arg(&mixed)
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&sections.stdout).contains(".gnu.lto_"),
        "mixed relocatable link retained slim IR beside machine code"
    );

    let exe = t.path("partial-mixed.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-flto", "-o"])
        .arg(&exe)
        .arg(&mixed)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "final mixed LTO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

/// The same partial link with LLVM's plugin instead of GCC's: raw bitcode in,
/// a relocatable object out, and that object linked and run.
///
/// The two plugins answer `-r` differently — GCC hands back another slim-IR
/// object, LLVM compiles the bitcode — and the linker has to take either
/// answer without deciding for them.
#[test]
fn relocatable_lto_with_the_llvm_plugin() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !clang_llvmgold_available() {
        eprintln!("skipping: clang + LLVMgold.so not available");
        return;
    }
    let plugin = glob_first("/usr/lib/llvm-*/lib/LLVMgold.so").expect("LLVMgold.so");
    let t = TestDir::new();
    let mk = |name: &str, source: &str| {
        let src = t.path(name);
        let obj = src.with_extension("o");
        std::fs::write(&src, source).unwrap();
        let out = Command::new("clang")
            .args(["-O2", "-flto", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang -flto failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };
    let a = mk(
        "lr_a.c",
        "#include <stdio.h>\nextern int helper(int);\n\
         int main(void){ int v = helper(20) + 2; printf(\"%d\\n\", v);\n\
         return v == 42 ? 0 : 1; }\n",
    );
    let b = mk("lr_b.c", "int helper(int x){ return x * 2; }\n");

    let partial = t.path("partial.o");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-plugin"])
        .arg(&plugin)
        .args(["-r", "-o"])
        .arg(&partial)
        .arg(&a)
        .arg(&b)
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "relocatable LTO link with LLVMgold failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // What came back is a relocatable object with code in it, not bitcode
    // the next link would have to claim all over again.
    let header = Command::new(readelf())
        .args(["-h", "-W"])
        .arg(&partial)
        .output()
        .expect("readelf");
    let header = String::from_utf8_lossy(&header.stdout);
    assert!(header.contains("REL (Relocatable file)"), "{header}");

    let exe = t.path("from-partial");
    let out = Command::new("clang")
        .arg("-o")
        .arg(&exe)
        .arg(&partial)
        .output()
        .expect("clang");
    assert!(
        out.status.success(),
        "linking bald's partial object failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
}
