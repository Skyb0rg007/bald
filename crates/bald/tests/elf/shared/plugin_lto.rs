use super::*;

#[test]
fn lto_link_via_plugin_optimizes_and_runs() {
    // bald drives GCC's plugin over slim-LTO objects; the optimizer inlines
    // an internal-only static function away.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc static not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let mk = |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-flto"], name, src);
    let a = mk(
        "la.c",
        r"
extern int helper(int);
static int internal_only(int x) { return x * 3; }
int compute(int x) { return helper(x) + internal_only(x); }
",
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
        let mut cmd = with_bald("gcc", &t);
        cmd.args(["-O2", "-flto"])
            .args(extra)
            .arg("-o")
            .arg(&exe)
            .args([&m, &a, &b]);
        // Offering every system-archive member to the plugin must fit an
        // ordinary 256-descriptor limit.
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
        output_ok(&mut cmd, &format!("LTO link ({extra:?})"));
        let res = run(&exe);
        assert_eq!(
            String::from_utf8_lossy(&res.stdout),
            "lto=41\n",
            "extra={extra:?}"
        );
        assert_eq!(res.status.code(), Some(0));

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
    // GCC's plugin answers -r with another slim-LTO object, whose IR
    // sections the relocatable output keeps.
    let t = TestDir::new();
    let mk = |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-flto"], name, src);
    let answer = mk("partial-answer.c", "int answer(void) { return 42; }");
    let main = mk(
        "partial-main.c",
        "extern int answer(void); int main(void) { return answer(); }",
    );
    let merged = t.path("partial-lto.o");
    output_ok(
        with_bald("gcc", &t)
            .args([
                "-flto",
                "-r",
                "-nostdlib",
                "-nodefaultlibs",
                "-nostartfiles",
                "-o",
            ])
            .arg(&merged)
            .args([&main, &answer]),
        "relocatable LTO link",
    );
    let sections = readelf_stdout(&["-SW"], &merged);
    assert!(
        sections.contains(".gnu.lto_"),
        "all-LTO relocatable link discarded GCC IR sections"
    );

    let exe = t.path("partial-lto.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-flto", "-o"])
            .arg(&exe)
            .arg(&merged),
        "final LTO link",
    );
    assert_eq!(run(&exe).status.code(), Some(42));

    // With ordinary code in the mix, -r takes GCC's nolto-rel fallback, as
    // GNU ld does, since the plugin would claim a slim object whole.
    let regular = compile_with(
        &t,
        "gcc",
        &["-O2"],
        "partial-regular.c",
        "int regular(void) { return 2; }",
    );
    let mixed_main = mk(
        "partial-mixed-main.c",
        "extern int answer(void), regular(void); int main(void) { return answer() + regular() - 2; }",
    );
    let mixed = t.path("partial-mixed.o");
    output_ok(
        with_bald("gcc", &t)
            .args([
                "-flto",
                "-r",
                "-nostdlib",
                "-nodefaultlibs",
                "-nostartfiles",
                "-o",
            ])
            .arg(&mixed)
            .args([&mixed_main, &answer, &regular]),
        "mixed relocatable LTO link",
    );
    let sections = readelf_stdout(&["-SW"], &mixed);
    assert!(
        !sections.contains(".gnu.lto_"),
        "mixed relocatable link retained slim IR beside machine code"
    );

    let exe = t.path("partial-mixed.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-flto", "-o"])
            .arg(&exe)
            .arg(&mixed),
        "final mixed LTO link",
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

/// The same partial link with LLVM's plugin, which answers `-r` with compiled
/// code rather than IR.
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
    let queried = Command::new("clang")
        .arg("-print-file-name=LLVMgold.so")
        .output()
        .unwrap();
    let plugin = PathBuf::from(String::from_utf8_lossy(&queried.stdout).trim());
    assert!(queried.status.success() && plugin.is_file());
    let t = TestDir::new();
    let mk = |name: &str, src: &str| compile_with(&t, "clang", &["-O2", "-flto"], name, src);
    let a = mk(
        "lr_a.c",
        "#include <stdio.h>\nextern int helper(int);\n\
         int main(void){ int v = helper(20) + 2; printf(\"%d\\n\", v);\n\
         return v == 42 ? 0 : 1; }\n",
    );
    let b = mk("lr_b.c", "int helper(int x){ return x * 2; }\n");

    let partial = t.path("partial.o");
    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-plugin"])
            .arg(&plugin)
            .args(["-r", "-o"])
            .arg(&partial)
            .arg(&a)
            .arg(&b),
        "relocatable LTO link with LLVMgold",
    );
    let header = readelf_stdout(&["-h", "-W"], &partial);
    assert!(header.contains("REL (Relocatable file)"), "{header}");

    let exe = t.path("from-partial");
    output_ok(
        Command::new("clang").arg("-o").arg(&exe).arg(&partial),
        "linking bald's partial object",
    );
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "42\n");
    assert_eq!(ran.status.code(), Some(0));
}

/// The objects GCC's plugin adds during the link (`/tmp/cc*.ltrans0.ltrans.o`)
/// are not dependencies: no build provides them and they are gone once the
/// link ends. GNU ld's --dependency-file leaves them out; bald listed them,
/// and --reproduce warned that it could not read them.
#[test]
fn plugin_generated_objects_are_not_dependencies() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let mk = |name: &str, src: &str| compile_with(&t, "gcc", &["-O2", "-flto"], name, src);
    let main = mk("dm.c", "int g(void);\nint main(void) { return g(); }\n");
    let g = mk("dg.c", "int g(void) { return 0; }\n");
    let depfile = t.path("lto.d");
    let tar = t.path("lto.tar");
    let output = output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(t.path("lto.out"))
            .arg(&main)
            .arg(&g)
            .arg(format!(
                "-Wl,--dependency-file={},--reproduce={}",
                depfile.display(),
                tar.display()
            )),
        "LTO link",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("--reproduce: cannot read"), "{stderr}");
    let rule = std::fs::read_to_string(&depfile).unwrap();
    assert!(rule.contains("dm.o"), "{rule}");
    assert!(!rule.contains("ltrans"), "{rule}");
}
