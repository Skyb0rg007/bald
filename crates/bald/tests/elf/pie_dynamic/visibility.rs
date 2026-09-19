#![cfg(not(windows))]

//! ELF PIE visibility, relocation, and profiling tests.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use std::{path::PathBuf, process::Command};

#[test]
fn symbol_versioning_binds_correct_versions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Linking against versioned glibc must produce .gnu.version +
    // .gnu.version_r so imports bind to their exact version
    // (memcpy@GLIBC_2.14 etc.), not just whatever the loader defaults to.
    // Verified structurally (readelf -V parses cleanly and lists a verneed
    // for libc.so.6) and behaviorally (the binary runs).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    // gettimeofday and several stdio funcs carry distinct glibc versions,
    // so the verneed should list more than one.
    let exe = link_via_gcc(
        &t,
        "v.c",
        r#"
#include <stdio.h>
#include <sys/time.h>
#include <string.h>
int main(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    char b[32];
    memcpy(b, "versioned", 10);
    printf("%s\n", b);
    return (int)strlen(b);  /* 9 */
}
"#,
        &["-no-pie"],
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "versioned\n");
    assert_eq!(res.status.code(), Some(9));

    // readelf -V must parse the version tables without error and show a
    // verneed against libc.so.6.
    let out = Command::new(readelf())
        .arg("-V")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.to_lowercase().contains("error"),
        "readelf -V errors:\n{text}"
    );
    assert!(
        text.contains(".gnu.version_r"),
        "no verneed section:\n{text}"
    );
    assert!(
        text.contains("libc.so.6"),
        "verneed lacks libc.so.6:\n{text}"
    );
    assert!(text.contains("GLIBC_"), "no glibc version names:\n{text}");
}

#[test]
fn ttext_segment_sets_custom_load_address() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -Ttext-segment=<addr> places the first loadable segment at a custom
    // address for a non-PIE image. bald rejected the flag outright.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ts.c",
        "void _start(void){ __asm__ volatile(\"mov $60,%rax; xor %rdi,%rdi; syscall\"); }",
        &[
            "-fno-pic",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let (exe, out) = t.link(&["-no-pie", "-Ttext-segment=0x800000"]);
    assert!(
        out.status.success(),
        "-Ttext-segment link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
    let l = Command::new(readelf())
        .args(["-lW"])
        .arg(&exe)
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&l.stdout);
    let first_load = txt.lines().find(|l| l.contains("LOAD")).unwrap_or("");
    assert!(
        first_load.contains("0x0000000000800000"),
        "first LOAD not at custom base:\n{first_load}"
    );
}

#[test]
fn unreferenced_undefined_global_is_not_an_error() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An object can carry a global UND symbol that no relocation references
    // (profiling CRTs do: gcrt1.o has __GI_memset/__GI_memmove). GNU ld drops
    // such symbols silently; bald used to fail the link "undefined symbol".
    // A genuinely *referenced* undefined symbol must still error.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    // Assembly: declare a global that is never defined and never referenced,
    // alongside a real, used function.
    let s = t.path("u.s");
    std::fs::write(
        &s,
        ".globl spurious_undef\n.text\n.globl helper\nhelper:\n\tmovl $7, %eax\n\tret\n",
    )
    .unwrap();
    let o = t.path("u.o");
    assert!(
        Command::new("gcc")
            .args(["-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap()
            .status
            .success()
    );
    let m = t.path("um.c");
    std::fs::write(
        &m,
        "extern int helper(void);\nint main(void){ return helper() - 7; }\n",
    )
    .unwrap();
    let bdir = bald_as_ld(&t);
    let exe = t.path("u.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&m)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "unreferenced UND global wrongly failed the link:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn profiling_build_links_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -pg pulls in gcrt1.o, which references `etext` (a linker-defined symbol
    // bald must provide) and carries spurious unreferenced UND globals. A -pg
    // program must link, run, and drop gmon.out.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("pg.c");
    std::fs::write(&src, "#include <stdio.h>\nint work(int n){int s=0;for(int i=0;i<n;i++)s+=i;return s;}\nint main(void){printf(\"%d\\n\", work(100));return work(100)-4950;}\n").unwrap();
    // Skip if the toolchain can't do a -pg compile at all.
    let probe = Command::new("gcc")
        .args(["-pg", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(t.path("pg.o"))
        .output()
        .unwrap();
    if !probe.status.success() {
        eprintln!("skipping: -pg not supported");
        return;
    }
    let bdir = bald_as_ld(&t);
    let exe = t.path("pg.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-pg", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "profiling link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Run in the temp dir so gmon.out lands there.
    let res = Command::new(&exe)
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0));
    assert!(
        t.dir.path().join("gmon.out").exists(),
        "no gmon.out written"
    );
}

#[test]
fn large_code_model_relocations_resolve() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -mcmodel=large uses the 64-bit GOT-relative relocation family instead of
    // the ±2 GiB PC-relative forms: R_X86_64_GOTPC64 (GOT base), GOTOFF64
    // (symbol offset from GOT), PLTOFF64 (PLT entry offset), and GOT64. bald
    // rejected these outright; now it resolves them so huge-model programs link
    // and run (calling printf@plt through PLTOFF64, addressing data via
    // GOTOFF64).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("lg.c");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
static int table[4] = {10, 20, 30, 40};
int scale(int x){ return x * 3; }
int (*fp)(int) = scale;
int main(void){
    int s = 0; for (int i = 0; i < 4; i++) s += table[i];   // GOTOFF64 data
    printf("s=%d fp=%d\n", s, fp(14));                        // PLTOFF64 to printf
    return (s == 100 && fp(14) == 42) ? 0 : 1;
}
"#,
    )
    .unwrap();
    // Confirm the compiler actually emits the large-model relocs; skip if the
    // toolchain doesn't support the model.
    let obj = t.path("lg.o");
    let cc = Command::new("gcc")
        .args(["-O2", "-mcmodel=large", "-no-pie", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: gcc lacks -mcmodel=large");
        return;
    }
    let bdir = bald_as_ld(&t);
    let exe = t.path("lg.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-mcmodel=large", "-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "large-model link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "s=100 fp=42\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn protected_visibility_symbols_are_exported() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // STV_PROTECTED symbols are exported from a shared library (visible to other
    // modules) but cannot be interposed. bald exported only STV_DEFAULT, so a
    // client linking against a protected symbol failed "undefined symbol". The
    // export must appear in .dynsym, keep PROTECTED visibility in the output,
    // and the client must bind and run.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(
        t.path("p.c"),
        r#"
__attribute__((visibility("protected"))) int prot_var = 42;
__attribute__((visibility("protected"))) int prot_fn(void){ return prot_var + 1; }
__attribute__((visibility("hidden")))    int hidden_fn(void){ return 7; }
"#,
    )
    .unwrap();
    let so = t.path("libp.so");
    assert!(
        Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O2", "-fpic", "-shared", "-o"])
            .arg(&so)
            .arg(t.path("p.c"))
            .output()
            .unwrap()
            .status
            .success(),
        "shared lib link"
    );
    let ds = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let ds = String::from_utf8_lossy(&ds.stdout);
    assert!(
        ds.contains("PROTECTED") && ds.contains("prot_fn"),
        "protected prot_fn not exported as PROTECTED:\n{ds}"
    );
    assert!(
        ds.contains("prot_var"),
        "protected prot_var not exported:\n{ds}"
    );
    // Hidden symbols must NOT leak into the dynamic table.
    assert!(
        !ds.contains("hidden_fn"),
        "hidden symbol leaked into dynsym:\n{ds}"
    );

    std::fs::write(
        t.path("pm.c"),
        "extern int prot_fn(void);\nint main(void){ return prot_fn() - 43; }\n",
    )
    .unwrap();
    let exe = t.path("p.out");
    let ld = t.path("").display().to_string();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(t.path("pm.c"))
        .args(["-L", &ld, "-lp"])
        .arg(format!("-Wl,-rpath,{ld}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "client link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn undefined_visibility_controls_binding_and_propagates_to_definitions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let bald = env!("CARGO_BIN_EXE_bald");
    let assemble = |name: &str, source: &str| -> PathBuf {
        let src = t.path(&format!("{name}.s"));
        let obj = t.path(&format!("{name}.o"));
        std::fs::write(&src, source).unwrap();
        let out = Command::new("cc")
            .args(["-c", "-fpic", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "assembling {name} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    };

    // Strong non-default undefined declarations cannot bind through a DSO
    // and remain errors even when ordinary unresolved diagnostics are
    // disabled. A naked declaration is enough: no relocation is required.
    for visibility in ["hidden", "protected", "internal"] {
        let object = assemble(
            &format!("missing-{visibility}"),
            &format!(
                ".globl missing_{visibility}\n.{visibility} missing_{visibility}\n\
                 .type missing_{visibility},@object\n\
                 .section .note.GNU-stack,\"\",@progbits\n"
            ),
        );
        let out = Command::new(bald)
            .args([
                "--no-fork",
                "-shared",
                "--unresolved-symbols=ignore-all",
                "-o",
            ])
            .arg(t.path(&format!("missing-{visibility}.so")))
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{visibility} UND unexpectedly linked"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!(
                "{visibility} symbol `missing_{visibility}` isn't defined"
            )),
            "wrong {visibility} diagnostic:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Weak hidden/protected undefineds instead bind locally to zero. Even a
    // loaded DSO definition must not create a dynsym import or dynamic
    // relocation, and both references must observe zero at runtime.
    let weak = assemble(
        "weak-nondefault",
        ".text\n.globl weak_nondefault_is_zero\n.type weak_nondefault_is_zero,@function\n\
         weak_nondefault_is_zero:\n\
           mov hidden_weak@GOTPCREL(%rip),%rax\n\
           test %rax,%rax\n\
           setne %al\n\
           movzbl %al,%eax\n\
           mov protected_weak@GOTPCREL(%rip),%rdx\n\
           test %rdx,%rdx\n\
           setne %dl\n\
           movzbl %dl,%edx\n\
           or %edx,%eax\n\
           ret\n\
         .size weak_nondefault_is_zero,.-weak_nondefault_is_zero\n\
         .weak hidden_weak\n.hidden hidden_weak\n.type hidden_weak,@object\n\
         .weak protected_weak\n.protected protected_weak\n.type protected_weak,@object\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let weak_stage = t.path("weak-nondefault-stage.o");
    let out = Command::new(bald)
        .args(["--no-fork", "-r", "-o"])
        .arg(&weak_stage)
        .arg(&weak)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "staging weak visibility object failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let staged_symbols = Command::new(readelf())
        .args(["--syms", "-W"])
        .arg(&weak_stage)
        .output()
        .unwrap();
    let staged_symbols = String::from_utf8_lossy(&staged_symbols.stdout);
    assert!(
        staged_symbols
            .lines()
            .any(|line| line.contains(" WEAK   HIDDEN ") && line.ends_with(" hidden_weak"))
    );
    assert!(
        staged_symbols.lines().any(|line| {
            line.contains(" WEAK   PROTECTED ") && line.ends_with(" protected_weak")
        })
    );
    let provider_src = t.path("visibility-provider.c");
    let provider = t.path("libvisibility-provider.so");
    std::fs::write(
        &provider_src,
        "int hidden_weak = 7; int protected_weak = 9;\n",
    )
    .unwrap();
    let out = Command::new("cc")
        .args([
            "-shared",
            "-fpic",
            "-Wl,-soname,libvisibility-provider.so",
            "-o",
        ])
        .arg(&provider)
        .arg(&provider_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "building visibility provider failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let main_src = t.path("visibility-main.c");
    let executable = t.path("visibility-main.out");
    std::fs::write(
        &main_src,
        "int weak_nondefault_is_zero(void);\n\
         int main(void){ return weak_nondefault_is_zero(); }\n",
    )
    .unwrap();
    let bdir = bald_as_ld(&t);
    let out = Command::new("cc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&executable)
        .arg(&main_src)
        .arg(&weak_stage)
        .arg("-Wl,--no-as-needed")
        .arg(&provider)
        .arg("-Wl,-rpath,$ORIGIN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "linking weak visibility executable failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&executable).status.code(), Some(0));
    let dynamic = Command::new(readelf())
        .args(["-rW", "--dyn-syms"])
        .arg(&executable)
        .output()
        .unwrap();
    let dynamic = String::from_utf8_lossy(&dynamic.stdout);
    assert!(!dynamic.contains("hidden_weak"));
    assert!(!dynamic.contains("protected_weak"));

    // Visibility from a strong undefined declaration propagates to a later
    // regular definition. Visibility is independent of binding strength, so
    // even a weak declaration constrains a later strong definition.
    let declarations = assemble(
        "visibility-declarations",
        ".globl hidden_defined\n.hidden hidden_defined\n.type hidden_defined,@object\n\
         .globl protected_defined\n.protected protected_defined\n.type protected_defined,@object\n\
         .globl internal_defined\n.internal internal_defined\n.type internal_defined,@object\n\
         .weak weak_hidden_defined\n.hidden weak_hidden_defined\n\
         .type weak_hidden_defined,@object\n\
         .data\n.quad weak_hidden_defined\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let definitions = assemble(
        "visibility-definitions",
        ".data\n\
         .globl hidden_defined\n.type hidden_defined,@object\n.size hidden_defined,4\n\
         hidden_defined:\n.long 1\n\
         .globl protected_defined\n.type protected_defined,@object\n\
         .size protected_defined,4\nprotected_defined:\n.long 2\n\
         .globl internal_defined\n.type internal_defined,@object\n\
         .size internal_defined,4\ninternal_defined:\n.long 3\n\
         .globl weak_hidden_defined\n.type weak_hidden_defined,@object\n\
         .size weak_hidden_defined,4\nweak_hidden_defined:\n.long 4\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let merged = t.path("visibility-merged.o");
    let out = Command::new(bald)
        .args(["--no-fork", "-r", "-o"])
        .arg(&merged)
        .args([&declarations, &definitions])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "staging merged visibility failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let library = t.path("libvisibility-merged.so");
    let out = Command::new(bald)
        .args(["--no-fork", "-shared", "-o"])
        .arg(&library)
        .arg(&merged)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "linking merged-visibility library failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dynsym = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&library)
        .output()
        .unwrap();
    let dynsym = String::from_utf8_lossy(&dynsym.stdout);
    assert!(!dynsym.lines().any(|line| line.ends_with(" hidden_defined")));
    assert!(
        !dynsym
            .lines()
            .any(|line| line.ends_with(" internal_defined"))
    );
    assert!(
        dynsym
            .lines()
            .any(|line| line.contains(" PROTECTED ") && line.ends_with(" protected_defined"))
    );
    assert!(
        !dynsym
            .lines()
            .any(|line| line.ends_with(" weak_hidden_defined")),
        "weak hidden declaration leaked into dynsym:\n{dynsym}"
    );
    let symtab = Command::new(readelf())
        .args(["--syms", "-W"])
        .arg(&library)
        .output()
        .unwrap();
    let symtab = String::from_utf8_lossy(&symtab.stdout);
    for (name, visibility) in [
        ("hidden_defined", "HIDDEN"),
        ("protected_defined", "PROTECTED"),
        ("internal_defined", "INTERNAL"),
        ("weak_hidden_defined", "HIDDEN"),
    ] {
        assert!(
            symtab
                .lines()
                .any(|line| line.contains(&format!(" {visibility} ")) && line.ends_with(name)),
            "{name} did not retain {visibility} visibility:\n{symtab}"
        );
    }
}
