#![cfg(not(windows))]

//! ELF PIE visibility, relocation, and profiling tests.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{glibc_static_available, link_via_gcc};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{readelf_ok, with_bald};
use std::{path::PathBuf, process::Command};

#[test]
fn symbol_versioning_binds_correct_versions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Imports from versioned glibc get .gnu.version/.gnu.version_r entries.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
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

    let text = readelf_ok(&["-V"], &exe);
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
    let exe = t.link_ok(&["-no-pie", "-Ttext-segment=0x800000"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let txt = readelf_stdout(&["-lW"], &exe);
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
    // Like GNU ld, ignore a global UND symbol no relocation references (as
    // in gcrt1.o).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let s = t.path("u.s");
    std::fs::write(
        &s,
        ".globl spurious_undef\n.text\n.globl helper\nhelper:\n\tmovl $7, %eax\n\tret\n",
    )
    .unwrap();
    let o = t.path("u.o");
    output_ok(
        Command::new("gcc").arg("-c").arg(&s).arg("-o").arg(&o),
        "gcc",
    );
    let m = t.path("um.c");
    std::fs::write(
        &m,
        "extern int helper(void);\nint main(void){ return helper() - 7; }\n",
    )
    .unwrap();
    let exe = t.path("u.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(&m)
            .arg(&o),
        "link with an unreferenced UND global",
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn profiling_build_links_and_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // gcrt1.o needs the linker-defined `etext`; the program writes gmon.out.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("pg.c");
    std::fs::write(&src, "#include <stdio.h>\nint work(int n){int s=0;for(int i=0;i<n;i++)s+=i;return s;}\nint main(void){printf(\"%d\\n\", work(100));return work(100)-4950;}\n").unwrap();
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
    let exe = t.path("pg.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-pg", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&src),
        "profiling link",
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
    // -mcmodel=large uses GOTPC64, GOTOFF64, PLTOFF64 and GOT64.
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
    let exe = t.path("lg.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-mcmodel=large", "-no-pie", "-o"])
            .arg(&exe)
            .arg(&src),
        "large-model link",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "s=100 fp=42\n");
    assert_eq!(res.status.code(), Some(0));
}

/// `@GOTPCREL` and `@GOTPLT` in 8-byte words are R_X86_64_GOTPCREL64 (the
/// slot's address relative to the place) and R_X86_64_GOTPLT64 (its offset
/// from `_GLOBAL_OFFSET_TABLE_`, as GOT64), which GNU ld resolves. The
/// program finds `loc` through both and exits 0.
#[test]
fn gotpcrel64_and_gotplt64_name_the_got_slot() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("gpr.s", GOT_WORDS, &[]);
    for mode in [
        &["-no-pie"][..],
        &["-pie", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"][..],
    ] {
        let exe = t.link_ok(mode);
        assert_eq!(run(&exe).status.code(), Some(0), "{mode:?}");
    }
}

const GOT_WORDS: &str = ".globl _start\n_start:\n  lea w1(%rip), %rcx\n  mov w1(%rip), %rax\n  add %rcx, %rax\n  mov (%rax), %rax\n  lea loc(%rip), %rdx\n  mov $1, %edi\n  cmp %rax, %rdx\n  jne 9f\n  lea w0(%rip), %rcx\n  mov w0(%rip), %rax\n  add %rcx, %rax      # GOT base\n  add w3(%rip), %rax  # slot\n  mov (%rax), %rax\n  mov $2, %edi\n  cmp %rax, %rdx\n  jne 9f\n  xor %edi, %edi\n9: mov $60, %eax\n  syscall\n.data\nloc: .quad 0\nw0: .quad _GLOBAL_OFFSET_TABLE_ - .\nw1: .quad loc@GOTPCREL\nw3: .quad loc@GOTPLT\n";

#[test]
fn protected_visibility_symbols_are_exported() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // STV_PROTECTED symbols are exported, keep their visibility, and bind.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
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
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-fpic", "-shared", "-o"])
            .arg(&so)
            .arg(t.path("p.c")),
        "shared lib link",
    );
    let ds = readelf_stdout(&["--dyn-syms", "-W"], &so);
    assert!(
        ds.contains("PROTECTED") && ds.contains("prot_fn"),
        "protected prot_fn not exported as PROTECTED:\n{ds}"
    );
    assert!(
        ds.contains("prot_var"),
        "protected prot_var not exported:\n{ds}"
    );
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
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(t.path("pm.c"))
            .args(["-L", &ld, "-lp"])
            .arg(format!("-Wl,-rpath,{ld}")),
        "client link",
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
        output_ok(
            Command::new("cc")
                .args(["-c", "-fpic", "-o"])
                .arg(&obj)
                .arg(&src),
            &format!("assembling {name}"),
        );
        obj
    };

    // A strong non-default-visibility UND is an error even with unresolved
    // symbols ignored, and even with no relocation against it.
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
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "{visibility} symbol `missing_{visibility}` isn't defined"
            )),
            "wrong {visibility} diagnostic:\n{stderr}"
        );
    }

    // Weak hidden/protected UNDs resolve to zero even when a loaded DSO
    // defines them: no dynsym import, no dynamic relocation.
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
    output_ok(
        Command::new(bald)
            .args(["--no-fork", "-r", "-o"])
            .arg(&weak_stage)
            .arg(&weak),
        "staging weak visibility object",
    );
    let staged_symbols = readelf_stdout(&["--syms", "-W"], &weak_stage);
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
    output_ok(
        Command::new("cc")
            .args([
                "-shared",
                "-fpic",
                "-Wl,-soname,libvisibility-provider.so",
                "-o",
            ])
            .arg(&provider)
            .arg(&provider_src),
        "building visibility provider",
    );
    let main_src = t.path("visibility-main.c");
    let executable = t.path("visibility-main.out");
    std::fs::write(
        &main_src,
        "int weak_nondefault_is_zero(void);\n\
         int main(void){ return weak_nondefault_is_zero(); }\n",
    )
    .unwrap();
    output_ok(
        with_bald("cc", &t)
            .arg("-o")
            .arg(&executable)
            .arg(&main_src)
            .arg(&weak_stage)
            .arg("-Wl,--no-as-needed")
            .arg(&provider)
            .arg("-Wl,-rpath,$ORIGIN"),
        "linking weak visibility executable",
    );
    assert_eq!(run(&executable).status.code(), Some(0));
    let dynamic = readelf_stdout(&["-rW", "--dyn-syms"], &executable);
    assert!(!dynamic.contains("hidden_weak"));
    assert!(!dynamic.contains("protected_weak"));

    // An undefined declaration's visibility, weak or not, applies to the
    // definition.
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
    output_ok(
        Command::new(bald)
            .args(["--no-fork", "-r", "-o"])
            .arg(&merged)
            .args([&declarations, &definitions]),
        "staging merged visibility",
    );
    let library = t.path("libvisibility-merged.so");
    output_ok(
        Command::new(bald)
            .args(["--no-fork", "-shared", "-o"])
            .arg(&library)
            .arg(&merged),
        "linking merged-visibility library",
    );
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &library);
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
    let symtab = readelf_stdout(&["--syms", "-W"], &library);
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
