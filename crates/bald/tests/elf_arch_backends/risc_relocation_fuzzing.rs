//! Round-15 relocation-level differential fuzzing for aarch64, riscv64,
//! ppc64le and s390x: each relocation-producing operand form is linked by
//! bald and by the reference linker in exe/PIE/shared/static outputs, and the
//! value every relocated field resolves to is checked at run time.
#![cfg(target_os = "linux")]

use bald_test_support_base::cross::{Cross, Ld};

const PPC_LIB: &str = "int ext_fn(void) { return 7; }\nint ext_obj = 9;\n";

/// Self-relative 64-bit words naming a shared library's function and
/// variable and an undefined weak symbol, decoded at run time: prints
/// `fn() * 100 + obj * 10 + (wk == NULL)`.
const PPC_USE: &str = r#"
extern const long rel_fn, rel_obj, rel_wk;
__asm__(".section .data.rel.ro,\"aw\"\n.weak wk\n.p2align 3\n"
        "rel_fn: .quad ext_fn - .\nrel_obj: .quad ext_obj - .\nrel_wk: .quad wk - .\n.text\n");
static const void *dec(const long *p) { return (const void *)((unsigned long)p + (unsigned long)*p); }
int probe(void) {
  int (*f)(void) = (int (*)(void))dec(&rel_fn);
  return f() * 100 + *(const int *)dec(&rel_obj) * 10 + (dec(&rel_wk) == 0);
}
"#;

const PPC_MAIN: &str =
    "#include <stdio.h>\nint probe(void);\nint main(void) { printf(\"%d\\n\", probe()); return 0; }\n";

/// Severity: rejection. Input: realistic-asm (a table of self-relative
/// 64-bit pointers in `.data.rel.ro`, as hand-written assembly and
/// relative-pointer metadata use; found by relocation fuzzing).
///
/// GNU ld's ppc64 backend (powerpc64le-linux-gnu-ld 2.42; no 2.44 ppc64
/// cross ld is installed) gives a writable `R_PPC64_REL64` (and `REL32`)
/// word naming a symbol the loader binds a dynamic `R_PPC64_REL64 sym`
/// record in PIC output: in `-shared` for an imported function, an imported
/// variable and an undefined weak symbol, and in `-pie` for an imported
/// function and an undefined weak symbol, so the program prints `791`.
/// bald's GNU personality refuses all of them ("R_PPC64_REL64 against
/// `ext_fn` cannot bind to a preemptible symbol in a shared library" /
/// "..., which a shared library defines, cannot be resolved at link time;
/// recompile with -fPIC"), although it already gives the same word naming
/// an imported *variable* in a PIE its dynamic record (the round-4 repair
/// `audit4_neighbours::ppc64_gnu_writable_pc_relative_word_to_dso_object_stays_dynamic`
/// covered only that case). The x86-64 counterparts are F2031/F2032.
/// Likely in crates/bald-reloc-scan-ppc64 (the `REL32`/`REL64` arms for
/// preemptible and loader-weak targets).
#[test]
fn ppc64_gnu_writable_pc_relative_words_to_loader_bound_symbols_stay_dynamic() {
    let Some(mut cross) = Cross::glibc(
        "powerpc64le-linux-gnu-",
        &["qemu-ppc64le-static", "qemu-ppc64le"],
        "/usr/powerpc64le-linux-gnu",
        false,
        "skipping: no powerpc64le-linux-gnu toolchain",
    ) else {
        return;
    };
    cross.env.push(("BALD_CACHE", "0".to_string()));
    cross.write("f.c", PPC_LIB);
    cross.write("use.c", PPC_USE);
    cross.write("mn.c", PPC_MAIN);
    let mut failures = Vec::new();
    for ld in [Ld::Gnu, Ld::Bald] {
        let tag = format!("{ld:?}");
        std::fs::create_dir_all(cross.path(&tag)).unwrap();
        let libf = format!("{tag}/libf.so");
        cross.gnu(&["-shared", "-fPIC", "-O1", "f.c", "-o", &libf]);
        let dir = format!("-L{tag}");
        let rpath_link = format!("-Wl,-rpath-link,{tag}");
        let (lib, exe1, exe2) = (format!("{tag}/libuse.so"), format!("{tag}/shared"), format!("{tag}/pie"));
        let steps: [(&str, Vec<&str>); 3] = [
            ("-shared library", vec!["-shared", "-fPIC", "-O1", "use.c", &dir, "-lf", "-o", &lib]),
            ("executable using it", vec!["-O1", "mn.c", &dir, "-luse", &rpath_link, "-o", &exe1]),
            ("-pie", vec!["-pie", "-fPIE", "-O1", "mn.c", "use.c", &dir, "-lf", "-o", &exe2]),
        ];
        for (what, args) in &steps {
            if *what == "executable using it" && !cross.path(&lib).exists() {
                continue;
            }
            let out = cross.driver("gcc", ld, args);
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                if ld == Ld::Gnu {
                    eprintln!("skipping: GNU ld refused the {what} link: {err}");
                    return;
                }
                failures.push(format!("{what}: bald refused the link: {err}"));
            }
        }
        for exe in [&exe1, &exe2] {
            if !cross.path(exe).exists() {
                continue;
            }
            let (out, code) = cross.run_in(exe, &tag, &[]);
            if out != "791\n" || code != Some(0) {
                if ld == Ld::Gnu {
                    eprintln!("skipping: the GNU-linked {exe} printed {out:?}");
                    return;
                }
                failures.push(format!("{exe}: printed {out:?} (exit {code:?}), GNU ld's prints \"791\""));
            }
        }
    }
    assert!(failures.is_empty(), "GNU ld keeps these REL64 words dynamic:\n{}", failures.join("\n"));
}
