//! `--defsym` and script overrides of IR definitions, and IR symbol
//! visibility and weakness, through the GCC plugin and LLVMgold in both
//! personalities.

use super::support::have_gcc_lto;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_dynamic::elf_dynamic::clang_llvmgold_available;
use bald_test_support_host_tools::asm_links::AsmLinks;
use std::path::PathBuf;

const MODES: [(&str, &str); 3] = [("gcc", "-flto"), ("clang", "-flto=full"), ("clang", "-flto=thin")];

fn links() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    if !have_gcc_lto(&t.path("")) {
        return None;
    }
    if !clang_llvmgold_available() {
        eprintln!("skipping: clang's LLVMgold.so is not available");
        return None;
    }
    Some(t)
}

fn linker(t: &AsmLinks, lld: bool) -> PathBuf {
    t.bald(if lld { "ld.lld" } else { "ld.bfd" })
}

/// `entry.s.o`, whose `_start` exits with the result of `callee`.
fn entry(t: &AsmLinks, callee: &str) -> String {
    let source = format!(".text\n.globl _start\n_start: call {callee}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    t.compile("clang", "entry.s", &[], &source)
}

/// The `readelf -sW` rows of `out` naming `name`, split into fields.
fn rows(t: &AsmLinks, name: &str) -> Vec<Vec<String>> {
    t.readelf("-sW")
        .lines()
        .map(|line| line.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .filter(|fields| fields.last().is_some_and(|last| last == name))
        .collect()
}

/// GCC keeps its inline copy of `foo` even when the plugin resolves it
/// PREEMPTED_REG, as GNU ld 2.44 does. ld.lld with full LTO is
/// `ld_lld_defsym_and_script_assignments_preempt_ir_definitions`.
#[test]
fn defsym_and_script_aliases_override_ir_definitions() {
    let Some(t) = links() else { return };
    let entry = entry(&t, "callfoo");
    t.write("assign.ld", "foo = bar;\n");
    for (cc, flag) in MODES {
        let ir = t.compile(cc, "ir.c", &[flag, "-O2"], "int foo(void){return 1;} int bar(void){return 2;}\n");
        let caller = t.compile(cc, "caller.c", &[flag, "-O2"], "int foo(void); int callfoo(void){return foo();}\n");
        for lld in [false, true] {
            if lld && flag == "-flto=full" {
                continue;
            }
            for option in ["--defsym=foo=bar", "assign.ld"] {
                t.link_ok(&linker(&t, lld), &[option, &entry, &caller, &ir]);
                let expected = if cc == "gcc" { 1 } else { 2 };
                assert_eq!(t.exit_code("out"), Some(expected), "{cc} {flag} lld={lld} {option}");
            }
        }
    }
}

#[test]
fn numeric_defsym_overrides_an_ir_data_definition() {
    let Some(t) = links() else { return };
    let entry = entry(&t, "value");
    for (cc, flag) in MODES {
        let source = "int bar=1; long value(void){return (long)&bar;}\n";
        let ir = t.compile(cc, "ir.c", &[flag, "-O2", "-fno-pic", "-fno-pie"], source);
        for lld in [false, true] {
            let case = format!("{cc} {flag} lld={lld}");
            t.link_ok(&linker(&t, lld), &["--defsym=bar=0x1234", &entry, &ir]);
            assert_eq!(t.exit_code("out"), Some(0x34), "{case}");
            let bar = rows(&t, "bar");
            assert_eq!(bar.len(), 1, "{case}: {bar:?}");
            assert!(bar[0].iter().any(|field| field == "ABS"), "{case}: {bar:?}");
        }
    }
}

/// GCC's plugin reports DEFAULT visibility for a protected undefined symbol.
#[test]
fn ir_visibility_survives_into_the_shared_library() {
    let Some(t) = links() else { return };
    let native = t.compile("clang", "native.c", &["-fPIC"], "int value=7; int *address(void){return 0;}\n");
    for (cc, flag) in MODES {
        for visibility in ["hidden", "protected"] {
            for weak in [false, true] {
                let declaration = if weak { "__attribute__((weak)) int value=3;" } else { "extern int value;" };
                let source = format!(
                    "__attribute__((visibility(\"{visibility}\"))) {declaration}\n\
                     __attribute__((weak)) int *address(void){{return &value;}} int other(void){{return 0;}}\n"
                );
                let ir = t.compile(cc, "ir.c", &[flag, "-O0", "-fPIC"], &source);
                for lld in [false, true] {
                    t.link_ok(&linker(&t, lld), &["-shared", &ir, &native]);
                    let value = rows(&t, "value");
                    let case = format!("{cc} {flag} {visibility} weak={weak} lld={lld}: {value:?}");
                    assert!(!value.is_empty(), "{case}");
                    let all = |names: &[&str]| value.iter().all(|row| row.iter().any(|f| names.contains(&f.as_str())));
                    if visibility == "hidden" {
                        assert!(all(&["LOCAL", "HIDDEN"]), "{case}");
                    } else if cc == "gcc" && !weak {
                        assert!(all(&["DEFAULT"]), "{case}");
                    } else {
                        assert!(all(&["PROTECTED"]), "{case}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_weak_ir_reference_stays_weak_after_codegen() {
    let Some(t) = links() else { return };
    let flags = ["-O2", "-flto", "-fPIC"];
    let strong = t.compile("gcc", "strong.c", &flags, "extern int missing(void); int call(void){return missing();}\n");
    let weak = t.compile(
        "gcc",
        "weak.c",
        &flags,
        "__attribute__((weak)) int missing(void); int maybe(void){return missing ? missing() : 0;}\n",
    );
    t.link_ok(&t.bald("ld.bfd"), &["-shared", &weak, &strong]);
    let missing = rows(&t, "missing");
    assert!(!missing.is_empty());
    for row in &missing {
        assert!(row.iter().any(|f| f == "WEAK") && row.iter().any(|f| f == "UND"), "{missing:?}");
    }
}
