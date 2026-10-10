use super::*;

/// A PIE that calls an undefined weak function reaches it through a PLT
/// entry, so a definition supplied at run time (LD_PRELOAD, a later DSO) is
/// called, as with GNU ld and lld; an address test still reads zero when
/// nothing defines it.
#[test]
fn called_weak_undefined_functions_bind_at_run_time_in_a_pie() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let hook = t.obj("hook.c", "int hook(void) { return 42; }", &["-fPIC"]);
    let library = t.path("libhook.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-o"])
            .arg(&library)
            .arg(&hook),
        "cc -shared",
    );
    let program = link_via_gcc(
        &t,
        "main.c",
        r#"
#include <stdio.h>
extern int hook(void) __attribute__((weak));
int main(void) {
    if (hook) printf("hook=%d\n", hook()); else puts("no hook");
    return 0;
}
"#,
        &["-O1", "-fPIE", "-pie"],
    );
    let output = run(&program);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "no hook\n");
    let output = Command::new(&program)
        .env("LD_PRELOAD", &library)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hook=42\n",
        "{output:?}"
    );
}

/// A word in a PIE's data naming an undefined weak symbol is a symbolic
/// relocation the loader fills, as lld writes it: a definition supplied at
/// run time is what the word holds.
#[test]
fn weak_undefined_words_bind_at_run_time_in_a_pie() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let hook = t.obj("hook.c", "int hook = 42;", &["-fPIC"]);
    let library = t.path("libhook.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-o"])
            .arg(&library)
            .arg(&hook),
        "cc -shared",
    );
    let program = link_via_gcc(
        &t,
        "main.c",
        "#include <stdio.h>\nextern int hook __attribute__((weak));\nint *p = &hook;\n\
         int main(void) { if (p) printf(\"hook=%d\\n\", *p); else puts(\"no hook\"); return 0; }\n",
        &["-O1", "-fPIE", "-pie"],
    );
    assert_eq!(String::from_utf8_lossy(&run(&program).stdout), "no hook\n");
    let output = Command::new(&program)
        .env("LD_PRELOAD", &library)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hook=42\n",
        "{output:?}"
    );
}
