use super::*;

const PROGRAM: &str = r#"
#include <stdio.h>
#include <stdlib.h>
int get(void);
int (*print)(const char *) = puts;
int main(void) {
    print("through a pointer");
    return get() + (getenv("PATH") != NULL);
}
"#;

fn objdump_section(path: &Path, section: &str) -> String {
    let output = Command::new("objdump")
        .args(["-d", "-j", section])
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn notes(path: &Path) -> String {
    let output = Command::new(readelf())
        .arg("-nW")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A CET-marked PLT must give every entry a landing pad, and the lazy path
/// (slot -> PLT0 -> resolver) must still bind.
#[test]
fn ibt_outputs_get_landing_pads_in_the_plt_and_still_bind_lazily() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let library = t.path("libget.so");
    let source = t.path("get.c");
    std::fs::write(&source, "int get(void) { return 41; }").unwrap();
    let status = Command::new("cc")
        .args(["-shared", "-fPIC", "-fcf-protection=full", "-o"])
        .arg(&library)
        .arg(&source)
        .status()
        .unwrap();
    assert!(status.success());
    let rpath = format!("-Wl,-rpath,{}", t.path("").display());
    let main = t.path("main.c");
    std::fs::write(&main, PROGRAM).unwrap();
    let bdir = bald_as_ld(&t);
    for (pie, bind) in [("-pie", "-Wl,-z,lazy"), ("-no-pie", "-Wl,-z,now")] {
        let program = t.path("main");
        let output = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-fcf-protection=full", pie, bind, "-o"])
            .arg(&program)
            .arg(&main)
            .arg(&library)
            .arg(&rpath)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = run(&program);
        assert_eq!(output.status.code(), Some(42), "{pie} {bind}");
        assert!(notes(&program).contains("IBT"));
        let plt = objdump_section(&program, ".plt");
        let pads = plt.matches("endbr64").count();
        let entries = plt.matches("jmp    *").count();
        assert!(pads >= 3 && pads == entries, "{plt}");
    }
}

#[test]
fn ibt_and_shstk_requests_mark_the_output_and_cet_report_names_inputs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(5); }
"#,
        &["-ffreestanding", "-fno-pic", "-fcf-protection=none"],
    );
    let exe = t.link_ok(&["-z", "ibt", "-z", "shstk", "-z", "x86-64-v3"]);
    assert_eq!(run(&exe).status.code(), Some(5));
    let text = notes(&exe);
    assert!(
        text.contains("IBT") && text.contains("SHSTK") && text.contains("x86-64-v3"),
        "{text}"
    );

    let (_, output) = t.link(&["-z", "cet-report=warning"]);
    assert!(output.status.success());
    let warning = String::from_utf8_lossy(&output.stderr);
    assert!(
        warning.contains("missing GNU_PROPERTY_X86_FEATURE_1_IBT")
            && warning.contains("missing GNU_PROPERTY_X86_FEATURE_1_SHSTK"),
        "{warning}"
    );
    let (_, output) = t.link(&["-z", "cet-report=error"]);
    assert!(!output.status.success());
}

/// ELF32 pads each program property to 4 bytes; an ELF64-shaped note is
/// unreadable to readelf and to the loader.
#[test]
fn i386_program_properties_use_the_elf32_layout() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let source = t.path("start.c");
    std::fs::write(
        &source,
        "void _start(void) { __asm__ volatile(\"int $0x80\" :: \"a\"(1), \"b\"(3)); }",
    )
    .unwrap();
    let object = t.path("start.o");
    let status = Command::new("cc")
        .args(["-m32", "-c", "-ffreestanding", "-fno-pic", "-o"])
        .arg(&object)
        .arg(&source)
        .status()
        .unwrap();
    if !status.success() {
        eprintln!("skipping: no 32-bit x86 compiler support");
        return;
    }
    let exe = t.path("start");
    let output = Command::new(bald_test_support_base::bald_executable())
        .args(["-m", "elf_i386", "-z", "ibt", "-z", "x86-64-v2", "-o"])
        .arg(&exe)
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = notes(&exe);
    assert!(
        text.contains("x86 feature: IBT")
            && text.contains("x86-64-v2")
            && !text.contains("corrupt"),
        "{text}"
    );
}

#[test]
fn rewrite_endbr_drops_landing_pads_only_from_directly_called_functions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let source = r#"
#include <stdio.h>
__attribute__((noinline)) int direct_only(int x) { return x * 3; }
__attribute__((noinline)) int taken(int x) { return x + 1; }
int (*volatile pointer)(int) = taken;
int main(void) { return direct_only(2) + pointer(3) == 10 ? 0 : 1; }
"#;
    let program = link_via_gcc(
        &t,
        "main.c",
        source,
        &["-O1", "-fcf-protection=full", "-Wl,-z,rewrite-endbr"],
    );
    assert_eq!(run(&program).status.code(), Some(0));
    let text = objdump_section(&program, ".text");
    let head = |name: &str| {
        let label = format!("<{name}>:");
        let at = text
            .find(&label)
            .unwrap_or_else(|| panic!("{name} missing:\n{text}"));
        text[at..].lines().nth(1).unwrap_or_default().to_string()
    };
    assert!(
        head("direct_only").contains("nop"),
        "{}",
        head("direct_only")
    );
    assert!(head("taken").contains("endbr64"), "{}", head("taken"));
    assert!(head("main").contains("endbr64"), "{}", head("main"));
}
