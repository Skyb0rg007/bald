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

/// LLD leaves a weak data word for the loader. GNU resolves it to zero
/// unless dynamic weak binding is explicitly requested.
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
    let source = t.path("main.c");
    std::fs::write(&source, "#include <stdio.h>\nextern int hook __attribute__((weak));\nint *p = &hook;\nint main(void) { if (p) printf(\"hook=%d\\n\", *p); else puts(\"no hook\"); return 0; }\n").unwrap();
    for lld in [false, true] {
        let program = t.path("word-pie");
        output_ok(
            personality_driver(&t, "gcc", lld)
                .args(["-O1", "-fPIE", "-pie"])
                .arg(&source)
                .arg("-o")
                .arg(&program),
            "link weak data word",
        );
        assert_eq!(String::from_utf8_lossy(&run(&program).stdout), "no hook\n");
        let output = Command::new(&program)
            .env("LD_PRELOAD", &library)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            if lld { "hook=42\n" } else { "no hook\n" },
            "{output:?}"
        );
    }
}

/// Only weak references to what an --as-needed library defines leave it
/// out, and those references unbound: a non-PIE's address test reads zero
/// and its call goes through a PLT entry the loader fills, as in GNU ld
/// and lld. A weak `name@VER` has no library to record its version against
/// then, which is an error (GNU ld and lld refuse it too).
#[test]
fn weak_references_to_an_unneeded_library_stay_unbound() {
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        || Path::new(interpreter).exists(),
        "skipping: x86-64 ELF interpreter not available",
    ) {
        return;
    }
    let mut lib = TestDir::new();
    let script = lib.path("l.map");
    std::fs::write(&script, "V2 { global: f; };\n").unwrap();
    lib.compile("l.s", ".text\n.globl f\n.type f,@function\nf:\n ret\n", &[]);
    let script = format!("--version-script={}", script.display());
    let library = lib.link_ok(&["-shared", &script]).display().to_string();
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n xor %edi, %edi\n mov $f, %eax\n test %eax, %eax\n \
         jz 1f\n mov $1, %edi\n call f\n1:\n mov $60, %eax\n syscall\n.weak f\n",
        &[],
    );
    let exe = t.link_ok(&[
        "-no-pie",
        "-dynamic-linker",
        interpreter,
        "--as-needed",
        &library,
        "--no-as-needed",
    ]);
    assert!(!readelf_stdout(&["-d"], &exe).contains("NEEDED"));
    assert_eq!(run(&exe).status.code(), Some(0));

    let mut t = TestDir::new();
    t.compile(
        "g.s",
        ".text\n.globl g\ng:\n mov f_v2@GOTPCREL(%rip), %rax\n ret\n.weak f_v2\n\
         .symver f_v2,f@V2\n",
        &[],
    );
    let (_, out) = t.link(&["-shared", "--as-needed", &library, "--no-as-needed"]);
    assert!(!out.status.success(), "left weak f@V2 unversioned");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("undefined symbol: f@V2"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn weak_call_only_import_debug_words_keep_plt_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut lib = TestDir::new();
    lib.compile(
        "lib.s",
        ".globl dfun\n.type dfun,@function\ndfun: ret\n",
        &[],
    );
    let library = lib.link_ok(&["-shared"]);
    let mut t = TestDir::new();
    t.compile("main.s", ".globl _start\n.weak dfun\n_start: call dfun@PLT\n.section .debug_info,\"\",@progbits\n.quad dfun\n.long dfun\n.quad dfun+8\n", &[]);
    for pie in [false, true] {
        let exe = t.link_ok(&[
            if pie { "-pie" } else { "-no-pie" },
            library.to_str().unwrap(),
        ]);
        let sections = readelf_stdout(&["-SW"], &exe);
        let words: Vec<_> = sections
            .lines()
            .find(|l| l.contains(" .plt "))
            .unwrap()
            .split_whitespace()
            .collect();
        let name = words.iter().position(|w| *w == ".plt").unwrap();
        let plt = u64::from_str_radix(words[name + 2], 16).unwrap() + 16;
        let debug = sections
            .lines()
            .find(|l| l.contains(" .debug_info "))
            .unwrap();
        let words: Vec<_> = debug.split_whitespace().collect();
        let name = words.iter().position(|w| *w == ".debug_info").unwrap();
        let offset = usize::from_str_radix(words[name + 3], 16).unwrap();
        let bytes = std::fs::read(&exe).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap()),
            plt
        );
        assert_eq!(
            u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()),
            plt as u32
        );
        assert_eq!(
            u64::from_le_bytes(bytes[offset + 12..offset + 20].try_into().unwrap()),
            plt + 8
        );
        let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &exe);
        assert!(
            dynsym
                .lines()
                .any(|l| l.contains("0000000000000000") && l.ends_with(" dfun")),
            "{dynsym}"
        );
    }
}
