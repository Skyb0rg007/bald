use super::*;

#[test]
fn undefined_references_in_discarded_sections_are_not_errors() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("dead.s", ".section .text.start,\"ax\"\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n.section .text.dead,\"ax\"\ndead: call missing\n.hidden hidden_missing\ncall hidden_missing\n", &[]);
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(0));
    let (_, result) = t.link(&[]);
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("missing") && stderr.contains("hidden_missing"),
        "{stderr}"
    );
    // -u roots the name without requiring a definition, as in ld, lld and
    // mold; --require-defined is the form that insists.
    t.link_ok(&["--gc-sections", "-u", "missing"]);
    let (_, result) = t.link(&["--gc-sections", "--require-defined", "missing"]);
    assert!(!result.status.success());
}

#[test]
fn default_version_definition_binds_plain_and_explicit_references() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("use.s", ".text\n.globl _start\n_start: call api\nmov %eax,%ebx\ncall explicit\nadd %ebx,%eax\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.symver explicit,api@V1\n", &[]);
    let provider = t.obj("provider.s", ".text\n.globl implementation\nimplementation: mov $7,%eax; ret\n.symver implementation,api@@V1\n", &[]);
    // Force extraction independently of the version alias, as in libnuma.
    t.archive("libprovider.a", &[&provider], "rcs");
    let exe = t.link_ok(&["-u", "implementation", "--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(14));
    // A shared library must declare the version it defines (GNU ld, lld).
    let script = t.path("v.map");
    std::fs::write(&script, "V1 {};\n").unwrap();
    let script = format!("--version-script={}", script.display());
    let so = t.link_ok(&["-shared", "-u", "implementation", &script]);
    let symbols = readelf_ok(&["--dyn-syms"], &so);
    assert_eq!(
        symbols
            .lines()
            .filter(|line| line
                .split_whitespace()
                .last()
                .is_some_and(|name| name == "api" || name.starts_with("api@")))
            .count(),
        1,
        "{symbols}"
    );
}

#[test]
fn dso_handle_fallback_is_local_and_does_not_override_crt() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("handle.c", "extern char __dso_handle __attribute__((visibility(\"hidden\"))); void *handle(void) { return &__dso_handle; }", &["-fPIC"]);
    let output = t.path("handle.so");
    let gnu = Command::new(personality_linker(&t, false))
        .args(["-shared", "-z", "defs"])
        .args(&t.objects)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!gnu.status.success());
    assert!(
        String::from_utf8_lossy(&gnu.stderr).contains("__dso_handle"),
        "{gnu:?}"
    );
    output_ok(
        Command::new(personality_linker(&t, true))
            .args([
                "-shared",
                "-z",
                "defs",
                "-z",
                "combreloc",
                "-z",
                "nocopyreloc",
            ])
            .args(&t.objects)
            .arg("-o")
            .arg(&output),
        "LLD handle fallback",
    );
    let exe = output;
    let symbols = readelf_ok(&["-sW"], &exe);
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("__dso_handle") && !line.contains("UND")),
        "{symbols}"
    );
    t.compile("crt.c", "void *__dso_handle = (void *)123;", &["-fPIC"]);
    let exe = t.link_ok(&["-shared", "-z", "defs"]);
    let symbols = readelf_ok(&["-sW"], &exe);
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("__dso_handle") && line.contains("OBJECT")),
        "{symbols}"
    );
}

#[test]
fn nocopyreloc_rejects_copy_but_accepts_got_imports() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let data = t.obj("data.c", "int external_data = 9;", &["-fPIC"]);
    let so = t.path("libdata.so");
    output_ok(
        Command::new(bald_executable())
            .args(["-shared", "-o"])
            .arg(&so)
            .arg(data),
        "bald",
    );
    for (name, instruction, copy) in [
        ("direct.s", "mov external_data(%rip),%edi", true),
        (
            "got.s",
            "mov external_data@GOTPCREL(%rip),%rax; mov (%rax),%edi",
            false,
        ),
    ] {
        let object = t.obj(
            name,
            &format!(".text\n.globl _start\n_start: {instruction}; mov $60,%eax; syscall\n"),
            &[],
        );
        let output = t.path("copy-test");
        for prohibit in [false, true] {
            let mut link = Command::new(bald_executable());
            link.args(["-o"]).arg(&output).arg(&object).arg(&so);
            if prohibit {
                link.args(["-z", "nocopyreloc"]);
            }
            let result = link.output().unwrap();
            assert_eq!(
                result.status.success(),
                !(copy && prohibit),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            if result.status.success() {
                assert_eq!(
                    readelf_ok(&["-rW"], &output).contains("R_X86_64_COPY"),
                    copy
                );
            } else {
                assert!(String::from_utf8_lossy(&result.stderr).contains("nocopyreloc"));
            }
        }
    }
}

#[test]
fn shared_start_stop_exports_are_rebased_and_bind_locally() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("bounds.c", "int item __attribute__((section(\"items\"))) = 7; extern int __start_items[], __stop_items[]; long count(void) { return __stop_items - __start_items; }", &["-fPIC"]);
    let so = t.link_ok(&["-shared", "--gc-sections", "-z", "defs"]);
    let symbols = readelf_ok(&["--dyn-syms"], &so);
    for name in ["__start_items", "__stop_items"] {
        assert!(
            symbols.lines().any(|line| line.contains(name)
                && line.contains("PROTECTED")
                && !line.contains("ABS")
                && !line.contains("UND")),
            "{symbols}"
        );
    }
    let main = t.obj("load-bounds.c", "#include <dlfcn.h>\nint main(int argc, char **argv) { (void)argc; void *h = dlopen(argv[1], RTLD_NOW); if (!h) return 1; int *start = dlsym(h, \"__start_items\"), *stop = dlsym(h, \"__stop_items\"); long (*count)(void) = dlsym(h, \"count\"); return !start || !stop || !count || stop-start != 1 || *start != 7 || count() != 1; }", &[]);
    let exe = t.path("load-bounds");
    output_ok(
        Command::new("gcc").arg(main).args(["-ldl", "-o"]).arg(&exe),
        "gcc",
    );
    let result = Command::new(exe).arg(so).output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    // TensorFlow localizes its registry boundaries with this same pattern.
    // GNU ld and Mold honor it; LLD 22 exports late-synthesized boundaries.
    let version = t.path("bounds.map");
    std::fs::write(&version, "V { global: count; local: *; };").unwrap();
    let so = t.link_ok(&[
        "-shared",
        "--gc-sections",
        "--version-script",
        version.to_str().unwrap(),
    ]);
    let symbols = readelf_ok(&["--dyn-syms"], &so);
    assert!(symbols.contains("count@@V"), "{symbols}");
    assert!(!symbols.contains("__start_items"), "{symbols}");
    assert!(!symbols.contains("__stop_items"), "{symbols}");
}

#[test]
fn many_orphan_sections_copy_sparsely_and_deterministically() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let mut start = String::from(".text\n.globl _start\n_start: xor %edi,%edi\n");
    for file in 0..96 {
        let mut source = String::new();
        for section in 0..128 {
            source.push_str(&format!(
                ".section orphan_{file}_{section},\"a\"\n.long {file}\n"
            ));
        }
        source.push_str(&format!(
            ".globl marker_{file}\nmarker_{file}: .long {file}\n"
        ));
        t.compile(&format!("orphan-{file}.s"), &source, &[]);
        start.push_str(&format!("add marker_{file}(%rip),%edi\n"));
    }
    start.push_str("mov $60,%eax; syscall\n");
    t.compile("start.s", &start, &[]);
    let first = t.link_ok(&["--no-fork", "--threads=1"]);
    assert_eq!(run(&first).status.code(), Some((0..96).sum::<i32>() & 255));
    let bytes = std::fs::read(first).unwrap();
    let second = t.link_ok(&["--no-fork", "--threads=4"]);
    assert_eq!(std::fs::read(second).unwrap(), bytes);
}
