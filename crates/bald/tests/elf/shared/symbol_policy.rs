//! mold's symbol-policy and diagnostic options: `-z [no]dynamic-undefined-weak`,
//! `-z start-stop-visibility`, `--start-stop`, `-z execstack-if-needed` and
//! `--print-dependencies`. Expected outputs were taken from mold 2.42 on the
//! same inputs.

use super::*;

/// Link through gcc with bald as its `ld`, returning the output.
fn gcc_link(t: &TestDir, output: &str, args: &[&str]) -> PathBuf {
    let path = t.path(output);
    let result = Command::new("gcc")
        .arg(format!("-B{}", bald_as_ld(t).display()))
        .args(args)
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "gcc/bald failed:\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    path
}

fn stdout_with(exe: &Path, preload: Option<&Path>) -> String {
    let mut command = Command::new(exe);
    if let Some(library) = preload {
        command.env("LD_PRELOAD", library);
    }
    let result = command.output().unwrap();
    assert!(result.status.success(), "{}", exe.display());
    String::from_utf8(result.stdout).unwrap()
}

fn text(path: &Path, flag: &str) -> String {
    let result = Command::new(readelf())
        .args([flag, "-W"])
        .arg(path)
        .output()
        .unwrap();
    assert!(result.status.success());
    String::from_utf8(result.stdout).unwrap()
}

fn names_symbol(table: &str, name: &str) -> bool {
    table
        .lines()
        .any(|line| line.split_whitespace().last() == Some(name))
}

#[test]
fn nodynamic_undefined_weak_settles_unbound_weak_references_to_zero() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let program = t.obj(
        "weak.c",
        "#include <stdio.h>\nextern int wvar __attribute__((weak));\n\
         int main(void) { printf(\"%d\\n\", &wvar ? wvar : -1); return 0; }\n",
        &["-fPIC"],
    );
    let definition = t.obj("def.c", "int wvar = 7;\n", &["-fPIC"]);
    let provider = gcc_link(&t, "libdef.so", &["-shared", definition.to_str().unwrap()]);
    let program = program.to_str().unwrap();

    // bald's default, which `-z dynamic-undefined-weak` spells out: the loader
    // binds the reference, so a preloaded definition is seen.
    for flags in [&[][..], &["-Wl,-z,dynamic-undefined-weak"]] {
        let exe = gcc_link(&t, "dynamic", &[&["-pie", program], flags].concat());
        assert!(names_symbol(&text(&exe, "--dyn-syms"), "wvar"));
        assert_eq!(stdout_with(&exe, None), "-1\n");
        assert_eq!(stdout_with(&exe, Some(&provider)), "7\n");
    }
    // mold's default for executables: settled to zero at link time.
    let exe = gcc_link(
        &t,
        "settled",
        &["-pie", program, "-Wl,-z,nodynamic-undefined-weak"],
    );
    assert!(!names_symbol(&text(&exe, "--dyn-syms"), "wvar"));
    assert!(!text(&exe, "-r").contains("wvar"));
    assert_eq!(stdout_with(&exe, Some(&provider)), "-1\n");

    // In a shared library too, where the default leaves it to the loader.
    let library = t.obj(
        "lib.c",
        "extern int wvar __attribute__((weak));\nint get(void) { return &wvar ? wvar : -1; }\n",
        &["-fPIC"],
    );
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint get(void);\nint main(void) { printf(\"%d\\n\", get()); return 0; }\n",
        &[],
    );
    let rpath = format!("-Wl,-rpath,{}", t.path("").display());
    let lib_dir = format!("-L{}", t.path("").display());
    for (flag, name, expected) in [
        ("-Wl,-z,dynamic-undefined-weak", "libdyn.so", "7\n"),
        ("-Wl,-z,nodynamic-undefined-weak", "libzero.so", "-1\n"),
    ] {
        let so = gcc_link(&t, name, &["-shared", library.to_str().unwrap(), flag]);
        assert_eq!(
            names_symbol(&text(&so, "--dyn-syms"), "wvar"),
            expected == "7\n",
            "{flag}"
        );
        let stem = name.trim_start_matches("lib").trim_end_matches(".so");
        let exe = gcc_link(
            &t,
            &format!("main-{stem}"),
            &[
                main.to_str().unwrap(),
                &lib_dir,
                &format!("-l{stem}"),
                &rpath,
            ],
        );
        assert_eq!(stdout_with(&exe, Some(&provider)), expected, "{flag}");
    }
}

#[test]
fn start_stop_visibility_decides_whether_a_library_exports_its_markers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "bounds.c",
        "int item __attribute__((section(\"items\"), used)) = 7;\n\
         extern int __start_items[], __stop_items[];\n\
         long count(void) { return __stop_items - __start_items; }\n",
        &["-fPIC"],
    );
    for flags in [
        &["-shared"][..],
        &["-shared", "-z", "start-stop-visibility=protected"],
    ] {
        let so = t.link_ok(flags);
        let exported = text(&so, "--dyn-syms");
        assert!(
            exported
                .lines()
                .any(|line| line.contains("PROTECTED") && line.ends_with(" __start_items")),
            "{exported}"
        );
    }
    let so = t.link_ok(&["-shared", "-z", "start-stop-visibility=hidden"]);
    assert!(!names_symbol(&text(&so, "--dyn-syms"), "__start_items"));
    let symbols = text(&so, "--syms");
    assert!(
        symbols
            .lines()
            .any(|line| line.contains("HIDDEN") && line.ends_with(" __stop_items")),
        "{symbols}"
    );
    // Hidden markers still bound the section.
    assert!(!text(&so, "-r").contains("__start_items"));
    for refused in [
        "start-stop-visibility=default",
        "start-stop-visibility=internal",
    ] {
        let (_, result) = t.link(&["-shared", "-z", refused]);
        assert!(!result.status.success(), "{refused}");
    }
}

#[test]
fn start_stop_defines_markers_for_sections_that_are_not_identifiers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let source = "#include <stdio.h>\n\
        __attribute__((section(\".my.sec\"), used)) int items[3] = {1, 2, 3};\n\
        extern int __start_my_sec[], __stop_my_sec[];\n\
        extern char __start_text[], __stop_text[];\n\
        int main(void) {\n\
          int sum = 0;\n\
          for (int *p = __start_my_sec; p < __stop_my_sec; p++) sum += *p;\n\
          printf(\"%ld %d %d\\n\", (long)(__stop_my_sec - __start_my_sec), sum,\n\
                 __stop_text > __start_text);\n\
          return 0;\n\
        }\n";
    let object = t.obj("markers.c", source, &["-fPIE"]);
    let object = object.to_str().unwrap();
    let exe = gcc_link(&t, "markers", &["-pie", object, "-Wl,--start-stop"]);
    assert_eq!(stdout_with(&exe, None), "3 6 1\n");
    // The markers bound the output section `.my.sec`.
    let sections = text(&exe, "-S");
    let address = sections
        .lines()
        .find(|line| line.contains(" .my.sec "))
        .and_then(|line| {
            line.split_whitespace()
                .skip_while(|field| *field != ".my.sec")
                .nth(2)
                .map(str::to_string)
        })
        .unwrap();
    let symbols = text(&exe, "--syms");
    assert!(
        symbols.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.last() == Some(&"__start_my_sec")
                && fields
                    .get(1)
                    .is_some_and(|value| value.ends_with(&address[..]))
        }),
        "{symbols}"
    );
    // Without the option these are ordinary undefined symbols.
    let result = Command::new("gcc")
        .arg(format!("-B{}", bald_as_ld(&t).display()))
        .args(["-pie", object, "-o"])
        .arg(t.path("without"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("__start_my_sec"));
}

#[test]
fn execstack_if_needed_follows_the_inputs_quietly() {
    if !elf_x86_64_host() {
        return;
    }
    let stack = |objects: &[&Path], flags: &[&str]| -> (String, String) {
        let t = TestDir::new();
        let exe = t.path("out");
        let result = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(&exe)
            .args(["-e", "_start"])
            .args(flags)
            .args(objects)
            .output()
            .unwrap();
        assert!(result.status.success());
        let program_headers = text(&exe, "-l");
        let line = program_headers
            .lines()
            .find(|line| line.contains("GNU_STACK"))
            .unwrap()
            .to_string();
        let flags = line.split_whitespace().nth(6).unwrap().to_string();
        (flags, String::from_utf8_lossy(&result.stderr).into_owned())
    };
    let mut t = TestDir::new();
    let wants = t.obj(
        "wants.s",
        ".globl _start\n_start: ret\n.section .note.GNU-stack,\"x\",@progbits\n",
        &[],
    );
    let plain = t.obj(
        "plain.s",
        ".globl f\nf: ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let both = [wants.as_path(), plain.as_path()];

    let (flags, stderr) = stack(&both, &["-z", "execstack-if-needed"]);
    assert_eq!(flags, "RWE");
    assert!(!stderr.contains("executable stack"), "{stderr}");
    // As in mold, a later -z noexecstack does not undo it, and -z execstack
    // is not narrowed by it.
    assert_eq!(
        stack(&both, &["-z", "execstack-if-needed", "-z", "noexecstack"]).0,
        "RWE"
    );
    assert_eq!(
        stack(&both, &["-z", "noexecstack", "-z", "execstack-if-needed"]).0,
        "RWE"
    );
    let plain_start = t.obj(
        "plain_start.s",
        ".globl _start\n_start: ret\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    assert_eq!(
        stack(&[plain_start.as_path()], &["-z", "execstack-if-needed"]).0,
        "RW"
    );
    assert_eq!(
        stack(
            &[plain_start.as_path()],
            &["-z", "execstack-if-needed", "-z", "execstack"]
        )
        .0,
        "RWE"
    );
    // Without it the same input still gets its stack, with the warning.
    let (flags, stderr) = stack(&both, &[]);
    assert_eq!(flags, "RWE");
    assert!(stderr.contains("executable stack"), "{stderr}");
}

#[test]
fn print_dependencies_matches_mold() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = [
        "-O1",
        "-fPIC",
        "-ffunction-sections",
        "-fcommon",
        "-fno-asynchronous-unwind-tables",
    ];
    t.compile(
        "a.c",
        "extern int bar(void);\n\
         extern int wk(void) __attribute__((weak));\n\
         extern int shared_fn(void);\n\
         int gvar = 3;\n\
         extern int cvar;\n\
         extern char __start_foo[];\n\
         __attribute__((section(\"foo\"), used)) int in_foo = 1;\n\
         int entry(void) { return bar() + cvar + (wk ? wk() : 0) + shared_fn() + (int)(long)__start_foo; }\n",
        &flags,
    );
    let b = t.obj(
        "b.c",
        "extern int gvar;\n\
         extern int wk(void) __attribute__((weak));\n\
         int cvar;\n\
         int bar(void) { return gvar + (wk ? wk() : 0); }\n",
        &flags,
    );
    let c = t.obj("c.c", "int wk(void) { return 5; }\n", &flags);
    t.archive("libb.a", &[&b, &c], "rcs");
    let s = t.obj(
        "s.c",
        "extern int gvar;\nint shared_fn(void) { return 0; }\nint uses_exe(void) { return gvar; }\n",
        &flags,
    );
    let so = t.path("libs.so");
    let result = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["-shared", "-o"])
        .arg(&so)
        .arg(&s)
        .output()
        .unwrap();
    assert!(result.status.success());
    t.objects.push(so);

    let (_, result) = t.link(&["-e", "entry", "--print-dependencies"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let prefix = format!("{}/", t.dir.path().display());
    let printed = String::from_utf8(result.stdout)
        .unwrap()
        .replace(&prefix, "");
    let expected = "\
# This is an output of the mold linker's --print-dependencies option.
#
# Each line consists of 4 fields, <section1>, <section2>, <symbol-type> and
# <symbol>, separated by tab characters. It indicates that <section1> depends
# on <section2> to use <symbol>. <symbol-type> is either \"u\" or \"w\" for
# regular undefined or weak undefined, respectively.
#
# If you want to obtain dependency information per function granularity,
# compile source files with the -ffunction-sections compiler flag.
a.o:(.text.entry)\tlibb.a(b.o):(.text.bar)\tu\tbar
a.o:(.text.entry)\tlibb.a(b.o):(.common)\tu\tcvar
a.o:(.text.entry)\tlibs.so\tu\tshared_fn
a.o:(.text.entry)\t<internal>\tu\t__start_foo
libb.a(b.o):(.text.bar)\ta.o\tw\twk
libb.a(b.o):(.text.bar)\ta.o:(.data)\tu\tgvar
libs.so\ta.o:(.data)\tu\tgvar
";
    assert_eq!(printed, expected);
    // Nothing is printed without the option.
    let (_, result) = t.link(&["-e", "entry"]);
    assert!(result.status.success());
    assert!(result.stdout.is_empty());
}

#[test]
fn print_dependencies_skips_comdat_losers_but_not_collected_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = ["-O0", "-ffunction-sections"];
    t.compile_cxx(
        "a.cc",
        "extern \"C\" { int bar(void); int baz(void); }\n\
         int dead(void) { return bar(); }\n\
         inline int in_comdat(void) { return baz(); }\n\
         extern \"C\" int _start(void) { return in_comdat(); }\n",
        &flags,
    );
    t.compile_cxx(
        "b.cc",
        "extern \"C\" int baz(void);\n\
         inline int in_comdat(void) { return baz(); }\n\
         int user(void) { return in_comdat(); }\n",
        &flags,
    );
    t.compile_cxx(
        "c.cc",
        "extern \"C\" int bar(void) { return 1; }\nextern \"C\" int baz(void) { return 2; }\n",
        &flags,
    );
    let (_, result) = t.link(&["--gc-sections", "--print-dependencies"]);
    assert!(result.status.success());
    let prefix = format!("{}/", t.dir.path().display());
    let printed = String::from_utf8(result.stdout)
        .unwrap()
        .replace(&prefix, "");
    let lines: Vec<&str> = printed
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "a.o:(.text._Z4deadv)\tc.o:(.text.bar)\tu\tbar",
            "a.o:(.text._Z9in_comdatv)\tc.o:(.text.baz)\tu\tbaz",
        ]
    );
}
