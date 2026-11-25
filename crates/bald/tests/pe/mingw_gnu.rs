//! MinGW (GNU ld-style) links driven by gcc, checked against GNU ld.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::gcc_bald_command as gcc_bald;
use bald_test_support_pe::pe::{P, assert_ok, bald_as_lld_link, has, mingw_tool, pe_command, run, stderr};
use std::process::Command;

/// Whether `tool` runs, and a PE runner is at hand.
fn have(tool: &str) -> bool {
    let runs =
        |program: &str| Command::new(program).arg("--version").output().is_ok_and(|output| output.status.success());
    if !runs(tool) || (cfg!(not(windows)) && !runs("wine")) {
        eprintln!("skipping: {tool} and/or a PE runner not installed");
        return false;
    }
    true
}

/// Compile `source` (named `name`) with `compiler` and its `flags` in `t`.
fn compile(t: &P, compiler: &str, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(t.path(name), source).unwrap();
    run(Command::new(compiler).current_dir(t.dir.path()).args(flags).args(["-c", name]));
}

/// The standard output of `image` run in `t`'s own Wine prefix.
fn output(t: &P, image: &str) -> String {
    let out = pe_command(&t.path(image))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// GCC marks typeinfo COMDATs SAME_SIZE where clang marks them ANY. Like
/// lld's MinGW mode (and GNU ld, which never compares selections), a
/// GNU-style link merges the two rather than refusing the mix.
#[test]
fn gcc_and_clang_typeinfo_comdats_merge() {
    if !have("x86_64-w64-mingw32-g++") || !have("clang++") {
        return;
    }
    let t = P::new();
    let header = "#include <typeinfo>\n\
        struct Poly { virtual ~Poly() {} virtual int f() { return 1; } };\n\
        inline const char *tn() { return typeid(Poly).name(); }\n";
    compile(
        &t,
        "x86_64-w64-mingw32-g++",
        "a.cpp",
        &format!("{header}const char *ga() {{ Poly p; return tn(); }}\n"),
        &["-O1"],
    );
    compile(
        &t,
        "clang++",
        "b.cpp",
        &format!(
            "{header}#include <stdio.h>\nconst char *ga();\n\
             int main() {{ printf(\"%s %s\\n\", ga(), tn()); return 0; }}\n"
        ),
        &["--target=x86_64-w64-mingw32", "-O1"],
    );
    run(&mut gcc_bald("x86_64-w64-mingw32-g++", t.dir.path(), &["-static", "a.o", "b.o", "-o", "m.exe"]));
    assert_eq!(output(&t, "m.exe"), "4Poly 4Poly\r\n");
}

/// `dlltool -y` delay-import libraries: the header member keeps its
/// descriptor in `.text$2`, its `.idata$5`/`.idata$4` heads must precede the
/// members' entries and the tail's terminators follow them, whatever the
/// order archive extraction found them in.
#[test]
fn dlltool_delay_import_libraries_keep_their_tables_in_order() {
    for arch in ["x86_64", "i686"] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        let dlltool = mingw_tool(arch, "dlltool");
        if !have(&gcc) || !have(&dlltool) {
            continue;
        }
        let t = P::new();
        compile(&t, &gcc, "d.c", "int dfunc(int x) { return x * 11; }\nint dfunc2(void) { return 5; }\n", &[]);
        run(Command::new(&gcc).current_dir(t.dir.path()).args(["-shared", "d.o", "-o", "d.dll"]));
        std::fs::write(t.path("d.def"), "LIBRARY d.dll\nEXPORTS\n  dfunc\n  dfunc2\n").unwrap();
        run(Command::new(&dlltool).current_dir(t.dir.path()).args(["-d", "d.def", "-y", "libdd.a"]));
        compile(
            &t,
            &gcc,
            "m.c",
            "#include <stdio.h>\nint dfunc(int); int dfunc2(void);\n\
             int main() { printf(\"%d %d\\n\", dfunc(2), dfunc2()); return 0; }\n",
            &[],
        );
        run(&mut gcc_bald(&gcc, t.dir.path(), &["m.o", "-L.", "-ldd", "-o", "m.exe"]));
        assert_eq!(output(&t, "m.exe"), "22 5\r\n", "{arch}");
    }
}

/// windres objects each carry a whole `.rsrc` directory. Several merge
/// into one tree, as GNU ld and lld's MinGW mode merge them, instead of
/// the first directory hiding the rest; conflicting resource contents are
/// lld's error, and lld-link-style links refuse the merge as lld-link does.
#[test]
fn resource_objects_merge_into_one_directory() {
    let gcc = "x86_64-w64-mingw32-gcc";
    let windres = mingw_tool("x86_64", "windres");
    if !have(gcc) || !have(&windres) {
        return;
    }
    let t = P::new();
    for (name, text) in [("a", "1 \"one\""), ("b", "33 \"thirty-three\"")] {
        std::fs::write(t.path(&format!("{name}.rc")), format!("STRINGTABLE {{ {text} }}\n")).unwrap();
        run(Command::new(&windres).current_dir(t.dir.path()).args([&format!("{name}.rc"), "-o", &format!("{name}.o")]));
    }
    compile(
        &t,
        gcc,
        "m.c",
        "#include <windows.h>\n#include <stdio.h>\nint main() { char b[64];\n\
         int one = LoadStringA(0, 1, b, 64); printf(\"1:%s \", one ? b : \"-\");\n\
         int other = LoadStringA(0, 33, b, 64); printf(\"33:%s\\n\", other ? b : \"-\");\n\
         return 0; }\n",
        &[],
    );
    run(&mut gcc_bald(gcc, t.dir.path(), &["m.o", "a.o", "b.o", "-o", "m.exe"]));
    assert_eq!(output(&t, "m.exe"), "1:one 33:thirty-three\r\n");
    // Identical repeated input coalesces. Real content conflicts below
    // still receive the strict LLD resource diagnostic.
    let duplicate = gcc_bald(gcc, t.dir.path(), &["m.o", "a.o", "a.o", "-o", "d.exe"]).output().unwrap();
    assert_ok(&duplicate);
    assert_eq!(output(&t, "d.exe"), "1:one 33:-\r\n");
    let reference = gcc_bald(gcc, t.dir.path(), &["m.o", "a.o", "a.o", "-o", "reference.exe"]);
    let duplicate =
        Command::new(mingw_tool("x86_64", "ld")).current_dir(t.dir.path()).args(reference.get_args()).output().unwrap();
    assert_ok(&duplicate);
    assert_eq!(output(&t, "reference.exe"), "1:one 33:-\r\n");
    std::fs::write(t.path("conflict.rc"), r#"STRINGTABLE { 1 "different" }"#).unwrap();
    run(Command::new(&windres).current_dir(t.dir.path()).args(["conflict.rc", "-o", "conflict.o"]));
    let conflict = gcc_bald(gcc, t.dir.path(), &["m.o", "a.o", "conflict.o", "-o", "conflict.exe"]);
    for mut command in [Command::new(bald_executable()), Command::new(reference_lld_path(Flavor::LdLld)), {
        let mut command = Command::new(bald_executable());
        command.args(["-flavor", "gnu"]);
        command
    }] {
        let error = command.current_dir(t.dir.path()).args(conflict.get_args()).output().unwrap();
        assert!(!error.status.success(), "LLD must reject conflicting resources");
        assert!(
            String::from_utf8_lossy(&error.stderr).contains(
                "duplicate resource: type STRINGTABLE (ID 6)/name ID 1/language 1033, in a.o and in conflict.o"
            ),
            "{error:?}"
        );
    }
    let error = Command::new(bald_executable())
        .current_dir(t.dir.path())
        .args(["/entry:main", "/subsystem:console", "/out:l.exe", "a.o", "b.o"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&error.stderr)
            .contains("b.o: more than one resource obj file not allowed, already got a.o"),
        "{error:?}"
    );
}

/// `-u`, `--wrap` and `--defsym` in a MinGW link, as GNU ld takes them:
/// `-u` pulls the archive member defining a name (and names nothing
/// defines are no error), `--wrap` sends undefined references to
/// `__wrap_` and `__real_` ones to the archive's definition, and
/// `--defsym` defines an alias and an absolute symbol.
#[test]
fn undefined_wrap_and_defsym_options_apply_to_pe() {
    for arch in ["x86_64", "i686"] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        let ar = mingw_tool(arch, "ar");
        if !have(&gcc) || !have(&ar) {
            continue;
        }
        let c = if arch == "i686" { "_" } else { "" };
        let t = P::new();
        compile(
            &t,
            &gcc,
            "member.c",
            "#include <stdio.h>\n\
             __attribute__((constructor)) static void c(void) { puts(\"member\"); }\n\
             int member_fn(void) { return 1; }\nint foo(void) { return 1; }\n",
            &[],
        );
        run(Command::new(&ar).current_dir(t.dir.path()).args(["rc", "libm.a", "member.o"]));
        compile(
            &t,
            &gcc,
            "m.c",
            "#include <stdio.h>\nint __real_foo(void);\n\
             int __wrap_foo(void) { return 100 + __real_foo(); }\nint foo(void);\n\
             int ten(void) { return 10; }\nextern int alias_fn(void); extern char abs_sym[];\n\
             int main() { printf(\"%d %d %#x\\n\", foo(), alias_fn(), (unsigned)(size_t)abs_sym);\n\
             return 0; }\n",
            &[],
        );
        let alias = format!("-Wl,--defsym,{c}alias_fn={c}ten");
        let absolute = format!("-Wl,--defsym,{c}abs_sym=0x1234");
        run(&mut gcc_bald(
            &gcc,
            t.dir.path(),
            &["m.o", "-L.", "-lm", "-Wl,--wrap,foo", &alias, &absolute, "-Wl,-u,unknown_name", "-o", "m.exe"],
        ));
        assert_eq!(output(&t, "m.exe"), "member\r\n101 10 0x1234\r\n", "{arch}");
        // Without `-u` nothing pulls the member, and its constructor stays out.
        compile(&t, &gcc, "e.c", "int main() { return 0; }\n", &[]);
        let member_fn = format!("-Wl,-u,{c}member_fn");
        for (args, expected) in [(vec!["e.o", "-L.", "-lm"], ""), (vec!["e.o", "-L.", &member_fn, "-lm"], "member\r\n")]
        {
            run(&mut gcc_bald(&gcc, t.dir.path(), &[args.as_slice(), &["-o", "e.exe"]].concat()));
            assert_eq!(output(&t, "e.exe"), expected, "{arch}");
        }
        let error = gcc_bald(&gcc, t.dir.path(), &["e.o", "-Wl,--defsym,x=main+1", "-o", "x.exe"]).output().unwrap();
        assert!(!error.status.success(), "PE --defsym must reject arithmetic expressions");
        assert!(
            String::from_utf8_lossy(&error.stderr)
                .contains("--defsym takes only numeric assignments or a unique symbol name"),
            "{error:?}"
        );
    }
}

/// `--export-all-symbols` and `--output-def` on an executable, as GNU ld
/// and lld's MinGW driver take them: the image exports its own symbols
/// (the CRT's excluded) for plugins to find, and the definition file lists
/// them without a LIBRARY line.
#[test]
fn executables_export_all_symbols() {
    let gcc = "x86_64-w64-mingw32-gcc";
    if !have(gcc) {
        return;
    }
    let t = P::new();
    compile(
        &t,
        gcc,
        "m.c",
        "#include <stdio.h>\n#include <windows.h>\nint plugin_api(void) { return 7; }\n\
         int main() { printf(\"%d\\n\", GetProcAddress(GetModuleHandleA(0), \"plugin_api\") != 0);\n\
         return 0; }\n",
        &[],
    );
    run(&mut gcc_bald(gcc, t.dir.path(), &["m.o", "-Wl,--export-all-symbols,--output-def,m.def", "-o", "m.exe"]));
    assert_eq!(output(&t, "m.exe"), "1\r\n");
    assert_eq!(std::fs::read_to_string(t.path("m.def")).unwrap(), "EXPORTS\n    main @1\n    plugin_api @2\n");
}

/// A GCC `-flto` object holds only GIMPLE, which bald cannot compile for
/// PE: it is reported as such rather than read as an empty object (and the
/// link failing on an undefined entry). Fat LTO objects link from their
/// machine code. On i386 the slim marker is `___gnu_lto_slim`.
#[test]
fn gcc_lto_objects_are_reported() {
    for gcc in ["x86_64-w64-mingw32-gcc", "i686-w64-mingw32-gcc"] {
        if !have(gcc) {
            continue;
        }
        let t = P::new();
        let source = "#include <stdio.h>\nint main() { puts(\"lto\"); return 0; }\n";
        compile(&t, gcc, "m.c", source, &["-flto"]);
        let error = gcc_bald(gcc, t.dir.path(), &["m.o", "-o", "m.exe"]).output().unwrap();
        assert!(
            String::from_utf8_lossy(&error.stderr)
                .contains("m.o: GCC LTO (-flto) input, but no linker plugin is available for PE"),
            "{gcc}: {error:?}"
        );
        compile(&t, gcc, "m.c", source, &["-flto", "-ffat-lto-objects"]);
        run(&mut gcc_bald(gcc, t.dir.path(), &["m.o", "-o", "m.exe"]));
        assert_eq!(output(&t, "m.exe"), "lto\r\n");
    }
}

/// GNU ld counts a weak external, reference or definition, as no definition
/// when it searches archives: a strong reference elsewhere still pulls the
/// member that defines the name, and the member's definition wins. (Only
/// lld-link lets the weak alias keep the member out.)
#[test]
fn weak_externals_do_not_keep_archive_members_out() {
    let (gcc, ar) = ("x86_64-w64-mingw32-gcc", mingw_tool("x86_64", "ar"));
    if !have(gcc) || !have(&ar) {
        return;
    }
    let t = P::new();
    compile(&t, gcc, "mem.c", "int chosen(void) { return 7; }\n", &[]);
    run(Command::new(&ar).current_dir(t.dir.path()).args(["rc", "libchosen.a", "mem.o"]));
    compile(
        &t,
        gcc,
        "main.c",
        "#include <stdio.h>\nint chosen(void); int w(void);\n\
         int main() { printf(\"%d %d\\n\", chosen(), w()); return 0; }\n",
        &[],
    );
    compile(
        &t,
        gcc,
        "wref.c",
        "extern int chosen(void) __attribute__((weak));\n\
         int w(void) { return chosen ? chosen() : 1; }\n",
        &[],
    );
    compile(
        &t,
        gcc,
        "wdef.c",
        "__attribute__((weak)) int chosen(void) { return 1; }\n\
         int w(void) { return chosen(); }\n",
        &[],
    );
    for weak in ["wref.o", "wdef.o"] {
        let args = ["main.o", weak, "-L.", "-lchosen", "-o", "gnu.exe"];
        run(Command::new(gcc).current_dir(t.dir.path()).args(args));
        let gnu = output(&t, "gnu.exe");
        assert_eq!(gnu, "7 7\r\n", "GNU ld with {weak}");
        let args = ["main.o", weak, "-L.", "-lchosen", "-o", "bald.exe"];
        run(&mut gcc_bald(gcc, t.dir.path(), &args));
        assert_eq!(output(&t, "bald.exe"), gnu, "{weak}");
    }
}

/// GNU ld walks an archive's index when it reaches the archive and loads
/// each still-undefined name's member in index order, so that member's
/// `selectany` copy wins whatever order `main` references the names in.
#[test]
fn archive_members_load_in_index_order() {
    let (gcc, ar) = ("x86_64-w64-mingw32-gcc", mingw_tool("x86_64", "ar"));
    if !have(gcc) || !have(&ar) {
        return;
    }
    let t = P::new();
    for (name, value, function) in [("ga.c", 111, "fa"), ("gb.c", 222, "fb")] {
        let source = format!(
            "__declspec(selectany) int shared_val = {value};\n\
             int {function}(void) {{ return shared_val; }}\n"
        );
        compile(&t, gcc, name, &source, &[]);
    }
    compile(
        &t,
        gcc,
        "main.c",
        "#include <stdio.h>\nint fb(void); int fa(void); extern int shared_val;\n\
         int main() { printf(\"%d %d %d\\n\", fb(), fa(), shared_val); return 0; }\n",
        &[],
    );
    run(Command::new(&ar).current_dir(t.dir.path()).args(["rc", "libsel.a", "ga.o", "gb.o"]));
    let args = ["main.o", "-L.", "-lsel", "-o", "gnu.exe"];
    run(Command::new(gcc).current_dir(t.dir.path()).args(args));
    let gnu = output(&t, "gnu.exe");
    assert_eq!(gnu, "111 111 111\r\n", "GNU ld");
    let args = ["main.o", "-L.", "-lsel", "-o", "bald.exe"];
    run(&mut gcc_bald(gcc, t.dir.path(), &args));
    assert_eq!(output(&t, "bald.exe"), gnu);
}

/// The exit code of `image` run in `t`'s own Wine prefix.
fn exit_code(t: &P, image: &str) -> Option<i32> {
    let out = pe_command(&t.path(image))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .env("WINEDEBUG", "-all")
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    out.status.code()
}

/// Without `-e`, GNU ld enters a DLL at `DllMainCRTStartup`
/// (`_DllMainCRTStartup@12` on x86) and an executable at the startup its
/// subsystem names, never the wide one a `wmain` or `wWinMain` suggests
/// (mingw's startup code calls those itself). Each run here exits with
/// the value of the startup that ran; the DLL's sets what its export
/// returns.
#[test]
fn default_entries_are_gnu_lds() {
    for (arch, emulation) in [("x86_64", "i386pep"), ("i686", "i386pe")] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        let ld = format!("{arch}-w64-mingw32-ld");
        if !have(&gcc) || !have(&ld) {
            return;
        }
        let t = P::new();
        compile(
            &t,
            &gcc,
            "dll.c",
            "static int flag;\n__declspec(dllexport) int get_flag(void) { return flag; }\n\
             int __stdcall DllMainCRTStartup(void *h, unsigned why, void *r)\n\
             { if (why == 1) flag = 42; return 1; }\n",
            &["-O1"],
        );
        compile(
            &t,
            &gcc,
            "exe.c",
            "__declspec(dllimport) int get_flag(void);\n\
             int mainCRTStartup(void) { return get_flag(); }\n",
            &["-O1"],
        );
        compile(
            &t,
            &gcc,
            "wide.c",
            "int wmain(void) { return 3; } int wWinMain(void) { return 4; }\n\
             int mainCRTStartup(void) { return 5; } int wmainCRTStartup(void) { return 6; }\n\
             int WinMainCRTStartup(void) { return 7; } int wWinMainCRTStartup(void) { return 8; }\n",
            &["-O1"],
        );
        let link = |linker: &str, args: &[&str]| {
            let mut command = if linker == "bald" {
                let mut command = Command::new(bald_executable());
                command.args(["-m", emulation]);
                command
            } else {
                Command::new(&ld)
            };
            run(command.current_dir(t.dir.path()).args(args));
        };
        for linker in ["bald", ld.as_str()] {
            let dll = format!("{linker}-f.dll");
            let lib = format!("{linker}-f.lib");
            link(linker, &["--shared", "-o", &dll, "--out-implib", &lib, "dll.o"]);
            let exe = format!("{linker}-dll.exe");
            link(linker, &["-o", &exe, "exe.o", &lib]);
            assert_eq!(exit_code(&t, &exe), Some(42), "{arch} {linker} DLL entry");
            for subsystem in ["console", "windows"] {
                let exe = format!("{linker}-{subsystem}.exe");
                link(linker, &["--subsystem", subsystem, "-o", &exe, "wide.o"]);
            }
        }
        for subsystem in ["console", "windows"] {
            let gnu = exit_code(&t, &format!("{ld}-{subsystem}.exe"));
            let bald = exit_code(&t, &format!("bald-{subsystem}.exe"));
            assert_eq!(bald, gnu, "{arch} {subsystem}");
        }
    }
}

/// ld.lld's MinGW driver options, which clang passes (`-mguard=cf` is
/// `--guard-cf`) and llvm-mingw users write: `--delayload=` delay-loads a
/// DLL, `--guard-cf`, `--dependent-load-flag=`, `--functionpadmin` and
/// `--Xlink=` (an lld-link option) are lld-link's.
#[test]
fn ld_lld_mingw_options_apply() {
    let gcc = "x86_64-w64-mingw32-gcc";
    if !have(gcc) || !has("llvm-dlltool") {
        return;
    }
    let t = P::new();
    // A DLL of ours, delay-loaded through mingwex's __delayLoadHelper2. As
    // in lld, only short import members (llvm-dlltool's, not GNU ld's) can
    // be delay-loaded.
    compile(&t, gcc, "d.c", "int dfunc(int x) { return x * 11; }\n", &[]);
    run(Command::new(gcc).current_dir(t.dir.path()).args(["-shared", "d.o", "-o", "d.dll"]));
    std::fs::write(t.path("d.def"), "LIBRARY d.dll\nEXPORTS\n  dfunc\n").unwrap();
    run(Command::new("llvm-dlltool").current_dir(t.dir.path()).args([
        "-m",
        "i386:x86-64",
        "-d",
        "d.def",
        "-l",
        "libd.dll.a",
    ]));
    compile(
        &t,
        gcc,
        "m.c",
        "#include <stdio.h>\nint dfunc(int);\n\
         int main() { printf(\"%d\\n\", dfunc(2)); return 0; }\n",
        &[],
    );
    let link = |image: &str, options: &[&str]| {
        let mut command = gcc_bald(gcc, t.dir.path(), &["m.o", "-L.", "-ld", "-o", image]);
        let output = command.args(options).output().unwrap();
        assert!(output.status.success(), "{options:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    for (image, options) in [
        ("d1.exe", &["--delayload=d.dll"][..]),
        ("d2.exe", &["-delayload", "d.dll"]),
        ("d3.exe", &["--Xlink=-delayload:d.dll"]),
    ] {
        link(image, options);
        let imports = run(Command::new("llvm-readobj").arg("--coff-imports").arg(t.path(image)));
        assert!(imports.contains("DelayImport {"), "{options:?}: {imports}");
        let o = pe_command(&t.path(image))
            .unwrap()
            .env("WINEPREFIX", t.path("wineprefix"))
            .current_dir(t.dir.path())
            .output()
            .unwrap();
        eprintln!("DEBUG {:?} {}", o.status, String::from_utf8_lossy(&o.stderr));
        assert_eq!(output(&t, image), "22\r\n", "{options:?}");
    }
    // Without a load configuration, lld-link warns for each as it applies.
    // Newer mingw-w64 runtimes (MSYS2's) define one in libmingwex.
    let guard = "Control Flow Guard is enabled but '_load_config_used' is missing";
    let mingwex = run(Command::new(gcc).arg("-print-file-name=libmingwex.a"));
    let has_load_config = has("llvm-nm")
        && run(Command::new("llvm-nm").arg("--defined-only").arg(mingwex.trim()))
            .lines()
            .any(|line| line.ends_with(" _load_config_used"));
    assert_eq!(link("g1.exe", &["--guard-cf"]).contains(guard), !has_load_config);
    assert_eq!(link("g2.exe", &["--no-guard-longjmp", "--guard-cf"]).contains(guard), !has_load_config);
    assert!(!link("g3.exe", &["--guard-cf", "--no-guard-cf"]).contains(guard));
    assert!(
        link("g4.exe", &["--guard-longjmp"])
            .contains("parameter --guard-longjmp only takes effect when used with --guard-cf")
    );
    // Also a warning only without a load configuration to carry it.
    assert_eq!(
        link("l.exe", &["--dependent-load-flag=0x800"]).contains("/dependentloadflag will have no effect"),
        !has_load_config
    );
    // GCC functions remain in place, but LLD 23 pads the import thunk.
    // Compare that movement with the reference, and check each actual call.
    let layout = |image: &str| {
        let symbols = run(Command::new("llvm-nm").arg(t.path(image)));
        let address = |name| {
            symbols
                .lines()
                .find_map(|line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    (words.len() == 3 && words[2] == name).then(|| u64::from_str_radix(words[0], 16).unwrap())
                })
                .unwrap_or_else(|| panic!("no {name}: {symbols}"))
        };
        (address("main"), address("dfunc"), address("__imp_dfunc"))
    };
    let mut actual = Vec::new();
    let mut expected = Vec::new();
    for (index, options) in
        [&[][..], &["--functionpadmin"], &["--functionpadmin=16", "--Xlink=/functionpadmin:5"]].into_iter().enumerate()
    {
        let image = format!("p{index}.exe");
        link(&image, options);
        assert_eq!(output(&t, &image), "22\r\n", "{options:?}");
        actual.push(layout(&image));
        let image = format!("reference-p{index}.exe");
        let source = gcc_bald(gcc, t.dir.path(), &["m.o", "-L.", "-ld", "-o", &image]);
        let out = Command::new(reference_lld_path(Flavor::LdLld))
            .current_dir(t.dir.path())
            .args(source.get_args())
            .args(options)
            .output()
            .unwrap();
        assert_ok(&out);
        expected.push(layout(&image));
    }
    for index in [1, 2] {
        assert_eq!(actual[index].0, actual[0].0, "GCC main moved");
        assert_eq!(actual[index].2, actual[0].2, "import slot moved");
        assert_eq!(expected[index].0, expected[0].0, "reference main moved");
        assert_eq!(expected[index].2, expected[0].2, "reference import slot moved");
        assert_eq!(actual[index].1 - actual[0].1, expected[index].1 - expected[0].1, "import thunk padding");
    }
}

/// GNU ld's `--enable-long-section-names` (its default for images) and
/// `--disable-long-section-names`, which leaves each section header the
/// first 8 bytes of its name and writes no long one; and
/// `--warn-duplicate-exports`, which says which exports merged.
#[test]
fn gnu_long_section_names_and_duplicate_export_warnings() {
    let gcc = "x86_64-w64-mingw32-gcc";
    let ld = "x86_64-w64-mingw32-ld";
    if !has(gcc) || !has(ld) || !has(&mingw_tool("x86_64", "objdump")) {
        eprintln!("skipping: MinGW binutils unavailable");
        return;
    }
    let t = P::new();
    compile(
        &t,
        gcc,
        "s.c",
        "__attribute__((section(\".mylongsection\"))) int v = 1;\n\
         int mainCRTStartup(void){ return v; }\nint foo(void){ return 2; }\n",
        &["-g"],
    );
    let names = |linker: &str, image: &str, option: &[&str]| {
        let mut command = Command::new(linker);
        if linker != ld {
            command.arg("--no-fork");
        }
        run(command
            .current_dir(t.dir.path())
            .args(["-m", "i386pep", "-e", "mainCRTStartup", "-o", image, "s.o"])
            .args(option));
        let headers = run(Command::new(mingw_tool("x86_64", "objdump")).arg("-h").arg(t.path(image)));
        let mut names: Vec<String> = headers
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            // GNU ld also keeps an empty `.idata`.
            .filter(|name| name.starts_with('.') && *name != ".idata")
            .map(str::to_owned)
            .collect();
        names.sort();
        names
    };
    let bald = bald_executable().to_str().unwrap().to_owned();
    for option in [&[][..], &["--enable-long-section-names"], &["--disable-long-section-names"]] {
        assert_eq!(names(&bald, "b.exe", option), names(ld, "l.exe", option), "{option:?}");
    }
    assert!(names(&bald, "b.exe", &["--disable-long-section-names"]).contains(&".mylongs".into()));
    // Duplicates merge either way; only the warning is new.
    std::fs::write(t.path("dup.def"), "EXPORTS\n foo\n foo @3\n").unwrap();
    std::fs::write(t.path("ord.def"), "EXPORTS\n foo @3\n foo @4\n").unwrap();
    for (definition, warning) in
        [("dup.def", "duplicate EXPORT: foo"), ("ord.def", "duplicate EXPORT with ordinals: foo (3 vs 4)")]
    {
        for linker in [bald.as_str(), ld] {
            let mut command = Command::new(linker);
            let output = command
                .current_dir(t.dir.path())
                .args(["-m", "i386pep", "--shared", "-o", "d.dll", "s.o", definition])
                .output()
                .unwrap();
            assert!(output.status.success(), "{linker} {definition}");
            assert!(!String::from_utf8_lossy(&output.stderr).contains(warning));
            let output = command.arg("--warn-duplicate-exports").output().unwrap();
            // Two explicit ordinals fail the link then.
            assert_eq!(output.status.success(), definition == "dup.def", "{linker} {definition}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(warning), "{linker} {definition}: {stderr}");
        }
    }
}

/// Default naming flags change nothing. AMD64 also supports GNU's leading
/// underscore naming; the opposite i386 convention remains unsupported.
#[test]
fn leading_underscore_options_match_the_default_or_are_refused() {
    let gcc = "x86_64-w64-mingw32-gcc";
    if !has(gcc) || !has("i686-w64-mingw32-gcc") {
        eprintln!("skipping: MinGW gcc unavailable");
        return;
    }
    let t = P::new();
    let source = "int mainCRTStartup(void){ return 42; }\n";
    compile(&t, gcc, "x.c", source, &["-o", "x.o"]);
    compile(&t, "i686-w64-mingw32-gcc", "i.c", source, &["-o", "i.o"]);
    for (emulation, object, entry, same, other) in [
        ("i386pep", "x.o", "mainCRTStartup", "--no-leading-underscore", "--leading-underscore"),
        ("i386pe", "i.o", "_mainCRTStartup", "--leading-underscore", "--no-leading-underscore"),
    ] {
        let link = |image: &str, option: &[&str]| {
            Command::new(bald_executable())
                .current_dir(t.dir.path())
                .args(["--no-fork", "-m", emulation, "-e", entry, "-o", image, object])
                .args(option)
                .output()
                .unwrap()
        };
        assert!(link("a.exe", &[]).status.success());
        assert!(link("b.exe", &[same]).status.success());
        assert_eq!(
            std::fs::read(t.path("a.exe")).unwrap(),
            std::fs::read(t.path("b.exe")).unwrap(),
            "{emulation} {same}"
        );
        let changed = link("c.exe", &[other]);
        if emulation == "i386pe" {
            assert!(!changed.status.success());
            assert!(String::from_utf8_lossy(&changed.stderr).contains("is not supported"));
        } else {
            assert_ok(&changed);
            let reference = Command::new("x86_64-w64-mingw32-ld")
                .current_dir(t.dir.path())
                .args(["-m", emulation, "-e", entry, "-o", "reference.exe", object, other])
                .output()
                .unwrap();
            assert_ok(&reference);
            let text = |image| bald_test_support_pe::pe::pe_section_bytes(&t.path(image), b".text");
            assert_eq!(text("a.exe"), text("c.exe"), "naming does not rewrite the input function");
        }
    }
}

/// GNU ld's `--exclude-modules-for-implib`: the named objects (loose, or an
/// archive member by its own name) export nothing automatically and travel
/// whole in the import library, where a client finds their code; and
/// `--use-nul-prefixed-import-tables`, which only shapes GNU ld's
/// long-format members, changes nothing in Bald's short ones.
#[test]
fn exclude_modules_for_implib_ship_the_objects_in_the_import_library() {
    let gcc = "x86_64-w64-mingw32-gcc";
    let ld = "x86_64-w64-mingw32-ld";
    if !have(gcc) || !has(ld) || !has(&mingw_tool("x86_64", "ar")) {
        return;
    }
    let t = P::new();
    compile(&t, gcc, "d.c", "int foo(void){ return 1; }\n", &[]);
    compile(&t, gcc, "hm.c", "int helper(void){ return 7; }\n", &[]);
    compile(&t, gcc, "u.c", "int helper(void);\nint useh(void){ return helper(); }\n", &[]);
    run(Command::new(mingw_tool("x86_64", "ar")).current_dir(t.dir.path()).args(["rcs", "libh.a", "hm.o"]));
    compile(
        &t,
        gcc,
        "c.c",
        "#include <stdio.h>\nint foo(void); int helper(void);\n\
         int main(){ printf(\"%d\\n\", foo() + helper()); return 0; }\n",
        &[],
    );
    let bald = bald_executable().to_str().unwrap().to_owned();
    for inputs in [&["d.o", "hm.o"][..], &["d.o", "u.o", "libh.a"]] {
        let mut exports = Vec::new();
        for linker in [bald.as_str(), ld] {
            run(Command::new(linker)
                .current_dir(t.dir.path())
                .args(["-m", "i386pep", "--shared", "-o", "d.dll", "--out-implib", "libd.a"])
                .args(["--exclude-modules-for-implib=hm.o", "--use-nul-prefixed-import-tables"])
                .args(inputs));
            let table = run(Command::new("llvm-readobj").arg("--coff-exports").arg(t.path("d.dll")));
            exports.push(table.lines().filter(|line| line.contains("Name:")).map(str::to_owned).collect::<Vec<_>>());
            let members = run(Command::new(mingw_tool("x86_64", "ar")).current_dir(t.dir.path()).args(["t", "libd.a"]));
            assert!(members.lines().any(|member| member == "hm.o"), "{linker}: {members}");
            if inputs.len() == 2 {
                run(Command::new(gcc).current_dir(t.dir.path()).args(["c.o", "libd.a", "-o", "c.exe"]));
                assert_eq!(output(&t, "c.exe"), "8\r\n", "{linker}");
            }
        }
        assert_eq!(exports[0], exports[1], "{inputs:?}");
        assert!(!exports[0].iter().any(|line| line.contains("helper")));
    }
}

/// A `.def` file's `IMPORTS`, as GNU ld reads them: `internal = dll.name`,
/// `dll.name` and `internal = dll.ordinal`, which import from the DLL as an
/// import library would, on x86-64 and i386.
#[test]
fn definition_imports_import_as_gnu_ld_does() {
    for arch in ["x86_64", "i686"] {
        let gcc = format!("{arch}-w64-mingw32-gcc");
        if !have(&gcc) {
            continue;
        }
        let t = P::new();
        std::fs::write(
            t.path("d.c"),
            "int foo(void){ return 1; }\nint bar(void){ return 20; }\nint qux(void){ return 300; }\n",
        )
        .unwrap();
        std::fs::write(t.path("d.def"), "LIBRARY d.dll\nEXPORTS\n foo @1\n bar @2\n qux @3\n").unwrap();
        run(Command::new(&gcc).current_dir(t.dir.path()).args(["-shared", "d.c", "d.def", "-o", "d.dll"]));
        compile(
            &t,
            &gcc,
            "m.c",
            "#include <stdio.h>\nint myfoo(void); int bar(void); int baz(void);\n\
             int main(){ printf(\"%d\\n\", myfoo() + bar() + baz()); return 0; }\n",
            &[],
        );
        std::fs::write(t.path("m.def"), "IMPORTS\n myfoo = d.foo\n d.bar\n baz = d.3\n").unwrap();
        run(&mut gcc_bald(&gcc, t.dir.path(), &["m.o", "m.def", "-o", "m.exe"]));
        assert_eq!(output(&t, "m.exe"), "321\r\n", "{arch}");
    }
}

/// GNU ld refuses an AMD64 REL32 or ADDR32NB to an absolute symbol out of
/// the field's reach ("relocation truncated to fit"); lld-link truncates.
#[test]
fn gnu_refuses_truncated_absolute_relocations() {
    let gas = mingw_tool("x86_64", "as");
    if !has(&gas) {
        eprintln!("skipping: MinGW binutils unavailable");
        return;
    }
    let t = P::new();
    let assemble = |name: &str, source: &str| {
        std::fs::write(t.path(name), source).unwrap();
        run(Command::new(&gas).current_dir(t.dir.path()).args([name, "-o", &name.replace(".s", ".o")]));
    };
    assemble("rel.s", ".globl mainCRTStartup\n.text\nmainCRTStartup: call far\n ret\n");
    assemble("rva.s", ".globl mainCRTStartup\n.text\nmainCRTStartup: ret\n.data\n.rva far\n");
    // COFF symbol values are 32 bits: far is far below the image base.
    assemble("abs.s", ".globl far\n.set far, 0x0\n");
    // Reachable from the image at 0x140000000 (as a 32-bit value wrapped).
    assemble("near.s", ".globl far\n.set far, 0xc0001100\n");
    let link = |gnu: bool, inputs: &[&str]| {
        let mut command = if gnu {
            let mut command = Command::new(bald_executable());
            command.args(["--no-fork", "-m", "i386pep", "-e", "mainCRTStartup", "-o", "g.exe"]);
            command
        } else {
            let mut command = bald_as_lld_link(t.dir.path());
            command.args(["/entry:mainCRTStartup", "/subsystem:console", "/out:l.exe"]);
            command
        };
        command.current_dir(t.dir.path()).args(inputs).output().unwrap()
    };
    for (object, name) in [("rel.o", "IMAGE_REL_AMD64_REL32"), ("rva.o", "IMAGE_REL_AMD64_ADDR32NB")] {
        let out = link(true, &[object, "abs.o"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{object} linked");
        assert!(stderr.contains(&format!("relocation truncated to fit: {name} against symbol `far'")), "{stderr}");
        let out = link(false, &[object, "abs.o"]);
        assert!(!out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    let out = link(true, &["rel.o", "near.o"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A call to an unresolved weak function (`if (f) f();`) reaches GCC's
/// absolute-zero fallback, which BFD treats as undefweak: no reach check.
#[test]
fn gnu_calls_to_undefined_weak_functions_link() {
    let gcc = "x86_64-w64-mingw32-gcc";
    if !have(gcc) {
        return;
    }
    let t = P::new();
    compile(
        &t,
        gcc,
        "m.c",
        "#include <stdio.h>\nextern int opt_fn(void) __attribute__((weak));\n\
         int main() { printf(\"%d\\n\", opt_fn ? opt_fn() : -1); return 0; }\n",
        &[],
    );
    run(&mut gcc_bald(gcc, t.dir.path(), &["m.o", "-o", "m.exe"]));
    assert_eq!(output(&t, "m.exe"), "-1\r\n");
}

/// GNU mode retains detailed AMD64 overflow diagnostics. An i386 DISP32
/// wraps its distance to the target but, as in BFD, GNU mode refuses one
/// whose addend overflows that distance; ld.lld mode wraps it. x86 SECREL to
/// an absolute symbol holds its value and SECTION holds 0.
#[test]
fn gnu_relocation_reach_follows_bfd() {
    let t = P::new();
    // Bald run as MinGW's ld.lld: a symlink, or a copy where there are none.
    let ld_lld = t.path(&format!("ld.lld{}", std::env::consts::EXE_SUFFIX));
    #[cfg(unix)]
    std::os::unix::fs::symlink(bald_executable(), &ld_lld).unwrap();
    #[cfg(not(unix))]
    std::fs::copy(bald_executable(), &ld_lld).unwrap();
    let x64 = "x86_64-pc-windows-msvc";
    let x86 = "i686-pc-windows-msvc";
    let abs = |name: &str, triple: &str, symbol: &str, value: &str| {
        let source = format!(".globl {symbol}\n.set {symbol}, {value}\n");
        t.assemble(name, triple, &source);
    };
    abs("abs", x64, "abs_sym", "0x1234");
    abs("c0", x64, "abs_sym", "0xc0000000");
    abs("abs32", x86, "_abs_sym", "0x1234");
    let start = ".text\n.globl start\nstart: ret\n";
    let program = |name: &str, body: &str| t.assemble(name, x64, &format!("{start}{body}"));
    program("rel", "lea abs_sym(%rip), %rax\n");
    program("weak_rva", ".weak wu\n.data\n.rva wu\n");
    program("weak_rel", "lea wu(%rip), %rax\n.weak wu\n");
    program("rva_max", ".data\n.rva abs_sym+0x7fffffff\n");
    program("rva_low", ".data\n.rva abs_sym-0x10\n");
    program("secrel", ".data\n.secrel32 abs_sym+5\n.secidx abs_sym\n.short 0\n");
    let i386 = ".text\n.globl _start\n_start:\n call _far+0x7ffffff0\n ret\n";
    t.assemble("disp", x86, i386);
    t.assemble("far", x86, ".text\n.fill 32,1,0x90\n.globl _far\n_far: ret\n");
    let secrel32 = ".text\n.globl _start\n_start: ret\n.data\n.secrel32 _abs_sym+5\n.secidx _abs_sym\n.short 0\n";
    t.assemble("secrel32", x86, secrel32);
    let link = |program: &str, gnu: bool, inputs: &[&str]| {
        let i386 = inputs[0].ends_with("32") || inputs[0] == "disp";
        let mut command = Command::new(if gnu { bald_executable() } else { ld_lld.clone() });
        command
            .current_dir(t.dir.path())
            .args(["--no-fork", "-m", if i386 { "i386pe" } else { "i386pep" }])
            .args(["-e", if i386 { "_start" } else { "start" }, "-o"])
            .arg(format!("{program}.exe"));
        command.args(inputs.iter().map(|input| format!("{input}.obj")));
        command.output().unwrap()
    };
    for (inputs, refusal) in [
        (&["rel", "abs"][..], "IMAGE_REL_AMD64_REL32 against symbol `abs_sym' defined in *ABS*"),
        (&["weak_rva"], "IMAGE_REL_AMD64_ADDR32NB against undefined symbol `wu'"),
        (&["rva_max", "abs"], "IMAGE_REL_AMD64_ADDR32NB against symbol `abs_sym'"),
    ] {
        let out = link("g", true, inputs);
        assert!(!out.status.success(), "{inputs:?} linked");
        assert!(
            stderr(&out).contains(&format!("relocation truncated to fit: {refusal}")),
            "{inputs:?}: {}",
            stderr(&out)
        );
        // Both AMD64 displacements and absolute RVAs must preserve their
        // target in both modes.
        #[cfg(unix)]
        assert!(!link("l", false, inputs).status.success());
    }
    let out = link("disp-gnu", true, &["disp", "far"]);
    assert!(!out.status.success(), "an overflowing DISP32 addend linked");
    assert!(stderr(&out).contains("relocation truncated to fit: DISP32 against symbol `far'"), "{}", stderr(&out));
    #[cfg(unix)]
    assert_ok(&link("disp-lld", false, &["disp", "far"]));
    assert!(!link("w", true, &["weak_rel"]).status.success(), "a weak LEA must still reach null");
    for gnu in [false, true] {
        assert!(!link("r", gnu, &["rva_low", "c0"]).status.success(), "a negative RVA must not wrap");
    }
    let data = |image: &str| bald_test_support_pe::pe::pe_section_bytes(&t.path(image), b".data");
    for inputs in [&["secrel", "abs"], &["secrel32", "abs32"]] {
        assert_ok(&link("s", true, inputs));
        assert_eq!(data("s.exe")[..8], [0x39, 0x12, 0, 0, 0, 0, 0, 0], "{inputs:?}");
    }
}

/// GNU ld PE options bald once ignored or got wrong: `--version-script`,
/// `--require-defined`, `.def` sizes against the command line, numeric
/// `-e`, native checksums, `--output-def` internal names, i386's
/// `--enable-auto-image-base=VALUE`, `--no-default-excludes`, and the
/// GNU section placement/raw inputs, with `-r` and LLD-mode refusals.
#[test]
fn gnu_pe_option_semantics() {
    let (gcc, gcc32, objdump) = ("x86_64-w64-mingw32-gcc", "i686-w64-mingw32-gcc", mingw_tool("x86_64", "objdump"));
    if !has(gcc) || !has(gcc32) || !has(&objdump) {
        eprintln!("skipping: MinGW toolchains unavailable");
        return;
    }
    let t = P::new();
    let dump = |image: &str| run(Command::new(&objdump).arg("-p").arg(t.path(image)));
    let exports = |image: &str| {
        let text = dump(image);
        let table = text.split("[Ordinal/Name Pointer] Table").nth(1).unwrap_or("");
        (table.lines().skip(1))
            .take_while(|line| !line.trim().is_empty())
            // Binutils 2.44 also prints an Ordinal/Hint/Name heading.
            .filter(|line| line.trim_start().starts_with('['))
            .filter_map(|line| line.split_whitespace().last())
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let field = |image: &str, key: &str| {
        let text = dump(image);
        (text.lines())
            .find(|line| line.starts_with(key))
            .map(|line| line[key.len()..].trim().to_owned())
            .unwrap_or_default()
    };
    let bald = |args: &[&str]| {
        Command::new(bald_executable()).current_dir(t.dir.path()).arg("--no-fork").args(args).output().unwrap()
    };
    let lib = "int api_open(void){ return 1; }\nint api_close(void){ return 2; }\n\
               int internal_helper(void){ return 3; }\nint internal_table = 4;\n\
               __declspec(dllexport) int explicit_internal(void){ return 5; }\n";
    compile(&t, gcc, "lib.c", lib, &[]);
    compile(&t, gcc32, "lib.c", lib, &["-o", "lib32.o"]);
    std::fs::write(t.path("lib.ver"), "LIB_1.0 { global: api_*; local: *; };\n").unwrap();
    for (emulation, object) in [("i386pep", "lib.o"), ("i386pe", "lib32.o")] {
        let out = bald(&[
            "-m",
            emulation,
            "--dll",
            "--export-all-symbols",
            "--version-script",
            "lib.ver",
            object,
            "-o",
            "v.dll",
            "-e",
            "0",
        ]);
        assert_ok(&out);
        assert_eq!(exports("v.dll"), "api_close api_open explicit_internal");
        assert_eq!(field("v.dll", "AddressOfEntryPoint"), "0".repeat(if emulation == "i386pe" { 8 } else { 16 }));
    }
    // --require-defined.
    let out = bald(&["-m", "i386pep", "--dll", "--require-defined=missing_sym", "lib.o", "-o", "r.dll"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("missing_sym"), "{}", stderr(&out));
    assert_ok(&bald(&["-m", "i386pep", "--dll", "--require-defined=api_open", "lib.o", "-o", "r.dll"]));
    // GNU placement and raw inputs are supported; LLD keeps its refusals.
    std::fs::write(t.path("blob.txt"), "blob").unwrap();
    let out = bald(&["-m", "i386pep", "-r", "lib.o", "-o", "r.o"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("relocatable output"), "{}", stderr(&out));
    let section_address = |image: &str, section: &str| {
        let text = run(Command::new(&objdump).arg("-h").arg(t.path(image)));
        text.lines()
            .find_map(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                (words.len() >= 4 && words[1] == section).then(|| u64::from_str_radix(words[3], 16).unwrap())
            })
            .unwrap_or_else(|| panic!("no {section}: {text}"))
    };
    for option in ["--section-start=.data=0x140100000", "-Tdata=0x140100000"] {
        let args = ["-m", "i386pep", option, "lib.o", "-e", "api_open", "-o", "placed.exe"];
        assert_ok(&bald(&args));
        let reference = Command::new("x86_64-w64-mingw32-ld")
            .current_dir(t.dir.path())
            .args(&args[..args.len() - 1])
            .arg("reference-placed.exe")
            .output()
            .unwrap();
        assert_ok(&reference);
        for image in ["placed.exe", "reference-placed.exe"] {
            assert_eq!(section_address(image, ".data"), 0x140100000);
            let data = bald_test_support_pe::pe::pe_section_bytes(&t.path(image), b".data");
            assert_eq!(&data[..4], &4u32.to_le_bytes());
        }
    }
    for (option, diagnostic) in [
        ("--section-start=.data=0x140001000", "sections overlap"),
        ("--section-start=.data=0x140100001", "not a multiple of its alignment"),
    ] {
        let out = bald(&["-m", "i386pep", option, "lib.o", "-e", "api_open", "-o", "bad.exe"]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains(diagnostic), "{}", stderr(&out));
    }
    for image in ["binary-bald.exe", "binary-gnu.exe"] {
        let args =
            ["-m", "i386pep", "lib.o", "-b", "binary", "blob.txt", "-b", "pe-x86-64", "-e", "api_open", "-o", image];
        let out = if image == "binary-bald.exe" {
            bald(&args)
        } else {
            Command::new("x86_64-w64-mingw32-ld").current_dir(t.dir.path()).args(args).output().unwrap()
        };
        assert_ok(&out);
        let symbols = run(Command::new("llvm-nm").arg(t.path(image)));
        let address = |name| {
            symbols
                .lines()
                .find_map(|line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    (words.len() == 3 && words[2] == name).then(|| u64::from_str_radix(words[0], 16).unwrap())
                })
                .unwrap_or_else(|| panic!("no {name}: {symbols}"))
        };
        let start = address("_binary_blob_txt_start");
        assert_eq!(address("_binary_blob_txt_end") - start, 4);
        assert_eq!(address("_binary_blob_txt_size"), 4);
        let base = u64::from_str_radix(&field(image, "ImageBase"), 16).unwrap();
        assert_eq!(bald_test_support_pe::pe::read_at_rva(&t.path(image), start - base, 4), b"blob");
        assert_eq!(
            bald_test_support_pe::pe::read_at_rva(&t.path(image), address("internal_table") - base, 4),
            4u32.to_le_bytes()
        );
    }
    for (args, message) in [
        (&["--section-start=.data=0x140100000", "lib.o", "-o", "s.exe"][..], "--section-start"),
        (&["-Tdata=0x140100000", "lib.o", "-o", "s.exe"], "unknown argument: -Tdata=0x140100000"),
        (&["lib.o", "-b", "binary", "blob.txt", "-b", "pe-x86-64", "-o", "b.exe"], "unknown argument: -b"),
    ] {
        let out = Command::new(bald_executable())
            .current_dir(t.dir.path())
            .args(["-flavor", "gnu", "--no-fork", "-m", "i386pep"])
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "LLD {args:?}");
        assert!(stderr(&out).contains(message), "LLD {args:?}: {}", stderr(&out));
    }
    // A `.def` file's sizes yield to the command line's; VERSION is ignored.
    std::fs::write(
        t.path("e.def"),
        "NAME foo.exe\nSTACKSIZE 0x300000,0x3000\nHEAPSIZE 0x400000\nVERSION 2.5\nEXPORTS\napi_open\n",
    )
    .unwrap();
    assert_ok(&bald(&["-m", "i386pep", "--stack", "0x500000", "lib.o", "e.def", "-o", "e.exe", "-e", "api_open"]));
    assert_eq!(field("e.exe", "SizeOfStackReserve"), "0000000000500000");
    assert_eq!(field("e.exe", "SizeOfHeapReserve"), "0000000000400000");
    assert_eq!(field("e.exe", "MajorImageVersion"), "0");
    assert_ok(&bald(&["-m", "i386pep", "--heap", "0x600000", "lib.o", "e.def", "-o", "e.exe", "-e", "api_open"]));
    assert_eq!(field("e.exe", "SizeOfStackReserve"), "0000000000300000");
    assert_eq!(field("e.exe", "SizeOfStackCommit"), "0000000000003000");
    assert_eq!(field("e.exe", "SizeOfHeapReserve"), "0000000000600000");
    // A numeric entry is an address.
    assert_ok(&bald(&["-m", "i386pep", "lib.o", "-o", "n.exe", "-e", "0x140001010"]));
    assert_eq!(field("n.exe", "AddressOfEntryPoint"), "0000000000001010");
    // Native images carry a checksum.
    assert_ok(&bald(&["-m", "i386pep", "--subsystem", "native", "--dll", "-e", "api_open", "lib.o", "-o", "d.sys"]));
    assert_ne!(field("d.sys", "CheckSum"), "00000000");
    // i386: --kill-at's --output-def names the stdcall symbol.
    compile(&t, gcc32, "sc.c", "__attribute__((stdcall)) int Add(int a, int b) { return a + b; }\n", &["-o", "sc.o"]);
    assert_ok(&bald(&[
        "-m",
        "i386pe",
        "--dll",
        "--export-all-symbols",
        "--kill-at",
        "--output-def",
        "o.def",
        "sc.o",
        "-o",
        "k.dll",
        "-e",
        "0",
    ]));
    let def = std::fs::read_to_string(t.path("o.def")).unwrap();
    assert!(def.contains("Add = Add@8 @1"), "{def}");
    // i386's auto image base takes a start; --no-default-excludes is taken.
    assert_ok(&bald(&[
        "-m",
        "i386pe",
        "--dll",
        "--enable-auto-image-base=0x60000000",
        "--no-default-excludes",
        "lib32.o",
        "-o",
        "a.dll",
        "-e",
        "0",
    ]));
    assert_eq!(field("a.dll", "ImageBase"), "64d80000");
}
