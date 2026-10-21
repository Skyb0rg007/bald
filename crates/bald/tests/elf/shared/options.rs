use super::*;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn nm(image: &Path) -> String {
    let out = Command::new("nm").arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn dash_u_forces_archive_extraction_and_require_defined_errors_when_unsatisfied() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(7); }
"#,
        PLAIN,
    );
    let member = t.obj("feature.c", "int feature_init(void) { return 9; }", PLAIN);
    let wrapper = t.obj(
        "feature-wrap.c",
        "int __wrap_feature_init(void) { return 10; }",
        PLAIN,
    );
    t.archive("libfeature.a", &[&member, &wrapper], "rcs");

    // Nothing references the member: without -u it stays out of the link.
    let exe = t.link_ok(&[]);
    assert!(!nm(&exe).contains("feature_init"));

    // -u pulls it in.
    let exe = t.link_ok(&["-u", "feature_init"]);
    assert_eq!(run(&exe).status.code(), Some(7));
    assert!(nm(&exe).contains("feature_init"));

    // --wrap rewrites undefined occurrences from input files, not the literal
    // command-line -u seed. GNU extracts feature_init here, not its wrapper.
    let exe = t.link_ok(&["-u", "feature_init", "--wrap=feature_init"]);
    let syms = nm(&exe);
    assert!(syms.contains("feature_init"));
    assert!(!syms.contains("__wrap_feature_init"));

    // A forced undefined is also a GC root.
    let exe = t.link_ok(&["--gc-sections", "-u", "feature_init"]);
    assert_eq!(run(&exe).status.code(), Some(7));
    assert!(nm(&exe).contains("feature_init"));

    // A plain -u that nothing satisfies is not an error, as in ld and mold.
    let exe = t.link_ok(&["-u", "no_such_symbol"]);
    assert_eq!(run(&exe).status.code(), Some(7));

    // An unsatisfiable --require-defined is an undefined-symbol error.
    let (_, out) = t.link(&["--require-defined", "no_such_symbol"]);
    assert!(!out.status.success());
    let (_, out) = t.link(&["--require-defined=no_such_symbol"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no_such_symbol"), "wrong error: {err}");
}

#[test]
fn z_defs_rejects_undefined_in_shared_libraries() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "lib.c",
        "extern int missing(void); int call(void) { return missing(); }",
        &["-ffreestanding", "-fpic"],
    );
    // Undefined symbols are normally fine in a shared library...
    let (_, out) = t.link(&["-shared"]);
    assert_success(&out);
    // ...but -z defs turns them into errors.
    let (_, out) = t.link(&["-shared", "-z", "defs"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
}

#[test]
fn exclude_libs_hides_archive_symbols_from_exports() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "api.c",
        "extern int helper(void); int api(void) { return helper(); }",
        &["-ffreestanding", "-fpic"],
    );
    let member = t.obj(
        "helper.c",
        "int helper(void) { return 1; }",
        &["-ffreestanding", "-fpic"],
    );
    t.archive("libhelper.a", &[&member], "rcs");

    let dynsyms = |exe: &Path| readelf_stdout(&["--dyn-syms", "-W"], exe);
    let (so, out) = t.link(&["-shared"]);
    assert_success(&out);
    assert!(
        dynsyms(&so).contains("helper"),
        "baseline should export helper"
    );

    let (so, out) = t.link(&["-shared", "--exclude-libs", "libhelper.a"]);
    assert_success(&out);
    let syms = dynsyms(&so);
    assert!(
        !syms.contains("helper"),
        "--exclude-libs must hide helper:\n{syms}"
    );
    assert!(syms.contains("api"), "api must stay exported:\n{syms}");

    let (so, out) = t.link(&["-shared", "--exclude-libs", "ALL"]);
    assert_success(&out);
    assert!(!dynsyms(&so).contains("helper"));
}

/// GNU ld also matches an archive's name without `.a`; ld.lld only the
/// exact file name.
#[test]
fn exclude_libs_matches_the_stem_only_for_gnu_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let flags = &["-ffreestanding", "-fpic"];
    t.compile(
        "api.c",
        "extern int helper(void); int api(void) { return helper(); }",
        flags,
    );
    let member = t.obj("helper.c", "int helper(void) { return 1; }", flags);
    t.archive("libhelper.a", &[&member], "rcs");
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let exports_helper = |linker: &Path, exclusion: &str| {
        let so = t.path("out.so");
        let out = Command::new(linker)
            .args(["-shared", "-o"])
            .arg(&so)
            .arg(format!("--exclude-libs={exclusion}"))
            .args(&t.objects)
            .output()
            .unwrap();
        assert_success(&out);
        readelf_stdout(&["--dyn-syms", "-W"], &so).contains("helper")
    };
    assert!(!exports_helper(&bald_executable(), "libhelper"));
    for linker in [reference_lld_path(Flavor::LdLld), bald_lld] {
        assert!(exports_helper(&linker, "libhelper"), "{}", linker.display());
        assert!(
            !exports_helper(&linker, "libhelper.a"),
            "{}",
            linker.display()
        );
    }
}

#[test]
fn custom_init_symbol_sets_dt_init() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "lib.c",
        r"
int state;
void my_setup(void) { state = 42; }
int get_state(void) { return state; }
",
        &["-ffreestanding", "-fpic"],
    );
    let (so, out) = t.link(&["-shared", "-init", "my_setup"]);
    assert_success(&out);
    let dt = readelf_stdout(&["-d", "-W"], &so);
    let init_val = dt
        .lines()
        .find(|l| l.contains("(INIT)"))
        .expect("no DT_INIT");
    let nm = Command::new("nm").args(["-D"]).arg(&so).output().unwrap();
    let addr = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find(|l| l.ends_with(" T my_setup"))
        .map(|l| {
            l.split_whitespace()
                .next()
                .unwrap()
                .trim_start_matches('0')
                .to_string()
        })
        .expect("my_setup exported");
    assert!(
        init_val.contains(&format!("0x{addr}")),
        "DT_INIT {init_val} should be my_setup at 0x{addr}"
    );
}

#[test]
fn map_file_lists_sections_and_symbols() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
int marker_symbol = 3;
void _start(void) { exit(marker_symbol); }
"#,
        PLAIN,
    );
    let map = t.path("out.map");
    let exe = t.link_ok(&["-Map", map.to_str().unwrap()]);
    assert_eq!(run(&exe).status.code(), Some(3));
    let text = std::fs::read_to_string(&map).expect("map file written");
    assert!(text.contains(".text"), "map lacks sections:\n{text}");
    assert!(text.contains("marker_symbol"), "map lacks symbols:\n{text}");
    assert!(text.contains("main.o"), "map lacks input files:\n{text}");
}

#[test]
fn max_page_size_sets_segment_alignment() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.c",
        r#"
void exit(int code) { __asm__ volatile("syscall" :: "a"(60), "D"(code)); __builtin_unreachable(); }
void _start(void) { exit(9); }
"#,
        PLAIN,
    );
    let exe = t.link_ok(&["-z", "max-page-size=0x200000"]);
    assert_eq!(run(&exe).status.code(), Some(9));
    let text = readelf_stdout(&["-l", "-W"], &exe);
    let load = text
        .lines()
        .find(|l| l.trim_start().starts_with("LOAD"))
        .expect("no LOAD");
    assert!(load.contains("0x200000"), "LOAD alignment wrong: {load}");
}

#[test]
fn bstatic_bdynamic_selects_archive_vs_shared() {
    // -l finds lib<name>.a inside a -Bstatic region and lib<name>.so outside
    // it, without making the whole link static.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libdir = t.path("libdir");
    std::fs::create_dir_all(&libdir).unwrap();

    // libbd.a and libbd.so side by side.
    let bd_c = t.path("bd.c");
    std::fs::write(&bd_c, "int bd_value(void){ return 42; }\n").unwrap();
    let bd_o = t.path("bd.o");
    output_ok(
        Command::new("cc")
            .args(["-O2", "-fpic", "-c"])
            .arg(&bd_c)
            .arg("-o")
            .arg(&bd_o),
        "cc",
    );
    output_ok(
        Command::new("ar")
            .arg("rcs")
            .arg(libdir.join("libbd.a"))
            .arg(&bd_o),
        "ar",
    );
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fpic", "-o"])
            .arg(libdir.join("libbd.so"))
            .arg(&bd_o)
            .arg("-Wl,-soname,libbd.so"),
        "cc -shared",
    );

    let main_c = t.path("bdmain.c");
    std::fs::write(
        &main_c,
        "extern int bd_value(void);\nint main(void){ return bd_value() - 42; }\n",
    )
    .unwrap();

    let link = |extra: &[&str], exe: &Path, what: &str| {
        output_ok(
            with_bald("gcc", &t)
                .args(["-no-pie", "-o"])
                .arg(exe)
                .arg(&main_c)
                .arg(format!("-L{}", libdir.display()))
                .args(extra),
            what,
        );
    };
    let needs_libbd = |exe: &Path| readelf_stdout(&["-d"], exe).contains("libbd.so");

    let stat_exe = t.path("bd_static.out");
    link(&["-Wl,-Bstatic,-lbd,-Bdynamic"], &stat_exe, "-Bstatic link");
    assert_eq!(run(&stat_exe).status.code(), Some(0));
    assert!(
        !needs_libbd(&stat_exe),
        "-Bstatic -lbd should pull the archive, not DT_NEEDED libbd.so"
    );

    let dyn_exe = t.path("bd_dyn.out");
    let rpath = format!("-Wl,-rpath,{}", libdir.display());
    link(&[&rpath, "-lbd"], &dyn_exe, "dynamic link");
    assert_eq!(run(&dyn_exe).status.code(), Some(0));
    assert!(
        needs_libbd(&dyn_exe),
        "default -lbd should bind the shared library (DT_NEEDED libbd.so)"
    );
}

#[test]
fn gc_version_script_keeps_exports_and_references_but_drops_local_dead_code() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "gc-exports.c",
        r#"
__attribute__((noinline)) int live_local(void) { return 7; }
int public_api(void) { return live_local() + 35; }
int unused_local(void) { return 99; }
int version_impl(void) { return 23; }
__asm__(".symver version_impl,version_api@@V1");
"#,
        &["-O2", "-fPIC", "-ffunction-sections"],
    );
    let script = t.path("exports.map");
    std::fs::write(
        &script,
        "V1 { global: public_api; version_api; local: *; };\n",
    )
    .unwrap();
    for late in [false, true] {
        let mut args = vec![
            "-shared",
            "--gc-sections",
            "--version-script",
            script.to_str().unwrap(),
        ];
        if late {
            args.push("--defsym=export_alias=public_api");
        }
        let so = t.link_ok(&args);
        let names = String::from_utf8_lossy(&output_ok(Command::new("nm").arg(&so), "nm").stdout)
            .into_owned();
        assert!(!names.contains("unused_local"), "{names}");
        assert!(names.contains("live_local"), "{names}");
        let result = bald_test_support_base::python::command().args(["-c",
            "import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); assert lib.public_api()==42; assert lib.version_api()==23"])
            .arg(&so).output().unwrap();
        assert_success(&result);
    }
}
