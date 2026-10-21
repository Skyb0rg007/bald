#![cfg(not(windows))]

//! ELF end-to-end tests: symbols versions.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::{dynamic_list_probe, glibc_static_available};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{
    dynsym_defines, readelf_ok, run_with_library_path, with_bald, with_bald_in_dir,
};
use bald_test_support_elf::elf_debug::readelf_dynamic;
use bald_test_support_elf::elf_fixtures::START_EXIT_STATIC_VALUE;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

#[test]
fn defsym_injects_absolute_symbol() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("ds.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nextern char cfg[];\nint main(void){unsigned long v=(unsigned long)cfg;printf(\"v=0x%lx\\n\",v);return v==0x40000?66:1;}\n",
    )
    .unwrap();
    let obj = t.path("ds.o");
    output_ok(
        Command::new("cc")
            .args(["-O2", "-fno-pic", "-c", "-o"])
            .arg(&obj)
            .arg(&src),
        "cc",
    );
    let exe = t.path("ds.out");
    // A forward multi-hop chain that ends in an absolute value.
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&obj)
            .args([
                "-Wl,--defsym=cfg=middle_cfg",
                "-Wl,--defsym=middle_cfg=base_cfg",
                "-Wl,--defsym=base_cfg=0x40000",
            ]),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "v=0x40000\n");
    assert_eq!(res.status.code(), Some(66));
}

#[test]
fn defsym_aliases_one_symbol_to_another() {
    // --defsym alias=target makes `alias` reach `target`'s definition.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("da.c"),
        "int real_func(void){ return 77; }\nint real_data = 42;\n",
    )
    .unwrap();
    std::fs::write(t.path("dm.c"),
        "extern int alias_func(void);\nextern int alias_data;\nint main(void){ return alias_func() + alias_data - 119; }\n").unwrap();
    let obj = |n: &str| -> PathBuf {
        let o = t.path(n).with_extension("o");
        output_ok(
            Command::new("gcc")
                .args(["-O2", "-fno-pic", "-c"])
                .arg(t.path(n))
                .arg("-o")
                .arg(&o),
            "gcc",
        );
        o
    };
    let (ao, mo) = (obj("da.c"), obj("dm.c"));
    let exe = t.path("da.out");
    // A multi-hop alias chain, listed from its defined target outward.
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&mo)
            .arg(&ao)
            .args([
                "-Wl,--defsym,middle_data=real_data",
                "-Wl,--defsym,middle_func=real_func",
                "-Wl,--defsym,alias_func=middle_func",
                "-Wl,--defsym,alias_data=middle_data",
            ]),
        "defsym alias link",
    );
    assert_eq!(run(&exe).status.code(), Some(0)); // 77 + 42 - 119 == 0

    // Aliasing to an undefined target is a clear error.
    let bad = with_bald("gcc", &t)
        .args(["-no-pie", "-o"])
        .arg(t.path("bad.out"))
        .arg(&mo)
        .arg(&ao)
        .args([
            "-Wl,--defsym,alias_data=real_data",
            "-Wl,--defsym,alias_func=no_such_symbol",
        ])
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "aliasing to undefined target should fail"
    );
    assert!(String::from_utf8_lossy(&bad.stderr).contains("no_such_symbol"));
}

#[test]
fn allow_multiple_definition() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // As in ld, the first definition wins.
    let mut t = TestDir::new();
    t.compile(
        "am1.s",
        &format!("{START_EXIT_STATIC_VALUE}\n.data\n.globl v\nv: .long 1\n.globl exit_code\nexit_code: .long 5\n"),
        &[],
    );
    // Second strong definition of `v`: a duplicate-symbol error by default.
    t.compile("am2.s", ".data\n.globl v\nv: .long 2\n", &[]);
    let (_, out) = t.link(&[]);
    assert!(
        !out.status.success(),
        "expected duplicate-symbol error without the flag"
    );
    let exe = t.link_ok(&["--allow-multiple-definition"]);
    assert_eq!(run(&exe).status.code(), Some(5));
}

#[test]
fn repeated_large_lazy_members_keep_cycles_but_whole_archive_stays_eager() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "cycle-main.s",
        ".text\n.globl _start\n_start: call foo\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let foo = t.obj(
        "cycle-foo.s",
        ".text\n.globl foo\nfoo: call bar\n ret\n",
        &[],
    );
    let bar = t.obj("cycle-bar.s", ".text\n.globl bar\nbar: jmp baz\n", &[]);
    let baz = t.obj(
        "cycle-baz.s",
        ".text\n.globl baz\nbaz: mov $42,%eax\n ret\n",
        &[],
    );
    // A sparse, ignored ELF suffix activates the large-input route without
    // allocating hundreds of MiB. Thin archives keep that suffix sparse.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&foo)
        .unwrap()
        .set_len(256 << 20)
        .unwrap();
    let a = t.archive("cycle-a.a", &[&foo, &baz], "crsT");
    let b = t.archive("cycle-b.a", &[&bar], "crsT");
    let mut prior = None;
    for workers in [1, 8] {
        let exe = t.path(&format!("cycle-{workers}"));
        output_ok(
            Command::new(bald_executable())
                .env("BALD_CACHE", "off")
                .arg("--no-fork")
                .arg(format!("--threads={workers}"))
                .arg("-o")
                .arg(&exe)
                .args([&main, &a, &b, &a]),
            "bald",
        );
        assert_eq!(run(&exe).status.code(), Some(42));
        let bytes = std::fs::read(&exe).unwrap();
        if let Some(prior) = &prior {
            assert_eq!(prior, &bytes);
        }
        prior = Some(bytes);
    }
    let duplicate = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .arg("--no-fork")
        .arg("-o")
        .arg(t.path("duplicate"))
        .arg(&main)
        .arg("--whole-archive")
        .args([&a, &a])
        .arg("--no-whole-archive")
        .arg(&b)
        .output()
        .unwrap();
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("duplicate symbol:"));
}

#[test]
fn wrap_redirects_undefined_references() {
    // --wrap=foo sends references to foo to __wrap_foo, and __real_foo to foo.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let mut t = TestDir::new();
    t.obj("wt.c", "int real_target(int x){return x*2;}\n", &["-O2"]);
    t.obj(
        "ww.c",
        "extern int __real_real_target(int);\nint __wrap_real_target(int x){return __real_real_target(x)+1000;}\n",
        &["-O2"],
    );
    t.obj(
        "wm.c",
        "#include <stdio.h>\nextern int real_target(int);\nint main(void){int r=real_target(5);printf(\"r=%d\\n\",r);return r==1010?55:1;}\n",
        &["-O2"],
    );
    let exe = t.path("w.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(t.path("wm.o"))
            .arg(t.path("wt.o"))
            .arg(t.path("ww.o"))
            .arg("-Wl,--wrap=real_target"),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=1010\n");
    assert_eq!(res.status.code(), Some(55));
}

#[test]
fn wrap_real_reference_extracts_archive_member() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let mut t = TestDir::new();
    let real = t.obj(
        "wra-real.c",
        "int wrapped_archive_target(int x){return x*2;}\n",
        &["-O2"],
    );
    t.obj(
        "wra-wrap.c",
        "extern int __real_wrapped_archive_target(int);\nint __wrap_wrapped_archive_target(int x){return __real_wrapped_archive_target(x)+1000;}\n",
        &["-O2"],
    );
    t.obj(
        "wra-main.c",
        "#include <stdio.h>\nextern int __wrap_wrapped_archive_target(int);\nint main(void){int r=__wrap_wrapped_archive_target(5);printf(\"r=%d\\n\",r);return r==1010?56:1;}\n",
        &["-O2"],
    );
    let real_archive = t.archive("libwrap-real-only.a", &[&real], "rcs");
    let exe = t.path("wra.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(t.path("wra-main.o"))
            .arg(t.path("wra-wrap.o"))
            .arg(&real_archive)
            .arg("-Wl,--wrap=wrapped_archive_target"),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=1010\n");
    assert_eq!(res.status.code(), Some(56));
}

/// An archive member defining `foo@@V1` provides `foo` and `foo@V1` to
/// archive extraction, as GNU ld's and lld's lookups do; one an object
/// defines itself still extracts nothing.
#[test]
fn default_version_archive_definition_answers_plain_and_versioned_references() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "dv-def.c",
        "int foo_impl(void) { return 42; }\n__asm__(\".symver foo_impl, foo@@V1\");\n",
        &["-O2"],
    );
    let archive = t.archive("libdv.a", &[&member], "rcs");
    let plain = t.obj(
        "dv-plain.c",
        "extern int foo(void);\nint main(void) { return foo() == 42 ? 0 : 1; }\n",
        &["-O2"],
    );
    let versioned = t.obj(
        "dv-versioned.c",
        "extern int foo_v(void);\n__asm__(\".symver foo_v, foo@V1\");\n\
         int main(void) { return foo_v() == 42 ? 0 : 1; }\n",
        &["-O2"],
    );
    let own = t.obj("dv-own.c", "int foo(void) { return 7; }\n", &["-O2"]);
    for (name, inputs, code) in [
        ("plain", vec![&plain], 0),
        ("versioned", vec![&versioned], 0),
        ("own", vec![&plain, &own], 1),
    ] {
        let exe = t.path(name);
        output_ok(
            with_bald("gcc", &t)
                .arg("-o")
                .arg(&exe)
                .args(inputs)
                .arg(&archive),
            name,
        );
        assert_eq!(run(&exe).status.code(), Some(code), "{name}");
    }
}

#[test]
fn nondefault_dso_symbol_does_not_satisfy_unversioned_archive_reference() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let mut t = TestDir::new();
    std::fs::write(
        t.path("compat.c"),
        "int compat_impl(int x){return x*9;}\n__asm__(\".symver compat_impl,versioned_choice@COMPAT_1\");\n",
    )
    .unwrap();
    std::fs::write(
        t.path("compat.map"),
        "COMPAT_1 { global: versioned_choice; local: *; };\n",
    )
    .unwrap();
    let compat = t.path("libcompat-only.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&compat)
            .arg(t.path("compat.c"))
            .arg(format!(
                "-Wl,--version-script={}",
                t.path("compat.map").display()
            )),
        "gcc",
    );
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &compat);
    assert!(dynsyms.contains("versioned_choice@COMPAT_1"));
    assert!(!dynsyms.contains("versioned_choice@@COMPAT_1"));

    let real = t.obj(
        "choice.c",
        "int versioned_choice(int x){return x*2;}\n",
        &["-O2"],
    );
    t.obj(
        "choice-main.c",
        "#include <stdio.h>\nextern int versioned_choice(int);\nint main(void){int r=versioned_choice(5);printf(\"r=%d\\n\",r);return r==10?57:1;}\n",
        &["-O2"],
    );
    let real_archive = t.archive("libchoice.a", &[&real], "rcs");
    let exe = t.path("choice.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(t.path("choice-main.o"))
            .arg(&real_archive)
            .arg(&compat),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=10\n");
    assert_eq!(res.status.code(), Some(57));
}

#[test]
fn version_script_filters_and_versions_exports() {
    // `local:` symbols leave .dynsym, exports are versioned, and a consumer
    // records the version it bound to.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("vl.c");
    std::fs::write(
        &libsrc,
        "int public_api(int x){return x+1;}\nint internal_helper(int x){return x*2;}\n",
    )
    .unwrap();
    let libobj = t.path("vl.o");
    output_ok(
        Command::new("cc")
            .args(["-O2", "-fpic", "-c", "-o"])
            .arg(&libobj)
            .arg(&libsrc),
        "cc",
    );
    let script = t.path("v.map");
    std::fs::write(
        &script,
        "LIBV_1.0 {\n global: public_api;\n local: *;\n};\n",
    )
    .unwrap();
    let libso = t.path("vl.so");
    output_ok(
        with_bald("gcc", &t)
            .args(["-shared", "-fpic", "-o"])
            .arg(&libso)
            .arg(&libobj)
            .arg(format!("-Wl,--version-script={}", script.display()))
            .args(["-Wl,-soname,vl.so"]),
        "gcc",
    );

    let ds = readelf_stdout(&["--dyn-syms"], &libso);
    assert!(
        ds.contains("public_api@@LIBV_1.0"),
        "public_api not versioned:\n{ds}"
    );
    assert!(
        !ds.contains("internal_helper"),
        "internal_helper leaked into dynsym:\n{ds}"
    );

    // A consumer links against it, records public_api@LIBV_1.0, and runs.
    let usrc = t.path("vu.c");
    std::fs::write(
        &usrc,
        "#include <stdio.h>\nextern int public_api(int);\nint main(void){printf(\"r=%d\\n\", public_api(41));return public_api(41)==42?77:1;}\n",
    )
    .unwrap();
    let uexe = t.path("vu.out");
    output_ok(
        with_bald("gcc", &t)
            .arg("-o")
            .arg(&uexe)
            .arg(&usrc)
            .arg(&libso),
        "consumer link",
    );
    let need = readelf_stdout(&["-V"], &uexe);
    assert!(
        need.contains("LIBV_1.0"),
        "consumer did not record the version dependency"
    );
    let res = run_with_library_path(&uexe, t.dir.path());
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=42\n");
    assert_eq!(res.status.code(), Some(77));
}

#[test]
fn version_script_extern_cpp_matches_demangled_exports() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: x86-64 C++ toolchain unavailable");
        return;
    }
    let t = TestDir::new();
    let source = t.path("cpp-version.cc");
    std::fs::write(
        &source,
        "namespace ns { int visible(int x){return x+1;} int hidden(int x){return x-1;} }\n",
    )
    .unwrap();
    let object = t.path("cpp-version.o");
    output_ok(
        Command::new("c++")
            .args(["-O2", "-fpic", "-c", "-o"])
            .arg(&object)
            .arg(&source),
        "c++",
    );
    let script = t.path("cpp-version.map");
    std::fs::write(
        &script,
        "CPP_1 { global: extern \"C++\" { ns::visible*; }; local: *; };\n",
    )
    .unwrap();
    let library = t.path("libcpp-version.so");
    output_ok(
        with_bald("c++", &t)
            .args(["-shared", "-o"])
            .arg(&library)
            .arg(&object)
            .arg(format!("-Wl,--version-script={}", script.display())),
        "c++",
    );
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
    assert!(symbols.contains("_ZN2ns7visibleEi@@CPP_1"), "{symbols}");
    assert!(!symbols.contains("_ZN2ns6hiddenEi"), "{symbols}");
}

#[test]
fn whole_archive_forces_unreferenced_members() {
    // An unreferenced --whole-archive member is linked, so its constructor runs.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let mut t = TestDir::new();
    let unused = t.obj(
        "wu.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void c(void){puts(\"ctor\");}\nint unused_fn(void){return 7;}\n",
        &["-O2"],
    );
    let used = t.obj("wg.c", "int used_fn(void){return 10;}\n", &["-O2"]);
    let lib = t.archive("libwa.a", &[&unused, &used], "rcs");

    let main_src = t.path("wm.c");
    std::fs::write(
        &main_src,
        "#include <stdio.h>\nextern int used_fn(void);\nint main(void){printf(\"u=%d\\n\", used_fn());return 0;}\n",
    )
    .unwrap();
    let exe = t.path("wa.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(&main_src)
            .arg("-Wl,--whole-archive")
            .arg(&lib)
            .arg("-Wl,--no-whole-archive"),
        "gcc",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "ctor\nu=10\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn rpath_and_cross_dso_exceptions() {
    // -rpath emits a DT_RUNPATH the loader can use on its own, and an
    // exception thrown in a bald-built library unwinds into the executable.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/g++ not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("libx.cpp");
    std::fs::write(
        &libsrc,
        r#"
#include <stdexcept>
__attribute__((visibility("default"))) void do_throw(int x) {
    if (x < 0) throw std::runtime_error("neg");
}
"#,
    )
    .unwrap();
    let libso = t.path("libx.so");
    output_ok(
        with_bald("g++", &t)
            .args(["-O2", "-fpic", "-shared", "-fvisibility=hidden", "-o"])
            .arg(&libso)
            .arg(&libsrc)
            .arg("-Wl,-soname,libx.so"),
        "library link",
    );

    let appsrc = t.path("appx.cpp");
    std::fs::write(
        &appsrc,
        r#"
#include <cstdio>
#include <stdexcept>
extern void do_throw(int);
int main() {
    int caught = 0;
    try { do_throw(-1); } catch (const std::exception &e) { caught = 1; printf("caught %s\n", e.what()); }
    return caught ? 71 : 1;
}
"#,
    )
    .unwrap();
    let exe = t.path("appx.out");
    let dir = t.dir.path().to_str().unwrap();
    output_ok(
        with_bald("g++", &t)
            .args(["-O2", "-o"])
            .arg(&exe)
            .arg(&appsrc)
            .args(["-L", dir, "-lx", &format!("-Wl,-rpath,{dir}")]),
        "application link",
    );

    let rd = readelf_stdout(&["-d"], &exe);
    assert!(
        rd.contains("RUNPATH") && rd.contains(dir),
        "no DT_RUNPATH:\n{rd}"
    );

    // From an unrelated cwd with no LD_LIBRARY_PATH, only DT_RUNPATH finds it.
    let res = Command::new(&exe)
        .current_dir("/")
        .env_remove("LD_LIBRARY_PATH")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "caught neg\n");
    assert_eq!(res.status.code(), Some(71));
}

#[test]
fn merge_section_with_relocations_not_merged() {
    // GCC puts std::function thunk pointers in a relocated `.rodata.cst8`; a
    // mergeable section with relocations must not be content-merged.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/g++ not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("fn.cpp");
    std::fs::write(
        &src,
        r#"
#include <cstdio>
#include <functional>
int main() {
    std::function<int(int)> f = [](int x){ return x * x; };
    std::function<long(long)> g = [](long x){ return x + 100; };
    int a = f(7);
    long b = g(23);
    printf("f=%d g=%ld\n", a, b);
    return (a == 49 && b == 123) ? 55 : 1;
}
"#,
    )
    .unwrap();
    let exe = t.path("fn.out");
    output_ok(
        with_bald("g++", &t)
            .args(["-O2", "-no-pie", "-fno-pic", "-o"])
            .arg(&exe)
            .arg(&src),
        "g++",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "f=49 g=123\n");
    assert_eq!(res.status.code(), Some(55));
}

#[test]
fn dynamic_link_against_own_shared_library() {
    // DT_NEEDED for a -l library, with COPY and GLOB_DAT data imports.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("impl.c");
    std::fs::write(
        &libsrc,
        "int lib_data = 40;\nint lib_fn(int x) { return x + lib_data; }\n",
    )
    .unwrap();
    let so = t.path("libown.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r#"
#include <stdio.h>
extern int lib_data;                 /* non-PIC access: COPY reloc */
extern int lib_fn(int);
int main(void) {
    if (lib_fn(2) != 42) return 1;   /* PLT into libown.so */
    printf("lib_data = %d\n", lib_data);
    return lib_data;                 /* 40 via the .bss copy */
}
"#,
    )
    .unwrap();
    let exe = t.path("main.out");
    let dir = t.dir.path().to_str().unwrap();
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .args(["-L", dir, "-lown"]),
        "gcc",
    );
    let res = run_with_library_path(&exe, dir);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "lib_data = 40\n");
    assert_eq!(res.status.code(), Some(40));
}

#[test]
fn versioned_copy_relocation_keeps_provider_version() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    // A COPY definition keeps its provider's version, and the internal
    // `name@version` lookup key never becomes a second dynsym entry.
    let t = TestDir::new();
    std::fs::write(
        t.path("versioned-copy.c"),
        "long feature_data = 35;\nint verify(long x) { return x == feature_data ? 0 : 1; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("versioned-copy.map"),
        "PROBE_1 { global: feature_data; verify; local: *; };\n",
    )
    .unwrap();
    let so = t.path("libversioned-copy.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(t.path("versioned-copy.c"))
            .arg(format!(
                "-Wl,--version-script={}",
                t.path("versioned-copy.map").display()
            ))
            .arg("-Wl,-soname,libversioned-copy.so"),
        "gcc",
    );

    std::fs::write(
        t.path("versioned-copy-main.c"),
        r"
extern long feature_data;
extern int verify(long);
int main(void) {
    if (feature_data != 35) return 2;
    feature_data = 71;
    return verify(71);
}
",
    )
    .unwrap();
    let exe = t.path("versioned-copy.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-fno-pic", "-o"])
            .arg(&exe)
            .arg(t.path("versioned-copy-main.c"))
            .arg(&so)
            .arg("-Wl,-rpath,$ORIGIN"),
        "gcc",
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    let feature_rows = |dynsyms: &str| -> Vec<String> {
        dynsyms
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .nth(7)
                    .is_some_and(|name| name.split('@').next() == Some("feature_data"))
            })
            .map(str::to_owned)
            .collect()
    };
    let dynsyms = readelf_ok(&["--dyn-syms", "-W"], &exe);
    let rows = feature_rows(&dynsyms);
    assert_eq!(
        rows.len(),
        1,
        "COPY symbol emitted more than once:\n{dynsyms}"
    );
    assert_eq!(
        rows[0].split_whitespace().nth(7),
        Some("feature_data@PROBE_1"),
        "COPY symbol lost its provider version:\n{dynsyms}"
    );

    let relocs = readelf_stdout(&["-rW"], &exe);
    assert!(
        relocs.contains("R_X86_64_COPY") && relocs.contains("feature_data@PROBE_1"),
        "missing versioned COPY relocation:\n{relocs}"
    );

    let versions = readelf_ok(&["-V"], &exe);
    assert!(versions.contains("PROBE_1"), "missing verneed:\n{versions}");
    assert!(
        versions.contains("libversioned-copy.so"),
        "wrong verneed provider:\n{versions}"
    );

    // Requesting the default version explicitly swaps the two lookup keys;
    // the base name still must not become an alias.
    std::fs::write(
        t.path("versioned-copy-explicit.c"),
        r#"
extern long requested_feature_data;
__asm__(".symver requested_feature_data,feature_data@PROBE_1");
extern int verify(long);
int main(void) {
    if (requested_feature_data != 35) return 2;
    requested_feature_data = 72;
    return verify(72);
}
"#,
    )
    .unwrap();
    let explicit = t.path("versioned-copy-explicit.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-fno-pic", "-o"])
            .arg(&explicit)
            .arg(t.path("versioned-copy-explicit.c"))
            .arg(&so)
            .arg("-Wl,-rpath,$ORIGIN"),
        "gcc",
    );
    assert_eq!(run(&explicit).status.code(), Some(0));
    let explicit_dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &explicit);
    let explicit_feature_rows = feature_rows(&explicit_dynsyms);
    assert_eq!(
        explicit_feature_rows.len(),
        1,
        "explicit COPY request emitted a lookup-key alias:\n{explicit_dynsyms}"
    );
    assert_eq!(
        explicit_feature_rows[0].split_whitespace().nth(7),
        Some("feature_data@PROBE_1")
    );
}

#[test]
fn copy_assignment_at_bulk_boundary() {
    use std::fmt::Write;

    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interpreter = Path::new("/lib64/ld-linux-x86-64.so.2");
    if !interpreter.exists() {
        eprintln!("skipping: x86-64 ELF interpreter not available");
        return;
    }
    for count in [4_095, 4_096] {
        let mut t = TestDir::new();
        let mut library = String::from(".data\n");
        let mut main = String::from(".text\n.globl _start\n_start:\nmov $1,%edi\n");
        // Reference in reverse provider order and check every value.
        for i in 0..count {
            writeln!(library, ".globl data_{i}, alias_{i}\n.type data_{i},@object\n.type alias_{i},@object\n.size data_{i},4\n.size alias_{i},4\ndata_{i}:\nalias_{i}:\n.long {i}").unwrap();
            let j = count - i - 1;
            writeln!(main, "cmpl ${j}, data_{j}(%rip)\njne .Lfail").unwrap();
        }
        library.push_str(".globl got_only\n.type got_only,@object\n.size got_only,4\ngot_only:\n.long 73\n.text\n.globl probe\n.type probe,@function\nprobe:\nmov $91,%eax\nret\n");
        main.push_str("mov $2,%edi\nmov got_only@GOTPCREL(%rip),%rax\ncmpl $73,(%rax)\njne .Lfail\nmov $3,%edi\ncall probe@PLT\ncmp $91,%eax\njne .Lfail\nmov $4,%edi\nlea probe(%rip),%rax\ncall *%rax\ncmp $91,%eax\njne .Lfail\nmov $5,%edi\nlea data_0(%rip),%rax\ncmp alias_0@GOTPCREL(%rip),%rax\njne .Lfail\nxor %edi,%edi\njmp .Lexit\n.Lfail:\n.Lexit:\nmov $60,%eax\nsyscall\n");
        for source in [&mut library, &mut main] {
            source.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        }
        let libobj = t.compile("copy-lib.s", &library, &[]);
        let so = t.path("libcopy.so");
        output_ok(
            Command::new("cc")
                .args(["-shared", "-nostdlib", "-o"])
                .arg(&so)
                .arg(libobj),
            "cc",
        );
        let obj = t.compile("copy-main.s", &main, &[]);
        for flags in [
            &[][..],
            &["-s"][..],
            &["--emit-relocs"][..],
            &["--gc-sections"][..],
            &["-pie"][..],
            &["--incremental"][..],
        ] {
            let exe = t.path("copy.out");
            let links = if flags.contains(&"--incremental") {
                2
            } else {
                1
            };
            for _ in 0..links {
                let linked = Command::new(bald_executable())
                    .args(["--no-fork", "-dynamic-linker"])
                    .arg(interpreter)
                    .args(flags)
                    .arg(&obj)
                    .arg(&so)
                    .arg("-o")
                    .arg(&exe)
                    .output()
                    .unwrap();
                assert!(
                    linked.status.success(),
                    "{count} {flags:?}: {}",
                    String::from_utf8_lossy(&linked.stderr)
                );
                assert_eq!(run(&exe).status.code(), Some(0), "{count} {flags:?}");
                assert_eq!(
                    readelf_ok(&["-rW"], &exe).matches("R_X86_64_COPY").count(),
                    count,
                    "{flags:?}"
                );
            }
        }
    }
}

#[test]
fn dso_without_soname_keeps_exact_input_path() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interpreter = Path::new("/lib64/ld-linux-x86-64.so.2");
    if !interpreter.exists() {
        eprintln!("skipping: x86-64 ELF interpreter not available");
        return;
    }

    // Without DT_SONAME, DT_NEEDED is the input name verbatim, `./` and all.
    let mut t = TestDir::new();
    std::fs::write(t.path("naked.c"), "int probe(void) { return 7; }\n").unwrap();
    let so = t.path("libnaked.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-nostdlib", "-o"])
            .arg(&so)
            .arg(t.path("naked.c")),
        "gcc",
    );
    assert!(
        !readelf_ok(&["-dW"], &so).contains("(SONAME)"),
        "test DSO unexpectedly has a SONAME"
    );

    t.compile(
        "needed-path.s",
        r"
.text
.globl _start
.type _start,@function
_start:
    call probe@PLT
    cmp $7, %eax
    setne %dil
    movzbl %dil, %edi
    mov $60, %eax
    syscall
",
        &[],
    );

    let link = |output: &str, inputs: &[&str]| {
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .current_dir(t.dir.path())
                .args(["-o", output, "-e", "_start", "-dynamic-linker"])
                .arg(interpreter)
                .args(["-rpath", "$ORIGIN", "needed-path.o"])
                .args(inputs),
            "bald",
        );
        t.path(output)
    };

    let relative = link("relative-needed.out", &["./libnaked.so"]);
    let relative_dynamic = readelf_stdout(&["-dW"], &relative);
    assert!(
        relative_dynamic.contains("Shared library: [./libnaked.so]"),
        "relative input identity was not preserved:\n{relative_dynamic}"
    );
    assert_eq!(
        Command::new(&relative)
            .current_dir(t.dir.path())
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let absolute_name = so.to_str().unwrap();
    let absolute = link("absolute-needed.out", &[absolute_name]);
    let absolute_dynamic = readelf_stdout(&["-dW"], &absolute);
    assert!(
        absolute_dynamic.contains(&format!("Shared library: [{absolute_name}]")),
        "absolute input identity was not preserved:\n{absolute_dynamic}"
    );
    assert_eq!(run(&absolute).status.code(), Some(0));

    let searched = link("searched-needed.out", &["-L", ".", "-lnaked"]);
    let searched_dynamic = readelf_stdout(&["-dW"], &searched);
    assert!(
        searched_dynamic.contains("Shared library: [libnaked.so]"),
        "-l search leaked its resolved filesystem path:\n{searched_dynamic}"
    );
    assert_eq!(run(&searched).status.code(), Some(0));
}

#[test]
fn dynamic_list_and_export_dynamic_symbol_are_different_options() {
    // Only --dynamic-list* binds unlisted symbols locally, and an explicit
    // list of either kind replaces -Bsymbolic-functions' data exemption.
    // The expected codes match GNU ld.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("funclist.txt"), "{ func_sym; };\n").unwrap();
    let list = format!("--dynamic-list={}", t.path("funclist.txt").display());

    assert_eq!(
        dynamic_list_probe(&t, &["-Bsymbolic-functions"]),
        Some(13),
        "-Bsymbolic-functions binds functions locally and leaves data alone"
    );
    assert_eq!(
        dynamic_list_probe(&t, &["--export-dynamic-symbol=func_sym"]),
        Some(11),
        "--export-dynamic-symbol names an exception without requesting symbolic binding"
    );
    assert_eq!(
        dynamic_list_probe(&t, &[&list]),
        Some(31),
        "--dynamic-list binds every unlisted export locally"
    );
    assert_eq!(
        dynamic_list_probe(
            &t,
            &["-Bsymbolic-functions", "--export-dynamic-symbol=func_sym"]
        ),
        Some(31),
        "an explicit list replaces -Bsymbolic-functions' implicit data exemption"
    );
    assert_eq!(
        dynamic_list_probe(
            &t,
            &["-Bsymbolic-functions", "--export-dynamic-symbol=nosuch"]
        ),
        Some(33),
        "the exemption goes even when the explicit list matches nothing"
    );
    assert_eq!(
        dynamic_list_probe(&t, &["--dynamic-list-data"]),
        Some(13),
        "--dynamic-list-data is symbolic binding whose exception is data"
    );

    // DF_SYMBOLIC cannot carry exceptions, so a dynamic list suppresses it.
    dynamic_list_probe(&t, &["-Bsymbolic"]);
    assert!(
        readelf_dynamic(&t.path("libdl_probe.so")).contains("SYMBOLIC"),
        "-Bsymbolic alone must still set DF_SYMBOLIC"
    );
    dynamic_list_probe(&t, &["-Bsymbolic", &list]);
    assert!(
        !readelf_dynamic(&t.path("libdl_probe.so")).contains("SYMBOLIC"),
        "DF_SYMBOLIC cannot express a dynamic list's exceptions"
    );
}

#[test]
fn lto_keeps_defsym_targets_and_excluded_archive_symbols() {
    // A --defsym target must stay an LTO root, and --exclude-libs must still
    // apply to members the plugin regenerates.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("dsx.c");
    std::fs::write(
        &src,
        "int aliased(void) { return 7; }\nint main(void) { return 0; }\n",
    )
    .unwrap();
    let object = t.path("dsx.o");
    output_ok(
        Command::new("gcc")
            .args(["-O2", "-flto", "-fno-fat-lto-objects", "-c", "-o"])
            .arg(&object)
            .arg(&src),
        "gcc",
    );
    let exe = t.path("dsx.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&object)
            .arg("-Wl,--defsym=alias_for_aliased=aliased"),
        "LTO link keeping a --defsym target",
    );

    // --exclude-libs over an archive of IR.
    let libsrc = t.path("exlib.c");
    std::fs::write(&libsrc, "int archive_api(void) { return 3; }\n").unwrap();
    let libobj = t.path("exlib.o");
    output_ok(
        Command::new("gcc")
            .args(["-O2", "-flto", "-fno-fat-lto-objects", "-fpic", "-c", "-o"])
            .arg(&libobj)
            .arg(&libsrc),
        "gcc",
    );
    let archive = t.path("libexcluded.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&libobj),
        "ar",
    );
    let mainsrc = t.path("exmain.c");
    std::fs::write(
        &mainsrc,
        "extern int archive_api(void);\nint own_api(void) { return 4; }\n\
         int main(void) { return archive_api() + own_api() - 7; }\n",
    )
    .unwrap();
    let exe = t.path("exmain.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .arg(&archive)
            .args(["-Wl,--export-dynamic", "-Wl,--exclude-libs,libexcluded.a"]),
        "gcc",
    );
    let text = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(
        dynsym_defines(&text, "own_api"),
        "--export-dynamic must still export the executable's own symbols:\n{text}"
    );
    assert!(
        !dynsym_defines(&text, "archive_api"),
        "--exclude-libs must survive the plugin regenerating the member:\n{text}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn referenced_weak_undefined_symbols_stay_bindable() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // crtbegin's weak `__gmon_start__` reference needs a dynsym entry and a
    // GLOB_DAT slot so a preloaded definition can bind it at run time.
    let t = TestDir::new();
    std::fs::write(
        t.path("hook.c"),
        "#include <stdio.h>\nvoid __gmon_start__(void) { fprintf(stderr, \"HOOK\\n\"); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n",
    )
    .unwrap();
    let gcc = |args: &[&str]| {
        with_bald_in_dir(&t, "gcc", &[&["-O1"], args].concat());
    };
    gcc(&["-fPIC", "-shared", "-o", "hook.so", "hook.c"]);
    gcc(&["-o", "prog.out", "main.c"]);

    let dyn_syms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("prog.out"));
    assert!(
        dyn_syms.contains("__gmon_start__"),
        "the hook is not in .dynsym, so nothing can ever bind it:\n{dyn_syms}"
    );
    assert!(
        readelf_stdout(&["-rW"], &t.path("prog.out")).contains("__gmon_start__"),
        "no dynamic relocation fills the hook's slot"
    );

    let preloaded = Command::new(t.path("prog.out"))
        .env("LD_PRELOAD", t.path("hook.so"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&preloaded.stderr).contains("HOOK"),
        "a preloaded definition of the weak hook was not called"
    );
    assert_eq!(preloaded.status.code(), Some(0));

    // A weak function import keeps its FUNC type, as in GNU ld's output.
    std::fs::write(
        t.path("typed-weak.s"),
        ".weak typed_weak\n\
         .type typed_weak,@function\n\
         .data\n\
         .globl typed_weak_slot\n\
         typed_weak_slot:\n\
           .quad typed_weak\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    )
    .unwrap();
    gcc(&[
        "-shared",
        "-nostdlib",
        "-o",
        "typed-weak.so",
        "typed-weak.s",
    ]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &t.path("typed-weak.so"));
    let typed_weak = dynsyms
        .lines()
        .find(|line| line.ends_with(" typed_weak"))
        .expect("typed weak import missing from .dynsym");
    assert!(typed_weak.contains(" FUNC "));
    assert!(typed_weak.contains(" WEAK "));
    assert!(typed_weak.contains(" UND "));

    // A static link has no loader to ask, and must be unaffected.
    gcc(&["-static", "-o", "static.out", "main.c"]);
    assert_eq!(run(&t.path("static.out")).status.code(), Some(0));
}

#[test]
fn dynamic_tags_match_gnu_for_relacount_flags_and_debug() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // DT_RELACOUNT counts a leading run of relative relocations, DF_1_NOW
    // mirrors -z now, and DT_DEBUG belongs only in a main program.
    let t = TestDir::new();
    let mut source = String::from("#include <stdio.h>\n");
    for i in 0..64 {
        source.push_str(&format!("static int v{i} = {i};\n"));
    }
    source.push_str("int *ptrs[] = {");
    for i in 0..64 {
        source.push_str(&format!("&v{i},"));
    }
    source.push_str("};\nint main(void) { return *ptrs[0]; }\n");
    std::fs::write(t.path("main.c"), source).unwrap();
    std::fs::write(
        t.path("lib.c"),
        "int lib_data = 7;\nint lib_fn(int x) { return x + lib_data; }\n",
    )
    .unwrap();

    let gcc = |args: &[&str]| {
        with_bald_in_dir(&t, "gcc", &[&["-O1"], args].concat());
    };
    gcc(&["-fPIC", "-shared", "-o", "libx.so", "lib.c"]);
    gcc(&["-o", "prog.out", "main.c", "-Wl,-z,now"]);

    let dynamic = |file: &str| readelf_stdout(&["-dW"], &t.path(file));
    let prog = dynamic("prog.out");
    let relacount: usize = prog
        .lines()
        .find(|l| l.contains("RELACOUNT"))
        .and_then(|l| l.split_whitespace().last()?.parse().ok())
        .expect("no DT_RELACOUNT");
    assert!(
        relacount >= 64,
        "only {relacount} relative relocations counted"
    );
    assert!(
        prog.contains("NOW"),
        "DF_1_NOW missing from DT_FLAGS_1:\n{prog}"
    );

    // The loader runs that many entries without checking their type.
    let relocs = readelf_stdout(&["-rW"], &t.path("prog.out"));
    let leading: Vec<&str> = relocs
        .lines()
        .skip_while(|l| !l.contains(".rela.dyn"))
        .skip(2)
        .take(relacount)
        .collect();
    assert!(
        leading.iter().all(|l| l.contains("R_X86_64_RELATIVE")),
        "a non-relative entry is inside the counted prefix"
    );

    let library = dynamic("libx.so");
    assert!(
        !library.contains("(DEBUG)"),
        "a shared library was given the main program's r_debug slot:\n{library}"
    );
    assert_eq!(run(&t.path("prog.out")).status.code(), Some(0));
}

#[test]
fn relocatable_debug_info_follows_the_surviving_comdat_copy() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // In a -r link, debug references to a discarded COMDAT copy follow the
    // surviving copy instead of being neutralized.
    let t = TestDir::new();
    std::fs::write(
        t.path("inl.hpp"),
        "#pragma once\ninline int inline_helper(int x) { int y = x * 3; return y + 1; }\n",
    )
    .unwrap();
    for (name, func) in [("d1.cc", "one"), ("d2.cc", "two")] {
        std::fs::write(
            t.path(name),
            format!("#include \"inl.hpp\"\nint {func}(int x) {{ return inline_helper(x); }}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        t.path("main.cc"),
        "int one(int); int two(int);\nint main() { return one(1) + two(2) > 0 ? 0 : 1; }\n",
    )
    .unwrap();
    let gxx = |args: &[&str]| {
        with_bald_in_dir(&t, "g++", &[&["-O2", "-g"], args].concat());
    };
    gxx(&["-c", "-o", "d1.o", "d1.cc"]);
    gxx(&["-c", "-o", "d2.o", "d2.cc"]);
    gxx(&["-r", "-nostdlib", "-o", "stage.o", "d1.o", "d2.o"]);

    // Only the debug tables: .eh_frame still neutralizes its duplicate FDE.
    let relocs = readelf_stdout(&["-rW"], &t.path("stage.o"));
    let mut in_debug_table = false;
    for line in relocs.lines() {
        if line.starts_with("Relocation section") {
            in_debug_table = line.contains(".rela.debug_");
        } else if in_debug_table {
            assert!(
                !line.contains("R_X86_64_NONE"),
                "a debug relocation was neutralized instead of following the \
                 surviving copy:\n{line}"
            );
        }
    }

    gxx(&["-no-pie", "-o", "staged.out", "main.cc", "stage.o"]);
    let dump = readelf_stdout(&["--debug-dump=addr"], &t.path("staged.out"));
    let zeros = dump
        .lines()
        .filter(|l| l.trim_end().ends_with("0000000000000000"))
        .count();
    assert_eq!(zeros, 0, "the address table kept null entries:\n{dump}");
    assert_eq!(run(&t.path("staged.out")).status.code(), Some(0));
}

#[test]
fn copy_aliases_stay_with_their_provider_across_many_imports() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: x86-64 Linux with glibc/gcc required");
        return;
    }
    let t = TestDir::new();
    let mut libraries = Vec::new();
    let mut declarations = String::new();
    let mut writes = String::new();
    let mut original_addresses = Vec::new();
    for (prefix, base) in [("a", 100), ("b", 200)] {
        let mut source = String::new();
        let mut checks = String::new();
        for i in 0..32 {
            source.push_str(&format!(
                "int {prefix}{i} = {};\nextern int {prefix}_alias{i} __attribute__((alias(\"{prefix}{i}\")));\n",
                i + 1,
            ));
            declarations.push_str(&format!("extern int {prefix}{i};\n"));
            writes.push_str(&format!("{prefix}{i} = {};\n", base + i));
            checks.push_str(&format!(
                "if ({prefix}{i} != {} || {prefix}_alias{i} != {}) return 1;\n",
                base + i,
                base + i,
            ));
        }
        source.push_str(&format!(
            "int verify_{prefix}(void) {{ {checks} return 0; }}\n"
        ));
        declarations.push_str(&format!("extern int verify_{prefix}(void);\n"));
        let input = t.path(&format!("{prefix}.c"));
        std::fs::write(&input, source).unwrap();
        let so = t.path(&format!("lib{prefix}.so"));
        output_ok(
            Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&input)
                .arg(format!("-Wl,-soname,lib{prefix}.so")),
            "gcc",
        );
        let address = readelf_ok(&["--dyn-syms", "-W"], &so)
            .lines()
            .find_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.get(7) == Some(&format!("{prefix}0").as_str()))
                    .then(|| fields[1].to_owned())
            })
            .unwrap();
        original_addresses.push(address);
        libraries.push(so);
    }
    // An address alone must not join unrelated aliases from different DSOs.
    assert_eq!(original_addresses[0], original_addresses[1]);
    let main = t.path("copy-main.c");
    std::fs::write(
        &main,
        format!("{declarations}\nint main(void) {{ {writes} return verify_a() || verify_b(); }}\n"),
    )
    .unwrap();
    let exe = t.path("copy-main");
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-fno-pic", "-o"])
            .arg(&exe)
            .arg(&main)
            .args(&libraries)
            .args(["-Wl,-rpath,$ORIGIN", "-Wl,--hash-style=both"]),
        "gcc",
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

fn check_defsym_order(options: &[&str], expected: i32, partial: bool) {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("ordered.s", ".text\n.globl _start\n_start: mov $result,%edi\n mov $60,%eax\n syscall\n.globl target\n.set target,3\n", &[]);
    for linker in ["ld".as_ref(), bald_executable().as_os_str()] {
        let output = t.path("ordered.out");
        let input = if partial {
            let input = t.path("ordered-partial.o");
            output_ok(
                Command::new(linker)
                    .args(["-r", "-o"])
                    .arg(&input)
                    .args(options)
                    .arg(&object),
                "ordered partial link",
            );
            input
        } else {
            object.clone()
        };
        let mut command = Command::new(linker);
        command.arg("-o").arg(&output).arg(input);
        if !partial {
            command.args(options);
        }
        output_ok(&mut command, "ordered final link");
        assert_eq!(run(&output).status.code(), Some(expected));
    }
}

#[test]
fn defsym_alias_followed_by_constant_uses_the_later_value() {
    for partial in [false, true] {
        check_defsym_order(&["--defsym=result=target", "--defsym=result=2"], 2, partial);
    }
}

#[test]
fn defsym_expression_followed_by_constant_uses_the_later_value() {
    check_defsym_order(&["--defsym=result=target+1", "--defsym=result=2"], 2, false);
}

#[test]
fn defsym_alias_and_expression_overrides_follow_argument_order() {
    check_defsym_order(
        &["--defsym=result=target", "--defsym=result=target+1"],
        4,
        false,
    );
    check_defsym_order(
        &["--defsym=result=target+1", "--defsym=result=target"],
        3,
        false,
    );
    check_defsym_order(
        &["--defsym=result=target+1", "--defsym=result=(2+3)"],
        5,
        false,
    );
}

#[test]
fn defsym_alias_captures_the_value_at_its_assignment() {
    for partial in [false, true] {
        check_defsym_order(
            &[
                "--defsym=value=1",
                "--defsym=result=value",
                "--defsym=value=2",
            ],
            1,
            partial,
        );
    }
}

#[test]
fn defsym_expression_captures_the_value_at_its_assignment() {
    check_defsym_order(
        &[
            "--defsym=value=1",
            "--defsym=result=value+1",
            "--defsym=value=2",
        ],
        2,
        false,
    );
}

#[test]
fn defsym_self_updates_settle_from_the_earlier_assignment() {
    check_defsym_order(&["--defsym=result=1", "--defsym=result=result+1"], 2, false);
    check_defsym_order(
        &["--defsym=result=target", "--defsym=result=result+1"],
        4,
        false,
    );
}

#[test]
fn octal_defsym_values_reach_the_running_program() {
    for partial in [false, true] {
        check_defsym_order(&["--defsym=result=020"], 16, partial);
        check_defsym_order(&["--defsym=result=+020"], 16, partial);
    }
}

#[test]
fn overwritten_undefined_defsym_targets_are_still_errors() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("undefined.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let (_, output) = t.link(&["--defsym=result=missing", "--defsym=result=2"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing"));
}

/// An object after an archive does not keep the archive's member out for a
/// reference read before the archive: as in GNU ld and lld, the member is
/// extracted, its strong definition beats the later weak one, the first of
/// two weak ones (or COMDAT copies) wins, and two strong ones collide. Only
/// references read after the object bind to it alone.
#[test]
fn later_object_definition_does_not_shadow_an_earlier_archive_reference() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    const MAIN: &str =
        ".text\n.globl _start\n_start:\n call f\n mov %eax, %edi\n mov $60, %eax\n syscall\n";
    const LATE_MAIN: &str =
        ".text\n.globl _start\n_start:\n call g\n mov %eax, %edi\n mov $60, %eax\n syscall\n";
    const CALL_F: &str = ".text\n.globl g\ng:\n jmp f\n";
    let define =
        |bind: &str, value: u8| format!(".text\n{bind} f\nf:\n mov ${value}, %eax\n ret\n");
    let comdat = |value: u8| {
        format!(
            ".section .text.f,\"axG\",@progbits,G,comdat\n.globl f\nf:\n mov ${value}, %eax\n ret\n"
        )
    };
    let link = |main: &str, member: &str, later: &str, after: Option<&str>| {
        let mut t = TestDir::new();
        t.compile("main.s", main, &[]);
        let member = t.obj("member.s", member, &[]);
        t.archive("libm.a", &[&member], "rcs");
        t.compile("later.s", later, &[]);
        if let Some(after) = after {
            t.compile("after.s", after, &[]);
        }
        let (exe, out) = t.link(&["-static"]);
        (t, exe, out)
    };
    let exit_code = |main: &str, member: &str, later: &str, after: Option<&str>| {
        let (_t, exe, out) = link(main, member, later, after);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        run(&exe).status.code()
    };
    // Strong member, later weak object.
    assert_eq!(
        exit_code(MAIN, &define(".globl", 1), &define(".weak", 2), None),
        Some(1)
    );
    // Two weak definitions: the member, read first, wins.
    assert_eq!(
        exit_code(MAIN, &define(".weak", 1), &define(".weak", 2), None),
        Some(1)
    );
    // COMDAT copies: the member's group is first.
    assert_eq!(exit_code(MAIN, &comdat(1), &comdat(2), None), Some(1));
    // A reference read only after the later object binds to it.
    assert_eq!(
        exit_code(
            LATE_MAIN,
            &define(".globl", 1),
            &define(".weak", 2),
            Some(CALL_F)
        ),
        Some(2)
    );
    // Two strong definitions are a duplicate.
    let (_t, _, out) = link(MAIN, &define(".globl", 1), &define(".globl", 2), None);
    assert!(!out.status.success(), "linked a duplicate f");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate symbol: f"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `foo@@V` is a definition of `foo` as well, so it meets a plain `foo`
/// with the usual precedence, as in GNU ld and lld: the strong one wins
/// either way, the first of two weak ones wins, two strong ones are a
/// duplicate, and a shared library exports the winner once.
#[test]
fn default_version_competes_with_a_plain_definition_by_binding() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    const MAIN: &str =
        ".text\n.globl _start\n_start:\n call callfoo\n mov %eax, %edi\n mov $60, %eax\n syscall\n";
    let plain = |bind: &str| {
        format!(
            ".text\n{bind} foo\nfoo:\n mov $1, %eax\n ret\n.globl callfoo\ncallfoo:\n jmp foo\n"
        )
    };
    let versioned = |bind: &str| {
        format!(".text\n{bind} foo_v2\nfoo_v2:\n mov $2, %eax\n ret\n.symver foo_v2,foo@@V2\n")
    };
    let link = |plain: &str, versioned: &str, versioned_first: bool, args: &[&str]| {
        let mut t = TestDir::new();
        let script = t.path("v.map");
        std::fs::write(&script, "V2 { global: foo; callfoo; local: *; };\n").unwrap();
        t.compile("main.s", MAIN, &[]);
        if versioned_first {
            t.compile("b.s", versioned, &[]);
            t.compile("a.s", plain, &[]);
        } else {
            t.compile("a.s", plain, &[]);
            t.compile("b.s", versioned, &[]);
        }
        let script = format!("--version-script={}", script.display());
        let mut all = vec![script.as_str()];
        all.extend_from_slice(args);
        let (exe, out) = t.link(&all);
        (t, exe, out)
    };
    let exit_code = |plain: &str, versioned: &str, versioned_first: bool| {
        let (_t, exe, out) = link(plain, versioned, versioned_first, &["-static"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        run(&exe).status.code()
    };
    assert_eq!(
        exit_code(&plain(".weak"), &versioned(".globl"), false),
        Some(2)
    );
    assert_eq!(
        exit_code(&plain(".globl"), &versioned(".weak"), false),
        Some(1)
    );
    assert_eq!(
        exit_code(&plain(".weak"), &versioned(".weak"), false),
        Some(1)
    );
    assert_eq!(
        exit_code(&plain(".weak"), &versioned(".weak"), true),
        Some(2)
    );
    let (_t, _, out) = link(&plain(".globl"), &versioned(".globl"), false, &["-static"]);
    assert!(!out.status.success(), "linked a duplicate foo");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate symbol: foo@@V2"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_t, library, out) = link(&plain(".weak"), &versioned(".globl"), false, &["-shared"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
    let foos: Vec<&str> = dynsyms
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .last()
                .is_some_and(|name| name.starts_with("foo"))
        })
        .collect();
    assert_eq!(foos.len(), 1, "{dynsyms}");
    assert!(
        foos[0].ends_with("foo@@V2") && foos[0].contains(" GLOBAL "),
        "{dynsyms}"
    );
}

/// An executable's `foo@@V` satisfies a shared library's plain `foo` even
/// when no object of the link names plain `foo`, as in GNU ld and lld: the
/// executable exports it and the library binds to it at load time.
#[test]
fn default_version_satisfies_a_shared_library_reference() {
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        || Path::new(interpreter).exists(),
        "skipping: x86-64 ELF interpreter not available",
    ) {
        return;
    }
    let mut lib = TestDir::new();
    lib.compile(
        "u.s",
        ".text\n.globl bar\n.type bar,@function\nbar:\n jmp foo@PLT\n",
        &[],
    );
    let library = lib.link_ok(&["-shared"]);
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call bar@PLT\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    t.compile(
        "v.s",
        ".text\n.globl foo_v2\nfoo_v2:\n mov $2, %eax\n ret\n.symver foo_v2,foo@@V2\n",
        &[],
    );
    let library = library.display().to_string();
    let exe = t.link_ok(&["-dynamic-linker", interpreter, &library]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(
        dynsyms
            .lines()
            .any(|line| line.ends_with(" foo") || line.ends_with(" foo@@V2")),
        "{dynsyms}"
    );
    assert_eq!(run(&exe).status.code(), Some(2));
}

/// An object read after an archive extracts nothing for a name a member
/// extracted earlier already defines: GNU ld has passed the archive, and in
/// lld the definition is there before the object. Its reference does not
/// pull the name's first provider in beside it, and its common symbol does
/// not pull in a member defining the name.
#[test]
fn object_after_an_archive_extracts_nothing_for_names_already_defined() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    const EXIT: &str = " mov %eax, %edi\n mov $60, %eax\n syscall\n";
    let link = |main: &str, members: &[&str], late: &str, late_first: bool| {
        let mut t = TestDir::new();
        t.compile(
            "main.s",
            &format!(".text\n.globl _start\n_start:\n{main}{EXIT}"),
            &[],
        );
        let members: Vec<PathBuf> = members
            .iter()
            .enumerate()
            .map(|(index, source)| t.obj(&format!("m{index}.s"), source, &[]))
            .collect();
        let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
        if late_first {
            t.compile("late.s", late, &[]);
            t.archive("lib.a", &members, "rcs");
        } else {
            t.archive("lib.a", &members, "rcs");
            t.compile("late.s", late, &[]);
        }
        let (exe, out) = t.link(&["-static"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        run(&exe).status.code()
    };
    // main pulls in the second member for `a`, which defines q too; late's
    // q binds to it rather than also extracting the first member.
    let q = |value: u8| format!(".text\n.globl q\nq:\n mov ${value}, %eax\n ret\n");
    let second = format!("{}.globl a\na:\n xor %eax, %eax\n ret\n", q(2));
    let late_q = ".text\n.globl g\ng:\n jmp q\n";
    assert_eq!(
        link(" call a\n call g\n", &[&q(1), &second], late_q, false),
        Some(2)
    );
    // late's common c follows the archive: the member defining c stays out.
    let data_c = ".data\n.globl c\nc:\n .long 5\n";
    let late_c = ".text\n.comm c,4,4\n.globl get\nget:\n mov c(%rip), %eax\n ret\n";
    assert_eq!(link(" call get\n", &[data_c], late_c, false), Some(0));
    // Before the archive, GNU ld still takes the member's real definition.
    assert_eq!(link(" call get\n", &[data_c], late_c, true), Some(5));
}

/// GNU ld scans an archive to completion before it reads the next input, so
/// a member chain an earlier object starts defines a name before a later
/// object's reference to it is looked at; lld extracts depth-first and
/// agrees. The later reference must not pull in the name's first provider
/// beside the member at the chain's end, whether that defines the name
/// strongly or weakly, and each late reference settles before the next.
#[test]
fn late_reference_waits_for_earlier_member_chains() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    const EXIT: &str = " mov %eax, %edi\n mov $60, %eax\n syscall\n";
    // Each archive is a list of members; `late` follows them all.
    let link = |main: &str, archives: &[&[&str]], late: &str| {
        let mut t = TestDir::new();
        t.compile(
            "main.s",
            &format!(".text\n.globl _start\n_start:\n{main}{EXIT}"),
            &[],
        );
        for (archive, members) in archives.iter().enumerate() {
            let members: Vec<PathBuf> = members
                .iter()
                .enumerate()
                .map(|(index, source)| t.obj(&format!("a{archive}m{index}.s"), source, &[]))
                .collect();
            let members: Vec<&Path> = members.iter().map(PathBuf::as_path).collect();
            t.archive(&format!("lib{archive}.a"), &members, "rcs");
        }
        t.compile("late.s", late, &[]);
        let (exe, out) = t.link(&["-static"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        run(&exe).status.code()
    };
    let define = |name: &str, value: u8, weak: bool| {
        let binding = if weak { ".weak" } else { ".globl" };
        format!(".text\n{binding} {name}\n{name}:\n mov ${value}, %eax\n ret\n")
    };
    let first = define("q", 1, false);
    let chain = ".text\n.globl a\na:\n jmp b\n";
    let late_q = ".text\n.globl g\ng:\n jmp q\n";
    // main -> a -> b, whose member defines q after q's first provider.
    for weak in [false, true] {
        let end = format!("{}.globl b\nb:\n ret\n", define("q", 2, weak));
        assert_eq!(
            link(" call a\n call g\n", &[&[&first, chain, &end]], late_q),
            Some(2)
        );
        assert_eq!(
            link(" call a\n call g\n", &[&[&first, chain], &[&end]], late_q),
            Some(2)
        );
    }
    // late reads x, then y: x's member calls w, whose member defines y, so
    // y's first provider (the first archive) stays out.
    let x = ".text\n.globl x\nx:\n jmp w\n";
    let w = format!("{}.globl w\nw:\n ret\n", define("y", 2, false));
    let late_xy = ".text\n.globl g\ng:\n call x\n jmp y\n";
    assert_eq!(
        link(
            " call g\n",
            &[&[&define("y", 1, false)], &[&w], &[x]],
            late_xy
        ),
        Some(2)
    );
}

/// Link `main` (which calls `bar` and exits with its value) and `items` in
/// order, statically: `(name, source)` is an archive of one member when the
/// name ends in `.a`, an object when it ends in `.o`, and `(`/`)` open and
/// close a group. Returns the exit code and bald's stderr.
fn link_backref_case(items: &[(&str, &str)], extra: &[&str]) -> (Option<i32>, String) {
    const MAIN: &str =
        ".text\n.globl _start\n_start:\n call bar\n mov %eax, %edi\n mov $60, %eax\n syscall\n";
    let mut t = TestDir::new();
    t.compile("main.s", MAIN, &[]);
    for (index, &(name, source)) in items.iter().enumerate() {
        match name {
            "(" => t.objects.push(PathBuf::from("--start-group")),
            ")" => t.objects.push(PathBuf::from("--end-group")),
            _ if name.ends_with(".o") => {
                t.compile(&name.replace(".o", ".s"), source, &[]);
            }
            _ => {
                let member = t.obj(&format!("m{index}.s"), source, &[]);
                t.archive(name, &[&member], "rcs");
            }
        }
    }
    let mut args = vec!["-static"];
    args.extend_from_slice(extra);
    let (exe, out) = t.link(&args);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    (run(&exe).status.code(), stderr)
}

fn define_foo(binding: &str, value: u8) -> String {
    format!(".text\n{binding} foo\nfoo:\n mov ${value}, %eax\n ret\n")
}

const BAR_CALLS_FOO: &str = ".text\n.globl bar\nbar:\n jmp foo\n";

/// A reference to a name several archives provide extracts the provider
/// GNU ld would: the first its scan reaches from the reference, so a later
/// archive's rather than an earlier one's GNU ld has passed for good, where
/// lld takes the first on the command line. Inside a group the scan goes
/// on to the group's end and back round to its start before anything
/// after it. Weak or strong makes no difference to which member that is.
#[test]
fn archive_reference_extracts_the_provider_gnu_ld_reaches_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let (one, three, five) = (
        define_foo(".globl", 1),
        define_foo(".globl", 3),
        define_foo(".globl", 5),
    );
    let weak = define_foo(".weak", 4);
    let exit_code = |items: &[(&str, &str)]| link_backref_case(items, &[]).0;
    let bar = ("lib2.a", BAR_CALLS_FOO);
    assert_eq!(
        exit_code(&[("lib1.a", &one), bar, ("lib3.a", &three)]),
        Some(3)
    );
    // An earlier and two later providers: the nearest later one.
    assert_eq!(
        exit_code(&[("lib1.a", &one), bar, ("lib3.a", &three), ("lib5.a", &five)]),
        Some(3)
    );
    assert_eq!(
        exit_code(&[("lib1.a", &one), ("lib0.a", &five), bar, ("lib3.a", &three)]),
        Some(3)
    );
    // A later weak provider over an earlier strong one, and the reverse.
    assert_eq!(
        exit_code(&[("lib1.a", &one), bar, ("libw.a", &weak)]),
        Some(4)
    );
    assert_eq!(
        exit_code(&[("libw.a", &weak), bar, ("lib1.a", &one)]),
        Some(1)
    );
    // An object read after the earlier archive.
    assert_eq!(
        exit_code(&[("lib1.a", &one), ("b.o", BAR_CALLS_FOO), ("lib3.a", &three)]),
        Some(3)
    );
    // Groups.
    let (open, close) = (("(", ""), (")", ""));
    assert_eq!(
        exit_code(&[open, ("lib1.a", &one), bar, ("lib3.a", &three), close]),
        Some(3)
    );
    assert_eq!(
        exit_code(&[("lib1.a", &one), open, bar, ("lib3.a", &three), close]),
        Some(3)
    );
    assert_eq!(
        exit_code(&[open, ("lib1.a", &one), bar, close, ("lib3.a", &three)]),
        Some(1)
    );
    assert_eq!(
        exit_code(&[
            open,
            ("lib1.a", &one),
            bar,
            ("lib5.a", &five),
            close,
            ("lib3.a", &three)
        ]),
        Some(5)
    );
    assert_eq!(
        exit_code(&[
            open,
            ("lib1.a", &one),
            ("lib5.a", &five),
            bar,
            close,
            ("lib3.a", &three)
        ]),
        Some(1)
    );
    assert_eq!(
        exit_code(&[
            open,
            ("lib1.a", &one),
            ("b.o", BAR_CALLS_FOO),
            close,
            ("lib3.a", &three)
        ]),
        Some(1)
    );
}

/// With no provider GNU ld's scan reaches, a reference still extracts the
/// first one, as lld does, where GNU ld fails. A later object's definition,
/// strong or weak, is what GNU ld binds such a reference to, and so does
/// bald, extracting nothing (lld reports a duplicate or takes the member).
#[test]
fn reference_no_later_archive_provides_falls_back_to_the_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let one = define_foo(".globl", 1);
    let bar = ("lib2.a", BAR_CALLS_FOO);
    assert_eq!(link_backref_case(&[("lib1.a", &one), bar], &[]).0, Some(1));
    let weak = define_foo(".weak", 4);
    assert_eq!(link_backref_case(&[("libw.a", &weak), bar], &[]).0, Some(4));
    for binding in [".globl", ".weak"] {
        let later = define_foo(binding, 5);
        let items = [("lib1.a", one.as_str()), bar, ("f.o", &later)];
        assert_eq!(link_backref_case(&items, &[]).0, Some(5));
    }
}

/// A common symbol read after one archive providing its name and before
/// another is upgraded by the later archive's member, as GNU ld's scan of
/// that archive does; a reference read before the first archive still
/// extracts its member, whose definition the common then joins.
#[test]
fn common_read_between_two_providers_takes_the_later_definition() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let define_x = |value: u8| format!(".data\n.globl x\nx:\n .long {value}\n");
    let (one, two) = (define_x(1), define_x(2));
    let common = (
        "c.o",
        ".text\n.globl bar\nbar:\n mov x(%rip), %eax\n ret\n.comm x,4,4\n",
    );
    let exit_code = |items: &[(&str, &str)]| link_backref_case(items, &[]).0;
    assert_eq!(
        exit_code(&[("lib1.a", &one), common, ("lib2.a", &two)]),
        Some(2)
    );
    assert_eq!(
        exit_code(&[
            ("r.o", ".data\n.quad x\n"),
            ("lib1.a", &one),
            common,
            ("lib2.a", &two)
        ]),
        Some(1)
    );
    // No later archive provides it: the common stays.
    assert_eq!(exit_code(&[("lib1.a", &one), common]), Some(0));
}

/// Two archives in a group each have a member defining `foo` and a member
/// calling it, and both callers are extracted, as with libgcc.a's and
/// libc.a's `__clz_tab` in a static glibc link. Each caller's own archive
/// provides `foo`, but once one provider is extracted the name is defined:
/// GNU ld extracts no other, and neither does bald, serially or with the
/// references drained speculatively.
#[test]
fn references_in_a_group_extract_one_provider_of_a_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Exit with bar() + 10 * baz().
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call bar\n mov %eax, %ebx\n call baz\n \
         imul $10, %eax\n add %ebx, %eax\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    // Each caller also calls `count` functions of another archive's
    // member: enough references in one wave for the speculative drain.
    let callers = |name: &str, count: usize| {
        let mut source = format!(".text\n.globl {name}\n{name}:\n jmp foo\n");
        for index in 0..count {
            source.push_str(&format!(" call {name}_{index}\n"));
        }
        source
    };
    let objects = t.objects.clone();
    for count in [0, 300] {
        t.objects.clone_from(&objects);
        t.objects.push(PathBuf::from("--start-group"));
        for (archive, caller, value) in [("liba.a", "bar", 1), ("libb.a", "baz", 2)] {
            let calls = t.obj(&format!("{caller}.s"), &callers(caller, count), &[]);
            let defines = t.obj(
                &format!("{caller}-foo.s"),
                &define_foo(".globl", value),
                &[],
            );
            t.archive(archive, &[&calls, &defines], "rcs");
        }
        t.objects.push(PathBuf::from("--end-group"));
        let mut callees = String::from(".text\n");
        for index in 0..count {
            for caller in ["bar", "baz"] {
                callees.push_str(&format!(".globl {caller}_{index}\n{caller}_{index}:\n"));
            }
        }
        callees.push_str(" ret\n");
        let callees = t.obj("callees.s", &callees, &[]);
        t.archive("libg.a", &[&callees], "rcs");
        let (gnu, exe) = static_reference_pair(&t);
        // liba.a's member, extracted first, defines foo for both.
        assert_eq!(run(&gnu).status.code(), Some(11));
        assert_eq!(run(&exe).status.code(), Some(11), "{count} references");
    }
}

/// Link `main` (an `_start` that exits with `%eax`) and the archives, each
/// a list of members, in a group when `group` is set, with GNU ld and with
/// bald. `main` also calls `count` functions of a later archive: enough
/// references in one wave for the speculative drain. Returns both exit
/// codes; a link that fails gives `None`.
fn gnu_and_bald_exit_codes(
    main: &str,
    archives: &[(&str, &[&str])],
    group: bool,
    count: usize,
) -> (Option<i32>, Option<i32>) {
    let mut line = Vec::new();
    if group {
        line.push(("(", &[][..]));
    }
    line.extend_from_slice(archives);
    if group {
        line.push((")", &[][..]));
    }
    gnu_and_bald_line_exit_codes(main, &line, count)
}

/// `gnu_and_bald_exit_codes` for a link line of `items` in order: an
/// archive of the members where the name ends in `.a`, an object of its
/// one source where it ends in `.o`, and `(`/`)` open and close a group.
fn gnu_and_bald_line_exit_codes(
    main: &str,
    items: &[(&str, &[&str])],
    count: usize,
) -> (Option<i32>, Option<i32>) {
    let mut t = TestDir::new();
    let mut start = String::from(".text\n.globl _start\n_start:\n");
    for index in 0..count {
        start.push_str(&format!(" call pad_{index}\n"));
    }
    start.push_str(main);
    start.push_str(" mov %eax, %edi\n mov $60, %eax\n syscall\n");
    t.compile("main.s", &start, &[]);
    for &(name, members) in items {
        match name {
            "(" => t.objects.push(PathBuf::from("--start-group")),
            ")" => t.objects.push(PathBuf::from("--end-group")),
            _ if name.ends_with(".o") => {
                t.compile(&name.replace(".o", ".s"), members[0], &[]);
            }
            _ => {
                let objects: Vec<PathBuf> = (members.iter().enumerate())
                    .map(|(index, source)| t.obj(&format!("{name}-{index}.s"), source, &[]))
                    .collect();
                let objects: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
                t.archive(name, &objects, "rcs");
            }
        }
    }
    let mut pad = String::from(".text\n");
    for index in 0..count {
        pad.push_str(&format!(".globl pad_{index}\npad_{index}:\n"));
    }
    pad.push_str(" ret\n");
    let pad = t.obj("pad.s", &pad, &[]);
    t.archive("libpad.a", &[&pad], "rcs");
    let gnu = t.path("gnu.out");
    let linked = Command::new("ld")
        .args(["-static", "-o"])
        .arg(&gnu)
        .args(&t.objects)
        .status()
        .is_ok_and(|status| status.success());
    let gnu = linked.then(|| run(&gnu).status.code()).flatten();
    let (exe, out) = t.link(&["-static"]);
    let bald = out
        .status
        .success()
        .then(|| run(&exe).status.code())
        .flatten();
    (gnu, bald)
}

/// Two archives each provide `T`, and a member of each reads it: the
/// first archive's member, which `main` pulls in, makes `T` undefined while
/// GNU ld scans that archive, so its own `T` is extracted, whichever
/// member bald extracts first. With the archives swapped, the other `T`.
#[test]
fn group_provider_is_the_one_gnu_ld_scan_extracts_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Exit with 10 * c_fn() + g_fn().
    let main = " call c_fn\n imul $10, %eax\n mov %eax, %ebx\n call g_fn\n add %ebx, %eax\n";
    let g_fn = ".text\n.globl g_fn\ng_fn:\n call c_helper\n mov T(%rip), %eax\n ret\n";
    let c_fn = ".text\n.globl c_fn\nc_fn:\n mov T(%rip), %eax\n ret\n";
    let c_helper = ".text\n.globl c_helper\nc_helper:\n ret\n";
    let t = |value: u8| format!(".data\n.globl T\nT:\n .long {value}\n");
    let (g_t, c_t) = (t(1), t(2));
    let libg: (&str, &[&str]) = ("libg.a", &[g_fn, &g_t]);
    let libc: (&str, &[&str]) = ("libc2.a", &[c_fn, c_helper, &c_t]);
    for count in [0, 300] {
        let codes = gnu_and_bald_exit_codes(main, &[libg, libc], true, count);
        assert_eq!(codes, (Some(11), Some(11)), "{count} references");
        let codes = gnu_and_bald_exit_codes(main, &[libc, libg], true, count);
        assert_eq!(codes, (Some(22), Some(22)), "{count} references, swapped");
    }
}

/// The shape of a static glibc link's `--start-group -lgcc -lgcc_eh -lc`:
/// libc's printf pulls in libgcc's `udiv`, which reads libgcc's `tab`, and
/// libc's `fp`, which reads libc's own. GNU ld's first pass over the group
/// extracts libc's members and libc's `tab`; libgcc's `udiv` comes only on
/// the second pass, and finds `tab` defined. libgcc's `tab` would pull in
/// a libgcc_eh member that collides with `main`'s `dup`: neither it nor
/// what it alone pulls in may stay. Where `main` calls `udiv` itself, the
/// first pass extracts it, and libgcc's `tab`, from libgcc.
#[test]
fn glibc_shaped_group_takes_the_provider_of_gnu_ld_first_pass() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let udiv = ".text\n.globl udiv\nudiv:\n mov tab(%rip), %eax\n ret\n";
    let gcc_tab = ".data\n.globl tab\ntab:\n .long 1\n .quad chain\n";
    let unwind = ".text\n.globl unwind\nunwind:\n ret\n";
    let chain = ".text\n.globl chain\nchain:\n.globl dup\ndup:\n ret\n";
    let printf = ".text\n.globl printf_like\nprintf_like:\n call unwind\n call udiv\n jmp fp\n";
    let fp = ".text\n.globl fp\nfp:\n mov tab(%rip), %eax\n ret\n";
    let libc_tab = ".data\n.globl tab\ntab:\n .long 2\n";
    let archives: [(&str, &[&str]); 3] = [
        ("libgcc.a", &[udiv, gcc_tab]),
        ("libgcc_eh.a", &[unwind, chain]),
        ("libc.a", &[printf, fp, libc_tab]),
    ];
    let dup = ".data\n.globl dup\ndup:\n.text\n";
    for count in [0, 300] {
        let main = format!(" call printf_like\n{dup}");
        let codes = gnu_and_bald_exit_codes(&main, &archives, true, count);
        assert_eq!(codes, (Some(2), Some(2)), "{count} references");
        let main = " call udiv\n call printf_like\n";
        let codes = gnu_and_bald_exit_codes(main, &archives, true, count);
        assert_eq!(codes, (Some(1), Some(1)), "{count} references, udiv first");
    }
}

/// Within one visit of an archive GNU ld walks its map in member order,
/// again until nothing changes, and extracts a member only for a name
/// still undefined then. `main` needs `s4` and `r`; `r`, from a later
/// archive than lib0's `s7`, needs `s7`. In lib1 the first member's `s7`
/// comes before the member with `s4` and another `s7`, so GNU ld extracts
/// it, whatever order the references came in: weak, the program sees its
/// `s7`; strong, the two collide.
#[test]
fn an_archive_visit_extracts_in_member_order() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let main = " call s4\n call r\n";
    let r = ".text\n.globl r\nr:\n jmp s7\n";
    let s7 = |bind: &str, value: u8| format!(".text\n{bind} s7\ns7:\n mov ${value}, %eax\n ret\n");
    let s4 = ".globl s4\ns4:\n mov $4, %eax\n ret\n";
    for (bind, want) in [(".weak", Some(3)), (".globl", None)] {
        let (early, first) = (s7(bind, 1), s7(bind, 3));
        let last = format!("{}{s4}", s7(bind, 5));
        let archives: [(&str, &[&str]); 3] = [
            ("lib0.a", &[&early]),
            ("libo.a", &[r]),
            ("lib1.a", &[&first, &last]),
        ];
        for count in [0, 300] {
            let codes = gnu_and_bald_exit_codes(main, &archives, false, count);
            assert_eq!(codes, (want, want), "{bind} {count} references");
        }
    }
}

/// The walk's second sweep finds a name defined that the first sweep's
/// later member defined: `s3`'s member needs `s2`, which the archive's
/// first member defines, but the member after it, extracted for `s4` in
/// the same sweep, defines `s2` too, so GNU ld never extracts the first
/// member (nor lib1's `s2`), and nothing collides.
#[test]
fn an_archive_visit_skips_a_name_defined_earlier_in_the_visit() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let main = " call s3\n push %rax\n call s4\n pop %rax\n";
    let first = ".text\n.globl s2\ns2:\n mov $1, %eax\n ret\n.globl s1\ns1:\n ret\n";
    let s3 = ".text\n.globl s3\ns3:\n jmp s2\n";
    let s4 = ".text\n.globl s4\ns4:\n ret\n.globl s2\ns2:\n mov $2, %eax\n ret\n";
    let other = ".text\n.globl s2\ns2:\n mov $3, %eax\n ret\n";
    let archives: [(&str, &[&str]); 2] = [("lib0.a", &[first, s3, s4]), ("lib1.a", &[other])];
    for count in [0, 300] {
        let codes = gnu_and_bald_exit_codes(main, &archives, false, count);
        assert_eq!(codes, (Some(2), Some(2)), "{count} references");
    }
}

/// Where one archive's members alone provide a name, the walk of its map
/// still decides which extract. `main` needs `s5` and `s6`; `s6`'s member,
/// the first, needs `s3`, so the second member, the first to define it, is
/// extracted before the third, which defines `s5` and `s3` too, wherever
/// the references to `s5` and `s3` came in bald's queue: weak, the program
/// sees the second member's `s3`; strong, the two collide.
#[test]
fn an_archive_visit_extracts_every_member_its_walk_reaches_undefined() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let main = " call s5\n call s6\n";
    let s6 = ".text\n.globl s6\ns6:\n jmp s3\n";
    let s3 = |bind: &str, value: u8| format!(".text\n{bind} s3\ns3:\n mov ${value}, %eax\n ret\n");
    for (bind, want) in [(".weak", Some(2)), (".globl", None)] {
        let (second, third) = (
            s3(bind, 2),
            format!("{}.globl s5\ns5:\n ret\n", s3(bind, 3)),
        );
        let archives: [(&str, &[&str]); 1] = [("lib0.a", &[s6, &second, &third])];
        for count in [0, 300] {
            let codes = gnu_and_bald_exit_codes(main, &archives, false, count);
            assert_eq!(codes, (want, want), "{bind} {count} references");
        }
    }
}

/// A member the walk extracts for another name defines a name before the
/// member referring to it comes up. `main` needs `a` and `c`; `a`'s member
/// needs `b`, and `b`'s member, after it, defines `x` too, so the walk
/// reaches `c`'s member with `x` defined, and GNU ld never extracts the
/// first member, the first to define `x`: weak, the program sees the
/// second `x`; strong, nothing collides.
#[test]
fn a_name_another_extraction_defined_first_extracts_nothing() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let main = " call a\n call c\n";
    check_in_sweep_providers(main);
}

/// A member extracted in the middle of a sweep makes a name undefined that
/// a member before it and one after it both define: GNU ld's walk goes on
/// to the later member's map entry before it comes round to the earlier
/// one, so the later member is extracted, in a group's second pass too
/// (where `w`'s archive, after the group's first, makes `y` undefined).
#[test]
fn a_member_extracted_mid_sweep_takes_the_next_provider_in_the_map() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let x = |value: u8| format!(".text\n.globl x\nx:\n mov ${value}, %eax\n ret\n");
    let (early, late) = (x(1), x(2));
    let y = ".text\n.globl y\ny:\n jmp x\n";
    let w = ".text\n.globl w\nw:\n jmp y\n";
    let liba: (&str, &[&str]) = ("liba.a", &[&early, y, &late]);
    for count in [0, 300] {
        let codes = gnu_and_bald_line_exit_codes(" call y\n", &[liba], count);
        assert_eq!(codes, (Some(2), Some(2)), "{count} references");
        let group = [("(", &[][..]), liba, ("libw.a", &[w]), (")", &[])];
        let codes = gnu_and_bald_line_exit_codes(" call w\n", &group, count);
        assert_eq!(codes, (Some(2), Some(2)), "{count} references, group");
    }
}

/// As above, with `main` calling `c` first: bald extracts `c`'s member,
/// which needs `x`, before `b`'s, and found `x` undefined, while GNU ld's
/// walk reaches `b`'s member, which defines `x`, before `c`'s. GNU ld
/// extracts nothing for `c`'s `x`, so the first member stays out.
#[test]
fn a_name_defined_earlier_in_the_sweep_extracts_nothing() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let main = " call c\n call a\n";
    check_in_sweep_providers(main);
}

/// The first member to define `x` is pulled in by `u`, which a member
/// after it needs, so GNU ld's walk extracts it only on its second sweep.
/// By then the walk has extracted `r`, which needs `x`, and gone on to the
/// later member defining `x`. bald extracted the first member before it
/// looked at `r`'s references, found `x` defined, and left the later
/// member out: the program saw the weak `x`, and two strong ones did not
/// collide.
#[test]
fn a_provider_the_walk_reaches_on_a_later_sweep_does_not_settle_the_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let s = ".text\n.globl s\ns:\n jmp r\n";
    let r = ".text\n.globl r\nr:\n jmp x\n";
    let late = ".text\n.globl x\nx:\n mov $2, %eax\n ret\n";
    let m = ".text\n.globl m\nm:\n jmp u\n";
    for (bind, want) in [(".weak", Some(2)), (".globl", None)] {
        let first = format!(".text\n.globl u\nu:\n ret\n{bind} x\nx:\n mov $1, %eax\n ret\n");
        let line: [(&str, &[&str]); 2] = [("liba.a", &[s]), ("libb.a", &[&first, r, late, m])];
        for count in [0, 300] {
            let codes = gnu_and_bald_line_exit_codes(" call m\n call s\n", &line, count);
            assert_eq!(codes, (want, want), "{bind} {count} references");
        }
    }
}

/// As above, with `main` also calling `y`, which the later member defining
/// `x` defines too: whether GNU ld's walk goes on to that member for `r`'s
/// `x` or not, it extracts the same members as bald, which needs no second
/// drain in GNU ld's scan order to tell (a static clang link drained twice
/// for such inline functions, +11% instructions).
#[test]
fn a_later_provider_extracted_anyway_settles_the_walk() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let s = ".text\n.globl s\ns:\n jmp r\n";
    let r = ".text\n.globl r\nr:\n jmp x\n";
    let m = ".text\n.globl m\nm:\n jmp u\n";
    for (first_bind, late_bind, want) in [
        (".weak", ".globl", Some(2)),
        (".globl", ".weak", Some(1)),
        (".globl", ".globl", None),
    ] {
        let first = format!(".text\n.globl u\nu:\n ret\n{first_bind} x\nx:\n mov $1, %eax\n ret\n");
        let late = format!(".text\n.globl y\ny:\n ret\n{late_bind} x\nx:\n mov $2, %eax\n ret\n");
        let line: [(&str, &[&str]); 2] = [("liba.a", &[s]), ("libb.a", &[&first, r, &late, m])];
        for count in [0, 300] {
            let main = " call y\n call m\n call s\n";
            let codes = gnu_and_bald_line_exit_codes(main, &line, count);
            assert_eq!(
                codes,
                (want, want),
                "{first_bind} {late_bind} {count} references"
            );
        }
    }
}

/// An object inside a group defines `x` and needs `b`, from an archive
/// before it in the group. GNU ld extracts `b`'s member on the group's
/// second pass, after reading the object, so the member's `x` is defined
/// and the archive's member defining `x` stays out. bald extracted it, as
/// it would on the first pass, and reported a duplicate `x`.
#[test]
fn a_member_on_a_later_group_pass_finds_names_the_group_defined() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let b = ".text\n.globl b\nb:\n jmp x\n";
    let x = ".text\n.globl x\nx:\n mov $1, %eax\n ret\n";
    let o = ".text\n.globl o\no:\n jmp b\n.globl x\nx:\n mov $2, %eax\n ret\n";
    let line: [(&str, &[&str]); 4] = [("(", &[]), ("liba.a", &[b, x]), ("o.o", &[o]), (")", &[])];
    for count in [0, 300] {
        let codes = gnu_and_bald_line_exit_codes(" call o\n", &line, count);
        assert_eq!(codes, (Some(2), Some(2)), "{count} references");
    }
}

/// An object inside a group refers to a name an archive before it in the
/// group provides, and so does one after the group: GNU ld's second pass
/// over the group extracts the group's member before it reads the later
/// archive, whose member needing the name then finds it defined. bald
/// settled the object's reference last, after that member had taken its
/// own archive's provider.
#[test]
fn a_reference_back_into_its_group_settles_on_the_group_second_pass() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let x = |value: u8| format!(".text\n.globl x\nx:\n mov ${value}, %eax\n ret\n");
    let (first, second) = (x(1), x(2));
    let user = ".text\n.globl user\nuser:\n call x\n ret\n";
    let s = ".text\n.globl s\ns:\n jmp x\n";
    let line: [(&str, &[&str]); 5] = [
        ("(", &[]),
        ("liba.a", &[&first]),
        ("o.o", &[user]),
        (")", &[]),
        ("libb.a", &[s, &second]),
    ];
    for count in [0, 300] {
        let codes = gnu_and_bald_line_exit_codes(" call s\n", &line, count);
        assert_eq!(codes, (Some(1), Some(1)), "{count} references");
    }
}

/// Two archives with a member each defining both `x` and `y`, as Chrome's
/// libicuuc.a and libicuuc_hidden_visibility.a do. main.o's `y` extracts
/// the first archive's member, which defines `x` too, so GNU ld extracts
/// nothing for the later reference to `x` from liba.a, even though the
/// scan from there reaches the second archive's member first. bald took
/// both and reported every name they share as a duplicate.
#[test]
fn a_provider_extracted_for_one_name_settles_its_other_names() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // Exit with geta() + 10 * y().
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call geta\n mov %eax, %ebx\n call y\n \
         imul $10, %eax\n add %ebx, %eax\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let twin = |value: u8| {
        format!(
            ".text\n.globl x\nx:\n mov ${value}, %eax\n ret\n\
             .globl y\ny:\n mov ${}, %eax\n ret\n",
            value + 1
        )
    };
    let objects = t.objects.clone();
    for count in [0, 300] {
        t.objects.clone_from(&objects);
        let first = t.obj("x1.s", &twin(1), &[]);
        t.archive("libx1.a", &[&first], "rcs");
        // geta also calls `count` functions of a later archive: enough
        // references in one wave for the speculative drain.
        let mut geta = String::from(".text\n.globl geta\ngeta:\n");
        for index in 0..count {
            geta.push_str(&format!(" call geta_{index}\n"));
        }
        geta.push_str(" jmp x\n");
        let geta = t.obj("a.s", &geta, &[]);
        t.archive("liba.a", &[&geta], "rcs");
        let second = t.obj("x2.s", &twin(3), &[]);
        t.archive("libx2.a", &[&second], "rcs");
        let mut callees = String::from(".text\n");
        for index in 0..count {
            callees.push_str(&format!(".globl geta_{index}\ngeta_{index}:\n"));
        }
        callees.push_str(" ret\n");
        let callees = t.obj("callees.s", &callees, &[]);
        t.archive("libg.a", &[&callees], "rcs");
        let (gnu, exe) = static_reference_pair(&t);
        // libx1.a's member defines both: 1 + 10 * 2.
        assert_eq!(run(&gnu).status.code(), Some(21));
        assert_eq!(run(&exe).status.code(), Some(21), "{count} references");
    }
}

/// --warn-backrefs reports, in lld's words, a member extracted for a
/// reference no archive GNU ld's scan reaches provides, unless the member's
/// definition is weak or --warn-backrefs-exclude names the member; a later
/// archive's provider, extracted instead, is nothing to report.
#[test]
fn warn_backrefs_reports_members_gnu_ld_would_not_extract() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let one = define_foo(".globl", 1);
    let bar = ("lib2.a", BAR_CALLS_FOO);
    let backward = [("lib1.a", one.as_str()), bar];
    let (code, stderr) = link_backref_case(&backward, &["--warn-backrefs"]);
    assert_eq!(code, Some(1));
    let warning = stderr
        .lines()
        .find(|line| line.contains("backward reference"))
        .unwrap_or_else(|| panic!("no warning: {stderr}"));
    assert!(
        warning.starts_with("bald: warning: backward reference detected: foo in ")
            && warning.contains("lib2.a(m1.o) refers to ")
            && warning.ends_with("lib1.a(m0.o)"),
        "{warning}"
    );
    let quiet = |items: &[(&str, &str)], extra: &[&str]| {
        let (_, stderr) = link_backref_case(items, extra);
        assert!(!stderr.contains("backward reference"), "{stderr}");
    };
    quiet(&backward, &[]);
    quiet(&backward, &["--warn-backrefs", "--no-warn-backrefs"]);
    quiet(
        &backward,
        &["--warn-backrefs", "--warn-backrefs-exclude=*lib1.a(*)"],
    );
    let weak = define_foo(".weak", 4);
    quiet(&[("libw.a", &weak), bar], &["--warn-backrefs"]);
    let three = define_foo(".globl", 3);
    quiet(
        &[("lib1.a", &one), bar, ("lib3.a", &three)],
        &["--warn-backrefs"],
    );
    // Inside a group, GNU ld rescans the earlier archive.
    quiet(
        &[("(", ""), ("lib1.a", &one), bar, (")", "")],
        &["--warn-backrefs"],
    );
}

/// As ld.lld, --warn-backrefs is quiet about a backward extraction when an
/// archive after the referrer defines the name too: lld drops the pending
/// warning on that lazy definition, as a traditional linker would extract it.
#[test]
fn lld_warn_backrefs_skips_names_a_later_archive_defines() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let first = t.obj("f1.s", &define_foo(".globl", 1), &[]);
    t.archive("lib1.a", &[&first], "rcs");
    let last = t.obj("f3.s", &define_foo(".globl", 3), &[]);
    t.archive("lib3.a", &[&last], "rcs");
    t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n call foo\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let link = |linker: &Path, inputs: &[&str]| {
        let exe = t.path("out");
        let out = Command::new(linker)
            .current_dir(t.path(""))
            .args(["-static", "--warn-backrefs", "-o"])
            .arg(&exe)
            .args(inputs)
            .output()
            .expect("run linker");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{}: {stderr}", linker.display());
        (
            run(&exe).status.code(),
            stderr.contains("backward reference"),
        )
    };
    for linker in [reference_lld_path(Flavor::LdLld), bald_lld] {
        let name = linker.display();
        assert_eq!(
            link(&linker, &["lib1.a", "main.o"]),
            (Some(1), true),
            "{name}"
        );
        let later = ["lib1.a", "main.o", "lib3.a"];
        assert_eq!(link(&linker, &later), (Some(1), false), "{name}");
    }
}

/// The provider choice holds for LTO archive members too.
#[test]
fn lto_archive_reference_extracts_the_provider_gnu_ld_reaches_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let ir = ["-O2", "-flto", "-fno-fat-lto-objects"];
    let compile = |name: &str, source: &str| {
        let src = t.path(name);
        std::fs::write(&src, source).unwrap();
        let object = src.with_extension("o");
        output_ok(
            Command::new("gcc")
                .args(ir)
                .arg("-c")
                .arg("-o")
                .arg(&object)
                .arg(&src),
            "gcc",
        );
        object
    };
    let main = compile(
        "main.c",
        "int bar(void);\nint main(void) { return bar(); }\n",
    );
    for (archive, source) in [
        ("lib1.a", "int foo(void) { return 1; }\n"),
        (
            "lib2.a",
            "int foo(void);\nint bar(void) { return foo(); }\n",
        ),
        ("lib3.a", "int foo(void) { return 3; }\n"),
    ] {
        let member = compile(&archive.replace(".a", ".c"), source);
        output_ok(
            Command::new("gcc-ar")
                .arg("rcs")
                .arg(t.path(archive))
                .arg(&member),
            "gcc-ar",
        );
    }
    let exe = t.path("lto.out");
    output_ok(
        with_bald("gcc", &t)
            .args(ir)
            .arg("-o")
            .arg(&exe)
            .arg(&main)
            .args(["lib1.a", "lib2.a", "lib3.a"].map(|archive| t.path(archive))),
        "LTO link over three archives",
    );
    assert_eq!(run(&exe).status.code(), Some(3));
}

/// An object's own default version `foo@@V2` defines plain `foo` before an
/// archive is read, as in GNU ld and lld: the object's reference to `foo`
/// binds to it and does not pull in an archive member defining `foo`, which
/// would collide with it.
#[test]
fn own_default_version_keeps_an_archive_definition_out() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.s",
        ".text\n.globl foo_v2\nfoo_v2:\n mov $2, %eax\n ret\n.symver foo_v2, foo@@V2\n\
         .globl call\ncall:\n jmp foo@PLT\n",
        &[],
    );
    let member = t.obj(
        "m.s",
        ".text\n.globl foo\nfoo:\n mov $9, %eax\n ret\n.data\n.globl marker\nmarker:\n .long 1\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    let script = t.path("v.vs");
    std::fs::write(&script, "V2 { global: *; };\n").unwrap();
    let script = format!("--version-script={}", script.display());
    let (library, out) = t.link(&["-shared", &script]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
    assert!(dynsyms.contains("foo@@V2"), "{dynsyms}");
    assert!(!dynsyms.contains("marker"), "{dynsyms}");
}

/// `foo@@V` is plain `foo` wherever an object names it: it beats a COMMON
/// `foo` as a strong definition does, a hidden reference to `foo` hides
/// it, and only a `--defsym foo=...` takes plain `foo` from it, as in GNU
/// ld and lld.
#[test]
fn default_version_unifies_with_common_hidden_and_defsym_names() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    const EXIT: &str = " mov %eax, %edi\n mov $60, %eax\n syscall\n";
    let mut t = TestDir::new();
    let script = t.path("v.map");
    std::fs::write(&script, "V2 { global: foo; g; };\n").unwrap();
    let script = format!("--version-script={}", script.display());
    t.compile(
        "main.s",
        &format!(".text\n.globl _start\n_start:\n mov foo(%rip), %eax\n{EXIT}.comm foo,4,4\n"),
        &[],
    );
    t.compile(
        "v.s",
        ".data\n.globl foo_v2\nfoo_v2:\n .long 5\n.symver foo_v2,foo@@V2\n",
        &[],
    );
    let exe = t.link_ok(&[&script, "-static"]);
    assert_eq!(run(&exe).status.code(), Some(5));

    let mut t = TestDir::new();
    t.compile(
        "g.s",
        ".text\n.hidden foo\n.globl g\ng:\n lea foo(%rip), %rax\n ret\n",
        &[],
    );
    t.compile(
        "v.s",
        ".text\n.globl foo_v2\nfoo_v2:\n ret\n.symver foo_v2,foo@@V2\n",
        &[],
    );
    let library = t.link_ok(&[&script, "-shared"]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
    assert!(!dynsyms.contains(" foo@"), "{dynsyms}");

    let mut t = TestDir::new();
    t.compile(
        "main.s",
        &format!(
            ".text\n.globl _start\n_start:\n call foo\n{EXIT}\
             .globl foo_v2\nfoo_v2:\n mov $2, %eax\n ret\n.symver foo_v2,foo@@V2\n\
             .globl bar\nbar:\n mov $3, %eax\n ret\n"
        ),
        &[],
    );
    let exe = t.link_ok(&[&script, "-static", "--defsym=foo=bar"]);
    assert_eq!(run(&exe).status.code(), Some(3));
    let library = t.link_ok(&[&script, "-shared", "--defsym=foo=bar"]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
    assert_eq!(dynsyms.matches(" foo@@V2").count(), 1, "{dynsyms}");
}

/// A `--defsym` alias of a COMMON is the COMMON's one slot, not a second
/// one, and an alias of a weak definition is GLOBAL, as in GNU ld and lld.
#[test]
fn defsym_alias_shares_a_common_and_is_global() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n lea q0(%rip), %rax\n lea q2(%rip), %rcx\n \
         xor %edi, %edi\n cmp %rax, %rcx\n sete %dil\n mov $60, %eax\n syscall\n\
         .comm q0,4,4\n.weak f0\n.type f0,@function\nf0:\n ret\n",
        &[],
    );
    let exe = t.link_ok(&["-static", "--defsym=q2=q0", "--defsym=f2=f0"]);
    assert_eq!(run(&exe).status.code(), Some(1));
    let symbols = readelf_stdout(&["-sW"], &exe);
    let f2 = symbols
        .lines()
        .find(|line| line.ends_with(" f2"))
        .unwrap_or_else(|| panic!("{symbols}"));
    assert!(f2.contains(" FUNC    GLOBAL "), "{symbols}");
}

/// A shared library exports a `--defsym` alias of a symbol the linker
/// makes, as GNU ld and lld do, so a program can use it; `-r` makes no such
/// symbols, so there an alias of one is refused rather than left undefined.
#[test]
fn defsym_alias_of_a_linker_made_symbol_is_exported() {
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        || Path::new(interpreter).exists(),
        "skipping: x86-64 ELF interpreter not available",
    ) {
        return;
    }
    let mut lib = TestDir::new();
    lib.compile(
        "l.s",
        ".text\n.globl g\ng:\n ret\n.section foo,\"aw\"\n.quad 1, 2\n",
        &[],
    );
    for target in ["__start_foo", "_end"] {
        let library = lib.link_ok(&["-shared", &format!("--defsym=a={target}")]);
        let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
        assert!(
            dynsyms.lines().any(|line| line.ends_with(" a")),
            "{target}: {dynsyms}"
        );
    }
    let library = lib.link_ok(&["-shared", "--defsym=a=__start_foo"]);
    let library = library.display().to_string();
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n mov a@GOTPCREL(%rip), %rax\n xor %edi, %edi\n \
         test %rax, %rax\n setne %dil\n mov $60, %eax\n syscall\n",
        &[],
    );
    let exe = t.link_ok(&["-dynamic-linker", interpreter, &library]);
    assert_eq!(run(&exe).status.code(), Some(1));

    let (_, out) = t.link(&["-r", "--defsym=a=_end"]);
    assert!(!out.status.success(), "-r left an alias of _end undefined");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("_end"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Inside `--start-group`, GNU ld rescans the group's archives after its
/// later inputs, so a common read after an archive in the same group still
/// pulls in the member defining the name and takes its data; an archive
/// outside the group has been passed for good.
#[test]
fn common_after_an_archive_in_the_same_group_takes_the_member_definition() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    let archive = t.archive("lib.a", &[&member], "rcs");
    let late = t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n mov $60, %eax\n syscall\n\
         .comm x,4,4\n",
        &[],
    );
    let link = |args: &[&OsStr]| {
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .arg("-static")
                .arg("-o")
                .arg(&exe)
                .args(args),
            "bald",
        );
        run(&exe).status.code()
    };
    let (archive, late) = (archive.as_os_str(), late.as_os_str());
    let (start, end) = (OsStr::new("--start-group"), OsStr::new("--end-group"));
    assert_eq!(link(&[start, archive, late, end]), Some(9));
    assert_eq!(link(&[archive, late]), Some(0));
    assert_eq!(link(&[start, archive, end, late]), Some(0));
}

/// The same in a shared library's .dynsym (an alias of a COMMON, and an
/// alias of that alias, are OBJECTs) and under `-r`: with `-d` the alias
/// shares the slot `-d` gives the COMMON, and an alias of a weak definition
/// is GLOBAL, as in GNU ld and lld.
#[test]
fn defsym_alias_of_a_common_is_an_object_in_dynsym_and_shares_its_slot_under_r() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "lib.s",
        ".data\n.quad q2\n.comm q0,4,4\n.weak f0\n.type f0,@function\n.text\nf0:\n ret\n",
        &[],
    );
    let symbol = |listing: &str, name: &str| -> String {
        let suffix = format!(" {name}");
        let line = listing.lines().find(|line| line.ends_with(&suffix));
        let line = line.unwrap_or_else(|| panic!("{name}: {listing}"));
        line.split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let library = t.link_ok(&["-shared", "--defsym=q2=q0", "--defsym=q3=q2"]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &library);
    for alias in ["q2", "q3"] {
        assert!(
            symbol(&dynsyms, alias).contains(" OBJECT GLOBAL "),
            "{dynsyms}"
        );
    }
    let object = t.link_ok(&["-r", "-d", "--defsym=q2=q0", "--defsym=f2=f0"]);
    let symbols = readelf_stdout(&["-sW"], &object);
    let (q0, q2) = (symbol(&symbols, "q0"), symbol(&symbols, "q2"));
    // Same value and section, OBJECT, size 0 for the alias.
    let fields = |s: &str| {
        let f: Vec<String> = s.split_whitespace().map(str::to_owned).collect();
        (f[0].clone(), f[2].clone(), f[5].clone())
    };
    assert_eq!(fields(&q0), fields(&q2), "{symbols}");
    assert!(q2.contains(" 0 OBJECT GLOBAL "), "{symbols}");
    assert!(
        symbol(&symbols, "f2").contains(" FUNC GLOBAL "),
        "{symbols}"
    );
    assert!(symbol(&symbols, "f0").contains(" FUNC WEAK "), "{symbols}");
}

/// A linker script's `GROUP(...)` is a group of its own, as GNU ld reads
/// it: a common in it after an archive it lists still takes the member's
/// definition, while `INPUT(...)` or a separate `GROUP` has passed the
/// archive. A script read inside `--start-group` belongs to that group.
#[test]
fn script_group_upgrades_a_common_like_start_group() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n mov $60, %eax\n syscall\n\
         .comm x,4,4\n",
        &[],
    );
    let link = |args: &[&str], script: &str| {
        std::fs::write(t.path("s.ld"), script).unwrap();
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .current_dir(t.path(""))
                .args(["-static", "-o"])
                .arg(&exe)
                .args(args),
            "bald",
        );
        run(&exe).status.code()
    };
    for spelling in [&["s.ld"][..], &["-T", "s.ld"]] {
        assert_eq!(link(spelling, "GROUP(lib.a late.o)"), Some(9));
        assert_eq!(link(spelling, "INPUT(lib.a late.o)"), Some(0));
        assert_eq!(link(spelling, "GROUP(lib.a) GROUP(late.o)"), Some(0));
    }
    // A -T script with SECTIONS lists its files on the command line.
    let sections = "SECTIONS { . = 0x200000; .text : { *(.text) } .data : { *(.data) } \
                    .bss : { *(.bss) *(COMMON) } }";
    for (files, code) in [("GROUP(lib.a late.o)", 9), ("INPUT(lib.a late.o)", 0)] {
        let script = format!("{files} {sections}");
        assert_eq!(link(&["-T", "s.ld"], &script), Some(code));
    }
    let grouped = ["--start-group", "lib.a", "s.ld", "--end-group"];
    assert_eq!(link(&grouped, "INPUT(late.o)"), Some(9));
    assert_eq!(link(&grouped[1..3], "INPUT(late.o)"), Some(0));
}

/// GNU ld scans an archive again where the command line repeats it, and
/// reads any later archive, so a common read after a name's first archive
/// provider still takes a definition such an archive offers.
#[test]
fn common_takes_the_definition_of_an_archive_read_again_after_it() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    t.archive("other.a", &[&member], "rcs");
    t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n mov $60, %eax\n syscall\n\
         .comm x,4,4\n",
        &[],
    );
    std::fs::write(t.path("s.ld"), "INPUT(lib.a late.o lib.a)").unwrap();
    let link = |args: &[&str]| {
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .current_dir(t.path(""))
                .args(["-static", "-o"])
                .arg(&exe)
                .args(args),
            "bald",
        );
        run(&exe).status.code()
    };
    assert_eq!(link(&["lib.a", "late.o", "lib.a"]), Some(9));
    assert_eq!(link(&["lib.a", "late.o", "other.a"]), Some(9));
    assert_eq!(link(&["s.ld"]), Some(9));
    assert_eq!(link(&["lib.a", "late.o"]), Some(0));
    assert_eq!(link(&["lib.a", "other.a", "late.o"]), Some(0));
}

/// Each entry of an input script, however many it lists or however deeply
/// its scripts nest, is read in turn, as in GNU ld: a common after an
/// archive the script has passed keeps its own storage, one before it (or
/// before the archive's repeat) takes the member's definition, and an input
/// after the script comes after all of its entries.
#[test]
fn common_upgrade_follows_every_entry_of_a_long_or_nested_script() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n mov $60, %eax\n syscall\n\
         .comm x,4,4\n",
        &[],
    );
    t.obj("f.s", ".data\n", &[]);
    let script = |name: &str, entries: &[&str]| {
        let body = format!("INPUT({})", entries.join(" "));
        std::fs::write(t.path(name), body).unwrap();
    };
    let filler = |count: usize| vec!["f.o"; count];
    script(
        "long.ld",
        &[&["lib.a"][..], &filler(600), &["late.o"]].concat(),
    );
    let again = [&["lib.a"][..], &filler(600), &["late.o", "lib.a"]].concat();
    script("again.ld", &again);
    script("lib.ld", &[&filler(600)[..], &["lib.a"]].concat());
    script("inner.ld", &["lib.a", "late.o"]);
    script(
        "nested.ld",
        &[&filler(300)[..], &["inner.ld"], &filler(300)].concat(),
    );
    // Small scripts nested eight deep.
    script("deep0.ld", &["lib.a", "late.o"]);
    for depth in 1..8 {
        let inner = format!("deep{}.ld", depth - 1);
        script(&format!("deep{depth}.ld"), &["f.o", &inner, "f.o"]);
    }
    let cases: [(&[&str], i32); 8] = [
        (&["long.ld"], 0),
        (&["again.ld"], 9),
        (&["nested.ld"], 0),
        (&["deep7.ld"], 0),
        (&["deep7.ld", "lib.a"], 9),
        (&["lib.ld", "late.o"], 0),
        (&["late.o", "lib.ld"], 9),
        (&["--start-group", "lib.ld", "late.o", "--end-group"], 9),
    ];
    let mut linkers = vec![bald_executable()];
    if Command::new("ld.bfd").arg("--version").output().is_ok() {
        linkers.push(PathBuf::from("ld.bfd"));
    }
    for linker in &linkers {
        for (args, code) in cases {
            let exe = t.path("out");
            output_ok(
                Command::new(linker)
                    .current_dir(t.path(""))
                    .args(["-static", "-o"])
                    .arg(&exe)
                    .args(args),
                "link",
            );
            let status = run(&exe).status.code();
            assert_eq!(status, Some(code), "{} {args:?}", linker.display());
        }
    }
}

/// Once a linker plugin has added the objects it compiled, GNU ld scans
/// again every archive after where they go: after the first file it claimed,
/// or after the last object before it when that is an archive member. A
/// common read after such an archive then takes the member's definition;
/// one before the claimed file keeps its own storage. GCC's plugin and
/// LLVMgold alike.
#[test]
fn archives_after_a_claimed_file_upgrade_a_later_common() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build x86-64 LTO programs");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    let ir = t.obj("ir.c", "int ir_fn(void) { return 0; }\n", &["-flto", "-O2"]);
    t.archive("libir.a", &[&ir], "rcs");
    t.obj(
        "a.s",
        ".text\n.globl a_start\na_start:\n call ir_fn\n ret\n",
        &[],
    );
    t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n call a_start\n mov x(%rip), %edi\n mov $60, %eax\n \
         syscall\n.comm x,4,4\n",
        &[],
    );
    let bin = t.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(bald_executable(), bin.join("ld")).unwrap();
    let cases: [(&[&str], i32); 5] = [
        (&["ir.o", "a.o", "lib.a", "late.o"], 9),
        (&["lib.a", "ir.o", "a.o", "late.o"], 0),
        (&["lib.a", "late.o", "a.o", "ir.o"], 0),
        (&["a.o", "lib.a", "libir.a", "late.o"], 9),
        (&["lib.a", "a.o", "libir.a", "late.o"], 0),
    ];
    let linkers = [["-B", bin.to_str().unwrap()], ["-fuse-ld=bfd", "-flto"]];
    for linker in linkers {
        for (inputs, code) in cases {
            let exe = t.path("out");
            output_ok(
                Command::new("gcc")
                    .current_dir(t.path(""))
                    .args(linker)
                    .args(["-flto", "-nostdlib", "-static", "-o"])
                    .arg(&exe)
                    .args(inputs),
                "gcc -flto",
            );
            let status = run(&exe).status.code();
            assert_eq!(status, Some(code), "{linker:?} {inputs:?}");
        }
    }
    let Some(gold) =
        bald_test_support_dynamic::elf_dynamic::glob_first("/usr/lib/llvm-*/lib/LLVMgold.so")
    else {
        return;
    };
    if !bald_test_support_dynamic::elf_dynamic::clang_llvmgold_available() {
        return;
    }
    output_ok(
        Command::new("clang")
            .current_dir(t.path(""))
            .args(["-flto", "-O2", "-c", "-o", "ir.o", "ir.c"]),
        "clang -flto",
    );
    let mut linkers = vec![bald_executable()];
    if Command::new("ld.bfd").arg("--version").output().is_ok() {
        linkers.push(PathBuf::from("ld.bfd"));
    }
    for linker in &linkers {
        for (inputs, code) in &cases[..3] {
            let exe = t.path("out");
            output_ok(
                Command::new(linker)
                    .current_dir(t.path(""))
                    .arg("-plugin")
                    .arg(&gold)
                    .args(["-static", "-o"])
                    .arg(&exe)
                    .args(*inputs),
                "LLVMgold link",
            );
            let status = run(&exe).status.code();
            assert_eq!(status, Some(*code), "{} {inputs:?}", linker.display());
        }
    }
}

/// A --defsym alias of a regular or weak definition is a symbol of its own
/// with size 0 in .symtab, .dynsym and `-r` output, as ld.bfd writes it
/// (and lld); bald copied its target's size.
#[test]
fn defsym_aliases_have_size_zero_like_gnu_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "sizes.s",
        ".globl _start, f, w\n.weak w\n.type f,@function\n.type w,@object\n\
         _start: ret\nf: .zero 15\n.size f, 15\n.data\nw: .long 1\n.size w, 4\n",
        &[],
    );
    let aliases = ["--defsym=alf=f", "--defsym=alw=w", "--defsym=alf2=alf"];
    let sizes = |output: &Path| -> Vec<String> {
        let mut sizes: Vec<String> = readelf_stdout(&["-sW", "--dyn-syms"], output)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 8 && fields[7].starts_with("al"))
                    .then(|| format!("{} {} {}", fields[7], fields[2], fields[3]))
            })
            .collect();
        sizes.sort();
        sizes
    };
    for mode in [
        &[][..],
        &["-shared"],
        &["-pie", "--export-dynamic"],
        &["-r"],
    ] {
        let mut outputs = Vec::new();
        for (name, linker) in [
            ("bald", bald_executable()),
            ("bfd", PathBuf::from("ld.bfd")),
        ] {
            let output = t.path(&format!("sizes-{name}"));
            output_ok(
                Command::new(linker)
                    .args(mode)
                    .args(aliases)
                    .arg(&object)
                    .arg("-o")
                    .arg(&output),
                name,
            );
            outputs.push(sizes(&output));
        }
        assert!(
            outputs[0].iter().all(|line| line.contains(" 0 ")),
            "{mode:?}: {outputs:?}"
        );
        assert_eq!(outputs[0], outputs[1], "{mode:?}");
    }
}

/// A script assignment outside SECTIONS (`--defsym aln=f+1` among them) is
/// typed and placed alike in .symtab and .dynsym, as the reference linker
/// does it: under the GNU driver as ld.bfd (the type of the one symbol the
/// expression names, absolute for arithmetic), run as ld.lld as ld.lld (a
/// type only for a bare symbol, `f + 1` in `f`'s section). bald wrote
/// NOTYPE, and .dynsym put `aln` in `.text` where .symtab had it absolute.
#[test]
fn script_assignments_are_typed_and_placed_like_the_reference_linker() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "assigned.s",
        ".globl _start, f, w\n.type f,@function\n.type w,@object\n\
         _start: ret\nf: .zero 15\n.size f, 15\n.data\nw: .long 1\n.size w, 4\n",
        &[],
    );
    std::fs::write(
        t.path("assign.ld"),
        "x = f;\ny = f + 1;\nz = w;\nq = 0x10 + w;\nr = f - _start;\n",
    )
    .unwrap();
    let script = t.path("assign.ld");
    let defsyms = [
        "--defsym=aln=f+1",
        "--defsym=alw=w+2",
        "--defsym=alm=f-_start",
        "--defsym=alk=0x10+f",
    ];
    // Each assigned symbol's type and section name, in both tables.
    let placed = |output: &Path| -> Vec<String> {
        let headers = readelf_stdout(&["-SW"], output);
        let section = |index: &str| -> String {
            let Ok(index) = index.parse::<usize>() else {
                return index.to_owned();
            };
            headers
                .lines()
                .find_map(|line| {
                    let line = line.trim_start().strip_prefix('[')?;
                    let (number, rest) = line.split_once(']')?;
                    (number.trim().parse() == Ok(index))
                        .then(|| rest.split_whitespace().next().unwrap_or("").to_owned())
                })
                .unwrap_or_default()
        };
        let mut placed: Vec<String> = readelf_stdout(&["-sW", "--dyn-syms"], output)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let named = ["x", "y", "z", "q", "r"].contains(fields.get(7)?)
                    || fields[7].starts_with("al");
                (fields.len() == 8 && named)
                    .then(|| format!("{} {} {}", fields[7], fields[3], section(fields[6])))
            })
            .collect();
        placed.sort();
        placed
    };
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    let reference = bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld);
    for (bald, other) in [
        (bald_executable(), PathBuf::from("ld.bfd")),
        (lld, reference),
    ] {
        for mode in [&[][..], &["-pie", "--export-dynamic"], &["-shared"]] {
            let mut outputs = Vec::new();
            for (name, linker) in [("bald", &bald), ("reference", &other)] {
                let output = t.path(&format!("assigned-{name}"));
                output_ok(
                    Command::new(linker)
                        .args(mode)
                        .args(defsyms)
                        .arg(&object)
                        .arg(&script)
                        .arg("-o")
                        .arg(&output),
                    name,
                );
                outputs.push(placed(&output));
            }
            assert_eq!(outputs[0], outputs[1], "{other:?} {mode:?}");
        }
    }
}

/// Link each case with bald and, where it is installed, ld.bfd, and check
/// the program's exit status (`None`: the link fails).
fn exits_as_in_gnu_ld(t: &TestDir, cases: &[(&[&str], Option<i32>)]) {
    let mut linkers = vec![bald_executable()];
    if Command::new("ld.bfd").arg("--version").output().is_ok() {
        linkers.push(PathBuf::from("ld.bfd"));
    }
    for linker in &linkers {
        for (args, code) in cases {
            let exe = t.path("out");
            let _ = std::fs::remove_file(&exe);
            let out = Command::new(linker)
                .current_dir(t.path(""))
                .args(["-static", "-o"])
                .arg(&exe)
                .args(*args)
                .output()
                .expect("run the linker");
            let status = out.status.success().then(|| run(&exe).status.code());
            assert_eq!(
                status.flatten(),
                *code,
                "{} {args:?}: {}",
                linker.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// A member's common symbol defines its name as much as a definition does:
/// GNU ld extracts no other provider of the name for a later reference, so
/// an archive named twice does not contribute its member twice, and a later
/// archive's member that defines the name only weakly stays out.
#[test]
fn member_common_keeps_other_providers_of_its_name_out() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj("m.s", ".data\n.comm c,4,4\n.globl d\nd: .long 1\n", &[]);
    t.archive("lib.a", &[&member], "rcs");
    let common = t.obj("m0.s", ".data\n.comm s2,8,8\n.globl s0\ns0: .long 5\n", &[]);
    t.archive("lib1.a", &[&common], "rcs");
    let weak = t.obj(
        "n0.s",
        ".data\n.weak s2\ns2: .long 7\n.globl mk\nmk = 7\n",
        &[],
    );
    t.archive("lib0.a", &[&weak], "rcs");
    const EXIT: &str = " mov $60, %eax\n syscall\n";
    t.obj(
        "main.s",
        &format!(".text\n.globl _start\n_start:\n mov d(%rip), %edi\n{EXIT}"),
        &[],
    );
    t.obj(
        "main0.s",
        &format!(
            ".text\n.globl _start\n_start:\n mov s0(%rip), %edi\n add s2(%rip), %edi\n\
             .weak mk\n add $mk, %edi\n{EXIT}"
        ),
        &[],
    );
    t.obj("o.s", ".data\n.quad c\n", &[]);
    t.obj("o0.s", ".data\n.quad s2\n", &[]);
    exits_as_in_gnu_ld(
        &t,
        &[
            (&["main.o", "lib.a", "o.o", "lib.a"], Some(1)),
            (&["main0.o", "lib1.a", "o0.o", "lib0.a"], Some(5)),
        ],
    );
}

/// A weak definition never replaces a common in GNU ld, so an archive whose
/// member defines the name only weakly does not upgrade a common read after
/// the name's first provider, even where it is scanned after the common;
/// nor does it move a reference read before the common off that member.
#[test]
fn weak_member_does_not_upgrade_a_late_common() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let data = |binding: &str, value: u8| {
        format!(".data\n{binding} x\n.type x,@object\n.size x,4\nx: .long {value}\n")
    };
    let first = t.obj("first.s", &data(".globl", 2), &[]);
    t.archive("first.a", &[&first], "rcs");
    let weak = t.obj(
        "weak.s",
        &(data(".weak", 5) + ".globl mark\nmark = 7\n"),
        &[],
    );
    t.archive("weak.a", &[&weak], "rcs");
    let strong = t.obj("strong.s", &data(".globl", 9), &[]);
    t.archive("strong.a", &[&strong], "rcs");
    const EXIT: &str = " mov $60, %eax\n syscall\n";
    // The common's own object reads it.
    t.obj(
        "late.s",
        &format!(".text\n.globl _start\n_start:\n mov x(%rip), %edi\n{EXIT}.comm x,4,4\n"),
        &[],
    );
    // A reference read before the common, which extracts the weak member.
    t.obj(
        "main.s",
        &format!(
            ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n.weak mark\n add $mark, %edi\n\
             {EXIT}"
        ),
        &[],
    );
    t.obj("common.s", ".comm x,4,4\n", &[]);
    // In a group, a member the common's reference pulls in on the next pass
    // finds x defined, so the weak member stays out.
    let user = t.obj(
        "user.s",
        ".text\n.globl y\ny:\n mov x(%rip), %eax\n ret\n",
        &[],
    );
    t.archive("group.a", &[&weak, &user], "rcs");
    t.obj(
        "grouped.s",
        &format!(
            ".text\n.globl _start\n_start:\n call y\n mov %eax, %edi\n.weak mark\n \
             add $mark, %edi\n{EXIT}.comm x,4,4\n"
        ),
        &[],
    );
    exits_as_in_gnu_ld(
        &t,
        &[
            (&["first.a", "late.o", "weak.a"], Some(0)),
            (&["first.a", "late.o", "strong.a"], Some(9)),
            (&["main.o", "weak.a", "common.o", "weak.a"], Some(7)),
            (
                &["--start-group", "group.a", "grouped.o", "--end-group"],
                Some(0),
            ),
        ],
    );
}

/// A common in a group whose archive provides the name defines it only for
/// what GNU ld reads after the common: a member extracted before it, from
/// an archive before the group or on the group's first pass, finds the name
/// undefined and extracts its provider.
#[test]
fn a_grouped_common_leaves_earlier_references_undefined() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    const EXIT: &str = " mov %eax, %edi\n mov $60, %eax\n syscall\n";
    // Exits with x, and with the weak member's mark, if extracted.
    t.obj(
        "main.s",
        &format!(".text\n.globl _start\n_start:\n call y\n{EXIT}"),
        &[],
    );
    t.obj(
        "marked.s",
        &format!(".text\n.globl _start\n_start:\n call y\n.weak mark\n mov $mark, %eax\n{EXIT}"),
        &[],
    );
    let user = t.obj(
        "user.s",
        ".text\n.globl y\ny:\n mov x(%rip), %eax\n ret\n",
        &[],
    );
    let strong = t.obj("strong.s", ".data\n.globl x\nx: .long 3\n", &[]);
    t.archive("lib.a", &[&user, &strong], "rcs");
    let weak = t.obj(
        "weak.s",
        ".data\n.weak x\nx: .long 5\n.globl mark\nmark = 7\n",
        &[],
    );
    t.archive("group.a", &[&user, &weak], "rcs");
    let member_common = t.obj("member-common.s", ".comm x,4,4\n", &[]);
    t.archive("commons.a", &[&member_common], "rcs");
    t.obj("common.s", ".comm x,4,4\n", &[]);
    exits_as_in_gnu_ld(
        &t,
        &[
            (
                &[
                    "main.o",
                    "lib.a",
                    "--start-group",
                    "common.o",
                    "commons.a",
                    "--end-group",
                ],
                Some(3),
            ),
            (
                &[
                    "marked.o",
                    "--start-group",
                    "group.a",
                    "common.o",
                    "--end-group",
                ],
                Some(7),
            ),
        ],
    );
}

/// An object that defines a name strongly after a late common and before
/// an archive defining it is scanned again leaves the name defined, so GNU
/// ld's rescan extracts nothing for it; one read after the rescan collides
/// with the member the rescan extracted.
#[test]
fn strong_object_before_the_rescan_keeps_a_late_common_from_upgrading() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let data =
        |value: u8| format!(".data\n.globl x\n.type x,@object\n.size x,4\nx: .long {value}\n");
    let member = t.obj("m.s", &data(9), &[]);
    t.archive("lib.a", &[&member], "rcs");
    t.obj("strong.s", &data(3), &[]);
    t.obj(
        "late.s",
        ".text\n.globl _start\n_start:\n mov x(%rip), %edi\n mov $60, %eax\n syscall\n\
         .comm x,4,4\n",
        &[],
    );
    exits_as_in_gnu_ld(
        &t,
        &[
            (&["lib.a", "late.o", "strong.o", "lib.a"], Some(3)),
            (
                &[
                    "--start-group",
                    "lib.a",
                    "late.o",
                    "strong.o",
                    "--end-group",
                ],
                Some(3),
            ),
            (&["lib.a", "late.o", "lib.a", "strong.o"], None),
        ],
    );
}

/// A member's common is upgraded only by an archive GNU ld scans after the
/// member is extracted (its own, its group's or a later one), never by one
/// it has passed for good, as in lld too.
#[test]
fn member_common_takes_no_definition_from_a_passed_archive() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let strong = t.obj("m1.s", ".data\n.globl y\ny: .long 1\n", &[]);
    t.archive("lib1.a", &[&strong], "rcs");
    // Only the member reads y, after main.o pulled it in for f.
    let common = t.obj(
        "m2.s",
        ".text\n.globl f\nf:\n mov y(%rip), %eax\n add $2, %eax\n ret\n.comm y,4,4\n",
        &[],
    );
    t.archive("lib2.a", &[&common], "rcs");
    t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n call f\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    exits_as_in_gnu_ld(
        &t,
        &[
            (&["main.o", "lib1.a", "lib2.a"], Some(2)),
            (&["main.o", "lib2.a", "lib1.a"], Some(3)),
            (
                &["main.o", "--start-group", "lib1.a", "lib2.a", "--end-group"],
                Some(3),
            ),
        ],
    );
}

/// A reference read inside a group after an archive that provides its name
/// extracts that archive's member on GNU ld's next pass over the group,
/// before anything after the group is scanned: a later archive's member
/// that another reference pulls in and that defines the name weakly does
/// not settle it first. Script `GROUP` alike.
#[test]
fn group_reference_after_its_provider_takes_it_on_the_next_pass() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let strong = t.obj("m1.s", ".data\n.globl s2\ns2: .long 4\n", &[]);
    t.archive("a1.a", &[&strong], "rcs");
    let weak = t.obj(
        "m2.s",
        ".data\n.weak s2\ns2: .long 10\n.globl s3\ns3: .long 11\n",
        &[],
    );
    t.archive("a2.a", &[&weak], "rcs");
    t.obj(
        "o7.s",
        ".text\n.globl _start\n_start:\n mov s2(%rip), %edi\n add s3(%rip), %edi\n mov $60, %eax\n \
         syscall\n",
        &[],
    );
    std::fs::write(t.path("g.ld"), "GROUP(a1.a o7.o)\n").unwrap();
    exits_as_in_gnu_ld(
        &t,
        &[
            (
                &["--start-group", "a1.a", "o7.o", "--end-group", "a2.a"],
                Some(15),
            ),
            (&["g.ld", "a2.a"], Some(15)),
            (&["a1.a", "o7.o", "a2.a"], Some(21)),
        ],
    );
}

/// Run as ld.lld, bald takes lld's provider among several archives that
/// define a name: the first on the command line, which lld's symbol table
/// keeps lazy, rather than the one GNU ld's scan reaches first.
#[test]
fn ld_lld_extracts_the_first_provider_on_the_command_line() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let foo = |value: u8| format!(".text\n.globl foo\nfoo:\n mov ${value}, %eax\n ret\n");
    let first = t.obj("f1.s", &foo(1), &[]);
    t.archive("lib1.a", &[&first], "rcs");
    let caller = t.obj("g.s", ".text\n.globl g\ng:\n jmp foo\n", &[]);
    t.archive("lib2.a", &[&caller], "rcs");
    let last = t.obj("f3.s", &foo(3), &[]);
    t.archive("lib3.a", &[&last], "rcs");
    t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n call g\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let inputs = ["main.o", "lib1.a", "lib2.a", "lib3.a"];
    let link = |linker: &Path, args: &[&str]| {
        let exe = t.path("out");
        output_ok(
            Command::new(linker)
                .current_dir(t.path(""))
                .args(["-static", "-o"])
                .arg(&exe)
                .args(args),
            "link",
        );
        run(&exe).status.code()
    };
    let grouped = [
        "main.o",
        "--start-group",
        "lib3.a",
        "lib2.a",
        "lib1.a",
        "--end-group",
    ];
    for linker in [reference_lld_path(Flavor::LdLld), bald_lld] {
        assert_eq!(link(&linker, &inputs), Some(1), "{}", linker.display());
        assert_eq!(link(&linker, &grouped), Some(3), "{}", linker.display());
    }
    // GNU ld has passed lib1.a when lib2.a's member calls foo.
    assert_eq!(link(&bald_executable(), &inputs), Some(3));
}

/// lld settles each reference as it reads it, depth first: an extracted
/// member's references, in symbol order, before the next one, and a name
/// defined by then, by an input read since or by a member extracted for
/// another reference, extracts nothing. bald run as ld.lld extracted
/// breadth first and took both providers of such a name: two strong ones
/// collided where LLD 23 links, and a weak one took the place of lld's.
#[test]
fn ld_lld_extracts_depth_first() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let def = |bind: &str, name: &str, value: u8| {
        format!(".text\n{bind} {name}\n{name}:\n mov ${value}, %eax\n ret\n")
    };
    // c.o calls b, whose member also defines a: its own call to a then
    // finds a defined.
    t.obj("a.s", &def(".globl", "a", 1), &[]);
    t.obj(
        "b.s",
        &(def(".globl", "b", 0) + &def(".globl", "a", 2)),
        &[],
    );
    t.obj("c.s", ".text\n.globl c\nc:\n call b\n jmp a\n", &[]);
    t.archive(
        "abc.a",
        &[&t.path("a.o"), &t.path("b.o"), &t.path("c.o")],
        "rcs",
    );
    // Weakly: lld's x is the member's that y pulled in first.
    t.obj("x.s", &def(".globl", "x", 3), &[]);
    t.obj("y.s", &(def(".globl", "y", 0) + &def(".weak", "x", 4)), &[]);
    t.obj("z.s", ".text\n.globl z\nz:\n call y\n jmp x\n", &[]);
    t.archive(
        "xyz.a",
        &[&t.path("x.o"), &t.path("y.o"), &t.path("z.o")],
        "rcs",
    );
    // An object after the members defines a; a member it pulls in calls a.
    t.obj("bb.s", ".text\n.globl bb\nbb:\n jmp a\n", &[]);
    t.archive("abb.a", &[&t.path("a.o"), &t.path("bb.o")], "rcs");
    t.obj(
        "late.s",
        &(".text\n.globl l\nl:\n jmp bb\n".to_string() + &def(".globl", "a", 5)),
        &[],
    );
    let main = |call: &str| {
        format!(
            ".text\n.globl _start\n_start:\n call {call}\n mov %eax, %edi\n mov $60, %eax\n syscall\n"
        )
    };
    t.obj("mc.s", &main("c"), &[]);
    t.obj("mz.s", &main("z"), &[]);
    t.obj("ml.s", &main("l"), &[]);
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let link = |linker: &Path, args: &[&str]| {
        let exe = t.path("out");
        let _ = std::fs::remove_file(&exe);
        let out = Command::new(linker)
            .current_dir(t.path(""))
            .args(["-static", "-o"])
            .arg(&exe)
            .args(args)
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| run(&exe).status.code())
            .flatten()
    };
    let cases: [(&[&str], Option<i32>); 5] = [
        (&["mc.o", "abc.a"], Some(2)),
        (
            &["mc.o", "--start-lib", "a.o", "b.o", "c.o", "--end-lib"],
            Some(2),
        ),
        (&["mz.o", "xyz.a"], Some(4)),
        (
            &["ml.o", "--start-lib", "a.o", "bb.o", "--end-lib", "late.o"],
            Some(5),
        ),
        (&["ml.o", "abb.a", "late.o"], Some(5)),
    ];
    for (args, code) in cases {
        for linker in [reference_lld_path(Flavor::LdLld), bald_lld.clone()] {
            assert_eq!(link(&linker, args), code, "{} {args:?}", linker.display());
        }
    }
}

/// A member's commons are upgraded in GNU ld's scan order: its own
/// archive's member upgrading one is extracted before a later archive's
/// member upgrading another, even where that later member also defines the
/// first name, so the two collide as in ld.bfd.
#[test]
fn member_commons_are_upgraded_in_scan_order() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let commons = t.obj("m0.s", ".data\n.comm a,8,8\n.comm b,8,8\n", &[]);
    let strong_b = t.obj("m1.s", ".data\n.globl b\nb: .long 3\n", &[]);
    t.archive("lib0.a", &[&commons, &strong_b], "rcs");
    let both = t.obj(
        "n.s",
        ".data\n.globl a\na: .long 1\n.globl b\nb: .long 5\n",
        &[],
    );
    t.archive("lib1.a", &[&both], "rcs");
    t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n mov b(%rip), %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    exits_as_in_gnu_ld(&t, &[(&["main.o", "lib0.a", "lib1.a"], None)]);
}

/// An object that defines a name strongly, read after a member with a
/// common for it is extracted and before a later archive defining it is
/// scanned, leaves the name defined, so GNU ld's scan of that archive
/// extracts nothing for it; read after the scan, it collides.
#[test]
fn strong_object_keeps_a_member_common_from_upgrading() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let common = t.obj(
        "m.s",
        ".text\n.globl f\nf:\n mov x(%rip), %eax\n ret\n.comm x,4,4\n",
        &[],
    );
    t.archive("lib.a", &[&common], "rcs");
    let data =
        |value: u8| format!(".data\n.globl x\n.type x,@object\n.size x,4\nx: .long {value}\n");
    let later = t.obj("n.s", &data(9), &[]);
    t.archive("later.a", &[&later], "rcs");
    t.obj("strong.s", &data(3), &[]);
    t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n call f\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    exits_as_in_gnu_ld(
        &t,
        &[
            (&["main.o", "lib.a", "strong.o", "later.a"], Some(3)),
            (&["main.o", "lib.a", "later.a"], Some(9)),
            (&["main.o", "lib.a", "later.a", "strong.o"], None),
        ],
    );
}

/// lld upgrades no common symbol from an archive member unless given
/// `--fortran-common`, and neither does bald run as ld.lld; GNU ld's
/// drivers do unless given `--no-fortran-common`.
#[test]
fn ld_lld_upgrades_commons_only_with_fortran_common() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "m.s",
        ".data\n.globl x\n.type x,@object\n.size x,4\nx: .long 9\n",
        &[],
    );
    t.archive("lib.a", &[&member], "rcs");
    let common = t.obj(
        "mc.s",
        ".text\n.globl f\nf:\n mov x(%rip), %eax\n ret\n.comm x,4,4\n",
        &[],
    );
    t.archive("libc.a", &[&common], "rcs");
    const EXIT: &str = " mov $60, %eax\n syscall\n";
    t.obj(
        "late.s",
        &format!(".text\n.globl _start\n_start:\n mov x(%rip), %edi\n{EXIT}.comm x,4,4\n"),
        &[],
    );
    t.obj(
        "main.s",
        &format!(".text\n.globl _start\n_start:\n call f\n mov %eax, %edi\n{EXIT}"),
        &[],
    );
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    let link = |linker: &Path, option: Option<&str>, args: &[&str]| {
        let exe = t.path("out");
        output_ok(
            Command::new(linker)
                .current_dir(t.path(""))
                .args(option)
                .args(["-static", "-o"])
                .arg(&exe)
                .args(args),
            "link",
        );
        run(&exe).status.code()
    };
    let cases: [&[&str]; 3] = [
        &["late.o", "lib.a"],
        &["lib.a", "late.o", "lib.a"],
        &["main.o", "libc.a", "lib.a"],
    ];
    for args in cases {
        for linker in [reference_lld_path(Flavor::LdLld), bald_lld.clone()] {
            let name = linker.display();
            assert_eq!(link(&linker, None, args), Some(0), "{name} {args:?}");
            let fortran = Some("--fortran-common");
            assert_eq!(link(&linker, fortran, args), Some(9), "{name} {args:?}");
            let plain = Some("--no-fortran-common");
            assert_eq!(link(&linker, plain, args), Some(0), "{name} {args:?}");
        }
        let gnu = bald_executable();
        assert_eq!(link(&gnu, None, args), Some(9), "{args:?}");
        assert_eq!(link(&gnu, Some("--no-fortran-common"), args), Some(0));
    }
}

/// Before a linker plugin compiles archive IR, bald run as ld.lld keeps the
/// IR members lld's choice extracts: the first provider on the command
/// line, as the final extraction takes too, so the plugin compiles it.
#[test]
fn ld_lld_lto_keeps_the_ir_provider_lld_extracts() {
    if !elf_x86_64_host() || !bald_test_support_dynamic::elf_dynamic::clang_llvmgold_available() {
        eprintln!("skipping: host cannot build clang LTO programs");
        return;
    }
    let t = TestDir::new();
    let compile = |name: &str, source: &str| {
        let src = t.path(name);
        std::fs::write(&src, source).unwrap();
        let object = src.with_extension("o");
        output_ok(
            Command::new("clang")
                .args(["-O2", "-flto", "-c", "-o"])
                .arg(&object)
                .arg(&src),
            "clang",
        );
        object
    };
    let main = compile(
        "main.c",
        "int bar(void);\nint main(void) { return bar(); }\n",
    );
    for (archive, source) in [
        ("lib1.a", "int foo(void) { return 1; }\n"),
        (
            "lib2.a",
            "int foo(void);\nint bar(void) { return foo(); }\n",
        ),
        ("lib3.a", "int foo(void) { return 3; }\n"),
    ] {
        let member = compile(&archive.replace(".a", ".c"), source);
        output_ok(
            Command::new("ar")
                .arg("rcs")
                .arg(t.path(archive))
                .arg(&member),
            "ar",
        );
    }
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    for linker in [reference_lld_path(Flavor::LdLld), bald_lld] {
        let exe = t.path("lto.out");
        output_ok(
            Command::new("clang")
                .args(["-flto", "-fuse-ld=lld"])
                .arg(format!("--ld-path={}", linker.display()))
                .arg("-o")
                .arg(&exe)
                .arg(&main)
                .args(["lib1.a", "lib2.a", "lib3.a"].map(|archive| t.path(archive))),
            "clang -flto -fuse-ld=lld",
        );
        assert_eq!(run(&exe).status.code(), Some(1), "{}", linker.display());
    }
}

/// Two definitions of an absolute symbol with the same value are not a
/// duplicate: GNU ld ignores the second as harmless, whatever the value, and
/// lld does so for a non-zero value. Different values stay an error, from an
/// object or from an extracted archive member. bald refused even equal ones.
#[test]
fn equal_absolute_redefinitions_are_not_duplicates() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let abs = |value: u64| format!(".globl x\n.set x, {value}\n");
    let start = ".globl _start\n_start: call y\n";
    let a5 = t.obj("a5.s", &format!("{start}{}", abs(5)), &[]);
    let a0 = t.obj("a0.s", &format!("{start}{}", abs(0)), &[]);
    let b5 = t.obj("b5.s", &abs(5), &[]);
    let b0 = t.obj("b0.s", &abs(0), &[]);
    let b7 = t.obj("b7.s", &abs(7), &[]);
    let y = |name: &str, value: u64| format!(".globl y\n{name}: .set y, 1\n{}", abs(value));
    let m5 = t.obj("m5.s", &y("m5", 5), &[]);
    let m7 = t.obj("m7.s", &y("m7", 7), &[]);
    let lib5 = t.archive("lib5.a", &[&m5], "rcs");
    let lib7 = t.archive("lib7.a", &[&m7], "rcs");
    let y1 = t.obj("y.s", ".globl y\n.set y, 1\n", &[]);
    let ld_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &ld_lld).unwrap();
    let p = |path: &PathBuf| path.to_str().unwrap().to_owned();
    // (inputs, GNU ld links, lld links, the value of x)
    let cases: [(Vec<String>, bool, bool, u64); 7] = [
        (vec![p(&a5), p(&b5), p(&y1)], true, true, 5),
        (vec![p(&a0), p(&b0), p(&y1)], true, false, 0),
        (vec![p(&a5), p(&b5), p(&y1), "-r".into()], true, true, 5),
        (vec![p(&a5), p(&lib5)], true, true, 5),
        (vec![p(&a5), p(&b7), p(&y1)], false, false, 5),
        (vec![p(&a5), p(&lib7)], false, false, 5),
        (
            vec![p(&a5), p(&b7), p(&y1), "-zmuldefs".into()],
            true,
            true,
            5,
        ),
    ];
    for (inputs, gnu_links, lld_links, value) in cases {
        let mut linkers: Vec<(&str, Command, bool, &str)> = vec![
            (
                "bald",
                Command::new(bald_executable()),
                gnu_links,
                "duplicate symbol: x",
            ),
            (
                "bald as ld.lld",
                Command::new(&ld_lld),
                lld_links,
                "duplicate symbol: x",
            ),
            (
                "LLD 23",
                Command::new(reference_lld_path(Flavor::LdLld)),
                lld_links,
                "duplicate symbol: x",
            ),
        ];
        if let Some(ld) = bald_test_support_elf::elf_script::system_ld() {
            linkers.push((
                "GNU ld",
                Command::new(ld),
                gnu_links,
                "multiple definition of `x'",
            ));
        }
        for (what, mut linker, links, message) in linkers {
            let out = t.path("out");
            let result = linker
                .env("BALD_CACHE", "off")
                .args(&inputs)
                .arg("-o")
                .arg(&out)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(
                result.status.success(),
                links,
                "{what} {inputs:?}: {stderr}"
            );
            if links {
                assert_eq!(
                    bald_test_support_elf::elf_script::symbol_value(&out, "x"),
                    Some(value),
                    "{what} {inputs:?}"
                );
            } else {
                assert!(stderr.contains(message), "{what} {inputs:?}: {stderr}");
            }
        }
    }
}

/// A script assignment of a thread-local (`st = tv;`) is a thread-local
/// itself, whose value in .symtab and .dynsym is its offset in the TLS
/// segment, and one of a COMMON (`sc = c;`) an object, as in ld.bfd and
/// ld.lld. bald wrote the thread-local's address, which a loader takes as
/// the offset (a program reading `st` from the library crashed), and gave
/// the COMMON's alias no type.
#[test]
fn script_assignments_of_thread_locals_and_commons_are_typed_as_them() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let object = t.compile(
        "tls.s",
        ".globl tv\n.type tv,@object\n.section .tdata,\"awT\",@progbits\n\
         .quad 1\ntv: .long 2\n.size tv, 4\n.comm c, 8, 8\n",
        &[],
    );
    std::fs::write(t.path("assign.ld"), "st = tv;\nsc = c;\n").unwrap();
    let script = t.path("assign.ld");
    // Each assigned symbol's value and type, in both tables.
    let symbols = |output: &Path| -> Vec<String> {
        let mut symbols: Vec<String> = readelf_stdout(&["-sW", "--dyn-syms"], output)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() == 8 && ["st", "sc"].contains(&fields[7])).then(|| {
                    let value = if fields[7] == "st" { fields[1] } else { "-" };
                    format!("{} {value} {}", fields[7], fields[3])
                })
            })
            .collect();
        symbols.sort();
        symbols
    };
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    let reference = bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld);
    for (bald, other) in [
        (bald_executable(), PathBuf::from("ld.bfd")),
        (lld, reference),
    ] {
        let mut outputs = Vec::new();
        for (name, linker) in [("bald", &bald), ("reference", &other)] {
            let output = t.path(&format!("tls-{name}.so"));
            output_ok(
                Command::new(linker)
                    .arg("-shared")
                    .arg(&object)
                    .arg(&script)
                    .arg("-o")
                    .arg(&output),
                name,
            );
            outputs.push(symbols(&output));
        }
        assert_eq!(outputs[0].len(), 4, "{:?}", outputs[0]);
        assert_eq!(outputs[0], outputs[1], "{other:?}");
    }
}

/// A linked image's `.symtab` lists its undefined globals, as lld (and GNU
/// ld and Mold) list them: imports and the references a library leaves
/// undefined, without a version; an import a copy relocation places
/// defined at its copy; one with a canonical PLT entry valued at it; an
/// undefined weak symbol weak, or local when hidden; and under
/// `--retain-symbols-file` only the ones it names. bald left them all out.
#[test]
fn linked_images_list_undefined_globals_in_symtab_like_lld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let lib = t.compile(
        "lib.s",
        ".globl lib_f, lib_d\n.type lib_f,@function\n.type lib_d,@object\n\
         .weak from_exe\nlib_f: call undef_in_lib@PLT\n mov from_exe@GOTPCREL(%rip), %rax\n ret\n\
         .data\nlib_d: .long 3\n.size lib_d, 4\n",
        &[],
    );
    let main = t.compile(
        "main.s",
        ".globl _start\n.weak wk, hw\n.hidden hw\n_start: call lib_f@PLT\n\
         mov lib_d(%rip), %eax\n mov $lib_f, %rax\n mov $wk, %rax\n mov $hw, %rax\n ret\n",
        &[],
    );
    std::fs::write(t.path("keep.txt"), "lib_f\nwk\n").unwrap();
    // Each listed symbol's binding, type, whether it is defined, its size
    // and whether it has a value.
    let symbols = |output: &Path| -> Vec<String> {
        let text = readelf_stdout(&["-sW"], output);
        let symtab = text.split("Symbol table '.symtab'").nth(1).unwrap_or("");
        let mut symbols: Vec<String> = symtab
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let named =
                    ["lib_f", "lib_d", "wk", "hw", "undef_in_lib", "from_exe"].contains(f.get(7)?);
                let defined = if f[6] == "UND" { "UND" } else { "def" };
                let value = if u64::from_str_radix(f[1], 16) == Ok(0) {
                    "0"
                } else {
                    "v"
                };
                named.then(|| format!("{} {} {} {defined} {} {value}", f[7], f[4], f[3], f[2]))
            })
            .collect();
        symbols.sort();
        symbols
    };
    let link = |linker: &Path, name: &str, args: &[&OsStr]| -> PathBuf {
        let output = t.path(name);
        output_ok(Command::new(linker).args(args).arg("-o").arg(&output), name);
        output
    };
    let keep = t.path("keep.txt");
    let mut tables = Vec::new();
    for (name, linker) in [
        ("bald", bald_executable()),
        ("lld", reference_lld_path(Flavor::LdLld)),
    ] {
        let library = link(
            &linker,
            &format!("lib{name}.so"),
            &[OsStr::new("-shared"), lib.as_os_str()],
        );
        let mut outputs = vec![symbols(&library)];
        for retain in [
            &[][..],
            &[OsStr::new("--retain-symbols-file"), keep.as_os_str()],
        ] {
            let mut args = vec![
                OsStr::new("-no-pie"),
                OsStr::new("--allow-shlib-undefined"),
                main.as_os_str(),
                library.as_os_str(),
            ];
            args.extend_from_slice(retain);
            outputs.push(symbols(&link(&linker, &format!("exe-{name}"), &args)));
        }
        tables.push(outputs);
    }
    assert_eq!(tables[0][1].len(), 4, "{:?}", tables[0]);
    assert_eq!(tables[0], tables[1]);
}

#[test]
fn archive_reader_precedes_a_late_common_with_a_later_upgrade() {
    if !elf_x86_64_host() {
        return;
    }
    let reader = ".text\n.globl reader\nreader: mov x(%rip),%eax\n ret\n";
    let three = ".data\n.globl x\n .balign 4
x: .long 3\n";
    let nine = ".data\n.globl x\n .balign 4
x: .long 9\n";
    let common = ".comm x,4,4\n";
    let line: [(&str, &[&str]); 3] = [
        ("lib.a", &[reader, three]),
        ("late.o", &[common]),
        ("s9.a", &[nine]),
    ];
    for count in [0, 300] {
        assert_eq!(
            gnu_and_bald_line_exit_codes(" call reader\n", &line, count),
            (Some(3), Some(3))
        );
    }
}

#[test]
fn weak_archive_definitions_follow_extraction_order() {
    if !elf_x86_64_host() {
        return;
    }
    let first = ".data\n.weak x\n .balign 4
x: .long 42\n.text\n.globl helper\nhelper: ret\n";
    let second = ".data\n.weak x\n .balign 4
x: .long 3\n.text\n.globl reader\nreader: call helper\n mov x(%rip),%eax\n ret\n";
    for count in [0, 300] {
        assert_eq!(
            gnu_and_bald_exit_codes(
                " call reader\n",
                &[("lib.a", &[first, second])],
                false,
                count
            ),
            (Some(3), Some(3))
        );
        assert_eq!(
            gnu_and_bald_exit_codes(
                " call reader\n call helper\n call reader\n",
                &[("lib.a", &[first, second])],
                false,
                count
            ),
            (Some(42), Some(42))
        );
    }
}

#[test]
fn archive_map_does_not_revisit_a_defined_name_after_it_becomes_common() {
    if !elf_x86_64_host() {
        return;
    }
    let weak = ".data\n.weak x\n .balign 4
x: .long 3\n";
    let strong = ".data\n.globl x\n .balign 4
x: .long 9\n";
    let reader = ".comm x,4,4\n.text\n.globl reader\nreader: mov x(%rip),%eax\n ret\n";
    for count in [0, 300] {
        let line: [(&str, &[&str]); 2] = [("weak.o", &[weak]), ("lib.a", &[strong, reader])];
        assert_eq!(
            gnu_and_bald_line_exit_codes(" call reader\n", &line, count),
            (Some(0), Some(0))
        );
        let line: [(&str, &[&str]); 2] = [("weak.o", &[weak]), ("lib.a", &[reader, strong])];
        assert_eq!(
            gnu_and_bald_line_exit_codes(" call reader\n", &line, count),
            (Some(9), Some(9))
        );
    }
}

#[test]
fn ld_lld_weak_archive_definitions_follow_reference_extraction() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let helper = t.obj(
        "helper.s",
        ".data\n.weak x\nx: .long 42\n.text\n.globl helper\nhelper: ret\n",
        &[],
    );
    let reader = t.obj("reader.s", ".data\n.weak x\nx: .long 3\n.text\n.globl reader\nreader: call helper\n mov x(%rip),%eax\n ret\n", &[]);
    t.archive("weak.a", &[&helper, &reader], "rcs");
    let bald_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &bald_lld).unwrap();
    for (calls, expected) in [
        ("call reader", 3),
        ("call reader\n call helper\n call reader", 42),
    ] {
        let main = t.obj(
            "start.s",
            &format!(
                ".text\n.globl _start\n_start:\n {calls}\n mov %eax,%edi\n mov $60,%eax\n syscall\n"
            ),
            &[],
        );
        for linker in [reference_lld_path(Flavor::LdLld), bald_lld.clone()] {
            let exe = t.path("out");
            let out = Command::new(&linker)
                .args(["-static", "-o"])
                .arg(&exe)
                .arg(&main)
                .arg(t.path("weak.a"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}: {}",
                linker.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                run(&exe).status.code(),
                Some(expected),
                "{}",
                linker.display()
            );
        }
    }
}

fn check_in_sweep_providers(main: &str) {
    let a = ".text\n.globl a\na:\n jmp b\n";
    let c = ".text\n.globl c\nc:\n jmp x\n";
    let x = |bind: &str, value: u8| format!(".text\n{bind} x\nx:\n mov ${value}, %eax\n ret\n");
    for bind in [".weak", ".globl"] {
        let first = x(bind, 1);
        let b = format!(".text\n.globl b\nb:\n ret\n{}", x(bind, 2));
        let archives: [(&str, &[&str]); 1] = [("lib0.a", &[&first, a, &b, c])];
        for count in [0, 300] {
            let codes = gnu_and_bald_exit_codes(main, &archives, false, count);
            assert_eq!(codes, (Some(2), Some(2)), "{bind} {count} references");
        }
    }
}

fn static_reference_pair(t: &TestDir) -> (PathBuf, PathBuf) {
    let gnu = t.path("gnu.out");
    output_ok(
        Command::new("ld")
            .args(["-static", "-o"])
            .arg(&gnu)
            .args(&t.objects),
        "ld",
    );
    let (exe, output) = t.link(&["-static"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    (gnu, exe)
}

/// ld.lld does not count an R_*_NONE as a reference that makes an undefined
/// symbol an error (ARM exidx names `__aeabi_unwind_cpp_pr0` this way); GNU
/// ld does, and any other relocation to the name still does in both.
#[test]
fn ld_lld_ignores_undefined_symbols_named_only_by_r_none() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let start = ".globl _start\n_start: ret\n.globl nosuch\n.reloc ., R_X86_64_NONE, nosuch\n";
    let none = t.obj("none.s", start, &[]);
    let abs = t.obj(
        "abs.s",
        &format!("{start}.reloc ., R_X86_64_64, nosuch\n"),
        &[],
    );
    let bald_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &bald_lld).unwrap();
    for (linker, object, ok) in [
        (&bald_lld, &none, true),
        (&bald_lld, &abs, false),
        (&bald_executable(), &none, false),
    ] {
        let out = Command::new(linker)
            .args(["-static", "-o"])
            .arg(t.path("out"))
            .arg(object)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), ok, "{}: {stderr}", linker.display());
        if !ok {
            assert!(stderr.contains("undefined symbol: nosuch"), "{stderr}");
        }
    }
}

/// Only a strong data definition with file contents takes a name over from
/// a regular COMMON (GNU ld's `_bfd_elf_merge_symbol`), so only such a
/// definition makes an `--as-needed` library needed for it; a weak, function
/// or `.bss` definition leaves the library out, as GNU ld does.
#[test]
fn as_needed_libraries_answer_a_common_only_with_strong_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj(
        "start.s",
        ".globl _start\n_start: ret\n.comm cvar,4,4\n",
        &[],
    );
    for (name, source, needed) in [
        (
            "libdata.so",
            ".data\n.globl cvar\n.type cvar,@object\ncvar: .long 7\n",
            true,
        ),
        (
            "libweak.so",
            ".data\n.weak cvar\n.type cvar,@object\ncvar: .long 9\n",
            false,
        ),
        (
            "libfunc.so",
            ".text\n.globl cvar\n.type cvar,@function\ncvar: ret\n",
            false,
        ),
        (
            "libbss.so",
            ".bss\n.globl cvar\n.type cvar,@object\ncvar: .zero 4\n",
            false,
        ),
    ] {
        let object = t.obj(&format!("{name}.s"), source, &[]);
        let library = t.path(name);
        output_ok(
            Command::new(bald_executable())
                .args(["-shared", "-o"])
                .arg(&library)
                .arg(&object),
            name,
        );
        let exe = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .arg("-o")
                .arg(&exe)
                .arg(&start)
                .arg("--as-needed")
                .arg(&library),
            &format!("link with {name}"),
        );
        let dynamic = readelf_stdout(&["-dW"], &exe);
        assert_eq!(dynamic.contains(name), needed, "{name}:\n{dynamic}");
    }
}
