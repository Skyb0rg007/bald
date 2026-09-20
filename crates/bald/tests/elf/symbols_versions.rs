#![cfg(not(windows))]

//! ELF end-to-end tests: symbols versions.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_elf::elf_debug::*;
use bald_test_support_elf::elf_fixtures::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[test]
fn defsym_injects_absolute_symbol() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --defsym name=value injects an absolute (SHN_ABS) symbol a program can
    // reference at link time.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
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
    let out = Command::new("cc")
        .args(["-O2", "-fno-pic", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = t.path("ds.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&obj)
        // GNU resolves a forward multi-hop chain ending in an absolute
        // assignment; the parser stores absolute and alias assignments
        // separately, so resolution must still reach a fixed point.
        .args([
            "-Wl,--defsym=cfg=middle_cfg",
            "-Wl,--defsym=middle_cfg=base_cfg",
            "-Wl,--defsym=base_cfg=0x40000",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "v=0x40000\n");
    assert_eq!(res.status.code(), Some(66));
}

#[test]
fn defsym_aliases_one_symbol_to_another() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --defsym alias=target defines `alias` sharing `target`'s address, so a
    // reference to `alias` reaches `target`'s definition (function or data).
    // bald previously only accepted an absolute-integer RHS.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(
        t.path("da.c"),
        "int real_func(void){ return 77; }\nint real_data = 42;\n",
    )
    .unwrap();
    std::fs::write(t.path("dm.c"),
        "extern int alias_func(void);\nextern int alias_data;\nint main(void){ return alias_func() + alias_data - 119; }\n").unwrap();
    let obj = |n: &str| -> PathBuf {
        let o = t.path(n).with_extension("o");
        assert!(
            Command::new("gcc")
                .args(["-O2", "-fno-pic", "-c"])
                .arg(t.path(n))
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap()
                .status
                .success()
        );
        o
    };
    let (ao, mo) = (obj("da.c"), obj("dm.c"));
    let exe = t.path("da.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&mo)
        .arg(&ao)
        // A multi-hop section-symbol alias chain, listed from its defined
        // target outward (GNU's section-valued expression order).
        .args([
            "-Wl,--defsym,middle_data=real_data",
            "-Wl,--defsym,middle_func=real_func",
            "-Wl,--defsym,alias_func=middle_func",
            "-Wl,--defsym,alias_data=middle_data",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "defsym alias link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0)); // 77 + 42 - 119 == 0

    // Aliasing to an undefined target is a clear error.
    let bad = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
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
    // --allow-multiple-definition turns the duplicate-symbol error into taking
    // the first definition, matching ld.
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
        let route = t.path(&format!("route-{workers}"));
        std::fs::create_dir(&route).unwrap();
        let exe = t.path(&format!("cycle-{workers}"));
        let output = Command::new(bald_test_support_base::bald_executable())
            .env("BALD_CACHE", "off")
            .env("BALD_ROUTE_DIR", &route)
            .arg("--no-fork")
            .arg(format!("--threads={workers}"))
            .arg("-o")
            .arg(&exe)
            .args([&main, &a, &b, &a])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(42));
        let records: Vec<_> = std::fs::read_dir(&route).unwrap().collect();
        assert_eq!(records.len(), 1);
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(records[0].as_ref().unwrap().path()).unwrap())
                .unwrap();
        // The large foo member shares its mapping; tiny baz is independently
        // read into two buffers and is conservatively kept twice.
        assert_eq!(record["expanded"]["units"], 5);
        let bytes = std::fs::read(&exe).unwrap();
        if let Some(prior) = &prior {
            assert_eq!(prior, &bytes);
        }
        prior = Some(bytes);
    }
    let duplicate = Command::new(bald_test_support_base::bald_executable())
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --wrap=foo redirects undefined references to foo → __wrap_foo, and
    // __real_foo → foo, without touching definitions. The wrapper calls the
    // real target through __real_foo.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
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
    let bdir = bald_as_ld(&t);
    let exe = t.path("w.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(t.path("wm.o"))
        .arg(t.path("wt.o"))
        .arg(t.path("ww.o"))
        .arg("-Wl,--wrap=real_target")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=1010\n");
    assert_eq!(res.status.code(), Some(55));
}

#[test]
fn wrap_real_reference_extracts_archive_member() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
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
    let bdir = bald_as_ld(&t);
    let exe = t.path("wra.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(t.path("wra-main.o"))
        .arg(t.path("wra-wrap.o"))
        .arg(&real_archive)
        .arg("-Wl,--wrap=wrapped_archive_target")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=1010\n");
    assert_eq!(res.status.code(), Some(56));
}

#[test]
fn nondefault_dso_symbol_does_not_satisfy_unversioned_archive_reference() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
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
    let built = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&compat)
        .arg(t.path("compat.c"))
        .arg(format!(
            "-Wl,--version-script={}",
            t.path("compat.map").display()
        ))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let dynsyms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&compat)
        .output()
        .unwrap();
    let dynsyms = String::from_utf8_lossy(&dynsyms.stdout);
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
    let bdir = bald_as_ld(&t);
    let exe = t.path("choice.out");
    let linked = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(t.path("choice-main.o"))
        .arg(&real_archive)
        .arg(&compat)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "r=10\n");
    assert_eq!(res.status.code(), Some(57));
}

#[test]
fn version_script_filters_and_versions_exports() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A --version-script should (1) hide symbols matched by `local:` from the
    // dynamic symbol table, and (2) tag exported symbols with the named version
    // (verdef), so a consumer records `sym@VER` and the two toolchains
    // interoperate.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let libsrc = t.path("vl.c");
    std::fs::write(
        &libsrc,
        "int public_api(int x){return x+1;}\nint internal_helper(int x){return x*2;}\n",
    )
    .unwrap();
    let libobj = t.path("vl.o");
    let out = Command::new("cc")
        .args(["-O2", "-fpic", "-c", "-o"])
        .arg(&libobj)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let script = t.path("v.map");
    std::fs::write(
        &script,
        "LIBV_1.0 {\n global: public_api;\n local: *;\n};\n",
    )
    .unwrap();
    let libso = t.path("vl.so");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fpic", "-o"])
        .arg(&libso)
        .arg(&libobj)
        .arg(format!("-Wl,--version-script={}", script.display()))
        .args(["-Wl,-soname,vl.so"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // internal_helper must not appear in the dynamic symbol table; public_api
    // must appear tagged with the version.
    let ds = Command::new(readelf())
        .args(["--dyn-syms"])
        .arg(&libso)
        .output()
        .unwrap();
    let ds = String::from_utf8_lossy(&ds.stdout);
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
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-o"])
        .arg(&uexe)
        .arg(&usrc)
        .arg(&libso)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "consumer: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let need = Command::new(readelf())
        .args(["-V"])
        .arg(&uexe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&need.stdout).contains("LIBV_1.0"),
        "consumer did not record the version dependency"
    );
    let dir = t.dir.path().to_str().unwrap();
    let res = Command::new(&uexe)
        .env("LD_LIBRARY_PATH", dir)
        .output()
        .unwrap();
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
    let bdir = bald_as_ld(&t);
    let source = t.path("cpp-version.cc");
    std::fs::write(
        &source,
        "namespace ns { int visible(int x){return x+1;} int hidden(int x){return x-1;} }\n",
    )
    .unwrap();
    let object = t.path("cpp-version.o");
    let compiled = Command::new("c++")
        .args(["-O2", "-fpic", "-c", "-o"])
        .arg(&object)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let script = t.path("cpp-version.map");
    std::fs::write(
        &script,
        "CPP_1 { global: extern \"C++\" { ns::visible*; }; local: *; };\n",
    )
    .unwrap();
    let library = t.path("libcpp-version.so");
    let linked = Command::new("c++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-o"])
        .arg(&library)
        .arg(&object)
        .arg(format!("-Wl,--version-script={}", script.display()))
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let symbols = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&library)
        .output()
        .unwrap();
    let symbols = String::from_utf8_lossy(&symbols.stdout);
    assert!(symbols.contains("_ZN2ns7visibleEi@@CPP_1"), "{symbols}");
    assert!(!symbols.contains("_ZN2ns6hiddenEi"), "{symbols}");
}

#[test]
fn whole_archive_forces_unreferenced_members() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --whole-archive pulls in every member of the bracketed archive even when
    // nothing references it (so its constructors run), while --no-whole-archive
    // returns following archives to on-demand extraction.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
        return;
    }
    let mut t = TestDir::new();
    // Member with a constructor and an otherwise-unreferenced function.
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&main_src)
        .arg("-Wl,--whole-archive")
        .arg(&lib)
        .arg("-Wl,--no-whole-archive")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    // The constructor from the unreferenced member must have run.
    assert_eq!(String::from_utf8_lossy(&res.stdout), "ctor\nu=10\n");
    assert_eq!(res.status.code(), Some(0));
}

#[test]
fn rpath_and_cross_dso_exceptions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Two things at once: (1) -rpath emits DT_RUNPATH so the loader finds a
    // library by path with no LD_LIBRARY_PATH, and (2) a C++ exception thrown
    // inside a bald-built shared library unwinds across the DSO boundary into a
    // handler in the bald-linked executable (the unwinder walks the .so's
    // PT_GNU_EH_FRAME that bald produced).
    if !glibc_static_available() {
        eprintln!("skipping: glibc/g++ not available");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-fpic", "-shared", "-fvisibility=hidden", "-o"])
        .arg(&libso)
        .arg(&libsrc)
        .args(["-Wl,-soname,libx.so"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "lib: {}",
        String::from_utf8_lossy(&out.stderr)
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
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-o"])
        .arg(&exe)
        .arg(&appsrc)
        .args(["-L", dir, "-lx", &format!("-Wl,-rpath,{dir}")])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "app: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // DT_RUNPATH must be present and point at the library directory.
    let rd = Command::new(readelf())
        .args(["-d"])
        .arg(&exe)
        .output()
        .unwrap();
    let rd = String::from_utf8_lossy(&rd.stdout);
    assert!(
        rd.contains("RUNPATH") && rd.contains(dir),
        "no DT_RUNPATH:\n{rd}"
    );

    // Run from an unrelated cwd with no LD_LIBRARY_PATH: only DT_RUNPATH can
    // locate libx.so.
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Regression: at -O2 -no-pie, GCC emits the std::function invoker/manager
    // thunk pointers into a SHF_MERGE `.rodata.cst8` section whose 8-byte
    // entries are each filled by an R_X86_64_64 against .text. bald treated
    // `.rodata.cst8` as content-mergeable and its merge path drops the
    // section's relocations, so the invoker pointer was written as 0 and
    // calling the std::function jumped to null. A mergeable section that
    // carries relocations must be kept as an ordinary section.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/g++ not available");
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
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-no-pie", "-fno-pic", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "f=49 g=123\n");
    assert_eq!(res.status.code(), Some(55));
}

#[test]
fn dynamic_link_against_own_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Build a .so with the system toolchain, link against it with bald via
    // -L/-l, run with LD_LIBRARY_PATH: exercises soname/DT_NEEDED for a
    // non-system library plus data imports both direct (COPY) and
    // GOT-mediated (GLOB_DAT).
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(out.status.success());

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
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lown"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&res.stdout), "lib_data = 40\n");
    assert_eq!(res.status.code(), Some(40));
}

#[test]
fn versioned_copy_relocation_keeps_provider_version() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
        return;
    }

    // A COPY relocation is an executable definition, but it still inherits
    // the provider DSO's symbol version. The synthetic `name@version` lookup
    // key must not leak out as a second, unversioned dynsym alias.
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
    let built = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(t.path("versioned-copy.c"))
        .arg(format!(
            "-Wl,--version-script={}",
            t.path("versioned-copy.map").display()
        ))
        .arg("-Wl,-soname,libversioned-copy.so")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );

    std::fs::write(
        t.path("versioned-copy-main.c"),
        r#"
extern long feature_data;
extern int verify(long);
int main(void) {
    if (feature_data != 35) return 2;
    feature_data = 71;
    return verify(71);
}
"#,
    )
    .unwrap();
    let exe = t.path("versioned-copy.out");
    let bdir = bald_as_ld(&t);
    let linked = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-fno-pic", "-o"])
        .arg(&exe)
        .arg(t.path("versioned-copy-main.c"))
        .arg(&so)
        .arg("-Wl,-rpath,$ORIGIN")
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    let dynsyms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(dynsyms.status.success());
    let dynsyms = String::from_utf8_lossy(&dynsyms.stdout);
    let feature_rows: Vec<_> = dynsyms
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(7)
                .is_some_and(|name| name.split('@').next() == Some("feature_data"))
        })
        .collect();
    assert_eq!(
        feature_rows.len(),
        1,
        "COPY symbol emitted more than once:\n{dynsyms}"
    );
    assert_eq!(
        feature_rows[0].split_whitespace().nth(7),
        Some("feature_data@PROBE_1"),
        "COPY symbol lost its provider version:\n{dynsyms}"
    );

    let relocs = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let relocs = String::from_utf8_lossy(&relocs.stdout);
    assert!(
        relocs.contains("R_X86_64_COPY") && relocs.contains("feature_data@PROBE_1"),
        "missing versioned COPY relocation:\n{relocs}"
    );

    let versions = Command::new(readelf())
        .arg("-V")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(versions.status.success());
    let versions = String::from_utf8_lossy(&versions.stdout);
    assert!(versions.contains("PROBE_1"), "missing verneed:\n{versions}");
    assert!(
        versions.contains("libversioned-copy.so"),
        "wrong verneed provider:\n{versions}"
    );

    // Requesting the same default version explicitly reverses the two DSO
    // lookup keys: `feature_data@PROBE_1` is now the resolved key and
    // `feature_data` is its base-name index. The latter still must not be
    // mistaken for a real same-address alias.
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
    let linked = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-fno-pic", "-o"])
        .arg(&explicit)
        .arg(t.path("versioned-copy-explicit.c"))
        .arg(&so)
        .arg("-Wl,-rpath,$ORIGIN")
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(run(&explicit).status.code(), Some(0));
    let explicit_dynsyms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&explicit)
        .output()
        .unwrap();
    let explicit_dynsyms = String::from_utf8_lossy(&explicit_dynsyms.stdout);
    let explicit_feature_rows: Vec<_> = explicit_dynsyms
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(7)
                .is_some_and(|name| name.split('@').next() == Some("feature_data"))
        })
        .collect();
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
        // Reverse references relative to provider order: COPY records need not
        // be sorted by global ID. Check every value, rather than a checksum.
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
        let built = Command::new("cc")
            .args(["-shared", "-nostdlib", "-o"])
            .arg(&so)
            .arg(libobj)
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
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
            for _ in 0..if flags.contains(&"--incremental") {
                2
            } else {
                1
            } {
                let linked = Command::new(bald_test_support_base::bald_executable())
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
                let relocs = Command::new(readelf())
                    .arg("-rW")
                    .arg(&exe)
                    .output()
                    .unwrap();
                assert!(relocs.status.success());
                assert_eq!(
                    String::from_utf8_lossy(&relocs.stdout)
                        .matches("R_X86_64_COPY")
                        .count(),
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

    // Without DT_SONAME, ELF specifies that DT_NEEDED contains the input name
    // verbatim. This includes both a leading `./` and directory components.
    let mut t = TestDir::new();
    std::fs::write(t.path("naked.c"), "int probe(void) { return 7; }\n").unwrap();
    let so = t.path("libnaked.so");
    let built = Command::new("gcc")
        .args(["-shared", "-fpic", "-nostdlib", "-o"])
        .arg(&so)
        .arg(t.path("naked.c"))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let dso_dynamic = Command::new(readelf())
        .args(["-dW"])
        .arg(&so)
        .output()
        .unwrap();
    assert!(dso_dynamic.status.success());
    assert!(
        !String::from_utf8_lossy(&dso_dynamic.stdout).contains("(SONAME)"),
        "test DSO unexpectedly has a SONAME"
    );

    t.compile(
        "needed-path.s",
        r#"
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
"#,
        &[],
    );

    let link = |output: &str, inputs: &[&str]| {
        let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
            .current_dir(t.dir.path())
            .args(["-o", output, "-e", "_start", "-dynamic-linker"])
            .arg(interpreter)
            .args(["-rpath", "$ORIGIN", "needed-path.o"])
            .args(inputs)
            .output()
            .unwrap();
        assert!(
            linked.status.success(),
            "{}",
            String::from_utf8_lossy(&linked.stderr)
        );
        t.path(output)
    };

    let relative = link("relative-needed.out", &["./libnaked.so"]);
    let relative_dynamic = Command::new(readelf())
        .args(["-dW"])
        .arg(&relative)
        .output()
        .unwrap();
    let relative_dynamic = String::from_utf8_lossy(&relative_dynamic.stdout);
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
    let absolute_dynamic = Command::new(readelf())
        .args(["-dW"])
        .arg(&absolute)
        .output()
        .unwrap();
    let absolute_dynamic = String::from_utf8_lossy(&absolute_dynamic.stdout);
    assert!(
        absolute_dynamic.contains(&format!("Shared library: [{absolute_name}]")),
        "absolute input identity was not preserved:\n{absolute_dynamic}"
    );
    assert_eq!(run(&absolute).status.code(), Some(0));

    let searched = link("searched-needed.out", &["-L", ".", "-lnaked"]);
    let searched_dynamic = Command::new(readelf())
        .args(["-dW"])
        .arg(&searched)
        .output()
        .unwrap();
    let searched_dynamic = String::from_utf8_lossy(&searched_dynamic.stdout);
    assert!(
        searched_dynamic.contains("Shared library: [libnaked.so]"),
        "-l search leaked its resolved filesystem path:\n{searched_dynamic}"
    );
    assert_eq!(run(&searched).status.code(), Some(0));
}

#[test]
fn dynamic_list_and_export_dynamic_symbol_are_different_options() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Both families name symbols that must stay interposable. Only
    // --dynamic-list* also binds everything *unlisted* locally, and an
    // explicit list of either family replaces the implicit "data is exempt"
    // rule -Bsymbolic-functions carries — even a list matching nothing.
    // Every expectation here was measured against GNU ld.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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

    // DF_SYMBOLIC is all-or-nothing at the loader, so a library carrying
    // exceptions must not advertise it: the loader would bind those locally too.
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Two things the plugin's view cannot see on its own. A --defsym alias
    // names a definition nothing else references, and the alias is resolved
    // long after resolutions are reported, so an IR target left IR-only is
    // gone before the alias can be built. And --exclude-libs is decided from
    // the defining file's `archive.a(member.o)` name, which the plugin's
    // regenerated objects do not carry, so the exclusion silently stopped
    // applying to IR members.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("dsx.c");
    std::fs::write(
        &src,
        "int aliased(void) { return 7; }\nint main(void) { return 0; }\n",
    )
    .unwrap();
    let object = t.path("dsx.o");
    let out = Command::new("gcc")
        .args(["-O2", "-flto", "-fno-fat-lto-objects", "-c", "-o"])
        .arg(&object)
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success());
    let exe = t.path("dsx.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .arg(&object)
        .arg("-Wl,--defsym=alias_for_aliased=aliased")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the plugin deleted a --defsym target:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // --exclude-libs over an archive of IR.
    let libsrc = t.path("exlib.c");
    std::fs::write(&libsrc, "int archive_api(void) { return 3; }\n").unwrap();
    let libobj = t.path("exlib.o");
    let out = Command::new("gcc")
        .args(["-O2", "-flto", "-fno-fat-lto-objects", "-fpic", "-c", "-o"])
        .arg(&libobj)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(out.status.success());
    let archive = t.path("libexcluded.a");
    assert!(
        Command::new("ar")
            .arg("rcs")
            .arg(&archive)
            .arg(&libobj)
            .output()
            .unwrap()
            .status
            .success()
    );
    let mainsrc = t.path("exmain.c");
    std::fs::write(
        &mainsrc,
        "extern int archive_api(void);\nint own_api(void) { return 4; }\n\
         int main(void) { return archive_api() + own_api() - 7; }\n",
    )
    .unwrap();
    let exe = t.path("exmain.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .arg(&archive)
        .args(["-Wl,--export-dynamic", "-Wl,--exclude-libs,libexcluded.a"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&syms.stdout);
    let exported = |name: &str| {
        text.lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.len() >= 8 && f[7] == name && f[6] != "UND"
        })
    };
    assert!(
        exported("own_api"),
        "--export-dynamic must still export the executable's own symbols:\n{text}"
    );
    assert!(
        !exported("archive_api"),
        "--exclude-libs must survive the plugin regenerating the member:\n{text}"
    );
    assert_eq!(Command::new(&exe).output().unwrap().status.code(), Some(0));
}

#[test]
fn referenced_weak_undefined_symbols_stay_bindable() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // `__gmon_start__` and the `_ITM_*` hooks are weak undefined references
    // in crtbegin: nothing defines them at link time, and the program checks
    // at RUNTIME whether anything did. Resolving them to zero and dropping
    // them from .dynsym made that check permanently false — a preloaded
    // definition was ignored where GNU ld's output called it. Each now gets a
    // WEAK/UND dynsym entry and a GLOB_DAT slot for the loader to fill.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gcc(&["-fPIC", "-shared", "-o", "hook.so", "hook.c"]);
    gcc(&["-o", "prog.out", "main.c"]);

    let dyn_syms = Command::new(readelf())
        .args(["--dyn-syms", "-W", "prog.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let dyn_syms = String::from_utf8_lossy(&dyn_syms.stdout);
    assert!(
        dyn_syms.contains("__gmon_start__"),
        "the hook is not in .dynsym, so nothing can ever bind it:\n{dyn_syms}"
    );
    let relocs = Command::new(readelf())
        .args(["-rW", "prog.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&relocs.stdout).contains("__gmon_start__"),
        "no dynamic relocation fills the hook's slot"
    );

    // The behaviour those two facts exist for.
    let preloaded = Command::new(t.path("prog.out"))
        .env("LD_PRELOAD", t.path("hook.so"))
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&preloaded.stderr).contains("HOOK"),
        "a preloaded definition of the weak hook was not called"
    );
    assert_eq!(preloaded.status.code(), Some(0));

    // The undefined declaration's ELF type is loader-facing metadata too.
    // A weak function reference used through a relocation must remain FUNC;
    // NOTYPE differs observably from GNU and from the input symbol table.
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
    let typed_weak = Command::new(readelf())
        .args(["--dyn-syms", "-W", "typed-weak.so"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let typed_weak = String::from_utf8_lossy(&typed_weak.stdout);
    let typed_weak = typed_weak
        .lines()
        .find(|line| line.ends_with(" typed_weak"))
        .expect("typed weak import missing from .dynsym");
    assert!(typed_weak.contains(" FUNC "));
    assert!(typed_weak.contains(" WEAK "));
    assert!(typed_weak.contains(" UND "));

    // A static link has no loader to ask, and must be unaffected.
    gcc(&["-static", "-o", "static.out", "main.c"]);
    assert_eq!(
        Command::new(t.path("static.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn dynamic_tags_match_gnu_for_relacount_flags_and_debug() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // Three loader-facing tags Bald was not emitting the way GNU ld does.
    // DT_RELACOUNT lets the loader run the leading relative relocations in a
    // tight loop, and it can only be published if those entries come FIRST.
    // DF_1_NOW repeats BIND_NOW in the word hardening scanners read. DT_DEBUG
    // is the loader's r_debug slot in a main program and does not belong in a
    // shared library.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gcc(&["-fPIC", "-shared", "-o", "libx.so", "lib.c"]);
    gcc(&["-o", "prog.out", "main.c", "-Wl,-z,now"]);

    let dynamic = |file: &str| -> String {
        let out = Command::new(readelf())
            .args(["-dW", file])
            .current_dir(t.path(""))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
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

    // The count is a promise about ORDER: the loader runs that many entries
    // without checking their type.
    let relocs = Command::new(readelf())
        .args(["-rW", "prog.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let relocs = String::from_utf8_lossy(&relocs.stdout);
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
    assert_eq!(
        Command::new(t.path("prog.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn relocatable_debug_info_follows_the_surviving_comdat_copy() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // Two units including the same inline function each carry debug info
    // describing their own COMDAT copy. One copy loses the election, and its
    // debug references have to follow the winner: neutralizing them is a
    // FINAL link's rule, and applying it in a partial spent the addresses —
    // `.debug_addr` came out of the final link with zero entries where an
    // inline function's address belonged. `.eh_frame` is the opposite case
    // and must still be neutralized, or the next link sees two FDEs for one
    // function and refuses the image.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
        let out = Command::new("g++")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O2", "-g"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gxx(&["-c", "-o", "d1.o", "d1.cc"]);
    gxx(&["-c", "-o", "d2.o", "d2.cc"]);
    gxx(&["-r", "-nostdlib", "-o", "stage.o", "d1.o", "d2.o"]);

    // No debug relocation may be neutralized: the winning copy is there to
    // point at. (.eh_frame legitimately still has one, so this looks only at
    // the debug tables.)
    let relocs = Command::new(readelf())
        .args(["-rW", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let relocs = String::from_utf8_lossy(&relocs.stdout);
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

    // And the addresses survive into the executable.
    gxx(&["-no-pie", "-o", "staged.out", "main.cc", "stage.o"]);
    let dump = Command::new(readelf())
        .args(["--debug-dump=addr", "staged.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let dump = String::from_utf8_lossy(&dump.stdout);
    let zeros = dump
        .lines()
        .filter(|l| l.trim_end().ends_with("0000000000000000"))
        .count();
    assert_eq!(zeros, 0, "the address table kept null entries:\n{dump}");
    assert_eq!(
        Command::new(t.path("staged.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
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
        let built = Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&input)
            .arg(format!("-Wl,-soname,lib{prefix}.so"))
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let symbols = Command::new(readelf())
            .args(["--dyn-syms", "-W"])
            .arg(&so)
            .output()
            .unwrap();
        assert!(symbols.status.success());
        let text = String::from_utf8_lossy(&symbols.stdout);
        let address = text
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
    let bdir = bald_as_ld(&t);
    let linked = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-fno-pic", "-o"])
        .arg(&exe)
        .arg(&main)
        .args(&libraries)
        .args(["-Wl,-rpath,$ORIGIN", "-Wl,--hash-style=both"])
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}
