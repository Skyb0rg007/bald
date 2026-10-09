//! Dynamic-section and dynamic-symbol layout details matched to GNU ld and
//! lld: copy-relocation slots, dynamic flags, symbolic binding.

use super::*;
use bald_test_support_dynamic::driver::with_bald_in_dir;

fn write(t: &TestDir, name: &str, source: &str) {
    std::fs::write(t.path(name), source).unwrap();
}

/// The `--dyn-syms` value of the defined symbol `name`.
fn dynsym_value(image: &Path, name: &str) -> u64 {
    let syms = readelf_stdout(&["--dyn-syms", "-W"], image);
    let line = syms
        .lines()
        .find(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() >= 8 && fields[7] == name && fields[6] != "UND"
        })
        .unwrap_or_else(|| panic!("{name} not defined:\n{syms}"));
    u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
}

/// Run `exe` in the test directory, where its `./lib*.so` needs live.
fn run_in(t: &TestDir, exe: &Path) -> Output {
    Command::new(exe)
        .current_dir(t.dir.path())
        .output()
        .unwrap()
}

#[test]
fn copy_relocated_data_keeps_its_shared_library_alignment() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    // A copy keeps the alignment of the library's section, capped by the
    // trailing zeros of the definition's address (lld): a 64-byte vector
    // and a page-aligned buffer, which a fixed 16/32 broke.
    let t = TestDir::new();
    write(
        &t,
        "al.c",
        "int pad1 = 1;\n__attribute__((aligned(64))) float v[16] = {1};\n\
         __attribute__((aligned(4096))) char page[4096] = {2};\n",
    );
    write(
        &t,
        "ale.c",
        "extern int pad1; extern char page[4096]; extern float v[16];\n\
         int main(void) { return pad1 + page[0] + (int)v[0] - 4; }\n",
    );
    with_bald_in_dir(&t, "gcc", &["-shared", "-fPIC", "al.c", "-o", "libal.so"]);
    with_bald_in_dir(
        &t,
        "gcc",
        &["-no-pie", "-fno-pic", "ale.c", "-o", "ale", "./libal.so"],
    );
    let exe = t.path("ale");
    assert_eq!(run_in(&t, &exe).status.code(), Some(0));
    let relocs = readelf_stdout(&["-rW"], &exe);
    assert_eq!(relocs.matches("R_X86_64_COPY").count(), 3, "{relocs}");
    assert_eq!(dynsym_value(&exe, "v") % 64, 0, "v lost its alignment");
    assert_eq!(
        dynsym_value(&exe, "page") % 4096,
        0,
        "page lost its alignment"
    );
}

#[test]
fn symbolic_binding_variants_match_lld() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    // libpre.so, preloaded, defines all four names returning 2. What the
    // library sees is 1 for a reference bound inside it and 2 for one the
    // loader interposed: -Bsymbolic-non-weak* keep WEAK definitions
    // interposable, and -Bno-symbolic cancels an earlier -Bsymbolic*.
    let t = TestDir::new();
    write(
        &t,
        "lib.c",
        "#include <stdio.h>\nint fn(void){return 1;}\n\
         __attribute__((weak)) int wfn(void){return 1;}\nint dat = 1;\n\
         __attribute__((weak)) int wdat = 1;\n\
         void report(void){printf(\"%d %d %d %d\\n\", fn(), wfn(), dat, wdat);}\n",
    );
    write(
        &t,
        "pre.c",
        "int fn(void){return 2;} int wfn(void){return 2;} int dat = 2; int wdat = 2;\n",
    );
    write(
        &t,
        "exe.c",
        "void report(void); int main(void){ report(); return 0; }\n",
    );
    with_bald_in_dir(&t, "gcc", &["-shared", "-fPIC", "pre.c", "-o", "libpre.so"]);
    for (flags, want) in [
        ("-Wl,-Bsymbolic-non-weak", "1 2 1 2\n"),
        ("-Wl,-Bsymbolic-non-weak-functions", "1 2 2 2\n"),
        ("-Wl,-Bsymbolic", "1 1 1 1\n"),
        ("-Wl,-Bsymbolic-functions", "1 1 2 2\n"),
        ("-Wl,-Bsymbolic,-Bno-symbolic", "2 2 2 2\n"),
        ("-Wl,-Bsymbolic-non-weak,-Bno-symbolic", "2 2 2 2\n"),
        ("-Wl,-Bno-symbolic,-Bsymbolic", "1 1 1 1\n"),
    ] {
        with_bald_in_dir(
            &t,
            "gcc",
            &["-shared", "-fPIC", "lib.c", "-o", "libs.so", flags],
        );
        with_bald_in_dir(&t, "gcc", &["exe.c", "-o", "e", "./libs.so"]);
        let out = Command::new(t.path("e"))
            .current_dir(t.dir.path())
            .env("LD_PRELOAD", t.path("libpre.so"))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), want, "{flags}");
        let dynamic = readelf_stdout(&["-d"], &t.path("libs.so"));
        assert_eq!(
            dynamic.contains("SYMBOLIC"),
            want == "1 1 1 1\n",
            "{flags}: DF_SYMBOLIC\n{dynamic}"
        );
    }
}

#[test]
fn copies_of_one_library_address_share_one_copy_relocation() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    // `environ` and `__environ` name one libc variable: like GNU ld and
    // lld, one COPY record, each name exported once, and an alias nothing
    // references keeps the library's WEAK binding.
    let t = TestDir::new();
    write(
        &t,
        "env.c",
        "#include <stdlib.h>\nextern char **environ, **__environ;\n\
         int main(void){ setenv(\"FOO\", \"bar\", 1);\n\
         return environ == __environ && getenv(\"FOO\") ? 0 : 1; }\n",
    );
    with_bald_in_dir(&t, "gcc", &["-no-pie", "-fno-pic", "env.c", "-o", "env"]);
    let exe = t.path("env");
    assert_eq!(run_in(&t, &exe).status.code(), Some(0));
    let relocs = readelf_stdout(&["-rW"], &exe);
    assert_eq!(relocs.matches("_COPY").count(), 1, "{relocs}");
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    let defined: Vec<&str> = syms
        .lines()
        .filter(|line| line.contains("environ") && !line.contains(" UND "))
        .collect();
    for name in ["environ", "__environ", "_environ"] {
        let lines: Vec<&&str> = defined
            .iter()
            .filter(|line| {
                line.split_whitespace()
                    .nth(7)
                    .and_then(|n| n.split('@').next())
                    == Some(name)
            })
            .collect();
        assert_eq!(lines.len(), 1, "{name}:\n{syms}");
    }
    assert!(
        defined
            .iter()
            .any(|line| line.contains("WEAK") && line.contains(" _environ")),
        "{syms}"
    );
}

#[test]
fn init_and_fini_naming_undefined_symbols_leave_the_tags_out() {
    if !elf_x86_64_host() {
        return;
    }
    // GNU ld and lld write no DT_INIT/DT_FINI for an -init/-fini symbol
    // nothing defines, rather than falling back to .init/.fini.
    let t = TestDir::new();
    write(&t, "a.c", "int f(void) { return 1; }\n");
    with_bald_in_dir(
        &t,
        "gcc",
        &[
            "-shared",
            "-fPIC",
            "a.c",
            "-o",
            "l.so",
            "-Wl,-init,nosuch,-fini,nosuch2",
        ],
    );
    let dynamic = readelf_stdout(&["-d"], &t.path("l.so"));
    assert!(
        !dynamic.contains("(INIT)") && !dynamic.contains("(FINI)"),
        "{dynamic}"
    );
    with_bald_in_dir(
        &t,
        "gcc",
        &["-shared", "-fPIC", "a.c", "-o", "d.so", "-Wl,-init,f"],
    );
    let dynamic = readelf_stdout(&["-d"], &t.path("d.so"));
    assert!(
        dynamic.contains("(INIT)") && dynamic.contains("(FINI)"),
        "{dynamic}"
    );
}

#[test]
fn init_array_entry_size_is_a_word() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "m.c",
        "static void c(void) {}\nvoid (*const ctor)(void) __attribute__((section(\".init_array\"), used)) = c;\n\
         int main(void) { return 0; }\n",
    );
    let built = with_bald("gcc", &t)
        .current_dir(t.dir.path())
        .args(["-m32", "m.c", "-o", "m32"])
        .output()
        .unwrap();
    if !built.status.success() {
        eprintln!("skipping: no 32-bit x86 toolchain");
        return;
    }
    let sections = readelf_stdout(&["-SW"], &t.path("m32"));
    let line = sections
        .lines()
        .find(|line| line.contains(" INIT_ARRAY "))
        .unwrap_or_else(|| panic!("{sections}"));
    // [Nr] Name Type Addr Off Size ES ...
    let fields: Vec<&str> = line.split_whitespace().collect();
    let es = fields[fields.iter().position(|f| *f == "INIT_ARRAY").unwrap() + 4];
    assert_eq!(es, "04", "{line}");
}

#[test]
fn gnu_hash_spreads_exports_over_buckets_and_finds_them_all() {
    if !elf_x86_64_host() || !glibc_static_available() {
        return;
    }
    // .gnu.hash is sized as lld sizes it (a bucket per four exports), with
    // the hashed .dynsym tail ordered by bucket. Every export, the copy
    // aliases libc binds `__environ` to among them, must still be found.
    let t = TestDir::new();
    let mut lib = String::new();
    for i in 0..400 {
        lib.push_str(&format!("int sym_{i}(void) {{ return {i}; }}\n"));
    }
    write(&t, "lib.c", &lib);
    with_bald_in_dir(
        &t,
        "gcc",
        &[
            "-shared",
            "-fPIC",
            "lib.c",
            "-o",
            "libh.so",
            "-Wl,--hash-style=gnu",
        ],
    );
    let histogram = readelf_stdout(&["-I"], &t.path("libh.so"));
    assert!(histogram.contains("total of 100 buckets"), "{histogram}");
    let mut main = String::from(
        "#include <dlfcn.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
         extern char **environ;\nint exe_sym(void) { return 7; }\n",
    );
    // Enough exports that .dynsym is written in several parallel runs, with
    // the copy aliases inside one of them.
    for i in 0..9000 {
        main.push_str(&format!("int exe_{i}(void) {{ return {i}; }}\n"));
    }
    main.push_str(
        "int main(void) {\n  void *h = dlopen(\"./libh.so\", RTLD_NOW);\n  char name[32];\n\
         if (!h) return 1;\n  for (int i = 0; i < 400; i++) {\n\
         snprintf(name, sizeof name, \"sym_%d\", i);\n\
         int (*f)(void) = (int (*)(void))dlsym(h, name);\n    if (!f || f() != i) return 2;\n  }\n\
         if (dlsym(h, \"sym_400\") || dlsym(h, \"nosuch\")) return 3;\n\
         void *self = dlopen(0, RTLD_NOW);\n\
         if (!dlsym(self, \"exe_sym\") || !dlsym(self, \"__environ\")) return 4;\n\
         for (int i = 0; i < 9000; i++) {\n\
         snprintf(name, sizeof name, \"exe_%d\", i);\n\
         int (*f)(void) = (int (*)(void))dlsym(self, name);\n    if (!f || f() != i) return 6;\n  }\n\
         setenv(\"FOO\", \"bar\", 1);\n  return environ[0] && getenv(\"FOO\") ? 0 : 5;\n}\n",
    );
    write(&t, "main.c", &main);
    with_bald_in_dir(
        &t,
        "gcc",
        &[
            "-no-pie",
            "-fno-pic",
            "main.c",
            "-o",
            "main",
            "-ldl",
            "-Wl,-E,--hash-style=gnu",
        ],
    );
    assert_eq!(run_in(&t, &t.path("main")).status.code(), Some(0));
}
