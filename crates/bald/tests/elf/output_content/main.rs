#![cfg(not(windows))]

//! ELF end-to-end tests: mold's output-content options — `--zero-to-bss`,
//! `-z rodynamic`, `--[no-]apply-dynamic-relocs`,
//! `--relocatable-merge-sections` and `--[no-]discard-section`.

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{assert_success, with_bald};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// `readelf -SW` rows as (name, type, flags) triples.
fn sections(file: &Path) -> Vec<(String, String, String)> {
    readelf_stdout(&["-SW"], file)
        .lines()
        .filter_map(|line| {
            let row = line.split_once(']')?.1;
            let cols: Vec<&str> = row.split_whitespace().collect();
            // Name Type Address Off Size ES [Flg] Lk Inf Al: flags are
            // absent when the row has only ten columns.
            let flags = if cols.len() >= 10 { cols[6] } else { "" };
            (cols.len() >= 9).then(|| (cols[0].into(), cols[1].into(), flags.into()))
        })
        .collect()
}

fn gcc(t: &TestDir, args: &[&str], sources: &[&Path], out: &Path) -> Output {
    with_bald("gcc", t)
        .arg("-o")
        .arg(out)
        .args(sources)
        .args(args)
        .output()
        .unwrap()
}

fn gcc_ok(t: &TestDir, args: &[&str], sources: &[&Path], name: &str) -> PathBuf {
    let out_path = t.path(name);
    assert_success(&gcc(t, args, sources, &out_path));
    out_path
}

fn source(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn stdout_of(exe: &Path, library_dir: Option<&Path>) -> String {
    let mut cmd = Command::new(exe);
    if let Some(dir) = library_dir {
        cmd.env("LD_LIBRARY_PATH", dir);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{} failed: {:?}\n{}",
        exe.display(),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn zero_to_bss_stores_all_zero_data_as_nobits() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    // mold's own test, plus the cases a naive conversion gets wrong: a zero
    // `.data` beside nonzero `.data`, zero TLS data, and an array bracketed
    // by `__start_`/`__stop_` that is zero in one object only. Its complete
    // array must stay inside the marker range after conversion.
    let a = t.obj(
        "a.c",
        "#include <stdio.h>\n\
         __attribute__((section(\".zero\"))) char zero[256];\n\
         __attribute__((section(\".const\"))) const char konst[256];\n\
         __attribute__((section(\"allzero\"))) int fully_zero[8] = {0};\n\
         extern int zeros[1000];\n\
         int nonzero[4] = {1, 2, 3, 4};\n\
         __thread int tls_zero = 0;\n\
         __attribute__((section(\"arr\"))) int arr_a[3] = {0};\n\
         extern int __start_arr[], __stop_arr[];\n\
         int main(void) {\n\
           zero[7] = 1; zeros[999] = 5; tls_zero += 2;\n\
           int sum = 0; for (int *p = __start_arr; p < __stop_arr; p++) sum += *p;\n\
           printf(\"%d %d %d %d %d %d\\n\", zero[7], konst[1], zeros[999], nonzero[3], tls_zero,\n\
                  (int)(__stop_arr - __start_arr) * 100 + sum);\n\
           return 0;\n\
         }\n",
        &["-O1", "-fno-zero-initialized-in-bss"],
    );
    let b = t.obj(
        "b.c",
        "__attribute__((section(\"arr\"))) int arr_b[2] = {20, 22};\n",
        &["-O1"],
    );
    let c = t.obj(
        "c.c",
        "int zeros[1000] = {0};\n",
        &["-O1", "-fno-zero-initialized-in-bss"],
    );
    let plain = gcc_ok(&t, &[], &[&a, &b, &c], "plain");
    let converted = gcc_ok(&t, &["-Wl,--zero-to-bss"], &[&a, &b, &c], "converted");
    let printed = stdout_of(&plain, None);
    assert!(
        printed.starts_with("1 0 5 4 2 ") && printed.ends_with("42\n"),
        "{printed}"
    );
    // The bracketed array stays one section, so the count and the sum of
    // its five elements come out as they do without the option.
    assert_eq!(stdout_of(&converted, None), printed);

    let before = sections(&plain);
    let after = sections(&converted);
    let kind = |rows: &[(String, String, String)], name: &str| -> Vec<String> {
        rows.iter()
            .filter(|row| row.0 == name)
            .map(|row| row.1.clone())
            .collect()
    };
    assert_eq!(kind(&before, "allzero"), ["PROGBITS"]);
    assert_eq!(kind(&after, "allzero"), ["NOBITS"]);
    assert_eq!(kind(&before, ".zero"), ["PROGBITS"]);
    assert_eq!(kind(&after, ".zero"), ["NOBITS"], "{after:?}");
    // Read-only data is file content whatever it holds.
    assert_eq!(kind(&after, ".const"), ["PROGBITS"]);
    // `zeros`' `.data` is split from `nonzero`'s into a NOBITS `.data` of its
    // own, as mold bins by (name, type).
    assert_eq!(kind(&after, ".data"), ["PROGBITS", "NOBITS"], "{after:?}");
    assert_eq!(
        kind(&after, ".tdata"),
        ["PROGBITS"],
        "TLS data must stay put"
    );
    assert_eq!(kind(&after, "arr"), ["PROGBITS"]);
    let size = |exe: &Path| std::fs::metadata(exe).unwrap().len();
    assert!(
        size(&converted) + 4000 <= size(&plain),
        "no file bytes saved: {} vs {}",
        size(&converted),
        size(&plain)
    );
}

#[test]
fn rodynamic_makes_dynamic_read_only_and_drops_debug() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let lib = source(
        &t,
        "lib.c",
        "int base = 40; int get(void) { return base + 2; }\n",
    );
    let main = source(
        &t,
        "main.c",
        "#include <stdio.h>\nint get(void);\nint main(void) { printf(\"%d\\n\", get()); return 0; }\n",
    );
    let so = gcc_ok(
        &t,
        &[
            "-shared",
            "-fPIC",
            "-Wl,-z,rodynamic",
            "-Wl,-soname,libro.so",
        ],
        &[&lib],
        "libro.so",
    );
    let lib_arg = format!("-L{}", t.dir.path().display());
    for (name, flags) in [
        ("pie", &["-pie", "-fPIE", "-Wl,-z,rodynamic"][..]),
        ("nopie", &["-no-pie", "-Wl,-z,rodynamic"][..]),
        ("default", &["-pie", "-fPIE"][..]),
    ] {
        let mut args = flags.to_vec();
        args.extend([lib_arg.as_str(), "-lro"]);
        let exe = gcc_ok(&t, &args, &[&main], name);
        // The loader relocates a writable `.dynamic` in place; a read-only
        // one must say so in PT_DYNAMIC or glibc writes to it and faults.
        assert_eq!(stdout_of(&exe, Some(t.dir.path())), "42\n", "{name}");
        let dynamic = readelf_stdout(&["-dW"], &exe);
        let headers = readelf_stdout(&["-lW"], &exe);
        let pt_dynamic = headers
            .lines()
            .find(|line| line.trim_start().starts_with("DYNAMIC"))
            .unwrap();
        let flags = sections(&exe)
            .into_iter()
            .find(|row| row.0 == ".dynamic")
            .unwrap()
            .2;
        if name == "default" {
            assert_eq!(flags, "WA");
            assert!(dynamic.contains("(DEBUG)"), "{dynamic}");
            assert!(pt_dynamic.contains("RW"), "{pt_dynamic}");
        } else {
            assert_eq!(flags, "A", "{name}");
            assert!(!dynamic.contains("(DEBUG)"), "{name}: {dynamic}");
            assert!(!pt_dynamic.contains("RW"), "{name}: {pt_dynamic}");
            // Read-only, it is no part of RELRO but sits with the loader's
            // other read-only tables.
            let relro = headers
                .lines()
                .find(|line| line.trim_start().starts_with("GNU_RELRO"))
                .unwrap_or("");
            assert!(!relro.contains(pt_dynamic.split_whitespace().nth(2).unwrap()));
        }
    }
    let flags = sections(&so)
        .into_iter()
        .find(|row| row.0 == ".dynamic")
        .unwrap()
        .2;
    assert_eq!(flags, "A");
    // A lazily bound library with a PLT and no startup files has nothing
    // left for RELRO: its `.got.plt` stays writable, so it gets no
    // PT_GNU_RELRO (as in lld).
    let caller = source(
        &t,
        "caller.c",
        "int get(void); int twice(void) { return get() * 2; }\n",
    );
    let lazy = gcc_ok(
        &t,
        &[
            "-shared",
            "-fPIC",
            "-Wl,-z,rodynamic",
            "-Wl,-z,lazy",
            "-nostdlib",
            "-Wl,-soname,libcaller.so",
            lib_arg.as_str(),
            "-lro",
        ],
        &[&caller],
        "libcaller.so",
    );
    let headers = readelf_stdout(&["-lW"], &lazy);
    assert!(!headers.contains("GNU_RELRO"), "{headers}");
    let user = source(
        &t,
        "user.c",
        "#include <stdio.h>\nint twice(void);\nint main(void) { printf(\"%d\\n\", twice()); return 0; }\n",
    );
    let exe = gcc_ok(
        &t,
        &[lib_arg.as_str(), "-lcaller", "-lro"],
        &[&user],
        "user",
    );
    assert_eq!(stdout_of(&exe, Some(t.dir.path())), "84\n");
}

/// The 8-byte words at every non-JUMP_SLOT dynamic relocation's place.
fn dynamic_places(file: &Path) -> Vec<(String, u64)> {
    let image = std::fs::read(file).unwrap();
    // (address, offset, size) of each file-backed section.
    let spans: Vec<(u64, u64, u64)> = readelf_stdout(&["-SW"], file)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_once(']')?.1.split_whitespace().collect();
            let hex = |at: usize| u64::from_str_radix(cols.get(at)?, 16).ok();
            (cols.get(1) != Some(&"NOBITS")).then_some((hex(2)?, hex(3)?, hex(4)?))
        })
        .collect();
    let read_at_va = |va: u64, len: u64| -> Vec<u8> {
        let &(addr, offset, _) = spans
            .iter()
            .find(|&&(addr, _, size)| addr != 0 && addr <= va && va + len <= addr + size)
            .unwrap_or_else(|| panic!("{va:#x} is in no file-backed section"));
        let at = (offset + va - addr) as usize;
        image[at..at + len as usize].to_vec()
    };
    readelf_stdout(&["-rW"], file)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let offset = u64::from_str_radix(cols.first()?, 16).ok()?;
            let kind = cols.get(2)?.to_string();
            if !kind.starts_with("R_") || kind.ends_with("JUMP_SLOT") || kind.ends_with("COPY") {
                return None;
            }
            let bytes = read_at_va(offset, 8);
            Some((kind, u64::from_le_bytes(bytes.try_into().unwrap())))
        })
        .collect()
}

#[test]
fn no_apply_dynamic_relocs_leaves_rela_places_zero() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let lib = source(
        &t,
        "lib.c",
        "int ext = 7;\n__thread int tls_ext = 11;\nstatic int local = 5;\n\
         int *lp = &local;\nint *ep = &ext;\nint get(void) { return *lp + *ep; }\n",
    );
    let main = source(
        &t,
        "main.c",
        "#include <stdio.h>\n\
         int value = 42;\nextern int ext;\nextern __thread int tls_ext;\nint get(void);\n\
         int *ptr = &value;\nint *eptr = &ext;\nchar *plus3 = (char *)&value + 3;\n\
         static __thread int tls_local = 9;\nint (*fp)(void) = get;\n\
         static int impl(void) { return 77; }\n\
         static int (*pick(void))(void) { int (*p)(void) = impl; __asm__(\"\" : \"+r\"(p)); return p; }\n\
         int ifn(void) __attribute__((ifunc(\"pick\")));\nint (*ifp)(void) = ifn;\n\
         int main(void) {\n\
           printf(\"%d %d %d %d %d %d %d\\n\", *ptr, *eptr, (int)(plus3 - (char *)&value),\n\
                  tls_local, tls_ext, fp(), ifp());\n\
           return 0;\n\
         }\n",
    );
    let lib_arg = format!("-L{}", t.dir.path().display());
    let expected = "42 7 3 9 11 12 77\n";
    for (mode, extra) in [
        ("applied", None),
        ("zeroed", Some("-Wl,--no-apply-dynamic-relocs")),
        (
            "zeroed_relr",
            Some("-Wl,--no-apply-dynamic-relocs,-z,pack-relative-relocs"),
        ),
    ] {
        let so_name = format!("lib{mode}.so");
        let mut so_args = vec!["-shared", "-fPIC", "-O1"];
        so_args.extend(extra);
        let so = gcc_ok(&t, &so_args, &[&lib], &so_name);
        let mut args = vec!["-pie", "-fPIE", "-O1", lib_arg.as_str()];
        let link_lib = format!("-l{mode}");
        args.push(&link_lib);
        args.extend(extra);
        let exe = gcc_ok(&t, &args, &[&main], mode);
        assert_eq!(stdout_of(&exe, Some(t.dir.path())), expected, "{mode}");
        for file in [&exe, &so] {
            let places = dynamic_places(file);
            assert!(!places.is_empty(), "{mode}: no dynamic relocations");
            if mode == "applied" {
                // RELATIVE places hold the link-time address by default.
                assert!(
                    places
                        .iter()
                        .any(|(kind, word)| kind.ends_with("RELATIVE") && *word != 0),
                    "{mode}: {places:?}"
                );
            } else {
                assert!(
                    places.iter().all(|(_, word)| *word == 0),
                    "{mode} {}: {places:?}",
                    file.display()
                );
            }
        }
    }
}

/// `-z noreloc-overflow`'s R_X86_64_32 place is four bytes: leaving it to
/// the loader must not also zero the word after it.
#[test]
fn no_apply_dynamic_relocs_clears_only_the_relocated_field() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = source(
        &t,
        "a.s",
        ".globl _start\n.text\n_start: ret\n.data\n.p2align 3\n\
         word: .long target\n.long 0x12345678\ntarget: .quad 0\n",
    );
    let obj = t.path("a.o");
    output_ok(Command::new("as").arg("-o").arg(&obj).arg(&src), "as");
    let exe = t.path("out");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "-pie",
            "-z",
            "noreloc-overflow",
            "--no-apply-dynamic-relocs",
            "-o",
        ])
        .arg(&exe)
        .arg(&obj)
        .output()
        .unwrap();
    assert_success(&out);
    let data = readelf_stdout(&["-x", ".data"], &exe);
    assert!(data.contains("00000000 78563412"), "{data}");
}

#[test]
fn no_apply_dynamic_relocs_is_refused_on_rel_targets() {
    // i386 is REL: the addend lives in the place, so there is none to omit.
    let t = TestDir::new();
    let src = source(&t, "a.s", ".globl _start\n_start: ret\n");
    let obj = t.path("a.o");
    let assembled = Command::new("as")
        .args(["--32", "-o"])
        .arg(&obj)
        .arg(&src)
        .output();
    if !assembled.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: no 32-bit x86 assembler");
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-apply-dynamic-relocs", "-pie", "-o"])
        .arg(t.path("out"))
        .arg(&obj)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("--no-apply-dynamic-relocs may not be used"),
        "{stderr}"
    );
}

/// A 32-bit RELA target has addends to leave out, as mold allows there:
/// the places a dynamic relocation fills stay zero.
#[test]
fn no_apply_dynamic_relocs_zeroes_places_on_32_bit_rela_targets() {
    let t = TestDir::new();
    let src = source(
        &t,
        "a.s",
        ".data\n.globl x\nx: .long 0x11111111\n.long x\n.long y\n",
    );
    let obj = t.path("a.o");
    let assembled = Command::new("powerpc-linux-gnu-as")
        .arg("-o")
        .arg(&obj)
        .arg(&src)
        .output();
    if !assembled.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: no powerpc-linux-gnu assembler");
        return;
    }
    for (apply, words) in [(false, "11111111 00000000 00000000"), (true, "11111111 ")] {
        let lib = t.path(if apply { "apply.so" } else { "zero.so" });
        let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
        if !apply {
            command.arg("--no-apply-dynamic-relocs");
        }
        let out = command
            .args(["-shared", "-o"])
            .arg(&lib)
            .arg(&obj)
            .output()
            .unwrap();
        assert_success(&out);
        let data = readelf_stdout(&["-x", ".data"], &lib);
        assert!(data.contains(words), "apply={apply}: {data}");
        if apply {
            assert!(!data.contains("11111111 00000000"), "{data}");
        }
    }
}

/// RISC-V's default is mold's and GNU ld's: RELA places stay zero.
#[test]
fn riscv64_leaves_dynamic_relocation_places_zero_by_default() {
    let Some((cc, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
        eprintln!("skipping: no riscv64 cross toolchain or qemu");
        return;
    };
    let t = TestDir::new();
    let src = source(
        &t,
        "p.c",
        "#include <stdio.h>\nint value = 42;\nint *ptr = &value;\n\
         char *plus3 = (char *)&value + 3;\n\
         int main(void) { printf(\"%d %d\\n\", *ptr, (int)(plus3 - (char *)&value)); return 0; }\n",
    );
    for (name, flags) in [
        ("default", &[][..]),
        ("applied", &["-Wl,--apply-dynamic-relocs"][..]),
    ] {
        let exe = t.path(name);
        output_ok(
            with_bald(cc, &t)
                .args(["-O1", "-fPIE", "-pie"])
                .args(flags)
                .arg("-o")
                .arg(&exe)
                .arg(&src),
            cc,
        );
        let places = dynamic_places(&exe);
        let relative: Vec<u64> = places
            .iter()
            .filter(|(kind, _)| kind == "R_RISCV_RELATIVE")
            .map(|&(_, word)| word)
            .collect();
        assert!(!relative.is_empty(), "{places:?}");
        if name == "default" {
            assert!(relative.iter().all(|&word| word == 0), "{places:?}");
        } else {
            assert!(relative.iter().all(|&word| word != 0), "{places:?}");
        }
        let emulated = Command::new(qemu)
            .args(["-L", "/usr/riscv64-linux-gnu"])
            .arg(&exe)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&emulated.stdout),
            "42 3\n",
            "{name}"
        );
    }
}

#[test]
fn relocatable_merge_sections_bins_by_output_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "a.c",
        "#include <stdio.h>\n\
         static int order[4]; static int n;\n\
         __attribute__((constructor(200))) static void c200(void) { order[n++] = 200; }\n\
         __attribute__((constructor(101))) static void c101(void) { order[n++] = 101; }\n\
         __attribute__((constructor)) static void cdef(void) { order[n++] = 1; }\n\
         void foo(void) { puts(\"foo\"); }\n\
         void bar(void) { puts(\"bar\"); }\n\
         int data_a = 1; int data_b = 2;\n\
         int main(void) {\n\
           foo(); bar(); printf(\"%d %d\\n\", data_a, data_b);\n\
           for (int i = 0; i < n; i++) printf(\"%d \", order[i]);\n\
           puts(\"\"); return 0;\n\
         }\n",
        &["-O1", "-ffunction-sections", "-fdata-sections"],
    );
    let kept = t.link_ok(&["-r"]);
    let kept_names: Vec<String> = sections(&kept).into_iter().map(|row| row.0).collect();
    assert!(kept_names.iter().any(|name| name == ".text.foo"));
    let merged_path = t.path("merged.o");
    std::fs::rename(&kept, t.path("kept.o")).unwrap();
    let merged = t.link_ok(&["-r", "--relocatable-merge-sections"]);
    std::fs::rename(&merged, &merged_path).unwrap();
    let rows = sections(&merged_path);
    let names: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    for gone in [
        ".text.foo",
        ".text.bar",
        ".data.data_a",
        ".init_array.00101",
    ] {
        assert!(!names.contains(&gone), "{gone} survived: {names:?}");
    }
    for present in [".text", ".data", ".init_array"] {
        assert_eq!(
            names.iter().filter(|&&name| name == present).count(),
            1,
            "{present}: {names:?}"
        );
    }
    // Strings keep their own mergeable section for the final link.
    assert!(
        rows.iter()
            .any(|row| row.0.starts_with(".rodata.str1") && row.2.contains("MS")),
        "{rows:?}"
    );
    // The merged priorities were sorted here, as the final link would have.
    let exe = gcc_ok(&t, &[], &[&merged_path], "final");
    assert_eq!(stdout_of(&exe, None), "foo\nbar\n1 2\n101 200 1 \n");
}

#[test]
fn discard_section_drops_named_input_sections() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let a = t.obj(
        "a.c",
        "#include <stdio.h>\n\
         __attribute__((section(\".foo\"))) int foo;\n\
         __attribute__((section(\".bar\"))) int bar;\n\
         __attribute__((section(\".extra\"))) int extra_fn(void) { return 3; }\n\
         int main(void) { puts(\"hello\"); return 0; }\n",
        &["-O1"],
    );
    let has = |exe: &Path, name: &str| sections(exe).iter().any(|row| row.0 == name);
    let exe0 = gcc_ok(&t, &[], &[&a], "exe0");
    assert!(has(&exe0, ".foo") && has(&exe0, ".bar"));
    let exe1 = gcc_ok(&t, &["-Wl,--discard-section=.foo"], &[&a], "exe1");
    assert!(!has(&exe1, ".foo") && has(&exe1, ".bar"));
    let exe2 = gcc_ok(
        &t,
        &["-Wl,--discard-section=.foo,--discard-section,.bar,--no-discard-section=.foo"],
        &[&a],
        "exe2",
    );
    assert!(has(&exe2, ".foo") && !has(&exe2, ".bar"));
    // Its FDE goes with the discarded function.
    let exe3 = gcc_ok(&t, &["-Wl,--discard-section=.extra"], &[&a], "exe3");
    assert!(!has(&exe3, ".extra"));
    assert_eq!(stdout_of(&exe3, None), "hello\n");

    // A definition in a discarded section is no definition.
    let user = t.obj(
        "user.c",
        "int extra_fn(void);\nint use_extra(void) { return extra_fn(); }\n",
        &["-O1"],
    );
    let out = gcc(
        &t,
        &["-Wl,--discard-section=.extra"],
        &[&a, &user],
        &t.path("x"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("undefined symbol: extra_fn"),
        "{stderr}"
    );
    // A local reference into one would be a null pointer, so it is refused.
    let local = t.obj(
        "local.c",
        "__attribute__((section(\".junk\"))) static const char s[] = \"xyz\";\n\
         const char *get(void) { return s; }\n",
        &["-O1"],
    );
    let out = gcc(
        &t,
        &["-Wl,--discard-section=.junk"],
        &[&a, &local],
        &t.path("y"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("defined in discarded section `.junk'"),
        "{stderr}"
    );
}

#[test]
fn a_relinked_shared_library_in_use_gets_a_new_file() {
    use std::os::unix::fs::MetadataExt as _;
    if !elf_x86_64_host() {
        return;
    }
    // Overwriting an output in place keeps its page-cache storage, but every
    // process with the old file mapped sees the new bytes. A running
    // executable is protected by ETXTBSY; a loaded shared library is not, so
    // one is overwritten only while nothing has it open or mapped.
    let mut t = TestDir::new();
    let object = t.compile("lib.c", "int f(void) { return 42; }\n", &["-fPIC"]);
    let link = || {
        let status = Command::new(env!("CARGO_BIN_EXE_bald"))
            .env("BALD_CACHE", "0")
            .args(["-shared", "-o"])
            .arg(t.path("lib.so"))
            .arg(&object)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::metadata(t.path("lib.so")).unwrap().ino()
    };
    let first = link();
    assert_eq!(link(), first, "an unused library is overwritten in place");
    // Map it as a loader does, closing the descriptor.
    let file = std::fs::File::open(t.path("lib.so")).unwrap();
    // SAFETY: a read-only view of a file this test owns.
    let loaded = unsafe { memmap2::Mmap::map(&file) }.unwrap();
    drop(file);
    let before = loaded.to_vec();
    assert_ne!(link(), first, "a loaded library was overwritten");
    assert_eq!(&loaded[..], &before[..]);
}

#[test]
fn strip_all_leaves_out_the_symbol_table_headers() {
    if !elf_x86_64_host() {
        return;
    }
    // GNU ld and lld write no `.symtab`/`.strtab` headers under -s; the
    // section-name table stays last and is still found.
    let t = TestDir::new();
    std::fs::write(t.path("m.c"), "int main(void) { return 3; }\n").unwrap();
    for flags in [&["-s"][..], &["-s", "-static"], &["-s", "-shared", "-fPIC"]] {
        let out = t.path("m.out");
        assert_success(
            &with_bald("gcc", &t)
                .args(flags)
                .arg(t.path("m.c"))
                .arg("-o")
                .arg(&out)
                .output()
                .unwrap(),
        );
        let names: Vec<String> = sections(&out).into_iter().map(|(name, ..)| name).collect();
        assert!(
            !names
                .iter()
                .any(|name| name == ".symtab" || name == ".strtab"),
            "{flags:?}: {names:?}"
        );
        assert_eq!(
            names.last().map(String::as_str),
            Some(".shstrtab"),
            "{flags:?}"
        );
        if !flags.contains(&"-shared") {
            assert_eq!(Command::new(&out).output().unwrap().status.code(), Some(3));
        }
    }
}

mod aarch64_many_merge;
