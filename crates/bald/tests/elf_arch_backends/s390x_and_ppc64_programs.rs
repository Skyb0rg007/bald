#![cfg(target_os = "linux")]
//! Round-7 audit of bald's s390x and PowerPC64 (ELFv2 little-endian, ELFv1
//! big-endian) ELF backends: realistic C/C++ programs cross-compiled with
//! GCC and Clang, linked by bald's GNU and ld.lld personalities, compared
//! with GNU ld 2.42 (`<triple>-ld`) and LLD 23, and run under qemu.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(
        out.status.success(),
        "{what} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// `<compiler> -c` of `source`, written as `name` in `dir`.
fn compile(dir: &Path, compiler: &str, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    run_ok(Command::new(compiler).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), compiler);
    obj
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) -> Output {
    run_ok(
        Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args),
        &format!("bald ({personality}) {args:?}"),
    )
}

/// The big-endian ELFv1 cross compiler (Ubuntu ships it only versioned).
fn elfv1_gcc() -> Option<&'static str> {
    ["powerpc64-linux-gnu-gcc", "powerpc64-linux-gnu-gcc-13"].into_iter().find(|gcc| available(gcc))
}

/// Defined, non-section `.dynsym` names of `file`.
fn exported(file: &Path) -> Vec<String> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).args(["--dyn-syms", "-W"]).arg(file), readelf);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            (parts.len() == 8 && parts[6] != "UND" && parts[6] != "Ndx" && parts[3] != "SECTION")
                .then(|| parts[7].to_string())
        })
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Every ELFv1 (big-endian ppc64, e.g. Debian ppc64) shared library built
/// from ordinary C. GNU ld 2.42 (`powerpc64-linux-gnu-ld`) exports each
/// function once, under its descriptor name (`api`, in `.opd`); with its
/// default `--dotsyms` it only ever *defines* a `.api` code-entry symbol on
/// demand, for an old-style `bl .api` reference, and never exports one.
/// bald's new ELFv1 dot-entry aliases (`bald-input-ppc64-opd`
/// `dot_entries`) synthesise a global `.api` for every global descriptor of
/// every input object, whether or not anything names it, and they become
/// ordinary exports: the library's `.dynsym` (and `nm -D`) lists `.api`,
/// `.api2` next to `api`, `api2`, doubling the exported ABI. Debian's
/// `dpkg-gensymbols` then reports new `.api@Base` symbols for every package
/// (fatal at `-c4`), and the same aliases appear as new global definitions
/// in `ld -r` output. Found linking a C++ library for ELFv1, whose `.dynsym`
/// grew from 2 to 12 names compared with the GNU-linked one.
#[test]
fn ppc64_elfv1_shared_library_does_not_export_dot_code_entry_aliases() {
    let Some(gcc) = elfv1_gcc() else {
        eprintln!("skipping: no powerpc64-linux-gnu-gcc");
        return;
    };
    let dir = tempfile::tempdir().expect("temp dir");
    let obj = compile(
        dir.path(),
        gcc,
        "api.c",
        "int api(void) { return 1; }\nint api2(int x) { return x + api(); }\n",
        &["-O2", "-fPIC"],
    );
    let obj = obj.to_str().unwrap();
    if available("powerpc64-linux-gnu-ld") {
        let reference = dir.path().join("libref.so");
        run_ok(
            Command::new("powerpc64-linux-gnu-ld").args(["-shared", obj, "-o"]).arg(&reference),
            "powerpc64-linux-gnu-ld",
        );
        let mut names = exported(&reference);
        names.sort();
        assert_eq!(names, ["api", "api2"], "GNU ld exports only the descriptors");
    }
    bald_ok(dir.path(), "ld", &["-shared", obj, "-o", "libapi.so"]);
    let mut names = exported(&dir.path().join("libapi.so"));
    names.sort();
    assert_eq!(
        names,
        ["api", "api2"],
        "an ELFv1 library exports its function descriptors only, as GNU ld does; bald also exports \
         synthesised `.name` code-entry aliases"
    );
}

/// `(function, bl target label)` for every `bl` inside a `<call_*>` function
/// of `objdump -d`.
fn call_labels(objdump: &str, file: &Path) -> Vec<(String, String)> {
    let out = run_ok(Command::new(objdump).arg("-d").arg(file), objdump);
    let mut function = String::new();
    let mut calls = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(name) = line.split_once(" <").and_then(|(_, rest)| rest.strip_suffix(">:")) {
            function = name.to_string();
        } else if line.contains("\tbl ") && function.starts_with("call_") {
            let label = line.rsplit('<').next().unwrap_or_default().trim_end_matches('>');
            calls.push((function.clone(), label.to_string()));
        }
    }
    calls
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// The ppc64 counterpart of round 6's s390x PLT-label finding, in a
/// separate backend: any ppc64le library or program calling into another
/// shared library. GNU ld 2.42 names every PLT call stub with a local
/// `.symtab` symbol (`0000001a.plt_call.lib_add`, its default
/// `--emit-stub-syms`) and LLD 23 names its stubs `__plt_lib_add`, so
/// `objdump -d` (and gdb, which reads the same symbols) shows each call as
/// `bl <...plt_call.lib_add>` / `bl <__plt_lib_add>`. bald (both the `ld`
/// and `ld.lld` personalities) emits no stub symbols, so binutils falls
/// back to its synthetic `@plt` names for the lazy glink entries, which
/// lie before the stubs: `call_add`'s call is shown as
/// `bl <lib_sub@plt+0x10>` and `call_sub`'s as `<lib_sub@plt+0x20>`,
/// naming the wrong import for every call. ELFv1 output has the same
/// labels (`lib_weak@plt+0x5c` for a `printf` call).
#[test]
fn ppc64le_plt_call_stubs_are_labelled_with_their_own_imports() {
    let (gcc, objdump) = ("powerpc64le-linux-gnu-gcc", "powerpc64le-linux-gnu-objdump");
    if !tools(&[gcc, objdump]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let lib = compile(
        dir.path(),
        gcc,
        "lib.c",
        "int lib_add(int a, int b) { return a + b; }\nint lib_sub(int a, int b) { return a - b; }\n",
        &["-O2", "-fPIC"],
    );
    let user = compile(
        dir.path(),
        gcc,
        "use.c",
        "int lib_add(int, int);\nint lib_sub(int, int);\n\
         int call_add(int x) { return lib_add(x, 1) + 1; }\n\
         int call_sub(int x) { return lib_sub(x, 1) + 1; }\n",
        &["-O2", "-fPIC"],
    );
    let (lib, user) = (lib.to_str().unwrap(), user.to_str().unwrap());
    bald_ok(dir.path(), "ld", &["-shared", lib, "-o", "liblib.so"]);
    if available("powerpc64le-linux-gnu-ld") {
        let reference = dir.path().join("ref.so");
        run_ok(
            Command::new("powerpc64le-linux-gnu-ld")
                .current_dir(dir.path())
                .args(["-shared", user, "liblib.so", "-o"])
                .arg(&reference),
            "powerpc64le-linux-gnu-ld",
        );
        let calls = call_labels(objdump, &reference);
        assert!(
            calls.iter().all(|(function, label)| label.ends_with(&format!("plt_call.lib_{}", &function[5..]))),
            "GNU ld: {calls:?}"
        );
    }
    for personality in ["ld", "ld.lld"] {
        let out = format!("use-{personality}.so");
        bald_ok(dir.path(), personality, &["-shared", user, "liblib.so", "-o", &out]);
        let calls = call_labels(objdump, &dir.path().join(&out));
        assert_eq!(calls.len(), 2, "{personality}: {calls:?}");
        for (function, label) in &calls {
            let import = format!("lib_{}", &function[5..]);
            assert!(
                label.contains(&import) && !label.contains('+'),
                "{personality}: objdump labels {function}'s call stub `{label}`; GNU ld and LLD name it \
                 after {import} (`plt_call.{import}` / `__plt_{import}`)"
            );
        }
    }
}

/// glibc's ELFv1 `start.S` (`_start` descriptor, `__libc_start_main` with
/// the `startup_info` block), for linking against the cross sysroot's
/// `libc.so.6`, which ships no `crt1.o`.
const ELFV1_CRT1: &str = r#"	.section .data.rel.ro,"aw"
	.align 3
.Lstart_addresses:
	.quad 0
	.quad main
	.quad 0
	.quad 0
	.section .toc,"aw"
.L01:	.tc .Lstart_addresses[TC],.Lstart_addresses
	.section .opd,"aw"
	.align 3
	.globl _start
	.type _start,@function
_start:
	.quad .L._start,.TOC.@tocbase,0
	.text
.L._start:
	mr 9,1
	clrrdi 1,1,4
	li 0,0
	stdu 1,-128(1)
	mtlr 0
	std 0,0(1)
	ld 8,.L01@toc(2)
	b __libc_start_main
	nop
	.size _start,24
	.section .note.GNU-stack,"",@progbits
"#;

const ELFV1_SYSROOT: &str = "/usr/powerpc64-linux-gnu";

/// Severity: runtime. Input: compiler-generated.
///
/// An ELFv1 program defining an IFUNC and taking its address both in code
/// and in an initialised pointer, compiled by clang (non-PIE or PIE). Clang
/// materialises the code-side address TOC-relatively
/// (`addis r3,r2,my_ifn@toc@ha; addi r3,r3,my_ifn@toc@l`), and the data
/// word is `R_PPC64_ADDR64 my_ifn`. C requires both to compare equal. bald
/// documents an ELFv1 IFUNC's address as its `.igot` descriptor slot and
/// resolves the TOC-relative pair there, but gives the data word an
/// `R_PPC64_IRELATIVE`, i.e. the resolver's result (the implementation's
/// own descriptor), so `from_code == from_data` is false (`300 300 0`).
/// The same program on ppc64le (ELFv2) prints `300 300 1` with bald, and
/// with gcc (which loads the address from a `.toc` word) both are equal;
/// only clang's ELFv1 direct form diverges. GNU ld 2.42 is no reference
/// here: it refuses the non-PIE link ("R_PPC64_TOC16_HA for indirect
/// function `my_ifn' unsupported") and its PIE output calls garbage.
#[test]
fn ppc64_elfv1_ifunc_address_is_the_same_from_code_and_data() {
    let qemu = "qemu-ppc64-static";
    let libc = Path::new(ELFV1_SYSROOT).join("lib/libc.so.6");
    let ldso = Path::new(ELFV1_SYSROOT).join("lib/ld64.so.1");
    if !tools(&["clang", qemu]) || !libc.exists() || !ldso.exists() {
        eprintln!("skipping: needs clang, {qemu} and the powerpc64-linux-gnu glibc runtime");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let target = ["--target=powerpc64-linux-gnu", "-O2", "-fno-pie"];
    let crt1 = compile(dir.path(), "clang", "crt1.S", ELFV1_CRT1, &target);
    let main = compile(
        dir.path(),
        "clang",
        "main.c",
        "int printf(const char *, ...);\n\
         static int impl(void) { return 300; }\n\
         static void *resolve(void) { return (void *)impl; }\n\
         int my_ifn(void) __attribute__((ifunc(\"resolve\")));\n\
         int (*volatile from_data)(void) = my_ifn;\n\
         int main(void) {\n\
         \x20 int (*volatile from_code)(void) = my_ifn;\n\
         \x20 printf(\"%d %d %d\\n\", from_code(), from_data(), from_code == from_data);\n\
         \x20 return 0;\n\
         }\n",
        &target,
    );
    let args = [
        "-dynamic-linker",
        "/lib64/ld64.so.1",
        crt1.to_str().unwrap(),
        main.to_str().unwrap(),
        libc.to_str().unwrap(),
        ldso.to_str().unwrap(),
        "-o",
        "prog",
    ];
    bald_ok(dir.path(), "ld", &args);
    let run = run_ok(Command::new(qemu).current_dir(dir.path()).args(["-L", ELFV1_SYSROOT, "./prog"]), qemu);
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "300 300 1\n",
        "an ELFv1 IFUNC's address must be the same whether clang takes it TOC-relatively or a data word \
         holds it; bald gives the code the .igot slot and the data word the resolver's result"
    );
}

/// `(variable, DW_OP_const8u operand)` of every thread-local variable's
/// location in `objdump --dwarf=info` output.
fn tls_debug_offsets(objdump: &str, file: &Path) -> Vec<(String, u64)> {
    let out = run_ok(Command::new(objdump).arg("--dwarf=info").arg(file), objdump);
    let mut name = String::new();
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.contains("DW_AT_name") {
            name = line.rsplit(':').next().unwrap_or_default().trim().to_string();
        } else if line.contains("DW_AT_location") && line.contains("tls_address") {
            let value = line.split("DW_OP_const8u:").nth(1).and_then(|v| v.split(';').next());
            if let Some(value) = value.and_then(|v| v.trim().parse().ok()) {
                found.push((name.clone(), value));
            }
        }
    }
    found.sort();
    found
}

/// `(name, st_value)` of the `STT_TLS` symbols in `.symtab`.
fn tls_symbol_offsets(file: &Path) -> Vec<(String, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = run_ok(Command::new(readelf).args(["-sW"]).arg(file), readelf);
    let text = String::from_utf8_lossy(&out.stdout);
    let symtab = text.split("Symbol table '.symtab'").nth(1).unwrap_or_default();
    let mut found: Vec<(String, u64)> = symtab
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            (parts.len() == 8 && parts[3] == "TLS")
                .then(|| (parts[7].to_string(), u64::from_str_radix(parts[1], 16).unwrap()))
        })
        .collect();
    found.sort();
    found
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Any ppc64 shared library with exported `__thread` variables built with
/// `-g`. GCC describes each variable's location as `DW_OP_const8u <offset>;
/// DW_OP_form_tls_address`, the offset filled by `R_PPC64_DTPREL64 var +
/// 0x8000` in `.debug_info`. GNU ld 2.42 (`powerpc64le-linux-gnu-ld`, and
/// `powerpc64-linux-gnu-ld` for ELFv1) and LLD 23 write the variable's
/// offset in the module's TLS block (its `st_value`). bald's GNU
/// personality writes 0 for every *exported* (preemptible) variable — the
/// value it uses when a loadable `DTPREL64` gets a dynamic record — while
/// local ones are right, and its ld.lld personality matches LLD. gdb then
/// shows `b` and `c` with the value of `a` whenever it prints them from a
/// program using the library. Same on ELFv1 (shared applier).
#[test]
fn ppc64le_gnu_debug_info_dtprel_of_exported_tls_is_its_offset() {
    let (gcc, objdump) = ("powerpc64le-linux-gnu-gcc", "powerpc64le-linux-gnu-objdump");
    if !tools(&[gcc, objdump]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let lib = compile(
        dir.path(),
        gcc,
        "tls.c",
        "__thread int a = 1;\n__thread int b = 2;\n__thread int c = 3;\n\
         int get(void) { return a + b + c; }\n",
        &["-O2", "-g", "-fPIC"],
    );
    let lib = lib.to_str().unwrap();
    for (personality, linker) in [("GNU ld", None), ("ld.lld", Some("ld.lld")), ("ld", Some("ld"))] {
        let out = dir.path().join(format!("lib-{personality}.so"));
        match linker {
            None if available("powerpc64le-linux-gnu-ld") => {
                run_ok(Command::new("powerpc64le-linux-gnu-ld").args(["-shared", lib, "-o"]).arg(&out), "GNU ld");
            }
            None => continue,
            Some(name) => {
                bald_ok(dir.path(), name, &["-shared", lib, "-o", out.to_str().unwrap()]);
            }
        }
        assert_eq!(
            tls_debug_offsets(objdump, &out),
            tls_symbol_offsets(&out),
            "{personality}: the .debug_info DTPREL64 of each exported __thread variable is its TLS-block \
             offset (its st_value), as GNU ld and LLD write it"
        );
    }
}

/// Severity: runtime. Input: compiler-generated.
///
/// A shared library exporting an IFUNC, linked with `-Bsymbolic-functions`
/// (Ubuntu's `dpkg-buildflags` default LDFLAGS), used by a non-PIE program
/// that takes the function's address. s390x-linux-gnu-ld 2.42 does not
/// treat an `STT_GNU_IFUNC` as a function for `-Bsymbolic-functions`: the
/// IFUNC stays preemptible, so the library's GOT slot
/// gets `R_390_GLOB_DAT ifn` and binds to the program's canonical PLT
/// entry, keeping `ifn == lib_get()` true. bald's GNU personality binds the
/// IFUNC locally (`R_390_IRELATIVE`, the resolver's result), so the library
/// and the program disagree about the function's address and the program
/// prints `1 0`. (The other GNU ld backends do bind IFUNCs locally here —
/// x86-64, AArch64, RISC-V and ppc64le all write `IRELATIVE`, and bald
/// matches them — so this is the s390x backend's rule.)
#[test]
fn s390x_gnu_bsymbolic_functions_keeps_exported_ifunc_preemptible() {
    let (gcc, qemu, sysroot) = ("s390x-linux-gnu-gcc", "qemu-s390x-static", "/usr/s390x-linux-gnu");
    if !tools(&[gcc, qemu]) || !Path::new(sysroot).join("lib/libc.so.6").exists() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let lib = compile(
        dir.path(),
        gcc,
        "lib.c",
        "static int impl(void) { return 1; }\n\
         static void *resolve(void) { return (void *)impl; }\n\
         int ifn(void) __attribute__((ifunc(\"resolve\")));\n\
         int (*lib_get(void))(void) { return ifn; }\n",
        &["-O2", "-fPIC"],
    );
    let main = compile(
        dir.path(),
        gcc,
        "main.c",
        "#include <stdio.h>\nint ifn(void);\nint (*lib_get(void))(void);\n\
         int main(void) { printf(\"%d %d\\n\", ifn(), ifn == lib_get()); return 0; }\n",
        &["-O2", "-fno-pie"],
    );
    bald_as(dir.path(), "ld");
    let run = |prefix: Option<&Path>, name: &str| -> String {
        let with = |command: &mut Command| {
            command.current_dir(dir.path()).env("BALD_CACHE", "0");
            if let Some(prefix) = prefix {
                command.arg(format!("-B{}/", prefix.display()));
            }
        };
        let mut shared = Command::new(gcc);
        with(&mut shared);
        let library = format!("lib{name}.so");
        run_ok(shared.args(["-shared", "-Wl,-Bsymbolic-functions"]).arg(&lib).args(["-o", &library]), "link library");
        let mut program = Command::new(gcc);
        with(&mut program);
        let exe = format!("prog_{name}");
        run_ok(program.arg("-no-pie").arg(&main).args([&library, "-Wl,-rpath,.", "-o", &exe]), "link program");
        let out = run_ok(Command::new(qemu).current_dir(dir.path()).args(["-L", sysroot, &format!("./{exe}")]), qemu);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    if available("s390x-linux-gnu-ld") {
        assert_eq!(run(None, "gnu"), "1 1\n", "GNU ld");
    }
    assert_eq!(
        run(Some(dir.path()), "bald"),
        "1 1\n",
        "s390x GNU ld keeps an exported IFUNC preemptible under -Bsymbolic-functions, so the library and \
         a non-PIE program agree on its address; bald binds it locally with R_390_IRELATIVE"
    );
}
