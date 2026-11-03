#![cfg(target_os = "linux")]
//! Round-6 sweep of the round-5 repairs: the same rule in sibling paths
//! (other architectures, archive shapes) the repairs did not reach.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_pe::pe::{P, has, readobj, run};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A directory holding bald under `name`, for compiler drivers.
fn driver_dir(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    dir
}

fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc program linked
/// against an umbrella short-format import library: Windows SDK
/// `WindowsApp.lib`/`OneCore.lib`-style `.lib` files that cover several
/// DLLs, here built with `llvm-lib` from two `llvm-dlltool` libraries).
///
/// GNU ld's default PE script collects `.idata$N` with `SORT(*)`, whose
/// file-name sort for archive members compares the archive name and then the
/// member name (ldlang.c: "files will be sorted by the name of the archive
/// and then the name of the file within the archive"). In an umbrella
/// library the members are named after their DLL, so GNU ld 2.44 writes
/// `alpha.dll` before `zeta.dll` whatever the member order and whatever the
/// order the program uses them in. The round-5 repair
/// (`gnu_short_import_descriptors_follow_archive_name_order`) sorts short
/// imports by archive name and then by member *index*
/// (crates/bald-pe-write-symbols/src/imports.rs, `then_with(a.member.cmp)`),
/// so with an archive whose `zeta.dll` members come first bald imports,
/// loads and initialises zeta.dll first: a different DLL load/DllMain order
/// and import directory from GNU ld's.
#[test]
fn gnu_short_import_descriptors_in_one_archive_follow_member_names() {
    if !has("llvm-mc") || !has("llvm-readobj") || !has("llvm-dlltool") || !has("llvm-lib") || !has("llvm-ar") {
        eprintln!("skipping: llvm-mc, llvm-readobj, llvm-dlltool, llvm-lib or llvm-ar missing");
        return;
    }
    let t = P::new();
    for dll in ["zeta", "alpha"] {
        let def = t.path(&format!("{dll}.def"));
        std::fs::write(&def, format!("LIBRARY {dll}.dll\nEXPORTS\n{dll}_v\n")).unwrap();
        let library = t.path(&format!("{dll}.lib"));
        run(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&library));
    }
    // An umbrella library whose zeta.dll members precede the alpha.dll ones.
    let umbrella = t.path("libumbrella.a");
    let mut zeta_first = false;
    for order in [["zeta.lib", "alpha.lib"], ["alpha.lib", "zeta.lib"]] {
        let _ = std::fs::remove_file(&umbrella);
        // Relative names: llvm-lib takes a leading `/` for an option.
        run(Command::new("llvm-lib").current_dir(t.path("")).arg("/out:libumbrella.a").args(order));
        let members = run(Command::new("llvm-ar").arg("t").arg(&umbrella));
        if members.lines().next() == Some("zeta.dll") {
            zeta_first = true;
            break;
        }
    }
    assert!(zeta_first, "could not build an umbrella library with zeta.dll members first");
    let linker = t.path("x86_64-w64-mingw32-ld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    for (name, calls) in [("one", "callq alpha_v\ncallq zeta_v"), ("two", "callq zeta_v\ncallq alpha_v")] {
        let object = t.assemble(name, "x86_64-w64-mingw32", &format!(".text\n.globl start\nstart:\n{calls}\nretq\n"));
        let image = t.path(&format!("{name}.exe"));
        run(Command::new(&linker)
            .env("BALD_CACHE", "0")
            .args(["-m", "i386pep", "-e", "start", "-o"])
            .arg(&image)
            .arg(&object)
            .arg(&umbrella));
        let dlls: Vec<String> = readobj(&["--coff-imports"], &image)
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: "))
            .map(str::to_string)
            .collect();
        // GNU ld 2.44: alpha.dll, zeta.dll for both programs.
        assert_eq!(
            dlls,
            ["alpha.dll", "zeta.dll"],
            "{name}: GNU ld sorts descriptors of one archive by member name; bald used member order"
        );
    }
}

/// Severity: runtime. Input: real-script:`ld --verbose` output (the
/// `$(LD) --verbose | sed` script generation projects use to start a custom
/// layout from the default one), compiler-generated objects.
///
/// The round-5 repair of `gnu_verbose_script_keeps_the_default_note_layout`
/// made bald's `--verbose` script reproduce its default x86-64 layout, and
/// docs say programs linked with it run. The script is one generic text for
/// every architecture: `.got : { *(.got .igot) }` before
/// `DATA_SEGMENT_RELRO_END`, `.got.plt` after it. On 32-bit ARM the PLT's
/// GOT slots are part of `.got` (GNU's `armelf_linux_eabi` script puts
/// `.got : { *(.got.plt) *(.igot.plt) *(.got) *(.igot) }` *after*
/// `DATA_SEGMENT_RELRO_END`, and bald's default link likewise starts `.got`
/// at the RELRO end). Linking a `-no-pie` hello world for
/// arm-linux-gnueabihf with bald's own `-no-pie --verbose` script puts the
/// whole `.got`, lazy PLT slots included, inside PT_GNU_RELRO; the loader
/// write-protects it and the first lazy `puts` call faults (SIGSEGV under
/// qemu-arm; it runs with `LD_BIND_NOW=1` or `-z now`). The same program
/// linked by bald with GNU ld's own ARM `--verbose` script runs.
/// Likely: crates/bald-args-gnu-defaults/src/default.ld (arch-generic GOT
/// placement around DATA_SEGMENT_RELRO_END).
#[test]
fn gnu_arm_verbose_script_keeps_lazy_plt_slots_writable() {
    if !have("arm-linux-gnueabihf-gcc") || !have("qemu-arm-static") || !Path::new("/usr/arm-linux-gnueabihf").is_dir() {
        eprintln!("skipping: arm-linux-gnueabihf-gcc, qemu-arm-static or the armhf sysroot is missing");
        return;
    }
    let t = TestDir::new();
    let bin = format!("-B{}/", driver_dir(&t, "ld").display());
    std::fs::write(t.path("p.c"), "#include <stdio.h>\nint main(void) { puts(\"hi\"); return 0; }\n").unwrap();
    let gcc = || {
        let mut c = Command::new("arm-linux-gnueabihf-gcc");
        c.current_dir(t.path("")).arg(&bin);
        c
    };
    let verbose = run_ok(gcc().args(["-O1", "-no-pie", "-Wl,--verbose", "p.c", "-o", "default"]), "verbose link");
    let mut script = String::new();
    let mut inside = false;
    for line in verbose.lines() {
        if line.starts_with("==========") {
            inside = !inside;
        } else if inside {
            script.push_str(line);
            script.push('\n');
        }
    }
    assert!(script.contains("SECTIONS"), "no script in --verbose output:\n{verbose}");
    std::fs::write(t.path("verbose.lds"), script).unwrap();
    run_ok(gcc().args(["-O1", "-no-pie", "p.c", "-Wl,-T,verbose.lds", "-o", "scripted"]), "scripted link");
    for image in ["default", "scripted"] {
        let out = Command::new("qemu-arm-static")
            .args(["-L", "/usr/arm-linux-gnueabihf"])
            .arg(t.path(image))
            .output()
            .expect("run qemu-arm-static");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "hi\n",
            "{image}: {:?} (bald's --verbose script leaves the lazy PLT slots in .got inside PT_GNU_RELRO)",
            out.status
        );
    }
}

/// Severity: wrong-output. Input: compiler-generated (`if (hook) hook();`
/// and `&weak_var ? weak_var : -1` for weak declarations, non-PIC, built
/// with `-ffunction-sections` and linked `--gc-sections`; s390x gcc's
/// crtbegin.o `_ITM_*`/`__gmon_start__` references take the same path, so
/// every `s390x-linux-gnu-gcc -no-pie -fuse-ld=lld -Wl,--gc-sections`
/// program differs).
///
/// LLD 23 writes an undefined weak symbol that live code references to
/// `.dynsym` of an executable linked against a shared library, also under
/// `--gc-sections`. The round-5 repair
/// (`lld_gc_drops_weak_references_made_only_by_discarded_sections`) stopped
/// publishing every weak declaration under `--gc-sections` and instead
/// relies on the scanners reporting live weak uses that settle statically
/// (`relaxed_imports`); only the x86-64 scanner was taught to
/// (crates/bald-reloc-scan-x86-64). The i386 (`R_386_32`/`R_386_PC32`) and
/// s390x (`R_390_PC32DBL` `larl`, `R_390_64`) scanners do not, so bald's
/// ld.lld personality now drops the live `hook`/`weak_var` entries LLD 23
/// keeps (without `--gc-sections` bald still matches LLD), changing the
/// dynamic symbol table that symbol-policy tools and `LD_PRELOAD`
/// interposition checks read.
#[test]
fn lld_gc_keeps_live_weak_imports_on_i386_and_s390x() {
    if !have("clang") || !have("llvm-readelf") {
        eprintln!("skipping: clang or llvm-readelf missing");
        return;
    }
    let reference = reference_lld_path(Flavor::LdLld);
    if !reference.is_file() {
        eprintln!("skipping: reference LLD is not available");
        return;
    }
    let t = TestDir::new();
    let bald = driver_dir(&t, "ld.lld").join("ld.lld");
    std::fs::write(
        t.path("main.c"),
        "extern void hook(void) __attribute__((weak));\nextern int weak_var __attribute__((weak));\n\
         extern void hidden_hook(void) __attribute__((weak, visibility(\"hidden\")));\n\
         extern int hidden_var __attribute__((weak, visibility(\"hidden\")));\n\
         extern void provided(void);\n\
         int _start(void) { provided(); if (hook) hook(); if (hidden_hook) hidden_hook();\n\
         return (&weak_var ? weak_var : -1) + (&hidden_var ? hidden_var : 0); }\n",
    )
    .unwrap();
    std::fs::write(t.path("lib.c"), "void provided(void) {}\n").unwrap();
    let weak_imports = |image: &Path| -> Vec<String> {
        let out = run_ok(Command::new("llvm-readelf").arg("--dyn-syms").arg(image), "llvm-readelf");
        let mut names: Vec<String> = out
            .lines()
            .filter(|line| line.contains(" WEAK ") && line.contains(" UND "))
            .filter_map(|line| line.split_whitespace().last().map(str::to_string))
            .collect();
        names.sort();
        names
    };
    let mut bad = Vec::new();
    for triple in ["i386-linux-gnu", "s390x-linux-gnu"] {
        let main = t.path(&format!("main-{triple}.o"));
        let lib = t.path(&format!("lib-{triple}.o"));
        run_ok(
            Command::new("clang")
                .args([&format!("--target={triple}"), "-O2", "-fno-pic", "-ffunction-sections", "-c"])
                .arg(t.path("main.c"))
                .arg("-o")
                .arg(&main),
            "clang main",
        );
        run_ok(
            Command::new("clang")
                .args([&format!("--target={triple}"), "-O2", "-fPIC", "-c"])
                .arg(t.path("lib.c"))
                .arg("-o")
                .arg(&lib),
            "clang lib",
        );
        let so = t.path(&format!("lib-{triple}.so"));
        run_ok(Command::new(&reference).arg("-shared").arg(&lib).arg("-o").arg(&so), "LLD -shared");
        let mut images = Vec::new();
        for (who, linker) in [("lld", &reference), ("bald", &bald)] {
            let image = t.path(&format!("{who}-{triple}"));
            run_ok(
                Command::new(linker).arg("--gc-sections").arg(&main).arg(&so).arg("-o").arg(&image),
                &format!("{who} link"),
            );
            images.push(weak_imports(&image));
        }
        assert!(!images[0].is_empty(), "{triple}: LLD 23 exports no weak import");
        if images[0] != images[1] {
            bad.push(format!("{triple}: LLD 23 {:?}, bald {:?}", images[0], images[1]));
        }
    }
    assert!(bad.is_empty(), "live weak imports missing from .dynsym under --gc-sections:\n{}", bad.join("\n"));
}
