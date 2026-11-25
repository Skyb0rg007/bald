#![cfg(target_os = "linux")]
//! Round-15 audit: partial links (`-r`) involving LTO objects and archives,
//! found by differential fuzzing ({GNU ld 2.44, bald} for `-r` x {GNU ld
//! 2.44, bald} for the final link; random objects, archives, nested `-r`
//! outputs, `--whole-archive` and `-u` roots, GCC slim/fat LTO members).

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"))
}

/// The ar of GNU ld's own binutils when it has one, else the host's. Older
/// releases index a mixed IR and native object by its IR symbols only, so
/// GNU ld 2.44 cannot find the object's native definitions in the archive.
fn gnu_ar() -> PathBuf {
    let beside = gnu_ld().with_file_name("ar");
    if beside.is_file() { beside } else { PathBuf::from("ar") }
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// GCC's LTO plugin, which `gcc -flto` hands to the linker.
fn have_gcc_lto() -> bool {
    let found = Command::new("gcc")
        .arg("-print-prog-name=lto-wrapper")
        .output()
        .is_ok_and(|output| Path::new(String::from_utf8_lossy(&output.stdout).trim()).is_file());
    if !found {
        eprintln!("skipping: GCC LTO support missing");
    }
    found
}

fn have_gnu_ld() -> bool {
    let found = gnu_ld().is_file();
    if !found {
        eprintln!("skipping: GNU ld 2.44 missing at {}", gnu_ld().display());
    }
    found
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and `ref/ld`
/// (GNU ld 2.44) for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit15-rlto-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bald", "ref"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink(bald_executable(), dir.join("bald/ld")).unwrap();
    if gnu_ld().is_file() {
        std::os::unix::fs::symlink(gnu_ld(), dir.join("ref/ld")).unwrap();
    }
    dir
}

/// Compile `source` with `gcc -O1 <flags> -c` into `dir/<stem>.o`.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .arg("-O1")
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link `args` with `gcc -flto -B<dir>/<linker>` and return the program's
/// output.
fn link_and_run(dir: &Path, linker: &str, args: &[&str]) -> String {
    let bin = format!("-B{}", dir.join(linker).display());
    ok(
        Command::new("gcc").arg(&bin).arg("-flto").args(args).args(["-o", "prog"]).current_dir(dir),
        &format!("final link with {linker}"),
    );
    let run = ok(&mut Command::new(dir.join("prog")), "program");
    String::from_utf8_lossy(&run.stdout).into_owned()
}

const MIXED_MAIN: &str = "#include <stdio.h>\n\
    extern int native_part(void);\nextern int lto_part(void);\n\
    int main(void) { printf(\"%d %d\\n\", native_part(), lto_part()); return 0; }\n";

/// Severity: runtime. Input: compiler-generated (a plain `ld -r` of one
/// ordinary object and one `-flto -ffat-lto-objects` object, as Makefiles
/// that combine a directory's objects with `$(LD) -r` do; round-15 fuzzer
/// seed 115).
///
/// GNU ld 2.44 `-r` of a mix of LTO IR and non-LTO objects, run without the
/// LTO plugin, keeps the IR sections and stores the non-LTO objects'
/// relocatable link in a `.gnu_object_only` section (SHT_GNU_OBJECT_ONLY,
/// SHF_EXCLUDE); a later plugin link compiles the IR and also links the
/// `.gnu_object_only` object, so the non-LTO code survives. bald writes the
/// native code next to the IR sections with no `.gnu_object_only`: the
/// final `gcc -flto` link (GNU ld 2.44 or bald) hands the file to the
/// plugin, whose IR symbol table only lists `lto_part`, and the native
/// `native_part` is lost (`undefined reference to native_part`).
/// Likely: crates/bald-elf-partial-policy / crates/bald-output-rel (no
/// `.gnu_object_only` packaging for mixed IR/non-IR `-r` inputs).
#[test]
fn partial_link_of_mixed_ir_and_native_objects_keeps_native_code_for_lto() {
    if !have(&["gcc"]) || !have_gcc_lto() || !have_gnu_ld() {
        return;
    }
    let dir = scratch("object-only-write");
    cc(&dir, "native", &[], "int native_part(void) { return 6; }\n");
    cc(&dir, "fat", &["-flto", "-ffat-lto-objects"], "int lto_part(void) { return 5; }\n");
    cc(&dir, "main", &["-flto"], MIXED_MAIN);
    ok(
        Command::new(bald_executable()).args(["-r", "native.o", "fat.o", "-o", "combined.o"]).current_dir(&dir),
        "bald -r",
    );
    let bin = format!("-B{}", dir.join("ref").display());
    let link = Command::new("gcc")
        .args([&bin, "-flto", "main.o", "combined.o", "-o", "prog"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&link.stderr).into_owned();
    let stdout = if link.status.success() {
        String::from_utf8_lossy(&ok(&mut Command::new(dir.join("prog")), "program").stdout).into_owned()
    } else {
        String::new()
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(link.status.success(), "GNU ld 2.44 cannot link bald's -r output: {stderr}");
    assert_eq!(stdout, "6 5\n");
}

/// Severity: runtime. Input: compiler-generated (GNU ld 2.44 `ld -r` of one
/// ordinary object and one `-flto` object, as Makefiles that combine a
/// directory's objects with `$(LD) -r` produce; round-15 fuzzer seeds 115,
/// 219).
///
/// A relocatable object that GNU ld 2.44 wrote from mixed LTO IR and
/// non-LTO inputs carries the non-LTO part as an embedded relocatable
/// object in its `.gnu_object_only` section. GNU ld links that embedded
/// object whenever the plugin claims the file's IR, so `gcc -flto main.o
/// combined.o` prints `6 5`. bald ignores `.gnu_object_only`: the link
/// fails with `undefined symbol: native_part (strong reference from claimed
/// IR)` (with a weak reference the native code silently disappears).
/// Likely: crates/bald-gcc-lto-route / crates/bald-link-lto-plugin (claimed
/// files' `.gnu_object_only` payload is never added as an input).
#[test]
fn lto_link_uses_the_object_only_section_of_a_gnu_partial_link() {
    if !have(&["gcc"]) || !have_gcc_lto() || !have_gnu_ld() {
        return;
    }
    let dir = scratch("object-only-read");
    cc(&dir, "native", &[], "int native_part(void) { return 6; }\n");
    cc(&dir, "slim", &["-flto"], "int lto_part(void) { return 5; }\n");
    cc(&dir, "main", &["-flto"], MIXED_MAIN);
    ok(Command::new(gnu_ld()).args(["-r", "native.o", "slim.o", "-o", "combined.o"]).current_dir(&dir), "GNU ld -r");
    let reference = link_and_run(&dir, "ref", &["main.o", "combined.o"]);
    assert_eq!(reference, "6 5\n", "GNU ld 2.44 links the .gnu_object_only payload");
    let bin = format!("-B{}", dir.join("bald").display());
    let link = Command::new("gcc")
        .args([&bin, "-flto", "main.o", "combined.o", "-o", "prog"])
        .env("BALD_CACHE", "0")
        .current_dir(&dir)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&link.stderr).into_owned();
    let stdout = if link.status.success() {
        String::from_utf8_lossy(&ok(&mut Command::new(dir.join("prog")), "program").stdout).into_owned()
    } else {
        String::new()
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(link.status.success(), "bald rejects the GNU -r output: {stderr}");
    assert_eq!(stdout, "6 5\n");
}

/// The native sublink must omit the fat IR object's constructor, preserve
/// nested payloads, and advertise native-only archive providers before LTO.
#[test]
fn mixed_partial_keeps_constructor_ownership_and_native_archive_providers() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() || !have_gnu_ld() {
        return;
    }
    let dir = scratch("nested-native-archive");
    cc(
        &dir,
        "native",
        &[],
        "int count; __attribute__((constructor)) static void init(void) { count += 100; } int native_part(void) { return 6; }\n",
    );
    cc(
        &dir,
        "fat",
        &["-flto", "-ffat-lto-objects"],
        "extern int count; __attribute__((constructor)) static void init(void) { count += 1; } int lto_part(void) { return 5; }\n",
    );
    cc(&dir, "extra", &[], "int extra(void) { return 7; }\n");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nextern int count, native_part(void), lto_part(void); int main(void) { printf(\"%d %d %d\\n\", native_part(), lto_part(), count); }\n",
    );
    ok(
        Command::new(bald_executable()).args(["-r", "native.o", "fat.o", "-o", "combined.o"]).current_dir(&dir),
        "mixed partial",
    );
    ok(
        Command::new(bald_executable()).args(["-r", "combined.o", "extra.o", "-o", "nested.o"]).current_dir(&dir),
        "nested partial",
    );
    for linker in ["ref", "bald"] {
        assert_eq!(link_and_run(&dir, linker, &["main.o", "nested.o"]), "6 5 101\n");
    }
    ok(Command::new(gnu_ar()).args(["rcs", "combined.a", "combined.o"]).current_dir(&dir), "native archive");
    cc(
        &dir,
        "native_main",
        &["-flto"],
        "#include <stdio.h>\nextern int native_part(void); int main(void) { printf(\"%d\\n\", native_part()); }\n",
    );
    for linker in ["ref", "bald"] {
        assert_eq!(link_and_run(&dir, linker, &["native_main.o", "combined.a"]), "6\n");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: wrong-output. Input: compiler-generated (an optional entry
/// point declared `__attribute__((weak_import))`, as availability-guarded
/// code does, plus `-u _hook` to require it; found while fuzzing Mach-O
/// `-r` inputs, round-15 Mach-O seed 251, where it shows the same in the
/// direct link).
///
/// ld64.lld 23 treats a `-u` name as a strong (non-weak) reference: a
/// symbol is weakly imported only when every reference to it is weak. With
/// `m.o -lhook -u _hook`, where `m.o` references `hook` only through a
/// `weak_import` declaration and `libhook.dylib` defines it, the reference
/// links `libhook.dylib` with `LC_LOAD_DYLIB` and binds `_hook` without
/// the weak-import flag (without `-u` both use `LC_LOAD_WEAK_DYLIB`).
/// bald keeps `LC_LOAD_WEAK_DYLIB` and the weak-import bind, so dyld starts
/// the program without the library that `-u` made mandatory (and leaves
/// `hook` null) instead of refusing to load it.
/// Likely: crates/bald-macho-symbol-plan / crates/bald-macho-dylib-plan
/// (weak-import status ignores the command-line undefined).
#[test]
fn macho_u_option_makes_a_weak_import_strong() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    let stub = |name: &str, install: &str, symbols: &str| {
        std::fs::write(
            root.join("usr/lib").join(name),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    };
    stub("libSystem.tbd", "/usr/lib/libSystem.B.dylib", "dyld_stub_binder");
    stub("libhook.tbd", "/usr/lib/libhook.dylib", "_hook");
    let main = t.cc_with(
        "m.c",
        "extern int hook(void) __attribute__((weak_import));\n\
         int main(void) { return hook ? hook() : 0; }\n",
        &["-O1"],
    );
    let load_kinds = |linker: &Path, out: &str| {
        let out = t.path(out);
        let status = Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
            .arg(&root)
            .arg(&main)
            .args(["-lhook", "-lSystem", "-u", "_hook", "-o"])
            .arg(&out)
            .output()
            .unwrap();
        assert_success(&status, "ld64.lld link");
        dylib_commands(&std::fs::read(&out).unwrap())
            .into_iter()
            .filter(|command| command.name == "/usr/lib/libhook.dylib")
            .map(|command| command.cmd)
            .collect::<Vec<_>>()
    };
    const LC_LOAD_DYLIB: u32 = 0xc;
    assert_eq!(
        load_kinds(&reference_lld_path(Flavor::Ld64Lld), "ref"),
        [LC_LOAD_DYLIB],
        "ld64.lld 23 loads libhook strongly for -u"
    );
    assert_eq!(
        load_kinds(&bald_executable(), "bald"),
        [LC_LOAD_DYLIB],
        "-u _hook is a strong reference, so libhook.dylib must not be weakly linked"
    );
}
