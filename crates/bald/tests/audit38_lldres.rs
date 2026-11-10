#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-38 audit: ld.lld-personality symbol resolution fuzzing (COMMON
//! symbols with LTO, `-r` partial links feeding the final link, groups,
//! scripts with PROVIDE/INSERT, `--allow-multiple-definition`,
//! `--gc-sections` with export roots, default symbol versions in bitcode
//! and native objects, `--dynamic-list`, `--exclude-libs`), compared with
//! the pinned LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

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
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

/// bald invoked through a symlink called `ld.lld`.
fn bald_lld(dir: &Path) -> PathBuf {
    let link = dir.join("ld.lld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit38-lldres-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O1 -fPIE`
/// plus `flags`.
fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fPIE"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

/// Size column of the `.symtab` entry called `name`.
fn symbol_size(path: &Path, name: &str) -> Option<String> {
    let out = run_ok(Command::new("llvm-readelf").arg("-s").arg(path), "llvm-readelf -s");
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() >= 8 && fields[7] == name).then(|| fields[2].to_owned())
    })
}

/// Severity: runtime. Input: compiler-generated (found by the round-38
/// ld.lld resolution fuzzer's `-r` dimension: `-fcommon` C objects built
/// with `-flto=thin` and prelinked with `ld.lld -r`).
///
/// Two ThinLTO modules define the same tentative definition (`int
/// table[2];` and `int table[8];`). LLD merges COMMON symbols to the largest
/// size and alignment, so `ld.lld -r` writes one `COM` `table` of 32 bytes
/// (alignment 16). bald's `-r` keeps the first module's common, 8 bytes
/// aligned to 4 (full-LTO-only and native inputs are merged correctly, and
/// so is the final non-relocatable link). The final link of that partial
/// object allocates only 8 bytes, and `fill()` writing `table[2..7]`
/// overwrites the neighbouring `guard` array.
#[test]
fn lld_relocatable_thin_lto_commons_keep_the_largest_size() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = scratch("rthincommon");
    compile(
        &dir,
        "a",
        "int table[2];\nint count_a(void) { return table[0] + table[1]; }\n",
        &["-fcommon", "-flto=thin"],
    );
    compile(
        &dir,
        "b",
        "int table[8];\nvoid fill(void) { for (int i = 0; i < 8; i++) table[i] = i + 1; }\n",
        &["-fcommon", "-flto=thin"],
    );
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nint count_a(void); void fill(void);\nint guard[4];\n\
         int main(void) { fill(); printf(\"%d guard %d %d %d %d\\n\", count_a(), guard[0], guard[1], guard[2], guard[3]); return 0; }\n",
        &["-fno-common"],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for (linker, out) in [(&reference, "ref.o"), (&bald, "bald.o")] {
        run_ok(
            Command::new(linker).current_dir(&dir).env("BALD_CACHE", "0").args(["-r", "a.o", "b.o", "-o", out]),
            out,
        );
    }
    assert_eq!(symbol_size(&dir.join("ref.o"), "table").as_deref(), Some("32"), "reference COMMON size");
    let mut runs = Vec::new();
    for partial in ["ref.o", "bald.o"] {
        let exe = format!("{partial}.out");
        run_ok(
            Command::new("clang")
                .current_dir(&dir)
                .arg("-fuse-ld=lld")
                .arg(format!("--ld-path={}", reference.display()))
                .args(["-pie", "m.o", partial, "-o", &exe]),
            &exe,
        );
        let ran = run_ok(&mut Command::new(dir.join(&exe)), &exe);
        runs.push(String::from_utf8_lossy(&ran.stdout).into_owned());
    }
    assert_eq!(runs[0], "3 guard 0 0 0 0\n", "reference run");
    assert_eq!(
        symbol_size(&dir.join("bald.o"), "table").as_deref(),
        Some("32"),
        "bald's -r output must keep the largest COMMON size; a program linked from it prints {:?}",
        runs[1]
    );
    assert_eq!(runs[1], runs[0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Build `lib<stem>.so` (soname `lib<stem>.so`) from `source` with the
/// reference LLD.
fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(format!("-Wl,-soname,lib{stem}.so"))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

/// Link a PIE with clang through `linker` and run it: `Ok(stdout)` or
/// `Err(link diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let linked = Command::new("clang")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
        .args(["-pie", "-L."])
        .args(args)
        .arg("-Wl,-rpath,$ORIGIN")
        .arg("-o")
        .arg(out)
        .output()
        .expect("spawn clang");
    if !linked.status.success() {
        return Err(String::from_utf8_lossy(&linked.stderr).into_owned());
    }
    let ran = run_ok(&mut Command::new(dir.join(out)), out);
    Ok(String::from_utf8_lossy(&ran.stdout).into_owned())
}

/// Severity: runtime (rejection with a named version-script entry). Input:
/// compiler-generated (found by the round-38 ld.lld resolution fuzzer,
/// x86_64 LTO seed 419; reduced to C: a program with an export version
/// script and a linker script that `PROVIDE`s a default for a variable a
/// shared library also defines, linked against a `-flto` static archive
/// whose member defines it too but is never pulled in).
///
/// LLD 23 adds `libd.so`'s `var1` first, so the lazy archive member stays
/// unextracted; `PROVIDE(var1 = varalt)` then defines `var1`, because a
/// shared symbol is not "defined" for `PROVIDE`
/// (`LinkerScript::shouldDefineSym`). The program reads its own `varalt`
/// and prints `778`. bald agrees with a native archive member, without the
/// version script, and without the archive.
///
/// With the bitcode member and any version script (`VX { global: *; };`
/// here) bald leaves `var1` bound to `libd.so` and the program prints
/// `171`; with a named entry (`VX { global: var1; local: *; };`) it refuses
/// the link: "version script assigns version to undefined symbol `var1`".
/// Likely: the LTO pre-pass treats the version-script name as settled by the
/// shared definition before the script's PROVIDE is considered
/// (crates/bald-elf-provide-facts / bald-link-lto native symbol facts).
#[test]
fn lld_provide_over_a_shared_definition_survives_a_lazy_bitcode_member_and_a_version_script() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("provide-lazy-bitcode");
    shared(&dir, "d", "int var1 = 171;\n");
    compile(&dir, "lz", "int var1 = 304;\n", &["-flto"]);
    archive(&dir, "liblz.a", &["lz.o"]);
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nextern int var1;\nint varalt = 778;\n\
         int main(void) { printf(\"%d\\n\", var1); return 0; }\n",
        &[],
    );
    std::fs::write(dir.join("p.lds"), "PROVIDE(var1 = varalt);\n").unwrap();
    std::fs::write(dir.join("glob.map"), "VX { global: *; };\n").unwrap();
    std::fs::write(dir.join("named.map"), "VX { global: var1; local: *; };\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for map in ["glob.map", "named.map"] {
        let flag = format!("-Wl,--version-script={map}");
        let args = ["m.o", "-ld", "liblz.a", "p.lds", flag.as_str()];
        let expected = link_and_run(&dir, &reference, &args, "ref.out").expect("LLD 23 links");
        assert_eq!(expected, "778\n", "reference with {map}");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald.out"),
            Ok(expected),
            "bald must let PROVIDE define var1 over libd.so's definition with {map}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// Severity: runtime. Input: compiler-generated (found by the round-38
/// ld.lld resolution fuzzer, x86_64 LTO seed 78; reduced to C: a program
/// linked with `--exclude-libs=ALL`, an `INSERT AFTER .data` script adding
/// its own output section, and `--defsym` redirecting a variable that a
/// bundled static library member defines and a shared library defines
/// too).
///
/// `--defsym=var1=varalt` replaces the excluded member's definition, so
/// LLD 23 no longer treats `var1` as an excluded-library symbol and, since
/// `libd.so` defines `var1`, exports the program's `var1`: the library's
/// `dfn()` reads the program's `varalt` and the program prints `778 778`.
/// bald agrees without the script (or with an empty one), and without
/// `--exclude-libs`.
///
/// With the INSERT script bald leaves `var1` out of `.dynsym`; `libd.so`
/// keeps its own copy and the program prints `778 152`. Likely: the
/// script-symbol path (crates/bald-elf-provide-facts /
/// bald-layout-dyn-symbols) keeps the excluded-archive flag of the
/// definition the `--defsym` replaced.
#[test]
fn lld_defsym_over_an_excluded_archive_definition_stays_exported_with_an_insert_script() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("defsym-exclude-insert");
    shared(&dir, "d", "__attribute__((weak)) int var1[1] = {152};\nint dfn(void) { return var1[0]; }\n");
    compile(&dir, "lib", "int var1[1] = {200};\nint lib_value(void) { return var1[0]; }\n", &[]);
    archive(&dir, "libl.a", &["lib.o"]);
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nint lib_value(void); int dfn(void);\nint varalt[1] = {778};\n\
         __attribute__((section(\".mydata\"), used)) int mydat[4] = {555};\n\
         int main(void) { printf(\"%d %d\\n\", lib_value(), dfn()); return 0; }\n",
        &[],
    );
    std::fs::write(dir.join("i.lds"), "SECTIONS { .mydata : { *(.mydata) } } INSERT AFTER .data;\n").unwrap();
    let args = ["m.o", "libl.a", "-ld", "i.lds", "-Wl,--exclude-libs=ALL", "-Wl,--defsym=var1=varalt"];
    let expected = link_and_run(&dir, &reference_lld_path(Flavor::LdLld), &args, "ref.out").expect("LLD 23 links");
    assert_eq!(expected, "778 778\n", "reference run");
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald.out"),
        Ok(expected),
        "bald must export the --defsym definition of var1 that libd.so also defines"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime (rejection for a strong definition). Input:
/// compiler-generated (found by the round-38 ld.lld resolution fuzzer,
/// x86_64 ThinLTO seeds 325 and 3222; reduced to C: a library whose
/// versioned entry point is a `.symver` default (`api@@V2`) in an
/// LTO-compiled object, next to a native weak fallback `api` or a static
/// archive whose member also defines `api`).
///
/// LLD 23 inserts a default-version definition under its stem
/// (`SymbolTable::insert`), bitcode or not: `api@@V2` is the definition of
/// `api`. So (1) in `-shared api.o fallback.o` the first of the two weak
/// definitions, `api@@V2`, wins and the program prints `2`; (2) in
/// `m.o api.o libar.a` the reference from `m.o` is already defined and the
/// archive member is not extracted, the program prints `2`. bald agrees for
/// a native `api.o`. This is the mirror of the repaired audit33_lldmix case
/// (native `foo@@V2` against a bitcode plain `foo`): here the version is on
/// the bitcode side.
///
/// With `-flto`/`-flto=thin` on `api.o` bald (1) lets the later native weak
/// `api` win (prints `5`) and (2) extracts `libar.a(ar.o)` for `api`: with
/// a weak `api@@V2` the program runs the member's body and constructor,
/// with a strong one bald refuses: "duplicate symbol: api@@V2 defined in
/// both <out>.lto.o and libar.a(ar.o)". Likely: the bitcode symbol table
/// keeps `api@@V2` as a separate name during resolution and archive demand
/// (crates/bald-lto-resolution `settle`, crates/bald-resolve-extract-demand)
/// instead of entering it under `api`.
#[test]
fn lld_lto_default_version_definition_is_the_definition_of_its_plain_name() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = scratch("weak-symver");
    std::fs::write(dir.join("v.map"), "V2 { global: api; };\n").unwrap();
    compile(&dir, "fallback", "__attribute__((weak)) int api(void) { return 5; }\n", &["-fPIC"]);
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nint api(void);\nint main(void) { printf(\"%d\\n\", api()); return 0; }\n",
        &[],
    );
    let source = "__attribute__((weak)) int api_v2(void) { return 2; }\n__asm__(\".symver api_v2, api@@V2\");\n";
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for lto in ["-flto", "-flto=thin"] {
        compile(&dir, "api", source, &["-fPIC", lto]);
        let mut runs = Vec::new();
        for (linker, lib) in [(&reference, "ref"), (&bald, "bald")] {
            run_ok(
                Command::new("clang")
                    .current_dir(&dir)
                    .env("BALD_CACHE", "0")
                    .arg("-fuse-ld=lld")
                    .arg(format!("--ld-path={}", linker.display()))
                    .args(["-shared", "api.o", "fallback.o", "-Wl,--version-script=v.map"])
                    .arg(format!("-Wl,-soname,lib{lib}.so"))
                    .arg("-o")
                    .arg(format!("lib{lib}.so")),
                lib,
            );
            let lib_flag = format!("-l{lib}");
            runs.push(
                link_and_run(&dir, &reference, &["m.o", lib_flag.as_str()], &format!("{lib}.out"))
                    .expect("link program"),
            );
        }
        assert_eq!(runs[0], "2\n", "reference with {lto}");
        assert_eq!(runs[1], runs[0], "bald's library must keep the first weak definition, api@@V2, with {lto}");
    }
    compile(
        &dir,
        "ar",
        "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"member extracted\"); }\nint api(void) { return 7; }\n",
        &[],
    );
    archive(&dir, "libar.a", &["ar.o"]);
    let strong = source.replace("__attribute__((weak)) ", "");
    for (stem, source) in [("weak", source), ("strong", strong.as_str())] {
        compile(&dir, stem, source, &["-flto"]);
        let object = format!("{stem}.o");
        let args = ["m.o", object.as_str(), "libar.a", "-Wl,--version-script=v.map"];
        let expected = link_and_run(&dir, &reference, &args, "ref.out").expect("LLD 23 links");
        assert_eq!(expected, "2\n", "reference with a {stem} api@@V2");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald.out"),
            Ok(expected),
            "bald must not extract libar.a(ar.o) for an api that the bitcode {stem} api@@V2 defines"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
