#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-36 audit: ld.lld-personality symbol resolution fuzzing (COMMON,
//! weak, strong, references and DSO definitions with every visibility,
//! archives and `--start-lib`, LTO, `--exclude-libs`, version scripts),
//! compared with the pinned LLD 23.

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
    let dir = std::env::temp_dir().join(format!("bald-audit36-lldres-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O1` plus
/// `flags`.
fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O1", "-fcommon"])
            .args(flags)
            .arg(&file)
            .arg("-o")
            .arg(format!("{stem}.o")),
        &file,
    );
}

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
}

/// Build `lib<stem>.so` from `source` with the reference LLD.
fn shared(dir: &Path, stem: &str, source: &str) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-O1", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

/// Link with clang through `linker` and run the result: `Ok(stdout)` or
/// `Err(link diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let linked = Command::new("clang")
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .arg("-fuse-ld=lld")
        .arg(format!("--ld-path={}", linker.display()))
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

/// Severity: rejection. Input: compiler-generated (found by the round-36
/// ld.lld resolution fuzzer, x86_64 seeds 291, 401, 673, 789, 5179, 5319
/// and LTO seed 1330; reduced to C. A program that bundles a static copy
/// of a library next to the shared one and declares the shared name hidden,
/// as `#pragma GCC visibility push(hidden)` headers do).
///
/// LLD 23 replaces a lazy (archive or `--start-lib`) symbol by a shared
/// definition read later, and ignores a lazy symbol read while a shared
/// definition is in place (`Symbol::resolve(SharedSymbol)` /
/// `resolve(LazySymbol)`); a later hidden or protected reference only turns
/// the name undefined again, for inputs that follow it. So in `main.o
/// liba.a libd.so ref.o late.o` and `main.o libd.so liba.a ref.o late.o`,
/// `liba.a(a.o)` is never extracted, `late.o` defines `var1` and the
/// program prints `3 0` (without `late.o`, LLD refuses: "undefined hidden
/// symbol: var1"). With a default-visibility reference bald agrees.
///
/// bald extracts `a.o` for `ref.o`'s hidden reference and then refuses the
/// link: "duplicate symbol: var1 >>> defined in liba.a(a.o) >>> defined in
/// late.o". With a later COMMON or weak definition instead of `late.o` it
/// links, but `var1` takes the member's value (fuzzer: `300` instead of `0`,
/// `202` instead of `204`), also in `-shared` links and with a bitcode
/// program object. Likely: the `local` reference path in
/// crates/bald-resolve-extract-seeds/src/lib.rs and `QueueEntry::
/// definition_state` (crates/bald-resolve-extract-queue/src/lib.rs), which
/// lets a non-default-visibility reference ignore shared definitions for
/// every lazy member, not only those read after it.
#[test]
fn lld_shared_definition_forgets_a_lazy_member_a_later_hidden_reference_cannot_extract() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("lazy-shared");
    compile(&dir, "a", "int var1 = 7;\nint from_archive(void) { return 1; }\n", &["-fPIE"]);
    compile(
        &dir,
        "ref",
        "extern int var1 __attribute__((visibility(\"hidden\")));\nint get(void) { return var1; }\n",
        &["-fPIE"],
    );
    compile(&dir, "late", "int var1 = 3;\n", &["-fPIE"]);
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nint get(void);\nint from_archive(void) __attribute__((weak));\n\
         int main(void) { printf(\"%d %d\\n\", get(), from_archive ? 1 : 0); return 0; }\n",
        &["-fPIE"],
    );
    archive(&dir, "liba.a", &["a.o"]);
    shared(&dir, "d", "int var1 = 5;\n");
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for order in
        [["main.o", "liba.a", "libd.so", "ref.o", "late.o"], ["main.o", "libd.so", "liba.a", "ref.o", "late.o"]]
    {
        let mut args = vec!["-pie"];
        args.extend(order);
        let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
        assert_eq!(expected, "3 0\n", "LLD 23 does not extract liba.a(a.o) for {order:?}");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald"),
            Ok(expected),
            "bald extracts liba.a(a.o) for the hidden reference although the shared definition \
             displaced its lazy symbol ({order:?})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (found by the round-36
/// ld.lld resolution fuzzer, x86_64 LTO seed 636 and riscv64 ThinLTO seed
/// 3267: a program with a plugin interface linked with `--exclude-libs=ALL`
/// and an export version script with a named node, against a `-flto`
/// static archive and a plugin DSO that weakly references a name the
/// archive defines).
///
/// LLD 23's `excludeLibs` clears `isExported` for every definition of an
/// excluded archive member, native or bitcode, and a version script does not
/// set it again, so an executable (no `-E`) does not export `helper` although
/// `libplug.so` references it and `v.map` is `V1 { global: *; };`: the
/// plugin sees no definition and the program prints `6 -1` (`6 3` against
/// `libpd.so`, which has its own weak `helper = 3`). bald agrees for a native
/// member, without the version script, and for an anonymous `{ global: *; };`
/// (the case audit33_lldmix's test covers; repair a1693889c).
///
/// With the bitcode member and a named version node, bald exports
/// `helper@@V1`: the plugins bind to the program's `helper` and it prints
/// `6 5` both times. a1693889c only stopped anonymous nodes from overriding
/// the exclusion (`VersionScript::overrides_archive_exclusion` in
/// crates/bald-version-script/src/lib.rs); for an executable the override
/// must not create an export that LLD's `isExported` never had.
#[test]
fn lld_exclude_libs_keeps_a_bitcode_member_unexported_under_a_named_version_node() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("exclude-named");
    compile(&dir, "bar", "int helper = 5;\nint helper_fn(void) { return 1; }\n", &["-fPIE", "-flto"]);
    compile(
        &dir,
        "foo",
        "extern int helper;\nint helper_fn(void);\nint api(void) { return helper + helper_fn(); }\n",
        &["-fPIE"],
    );
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nint api(void);\nint plug(void);\n\
         int main(void) { printf(\"%d %d\\n\", api(), plug()); return 0; }\n",
        &["-fPIE"],
    );
    archive(&dir, "libbar.a", &["bar.o"]);
    shared(
        &dir,
        "plug",
        "extern int helper __attribute__((weak));\nint plug(void) { return &helper ? helper : -1; }\n",
    );
    shared(&dir, "pd", "__attribute__((weak)) int helper = 3;\nint plug(void) { return helper; }\n");
    std::fs::write(dir.join("v.map"), "V1 { global: *; };\n").unwrap();
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for (lib, want) in [("-lplug", "6 -1\n"), ("-lpd", "6 3\n")] {
        let args = [
            "-flto",
            "-pie",
            "main.o",
            "foo.o",
            "libbar.a",
            "-L.",
            lib,
            "-Wl,--exclude-libs,ALL",
            "-Wl,--version-script=v.map",
        ];
        let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
        assert_eq!(expected, want, "LLD 23 keeps the excluded member's helper unexported ({lib})");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald"),
            Ok(expected),
            "bald exports the excluded bitcode member's helper under a named version node ({lib})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (found by the round-36
/// ld.lld resolution fuzzer, riscv64 LTO seed 3326 and x86_64 ThinLTO seed
/// 5059; reduced to C. An `-flto` object that declares a bundled static
/// library's variable hidden, linked next to a shared library that also
/// defines it).
///
/// A hidden or protected undefined reference cannot bind to a shared
/// definition: LLD 23 turns the name undefined again
/// (`Symbol::resolve(Undefined)` on a `SharedSymbol`) and extracts the next
/// archive member that defines it. For `libp.so ref.o libs.a main.o` the
/// member `s.o` is loaded and the program prints `5 5`, whether `ref.o` is
/// native or bitcode (and with a COMMON or weak definition in the member
/// too); bald agrees for the native `ref.o`.
///
/// With `ref.o` compiled `-flto` (full or thin, also on riscv64 and with a
/// versioned `libp.so`, or with the shared library after `ref.o`), bald does
/// not extract `s.o` and refuses the link: "undefined symbol: var1 (strong
/// reference from claimed IR)". The IR symbol table's reference evidently
/// does not carry the non-default visibility into the archive decision
/// (`GsymMeta::LOCAL_REFERENCE`, crates/bald-input-scan/src/lib.rs, or the
/// bitcode reader feeding crates/bald-resolve-extract-seeds).
#[test]
fn lld_bitcode_hidden_reference_after_a_shared_definition_extracts_an_archive_member() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("ir-hidden");
    shared(&dir, "p", "int var1 = 170;\n");
    compile(
        &dir,
        "ref",
        "extern int var1 __attribute__((visibility(\"hidden\")));\nint get(void) { return var1; }\n",
        &["-fPIE", "-flto"],
    );
    compile(&dir, "s", "int var1 = 5;\n", &["-fPIE"]);
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nextern int var1;\nint get(void);\n\
         int main(void) { printf(\"%d %d\\n\", get(), var1); return 0; }\n",
        &["-fPIE"],
    );
    archive(&dir, "libs.a", &["s.o"]);
    let reference = reference_lld_path(Flavor::LdLld);
    let args = ["-flto", "-pie", "libp.so", "ref.o", "libs.a", "main.o"];
    let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
    assert_eq!(expected, "5 5\n", "LLD 23 extracts libs.a(s.o) for the hidden bitcode reference");
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald"),
        Ok(expected),
        "bald does not extract libs.a(s.o) for a hidden reference from bitcode after a shared definition"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
