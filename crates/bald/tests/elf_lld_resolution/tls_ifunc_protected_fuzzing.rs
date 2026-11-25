#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-37 audit: ld.lld-personality symbol resolution fuzzing (TLS,
//! IFUNC, protected shared definitions, copy relocations, shared-library
//! undefined policies, `-u`/`--undefined-glob`/`--defsym` roots, `--wrap`,
//! version scripts, `-shared` outputs consumed by an executable, LTO),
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
    let dir = std::env::temp_dir().join(format!("bald-audit37-lldres-{name}-{}", std::process::id()));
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

fn archive(dir: &Path, name: &str, members: &[&str]) {
    let _ = std::fs::remove_file(dir.join(name));
    run_ok(Command::new("llvm-ar").current_dir(dir).arg("rcs").arg(name).args(members), "llvm-ar");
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

/// Link a PIE with clang through `linker` and run it: `Ok((stdout,
/// DT_NEEDED list))` or `Err(link diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<(String, Vec<String>), String> {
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
    let dynamic = run_ok(Command::new("llvm-readelf").arg("-d").arg(dir.join(out)), "llvm-readelf -d");
    let needed = String::from_utf8_lossy(&dynamic.stdout)
        .lines()
        .filter_map(|line| line.split("Shared library: [").nth(1))
        .map(|rest| rest.trim_end_matches(']').to_owned())
        .collect();
    Ok((String::from_utf8_lossy(&ran.stdout).into_owned(), needed))
}

/// Severity: wrong-output. Input: compiler-generated (found by the round-37
/// ld.lld resolution fuzzer, x86_64 seeds 33 and 2001; reduced to C. A
/// library whose only matching definition is weak, linked `--as-needed`
/// with an `--undefined-glob` root, as plugin-registration builds do).
///
/// LLD 23's `--undefined-glob` marks every matching symbol used
/// (`handleUndefined`) but only a non-weak shared symbol makes its library
/// needed: the matched `SharedSymbol` keeps the binding of the library's
/// definition, so a weak definition (`__attribute__((weak)) int var1`)
/// leaves an `--as-needed` library without `DT_NEEDED`. For
/// `main.o --as-needed -lx --undefined-glob='var*'` LLD writes no
/// `NEEDED libx.so` and the program's weak reference to the library's
/// `dfn` stays null ("no library"). (The same holds when the library
/// versions `var1` and the program defines `var1` itself: the glob then
/// matches only the versioned `var1@V1` entry.) With a strong definition
/// LLD keeps the library and bald agrees.
///
/// bald adds `NEEDED libx.so`, so `dfn` binds and the program prints
/// "library". A34-DSOIN's repair (a weak *reference* matched by the glob
/// stays weak) does not cover a weak *definition*. Likely: the forced-glob
/// provider retention in crates/bald-dso-selection-policy /
/// crates/bald-resolve-extract-globs, which ignores the shared definition's
/// binding.
#[test]
fn lld_undefined_glob_matching_only_a_weak_shared_definition_keeps_an_as_needed_library_unneeded() {
    if !tools(&["clang", "llvm-readelf"]) {
        return;
    }
    let dir = scratch("glob-weak");
    shared(&dir, "x", "__attribute__((weak)) int var1 = 172;\nint dfn(void) { return 1; }\n");
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nextern int dfn(void) __attribute__((weak));\n\
         int main(void) { puts(dfn ? \"library\" : \"no library\"); return 0; }\n",
        &[],
    );
    let args = ["main.o", "-Wl,--as-needed", "-lx", "-Wl,--undefined-glob=var*"];
    let reference = reference_lld_path(Flavor::LdLld);
    let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
    assert_eq!(expected.0, "no library\n", "LLD 23 leaves libx.so unneeded");
    assert!(!expected.1.iter().any(|name| name == "libx.so"), "LLD 23 writes no NEEDED libx.so: {:?}", expected.1);
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald"),
        Ok(expected),
        "bald makes an --as-needed library needed for a glob that matches only its weak definition"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (found by the round-37
/// ld.lld resolution fuzzer, x86_64 seeds 1671 and 1996; reduced to C. An
/// optional hook declared `__attribute__((weak, visibility("hidden")))`, as
/// `#pragma GCC visibility push(hidden)` headers make it, whose provider is
/// a bundled static library, next to a shared library that also exports the
/// name).
///
/// A hidden or protected undefined symbol must be satisfied inside the
/// output, so LLD 23 does not let a shared definition resolve it
/// (`Symbol::resolve(SharedSymbol)` keeps a non-default-visibility
/// undefined symbol undefined); a weak such reference does not extract
/// archive members, but the archive member stays available, and a later
/// strong reference extracts it. For `main.o -ls liba.a c.o` (`main.o`
/// declares `fn1` weak hidden, `libs.so` and `liba.a(a.o)` define it,
/// `c.o` calls it) LLD extracts `a.o` (`--why-extract`: `c.o liba.a(a.o)
/// fn1`) and the program prints `2 2`; it does the same for `-shared`
/// outputs, with a protected declaration, an IFUNC member, the archive
/// before the shared library, and with `--start-lib`.
///
/// bald binds the name to the shared definition, never extracts `a.o` and
/// refuses the link: "hidden symbol `fn1` isn't defined" (with a
/// `--defsym=fn1=...` it links but still leaves the member out, so the
/// member's other definitions disappear). A strong hidden reference in the
/// same place extracts the member in bald too. Likely: the weak path of
/// the local-reference handling in crates/bald-resolve-extract-seeds /
/// crates/bald-resolve-extract-demand, which treats a weak
/// non-default-visibility reference like a default one once a shared
/// definition is present.
#[test]
fn lld_weak_hidden_reference_does_not_bind_to_a_shared_definition_a_later_reference_extracts() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("weak-hidden");
    shared(&dir, "s", "int fn1(void) { return 1; }\n");
    compile(&dir, "a", "int fn1(void) { return 2; }\n", &[]);
    archive(&dir, "liba.a", &["a.o"]);
    compile(&dir, "c", "int fn1(void);\nint fn1call(void) { return fn1(); }\n", &[]);
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nextern int fn1(void) __attribute__((weak, visibility(\"hidden\")));\n\
         int fn1call(void);\n\
         int main(void) { printf(\"%d %d\\n\", fn1 ? fn1() : -1, fn1call()); return 0; }\n",
        &[],
    );
    let args = ["main.o", "-ls", "liba.a", "c.o"];
    let reference = reference_lld_path(Flavor::LdLld);
    let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
    assert_eq!(expected.0, "2 2\n", "LLD 23 extracts liba.a(a.o) for c.o's reference");
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald"),
        Ok(expected),
        "bald binds a weak hidden reference to the shared definition and skips the archive member"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (found by the round-37
/// ld.lld resolution fuzzer, x86_64 LTO seed 1932; reduced to C. A
/// unit-test build that passes one `-Wl,--wrap=<function>` list to every
/// test program, including a program that defines the function itself and
/// never calls it, built with `-flto`).
///
/// `--wrap=fn1` redirects references to `fn1`; LLD 23's
/// `addWrappedSymbols` creates `__wrap_fn1` as an *unused* undefined
/// symbol, so a link in which nothing references `fn1` needs no
/// `__wrap_fn1`: LLD links `main.o --wrap=fn1` (`main.o` defines `fn1` and
/// does not call it) and the program prints "ok", native or `-flto`
/// (full and thin), and also links such an object `-shared -z defs` /
/// `--no-undefined` / `--unresolved-symbols=ignore-in-shared-libs`. bald
/// agrees for the native object.
///
/// With the object compiled `-flto` bald refuses: "undefined symbol:
/// __wrap_fn1 (strong reference from claimed IR)". The bitcode file's
/// definition of the wrapped name is charged as a reference to the wrapper.
/// Likely: crates/bald-lto-wrap / crates/bald-resolve-wrappers (the IR
/// wrapper demand) feeding the undefined-symbol check.
#[test]
fn lld_lto_wrap_of_an_unreferenced_bitcode_definition_needs_no_wrapper() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = scratch("wrap-def");
    compile(
        &dir,
        "main",
        "#include <stdio.h>\nint fn1(void) { return 4; }\nint main(void) { puts(\"ok\"); return 0; }\n",
        &["-flto=thin"],
    );
    let args = ["-flto", "main.o", "-Wl,--wrap=fn1"];
    let reference = reference_lld_path(Flavor::LdLld);
    let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
    assert_eq!(expected.0, "ok\n");
    assert_eq!(
        link_and_run(&dir, &bald_lld(&dir), &args, "bald"),
        Ok(expected),
        "bald requires __wrap_fn1 for a bitcode definition of the wrapped name nothing references"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (found by the round-37
/// ld.lld resolution fuzzer, x86_64 seed 8459; reduced to C. A shared
/// library whose version script lists an optional entry point that the
/// library itself only tests for with a weak declaration (`if (api_b)`),
/// and whose definition sits in a bundled static library member nothing
/// pulls in; LLD's default is `--no-undefined-version` since LLD 16).
///
/// LLD 23 checks version-script names against the symbol table
/// (`SymbolTable::scanVersionScript`): a weak undefined reference does not
/// extract an archive member, so `api_b` stays a lazy symbol, and a lazy
/// symbol is not "undefined" for the version-script check. For
/// `ld.lld -shared va.o libvb.a --version-script=v.map` (`LIB_1 { global:
/// api_a; api_b; local: *; };`) LLD links and writes `api_b` as a weak
/// import. Without the weak reference bald agrees (the lazy name alone
/// passes), and LLD refuses the plain weak reference without the archive.
///
/// bald refuses: "version script assigns version to undefined symbol
/// `api_b` (--no-undefined-version)". Likely: the `--no-undefined-version`
/// check in crates/bald-layout-version-checks, which classifies the name
/// from its final weak-undefined resolution instead of LLD's lazy state.
#[test]
fn lld_version_script_name_left_lazy_by_a_weak_reference_is_not_undefined() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("verscript-lazy");
    compile(
        &dir,
        "va",
        "extern int api_b(void) __attribute__((weak));\nint api_a(void) { return api_b ? api_b() : 1; }\n",
        &["-fPIC"],
    );
    compile(&dir, "vb", "int api_b(void) { return 2; }\n", &["-fPIC"]);
    archive(&dir, "libvb.a", &["vb.o"]);
    std::fs::write(dir.join("v.map"), "LIB_1 { global: api_a; api_b; local: *; };\n").unwrap();
    let link = |linker: &Path, out: &str| {
        Command::new(linker)
            .current_dir(&dir)
            .env("BALD_CACHE", "0")
            .args(["-shared", "va.o", "libvb.a", "--version-script=v.map", "-o", out])
            .output()
            .expect("spawn linker")
    };
    let reference = link(&reference_lld_path(Flavor::LdLld), "ref.so");
    assert!(reference.status.success(), "LLD 23 links: {}", String::from_utf8_lossy(&reference.stderr));
    let bald = link(&bald_lld(&dir), "bald.so");
    assert!(
        bald.status.success(),
        "bald refuses a version-script name that a weak reference leaves lazy: {}",
        String::from_utf8_lossy(&bald.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
