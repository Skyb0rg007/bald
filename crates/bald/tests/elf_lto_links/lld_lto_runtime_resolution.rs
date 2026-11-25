#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Audit 34, round 18 (LLDLTORES): clang `-flto` (full and thin) programs
//! linked by bald in the ld.lld personality, compared at run time with the
//! pinned LLD 23 (random multi-unit generator; see docs/audit34/LLDLTORES.md).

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
    let dir = std::env::temp_dir().join(format!("bald-audit34-lldltores-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `source` to `<stem>.c` and compile it with `clang -c -O2 -fPIE`
/// plus `flags`.
fn compile(dir: &Path, stem: &str, source: &str, flags: &[&str]) {
    let file = format!("{stem}.c");
    std::fs::write(dir.join(&file), source).unwrap();
    run_ok(
        Command::new("clang")
            .current_dir(dir)
            .args(["-c", "-O2", "-fPIE"])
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
            .args(["-O2", "-fPIC", "-shared", "-fuse-ld=lld"])
            .arg(format!("--ld-path={}", reference_lld_path(Flavor::LdLld).display()))
            .arg(&file)
            .arg("-o")
            .arg(format!("lib{stem}.so")),
        &file,
    );
}

/// Link with clang through `linker` and run the result: `Ok(stdout)` (with
/// the exit status appended when the program fails) or `Err(link
/// diagnostics)`.
fn link_and_run(dir: &Path, linker: &Path, args: &[&str], out: &str) -> Result<String, String> {
    let _ = std::fs::remove_file(dir.join(out));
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
    let ran = Command::new(dir.join(out)).output().expect("spawn program");
    let mut stdout = String::from_utf8_lossy(&ran.stdout).into_owned();
    if !ran.status.success() {
        stdout.push_str(&format!("[{}]", ran.status));
    }
    Ok(stdout)
}

/// Severity: runtime. Input: compiler-generated (round-18 LLDLTORES
/// generator, x86_64 seed 1826: an `-flto` archive member with a COMMON,
/// a later `-flto` object with a larger COMMON of the same name, a shared
/// library with an initialized definition, `--exclude-libs=ALL`; reduced to
/// C. Native objects behave the same).
///
/// LLD 23's `--exclude-libs` hides a symbol whose `file` is an excluded
/// archive member, and a COMMON's `file` follows the largest COMMON:
/// `Symbol::resolve(CommonSymbol)` moves it to a later COMMON only when that
/// is larger than the current size. When a shared library's definition was
/// read first, the COMMON that replaces it keeps the library's `st_size` as
/// its size, so later COMMONs must also be larger than the library's
/// definition. With `libd.so` defining `long s0[4] = {7000}` (32 bytes) and
/// `libd.so m.o libA.a i.o --exclude-libs=ALL` (`libA.a(a.o)`: `long s0[1]`
/// COMMON, extracted for `aget`; `i.o`: `long s0[2]`), `a.o` keeps the
/// symbol, `s0` is not exported, `libd.so` reads its own `7000` and the
/// program prints `7000 0 0`; with `i.o` (`long s0[1]`) first and the
/// member's `long s0[4]` second, `i.o` keeps it and `0 0 0` is printed. LLD
/// 18 agrees, and so does bald when the library's `s0` is no larger than the
/// COMMONs.
///
/// bald picks the owner by COMMON sizes alone and ignores the library's
/// size: it exports `s0` in the first link (`0 0 0`) and hides it in the
/// second (`7000 0 0`), for native and bitcode inputs alike. Likely:
/// `hide_excluded` in crates/bald-elf-common-policy/src/lib.rs (the
/// `common_owners` test uses `bald_layout_common_storage::owners`, which
/// does not start from the shared definition's `st_size` the way LLD's
/// `CommonSymbol` does).
#[test]
fn lld_exclude_libs_common_owner_counts_an_earlier_shared_definitions_size() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("exclude-common");
    shared(&dir, "d", "long s0[4] = {7000};\nlong dget(void) { return s0[0]; }\n");
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong dget(void), aget(void), iget(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", dget(), aget(), iget()); return 0; }\n",
        &[],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    // (archive COMMON size, object COMMON size, archive first, LLD output)
    let cases = [(1, 2, true, "7000 0 0\n"), (4, 1, false, "0 0 0\n")];
    for lto in [&["-flto"][..], &["-flto=thin"], &[]] {
        for (archive_size, object_size, archive_first, want) in cases {
            exclude_libs_common_case(
                &dir,
                &reference,
                &bald,
                (archive_size, lto),
                (object_size, lto),
                archive_first,
                want,
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Build `libA.a(a.o)` with a `long s0[N]` COMMON, `i.o` with another, link
/// `libd.so m.o` plus both (in the given order) with `--exclude-libs=ALL`
/// and compare the program output with `want` and LLD 23's.
fn exclude_libs_common_case(
    dir: &Path,
    reference: &Path,
    bald: &Path,
    (archive_size, member_flags): (usize, &[&str]),
    (object_size, object_flags): (usize, &[&str]),
    archive_first: bool,
    want: &str,
) {
    compile(
        dir,
        "a",
        &format!("__attribute__((common)) long s0[{archive_size}];\nlong aget(void) {{ return s0[0]; }}\n"),
        member_flags,
    );
    compile(
        dir,
        "i",
        &format!("__attribute__((common)) long s0[{object_size}];\nlong iget(void) {{ return s0[0]; }}\n"),
        object_flags,
    );
    archive(dir, "libA.a", &["a.o"]);
    let order: [&str; 2] = if archive_first { ["libA.a", "i.o"] } else { ["i.o", "libA.a"] };
    let args = ["-no-pie", "libd.so", "m.o", order[0], order[1], "-Wl,--exclude-libs=ALL"];
    let what =
        format!("member s0[{archive_size}] {member_flags:?}, object s0[{object_size}] {object_flags:?}, {order:?}");
    let expected = link_and_run(dir, reference, &args, "ref").expect("LLD 23 links");
    assert_eq!(expected, want, "LLD 23 ({what})");
    assert_eq!(
        link_and_run(dir, bald, &args, "bald"),
        Ok(expected),
        "bald must export s0 exactly when its COMMON's owner is outside the excluded archive ({what})"
    );
}

/// Severity: runtime / rejection. Input: compiler-generated (round-18
/// LLDLTORES generator, x86_64 seeds 60299, 90561, 121609, 132156 and
/// 140209: a native and a bitcode COMMON of the same name, one of them in an
/// `--exclude-libs` archive member; reduced to C).
///
/// With a shared library whose `s0` is small (`long s0[1] = {7000}`, so the
/// size rule of `lld_exclude_libs_common_owner_counts_an_earlier_shared_definitions_size`
/// does not apply), LLD 23 keeps the COMMON's `file` at the first COMMON
/// unless a later one is larger, whether the COMMONs are bitcode or native:
/// for `libd.so m.o i.o libA.a --exclude-libs=ALL` with equal `long s0[4]`
/// COMMONs and for `libd.so m.o libA.a i.o` with the member's `long s0[1]`
/// and `i.o`'s `long s0[2]`, the owner is `i.o`, `s0` is exported and
/// `libd.so` reads the executable's `0`: `0 0 0`. bald agrees when both
/// COMMONs are native or both are bitcode.
///
/// When one is bitcode and the other native, bald hides `s0`: `libd.so`
/// reads its own `7000` (`7000 0 0`). With a library that only references
/// the name the link is refused ("non-exported symbol 's0' in 'n1.o' is
/// referenced by DSO 'libd.so'"), and in a `-shared` link the COMMON is not
/// exported, so the executable's definition no longer interposes it. Likely:
/// the COMMON owner used by `hide_excluded`
/// (crates/bald-elf-common-policy/src/lib.rs, via
/// `bald_layout_common_storage::owners`) is taken from the LTO output's
/// COMMON or the claimed IR file instead of the COMMON that LLD's symbol
/// resolution kept.
#[test]
fn lld_exclude_libs_common_owner_is_the_same_for_mixed_bitcode_and_native_commons() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("exclude-common-mixed");
    shared(&dir, "d", "long s0[1] = {7000};\nlong dget(void) { return s0[0]; }\n");
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong dget(void), aget(void), iget(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", dget(), aget(), iget()); return 0; }\n",
        &[],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    let builds: [(&[&str], &[&str]); 2] = [(&["-flto"], &[]), (&[], &["-flto"])];
    for (member_flags, object_flags) in builds {
        for (archive_size, object_size, archive_first) in [(4, 4, false), (1, 2, true)] {
            exclude_libs_common_case(
                &dir,
                &reference,
                &bald,
                (archive_size, member_flags),
                (object_size, object_flags),
                archive_first,
                "0 0 0\n",
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (round-18 LLDLTORES
/// generator, x86_64 seed 3065 and aarch64 seed 5326: an `-flto` object
/// with a weak hidden reference, a shared library that defines the name, a
/// native archive member with a strong reference and an `-flto` member with
/// the definition; reduced to C. Native and bitcode references behave the
/// same).
///
/// LLD 23 never lets a shared definition satisfy a symbol that has
/// non-default visibility: `libd.so i1.o m.o an.o liba1.a` with
/// `i1.o: extern long s0[] __attribute__((weak, visibility("hidden")))`,
/// `an.o` strongly referencing `s0` and `liba1.a(ai.o)` defining
/// `long s0[4] = {55}` extracts `ai.o` for the strong reference that
/// follows the hidden one, and the program prints `7000 56 57` (`libd.so`
/// keeps its own `s0`). The same holds with `i1.o` before `libd.so`, with
/// the definition in a `--start-lib` group, with the strong reference
/// before the weak hidden one (`m.o an.o i1.o libd.so liba1.a`; seed 60609,
/// a `-shared` link), and for COMMON, weak and
/// protected definitions in the member; with a strong hidden reference in
/// `i1.o`, or with `ai.o` as a plain object, bald agrees.
///
/// With the weak hidden reference bald does not extract `ai.o` and refuses
/// the link: "hidden symbol `s0` isn't defined". This differs from the
/// round-36 findings in crates/bald/tests/elf_lld_resolution/visibility_resolution_fuzzing.rs (a strong hidden
/// bitcode reference, and a hidden reference read after the archive):
/// here the hidden reference is weak and the strong one is default.
/// Likely: the archive demand for a weakly referenced name in
/// crates/bald-resolve-extract-seeds/src/lib.rs (a weak non-default
/// reference cancels the shared definition but leaves no strong demand, and
/// the later default-visibility strong reference is treated as satisfied by
/// the library).
#[test]
fn lld_weak_hidden_reference_lets_a_later_strong_reference_extract_past_a_shared_definition() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("weak-hidden");
    shared(&dir, "d", "long s0[4] = {7000};\nlong dget(void) { return s0[0]; }\n");
    compile(&dir, "an", "extern long s0[];\nlong anget(void) { return s0[0] + 2; }\n", &[]);
    compile(&dir, "ai", "long s0[4] = {55};\n", &["-flto"]);
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong dget(void), iget(void), anget(void);\n\
         int main(void) { printf(\"%ld %ld %ld\\n\", dget(), iget(), anget()); return 0; }\n",
        &[],
    );
    archive(&dir, "liba1.a", &["ai.o"]);
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for lto in [&["-flto"][..], &["-flto=thin"], &[]] {
        compile(
            &dir,
            "i1",
            "extern long s0[] __attribute__((weak, visibility(\"hidden\")));\n\
             long iget(void) { return s0 ? s0[0] + 1 : -1; }\n",
            lto,
        );
        for args in [
            &["-pie", "libd.so", "i1.o", "m.o", "an.o", "liba1.a"][..],
            &["-pie", "i1.o", "libd.so", "m.o", "an.o", "liba1.a"],
            &["-pie", "i1.o", "libd.so", "m.o", "-Wl,--start-lib", "ai.o", "-Wl,--end-lib", "an.o"],
            &["-pie", "m.o", "an.o", "i1.o", "libd.so", "liba1.a"],
        ] {
            let expected = link_and_run(&dir, &reference, args, "ref").expect("LLD 23 links");
            assert_eq!(expected, "7000 56 57\n", "LLD 23 ({lto:?} {args:?})");
            assert_eq!(
                link_and_run(&dir, &bald, args, "bald"),
                Ok(expected),
                "the strong reference after the weak hidden one must extract ai.o ({lto:?} {args:?})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime (wrong value, segfault) / rejection. Input:
/// compiler-generated (round-18 LLDLTORES generator, x86_64 seed 80658: an
/// `-flto` object with a weak hidden TLS array, a native archive member with
/// its own weak hidden copy that only an inline-asm reference in another
/// `-flto` object pulls in; reduced to C).
///
/// An inline-asm reference inside a function is not in the IR symbol table,
/// so LLD 23 extracts `libA.a(an.o)` only when the LTO output references
/// `anget`. By then the IR's weak `s2` has been compiled (full LTO
/// internalizes it: nothing else references it before LTO), so `an.o`'s own
/// weak `s2` is the only global definition and `anget` reads it: `i1.o m.o
/// libA.a` prints `2020 6020` for TLS and plain data, hidden or default
/// visibility, `-pie`, `-no-pie` and `-static` (LLD 18 agrees; ThinLTO keeps
/// the IR copy global and both print `2020 2020`).
///
/// bald drops `an.o`'s weak definition and leaves `s2` undefined without a
/// diagnostic: the TLS access reads from a wrong offset (`anget` returns an
/// address-like garbage value such as `140164365309760`), the hidden data
/// reference resolves to address 0 (the `-static` program segfaults), and
/// with default visibility the link is refused ("R_X86_64_PC32 against `s2`
/// cannot bind to a preemptible symbol"). The IR copy's kind does not
/// matter (a strong hidden or a COMMON `s2` in `i1.o` fails the same way);
/// a strong or COMMON `s2` in the member works. Likely: the post-LTO archive
/// extraction in the ld.lld personality (crates/bald-link-lto /
/// crates/bald-lto-resolution) keeps the pre-LTO resolution of `s2` to the
/// IR definition, so a weak definition from a member loaded after LTO
/// loses to a definition the LTO output no longer exports.
#[test]
fn lld_member_extracted_after_lto_keeps_its_weak_definition_of_an_internalized_ir_name() {
    if !tools(&["clang", "llvm-ar"]) {
        return;
    }
    let dir = scratch("post-lto-weak");
    compile(
        &dir,
        "m",
        "#include <stdio.h>\nlong i1get(void);\n\
         int main(void) {\n  long (*f)(void);\n  __asm__(\"lea anget(%%rip), %0\" : \"=r\"(f));\n\
         printf(\"%ld %ld\\n\", i1get(), f());\n  return 0;\n}\n",
        &["-flto"],
    );
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for (tls, visibility, mode) in [
        ("__thread ", "visibility(\"hidden\"), ", "-pie"),
        ("__thread ", "visibility(\"hidden\"), ", "-static"),
        ("", "visibility(\"hidden\"), ", "-static"),
        ("", "", "-pie"),
    ] {
        compile(
            &dir,
            "i1",
            &format!(
                "{tls}__attribute__(({visibility}weak)) long s2[4] = {{2020}};\nlong i1get(void) {{ return s2[0]; }}\n"
            ),
            &["-flto"],
        );
        compile(
            &dir,
            "an",
            &format!(
                "{tls}__attribute__(({visibility}weak)) long s2[1] = {{6020}};\nlong anget(void) {{ return s2[0]; }}\n"
            ),
            &[],
        );
        archive(&dir, "libA.a", &["an.o"]);
        let args = [mode, "i1.o", "m.o", "libA.a"];
        let what = format!("{tls}{visibility}{mode}");
        let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
        assert_eq!(expected, "2020 6020\n", "LLD 23 ({what})");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald"),
            Ok(expected),
            "anget must read the extracted member's own s2 ({what})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: runtime. Input: compiler-generated (round-18 LLDLTORES
/// generator, x86_64 seed 131341: an `-flto` object defining a `--wrap`
/// wrapper that nothing calls, linked against an `--as-needed` library that
/// defines the wrapped function; reduced to C).
///
/// `i1.o` (bitcode) defines `__wrap_s0`, which calls `__real_s0`; nothing
/// calls `s0` or `__wrap_s0`, `libd.so` defines `s0` and has a constructor
/// printing `libd loaded`. LLD 23 decides `--as-needed` for bitcode
/// references by what the LTO output still references: LTO drops the unused
/// `__wrap_s0`, so `i1.o m.o --as-needed libd.so --wrap=s0` records no
/// `DT_NEEDED libd.so` and prints only `main` (LLD 18 agrees, full and
/// thin LTO). With a native `i1.o` the wrapper's reference is real and all
/// linkers load the library; without `--wrap` an unused IR call to a
/// library function does not keep it, in bald as well.
///
/// bald keeps `libd.so` for the bitcode `__real_s0` reference: the program
/// prints `libd loaded` before `main` (the library's constructors run and
/// weak references to its symbols would bind). Likely: the `--wrap` rename
/// of IR references (crates/bald-lto-wrap) turns `__real_s0` into a demand
/// on `s0` that the ld.lld `--as-needed` selection
/// (crates/bald-layout-dyn-select) counts before LTO, unlike other IR
/// references.
#[test]
fn lld_unused_bitcode_real_reference_does_not_keep_an_as_needed_library() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = scratch("wrap-as-needed");
    shared(
        &dir,
        "d",
        "#include <stdio.h>\n__attribute__((constructor)) static void c(void) { puts(\"libd loaded\"); }\n\
         long s0(void) { return 7000; }\n",
    );
    compile(&dir, "m", "#include <stdio.h>\nint main(void) { puts(\"main\"); return 0; }\n", &[]);
    let reference = reference_lld_path(Flavor::LdLld);
    let bald = bald_lld(&dir);
    for lto in ["-flto", "-flto=thin"] {
        compile(&dir, "i1", "long __real_s0(void);\nlong __wrap_s0(void) { return __real_s0() + 1; }\n", &[lto]);
        let args = ["-no-pie", "i1.o", "m.o", "-Wl,--as-needed", "libd.so", "-Wl,--wrap=s0"];
        let expected = link_and_run(&dir, &reference, &args, "ref").expect("LLD 23 links");
        assert_eq!(expected, "main\n", "LLD 23 ({lto})");
        assert_eq!(
            link_and_run(&dir, &bald, &args, "bald"),
            Ok(expected),
            "libd.so must stay out for the dropped bitcode __real_s0 reference ({lto})"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
